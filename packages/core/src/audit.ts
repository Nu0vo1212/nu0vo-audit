import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type {
  ApprovalDecision,
  ApprovalRequest,
  AuditConfig,
  AuditReport,
  AuditScope,
  AuditMode,
  AuditState,
  AuditStatus,
  DecisionChoice,
  DecisionRequest,
  Finding,
  ModelRef,
  Provider,
  Role,
  Severity,
  SkipEntry,
  ToolSchema,
} from './types.ts';
import { createProvider } from './provider/index.ts';
import { BudgetExhaustedError } from './provider/provider.ts';
import { AuditLogger } from './logger.ts';
import { ApprovalQueue, type ApproveResult, type RejectResult } from './approval/queue.ts';
import { Applier } from './approval/apply.ts';
import { Semaphore } from './scheduler/semaphore.ts';
import { Backoff } from './scheduler/backoff.ts';
import { Budget } from './scheduler/budget.ts';
import { buildDeps, depsOf, reverseDepsOf, type DepGraph } from './risk/deps.ts';
import { scoreFiles } from './risk/priority.ts';
import { buildNeighborContext, combineContext } from './risk/context.ts';
import { CacheStore } from './cache/cache.ts';
import { TOOL_SCHEMAS, type ProposalGateResult, type WriteProposal } from './tools/registry.ts';
import { runScout, runReviewer, runFixer, type AgentRuntime } from './agents/roles.ts';
import { buildFixWindow, MAX_PROMPT_CHARS, PROMPT_VERSION } from './agents/prompts.ts';
import { canonicalJson, fileHash, sha256 } from './approval/hash.ts';
import { globMatch, isDenied, redact, type RedactedText } from './sandbox/redact.ts';
import { openVerifiedSync, PathEscapeError, toPosix } from './sandbox/path.ts';
import { assignFindingIds, mergeFindingState } from './findings/id.ts';
import { loadProjectId, StateStore, type RecordStage, type RevalidateCacheEntry } from './state/records.ts';
import { resolveScope } from './scope/diff.ts';
import { renderMarkdownReport } from './report/markdown.ts';

export interface AuditHooks {
  onState?: (state: AuditState) => void;
  onFinding?: (f: Finding) => void;
  onApprovalRequest?: (r: ApprovalRequest) => void;
}

const DEFAULT_EXCLUDE = [
  'node_modules/**',
  '.git/**',
  '.nu0vo/**',
  'dist/**',
  'build/**',
  'coverage/**',
];

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.nu0vo',
  'dist',
  'build',
  'coverage',
  '.next',
  '.venv',
  'venv',
  '__pycache__',
]);

/** Characters per prompt chunk; comfortably below MAX_PROMPT_CHARS. */
const CHUNK_CHARS = 50_000;

/** Count changed lines in a unified diff and the size of the new content. */
export function diffSize(diff: string, newContent: string): DecisionRequest['changeSize'] {
  let added = 0;
  let removed = 0;
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++') || line.startsWith('---')) continue;
    if (line.startsWith('+')) added++;
    else if (line.startsWith('-')) removed++;
  }
  return { added, removed, lines: added + removed, files: 1, bytes: Buffer.byteLength(newContent) };
}

export interface FileChunk {
  text: string;
  /** Number of lines that precede this chunk (0-based). */
  lineOffset: number;
  /** How many lines this chunk covers (a sliced long line counts once). */
  lines: number;
  /** 1-based index of this chunk. */
  index: number;
  total: number;
  /** Human label, only set when the file is split. */
  label?: string;
}

/**
 * Split file content into prompt-sized chunks at line boundaries so that a file
 * larger than the prompt window is audited in full instead of being cut off
 * silently. Small files come back as a single chunk with no label.
 */
export function chunkFile(content: string, maxChars = CHUNK_CHARS): FileChunk[] {
  const singleLimit = maxChars === CHUNK_CHARS ? MAX_PROMPT_CHARS : maxChars;
  if (content.length <= singleLimit) {
    return [{ text: content, lineOffset: 0, lines: Math.max(1, content.split('\n').length), index: 1, total: 1 }];
  }
  const lines = content.split('\n');
  const parts: { text: string; lineOffset: number; lines: number }[] = [];
  let buf: string[] = [];
  let size = 0;
  let offset = 0;
  const flush = () => {
    if (buf.length === 0) return;
    parts.push({ text: buf.join('\n'), lineOffset: offset, lines: buf.length });
    offset += buf.length;
    buf = [];
    size = 0;
  };
  for (const line of lines) {
    if (line.length + 1 > maxChars) {
      // A single line past the window (minified bundle, generated data): slice
      // it so no chunk exceeds the window; every slice reports that same line.
      flush();
      for (let i = 0; i < line.length; i += maxChars) {
        parts.push({ text: line.slice(i, i + maxChars), lineOffset: offset, lines: 1 });
      }
      offset += 1;
      continue;
    }
    if (buf.length > 0 && size + line.length + 1 > maxChars) flush();
    buf.push(line);
    size += line.length + 1;
  }
  flush();
  return parts.map((p, i) => ({
    text: p.text,
    lineOffset: p.lineOffset,
    lines: p.lines,
    index: i + 1,
    total: parts.length,
    label: `part ${i + 1}/${parts.length}, lines ${p.lineOffset + 1}-${p.lineOffset + p.lines}`,
  }));
}

/** Cap on the skipped/covered lists returned with a findings page. */
const SKIPPED_PAGE = 200;
const COVERED_PAGE = 1000;

/** Integer knob with a floor; anything that is not a finite number falls back. */
function intAtLeast(value: number | undefined, fallback: number, min: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.max(min, Math.floor(value));
}

export class AuditRun {
  id: string;
  root: string;
  config: AuditConfig;
  state: AuditState = 'queued';
  startedAt: number;
  finishedAt?: number;
  findings: Finding[] = [];
  covered: string[] = [];
  skipped: SkipEntry[] = [];
  tokens = { input: 0, output: 0, cachedInput: 0 };
  logger: AuditLogger;
  queue: ApprovalQueue;
  applier: Applier;
  budget: Budget;
  cache: CacheStore;
  error?: string;
  done: Promise<AuditReport>;

  private hooks: AuditHooks;
  private providers: Record<string, Provider>;
  private models: Record<Role, ModelRef>;
  private runtime: AgentRuntime;
  private semaphore: Semaphore;
  private backoff: Backoff;
  private include: string[];
  private exclude: string[];
  private maxFileBytes: number;
  /** A cancel arrived while an approved write was still being applied. */
  private cancelDeferred = false;
  /** Last dependency graph built by run(); revalidate uses it for neighbour context. */
  private lastGraph?: DepGraph;
  private maxFixFindings: number;
  /** Changed lines above which a fix goes to the project owner for a decision. */
  private userDecisionLines: number;
  /** full = scout + review + fix; scan = one tool-less scout pass per file. */
  private auditMode: AuditMode;
  /** Tool calls allowed per agent before the model is called without tools. */
  private maxToolCalls: number;
  /** Fix proposals handed to the project owner (large changes). */
  decisions: DecisionRequest[] = [];
  /** Payload behind each decision, so `apply` can be carried out later. */
  private proposalPayloads = new Map<string, WriteProposal>();
  private filesTotal = 0;
  private skippedKeys = new Set<string>();
  private fileLocks = new Map<string, Promise<unknown>>();
  private abort = new AbortController();
  private cancelled = false;

  /** Stable id of this project, used to derive deterministic finding ids. */
  projectId: string;
  /** Files selected for this audit. */
  scope: AuditScope;
  /** How many files were reused from earlier per-file records. */
  resumed = 0;
  private stateStore: StateStore;
  private repoContext?: string;
  private resumedReviewed = new Set<string>();
  private resumedScouted = new Set<string>();
  /** Every candidate file before the scope filter (used for snapshots). */
  private candidateFiles: string[] = [];
  /** How the scope was resolved for this run. */
  private scopeSource: 'all' | 'git' | 'snapshot' = 'all';

  /** Serialize fixers per file so they never build on stale content. */
  private withFileLock<T>(file: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.fileLocks.get(file) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    this.fileLocks.set(file, next.then(() => undefined, () => undefined));
    return next;
  }

  constructor(config: AuditConfig, hooks: AuditHooks = {}) {
    this.id = 'aud_' + Math.random().toString(36).slice(2, 10);
    this.config = config;
    this.root = path.resolve(config.projectRoot);
    this.startedAt = Date.now();
    this.hooks = hooks;

    this.stateStore = new StateStore(this.root, { stateDir: config.stateDir, reportDir: config.reportDir });
    this.projectId = config.projectId ?? loadProjectId(this.stateStore.dir);
    this.scope = config.scope ?? { mode: 'all' };

    const nu0voDir = path.join(this.root, '.nu0vo');
    const logDir = config.logDir ?? path.join(nu0voDir, 'logs');
    const cacheDir = config.cacheDir ?? path.join(nu0voDir, 'cache');

    this.logger = new AuditLogger(path.join(logDir, `${this.id}.jsonl`));
    this.repoContext = this.loadContextFile(config.contextFile);
    this.budget = new Budget(config.tokenBudget ?? 1_000_000);
    this.cache = new CacheStore(cacheDir);
    this.applier = new Applier({
      root: this.root,
      logger: this.logger,
      scrubEnv: config.scrubEnv ?? true,
      commandTimeoutMs: config.commandTimeoutMs ?? 120_000,
      commandOutputCapBytes: config.maxCommandOutputBytes === undefined ? undefined : intAtLeast(config.maxCommandOutputBytes, 64 * 1024, 1),
      commandLogDir: path.join(this.root, '.nu0vo', 'commands'),
    });
    this.queue = new ApprovalQueue({
      auditId: this.id,
      logger: this.logger,
      timeoutMs: intAtLeast(config.approvalTimeoutMs, 300_000, 1),
      apply: (req) => this.applier.apply(req),
    });

    const providers: Record<string, Provider> = {};
    for (const [name, cfg] of Object.entries(config.providers ?? {})) {
      providers[name] = createProvider(name, cfg);
    }
    this.providers = providers;

    const firstProvider = Object.keys(providers)[0] ?? 'default';
    const defModel: ModelRef = { provider: firstProvider, model: 'default' };
    this.models = {
      scout: config.models?.scout ?? defModel,
      reviewer: config.models?.reviewer ?? defModel,
      fixer: config.models?.fixer ?? defModel,
    };

    this.include = config.include ?? ['**/*'];
    this.exclude = config.exclude ?? DEFAULT_EXCLUDE;
    // every numeric knob is clamped: a negative or zero value must not turn
    // into "fix everything", "expire at once" or "timeout immediately"
    this.maxFileBytes = intAtLeast(config.maxFileBytes, 4 * 1024 * 1024, 1);
    this.maxFixFindings = intAtLeast(config.maxFixFindings, 10, 0);
    this.userDecisionLines = intAtLeast(config.userDecisionLines, 40, 0);
    this.auditMode = config.auditMode === 'scan' ? 'scan' : 'full';
    this.maxToolCalls = intAtLeast(config.maxToolCallsPerAgent, 12, 1);

    this.semaphore = new Semaphore(config.concurrency ?? 4);
    this.backoff = new Backoff();

    this.runtime = {
      auditId: this.id,
      root: this.root,
      queue: this.queue,
      logger: this.logger,
      budget: this.budget,
      semaphore: this.semaphore,
      backoff: this.backoff,
      providers,
      models: this.models,
      tools: TOOL_SCHEMAS as ToolSchema[],
      maxSteps: intAtLeast(config.maxStepsPerAgent, 20, 1),
      maxToolCalls: this.maxToolCalls,
      commandTimeoutMs: intAtLeast(config.commandTimeoutMs, 120_000, 1),
      signal: this.abort.signal,
      repoContext: this.repoContext,
      onUsage: (u) => {
        this.tokens.input += u.input ?? 0;
        this.tokens.output += u.output ?? 0;
        this.tokens.cachedInput += u.cachedInput ?? 0;
      },
    };

    this.logger.log('audit_started', { auditId: this.id, root: this.root });
    this.done = this.run().catch((e) => this.fail(e));
  }

  get currentState(): AuditState {
    if (this.state === 'running' && this.queue.listPending(this.id).length > 0) {
      return 'awaiting_approval';
    }
    return this.state;
  }

  private emitState(): void {
    try {
      this.hooks.onState?.(this.currentState);
    } catch {
      // hooks must not break the audit
    }
  }

  private fail(e: unknown): AuditReport {
    if (this.cancelled) return this.buildReport();
    this.error = (e as Error)?.message ?? String(e);
    this.state = 'failed';
    this.finishedAt = Date.now();
    this.logger.log('audit_failed', { auditId: this.id, error: this.error });
    this.persistRun();
    this.emitState();
    return this.buildReport();
  }

  private async run(): Promise<AuditReport> {
    this.state = 'running';
    this.emitState();

    const files = this.enumerateFiles();
    this.filesTotal = files.length;
    if (this.config.resume) this.loadResume(files);
    this.persistRun();
    const graph = buildDeps(this.root, files);
    this.lastGraph = graph;
    const scored = scoreFiles(this.root, files, graph);

    // Phase 1: scout every candidate file concurrently.
    await Promise.all(scored.map((s) => this.scoutFile(s.file, graph)));
    if (this.cancelled) return this.buildReport();

    if (this.auditMode === 'scan') {
      // scan mode: the scout findings are the deliverable — no review pass, no fixes
      this.logger.log('scan_mode_done', { findings: this.findings.length, files: this.covered.length });
    } else {
    // Phase 2: reviewer only on files with scout findings.
    const byFile = new Map<string, Finding[]>();
    for (const f of this.findings) {
      if (f.role !== 'scout') continue;
      const arr = byFile.get(f.file) ?? [];
      arr.push(f);
      byFile.set(f.file, arr);
    }
    await Promise.all([...byFile.entries()].map(([file, list]) => this.reviewFile(file, list, graph)));
    if (this.cancelled) return this.buildReport();

    // Phase 3: fixer on confirmed findings.
    const fixTargets = this.findings
      .filter(
        (f) =>
          // only reviewer-confirmed findings: scout output alone is a lead, not a verdict
          f.role === 'reviewer' &&
          f.status === 'open' &&
          (f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium'),
      )
      .slice(0, this.maxFixFindings);
    await Promise.all(fixTargets.map((f) => this.withFileLock(f.file, () => this.fixFinding(f))));
    }
    if (this.cancelled) {
      this.settleCancel();
      return this.buildReport();
    }

    this.state = 'completed';
    this.finishedAt = Date.now();
    this.writeSnapshot();
    this.logger.log('audit_completed', {
      auditId: this.id,
      findings: this.findings.length,
      skipped: this.skipped.length,
    });
    this.persistRun();
    this.emitState();
    return this.buildReport();
  }

  private enumerateFiles(): string[] {
    const out: string[] = [];
    const stack: string[] = [this.root];
    while (stack.length > 0) {
      const dir = stack.pop() as string;
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const e of entries) {
        const full = path.join(dir, e.name);
        const rel = toPosix(path.relative(this.root, full));
        if (e.isDirectory()) {
          if (SKIP_DIRS.has(e.name)) continue;
          if (this.exclude.some((g) => globMatch(g, rel))) continue;
          stack.push(full);
        } else if (e.isFile()) {
          if (this.exclude.some((g) => globMatch(g, rel))) continue;
          if (!this.include.some((g) => globMatch(g, rel))) continue;
          out.push(rel);
        }
      }
    }
    const all = out.sort();
    this.candidateFiles = all;
    if (this.scope.mode === 'all') {
      this.scopeSource = 'all';
      return all;
    }
    const resolved = resolveScope(this.root, this.scope, all, this.stateStore);
    this.scopeSource = resolved.source;
    this.logger.log('scope_applied', {
      mode: this.scope.mode,
      ref: this.scope.mode === 'ref' ? this.scope.ref : undefined,
      source: resolved.source,
      changed: resolved.files.length,
      candidates: all.length,
    });
    return resolved.files;
  }

  /** Record the file hashes of this run so later runs can diff without git. */
  private writeSnapshot(): void {
    try {
      const files: Record<string, string> = {};
      for (const f of this.candidateFiles) {
        const h = this.hashOfFile(f);
        if (h) files[f] = h;
      }
      const snap = this.stateStore.writeSnapshot({
        auditId: this.id,
        projectId: this.projectId,
        createdAt: Date.now(),
        files,
      });
      this.logger.log('snapshot_written', { snapshotId: snap.snapshotId, files: Object.keys(files).length });
    } catch (e) {
      this.logger.log('snapshot_error', { error: (e as Error).message });
    }
  }

  /**
   * Load the project context file. The path is configuration, not model output,
   * so absolute paths and paths outside the root are honoured. Content is
   * redacted and passed through in full; a missing, unreadable or oversized
   * file fails the audit loudly instead of being dropped silently.
   */
  private loadContextFile(file?: string): string | undefined {
    if (!file) return undefined;
    const abs = path.isAbsolute(file) ? path.resolve(file) : path.resolve(this.root, file);
    let stat: fs.Stats;
    try {
      stat = fs.statSync(abs);
    } catch {
      throw new Error(`contextFile not found: ${file}`);
    }
    if (!stat.isFile()) throw new Error(`contextFile is not a file: ${file}`);
    const maxBytes = this.config.maxContextBytes ?? 1024 * 1024;
    if (stat.size > maxBytes) {
      throw new Error(`contextFile is ${stat.size} bytes, above maxContextBytes=${maxBytes}: ${file}`);
    }
    let raw: string;
    try {
      raw = fs.readFileSync(abs, 'utf8');
    } catch (e) {
      throw new Error(`contextFile not readable: ${file} (${(e as Error).message})`);
    }
    const text = redact(raw).text;
    this.logger.log('context_loaded', { file, path: abs, chars: text.length });
    return text;
  }

  /** Hash a file only when it really lives inside the project root. */
  private hashOfFile(file: string): string {
    const abs = path.resolve(this.root, file);
    if (abs !== this.root && !abs.startsWith(this.root + path.sep)) return '';
    try {
      return fileHash(abs) ?? '';
    } catch {
      return '';
    }
  }

  /**
   * Model output is data: a finding may claim any `file`. Keep it inside the
   * project and give every finding its deterministic id.
   */
  private normalizeFindings(found: Finding[], fallbackFile: string): Finding[] {
    const out: Finding[] = [];
    for (const f of found) {
      const rel = toPosix(String(f.file ?? '')).replace(/^\.\//, '');
      const escapes =
        !rel ||
        rel.startsWith('/') ||
        /^[a-zA-Z]:/.test(rel) ||
        rel === '..' ||
        rel.startsWith('../') ||
        rel.includes('/../') ||
        rel.endsWith('/..');
      // a model may point at generated or private trees; treat those as the scanned file
      const privateTree = /^(?:node_modules|\.git|\.nu0vo|dist|build|coverage)\//.test(rel);
      f.file = escapes || privateTree ? fallbackFile : rel;
      if (f.fileHash === undefined) f.fileHash = this.hashOfFile(f.file);
      out.push(f);
    }
    return assignFindingIds(out, this.projectId);
  }

  /** Hash of the context file (empty when none) — part of every resume/cache decision. */
  private contextHash(): string {
    return sha256(this.repoContext ?? '');
  }

  /** Persist what we know about one file (findings + append-only history). */
  private recordStage(file: string, stage: RecordStage, findings: Finding[]): void {
    try {
      const prev = this.stateStore.readFileRecord(file);
      const prevById = new Map((prev?.findings ?? []).map((f) => [f.id, f]));
      const merged: Finding[] = [];
      const seen = new Set<string>();
      for (const f of findings) {
        if (seen.has(f.id)) continue;
        seen.add(f.id);
        merged.push(mergeFindingState(prevById.get(f.id), f));
      }
      const hash = this.hashOfFile(file);
      const now = Date.now();
      const model = stage === 'scouted' ? this.models.scout.model : this.models.reviewer.model;
      this.stateStore.writeFileRecord({
        projectId: this.projectId,
        file,
        fileHash: hash,
        stage,
        promptVersion: PROMPT_VERSION,
        contextHash: this.contextHash(),
        scoutModel: this.models.scout.model,
        reviewerModel: stage === 'reviewed' ? this.models.reviewer.model : prev?.reviewerModel,
        updatedAt: now,
        findings: merged,
        history: [
          ...(prev?.history ?? []),
          {
            at: now,
            role: stage === 'scouted' ? 'scout' : 'reviewer',
            model,
            fileHash: hash,
            findingIds: merged.map((f) => f.id),
          },
        ],
      });
    } catch (e) {
      this.logger.log('state_write_error', { file, error: (e as Error).message });
    }
  }

  /**
   * Resume: reuse a per-file record whenever the file content is unchanged.
   * The models that produced the record are kept for provenance, but a model
   * change does not throw the record away. Reviewed records skip the whole
   * pipeline for that file; scouted records only skip the scout step.
   */
  private loadResume(files: string[]): void {
    const scoutModel = this.models.scout.model;
    const reviewerModel = this.models.reviewer.model;
    for (const file of files) {
      const rec = this.stateStore.readFileRecord(file);
      if (!rec) continue;
      const hash = this.hashOfFile(file);
      if (!hash || rec.fileHash !== hash) continue;
      // records from another prompt version or context file are stale by definition
      if (rec.promptVersion !== PROMPT_VERSION) continue;
      if ((rec.contextHash ?? '') !== this.contextHash()) continue;

      const modelsChanged =
        rec.scoutModel !== scoutModel || (rec.stage === 'reviewed' && rec.reviewerModel !== reviewerModel);
      // a finding already marked fixed must not come back as open on resume
      const findings = (rec.findings ?? []).filter((f) => f.verdict !== 'fixed').map((f) => ({ ...f }));
      const note = modelsChanged ? 'resumed (models changed)' : 'resumed';
      const historyEntry = (role: Role, model: string) => ({
        at: Date.now(),
        role,
        model,
        fileHash: hash,
        findingIds: findings.map((f) => f.id),
        note,
      });

      if (rec.stage === 'reviewed') {
        this.resumedReviewed.add(file);
        this.covered.push(file);
        for (const f of findings) this.addFinding(f);
        this.resumed++;
        this.stateStore.writeFileRecord({
          ...rec,
          updatedAt: Date.now(),
          history: [...(rec.history ?? []), historyEntry('reviewer', reviewerModel)],
        });
        this.logger.log('resume_file', {
          file,
          stage: 'reviewed',
          findings: findings.length,
          modelsChanged,
        });
      } else {
        const scoutFindings = findings.filter((f) => f.role === 'scout');
        this.resumedScouted.add(file);
        this.covered.push(file);
        for (const f of scoutFindings) this.addFinding(f);
        this.resumed++;
        this.stateStore.writeFileRecord({
          ...rec,
          updatedAt: Date.now(),
          history: [...(rec.history ?? []), historyEntry('scout', scoutModel)],
        });
        this.logger.log('resume_file', {
          file,
          stage: 'scouted',
          findings: scoutFindings.length,
          modelsChanged,
        });
      }
    }
  }

  /** Snapshot of the run for the on-disk run history. */
  private persistRun(): void {
    try {
      this.stateStore.writeRun({
        auditId: this.id,
        projectId: this.projectId,
        root: this.root,
        scope: this.scope,
        state: this.currentState,
        startedAt: this.startedAt,
        finishedAt: this.finishedAt,
        filesTotal: this.filesTotal,
        covered: [...this.covered],
        skipped: [...this.skipped],
        findingIds: this.findings.map((f) => f.id),
        tokens: { ...this.tokens },
        error: this.error,
      });
    } catch (e) {
      this.logger.log('state_write_error', { error: (e as Error).message });
    }
  }

  private addSkipped(entry: SkipEntry): void {
    // a file that already has a result (resumed from a previous run) must not
    // also land in the skipped list for a later-stage error or budget stop,
    // or covered + skipped would exceed the number of files enumerated
    if ((entry.reason === 'error' || entry.reason === 'budget') && this.covered.includes(entry.file)) return;
    const k = `${entry.file}|${entry.reason}|${entry.detail ?? ''}`;
    if (this.skippedKeys.has(k)) return;
    this.skippedKeys.add(k);
    this.skipped.push(entry);
  }

  private addFinding(f: Finding): void {
    if (!f.id || !f.id.startsWith('finding_')) assignFindingIds([f], this.projectId);
    if (f.fileHash === undefined) f.fileHash = this.hashOfFile(f.file);
    this.findings.push(f);
    try {
      this.hooks.onFinding?.(f);
    } catch {
      // ignore
    }
  }

  /** Redacted text plus the map that puts the masked secrets back on write-back. */
  private readFileForModelRaw(file: string): RedactedText | null {
    if (isDenied(file, this.root)) {
      this.addSkipped({ file, reason: 'ignored', detail: 'protected' });
      return null;
    }
    let buf: Buffer;
    try {
      const { fd, stat } = openVerifiedSync(this.root, file);
      try {
        if (stat.size > this.maxFileBytes) {
          this.addSkipped({ file, reason: 'too-large' });
          return null;
        }
        buf = fs.readFileSync(fd);
      } finally {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
      }
    } catch (e) {
      if (e instanceof PathEscapeError) {
        this.addSkipped({ file, reason: 'ignored', detail: 'path changed while opening' });
      } else {
        this.addSkipped({ file, reason: 'error', detail: (e as Error).message });
      }
      return null;
    }
    if (buf.subarray(0, 4096).includes(0)) {
      this.addSkipped({ file, reason: 'binary' });
      return null;
    }
    const red = redact(buf.toString('utf8'));
    if (red.hits.length > 0) this.logger.log('redaction', { file, hits: red.hits });
    return red;
  }

  private readFileForModel(file: string): string | null {
    return this.readFileForModelRaw(file)?.text ?? null;
  }

  private relatedHashes(file: string, graph: DepGraph): Record<string, string> {
    const out: Record<string, string> = {};
    for (const d of depsOf(graph, file)) out[d] = fileHash(path.join(this.root, d)) ?? '';
    for (const r of reverseDepsOf(graph, file)) out[`^${r}`] = fileHash(path.join(this.root, r)) ?? '';
    return out;
  }

  private cacheKeyFor(role: Role, file: string, graph: DepGraph, findingsHash: string | null): string {
    const ref = this.models[role];
    return sha256(
      canonicalJson({
        role,
        provider: ref.provider,
        model: ref.model,
        promptVersion: PROMPT_VERSION,
        contextHash: sha256(this.repoContext ?? ''),
        file,
        fileHash: fileHash(path.join(this.root, file)) ?? '',
        related: this.relatedHashes(file, graph),
        findingsHash,
      }),
    );
  }

  private async scoutFile(file: string, graph: DepGraph): Promise<void> {
    if (this.cancelled) return;
    if (this.resumedReviewed.has(file) || this.resumedScouted.has(file)) return;
    const content = this.readFileForModel(file);
    if (content === null) return;

    const key = this.cacheKeyFor('scout', file, graph, null);
    const cached = this.cache.get(key);
    if (cached) {
      this.covered.push(file);
      this.addSkipped({ file, reason: 'cached', detail: 'scout' });
      const found = this.normalizeFindings(
        cached.findings.map((f) => ({ ...f, status: 'open' as const })),
        file,
      );
      for (const f of found) this.addFinding(f);
      this.recordStage(file, 'scouted', found);
      this.logger.log('cache_hit', { role: 'scout', file, key });
      return;
    }

    if (!this.budget.canSpend(500)) {
      this.addSkipped({ file, reason: 'budget', detail: 'scout' });
      return;
    }

    const chunks = chunkFile(content);
    if (chunks.length > 1) this.logger.log('file_chunked', { file, parts: chunks.length });

    try {
      const collected: Finding[] = [];
      let budgetHit = false;
      for (const chunk of chunks) {
        if (this.cancelled) return;
        if (!this.budget.canSpend(500)) {
          this.addSkipped({ file, reason: 'budget', detail: 'scout' });
          budgetHit = true;
          break;
        }
        this.budget.reserve(500);
        try {
          const raw = await runScout(
            this.runtime,
            `scout_${file}#${chunk.index}`,
            file,
            chunk.text,
            chunk.label,
            this.contextFor(file, content, graph),
            this.auditMode === 'scan' ? [] : undefined,
          );
          for (const f of raw) {
            if (f.line !== undefined) f.line += chunk.lineOffset;
            if (f.endLine !== undefined) f.endLine += chunk.lineOffset;
            collected.push(f);
          }
        } finally {
          this.budget.release(500);
        }
      }
      // a partial pass is not a result: no cache entry, no covered mark
      if (budgetHit) return;
      const found = this.normalizeFindings(collected, file);
      this.covered.push(file);
      for (const f of found) this.addFinding(f);
      this.cache.set(key, {
        key,
        role: 'scout',
        model: this.models.scout.model,
        file,
        fileHash: fileHash(path.join(this.root, file)) ?? '',
        deps: this.relatedHashes(file, graph),
        findings: found,
        tokens: { input: 0, output: 0 },
        createdAt: Date.now(),
      });
      this.recordStage(file, 'scouted', found);
      this.logger.log('scout_done', { file, findings: found.length, parts: chunks.length });
    } catch (e) {
      if (this.cancelled) return;
      if (e instanceof BudgetExhaustedError) {
        this.addSkipped({ file, reason: 'budget', detail: 'scout' });
      } else {
        this.addSkipped({ file, reason: 'error', detail: `scout: ${(e as Error).message}` });
        this.logger.log('scout_error', { file, error: (e as Error).message });
      }
    }
  }

  private neighborCache = new Map<string, string>();

  /**
   * Prompt context for one file: the project context file plus a cross-file
   * summary derived from the import graph (exports, imports, call sites in
   * importers). Cached per file for the duration of the run.
   */
  private contextFor(file: string, content: string, graph: DepGraph): string {
    let neighbor = this.neighborCache.get(file);
    if (neighbor === undefined) {
      try {
        neighbor = buildNeighborContext(this.root, graph, file, content);
      } catch {
        neighbor = '';
      }
      this.neighborCache.set(file, neighbor);
    }
    return combineContext(this.repoContext, neighbor);
  }
  private replaceFindings(file: string, next: Finding[]): void {
    this.findings = this.findings.filter(
      (f) => f.file !== file || (f.role !== 'scout' && f.role !== 'reviewer'),
    );
    for (const f of next) this.findings.push(f);
  }

  private async reviewFile(file: string, scoutFindings: Finding[], graph: DepGraph): Promise<void> {
    if (this.cancelled) return;
    if (this.resumedReviewed.has(file)) return;
    const content = this.readFileForModel(file);
    if (content === null) return;

    // hash exactly what the reviewer is shown, not a summary of it
    const findingsHash = sha256(canonicalJson(scoutFindings));
    const key = this.cacheKeyFor('reviewer', file, graph, findingsHash);
    const cached = this.cache.get(key);
    if (cached) {
      const confirmed = this.normalizeFindings(
        cached.findings.map((f) => ({ ...f, status: 'open' as const })),
        file,
      );
      this.replaceFindings(file, confirmed);
      this.recordStage(file, 'reviewed', confirmed);
      this.addSkipped({ file, reason: 'cached', detail: 'reviewer' });
      this.logger.log('cache_hit', { role: 'reviewer', file, key });
      return;
    }

    if (!this.budget.canSpend(500)) {
      this.addSkipped({ file, reason: 'budget', detail: 'reviewer' });
      return;
    }

    const chunks = chunkFile(content);
    try {
      const collected: Finding[] = [];
      let budgetHit = false;
      for (const chunk of chunks) {
        if (this.cancelled) return;
        // Findings are reviewed against the chunk that contains their line;
        // findings without a line go with the first chunk.
        // Slices of one over-long line share the same lineOffset, so the end of
        // a chunk comes from its own line count, not from the next chunk.
        const chunkEnd = chunk.lineOffset + chunk.lines;
        const chunkFindings = chunks.length === 1
          ? scoutFindings
          : scoutFindings.filter((f) =>
              f.line === undefined ? chunk.index === 1 : f.line > chunk.lineOffset && f.line <= chunkEnd,
            );
        if (chunkFindings.length === 0) continue;
        if (!this.budget.canSpend(500)) {
          this.addSkipped({ file, reason: 'budget', detail: 'reviewer' });
          budgetHit = true;
          break;
        }
        this.budget.reserve(500);
        try {
          const raw = await runReviewer(
            this.runtime,
            `reviewer_${file}#${chunk.index}`,
            file,
            chunkFindings,
            chunk.text,
            chunk.label,
            this.contextFor(file, content, graph),
          );
          for (const f of raw) {
            if (f.line !== undefined) f.line += chunk.lineOffset;
            if (f.endLine !== undefined) f.endLine += chunk.lineOffset;
            collected.push(f);
          }
        } finally {
          this.budget.release(500);
        }
      }
      if (budgetHit) return;
      const confirmed = this.normalizeFindings(collected, file);
      this.replaceFindings(file, confirmed);
      this.cache.set(key, {
        key,
        role: 'reviewer',
        model: this.models.reviewer.model,
        file,
        fileHash: fileHash(path.join(this.root, file)) ?? '',
        deps: this.relatedHashes(file, graph),
        findings: confirmed,
        tokens: { input: 0, output: 0 },
        createdAt: Date.now(),
      });
      this.recordStage(file, 'reviewed', confirmed);
      this.logger.log('review_done', { file, confirmed: confirmed.length, parts: chunks.length });
    } catch (e) {
      if (this.cancelled) return;
      if (e instanceof BudgetExhaustedError) {
        this.addSkipped({ file, reason: 'budget', detail: 'reviewer' });
      } else {
        this.addSkipped({ file, reason: 'error', detail: `reviewer: ${(e as Error).message}` });
        this.logger.log('reviewer_error', { file, error: (e as Error).message });
      }
    }
  }

  private async fixFinding(finding: Finding): Promise<void> {
    if (this.cancelled) return;
    const red = this.readFileForModelRaw(finding.file);
    if (red === null) return;
    const content = red.text;
    // Files past the prompt window are fixed through a line window: the fixer
    // sees the lines around the finding and proposes a line-range patch, so the
    // whole file never has to fit in one prompt.
    const window = content.length > MAX_PROMPT_CHARS ? buildFixWindow(content, finding.line) : undefined;
    if (window) {
      this.logger.log('fixer_window', {
        finding: finding.id,
        file: finding.file,
        startLine: window.startLine,
        endLine: window.endLine,
        totalLines: window.totalLines,
      });
    }
    const baseHash = fileHash(path.join(this.root, finding.file)) ?? '';

    if (!this.budget.canSpend(500)) {
      this.addSkipped({ file: finding.file, reason: 'budget', detail: 'fixer' });
      return;
    }
    this.budget.reserve(500);

    try {
      await runFixer(this.runtime, `fixer_${finding.id}`, finding, content, {
        targetFile: finding.file,
        expectedFileHash: baseHash,
        proposalGate: (p) => this.routeProposal(finding, p),
        window,
        restore: red.restore,
      });
    } catch (e) {
      if (this.cancelled) return;
      if (e instanceof BudgetExhaustedError) {
        this.addSkipped({ file: finding.file, reason: 'budget', detail: 'fixer' });
      } else {
        this.logger.log('fixer_error', { finding: finding.id, error: (e as Error).message });
      }
    } finally {
      this.budget.release(500);
    }

    const reqs = this.queue.all().filter((r) => r.findingId === finding.id);
    const pendingDecision = this.decisions.some((d) => d.findingId === finding.id && d.status === 'pending');
    // only a write to this very file means the finding was fixed; a command or a
    // change to another file does not
    const fixedByWrite = reqs.some(
      (r) =>
        r.status === 'applied' &&
        r.kind === 'write_file' &&
        (r.payload as { path?: string }).path === finding.file,
    );
    const pendingApproval = reqs.some((r) => r.status === 'pending');
    if (fixedByWrite) finding.status = 'fix-applied';
    else if (pendingDecision) finding.status = 'needs-user';
    else if (pendingApproval) finding.status = 'fix-proposed';
    else if (reqs.length > 0) finding.status = 'fix-rejected';
    else if (finding.status !== 'needs-user') finding.status = 'open';
  }

  // ---------- public control surface ----------

  snapshot(): AuditStatus {
    const pending = this.queue.listPending(this.id);
    const skippedSummary = { budget: 0, cached: 0, ignored: 0, error: 0, binary: 0, tooLarge: 0 };
    for (const s of this.skipped) {
      if (s.reason === 'budget') skippedSummary.budget++;
      else if (s.reason === 'cached') skippedSummary.cached++;
      else if (s.reason === 'ignored') skippedSummary.ignored++;
      else if (s.reason === 'error') skippedSummary.error++;
      else if (s.reason === 'binary') skippedSummary.binary++;
      else if (s.reason === 'too-large') skippedSummary.tooLarge++;
    }
    const applied = this.queue.all().filter((r) => r.status === 'applied').length;
    return {
      auditId: this.id,
      state: this.currentState,
      progress: {
        filesTotal: this.filesTotal,
        filesScanned: this.covered.length,
        filesCached: skippedSummary.cached,
        filesSkipped: this.skipped.length,
        findings: this.findings.length,
        pendingApprovals: pending.length,
        pendingDecisions: this.decisions.filter((d) => d.status === 'pending').length,
        appliedChanges: applied,
      },
      tokens: { ...this.tokens },
      budget: this.budget.snapshot(),
      pendingApprovalIds: pending.map((p) => p.id),
      skippedSummary,
      verdicts: {
        confirmed: this.findings.filter((f) => f.verdict === 'confirmed').length,
        falsePositive: this.findings.filter((f) => f.verdict === 'false-positive').length,
        fixed: this.findings.filter((f) => f.verdict === 'fixed').length,
      },
      ...(this.error ? { error: this.error } : {}),
    };
  }

  listPending(): ApprovalRequest[] {
    return this.queue.listPending(this.id);
  }

  async approve(requestId: string, contentHash: string, by?: string, note?: string): Promise<ApproveResult> {
    const res = await this.queue.approve(requestId, contentHash, by, note);
    this.settleCancel();
    return res;
  }

  reject(requestId: string, reason?: string, by?: string): RejectResult {
    return this.queue.reject(requestId, reason, by);
  }

  revert(approvalId: string): { ok: boolean; error?: string } {
    const res = this.applier.revert(approvalId);
    if (res.ok) {
      this.queue.markReverted(approvalId);
      const req = this.queue.get(approvalId);
      // a decision that pointed at this approval is no longer applied
      for (const d of this.decisions) {
        if (d.approvalId === approvalId && (d.status === 'applied' || d.status === 'custom')) {
          d.status = 'reverted';
          d.result = 'reverted by the main agent';
        }
      }
      if (req?.findingId) {
        const f = this.findings.find((x) => x.id === req.findingId);
        if (f && f.status === 'fix-applied') f.status = 'open';
      }
    }
    return res;
  }

  // ---------- user decisions for large fixes ----------

  /**
   * Gate for write proposals. A change larger than `userDecisionLines` is not
   * queued for the main agent; it is recorded as a decision the main agent must
   * show to the project owner (problem, change size, change content, reason).
   */
  private routeProposal(finding: Finding, p: WriteProposal): ProposalGateResult {
    const size = diffSize(p.diff, p.newContent);
    if (this.userDecisionLines <= 0 || size.lines <= this.userDecisionLines) return { route: 'approval' };
    const existing = this.pendingDecisionFor(finding.id);
    if (existing) {
      return {
        route: 'handled',
        message: `DEFERRED TO USER: this change touches ${size.lines} lines (+${size.added}/-${size.removed}), above the ${this.userDecisionLines}-line gate. It is already recorded as decision ${existing.id} and still waiting for the project owner. Do not submit it again; finish with a short summary.`,
      };
    }
    const dec = this.recordDecision(finding, p, size);
    this.logger.log('user_decision_requested', {
      decisionId: dec.id,
      findingId: finding.id,
      file: p.path,
      changeSize: size,
      limit: this.userDecisionLines,
    });
    return {
      route: 'handled',
      message: `DEFERRED TO USER: this change touches ${size.lines} lines (+${size.added}/-${size.removed}), above the ${this.userDecisionLines}-line gate. It was recorded as decision ${dec.id} for the project owner to approve or reject. Do not submit it again; finish with a short summary.`,
    };
  }

  /** A decision for this finding that the project owner has not answered yet. */
  private pendingDecisionFor(findingId: string): DecisionRequest | undefined {
    return this.decisions.find((d) => d.findingId === findingId && d.status === 'pending');
  }

  private recordDecision(
    finding: Finding,
    p: WriteProposal,
    size: DecisionRequest['changeSize'],
    trigger: 'size' | 'revised' | 'escalated' = 'size',
  ): DecisionRequest {
    const already = this.pendingDecisionFor(finding.id);
    if (already) return already;
    const dec: DecisionRequest = {
      id: `dec_${crypto.randomBytes(6).toString('hex')}`,
      auditId: this.id,
      findingId: finding.id,
      file: p.path,
      problem: {
        title: finding.title,
        severity: finding.severity,
        category: finding.category,
        line: finding.line,
        evidence: finding.evidence,
        explanation: finding.explanation,
      },
      changeSize: size,
      changeContent: p.diff,
      reason: p.reason ?? finding.explanation,
      gate: { trigger, limitLines: this.userDecisionLines, lines: size.lines },
      options: ['apply', 'skip', 'custom'],
      status: 'pending',
      createdAt: Date.now(),
    };
    this.proposalPayloads.set(dec.id, p);
    this.decisions.push(dec);
    finding.status = 'needs-user';
    return dec;
  }

  /** Decisions recorded for this audit, newest last. */
  listDecisions(opts: { status?: DecisionRequest['status'] } = {}): DecisionRequest[] {
    return this.decisions.filter((d) => !opts.status || d.status === opts.status);
  }

  /**
   * Answer a decision: `apply` writes the proposal (with the same stale check
   * and logging as any approval), `skip` leaves the code untouched, `custom`
   * re-runs the fixer with the owner's instructions.
   */
  async decide(
    decisionId: string,
    choice: DecisionChoice,
    note?: string,
  ): Promise<{ ok: boolean; status?: DecisionRequest['status']; error?: string; approvalId?: string; decisionId?: string }> {
    if (this.cancelled) return { ok: false, error: 'cancelled' };
    const dec = this.decisions.find((d) => d.id === decisionId);
    if (!dec) return { ok: false, error: 'unknown_decision' };
    if (dec.status !== 'pending') return { ok: false, error: 'not_pending', status: dec.status };
    const finding = this.findings.find((f) => f.id === dec.findingId);

    if (choice === 'skip') {
      dec.status = 'skipped';
      dec.decidedAt = Date.now();
      dec.decidedBy = 'user';
      dec.userNote = note;
      if (finding) finding.status = 'fix-rejected';
      this.logger.log('user_decision', { decisionId, choice, findingId: dec.findingId });
      return { ok: true, status: 'skipped' };
    }

    if (choice === 'apply') {
      const payload = this.proposalPayloads.get(decisionId);
      if (!payload) return { ok: false, error: 'unknown_decision' };
      const { request } = await this.queue.submit({
        kind: 'write_file',
        agentId: 'user',
        role: 'fixer',
        findingId: dec.findingId,
        payload: {
          kind: 'write_file',
          path: payload.path,
          diff: payload.diff,
          oldContent: payload.oldContent,
          newContent: payload.newContent,
          baseFileHash: payload.baseFileHash,
        },
        reason: dec.reason,
      });
      const res = await this.queue.approve(request.id, request.contentHash, 'user', note);
      if (!res.ok) {
        dec.status = 'skipped';
        dec.decidedAt = Date.now();
        dec.decidedBy = 'user';
        dec.userNote = note;
        dec.result = `not applied: ${res.error}`;
        if (finding) finding.status = 'open';
        this.logger.log('user_decision', { decisionId, choice, findingId: dec.findingId, error: res.error });
        return { ok: false, error: res.error, decisionId };
      }
      dec.status = 'applied';
      dec.decidedAt = Date.now();
      dec.decidedBy = 'user';
      dec.userNote = note;
      dec.approvalId = request.id;
      dec.result = 'applied';
      if (finding) finding.status = 'fix-applied';
      this.logger.log('user_decision', { decisionId, choice, findingId: dec.findingId, approvalId: request.id });
      return { ok: true, status: 'applied', approvalId: request.id, decisionId };
    }

    if (choice !== 'custom') return { ok: false, error: 'invalid_choice' };
    if (!note || !note.trim()) return { ok: false, error: 'note_required' };
    if (!finding) return { ok: false, error: 'unknown_finding' };
    const red = this.readFileForModelRaw(finding.file);
    if (red === null) return { ok: false, error: 'file_unreadable' };
    const content = red.text;
    if (!this.budget.canSpend(500)) {
      this.addSkipped({ file: finding.file, reason: 'budget', detail: 'fixer (user note)' });
      return { ok: false, error: 'budget_exhausted' };
    }

    dec.status = 'custom';
    dec.decidedAt = Date.now();
    dec.decidedBy = 'user';
    dec.userNote = note;
    dec.result = 're-running the fixer with the user instructions';
    this.logger.log('user_decision', { decisionId, choice, findingId: dec.findingId, note });

    const baseHash = fileHash(path.join(this.root, finding.file)) ?? '';
    this.budget.reserve(500);
    try {
      await runFixer(this.runtime, `fixer_${finding.id}_user`, finding, content, {
        targetFile: finding.file,
        expectedFileHash: baseHash,
        note,
        proposalGate: (p) => this.routeUserNoteProposal(finding, p, note),
        window: content.length > MAX_PROMPT_CHARS ? buildFixWindow(content, finding.line) : undefined,
        restore: red.restore,
      });
    } catch (e) {
      if (e instanceof BudgetExhaustedError) {
        this.addSkipped({ file: finding.file, reason: 'budget', detail: 'fixer (user note)' });
      } else {
        this.logger.log('fixer_error', { finding: finding.id, error: (e as Error).message });
      }
    } finally {
      this.budget.release(500);
    }

    const applied = this.queue
      .all()
      .some(
        (r) =>
          r.findingId === finding.id &&
          r.status === 'applied' &&
          r.kind === 'write_file' &&
          (r.payload as { path?: string }).path === finding.file,
      );
    const pending = this.decisions.some((d) => d.findingId === finding.id && d.status === 'pending');
    if (applied) finding.status = 'fix-applied';
    else if (pending) finding.status = 'needs-user';
    else if (finding.status === 'needs-user') finding.status = 'open';
    return { ok: true, status: 'custom', decisionId };
  }

  /**
   * Gate for proposals produced after the owner's instructions: a change that
   * still exceeds the gate becomes a new decision, otherwise the owner's
   * instruction already covers it and it is applied directly.
   */
  private async routeUserNoteProposal(finding: Finding, p: WriteProposal, note: string): Promise<ProposalGateResult> {
    const size = diffSize(p.diff, p.newContent);
    if (this.userDecisionLines > 0 && size.lines > this.userDecisionLines) {
      const existing = this.pendingDecisionFor(finding.id);
      if (existing) {
        return {
          route: 'handled',
          message: `DEFERRED TO USER AGAIN: the revised change still touches ${size.lines} lines (+${size.added}/-${size.removed}); decision ${existing.id} is still pending. Do not submit it again; finish with a short summary.`,
        };
      }
      const dec = this.recordDecision(finding, p, size, 'revised');
      this.logger.log('user_decision_requested', {
        decisionId: dec.id,
        findingId: finding.id,
        file: p.path,
        changeSize: size,
        limit: this.userDecisionLines,
        afterUserNote: true,
      });
      return {
        route: 'handled',
        message: `DEFERRED TO USER AGAIN: the revised change still touches ${size.lines} lines (+${size.added}/-${size.removed}); recorded as decision ${dec.id}. Do not submit it again; finish with a short summary.`,
      };
    }
    const { request } = await this.queue.submit({
      kind: 'write_file',
      agentId: 'user-note',
      role: 'fixer',
      findingId: finding.id,
      payload: {
        kind: 'write_file',
        path: p.path,
        diff: p.diff,
        oldContent: p.oldContent,
        newContent: p.newContent,
        baseFileHash: p.baseFileHash,
      },
      reason: p.reason ?? note,
    });
    const res = await this.queue.approve(request.id, request.contentHash, 'user', note);
    if (!res.ok) {
      return { route: 'handled', message: `ERROR: the change was not applied (${res.error}).` };
    }
    return { route: 'handled', message: `APPROVED and applied: ${request.id}` };
  }

  /**
   * Hand a pending approval to the project owner instead of deciding it. The
   * fixer is unblocked with a rejection; the proposal becomes a decision.
   */
  async escalateApproval(
    requestId: string,
    note?: string,
  ): Promise<{ ok: boolean; error?: string; decisionId?: string }> {
    const req = this.queue.get(requestId);
    if (!req) return { ok: false, error: 'unknown_request' };
    if (req.status !== 'pending') return { ok: false, error: 'not_pending' };
    if (req.payload.kind !== 'write_file') return { ok: false, error: 'not_a_write' };
    const finding = this.findings.find((f) => f.id === req.findingId);
    if (!finding) return { ok: false, error: 'unknown_finding' };
    const p: WriteProposal = {
      path: req.payload.path,
      diff: req.payload.diff,
      oldContent: req.payload.oldContent,
      newContent: req.payload.newContent,
      baseFileHash: req.payload.baseFileHash,
      reason: req.reason,
    };
    const dec = this.recordDecision(finding, p, diffSize(p.diff, p.newContent), 'escalated');
    this.queue.reject(requestId, note ?? 'escalated to the project owner for a decision', 'main-agent');
    this.logger.log('user_decision_requested', {
      decisionId: dec.id,
      findingId: finding.id,
      approvalId: requestId,
      escalated: true,
      changeSize: dec.changeSize,
    });
    return { ok: true, decisionId: dec.id };
  }

  /**
   * Re-check existing findings with the reviewer role. Every finding gets a
   * verdict: `confirmed` (the reviewer still reports it), `fixed` (the file
   * changed since the finding was recorded and it is no longer reported) or
   * `false-positive`.
   *
   * Matching is by finding id: the reviewer is asked to echo the id it was
   * given, and a finding whose title is unchanged re-derives the same id. A
   * pass whose inputs (file content, finding set, model, prompt version) are
   * unchanged is answered from the revalidation cache without a model call.
   */
  async revalidate(opts: { file?: string } = {}): Promise<RevalidateResult> {
    if (this.state === 'queued' || this.state === 'running') {
      throw new Error('audit is still running');
    }
    const targets = this.findings.filter((f) => !opts.file || f.file === opts.file);
    const byFile = new Map<string, Finding[]>();
    for (const f of targets) {
      const arr = byFile.get(f.file) ?? [];
      arr.push(f);
      byFile.set(f.file, arr);
    }

    let confirmed = 0;
    let falsePositive = 0;
    let fixed = 0;
    let cached = 0;
    let errors = 0;

    // one task per file; the model semaphore caps how many run at once
    await Promise.all(
      [...byFile.entries()].map(async ([file, list]) => {
      if (this.cancelled) return;
      const content = this.readFileForModel(file);
      if (content === null) {
        errors++;
        return;
      }
      const currentHash = this.hashOfFile(file);
      const key = this.revalidateKey(file, list, currentHash);
      let results: RevalidateCacheEntry['results'] | null = null;
      const hit = this.stateStore.readRevalidate(key);
      if (hit) {
        results = hit.results;
        cached += list.length;
        this.logger.log('revalidate_cached', { file, findings: list.length });
      } else {
        if (!this.budget.canSpend(500)) {
          this.addSkipped({ file, reason: 'budget', detail: 'revalidate' });
          errors++;
          return;
        }
        this.budget.reserve(500);
        try {
          const recheck = await this.recheckFile(file, list, content, this.lastGraph);
          results = this.buildRevalidateResults(list, recheck, currentHash);
          this.stateStore.writeRevalidate({
            key,
            file,
            fileHash: currentHash,
            model: this.models.reviewer.model,
            at: Date.now(),
            results,
          });
        } catch (e) {
          if (this.cancelled) return;
          errors++;
          if (e instanceof BudgetExhaustedError) {
            this.addSkipped({ file, reason: 'budget', detail: 'revalidate' });
          } else {
            this.logger.log('revalidate_error', { file, error: (e as Error).message });
          }
          return;
        } finally {
          this.budget.release(500);
        }
      }

      if (!results) {
        errors++;
        return;
      }
      const byId = new Map(results.map((r) => [r.id, r]));
      for (const f of list) {
        const r = byId.get(f.id);
        if (!r) {
          errors++;
          continue;
        }
        if (r.verdict === 'confirmed') {
          if (r.severity) f.severity = r.severity;
          if (r.line) f.line = r.line;
          if (r.evidence) f.evidence = r.evidence;
          if (r.explanation) f.explanation = r.explanation;
          if (r.confidence !== undefined) f.confidence = r.confidence;
          confirmed++;
        } else if (r.verdict === 'fixed') {
          fixed++;
        } else {
          falsePositive++;
        }
        f.verdict = r.verdict;
        f.revalidatedAt = Date.now();
      }
      this.recordStage(file, 'reviewed', list);
      this.logger.log('revalidate_done', { file, findings: list.length, cached: Boolean(hit) });
      }),
    );

    this.logger.log('revalidate_finished', {
      checked: targets.length,
      confirmed,
      falsePositive,
      fixed,
      cached,
      errors,
    });
    return { checked: targets.length, confirmed, falsePositive, fixed, cached, errors };
  }

  /**
   * Reviewer pass for revalidation. Big files go through the same line chunks
   * as the normal review, so a finding past the prompt window is judged on the
   * text it actually lives in instead of being cut off.
   */
  private async recheckFile(file: string, list: Finding[], content: string, graph?: DepGraph): Promise<Finding[]> {
    const chunks = chunkFile(content);
    if (chunks.length === 1) {
      return this.normalizeFindings(await runReviewer(this.runtime, `revalidate_${file}`, file, list, content), file);
    }
    const collected: Finding[] = [];
    for (const chunk of chunks) {
      if (this.cancelled) break;
      const chunkEnd = chunk.lineOffset + chunk.lines;
      const subset = list.filter((f) =>
        f.line === undefined ? chunk.index === 1 : f.line > chunk.lineOffset && f.line <= chunkEnd,
      );
      if (subset.length === 0) continue;
      if (!this.budget.canSpend(500)) throw new BudgetExhaustedError();
      this.budget.reserve(500);
      try {
        const raw = await runReviewer(
          this.runtime,
          `revalidate_${file}#${chunk.index}`,
          file,
          subset,
          chunk.text,
          chunk.label,
          graph ? this.contextFor(file, content, graph) : undefined,
        );
        for (const f of raw) {
          if (f.line !== undefined) f.line += chunk.lineOffset;
          if (f.endLine !== undefined) f.endLine += chunk.lineOffset;
          collected.push(f);
        }
      } finally {
        this.budget.release(500);
      }
    }
    return this.normalizeFindings(collected, file);
  }
  /** Cache key for one revalidation pass: everything the reviewer sees. */
  private revalidateKey(file: string, list: Finding[], currentHash: string): string {
    return sha256(
      canonicalJson({
        promptVersion: PROMPT_VERSION,
        projectId: this.projectId,
        provider: this.models.reviewer.provider,
        model: this.models.reviewer.model,
        contextHash: this.contextHash(),
        file,
        fileHash: currentHash,
        findings: list.map((f) => ({
          id: f.id,
          title: f.title,
          category: f.category,
          line: f.line ?? null,
          severity: f.severity,
          evidence: f.evidence,
          explanation: f.explanation,
          fileHash: f.fileHash ?? null,
        })),
      }),
    );
  }

  /** Turn one reviewer answer into per-finding verdicts, matched by id. */
  private buildRevalidateResults(
    list: Finding[],
    recheck: Finding[],
    currentHash: string,
  ): RevalidateCacheEntry['results'] {
    const used = new Set<string>();
    const out: RevalidateCacheEntry['results'] = [];
    for (const f of list) {
      let match = recheck.find((c) => c.id === f.id && !used.has(c.id));
      if (!match) match = this.matchRecheck(f, recheck, used);
      if (match) {
        used.add(match.id);
        out.push({
          id: f.id,
          verdict: 'confirmed',
          severity: match.severity,
          line: match.line,
          evidence: match.evidence,
          explanation: match.explanation,
          confidence: match.confidence,
        });
      } else if (f.fileHash && currentHash && f.fileHash !== currentHash) {
        out.push({ id: f.id, verdict: 'fixed' });
      } else {
        out.push({ id: f.id, verdict: 'false-positive' });
      }
    }
    return out;
  }

  /**
   * Fallback match for a reviewer answer that dropped the id: the finding must
   * be identical in category, line and title — no fuzzy line window.
   */
  private matchRecheck(f: Finding, recheck: Finding[], used: Set<string>): Finding | undefined {
    const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff]+/g, ' ').trim();
    if (f.line === undefined) return undefined;
    return recheck.find(
      (c) =>
        !used.has(c.id) &&
        c.file === f.file &&
        c.category === f.category &&
        c.line === f.line &&
        norm(c.title) === norm(f.title),
    );
  }

  /** Render the current report as markdown and write it into the reports dir. */
  exportMarkdown(): { path: string; markdown: string } {
    const markdown = renderMarkdownReport(this.buildReport());
    const file = this.stateStore.writeReport(this.id, markdown);
    this.logger.log('report_exported', { auditId: this.id, path: file, format: 'markdown' });
    return { path: file, markdown };
  }

  /** Write the JSON report into the reports dir. */
  exportJson(): { path: string; report: AuditReport } {
    const report = this.buildReport();
    const file = this.stateStore.writeReportFile(this.id, 'json', JSON.stringify(report, null, 2));
    this.logger.log('report_exported', { auditId: this.id, path: file, format: 'json' });
    return { path: file, report };
  }

  /** Stop the audit: abort in-flight model calls, reject pending approvals, mark cancelled. */
  cancel(): void {
    if (this.cancelled) return;
    if (this.state === 'completed' || this.state === 'failed' || this.state === 'cancelled') return;
    this.cancelled = true;
    this.abort.abort();
    for (const req of this.queue.listPending(this.id)) {
      this.queue.reject(req.id, 'audit cancelled', 'system');
    }
    const applying = this.queue.applying();
    if (applying.length > 0) {
      // an approved write or command is already being carried out: the run
      // turns cancelled once it lands, so the state never claims a stop that
      // has not happened yet and nothing new can start in the meantime
      this.cancelDeferred = true;
      this.logger.log('audit_cancel_deferred', { auditId: this.id, applying });
      return;
    }
    this.finishCancel();
  }

  private finishCancel(): void {
    if (this.state === 'cancelled') return;
    this.state = 'cancelled';
    this.finishedAt = Date.now();
    this.logger.log('audit_cancelled', { auditId: this.id });
    this.persistRun();
    this.emitState();
  }

  /** Complete a deferred cancel once the in-flight apply has settled. */
  private settleCancel(): void {
    if (!this.cancelDeferred) return;
    if (this.queue.applying().length > 0) return;
    this.cancelDeferred = false;
    this.finishCancel();
  }

  getFindings(filter?: {
    severity?: Severity[];
    file?: string;
    status?: Finding['status'];
    limit?: number;
    offset?: number;
  }): {
    findings: Finding[];
    skipped: SkipEntry[];
    covered: string[];
    skippedTotal: number;
    coveredTotal: number;
    total: number;
    offset: number;
    limit: number;
  } {
    let out = this.findings;
    if (filter?.severity && filter.severity.length > 0) {
      out = out.filter((f) => filter.severity!.includes(f.severity));
    }
    if (filter?.file) {
      out = out.filter((f) => f.file === filter.file || f.file.endsWith(filter.file as string));
    }
    if (filter?.status) {
      out = out.filter((f) => f.status === filter.status);
    }
    const total = out.length;
    const offset = Math.max(0, Math.floor(Number(filter?.offset ?? 0)) || 0);
    const limit = Math.max(1, Math.floor(Number(filter?.limit ?? 200)) || 200);
    const page = out.slice(offset, offset + limit);
    // skipped/covered ride on the first page only and stay bounded, so a page
    // of one finding cannot grow into a multi-megabyte answer
    const withLists = offset === 0;
    return {
      findings: page,
      skipped: withLists ? this.skipped.slice(0, SKIPPED_PAGE) : [],
      covered: withLists ? this.covered.slice(0, COVERED_PAGE) : [],
      skippedTotal: this.skipped.length,
      coveredTotal: this.covered.length,
      total,
      offset,
      limit,
    };
  }

  buildReport(): AuditReport {
    return {
      auditId: this.id,
      projectId: this.projectId,
      root: this.root,
      scope: this.scope,
      startedAt: this.startedAt,
      finishedAt: this.finishedAt,
      state: this.currentState,
      findings: this.findings,
      covered: this.covered,
      skipped: this.skipped,
      approvals: this.queue.all().map((r) => ({
        id: r.id,
        status: r.status,
        kind: r.kind,
        path: r.payload.kind === 'write_file' ? r.payload.path : undefined,
        command: r.payload.kind === 'run_command' ? r.payload.command : undefined,
      })),
      tokens: { ...this.tokens },
      budget: this.budget.snapshot(),
      resumed: this.resumed,
      scopeSource: this.scopeSource,
      decisions: this.decisions.map((d) => ({ ...d })),
      mode: this.auditMode,
      error: this.error,
    };
  }
}

export interface RevalidateResult {
  checked: number;
  confirmed: number;
  falsePositive: number;
  fixed: number;
  /** Findings answered from the revalidation cache (no model call). */
  cached: number;
  errors: number;
}

export function startAudit(config: AuditConfig, hooks: AuditHooks = {}): AuditRun {
  return new AuditRun(config, hooks);
}

export type { ApprovalDecision, ApproveResult, RejectResult };
