import fs from 'node:fs';
import path from 'node:path';
import type {
  ApprovalDecision,
  ApprovalRequest,
  AuditConfig,
  AuditReport,
  AuditScope,
  AuditState,
  AuditStatus,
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
import { CacheStore } from './cache/cache.ts';
import { TOOL_SCHEMAS } from './tools/registry.ts';
import { runScout, runReviewer, runFixer, type AgentRuntime } from './agents/roles.ts';
import { PROMPT_VERSION } from './agents/prompts.ts';
import { canonicalJson, fileHash, sha256 } from './approval/hash.ts';
import { globMatch, isDenied, redact } from './sandbox/redact.ts';
import { toPosix } from './sandbox/path.ts';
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
  private maxFixFindings: number;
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
    this.budget = new Budget(config.tokenBudget ?? 200_000);
    this.cache = new CacheStore(cacheDir);
    this.applier = new Applier({
      root: this.root,
      logger: this.logger,
      scrubEnv: config.scrubEnv ?? true,
      commandTimeoutMs: config.commandTimeoutMs ?? 120_000,
    });
    this.queue = new ApprovalQueue({
      auditId: this.id,
      logger: this.logger,
      timeoutMs: config.approvalTimeoutMs ?? 300_000,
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
    this.maxFileBytes = config.maxFileBytes ?? 512 * 1024;
    this.maxFixFindings = config.maxFixFindings ?? 10;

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
      maxSteps: config.maxStepsPerAgent ?? 12,
      commandTimeoutMs: config.commandTimeoutMs ?? 120_000,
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
    const scored = scoreFiles(this.root, files, graph);

    // Phase 1: scout every candidate file concurrently.
    await Promise.all(scored.map((s) => this.scoutFile(s.file, graph)));
    if (this.cancelled) return this.buildReport();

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
          f.status === 'open' &&
          (f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium'),
      )
      .slice(0, this.maxFixFindings);
    await Promise.all(fixTargets.map((f) => this.withFileLock(f.file, () => this.fixFinding(f))));
    if (this.cancelled) return this.buildReport();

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
      f.file = escapes ? fallbackFile : rel;
      if (f.fileHash === undefined) f.fileHash = this.hashOfFile(f.file);
      out.push(f);
    }
    return assignFindingIds(out, this.projectId);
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

      const modelsChanged =
        rec.scoutModel !== scoutModel || (rec.stage === 'reviewed' && rec.reviewerModel !== reviewerModel);
      const findings = (rec.findings ?? []).map((f) => ({ ...f }));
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

  private readFileForModel(file: string): string | null {
    if (isDenied(file)) {
      this.addSkipped({ file, reason: 'ignored', detail: 'protected' });
      return null;
    }
    const abs = path.join(this.root, file);
    let stat: fs.Stats;
    try {
      stat = fs.statSync(abs);
    } catch {
      return null;
    }
    if (stat.size > this.maxFileBytes) {
      this.addSkipped({ file, reason: 'too-large' });
      return null;
    }
    let buf: Buffer;
    try {
      buf = fs.readFileSync(abs);
    } catch {
      return null;
    }
    if (buf.subarray(0, 4096).includes(0)) {
      this.addSkipped({ file, reason: 'binary' });
      return null;
    }
    const red = redact(buf.toString('utf8'));
    if (red.hits.length > 0) this.logger.log('redaction', { file, hits: red.hits });
    return red.text;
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
    this.budget.reserve(500);

    try {
      const found = this.normalizeFindings(
        await runScout(this.runtime, `scout_${file}`, file, content),
        file,
      );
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
      this.logger.log('scout_done', { file, findings: found.length });
    } catch (e) {
      if (this.cancelled) return;
      if (e instanceof BudgetExhaustedError) {
        this.addSkipped({ file, reason: 'budget', detail: 'scout' });
      } else {
        this.addSkipped({ file, reason: 'error', detail: `scout: ${(e as Error).message}` });
        this.logger.log('scout_error', { file, error: (e as Error).message });
      }
    } finally {
      this.budget.release(500);
    }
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

    const findingsHash = sha256(
      JSON.stringify(scoutFindings.map((f) => [f.line ?? 0, f.category, f.title, f.severity])),
    );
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
    this.budget.reserve(500);

    try {
      const confirmed = this.normalizeFindings(
        await runReviewer(this.runtime, `reviewer_${file}`, file, scoutFindings, content),
        file,
      );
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
      this.logger.log('review_done', { file, confirmed: confirmed.length });
    } catch (e) {
      if (this.cancelled) return;
      if (e instanceof BudgetExhaustedError) {
        this.addSkipped({ file, reason: 'budget', detail: 'reviewer' });
      } else {
        this.addSkipped({ file, reason: 'error', detail: `reviewer: ${(e as Error).message}` });
        this.logger.log('reviewer_error', { file, error: (e as Error).message });
      }
    } finally {
      this.budget.release(500);
    }
  }

  private async fixFinding(finding: Finding): Promise<void> {
    if (this.cancelled) return;
    const content = this.readFileForModel(finding.file);
    if (content === null) return;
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
    if (reqs.some((r) => r.status === 'applied')) finding.status = 'fix-applied';
    else if (reqs.length > 0) finding.status = 'fix-rejected';
    else finding.status = 'open';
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
    };
  }

  listPending(): ApprovalRequest[] {
    return this.queue.listPending(this.id);
  }

  async approve(requestId: string, contentHash: string, by?: string, note?: string): Promise<ApproveResult> {
    return this.queue.approve(requestId, contentHash, by, note);
  }

  reject(requestId: string, reason?: string, by?: string): RejectResult {
    return this.queue.reject(requestId, reason, by);
  }

  revert(approvalId: string): { ok: boolean; error?: string } {
    const res = this.applier.revert(approvalId);
    if (res.ok) {
      this.queue.markReverted(approvalId);
      const req = this.queue.get(approvalId);
      if (req?.findingId) {
        const f = this.findings.find((x) => x.id === req.findingId);
        if (f && f.status === 'fix-applied') f.status = 'open';
      }
    }
    return res;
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

    for (const [file, list] of byFile) {
      if (this.cancelled) break;
      const content = this.readFileForModel(file);
      if (content === null) {
        errors++;
        continue;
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
          continue;
        }
        this.budget.reserve(500);
        try {
          const recheck = this.normalizeFindings(
            await runReviewer(this.runtime, `revalidate_${file}`, file, list, content),
            file,
          );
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
          if (this.cancelled) break;
          errors++;
          if (e instanceof BudgetExhaustedError) {
            this.addSkipped({ file, reason: 'budget', detail: 'revalidate' });
          } else {
            this.logger.log('revalidate_error', { file, error: (e as Error).message });
          }
          continue;
        } finally {
          this.budget.release(500);
        }
      }

      if (!results) {
        errors++;
        continue;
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
    }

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

  /** Cache key for one revalidation pass: everything the reviewer sees. */
  private revalidateKey(file: string, list: Finding[], currentHash: string): string {
    return sha256(
      canonicalJson({
        promptVersion: PROMPT_VERSION,
        projectId: this.projectId,
        model: this.models.reviewer.model,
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
    this.state = 'cancelled';
    this.finishedAt = Date.now();
    this.logger.log('audit_cancelled', { auditId: this.id });
    this.persistRun();
    this.emitState();
  }

  getFindings(filter?: {
    severity?: Severity[];
    file?: string;
    status?: Finding['status'];
  }): { findings: Finding[]; skipped: SkipEntry[]; covered: string[] } {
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
    return { findings: out, skipped: this.skipped, covered: this.covered };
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
