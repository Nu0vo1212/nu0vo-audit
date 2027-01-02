import path from 'node:path';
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
import { buildDeps, type DepGraph } from './risk/deps.ts';
import { scoreFiles } from './risk/priority.ts';
import { buildNeighborContext, combineContext } from './risk/context.ts';
import { CacheStore } from './cache/cache.ts';
import { TOOL_SCHEMAS } from './tools/registry.ts';
import { runScout, runReviewer, runFixer, type AgentRuntime } from './agents/roles.ts';
import { buildFixWindow, MAX_PROMPT_CHARS } from './agents/prompts.ts';
import { canonicalJson, fileHash, sha256 } from './approval/hash.ts';
import type { RedactedText } from './sandbox/redact.ts';
import { assignFindingIds } from './findings/id.ts';
import { loadProjectId, StateStore, type RecordStage } from './state/records.ts';
import { renderMarkdownReport } from './report/markdown.ts';
import { chunkFile } from './audit/chunk.ts';
import { DEFAULT_EXCLUDE, SKIP_DIRS, intAtLeast } from './audit/constants.ts';
import { readRedactedFile } from './audit/input.ts';
import { normalizeFindings as normalizeFindingList, pageFindings, type FindingsPage } from './audit/findings.ts';
import { buildStatus } from './audit/status.ts';
import { revalidateRun, type RevalidateResult } from './audit/revalidate.ts';
import { DecisionDesk, type DecideResult } from './audit/decisions.ts';
import { enumerateFiles, writeSnapshot, loadContextFile } from './audit/discover.ts';
import { recordStage, persistRun } from './audit/stage.ts';
import { loadResume } from './audit/resume.ts';
import { relatedHashes, cacheKeyFor } from './audit/cache-key.ts';

export { chunkFile, diffSize } from './audit/chunk.ts';
export type { FileChunk } from './audit/chunk.ts';
export type { RevalidateResult } from './audit/revalidate.ts';
export type { DecideResult } from './audit/decisions.ts';

export interface AuditHooks {
  onState?: (state: AuditState) => void;
  onFinding?: (f: Finding) => void;
  onApprovalRequest?: (r: ApprovalRequest) => void;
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
  /** Owner-decision flow (large fixes). */
  private desk: DecisionDesk;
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

    this.desk = new DecisionDesk({
      auditId: this.id,
      root: this.root,
      limitLines: this.userDecisionLines,
      logger: this.logger,
      queue: this.queue,
      budget: this.budget,
      runtime: this.runtime,
      decisions: this.decisions,
      findFinding: (id) => this.findings.find((f) => f.id === id),
      isCancelled: () => this.cancelled,
      readFileForModelRaw: (file) => this.readFileForModelRaw(file),
      addSkipped: (entry) => this.addSkipped(entry),
    });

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
    const res = enumerateFiles({
      root: this.root,
      include: this.include,
      exclude: this.exclude,
      scope: this.scope,
      stateStore: this.stateStore,
      logger: this.logger,
    });
    this.candidateFiles = res.candidates;
    this.scopeSource = res.scopeSource;
    return res.files;
  }

  private writeSnapshot(): void {
    writeSnapshot({
      auditId: this.id,
      projectId: this.projectId,
      candidateFiles: this.candidateFiles,
      hashOfFile: (f) => this.hashOfFile(f),
      stateStore: this.stateStore,
      logger: this.logger,
    });
  }

  /** Load the project context file (see audit/discover.ts). */
  private loadContextFile(file?: string): string | undefined {
    return loadContextFile({
      root: this.root,
      file,
      maxBytes: this.config.maxContextBytes ?? 1024 * 1024,
      logger: this.logger,
    });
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

  /** Model output is data: a finding may claim any `file`; keep it inside the project. */
  private normalizeFindings(found: Finding[], fallbackFile: string): Finding[] {
    return normalizeFindingList(found, fallbackFile, this.projectId, (f) => this.hashOfFile(f));
  }

  /** Hash of the context file (empty when none) — part of every resume/cache decision. */
  private contextHash(): string {
    return sha256(this.repoContext ?? '');
  }

  /** Persist what we know about one file (findings + append-only history). */
  private recordStage(file: string, stage: RecordStage, findings: Finding[]): void {
    recordStage(
      {
        projectId: this.projectId,
        stateStore: this.stateStore,
        models: this.models,
        logger: this.logger,
        hashOfFile: (f) => this.hashOfFile(f),
        contextHash: () => this.contextHash(),
      },
      file,
      stage,
      findings,
    );
  }

  /**
   * Resume: reuse a per-file record whenever the file content is unchanged.
   * The models that produced the record are kept for provenance, but a model
   * change does not throw the record away. Reviewed records skip the whole
   * pipeline for that file; scouted records only skip the scout step.
   */
  private loadResume(files: string[]): void {
    loadResume(
      {
        stateStore: this.stateStore,
        models: this.models,
        logger: this.logger,
        hashOfFile: (f) => this.hashOfFile(f),
        contextHash: () => this.contextHash(),
        addFinding: (f) => this.addFinding(f),
        markResumed: (file, stage) => {
          if (stage === 'reviewed') this.resumedReviewed.add(file);
          else this.resumedScouted.add(file);
          this.covered.push(file);
          this.resumed++;
        },
      },
      files,
    );
  }

  /** Snapshot of the run for the on-disk run history. */
  private persistRun(): void {
    persistRun(this.stateStore, this.logger, {
      auditId: this.id,
      projectId: this.projectId,
      root: this.root,
      scope: this.scope,
      state: this.currentState,
      startedAt: this.startedAt,
      finishedAt: this.finishedAt,
      filesTotal: this.filesTotal,
      covered: this.covered,
      skipped: this.skipped,
      findings: this.findings,
      tokens: this.tokens,
      error: this.error,
    });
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
    return readRedactedFile({
      root: this.root,
      file,
      maxFileBytes: this.maxFileBytes,
      logger: this.logger,
      onSkip: (entry) => this.addSkipped(entry),
    });
  }

  private readFileForModel(file: string): string | null {
    return this.readFileForModelRaw(file)?.text ?? null;
  }

  private relatedHashes(file: string, graph: DepGraph): Record<string, string> {
    return relatedHashes(this.root, graph, file);
  }

  private cacheKeyFor(role: Role, file: string, graph: DepGraph, findingsHash: string | null): string {
    return cacheKeyFor({
      role,
      ref: this.models[role],
      repoContext: this.repoContext,
      root: this.root,
      file,
      graph,
      findingsHash,
    });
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
        proposalGate: (p) => this.desk.routeProposal(finding, p),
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
    return buildStatus({
      auditId: this.id,
      state: this.currentState,
      filesTotal: this.filesTotal,
      covered: this.covered.length,
      skipped: this.skipped,
      findings: this.findings,
      decisions: this.decisions,
      tokens: this.tokens,
      budget: this.budget.snapshot(),
      pendingApprovalIds: pending.map((p) => p.id),
      appliedChanges: this.queue.all().filter((r) => r.status === 'applied').length,
      error: this.error,
    });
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

  /** Decisions recorded for this audit, newest last. */
  listDecisions(opts: { status?: DecisionRequest['status'] } = {}): DecisionRequest[] {
    return this.decisions.filter((d) => !opts.status || d.status === opts.status);
  }

  /**
   * Answer a decision: `apply` writes the proposal (with the same stale check
   * and logging as any approval), `skip` leaves the code untouched, `custom`
   * re-runs the fixer with the owner's instructions.
   */
  async decide(decisionId: string, choice: DecisionChoice, note?: string): Promise<DecideResult> {
    return this.desk.decide(decisionId, choice, note);
  }

  /**
   * Hand a pending approval to the project owner instead of deciding it. The
   * fixer is unblocked with a rejection; the proposal becomes a decision.
   */
  async escalateApproval(
    requestId: string,
    note?: string,
  ): Promise<{ ok: boolean; error?: string; decisionId?: string }> {
    return this.desk.escalateApproval(requestId, note);
  }

  /**
   * Re-check existing findings with the reviewer role (see audit/revalidate.ts).
   * Every finding gets a verdict: `confirmed`, `fixed` or `false-positive`.
   */
  async revalidate(opts: { file?: string } = {}): Promise<RevalidateResult> {
    return revalidateRun(
      {
        state: this.state,
        findings: this.findings,
        isCancelled: () => this.cancelled,
        lastGraph: this.lastGraph,
        logger: this.logger,
        budget: this.budget,
        stateStore: this.stateStore,
        models: this.models,
        runtime: this.runtime,
        projectId: this.projectId,
        addSkipped: (entry) => this.addSkipped(entry),
        readFileForModel: (file) => this.readFileForModel(file),
        hashOfFile: (file) => this.hashOfFile(file),
        contextHash: () => this.contextHash(),
        contextFor: (file, content, graph) => this.contextFor(file, content, graph),
        normalizeFindings: (found, fallbackFile) => this.normalizeFindings(found, fallbackFile),
        recordStage: (file, stage, findings) => this.recordStage(file, stage, findings),
      },
      opts,
    );
  }

  /** Render the current report as markdown and write it into the reports dir. */  /** Render the current report as markdown and write it into the reports dir. */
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
  }): FindingsPage {
    return pageFindings(this.findings, this.skipped, this.covered, filter);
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

export function startAudit(config: AuditConfig, hooks: AuditHooks = {}): AuditRun {
  return new AuditRun(config, hooks);
}

export type { ApprovalDecision, ApproveResult, RejectResult };
