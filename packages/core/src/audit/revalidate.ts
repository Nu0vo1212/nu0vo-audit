import type {
  AuditState,
  Finding,
  ModelRef,
  Role,
  SkipEntry,
} from '../types.ts';
import type { AuditLogger } from '../logger.ts';
import type { Budget } from '../scheduler/budget.ts';
import type { DepGraph } from '../risk/deps.ts';
import type { StateStore, RecordStage, RevalidateCacheEntry } from '../state/records.ts';
import { runReviewer, type AgentRuntime } from '../agents/roles.ts';
import { PROMPT_VERSION } from '../agents/prompts.ts';
import { canonicalJson, sha256 } from '../approval/hash.ts';
import { BudgetExhaustedError } from '../provider/provider.ts';
import { chunkFile } from './chunk.ts';

export interface RevalidateResult {
  checked: number;
  confirmed: number;
  falsePositive: number;
  fixed: number;
  /** Findings answered from the revalidation cache (no model call). */
  cached: number;
  errors: number;
}

/** Everything the revalidation pass needs from the owning run. */
export interface RevalidateHost {
  state: AuditState;
  findings: Finding[];
  isCancelled(): boolean;
  lastGraph?: DepGraph;
  logger: AuditLogger;
  budget: Budget;
  stateStore: StateStore;
  models: Record<Role, ModelRef>;
  runtime: AgentRuntime;
  projectId: string;
  addSkipped(entry: SkipEntry): void;
  readFileForModel(file: string): string | null;
  hashOfFile(file: string): string;
  contextHash(): string;
  contextFor(file: string, content: string, graph: DepGraph): string;
  normalizeFindings(found: Finding[], fallbackFile: string): Finding[];
  recordStage(file: string, stage: RecordStage, findings: Finding[]): void;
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
export async function revalidateRun(host: RevalidateHost, opts: { file?: string } = {}): Promise<RevalidateResult> {
  if (host.state === 'queued' || host.state === 'running') {
    throw new Error('audit is still running');
  }
  const targets = host.findings.filter((f) => !opts.file || f.file === opts.file);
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
      if (host.isCancelled()) return;
      const content = host.readFileForModel(file);
      if (content === null) {
        errors++;
        return;
      }
      const currentHash = host.hashOfFile(file);
      const key = revalidateKey(host, file, list, currentHash);
      let results: RevalidateCacheEntry['results'] | null = null;
      const hit = host.stateStore.readRevalidate(key);
      if (hit) {
        results = hit.results;
        cached += list.length;
        host.logger.log('revalidate_cached', { file, findings: list.length });
      } else {
        if (!host.budget.canSpend(500)) {
          host.addSkipped({ file, reason: 'budget', detail: 'revalidate' });
          errors++;
          return;
        }
        host.budget.reserve(500);
        try {
          const recheck = await recheckFile(host, file, list, content, host.lastGraph);
          results = buildRevalidateResults(list, recheck, currentHash);
          host.stateStore.writeRevalidate({
            key,
            file,
            fileHash: currentHash,
            model: host.models.reviewer.model,
            at: Date.now(),
            results,
          });
        } catch (e) {
          if (host.isCancelled()) return;
          errors++;
          if (e instanceof BudgetExhaustedError) {
            host.addSkipped({ file, reason: 'budget', detail: 'revalidate' });
          } else {
            host.logger.log('revalidate_error', { file, error: (e as Error).message });
          }
          return;
        } finally {
          host.budget.release(500);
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
      host.recordStage(file, 'reviewed', list);
      host.logger.log('revalidate_done', { file, findings: list.length, cached: Boolean(hit) });
    }),
  );

  host.logger.log('revalidate_finished', {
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
async function recheckFile(
  host: RevalidateHost,
  file: string,
  list: Finding[],
  content: string,
  graph?: DepGraph,
): Promise<Finding[]> {
  const chunks = chunkFile(content);
  if (chunks.length === 1) {
    return host.normalizeFindings(await runReviewer(host.runtime, `revalidate_${file}`, file, list, content), file);
  }
  const collected: Finding[] = [];
  for (const chunk of chunks) {
    if (host.isCancelled()) break;
    const chunkEnd = chunk.lineOffset + chunk.lines;
    const subset = list.filter((f) =>
      f.line === undefined ? chunk.index === 1 : f.line > chunk.lineOffset && f.line <= chunkEnd,
    );
    if (subset.length === 0) continue;
    if (!host.budget.canSpend(500)) throw new BudgetExhaustedError();
    host.budget.reserve(500);
    try {
      const raw = await runReviewer(
        host.runtime,
        `revalidate_${file}#${chunk.index}`,
        file,
        subset,
        chunk.text,
        chunk.label,
        graph ? host.contextFor(file, content, graph) : undefined,
      );
      for (const f of raw) {
        if (f.line !== undefined) f.line += chunk.lineOffset;
        if (f.endLine !== undefined) f.endLine += chunk.lineOffset;
        collected.push(f);
      }
    } finally {
      host.budget.release(500);
    }
  }
  return host.normalizeFindings(collected, file);
}

/** Cache key for one revalidation pass: everything the reviewer sees. */
function revalidateKey(host: RevalidateHost, file: string, list: Finding[], currentHash: string): string {
  return sha256(
    canonicalJson({
      promptVersion: PROMPT_VERSION,
      projectId: host.projectId,
      provider: host.models.reviewer.provider,
      model: host.models.reviewer.model,
      contextHash: host.contextHash(),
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
function buildRevalidateResults(
  list: Finding[],
  recheck: Finding[],
  currentHash: string,
): RevalidateCacheEntry['results'] {
  const used = new Set<string>();
  const out: RevalidateCacheEntry['results'] = [];
  for (const f of list) {
    let match = recheck.find((c) => c.id === f.id && !used.has(c.id));
    if (!match) match = matchRecheck(f, recheck, used);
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
function matchRecheck(f: Finding, recheck: Finding[], used: Set<string>): Finding | undefined {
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
