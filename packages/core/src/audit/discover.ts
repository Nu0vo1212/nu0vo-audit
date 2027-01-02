import fs from 'node:fs';
import path from 'node:path';
import type { AuditScope } from '../types.ts';
import type { AuditLogger } from '../logger.ts';
import type { StateStore } from '../state/records.ts';
import { resolveScope } from '../scope/diff.ts';
import { globMatch, redact } from '../sandbox/redact.ts';
import { toPosix } from '../sandbox/path.ts';
import { SKIP_DIRS } from './constants.ts';

export interface EnumerateOptions {
  root: string;
  include: string[];
  exclude: string[];
  scope: AuditScope;
  stateStore: StateStore;
  logger: AuditLogger;
}

export interface EnumerateResult {
  /** Files selected by the scope, sorted. */
  files: string[];
  /** Every candidate file before the scope filter (used for snapshots). */
  candidates: string[];
  scopeSource: 'all' | 'git' | 'snapshot';
}

/** Walk the project, apply include/exclude and resolve the configured scope. */
export function enumerateFiles(opts: EnumerateOptions): EnumerateResult {
  const { root, include, exclude, scope, stateStore, logger } = opts;
  const out: string[] = [];
  const stack: string[] = [root];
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
      const rel = toPosix(path.relative(root, full));
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        if (exclude.some((g) => globMatch(g, rel))) continue;
        stack.push(full);
      } else if (e.isFile()) {
        if (exclude.some((g) => globMatch(g, rel))) continue;
        if (!include.some((g) => globMatch(g, rel))) continue;
        out.push(rel);
      }
    }
  }
  const all = out.sort();
  if (scope.mode === 'all') {
    return { files: all, candidates: all, scopeSource: 'all' };
  }
  const resolved = resolveScope(root, scope, all, stateStore);
  logger.log('scope_applied', {
    mode: scope.mode,
    ref: scope.mode === 'ref' ? scope.ref : undefined,
    source: resolved.source,
    changed: resolved.files.length,
    candidates: all.length,
  });
  return { files: resolved.files, candidates: all, scopeSource: resolved.source };
}

export interface SnapshotOptions {
  auditId: string;
  projectId: string;
  candidateFiles: string[];
  hashOfFile(file: string): string;
  stateStore: StateStore;
  logger: AuditLogger;
}

/** Record the file hashes of this run so later runs can diff without git. */
export function writeSnapshot(opts: SnapshotOptions): void {
  try {
    const files: Record<string, string> = {};
    for (const f of opts.candidateFiles) {
      const h = opts.hashOfFile(f);
      if (h) files[f] = h;
    }
    const snap = opts.stateStore.writeSnapshot({
      auditId: opts.auditId,
      projectId: opts.projectId,
      createdAt: Date.now(),
      files,
    });
    opts.logger.log('snapshot_written', { snapshotId: snap.snapshotId, files: Object.keys(files).length });
  } catch (e) {
    opts.logger.log('snapshot_error', { error: (e as Error).message });
  }
}

export interface ContextFileOptions {
  root: string;
  file?: string;
  maxBytes: number;
  logger: AuditLogger;
}

/**
 * Load the project context file. The path is configuration, not model output,
 * so absolute paths and paths outside the root are honoured. Content is
 * redacted and passed through in full; a missing, unreadable or oversized
 * file fails the audit loudly instead of being dropped silently.
 */
export function loadContextFile(opts: ContextFileOptions): string | undefined {
  const { root, file, maxBytes, logger } = opts;
  if (!file) return undefined;
  const abs = path.isAbsolute(file) ? path.resolve(file) : path.resolve(root, file);
  let stat: fs.Stats;
  try {
    stat = fs.statSync(abs);
  } catch {
    throw new Error(`contextFile not found: ${file}`);
  }
  if (!stat.isFile()) throw new Error(`contextFile is not a file: ${file}`);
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
  logger.log('context_loaded', { file, path: abs, chars: text.length });
  return text;
}
