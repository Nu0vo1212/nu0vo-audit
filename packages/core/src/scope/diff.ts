import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { AuditScope } from '../types.ts';
import { fileHash } from '../approval/hash.ts';

export class ScopeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ScopeError';
  }
}

/** Minimal view of the snapshot store, so this module stays free of state imports. */
export interface SnapshotSource {
  latestSnapshot(): { snapshotId: string; files: Record<string, string> } | null;
  readSnapshot(id: string): { snapshotId: string; files: Record<string, string> } | null;
}

export type ScopeSource = 'all' | 'git' | 'snapshot';

export interface ScopeResolution {
  files: string[];
  source: ScopeSource;
}

function git(root: string, args: string[]): string {
  return execFileSync('git', ['-c', 'core.quotepath=false', ...args], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 30_000,
    windowsHide: true,
  });
}

function firstLine(e: unknown): string {
  const stderr = (e as { stderr?: unknown }).stderr;
  const detail = stderr && String(stderr).trim() ? String(stderr).trim() : (e as Error).message;
  return detail.split(/\r?\n/)[0] ?? detail;
}

function cleanList(root: string, raw: string): string[] {
  const out: string[] = [];
  for (const f of new Set(
    raw
      .split(/\r?\n/)
      .map((s) => s.trim().replaceAll('\\', '/'))
      .filter(Boolean),
  )) {
    if (f.startsWith('/') || /^[a-zA-Z]:/.test(f) || f.split('/').includes('..')) continue;
    try {
      if (!fs.statSync(path.join(root, f)).isFile()) continue;
    } catch {
      continue;
    }
    out.push(f);
  }
  return out.sort();
}

/**
 * Files selected by a git-backed scope.
 *
 * - `working`: tracked changes vs HEAD plus untracked files. A repository with
 *   no commits yet has no HEAD, so every tracked file counts as changed.
 * - `ref`: everything that differs from <ref> in the working tree, which
 *   covers both commits since <ref> and uncommitted edits.
 */
export function changedFiles(root: string, scope: AuditScope): string[] {
  if (scope.mode === 'all') return [];
  let raw = '';
  try {
    if (scope.mode === 'working') {
      let tracked: string;
      try {
        tracked = git(root, ['diff', '--name-only', '--diff-filter=ACMR', 'HEAD']);
      } catch {
        tracked = git(root, ['ls-files']);
      }
      const untracked = git(root, ['ls-files', '--others', '--exclude-standard']);
      raw = `${tracked}\n${untracked}`;
    } else {
      const ref = scope.ref.trim();
      if (!ref) throw new ScopeError('scope.ref is empty');
      raw = git(root, ['diff', '--name-only', '--diff-filter=ACMR', ref]);
    }
  } catch (e) {
    if (e instanceof ScopeError) throw e;
    throw new ScopeError(
      `git diff failed for scope "${scope.mode === 'ref' ? scope.ref : 'working'}": ${firstLine(e)}`,
    );
  }
  return cleanList(root, raw);
}

function hashOf(root: string, file: string): string {
  try {
    return fileHash(path.join(root, file)) ?? '';
  } catch {
    return '';
  }
}

function diffAgainstSnapshot(
  root: string,
  allFiles: string[],
  snap: { files: Record<string, string> },
): string[] {
  return allFiles.filter((f) => {
    const before = snap.files[f];
    if (before === undefined) return true; // new file
    return before !== hashOf(root, f); // modified file
  });
}

/**
 * Resolve which files a scope covers, without requiring git.
 *
 * - git works: `working` / `ref` come from `git diff`.
 * - git is missing or the directory is not a repository:
 *   - `working` diffs the current tree against the newest local snapshot
 *     (every completed audit writes one); with no snapshot yet, all files.
 *   - `ref` accepts a snapshot id or the audit id that produced it.
 * - anything unresolvable raises ScopeError with what was tried.
 */
export function resolveScope(
  root: string,
  scope: AuditScope,
  allFiles: string[],
  snapshots?: SnapshotSource,
): ScopeResolution {
  if (scope.mode === 'all') return { files: allFiles, source: 'all' };

  let gitError: ScopeError | null = null;
  try {
    const changed = new Set(changedFiles(root, scope));
    return { files: allFiles.filter((f) => changed.has(f)), source: 'git' };
  } catch (e) {
    if (!(e instanceof ScopeError)) throw e;
    gitError = e;
  }

  if (scope.mode === 'working') {
    const snap = snapshots?.latestSnapshot() ?? null;
    if (!snap) return { files: allFiles, source: 'all' };
    const changed = new Set(diffAgainstSnapshot(root, allFiles, snap));
    return { files: allFiles.filter((f) => changed.has(f)), source: 'snapshot' };
  }

  const ref = scope.ref.trim();
  const snap = ref ? (snapshots?.readSnapshot(ref) ?? null) : null;
  if (snap) {
    const changed = new Set(diffAgainstSnapshot(root, allFiles, snap));
    return { files: allFiles.filter((f) => changed.has(f)), source: 'snapshot' };
  }
  const known = snapshots?.latestSnapshot();
  throw new ScopeError(
    `${gitError?.message ?? 'git is unavailable'}; "${ref}" is not a local snapshot id` +
      (known ? ` or audit id (latest snapshot: ${known.snapshotId})` : ' (no snapshot recorded yet)'),
  );
}
