import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { AuditScope } from '../types.ts';

export class ScopeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ScopeError';
  }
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

/**
 * Files selected by a non-trivial scope.
 *
 * - `working`: tracked changes vs HEAD plus untracked files.
 * - `ref`: everything that differs from <ref> in the working tree, which
 *   covers both commits since <ref> and uncommitted edits.
 *
 * Paths are returned relative to root, in posix form, sorted and deduped.
 * Anything that is not an existing file inside root is dropped.
 */
export function changedFiles(root: string, scope: AuditScope): string[] {
  if (scope.mode === 'all') return [];
  let raw = '';
  try {
    if (scope.mode === 'working') {
      const tracked = git(root, ['diff', '--name-only', '--diff-filter=ACMR', 'HEAD']);
      const untracked = git(root, ['ls-files', '--others', '--exclude-standard']);
      raw = `${tracked}\n${untracked}`;
    } else {
      const ref = scope.ref.trim();
      if (!ref) throw new ScopeError('scope.ref is empty');
      raw = git(root, ['diff', '--name-only', '--diff-filter=ACMR', ref]);
    }
  } catch (e) {
    if (e instanceof ScopeError) throw e;
    const stderr = (e as { stderr?: unknown }).stderr;
    const detail = stderr && String(stderr).trim() ? String(stderr).trim() : (e as Error).message;
    throw new ScopeError(
      `git diff failed for scope "${scope.mode === 'ref' ? scope.ref : 'working'}": ${detail.split(/\r?\n/)[0]}`,
    );
  }

  const files = raw
    .split(/\r?\n/)
    .map((s) => s.trim().replaceAll('\\', '/'))
    .filter(Boolean);

  const out: string[] = [];
  for (const f of new Set(files)) {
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
