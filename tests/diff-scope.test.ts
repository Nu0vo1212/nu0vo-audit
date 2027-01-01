import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { startAudit } from '../packages/core/src/audit.ts';
import { changedFiles, ScopeError } from '../packages/core/src/scope/diff.ts';
import type { AuditConfig } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, writeFile } from './helpers.ts';

function git(root: string, args: string[]): string {
  return execFileSync('git', ['-c', 'commit.gpgsign=false', ...args], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function initRepo(root: string): void {
  git(root, ['init', '-q']);
  git(root, ['config', 'user.email', 'test@example.com']);
  git(root, ['config', 'user.name', 'test']);
  git(root, ['config', 'core.autocrlf', 'false']);
  git(root, ['add', '-A']);
  git(root, ['commit', '-q', '-m', 'init']);
}

function config(root: string, extra: Partial<AuditConfig> = {}): AuditConfig {
  return {
    projectRoot: root,
    providers: { fake: { type: 'fake', script: { defaultContent: '[]' } } },
    models: {
      scout: { provider: 'fake', model: 'fake-scout' },
      reviewer: { provider: 'fake', model: 'fake-reviewer' },
      fixer: { provider: 'fake', model: 'fake-fixer' },
    },
    maxFixFindings: 0,
    ...extra,
  };
}

test('working scope lists tracked changes and untracked files', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n', 'b.ts': 'export const b = 2;\n' });
  try {
    initRepo(root);
    writeFile(root, 'a.ts', 'export const a = 2;\n');
    writeFile(root, 'c.ts', 'export const c = 3;\n');

    assert.deepEqual(changedFiles(root, { mode: 'working' }), ['a.ts', 'c.ts']);

    const run = startAudit(config(root, { scope: { mode: 'working' } }));
    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.deepEqual(report.scope, { mode: 'working' });
    assert.deepEqual(report.covered.sort(), ['a.ts', 'c.ts']);
  } finally {
    cleanup(root);
  }
});

test('ref scope covers only files that differ from the given ref', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n', 'b.ts': 'export const b = 2;\n' });
  try {
    initRepo(root);
    writeFile(root, 'a.ts', 'export const a = 2;\n');
    git(root, ['add', '-A']);
    git(root, ['commit', '-q', '-m', 'change a']);

    assert.deepEqual(changedFiles(root, { mode: 'ref', ref: 'HEAD~1' }), ['a.ts']);

    const run = startAudit(config(root, { scope: { mode: 'ref', ref: 'HEAD~1' } }));
    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.deepEqual(report.covered, ['a.ts']);
  } finally {
    cleanup(root);
  }
});

test('a bad ref or a non-git directory fails the audit with a clear error', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n' });
  try {
    assert.throws(() => changedFiles(root, { mode: 'working' }), ScopeError);

    initRepo(root);
    assert.throws(() => changedFiles(root, { mode: 'ref', ref: 'no-such-ref' }), ScopeError);

    const run = startAudit(config(root, { scope: { mode: 'ref', ref: 'no-such-ref' } }));
    const report = await run.done;
    assert.equal(report.state, 'failed');
    assert.match(report.error ?? '', /git diff failed/);
    assert.equal(report.covered.length, 0);
  } finally {
    cleanup(root);
  }
});
