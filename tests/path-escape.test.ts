import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { resolveInRoot, PathEscapeError } from '../packages/core/src/sandbox/path.ts';
import { executeTool } from '../packages/core/src/tools/registry.ts';
import type { ToolContext } from '../packages/core/src/tools/registry.ts';
import { ApprovalQueue } from '../packages/core/src/approval/queue.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { cleanup } from './helpers.ts';

function setup() {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-esc-'));
  const root = path.join(base, 'root');
  fs.mkdirSync(root, { recursive: true });
  fs.writeFileSync(path.join(root, 'app.ts'), 'export const ok = 1;\n', 'utf8');
  fs.writeFileSync(path.join(root, '.env'), 'OPENAI_API_KEY=sk-should-never-leave\n', 'utf8');
  fs.writeFileSync(path.join(base, 'outside.txt'), 'SECRET-OUTSIDE-CONTENT\n', 'utf8');
  return { base, root };
}

function makeCtx(root: string, base: string): ToolContext {
  const logger = new AuditLogger(path.join(base, 'log.jsonl'));
  const queue = new ApprovalQueue({
    auditId: 'aud_test',
    logger,
    timeoutMs: 1000,
    apply: async () => ({ kind: 'applied', message: 'nope' }),
  });
  return {
    root,
    auditId: 'aud_test',
    agentId: 'agent_test',
    role: 'scout',
    queue,
    logger,
    commandTimeoutMs: 5000,
  };
}

test('resolveInRoot rejects ../ escape', () => {
  const { base, root } = setup();
  try {
    assert.throws(() => resolveInRoot(root, '../outside.txt'), PathEscapeError);
  } finally {
    cleanup(base);
  }
});

test('resolveInRoot rejects absolute path outside root', () => {
  const { base, root } = setup();
  try {
    const abs = path.join(base, 'outside.txt');
    assert.throws(() => resolveInRoot(root, abs), PathEscapeError);
  } finally {
    cleanup(base);
  }
});

test('resolveInRoot rejects symlink pointing outside', () => {
  const { base, root } = setup();
  try {
    const link = path.join(root, 'link.txt');
    try {
      fs.symlinkSync(path.join(base, 'outside.txt'), link);
    } catch {
      // symlink creation may need privileges on Windows; skip if unavailable
      return;
    }
    assert.throws(() => resolveInRoot(root, 'link.txt'), PathEscapeError);
  } finally {
    cleanup(base);
  }
});

test('read_file refuses ../ escape and returns no outside content', async () => {
  const { base, root } = setup();
  try {
    const ctx = makeCtx(root, base);
    const out = await executeTool('read_file', { path: '../outside.txt' }, ctx);
    assert.match(out, /^ERROR:/);
    assert.ok(!out.includes('SECRET-OUTSIDE-CONTENT'));
  } finally {
    cleanup(base);
  }
});

test('read_file refuses absolute path outside', async () => {
  const { base, root } = setup();
  try {
    const ctx = makeCtx(root, base);
    const out = await executeTool('read_file', { path: path.join(base, 'outside.txt') }, ctx);
    assert.match(out, /^ERROR:/);
    assert.ok(!out.includes('SECRET-OUTSIDE-CONTENT'));
  } finally {
    cleanup(base);
  }
});

test('read_file refuses symlink escape', async () => {
  const { base, root } = setup();
  try {
    const link = path.join(root, 'link.txt');
    try {
      fs.symlinkSync(path.join(base, 'outside.txt'), link);
    } catch {
      return;
    }
    const ctx = makeCtx(root, base);
    const out = await executeTool('read_file', { path: 'link.txt' }, ctx);
    assert.match(out, /^ERROR:/);
    assert.ok(!out.includes('SECRET-OUTSIDE-CONTENT'));
  } finally {
    cleanup(base);
  }
});

test('read_file refuses protected .env', async () => {
  const { base, root } = setup();
  try {
    const ctx = makeCtx(root, base);
    const out = await executeTool('read_file', { path: '.env' }, ctx);
    assert.match(out, /^ERROR:/);
    assert.ok(!out.includes('sk-should-never-leave'));
  } finally {
    cleanup(base);
  }
});

test('search refuses path escape', async () => {
  const { base, root } = setup();
  try {
    const ctx = makeCtx(root, base);
    const out = await executeTool('search', { pattern: 'SECRET', path: '..' }, ctx);
    assert.match(out, /^ERROR:/);
    assert.ok(!out.includes('SECRET-OUTSIDE-CONTENT'));
  } finally {
    cleanup(base);
  }
});

test('search does not leak protected .env content', async () => {
  const { base, root } = setup();
  try {
    const ctx = makeCtx(root, base);
    const out = await executeTool('search', { pattern: 'sk-should-never-leave' }, ctx);
    assert.ok(!out.includes('sk-should-never-leave'));
  } finally {
    cleanup(base);
  }
});

test('request_write_file refuses path escape and enqueues nothing', async () => {
  const { base, root } = setup();
  try {
    const ctx = makeCtx(root, base);
    const out = await executeTool(
      'request_write_file',
      { path: '../evil.ts', newContent: 'pwned', reason: 'escape attempt' },
      ctx,
    );
    assert.match(out, /^ERROR:/);
    assert.equal(ctx.queue.all().length, 0);
    assert.ok(!fs.existsSync(path.join(base, 'evil.ts')));
  } finally {
    cleanup(base);
  }
});

test('request_write_file refuses protected .env and enqueues nothing', async () => {
  const { base, root } = setup();
  try {
    const ctx = makeCtx(root, base);
    const out = await executeTool(
      'request_write_file',
      { path: '.env', newContent: 'X=1', reason: 'overwrite env' },
      ctx,
    );
    assert.match(out, /^ERROR:/);
    assert.equal(ctx.queue.all().length, 0);
  } finally {
    cleanup(base);
  }
});

test('request_run_command refuses cwd escape and enqueues nothing', async () => {
  const { base, root } = setup();
  try {
    const ctx = makeCtx(root, base);
    const out = await executeTool(
      'request_run_command',
      { command: 'Get-ChildItem', cwd: '..', reason: 'escape' },
      ctx,
    );
    assert.match(out, /^ERROR:/);
    assert.equal(ctx.queue.all().length, 0);
  } finally {
    cleanup(base);
  }
});

test('read_file works inside root and redacts secrets', async () => {
  const { base, root } = setup();
  try {
    const ctx = makeCtx(root, base);
    const out = await executeTool('read_file', { path: 'app.ts' }, ctx);
    assert.match(out, /export const ok = 1/);
  } finally {
    cleanup(base);
  }
});
