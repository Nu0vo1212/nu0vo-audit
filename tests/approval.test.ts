import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ApprovalQueue } from '../packages/core/src/approval/queue.ts';
import { Applier, commandShell } from '../packages/core/src/approval/apply.ts';
import { fileHash, contentHashFor } from '../packages/core/src/approval/hash.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { unifiedDiff } from '../packages/core/src/diff.ts';
import type { WriteFilePayload } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, readFile } from './helpers.ts';

function makeQueue(root: string, timeoutMs = 1000) {
  const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 'test.jsonl'));
  const applier = new Applier({ root, logger });
  const queue = new ApprovalQueue({
    auditId: 'aud_t',
    logger,
    timeoutMs,
    apply: (req) => applier.apply(req),
  });
  return { logger, applier, queue };
}

function writePayload(root: string, rel: string, newContent: string): WriteFilePayload {
  const abs = path.join(root, rel);
  const oldContent = fs.readFileSync(abs, 'utf8');
  return {
    kind: 'write_file',
    path: rel,
    diff: unifiedDiff(oldContent, newContent, rel, rel),
    oldContent,
    newContent,
    baseFileHash: fileHash(abs) ?? '',
  };
}

test('content hash mismatch is rejected and request stays pending', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x)\n' });
  try {
    const { queue } = makeQueue(root);
    const payload = writePayload(root, 'app.ts', 'safe(x)\n');
    const { request, decision } = await queue.submit({
      kind: 'write_file',
      agentId: 'a1',
      role: 'fixer',
      payload,
      reason: 'fix',
    });
    const res = await queue.approve(request.id, 'deadbeef', 'main');
    assert.equal(res.ok, false);
    assert.equal((res as any).error, 'hash_mismatch');
    assert.equal(queue.get(request.id)?.status, 'pending');
    // resolve the pending waiter so the test can exit cleanly
    queue.reject(request.id, 'cleanup');
    await decision;
  } finally {
    cleanup(root);
  }
});

test('approval applies write when content hash matches', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x)\n' });
  try {
    const { queue } = makeQueue(root);
    const payload = writePayload(root, 'app.ts', 'safe(x)\n');
    const { request, decision } = await queue.submit({
      kind: 'write_file',
      agentId: 'a1',
      role: 'fixer',
      payload,
      reason: 'fix',
    });
    assert.equal(request.contentHash, contentHashFor(payload));

    const res = await queue.approve(request.id, request.contentHash, 'main');
    assert.equal(res.ok, true);
    assert.equal(queue.get(request.id)?.status, 'applied');
    assert.equal(readFile(root, 'app.ts'), 'safe(x)\n');

    const d = await decision;
    assert.equal(d.status, 'approved');
  } finally {
    cleanup(root);
  }
});

test('approval becomes stale when target file changed after request', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x)\n' });
  try {
    const { queue } = makeQueue(root);
    const payload = writePayload(root, 'app.ts', 'safe(x)\n');
    const { request, decision } = await queue.submit({
      kind: 'write_file',
      agentId: 'a1',
      role: 'fixer',
      payload,
    });

    // external modification after the request was submitted
    fs.writeFileSync(path.join(root, 'app.ts'), 'changed-after-request\n', 'utf8');

    const res = await queue.approve(request.id, request.contentHash, 'main');
    assert.equal(res.ok, false);
    assert.equal((res as any).error, 'stale');
    assert.equal(queue.get(request.id)?.status, 'stale');
    // file must NOT be overwritten by the stale approval
    assert.equal(readFile(root, 'app.ts'), 'changed-after-request\n');

    const d = await decision;
    assert.equal(d.status, 'stale');
  } finally {
    cleanup(root);
  }
});

test('approval times out and is treated as rejected', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x)\n' });
  try {
    const { queue } = makeQueue(root, 40);
    const payload = writePayload(root, 'app.ts', 'safe(x)\n');
    const { request, decision } = await queue.submit({
      kind: 'write_file',
      agentId: 'a1',
      role: 'fixer',
      payload,
    });

    const d = await decision;
    assert.equal(d.status, 'expired');
    assert.equal(queue.get(request.id)?.status, 'expired');
    assert.equal(readFile(root, 'app.ts'), 'eval(x)\n');
  } finally {
    cleanup(root);
  }
});

test('reject resolves decision and leaves file untouched', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x)\n' });
  try {
    const { queue } = makeQueue(root);
    const payload = writePayload(root, 'app.ts', 'safe(x)\n');
    const { request, decision } = await queue.submit({
      kind: 'write_file',
      agentId: 'a1',
      role: 'fixer',
      payload,
    });
    const res = queue.reject(request.id, 'not minimal');
    assert.equal(res.ok, true);
    const d = await decision;
    assert.equal(d.status, 'rejected');
    assert.equal(d.message, 'not minimal');
    assert.equal(readFile(root, 'app.ts'), 'eval(x)\n');
  } finally {
    cleanup(root);
  }
});

test('run_command request is executed only after approval, with original command text', { skip: commandShell() === 'sh' ? 'pwsh not installed: POSIX sh fallback is active' : false }, async () => {
  const root = makeTempProject({ 'hello.txt': 'hi\n' });
  try {
    const { queue } = makeQueue(root, 5000);
    const command = 'Get-Content -Raw hello.txt';
    const { request, decision } = await queue.submit({
      kind: 'run_command',
      agentId: 'a1',
      role: 'fixer',
      payload: { kind: 'run_command', cwd: '.', command, timeoutMs: 15000, shell: 'pwsh' },
    });
    assert.equal(request.payload.kind, 'run_command');
    assert.equal((request.payload as any).command, command);
    assert.equal(request.contentHash, contentHashFor(request.payload));

    const res = await queue.approve(request.id, request.contentHash, 'main');
    assert.equal(res.ok, true);
    const d = await decision;
    assert.equal(d.status, 'approved');
    assert.match(d.applied?.stdout ?? '', /hi/);
  } finally {
    cleanup(root);
  }
});

test('an approved command that takes longer than the timeout is still approved', { skip: commandShell() === 'sh' ? 'pwsh not installed: POSIX sh fallback is active' : false }, async () => {
  const root = makeTempProject({ 'hello.txt': 'hi\n' });
  try {
    // 50ms timeout: the timer would fire while pwsh is still running
    const { queue, logger } = makeQueue(root, 50);
    const { request, decision } = await queue.submit({
      kind: 'run_command',
      agentId: 'a1',
      role: 'fixer',
      payload: {
        kind: 'run_command',
        cwd: '.',
        command: 'Start-Sleep -Milliseconds 300; Write-Output slow-ok',
        timeoutMs: 15000,
        shell: 'pwsh',
      },
    });
    const res = await queue.approve(request.id, request.contentHash, 'main');
    assert.equal(res.ok, true);
    const d = await decision;
    assert.equal(d.status, 'approved');
    assert.match(d.applied?.stdout ?? '', /slow-ok/);
    assert.equal(queue.get(request.id)?.status, 'applied');
    assert.ok(!logger.readAll().some((e) => e.type === 'approval_expired'), 'no expiry while applying');
  } finally {
    cleanup(root);
  }
});

test('approval and result events are written to the log', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x)\n' });
  try {
    const { queue, logger } = makeQueue(root);
    const payload = writePayload(root, 'app.ts', 'safe(x)\n');
    const { request, decision } = await queue.submit({
      kind: 'write_file',
      agentId: 'a1',
      role: 'fixer',
      payload,
    });
    await queue.approve(request.id, request.contentHash, 'main');
    await decision;

    const events = logger.readAll().map((e) => e.type);
    assert.ok(events.includes('approval_requested'));
    assert.ok(events.includes('approval_decided'));
    assert.ok(events.includes('file_written'));

    const requested = logger.readAll().find((e) => e.type === 'approval_requested') as any;
    assert.equal(requested.payload.kind, 'write_file');
    assert.match(requested.payload.diff, /\+safe\(x\)/);
  } finally {
    cleanup(root);
  }
});
