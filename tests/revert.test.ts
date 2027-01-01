import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ApprovalQueue } from '../packages/core/src/approval/queue.ts';
import { Applier } from '../packages/core/src/approval/apply.ts';
import { fileHash } from '../packages/core/src/approval/hash.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { unifiedDiff } from '../packages/core/src/diff.ts';
import type { WriteFilePayload } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, readFile } from './helpers.ts';

function setup(root: string) {
  const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 'revert.jsonl'));
  const applier = new Applier({ root, logger });
  const queue = new ApprovalQueue({
    auditId: 'aud_r',
    logger,
    timeoutMs: 5000,
    apply: (req) => applier.apply(req),
  });
  return { logger, applier, queue };
}

async function submitWrite(root: string, queue: ApprovalQueue, rel: string, newContent: string) {
  const abs = path.join(root, rel);
  const oldContent = fs.readFileSync(abs, 'utf8');
  const payload: WriteFilePayload = {
    kind: 'write_file',
    path: rel,
    diff: unifiedDiff(oldContent, newContent, rel, rel),
    oldContent,
    newContent,
    baseFileHash: fileHash(abs) ?? '',
  };
  return queue.submit({ kind: 'write_file', agentId: 'a1', role: 'fixer', payload });
}

test('revert restores the file after an applied change', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x)\n' });
  try {
    const { queue, applier } = setup(root);
    const { request, decision } = await submitWrite(root, queue, 'app.ts', 'safe(x)\n');
    const res = await queue.approve(request.id, request.contentHash, 'main');
    assert.equal(res.ok, true);
    await decision;
    assert.equal(readFile(root, 'app.ts'), 'safe(x)\n');

    const rev = applier.revert(request.id);
    assert.equal(rev.ok, true);
    assert.equal(readFile(root, 'app.ts'), 'eval(x)\n');
  } finally {
    cleanup(root);
  }
});

test('revert reports conflict when file changed after apply', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x)\n' });
  try {
    const { queue, applier } = setup(root);
    const { request, decision } = await submitWrite(root, queue, 'app.ts', 'safe(x)\n');
    await queue.approve(request.id, request.contentHash, 'main');
    await decision;

    fs.writeFileSync(path.join(root, 'app.ts'), 'edited-by-someone-else\n', 'utf8');

    const rev = applier.revert(request.id);
    assert.equal(rev.ok, false);
    assert.equal(rev.error, 'conflict');
    assert.equal(readFile(root, 'app.ts'), 'edited-by-someone-else\n');
  } finally {
    cleanup(root);
  }
});

test('revert of unknown approval fails cleanly', () => {
  const root = makeTempProject({ 'app.ts': 'x\n' });
  try {
    const { applier } = setup(root);
    const rev = applier.revert('apr_unknown');
    assert.equal(rev.ok, false);
    assert.equal(rev.error, 'not_applied');
  } finally {
    cleanup(root);
  }
});
