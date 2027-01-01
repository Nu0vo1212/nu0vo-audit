import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { resolveInRoot, PathEscapeError } from '../packages/core/src/sandbox/path.ts';
import { isDenied, redact } from '../packages/core/src/sandbox/redact.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { Backoff } from '../packages/core/src/scheduler/backoff.ts';
import { Applier } from '../packages/core/src/approval/apply.ts';
import type { ApprovalRequest } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject } from './helpers.ts';

test('resolveInRoot rejects a dangling symlink pointing outside root', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-dangling-'));
  const root = path.join(base, 'root');
  fs.mkdirSync(root);
  try {
    try {
      fs.symlinkSync(path.join(base, 'does-not-exist.txt'), path.join(root, 'dangling.txt'));
    } catch {
      // symlink creation may need privileges on Windows; skip if unavailable
      return;
    }
    assert.throws(() => resolveInRoot(root, 'dangling.txt'), PathEscapeError);
  } finally {
    cleanup(base);
  }
});

test('isDenied blocks a protected file reached through an in-repo symlink', () => {
  const root = makeTempProject({ '.env': 'SECRET=1\n', 'innocent.txt': 'hi\n' });
  try {
    try {
      fs.symlinkSync(path.join(root, '.env'), path.join(root, 'innocent2.txt'));
    } catch {
      return;
    }
    assert.equal(isDenied('innocent2.txt', root), true);
    assert.equal(isDenied('innocent.txt', root), false);
  } finally {
    cleanup(root);
  }
});

test('redact masks unquoted assignments (.env / YAML style)', () => {
  const env = redact('DB_PASSWORD=hunter2\n');
  assert.ok(!env.text.includes('hunter2'));
  const yaml = redact('api_key: sup3rs3cret\n');
  assert.ok(!yaml.text.includes('sup3rs3cret'));
});

test('isDenied covers *.env and cloud credential files', () => {
  assert.equal(isDenied('prod.env'), true);
  assert.equal(isDenied('sub/prod.env'), true);
  assert.equal(isDenied('.aws/credentials'), true);
  assert.equal(isDenied('service-account-prod.json'), true);
  assert.equal(isDenied('certs/app.p8'), true);
});

test('AuditLogger.readAll skips corrupt lines and keeps valid events', () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const file = path.join(root, 'log.jsonl');
    fs.writeFileSync(file, '{"type":"a","ts":1}\nNOT JSON\n{"type":"b","ts":2}\n', 'utf8');
    const logger = new AuditLogger(file);
    const events = logger.readAll();
    assert.equal(events.length, 2);
    assert.equal(logger.corruptLines, 1);
  } finally {
    cleanup(root);
  }
});

test('Applier refuses to write a protected file reached via an in-repo symlink', async () => {
  const root = makeTempProject({ '.env': 'SECRET=1\n', 'innocent.txt': 'hi\n' });
  try {
    try {
      fs.symlinkSync(path.join(root, '.env'), path.join(root, 'link.txt'));
    } catch {
      return;
    }
    const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 'w.jsonl'));
    const applier = new Applier({ root, logger });
    const req: ApprovalRequest = {
      id: 'ap_w',
      auditId: 'a',
      kind: 'write_file',
      createdAt: 0,
      expiresAt: Date.now() + 1000,
      agentId: 'a1',
      role: 'fixer',
      payload: {
        kind: 'write_file',
        path: 'link.txt',
        diff: '',
        oldContent: 'SECRET=1\n',
        newContent: 'HACKED\n',
        baseFileHash: '',
      },
      contentHash: 'h',
      status: 'pending',
    };
    const out = await applier.apply(req);
    assert.equal(out.kind, 'error');
    assert.equal(fs.readFileSync(path.join(root, '.env'), 'utf8'), 'SECRET=1\n');
  } finally {
    cleanup(root);
  }
});

test('Backoff stops when the signal is already aborted', async () => {
  const ac = new AbortController();
  ac.abort();
  const backoff = new Backoff({ maxRetries: 3, baseMs: 10, maxMs: 20 });
  await assert.rejects(
    () => backoff.run(async () => 'ok', undefined, ac.signal),
    /aborted/,
  );
});
