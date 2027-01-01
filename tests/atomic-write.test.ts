import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  openVerified,
  PathEscapeError,
  removeVerifiedSync,
  StaleWriteError,
  writeVerifiedSync,
} from '../packages/core/src/sandbox/path.ts';
import { Applier } from '../packages/core/src/approval/apply.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { fileHash } from '../packages/core/src/approval/hash.ts';
import { unifiedDiff } from '../packages/core/src/diff.ts';
import { cleanup, makeTempProject, readFile } from './helpers.ts';

test('writeVerifiedSync replaces content atomically and leaves no temp files', () => {
  const root = makeTempProject({ 'a.txt': 'old\n' });
  try {
    const before = fileHash(path.join(root, 'a.txt')) as string;
    const res = writeVerifiedSync(root, 'a.txt', 'new\n', before);
    assert.equal(res.before, 'old\n');
    assert.equal(readFile(root, 'a.txt'), 'new\n');
    assert.equal(res.path, 'a.txt');
    assert.equal(res.afterHash, fileHash(path.join(root, 'a.txt')));
    const leftovers = fs.readdirSync(root).filter((f) => f.includes('.tmp'));
    assert.deepEqual(leftovers, [], 'no temp files left behind');
  } finally {
    cleanup(root);
  }
});

test('writeVerifiedSync refuses a stale hash and an unexpected existing file', () => {
  const root = makeTempProject({ 'a.txt': 'old\n' });
  try {
    assert.throws(() => writeVerifiedSync(root, 'a.txt', 'new\n', 'deadbeef'), StaleWriteError);
    assert.equal(readFile(root, 'a.txt'), 'old\n');

    // expected empty hash means "the file must not exist yet"
    assert.throws(() => writeVerifiedSync(root, 'a.txt', 'new\n', null), StaleWriteError);
    assert.throws(() => writeVerifiedSync(root, 'a.txt', 'new\n', ''), StaleWriteError);

    // new file
    const created = writeVerifiedSync(root, 'b.txt', 'fresh\n', null);
    assert.equal(created.before, null);
    assert.equal(readFile(root, 'b.txt'), 'fresh\n');
  } finally {
    cleanup(root);
  }
});

test('writeVerifiedSync writes through an in-root symlink and refuses one that escapes', () => {
  const root = makeTempProject({ 'real.txt': 'old\n' });
  const outside = path.join(os.tmpdir(), `nu0vo-w-${process.pid}-${Date.now()}.txt`);
  try {
    fs.writeFileSync(outside, 'outside\n', 'utf8');
    try {
      fs.symlinkSync(path.join(root, 'real.txt'), path.join(root, 'inside-link.txt'));
      fs.symlinkSync(outside, path.join(root, 'escape-link.txt'));
    } catch {
      return; // symlinks unavailable
    }
    const hash = fileHash(path.join(root, 'real.txt')) as string;
    writeVerifiedSync(root, 'inside-link.txt', 'via-link\n', hash);
    assert.equal(readFile(root, 'real.txt'), 'via-link\n', 'the link target is updated');
    assert.ok(fs.lstatSync(path.join(root, 'inside-link.txt')).isSymbolicLink(), 'the link itself stays');

    assert.throws(() => writeVerifiedSync(root, 'escape-link.txt', 'nope\n', null), PathEscapeError);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'outside\n');
  } finally {
    cleanup(root);
    fs.rmSync(outside, { force: true });
  }
});

test('removeVerifiedSync deletes only when the hash still matches', () => {
  const root = makeTempProject({ 'a.txt': 'x\n' });
  try {
    assert.throws(() => removeVerifiedSync(root, 'a.txt', 'nope'), StaleWriteError);
    assert.equal(readFile(root, 'a.txt'), 'x\n');
    const hash = fileHash(path.join(root, 'a.txt')) as string;
    removeVerifiedSync(root, 'a.txt', hash);
    assert.equal(fs.existsSync(path.join(root, 'a.txt')), false);
  } finally {
    cleanup(root);
  }
});

test('Applier writes and reverts through the atomic path', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x)\n' });
  try {
    const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 't.jsonl'));
    const applier = new Applier({ root, logger });
    const abs = path.join(root, 'app.ts');
    const oldContent = fs.readFileSync(abs, 'utf8');
    const newContent = 'safe(x)\n';
    const req: any = {
      id: 'apr_1',
      auditId: 'aud_t',
      kind: 'write_file',
      createdAt: Date.now(),
      expiresAt: Date.now() + 1000,
      agentId: 'a1',
      role: 'fixer',
      contentHash: 'h',
      status: 'pending',
      payload: {
        kind: 'write_file',
        path: 'app.ts',
        diff: unifiedDiff(oldContent, newContent, 'app.ts', 'app.ts'),
        oldContent,
        newContent,
        baseFileHash: fileHash(abs) as string,
      },
    };
    const out = await applier.apply(req);
    assert.equal(out.kind, 'applied');
    assert.equal(readFile(root, 'app.ts'), newContent);
    assert.deepEqual(fs.readdirSync(root).filter((f) => f.includes('.tmp')), []);

    const rev = applier.revert('apr_1');
    assert.equal(rev.ok, true);
    assert.equal(readFile(root, 'app.ts'), oldContent);

    // a second revert has nothing to undo
    assert.equal(applier.revert('apr_1').ok, false);
  } finally {
    cleanup(root);
  }
});

test('unifiedDiff keeps a one-line edit in a big file to one line', () => {
  const lines: string[] = [];
  for (let i = 1; i <= 4000; i++) lines.push(`const v${i} = ${i};`);
  const oldText = lines.join('\n') + '\n';
  const changed = [...lines];
  changed[3499] = 'const v3500 = "fixed";';
  const newText = changed.join('\n') + '\n';
  const diff = unifiedDiff(oldText, newText, 'a.ts', 'a.ts');
  const plus = diff.split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++'));
  const minus = diff.split('\n').filter((l) => l.startsWith('-') && !l.startsWith('---'));
  assert.equal(plus.length, 1);
  assert.equal(minus.length, 1);
  assert.match(diff, /@@ -3497,7 \+3497,7 @@/);
  assert.ok(diff.length < 1000, `diff stays small, got ${diff.length}`);
});
