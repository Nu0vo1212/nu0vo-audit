import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import type { AuditConfig, FakeScript } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject, writeFile } from './helpers.ts';

function config(root: string, script: FakeScript, extra: Partial<AuditConfig> = {}): AuditConfig {
  return {
    projectRoot: root,
    providers: { fake: { type: 'fake', script } },
    models: {
      scout: { provider: 'fake', model: 'fake-scout' },
      reviewer: { provider: 'fake', model: 'fake-reviewer' },
      fixer: { provider: 'fake', model: 'fake-fixer' },
    },
    maxFixFindings: 0,
    ...extra,
  };
}

function readRecord(root: string, file: string): any {
  return JSON.parse(fs.readFileSync(path.join(root, '.nu0vo', 'files', `${file}.json`), 'utf8'));
}

test('each analyzed file gets a record and its history only grows', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n' });
  try {
    const run1 = startAudit(config(root, { defaultContent: '[]' }));
    await run1.done;

    const rec1 = readRecord(root, 'a.ts');
    assert.equal(rec1.file, 'a.ts');
    assert.equal(rec1.stage, 'scouted');
    assert.equal(rec1.scoutModel, 'fake-scout');
    assert.equal(rec1.history.length, 1);
    assert.equal(rec1.history[0].role, 'scout');
    assert.match(rec1.history[0].fileHash, /^[0-9a-f]{64}$/);

    const runRec = JSON.parse(
      fs.readFileSync(path.join(root, '.nu0vo', 'runs', `${run1.id}.json`), 'utf8'),
    );
    assert.equal(runRec.auditId, run1.id);
    assert.equal(runRec.state, 'completed');
    assert.deepEqual(runRec.covered, ['a.ts']);

    // a second run (cache hit) appends to the history instead of replacing it
    const run2 = startAudit(config(root, { defaultContent: '[]' }));
    await run2.done;
    const rec2 = readRecord(root, 'a.ts');
    assert.equal(rec2.history.length, 2);
    assert.deepEqual(rec2.history.map((h: any) => h.role), ['scout', 'scout']);
  } finally {
    cleanup(root);
  }
});

test('resume reuses reviewed records without calling the model', async () => {
  const root = makeTempProject({ 'a.ts': 'const x = eval(input);\n' });
  try {
    const script: FakeScript = {
      entries: [
        { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
        { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      ],
      defaultContent: '[]',
    };
    const run1 = startAudit(config(root, script));
    const r1 = await run1.done;
    assert.equal(r1.findings.length, 1);
    assert.equal(r1.resumed, 0);

    const rec = readRecord(root, 'a.ts');
    assert.equal(rec.stage, 'reviewed');
    assert.equal(rec.reviewerModel, 'fake-reviewer');
    assert.deepEqual(rec.history.map((h: any) => h.role), ['scout', 'reviewer']);
    assert.equal(rec.findings[0].id, r1.findings[0].id);

    // resume: no model calls, same finding id, no cache-hit skips
    const run2 = startAudit(config(root, { defaultContent: '[]' }, { resume: true }));
    const r2 = await run2.done;
    assert.equal((run2 as any).providers.fake.requests.length, 0);
    assert.equal(r2.resumed, 1);
    assert.equal(r2.findings.length, 1);
    assert.equal(r2.findings[0].id, r1.findings[0].id);
    assert.equal(r2.skipped.filter((s) => s.reason === 'cached').length, 0);
    assert.deepEqual(r2.covered, ['a.ts']);

    // changing the file invalidates the record and the file is scanned again
    writeFile(root, 'a.ts', 'export const safe = 1;\n');
    const run3 = startAudit(config(root, { defaultContent: '[]' }, { resume: true }));
    const r3 = await run3.done;
    assert.equal(r3.resumed, 0);
    assert.equal((run3 as any).providers.fake.requests.length, 1);
    assert.equal(r3.findings.length, 0);
  } finally {
    cleanup(root);
  }
});

test('resume after an interrupted audit only rescans what was not finished', async () => {
  const root = makeTempProject({
    'a.ts': 'export const a = 1;\n',
    'b.ts': 'export const b = 2;\n',
  });
  try {
    // First run: only a.ts gets a record (simulate a partial run).
    const run1 = startAudit(config(root, { defaultContent: '[]' }));
    await run1.done;

    // Pretend b.ts was never recorded and never cached.
    fs.rmSync(path.join(root, '.nu0vo', 'files', 'b.ts.json'), { force: true });
    fs.rmSync(path.join(root, '.nu0vo', 'cache'), { recursive: true, force: true });

    const run2 = startAudit(config(root, { defaultContent: '[]' }, { resume: true }));
    const r2 = await run2.done;
    assert.equal(r2.resumed, 1);
    assert.equal((run2 as any).providers.fake.requests.length, 1);
    assert.deepEqual(r2.covered.sort(), ['a.ts', 'b.ts']);
  } finally {
    cleanup(root);
  }
});
