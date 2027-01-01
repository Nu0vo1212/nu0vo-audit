import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import { StateStore } from '../packages/core/src/state/records.ts';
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

const findingScript: FakeScript = {
  entries: [
    { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
    { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
  ],
  defaultContent: '[]',
};

test('resume reuses a record even when the models changed', async () => {
  const root = makeTempProject({ 'a.ts': 'eval(x);\n' });
  try {
    const run1 = startAudit(config(root, findingScript));
    const r1 = await run1.done;
    assert.equal(r1.findings.length, 1);

    const run2 = startAudit(
      config(root, { defaultContent: '[]' }, {
        resume: true,
        models: {
          scout: { provider: 'fake', model: 'another-scout' },
          reviewer: { provider: 'fake', model: 'another-reviewer' },
          fixer: { provider: 'fake', model: 'another-fixer' },
        },
      }),
    );
    const r2 = await run2.done;
    assert.equal((run2 as any).providers.fake.requests.length, 0);
    assert.equal(r2.resumed, 1);
    assert.equal(r2.findings.length, 1);
    assert.equal(r2.findings[0].id, r1.findings[0].id);

    const rec = JSON.parse(fs.readFileSync(path.join(root, '.nu0vo', 'files', 'a.ts.json'), 'utf8'));
    assert.equal(rec.scoutModel, 'fake-scout', 'provenance of the original analysis is kept');
    const last = rec.history[rec.history.length - 1];
    assert.match(String(last.note), /^resumed/);
    assert.equal(last.model, 'another-reviewer');
  } finally {
    cleanup(root);
  }
});

test('per-file history is never trimmed', () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n' });
  try {
    const store = new StateStore(root);
    const history = Array.from({ length: 120 }, (_, i) => ({
      at: i,
      role: 'scout' as const,
      model: 'm',
      fileHash: 'h',
      findingIds: [],
    }));
    store.writeFileRecord({
      projectId: 'proj_0123456789ab',
      file: 'a.ts',
      fileHash: 'h',
      stage: 'scouted',
      scoutModel: 'm',
      updatedAt: 1,
      findings: [],
      history,
    });
    const back = store.readFileRecord('a.ts');
    assert.ok(back);
    assert.equal(back.history.length, 120);
    assert.equal(back.history[0].at, 0);
    assert.equal(back.history[119].at, 119);
  } finally {
    cleanup(root);
  }
});

test('working scope diffs against the latest snapshot when git is unavailable', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n', 'b.ts': 'export const b = 2;\n' });
  try {
    const run1 = startAudit(config(root, { defaultContent: '[]' }));
    const r1 = await run1.done;
    assert.equal(r1.scopeSource, 'all');
    const snap1 = new StateStore(root).listSnapshots()[0];
    assert.ok(snap1 && snap1.snapshotId.startsWith('snap_'));

    writeFile(root, 'a.ts', 'export const a = 42;\n');
    const run2 = startAudit(config(root, { defaultContent: '[]' }, { scope: { mode: 'working' } }));
    const r2 = await run2.done;
    assert.equal(r2.state, 'completed');
    assert.equal(r2.scopeSource, 'snapshot');
    assert.deepEqual(r2.covered, ['a.ts']);

    // ref accepts a snapshot id: everything that differs from that snapshot
    writeFile(root, 'b.ts', 'export const b = 43;\n');
    const run3 = startAudit(
      config(root, { defaultContent: '[]' }, { scope: { mode: 'ref', ref: snap1.snapshotId } }),
    );
    const r3 = await run3.done;
    assert.equal(r3.scopeSource, 'snapshot');
    assert.deepEqual(r3.covered.sort(), ['a.ts', 'b.ts']);
  } finally {
    cleanup(root);
  }
});

test('working scope without git and without a snapshot covers everything', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n' });
  try {
    const run = startAudit(config(root, { defaultContent: '[]' }, { scope: { mode: 'working' } }));
    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.equal(report.scopeSource, 'all');
    assert.deepEqual(report.covered, ['a.ts']);
  } finally {
    cleanup(root);
  }
});

test('an unknown ref with no git and no snapshot still fails clearly', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n' });
  try {
    const run = startAudit(
      config(root, { defaultContent: '[]' }, { scope: { mode: 'ref', ref: 'origin/main' } }),
    );
    const report = await run.done;
    assert.equal(report.state, 'failed');
    assert.match(report.error ?? '', /is not a local snapshot id/);
  } finally {
    cleanup(root);
  }
});
