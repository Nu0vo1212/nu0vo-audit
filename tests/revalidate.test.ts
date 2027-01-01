import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import { FakeProvider } from '../packages/core/src/provider/index.ts';
import type { AuditConfig, FakeScript } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject, writeFile } from './helpers.ts';

function config(root: string, script: FakeScript): AuditConfig {
  return {
    projectRoot: root,
    providers: { fake: { type: 'fake', script } },
    models: {
      scout: { provider: 'fake', model: 'fake-scout' },
      reviewer: { provider: 'fake', model: 'fake-reviewer' },
      fixer: { provider: 'fake', model: 'fake-fixer' },
    },
    maxFixFindings: 0,
  };
}

function swapScript(run: unknown, script: FakeScript): void {
  (run as any).providers.fake = new FakeProvider('fake', script);
}

test('revalidate marks findings confirmed, fixed and false-positive', async () => {
  const root = makeTempProject({ 'a.ts': 'eval(x);\n', 'b.ts': 'eval(y);\n' });
  try {
    const auditScript: FakeScript = {
      entries: [
        { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
        { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
        { match: '[SCOUT] FILE: b.ts', turns: [{ content: findingJson('b.ts', 1) }] },
        { match: '[REVIEWER] FILE: b.ts', turns: [{ content: findingJson('b.ts', 1) }] },
      ],
      defaultContent: '[]',
    };
    const run = startAudit(config(root, auditScript));
    const report = await run.done;
    assert.equal(report.findings.length, 2);

    // b.ts is fixed on disk; the reviewer still reports a.ts and nothing else
    writeFile(root, 'b.ts', 'export const safe = 1;\n');
    swapScript(run, {
      entries: [{ match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] }],
      defaultContent: '[]',
    });

    const res1 = await run.revalidate();
    assert.deepEqual(res1, { checked: 2, confirmed: 1, falsePositive: 0, fixed: 1, errors: 0 });
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].verdict, 'confirmed');
    assert.equal(run.getFindings({ file: 'b.ts' }).findings[0].verdict, 'fixed');
    assert.equal(run.snapshot().verdicts.confirmed, 1);
    assert.equal(run.snapshot().verdicts.fixed, 1);

    // a.ts unchanged and no longer reported → false-positive
    swapScript(run, { defaultContent: '[]' });
    const res2 = await run.revalidate({ file: 'a.ts' });
    assert.deepEqual(res2, { checked: 1, confirmed: 0, falsePositive: 1, fixed: 0, errors: 0 });
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].verdict, 'false-positive');

    // verdicts land in the per-file record
    const rec = JSON.parse(fs.readFileSync(path.join(root, '.nu0vo', 'files', 'a.ts.json'), 'utf8'));
    assert.equal(rec.findings[0].verdict, 'false-positive');
    assert.ok(typeof rec.findings[0].revalidatedAt === 'number');
  } finally {
    cleanup(root);
  }
});

test('revalidate refuses to run while the audit is still in flight', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n' });
  try {
    const run = startAudit(config(root, { defaultContent: '[]' }));
    await assert.rejects(() => run.revalidate(), /still running/);
    await run.done;
  } finally {
    cleanup(root);
  }
});
