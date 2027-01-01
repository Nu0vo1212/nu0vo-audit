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

function swapScript(run: unknown, script: FakeScript): FakeProvider {
  const provider = new FakeProvider('fake', script);
  (run as any).providers.fake = provider;
  return provider;
}

function auditScript(): FakeScript {
  return {
    entries: [
      { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      { match: '[SCOUT] FILE: b.ts', turns: [{ content: findingJson('b.ts', 1) }] },
      { match: '[REVIEWER] FILE: b.ts', turns: [{ content: findingJson('b.ts', 1) }] },
    ],
    defaultContent: '[]',
  };
}

test('revalidate marks findings confirmed, fixed and false-positive', async () => {
  const root = makeTempProject({ 'a.ts': 'eval(x);\n', 'b.ts': 'eval(y);\n' });
  try {
    const run = startAudit(config(root, auditScript()));
    const report = await run.done;
    assert.equal(report.findings.length, 2);

    // b.ts is fixed on disk; the reviewer still reports a.ts and nothing else
    writeFile(root, 'b.ts', 'export const safe = 1;\n');
    swapScript(run, {
      entries: [{ match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] }],
      defaultContent: '[]',
    });

    const res1 = await run.revalidate();
    assert.deepEqual(res1, { checked: 2, confirmed: 1, falsePositive: 0, fixed: 1, cached: 0, errors: 0 });
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].verdict, 'confirmed');
    assert.equal(run.getFindings({ file: 'b.ts' }).findings[0].verdict, 'fixed');
    assert.equal(run.snapshot().verdicts.confirmed, 1);
    assert.equal(run.snapshot().verdicts.fixed, 1);

    // a.ts unchanged and no longer reported → false-positive (fresh check, cache cleared)
    fs.rmSync(path.join(root, '.nu0vo', 'revalidations'), { recursive: true, force: true });
    swapScript(run, { defaultContent: '[]' });
    const res2 = await run.revalidate({ file: 'a.ts' });
    assert.deepEqual(res2, { checked: 1, confirmed: 0, falsePositive: 1, fixed: 0, cached: 0, errors: 0 });
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].verdict, 'false-positive');

    // verdicts land in the per-file record
    const rec = JSON.parse(fs.readFileSync(path.join(root, '.nu0vo', 'files', 'a.ts.json'), 'utf8'));
    assert.equal(rec.findings[0].verdict, 'false-positive');
    assert.ok(typeof rec.findings[0].revalidatedAt === 'number');
  } finally {
    cleanup(root);
  }
});

test('a repeated revalidate is answered from cache without calling the model', async () => {
  const root = makeTempProject({ 'a.ts': 'eval(x);\n' });
  try {
    const run = startAudit(config(root, auditScript()));
    await run.done;

    swapScript(run, { defaultContent: '[]' });
    const first = await run.revalidate();
    assert.equal(first.cached, 0);
    assert.equal(first.falsePositive, 1);

    const provider = swapScript(run, { defaultContent: '[]' });
    const second = await run.revalidate();
    assert.deepEqual(second, { checked: 1, confirmed: 0, falsePositive: 1, fixed: 0, cached: 1, errors: 0 });
    assert.equal(provider.requests.length, 0);

    // changing the file invalidates the cached answer
    writeFile(root, 'a.ts', 'export const safe = 1;\n');
    const third = await run.revalidate();
    assert.equal(third.cached, 0);
    assert.equal(third.fixed, 1);
  } finally {
    cleanup(root);
  }
});

test('revalidate matches by finding id, and never guesses on a different finding', async () => {
  const root = makeTempProject({ 'a.ts': 'eval(x);\n' });
  try {
    const run = startAudit(config(root, auditScript()));
    const report = await run.done;
    const id = report.findings[0].id;

    // reviewer rewords the title but echoes the id → still the same finding
    swapScript(run, {
      entries: [
        {
          match: '[REVIEWER] FILE: a.ts',
          turns: [
            {
              content: JSON.stringify([
                {
                  id,
                  file: 'a.ts',
                  line: 1,
                  severity: 'critical',
                  category: 'code-injection',
                  title: 'arbitrary code execution through eval',
                  evidence: 'eval(x)',
                  explanation: 'still reachable',
                  confidence: 0.95,
                },
              ]),
            },
          ],
        },
      ],
      defaultContent: '[]',
    });
    const res = await run.revalidate();
    assert.equal(res.confirmed, 1);
    const f = run.getFindings({ file: 'a.ts' }).findings[0];
    assert.equal(f.verdict, 'confirmed');
    assert.equal(f.severity, 'critical');
    assert.equal(f.id, id);

    // a different finding on the same line and category without the id is not matched
    swapScript(run, {
      entries: [
        {
          match: '[REVIEWER] FILE: a.ts',
          turns: [
            {
              content: JSON.stringify([
                {
                  file: 'a.ts',
                  line: 1,
                  severity: 'high',
                  category: 'code-injection',
                  title: 'a completely different issue',
                  evidence: 'x',
                  explanation: 'y',
                  confidence: 0.6,
                },
              ]),
            },
          ],
        },
      ],
      defaultContent: '[]',
    });
    const res2 = await run.revalidate();
    assert.equal(res2.confirmed, 0);
    assert.equal(res2.falsePositive, 1);
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].verdict, 'false-positive');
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
