import test from 'node:test';
import assert from 'node:assert/strict';
import { startAudit } from '../packages/core/src/audit.ts';
import type { FakeScript } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, writeFile } from './helpers.ts';

function makeScript(): FakeScript {
  return {
    entries: [
      { match: '[SCOUT] FILE: a.ts', turns: [{ content: '[]' }] },
      { match: '[SCOUT] FILE: b.ts', turns: [{ content: '[]' }] },
      { match: '[SCOUT] FILE: c.ts', turns: [{ content: '[]' }] },
    ],
    defaultContent: '[]',
  };
}

function makeConfig(root: string, script: FakeScript, tokenBudget = 0) {
  return {
    projectRoot: root,
    providers: { fake: { type: 'fake' as const, script } },
    models: {
      scout: { provider: 'fake', model: 'fake-scout' },
      reviewer: { provider: 'fake', model: 'fake-reviewer' },
      fixer: { provider: 'fake', model: 'fake-fixer' },
    },
    tokenBudget,
  };
}

test('files skipped due to token budget are listed in the report', async () => {
  const root = makeTempProject({
    'a.ts': 'export const a = 1;\n',
    'b.ts': 'export const b = 2;\n',
    'c.ts': 'export const c = 3;\n',
  });
  try {
    const script = makeScript();
    // fake usage = 120 tokens per call; estimate per file = 500
    // budget 600 -> first file passes (0+500<=600), then used=120 -> 120+500>600 -> rest skipped
    const run = startAudit(makeConfig(root, script, 600));
    const report = await run.done;

    assert.equal(report.state, 'completed');
    assert.equal(report.covered.length, 1);
    const budgetSkips = report.skipped.filter((s) => s.reason === 'budget');
    assert.equal(budgetSkips.length, 2);
    assert.ok(report.budget.used > 0);

    const status = run.snapshot();
    assert.equal(status.skippedSummary.budget, 2);
  } finally {
    cleanup(root);
  }
});

test('second audit reuses cache and only re-scans changed file and its importers', async () => {
  const root = makeTempProject({
    'a.ts': "import { b } from './b.ts';\nexport const a = b + 1;\n",
    'b.ts': 'export const b = 1;\n',
  });
  try {
    // First audit: both files scanned
    const script1 = makeScript();
    const run1 = startAudit(makeConfig(root, script1));
    const report1 = await run1.done;
    assert.equal(report1.state, 'completed');
    assert.equal(report1.covered.length, 2);
    const provider1 = (run1 as any).providers.fake;
    assert.equal(provider1.requests.length, 2);
    assert.equal(report1.skipped.filter((s) => s.reason === 'cached').length, 0);

    // Second audit: everything cached
    const script2 = makeScript();
    const run2 = startAudit(makeConfig(root, script2));
    const report2 = await run2.done;
    const provider2 = (run2 as any).providers.fake;
    assert.equal(provider2.requests.length, 0);
    assert.equal(report2.skipped.filter((s) => s.reason === 'cached').length, 2);

    // Change b.ts: b.ts is rescanned, and a.ts (which imports b.ts) is rescanned too
    writeFile(root, 'b.ts', 'export const b = 2;\n');
    const script3 = makeScript();
    const run3 = startAudit(makeConfig(root, script3));
    const report3 = await run3.done;
    const provider3 = (run3 as any).providers.fake;
    assert.equal(provider3.requests.length, 2);
    assert.equal(report3.skipped.filter((s) => s.reason === 'cached').length, 0);
  } finally {
    cleanup(root);
  }
});
