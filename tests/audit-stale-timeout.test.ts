import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import type { FakeScript } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, readFile, waitFor, findingJson } from './helpers.ts';

const FIXED = 'export function run(x: string) { return x; }\n';

function fixScript(): FakeScript {
  return {
    entries: [
      { match: '[SCOUT] FILE: app.ts', turns: [{ content: findingJson('app.ts', 1) }] },
      { match: '[REVIEWER] FILE: app.ts', turns: [{ content: findingJson('app.ts', 1) }] },
      {
        match: '[FIXER] FILE: app.ts',
        turns: [
          {
            toolCalls: [
              {
                name: 'request_write_file',
                arguments: { path: 'app.ts', newContent: FIXED, reason: 'remove eval' },
              },
            ],
          },
          { content: 'done' },
        ],
      },
    ],
    defaultContent: '[]',
  };
}

function baseConfig(root: string, script: FakeScript, extra: Record<string, unknown> = {}) {
  return {
    projectRoot: root,
    providers: { fake: { type: 'fake' as const, script } },
    models: {
      scout: { provider: 'fake', model: 'fake-scout' },
      reviewer: { provider: 'fake', model: 'fake-reviewer' },
      fixer: { provider: 'fake', model: 'fake-fixer' },
    },
    tokenBudget: 0,
    ...extra,
  };
}

test('audit-level stale approval: external edit invalidates approval and audit completes', async () => {
  const root = makeTempProject({ 'app.ts': 'export function run(x: string) { return eval(x); }\n' });
  try {
    const run = startAudit(baseConfig(root, fixScript()));
    const req = await waitFor(() => run.listPending()[0]);

    // external edit after the request was submitted
    fs.writeFileSync(path.join(root, 'app.ts'), '// edited externally\n', 'utf8');

    const res = await run.approve(req.id, req.contentHash, 'main');
    assert.equal(res.ok, false);
    assert.equal((res as any).error, 'stale');

    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.equal(readFile(root, 'app.ts'), '// edited externally\n');
    assert.equal(report.approvals[0].status, 'stale');
    assert.equal(report.findings[0].status, 'fix-rejected');
  } finally {
    cleanup(root);
  }
});

test('audit-level timeout: pending approval expires and is treated as rejected', async () => {
  const root = makeTempProject({ 'app.ts': 'export function run(x: string) { return eval(x); }\n' });
  try {
    const run = startAudit(baseConfig(root, fixScript(), { approvalTimeoutMs: 80 }));
    const req = await waitFor(() => run.listPending()[0]);

    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.equal(report.approvals[0].status, 'expired');
    assert.equal(report.findings[0].status, 'fix-rejected');
    assert.equal(readFile(root, 'app.ts'), 'export function run(x: string) { return eval(x); }\n');
    assert.equal(run.queue.get(req.id)?.status, 'expired');
  } finally {
    cleanup(root);
  }
});
