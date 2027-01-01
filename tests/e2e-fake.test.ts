import test from 'node:test';
import assert from 'node:assert/strict';
import { startAudit } from '../packages/core/src/audit.ts';
import { TOOL_SCHEMAS } from '../packages/core/src/tools/registry.ts';
import type { FakeScript } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, readFile, waitFor, findingJson } from './helpers.ts';

const FIXED = 'export function run(x: string) { return x; }\n';

function makeScript(): FakeScript {
  return {
    entries: [
      {
        match: '[SCOUT] FILE: app.ts',
        turns: [
          { toolCalls: [{ name: 'read_file', arguments: { path: 'app.ts' } }] },
          { content: findingJson('app.ts', 1) },
        ],
      },
      { match: '[SCOUT] FILE: util.ts', turns: [{ content: '[]' }] },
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
          { content: 'fix proposed' },
        ],
      },
    ],
    defaultContent: '[]',
  };
}

test('sub-agent tool list has no approval capability', () => {
  const names = TOOL_SCHEMAS.map((t) => t.name);
  assert.deepEqual(names, ['read_file', 'search', 'request_write_file', 'request_run_command']);
  assert.ok(!names.includes('approve'));
  assert.ok(!names.includes('reject'));
});

test('full flow: scan -> review -> write request -> main approves -> applied', async () => {
  const root = makeTempProject({
    'app.ts': 'export function run(x: string) { return eval(x); }\n',
    'util.ts': 'export const ok = 1;\n',
  });
  try {
    const run = startAudit({
      projectRoot: root,
      providers: { fake: { type: 'fake', script: makeScript() } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
      tokenBudget: 0,
    });

    // wait until the fixer submits its write request
    const req = await waitFor(() => run.listPending()[0]);
    assert.equal(req.kind, 'write_file');
    assert.equal(req.payload.kind, 'write_file');
    if (req.payload.kind === 'write_file') {
      assert.equal(req.payload.path, 'app.ts');
      assert.ok(req.payload.diff.includes('-export function run(x: string) { return eval(x); }'));
      assert.ok(req.payload.diff.includes('+export function run(x: string) { return x; }'));
      assert.equal(req.payload.newContent, FIXED);
    }

    // before approval the file must be unchanged
    assert.equal(readFile(root, 'app.ts'), 'export function run(x: string) { return eval(x); }\n');
    assert.equal(run.currentState, 'awaiting_approval');

    // main agent approves using the exact content hash
    const res = await run.approve(req.id, req.contentHash, 'main-agent');
    assert.equal(res.ok, true);

    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.equal(readFile(root, 'app.ts'), FIXED);

    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].role, 'reviewer');
    assert.equal(report.findings[0].status, 'fix-applied');
    assert.equal(report.findings[0].reviewedBy, 'fake-reviewer');

    assert.equal(report.approvals.length, 1);
    assert.equal(report.approvals[0].status, 'applied');
    assert.equal(report.approvals[0].path, 'app.ts');

    // covered files and no skipped ones for this small project
    assert.deepEqual(report.covered.sort(), ['app.ts', 'util.ts']);
    assert.equal(report.skipped.length, 0);
    assert.ok(report.tokens.input > 0);
  } finally {
    cleanup(root);
  }
});

test('pending approval blocks only its own sub-agent, others continue', async () => {
  const root = makeTempProject({
    'app.ts': 'export function run(x: string) { return eval(x); }\n',
    'db.ts': 'export function query(x: string) { return eval(x); }\n',
  });
  const script: FakeScript = {
    entries: [
      { match: '[SCOUT] FILE: app.ts', turns: [{ content: findingJson('app.ts', 1) }] },
      { match: '[SCOUT] FILE: db.ts', turns: [{ content: findingJson('db.ts', 1) }] },
      { match: '[REVIEWER] FILE: app.ts', turns: [{ content: findingJson('app.ts', 1) }] },
      { match: '[REVIEWER] FILE: db.ts', turns: [{ content: findingJson('db.ts', 1) }] },
      {
        match: '[FIXER] FILE: app.ts',
        turns: [
          { toolCalls: [{ name: 'request_write_file', arguments: { path: 'app.ts', newContent: 'export function run(x: string) { return x; }\n' } }] },
          { content: 'done' },
        ],
      },
      {
        match: '[FIXER] FILE: db.ts',
        turns: [
          { toolCalls: [{ name: 'request_write_file', arguments: { path: 'db.ts', newContent: 'export function query(x: string) { return x; }\n' } }] },
          { content: 'done' },
        ],
      },
    ],
    defaultContent: '[]',
  };

  try {
    const run = startAudit({
      projectRoot: root,
      providers: { fake: { type: 'fake', script } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
      tokenBudget: 0,
    });

    // Both fixers submit requests without waiting for each other.
    const pending = await waitFor(() => {
      const list = run.listPending();
      return list.length >= 2 ? list : null;
    });
    assert.equal(pending.length, 2);

    const appReq = pending.find((r) => r.payload.kind === 'write_file' && r.payload.path === 'app.ts')!;
    const dbReq = pending.find((r) => r.payload.kind === 'write_file' && r.payload.path === 'db.ts')!;

    // Approve app.ts only: db.ts request stays pending and the audit keeps running.
    const res = await run.approve(appReq.id, appReq.contentHash, 'main');
    assert.equal(res.ok, true);

    // app.ts applied, db.ts still pending
    assert.equal(readFile(root, 'app.ts'), 'export function run(x: string) { return x; }\n');
    assert.equal(run.listPending().length, 1);
    assert.equal(run.listPending()[0].id, dbReq.id);

    // now reject db.ts -> audit completes
    const rej = run.reject(dbReq.id, 'not needed', 'main');
    assert.equal(rej.ok, true);

    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.equal(readFile(root, 'db.ts'), 'export function query(x: string) { return eval(x); }\n');

    const statuses = report.approvals.map((a) => a.status).sort();
    assert.deepEqual(statuses, ['applied', 'rejected']);
  } finally {
    cleanup(root);
  }
});
