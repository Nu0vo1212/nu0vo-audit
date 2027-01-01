import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import { McpServer } from '../packages/mcp/src/server.ts';
import type { AuditConfig, FakeScript } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject, readFile, waitFor, writeFile } from './helpers.ts';

const SMALL_FILE = 'export function run(x: string) { return eval(x); }\n';

/** A proposal that adds 60 lines — well above the default 40-line gate. */
function bigRewrite(extra = 60): string {
  const lines = ['export function run(x: string) {', '  if (typeof x !== "string") throw new Error("bad input");'];
  for (let i = 0; i < extra; i++) lines.push(`  // guard ${i}`);
  lines.push('  return Number(x);', '}', '');
  return lines.join('\n');
}

const SMALL_FIX = 'export function run(x: string) { return Number(x); }\n';

function auditScript(fixerTurns: FakeScript['entries'] = []): FakeScript {
  return {
    entries: [
      { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      ...fixerTurns,
    ],
    defaultContent: '[]',
  };
}

function config(root: string, script: FakeScript, extra: Partial<AuditConfig> = {}): AuditConfig {
  return {
    projectRoot: root,
    providers: { fake: { type: 'fake', script } },
    models: {
      scout: { provider: 'fake', model: 'fake-scout' },
      reviewer: { provider: 'fake', model: 'fake-reviewer' },
      fixer: { provider: 'fake', model: 'fake-fixer' },
    },
    maxFixFindings: 1,
    ...extra,
  };
}

const bigFixerTurn = {
  match: '[FIXER] FILE: a.ts',
  turns: [
    {
      toolCalls: [
        {
          name: 'request_write_file',
          arguments: { path: 'a.ts', newContent: bigRewrite(), reason: 'replace eval with strict number parsing' },
        },
      ],
    },
    { content: 'proposed a rewrite' },
  ],
};

test('a fix above the size gate becomes a user decision, not an approval', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const run = startAudit(config(root, auditScript([bigFixerTurn])));
    const report = await run.done;

    assert.equal(report.state, 'completed');
    assert.equal(report.decisions.length, 1);
    const dec = report.decisions[0];
    assert.equal(dec.status, 'pending');
    assert.equal(dec.file, 'a.ts');
    assert.equal(dec.problem.title, 'use of eval');
    assert.equal(dec.problem.severity, 'high');
    assert.ok(dec.changeSize.lines > 40, `expected a large change, got ${dec.changeSize.lines}`);
    assert.equal(dec.changeSize.added + dec.changeSize.removed, dec.changeSize.lines);
    assert.match(dec.changeContent, /^\+\+\+ a\.ts/m);
    assert.match(dec.changeContent, /^\+.*guard 0/m);
    assert.match(dec.reason, /strict number parsing/);
    // the owner gets told why this is theirs to decide, and what they may answer
    assert.equal(dec.gate?.trigger, 'size');
    assert.equal(dec.gate?.limitLines, 40);
    assert.equal(dec.gate?.lines, dec.changeSize.lines);
    assert.deepEqual(dec.options, ['apply', 'skip', 'custom']);

    // nothing went to the approval queue, and the file is untouched
    assert.equal(run.listPending().length, 0);
    assert.equal(readFile(root, 'a.ts'), SMALL_FILE);
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].status, 'needs-user');
    assert.equal(run.snapshot().progress.pendingDecisions, 1);

    // the fixer was told the proposal was deferred, not rejected
    const reqs = (run as any).providers.fake.requests as { messages: { role: string; content: string }[] }[];
    const toolMsg = reqs
      .flatMap((r) => r.messages)
      .find((m) => m.role === 'tool' && m.content.startsWith('DEFERRED TO USER'));
    assert.ok(toolMsg, 'fixer receives a DEFERRED TO USER message');
    assert.match(toolMsg!.content, new RegExp(dec.id));
  } finally {
    cleanup(root);
  }
});

test('decide apply writes the proposed change through the normal approval path', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const run = startAudit(config(root, auditScript([bigFixerTurn])));
    const report = await run.done;
    const dec = report.decisions[0];

    const res = await run.decide(dec.id, 'apply');
    assert.equal(res.ok, true);
    assert.equal(res.status, 'applied');
    assert.ok(res.approvalId);
    assert.equal(readFile(root, 'a.ts'), bigRewrite());
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].status, 'fix-applied');

    const after = run.buildReport().decisions[0];
    assert.equal(after.status, 'applied');
    assert.equal(after.approvalId, res.approvalId);
    assert.equal(run.snapshot().progress.pendingDecisions, 0);

    // a decision is answered once
    const again = await run.decide(dec.id, 'skip');
    assert.equal(again.ok, false);
    assert.equal(again.error, 'not_pending');
  } finally {
    cleanup(root);
  }
});

test('decide skip leaves the code untouched', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const run = startAudit(config(root, auditScript([bigFixerTurn])));
    const report = await run.done;
    const res = await run.decide(report.decisions[0].id, 'skip', 'not now');
    assert.equal(res.ok, true);
    assert.equal(res.status, 'skipped');
    assert.equal(readFile(root, 'a.ts'), SMALL_FILE);
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].status, 'fix-rejected');
    assert.equal(run.buildReport().decisions[0].userNote, 'not now');
  } finally {
    cleanup(root);
  }
});

test('decide custom re-runs the fixer with the owner instructions and applies a small revision', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  const script = auditScript([
    {
      match: '[FIXER] FILE: a.ts',
      turns: [
        {
          toolCalls: [
            {
              name: 'request_write_file',
              arguments: { path: 'a.ts', newContent: bigRewrite(), reason: 'big rewrite' },
            },
          ],
        },
        { content: 'proposed a rewrite, deferred to the user' },
        {
          toolCalls: [
            {
              name: 'request_write_file',
              arguments: { path: 'a.ts', newContent: SMALL_FIX, reason: 'smaller fix per owner note' },
            },
          ],
        },
        { content: 'done' },
      ],
    },
  ]);
  try {
    const run = startAudit(config(root, script));
    const report = await run.done;
    const dec = report.decisions[0];

    const res = await run.decide(dec.id, 'custom', 'keep it minimal: Number(x), no comments');
    assert.equal(res.ok, true);
    assert.equal(readFile(root, 'a.ts'), SMALL_FIX);
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].status, 'fix-applied');

    const after = run.buildReport().decisions[0];
    assert.equal(after.status, 'custom');
    assert.match(String(after.userNote), /keep it minimal/);

    const reqs = (run as any).providers.fake.requests as { messages: { content: string }[] }[];
    const last = reqs[reqs.length - 1];
    assert.ok(
      last.messages.some((m) => m.content.includes('USER INSTRUCTIONS') && m.content.includes('keep it minimal')),
      'the owner instructions reach the fixer prompt',
    );
  } finally {
    cleanup(root);
  }
});

test('custom without a note is refused', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const run = startAudit(config(root, auditScript([bigFixerTurn])));
    const report = await run.done;
    const res = await run.decide(report.decisions[0].id, 'custom', '   ');
    assert.equal(res.ok, false);
    assert.equal(res.error, 'note_required');
    assert.equal(run.buildReport().decisions[0].status, 'pending');
  } finally {
    cleanup(root);
  }
});

test('escalateApproval turns a pending approval into a user decision', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    // gate disabled: the proposal goes to the approval queue and waits there
    const run = startAudit(config(root, auditScript([bigFixerTurn]), { userDecisionLines: 0 }));
    const pending = await waitFor(() => run.listPending()[0]);
    assert.equal(pending.kind, 'write_file');
    assert.equal(run.decisions.length, 0);

    const esc = await run.escalateApproval(pending.id, 'too big for me to approve alone');
    assert.equal(esc.ok, true);
    const report = await run.done;
    assert.equal(report.state, 'completed');

    const dec = report.decisions[0];
    assert.equal(dec.id, esc.decisionId);
    assert.equal(dec.status, 'pending');
    assert.ok(dec.changeSize.lines > 40);
    assert.equal(dec.problem.title, 'use of eval');
    assert.equal(run.getFindings({ file: 'a.ts' }).findings[0].status, 'needs-user');
    assert.equal(readFile(root, 'a.ts'), SMALL_FILE);

    // the owner can still apply it
    const applied = await run.decide(dec.id, 'apply');
    assert.equal(applied.ok, true);
    assert.equal(readFile(root, 'a.ts'), bigRewrite());
  } finally {
    cleanup(root);
  }
});

test('small fixes still go straight to the approval queue', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const run = startAudit(
      config(root, auditScript([
        {
          match: '[FIXER] FILE: a.ts',
          turns: [
            {
              toolCalls: [
                { name: 'request_write_file', arguments: { path: 'a.ts', newContent: SMALL_FIX } },
              ],
            },
            { content: 'done' },
          ],
        },
      ])),
    );
    const pending = await waitFor(() => run.listPending()[0]);
    assert.equal(run.decisions.length, 0);
    const res = await run.approve(pending.id, pending.contentHash, 'main-agent');
    assert.equal(res.ok, true);
    await run.done;
    assert.equal(readFile(root, 'a.ts'), SMALL_FIX);
  } finally {
    cleanup(root);
  }
});

test('MCP: list_decisions, decide_fix and escalate_fix', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const server = new McpServer();
    const call = async (name: string, args: Record<string, unknown>) => {
      const res = await server.handle({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name, arguments: args },
      });
      const text = (res?.result as any).content[0].text as string;
      return JSON.parse(text);
    };

    const started = await call('start_audit', {
      root,
      waitMs: 4000,
      maxFixFindings: 1,
      providers: { fake: { type: 'fake', script: auditScript([bigFixerTurn]) } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
    });
    assert.equal(started.status.state, 'completed');
    assert.equal(started.status.progress.pendingDecisions, 1);

    const list = await call('list_decisions', { auditId: started.auditId, status: 'pending' });
    assert.equal(list.decisions.length, 1);
    const dec = list.decisions[0];
    for (const field of ['problem', 'changeSize', 'changeContent', 'reason']) {
      assert.ok(dec[field] !== undefined, `decision must carry ${field}`);
    }

    const applied = await call('decide_fix', { auditId: started.auditId, decisionId: dec.id, choice: 'apply' });
    assert.equal(applied.ok, true);
    assert.equal(readFile(root, 'a.ts'), bigRewrite());

    const empty = await call('list_decisions', { auditId: started.auditId, status: 'pending' });
    assert.equal(empty.decisions.length, 0);
  } finally {
    cleanup(root);
  }
});

test('MCP: escalate_fix hands a pending approval to the user', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const server = new McpServer();
    const call = async (name: string, args: Record<string, unknown>) => {
      const res = await server.handle({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name, arguments: args },
      });
      return JSON.parse((res?.result as any).content[0].text as string);
    };

    const started = await call('start_audit', {
      root,
      maxFixFindings: 1,
      userDecisionLines: 0,
      providers: { fake: { type: 'fake', script: auditScript([bigFixerTurn]) } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
    });
    const auditId = started.auditId;

    // wait for the write approval to show up
    let pending: any;
    for (let i = 0; i < 300 && !pending; i++) {
      const res = await call('list_pending', { auditId });
      pending = res.requests[0];
      if (!pending) await new Promise((r) => setTimeout(r, 10));
    }
    assert.ok(pending, 'a write approval should be pending');

    const esc = await call('escalate_fix', { auditId, requestId: pending.id });
    assert.equal(esc.ok, true);
    assert.ok(esc.decisionId);

    const list = await call('list_decisions', { auditId });
    assert.equal(list.decisions.length, 1);
    assert.equal(list.decisions[0].id, esc.decisionId);

    const skipped = await call('decide_fix', { auditId, decisionId: esc.decisionId, choice: 'skip' });
    assert.equal(skipped.ok, true);
    assert.equal(readFile(root, 'a.ts'), SMALL_FILE);
  } finally {
    cleanup(root);
  }
});

test('the gate can be raised so the same change is approved directly', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const run = startAudit(config(root, auditScript([bigFixerTurn]), { userDecisionLines: 500 }));
    const pending = await waitFor(() => run.listPending()[0]);
    assert.equal(run.decisions.length, 0);
    assert.ok(pending.payload.kind === 'write_file');
    const lines = pending.payload.diff.split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).length;
    assert.ok(lines > 40);
    const res = await run.approve(pending.id, pending.contentHash, 'main-agent');
    assert.equal(res.ok, true);
    await run.done;
    assert.equal(readFile(root, 'a.ts'), bigRewrite());
    assert.equal(fs.existsSync(path.join(root, '.nu0vo', 'files', 'a.ts.json')), true);
  } finally {
    cleanup(root);
  }
});
