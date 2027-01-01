import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ApprovalQueue } from '../packages/core/src/approval/queue.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { startAudit } from '../packages/core/src/audit.ts';
import { contentHashFor } from '../packages/core/src/approval/hash.ts';
import type { FakeScript } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, readFile, waitFor } from './helpers.ts';

test('approve past the deadline is rejected even if the timer has not fired yet', async () => {
  const root = makeTempProject({ 'a.txt': 'hello\n' });
  try {
    const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 'q.jsonl'));
    let applied = 0;
    const queue = new ApprovalQueue({
      auditId: 'aud_q',
      logger,
      timeoutMs: 40,
      apply: async () => {
        applied++;
        return { kind: 'applied', message: 'ok' };
      },
    });
    const { request, decision } = await queue.submit({
      agentId: 'a1',
      role: 'fixer',
      kind: 'write_file',
      payload: {
        kind: 'write_file',
        path: 'a.txt',
        baseFileHash: '',
        oldContent: 'hello\n',
        newContent: 'bye\n',
        diff: '-hello\n+bye\n',
      },
    });
    assert.equal(request.contentHash, contentHashFor(request.payload));

    // Block the event loop past the deadline so the timeout timer cannot run.
    const until = Date.now() + 80;
    while (Date.now() < until) {
      /* spin */
    }

    const res = await queue.approve(request.id, request.contentHash, 'main');
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error, 'expired');
    assert.equal(applied, 0);
    assert.equal(queue.get(request.id)?.status, 'expired');
    const dec = await decision;
    assert.equal(dec.status, 'expired');
  } finally {
    cleanup(root);
  }
});

const FINDING = {
  file: 'app.ts',
  line: 1,
  severity: 'high',
  category: 'eval',
  title: 'eval usage',
  evidence: 'eval(x)',
  explanation: 'code injection',
  confidence: 0.9,
};

function slowScript(): FakeScript {
  return {
    entries: [
      {
        match: '[SCOUT] FILE: app.ts',
        turns: [{ content: JSON.stringify([FINDING]) }],
      },
      { match: '[REVIEWER] FILE: app.ts', turns: [{ content: JSON.stringify([FINDING]) }] },
      {
        match: '[FIXER] FILE: app.ts',
        turns: [
          {
            toolCalls: [
              {
                name: 'request_write_file',
                arguments: { path: 'app.ts', newContent: 'export const x = 1;\n', reason: 'remove eval' },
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

test('cancel rejects pending approvals and ends the audit as cancelled', async () => {
  const root = makeTempProject({ 'app.ts': 'export const x = eval(y);\n' });
  try {
    const run = startAudit({
      projectRoot: root,
      providers: { fake: { type: 'fake', script: slowScript() } },
      models: {
        scout: { provider: 'fake', model: 's' },
        reviewer: { provider: 'fake', model: 'r' },
        fixer: { provider: 'fake', model: 'f' },
      },
      tokenBudget: 0,
      approvalTimeoutMs: 60_000,
    });

    const pending = await waitFor(() => {
      const p = run.listPending();
      return p.length > 0 ? p : null;
    });
    assert.equal(pending.length, 1);

    run.cancel();
    assert.equal(run.currentState, 'cancelled');

    const report = await run.done;
    assert.equal(report.state, 'cancelled');
    assert.equal(run.listPending().length, 0);
    // the file must not have been modified
    assert.equal(readFile(root, 'app.ts'), 'export const x = eval(y);\n');
    assert.ok(report.approvals.some((a) => a.status === 'rejected'));
  } finally {
    cleanup(root);
  }
});

test('revert restores the finding status to open', async () => {
  const root = makeTempProject({ 'app.ts': 'export const x = eval(y);\n' });
  try {
    const run = startAudit({
      projectRoot: root,
      providers: { fake: { type: 'fake', script: slowScript() } },
      models: {
        scout: { provider: 'fake', model: 's' },
        reviewer: { provider: 'fake', model: 'r' },
        fixer: { provider: 'fake', model: 'f' },
      },
      tokenBudget: 0,
    });

    const pending = await waitFor(() => {
      const p = run.listPending();
      return p.length > 0 ? p : null;
    });
    const res = await run.approve(pending[0].id, pending[0].contentHash, 'main');
    assert.equal(res.ok, true);

    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.equal(run.getFindings().findings[0].status, 'fix-applied');

    const rev = run.revert(pending[0].id);
    assert.equal(rev.ok, true);
    assert.equal(run.getFindings().findings[0].status, 'open');
    assert.equal(readFile(root, 'app.ts'), 'export const x = eval(y);\n');
  } finally {
    cleanup(root);
  }
});
