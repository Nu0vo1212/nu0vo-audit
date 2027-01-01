import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import { fileHash } from '../packages/core/src/approval/hash.ts';
import type { FakeScript } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, readFile, waitFor } from './helpers.ts';

const TWO_FINDINGS = JSON.stringify([
  {
    file: 'app.ts',
    line: 2,
    severity: 'high',
    category: 'sql-injection',
    title: 'sql injection',
    evidence: 'query(`...${name}`)',
    explanation: 'interpolated query',
    confidence: 0.9,
  },
  {
    file: 'app.ts',
    line: 6,
    severity: 'high',
    category: 'xss',
    title: 'xss',
    evidence: 'innerHTML = html',
    explanation: 'unescaped html',
    confidence: 0.9,
  },
]);

const FIX_SQL = 'export const q = (db: any, n: string) => db.query("select * from u where n=$1", [n]);\n// render\n';
const FIX_BOTH = FIX_SQL + 'export const render = (h: string) => escape(h);\n';

function script(): FakeScript {
  return {
    entries: [
      { match: '[SCOUT] FILE: app.ts', turns: [{ content: TWO_FINDINGS }] },
      { match: '[REVIEWER] FILE: app.ts', turns: [{ content: TWO_FINDINGS }] },
      {
        match: '"category": "sql-injection"',
        turns: [
          {
            toolCalls: [
              {
                name: 'request_write_file',
                arguments: { path: 'app.ts', newContent: FIX_SQL, reason: 'parameterize query' },
              },
            ],
          },
          { content: 'done' },
        ],
      },
      {
        match: '"category": "xss"',
        turns: [
          {
            toolCalls: [
              {
                name: 'request_write_file',
                arguments: { path: 'app.ts', newContent: FIX_BOTH, reason: 'escape html' },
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

test('fixers on the same file are serialized: second fixer builds on the first fix', async () => {
  const root = makeTempProject({
    'app.ts': 'export const q = (db: any, n: string) => db.query(`select * from u where n=${n}`);\n// render\nexport const render = (h: string) => h;\n',
  });
  try {
    const run = startAudit({
      projectRoot: root,
      providers: { fake: { type: 'fake', script: script() } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
      tokenBudget: 0,
    });

    // Only ONE fixer request may be pending at a time for the same file.
    const first = await waitFor(() => {
      const p = run.listPending();
      return p.length > 0 ? p : null;
    });
    assert.equal(first.length, 1);

    const res1 = await run.approve(first[0].id, first[0].contentHash, 'main');
    assert.equal(res1.ok, true);
    assert.equal(readFile(root, 'app.ts'), FIX_SQL);

    // The second fixer starts only after the first apply, and sees the new content.
    const second = await waitFor(() => {
      const p = run.listPending();
      return p.length > 0 ? p : null;
    });
    assert.equal(second.length, 1);
    const payload = second[0].payload;
    assert.equal(payload.kind, 'write_file');
    if (payload.kind === 'write_file') {
      assert.equal(payload.oldContent, FIX_SQL);
      assert.equal(payload.baseFileHash, fileHash(path.join(root, 'app.ts')));
    }

    const res2 = await run.approve(second[0].id, second[0].contentHash, 'main');
    assert.equal(res2.ok, true);

    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.equal(readFile(root, 'app.ts'), FIX_BOTH);
    assert.equal(report.approvals.filter((a) => a.status === 'applied').length, 2);
  } finally {
    cleanup(root);
  }
});

test('request_write_file refuses when the file changed after the fixer read it', async () => {
  const root = makeTempProject({ 'app.ts': 'old content\n' });
  try {
    const run = startAudit({
      projectRoot: root,
      providers: { fake: { type: 'fake', script: { defaultContent: '[]' } } },
      models: {
        scout: { provider: 'fake', model: 's' },
        reviewer: { provider: 'fake', model: 'r' },
        fixer: { provider: 'fake', model: 'f' },
      },
      tokenBudget: 0,
    });
    // finish the audit so it does not interfere
    await run.done;

    const { executeTool } = await import('../packages/core/src/tools/registry.ts');
    const { ApprovalQueue } = await import('../packages/core/src/approval/queue.ts');
    const { AuditLogger } = await import('../packages/core/src/logger.ts');

    const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 't.jsonl'));
    const queue = new ApprovalQueue({
      auditId: 'aud_x',
      logger,
      timeoutMs: 1000,
      apply: async () => ({ kind: 'applied', message: 'x' }),
    });
    const ctx = {
      root,
      auditId: 'aud_x',
      agentId: 'a1',
      role: 'fixer' as const,
      queue,
      logger,
      commandTimeoutMs: 1000,
      targetFile: 'app.ts',
      expectedFileHash: fileHash(path.join(root, 'app.ts')) ?? '',
    };

    // external change after the fixer read the file
    fs.writeFileSync(path.join(root, 'app.ts'), 'changed externally\n', 'utf8');

    const out = await executeTool('request_write_file', { path: 'app.ts', newContent: 'new\n' }, ctx);
    assert.match(out, /^ERROR: .*changed since it was read/);
    assert.equal(queue.all().length, 0);
  } finally {
    cleanup(root);
  }
});
