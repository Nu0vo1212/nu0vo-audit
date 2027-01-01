import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import { redact, shannonEntropy } from '../packages/core/src/sandbox/redact.ts';
import { buildNeighborContext, exportedNames } from '../packages/core/src/risk/context.ts';
import { buildDeps } from '../packages/core/src/risk/deps.ts';
import { executeTool } from '../packages/core/src/tools/registry.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import type { AuditConfig, FakeScript } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, readFile } from './helpers.ts';

test('redact masks high-entropy secrets and keeps code readable', () => {
  const secret = 'kQ9xZ2mP7vL4nR8sT1wY6bC3fH5jD0gA2eU7iO4p';
  assert.ok(shannonEntropy(secret) > 4.4, `fixture entropy ${shannonEntropy(secret)}`);
  const out = redact(`const clientSecretValue = "${secret}";`);
  assert.match(out.text, /\[REDACTED:high-entropy\]/);
  assert.ok(!out.text.includes(secret));
  assert.ok(out.hits.some((h) => h.kind === 'high-entropy'));

  // ordinary code survives
  const code = [
    'export function computeInvoiceTotal(items: Item[]): number {',
    '  const subtotal = items.reduce((sum, item) => sum + item.price * item.quantity, 0);',
    '  return subtotal;',
    '}',
  ].join('\n');
  const kept = redact(code);
  assert.equal(kept.text, code);
  assert.equal(kept.hits.length, 0);

  // long hex digests (git shas, file hashes) stay readable
  const digest = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const hexOut = redact(`sha256 = "${digest}"`);
  assert.ok(hexOut.text.includes(digest), 'hex digests are not treated as secrets');
});

test('cross-file context lists exports, imports and importer call sites', () => {
  const root = makeTempProject({
    'auth.ts': 'export function requireUser(req) { return req.user; }\n',
    'db.ts': 'export function query(sql) { return run(sql); }\nexport const pool = {};\n',
    'route.ts': [
      "import { requireUser } from './auth.ts';",
      "import { query } from './db.ts';",
      'export function handler(req) {',
      '  const user = requireUser(req);',
      "  return query('select * from t where id = ' + user.id);",
      '}',
      '',
    ].join('\n'),
  });
  try {
    const files = ['auth.ts', 'db.ts', 'route.ts'];
    const graph = buildDeps(root, files);
    const routeCtx = buildNeighborContext(root, graph, 'route.ts', readFile(root, 'route.ts'));
    assert.match(routeCtx, /CROSS-FILE CONTEXT/);
    assert.match(routeCtx, /exported symbols: handler/);
    assert.match(routeCtx, /auth\.ts \(exports: requireUser\)/);
    assert.match(routeCtx, /db\.ts \(exports: query, pool\)/);

    const authCtx = buildNeighborContext(root, graph, 'auth.ts', readFile(root, 'auth.ts'));
    assert.match(authCtx, /imported by/);
    assert.match(authCtx, /route\.ts/);
    assert.match(authCtx, /const user = requireUser\(req\);/);

    assert.equal(buildNeighborContext(root, graph, 'lonely.ts', 'export const x = 1;\n'), '');
    assert.deepEqual(exportedNames('export const a = 1;\nexport function b() {}\nexport { c, d as e };').sort(), [
      'a',
      'b',
      'c',
      'e',
    ]);
  } finally {
    cleanup(root);
  }
});

test('the scout and reviewer prompts carry the cross-file context', async () => {
  const root = makeTempProject({
    'auth.ts': 'export function requireUser(req) { return req.user; }\n',
    'route.ts': [
      "import { requireUser } from './auth.ts';",
      'export function handler(req) {',
      '  const user = requireUser(req);',
      '  return eval(user.input);',
      '}',
      '',
    ].join('\n'),
  });
  const script: FakeScript = {
    entries: [
      {
        match: '[SCOUT] FILE: route.ts',
        turns: [
          {
            content: JSON.stringify([
              {
                file: 'route.ts',
                line: 4,
                severity: 'high',
                category: 'code-injection',
                title: 'eval of user input',
                evidence: 'eval(user.input)',
                explanation: 'user input reaches eval',
                confidence: 0.9,
              },
            ]),
          },
        ],
      },
      { match: '[REVIEWER] FILE: route.ts', turns: [{ content: '[]' }] },
    ],
    defaultContent: '[]',
  };
  const cfg: AuditConfig = {
    projectRoot: root,
    providers: { fake: { type: 'fake', script } },
    models: {
      scout: { provider: 'fake', model: 's' },
      reviewer: { provider: 'fake', model: 'r' },
      fixer: { provider: 'fake', model: 'f' },
    },
    maxFixFindings: 0,
  };
  try {
    const run = startAudit(cfg);
    await run.done;
    const reqs = (run as any).providers.fake.requests as { messages: { role: string; content: string }[] }[];
    const scoutReq = reqs.find((r) => r.messages.some((m) => m.content.includes('[SCOUT] FILE: route.ts')))!;
    const user = scoutReq.messages.find((m) => m.role === 'user')!.content;
    assert.match(user, /CROSS-FILE CONTEXT/);
    assert.match(user, /BEGIN PROJECT CONTEXT/);
    assert.match(user, /auth\.ts \(exports: requireUser\)/);
  } finally {
    cleanup(root);
  }
});

test('request_patch_file validates its range and rebuilds the full file', async () => {
  const root = makeTempProject({ 'a.ts': 'line1\nline2\nline3\n' });
  try {
    const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 't.jsonl'));
    const submitted: any[] = [];
    const ctx: any = {
      root,
      auditId: 'aud_t',
      agentId: 'fixer_x',
      role: 'fixer',
      logger,
      commandTimeoutMs: 1000,
      queue: {
        submit: async (input: any) => {
          submitted.push(input);
          return { request: { id: 'apr_1', contentHash: 'h' }, decision: Promise.resolve({ status: 'rejected', message: 'test' }) };
        },
      },
    };

    const bad1 = await executeTool('request_patch_file', { path: 'a.ts', startLine: 0, endLine: 1, replacement: 'x' }, ctx);
    assert.match(bad1, /startLine out of range/);
    const bad2 = await executeTool('request_patch_file', { path: 'a.ts', startLine: 2, endLine: 99, replacement: 'x' }, ctx);
    assert.match(bad2, /endLine out of range/);
    const bad3 = await executeTool('request_patch_file', { path: 'a.ts', startLine: 2, endLine: 2, replacement: 'line2' }, ctx);
    assert.match(bad3, /does not change the file/);
    assert.equal(submitted.length, 0, 'invalid patches never reach the queue');

    const ok = await executeTool('request_patch_file', { path: 'a.ts', startLine: 2, endLine: 2, replacement: 'LINE2' }, ctx);
    assert.match(ok, /REJECTED/);
    assert.equal(submitted.length, 1);
    assert.equal(submitted[0].payload.newContent, 'line1\nLINE2\nline3\n');
    assert.match(submitted[0].payload.diff, /-line2\n\+LINE2/);

    // insertion: endLine = startLine - 1
    const ins = await executeTool('request_patch_file', { path: 'a.ts', startLine: 4, endLine: 3, replacement: 'line4' }, ctx);
    assert.match(ins, /REJECTED/);
    assert.equal(submitted[1].payload.newContent, 'line1\nline2\nline3\nline4\n');

    // protected files stay protected
    const denied = await executeTool('request_patch_file', { path: '.env', startLine: 1, endLine: 1, replacement: 'x' }, ctx);
    assert.match(denied, /access denied/);
    assert.ok(fs.existsSync(path.join(root, 'a.ts')));
  } finally {
    cleanup(root);
  }
});
