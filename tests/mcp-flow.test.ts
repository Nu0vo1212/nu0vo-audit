import test from 'node:test';
import assert from 'node:assert/strict';
import { McpServer, TOOL_LIST } from '../packages/mcp/src/server.ts';
import type { FakeScript } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject, readFile, waitFor, findingJson } from './helpers.ts';

const FIXED = 'export function run(x: string) { return x; }\n';

async function callTool(server: McpServer, name: string, args: Record<string, unknown> = {}) {
  const res = await server.handle({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name, arguments: args },
  });
  assert.ok(res && res.result, `no result for ${name}: ${JSON.stringify(res)}`);
  const text = (res.result as any).content[0].text as string;
  return JSON.parse(text);
}

function makeScript(): FakeScript {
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
          { content: 'fix proposed' },
        ],
      },
    ],
    defaultContent: '[]',
  };
}

test('MCP initialize and tools/list expose required tools', async () => {
  const server = new McpServer();
  const init = await server.handle({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
  });
  assert.ok(init?.result);
  assert.ok((init.result as any).capabilities.tools);

  const list = await server.handle({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  const names = (list?.result as any).tools.map((t: any) => t.name);
  for (const required of ['start_audit', 'get_status', 'get_findings', 'list_pending', 'approve', 'reject']) {
    assert.ok(names.includes(required), `missing tool ${required}`);
  }
  assert.ok(names.includes('get_report'));
  assert.ok(names.includes('revert'));
  assert.ok(names.includes('get_skill'));
  assert.equal(TOOL_LIST.length, names.length);
});

test('MCP flow: start_audit -> list_pending -> approve -> get_findings -> revert', async () => {
  const root = makeTempProject({
    'app.ts': 'export function run(x: string) { return eval(x); }\n',
  });
  try {
    const server = new McpServer();
    await server.handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });

    const started = await callTool(server, 'start_audit', {
      root,
      providers: { fake: { type: 'fake', script: makeScript() } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
      tokenBudget: 0,
      waitMs: 0,
    });
    assert.ok(started.auditId);
    const auditId = started.auditId as string;

    // wait for pending approval
    const pending = await waitFor(async () => {
      const r = await callTool(server, 'list_pending', { auditId });
      return r.requests.length > 0 ? r.requests : null;
    });

    const req = pending[0];
    assert.equal(req.kind, 'write_file');
    assert.ok(req.payload.diff.includes('+export function run(x: string) { return x; }'));
    assert.ok(req.contentHash);

    const approved = await callTool(server, 'approve', {
      requestId: req.id,
      contentHash: req.contentHash,
      note: 'looks minimal',
    });
    assert.equal(approved.ok, true);
    assert.equal(approved.status, 'applied');

    // wait for completion
    const status = await waitFor(async () => {
      const s = await callTool(server, 'get_status', { auditId });
      return s.state === 'completed' ? s : null;
    });
    assert.equal(status.progress.findings, 1);
    assert.equal(status.progress.appliedChanges, 1);

    assert.equal(readFile(root, 'app.ts'), FIXED);

    const findings = await callTool(server, 'get_findings', { auditId });
    assert.equal(findings.findings.length, 1);
    assert.equal(findings.findings[0].status, 'fix-applied');
    assert.ok(Array.isArray(findings.skipped));

    const report = await callTool(server, 'get_report', { auditId });
    assert.equal(report.state, 'completed');
    assert.equal(report.approvals[0].status, 'applied');

    const reverted = await callTool(server, 'revert', { approvalId: req.id });
    assert.equal(reverted.ok, true);
    assert.equal(readFile(root, 'app.ts'), 'export function run(x: string) { return eval(x); }\n');

    const skill = await callTool(server, 'get_skill', {});
    assert.match(skill.content, /Sub-agents audit/);
  } finally {
    cleanup(root);
  }
});

test('MCP reject leaves file unchanged and completes the audit', async () => {
  const root = makeTempProject({
    'app.ts': 'export function run(x: string) { return eval(x); }\n',
  });
  try {
    const server = new McpServer();
    await callTool(server, 'start_audit', {
      root,
      providers: { fake: { type: 'fake', script: makeScript() } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
      tokenBudget: 0,
      waitMs: 0,
    });

    const pending = await waitFor(async () => {
      const r = await callTool(server, 'list_pending', {});
      return r.requests.length > 0 ? r.requests : null;
    });
    const req = pending[0];

    const rejected = await callTool(server, 'reject', { requestId: req.id, reason: 'too broad' });
    assert.equal(rejected.ok, true);

    const status = await waitFor(async () => {
      const s = await callTool(server, 'get_status', { auditId: req.auditId });
      return s.state === 'completed' ? s : null;
    });
    assert.equal(status.state, 'completed');
    assert.equal(readFile(root, 'app.ts'), 'export function run(x: string) { return eval(x); }\n');
  } finally {
    cleanup(root);
  }
});
