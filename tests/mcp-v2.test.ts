import test from 'node:test';
import assert from 'node:assert/strict';
import { McpServer } from '../packages/mcp/src/server.ts';
import type { FakeScript } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject } from './helpers.ts';

async function callTool(server: McpServer, name: string, args: Record<string, unknown> = {}) {
  const res = await server.handle({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name, arguments: args },
  });
  assert.ok(res && res.result, `no result for ${name}: ${JSON.stringify(res)}`);
  return JSON.parse((res.result as any).content[0].text as string);
}

function makeScript(): FakeScript {
  return {
    entries: [
      { match: '[SCOUT] FILE: app.ts', turns: [{ content: findingJson('app.ts', 1) }] },
      { match: '[REVIEWER] FILE: app.ts', turns: [{ content: findingJson('app.ts', 1) }] },
    ],
    defaultContent: '[]',
  };
}

test('MCP exposes revalidate and export_report and rejects a bad scope', async () => {
  const root = makeTempProject({ 'app.ts': 'eval(x);\n' });
  try {
    const server = new McpServer();
    const list = await server.handle({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const names = (list?.result as any).tools.map((t: any) => t.name);
    for (const n of ['revalidate', 'export_report', 'get_report']) {
      assert.ok(names.includes(n), `missing tool ${n}`);
    }

    const bad = await callTool(server, 'start_audit', { root, scope: { mode: 'bogus' } });
    assert.equal(bad.ok, false);
    assert.match(bad.error, /scope\.mode/);

    const started = await callTool(server, 'start_audit', {
      root,
      providers: { fake: { type: 'fake', script: makeScript() } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
      maxFixFindings: 0,
      waitMs: 5000,
    });
    const auditId = started.auditId as string;
    assert.equal(started.state, 'completed');

    const md = await callTool(server, 'get_report', { auditId, format: 'markdown' });
    assert.ok(String(md.path).endsWith('.md'));
    assert.match(String(md.markdown), /use of eval/);

    const exported = await callTool(server, 'export_report', { auditId, format: 'json' });
    assert.ok(String(exported.path).endsWith('.json'));
    assert.equal(exported.report.auditId, auditId);

    const rev = await callTool(server, 'revalidate', { auditId });
    assert.deepEqual(rev, { checked: 1, confirmed: 1, falsePositive: 0, fixed: 0, cached: 0, errors: 0 });

    const findings = await callTool(server, 'get_findings', { auditId });
    assert.equal(findings.findings[0].verdict, 'confirmed');
  } finally {
    cleanup(root);
  }
});
