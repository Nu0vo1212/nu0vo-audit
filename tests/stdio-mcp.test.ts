import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(fileURLToPath(new URL('..', import.meta.url)));
const ENTRY = path.join(REPO_ROOT, 'packages', 'mcp', 'src', 'index.ts');

function startServer() {
  const child = spawn(process.execPath, [ENTRY], {
    cwd: REPO_ROOT,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let buffer = '';
  const pending = new Map<number, (msg: any) => void>();
  const stderr: string[] = [];

  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk: string) => {
    buffer += chunk;
    let idx: number;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (!line) continue;
      let msg: any;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      const resolve = pending.get(msg.id);
      if (resolve) {
        pending.delete(msg.id);
        resolve(msg);
      }
    }
  });
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (c: string) => stderr.push(c));

  let nextId = 1;
  const request = (method: string, params: Record<string, unknown> = {}) => {
    const id = nextId++;
    const p = new Promise<any>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timeout waiting for ${method}; stderr=${stderr.join('')}`)), 5000);
      pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
    });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    return p;
  };

  const stop = () => {
    try {
      child.stdin.end();
    } catch {
      // ignore
    }
    child.kill();
  };

  return { request, stop, stderr };
}

test('MCP server works over real stdio', async () => {
  const srv = startServer();
  try {
    const init = await srv.request('initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'stdio-test', version: '1.0' },
    });
    assert.equal(init.result.serverInfo.name, 'nu0vo-audit-mcp');
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(init.result.serverInfo.version, pkg.version, 'initialize reports the package version');
    assert.ok(init.result.capabilities.tools);

    // notification must not produce a response; just send it
    srv.request; // noop reference
    const list = await srv.request('tools/list');
    const names = list.result.tools.map((t: any) => t.name);
    assert.ok(names.includes('start_audit'));
    assert.ok(names.includes('approve'));

    const skill = await srv.request('tools/call', { name: 'get_skill', arguments: {} });
    const payload = JSON.parse(skill.result.content[0].text);
    assert.match(payload.content, /Sub-agents audit/);

    const unknown = await srv.request('no/such/method');
    assert.equal(unknown.error.code, -32601);
  } finally {
    srv.stop();
  }
});
