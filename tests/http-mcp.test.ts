import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHttpServer } from '../packages/mcp/src/http.ts';
import { TOOL_LIST } from '../packages/mcp/src/server.ts';

const REPO_ROOT = path.resolve(fileURLToPath(new URL('..', import.meta.url)));

function post(
  url: string,
  body: unknown,
  token?: string,
  raw = false,
  extraHeaders: Record<string, string> = {},
): Promise<{ status: number; json: any }> {
  return new Promise((resolve, reject) => {
    const text = raw ? String(body) : JSON.stringify(body);
    const u = new URL(url);
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(text),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...extraHeaders,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const rawText = Buffer.concat(chunks).toString('utf8');
          let json: any = null;
          try {
            json = rawText ? JSON.parse(rawText) : null;
          } catch {
            json = rawText;
          }
          resolve({ status: res.statusCode ?? 0, json });
        });
      },
    );
    req.on('error', reject);
    req.end(text);
  });
}

function getRaw(url: string, token?: string): Promise<{ status: number; headers: http.IncomingHttpHeaders; firstChunk: string }> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname,
        method: 'GET',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      },
      (res) => {
        let first = '';
        res.on('data', (c: Buffer) => {
          if (!first) {
            first = c.toString('utf8');
            resolve({ status: res.statusCode ?? 0, headers: res.headers, firstChunk: first });
          }
        });
        res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, firstChunk: first }));
      },
    );
    req.on('error', reject);
    req.end();
  });
}

test('HTTP transport: JSON-RPC over POST with bearer auth', async () => {
  const handle = createHttpServer({ port: 0, token: 'secret-token' });
  try {
    await new Promise<void>((r) => handle.server.once('listening', () => r()));

    const init = await post(handle.url, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }, 'secret-token');
    assert.equal(init.status, 200);
    assert.equal(init.json.result.serverInfo.name, 'nu0vo-audit-mcp');
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(init.json.result.serverInfo.version, pkg.version, 'initialize reports the package version');

    const list = await post(handle.url, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, 'secret-token');
    assert.equal(list.status, 200);
    assert.equal(list.json.result.tools.length, TOOL_LIST.length);

    // no token, wrong token
    const noAuth = await post(handle.url, { jsonrpc: '2.0', id: 3, method: 'tools/list' });
    assert.equal(noAuth.status, 401);
    const wrong = await post(handle.url, { jsonrpc: '2.0', id: 3, method: 'tools/list' }, 'nope');
    assert.equal(wrong.status, 401);

    // notification: accepted, no body
    const notif = await post(handle.url, { jsonrpc: '2.0', method: 'notifications/initialized' }, 'secret-token');
    assert.equal(notif.status, 202);

    // batch
    const batch = await post(
      handle.url,
      [
        { jsonrpc: '2.0', id: 4, method: 'ping' },
        { jsonrpc: '2.0', id: 5, method: 'tools/list' },
      ],
      'secret-token',
    );
    assert.equal(batch.status, 200);
    assert.ok(Array.isArray(batch.json));
    assert.equal(batch.json.length, 2);

    // bad JSON
    const bad = await post(handle.url, '{oops', 'secret-token', true);
    assert.equal(bad.status, 400);
    assert.equal(bad.json.error.code, -32700);

    // health is open
    const health = await getRaw(handle.url.replace('/mcp', '/health'));
    assert.equal(health.status, 200);
    assert.match(health.firstChunk, /"ok":true/);
  } finally {
    await handle.close();
  }
});

test('HTTP transport: SSE stream on GET', async () => {
  const handle = createHttpServer({ port: 0, keepAliveMs: 60 });
  try {
    await new Promise<void>((r) => handle.server.once('listening', () => r()));
    const res = await getRaw(handle.url);
    assert.equal(res.status, 200);
    assert.match(String(res.headers['content-type']), /text\/event-stream/);
    assert.match(res.firstChunk, /: connected/);
  } finally {
    await handle.close();
  }
});

test('HTTP transport: body cap, in-flight cap and unknown routes', async () => {
  const handle = createHttpServer({ port: 0, maxBodyBytes: 256, maxInflight: 1 });
  try {
    await new Promise<void>((r) => handle.server.once('listening', () => r()));

    const big = await post(handle.url, { jsonrpc: '2.0', id: 1, method: 'ping', params: { pad: 'x'.repeat(2000) } });
    assert.equal(big.status, 413);
    assert.equal(big.json.error.code, -32700);

    // two concurrent requests with a cap of one in flight: one gets -32000
    const [a, b] = await Promise.all([
      post(handle.url, { jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      post(handle.url, { jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    ]);
    const statuses = [a.status, b.status].sort();
    assert.ok(statuses.includes(200), `expected one success, got ${statuses}`);
    const rejected = a.status === 429 ? a : b.status === 429 ? b : null;
    if (rejected) {
      assert.equal(rejected.json.error.code, -32000);
    }

    const notFound = await post(handle.url.replace('/mcp', '/nope'), { jsonrpc: '2.0', id: 1, method: 'ping' });
    assert.equal(notFound.status, 404);
  } finally {
    await handle.close();
  }
});

test('HTTP transport: JSON content type, local origin only, notification and null id', async () => {
  const handle = createHttpServer({ port: 0 });
  try {
    await new Promise<void>((r) => handle.server.once('listening', () => r()));

    // a browser can POST text/plain cross-site without a preflight
    const plain = await post(handle.url, { jsonrpc: '2.0', id: 1, method: 'ping' }, undefined, false, {
      'Content-Type': 'text/plain',
    });
    assert.equal(plain.status, 415);

    const foreign = await post(handle.url, { jsonrpc: '2.0', id: 1, method: 'ping' }, undefined, false, {
      Origin: 'https://evil.example',
    });
    assert.equal(foreign.status, 403);

    const local = await post(handle.url, { jsonrpc: '2.0', id: 1, method: 'ping' }, undefined, false, {
      Origin: 'http://127.0.0.1:5173',
    });
    assert.equal(local.status, 200);

    // no id: a notification is executed but never answered
    const notify = await post(handle.url, { jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.equal(notify.status, 202);
    assert.equal(notify.json, null);

    // an explicit null id is invalid, not a notification
    const nullId = await post(handle.url, { jsonrpc: '2.0', id: null, method: 'ping' });
    assert.equal(nullId.status, 400);
    assert.equal(nullId.json.error.code, -32600);

    const emptyBatch = await post(handle.url, []);
    assert.equal(emptyBatch.status, 400);
    assert.equal(emptyBatch.json.error.code, -32600);

    const wrongVersion = await post(handle.url, { jsonrpc: '1.0', id: 1, method: 'ping' });
    assert.equal(wrongVersion.json.error.code, -32600);
  } finally {
    await handle.close();
  }
});