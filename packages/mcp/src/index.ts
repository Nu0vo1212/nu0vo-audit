#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { McpServer } from './server.ts';
import { createHttpServer } from './http.ts';
import type { McpRequest, McpResponse } from './server.ts';

function envInt(name: string, fallback: number): number {
  const raw = process.env[name];
  const n = raw === undefined ? NaN : Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

/** Configurable over stdio; the HTTP transport takes its own options. */
const MAX_LINE_BYTES = envInt('NU0VO_MCP_MAX_LINE_BYTES', 4 * 1024 * 1024);
const MAX_INFLIGHT = envInt('NU0VO_MCP_MAX_INFLIGHT', 64);

export function createStdioServer() {
  const server = new McpServer();
  let buffer = '';
  let inflight = 0;

  const write = (res: McpResponse) => {
    process.stdout.write(JSON.stringify(res) + '\n');
  };

  const handleLine = (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg: McpRequest;
    try {
      msg = JSON.parse(trimmed) as McpRequest;
    } catch {
      write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      return;
    }
    if (inflight >= MAX_INFLIGHT) {
      write({
        jsonrpc: '2.0',
        id: msg?.id ?? null,
        error: { code: -32000, message: 'too many in-flight requests' },
      });
      return;
    }
    inflight++;
    server
      .handle(msg)
      .then((res) => {
        if (res) write(res);
      })
      .catch((e) => {
        // Keep internal details on stderr; do not leak them to the client.
        process.stderr.write(`[nu0vo-audit-mcp] internal error: ${(e as Error)?.message ?? String(e)}\n`);
        write({
          jsonrpc: '2.0',
          id: msg?.id ?? null,
          error: { code: -32603, message: 'internal error' },
        });
      })
      .finally(() => {
        inflight--;
      });
  };

  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk: string) => {
    buffer += chunk;
    let idx: number;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 1);
      handleLine(line);
    }
    if (buffer.length > MAX_LINE_BYTES) {
      buffer = '';
      write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'line too long' } });
    }
  });
  process.stdin.on('end', () => {
    if (buffer.trim()) handleLine(buffer);
    buffer = '';
    // the client closed the pipe: answer what is already in flight, then stop
    // instead of sitting on approval timers until they expire
    const deadline = Date.now() + 2000;
    const stop = () => {
      if (inflight > 0 && Date.now() < deadline) {
        setTimeout(stop, 25).unref?.();
        return;
      }
      process.exit(0);
    };
    setTimeout(stop, 25).unref?.();
  });

  return server;
}

/**
 * True when this file is the entry point, including when npm runs it through a
 * bin shim/symlink (argv[1] is then the symlink, not the real path).
 */
export function isMainModule(): boolean {
  const arg = process.argv[1];
  if (!arg) return false;
  try {
    const invoked = fs.realpathSync(arg);
    const self = fs.realpathSync(fileURLToPath(import.meta.url));
    return invoked === self;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  if (process.argv.includes('--http') || process.env.NU0VO_MCP_TRANSPORT === 'http') {
    const host = process.env.NU0VO_HTTP_HOST ?? '127.0.0.1';
    const port = envInt('NU0VO_HTTP_PORT', 3333);
    const token = process.env.NU0VO_HTTP_TOKEN ?? '';
    const handle = createHttpServer({
      host,
      port,
      token,
      maxBodyBytes: envInt('NU0VO_MCP_MAX_LINE_BYTES', 4 * 1024 * 1024),
      maxInflight: envInt('NU0VO_MCP_MAX_INFLIGHT', 64),
      keepAliveMs: envInt('NU0VO_HTTP_KEEPALIVE_MS', 15_000),
    });
    handle.server.on('error', (e: NodeJS.ErrnoException) => {
      process.stderr.write(`[nu0vo-audit-mcp] http server error: ${e.code ?? ''} ${e.message}\n`);
      process.exit(1);
    });
    handle.server.on('listening', () => {
      process.stdout.write(
        `[nu0vo-audit-mcp] http listening on ${handle.url}${token ? ' (bearer auth required)' : ' (no auth: set NU0VO_HTTP_TOKEN)'}\n`,
      );
    });
    const shutdown = () => {
      handle.close().then(() => process.exit(0));
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  } else {
    createStdioServer();
  }
}
