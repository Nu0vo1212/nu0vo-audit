#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { McpServer } from './server.ts';
import type { McpRequest, McpResponse } from './server.ts';

const MAX_LINE_BYTES = 4 * 1024 * 1024;
const MAX_INFLIGHT = 64;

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
  createStdioServer();
}
