import http from 'node:http';
import crypto from 'node:crypto';
import { McpServer, TOOL_LIST } from './server.ts';
import type { McpRequest, McpResponse } from './server.ts';

export interface HttpServerOptions {
  server?: McpServer;
  host?: string;
  port?: number;
  /** Bearer token required on every request; empty disables auth. */
  token?: string;
  maxBodyBytes?: number;
  maxInflight?: number;
  keepAliveMs?: number;
}

export interface HttpServerHandle {
  server: http.Server;
  url: string;
  port: number;
  close(): Promise<void>;
}

const DEFAULT_MAX_BODY = 4 * 1024 * 1024;
const DEFAULT_MAX_INFLIGHT = 64;
const DEFAULT_KEEP_ALIVE_MS = 15_000;

/** Origins a local MCP client may send: this machine only. */
const LOCAL_ORIGIN = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;

function tokenMatches(expected: string, got: string | undefined): boolean {
  if (!got) return false;
  const a = crypto.createHash('sha256').update(expected).digest();
  const b = crypto.createHash('sha256').update(got).digest();
  return crypto.timingSafeEqual(a, b);
}

function bearer(header: string | undefined): string | undefined {
  if (!header) return undefined;
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  return m ? m[1].trim() : undefined;
}

function json(res: http.ServerResponse, status: number, body: unknown, extraHeaders: Record<string, string> = {}): void {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(text),
    ...extraHeaders,
  });
  res.end(text);
}

function rpcError(code: number, message: string, id: string | number | null = null): McpResponse {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

/**
 * MCP over HTTP: JSON-RPC on `POST /mcp` and a Server-Sent Events stream on
 * `GET /mcp`. One `McpServer` instance is shared, so audit runs started over
 * stdio or HTTP see the same state.
 */
export function createHttpServer(opts: HttpServerOptions = {}): HttpServerHandle {
  const server = opts.server ?? new McpServer();
  const token = opts.token ?? '';
  const maxBody = opts.maxBodyBytes ?? DEFAULT_MAX_BODY;
  const maxInflight = opts.maxInflight ?? DEFAULT_MAX_INFLIGHT;
  const keepAliveMs = opts.keepAliveMs ?? DEFAULT_KEEP_ALIVE_MS;
  const streams = new Set<http.ServerResponse>();
  let inflight = 0;

  const authorized = (req: http.IncomingMessage): boolean => {
    if (!token) return true;
    return tokenMatches(token, bearer(req.headers.authorization));
  };

  const readBody = (req: http.IncomingMessage): Promise<string | null> =>
    new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      let size = 0;
      let done = false;
      req.on('data', (c: Buffer) => {
        if (done) return;
        size += c.length;
        if (size > maxBody) {
          // Stop buffering but keep draining: destroying the socket here would
          // reset the connection before the 413 response reaches the client.
          done = true;
          chunks.length = 0;
          resolve(null);
          return;
        }
        chunks.push(c);
      });
      req.on('end', () => {
        if (!done) resolve(Buffer.concat(chunks).toString('utf8'));
      });
      req.on('error', (e) => {
        if (!done) reject(e);
      });
    });

  const dispatch = async (msg: McpRequest): Promise<McpResponse | null> => {
    if (inflight >= maxInflight) {
      return rpcError(-32000, 'too many in-flight requests', msg?.id ?? null);
    }
    inflight++;
    try {
      return await server.handle(msg);
    } catch (e) {
      process.stderr.write(`[nu0vo-audit-mcp] internal error: ${(e as Error)?.message ?? String(e)}\n`);
      return rpcError(-32603, 'internal error', msg?.id ?? null);
    } finally {
      inflight--;
    }
  };

  const handler = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const pathName = url.pathname.replace(/\/+$/, '') || '/';

    if (pathName === '/health' && req.method === 'GET') {
      json(res, 200, { ok: true, name: 'nu0vo-audit-mcp', tools: TOOL_LIST.length, inflight });
      return;
    }

    if (pathName !== '/' && pathName !== '/mcp') {
      json(res, 404, { error: 'not found', hint: 'POST /mcp for JSON-RPC, GET /mcp for SSE, GET /health' });
      return;
    }

    if (!authorized(req)) {
      json(res, 401, { error: 'unauthorized', hint: 'send Authorization: Bearer <token>' }, { 'WWW-Authenticate': 'Bearer' });
      return;
    }

    if (req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.write(': connected\n\n');
      res.write(`event: endpoint\ndata: ${JSON.stringify({ post: '/mcp', protocol: '2024-11-05' })}\n\n`);
      streams.add(res);
      const timer = setInterval(() => {
        try {
          res.write(`event: ping\ndata: ${JSON.stringify({ ts: Date.now() })}\n\n`);
        } catch {
          // stream closed
        }
      }, keepAliveMs);
      if (typeof (timer as any).unref === 'function') (timer as any).unref();
      req.on('close', () => {
        clearInterval(timer);
        streams.delete(res);
      });
      return;
    }

    if (req.method !== 'POST') {
      json(res, 405, { error: 'method not allowed' }, { Allow: 'GET, POST' });
      return;
    }

    // A browser can send a cross-site POST with Content-Type: text/plain
    // without a preflight. Requiring JSON forces a preflight, which this
    // server never grants, and a foreign Origin is refused outright.
    const ctype = String(req.headers['content-type'] ?? '').toLowerCase();
    if (!ctype.startsWith('application/json')) {
      json(res, 415, { error: 'unsupported media type', hint: 'send Content-Type: application/json' });
      return;
    }
    const origin = req.headers.origin;
    if (origin && !LOCAL_ORIGIN.test(String(origin))) {
      json(res, 403, { error: 'forbidden origin', origin: String(origin) });
      return;
    }

    let body: string | null;
    try {
      body = await readBody(req);
    } catch (e) {
      json(res, 400, rpcError(-32700, `cannot read body: ${(e as Error).message}`));
      return;
    }
    if (body === null) {
      json(res, 413, rpcError(-32700, `request body exceeds ${maxBody} bytes`));
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      json(res, 400, rpcError(-32700, 'parse error'));
      return;
    }

    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        json(res, 400, rpcError(-32600, 'invalid request: empty batch'));
        return;
      }
      // a batch runs concurrently so one long tool call does not block the rest
      const settled = await Promise.all(parsed.map((item) => dispatch(item as McpRequest)));
      const out = settled.filter((r): r is McpResponse => r !== null);
      if (out.length === 0) {
        res.writeHead(202).end();
        return;
      }
      const tooMany = out.some((r) => r.error?.code === -32000);
      json(res, tooMany ? 429 : 200, out);
      return;
    }

    if (!parsed || typeof parsed !== 'object' || typeof (parsed as McpRequest).method !== 'string') {
      json(res, 400, rpcError(-32600, 'invalid request'));
      return;
    }

    const msg = parsed as McpRequest;
    if (msg.id === null) {
      // an explicit null id is not a notification: refuse it before any tool runs
      json(res, 400, rpcError(-32600, 'invalid request: id must be a string or a number', null));
      return;
    }
    const isNotification = msg.id === undefined;
    const result = await dispatch(msg);
    if (isNotification || result === null) {
      res.writeHead(202).end();
      return;
    }
    const tooMany = result.error?.code === -32000;
    json(res, tooMany ? 429 : 200, result);
  };

  const httpServer = http.createServer((req, res) => {
    handler(req, res).catch((e) => {
      try {
        json(res, 500, { error: 'internal error', detail: (e as Error)?.message ?? String(e) });
      } catch {
        // response already sent
      }
    });
  });

  const host = opts.host ?? '127.0.0.1';
  httpServer.listen(opts.port ?? 0, host);

  return {
    server: httpServer,
    get url(): string {
      const addr = httpServer.address();
      const port = typeof addr === 'object' && addr ? addr.port : (opts.port ?? 0);
      return `http://${host}:${port}/mcp`;
    },
    get port(): number {
      const addr = httpServer.address();
      return typeof addr === 'object' && addr ? addr.port : (opts.port ?? 0);
    },
    close(): Promise<void> {
      for (const s of streams) {
        try {
          s.end();
        } catch {
          // ignore
        }
      }
      streams.clear();
      return new Promise((resolve) => httpServer.close(() => resolve()));
    },
  };
}
