import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createOpenAICompatProvider } from '../packages/core/src/provider/openai-compat.ts';
import { createAnthropicProvider } from '../packages/core/src/provider/anthropic.ts';
import { RateLimitError, ProviderError } from '../packages/core/src/provider/provider.ts';
import type { ChatMessage } from '../packages/core/src/types.ts';

async function withServer(
  handler: (req: http.IncomingMessage, body: any) => { status?: number; headers?: Record<string, string>; body: unknown },
  fn: (baseUrl: string, captured: { body?: any; headers?: http.IncomingHttpHeaders }) => Promise<void>,
): Promise<void> {
  const captured: { body?: any; headers?: http.IncomingHttpHeaders } = {};
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      let parsed: any = null;
      try {
        parsed = raw ? JSON.parse(raw) : null;
      } catch {
        parsed = null;
      }
      captured.body = parsed;
      captured.headers = req.headers;
      const out = handler(req, parsed);
      res.writeHead(out.status ?? 200, { 'content-type': 'application/json', ...(out.headers ?? {}) });
      res.end(JSON.stringify(out.body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  try {
    await fn(`http://127.0.0.1:${port}`, captured);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

const messages: ChatMessage[] = [
  { role: 'system', content: 'SYS' },
  { role: 'user', content: 'hello' },
  { role: 'assistant', content: '', toolCalls: [{ id: 'call_1', name: 'read_file', arguments: '{"path":"a.ts"}' }] },
  { role: 'tool', toolCallId: 'call_1', content: 'file body' },
];

const tools = [
  {
    name: 'read_file',
    description: 'read a file',
    parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
  },
];

test('openai-compat provider maps request and parses tool calls + usage', async () => {
  await withServer(
    () => ({
      body: {
        choices: [
          {
            finish_reason: 'tool_calls',
            message: {
              content: '',
              tool_calls: [
                { id: 'call_9', type: 'function', function: { name: 'read_file', arguments: '{"path":"b.ts"}' } },
              ],
            },
          },
        ],
        usage: { prompt_tokens: 10, completion_tokens: 5, prompt_tokens_details: { cached_tokens: 3 } },
      },
    }),
    async (baseUrl, captured) => {
      const provider = createOpenAICompatProvider('openai', {
        type: 'openai-compat',
        baseUrl,
        apiKey: 'sk-test',
      });
      const res = await provider.chat({ model: 'gpt-x', messages, tools, promptCacheKey: 'k' });

      // request mapping
      assert.equal(captured.headers?.authorization, 'Bearer sk-test');
      assert.equal(captured.body.model, 'gpt-x');
      assert.equal(captured.body.messages[0].role, 'system');
      assert.equal(captured.body.messages[2].tool_calls[0].function.name, 'read_file');
      assert.equal(captured.body.messages[3].role, 'tool');
      assert.equal(captured.body.messages[3].tool_call_id, 'call_1');
      assert.equal(captured.body.tools[0].type, 'function');
      assert.equal(captured.body.tools[0].function.name, 'read_file');

      // response parsing
      assert.equal(res.finishReason, 'tool_calls');
      assert.equal(res.toolCalls[0].name, 'read_file');
      assert.equal(res.toolCalls[0].arguments, '{"path":"b.ts"}');
      assert.deepEqual(res.usage, { input: 10, output: 5, cachedInput: 3 });
    },
  );
});

test('openai-compat provider maps 429 to RateLimitError with retry-after', async () => {
  await withServer(
    () => ({ status: 429, headers: { 'retry-after': '2' }, body: { error: 'slow down' } }),
    async (baseUrl) => {
      const provider = createOpenAICompatProvider('openai', { type: 'openai-compat', baseUrl, apiKey: 'k' });
      await assert.rejects(
        () => provider.chat({ model: 'm', messages }),
        (err: unknown) => err instanceof RateLimitError && err.retryAfterMs === 2000,
      );
    },
  );
});

test('openai-compat provider maps 400 to ProviderError', async () => {
  await withServer(
    () => ({ status: 400, body: { error: 'bad' } }),
    async (baseUrl) => {
      const provider = createOpenAICompatProvider('openai', { type: 'openai-compat', baseUrl, apiKey: 'k' });
      await assert.rejects(() => provider.chat({ model: 'm', messages }), ProviderError);
    },
  );
});

test('anthropic provider maps system cache_control, tool_result and parses tool_use', async () => {
  await withServer(
    () => ({
      body: {
        content: [
          { type: 'text', text: 'thinking' },
          { type: 'tool_use', id: 'tu_1', name: 'read_file', input: { path: 'c.ts' } },
        ],
        stop_reason: 'tool_use',
        usage: { input_tokens: 12, output_tokens: 4, cache_read_input_tokens: 2 },
      },
    }),
    async (baseUrl, captured) => {
      const provider = createAnthropicProvider('anthropic', { type: 'anthropic', baseUrl, apiKey: 'ak-test' });
      const res = await provider.chat({ model: 'claude-x', messages, tools, promptCacheKey: 'k' });

      assert.equal(captured.headers?.['x-api-key'], 'ak-test');
      assert.equal(captured.headers?.['anthropic-version'], '2023-06-01');
      assert.equal(captured.body.model, 'claude-x');

      // system block carries cache_control when promptCacheKey is present
      assert.equal(captured.body.system[0].type, 'text');
      assert.equal(captured.body.system[0].cache_control.type, 'ephemeral');

      // assistant tool_use block + user tool_result block
      const assistantMsg = captured.body.messages.find((m: any) => m.role === 'assistant');
      assert.equal(assistantMsg.content[0].type, 'tool_use');
      assert.equal(assistantMsg.content[0].id, 'call_1');
      const toolMsg = captured.body.messages.find(
        (m: any) => m.role === 'user' && m.content[0]?.type === 'tool_result',
      );
      assert.equal(toolMsg.content[0].tool_use_id, 'call_1');

      // tools use input_schema
      assert.equal(captured.body.tools[0].input_schema.type, 'object');

      // response parsing
      assert.equal(res.content, 'thinking');
      assert.equal(res.finishReason, 'tool_calls');
      assert.equal(res.toolCalls[0].name, 'read_file');
      assert.deepEqual(JSON.parse(res.toolCalls[0].arguments), { path: 'c.ts' });
      assert.deepEqual(res.usage, { input: 12, output: 4, cachedInput: 2 });
    },
  );
});

test('anthropic provider maps 429 to RateLimitError', async () => {
  await withServer(
    () => ({ status: 429, headers: { 'retry-after': '1' }, body: { error: 'rate' } }),
    async (baseUrl) => {
      const provider = createAnthropicProvider('anthropic', { type: 'anthropic', baseUrl, apiKey: 'k' });
      await assert.rejects(
        () => provider.chat({ model: 'm', messages }),
        (err: unknown) => err instanceof RateLimitError && err.retryAfterMs === 1000,
      );
    },
  );
});
