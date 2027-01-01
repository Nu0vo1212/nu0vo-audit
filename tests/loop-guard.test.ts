import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { runAgentLoop } from '../packages/core/src/agents/loop.ts';
import { Budget } from '../packages/core/src/scheduler/budget.ts';
import { Semaphore } from '../packages/core/src/scheduler/semaphore.ts';
import { Backoff } from '../packages/core/src/scheduler/backoff.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import type { ModelResponse, Provider, ToolSchema } from '../packages/core/src/types.ts';

function tempLogger(): AuditLogger {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-loop-'));
  return new AuditLogger(path.join(dir, 'log.jsonl'));
}

function providerOf(responses: ModelResponse[]): Provider {
  let i = 0;
  return {
    name: 'test',
    chat: async () => responses[Math.min(i++, responses.length - 1)],
  } as unknown as Provider;
}

const tools: ToolSchema[] = [
  { name: 'read_file', description: 'read', parameters: { type: 'object', properties: {} } },
];

function deps(responses: ModelResponse[], maxSteps = 4) {
  return {
    provider: providerOf(responses),
    model: 'test-model',
    tools,
    promptCacheKey: 'k',
    budget: new Budget(0),
    semaphore: new Semaphore(1),
    backoff: new Backoff(),
    maxSteps,
    toolContext: {
      root: os.tmpdir(),
      auditId: 'aud_t',
      agentId: 'scout_x',
      role: 'scout',
      logger: tempLogger(),
      commandTimeoutMs: 1000,
    } as any,
    logger: tempLogger(),
  };
}

const usage = { input: 10, output: 5 };

test('a truncated model answer is an error, not "no findings"', async () => {
  const d = deps([{ content: '[{"title":"cut off', toolCalls: [], finishReason: 'length', usage }]);
  await assert.rejects(() => runAgentLoop({ systemPrompt: 's', userContent: 'u', deps: d }), /truncated/);
});

test('a loop that never produces a final answer is an error', async () => {
  const call: ModelResponse = {
    content: '',
    toolCalls: [{ id: 'c1', name: 'read_file', arguments: '{"path":"a.ts"}' }],
    finishReason: 'tool_calls',
    usage,
  };
  const d = deps([call], 2);
  await assert.rejects(() => runAgentLoop({ systemPrompt: 's', userContent: 'u', deps: d }), /without a final answer/);
});

test('tools outside the agent whitelist and malformed arguments are refused', async () => {
  const first: ModelResponse = {
    content: '',
    toolCalls: [
      { id: 'c1', name: 'request_write_file', arguments: '{"path":"a.ts","newContent":"x"}' },
      { id: 'c2', name: 'read_file', arguments: '{"path":' },
    ],
    finishReason: 'tool_calls',
    usage,
  };
  const second: ModelResponse = { content: '[]', toolCalls: [], finishReason: 'stop', usage };
  const d = deps([first, second], 4);
  const res = await runAgentLoop({ systemPrompt: 's', userContent: 'u', deps: d });
  assert.equal(res.finalText, '[]');

  const events = (d.logger as AuditLogger).readAll();
  assert.ok(events.some((e) => e.type === 'tool_not_available'));
  // executing request_write_file would hit a missing queue and throw, so the
  // loop finishing cleanly is proof the call never reached the tool
});
