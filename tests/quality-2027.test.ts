import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import { runAgentLoop } from '../packages/core/src/agents/loop.ts';
import { scoutSystemPrompt, reviewerSystemPrompt, PROMPT_VERSION } from '../packages/core/src/agents/prompts.ts';
import { renderMarkdownReport } from '../packages/core/src/report/markdown.ts';
import { isUpstreamRejection, NetworkError, ProviderError, RateLimitError } from '../packages/core/src/provider/provider.ts';
import { createOpenAICompatProvider } from '../packages/core/src/provider/openai-compat.ts';
import { Backoff } from '../packages/core/src/scheduler/backoff.ts';
import { Budget } from '../packages/core/src/scheduler/budget.ts';
import { Semaphore } from '../packages/core/src/scheduler/semaphore.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import type { AuditConfig, FakeScript, ModelResponse, Provider } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject } from './helpers.ts';

test('isUpstreamRejection only matches deterministic upstream parameter rejections', () => {
  assert.equal(isUpstreamRejection(new ProviderError('openai-compat error 502: {"detail":"上游请求失败: 400: ...Invalid request parameters..."}', 502)), true);
  assert.equal(isUpstreamRejection(new ProviderError('openai-compat error 502: upstream 400: {"code":11133,"msg":"Invalid request parameters"}', 502)), true);
  assert.equal(isUpstreamRejection(new ProviderError('openai-compat error 502: bad gateway', 502)), false);
  assert.equal(isUpstreamRejection(new ProviderError('openai-compat error 400: Invalid request parameters', 400)), true);
  assert.equal(isUpstreamRejection(new ProviderError('Invalid request parameters', 429)), false);
  assert.equal(isUpstreamRejection(new Error('Invalid request parameters')), false);
});

test('the loop falls back to another model when the upstream rejects the request', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-fallback-'));
  const logger = new AuditLogger(path.join(dir, 'log.jsonl'));
  const calls: string[] = [];
  const primary: Provider = {
    name: 'p',
    async chat(req) {
      calls.push('primary:' + req.model);
      throw new ProviderError('openai-compat error 502: {"detail":"上游请求失败: 400: upstream 400: {\\"code\\":11133,\\"msg\\":\\"Invalid request parameters\\"}"}', 502);
    },
  };
  const backup: Provider = {
    name: 'b',
    async chat(req) {
      calls.push('fallback:' + req.model);
      return { content: '[]', toolCalls: [], finishReason: 'stop', usage: { input: 5, output: 2 } };
    },
  };
  const res = await runAgentLoop({
    systemPrompt: 's',
    userContent: 'u',
    deps: {
      provider: primary,
      model: 'glm-5.3-flash',
      fallback: { provider: backup, model: 'hy4flash' },
      tools: [],
      promptCacheKey: 'k',
      budget: new Budget(0),
      semaphore: new Semaphore(1),
      backoff: new Backoff(),
      maxSteps: 3,
      toolContext: { root: dir, auditId: 'aud_t', agentId: 'scout_a.ts', role: 'scout', logger, commandTimeoutMs: 1000 } as any,
      logger,
    },
  });
  assert.equal(res.finalText, '[]');
  assert.deepEqual(calls, ['primary:glm-5.3-flash', 'fallback:hy4flash']);
  const log = fs.readFileSync(path.join(dir, 'log.jsonl'), 'utf8');
  assert.ok(log.includes('"type":"model_fallback"'));
});

test('scout and reviewer prompts carry the severity rubric and confidence rule', () => {
  assert.equal(PROMPT_VERSION, 'v6');
  for (const prompt of [scoutSystemPrompt(), reviewerSystemPrompt()]) {
    assert.match(prompt, /SEVERITY AND CONFIDENCE RULES/);
    assert.match(prompt, /Parameterised queries, prepared statements with bound values/);
    assert.match(prompt, /confidence is a number from 0 to 1/);
    assert.match(prompt, /weak randomness used for security tokens/);
  }
});

test('the markdown report lists confidence tiers', async () => {
  const root = makeTempProject({ 'a.ts': 'eval(x);\n', 'b.ts': 'eval(y);\n' });
  try {
    const script: FakeScript = {
      entries: [
        { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
        { match: '[SCOUT] FILE: b.ts', turns: [{ content: findingJson('b.ts', 1).replace('0.9', '0.4') }] },
      ],
      defaultContent: '[]',
    };
    const cfg: AuditConfig = {
      projectRoot: root,
      providers: { fake: { type: 'fake', script } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
      auditMode: 'scan',
    };
    const report = await startAudit(cfg).done;
    const md = renderMarkdownReport(report);
    assert.match(md, /## Confidence tiers/);
    assert.match(md, /\| high \| >= 0\.8 \| 1 \|/);
    assert.match(md, /\| low \| < 0\.6 \| 1 \|/);
  } finally {
    cleanup(root);
  }
});

test('a gateway 502 reporting an upstream account-pool outage is retried as rate limited', async () => {
  const orig = globalThis.fetch;
  const body = JSON.stringify({
    detail: "上游请求失败: 503: {\"error\": {\"message\": \"no usable account for realm 'cn': every candidate is disabled, cooling down, expired, out of upstream quota\"}}",
  });
  globalThis.fetch = (async () => new Response(body, { status: 502, headers: { 'content-type': 'application/json' } })) as any;
  try {
    const p = createOpenAICompatProvider('t', { type: 'openai-compat', baseUrl: 'http://127.0.0.1:1/v1', apiKey: 'k' });
    await assert.rejects(
      () => p.chat({ model: 'm', messages: [{ role: 'user', content: 'hi' }] }),
      (e: unknown) => e instanceof RateLimitError,
    );
  } finally {
    globalThis.fetch = orig;
  }
});

test('a gateway 502 wrapping a rejected request body stays a ProviderError', async () => {
  const orig = globalThis.fetch;
  const body = JSON.stringify({ detail: '上游请求失败: 400: {"error":{"message":"upstream 400: {\\"code\\":11133,\\"msg\\":\\"Invalid request parameters\\"}"}}' });
  globalThis.fetch = (async () => new Response(body, { status: 502, headers: { 'content-type': 'application/json' } })) as any;
  try {
    const p = createOpenAICompatProvider('t', { type: 'openai-compat', baseUrl: 'http://127.0.0.1:1/v1', apiKey: 'k' });
    await assert.rejects(
      () => p.chat({ model: 'm', messages: [{ role: 'user', content: 'hi' }] }),
      (e: unknown) => e instanceof ProviderError && !(e instanceof RateLimitError),
    );
  } finally {
    globalThis.fetch = orig;
  }
});

test('a hanging request times out into a retryable NetworkError', async () => {
  const orig = globalThis.fetch;
  globalThis.fetch = ((_url: any, init: any) =>
    new Promise((_resolve, reject) => {
      const timer = setInterval(() => {
        if (init?.signal?.aborted) {
          clearInterval(timer);
          reject(new Error('aborted'));
        }
      }, 5);
    })) as any;
  try {
    const p = createOpenAICompatProvider('t', { type: 'openai-compat', baseUrl: 'http://127.0.0.1:1/v1', apiKey: 'k', timeoutMs: 30 });
    await assert.rejects(
      () => p.chat({ model: 'm', messages: [{ role: 'user', content: 'hi' }] }),
      (e: unknown) => e instanceof NetworkError && /timed out/.test((e as Error).message),
    );
  } finally {
    globalThis.fetch = orig;
  }
});
