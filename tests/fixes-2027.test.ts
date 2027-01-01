import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import { runAgentLoop } from '../packages/core/src/agents/loop.ts';
import { runFixer } from '../packages/core/src/agents/roles.ts';
import { fixerSystemPrompt } from '../packages/core/src/agents/prompts.ts';
import { createOpenAICompatProvider } from '../packages/core/src/provider/openai-compat.ts';
import { NetworkError } from '../packages/core/src/provider/provider.ts';
import { Backoff } from '../packages/core/src/scheduler/backoff.ts';
import { Budget } from '../packages/core/src/scheduler/budget.ts';
import { Semaphore } from '../packages/core/src/scheduler/semaphore.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { ApprovalQueue } from '../packages/core/src/approval/queue.ts';
import { TOOL_SCHEMAS } from '../packages/core/src/tools/registry.ts';
import type { AuditConfig, FakeScript, Finding, ModelResponse, Provider, ToolSchema } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject } from './helpers.ts';

const SMALL_FILE = 'export function run(x: string) { return eval(x); }\n';

function bigRewrite(extra = 60): string {
  const lines = ['export function run(x: string) {', '  if (typeof x !== "string") throw new Error("bad input");'];
  for (let i = 0; i < extra; i++) lines.push(`  // guard ${i}`);
  lines.push('  return Number(x);', '}', '');
  return lines.join('\n');
}

function script(fixerTurns: FakeScript['entries'] = []): FakeScript {
  return {
    entries: [
      { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      ...fixerTurns,
    ],
    defaultContent: '[]',
  };
}

function config(root: string, s: FakeScript, extra: Partial<AuditConfig> = {}): AuditConfig {
  return {
    projectRoot: root,
    providers: { fake: { type: 'fake', script: s } },
    models: {
      scout: { provider: 'fake', model: 'fake-scout' },
      reviewer: { provider: 'fake', model: 'fake-reviewer' },
      fixer: { provider: 'fake', model: 'fake-fixer' },
    },
    maxFixFindings: 1,
    ...extra,
  };
}

const bigWrite = (extra = 60) => ({
  name: 'request_write_file',
  arguments: { path: 'a.ts', newContent: bigRewrite(extra), reason: 'replace eval with strict number parsing' },
});

test('the same finding proposed twice produces one decision, not two', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const s = script([
      {
        match: '[FIXER] FILE: a.ts',
        turns: [
          { toolCalls: [bigWrite()] },
          { toolCalls: [bigWrite()] },
          { content: 'proposed the same rewrite twice' },
        ],
      },
    ]);
    const run = startAudit(config(root, s));
    const report = await run.done;

    assert.equal(report.state, 'completed');
    assert.equal(report.decisions.length, 1, `expected one decision, got ${report.decisions.length}`);
    assert.equal(report.findings.filter((f) => f.status === 'needs-user').length, 1);
  } finally {
    cleanup(root);
  }
});

test('fixer is offered request_patch_file and told to prefer it', async () => {
  const prompt = fixerSystemPrompt(false);
  assert.match(prompt, /Prefer request_patch_file/);

  const captured: string[][] = [];
  const provider: Provider = {
    name: 'p',
    async chat(req) {
      captured.push((req.tools ?? []).map((t) => t.name));
      return { content: 'done', toolCalls: [], finishReason: 'stop', usage: { input: 1, output: 1 } };
    },
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-fixer-'));
  const logger = new AuditLogger(path.join(dir, 'log.jsonl'));
  const tools: ToolSchema[] = TOOL_SCHEMAS;
  const finding: Finding = {
    id: 'finding_0123456789abcdef',
    file: 'a.ts',
    line: 1,
    severity: 'high',
    category: 'code-injection',
    title: 'use of eval',
    evidence: 'eval(x)',
    explanation: 'user input reaches eval',
    confidence: 0.9,
    role: 'reviewer',
    status: 'open',
  };
  await runFixer(
    {
      auditId: 'aud_t',
      root: dir,
      queue: new ApprovalQueue({ auditId: 'aud_t', logger, timeoutMs: 1000, apply: (async () => ({})) as any }),
      logger,
      budget: new Budget(0),
      semaphore: new Semaphore(1),
      backoff: new Backoff(),
      providers: { p: provider },
      models: {
        scout: { provider: 'p', model: 'm' },
        reviewer: { provider: 'p', model: 'm' },
        fixer: { provider: 'p', model: 'm' },
      },
      tools,
      maxSteps: 2,
      commandTimeoutMs: 1000,
    },
    'fixer_x',
    finding,
    SMALL_FILE,
  );
  assert.equal(captured.length, 1);
  assert.ok(captured[0].includes('request_patch_file'), `tools: ${captured[0].join(',')}`);
  assert.ok(captured[0].includes('request_write_file'));
});

test('a file already covered is not also counted as skipped', async () => {
  const root = makeTempProject({ 'a.ts': SMALL_FILE });
  try {
    const run = startAudit(config(root, script()));
    (run as any).covered.push('a.ts');
    (run as any).addSkipped({ file: 'a.ts', reason: 'error', detail: 'reviewer: boom' });
    (run as any).addSkipped({ file: 'b.ts', reason: 'error', detail: 'reviewer: boom' });
    const snap = run.snapshot();
    assert.equal(snap.skippedSummary.error, 1);
    await run.done;
  } finally {
    cleanup(root);
  }
});

test('the loop asks for the final answer once the step limit is hit', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-loop-'));
  const logger = new AuditLogger(path.join(dir, 'log.jsonl'));
  const toolCall: ModelResponse = {
    content: '',
    toolCalls: [{ id: 'c1', name: 'read_file', arguments: '{"path":"a.ts"}' }],
    finishReason: 'tool_calls',
    usage: { input: 10, output: 5 },
  };
  const final: ModelResponse = { content: '[]', toolCalls: [], finishReason: 'stop', usage: { input: 10, output: 5 } };
  const calls: ModelResponse[] = [toolCall, toolCall, final];
  let i = 0;
  const provider: Provider = {
    name: 'test',
    chat: async () => calls[Math.min(i++, calls.length - 1)],
  };
  const res = await runAgentLoop({
    systemPrompt: 's',
    userContent: 'u',
    deps: {
      provider,
      model: 'test-model',
      tools: [{ name: 'read_file', description: 'read', parameters: { type: 'object', properties: {} } }],
      promptCacheKey: 'k',
      budget: new Budget(0),
      semaphore: new Semaphore(1),
      backoff: new Backoff(),
      maxSteps: 2,
      toolContext: { root: os.tmpdir(), auditId: 'aud_t', agentId: 'scout_x', role: 'scout', logger, commandTimeoutMs: 1000 } as any,
      logger,
    },
  });
  assert.equal(res.finalText, '[]');
  assert.equal(res.steps, 3);
});

test('backoff retries transport failures and gives up after maxRetries', async () => {
  const waits: number[] = [];
  const b = new Backoff({ maxRetries: 2, baseMs: 1, maxMs: 5, sleep: async (ms) => void waits.push(ms) });
  let attempts = 0;
  const value = await b.run(async () => {
    attempts++;
    if (attempts < 3) throw new NetworkError('fetch failed');
    return 'ok';
  });
  assert.equal(value, 'ok');
  assert.equal(attempts, 3);
  assert.equal(waits.length, 2);

  let always = 0;
  await assert.rejects(
    () =>
      b.run(async () => {
        always++;
        throw new NetworkError('fetch failed');
      }),
    /fetch failed/,
  );
  assert.equal(always, 3);
});

test('openai-compat turns a fetch failure into NetworkError', async () => {
  const orig = globalThis.fetch;
  globalThis.fetch = (async () => {
    throw new TypeError('fetch failed');
  }) as any;
  try {
    const p = createOpenAICompatProvider('t', { type: 'openai-compat', baseUrl: 'http://127.0.0.1:1/v1', apiKey: 'k' });
    await assert.rejects(
      () => p.chat({ model: 'm', messages: [{ role: 'user', content: 'hi' }] }),
      (e: unknown) => e instanceof NetworkError,
    );
  } finally {
    globalThis.fetch = orig;
  }
});

test('openai-compat keeps aborts as-is', async () => {
  const orig = globalThis.fetch;
  globalThis.fetch = (async () => {
    const e = new Error('aborted');
    e.name = 'AbortError';
    throw e;
  }) as any;
  try {
    const p = createOpenAICompatProvider('t', { type: 'openai-compat', baseUrl: 'http://127.0.0.1:1/v1', apiKey: 'k' });
    await assert.rejects(
      () => p.chat({ model: 'm', messages: [{ role: 'user', content: 'hi' }] }),
      (e: unknown) => e instanceof Error && e.name === 'AbortError',
    );
  } finally {
    globalThis.fetch = orig;
  }
});
