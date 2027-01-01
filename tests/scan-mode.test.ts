import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import { runAgentLoop } from '../packages/core/src/agents/loop.ts';
import { runScout } from '../packages/core/src/agents/roles.ts';
import { scoutSystemPrompt, reviewerSystemPrompt } from '../packages/core/src/agents/prompts.ts';
import { NetworkError } from '../packages/core/src/provider/provider.ts';
import { Backoff } from '../packages/core/src/scheduler/backoff.ts';
import { Budget } from '../packages/core/src/scheduler/budget.ts';
import { Semaphore } from '../packages/core/src/scheduler/semaphore.ts';
import { AuditLogger } from '../packages/core/src/logger.ts';
import { ApprovalQueue } from '../packages/core/src/approval/queue.ts';
import { TOOL_SCHEMAS } from '../packages/core/src/tools/registry.ts';
import type { AuditConfig, FakeScript, ModelResponse, Provider, ToolSchema } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject } from './helpers.ts';

const SRC = 'export function run(x: string) { return eval(x); }\n';

function script(): FakeScript {
  return {
    entries: [
      { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      {
        match: '[REVIEWER] FILE: a.ts',
        turns: [{ content: findingJson('a.ts', 1).replace('use of eval', 'REVIEWER MARKER') }],
      },
    ],
    defaultContent: '[]',
  };
}

function config(root: string, extra: Partial<AuditConfig> = {}): AuditConfig {
  return {
    projectRoot: root,
    providers: { fake: { type: 'fake', script: script() } },
    models: {
      scout: { provider: 'fake', model: 'fake-scout' },
      reviewer: { provider: 'fake', model: 'fake-reviewer' },
      fixer: { provider: 'fake', model: 'fake-fixer' },
    },
    maxFixFindings: 1,
    ...extra,
  };
}

test('scan mode runs scout only: no reviewer pass, no fixes', async () => {
  const root = makeTempProject({ 'a.ts': SRC });
  try {
    const run = startAudit(config(root, { auditMode: 'scan' }));
    const report = await run.done;

    assert.equal(report.state, 'completed');
    assert.equal(report.mode, 'scan');
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].role, 'scout');
    assert.ok(!report.findings.some((f) => f.title.includes('REVIEWER MARKER')), 'reviewer must not run in scan mode');
    assert.equal(report.approvals.length, 0);
    assert.equal(report.decisions.length, 0);

    const log = fs.readFileSync(path.join(root, '.nu0vo', 'logs', `${report.auditId}.jsonl`), 'utf8');
    assert.ok(!log.includes('"type":"review_done"'), 'no review_done in scan mode');
    assert.ok(log.includes('"type":"scan_mode_done"'));
  } finally {
    cleanup(root);
  }
});

test('full mode is still the default and runs the reviewer', async () => {
  const root = makeTempProject({ 'a.ts': SRC });
  try {
    const run = startAudit(config(root, {}));
    const report = await run.done;
    assert.equal(report.mode, 'full');
    assert.ok(report.findings.some((f) => f.role === 'reviewer'));
  } finally {
    cleanup(root);
  }
});

test('scan-mode scout is told it has no tools and gets an empty tool list', async () => {
  assert.match(scoutSystemPrompt(true), /no tools in this pass/);
  assert.doesNotMatch(scoutSystemPrompt(false), /no tools in this pass/);
  assert.match(reviewerSystemPrompt(), /Do not call read_file on the file under review/);

  const seen: { tools: string[]; prompt: string }[] = [];
  const provider: Provider = {
    name: 'p',
    async chat(req) {
      seen.push({ tools: (req.tools ?? []).map((t) => t.name), prompt: req.messages[0].content });
      return { content: '[]', toolCalls: [], finishReason: 'stop', usage: { input: 1, output: 1 } };
    },
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-scan-'));
  const logger = new AuditLogger(path.join(dir, 'log.jsonl'));
  await runScout(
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
      tools: TOOL_SCHEMAS as ToolSchema[],
      maxSteps: 3,
      commandTimeoutMs: 1000,
    },
    'scout_a.ts#1',
    'a.ts',
    SRC,
    undefined,
    undefined,
    [],
  );
  assert.equal(seen.length, 1);
  assert.deepEqual(seen[0].tools, []);
  assert.match(seen[0].prompt, /no tools in this pass/);
});

test('the tool budget closes the tool list so the model has to answer', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-budget-'));
  const logger = new AuditLogger(path.join(dir, 'log.jsonl'));
  const seenTools: string[][] = [];
  const toolCall: ModelResponse = {
    content: '',
    toolCalls: [{ id: 'c1', name: 'read_file', arguments: '{"path":"a.ts"}' }],
    finishReason: 'tool_calls',
    usage: { input: 10, output: 5 },
  };
  const final: ModelResponse = { content: '[]', toolCalls: [], finishReason: 'stop', usage: { input: 10, output: 5 } };
  const seq = [toolCall, toolCall, final];
  let i = 0;
  const provider: Provider = {
    name: 'p',
    async chat(req) {
      seenTools.push((req.tools ?? []).map((t) => t.name));
      return seq[Math.min(i++, seq.length - 1)];
    },
  };
  const res = await runAgentLoop({
    systemPrompt: 's',
    userContent: 'u',
    deps: {
      provider,
      model: 'm',
      tools: [{ name: 'read_file', description: 'read', parameters: { type: 'object', properties: {} } }],
      promptCacheKey: 'k',
      budget: new Budget(0),
      semaphore: new Semaphore(1),
      backoff: new Backoff(),
      maxSteps: 6,
      maxToolCalls: 1,
      toolContext: { root: dir, auditId: 'aud_t', agentId: 'scout_x', role: 'scout', logger, commandTimeoutMs: 1000 } as any,
      logger,
    },
  });
  assert.equal(res.finalText, '[]');
  assert.deepEqual(seenTools[0], ['read_file']);
  assert.deepEqual(seenTools[1], [], 'second call after the tool budget is spent offers no tools');
});

test('the same tool call twice in one agent is short-circuited', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-repeat-'));
  const logger = new AuditLogger(path.join(dir, 'log.jsonl'));
  const call: ModelResponse = {
    content: '',
    toolCalls: [{ id: 'c1', name: 'search', arguments: '{"pattern":"eval"}' }],
    finishReason: 'tool_calls',
    usage: { input: 10, output: 5 },
  };
  const final: ModelResponse = { content: '[]', toolCalls: [], finishReason: 'stop', usage: { input: 10, output: 5 } };
  const seq = [call, call, final];
  let i = 0;
  const provider: Provider = {
    name: 'p',
    chat: async () => seq[Math.min(i++, seq.length - 1)],
  };
  const res = await runAgentLoop({
    systemPrompt: 's',
    userContent: 'u',
    deps: {
      provider,
      model: 'm',
      tools: [{ name: 'search', description: 'search', parameters: { type: 'object', properties: {} } }],
      promptCacheKey: 'k',
      budget: new Budget(0),
      semaphore: new Semaphore(1),
      backoff: new Backoff(),
      maxSteps: 6,
      maxToolCalls: 5,
      toolContext: { root: dir, auditId: 'aud_t', agentId: 'scout_x', role: 'scout', logger, commandTimeoutMs: 1000 } as any,
      logger,
    },
  });
  assert.equal(res.finalText, '[]');
  const log = fs.readFileSync(path.join(dir, 'log.jsonl'), 'utf8');
  assert.ok(log.includes('"type":"tool_repeat"'));
  assert.equal((log.match(/"type":"tool_repeat"/g) ?? []).length, 1);
});

test('NetworkError is imported for the retry path', () => {
  assert.equal(new NetworkError('x').name, 'NetworkError');
});
