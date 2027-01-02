import type { ChatMessage, ModelResponse, Provider, ToolSchema, Usage } from '../types.ts';
import { BudgetExhaustedError, isUpstreamRejection } from '../provider/provider.ts';
import type { Budget } from '../scheduler/budget.ts';
import type { Semaphore } from '../scheduler/semaphore.ts';
import type { Backoff } from '../scheduler/backoff.ts';
import { executeTool } from '../tools/registry.ts';
import type { ToolContext } from '../tools/registry.ts';
import type { AuditLogger } from '../logger.ts';

export interface LoopDeps {
  provider: Provider;
  model: string;
  tools: ToolSchema[];
  promptCacheKey: string;
  budget: Budget;
  semaphore: Semaphore;
  backoff: Backoff;
  maxSteps: number;
  /** Tool calls allowed in this agent; once spent the model is called with no tools. */
  maxToolCalls?: number;
  /** Other model to use when the primary deterministically rejects the request. */
  fallback?: { provider: Provider; model: string };
  toolContext: ToolContext;
  onUsage?: (u: Usage) => void;
  logger: AuditLogger;
}

export interface LoopResult {
  finalText: string;
  steps: number;
  usage: Usage;
}

export async function runAgentLoop(opts: {
  systemPrompt: string;
  userContent: string;
  deps: LoopDeps;
  signal?: AbortSignal;
}): Promise<LoopResult> {
  const deps = opts.deps;
  const messages: ChatMessage[] = [
    { role: 'system', content: opts.systemPrompt },
    { role: 'user', content: opts.userContent },
  ];

  const total: Usage = { input: 0, output: 0, cachedInput: 0 };
  let usedModel = deps.model;
  const callModel = async (msgs: ChatMessage[], tools: ToolSchema[]): Promise<ModelResponse> => {
    try {
      return await deps.provider.chat({
        model: usedModel,
        messages: msgs,
        tools,
        promptCacheKey: deps.promptCacheKey,
        signal: opts.signal,
      });
    } catch (e) {
      if (deps.fallback && isUpstreamRejection(e)) {
        deps.logger.log('model_fallback', {
          agentId: deps.toolContext.agentId,
          role: deps.toolContext.role,
          from: usedModel,
          to: deps.fallback.model,
          error: (e as Error).message.slice(0, 200),
        });
        usedModel = deps.fallback.model;
        return await deps.fallback.provider.chat({
          model: usedModel,
          messages: msgs,
          tools,
          promptCacheKey: deps.promptCacheKey,
          signal: opts.signal,
        });
      }
      throw e;
    }
  };
  const allowedTools = new Set(deps.tools.map((t) => t.name));
  const maxToolCalls = deps.maxToolCalls ?? Number.POSITIVE_INFINITY;
  const seenCalls = new Set<string>();
  let toolCallsUsed = 0;
  let finalText = '';
  let steps = 0;
  let finished = false;

  for (let step = 0; step < deps.maxSteps; step++) {
    if (opts.signal?.aborted) throw new Error('aborted');
    if (deps.budget.exhausted) throw new BudgetExhaustedError();

    // once the tool budget is spent the model is offered no tools at all, so
    // the next answer has to be text
    const toolsOpen = toolCallsUsed < maxToolCalls;
    const offeredTools = toolsOpen ? deps.tools : [];
    const allowedNow = toolsOpen ? allowedTools : new Set<string>();

    const release = await deps.semaphore.acquire();
    let resp: ModelResponse;
    try {
      resp = await deps.backoff.run(() => callModel(messages, offeredTools), undefined, opts.signal);
    } finally {
      release();
    }

    steps++;
    total.input += resp.usage.input ?? 0;
    total.output += resp.usage.output ?? 0;
    total.cachedInput = (total.cachedInput ?? 0) + (resp.usage.cachedInput ?? 0);
    deps.budget.commit(resp.usage);
    deps.onUsage?.(resp.usage);

    deps.logger.log('model_call', {
      agentId: deps.toolContext.agentId,
      role: deps.toolContext.role,
      model: deps.model,
      step,
      usage: resp.usage,
      toolCalls: resp.toolCalls.map((t) => t.name),
    });

    finalText = resp.content;

    if (resp.finishReason === 'length') {
      // a cut-off answer is not an answer: JSON parses to nothing and "no
      // findings" would be cached for a file nobody actually read to the end
      deps.logger.log('model_truncated', {
        agentId: deps.toolContext.agentId,
        role: deps.toolContext.role,
        model: deps.model,
        step,
      });
      throw new Error(`model output truncated (finishReason=length) at step ${step}`);
    }

    if (resp.toolCalls.length === 0) {
      finished = true;
      break;
    }

    messages.push({ role: 'assistant', content: resp.content, toolCalls: resp.toolCalls });

    for (const tc of resp.toolCalls) {
      const sig = tc.name + '|' + (tc.arguments ?? '');
      if (seenCalls.has(sig)) {
        // the same call twice in one agent: hand back a pointer instead of
        // paying for the same tool output a second time
        deps.logger.log('tool_repeat', { agentId: deps.toolContext.agentId, tool: tc.name });
        messages.push({
          role: 'tool',
          toolCallId: tc.id,
          content: 'ALREADY RETURNED ABOVE — you made this exact call before. Use that result and answer now.',
        });
        continue;
      }
      seenCalls.add(sig);
      toolCallsUsed++;
      if (!allowedNow.has(tc.name)) {
        deps.logger.log('tool_not_available', { agentId: deps.toolContext.agentId, tool: tc.name });
        messages.push({
          role: 'tool',
          toolCallId: tc.id,
          content: `ERROR: tool not available to this agent: ${tc.name}`,
        });
        continue;
      }
      let args: Record<string, unknown> = {};
      try {
        const parsed = JSON.parse(tc.arguments || '{}');
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('arguments must be a JSON object');
        }
        args = parsed as Record<string, unknown>;
      } catch (e) {
        // never run a tool on arguments the model did not actually send
        messages.push({
          role: 'tool',
          toolCallId: tc.id,
          content: `ERROR: invalid JSON arguments for ${tc.name}: ${(e as Error).message}`,
        });
        continue;
      }
      const out = await executeTool(tc.name, args, deps.toolContext);
      messages.push({ role: 'tool', toolCallId: tc.id, content: out });
    }
  }

  if (!finished) {
    // the model spent its whole step budget on tool calls: ask once for the
    // final answer with no tools attached instead of dropping the file
    deps.logger.log('loop_finalize', {
      agentId: deps.toolContext.agentId,
      role: deps.toolContext.role,
      model: deps.model,
      steps,
    });
    const release = await deps.semaphore.acquire();
    let resp: ModelResponse;
    try {
      resp = await deps.backoff.run(
        () =>
          callModel(
            [
              ...messages,
              {
                role: 'user',
                content: 'STEP LIMIT REACHED. Do not call any more tools. Reply now with your final answer only.',
              },
            ],
            [],
          ),
        undefined,
        opts.signal,
      );
    } finally {
      release();
    }
    steps++;
    total.input += resp.usage.input ?? 0;
    total.output += resp.usage.output ?? 0;
    total.cachedInput = (total.cachedInput ?? 0) + (resp.usage.cachedInput ?? 0);
    deps.budget.commit(resp.usage);
    deps.onUsage?.(resp.usage);
    deps.logger.log('model_call', {
      agentId: deps.toolContext.agentId,
      role: deps.toolContext.role,
      model: deps.model,
      step: steps - 1,
      usage: resp.usage,
      toolCalls: resp.toolCalls.map((t) => t.name),
      finalize: true,
    });
    if (resp.finishReason === 'length') {
      throw new Error(`model output truncated (finishReason=length) at step ${steps - 1}`);
    }
    if (resp.content.trim().length > 0) {
      finalText = resp.content;
      finished = true;
    }
  }

  if (!finished) {
    throw new Error(`agent stopped after ${steps} step(s) without a final answer`);
  }

  return { finalText, steps, usage: total };
}
