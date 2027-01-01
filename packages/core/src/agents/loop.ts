import type { ChatMessage, ModelResponse, Provider, ToolSchema, Usage } from '../types.ts';
import { BudgetExhaustedError } from '../provider/provider.ts';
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
  let finalText = '';
  let steps = 0;

  for (let step = 0; step < deps.maxSteps; step++) {
    if (opts.signal?.aborted) throw new Error('aborted');
    if (deps.budget.exhausted) throw new BudgetExhaustedError();

    const release = await deps.semaphore.acquire();
    let resp: ModelResponse;
    try {
      resp = await deps.backoff.run(
        () =>
          deps.provider.chat({
            model: deps.model,
            messages,
            tools: deps.tools,
            promptCacheKey: deps.promptCacheKey,
            signal: opts.signal,
          }),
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
      step,
      usage: resp.usage,
      toolCalls: resp.toolCalls.map((t) => t.name),
    });

    finalText = resp.content;

    if (resp.toolCalls.length === 0) break;

    messages.push({ role: 'assistant', content: resp.content, toolCalls: resp.toolCalls });

    for (const tc of resp.toolCalls) {
      let args: Record<string, unknown> = {};
      try {
        const parsed = JSON.parse(tc.arguments || '{}');
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          args = parsed as Record<string, unknown>;
        }
      } catch {
        args = {};
      }
      const out = await executeTool(tc.name, args, deps.toolContext);
      messages.push({ role: 'tool', toolCallId: tc.id, content: out });
    }
  }

  return { finalText, steps, usage: total };
}
