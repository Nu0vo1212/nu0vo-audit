import type { ChatMessage, ModelRequest, ModelResponse, Provider, ProviderConfig, ToolCall } from '../types.ts';
import { NetworkError, ProviderError, RateLimitError, parseRetryAfter } from './provider.ts';

const TRANSIENT_GATEWAY = /no usable account|upstream quota|rate limit|too many requests|temporarily unavailable|every candidate is disabled/i;

/** A gateway 5xx that actually reports an upstream capacity problem. */
function isTransientGatewayError(status: number, body: string): boolean {
  return (status === 500 || status === 502 || status === 504) && TRANSIENT_GATEWAY.test(body);
}

function toOpenAIMessages(messages: ChatMessage[]): unknown[] {
  return messages.map((m) => {
    if (m.role === 'assistant') {
      const out: Record<string, unknown> = {
        role: 'assistant',
        content: m.content && m.content.length > 0 ? m.content : null,
      };
      if (m.toolCalls && m.toolCalls.length > 0) {
        out.tool_calls = m.toolCalls.map((tc) => ({
          id: tc.id,
          type: 'function',
          function: { name: tc.name, arguments: tc.arguments },
        }));
      }
      return out;
    }
    if (m.role === 'tool') {
      return { role: 'tool', tool_call_id: m.toolCallId, content: m.content };
    }
    return { role: m.role, content: m.content };
  });
}

export function createOpenAICompatProvider(name: string, cfg: ProviderConfig): Provider {
  const baseUrl = (cfg.baseUrl ?? 'https://api.openai.com/v1').replace(/\/+$/, '');
  const apiKey = cfg.apiKey ?? (cfg.apiKeyEnv ? process.env[cfg.apiKeyEnv] : process.env.OPENAI_API_KEY) ?? '';
  // a request that never answers must fail into the backoff path instead of
  // holding a concurrency slot forever
  const timeoutMs = cfg.timeoutMs ?? 240_000;

  return {
    name,
    async chat(req: ModelRequest): Promise<ModelResponse> {
      const body: Record<string, unknown> = {
        model: req.model,
        messages: toOpenAIMessages(req.messages),
      };
      if (req.tools && req.tools.length > 0) {
        body.tools = req.tools.map((t) => ({
          type: 'function',
          function: { name: t.name, description: t.description, parameters: t.parameters },
        }));
      }
      if (typeof req.temperature === 'number') body.temperature = req.temperature;
      if (typeof req.maxTokens === 'number') body.max_tokens = req.maxTokens;

      const timeoutSignal = AbortSignal.timeout(timeoutMs);
      const signal = req.signal ? AbortSignal.any([req.signal, timeoutSignal]) : timeoutSignal;

      let res: Response;
      try {
        res = await fetch(`${baseUrl}/chat/completions`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {}),
            ...(cfg.defaultHeaders ?? {}),
          },
          body: JSON.stringify(body),
          signal,
        });
      } catch (e) {
        if ((e as Error)?.name === 'AbortError') throw e;
        if ((e as Error)?.name === 'TimeoutError' || timeoutSignal.aborted) {
          throw new NetworkError(`openai-compat request timed out after ${timeoutMs} ms`);
        }
        throw new NetworkError(`openai-compat transport error: ${(e as Error)?.message ?? String(e)}`);
      }

      if (res.status === 429 || res.status === 503) {
        throw new RateLimitError(
          `openai-compat rate limited: ${res.status}`,
          parseRetryAfter(res.headers.get('retry-after')),
        );
      }
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        // the gateway wraps upstream account-pool outages in a 502; those are
        // transient and worth a backoff retry, unlike a rejected request body
        if (isTransientGatewayError(res.status, text)) {
          throw new RateLimitError(
            `openai-compat upstream unavailable: ${res.status}: ${text.slice(0, 200)}`,
            parseRetryAfter(res.headers.get('retry-after')),
          );
        }
        throw new ProviderError(`openai-compat error ${res.status}: ${text.slice(0, 500)}`, res.status);
      }

      let data: any;
      try {
        data = await res.json();
      } catch (e) {
        if ((e as Error)?.name === 'AbortError' && !timeoutSignal.aborted) throw e;
        if (timeoutSignal.aborted) throw new NetworkError(`openai-compat response timed out after ${timeoutMs} ms`);
        throw new NetworkError(`openai-compat response read failed: ${(e as Error)?.message ?? String(e)}`);
      }
      const choice = data.choices?.[0];
      if (!choice) {
        // a 200 with an error envelope or an empty choices array is a provider failure
        const detail = data?.error?.message ?? data?.message ?? JSON.stringify(data).slice(0, 300);
        throw new ProviderError('openai-compat returned no choices: ' + detail, 200);
      }
      const message = choice.message ?? {};
      const toolCalls: ToolCall[] = [];
      for (const tc of message.tool_calls ?? []) {
        toolCalls.push({
          id: tc.id ?? `call_${toolCalls.length}`,
          name: tc.function?.name ?? '',
          arguments: tc.function?.arguments ?? '{}',
        });
      }
      const usage = data.usage ?? {};
      const finish = choice?.finish_reason;
      return {
        content: typeof message.content === 'string' ? message.content : '',
        toolCalls,
        finishReason: finish === 'tool_calls' ? 'tool_calls' : finish === 'length' ? 'length' : 'stop',
        usage: {
          input: usage.prompt_tokens ?? 0,
          output: usage.completion_tokens ?? 0,
          cachedInput: usage.prompt_tokens_details?.cached_tokens,
        },
      };
    },
  };
}
