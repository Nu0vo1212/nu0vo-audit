import type { ChatMessage, ModelRequest, ModelResponse, Provider, ProviderConfig, ToolCall } from '../types.ts';
import { NetworkError, ProviderError, RateLimitError, parseRetryAfter } from './provider.ts';

interface AnthropicBlock {
  type: string;
  [key: string]: unknown;
}

function toAnthropicMessages(messages: ChatMessage[]): Array<{ role: 'user' | 'assistant'; content: AnthropicBlock[] }> {
  const out: Array<{ role: 'user' | 'assistant'; content: AnthropicBlock[] }> = [];
  const push = (role: 'user' | 'assistant', blocks: AnthropicBlock[]) => {
    if (blocks.length === 0) return;
    const last = out[out.length - 1];
    if (last && last.role === role) {
      last.content.push(...blocks);
    } else {
      out.push({ role, content: blocks });
    }
  };

  for (const m of messages) {
    if (m.role === 'system') continue;
    if (m.role === 'user') {
      push('user', [{ type: 'text', text: m.content }]);
    } else if (m.role === 'assistant') {
      const blocks: AnthropicBlock[] = [];
      if (m.content) blocks.push({ type: 'text', text: m.content });
      for (const tc of m.toolCalls ?? []) {
        let input: unknown = {};
        try {
          input = JSON.parse(tc.arguments || '{}');
        } catch {
          input = {};
        }
        blocks.push({ type: 'tool_use', id: tc.id, name: tc.name, input });
      }
      push('assistant', blocks);
    } else if (m.role === 'tool') {
      push('user', [
        { type: 'tool_result', tool_use_id: m.toolCallId ?? '', content: m.content },
      ]);
    }
  }
  return out;
}

export function createAnthropicProvider(name: string, cfg: ProviderConfig): Provider {
  const baseUrl = (cfg.baseUrl ?? 'https://api.anthropic.com').replace(/\/+$/, '');
  const apiKey = cfg.apiKey ?? (cfg.apiKeyEnv ? process.env[cfg.apiKeyEnv] : process.env.ANTHROPIC_API_KEY) ?? '';

  return {
    name,
    async chat(req: ModelRequest): Promise<ModelResponse> {
      const systemTexts = req.messages.filter((m) => m.role === 'system').map((m) => m.content);
      const system = systemTexts.length > 0 ? systemTexts.join('\n\n') : undefined;

      const body: Record<string, unknown> = {
        model: req.model,
        max_tokens: req.maxTokens ?? 4096,
        messages: toAnthropicMessages(req.messages),
      };
      if (system) {
        body.system = req.promptCacheKey
          ? [{ type: 'text', text: system, cache_control: { type: 'ephemeral' } }]
          : [{ type: 'text', text: system }];
      }
      if (req.tools && req.tools.length > 0) {
        body.tools = req.tools.map((t) => ({
          name: t.name,
          description: t.description,
          input_schema: t.parameters,
        }));
      }
      if (typeof req.temperature === 'number') body.temperature = req.temperature;

      let res: Response;
      try {
        res = await fetch(`${baseUrl}/v1/messages`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'anthropic-version': '2023-06-01',
            ...(apiKey ? { 'x-api-key': apiKey } : {}),
            ...(cfg.defaultHeaders ?? {}),
          },
          body: JSON.stringify(body),
          signal: req.signal,
        });
      } catch (e) {
        if ((e as Error)?.name === 'AbortError') throw e;
        throw new NetworkError(`anthropic transport error: ${(e as Error)?.message ?? String(e)}`);
      }

      if (res.status === 429 || res.status === 503) {
        throw new RateLimitError(
          `anthropic rate limited: ${res.status}`,
          parseRetryAfter(res.headers.get('retry-after')),
        );
      }
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new ProviderError(`anthropic error ${res.status}: ${text.slice(0, 500)}`, res.status);
      }

      let data: any;
      try {
        data = await res.json();
      } catch (e) {
        if ((e as Error)?.name === 'AbortError') throw e;
        throw new NetworkError(`anthropic response read failed: ${(e as Error)?.message ?? String(e)}`);
      }
      const blocks: AnthropicBlock[] = data.content ?? [];
      let text = '';
      const toolCalls: ToolCall[] = [];
      for (const b of blocks) {
        if (b.type === 'text') text += typeof b.text === 'string' ? b.text : '';
        if (b.type === 'tool_use') {
          toolCalls.push({
            id: String(b.id ?? `toolu_${toolCalls.length}`),
            name: String(b.name ?? ''),
            arguments: JSON.stringify(b.input ?? {}),
          });
        }
      }
      const usage = data.usage ?? {};
      return {
        content: text,
        toolCalls,
        finishReason: data.stop_reason === 'tool_use' ? 'tool_calls' : data.stop_reason === 'max_tokens' ? 'length' : 'stop',
        usage: {
          input: usage.input_tokens ?? 0,
          output: usage.output_tokens ?? 0,
          cachedInput: usage.cache_read_input_tokens,
        },
      };
    },
  };
}
