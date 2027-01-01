import type {
  FakeScript,
  FakeScriptEntry,
  FakeTurn,
  ModelRequest,
  ModelResponse,
  Provider,
  ToolCall,
} from '../types.ts';

interface EntryState {
  entry: FakeScriptEntry;
  used: number;
}

export interface FakeProviderOptions {
  /** Keep request bodies so tests can assert on them (default true). */
  keepRequests?: boolean;
  /** Oldest retained requests are dropped beyond this many (default 5000). */
  maxRetained?: number;
}

export class FakeProvider implements Provider {
  readonly name: string;
  readonly requests: ModelRequest[] = [];
  private states: EntryState[];
  private defaultContent: string;
  private callCounter = 0;
  private keepRequests: boolean;
  private maxRetained: number;

  constructor(name: string, script: FakeScript = {}, opts: FakeProviderOptions = {}) {
    this.name = name;
    this.states = (script.entries ?? []).map((entry) => ({ entry, used: 0 }));
    this.defaultContent = script.defaultContent ?? '';
    this.keepRequests = opts.keepRequests ?? true;
    this.maxRetained = Math.max(1, opts.maxRetained ?? 5000);
  }

  async chat(req: ModelRequest): Promise<ModelResponse> {
    if (this.keepRequests) {
      this.requests.push(req);
      if (this.requests.length > this.maxRetained) {
        this.requests.splice(0, this.requests.length - this.maxRetained);
      }
    }
    const haystack = req.messages.map((m) => m.content).join('\n');
    const state = this.states.find((s) => {
      const m = s.entry.match;
      return m === undefined || m === '' || haystack.includes(m);
    });

    let turn: FakeTurn | undefined;
    if (state) {
      const idx = Math.min(state.used, state.entry.turns.length - 1);
      turn = state.entry.turns[idx];
      state.used++;
    }

    const callIndex = this.callCounter++;
    const toolCalls: ToolCall[] = (turn?.toolCalls ?? []).map((tc, i) => ({
      id: `fake_${callIndex}_${i}`,
      name: tc.name,
      arguments: JSON.stringify(tc.arguments ?? {}),
    }));

    const content = turn?.content ?? (turn ? '' : this.defaultContent);
    return {
      content,
      toolCalls,
      finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
      usage: {
        input: turn?.usage?.input ?? 100,
        output: turn?.usage?.output ?? 20,
        cachedInput: turn?.usage?.cachedInput,
      },
    };
  }
}
