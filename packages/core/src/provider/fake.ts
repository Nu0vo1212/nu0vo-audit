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

export class FakeProvider implements Provider {
  readonly name: string;
  readonly requests: ModelRequest[] = [];
  private states: EntryState[];
  private defaultContent: string;
  private callCounter = 0;

  constructor(name: string, script: FakeScript = {}) {
    this.name = name;
    this.states = (script.entries ?? []).map((entry) => ({ entry, used: 0 }));
    this.defaultContent = script.defaultContent ?? '';
  }

  async chat(req: ModelRequest): Promise<ModelResponse> {
    this.requests.push(req);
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
