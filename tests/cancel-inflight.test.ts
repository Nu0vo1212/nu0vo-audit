import test from 'node:test';
import assert from 'node:assert/strict';
import { startAudit } from '../packages/core/src/audit.ts';
import type { AuditConfig, FakeScript } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject, readFile, waitFor } from './helpers.ts';

const FILE = 'export function run(x: string) { return eval(x); }\n';
const FIX = 'export function run(x: string) { return Number(x); }\n';

function script(): FakeScript {
  return {
    entries: [
      { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      {
        match: '[FIXER] FILE: a.ts',
        turns: [
          {
            toolCalls: [
              { name: 'request_write_file', arguments: { path: 'a.ts', newContent: FIX, reason: 'drop eval' } },
            ],
          },
          { content: 'proposed a fix' },
        ],
      },
    ],
    defaultContent: '[]',
  };
}

test('cancel during an in-flight apply turns cancelled only once the write lands', async () => {
  const root = makeTempProject({ 'a.ts': FILE });
  try {
    const cfg: AuditConfig = {
      projectRoot: root,
      providers: { fake: { type: 'fake', script: script() } },
      models: {
        scout: { provider: 'fake', model: 'fake-scout' },
        reviewer: { provider: 'fake', model: 'fake-reviewer' },
        fixer: { provider: 'fake', model: 'fake-fixer' },
      },
      maxFixFindings: 1,
    };
    const run = startAudit(cfg);
    await waitFor(() => run.listPending().length === 1, 8000);
    const req = run.listPending()[0];

    // hold the write open so the cancel lands in the middle of the apply
    const applier = (run as any).applier;
    const realApply = applier.apply.bind(applier);
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => {
      release = r;
    });
    applier.apply = async (request: unknown) => {
      await gate;
      return realApply(request);
    };

    const approving = run.approve(req.id, req.contentHash, 'main');
    await waitFor(() => (run as any).queue.applying().includes(req.id), 2000);

    run.cancel();
    assert.notEqual(run.currentState, 'cancelled', 'the run is not cancelled while a write is in flight');

    release();
    await approving;
    await waitFor(() => run.currentState === 'cancelled', 4000);
    assert.equal(run.currentState, 'cancelled');
    assert.equal(readFile(root, 'a.ts'), FIX, 'the approved write landed before the cancel took effect');

    // a cancelled run refuses new decisions
    const again = await run.decide('dec_whatever', 'apply');
    assert.equal(again.ok, false);
  } finally {
    cleanup(root);
  }
});
