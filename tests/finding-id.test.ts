import test from 'node:test';
import assert from 'node:assert/strict';
import { assignFindingIds, computeFindingId } from '../packages/core/src/findings/id.ts';
import type { Finding } from '../packages/core/src/types.ts';

const PROJECT = 'proj_0123456789ab';

function finding(file: string, title: string, extra: Partial<Finding> = {}): Finding {
  return {
    id: '',
    file,
    line: 1,
    severity: 'high',
    category: 'code-injection',
    title,
    evidence: 'eval(x)',
    explanation: 'x reaches eval',
    confidence: 0.9,
    role: 'scout',
    status: 'open',
    ...extra,
  };
}

test('finding id is deterministic and ignores path spelling, line, severity and status', () => {
  const base = computeFindingId(PROJECT, 'src/a.ts', 'use of eval');
  assert.match(base, /^finding_[0-9a-f]{16}$/);
  assert.equal(computeFindingId(PROJECT, './src/a.ts', 'use of eval'), base);
  assert.equal(computeFindingId(PROJECT, 'src\\a.ts', 'use of eval'), base);

  const moved = finding('src/a.ts', 'use of eval', { line: 99, severity: 'low', status: 'fix-applied' });
  assignFindingIds([moved], PROJECT);
  assert.equal(moved.id, base);

  assert.notEqual(computeFindingId(PROJECT, 'src/a.ts', 'sql injection'), base);
  assert.notEqual(computeFindingId('proj_ffffffffffff', 'src/a.ts', 'use of eval'), base);
  assert.notEqual(computeFindingId(PROJECT, 'src/b.ts', 'use of eval'), base);
});

test('duplicate titles on the same file get a stable ordinal suffix', () => {
  const first = [finding('a.ts', 'dup'), finding('a.ts', 'dup'), finding('a.ts', 'other')];
  assignFindingIds(first, PROJECT);
  assert.equal(new Set(first.map((f) => f.id)).size, 3);
  assert.equal(first[2].id, computeFindingId(PROJECT, 'a.ts', 'other'));

  const again = [finding('a.ts', 'dup'), finding('a.ts', 'dup')];
  assignFindingIds(again, PROJECT);
  assert.deepEqual(again.map((f) => f.id), first.slice(0, 2).map((f) => f.id));
});
