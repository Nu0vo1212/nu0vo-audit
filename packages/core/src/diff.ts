export interface DiffEntry {
  type: 'eq' | 'del' | 'ins';
  text: string;
  oldNo: number | null;
  newNo: number | null;
}

function computeOps(a: string[], b: string[]): Array<'eq' | 'del' | 'ins'> {
  const n = a.length;
  const m = b.length;
  // Fall back to whole-file replacement for very large inputs.
  if (n * m > 4_000_000) {
    return [...Array(n).fill('del'), ...Array(m).fill('ins')] as Array<'eq' | 'del' | 'ins'>;
  }
  const dp: Uint32Array[] = [];
  for (let i = 0; i <= n; i++) dp.push(new Uint32Array(m + 1));
  for (let i = 1; i <= n; i++) {
    for (let j = 1; j <= m; j++) {
      if (a[i - 1] === b[j - 1]) {
        dp[i][j] = dp[i - 1][j - 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i - 1][j], dp[i][j - 1]);
      }
    }
  }
  const ops: Array<'eq' | 'del' | 'ins'> = [];
  let i = n;
  let j = m;
  while (i > 0 && j > 0) {
    if (a[i - 1] === b[j - 1]) {
      ops.push('eq');
      i--;
      j--;
    } else if (dp[i - 1][j] >= dp[i][j - 1]) {
      ops.push('del');
      i--;
    } else {
      ops.push('ins');
      j--;
    }
  }
  while (i > 0) {
    ops.push('del');
    i--;
  }
  while (j > 0) {
    ops.push('ins');
    j--;
  }
  ops.reverse();
  return ops;
}

function buildEntries(a: string[], b: string[], ops: Array<'eq' | 'del' | 'ins'>): DiffEntry[] {
  const entries: DiffEntry[] = [];
  let oi = 0;
  let ni = 0;
  for (const op of ops) {
    if (op === 'eq') {
      entries.push({ type: 'eq', text: a[oi], oldNo: oi + 1, newNo: ni + 1 });
      oi++;
      ni++;
    } else if (op === 'del') {
      entries.push({ type: 'del', text: a[oi], oldNo: oi + 1, newNo: null });
      oi++;
    } else {
      entries.push({ type: 'ins', text: b[ni], oldNo: null, newNo: ni + 1 });
      ni++;
    }
  }
  return entries;
}

/** Within each changed run, emit deletions before insertions (conventional unified diff). */
function normalizeOps(ops: Array<'eq' | 'del' | 'ins'>): Array<'eq' | 'del' | 'ins'> {
  const out: Array<'eq' | 'del' | 'ins'> = [];
  let i = 0;
  while (i < ops.length) {
    if (ops[i] === 'eq') {
      out.push('eq');
      i++;
      continue;
    }
    const dels: Array<'eq' | 'del' | 'ins'> = [];
    const inss: Array<'eq' | 'del' | 'ins'> = [];
    while (i < ops.length && ops[i] !== 'eq') {
      if (ops[i] === 'del') dels.push('del');
      else inss.push('ins');
      i++;
    }
    out.push(...dels, ...inss);
  }
  return out;
}

/** Minimal unified diff with 3 lines of context. */
export function unifiedDiff(
  oldText: string | null,
  newText: string,
  oldName: string,
  newName: string,
  context = 3,
): string {
  const a = oldText === null ? [] : oldText.split(/\r?\n/);
  const b = newText.split(/\r?\n/);
  const ops = normalizeOps(computeOps(a, b));
  const entries = buildEntries(a, b, ops);

  const changedIdx: number[] = [];
  entries.forEach((e, i) => {
    if (e.type !== 'eq') changedIdx.push(i);
  });

  const header = `--- ${oldText === null ? '/dev/null' : oldName}\n+++ ${newName}\n`;
  if (changedIdx.length === 0) return header;

  const ranges: Array<[number, number]> = [];
  for (const idx of changedIdx) {
    const s = Math.max(0, idx - context);
    const e = Math.min(entries.length - 1, idx + context);
    const last = ranges[ranges.length - 1];
    if (last && s <= last[1] + 1) {
      last[1] = e;
    } else {
      ranges.push([s, e]);
    }
  }

  let out = header;
  for (const [s, e] of ranges) {
    const sub = entries.slice(s, e + 1);
    const oldCount = sub.filter((x) => x.type !== 'ins').length;
    const newCount = sub.filter((x) => x.type !== 'del').length;

    let oldStart = 0;
    let newStart = 0;
    const firstOld = sub.find((x) => x.oldNo !== null);
    const firstNew = sub.find((x) => x.newNo !== null);
    if (firstOld && firstOld.oldNo !== null) oldStart = firstOld.oldNo;
    else oldStart = entries[s - 1]?.oldNo ?? 0;
    if (firstNew && firstNew.newNo !== null) newStart = firstNew.newNo;
    else newStart = entries[s - 1]?.newNo ?? 0;

    out += `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@\n`;
    for (const x of sub) {
      const prefix = x.type === 'eq' ? ' ' : x.type === 'del' ? '-' : '+';
      out += prefix + x.text + '\n';
    }
  }
  return out;
}
