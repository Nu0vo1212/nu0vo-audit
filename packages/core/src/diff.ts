export interface DiffEntry {
  type: 'eq' | 'del' | 'ins';
  text: string;
  oldNo: number | null;
  newNo: number | null;
}

/** Classic LCS table diff for a pair of line arrays (kept for small inputs). */
function lcsOps(a: string[], b: string[]): Array<'eq' | 'del' | 'ins'> {
  const n = a.length;
  const m = b.length;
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

/** Lines that occur exactly once in both sides; the best split point for a big diff. */
function findAnchor(a: string[], b: string[]): [number, number] | null {
  const countA = new Map<string, number>();
  const posA = new Map<string, number>();
  for (let i = 0; i < a.length; i++) {
    countA.set(a[i], (countA.get(a[i]) ?? 0) + 1);
    posA.set(a[i], i);
  }
  const countB = new Map<string, number>();
  const posB = new Map<string, number>();
  for (let j = 0; j < b.length; j++) {
    countB.set(b[j], (countB.get(b[j]) ?? 0) + 1);
    posB.set(b[j], j);
  }
  let best: [number, number] | null = null;
  let bestScore = Number.POSITIVE_INFINITY;
  for (const [line, c] of countA) {
    if (c !== 1) continue;
    if (countB.get(line) !== 1) continue;
    if (line.trim() === '') continue;
    const i = posA.get(line) as number;
    const j = posB.get(line) as number;
    const score = Math.abs(i / a.length - j / b.length);
    if (score < bestScore) {
      bestScore = score;
      best = [i, j];
    }
  }
  return best;
}

/**
 * Diff two line arrays. Common prefix/suffix are trimmed first and large
 * regions are split on a line that is unique on both sides, so a one-line edit
 * in a 5000-line file stays a one-line diff instead of degrading to a
 * whole-file replacement.
 */
function computeOps(a: string[], b: string[]): Array<'eq' | 'del' | 'ins'> {
  const n = a.length;
  const m = b.length;
  if (n === 0) return Array(m).fill('ins') as Array<'eq' | 'del' | 'ins'>;
  if (m === 0) return Array(n).fill('del') as Array<'eq' | 'del' | 'ins'>;

  let prefix = 0;
  while (prefix < n && prefix < m && a[prefix] === b[prefix]) prefix++;
  let suffix = 0;
  while (suffix < n - prefix && suffix < m - prefix && a[n - 1 - suffix] === b[m - 1 - suffix]) suffix++;

  const aMid = a.slice(prefix, n - suffix);
  const bMid = b.slice(prefix, m - suffix);
  let mid: Array<'eq' | 'del' | 'ins'>;
  if (aMid.length === 0) {
    mid = Array(bMid.length).fill('ins') as Array<'eq' | 'del' | 'ins'>;
  } else if (bMid.length === 0) {
    mid = Array(aMid.length).fill('del') as Array<'eq' | 'del' | 'ins'>;
  } else if (aMid.length * bMid.length <= 4_000_000) {
    mid = lcsOps(aMid, bMid);
  } else {
    const anchor = findAnchor(aMid, bMid);
    if (anchor) {
      const [ai, bi] = anchor;
      mid = [
        ...computeOps(aMid.slice(0, ai), bMid.slice(0, bi)),
        'eq' as const,
        ...computeOps(aMid.slice(ai + 1), bMid.slice(bi + 1)),
      ];
    } else {
      mid = [
        ...(Array(aMid.length).fill('del') as Array<'eq' | 'del' | 'ins'>),
        ...(Array(bMid.length).fill('ins') as Array<'eq' | 'del' | 'ins'>),
      ];
    }
  }
  return [
    ...(Array(prefix).fill('eq') as Array<'eq' | 'del' | 'ins'>),
    ...mid,
    ...(Array(suffix).fill('eq') as Array<'eq' | 'del' | 'ins'>),
  ];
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
  // split on \n only: a trailing \r stays on its line, so a change of line
  // endings shows up as a change instead of vanishing from the diff
  const a = oldText === null ? [] : oldText.split('\n');
  const b = newText.split('\n');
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
      const shown = x.text.endsWith('\r') ? x.text.slice(0, -1) + '  (CRLF)' : x.text;
      out += prefix + shown + '\n';
    }
  }
  return out;
}
