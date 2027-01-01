import crypto from 'node:crypto';
import type { Finding } from '../types.ts';

/**
 * Deterministic identifier for a finding.
 *
 * Derived only from immutable identifying data — projectId, normalized file
 * path and the finding title — never from severity, line numbers, evidence
 * or status. The same issue therefore gets the same id on every run, across
 * revalidation, and on any machine, which is what lets findings be merged,
 * revalidated and resumed instead of duplicated.
 */
export function computeFindingId(projectId: string, filePath: string, title: string): string {
  const norm = filePath.replaceAll('\\', '/').replace(/^\.\//, '');
  const h = crypto.createHash('sha256').update(`${projectId}\0${norm}\0${title}`).digest('hex');
  return `finding_${h.slice(0, 16)}`;
}

/**
 * Assign ids in place. Two findings on the same file with an identical title
 * are disambiguated by a stable ordinal so ids stay unique inside a batch.
 */
export function assignFindingIds(findings: Finding[], projectId: string): Finding[] {
  const used = new Set<string>();
  for (const f of findings) {
    if (f.id && !used.has(f.id) && f.id.startsWith('finding_')) {
      used.add(f.id);
      continue;
    }
    let id = computeFindingId(projectId, f.file, f.title);
    for (let n = 2; used.has(id); n++) {
      id = computeFindingId(projectId, f.file, `${f.title}\0${n}`);
    }
    used.add(id);
    f.id = id;
  }
  return findings;
}

/**
 * Merge the state that must survive a re-run (approval outcome, verdict)
 * from an older copy of the same finding into a freshly produced one.
 */
export function mergeFindingState(prev: Finding | undefined, next: Finding): Finding {
  if (!prev) return next;
  const out: Finding = { ...next };
  if (next.status === 'open' && (prev.status === 'fix-applied' || prev.status === 'fix-rejected')) {
    out.status = prev.status;
  }
  if (out.verdict === undefined && prev.verdict !== undefined) {
    out.verdict = prev.verdict;
    out.revalidatedAt = prev.revalidatedAt;
  }
  if (out.fileHash === undefined && prev.fileHash !== undefined) out.fileHash = prev.fileHash;
  return out;
}
