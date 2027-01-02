import type { Finding, Severity, SkipEntry } from '../types.ts';
import { assignFindingIds } from '../findings/id.ts';
import { toPosix } from '../sandbox/path.ts';
import { COVERED_PAGE, SKIPPED_PAGE } from './constants.ts';

/**
 * Model output is data: a finding may claim any `file`. Keep it inside the
 * project and give every finding its deterministic id.
 */
export function normalizeFindings(
  found: Finding[],
  fallbackFile: string,
  projectId: string,
  hashOf: (file: string) => string,
): Finding[] {
  const out: Finding[] = [];
  for (const f of found) {
    const rel = toPosix(String(f.file ?? '')).replace(/^\.\//, '');
    const escapes =
      !rel ||
      rel.startsWith('/') ||
      /^[a-zA-Z]:/.test(rel) ||
      rel === '..' ||
      rel.startsWith('../') ||
      rel.includes('/../') ||
      rel.endsWith('/..');
    // a model may point at generated or private trees; treat those as the scanned file
    const privateTree = /^(?:node_modules|\.git|\.nu0vo|dist|build|coverage)\//.test(rel);
    f.file = escapes || privateTree ? fallbackFile : rel;
    if (f.fileHash === undefined) f.fileHash = hashOf(f.file);
    out.push(f);
  }
  return assignFindingIds(out, projectId);
}

export interface FindingsPage {
  findings: Finding[];
  skipped: SkipEntry[];
  covered: string[];
  skippedTotal: number;
  coveredTotal: number;
  total: number;
  offset: number;
  limit: number;
}

/** Filter and page findings; the skipped/covered lists ride on the first page only. */
export function pageFindings(
  findings: Finding[],
  skipped: SkipEntry[],
  covered: string[],
  filter?: {
    severity?: Severity[];
    file?: string;
    status?: Finding['status'];
    limit?: number;
    offset?: number;
  },
): FindingsPage {
  let out = findings;
  if (filter?.severity && filter.severity.length > 0) {
    out = out.filter((f) => filter.severity!.includes(f.severity));
  }
  if (filter?.file) {
    out = out.filter((f) => f.file === filter.file || f.file.endsWith(filter.file as string));
  }
  if (filter?.status) {
    out = out.filter((f) => f.status === filter.status);
  }
  const total = out.length;
  const offset = Math.max(0, Math.floor(Number(filter?.offset ?? 0)) || 0);
  const limit = Math.max(1, Math.floor(Number(filter?.limit ?? 200)) || 200);
  const page = out.slice(offset, offset + limit);
  // skipped/covered ride on the first page only and stay bounded, so a page
  // of one finding cannot grow into a multi-megabyte answer
  const withLists = offset === 0;
  return {
    findings: page,
    skipped: withLists ? skipped.slice(0, SKIPPED_PAGE) : [],
    covered: withLists ? covered.slice(0, COVERED_PAGE) : [],
    skippedTotal: skipped.length,
    coveredTotal: covered.length,
    total,
    offset,
    limit,
  };
}
