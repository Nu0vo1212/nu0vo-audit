import type { AuditState, AuditStatus, DecisionRequest, Finding, SkipEntry } from '../types.ts';

export interface SkippedSummary {
  budget: number;
  cached: number;
  ignored: number;
  error: number;
  binary: number;
  tooLarge: number;
}

export function summarizeSkipped(skipped: SkipEntry[]): SkippedSummary {
  const summary: SkippedSummary = { budget: 0, cached: 0, ignored: 0, error: 0, binary: 0, tooLarge: 0 };
  for (const s of skipped) {
    if (s.reason === 'budget') summary.budget++;
    else if (s.reason === 'cached') summary.cached++;
    else if (s.reason === 'ignored') summary.ignored++;
    else if (s.reason === 'error') summary.error++;
    else if (s.reason === 'binary') summary.binary++;
    else if (s.reason === 'too-large') summary.tooLarge++;
  }
  return summary;
}

export interface StatusInput {
  auditId: string;
  state: AuditState;
  filesTotal: number;
  covered: number;
  skipped: SkipEntry[];
  findings: Finding[];
  decisions: DecisionRequest[];
  tokens: { input: number; output: number; cachedInput: number };
  budget: { limit: number; used: number; exhausted: boolean };
  pendingApprovalIds: string[];
  appliedChanges: number;
  error?: string;
}

/** Build the `AuditStatus` snapshot reported by `get_status`. */
export function buildStatus(input: StatusInput): AuditStatus {
  const skippedSummary = summarizeSkipped(input.skipped);
  return {
    auditId: input.auditId,
    state: input.state,
    progress: {
      filesTotal: input.filesTotal,
      filesScanned: input.covered,
      filesCached: skippedSummary.cached,
      filesSkipped: input.skipped.length,
      findings: input.findings.length,
      pendingApprovals: input.pendingApprovalIds.length,
      pendingDecisions: input.decisions.filter((d) => d.status === 'pending').length,
      appliedChanges: input.appliedChanges,
    },
    tokens: { ...input.tokens },
    budget: input.budget,
    pendingApprovalIds: input.pendingApprovalIds,
    skippedSummary,
    verdicts: {
      confirmed: input.findings.filter((f) => f.verdict === 'confirmed').length,
      falsePositive: input.findings.filter((f) => f.verdict === 'false-positive').length,
      fixed: input.findings.filter((f) => f.verdict === 'fixed').length,
    },
    ...(input.error ? { error: input.error } : {}),
  };
}
