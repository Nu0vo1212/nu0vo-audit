import type { AuditReport, Finding } from '../types.ts';

function scopeLabel(report: AuditReport): string {
  const s = report.scope;
  if (s.mode === 'all') return 'entire project';
  if (s.mode === 'working') return 'uncommitted changes';
  return `diff against ${s.ref}`;
}

function cell(v: unknown): string {
  return String(v ?? '').replaceAll('|', '\\|').replace(/\r?\n/g, ' ');
}

function iso(ts?: number): string {
  return ts ? new Date(ts).toISOString() : '-';
}

function fence(text: string): string {
  const body = text.length > 2000 ? text.slice(0, 2000) + '\n...' : text;
  const ticks = body.includes('```') ? '~~~~' : '```';
  return `${ticks}\n${body}\n${ticks}`;
}

function findingBlock(f: Finding, index: number): string {
  const lines: string[] = [];
  lines.push(`### ${index + 1}. [${f.severity}] ${f.title}`);
  lines.push('');
  lines.push(`- id: \`${f.id}\``);
  lines.push(`- file: \`${f.file}${f.line ? `:${f.line}` : ''}\``);
  lines.push(`- category: ${f.category}`);
  lines.push(`- confidence: ${f.confidence}`);
  lines.push(`- status: ${f.status}`);
  if (f.verdict) lines.push(`- verdict: ${f.verdict}`);
  if (f.reviewedBy) lines.push(`- reviewed by: ${f.reviewedBy}`);
  if (f.evidence) {
    lines.push('');
    lines.push(fence(f.evidence));
  }
  if (f.explanation) {
    lines.push('');
    lines.push(f.explanation);
  }
  lines.push('');
  return lines.join('\n');
}

function confidenceTiers(findings: Finding[]): { high: number; medium: number; low: number } {
  let high = 0;
  let medium = 0;
  let low = 0;
  for (const f of findings) {
    const c = typeof f.confidence === 'number' ? f.confidence : 0.5;
    if (c >= 0.8) high++;
    else if (c >= 0.6) medium++;
    else low++;
  }
  return { high, medium, low };
}

/** Render an audit report as markdown (summary + per-finding details). */
export function renderMarkdownReport(report: AuditReport): string {
  const out: string[] = [];
  out.push('# Nu0vo Security Audit Report');
  out.push('');
  out.push(`- auditId: \`${report.auditId}\``);
  out.push(`- projectId: \`${report.projectId}\``);
  out.push(`- root: \`${report.root}\``);
  out.push(`- scope: ${scopeLabel(report)}`);
  out.push(`- mode: ${report.mode ?? 'full'}`);
  out.push(`- state: ${report.state}`);
  out.push(`- started: ${iso(report.startedAt)}`);
  out.push(`- finished: ${iso(report.finishedAt)}`);
  out.push(
    `- tokens: input ${report.tokens.input}, output ${report.tokens.output}, cached ${report.tokens.cachedInput}`,
  );
  out.push(
    `- budget: used ${report.budget.used} / limit ${report.budget.limit}${report.budget.exhausted ? ' (exhausted)' : ''}`,
  );
  out.push(`- files covered: ${report.covered.length}`);
  out.push(`- files skipped: ${report.skipped.length}`);
  if (report.error) out.push(`- error: ${cell(report.error)}`);
  out.push('');

  const tiers = confidenceTiers(report.findings);
  out.push('## Confidence tiers');
  out.push('');
  out.push('| tier | confidence | count |');
  out.push('|---|---|---|');
  out.push(`| high | >= 0.8 | ${tiers.high} |`);
  out.push(`| medium | 0.6 - 0.8 | ${tiers.medium} |`);
  out.push(`| low | < 0.6 | ${tiers.low} |`);
  out.push('');
  out.push(`## Findings (${report.findings.length})`);
  out.push('');
  if (report.findings.length === 0) {
    out.push('No findings.');
    out.push('');
  } else {
    out.push('| severity | file | line | title | status | verdict | id |');
    out.push('|---|---|---|---|---|---|---|');
    for (const f of report.findings) {
      out.push(
        `| ${cell(f.severity)} | ${cell(f.file)} | ${f.line ?? ''} | ${cell(f.title)} | ${cell(f.status)} | ${cell(f.verdict ?? '')} | \`${f.id}\` |`,
      );
    }
    out.push('');
    for (const [i, f] of report.findings.entries()) out.push(findingBlock(f, i));
  }

  out.push(`## Skipped files (${report.skipped.length})`);
  out.push('');
  if (report.skipped.length === 0) {
    out.push('None.');
    out.push('');
  } else {
    out.push('| file | reason | detail |');
    out.push('|---|---|---|');
    for (const s of report.skipped) out.push(`| ${cell(s.file)} | ${cell(s.reason)} | ${cell(s.detail ?? '')} |`);
    out.push('');
  }

  out.push(`## Approvals (${report.approvals.length})`);
  out.push('');
  if (report.approvals.length === 0) {
    out.push('None.');
    out.push('');
  } else {
    out.push('| id | kind | status | target |');
    out.push('|---|---|---|---|');
    for (const a of report.approvals) {
      out.push(`| \`${a.id}\` | ${a.kind} | ${a.status} | ${cell(a.path ?? a.command ?? '')} |`);
    }
    out.push('');
  }

  const decisions = report.decisions ?? [];
  out.push(`## Decisions for the project owner (${decisions.length})`);
  out.push('');
  if (decisions.length === 0) {
    out.push('None.');
    out.push('');
  } else {
    for (const d of decisions) {
      out.push(`### ${d.id} — ${cell(d.problem.title)} (${d.problem.severity})`);
      out.push('');
      out.push(`- status: ${d.status}`);
      out.push(`- file: \`${d.file}${d.problem.line ? `:${d.problem.line}` : ''}\``);
      out.push(`- finding: \`${d.findingId}\``);
      out.push(
        `- change size: ${d.changeSize.lines} lines (+${d.changeSize.added}/-${d.changeSize.removed}), ${d.changeSize.bytes} bytes of new content`,
      );
      out.push(`- reason: ${cell(d.reason)}`);
      if (d.userNote) out.push(`- owner note: ${cell(d.userNote)}`);
      out.push('');
      out.push('Change:');
      out.push('');
      out.push(fence(d.changeContent));
      out.push('');
    }
  }

  return out.join('\n');
}
