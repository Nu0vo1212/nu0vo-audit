// Self-audit demo: run Nu0vo Security Audit against a COPY of this repo.
// Usage:
//   $env:NU0VO_BASE = 'http://host:port/v1'
//   $env:NU0VO_KEY  = 'sk-...'
//   node examples/self-audit.ts

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startAudit } from '../packages/core/src/index.ts';

const src = process.cwd();
const baseUrl = process.env.NU0VO_BASE;
const apiKey = process.env.NU0VO_KEY;
if (!baseUrl || !apiKey) {
  console.error('Set NU0VO_BASE and NU0VO_KEY first.');
  process.exit(1);
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-self-'));
fs.cpSync(src, work, {
  recursive: true,
  filter: (p) => {
    const rel = path.relative(src, p);
    if (!rel) return true;
    const top = rel.split(path.sep)[0];
    if (['node_modules', 'dist', '.git', '.nu0vo'].includes(top)) return false;
    return true;
  },
});
console.log('working copy:', work);

const model = process.env.NU0VO_MODEL ?? 'deepseek-v4.1-flash';

const run = startAudit({
  projectRoot: work,
  providers: { real: { type: 'openai-compat', baseUrl, apiKey } },
  models: {
    scout: { provider: 'real', model },
    reviewer: { provider: 'real', model },
    fixer: { provider: 'real', model },
  },
  include: ['packages/**/*.ts'],
  tokenBudget: 0,
  concurrency: 3,
  approvalTimeoutMs: 600_000,
  maxStepsPerAgent: 8,
  maxFixFindings: 10,
  commandTimeoutMs: 30_000,
});

const seen = new Set<string>();
const poll = setInterval(() => {
  void (async () => {
    for (const req of run.listPending()) {
      if (seen.has(req.id)) continue;
      seen.add(req.id);
      const p = req.payload;
      if (p.kind === 'write_file') {
        console.log(`\n[approve] write ${p.path}`);
        console.log(p.diff.slice(0, 1200));
        const res = await run.approve(req.id, req.contentHash, 'self-audit-main');
        console.log('  ->', JSON.stringify(res));
      } else {
        console.log(`\n[reject] command ${p.cwd}: ${p.command}`);
        run.reject(req.id, 'self-audit demo: commands not approved', 'self-audit-main');
      }
    }
  })();
}, 300);

const report = await run.done;
clearInterval(poll);

console.log('\n=== SELF AUDIT REPORT ===');
console.log('state:', report.state, '| findings:', report.findings.length, '| approvals:', report.approvals.length, '| skipped:', report.skipped.length);
console.log('tokens:', JSON.stringify(report.tokens));
for (const f of report.findings) {
  console.log(`- [${f.severity}] ${f.file}:${f.line ?? '?'} ${f.category} — ${f.title} (${f.status})`);
}
console.log('approvals:', report.approvals.map((a) => `${a.kind}:${a.status}`).join(', '));
for (const s of report.skipped) console.log('skipped:', s.file, s.reason, s.detail ?? '');

const out = path.join(os.tmpdir(), 'nu0vo-self-report.json');
fs.writeFileSync(out, JSON.stringify(report, null, 2), 'utf8');
console.log('full report:', out);
console.log('working copy kept at:', work);
