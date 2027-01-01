// Demo runner: runs a real audit against a COPY of examples/demo-project.
// The demo script plays the main agent and auto-approves pending requests so
// the full flow can be observed. Review SKILL.md for real approval rules.
//
// Usage (PowerShell 7):
//   $env:NU0VO_BASE = 'http://host:port/v1'
//   $env:NU0VO_KEY  = 'sk-...'
//   node examples/real-audit.ts

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startAudit } from '../packages/core/src/index.ts';

const src = process.argv[2] ?? path.resolve('examples/demo-project');
const baseUrl = process.env.NU0VO_BASE;
const apiKey = process.env.NU0VO_KEY;

if (!baseUrl || !apiKey) {
  console.error('Set NU0VO_BASE and NU0VO_KEY first.');
  process.exit(1);
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'nu0vo-real-'));
fs.cpSync(src, work, { recursive: true });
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
  tokenBudget: 0,
  approvalTimeoutMs: 600_000,
  maxStepsPerAgent: 10,
  concurrency: 2,
});

const seen = new Set<string>();
const poll = setInterval(() => {
  void (async () => {
    for (const req of run.listPending()) {
      if (seen.has(req.id)) continue;
      seen.add(req.id);
      const p = req.payload;
      console.log('\n=== PENDING', req.kind, '===');
      if (p.kind === 'write_file') {
        console.log('path:', p.path);
        console.log(p.diff.slice(0, 2000));
      } else {
        console.log('cwd:', p.cwd);
        console.log('command:', p.command);
      }
      const res = await run.approve(req.id, req.contentHash, 'demo-main');
      console.log('approve ->', JSON.stringify(res));
    }
  })();
}, 300);

const report = await run.done;
clearInterval(poll);

console.log('\n=== REPORT ===');
console.log('state:', report.state, '| findings:', report.findings.length, '| approvals:', report.approvals.length, '| skipped:', report.skipped.length);
console.log('tokens:', JSON.stringify(report.tokens));
for (const f of report.findings) {
  console.log('-', f.severity, f.file, f.category, '|', f.title, '| status:', f.status);
}
for (const a of report.approvals) {
  console.log('approval:', a.kind, a.status, a.path ?? a.command ?? '');
}
for (const s of report.skipped) {
  console.log('skipped:', s.file, s.reason);
}
console.log('working copy left at:', work);
