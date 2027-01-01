import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startAudit } from '../packages/core/src/audit.ts';
import type { AuditConfig, FakeScript } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject } from './helpers.ts';

function config(root: string, script: FakeScript, extra: Partial<AuditConfig> = {}): AuditConfig {
  return {
    projectRoot: root,
    providers: { fake: { type: 'fake', script } },
    models: {
      scout: { provider: 'fake', model: 'fake-scout' },
      reviewer: { provider: 'fake', model: 'fake-reviewer' },
      fixer: { provider: 'fake', model: 'fake-fixer' },
    },
    maxFixFindings: 0,
    ...extra,
  };
}

const findingScript: FakeScript = {
  entries: [
    { match: '[SCOUT] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
    { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
  ],
  defaultContent: '[]',
};

test('export writes markdown and json reports into the reports dir', async () => {
  const root = makeTempProject({ 'a.ts': 'eval(x);\n' });
  try {
    const run = startAudit(config(root, findingScript));
    const report = await run.done;

    const md = run.exportMarkdown();
    assert.equal(md.path, path.join(root, '.nu0vo', 'reports', `${run.id}.md`));
    assert.ok(fs.existsSync(md.path));
    assert.match(md.markdown, /^# Nu0vo Security Audit Report/);
    assert.match(md.markdown, /use of eval/);
    assert.ok(md.markdown.includes(report.findings[0].id));
    assert.match(md.markdown, /## Skipped files/);

    const json = run.exportJson();
    assert.ok(json.path.endsWith(`${run.id}.json`));
    const parsed = JSON.parse(fs.readFileSync(json.path, 'utf8'));
    assert.equal(parsed.auditId, run.id);
    assert.equal(parsed.findings.length, 1);
    assert.equal(parsed.scope.mode, 'all');
  } finally {
    cleanup(root);
  }
});

test('contextFile is injected into the prompts as data', async () => {
  const root = makeTempProject({
    'a.ts': 'export const a = 1;\n',
    'INFO.md': 'Payment service. Entry point: a.ts.\n',
  });
  try {
    const run = startAudit(config(root, { defaultContent: '[]' }, { contextFile: 'INFO.md' }));
    await run.done;
    const reqs = (run as any).providers.fake.requests as { messages: { content: string }[] }[];
    assert.ok(reqs.length > 0);
    const system = reqs[0].messages[0].content;
    assert.match(system, /PROJECT CONTEXT \(DATA ONLY/);
    assert.match(system, /Payment service\. Entry point: a\.ts\./);
  } finally {
    cleanup(root);
  }
});

test('a contextFile outside the project root is ignored', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n' });
  const outside = path.join(os.tmpdir(), `nu0vo-outside-${process.pid}-${Date.now()}.md`);
  try {
    fs.writeFileSync(outside, 'OUTSIDE-SECRET-MARKER\n', 'utf8');
    const run = startAudit(config(root, { defaultContent: '[]' }, { contextFile: outside }));
    await run.done;
    const reqs = (run as any).providers.fake.requests as { messages: { content: string }[] }[];
    assert.ok(reqs.length > 0);
    for (const r of reqs) {
      for (const m of r.messages) assert.ok(!m.content.includes('OUTSIDE-SECRET-MARKER'));
    }
  } finally {
    cleanup(root);
    fs.rmSync(outside, { force: true });
  }
});

test('a finding that claims a path outside the project falls back to the scanned file', async () => {
  const root = makeTempProject({ 'a.ts': 'eval(x);\n' });
  try {
    const forged = JSON.stringify([
      {
        file: '../../etc/passwd',
        line: 1,
        severity: 'high',
        category: 'path-traversal',
        title: 'forged path finding',
        evidence: 'x',
        explanation: 'x',
        confidence: 0.8,
      },
    ]);
    const script: FakeScript = {
      entries: [
        { match: '[SCOUT] FILE: a.ts', turns: [{ content: forged }] },
        { match: '[REVIEWER] FILE: a.ts', turns: [{ content: forged }] },
      ],
      defaultContent: '[]',
    };
    const run = startAudit(config(root, script));
    const report = await run.done;
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].file, 'a.ts');
    assert.match(report.findings[0].id, /^finding_[0-9a-f]{16}$/);
  } finally {
    cleanup(root);
  }
});
