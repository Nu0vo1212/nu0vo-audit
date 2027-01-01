import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chunkFile, startAudit } from '../packages/core/src/audit.ts';
import { openVerified, PathEscapeError } from '../packages/core/src/sandbox/path.ts';
import { FakeProvider } from '../packages/core/src/provider/index.ts';
import type { AuditConfig, FakeScript } from '../packages/core/src/types.ts';
import { cleanup, findingJson, makeTempProject, readFile, waitFor } from './helpers.ts';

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

/** 4000 lines (~180k chars) with a vulnerable line near the end. */
function bigFile(vulnLine = 3500): string {
  const lines: string[] = [];
  for (let i = 1; i <= 4000; i++) {
    lines.push(i === vulnLine ? 'eval(userInput); // vulnerable' : `const v${i} = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";`);
  }
  return lines.join('\n') + '\n';
}

test('a file larger than the prompt window is audited in chunks with line offsets', async () => {
  const content = bigFile();
  assert.ok(content.length > 150_000, 'fixture must exceed the prompt window');
  const root = makeTempProject({ 'a.ts': content });
  const script: FakeScript = {
    entries: [
      // the vulnerable chunk only
      {
        match: 'eval(userInput); // vulnerable',
        turns: [{ content: findingJson('a.ts', 1) }],
      },
      { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
    ],
    defaultContent: '[]',
  };
  try {
    const run = startAudit(config(root, script));
    const report = await run.done;

    assert.equal(report.state, 'completed');
    assert.equal(report.findings.length, 1);
    const f = report.findings[0];
    assert.equal(f.title, 'use of eval');

    const reqs = (run as any).providers.fake.requests as { messages: { role: string; content: string }[] }[];
    const scoutReqs = reqs.filter((r) => r.messages.some((m) => m.content.includes('[SCOUT] FILE: a.ts')));
    assert.ok(scoutReqs.length >= 3, `expected several chunks, got ${scoutReqs.length}`);
    assert.ok(
      scoutReqs.some((r) => r.messages.some((m) => m.content.includes('part 2/'))),
      'chunks are labelled with their part and line range',
    );

    // the chunk that holds the vulnerable line reports it as line 1; the audit
    // must shift that back to the absolute line number
    const vulnReq = scoutReqs.find((r) =>
      r.messages.some((m) => m.role === 'user' && m.content.includes('eval(userInput); // vulnerable')),
    )!;
    const label = /part \d+\/\d+, lines (\d+)-(\d+)/.exec(
      vulnReq.messages.find((m) => m.content.includes('[SCOUT] FILE: a.ts'))!.content,
    );
    assert.ok(label, 'the vulnerable chunk carries a line range');
    const chunkFirstLine = Number(label![1]);
    assert.equal(f.line, chunkFirstLine, 'line 1 of the chunk maps to the first line of that chunk');
    assert.ok(chunkFirstLine < 3500 && 3500 <= Number(label![2]), 'the vulnerable line is inside that chunk');
    // no silent truncation: every chunk is under the prompt cap
    for (const r of scoutReqs) {
      const user = r.messages.find((m) => m.role === 'user')!.content;
      assert.ok(!user.includes('...[truncated'), 'chunked prompts are never cut off');
    }
    assert.ok(!report.skipped.some((s) => s.file === 'a.ts' && s.reason === 'too-large'));

    const log = fs.readFileSync(path.join(root, '.nu0vo', 'logs', `${run.id}.jsonl`), 'utf8');
    assert.match(log, /"type":"file_chunked"/);
  } finally {
    cleanup(root);
  }
});

test('a file above the fixer prompt window is fixed through a line window', async () => {
  const content = bigFile();
  const root = makeTempProject({ 'a.ts': content });
  const script: FakeScript = {
    entries: [
      // the fixer entry comes first: the window text also contains the
      // vulnerable line, which the scout entry matches on
      {
        match: '[FIXER] FILE: a.ts',
        turns: [
          {
            toolCalls: [
              {
                name: 'request_patch_file',
                arguments: {
                  path: 'a.ts',
                  startLine: 3500,
                  endLine: 3500,
                  replacement: 'Number(userInput); // fixed',
                  reason: 'drop eval',
                },
              },
            ],
          },
          { content: 'patched' },
        ],
      },
      { match: '[REVIEWER] FILE: a.ts', turns: [{ content: findingJson('a.ts', 1) }] },
      { match: 'eval(userInput); // vulnerable', turns: [{ content: findingJson('a.ts', 1) }] },
    ],
    defaultContent: '[]',
  };
  try {
    const run = startAudit(config(root, script, { maxFixFindings: 1 }));
    const pending = await waitFor(() => run.listPending()[0]);
    assert.equal(pending.kind, 'write_file');
    const res = await run.approve(pending.id, pending.contentHash, 'main-agent');
    assert.equal(res.ok, true);
    const report = await run.done;

    assert.equal(report.state, 'completed');
    assert.ok(!report.skipped.some((s) => s.file === 'a.ts' && s.reason === 'too-large'), 'no fixer skip');
    assert.equal(report.findings[0].status, 'fix-applied');

    // the whole file was rebuilt from the patch, not replaced by the snippet
    const after = readFile(root, 'a.ts').split('\n');
    assert.equal(after.length, content.split('\n').length);
    assert.equal(after[3499], 'Number(userInput); // fixed');
    assert.equal(after[3498], content.split('\n')[3498]);
    assert.equal(after[3500], content.split('\n')[3500]);

    // the diff in the approval covers exactly one line
    assert.ok(pending.payload.kind === 'write_file');
    const changed = pending.payload.diff.split('\n').filter((l) => (l.startsWith('+') || l.startsWith('-')) && !l.startsWith('+++') && !l.startsWith('---'));
    assert.equal(changed.length, 2);

    // the fixer only saw a window, and the window carried the patch tool
    const reqs = (run as any).providers.fake.requests as { messages: { role: string; content: string }[]; tools?: { name: string }[] }[];
    const fixerReq = reqs.find((r) => r.messages.some((m) => m.content.includes('[FIXER] FILE: a.ts')))!;
    assert.ok(fixerReq, 'fixer was called');
    const user = fixerReq.messages.find((m) => m.role === 'user')!.content;
    assert.match(user, /FILE WINDOW/);
    assert.match(user, /lines 3\d\d\d-3\d\d\d/);
    assert.ok(user.length < 40_000, `window prompt must stay small, got ${user.length}`);
    assert.ok((fixerReq.tools ?? []).some((t) => t.name === 'request_patch_file'), 'patch tool is offered');
    assert.ok(!(fixerReq.tools ?? []).some((t) => t.name === 'request_write_file'), 'whole-file write is not offered in window mode');

    const log = fs.readFileSync(path.join(root, '.nu0vo', 'logs', `${run.id}.jsonl`), 'utf8');
    assert.match(log, /"type":"fixer_window"/);
  } finally {
    cleanup(root);
  }
});

test('get_findings pages through the results', async () => {
  const three = JSON.stringify(
    ['alpha issue', 'beta issue', 'gamma issue'].map((title, i) => ({
      file: 'a.ts',
      line: i + 1,
      severity: 'high',
      category: 'code-injection',
      title,
      evidence: 'x',
      explanation: 'y',
      confidence: 0.8,
    })),
  );
  const root = makeTempProject({ 'a.ts': 'a\nb\nc\n' });
  try {
    const run = startAudit(
      config(root, {
        entries: [
          { match: '[SCOUT] FILE: a.ts', turns: [{ content: three }] },
          { match: '[REVIEWER] FILE: a.ts', turns: [{ content: three }] },
        ],
        defaultContent: '[]',
      }),
    );
    await run.done;
    const page1 = run.getFindings({ limit: 2, offset: 0 });
    assert.equal(page1.total, 3);
    assert.equal(page1.findings.length, 2);
    const page2 = run.getFindings({ limit: 2, offset: 2 });
    assert.equal(page2.findings.length, 1);
    assert.equal(page2.offset, 2);
    assert.deepEqual(
      [...page1.findings, ...page2.findings].map((f) => f.title).sort(),
      ['alpha issue', 'beta issue', 'gamma issue'],
    );
  } finally {
    cleanup(root);
  }
});

test('openVerified reads a file in the root and refuses a link that leaves it', async () => {
  const root = makeTempProject({ 'a.txt': 'hello' });
  const outside = path.join(os.tmpdir(), `nu0vo-outside-${process.pid}-${Date.now()}.txt`);
  try {
    fs.writeFileSync(outside, 'secret', 'utf8');
    const h = await openVerified(root, 'a.txt');
    assert.equal(await h.readFile({ encoding: 'utf8' }), 'hello');
    await h.close();

    try {
      fs.symlinkSync(outside, path.join(root, 'link.txt'));
    } catch {
      return; // symlinks unavailable in this environment
    }
    await assert.rejects(() => openVerified(root, 'link.txt'), PathEscapeError);
    await assert.rejects(() => openVerified(root, '../escape.txt'), PathEscapeError);
  } finally {
    cleanup(root);
    fs.rmSync(outside, { force: true });
  }
});

test('the fake provider can stop retaining requests and caps what it keeps', async () => {
  const provider = new FakeProvider('fake', { defaultContent: 'ok' }, { maxRetained: 3 });
  for (let i = 1; i <= 5; i++) {
    await provider.chat({ model: 'm', messages: [{ role: 'user', content: `m${i}` }] });
  }
  assert.equal(provider.requests.length, 3);
  assert.equal(provider.requests[0].messages[0].content, 'm3');
  assert.equal(provider.requests[2].messages[0].content, 'm5');

  const quiet = new FakeProvider('fake', { defaultContent: 'ok' }, { keepRequests: false });
  await quiet.chat({ model: 'm', messages: [{ role: 'user', content: 'x' }] });
  assert.equal(quiet.requests.length, 0);
});

test('the default token budget is large enough for a mid-sized repository', async () => {
  const root = makeTempProject({ 'a.ts': 'export const a = 1;\n' });
  try {
    const run = startAudit({
      projectRoot: root,
      providers: { fake: { type: 'fake', script: { defaultContent: '[]' } } },
    });
    const report = await run.done;
    assert.equal(report.budget.limit, 1_000_000);
    await waitFor(() => true);
  } finally {
    cleanup(root);
  }
});

test('a file between the old 512 KB cap and the 4 MiB cap is audited, not skipped', async () => {
  // ~640 KB of ordinary code: past the old default cap, well inside the new one
  const lines: string[] = [];
  for (let i = 1; i <= 14000; i++) lines.push(`export const value${i} = "abcdefghijklmnopqrstuvwxyz0123456789";`);
  const content = lines.join('\n') + '\n';
  assert.ok(content.length > 512 * 1024, `fixture is ${content.length} chars`);
  const root = makeTempProject({ 'big.ts': content });
  const script: FakeScript = { entries: [], defaultContent: '[]' };
  try {
    const run = startAudit(config(root, script));
    const report = await run.done;
    assert.equal(report.state, 'completed');
    assert.ok(report.covered.includes('big.ts'), 'the file was covered');
    assert.ok(!report.skipped.some((s) => s.file === 'big.ts' && s.reason === 'too-large'), 'not skipped as too-large');
    const log = fs.readFileSync(path.join(root, '.nu0vo', 'logs', `${run.id}.jsonl`), 'utf8');
    assert.match(log, /"type":"file_chunked"/);
  } finally {
    cleanup(root);
  }
});

test('chunkFile slices a single line that is longer than the chunk window', () => {
  const long = 'x'.repeat(120_000);
  const content = `${long}\nconst after = 1;\n`;
  const chunks = chunkFile(content, 50_000);
  assert.ok(chunks.length >= 3, `got ${chunks.length} chunks`);
  for (const c of chunks) assert.ok(c.text.length <= 50_000, `chunk ${c.index} is ${c.text.length} chars`);
  // the slices of the long line all point at line 1, the following line is line 2
  assert.equal(chunks[0].lineOffset, 0);
  assert.equal(chunks[1].lineOffset, 0);
  const last = chunks[chunks.length - 1];
  assert.match(last.text, /const after = 1;/);
  assert.equal(last.lineOffset, 1);
});