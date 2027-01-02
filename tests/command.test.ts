import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { runPwsh, Applier, commandShell } from '../packages/core/src/approval/apply.ts';

// The PowerShell-syntax cases need pwsh; on POSIX hosts without it the runner falls back to /bin/sh and these are skipped.
const pwshMissing = commandShell() === 'sh' ? 'pwsh not installed: POSIX sh fallback is active' : false;
const posixOnly = process.platform === 'win32' ? 'POSIX only' : false;
import { AuditLogger } from '../packages/core/src/logger.ts';
import type { ApprovalRequest, RunCommandPayload } from '../packages/core/src/types.ts';
import { cleanup, makeTempProject } from './helpers.ts';

function cmdRequest(payload: Partial<RunCommandPayload> & { command: string }): ApprovalRequest {
  const full: RunCommandPayload = {
    kind: 'run_command',
    cwd: payload.cwd ?? '.',
    command: payload.command,
    timeoutMs: payload.timeoutMs ?? 30_000,
    shell: 'pwsh',
  };
  return {
    id: 'ap_test',
    auditId: 'aud_test',
    kind: 'run_command',
    createdAt: Date.now(),
    expiresAt: Date.now() + 60_000,
    agentId: 'fixer_1',
    role: 'fixer',
    payload: full,
    contentHash: 'h',
    status: 'pending',
  };
}

function makeApplier(root: string, opts?: { scrubEnv?: boolean }) {
  const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 'cmd.jsonl'));
  return new Applier({ root, logger, ...opts });
}

test('runPwsh: non-zero exit code and stderr are captured', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const r = await runPwsh("Write-Error 'boom'; exit 3", root, 30_000, process.env);
    assert.equal(r.exitCode, 3);
    assert.match(r.stderr, /boom/);
    assert.equal(r.timedOut, false);
  } finally {
    cleanup(root);
  }
});

test('runPwsh: multi-line stdout keeps order and newlines', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const r = await runPwsh("1..5 | ForEach-Object { \"line$_\" }", root, 30_000, process.env);
    assert.equal(r.exitCode, 0);
    const lines = r.stdout.trim().split(/\r?\n/);
    assert.deepEqual(lines, ['line1', 'line2', 'line3', 'line4', 'line5']);
  } finally {
    cleanup(root);
  }
});

test('runPwsh: large output keeps the head and the tail, with an omission marker', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const r = await runPwsh("1..5000 | ForEach-Object { 'x' * 100 }", root, 60_000, process.env);
    assert.equal(r.exitCode, 0);
    assert.equal(r.truncated, true);
    assert.match(r.stdout, /… \[\d+ bytes omitted\] …/);
    assert.ok(r.stdout.startsWith('x'.repeat(100)), 'head is kept');
    assert.ok(r.stdout.replace(/\r/g, '').trimEnd().endsWith('x'.repeat(100)), 'tail is kept');
    // 64KB of payload plus the marker line
    const bytes = Buffer.byteLength(r.stdout, 'utf8');
    assert.ok(bytes <= 64 * 1024 + 64, `stdout ${bytes} bytes exceeds cap plus marker`);
    assert.ok(bytes >= 64 * 1024 - 4, `stdout ${bytes} bytes should be near the cap`);
  } finally {
    cleanup(root);
  }
});

test('runPwsh: the failing tail of a long output survives truncation', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const cmd = "1..3000 | ForEach-Object { 'noise' * 40 }; Write-Output 'FINAL-ERROR-MARKER'; exit 3";
    const r = await runPwsh(cmd, root, 60_000, process.env);
    assert.equal(r.exitCode, 3);
    assert.equal(r.truncated, true);
    assert.ok(r.stdout.includes('FINAL-ERROR-MARKER'), 'the last line of the output is kept');
  } finally {
    cleanup(root);
  }
});

test('runPwsh: small output is not marked truncated', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const r = await runPwsh('Write-Output "hi"', root, 30_000, process.env);
    assert.equal(r.truncated, false);
    assert.equal(r.stdout.trim(), 'hi');
  } finally {
    cleanup(root);
  }
});

test('runPwsh: timeout kills a sleeping pwsh and resolves', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const t0 = Date.now();
    const r = await runPwsh('Start-Sleep -Seconds 30', root, 800, process.env);
    assert.equal(r.timedOut, true);
    assert.ok(Date.now() - t0 < 8000, `took ${Date.now() - t0}ms`);
  } finally {
    cleanup(root);
  }
});

test('runPwsh: timeout also kills child processes holding the pipe (no hang)', async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const t0 = Date.now();
    const r = await runPwsh('node -e "setTimeout(()=>{}, 30000)"', root, 800, process.env);
    assert.equal(r.timedOut, true);
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 8000, `runPwsh hung for ${elapsed}ms on orphaned grandchild`);
  } finally {
    cleanup(root);
  }
});

test('runPwsh: cwd is the requested directory', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const sub = path.join(root, 'sub');
    fs.mkdirSync(sub, { recursive: true });
    const r = await runPwsh('(Get-Location).Path', sub, 30_000, process.env);
    // realpathSync.native expands Windows 8.3 short names (RUNNER~1) so the
    // comparison holds on GitHub runners whose TEMP uses a short name.
    assert.equal(
      fs.realpathSync.native(r.stdout.trim()).toLowerCase(),
      fs.realpathSync.native(sub).toLowerCase(),
    );
  } finally {
    cleanup(root);
  }
});

test('Applier: scrubEnv removes secret-looking env vars before running', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  const key = 'NU0VO_TEST_API_KEY';
  const keep = 'NU0VO_TEST_PLAIN';
  process.env[key] = 'super-secret-value';
  process.env[keep] = 'visible-value';
  try {
    const applier = makeApplier(root, { scrubEnv: true });
    const out = await applier.apply(cmdRequest({ command: `Write-Output "k=[$env:${key}] p=[$env:${keep}]"` }));
    assert.equal(out.kind, 'applied');
    assert.match(out.applied?.stdout ?? '', /k=\[\]/);
    assert.match(out.applied?.stdout ?? '', /p=\[visible-value\]/);
  } finally {
    delete process.env[key];
    delete process.env[keep];
    cleanup(root);
  }
});

test('Applier: scrubEnv=false keeps env vars', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  const key = 'NU0VO_TEST_SECRET_TOKEN';
  process.env[key] = 'kept-value';
  try {
    const applier = makeApplier(root, { scrubEnv: false });
    const out = await applier.apply(cmdRequest({ command: `Write-Output "[$env:${key}]"` }));
    assert.match(out.applied?.stdout ?? '', /\[kept-value\]/);
  } finally {
    delete process.env[key];
    cleanup(root);
  }
});

test('Applier: run_command result is recorded and logged with exit code', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const applier = makeApplier(root);
    const out = await applier.apply(cmdRequest({ command: 'Write-Output "ok"; exit 7' }));
    assert.equal(out.kind, 'applied');
    assert.equal(out.applied?.exitCode, 7);
    assert.equal(out.message, 'command exited with 7');
    assert.ok(applier.records.has('ap_test'));
  } finally {
    cleanup(root);
  }
});

test('runPwsh: full output is spilled to disk and named in the truncation marker', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const outPath = path.join(root, '.nu0vo', 'commands', 'apr_1.stdout.log');
    const errPath = path.join(root, '.nu0vo', 'commands', 'apr_1.stderr.log');
    const r = await runPwsh("1..3000 | ForEach-Object { 'y' * 100 }", root, 60_000, process.env, {
      outputCapBytes: 2048,
      stdoutPath: outPath,
      stderrPath: errPath,
      stdoutLabel: '.nu0vo/commands/apr_1.stdout.log',
      stderrLabel: '.nu0vo/commands/apr_1.stderr.log',
    });
    assert.equal(r.exitCode, 0);
    assert.equal(r.truncated, true);
    assert.equal(r.stdoutLog, '.nu0vo/commands/apr_1.stdout.log');
    assert.match(r.stdout, /… \[\d+ bytes omitted; full output: \.nu0vo\/commands\/apr_1\.stdout\.log\] …/);
    assert.ok(Buffer.byteLength(r.stdout, 'utf8') <= 2048 + 200, 'in-memory copy stays near the cap');
    // every byte is on disk, well past the in-memory cap
    const spilled = fs.readFileSync(outPath, 'utf8');
    assert.ok(spilled.length > 100_000, `spill file has ${spilled.length} chars`);
    assert.equal(spilled.split(/\r?\n/).filter((l) => l.startsWith('yyyy')).length > 2500, true);
    assert.equal(fs.existsSync(errPath), true);
  } finally {
    cleanup(root);
  }
});

test('Applier: command output cap is configurable and the log path travels with the outcome', { skip: pwshMissing }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const logger = new AuditLogger(path.join(root, '.nu0vo', 'logs', 't.jsonl'));
    const applier = new Applier({ root, logger, commandOutputCapBytes: 512 });
    const req = { ...cmdRequest({ command: "1..500 | ForEach-Object { 'z' * 50 }" }), id: 'apr_test' };
    const out = await applier.apply(req);
    assert.equal(out.kind, 'applied');
    assert.equal(out.applied?.stdoutLog, `.nu0vo/commands/${req.id}.stdout.log`);
    assert.match(out.applied?.stdout ?? '', /bytes omitted; full output: \.nu0vo\/commands\//);
    assert.ok(fs.existsSync(path.join(root, out.applied!.stdoutLog!)), 'log file exists in the project');
    assert.match(out.message, /output truncated/);
  } finally {
    cleanup(root);
  }
});
// ---------- POSIX sh fallback (hosts without PowerShell 7) ----------

test('commandShell: NU0VO_COMMAND_SHELL forces the shell and the default is pwsh on Windows', () => {
  const saved = process.env.NU0VO_COMMAND_SHELL;
  try {
    process.env.NU0VO_COMMAND_SHELL = 'sh';
    assert.equal(commandShell(), 'sh');
    process.env.NU0VO_COMMAND_SHELL = 'pwsh';
    assert.equal(commandShell(), 'pwsh');
    process.env.NU0VO_COMMAND_SHELL = 'cmd.exe';
    assert.equal(commandShell(), process.platform === 'win32' ? 'pwsh' : commandShell());
    delete process.env.NU0VO_COMMAND_SHELL;
    if (process.platform === 'win32') assert.equal(commandShell(), 'pwsh');
  } finally {
    if (saved === undefined) delete process.env.NU0VO_COMMAND_SHELL;
    else process.env.NU0VO_COMMAND_SHELL = saved;
  }
});

test('sh fallback: small output, exit code and stderr are captured', { skip: posixOnly }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const ok = await runPwsh("printf 'a\\nb\\nc\\n'", root, 30_000, process.env, { shell: 'sh' });
    assert.equal(ok.exitCode, 0);
    assert.deepEqual(ok.stdout.trim().split(/\r?\n/), ['a', 'b', 'c']);
    assert.equal(ok.truncated, false);
    const bad = await runPwsh("echo boom >&2; exit 3", root, 30_000, process.env, { shell: 'sh' });
    assert.equal(bad.exitCode, 3);
    assert.match(bad.stderr, /boom/);
  } finally {
    cleanup(root);
  }
});

test('sh fallback: large output keeps head and tail and spills the full stream', { skip: posixOnly }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const outPath = path.join(root, '.nu0vo', 'commands', 'apr_sh.stdout.log');
    const errPath = path.join(root, '.nu0vo', 'commands', 'apr_sh.stderr.log');
    const r = await runPwsh("head -c 200000 /dev/zero | tr '\\0' 'x'", root, 60_000, process.env, {
      shell: 'sh',
      outputCapBytes: 2048,
      stdoutPath: outPath,
      stderrPath: errPath,
      stdoutLabel: '.nu0vo/commands/apr_sh.stdout.log',
      stderrLabel: '.nu0vo/commands/apr_sh.stderr.log',
    });
    assert.equal(r.exitCode, 0);
    assert.equal(r.truncated, true);
    assert.match(r.stdout, /… \[\d+ bytes omitted/);
    assert.ok(r.stdout.startsWith('x'.repeat(64)), 'head is kept');
    assert.equal(r.stdoutLog, '.nu0vo/commands/apr_sh.stdout.log');
    const spilled = fs.readFileSync(outPath, 'utf8');
    assert.equal(spilled.length, 200000, 'every byte is on disk');
  } finally {
    cleanup(root);
  }
});

test('sh fallback: timeout kills the process group and resolves', { skip: posixOnly }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const t0 = Date.now();
    const r = await runPwsh('sleep 30', root, 800, process.env, { shell: 'sh' });
    assert.equal(r.timedOut, true);
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 8000, `sh fallback took ${elapsed}ms to time out`);
  } finally {
    cleanup(root);
  }
});

test('sh fallback: cwd is the requested directory', { skip: posixOnly }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  try {
    const sub = path.join(root, 'sub');
    fs.mkdirSync(sub, { recursive: true });
    const r = await runPwsh('pwd', sub, 30_000, process.env, { shell: 'sh' });
    assert.equal(fs.realpathSync.native(r.stdout.trim()), fs.realpathSync.native(sub));
  } finally {
    cleanup(root);
  }
});

test('sh fallback: Applier runs through /bin/sh when NU0VO_COMMAND_SHELL=sh', { skip: posixOnly }, async () => {
  const root = makeTempProject({ 'a.txt': 'x' });
  const saved = process.env.NU0VO_COMMAND_SHELL;
  process.env.NU0VO_COMMAND_SHELL = 'sh';
  try {
    const applier = makeApplier(root, { scrubEnv: true });
    const out = await applier.apply(cmdRequest({ command: 'printf ok; exit 5' }));
    assert.equal(out.kind, 'applied');
    assert.equal(out.applied?.exitCode, 5);
    assert.equal(out.applied?.stdout, 'ok');
    assert.equal(out.message, 'command exited with 5');
  } finally {
    if (saved === undefined) delete process.env.NU0VO_COMMAND_SHELL;
    else process.env.NU0VO_COMMAND_SHELL = saved;
    cleanup(root);
  }
});