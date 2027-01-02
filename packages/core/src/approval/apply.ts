import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import type { ApprovalRequest, AppliedRecord, WriteFilePayload } from '../types.ts';
import { fileHash } from './hash.ts';
import { PathEscapeError, removeVerifiedSync, resolveInRoot, StaleWriteError, writeVerifiedSync } from '../sandbox/path.ts';
import { isDenied } from '../sandbox/redact.ts';
import type { AuditLogger } from '../logger.ts';

export interface ApplyOutcome {
  kind: 'applied' | 'stale' | 'error';
  applied?: {
    path?: string;
    stdout?: string;
    stderr?: string;
    exitCode?: number;
    /** Full streams written next to the audit logs, relative to the project root. */
    stdoutLog?: string;
    stderrLog?: string;
  };
  message: string;
}

export interface RunResult {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  timedOut: boolean;
  truncated: boolean;
  stdoutLog?: string;
  stderrLog?: string;
}

/** Default in-memory budget for one command stream (head + tail). */
const OUTPUT_CAP = 64 * 1024;
/** After a timeout kill, wait this long for stdio to close before resolving anyway. */
const KILL_GRACE_MS = 1500;

/**
 * Keeps the first half and the last half of a stream. Failures print their
 * summary at the end (stack traces, test totals, tsc error lists), so dropping
 * the tail loses the most useful part. When a spill file is attached every byte
 * still lands on disk, so nothing is lost even when the in-memory copy is cut.
 */
interface CappedStream {
  push(chunk: Buffer): void;
  text(): string;
  isTruncated(): boolean;
  end(): Promise<void>;
}

/** A spill file that never throws: a failed write just disables the sink. */
interface Spill {
  write(chunk: Buffer): void;
  end(): Promise<void>;
  ok: boolean;
}

function openSpill(absPath: string): Spill | undefined {
  let stream: fs.WriteStream;
  try {
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    stream = fs.createWriteStream(absPath);
  } catch {
    return undefined;
  }
  const sink: Spill = {
    ok: true,
    write(chunk: Buffer) {
      if (!sink.ok) return;
      try {
        stream.write(chunk);
      } catch {
        sink.ok = false;
      }
    },
    end() {
      return new Promise((resolve) => {
        if (!sink.ok) {
          resolve();
          return;
        }
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          resolve();
        };
        stream.once('error', () => {
          sink.ok = false;
          finish();
        });
        stream.end(finish);
        // a stream stuck on a full disk must not hold the approval open
        setTimeout(finish, KILL_GRACE_MS).unref?.();
      });
    },
  };
  stream.on('error', () => {
    sink.ok = false;
  });
  return sink;
}

function cappedStream(capBytes: number, spill?: Spill, spillLabel?: string): CappedStream {
  const headCap = Math.floor(capBytes / 2);
  const tailCap = capBytes - headCap;
  const head: Buffer[] = [];
  let headLen = 0;
  let tail: Buffer = Buffer.alloc(0);
  let total = 0;
  return {
    push(chunk: Buffer) {
      total += chunk.length;
      if (spill && spill.ok) spill.write(chunk);
      let rest = chunk;
      if (headLen < headCap) {
        const room = headCap - headLen;
        const part = rest.length > room ? rest.subarray(0, room) : rest;
        head.push(part);
        headLen += part.length;
        rest = rest.subarray(part.length);
      }
      if (rest.length > 0) {
        tail = tail.length === 0 ? rest : Buffer.concat([tail, rest]);
        if (tail.length > tailCap) tail = tail.subarray(tail.length - tailCap);
      }
    },
    text() {
      const h = Buffer.concat(head);
      if (total <= capBytes) return Buffer.concat([h, tail]).toString('utf8');
      const omitted = total - capBytes;
      const where = spillLabel && (!spill || spill.ok) ? `; full output: ${spillLabel}` : '';
      return `${h.toString('utf8')}\n… [${omitted} bytes omitted${where}] …\n${tail.toString('utf8')}`;
    },
    isTruncated() {
      return total > capBytes;
    },
    end() {
      if (!spill) return Promise.resolve();
      return spill.end();
    },
  };
}

export interface RunOptions {
  /** In-memory budget per stream, default 64 KiB. */
  outputCapBytes?: number;
  /** Spill the full streams here; paths are reported back on the result. */
  stdoutPath?: string;
  stderrPath?: string;
  /** Paths as shown to the model (relative to the project root). */
  stdoutLabel?: string;
  stderrLabel?: string;
  /** Force a shell instead of auto-detecting (tests, NU0VO_COMMAND_SHELL). */
  shell?: CommandShell;
}

/** Shell that executes approved commands. */
export type CommandShell = 'pwsh' | 'sh';

/** True when an executable named `name` sits on PATH and can be run. */
function executableOnPath(name: string): boolean {
  const dirs = (process.env.PATH ?? '').split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    const candidate = path.join(dir, name);
    try {
      if (!fs.statSync(candidate).isFile()) continue;
      fs.accessSync(candidate, fs.constants.X_OK);
      return true;
    } catch {
      // keep looking
    }
  }
  return false;
}

/**
 * Shell used for approved commands: PowerShell 7 (`pwsh`) wherever it is
 * installed — it is required on Windows — and the POSIX `/bin/sh` as the
 * fallback on Linux/macOS hosts that ship no PowerShell. `NU0VO_COMMAND_SHELL`
 * (`pwsh` or `sh`) overrides the detection.
 */
export function commandShell(): CommandShell {
  const forced = process.env.NU0VO_COMMAND_SHELL;
  if (forced === 'pwsh' || forced === 'sh') return forced;
  if (process.platform !== 'win32' && !executableOnPath('pwsh')) return 'sh';
  return 'pwsh';
}

/** Run a command through PowerShell 7, or /bin/sh where pwsh is absent on POSIX. Never rewrites the command text. */
export function runPwsh(
  command: string,
  cwd: string,
  timeoutMs: number,
  env: NodeJS.ProcessEnv,
  opts: RunOptions = {},
): Promise<RunResult> {
  return new Promise((resolve) => {
    const shell = opts.shell ?? commandShell();
    const [bin, argv]: [string, string[]] =
      shell === 'sh'
        ? ['/bin/sh', ['-c', command]]
        : ['pwsh', ['-NoProfile', '-NonInteractive', '-Command', command]];
    const child = spawn(bin, argv, {
      cwd,
      env,
      windowsHide: true,
      // POSIX: own process group so a timeout can kill the whole tree.
      detached: process.platform !== 'win32',
    });

    const cap = opts.outputCapBytes && opts.outputCapBytes > 0 ? opts.outputCapBytes : OUTPUT_CAP;
    const outSpill = opts.stdoutPath ? openSpill(opts.stdoutPath) : undefined;
    const errSpill = opts.stderrPath ? openSpill(opts.stderrPath) : undefined;
    const out = cappedStream(cap, outSpill, opts.stdoutLabel);
    const err = cappedStream(cap, errSpill, opts.stderrLabel);
    let timedOut = false;
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let grace: NodeJS.Timeout | undefined;

    const finish = (exitCode: number | null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (grace) clearTimeout(grace);
      child.stdout?.destroy();
      child.stderr?.destroy();
      void Promise.all([out.end(), err.end()]).then(() => {
        resolve({
          stdout: out.text(),
          stderr: err.text(),
          exitCode,
          timedOut,
          truncated: out.isTruncated() || err.isTruncated(),
          stdoutLog: outSpill?.ok ? opts.stdoutLabel : undefined,
          stderrLog: errSpill?.ok ? opts.stderrLabel : undefined,
        });
      });
    };

    child.stdout.on('data', (d: Buffer) => {
      out.push(d);
    });
    child.stderr.on('data', (d: Buffer) => {
      err.push(d);
    });

    const killTree = () => {
      if (process.platform === 'win32') {
        if (child.pid) {
          try {
            spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], {
              windowsHide: true,
              stdio: 'ignore',
            });
          } catch {
            // ignore
          }
        }
      } else if (child.pid) {
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {
          // ignore
        }
      }
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
    };

    timer = setTimeout(() => {
      timedOut = true;
      killTree();
      // A grandchild that inherited stdout/stderr keeps the pipes open after pwsh
      // dies; resolve instead of waiting forever for 'close'.
      grace = setTimeout(() => finish(null), KILL_GRACE_MS);
    }, timeoutMs);
    if (typeof (timer as any).unref === 'function') (timer as any).unref();

    child.on('error', (err2) => {
      err.push(Buffer.from(String(err2)));
      finish(null);
    });
    child.on('close', (code) => finish(code));
  });
}

export interface ApplierOptions {
  root: string;
  logger: AuditLogger;
  scrubEnv?: boolean;
  commandTimeoutMs?: number;
  /** In-memory budget per command stream, default 64 KiB. */
  commandOutputCapBytes?: number;
  /** Where full command output is spilled, default <root>/.nu0vo/commands. */
  commandLogDir?: string;
}

export class Applier {
  root: string;
  logger: AuditLogger;
  scrubEnv: boolean;
  commandTimeoutMs: number;
  commandOutputCapBytes?: number;
  commandLogDir: string;
  records: Map<string, AppliedRecord> = new Map();

  constructor(opts: ApplierOptions) {
    this.root = opts.root;
    this.logger = opts.logger;
    this.scrubEnv = opts.scrubEnv ?? true;
    this.commandTimeoutMs = opts.commandTimeoutMs ?? 120_000;
    this.commandOutputCapBytes = opts.commandOutputCapBytes;
    this.commandLogDir = opts.commandLogDir ?? path.join(opts.root, '.nu0vo', 'commands');
  }

  async apply(req: ApprovalRequest): Promise<ApplyOutcome> {
    if (req.payload.kind === 'write_file') return this.applyWrite(req, req.payload);
    return this.applyCommand(req, req.payload);
  }

  private async applyWrite(req: ApprovalRequest, p: WriteFilePayload): Promise<ApplyOutcome> {
    let abs: string;
    try {
      abs = resolveInRoot(this.root, p.path);
    } catch (e) {
      return { kind: 'error', message: (e as Error).message };
    }
    if (isDenied(p.path, this.root)) {
      return { kind: 'error', message: `refusing to write protected file: ${p.path}` };
    }

    const current = fileHash(abs);
    if ((current ?? '') !== p.baseFileHash) {
      this.logger.log('approval_stale', { approvalId: req.id, path: p.path });
      return {
        kind: 'stale',
        message: 'target file changed after the request was made; approval invalidated',
      };
    }

    let before: string | null = null;
    try {
      before = fs.readFileSync(abs, 'utf8');
    } catch {
      before = null;
    }

    let after: string | undefined;
    try {
      // Atomic, handle-verified replace: the hash is re-checked from the opened
      // handle, the new content lands in a temp file and is renamed into place.
      const written = writeVerifiedSync(this.root, p.path, p.newContent, p.baseFileHash || null);
      after = written.afterHash;
      if (before === null) before = written.before;
    } catch (e) {
      if (e instanceof StaleWriteError) {
        this.logger.log('approval_stale', { approvalId: req.id, path: p.path, detail: e.message });
        return {
          kind: 'stale',
          message: 'target file changed after the request was made; approval invalidated',
        };
      }
      if (e instanceof PathEscapeError) return { kind: 'error', message: e.message };
      return { kind: 'error', message: `write failed: ${(e as Error).message}` };
    }
    this.records.set(req.id, {
      approvalId: req.id,
      kind: 'write_file',
      path: p.path,
      beforeContent: before,
      afterHash: after ?? undefined,
      appliedAt: Date.now(),
    });
    this.logger.log('file_written', { approvalId: req.id, path: p.path, afterHash: after });
    return { kind: 'applied', applied: { path: p.path }, message: `wrote ${p.path}` };
  }

  private async applyCommand(
    req: ApprovalRequest,
    p: { cwd: string; command: string; timeoutMs: number },
  ): Promise<ApplyOutcome> {
    let cwdAbs: string;
    try {
      cwdAbs = resolveInRoot(this.root, p.cwd || '.');
    } catch (e) {
      return { kind: 'error', message: (e as Error).message };
    }

    const env: NodeJS.ProcessEnv = { ...process.env };
    if (this.scrubEnv) {
      for (const k of Object.keys(env)) {
        if (/(API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)/i.test(k)) delete env[k];
      }
    }

    const timeoutMs = p.timeoutMs && p.timeoutMs > 0 ? p.timeoutMs : this.commandTimeoutMs;
    const logName = req.id.replace(/[^A-Za-z0-9_.-]/g, '_');
    const stdoutPath = path.join(this.commandLogDir, `${logName}.stdout.log`);
    const stderrPath = path.join(this.commandLogDir, `${logName}.stderr.log`);
    const relLog = (abs: string) => path.relative(this.root, abs).split(path.sep).join('/');
    const res = await runPwsh(p.command, cwdAbs, timeoutMs, env, {
      outputCapBytes: this.commandOutputCapBytes,
      stdoutPath,
      stderrPath,
      stdoutLabel: relLog(stdoutPath),
      stderrLabel: relLog(stderrPath),
    });
    this.records.set(req.id, {
      approvalId: req.id,
      kind: 'run_command',
      command: p.command,
      cwd: p.cwd,
      beforeContent: null,
      appliedAt: Date.now(),
    });
    this.logger.log('command_run', {
      approvalId: req.id,
      command: p.command,
      cwd: p.cwd,
      exitCode: res.exitCode,
      timedOut: res.timedOut,
      truncated: res.truncated,
      stdoutLog: res.stdoutLog,
      stderrLog: res.stderrLog,
    });
    const logNote = res.truncated
      ? ` (output truncated; full streams in ${relLog(stdoutPath)} and ${relLog(stderrPath)})`
      : '';
    return {
      kind: 'applied',
      applied: {
        stdout: res.stdout,
        stderr: res.stderr,
        exitCode: res.exitCode ?? undefined,
        stdoutLog: res.stdoutLog,
        stderrLog: res.stderrLog,
      },
      message: res.timedOut ? 'command timed out' : `command exited with ${res.exitCode}${logNote}`,
    };
  }

  revert(approvalId: string): { ok: boolean; error?: 'not_applied' | 'not_applicable' | 'conflict' } {
    const rec = this.records.get(approvalId);
    if (!rec) return { ok: false, error: 'not_applied' };
    if (rec.kind !== 'write_file' || !rec.path) return { ok: false, error: 'not_applicable' };

    let abs: string;
    try {
      abs = resolveInRoot(this.root, rec.path);
    } catch {
      return { ok: false, error: 'not_applicable' };
    }

    try {
      if (rec.beforeContent === null) {
        removeVerifiedSync(this.root, rec.path, rec.afterHash ?? '');
      } else {
        writeVerifiedSync(this.root, rec.path, rec.beforeContent, rec.afterHash ?? null);
      }
    } catch (e) {
      if (e instanceof StaleWriteError) return { ok: false, error: 'conflict' };
      return { ok: false, error: 'not_applicable' };
    }
    this.records.delete(approvalId);
    this.logger.log('reverted', { approvalId, path: rec.path });
    return { ok: true };
  }
}
