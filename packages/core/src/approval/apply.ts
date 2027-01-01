import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import type { ApprovalRequest, AppliedRecord, WriteFilePayload } from '../types.ts';
import { fileHash } from './hash.ts';
import { resolveInRoot } from '../sandbox/path.ts';
import { isDenied } from '../sandbox/redact.ts';
import type { AuditLogger } from '../logger.ts';

export interface ApplyOutcome {
  kind: 'applied' | 'stale' | 'error';
  applied?: {
    path?: string;
    stdout?: string;
    stderr?: string;
    exitCode?: number;
  };
  message: string;
}

export interface RunResult {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  timedOut: boolean;
  truncated: boolean;
}

const OUTPUT_CAP = 64 * 1024;
/** After a timeout kill, wait this long for stdio to close before resolving anyway. */
const KILL_GRACE_MS = 1500;

/** Run a command through PowerShell 7 only. Never rewrites the command text. */
export function runPwsh(
  command: string,
  cwd: string,
  timeoutMs: number,
  env: NodeJS.ProcessEnv,
): Promise<RunResult> {
  return new Promise((resolve) => {
    const child = spawn('pwsh', ['-NoProfile', '-NonInteractive', '-Command', command], {
      cwd,
      env,
      windowsHide: true,
      // POSIX: own process group so a timeout can kill the whole tree.
      detached: process.platform !== 'win32',
    });

    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let outLen = 0;
    let errLen = 0;
    let truncated = false;
    let timedOut = false;
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let grace: NodeJS.Timeout | undefined;

    const push = (chunks: Buffer[], len: number, chunk: Buffer): number => {
      if (len >= OUTPUT_CAP) {
        truncated = true;
        return len;
      }
      const room = OUTPUT_CAP - len;
      const part = chunk.length > room ? chunk.subarray(0, room) : chunk;
      if (chunk.length > room) truncated = true;
      chunks.push(part);
      return len + part.length;
    };

    const finish = (exitCode: number | null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (grace) clearTimeout(grace);
      child.stdout?.destroy();
      child.stderr?.destroy();
      resolve({
        stdout: Buffer.concat(outChunks).toString('utf8'),
        stderr: Buffer.concat(errChunks).toString('utf8'),
        exitCode,
        timedOut,
        truncated,
      });
    };

    child.stdout.on('data', (d: Buffer) => {
      outLen = push(outChunks, outLen, d);
    });
    child.stderr.on('data', (d: Buffer) => {
      errLen = push(errChunks, errLen, d);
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

    child.on('error', (err) => {
      errLen = push(errChunks, errLen, Buffer.from(String(err)));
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
}

export class Applier {
  root: string;
  logger: AuditLogger;
  scrubEnv: boolean;
  commandTimeoutMs: number;
  records: Map<string, AppliedRecord> = new Map();

  constructor(opts: ApplierOptions) {
    this.root = opts.root;
    this.logger = opts.logger;
    this.scrubEnv = opts.scrubEnv ?? true;
    this.commandTimeoutMs = opts.commandTimeoutMs ?? 120_000;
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

    try {
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, p.newContent, 'utf8');
    } catch (e) {
      return { kind: 'error', message: `write failed: ${(e as Error).message}` };
    }

    const after = fileHash(abs);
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
    const res = await runPwsh(p.command, cwdAbs, timeoutMs, env);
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
    });
    return {
      kind: 'applied',
      applied: { stdout: res.stdout, stderr: res.stderr, exitCode: res.exitCode ?? undefined },
      message: res.timedOut ? 'command timed out' : `command exited with ${res.exitCode}`,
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

    const current = fileHash(abs);
    if (current !== rec.afterHash) return { ok: false, error: 'conflict' };

    if (rec.beforeContent === null) {
      fs.rmSync(abs, { force: true });
    } else {
      fs.writeFileSync(abs, rec.beforeContent, 'utf8');
    }
    this.records.delete(approvalId);
    this.logger.log('reverted', { approvalId, path: rec.path });
    return { ok: true };
  }
}
