import fs from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import type {
  ApprovalDecision,
  Role,
  RunCommandPayload,
  ToolSchema,
  WriteFilePayload,
} from '../types.ts';
import { openVerified, PathEscapeError, resolveInRoot, toPosix } from '../sandbox/path.ts';
import { globMatch, isDenied, redact } from '../sandbox/redact.ts';
import { fileHash } from '../approval/hash.ts';
import { commandShell } from '../approval/apply.ts';
import { unifiedDiff } from '../diff.ts';
import type { ApprovalQueue } from '../approval/queue.ts';
import type { AuditLogger } from '../logger.ts';

export interface ToolContext {
  root: string;
  auditId: string;
  agentId: string;
  role: Role;
  queue: ApprovalQueue;
  logger: AuditLogger;
  findingId?: string;
  commandTimeoutMs: number;
  /** File this agent is fixing (fixer only). */
  targetFile?: string;
  /** Hash of targetFile content the fixer is working from; updated by read_file. */
  expectedFileHash?: string;
  /**
   * Optional gate for write proposals. The audit uses it to route large
   * changes to the project owner instead of the approval queue.
   */
  proposalGate?: (p: WriteProposal) => ProposalGateResult | Promise<ProposalGateResult>;
  /** Maps [REDACTED:*] placeholders back to the secrets the model never saw. */
  restore?: (s: string) => { text: string; unresolved: number };
}

export interface WriteProposal {
  path: string;
  diff: string;
  oldContent: string | null;
  newContent: string;
  baseFileHash: string;
  reason?: string;
}

export type ProposalGateResult =
  | { route: 'approval' }
  /** The gate already handled the proposal (deferred to the user, or applied). */
  | { route: 'handled'; message: string };

function normalizeRel(input: string): string {
  let p = input.replace(/\\/g, '/').trim();
  while (p.startsWith('./')) p = p.slice(2);
  return p;
}

const SKIP_DIRS = new Set(['node_modules', '.git', '.nu0vo', 'dist', 'build', 'coverage', '.next', '.venv', 'venv', '__pycache__']);

export const TOOL_SCHEMAS: ToolSchema[] = [
  {
    name: 'read_file',
    description:
      'Read a text file inside the project directory. Optionally slice by 1-based line numbers. Protected files (.env, private keys) are refused.',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Path relative to the project root' },
        start: { type: 'integer', description: 'First line (1-based, inclusive)' },
        end: { type: 'integer', description: 'Last line (1-based, inclusive)' },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'search',
    description: 'Search text inside the project directory. Returns "file:line: text" matches.',
    parameters: {
      type: 'object',
      properties: {
        pattern: { type: 'string', description: 'Regular expression or literal text' },
        glob: { type: 'string', description: 'Optional glob filter, e.g. **/*.ts' },
        path: { type: 'string', description: 'Optional subdirectory to search' },
        maxResults: { type: 'integer', description: 'Maximum number of matches (default 50)' },
      },
      required: ['pattern'],
      additionalProperties: false,
    },
  },
  {
    name: 'request_write_file',
    description:
      'Submit a file write request. The write is NOT applied until the main agent approves. Blocks until a decision is made.',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Path relative to the project root' },
        newContent: { type: 'string', description: 'Complete new file content' },
        reason: { type: 'string', description: 'Why this change is needed (reference only)' },
      },
      required: ['path', 'newContent'],
      additionalProperties: false,
    },
  },
  {
    name: 'request_run_command',
    description:
      'Submit a shell command request (PowerShell 7 where it is installed, POSIX sh on hosts without pwsh). The command is NOT executed until the main agent approves. Blocks until a decision is made.',
    parameters: {
      type: 'object',
      properties: {
        command: { type: 'string', description: 'Complete command text for the shell named in the result (PowerShell 7 syntax, or POSIX sh where pwsh is absent)' },
        cwd: { type: 'string', description: 'Working directory relative to project root (default .)' },
        reason: { type: 'string', description: 'Why this command is needed (reference only)' },
        timeoutMs: { type: 'integer', description: 'Timeout in ms (default from config)' },
      },
      required: ['command'],
      additionalProperties: false,
    },
  },
];

export const PATCH_TOOL_SCHEMA: ToolSchema = {
  name: 'request_patch_file',
  description:
    'Submit a line-range patch for a file too large to resend whole. Replaces lines startLine..endLine (1-based, inclusive; endLine = startLine - 1 inserts before startLine) with replacement. The write is NOT applied until the main agent approves. Blocks until a decision is made.',
  parameters: {
    type: 'object',
    properties: {
      path: { type: 'string', description: 'Path relative to the project root' },
      startLine: { type: 'integer', description: 'First line to replace (1-based, inclusive)' },
      endLine: { type: 'integer', description: 'Last line to replace (1-based, inclusive); startLine - 1 inserts' },
      replacement: { type: 'string', description: 'Replacement lines without line-number prefixes; empty deletes the range' },
      reason: { type: 'string', description: 'Why this change is needed (reference only)' },
    },
    required: ['path', 'startLine', 'endLine', 'replacement'],
    additionalProperties: false,
  },
};

/** Inline budget for one read_file answer; bigger files must be paged. */
const READ_FILE_CAP = 64 * 1024;

function truncate(s: string, max = 16000): string {
  if (s.length <= max) return s;
  return s.slice(0, max) + `\n...[truncated ${s.length - max} chars]`;
}

function formatDecision(d: ApprovalDecision): string {
  if (d.status === 'approved') {
    const a = d.applied;
    if (a && (a.stdout !== undefined || a.stderr !== undefined || a.exitCode !== undefined)) {
      const logs = a.stdoutLog || a.stderrLog
        ? `\nFULL OUTPUT (read with read_file): stdout=${a.stdoutLog ?? '(none)'} stderr=${a.stderrLog ?? '(none)'}` 
        : '';
      return `APPROVED and executed (exit ${a.exitCode ?? 'null'}).\nSTDOUT:\n${truncate(a.stdout ?? '')}\nSTDERR:\n${truncate(a.stderr ?? '')}${logs}`;
    }
    return `APPROVED and applied: ${d.message}`;
  }
  if (d.status === 'rejected') return `REJECTED: ${d.message}`;
  if (d.status === 'expired') return `EXPIRED (treated as rejected): ${d.message}`;
  if (d.status === 'stale') {
    return `STALE: ${d.message}. Re-read the file and submit a new request if the change is still needed.`;
  }
  return `UNKNOWN decision: ${d.status}`;
}

async function readFileTool(args: Record<string, unknown>, ctx: ToolContext): Promise<string> {
  const rel = normalizeRel(String(args.path ?? ''));
  if (!rel) return 'ERROR: empty path';
  if (isDenied(rel, ctx.root)) {
    ctx.logger.log('tool_denied', { tool: 'read_file', path: rel, reason: 'protected' });
    return `ERROR: access denied for protected file: ${rel}`;
  }
  let abs: string;
  try {
    abs = resolveInRoot(ctx.root, rel);
  } catch (e) {
    ctx.logger.log('tool_denied', { tool: 'read_file', path: rel, reason: 'escape' });
    return `ERROR: ${(e as Error).message}`;
  }
  let text: string;
  try {
    // Open first, then prove the handle is the verified file (no check-then-open window).
    const handle = await openVerified(ctx.root, rel);
    try {
      text = await handle.readFile({ encoding: 'utf8' });
    } finally {
      await handle.close();
    }
  } catch (e) {
    if (e instanceof PathEscapeError) {
      ctx.logger.log('tool_denied', { tool: 'read_file', path: rel, reason: 'escape' });
      return `ERROR: ${e.message}`;
    }
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return `ERROR: file not found: ${rel}`;
    return `ERROR: ${(e as Error).message}`;
  }
  const red = redact(text);
  if (red.hits.length > 0) ctx.logger.log('redaction', { tool: 'read_file', path: rel, hits: red.hits });

  const lines = red.text.split(/\r?\n/);
  const start = Math.max(1, Number(args.start ?? 1) || 1);
  const end = Math.min(lines.length, Number(args.end ?? lines.length) || lines.length);
  const out: string[] = [];
  let total = 0;
  let stoppedAt = end;
  for (let i = start; i <= end; i++) {
    const row = `${i}: ${lines[i - 1]}`;
    if (total + row.length + 1 > READ_FILE_CAP) {
      stoppedAt = i - 1;
      break;
    }
    total += row.length + 1;
    out.push(row);
  }
  ctx.logger.log('file_read', { path: rel, agentId: ctx.agentId, lines: out.length, capped: stoppedAt < end });
  if (ctx.targetFile === rel) {
    ctx.expectedFileHash = fileHash(abs) ?? '';
  }
  if (stoppedAt < end) {
    out.push(`... [read_file cut off at line ${stoppedAt}; ask again with start=${stoppedAt + 1} to continue]`);
  }
  return out.join('\n');
}

function walkFiles(baseAbs: string): string[] {
  const out: string[] = [];
  const stack: string[] = [baseAbs];
  while (stack.length > 0) {
    const dir = stack.pop() as string;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(full);
      } else if (e.isFile()) {
        out.push(full);
      }
    }
  }
  return out;
}

async function searchTool(args: Record<string, unknown>, ctx: ToolContext): Promise<string> {
  const pattern = String(args.pattern ?? '');
  if (!pattern) return 'ERROR: empty pattern';

  let baseAbs = ctx.root;
  if (args.path) {
    const relBase = normalizeRel(String(args.path));
    try {
      baseAbs = resolveInRoot(ctx.root, relBase);
    } catch (e) {
      ctx.logger.log('tool_denied', { tool: 'search', path: relBase, reason: 'escape' });
      return `ERROR: ${(e as Error).message}`;
    }
  }

  let re: RegExp;
  try {
    re = new RegExp(pattern);
  } catch {
    re = new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  }

  const glob = args.glob ? String(args.glob) : null;
  const maxResults = Math.min(500, Math.max(1, Number(args.maxResults ?? 50) || 50));
  const files = walkFiles(baseAbs);
  const results: string[] = [];

  for (const abs of files) {
    if (results.length >= maxResults) break;
    const rel = toPosix(path.relative(ctx.root, abs));
    if (isDenied(rel, ctx.root)) continue;
    if (glob && !globMatch(glob, rel) && !globMatch(glob, path.basename(rel))) continue;

    let buf: Buffer;
    try {
      buf = fs.readFileSync(abs);
    } catch {
      continue;
    }
    if (buf.length > 1024 * 1024) continue;
    if (buf.subarray(0, 4096).includes(0)) continue;

    const red = redact(buf.toString('utf8'));
    const lines = red.text.split(/\r?\n/);
    for (let i = 0; i < lines.length && results.length < maxResults; i++) {
      re.lastIndex = 0;
      if (re.test(lines[i])) {
        results.push(`${rel}:${i + 1}: ${lines[i].trim().slice(0, 300)}`);
      }
    }
  }

  ctx.logger.log('search', { pattern, agentId: ctx.agentId, results: results.length });
  return results.length > 0 ? results.join('\n') : '(no matches)';
}

async function requestWriteTool(args: Record<string, unknown>, ctx: ToolContext): Promise<string> {
  const rel = normalizeRel(String(args.path ?? ''));
  if (!rel) return 'ERROR: empty path';
  if (isDenied(rel, ctx.root)) {
    ctx.logger.log('tool_denied', { tool: 'request_write_file', path: rel, reason: 'protected' });
    return `ERROR: access denied for protected file: ${rel}`;
  }

  let abs: string;
  try {
    abs = resolveInRoot(ctx.root, rel);
  } catch (e) {
    ctx.logger.log('tool_denied', { tool: 'request_write_file', path: rel, reason: 'escape' });
    return `ERROR: ${(e as Error).message}`;
  }

  if (typeof args.newContent !== 'string') return 'ERROR: newContent must be a string';
  let newContent = args.newContent;
  let oldContent: string | null = null;
  let baseFileHash = '';
  try {
    // one read gives both the old text and the hash the approval binds to
    const raw = fs.readFileSync(abs);
    oldContent = raw.toString('utf8');
    baseFileHash = createHash('sha256').update(raw).digest('hex');
  } catch {
    oldContent = null;
    baseFileHash = '';
  }

  // A fixer must base its change on the current file content. If the file
  // changed after the fixer read it, refuse and ask it to re-read.
  if (ctx.expectedFileHash !== undefined && ctx.targetFile === rel && baseFileHash !== ctx.expectedFileHash) {
    return `ERROR: ${rel} changed since it was read; re-read the file and submit a new request based on the current content.`;
  }
  if (newContent.includes('[REDACTED:') && ctx.restore) {
    // the fixer rewrote a redacted copy: put the real secrets back before the
    // change is diffed and shown for approval
    const back = ctx.restore(newContent);
    if (back.unresolved > 0) {
      return `ERROR: the new content has ${back.unresolved} [REDACTED:*] placeholder(s) with no matching secret. Keep every placeholder exactly where it was (or use request_patch_file on the lines you change) and submit again.`;
    }
    newContent = back.text;
  }
  const reason = args.reason ? String(args.reason) : undefined;
  return submitWrite(ctx, rel, oldContent, newContent, baseFileHash, reason);
}

/**
 * Shared write path for `request_write_file` and `request_patch_file`: build
 * the diff, give the audit gate a chance to route large changes to the project
 * owner, then queue the write and wait for the decision.
 */
async function submitWrite(
  ctx: ToolContext,
  rel: string,
  oldContent: string | null,
  newContent: string,
  baseFileHash: string,
  reason: string | undefined,
): Promise<string> {
  const diff = unifiedDiff(oldContent, newContent, rel, rel);

  // Large changes are routed to the project owner by the audit instead of
  // going straight to the approval queue.
  if (ctx.proposalGate) {
    const gate = await ctx.proposalGate({ path: rel, diff, oldContent, newContent, baseFileHash, reason });
    if (gate.route === 'handled') return gate.message;
  }

  const payload: WriteFilePayload = {
    kind: 'write_file',
    path: rel,
    diff,
    oldContent,
    newContent,
    baseFileHash,
  };

  const { decision } = await ctx.queue.submit({
    kind: 'write_file',
    agentId: ctx.agentId,
    role: ctx.role,
    findingId: ctx.findingId,
    payload,
    reason,
  });

  const d = await decision;
  return formatDecision(d);
}

/**
 * Line-range patch for files too large to send whole: the fixer sends only the
 * lines it wants to change and the full new content is rebuilt here, so the
 * approval still carries a complete diff.
 */
async function requestPatchTool(args: Record<string, unknown>, ctx: ToolContext): Promise<string> {
  const rel = normalizeRel(String(args.path ?? ''));
  if (!rel) return 'ERROR: empty path';
  if (isDenied(rel, ctx.root)) {
    ctx.logger.log('tool_denied', { tool: 'request_patch_file', path: rel, reason: 'protected' });
    return `ERROR: access denied for protected file: ${rel}`;
  }
  try {
    resolveInRoot(ctx.root, rel);
  } catch (e) {
    ctx.logger.log('tool_denied', { tool: 'request_patch_file', path: rel, reason: 'escape' });
    return `ERROR: ${(e as Error).message}`;
  }

  const startLine = Number(args.startLine);
  const endLine = Number(args.endLine);
  if (!Number.isInteger(startLine) || !Number.isInteger(endLine)) {
    return 'ERROR: startLine and endLine must be integers';
  }
  if (typeof args.replacement !== 'string') return 'ERROR: replacement must be a string';
  let replacement = args.replacement;

  let oldContent: string;
  try {
    const handle = await openVerified(ctx.root, rel);
    try {
      oldContent = await handle.readFile({ encoding: 'utf8' });
    } finally {
      await handle.close();
    }
  } catch (e) {
    if (e instanceof PathEscapeError) {
      ctx.logger.log('tool_denied', { tool: 'request_patch_file', path: rel, reason: 'escape' });
      return `ERROR: ${e.message}`;
    }
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return `ERROR: file not found: ${rel}`;
    return `ERROR: ${(e as Error).message}`;
  }

  const baseFileHash = createHash('sha256').update(Buffer.from(oldContent, 'utf8')).digest('hex');
  if (ctx.expectedFileHash !== undefined && ctx.targetFile === rel && baseFileHash !== ctx.expectedFileHash) {
    return `ERROR: ${rel} changed since it was read; re-read the file and submit a new request based on the current content.`;
  }

  // lines keep their own ending: split on \n only, so a \r stays with its line
  const lines = oldContent.split('\n');
  const total = lines.length;
  if (startLine < 1 || startLine > total + 1) {
    return `ERROR: startLine out of range (1..${total + 1})`;
  }
  if (endLine < startLine - 1) return 'ERROR: endLine must be >= startLine - 1';
  if (endLine > total) return `ERROR: endLine out of range (max ${total})`;

  const replacedRegion = lines.slice(startLine - 1, endLine).join('\n');
  if (replacement.includes('[REDACTED:') && ctx.restore) {
    // restore against the replaced region only, so placeholders outside the
    // patch cannot shift the mapping
    const region = redact(replacedRegion);
    const back = region.restore(replacement);
    if (back.unresolved > 0) {
      return `ERROR: the replacement has ${back.unresolved} [REDACTED:*] placeholder(s) that do not match a secret in the lines it replaces. Keep the placeholder lines unchanged and patch only the code around them.`;
    }
    replacement = back.text;
  }
  const crlf = (lines[startLine - 1] ?? (oldContent.includes('\r\n') ? '\r' : '')).endsWith('\r');
  const replacementLines =
    replacement.length === 0 ? [] : replacement.split(/\r?\n/).map((l) => (crlf ? l + '\r' : l));
  const nextLines = [...lines.slice(0, startLine - 1), ...replacementLines, ...lines.slice(endLine)];
  const newContent = nextLines.join('\n');
  if (newContent === oldContent) return 'ERROR: the patch does not change the file';

  const reason = args.reason ? String(args.reason) : undefined;
  ctx.logger.log('patch_proposed', { path: rel, startLine, endLine, agentId: ctx.agentId });
  return submitWrite(ctx, rel, oldContent, newContent, baseFileHash, reason);
}

async function requestRunTool(args: Record<string, unknown>, ctx: ToolContext): Promise<string> {
  const command = String(args.command ?? '');
  if (!command.trim()) return 'ERROR: empty command';

  let cwdRel = normalizeRel(String(args.cwd ?? '.'));
  if (!cwdRel) cwdRel = '.';

  try {
    resolveInRoot(ctx.root, cwdRel);
  } catch (e) {
    ctx.logger.log('tool_denied', { tool: 'request_run_command', cwd: cwdRel, reason: 'escape' });
    return `ERROR: ${(e as Error).message}`;
  }

  const timeoutMs = Number(args.timeoutMs ?? ctx.commandTimeoutMs) || ctx.commandTimeoutMs;
  const payload: RunCommandPayload = {
    kind: 'run_command',
    cwd: cwdRel,
    command,
    timeoutMs,
    shell: commandShell(),
  };

  const { decision } = await ctx.queue.submit({
    kind: 'run_command',
    agentId: ctx.agentId,
    role: ctx.role,
    findingId: ctx.findingId,
    payload,
    reason: args.reason ? String(args.reason) : undefined,
  });

  const d = await decision;
  return formatDecision(d);
}

export async function executeTool(
  name: string,
  args: Record<string, unknown>,
  ctx: ToolContext,
): Promise<string> {
  switch (name) {
    case 'read_file':
      return readFileTool(args, ctx);
    case 'search':
      return searchTool(args, ctx);
    case 'request_write_file':
      return requestWriteTool(args, ctx);
    case 'request_patch_file':
      return requestPatchTool(args, ctx);
    case 'request_run_command':
      return requestRunTool(args, ctx);
    default:
      return `ERROR: unknown tool: ${name}`;
  }
}
