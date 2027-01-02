import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startAudit } from '../../core/src/audit.ts';
import type { AuditRun } from '../../core/src/audit.ts';
import type {
  ApprovalRequest,
  AuditConfig,
  AuditScope,
  DecisionChoice,
  DecisionRequest,
  Finding,
  ModelRef,
  ProviderConfig,
  Role,
  Severity,
} from '../../core/src/types.ts';

export interface McpRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

/** Package version reported in `initialize`; both src and dist layouts sit three levels below package.json. */
const PACKAGE_VERSION = (() => {
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    return String(JSON.parse(fs.readFileSync(path.resolve(here, '../../../package.json'), 'utf8')).version);
  } catch {
    return '0.0.0';
  }
})();

const SERVER_INFO = { name: 'nu0vo-audit-mcp', version: PACKAGE_VERSION };
const DEFAULT_PROTOCOL = '2024-11-05';
/** Characters a single response may carry before it is replaced by a notice. */
const MAX_RESPONSE_CHARS = (() => {
  const raw = process.env.NU0VO_MCP_MAX_RESPONSE;
  const n = raw === undefined ? NaN : Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 400_000;
})();

const SKILL_PATH = path.resolve(fileURLToPath(new URL('../../../SKILL.md', import.meta.url)));

export const TOOL_LIST = [
  {
    name: 'start_audit',
    description:
      'Start a Nu0vo Security Audit. Sub-agents scan, review and propose fixes; the main agent approves writes and commands. Returns an auditId immediately (or waits up to waitMs).',
    inputSchema: {
      type: 'object',
      properties: {
        root: { type: 'string', description: 'Project root to audit (default: current working directory)' },
        include: { type: 'array', items: { type: 'string' } },
        exclude: { type: 'array', items: { type: 'string' } },
        models: {
          type: 'object',
          properties: {
            scout: { type: 'object', properties: { provider: { type: 'string' }, model: { type: 'string' } }, required: ['provider', 'model'] },
            reviewer: { type: 'object', properties: { provider: { type: 'string' }, model: { type: 'string' } }, required: ['provider', 'model'] },
            fixer: { type: 'object', properties: { provider: { type: 'string' }, model: { type: 'string' } }, required: ['provider', 'model'] },
          },
        },
        providers: {
          type: 'object',
          additionalProperties: {
            type: 'object',
            properties: {
              type: { type: 'string', enum: ['openai-compat', 'anthropic', 'fake'] },
              baseUrl: { type: 'string' },
              apiKey: { type: 'string' },
              apiKeyEnv: { type: 'string' },
              script: { type: 'object' },
            },
            required: ['type'],
          },
        },
        concurrency: { type: 'integer' },
        tokenBudget: { type: 'integer' },
        approvalTimeoutMs: { type: 'integer' },
        maxStepsPerAgent: { type: 'integer' },
        maxToolCallsPerAgent: { type: 'integer', description: 'Tool calls allowed per agent before the model is called with no tools (default 12)' },
        auditMode: { type: 'string', enum: ['full', 'scan'], description: 'full (default) = scout + review + fix; scan = one tool-less scout pass per file, no review, no fixes' },
        maxFixFindings: { type: 'integer' },
        commandTimeoutMs: { type: 'integer' },
        maxFileBytes: { type: 'integer' },
        userDecisionLines: { type: 'integer', description: 'Changed lines above which a fix is handed to the project owner as a decision (default 40, 0 disables)' },
        scrubEnv: { type: 'boolean' },
        cacheDir: { type: 'string' },
        logDir: { type: 'string' },
        stateDir: { type: 'string' },
        reportDir: { type: 'string' },
        contextFile: { type: 'string', description: 'Context file (relative to root or absolute) delivered to prompts as fenced data' },
        maxContextBytes: { type: 'integer', description: 'Size cap for contextFile in bytes (default 1 MiB)' },
        maxCommandOutputBytes: { type: 'integer', description: 'In-memory cap per command stream; the full output is written to .nu0vo/commands (default 64 KiB)' },
        projectId: { type: 'string', description: 'Project id used to key the cache; defaults to a hash of the project root' },
        resume: { type: 'boolean', description: 'Reuse per-file records from earlier runs when the file hash still matches' },
        scope: {
          type: 'object',
          description: 'Which files to audit: all (default), working (uncommitted changes vs git or the latest local snapshot), or ref (a git ref, or a snapshot id / audit id when git is unavailable)',
          properties: {
            mode: { type: 'string', enum: ['all', 'working', 'ref'] },
            ref: { type: 'string' },
          },
          required: ['mode'],
        },
        waitMs: { type: 'integer', description: 'Maximum milliseconds to wait before returning' },
      },
    },
  },
  {
    name: 'get_status',
    description: 'Get audit state, progress, token usage, budget and pending approval ids.',
    inputSchema: {
      type: 'object',
      properties: { auditId: { type: 'string' } },
      required: ['auditId'],
    },
  },
  {
    name: 'get_findings',
    description: 'Get findings, plus the list of files that were skipped (budget/cache/ignored/binary/error).',
    inputSchema: {
      type: 'object',
      properties: {
        auditId: { type: 'string' },
        severity: { type: 'array', items: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] } },
        file: { type: 'string' },
        status: { type: 'string', enum: ['open', 'fix-proposed', 'fix-applied', 'fix-rejected', 'needs-user'] },
        limit: { type: 'integer', description: 'Page size (default 200)' },
        offset: { type: 'integer', description: 'Page offset (default 0)' },
      },
      required: ['auditId'],
    },
  },
  {
    name: 'list_pending',
    description:
      'List pending approval requests with the COMPLETE diff or COMPLETE command text. Judge by this payload, not by the reason field.',
    inputSchema: {
      type: 'object',
      properties: { auditId: { type: 'string' } },
    },
  },
  {
    name: 'approve',
    description:
      'Approve a pending request. contentHash must be the exact value from list_pending. If the target file changed after the request, approval is invalidated (stale).',
    inputSchema: {
      type: 'object',
      properties: {
        requestId: { type: 'string' },
        contentHash: { type: 'string' },
        note: { type: 'string' },
      },
      required: ['requestId', 'contentHash'],
    },
  },
  {
    name: 'reject',
    description: 'Reject a pending request. The sub-agent receives the rejection reason.',
    inputSchema: {
      type: 'object',
      properties: {
        requestId: { type: 'string' },
        reason: { type: 'string' },
      },
      required: ['requestId'],
    },
  },
  {
    name: 'list_decisions',
    description:
      'List fix proposals that are too large to approve directly. Each decision carries the problem, the change size, the full diff and the reason. Show all four to the project owner and ask: apply / skip / custom instructions.',
    inputSchema: {
      type: 'object',
      properties: {
        auditId: { type: 'string' },
        status: { type: 'string', enum: ['pending', 'applied', 'skipped', 'custom'] },
      },
    },
  },
  {
    name: 'decide_fix',
    description:
      'Answer a decision from list_decisions. choice "apply" writes the proposed change, "skip" leaves the code untouched, "custom" re-runs the fixer with note as the owner\'s instructions.',
    inputSchema: {
      type: 'object',
      properties: {
        auditId: { type: 'string' },
        decisionId: { type: 'string' },
        choice: { type: 'string', enum: ['apply', 'skip', 'custom'] },
        note: { type: 'string' },
      },
      required: ['decisionId', 'choice'],
    },
  },
  {
    name: 'escalate_fix',
    description:
      'Hand a pending write approval to the project owner as a decision instead of approving it yourself. Use it when you judge the change too large or too risky to decide alone.',
    inputSchema: {
      type: 'object',
      properties: {
        auditId: { type: 'string' },
        requestId: { type: 'string' },
        note: { type: 'string' },
      },
      required: ['requestId'],
    },
  },  {
    name: 'get_report',
    description:
      'Get the full audit report including skipped files, approvals and token usage. format "markdown" renders the report and writes it to the reports directory.',
    inputSchema: {
      type: 'object',
      properties: {
        auditId: { type: 'string' },
        format: { type: 'string', enum: ['json', 'markdown'] },
      },
      required: ['auditId'],
    },
  },
  {
    name: 'revalidate',
    description:
      'Re-check existing findings with the reviewer role. Each finding gets a verdict: confirmed, false-positive, or fixed (the file changed and the issue is no longer reported).',
    inputSchema: {
      type: 'object',
      properties: { auditId: { type: 'string' }, file: { type: 'string' } },
      required: ['auditId'],
    },
  },
  {
    name: 'export_report',
    description:
      'Render the report and write it to the reports directory (<root>/.nu0vo/reports/). Returns the file path plus the markdown or JSON content.',
    inputSchema: {
      type: 'object',
      properties: {
        auditId: { type: 'string' },
        format: { type: 'string', enum: ['markdown', 'json'] },
      },
      required: ['auditId'],
    },
  },
  {
    name: 'revert',
    description: 'Revert an applied file modification. Fails with conflict if the file changed after it was applied.',
    inputSchema: {
      type: 'object',
      properties: { approvalId: { type: 'string' } },
      required: ['approvalId'],
    },
  },
  {
    name: 'cancel_audit',
    description: 'Cancel a running audit: aborts in-flight model calls, rejects pending approvals, marks the audit cancelled.',
    inputSchema: {
      type: 'object',
      properties: { auditId: { type: 'string' } },
      required: ['auditId'],
    },
  },
  {
    name: 'get_skill',
    description: 'Return the SKILL.md instructions for the main model.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function asString(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function asStringArray(v: unknown): string[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out = v.filter((x): x is string => typeof x === 'string');
  return out.length > 0 ? out : undefined;
}

function asScope(v: unknown): AuditScope | undefined {
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'object') throw new Error('scope must be an object');
  const o = v as Record<string, unknown>;
  const mode = asString(o.mode);
  if (mode === 'all') return { mode: 'all' };
  if (mode === 'working') return { mode: 'working' };
  if (mode === 'ref') {
    const ref = asString(o.ref);
    if (!ref) throw new Error('scope.ref is required when scope.mode is "ref"');
    return { mode: 'ref', ref };
  }
  throw new Error('scope.mode must be one of: all, working, ref');
}

const SLIM_FIELD = 400;

/**
 * A pending approval must stay answerable: the request id and its content hash
 * are what approve/reject need, so the bulky payload fields are shortened
 * instead of the whole answer being replaced by a truncation notice.
 */
function slimRequest(req: ApprovalRequest): ApprovalRequest {
  const payload = req.payload as unknown as Record<string, unknown>;
  const copy: Record<string, unknown> = { ...payload };
  for (const key of ['oldContent', 'newContent', 'diff', 'replacement', 'content']) {
    const v = copy[key];
    if (typeof v === 'string' && v.length > SLIM_FIELD) {
      copy[key] = `${v.slice(0, SLIM_FIELD)}… [${v.length - SLIM_FIELD} more chars; full text is in the approval report]`;
    }
  }
  return { ...req, payload: copy as unknown as ApprovalRequest['payload'] };
}

export class McpServer {  private audits = new Map<string, AuditRun>();
  private protocolVersion = DEFAULT_PROTOCOL;

  async handle(msg: McpRequest): Promise<McpResponse | null> {
    if (!msg || typeof msg.method !== 'string') {
      return { jsonrpc: '2.0', id: msg?.id ?? null, error: { code: -32600, message: 'invalid request' } };
    }
    if (msg.jsonrpc !== '2.0') {
      return { jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32600, message: 'jsonrpc must be "2.0"' } };
    }
    if (msg.id !== undefined && msg.id !== null && typeof msg.id !== 'string' && typeof msg.id !== 'number') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'id must be a string or a number' } };
    }

    const isNotification = msg.id === undefined || msg.method.startsWith('notifications/');

    const id = msg.id ?? null;

    try {
      switch (msg.method) {
        case 'initialize': {
          const requested = asString(msg.params?.protocolVersion);
          this.protocolVersion = requested ?? DEFAULT_PROTOCOL;
          return {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion: this.protocolVersion,
              capabilities: { tools: {} },
              serverInfo: SERVER_INFO,
            },
          };
        }
        case 'ping':
          return isNotification ? null : { jsonrpc: '2.0', id, result: {} };
        case 'tools/list':
          return isNotification ? null : { jsonrpc: '2.0', id, result: { tools: TOOL_LIST } };
        case 'tools/call': {
          const name = asString(msg.params?.name);
          const args = (msg.params?.arguments as Record<string, unknown> | undefined) ?? {};
          if (!name) {
            return { jsonrpc: '2.0', id, error: { code: -32602, message: 'missing tool name' } };
          }
          if (!TOOL_LIST.some((t) => t.name === name)) {
            return { jsonrpc: '2.0', id, error: { code: -32602, message: `unknown tool: ${name}` } };
          }
          const result = await this.callTool(name, args);
          // a notification is executed but never answered
          return isNotification ? null : { jsonrpc: '2.0', id, result };
        }
        default:
          return { jsonrpc: '2.0', id, error: { code: -32601, message: `method not found: ${msg.method}` } };
      }
    } catch (e) {
      process.stderr.write(`[nu0vo-audit-mcp] internal error: ${(e as Error)?.message ?? String(e)}\n`);
      return { jsonrpc: '2.0', id, error: { code: -32603, message: 'internal error' } };
    }
  }

  private resolveAudit(auditId: unknown): AuditRun {
    const id = asString(auditId);
    if (id) {
      const run = this.audits.get(id);
      if (!run) throw new Error(`unknown auditId: ${id}`);
      return run;
    }
    if (this.audits.size === 1) {
      return [...this.audits.values()][0];
    }
    throw new Error('auditId is required');
  }

  private findAuditByRequest(requestId: string): AuditRun | undefined {
    for (const run of this.audits.values()) {
      if (run.queue.get(requestId)) return run;
    }
    return undefined;
  }

  private findAuditByApproval(approvalId: string): AuditRun | undefined {
    for (const run of this.audits.values()) {
      if (run.queue.get(approvalId) || run.applier.records.has(approvalId)) return run;
    }
    return undefined;
  }

  /**
   * Responses share the 4 MB line budget with requests; a single oversized
   * line would break the client. Anything above the cap is replaced by an
   * explicit notice pointing at pagination or the on-disk report.
   */
  private textResult(value: unknown, isError = false) {
    const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
    if (text.length > MAX_RESPONSE_CHARS) {
      const notice = {
        truncated: true,
        totalChars: text.length,
        limit: MAX_RESPONSE_CHARS,
        hint: 'Response exceeded the MCP line budget. Use get_findings with limit/offset, or export_report to write the full report to disk.',
        preview: text.slice(0, 1000),
      };
      return {
        content: [{ type: 'text', text: JSON.stringify(notice, null, 2) }],
        ...(isError ? { isError: true } : {}),
      };
    }
    return {
      content: [{ type: 'text', text }],
      ...(isError ? { isError: true } : {}),
    };
  }

  private findAuditByDecision(decisionId: string): AuditRun | undefined {
    for (const run of this.audits.values()) {
      if (run.listDecisions().some((d) => d.id === decisionId)) return run;
    }
    return undefined;
  }

  /** Tool result: a payload with ok:false is an error for the caller as well. */
  private toolResult(res: unknown) {
    const failed = !!res && typeof res === 'object' && (res as { ok?: unknown }).ok === false;
    return this.textResult(res, failed);
  }

  /** Optional integer argument: throws a readable error when it is out of range. */
  private intArg(name: string, value: unknown, min: number, max: number): number | undefined {
    if (value === undefined || value === null) return undefined;
    if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
      throw new Error(`${name} must be an integer between ${min} and ${max}`);
    }
    return value;
  }

  private async callTool(name: string, args: Record<string, unknown>) {
    try {
      switch (name) {
        case 'start_audit': {
          let scope: AuditScope | undefined;
          try {
            scope = asScope(args.scope);
          } catch (e) {
            return this.textResult({ ok: false, error: (e as Error).message }, true);
          }
          const root = asString(args.root) ?? process.cwd();
          if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
            return this.textResult({ ok: false, error: `root is not an existing directory: ${root}` }, true);
          }
          const providers = args.providers as Record<string, ProviderConfig> | undefined;
          if (!providers || typeof providers !== 'object' || Object.keys(providers).length === 0) {
            return this.textResult(
              { ok: false, error: 'providers is required: at least one provider must be configured' },
              true,
            );
          }
          const providerNames = Object.keys(providers);
          const models = args.models as Partial<Record<Role, ModelRef>> | undefined;
          for (const [role, ref] of Object.entries(models ?? {})) {
            const wanted = asString((ref as { provider?: unknown } | undefined)?.provider);
            if (wanted && !providerNames.includes(wanted)) {
              return this.textResult(
                {
                  ok: false,
                  error: `models.${role}.provider "${wanted}" is not configured (providers: ${providerNames.join(', ')})`,
                },
                true,
              );
            }
          }
          const config: AuditConfig = {
            projectRoot: root,
            providers,
            models,
            concurrency: this.intArg('concurrency', args.concurrency, 1, 64),
            tokenBudget: this.intArg('tokenBudget', args.tokenBudget, 0, Number.MAX_SAFE_INTEGER),
            approvalTimeoutMs: this.intArg('approvalTimeoutMs', args.approvalTimeoutMs, 1, 86_400_000),
            maxStepsPerAgent: this.intArg('maxStepsPerAgent', args.maxStepsPerAgent, 1, 200),
            maxToolCallsPerAgent: this.intArg('maxToolCallsPerAgent', args.maxToolCallsPerAgent, 1, 200),
            auditMode: args.auditMode === 'scan' ? 'scan' : args.auditMode === 'full' ? 'full' : undefined,
            maxFixFindings: this.intArg('maxFixFindings', args.maxFixFindings, 0, 1000),
            commandTimeoutMs: this.intArg('commandTimeoutMs', args.commandTimeoutMs, 1, 3_600_000),
            maxFileBytes: this.intArg('maxFileBytes', args.maxFileBytes, 1, 512 * 1024 * 1024),
            userDecisionLines: this.intArg('userDecisionLines', args.userDecisionLines, 0, 100_000),
            maxCommandOutputBytes: this.intArg('maxCommandOutputBytes', args.maxCommandOutputBytes, 1, 64 * 1024 * 1024),
            projectId: asString(args.projectId),
            scrubEnv: typeof args.scrubEnv === 'boolean' ? args.scrubEnv : undefined,
            cacheDir: asString(args.cacheDir),
            logDir: asString(args.logDir),
            stateDir: asString(args.stateDir),
            reportDir: asString(args.reportDir),
            contextFile: asString(args.contextFile),
            maxContextBytes: this.intArg('maxContextBytes', args.maxContextBytes, 1, 4 * 1024 * 1024),
            resume: typeof args.resume === 'boolean' ? args.resume : undefined,
            scope,
            include: asStringArray(args.include),
            exclude: asStringArray(args.exclude),
          };
          const run = startAudit(config);
          this.audits.set(run.id, run);
          const waitMs = this.intArg('waitMs', args.waitMs, 0, 3_600_000) ?? 0;
          if (waitMs > 0) {
            let timer: NodeJS.Timeout | undefined;
            await Promise.race([
              run.done.then(() => undefined),
              new Promise<void>((resolve) => {
                timer = setTimeout(resolve, waitMs);
              }),
            ]);
            if (timer) clearTimeout(timer);
          }
          return this.textResult({ auditId: run.id, state: run.currentState, status: run.snapshot() });
        }

        case 'get_status': {
          const run = this.resolveAudit(args.auditId);
          return this.textResult(run.snapshot());
        }

        case 'get_findings': {
          const run = this.resolveAudit(args.auditId);
          const severity = asStringArray(args.severity) as Severity[] | undefined;
          const file = asString(args.file);
          const status = asString(args.status) as Finding['status'] | undefined;
          const limit = typeof args.limit === 'number' ? args.limit : undefined;
          const offset = typeof args.offset === 'number' ? args.offset : undefined;
          return this.textResult(run.getFindings({ severity, file, status, limit, offset }));
        }

        case 'list_pending': {
          const auditId = asString(args.auditId);
          if (auditId) {
            const run = this.resolveAudit(auditId);
            return this.textResult({ requests: run.listPending().map(slimRequest) });
          }
          const all = [];
          for (const run of this.audits.values()) all.push(...run.listPending().map(slimRequest));
          return this.textResult({ requests: all });
        }

        case 'approve': {
          const requestId = asString(args.requestId);
          const contentHash = asString(args.contentHash);
          if (!requestId || !contentHash) {
            return this.textResult({ ok: false, error: 'requestId and contentHash are required' }, true);
          }
          const run = this.findAuditByRequest(requestId);
          if (!run) return this.textResult({ ok: false, error: 'unknown_request' }, true);
          const res = await run.approve(requestId, contentHash, 'main-agent', asString(args.note));
          return this.toolResult(res);
        }

        case 'reject': {
          const requestId = asString(args.requestId);
          if (!requestId) return this.textResult({ ok: false, error: 'requestId is required' }, true);
          const run = this.findAuditByRequest(requestId);
          if (!run) return this.textResult({ ok: false, error: 'unknown_request' }, true);
          const res = run.reject(requestId, asString(args.reason), 'main-agent');
          return this.toolResult(res);
        }

        case 'list_decisions': {
          const auditId = asString(args.auditId);
          const status = asString(args.status) as DecisionRequest['status'] | undefined;
          if (auditId) {
            const run = this.resolveAudit(auditId);
            return this.textResult({ decisions: run.listDecisions({ status }) });
          }
          const all: DecisionRequest[] = [];
          for (const run of this.audits.values()) all.push(...run.listDecisions({ status }));
          return this.textResult({ decisions: all });
        }

        case 'decide_fix': {
          const decisionId = asString(args.decisionId);
          const choice = asString(args.choice);
          if (!decisionId || !choice) {
            return this.textResult({ ok: false, error: 'decisionId and choice are required' }, true);
          }
          if (choice !== 'apply' && choice !== 'skip' && choice !== 'custom') {
            return this.textResult({ ok: false, error: 'choice must be apply, skip or custom' }, true);
          }
          const run = this.findAuditByDecision(decisionId);
          if (!run) return this.textResult({ ok: false, error: 'unknown_decision' }, true);
          const res = await run.decide(decisionId, choice as DecisionChoice, asString(args.note));
          return this.toolResult(res);
        }

        case 'escalate_fix': {
          const requestId = asString(args.requestId);
          if (!requestId) return this.textResult({ ok: false, error: 'requestId is required' }, true);
          const run = this.findAuditByRequest(requestId);
          if (!run) return this.textResult({ ok: false, error: 'unknown_request' }, true);
          const res = await run.escalateApproval(requestId, asString(args.note));
          return this.toolResult(res);
        }
        case 'get_report': {
          const run = this.resolveAudit(args.auditId);
          const format = asString(args.format) ?? 'json';
          if (format === 'markdown') {
            const out = run.exportMarkdown();
            if (out.markdown.length > MAX_RESPONSE_CHARS) {
              return this.textResult({
                truncated: true,
                path: out.path,
                chars: out.markdown.length,
                hint: 'The report was written to disk; read the file for the full markdown.',
              });
            }
            return this.textResult(out);
          }
          if (format !== 'json') return this.textResult({ error: 'format must be json or markdown' }, true);
          const report = run.buildReport();
          const text = JSON.stringify(report, null, 2);
          if (text.length > MAX_RESPONSE_CHARS) {
            const saved = run.exportJson();
            return this.textResult({
              truncated: true,
              path: saved.path,
              chars: text.length,
              summary: {
                auditId: report.auditId,
                state: report.state,
                findings: report.findings.length,
                skipped: report.skipped.length,
                decisions: report.decisions.length,
              },
              hint: 'Use get_findings with limit/offset for the findings, or read the JSON file on disk.',
            });
          }
          return this.textResult(report);
        }

        case 'revalidate': {
          const run = this.resolveAudit(args.auditId);
          const res = await run.revalidate({ file: asString(args.file) });
          return this.textResult(res);
        }

        case 'export_report': {
          const run = this.resolveAudit(args.auditId);
          const format = asString(args.format) ?? 'markdown';
          if (format === 'json') {
            const out = run.exportJson();
            const text = JSON.stringify(out, null, 2);
            if (text.length > MAX_RESPONSE_CHARS) {
              return this.textResult({ truncated: true, path: out.path, chars: text.length });
            }
            return this.textResult(out);
          }
          if (format === 'markdown') {
            const out = run.exportMarkdown();
            if (out.markdown.length > MAX_RESPONSE_CHARS) {
              return this.textResult({ truncated: true, path: out.path, chars: out.markdown.length });
            }
            return this.textResult(out);
          }
          return this.textResult({ error: 'format must be markdown or json' }, true);
        }

        case 'revert': {
          const approvalId = asString(args.approvalId);
          if (!approvalId) return this.textResult({ ok: false, error: 'approvalId is required' }, true);
          const run = this.findAuditByApproval(approvalId);
          if (!run) return this.textResult({ ok: false, error: 'unknown_approval' }, true);
          return this.toolResult(run.revert(approvalId));
        }

        case 'cancel_audit': {
          const run = this.resolveAudit(args.auditId);
          run.cancel();
          return this.textResult({ ok: true, state: run.currentState });
        }

        case 'get_skill': {
          try {
            const content = fs.readFileSync(SKILL_PATH, 'utf8');
            return this.textResult({ content });
          } catch (e) {
            process.stderr.write(`[nu0vo-audit-mcp] get_skill failed: ${(e as Error)?.message ?? String(e)}\n`);
            return this.textResult({ error: 'SKILL.md not found' }, true);
          }
        }

        default:
          return this.textResult({ error: `unknown tool: ${name}` }, true);
      }
    } catch (e) {
      const message = (e as Error)?.message ?? String(e);
      process.stderr.write(`[nu0vo-audit-mcp] tool ${name} failed: ${message}\n`);
      // the message says what went wrong (unknown auditId, bad argument, ...);
      // the stack stays in the log line above
      return this.textResult({ error: message || 'internal error' }, true);
    }
  }

  listAudits(): string[] {
    return [...this.audits.keys()];
  }
}
