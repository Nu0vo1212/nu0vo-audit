import type {
  ApprovalDecision,
  ApprovalKind,
  ApprovalPayload,
  ApprovalRequest,
  ApprovalStatus,
  Role,
} from '../types.ts';
import { contentHashFor } from './hash.ts';
import type { ApplyOutcome } from './apply.ts';
import type { AuditLogger } from '../logger.ts';
import { redact } from '../sandbox/redact.ts';

export type ApproveResult =
  | { ok: true; status: 'applied' | 'approved' }
  | { ok: false; error: 'hash_mismatch' | 'not_pending' | 'stale' | 'unknown_request' | 'apply_failed' | 'expired'; status?: ApprovalStatus };

export type RejectResult =
  | { ok: true; status: 'rejected' }
  | { ok: false; error: 'unknown_request' | 'not_pending' | 'expired'; status?: ApprovalStatus };

export interface SubmitInput {
  kind: ApprovalKind;
  agentId: string;
  role: Role;
  findingId?: string;
  payload: ApprovalPayload;
  reason?: string;
}

export type ApplyFn = (req: ApprovalRequest) => Promise<ApplyOutcome>;

export interface ApprovalQueueOptions {
  auditId: string;
  logger: AuditLogger;
  timeoutMs: number;
  apply: ApplyFn;
}

/** Loggable shape of an approval payload: what it targets, not what it carries. */
function payloadSummary(payload: ApprovalPayload): Record<string, unknown> {
  if (payload.kind === 'write_file') {
    return {
      kind: payload.kind,
      path: payload.path,
      newChars: payload.newContent.length,
      newLines: payload.newContent.split('\n').length,
      // the diff is what the owner reviews; keep it, but masked and bounded
      diff: redact(payload.diff ?? '').text.slice(0, 8000),
    };
  }
  return { kind: payload.kind, cwd: payload.cwd, command: payload.command, timeoutMs: payload.timeoutMs };
}

export class ApprovalQueue {  auditId: string;
  logger: AuditLogger;
  timeoutMs: number;
  private applyFn: ApplyFn;
  private requests = new Map<string, ApprovalRequest>();
  private waiters = new Map<string, (d: ApprovalDecision) => void>();
  private timers = new Map<string, ReturnType<typeof setTimeout>>();
  private deciding = new Set<string>();
  private counter = 0;

  constructor(opts: ApprovalQueueOptions) {
    this.auditId = opts.auditId;
    this.logger = opts.logger;
    this.timeoutMs = opts.timeoutMs;
    this.applyFn = opts.apply;
  }

  setApplyFn(fn: ApplyFn): void {
    this.applyFn = fn;
  }

  async submit(input: SubmitInput): Promise<{ request: ApprovalRequest; decision: Promise<ApprovalDecision> }> {
    const id = `apr_${(++this.counter).toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
    const now = Date.now();
    const request: ApprovalRequest = {
      id,
      auditId: this.auditId,
      kind: input.kind,
      createdAt: now,
      expiresAt: now + this.timeoutMs,
      agentId: input.agentId,
      role: input.role,
      findingId: input.findingId,
      payload: input.payload,
      reason: input.reason,
      contentHash: contentHashFor(input.payload),
      status: 'pending',
    };
    this.requests.set(id, request);

    const decision = new Promise<ApprovalDecision>((resolve) => {
      this.waiters.set(id, resolve);
    });
    // Keep the timer ref'd: an unref'd timer lets the event loop drain while a
    // caller is still awaiting `decision` (Node 22 test runner then aborts with
    // "Promise resolution is still pending"). resolveDecision clears it on every
    // approve/reject/cancel/expire path, so nothing lingers after a decision.
    const timer = setTimeout(() => this.expire(id), this.timeoutMs);
    this.timers.set(id, timer);

    this.logger.log('approval_requested', {
      requestId: id,
      kind: input.kind,
      agentId: input.agentId,
      role: input.role,
      findingId: input.findingId,
      contentHash: request.contentHash,
      // the log is a file on disk: record the shape of the payload, not the
      // file content it carries (that may hold secrets the model never saw)
      payload: payloadSummary(input.payload),
      reason: input.reason,
    });

    return { request, decision };
  }

  private resolveDecision(id: string, decision: ApprovalDecision): void {
    const resolve = this.waiters.get(id);
    if (resolve) {
      this.waiters.delete(id);
      resolve(decision);
    }
    const timer = this.timers.get(id);
    if (timer) {
      clearTimeout(timer);
      this.timers.delete(id);
    }
  }

  private clearTimer(id: string): void {
    const timer = this.timers.get(id);
    if (timer) {
      clearTimeout(timer);
      this.timers.delete(id);
    }
  }

  private expire(id: string): void {
    const req = this.requests.get(id);
    if (!req || req.status !== 'pending') return;
    // An approval that is already being applied can no longer time out: the
    // timeout only covers waiting for a decision, not the apply itself.
    if (this.deciding.has(id)) return;
    req.status = 'expired';
    req.decidedAt = Date.now();
    req.note = 'approval timed out';
    this.logger.log('approval_expired', { requestId: id, kind: req.kind });
    this.resolveDecision(id, { status: 'expired', message: 'approval timed out; treated as rejected' });
  }

  listPending(auditId?: string): ApprovalRequest[] {
    const out: ApprovalRequest[] = [];
    for (const r of this.requests.values()) {
      if (r.status !== 'pending') continue;
      if (auditId && r.auditId !== auditId) continue;
      out.push(r);
    }
    return out;
  }

  get(id: string): ApprovalRequest | undefined {
    return this.requests.get(id);
  }

  all(): ApprovalRequest[] {
    return [...this.requests.values()];
  }

  /** Requests whose apply is running right now (a write or a command in flight). */
  applying(): string[] {
    return [...this.deciding];
  }

  async approve(id: string, contentHash: string, by?: string, note?: string): Promise<ApproveResult> {
    const req = this.requests.get(id);
    if (!req) return { ok: false, error: 'unknown_request' };
    if (req.status !== 'pending' || this.deciding.has(id)) {
      return { ok: false, error: 'not_pending', status: req.status };
    }
    // The timer may not have fired yet (event loop busy, clock jump); check the
    // deadline explicitly so an expired request can never be applied.
    if (Date.now() >= req.expiresAt) {
      this.expire(id);
      return { ok: false, error: 'expired', status: 'expired' };
    }
    if (contentHash !== req.contentHash) {
      this.logger.log('approval_hash_mismatch', { requestId: id, expected: req.contentHash, got: contentHash });
      return { ok: false, error: 'hash_mismatch' };
    }

    this.deciding.add(id);
    // Stop the wait timer: applying a command can take seconds, and an approved
    // request must not be turned into `expired` while it is being carried out.
    this.clearTimer(id);
    let outcome: ApplyOutcome;
    try {
      outcome = await this.applyFn(req);
    } catch (e) {
      outcome = { kind: 'error', message: (e as Error).message };
    } finally {
      this.deciding.delete(id);
    }

    if (outcome.kind === 'stale') {
      req.status = 'stale';
      req.decidedAt = Date.now();
      req.decidedBy = by;
      req.note = outcome.message;
      this.logger.log('approval_stale', { requestId: id, message: outcome.message });
      this.resolveDecision(id, { status: 'stale', message: outcome.message });
      return { ok: false, error: 'stale', status: 'stale' };
    }

    if (outcome.kind === 'error') {
      req.status = 'rejected';
      req.decidedAt = Date.now();
      req.decidedBy = by;
      req.note = outcome.message;
      this.logger.log('approval_decided', { requestId: id, decision: 'rejected', reason: outcome.message });
      this.resolveDecision(id, { status: 'rejected', message: outcome.message });
      return { ok: false, error: 'apply_failed', status: 'rejected' };
    }

    req.status = 'applied';
    req.decidedAt = Date.now();
    req.decidedBy = by;
    req.note = note;
    this.logger.log('approval_decided', { requestId: id, decision: 'approved', applied: outcome.applied });
    this.resolveDecision(id, {
      status: 'approved',
      applied: outcome.applied,
      message: outcome.message,
    });
    return { ok: true, status: 'applied' };
  }

  reject(id: string, reason?: string, by?: string): RejectResult {
    const req = this.requests.get(id);
    if (!req) return { ok: false, error: 'unknown_request' };
    if (req.status !== 'pending' || this.deciding.has(id)) return { ok: false, error: 'not_pending', status: req.status };
    if (Date.now() >= req.expiresAt) {
      this.expire(id);
      return { ok: false, error: 'expired', status: 'expired' };
    }
    req.status = 'rejected';
    req.decidedAt = Date.now();
    req.decidedBy = by;
    req.note = reason;
    this.logger.log('approval_decided', { requestId: id, decision: 'rejected', reason });
    this.resolveDecision(id, { status: 'rejected', message: reason ?? 'rejected by main agent' });
    return { ok: true, status: 'rejected' };
  }

  markReverted(id: string): void {
    const req = this.requests.get(id);
    if (req) req.status = 'reverted';
  }
}
