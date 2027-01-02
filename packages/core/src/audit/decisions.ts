import path from 'node:path';
import crypto from 'node:crypto';
import type {
  DecisionChoice,
  DecisionRequest,
  Finding,
  SkipEntry,
} from '../types.ts';
import type { AuditLogger } from '../logger.ts';
import type { ApprovalQueue } from '../approval/queue.ts';
import type { Budget } from '../scheduler/budget.ts';
import type { ProposalGateResult, WriteProposal } from '../tools/registry.ts';
import { runFixer, type AgentRuntime } from '../agents/roles.ts';
import { buildFixWindow, MAX_PROMPT_CHARS } from '../agents/prompts.ts';
import { fileHash } from '../approval/hash.ts';
import { BudgetExhaustedError } from '../provider/provider.ts';
import type { RedactedText } from '../sandbox/redact.ts';
import { diffSize } from './chunk.ts';

/** Everything the owner-decision flow needs from the owning run. */
export interface DecisionHost {
  auditId: string;
  root: string;
  /** Changed lines above which a fix goes to the project owner. */
  limitLines: number;
  logger: AuditLogger;
  queue: ApprovalQueue;
  budget: Budget;
  runtime: AgentRuntime;
  /** The run's decision list; the desk appends to this same array. */
  decisions: DecisionRequest[];
  findFinding(id: string): Finding | undefined;
  isCancelled(): boolean;
  readFileForModelRaw(file: string): RedactedText | null;
  addSkipped(entry: SkipEntry): void;
}

export interface DecideResult {
  ok: boolean;
  status?: DecisionRequest['status'];
  error?: string;
  approvalId?: string;
  decisionId?: string;
}

/**
 * Owner decisions for large fixes: a write proposal above the line gate is not
 * queued for the main agent; it is recorded as a decision the main agent must
 * show to the project owner (problem, change size, change content, reason).
 */
export class DecisionDesk {
  private host: DecisionHost;
  /** Payload behind each decision, so `apply` can be carried out later. */
  private payloads = new Map<string, WriteProposal>();

  constructor(host: DecisionHost) {
    this.host = host;
  }

  /**
   * Gate for write proposals. A change larger than `userDecisionLines` is not
   * queued for the main agent; it is recorded as a decision the main agent must
   * show to the project owner (problem, change size, change content, reason).
   */
  routeProposal(finding: Finding, p: WriteProposal): ProposalGateResult {
    const size = diffSize(p.diff, p.newContent);
    if (this.host.limitLines <= 0 || size.lines <= this.host.limitLines) return { route: 'approval' };
    const existing = this.pendingDecisionFor(finding.id);
    if (existing) {
      return {
        route: 'handled',
        message: `DEFERRED TO USER: this change touches ${size.lines} lines (+${size.added}/-${size.removed}), above the ${this.host.limitLines}-line gate. It is already recorded as decision ${existing.id} and still waiting for the project owner. Do not submit it again; finish with a short summary.`,
      };
    }
    const dec = this.recordDecision(finding, p, size);
    this.host.logger.log('user_decision_requested', {
      decisionId: dec.id,
      findingId: finding.id,
      file: p.path,
      changeSize: size,
      limit: this.host.limitLines,
    });
    return {
      route: 'handled',
      message: `DEFERRED TO USER: this change touches ${size.lines} lines (+${size.added}/-${size.removed}), above the ${this.host.limitLines}-line gate. It was recorded as decision ${dec.id} for the project owner to approve or reject. Do not submit it again; finish with a short summary.`,
    };
  }

  /** A decision for this finding that the project owner has not answered yet. */
  pendingDecisionFor(findingId: string): DecisionRequest | undefined {
    return this.host.decisions.find((d) => d.findingId === findingId && d.status === 'pending');
  }

  private recordDecision(
    finding: Finding,
    p: WriteProposal,
    size: DecisionRequest['changeSize'],
    trigger: 'size' | 'revised' | 'escalated' = 'size',
  ): DecisionRequest {
    const already = this.pendingDecisionFor(finding.id);
    if (already) return already;
    const dec: DecisionRequest = {
      id: `dec_${crypto.randomBytes(6).toString('hex')}`,
      auditId: this.host.auditId,
      findingId: finding.id,
      file: p.path,
      problem: {
        title: finding.title,
        severity: finding.severity,
        category: finding.category,
        line: finding.line,
        evidence: finding.evidence,
        explanation: finding.explanation,
      },
      changeSize: size,
      changeContent: p.diff,
      reason: p.reason ?? finding.explanation,
      gate: { trigger, limitLines: this.host.limitLines, lines: size.lines },
      options: ['apply', 'skip', 'custom'],
      status: 'pending',
      createdAt: Date.now(),
    };
    this.payloads.set(dec.id, p);
    this.host.decisions.push(dec);
    finding.status = 'needs-user';
    return dec;
  }

  /**
   * Answer a decision: `apply` writes the proposal (with the same stale check
   * and logging as any approval), `skip` leaves the code untouched, `custom`
   * re-runs the fixer with the owner's instructions.
   */
  async decide(decisionId: string, choice: DecisionChoice, note?: string): Promise<DecideResult> {
    const host = this.host;
    if (host.isCancelled()) return { ok: false, error: 'cancelled' };
    const dec = host.decisions.find((d) => d.id === decisionId);
    if (!dec) return { ok: false, error: 'unknown_decision' };
    if (dec.status !== 'pending') return { ok: false, error: 'not_pending', status: dec.status };
    const finding = host.findFinding(dec.findingId);

    if (choice === 'skip') {
      dec.status = 'skipped';
      dec.decidedAt = Date.now();
      dec.decidedBy = 'user';
      dec.userNote = note;
      if (finding) finding.status = 'fix-rejected';
      host.logger.log('user_decision', { decisionId, choice, findingId: dec.findingId });
      return { ok: true, status: 'skipped' };
    }

    if (choice === 'apply') {
      const payload = this.payloads.get(decisionId);
      if (!payload) return { ok: false, error: 'unknown_decision' };
      const { request } = await host.queue.submit({
        kind: 'write_file',
        agentId: 'user',
        role: 'fixer',
        findingId: dec.findingId,
        payload: {
          kind: 'write_file',
          path: payload.path,
          diff: payload.diff,
          oldContent: payload.oldContent,
          newContent: payload.newContent,
          baseFileHash: payload.baseFileHash,
        },
        reason: dec.reason,
      });
      const res = await host.queue.approve(request.id, request.contentHash, 'user', note);
      if (!res.ok) {
        dec.status = 'skipped';
        dec.decidedAt = Date.now();
        dec.decidedBy = 'user';
        dec.userNote = note;
        dec.result = `not applied: ${res.error}`;
        if (finding) finding.status = 'open';
        host.logger.log('user_decision', { decisionId, choice, findingId: dec.findingId, error: res.error });
        return { ok: false, error: res.error, decisionId };
      }
      dec.status = 'applied';
      dec.decidedAt = Date.now();
      dec.decidedBy = 'user';
      dec.userNote = note;
      dec.approvalId = request.id;
      dec.result = 'applied';
      if (finding) finding.status = 'fix-applied';
      host.logger.log('user_decision', { decisionId, choice, findingId: dec.findingId, approvalId: request.id });
      return { ok: true, status: 'applied', approvalId: request.id, decisionId };
    }

    if (choice !== 'custom') return { ok: false, error: 'invalid_choice' };
    if (!note || !note.trim()) return { ok: false, error: 'note_required' };
    if (!finding) return { ok: false, error: 'unknown_finding' };
    const red = host.readFileForModelRaw(finding.file);
    if (red === null) return { ok: false, error: 'file_unreadable' };
    const content = red.text;
    if (!host.budget.canSpend(500)) {
      host.addSkipped({ file: finding.file, reason: 'budget', detail: 'fixer (user note)' });
      return { ok: false, error: 'budget_exhausted' };
    }

    dec.status = 'custom';
    dec.decidedAt = Date.now();
    dec.decidedBy = 'user';
    dec.userNote = note;
    dec.result = 're-running the fixer with the user instructions';
    host.logger.log('user_decision', { decisionId, choice, findingId: dec.findingId, note });

    const baseHash = fileHash(path.join(host.root, finding.file)) ?? '';
    host.budget.reserve(500);
    try {
      await runFixer(host.runtime, `fixer_${finding.id}_user`, finding, content, {
        targetFile: finding.file,
        expectedFileHash: baseHash,
        note,
        proposalGate: (p) => this.routeUserNoteProposal(finding, p, note),
        window: content.length > MAX_PROMPT_CHARS ? buildFixWindow(content, finding.line) : undefined,
        restore: red.restore,
      });
    } catch (e) {
      if (e instanceof BudgetExhaustedError) {
        host.addSkipped({ file: finding.file, reason: 'budget', detail: 'fixer (user note)' });
      } else {
        host.logger.log('fixer_error', { finding: finding.id, error: (e as Error).message });
      }
    } finally {
      host.budget.release(500);
    }

    const applied = host.queue
      .all()
      .some(
        (r) =>
          r.findingId === finding.id &&
          r.status === 'applied' &&
          r.kind === 'write_file' &&
          (r.payload as { path?: string }).path === finding.file,
      );
    const pending = host.decisions.some((d) => d.findingId === finding.id && d.status === 'pending');
    if (applied) finding.status = 'fix-applied';
    else if (pending) finding.status = 'needs-user';
    else if (finding.status === 'needs-user') finding.status = 'open';
    return { ok: true, status: 'custom', decisionId };
  }

  /**
   * Gate for proposals produced after the owner's instructions: a change that
   * still exceeds the gate becomes a new decision, otherwise the owner's
   * instruction already covers it and it is applied directly.
   */
  private async routeUserNoteProposal(finding: Finding, p: WriteProposal, note: string): Promise<ProposalGateResult> {
    const host = this.host;
    const size = diffSize(p.diff, p.newContent);
    if (host.limitLines > 0 && size.lines > host.limitLines) {
      const existing = this.pendingDecisionFor(finding.id);
      if (existing) {
        return {
          route: 'handled',
          message: `DEFERRED TO USER AGAIN: the revised change still touches ${size.lines} lines (+${size.added}/-${size.removed}); decision ${existing.id} is still pending. Do not submit it again; finish with a short summary.`,
        };
      }
      const dec = this.recordDecision(finding, p, size, 'revised');
      host.logger.log('user_decision_requested', {
        decisionId: dec.id,
        findingId: finding.id,
        file: p.path,
        changeSize: size,
        limit: host.limitLines,
        afterUserNote: true,
      });
      return {
        route: 'handled',
        message: `DEFERRED TO USER AGAIN: the revised change still touches ${size.lines} lines (+${size.added}/-${size.removed}); recorded as decision ${dec.id}. Do not submit it again; finish with a short summary.`,
      };
    }
    const { request } = await host.queue.submit({
      kind: 'write_file',
      agentId: 'user-note',
      role: 'fixer',
      findingId: finding.id,
      payload: {
        kind: 'write_file',
        path: p.path,
        diff: p.diff,
        oldContent: p.oldContent,
        newContent: p.newContent,
        baseFileHash: p.baseFileHash,
      },
      reason: p.reason ?? note,
    });
    const res = await host.queue.approve(request.id, request.contentHash, 'user', note);
    if (!res.ok) {
      return { route: 'handled', message: `ERROR: the change was not applied (${res.error}).` };
    }
    return { route: 'handled', message: `APPROVED and applied: ${request.id}` };
  }

  /**
   * Hand a pending approval to the project owner instead of deciding it. The
   * fixer is unblocked with a rejection; the proposal becomes a decision.
   */
  async escalateApproval(
    requestId: string,
    note?: string,
  ): Promise<{ ok: boolean; error?: string; decisionId?: string }> {
    const host = this.host;
    const req = host.queue.get(requestId);
    if (!req) return { ok: false, error: 'unknown_request' };
    if (req.status !== 'pending') return { ok: false, error: 'not_pending' };
    if (req.payload.kind !== 'write_file') return { ok: false, error: 'not_a_write' };
    const finding = req.findingId ? host.findFinding(req.findingId) : undefined;
    if (!finding) return { ok: false, error: 'unknown_finding' };
    const p: WriteProposal = {
      path: req.payload.path,
      diff: req.payload.diff,
      oldContent: req.payload.oldContent,
      newContent: req.payload.newContent,
      baseFileHash: req.payload.baseFileHash,
      reason: req.reason,
    };
    const dec = this.recordDecision(finding, p, diffSize(p.diff, p.newContent), 'escalated');
    host.queue.reject(requestId, note ?? 'escalated to the project owner for a decision', 'main-agent');
    host.logger.log('user_decision_requested', {
      decisionId: dec.id,
      findingId: finding.id,
      approvalId: requestId,
      escalated: true,
      changeSize: dec.changeSize,
    });
    return { ok: true, decisionId: dec.id };
  }
}
