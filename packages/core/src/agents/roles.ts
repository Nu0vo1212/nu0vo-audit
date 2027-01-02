import type { Finding, ModelRef, Provider, Role, Severity, ToolSchema, Usage } from '../types.ts';
import type { ApprovalQueue } from '../approval/queue.ts';
import type { AuditLogger } from '../logger.ts';
import type { ProposalGateResult, WriteProposal } from '../tools/registry.ts';
import type { Budget } from '../scheduler/budget.ts';
import type { Semaphore } from '../scheduler/semaphore.ts';
import type { Backoff } from '../scheduler/backoff.ts';
import crypto from 'node:crypto';
import { runAgentLoop } from './loop.ts';
import {
  PROMPT_VERSION,
  scoutSystemPrompt,
  reviewerSystemPrompt,
  fixerSystemPrompt,
  scoutUserContent,
  reviewerUserContent,
  fixerUserContent,
  fixerWindowContent,
  type FixWindow,
} from './prompts.ts';
import { PATCH_TOOL_SCHEMA } from '../tools/registry.ts';
import { sha256 } from '../approval/hash.ts';

/** Per-call boundary token for the context data block. */
function contextNonce(): string {
  return crypto.randomBytes(8).toString('hex');
}

const FINDING_ID_RE = /^finding_[0-9a-f]{16}$/;

export interface AgentRuntime {
  auditId: string;
  root: string;
  queue: ApprovalQueue;
  logger: AuditLogger;
  budget: Budget;
  semaphore: Semaphore;
  backoff: Backoff;
  providers: Record<string, Provider>;
  models: Record<Role, ModelRef>;
  tools: ToolSchema[];
  maxSteps: number;
  /** Tool calls allowed per agent; after that the model is called with no tools. */
  maxToolCalls?: number;
  commandTimeoutMs: number;
  signal?: AbortSignal;
  /** Optional project context (INFO.md), injected as data. */
  repoContext?: string;
  onUsage?: (u: Usage) => void;
}

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function normalizeSeverity(v: unknown): Severity {
  const s = String(v ?? '').toLowerCase().trim();
  return (SEVERITIES as string[]).includes(s) ? (s as Severity) : 'medium';
}

function clamp01(n: number): number {
  if (!Number.isFinite(n)) return 0.5;
  return Math.min(1, Math.max(0, n));
}

export function extractJson(text: string): unknown {
  const candidates: string[] = [];
  const fenceRe = /```(?:json)?\s*([\s\S]*?)```/g;
  let m: RegExpExecArray | null;
  while ((m = fenceRe.exec(text)) !== null) candidates.push(m[1]);
  candidates.push(text);

  for (const c of candidates) {
    const t = c.trim();
    if (!t) continue;
    try {
      return JSON.parse(t);
    } catch {
      // fall through
    }
    const lb = t.indexOf('[');
    const rb = t.lastIndexOf(']');
    if (lb >= 0 && rb > lb) {
      try {
        return JSON.parse(t.slice(lb, rb + 1));
      } catch {
        // fall through
      }
    }
    const lb2 = t.indexOf('{');
    const rb2 = t.lastIndexOf('}');
    if (lb2 >= 0 && rb2 > lb2) {
      try {
        return JSON.parse(t.slice(lb2, rb2 + 1));
      } catch {
        // fall through
      }
    }
  }
  return null;
}

export function parseFindings(text: string, file: string, role: Role, model: string): Finding[] {
  const parsed = extractJson(text);
  let arr: unknown[] = [];
  if (Array.isArray(parsed)) arr = parsed;
  else if (parsed && typeof parsed === 'object') {
    const maybe = (parsed as Record<string, unknown>).findings;
    if (Array.isArray(maybe)) arr = maybe;
  }

  const out: Finding[] = [];
  for (const raw of arr) {
    if (!raw || typeof raw !== 'object') continue;
    const o = raw as Record<string, unknown>;
    const title = String(o.title ?? '').slice(0, 200) || 'untitled finding';
    const lineNum = Number(o.line);
    const f: Finding = {
      id: '',
      file: typeof o.file === 'string' && o.file ? o.file : file,
      line: Number.isFinite(lineNum) && lineNum > 0 ? Math.floor(lineNum) : undefined,
      severity: normalizeSeverity(o.severity),
      category: String(o.category ?? 'other').slice(0, 80),
      title,
      evidence: String(o.evidence ?? '').slice(0, 1000),
      explanation: String(o.explanation ?? '').slice(0, 4000),
      confidence: clamp01(Number(o.confidence ?? 0.5)),
      role,
      reviewedBy: role === 'reviewer' ? model : undefined,
      status: 'open',
    };
    const givenId = typeof o.id === 'string' && FINDING_ID_RE.test(o.id) ? o.id : '';
    f.id = givenId || 'f_' + sha256(`${f.file}:${f.line ?? 0}:${f.category}:${f.title}`).slice(0, 12);
    out.push(f);
  }
  return out;
}

function resolveFallback(rt: AgentRuntime, ref: ModelRef): { provider: Provider; model: string } | undefined {
  if (!ref.fallback) return undefined;
  const provider = rt.providers[ref.fallback.provider];
  if (!provider) return undefined;
  return { provider, model: ref.fallback.model };
}

function resolveProvider(rt: AgentRuntime, role: Role): { provider: Provider; ref: ModelRef } {
  const ref = rt.models[role];
  const provider = rt.providers[ref.provider];
  if (!provider) throw new Error(`provider not configured: ${ref.provider} (role ${role})`);
  return { provider, ref };
}

function toolContextFor(
  rt: AgentRuntime,
  agentId: string,
  role: Role,
  findingId?: string,
  extra?: {
    targetFile?: string;
    expectedFileHash?: string;
    proposalGate?: (p: WriteProposal) => ProposalGateResult | Promise<ProposalGateResult>;
    restore?: (s: string) => { text: string; unresolved: number };
  },
) {
  return {
    root: rt.root,
    auditId: rt.auditId,
    agentId,
    role,
    queue: rt.queue,
    logger: rt.logger,
    findingId,
    commandTimeoutMs: rt.commandTimeoutMs,
    targetFile: extra?.targetFile,
    expectedFileHash: extra?.expectedFileHash,
    proposalGate: extra?.proposalGate,
    restore: extra?.restore,
  };
}

export async function runScout(
  rt: AgentRuntime,
  agentId: string,
  file: string,
  content: string,
  part?: string,
  context?: string,
  tools?: ToolSchema[],
): Promise<Finding[]> {
  const { provider, ref } = resolveProvider(rt, 'scout');
  const offered = tools ?? rt.tools;
  const res = await runAgentLoop({
    systemPrompt: scoutSystemPrompt(offered.length === 0),
    userContent: scoutUserContent(file, content, context ?? rt.repoContext, contextNonce(), part),
    signal: rt.signal,
    deps: {
      provider,
      model: ref.model,
      fallback: resolveFallback(rt, ref),
      tools: offered,
      maxToolCalls: rt.maxToolCalls,
      promptCacheKey: `nu0vo:scout:${PROMPT_VERSION}`,
      budget: rt.budget,
      semaphore: rt.semaphore,
      backoff: rt.backoff,
      maxSteps: rt.maxSteps,
      toolContext: toolContextFor(rt, agentId, 'scout'),
      onUsage: rt.onUsage,
      logger: rt.logger,
    },
  });
  return parseFindings(res.finalText, file, 'scout', ref.model);
}

export async function runReviewer(
  rt: AgentRuntime,
  agentId: string,
  file: string,
  scoutFindings: Finding[],
  content: string,
  part?: string,
  context?: string,
): Promise<Finding[]> {
  const { provider, ref } = resolveProvider(rt, 'reviewer');
  const res = await runAgentLoop({
    systemPrompt: reviewerSystemPrompt(),
    userContent: reviewerUserContent(
      file,
      JSON.stringify(scoutFindings, null, 2),
      content,
      context ?? rt.repoContext,
      contextNonce(),
      part,
    ),
    signal: rt.signal,
    deps: {
      provider,
      model: ref.model,
      fallback: resolveFallback(rt, ref),
      tools: rt.tools,
      maxToolCalls: rt.maxToolCalls,
      promptCacheKey: `nu0vo:reviewer:${PROMPT_VERSION}`,
      budget: rt.budget,
      semaphore: rt.semaphore,
      backoff: rt.backoff,
      maxSteps: rt.maxSteps,
      toolContext: toolContextFor(rt, agentId, 'reviewer'),
      onUsage: rt.onUsage,
      logger: rt.logger,
    },
  });
  return parseFindings(res.finalText, file, 'reviewer', ref.model);
}

export async function runFixer(
  rt: AgentRuntime,
  agentId: string,
  finding: Finding,
  content: string,
  extra?: {
    targetFile?: string;
    expectedFileHash?: string;
    note?: string;
    proposalGate?: (p: WriteProposal) => ProposalGateResult | Promise<ProposalGateResult>;
    /** Line window for files too large to send whole. */
    window?: FixWindow;
    /** Puts masked secrets back when the fixer writes a file based on the redacted copy. */
    restore?: (s: string) => { text: string; unresolved: number };
  },
): Promise<string> {
  const { provider, ref } = resolveProvider(rt, 'fixer');
  const findingJson = JSON.stringify(finding, null, 2);
  const res = await runAgentLoop({
    systemPrompt: fixerSystemPrompt(Boolean(extra?.window)),
    userContent: extra?.window
      ? fixerWindowContent(finding.file, findingJson, extra.window, extra?.note)
      : fixerUserContent(finding.file, findingJson, content, extra?.note),
    signal: rt.signal,
    deps: {
      provider,
      model: ref.model,
      fallback: resolveFallback(rt, ref),
      tools: extra?.window
        ? [...rt.tools.filter((t) => t.name !== 'request_write_file'), PATCH_TOOL_SCHEMA]
        : rt.tools.some((t) => t.name === 'request_patch_file')
          ? rt.tools
          : [...rt.tools, PATCH_TOOL_SCHEMA],
      promptCacheKey: extra?.window ? `nu0vo:fixer-window:${PROMPT_VERSION}` : `nu0vo:fixer:${PROMPT_VERSION}`,
      budget: rt.budget,
      semaphore: rt.semaphore,
      backoff: rt.backoff,
      maxSteps: rt.maxSteps,
      maxToolCalls: rt.maxToolCalls,
      toolContext: toolContextFor(rt, agentId, 'fixer', finding.id, extra),
      onUsage: rt.onUsage,
      logger: rt.logger,
    },
  });
  return res.finalText;
}
