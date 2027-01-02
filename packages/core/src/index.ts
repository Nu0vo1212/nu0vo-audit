export * from './types.ts';
export { startAudit, AuditRun } from './audit.ts';
export type { AuditHooks, RevalidateResult } from './audit.ts';
export { createProvider, FakeProvider, RateLimitError, ProviderError, BudgetExhaustedError } from './provider/index.ts';
export { createOpenAICompatProvider } from './provider/openai-compat.ts';
export { createAnthropicProvider } from './provider/anthropic.ts';
export { ApprovalQueue } from './approval/queue.ts';
export type { ApproveResult, RejectResult, SubmitInput } from './approval/queue.ts';
export { Applier, runPwsh, commandShell } from './approval/apply.ts';
export type { CommandShell, RunOptions, RunResult } from './approval/apply.ts';
export { contentHashFor, fileHash, hashOfContent, sha256, canonicalJson } from './approval/hash.ts';
export {
  resolveInRoot,
  relativeInRoot,
  openVerified,
  openVerifiedSync,
  writeVerifiedSync,
  removeVerifiedSync,
  PathEscapeError,
  StaleWriteError,
  toPosix,
} from './sandbox/path.ts';
export type { VerifiedWriteResult } from './sandbox/path.ts';
export { isDenied, redact, redactHighEntropy, shannonEntropy, globMatch, DEFAULT_DENY } from './sandbox/redact.ts';
export { unifiedDiff } from './diff.ts';
export { Semaphore } from './scheduler/semaphore.ts';
export { Backoff } from './scheduler/backoff.ts';
export { Budget } from './scheduler/budget.ts';
export { buildDeps, depsOf, reverseDepsOf } from './risk/deps.ts';
export { buildNeighborContext, exportedNames, combineContext } from './risk/context.ts';
export { scoreFiles } from './risk/priority.ts';
export { CacheStore } from './cache/cache.ts';
export { TOOL_SCHEMAS, PATCH_TOOL_SCHEMA, executeTool } from './tools/registry.ts';
export type { ToolContext } from './tools/registry.ts';
export { runAgentLoop } from './agents/loop.ts';
export { runScout, runReviewer, runFixer, parseFindings, extractJson } from './agents/roles.ts';
export type { AgentRuntime } from './agents/roles.ts';
export { PROMPT_VERSION, MAX_PROMPT_CHARS, FIX_WINDOW_CHARS, buildFixWindow, fixerWindowContent } from './agents/prompts.ts';
export type { FixWindow } from './agents/prompts.ts';
export { AuditLogger } from './logger.ts';
export { computeFindingId, assignFindingIds, mergeFindingState } from './findings/id.ts';
export { StateStore, loadProjectId } from './state/records.ts';
export type {
  FileRecord,
  RunRecord,
  AnalysisEntry,
  RecordStage,
  SnapshotRecord,
  RevalidateCacheEntry,
} from './state/records.ts';
export { changedFiles, resolveScope, ScopeError } from './scope/diff.ts';
export type { ScopeResolution, ScopeSource, SnapshotSource } from './scope/diff.ts';
export { renderMarkdownReport } from './report/markdown.ts';
