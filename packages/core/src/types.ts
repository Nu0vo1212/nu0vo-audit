// Shared types for nu0vo-audit core.

export type Role = 'scout' | 'reviewer' | 'fixer';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ModelRef {
  provider: string;
  model: string;
  /**
   * Used when the primary model deterministically rejects a request (upstream
   * 400/502 "Invalid request parameters"). Same request, same prompt, other model.
   */
  fallback?: ModelRef;
}

export interface Usage {
  input: number;
  output: number;
  cachedInput?: number;
}

export interface ToolSchema {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
}

export interface ToolCall {
  id: string;
  name: string;
  arguments: string;
}

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  toolCallId?: string;
  toolCalls?: ToolCall[];
}

export interface ModelRequest {
  model: string;
  messages: ChatMessage[];
  tools?: ToolSchema[];
  temperature?: number;
  maxTokens?: number;
  promptCacheKey?: string;
  signal?: AbortSignal;
}

export interface ModelResponse {
  content: string;
  toolCalls: ToolCall[];
  finishReason: 'stop' | 'tool_calls' | 'length';
  usage: Usage;
}

export interface Provider {
  readonly name: string;
  chat(req: ModelRequest): Promise<ModelResponse>;
}

// ---------- Fake provider scripting ----------

export interface FakeToolCall {
  name: string;
  arguments: Record<string, unknown>;
}

export interface FakeTurn {
  toolCalls?: FakeToolCall[];
  content?: string;
  usage?: Partial<Usage>;
}

export interface FakeScriptEntry {
  /** Substring matched against the last user message content. */
  match?: string;
  turns: FakeTurn[];
}

export interface FakeScript {
  entries?: FakeScriptEntry[];
  defaultContent?: string;
}

export interface ProviderConfig {
  type: 'openai-compat' | 'anthropic' | 'fake';
  baseUrl?: string;
  apiKey?: string;
  apiKeyEnv?: string;
  defaultHeaders?: Record<string, string>;
  /** Per-request timeout in ms (openai-compat). Default 240000; a timed-out request is retried as a network error. */
  timeoutMs?: number;
  script?: FakeScript;
  /** Fake provider only: request retention for tests. */
  fakeOptions?: { keepRequests?: boolean; maxRetained?: number };
}

// ---------- Findings ----------

export type FindingVerdict = 'confirmed' | 'false-positive' | 'fixed';

export type FindingStatus = 'open' | 'fix-proposed' | 'fix-applied' | 'fix-rejected' | 'needs-user';

export interface Finding {
  id: string;
  file: string;
  line?: number;
  endLine?: number;
  severity: Severity;
  category: string;
  title: string;
  evidence: string;
  explanation: string;
  confidence: number;
  role: Role;
  reviewedBy?: string;
  status: FindingStatus;
  /** File hash at the time the finding was first recorded. */
  fileHash?: string;
  /** Set by revalidate(). */
  verdict?: FindingVerdict;
  revalidatedAt?: number;
}

/** Which files an audit should cover. */
export type AuditScope =
  | { mode: 'all' }
  | { mode: 'working' }
  | { mode: 'ref'; ref: string };

export interface SkipEntry {
  file: string;
  reason: 'cached' | 'budget' | 'ignored' | 'binary' | 'too-large' | 'error';
  detail?: string;
}

export type AuditState =
  | 'queued'
  | 'running'
  | 'awaiting_approval'
  | 'completed'
  | 'failed'
  | 'cancelled';

// ---------- Approvals ----------

export type ApprovalKind = 'write_file' | 'run_command';

export type ApprovalStatus =
  | 'pending'
  | 'approved'
  | 'rejected'
  | 'expired'
  | 'stale'
  | 'applied'
  | 'reverted';

export interface WriteFilePayload {
  kind: 'write_file';
  path: string;
  diff: string;
  oldContent: string | null;
  newContent: string;
  baseFileHash: string;
}

export interface RunCommandPayload {
  kind: 'run_command';
  cwd: string;
  command: string;
  timeoutMs: number;
  /** `pwsh` where PowerShell 7 is installed; `sh` is the POSIX fallback. */
  shell: 'pwsh' | 'sh';
}

export type ApprovalPayload = WriteFilePayload | RunCommandPayload;

export interface ApprovalRequest {
  id: string;
  auditId: string;
  kind: ApprovalKind;
  createdAt: number;
  expiresAt: number;
  agentId: string;
  role: Role;
  findingId?: string;
  payload: ApprovalPayload;
  reason?: string;
  contentHash: string;
  status: ApprovalStatus;
  decidedAt?: number;
  decidedBy?: string;
  note?: string;
}

export interface ApprovalDecision {
  status: 'approved' | 'rejected' | 'expired' | 'stale';
  applied?: {
    path?: string;
    stdout?: string;
    stderr?: string;
    exitCode?: number;
    stdoutLog?: string;
    stderrLog?: string;
  };
  message: string;
}

export interface AppliedRecord {
  approvalId: string;
  kind: ApprovalKind;
  path?: string;
  beforeContent: string | null;
  afterHash?: string;
  command?: string;
  cwd?: string;
  appliedAt: number;
}

// ---------- User decisions for large fixes ----------

export type DecisionChoice = 'apply' | 'skip' | 'custom';

/**
 * A fix proposal that is too large to be approved silently. The main model
 * shows it to the project owner as: problem, change size, change content and
 * reason; the owner answers apply / skip / custom instructions.
 */
export interface DecisionRequest {
  id: string;
  auditId: string;
  findingId: string;
  file: string;
  problem: {
    title: string;
    severity: Severity;
    category: string;
    line?: number;
    evidence: string;
    explanation: string;
  };
  changeSize: { added: number; removed: number; lines: number; files: number; bytes: number };
  /** Unified diff of the proposed change. */
  changeContent: string;
  /** Why the fixer proposes this change. */
  reason: string;
  /** Why this change goes to the project owner rather than the main agent. */
  gate?: {
    trigger: 'size' | 'revised' | 'escalated';
    /** Line threshold in force (userDecisionLines). */
    limitLines: number;
    /** Changed lines in this proposal. */
    lines: number;
  };
  /** What the owner may answer: apply / skip / custom (with a note). */
  options?: DecisionChoice[];
  status: 'pending' | 'applied' | 'skipped' | 'custom' | 'reverted';
  createdAt: number;
  decidedAt?: number;
  decidedBy?: string;
  userNote?: string;
  /** Id of the approval created when the user chose apply. */
  approvalId?: string;
  result?: string;
}

// ---------- Config / Report ----------

/**
 * `full` (default) runs scout → reviewer → fixer. `scan` runs one scout pass
 * per file with no tools, no reviewer and no fixer: cheap enough to cover a
 * whole repository, then `full` is run on the modules that matter.
 */
export type AuditMode = 'full' | 'scan';

export interface AuditConfig {
  projectRoot: string;
  /** 'full' (default) or 'scan' (one tool-less scout pass per file, no review, no fixes). */
  auditMode?: AuditMode;
  /** Hard cap on tool calls per agent. After it the model is called with no tools so it answers. */
  maxToolCallsPerAgent?: number;
  providers?: Record<string, ProviderConfig>;
  models?: Partial<Record<Role, ModelRef>>;
  concurrency?: number;
  maxStepsPerAgent?: number;
  tokenBudget?: number;
  approvalTimeoutMs?: number;
  include?: string[];
  exclude?: string[];
  cacheDir?: string;
  logDir?: string;
  scrubEnv?: boolean;
  commandTimeoutMs?: number;
  /** In-memory budget per command stream; the full streams are spilled to <root>/.nu0vo/commands. Default 64 KiB. */
  maxCommandOutputBytes?: number;
  maxFixFindings?: number;
  /** Files above this size are skipped as too-large; below it they are audited in line chunks. Default 4 MiB. */
  maxFileBytes?: number;
  /** Changed lines above which a fix is shown to the project owner instead of being approved directly. 0 disables the gate. */
  userDecisionLines?: number;
  /** Which files to audit. Defaults to the whole project. */
  scope?: AuditScope;
  /** Reuse per-file records from earlier runs when the file hash still matches. */
  resume?: boolean;
  /** Optional context file (relative to projectRoot, or absolute) delivered to prompts as data. */
  contextFile?: string;
  /** Size cap for contextFile in bytes. Defaults to 1 MiB; larger files fail the audit. */
  maxContextBytes?: number;
  /** Stable project id. Defaults to the id stored in <root>/.nu0vo/project.json. */
  projectId?: string;
  /** Directory holding per-file records and run records. Defaults to <root>/.nu0vo. */
  stateDir?: string;
  /** Directory markdown reports are written to. Defaults to <root>/.nu0vo/reports. */
  reportDir?: string;
}

export interface AuditStatus {
  auditId: string;
  state: AuditState;
  progress: {
    filesTotal: number;
    filesScanned: number;
    filesCached: number;
    filesSkipped: number;
    findings: number;
    pendingApprovals: number;
    pendingDecisions: number;
    appliedChanges: number;
  };
  tokens: { input: number; output: number; cachedInput: number };
  budget: { limit: number; used: number; exhausted: boolean };
  pendingApprovalIds: string[];
  skippedSummary: {
    budget: number;
    cached: number;
    ignored: number;
    error: number;
    binary: number;
    tooLarge: number;
  };
  verdicts: {
    confirmed: number;
    falsePositive: number;
    fixed: number;
  };
  /** Set when the run failed; same text as the report's error field. */
  error?: string;
}

export interface AuditReport {
  auditId: string;
  projectId: string;
  root: string;
  scope: AuditScope;
  startedAt: number;
  finishedAt?: number;
  state: AuditState;
  findings: Finding[];
  covered: string[];
  skipped: SkipEntry[];
  approvals: {
    id: string;
    status: ApprovalStatus;
    kind: ApprovalKind;
    path?: string;
    command?: string;
  }[];
  tokens: { input: number; output: number; cachedInput: number };
  budget: { limit: number; used: number; exhausted: boolean };
  /** Number of files reused from earlier per-file records (resume mode). */
  resumed: number;
  /** How the file set was resolved: whole project, git diff, or a local snapshot diff. */
  scopeSource: 'all' | 'git' | 'snapshot';
  /** Fix proposals that were handed to the project owner for a decision. */
  decisions: DecisionRequest[];
  /** Which pipeline produced this report: full (scout+review+fix) or scan (scout only). */
  mode?: AuditMode;
  error?: string;
}
