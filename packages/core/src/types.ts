// Shared types for nu0vo-audit core.

export type Role = 'scout' | 'reviewer' | 'fixer';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ModelRef {
  provider: string;
  model: string;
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
  script?: FakeScript;
}

// ---------- Findings ----------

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
  status: 'open' | 'fix-proposed' | 'fix-applied' | 'fix-rejected';
}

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
  shell: 'pwsh';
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

// ---------- Config / Report ----------

export interface AuditConfig {
  projectRoot: string;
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
  maxFixFindings?: number;
  maxFileBytes?: number;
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
}

export interface AuditReport {
  auditId: string;
  root: string;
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
  error?: string;
}
