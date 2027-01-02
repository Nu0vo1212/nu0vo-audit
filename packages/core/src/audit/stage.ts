import type {
  AuditScope,
  AuditState,
  Finding,
  ModelRef,
  Role,
  SkipEntry,
} from '../types.ts';
import type { AuditLogger } from '../logger.ts';
import type { StateStore, RecordStage } from '../state/records.ts';
import { PROMPT_VERSION } from '../agents/prompts.ts';
import { mergeFindingState } from '../findings/id.ts';

export interface StageHost {
  projectId: string;
  stateStore: StateStore;
  models: Record<Role, ModelRef>;
  logger: AuditLogger;
  hashOfFile(file: string): string;
  contextHash(): string;
}

/** Persist what we know about one file (findings + append-only history). */
export function recordStage(host: StageHost, file: string, stage: RecordStage, findings: Finding[]): void {
  const { stateStore, models, projectId, logger } = host;
  try {
    const prev = stateStore.readFileRecord(file);
    const prevById = new Map((prev?.findings ?? []).map((f) => [f.id, f]));
    const merged: Finding[] = [];
    const seen = new Set<string>();
    for (const f of findings) {
      if (seen.has(f.id)) continue;
      seen.add(f.id);
      merged.push(mergeFindingState(prevById.get(f.id), f));
    }
    const hash = host.hashOfFile(file);
    const now = Date.now();
    const model = stage === 'scouted' ? models.scout.model : models.reviewer.model;
    stateStore.writeFileRecord({
      projectId,
      file,
      fileHash: hash,
      stage,
      promptVersion: PROMPT_VERSION,
      contextHash: host.contextHash(),
      scoutModel: models.scout.model,
      reviewerModel: stage === 'reviewed' ? models.reviewer.model : prev?.reviewerModel,
      updatedAt: now,
      findings: merged,
      history: [
        ...(prev?.history ?? []),
        {
          at: now,
          role: stage === 'scouted' ? 'scout' : 'reviewer',
          model,
          fileHash: hash,
          findingIds: merged.map((f) => f.id),
        },
      ],
    });
  } catch (e) {
    logger.log('state_write_error', { file, error: (e as Error).message });
  }
}

export interface RunRecordInput {
  auditId: string;
  projectId: string;
  root: string;
  scope: AuditScope;
  state: AuditState;
  startedAt: number;
  finishedAt?: number;
  filesTotal: number;
  covered: string[];
  skipped: SkipEntry[];
  findings: Finding[];
  tokens: { input: number; output: number; cachedInput: number };
  error?: string;
}

/** Snapshot of the run for the on-disk run history. */
export function persistRun(stateStore: StateStore, logger: AuditLogger, run: RunRecordInput): void {
  try {
    stateStore.writeRun({
      auditId: run.auditId,
      projectId: run.projectId,
      root: run.root,
      scope: run.scope,
      state: run.state,
      startedAt: run.startedAt,
      finishedAt: run.finishedAt,
      filesTotal: run.filesTotal,
      covered: [...run.covered],
      skipped: [...run.skipped],
      findingIds: run.findings.map((f) => f.id),
      tokens: { ...run.tokens },
      error: run.error,
    });
  } catch (e) {
    logger.log('state_write_error', { error: (e as Error).message });
  }
}
