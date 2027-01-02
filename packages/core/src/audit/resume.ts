import type { Finding, ModelRef, Role } from '../types.ts';
import type { AuditLogger } from '../logger.ts';
import type { StateStore } from '../state/records.ts';
import { PROMPT_VERSION } from '../agents/prompts.ts';

export interface ResumeHost {
  stateStore: StateStore;
  models: Record<Role, ModelRef>;
  logger: AuditLogger;
  hashOfFile(file: string): string;
  contextHash(): string;
  addFinding(f: Finding): void;
  /** Mark a file as resumed at the given stage (also counts it as covered). */
  markResumed(file: string, stage: 'reviewed' | 'scouted'): void;
}

/**
 * Resume: reuse a per-file record whenever the file content is unchanged.
 * The models that produced the record are kept for provenance, but a model
 * change does not throw the record away. Reviewed records skip the whole
 * pipeline for that file; scouted records only skip the scout step.
 */
export function loadResume(host: ResumeHost, files: string[]): void {
  const { stateStore, models, logger } = host;
  const scoutModel = models.scout.model;
  const reviewerModel = models.reviewer.model;
  for (const file of files) {
    const rec = stateStore.readFileRecord(file);
    if (!rec) continue;
    const hash = host.hashOfFile(file);
    if (!hash || rec.fileHash !== hash) continue;
    // records from another prompt version or context file are stale by definition
    if (rec.promptVersion !== PROMPT_VERSION) continue;
    if ((rec.contextHash ?? '') !== host.contextHash()) continue;

    const modelsChanged =
      rec.scoutModel !== scoutModel || (rec.stage === 'reviewed' && rec.reviewerModel !== reviewerModel);
    // a finding already marked fixed must not come back as open on resume
    const findings = (rec.findings ?? []).filter((f) => f.verdict !== 'fixed').map((f) => ({ ...f }));
    const note = modelsChanged ? 'resumed (models changed)' : 'resumed';
    const historyEntry = (role: Role, model: string) => ({
      at: Date.now(),
      role,
      model,
      fileHash: hash,
      findingIds: findings.map((f) => f.id),
      note,
    });

    if (rec.stage === 'reviewed') {
      host.markResumed(file, 'reviewed');
      for (const f of findings) host.addFinding(f);
      stateStore.writeFileRecord({
        ...rec,
        updatedAt: Date.now(),
        history: [...(rec.history ?? []), historyEntry('reviewer', reviewerModel)],
      });
      logger.log('resume_file', {
        file,
        stage: 'reviewed',
        findings: findings.length,
        modelsChanged,
      });
    } else {
      const scoutFindings = findings.filter((f) => f.role === 'scout');
      host.markResumed(file, 'scouted');
      for (const f of scoutFindings) host.addFinding(f);
      stateStore.writeFileRecord({
        ...rec,
        updatedAt: Date.now(),
        history: [...(rec.history ?? []), historyEntry('scout', scoutModel)],
      });
      logger.log('resume_file', {
        file,
        stage: 'scouted',
        findings: scoutFindings.length,
        modelsChanged,
      });
    }
  }
}
