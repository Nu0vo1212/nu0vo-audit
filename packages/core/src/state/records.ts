import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { AuditScope, AuditState, Finding, Role, SkipEntry } from '../types.ts';

/** How far a file got in the pipeline when its record was written. */
export type RecordStage = 'scouted' | 'reviewed';

export interface AnalysisEntry {
  at: number;
  role: Role;
  model: string;
  fileHash: string;
  findingIds: string[];
}

/**
 * Everything known about one source file. The record is the durable unit of
 * work: scan, review, resume and revalidation all read and write it.
 */
export interface FileRecord {
  projectId: string;
  file: string;
  fileHash: string;
  stage: RecordStage;
  scoutModel: string;
  reviewerModel?: string;
  updatedAt: number;
  findings: Finding[];
  /** Append-only: one entry per completed analysis pass. */
  history: AnalysisEntry[];
}

export interface RunRecord {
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
  findingIds: string[];
  tokens: { input: number; output: number; cachedInput: number };
  error?: string;
}

const MAX_HISTORY = 50;

function writeJsonAtomic(file: string, value: unknown): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);
}

function readJson(file: string): unknown {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function safeId(id: string): string {
  return id.replace(/[^A-Za-z0-9._-]/g, '_');
}

/**
 * Read the project id, creating it on first use. It only has to be stable
 * for this project directory — finding ids are derived from it.
 */
export function loadProjectId(stateDir: string): string {
  const file = path.join(stateDir, 'project.json');
  const cur = readJson(file) as { projectId?: unknown } | null;
  if (cur && typeof cur.projectId === 'string' && /^proj_[0-9a-f]{12}$/.test(cur.projectId)) {
    return cur.projectId;
  }
  const projectId = 'proj_' + crypto.randomBytes(6).toString('hex');
  try {
    writeJsonAtomic(file, { projectId, createdAt: Date.now() });
  } catch {
    // A read-only state dir must not stop the audit; the id is still usable
    // for the lifetime of this process.
  }
  return projectId;
}

export class StateStore {
  readonly root: string;
  readonly dir: string;
  readonly filesDir: string;
  readonly runsDir: string;
  readonly reportsDir: string;

  constructor(root: string, opts: { stateDir?: string; reportDir?: string } = {}) {
    this.root = path.resolve(root);
    this.dir = path.resolve(opts.stateDir ?? path.join(this.root, '.nu0vo'));
    this.filesDir = path.join(this.dir, 'files');
    this.runsDir = path.join(this.dir, 'runs');
    this.reportsDir = path.resolve(opts.reportDir ?? path.join(this.dir, 'reports'));
  }

  /** Resolve a source file's record path, refusing anything that escapes filesDir. */
  private recordPath(file: string): string | null {
    const rel = file.replaceAll('\\', '/').replace(/^\/+/, '');
    if (!rel || rel.split('/').includes('..')) return null;
    const abs = path.resolve(this.filesDir, rel + '.json');
    const base = path.resolve(this.filesDir);
    if (abs !== base && !abs.startsWith(base + path.sep)) return null;
    return abs;
  }

  readFileRecord(file: string): FileRecord | null {
    const p = this.recordPath(file);
    if (!p) return null;
    const raw = readJson(p) as Partial<FileRecord> | null;
    if (!raw || typeof raw !== 'object' || !Array.isArray(raw.findings)) return null;
    if (raw.file !== file) return null;
    return raw as FileRecord;
  }

  writeFileRecord(record: FileRecord): void {
    const p = this.recordPath(record.file);
    if (!p) return;
    const trimmed: FileRecord = {
      ...record,
      history: record.history.slice(-MAX_HISTORY),
    };
    writeJsonAtomic(p, trimmed);
  }

  listFileRecords(): FileRecord[] {
    const out: FileRecord[] = [];
    const walk = (dir: string): void => {
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const e of entries) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) walk(full);
        else if (e.isFile() && e.name.endsWith('.json')) {
          const raw = readJson(full) as Partial<FileRecord> | null;
          if (raw && typeof raw.file === 'string' && Array.isArray(raw.findings)) {
            out.push(raw as FileRecord);
          }
        }
      }
    };
    walk(this.filesDir);
    return out.sort((a, b) => a.file.localeCompare(b.file));
  }

  writeRun(record: RunRecord): void {
    writeJsonAtomic(path.join(this.runsDir, `${safeId(record.auditId)}.json`), record);
  }

  readRun(auditId: string): RunRecord | null {
    return (readJson(path.join(this.runsDir, `${safeId(auditId)}.json`)) as RunRecord | null) ?? null;
  }

  listRuns(): RunRecord[] {
    let names: string[];
    try {
      names = fs.readdirSync(this.runsDir).filter((n) => n.endsWith('.json'));
    } catch {
      return [];
    }
    const out: RunRecord[] = [];
    for (const n of names) {
      const r = readJson(path.join(this.runsDir, n)) as RunRecord | null;
      if (r && typeof r.auditId === 'string') out.push(r);
    }
    return out.sort((a, b) => (b.startedAt ?? 0) - (a.startedAt ?? 0));
  }

  writeReport(auditId: string, markdown: string): string {
    return this.writeReportFile(auditId, 'md', markdown);
  }

  writeReportFile(auditId: string, ext: 'md' | 'json', content: string): string {
    fs.mkdirSync(this.reportsDir, { recursive: true });
    const file = path.join(this.reportsDir, `${safeId(auditId)}.${ext}`);
    fs.writeFileSync(file, content, { encoding: 'utf8', mode: 0o600 });
    return file;
  }
}
