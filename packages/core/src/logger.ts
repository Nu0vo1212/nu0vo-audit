import fs from 'node:fs';
import path from 'node:path';

export interface LogEvent {
  ts: number;
  type: string;
  [key: string]: unknown;
}

export class AuditLogger {
  file: string;
  private sink: LogEvent[] | null;
  writeFailures = 0;
  corruptLines = 0;

  constructor(file: string, sink?: LogEvent[]) {
    this.file = file;
    this.sink = sink ?? null;
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    } catch (err) {
      this.warn(`failed to create audit log directory for ${file}`, err);
    }
  }

  private warn(message: string, err: unknown): void {
    try {
      process.stderr.write(`[audit-log] ${message}: ${String(err)}\n`);
    } catch {
      // stderr unavailable; writeFailures still records the failure
    }
  }

  log(type: string, data: Record<string, unknown> = {}): void {
    // Reserved fields win: caller-supplied data must not overwrite ts/type.
    const event: LogEvent = { ...data, ts: Date.now(), type };
    if (this.sink) this.sink.push(event);
    try {
      fs.appendFileSync(this.file, JSON.stringify(event) + '\n', { mode: 0o600 });
    } catch (err) {
      // logging must never break the audit, but a failed write must not be silent
      this.writeFailures++;
      this.warn(`failed to write audit event "${type}" to ${this.file}`, err);
    }
  }

  readAll(): LogEvent[] {
    if (this.sink) return [...this.sink];
    let raw: string;
    try {
      raw = fs.readFileSync(this.file, 'utf8');
    } catch (err) {
      // a missing log file legitimately means "no events"; anything else must surface
      if ((err as NodeJS.ErrnoException | null)?.code === 'ENOENT') return [];
      this.warn(`failed to read audit log ${this.file}`, err);
      throw err;
    }
    const events: LogEvent[] = [];
    const lines = raw.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] as string;
      if (line.trim().length === 0) continue;
      try {
        events.push(JSON.parse(line) as LogEvent);
      } catch (err) {
        // one bad line must not hide the rest of the history, but it must not be silent
        this.corruptLines++;
        this.warn(`skipping corrupt audit log line ${i + 1} in ${this.file}`, err);
      }
    }
    return events;
  }
}
