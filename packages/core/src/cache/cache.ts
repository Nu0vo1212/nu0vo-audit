import fs from 'node:fs';
import path from 'node:path';
import type { Finding, Role, Usage } from '../types.ts';

export interface CacheEntry {
  key: string;
  role: Role;
  model: string;
  file: string;
  fileHash: string;
  deps: Record<string, string>;
  findings: Finding[];
  tokens: Usage;
  createdAt: number;
}

export class CacheStore {
  dir: string;

  constructor(dir: string) {
    this.dir = dir;
  }

  private fileFor(key: string): string {
    return path.join(this.dir, `${key}.json`);
  }

  get(key: string): CacheEntry | undefined {
    try {
      const raw = fs.readFileSync(this.fileFor(key), 'utf8');
      const parsed = JSON.parse(raw) as CacheEntry;
      if (parsed && parsed.key === key) return parsed;
      return undefined;
    } catch {
      return undefined;
    }
  }

  set(key: string, entry: CacheEntry): void {
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      fs.writeFileSync(this.fileFor(key), JSON.stringify(entry), 'utf8');
    } catch {
      // cache is best-effort
    }
  }
}
