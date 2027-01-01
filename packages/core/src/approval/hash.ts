import { createHash } from 'node:crypto';
import fs from 'node:fs';
import type { ApprovalPayload } from '../types.ts';

export function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** Deterministic JSON with sorted object keys. */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
}

/** sha256 of raw file bytes, or null when the file does not exist. */
export function fileHash(absPath: string): string | null {
  try {
    const buf = fs.readFileSync(absPath);
    return createHash('sha256').update(buf).digest('hex');
  } catch {
    return null;
  }
}

export function hashOfContent(content: string): string {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

/**
 * Content hash that an approval is bound to.
 * write_file: {kind, path, newContent}
 * run_command: {kind, cwd, command}
 */
export function contentHashFor(payload: ApprovalPayload): string {
  const basis =
    payload.kind === 'write_file'
      ? { kind: payload.kind, path: payload.path, newContent: payload.newContent }
      : { kind: payload.kind, cwd: payload.cwd, command: payload.command };
  return sha256(canonicalJson(basis));
}
