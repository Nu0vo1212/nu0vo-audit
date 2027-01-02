import fs from 'node:fs';
import type { SkipEntry } from '../types.ts';
import type { AuditLogger } from '../logger.ts';
import { openVerifiedSync, PathEscapeError } from '../sandbox/path.ts';
import { isDenied, redact, type RedactedText } from '../sandbox/redact.ts';

export interface ReadRedactedOptions {
  root: string;
  file: string;
  maxFileBytes: number;
  logger: AuditLogger;
  onSkip: (entry: SkipEntry) => void;
}

/**
 * Read one project file for a sub-model: protected files, oversized files,
 * binary files and paths that changed while opening are reported through
 * `onSkip`; everything else comes back redacted together with the map that
 * puts the masked secrets back on write-back.
 */
export function readRedactedFile(opts: ReadRedactedOptions): RedactedText | null {
  const { root, file, maxFileBytes, logger, onSkip } = opts;
  if (isDenied(file, root)) {
    onSkip({ file, reason: 'ignored', detail: 'protected' });
    return null;
  }
  let buf: Buffer;
  try {
    const { fd, stat } = openVerifiedSync(root, file);
    try {
      if (stat.size > maxFileBytes) {
        onSkip({ file, reason: 'too-large' });
        return null;
      }
      buf = fs.readFileSync(fd);
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  } catch (e) {
    if (e instanceof PathEscapeError) {
      onSkip({ file, reason: 'ignored', detail: 'path changed while opening' });
    } else {
      onSkip({ file, reason: 'error', detail: (e as Error).message });
    }
    return null;
  }
  if (buf.subarray(0, 4096).includes(0)) {
    onSkip({ file, reason: 'binary' });
    return null;
  }
  const red = redact(buf.toString('utf8'));
  if (red.hits.length > 0) logger.log('redaction', { file, hits: red.hits });
  return red;
}
