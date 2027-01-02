import type { DecisionRequest } from '../types.ts';
import { MAX_PROMPT_CHARS } from '../agents/prompts.ts';

/** Characters per prompt chunk; comfortably below MAX_PROMPT_CHARS. */
export const CHUNK_CHARS = 50_000;

/** Count changed lines in a unified diff and the size of the new content. */
export function diffSize(diff: string, newContent: string): DecisionRequest['changeSize'] {
  let added = 0;
  let removed = 0;
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++') || line.startsWith('---')) continue;
    if (line.startsWith('+')) added++;
    else if (line.startsWith('-')) removed++;
  }
  return { added, removed, lines: added + removed, files: 1, bytes: Buffer.byteLength(newContent) };
}

export interface FileChunk {
  text: string;
  /** Number of lines that precede this chunk (0-based). */
  lineOffset: number;
  /** How many lines this chunk covers (a sliced long line counts once). */
  lines: number;
  /** 1-based index of this chunk. */
  index: number;
  total: number;
  /** Human label, only set when the file is split. */
  label?: string;
}

/**
 * Split file content into prompt-sized chunks at line boundaries so that a file
 * larger than the prompt window is audited in full instead of being cut off
 * silently. Small files come back as a single chunk with no label.
 */
export function chunkFile(content: string, maxChars = CHUNK_CHARS): FileChunk[] {
  const singleLimit = maxChars === CHUNK_CHARS ? MAX_PROMPT_CHARS : maxChars;
  if (content.length <= singleLimit) {
    return [{ text: content, lineOffset: 0, lines: Math.max(1, content.split('\n').length), index: 1, total: 1 }];
  }
  const lines = content.split('\n');
  const parts: { text: string; lineOffset: number; lines: number }[] = [];
  let buf: string[] = [];
  let size = 0;
  let offset = 0;
  const flush = () => {
    if (buf.length === 0) return;
    parts.push({ text: buf.join('\n'), lineOffset: offset, lines: buf.length });
    offset += buf.length;
    buf = [];
    size = 0;
  };
  for (const line of lines) {
    if (line.length + 1 > maxChars) {
      // A single line past the window (minified bundle, generated data): slice
      // it so no chunk exceeds the window; every slice reports that same line.
      flush();
      for (let i = 0; i < line.length; i += maxChars) {
        parts.push({ text: line.slice(i, i + maxChars), lineOffset: offset, lines: 1 });
      }
      offset += 1;
      continue;
    }
    if (buf.length > 0 && size + line.length + 1 > maxChars) flush();
    buf.push(line);
    size += line.length + 1;
  }
  flush();
  return parts.map((p, i) => ({
    text: p.text,
    lineOffset: p.lineOffset,
    lines: p.lines,
    index: i + 1,
    total: parts.length,
    label: `part ${i + 1}/${parts.length}, lines ${p.lineOffset + 1}-${p.lineOffset + p.lines}`,
  }));
}
