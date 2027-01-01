import fs from 'node:fs';
import path from 'node:path';
import type { DepGraph } from './deps.ts';

export interface FileScore {
  file: string;
  score: number;
  reasons: string[];
}

const PATH_KEYWORDS = [
  'auth',
  'login',
  'session',
  'crypto',
  'payment',
  'admin',
  'secret',
  'token',
  'password',
  'sql',
  'query',
  'upload',
  'exec',
  'cmd',
  'shell',
  'api',
  'config',
];

const CODE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.php', '.java', '.rb', '.sql', '.cs'];
const DOC_EXTS = ['.md', '.txt', '.rst', '.adoc'];
const BINARY_EXTS = ['.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.gz', '.7z', '.exe', '.dll', '.so', '.dylib', '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.mp3', '.wasm', '.class', '.jar', '.bin'];

const CONTENT_RULES: Array<{ re: RegExp; score: number; reason: string }> = [
  { re: /\beval\s*\(/, score: 10, reason: 'eval' },
  { re: /new\s+Function\s*\(/, score: 10, reason: 'new Function' },
  { re: /child_process|execSync|subprocess|os\.system|shell\s*=\s*True/, score: 10, reason: 'command execution' },
  { re: /(?:^|[^.\w])exec\s*\(|(?:^|[^.\w])spawn\s*\(/, score: 8, reason: 'exec/spawn' },
  { re: /innerHTML|dangerouslySetInnerHTML|document\.write/, score: 6, reason: 'html sink' },
  { re: /\b(password|passwd|secret|token|api[_-]?key)\b/i, score: 5, reason: 'secret keyword' },
  { re: /\bquery\s*\(|\braw\s*\(|deserialize|pickle|yaml\.load|\bjwt\b|\bmd5\b|\bsha1\b|Math\.random/, score: 5, reason: 'risky api' },
  { re: /\b(SELECT|INSERT|UPDATE|DELETE)\b/, score: 6, reason: 'sql' },
];

export function scoreFiles(root: string, files: string[], graph: DepGraph, maxReadBytes = 200_000): FileScore[] {
  const out: FileScore[] = [];

  for (const file of files) {
    const lower = file.toLowerCase();
    const ext = path.extname(lower);
    const reasons: string[] = [];
    let score = 0;

    if (BINARY_EXTS.includes(ext)) {
      out.push({ file, score: -100, reasons: ['binary'] });
      continue;
    }

    for (const kw of PATH_KEYWORDS) {
      if (lower.includes(kw)) {
        score += 8;
        reasons.push(`path:${kw}`);
      }
    }

    if (CODE_EXTS.includes(ext)) {
      score += 3;
      reasons.push('code');
    }
    if (DOC_EXTS.includes(ext)) {
      score -= 8;
      reasons.push('doc');
    }
    if (lower.includes('.min.')) {
      score -= 10;
      reasons.push('minified');
    }
    if (/(?:^|\/)(?:test|tests|__tests__|spec)\/|\.(?:test|spec)\./.test(lower)) {
      score -= 5;
      reasons.push('test');
    }

    const inDegree = graph.reverse.get(file)?.length ?? 0;
    if (inDegree > 0) {
      score += inDegree * 2;
      reasons.push(`imported-by:${inDegree}`);
    }

    let content = '';
    try {
      const abs = path.join(root, file);
      const stat = fs.statSync(abs);
      if (stat.size <= maxReadBytes) content = fs.readFileSync(abs, 'utf8');
    } catch {
      content = '';
    }

    if (content) {
      for (const rule of CONTENT_RULES) {
        if (rule.re.test(content)) {
          score += rule.score;
          reasons.push(rule.reason);
        }
      }
    }

    out.push({ file, score, reasons });
  }

  out.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.file.localeCompare(b.file);
  });
  return out;
}
