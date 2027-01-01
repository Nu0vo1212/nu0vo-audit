import fs from 'node:fs';
import path from 'node:path';
import { toPosix } from '../sandbox/path.ts';

export interface DepGraph {
  deps: Map<string, string[]>;
  reverse: Map<string, string[]>;
}

const SPEC_PATTERNS: RegExp[] = [
  /(?:import|export)\s[^;]*?from\s*['"]([^'"]+)['"]/g,
  /\bimport\s*['"]([^'"]+)['"]/g,
  /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
  /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
  /^\s*from\s+([\w.]+)\s+import/gm,
  /^\s*import\s+([\w.]+)/gm,
  /(?:require|include)(?:_once)?\s*\(?\s*['"]([^'"]+)['"]/g,
];

const CANDIDATE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.php', '.java', '.rb', '.json'];

function resolveSpec(fromFile: string, spec: string, fileSet: Set<string>): string | null {
  if (!spec.startsWith('.') && !spec.startsWith('/')) return null;
  const fromDir = path.posix.dirname(fromFile);
  const base = path.posix.normalize(path.posix.join(fromDir, spec));
  const candidates: string[] = [base, ...CANDIDATE_EXTS.map((e) => base + e)];
  for (const e of CANDIDATE_EXTS) {
    candidates.push(base + '/index' + e);
  }
  for (const c of candidates) {
    if (fileSet.has(c)) return c;
  }
  return null;
}

export function buildDeps(root: string, files: string[]): DepGraph {
  const fileSet = new Set(files);
  const deps = new Map<string, string[]>();
  const reverse = new Map<string, string[]>();

  for (const file of files) {
    const abs = path.join(root, file);
    let content = '';
    try {
      content = fs.readFileSync(abs, 'utf8');
    } catch {
      content = '';
    }
    const found = new Set<string>();
    for (const re of SPEC_PATTERNS) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(content)) !== null) {
        const spec = m[1];
        if (!spec) continue;
        const resolved = resolveSpec(file, spec, fileSet);
        if (resolved && resolved !== file) found.add(resolved);
      }
    }
    const list = [...found].sort();
    deps.set(file, list);
    for (const d of list) {
      const arr = reverse.get(d) ?? [];
      arr.push(file);
      reverse.set(d, arr);
    }
  }

  for (const [k, v] of reverse) {
    reverse.set(k, [...new Set(v)].sort());
  }

  return { deps, reverse };
}

export function depsOf(graph: DepGraph, file: string): string[] {
  return graph.deps.get(file) ?? [];
}

export function reverseDepsOf(graph: DepGraph, file: string): string[] {
  return graph.reverse.get(file) ?? [];
}

export function posixRel(root: string, abs: string): string {
  return toPosix(path.relative(root, abs));
}
