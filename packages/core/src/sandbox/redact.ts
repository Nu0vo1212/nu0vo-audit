import fs from 'node:fs';
import path from 'node:path';

export interface RedactionHit {
  kind: string;
  count: number;
}

export interface RedactResult {
  text: string;
  hits: RedactionHit[];
}

const GLOB_CACHE = new Map<string, RegExp>();

function globToRegExp(glob: string): RegExp {
  const cached = GLOB_CACHE.get(glob);
  if (cached) return cached;
  let re = '^';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        i++;
        if (glob[i + 1] === '/') {
          i++;
          // Unambiguous per-segment form; consecutive `**/` collapse into one.
          if (!re.endsWith('(?:[^/]*/)*')) re += '(?:[^/]*/)*';
        } else {
          if (!re.endsWith('.*')) re += '.*';
        }
      } else {
        re += '[^/]*';
      }
    } else if (c === '?') {
      re += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(c)) {
      re += '\\' + c;
    } else {
      re += c;
    }
  }
  re += '$';
  const r = new RegExp(re, 'i');
  if (GLOB_CACHE.size >= 500) GLOB_CACHE.clear();
  GLOB_CACHE.set(glob, r);
  return r;
}

export function globMatch(glob: string, relPath: string): boolean {
  return globToRegExp(glob).test(relPath.split('\\').join('/'));
}

export const DEFAULT_DENY: string[] = [
  '.env',
  '.env.*',
  '**/.env',
  '**/.env.*',
  '**/*.env',
  '**/*.pem',
  '**/*.key',
  '**/*.p12',
  '**/*.pfx',
  '**/*.jks',
  '**/*.p8',
  '**/id_rsa*',
  '**/id_ed25519*',
  '**/id_ecdsa*',
  '**/.ssh/**',
  '**/.npmrc',
  '**/.netrc',
  '**/.git-credentials',
  '**/.aws/credentials',
  '**/.kube/config',
  '**/.docker/config.json',
  '**/service-account*.json',
];

function matchesDeny(posixPath: string): boolean {
  const base = posixPath.split('/').pop() ?? posixPath;
  for (const g of DEFAULT_DENY) {
    const re = globToRegExp(g);
    if (re.test(posixPath) || re.test(base)) return true;
  }
  return false;
}

function safeReal(p: string): string {
  try {
    return fs.realpathSync(p);
  } catch {
    // Missing path or dangling symlink: resolve a single link hop lexically if present.
    try {
      return path.resolve(path.dirname(p), fs.readlinkSync(p));
    } catch {
      return path.resolve(p);
    }
  }
}

function deepestExisting(abs: string): string {
  let probe = abs;
  for (let i = 0; i < 64; i++) {
    try {
      fs.lstatSync(probe);
      return probe;
    } catch {
      // not present (or a dangling link): keep walking up
    }
    const parent = path.dirname(probe);
    if (parent === probe) return probe;
    probe = parent;
  }
  return probe;
}

/** Canonical (symlink-resolved) path relative to root, or null when it escapes root. */
function canonicalRel(root: string, relPath: string): string | null {
  const absRoot = path.resolve(root);
  const abs = path.resolve(absRoot, relPath);
  const realRoot = safeReal(absRoot);
  const probe = deepestExisting(abs);
  const realProbe = safeReal(probe);
  const suffix = path.relative(probe, abs);
  const realTarget = suffix ? path.join(realProbe, suffix) : realProbe;
  const rel = path.relative(realRoot, realTarget);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return null;
  return rel.split(path.sep).join('/');
}

/**
 * True when the relative path must never be sent to a model or written by a sub-agent.
 * When `root` is supplied the check also runs against the canonical (realpath-derived)
 * relative path, so an in-repo symlink cannot launder a protected file.
 */
export function isDenied(relPath: string, root?: string): boolean {
  const p = relPath.split('\\').join('/');
  if (matchesDeny(p)) return true;
  if (!root) return false;
  const canonical = canonicalRel(root, relPath);
  if (canonical === null) return true;
  return matchesDeny(canonical);
}

interface SecretRule {
  kind: string;
  re: RegExp;
  to: string | ((...groups: string[]) => string);
}

const SECRET_RULES: SecretRule[] = [
  {
    kind: 'private-key',
    // Also matches a truncated block with no END marker (leak of key material).
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    to: '[REDACTED:private-key]',
  },
  { kind: 'anthropic-key', re: /sk-ant-[A-Za-z0-9_-]{20,}/g, to: '[REDACTED:anthropic-key]' },
  { kind: 'openai-key', re: /sk-[A-Za-z0-9_-]{20,}/g, to: '[REDACTED:openai-key]' },
  { kind: 'stripe-key', re: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}/g, to: '[REDACTED:stripe-key]' },
  { kind: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, to: '[REDACTED:jwt]' },
  { kind: 'npm-token', re: /\bnpm_[A-Za-z0-9]{20,}/g, to: '[REDACTED:npm-token]' },
  { kind: 'gcp-api-key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g, to: '[REDACTED:gcp-api-key]' },
  { kind: 'gitlab-token', re: /\bglpat-[A-Za-z0-9_-]{20,}/g, to: '[REDACTED:gitlab-token]' },
  { kind: 'azure-key', re: /AccountKey=[A-Za-z0-9+/=]{40,}/g, to: 'AccountKey=[REDACTED:azure-key]' },
  { kind: 'aws-key', re: /AKIA[0-9A-Z]{16}/g, to: '[REDACTED:aws-key]' },
  { kind: 'github-token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/g, to: '[REDACTED:github-token]' },
  { kind: 'github-pat', re: /\bgithub_pat_[A-Za-z0-9_]{20,}/g, to: '[REDACTED:github-token]' },
  { kind: 'slack-token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, to: '[REDACTED:slack-token]' },
  { kind: 'bearer-token', re: /Bearer\s+[A-Za-z0-9._~+/=-]{16,}/gi, to: 'Bearer [REDACTED:bearer-token]' },
  {
    kind: 'assignment',
    re: /((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key)\s*[:=]\s*['"])(?!\[REDACTED)[^'"]{4,}(['"])/gi,
    to: (g1: string, g2: string) => `${g1}[REDACTED:secret]${g2}`,
  },
  {
    // Unquoted assignments: .env (`DB_PASSWORD=hunter2`) and YAML (`password: sup3rs3cret`).
    kind: 'assignment',
    re: /((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key)\s*[:=]\s*)(?!\[REDACTED)[^\s'"]{4,}/gi,
    to: (g1: string) => `${g1}[REDACTED:secret]`,
  },
];

/**
 * Shannon entropy in bits per character.
 */
export function shannonEntropy(text: string): number {
  if (text.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of text) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / text.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Shortest run that is treated as a possible opaque secret. */
const HIGH_ENTROPY_MIN_LEN = 24;
/** Bits per character a run must reach to count as opaque. */
const HIGH_ENTROPY_BITS = 4.4;
const HIGH_ENTROPY_CANDIDATE = /[A-Za-z0-9+/_=-]{24,}/g;

/**
 * Mask opaque high-entropy runs (API keys, session ids, base64 blobs) that no
 * named rule recognizes. Pure-letter words and hex digests stay readable: a run
 * counts only when it mixes letters and digits, uses at least three character
 * classes, and reaches the entropy threshold.
 */
export function redactHighEntropy(text: string): { text: string; count: number } {
  let count = 0;
  const out = text.replace(HIGH_ENTROPY_CANDIDATE, (m) => {
    if (m.length < HIGH_ENTROPY_MIN_LEN) return m;
    const classes =
      (/[a-z]/.test(m) ? 1 : 0) + (/[A-Z]/.test(m) ? 1 : 0) + (/[0-9]/.test(m) ? 1 : 0) + (/[+/_=-]/.test(m) ? 1 : 0);
    if (classes < 3 || !/[0-9]/.test(m)) return m;
    if (shannonEntropy(m) < HIGH_ENTROPY_BITS) return m;
    count++;
    return '[REDACTED:high-entropy]';
  });
  return { text: out, count };
}

/** Mask secrets in text before sending it to a model or writing it to a log. */
export function redact(text: string): RedactResult {
  let out = text;
  const hits: RedactionHit[] = [];
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    let count = 0;
    out = out.replace(rule.re, (...args: unknown[]) => {
      count++;
      if (typeof rule.to === 'function') {
        const groups = args.slice(1, -2) as string[];
        return rule.to(...groups);
      }
      return rule.to;
    });
    if (count > 0) hits.push({ kind: rule.kind, count });
  }
  const entropy = redactHighEntropy(out);
  if (entropy.count > 0) {
    out = entropy.text;
    hits.push({ kind: 'high-entropy', count: entropy.count });
  }
  return { text: out, hits };
}
