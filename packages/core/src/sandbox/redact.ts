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
  to: string | ((match: string, groups: string[]) => string);
}

const TYPE_WORDS = /^(?:string|number|boolean|any|unknown|object|never|void|null|undefined|true|false|await|new|const|let|var|bigint|symbol|Record|Promise|Array|str|String|bool|char|usize|isize|u8|u16|u32|u64|u128|i8|i16|i32|i64|i128|f32|f64|Vec|Option|Result|Box|Arc|Rc|PathBuf|Path|OsString|Duration|HashMap|HashSet|BTreeMap|BTreeSet|SocketAddr|Cow|Self|self)$/;

/**
 * An unquoted `key: value` / `key=value` is only a secret when the value looks
 * like a literal token. Type annotations (`token: string;`), member reads
 * (`config.apiKey`) and calls (`await loadSecret()`) are code, not secrets.
 */
function looksLikeLiteralSecret(value: string, next: string): boolean {
  const v = value.replace(/[;,)\]]+$/, '');
  if (v.length < 4) return false;
  if (v.startsWith('&')) return false;
  if (TYPE_WORDS.test(v)) return false;
  // PascalCase words (`Token`, `Secret`) are type names, not literals.
  if (/^[A-Z][A-Za-z]{3,}$/.test(v)) return false;
  if (/[.(\[{<>$]/.test(v)) return false;
  if (next === '(' || next === '[') return false;
  return true;
}

const SECRET_RULES: SecretRule[] = [
  {
    kind: 'private-key',
    // Also matches a truncated block with no END marker (leak of key material).
    // The newlines of the block are kept so line numbers stay aligned with the file.
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    to: (m) => '[REDACTED:private-key]' + '\n'.repeat((m.match(/\n/g) ?? []).length),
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
    re: /((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key)\s*[:=]\s*['"])(?!\u0001|\[REDACTED)[^'"]{4,}(['"])/gi,
    to: (_m, g) => `${g[0]}[REDACTED:secret]${g[1]}`,
  },
  {
    // Unquoted assignments: .env (`DB_PASSWORD=hunter2`) and YAML (`password: sup3rs3cret`).
    kind: 'assignment',
    re: /((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key)\s*[:=]\s*)(?!\u0001|\[REDACTED)([^\s'"]{4,})(.?)/gi,
    to: (m, g) => {
      const prefix = g[0];
      const rawValue = g[1];
      const next = g[2] ?? '';
      const trail = rawValue.match(/[;,)\]]+$/)?.[0] ?? '';
      const value = rawValue.slice(0, rawValue.length - trail.length);
      if (!looksLikeLiteralSecret(value, next)) return m;
      return `${prefix}[REDACTED:secret]${trail}${next}`;
    },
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
const TOKEN_RE = /\[REDACTED:[a-z-]+\]/g;

/**
 * Mask opaque high-entropy runs (API keys, session ids, base64 blobs) that no
 * named rule recognizes. Pure-letter words and hex digests stay readable: a run
 * counts only when it mixes letters and digits, uses at least three character
 * classes, and reaches the entropy threshold.
 */
export function redactHighEntropy(text: string, originals?: string[]): { text: string; count: number } {
  let count = 0;
  const out = text.replace(HIGH_ENTROPY_CANDIDATE, (m) => {
    if (m.length < HIGH_ENTROPY_MIN_LEN) return m;
    const classes =
      (/[a-z]/.test(m) ? 1 : 0) + (/[A-Z]/.test(m) ? 1 : 0) + (/[0-9]/.test(m) ? 1 : 0) + (/[+/_=-]/.test(m) ? 1 : 0);
    if (classes < 3 || !/[0-9]/.test(m)) return m;
    if (shannonEntropy(m) < HIGH_ENTROPY_BITS) return m;
    count++;
    originals?.push(m);
    return '[REDACTED:high-entropy]';
  });
  return { text: out, count };
}

export interface RedactResult {
  text: string;
  hits: RedactionHit[];
}

export interface RedactedText extends RedactResult {
  /**
   * Put the masked originals back into text a model produced from the redacted
   * copy: placeholders are matched to the originals of the same kind in order.
   * `unresolved` counts placeholders that had no original left (the model
   * invented or duplicated one), which callers treat as a refused write.
   */
  restore(candidate: string): { text: string; unresolved: number };
}

/** Mask secrets in text before sending it to a model or writing it to a log. */
export function redact(text: string): RedactedText {
  let out = text;
  const hits: RedactionHit[] = [];
  type RestoreItem = { original: string; swallow: number };
  const originals = new Map<string, RestoreItem[]>();
  /**
   * Originals are collected against a private placeholder first and only queued
   * once the whole text is masked: rules run one after another, so recording at
   * match time would order the queue by rule instead of by position, and
   * restore() would hand back a later secret for an earlier placeholder.
   */
  const pending: { token: string; item: RestoreItem }[] = [];
  const MARK = '\u0001';
  const remember = (token: string, item: RestoreItem) => {
    const arr = originals.get(token) ?? [];
    arr.push(item);
    originals.set(token, arr);
  };
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    let count = 0;
    out = out.replace(rule.re, (...args: unknown[]) => {
      const match = String(args[0]);
      const groups = args.slice(1, -2) as string[];
      const replaced = typeof rule.to === 'function' ? rule.to(match, groups) : rule.to;
      if (replaced === match) return match;
      count++;
      const token = replaced.match(TOKEN_RE)?.[0];
      if (!token) return replaced;
      let item: RestoreItem;
      if (rule.kind === 'private-key') {
        // the block keeps its line count with bare newlines: put the whole block back
        item = { original: match, swallow: (match.match(/\n/g) ?? []).length };
      } else {
        const at = replaced.indexOf(token);
        const suffix = replaced.length - at - token.length;
        const secret = match.slice(at, match.length - suffix);
        item = { original: secret.length > 0 ? secret : match, swallow: 0 };
      }
      const id = pending.length;
      pending.push({ token, item });
      return replaced.replace(token, `${MARK}${id}${MARK}`);
    });
    if (count > 0) hits.push({ kind: rule.kind, count });
  }
  // Placeholders become the canonical tokens again, and their originals are
  // queued in the order they appear in the text.
  out = out.replace(/\u0001(\d+)\u0001/g, (whole, d: string) => {
    const p = pending[Number(d)];
    if (!p) return whole;
    remember(p.token, p.item);
    return p.token;
  });
  const entropyOriginals: string[] = [];
  const entropy = redactHighEntropy(out, entropyOriginals);
  if (entropyOriginals.length > 0) {
    for (const o of entropyOriginals) remember('[REDACTED:high-entropy]', { original: o, swallow: 0 });
  }
  if (entropy.count > 0) {
    out = entropy.text;
    hits.push({ kind: 'high-entropy', count: entropy.count });
  }
  const queues = new Map<string, RestoreItem[]>();
  for (const [k, v] of originals) queues.set(k, [...v]);
  const restore = (candidate: string): { text: string; unresolved: number } => {
    let unresolved = 0;
    let result = '';
    let cursor = 0;
    const re = /\[REDACTED:[a-z-]+\]/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(candidate)) !== null) {
      result += candidate.slice(cursor, m.index);
      const q = queues.get(m[0]);
      const item = q?.shift();
      if (item) {
        result += item.original;
        let j = m.index + m[0].length;
        let skip = item.swallow;
        while (skip > 0 && candidate[j] === '\n') {
          j++;
          skip--;
        }
        cursor = j;
        re.lastIndex = j;
      } else {
        unresolved++;
        result += m[0];
        cursor = m.index + m[0].length;
      }
    }
    result += candidate.slice(cursor);
    return { text: result, unresolved };
  };  return { text: out, hits, restore };
}