import path from 'node:path';
import fs from 'node:fs';
import { createHash } from 'node:crypto';

export class PathEscapeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PathEscapeError';
  }
}

/** The target file is not the one the caller expected (changed, vanished, appeared). */
export class StaleWriteError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StaleWriteError';
  }
}

export function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

function safeRealpath(p: string): string {
  try {
    return fs.realpathSync(p);
  } catch {
    // Fail closed: if the real path cannot be resolved (ELOOP, EACCES/EPERM,
    // ENAMETOOLONG, ...) we cannot prove the path stays inside the root, so
    // refuse it instead of degrading to a lexical-only check.
    throw new PathEscapeError(`cannot resolve real path: ${p}`);
  }
}

function deepestExisting(abs: string): string {
  let probe = abs;
  for (let i = 0; i < 64; i++) {
    if (fs.existsSync(probe)) return probe;
    const parent = path.dirname(probe);
    if (parent === probe) return probe;
    probe = parent;
  }
  return probe;
}

/**
 * Walk every component between `abs` and `absRoot` and refuse any symlink that
 * cannot be shown to resolve inside `realRoot`.
 * `fs.lstatSync` is required instead of `existsSync`/`statSync`: those follow
 * links, so they report `false` for a symlink whose target does not exist yet,
 * which would let a dangling link such as `<root>/link -> /outside/newfile`
 * slip past the containment check below.
 */
function assertNoLinkEscape(absRoot: string, realRoot: string, abs: string, input: string): void {
  let cur = abs;
  while (cur !== absRoot) {
    let isLink = false;
    try {
      isLink = fs.lstatSync(cur).isSymbolicLink();
    } catch {
      isLink = false; // component does not exist yet
    }
    if (isLink) {
      let real: string;
      try {
        real = fs.realpathSync(cur);
      } catch {
        // Dangling link: its target cannot be verified -> fail closed.
        throw new PathEscapeError(`path escapes project root via unresolved link: ${input}`);
      }
      const relLink = path.relative(realRoot, real);
      if (relLink.startsWith('..') || path.isAbsolute(relLink)) {
        throw new PathEscapeError(`path escapes project root via link: ${input}`);
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
}

/**
 * Resolve `input` relative to `root` and guarantee the result stays inside root.
 * Performs a lexical check and a realpath check (defeats symlink escapes).
 * Throws PathEscapeError when outside.
 */
export function resolveInRoot(root: string, input: string): string {
  if (typeof input !== 'string' || input.length === 0) {
    throw new PathEscapeError('empty path');
  }
  const absRoot = path.resolve(root);
  const abs = path.resolve(absRoot, input);

  const rel = path.relative(absRoot, abs);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new PathEscapeError(`path escapes project root: ${input}`);
  }

  const realRoot = safeRealpath(absRoot);
  assertNoLinkEscape(absRoot, realRoot, abs, input);
  const probe = deepestExisting(abs);
  const realProbe = safeRealpath(probe);
  const relReal = path.relative(realRoot, realProbe);
  if (relReal.startsWith('..') || path.isAbsolute(relReal)) {
    throw new PathEscapeError(`path escapes project root via link: ${input}`);
  }
  return abs;
}

/**
 * Open a file inside `root` and prove the handle still points at the file the
 * path resolved to. `resolveInRoot` returns a lexical path, so a link swapped
 * between the check and the open would otherwise be read. Comparing the opened
 * handle's dev/ino with the verified real path closes that window: a swap can
 * only pass if both point at the same inode.
 */
export async function openVerified(root: string, input: string): Promise<fs.promises.FileHandle> {
  const abs = resolveInRoot(root, input);
  const real = safeRealpath(abs);
  const handle = await fs.promises.open(abs, 'r');
  try {
    const [handleStat, pathStat] = await Promise.all([handle.stat(), fs.promises.stat(real)]);
    if (handleStat.dev !== pathStat.dev || handleStat.ino !== pathStat.ino) {
      throw new PathEscapeError(`path changed while opening: ${input}`);
    }
    if (!handleStat.isFile()) {
      throw new PathEscapeError(`not a regular file: ${input}`);
    }
    return handle;
  } catch (e) {
    await handle.close().catch(() => {});
    throw e;
  }
}

/** Synchronous variant of {@link openVerified}; the caller closes the fd. */
export function openVerifiedSync(root: string, input: string): { fd: number; stat: fs.Stats } {
  const abs = resolveInRoot(root, input);
  const real = safeRealpath(abs);
  const fd = fs.openSync(abs, 'r');
  try {
    const handleStat = fs.fstatSync(fd);
    const pathStat = fs.statSync(real);
    if (handleStat.dev !== pathStat.dev || handleStat.ino !== pathStat.ino) {
      throw new PathEscapeError(`path changed while opening: ${input}`);
    }
    if (!handleStat.isFile()) {
      throw new PathEscapeError(`not a regular file: ${input}`);
    }
    return { fd, stat: handleStat };
  } catch (e) {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
    throw e;
  }
}

/** Relative posix path from root, or throws if outside (lexical + realpath). */
export function relativeInRoot(root: string, abs: string): string {
  const absRoot = path.resolve(root);
  const target = path.resolve(abs);
  const rel = path.relative(absRoot, target);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new PathEscapeError(`path escapes project root: ${abs}`);
  }
  const realRoot = safeRealpath(absRoot);
  const probe = deepestExisting(target);
  const realProbe = safeRealpath(probe);
  const relReal = path.relative(realRoot, realProbe);
  if (relReal.startsWith('..') || path.isAbsolute(relReal)) {
    throw new PathEscapeError(`path escapes project root via link: ${abs}`);
  }
  return toPosix(rel);
}
function sha256Hex(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

export interface VerifiedWriteResult {
  /** Written path, relative to root (posix separators). */
  path: string;
  before: string | null;
  afterHash: string;
}

/**
 * Replace a file inside `root` atomically.
 *
 * The expected hash is checked against the bytes read from the opened handle
 * (not a separate path read), the new content is written to a temp file in the
 * same directory and fsynced, and the target inode is re-checked right before
 * the rename. A swap between check and write ends as StaleWriteError instead of
 * writing over the wrong file; a crash leaves the original untouched.
 */
export function writeVerifiedSync(
  root: string,
  input: string,
  content: string,
  expectedHash: string | null,
): VerifiedWriteResult {
  const abs = resolveInRoot(root, input);
  let target = abs;
  let existing: fs.Stats | null = null;
  try {
    existing = fs.lstatSync(abs);
  } catch {
    existing = null;
  }
  if (existing && existing.isSymbolicLink()) {
    // resolveInRoot already proved the link stays inside root; write through it
    target = safeRealpath(abs);
    existing = fs.statSync(target);
  }
  if (existing && !existing.isFile()) throw new PathEscapeError(`not a regular file: ${input}`);

  let before: string | null = null;
  if (existing) {
    const handle = openVerifiedSync(root, input);
    let bytes: Buffer;
    try {
      bytes = fs.readFileSync(handle.fd);
    } finally {
      fs.closeSync(handle.fd);
    }
    before = bytes.toString('utf8');
    if (sha256Hex(bytes) !== (expectedHash ?? '')) {
      throw new StaleWriteError(`target file changed: ${input}`);
    }
    existing = handle.stat;
  } else if (expectedHash) {
    throw new StaleWriteError(`target file is missing: ${input}`);
  }

  const dir = path.dirname(target);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(
    dir,
    `.${path.basename(target)}.${process.pid}.${Date.now().toString(36)}.${Math.random().toString(36).slice(2, 8)}.tmp`,
  );
  const mode = existing ? existing.mode & 0o777 : 0o644;
  let fd: number | null = null;
  try {
    fd = fs.openSync(tmp, 'wx', mode);
    fs.writeFileSync(fd, content, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;

    if (existing) {
      const now = fs.statSync(target);
      if (now.dev !== existing.dev || now.ino !== existing.ino) {
        throw new StaleWriteError(`target file changed while writing: ${input}`);
      }
    } else {
      let appeared = false;
      try {
        fs.lstatSync(target);
        appeared = true;
      } catch {
        appeared = false;
      }
      if (appeared) throw new StaleWriteError(`target file appeared while writing: ${input}`);
    }
    fs.renameSync(tmp, target);
  } catch (e) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.rmSync(tmp, { force: true });
    } catch {
      // ignore
    }
    throw e;
  }

  return {
    path: toPosix(path.relative(path.resolve(root), target)),
    before,
    afterHash: sha256Hex(Buffer.from(content, 'utf8')),
  };
}

/** Delete a file inside `root` only when it still hashes to `expectedHash`. */
export function removeVerifiedSync(root: string, input: string, expectedHash: string): void {
  const handle = openVerifiedSync(root, input);
  let bytes: Buffer;
  try {
    bytes = fs.readFileSync(handle.fd);
  } finally {
    fs.closeSync(handle.fd);
  }
  if (sha256Hex(bytes) !== expectedHash) throw new StaleWriteError(`target file changed: ${input}`);
  fs.rmSync(resolveInRoot(root, input), { force: true });
}