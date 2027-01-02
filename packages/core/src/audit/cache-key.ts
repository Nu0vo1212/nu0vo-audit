import path from 'node:path';
import type { ModelRef, Role } from '../types.ts';
import type { DepGraph } from '../risk/deps.ts';
import { depsOf, reverseDepsOf } from '../risk/deps.ts';
import { PROMPT_VERSION } from '../agents/prompts.ts';
import { canonicalJson, fileHash, sha256 } from '../approval/hash.ts';

/** Hash of every direct and reverse dependency of `file`, keyed for the cache entry. */
export function relatedHashes(root: string, graph: DepGraph, file: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const d of depsOf(graph, file)) out[d] = fileHash(path.join(root, d)) ?? '';
  for (const r of reverseDepsOf(graph, file)) out[`^${r}`] = fileHash(path.join(root, r)) ?? '';
  return out;
}

export interface CacheKeyInput {
  role: Role;
  ref: ModelRef;
  repoContext?: string;
  root: string;
  file: string;
  graph: DepGraph;
  findingsHash: string | null;
}

/** Cache key for one scout/reviewer pass: everything the model is shown. */
export function cacheKeyFor(opts: CacheKeyInput): string {
  const { role, ref, repoContext, root, file, graph, findingsHash } = opts;
  return sha256(
    canonicalJson({
      role,
      provider: ref.provider,
      model: ref.model,
      promptVersion: PROMPT_VERSION,
      contextHash: sha256(repoContext ?? ''),
      file,
      fileHash: fileHash(path.join(root, file)) ?? '',
      related: relatedHashes(root, graph, file),
      findingsHash,
    }),
  );
}
