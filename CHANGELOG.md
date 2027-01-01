# Changelog

## 0.1.2 — 2027-01-01

Limits round: the caps that were hard limits are now larger, configurable, or spill to disk.

- `core`: `maxFileBytes` default raised from 512 KiB to 4 MiB — everything under it is audited in line chunks (and fixed through the line window), so the `too-large` skip now only hits very large files. `chunkFile` also slices a single line longer than the window (minified bundles) instead of emitting an oversized chunk; every slice reports the same line number.
- `core`: command output — `maxCommandOutputBytes` (default 64 KiB, head half + tail half) is the in-memory budget; the full streams are always written to `<root>/.nu0vo/commands/<requestId>.stdout.log` and `.stderr.log`, the omission marker names the path, `RunResult` / `ApplyOutcome.applied` carry `stdoutLog` / `stderrLog`, and the tool result tells the sub-agent where to read the rest (16 KB per stream inline).
- `core`: `maxStepsPerAgent` default raised from 12 to 20.
## 0.1.1 — 2027-01-01

Documentation release: the code is identical to 0.1.0, the published README and metadata are not.

- README and the docs site lead with `npm install -g nu0vo-audit` and `npm install nu0vo-audit`, noting that 0.1.0 is already on npm; local tarball install moved to a fallback note.
- Chinese copy across README, SKILL.md, docs/TESTING.md and docs/index.html uses spaces instead of Chinese commas and periods (code blocks and inline code untouched).
- Protocol badge and docs hero line mention HTTP/SSE alongside stdio.

## 0.1.0 — 2026-12-30

First release. Licensed under Apache-2.0.

- `core`: audit orchestration (scout → reviewer → fixer), pluggable providers (`openai-compat`, `anthropic`, `fake`), approval queue with content-hash binding, JSONL logging, revert, caching, token budget with reservation, risk-based file ordering, sandboxed path checks, secret redaction.
- `core`: deterministic finding IDs — `finding_<16 hex>` = sha256(projectId, normalized path, title), independent of line, severity and status; duplicate titles on one file get a stable ordinal.
- `core`: per-file records under `<root>/.nu0vo/files/<path>.json` with findings, append-only `history` that is never trimmed, stage (`scouted` / `reviewed`), models and file hash; run records under `<root>/.nu0vo/runs/<auditId>.json`.
- `core`: `resume: true` reuses a record whenever the file content (hash) is unchanged — a model change does not discard it (the original models stay on the record and a `resumed` entry is appended to the history).
- `core`: `scope` — `all` (default), `working` (uncommitted changes + untracked), `ref` (files that differ from a git ref). Without git, every completed audit writes a file-hash snapshot (`<root>/.nu0vo/snapshots/snap_*.json`): `working` diffs against the newest snapshot, `ref` accepts a snapshot id or the audit id that produced it; with neither, `working` covers everything and `ref` fails with a clear error. The report carries `scopeSource`.
- `core`: `revalidate()` re-checks findings with the reviewer and records a verdict — `confirmed`, `false-positive` or `fixed`. Matching is by finding id (the reviewer echoes the id; the fallback requires identical category, line and title, no fuzzy line window). Passes whose inputs are unchanged are answered from `<root>/.nu0vo/revalidations/` without a model call (`cached` in the result).
- `core`: `contextFile` accepts a relative or absolute path, is passed through in full (cap `maxContextBytes`, default 1 MiB; missing/unreadable/oversized fail the audit instead of being dropped), and is delivered as a nonce-fenced DATA block in the user turn rather than the system prompt; fence markers inside the content are defused and the context is redacted and part of the cache key.
- `core`: `exportMarkdown()` / `exportJson()` write reports to `<root>/.nu0vo/reports/` (both include the `decisions` section); findings whose `file` points outside the project fall back to the scanned file, and every finding records the file hash it was found on.
- `core`: large fixes go to the project owner — a write proposal above `userDecisionLines` changed lines (default 40, `0` disables) is recorded as a decision (`dec_…`) instead of being queued for approval; the finding becomes `needs-user` and the audit still finishes. `listDecisions()`, `decide(id, 'apply' | 'skip' | 'custom', note?)` and `escalateApproval(requestId)` carry the flow; a decision holds the problem, the change size, the full diff and the reason; `custom` re-runs the fixer with the owner's instructions.
- `core`: files larger than the prompt window are audited in line-aligned chunks (`part i/n, lines A-B`) with finding line numbers mapped back to absolute lines; fixes go through a line window — the fixer sees the lines around the finding with absolute line numbers and proposes `request_patch_file(startLine, endLine, replacement)`, the audit rebuilds the whole file so the approval still carries a complete diff. The diff engine trims common prefix/suffix and splits large regions on unique anchor lines, so a one-line edit in a 5000-line file stays a one-line diff.
- `core`: cross-file context — scout and reviewer prompts carry a summary of the import graph (exported symbols, imported files with their exports, importer call sites), fenced as DATA like file content.
- `core`: atomic, handle-verified writes — `writeVerifiedSync` checks the hash from the opened handle, writes a temp file in the same directory, fsyncs, re-checks the inode and renames into place (`StaleWriteError` when the file changed mid-way); `removeVerifiedSync` and `revert` use the same path. High-entropy secret detection masks opaque tokens (24+ chars, 4.4+ bits/char, mixed classes) while leaving code and hex digests readable.
- `mcp`: HTTP / SSE transport — `POST /mcp` JSON-RPC (batches, notifications answered 202), `GET /mcp` SSE stream with keep-alive, `GET /health`, optional bearer token compared in constant time, 413 on oversized bodies and 429 + `-32000` past the in-flight cap; `--http` flag or `NU0VO_MCP_TRANSPORT=http`; caps configurable through `NU0VO_MCP_MAX_LINE_BYTES`, `NU0VO_MCP_MAX_INFLIGHT`, `NU0VO_MCP_MAX_RESPONSE`, `NU0VO_HTTP_KEEPALIVE_MS`.
- `core`: command output keeps the first and last 32KB with an `… N bytes omitted …` marker; default `tokenBudget` raised to 1,000,000; reads open the file first and compare the handle's `dev`/`ino` with the verified real path (`openVerified`); the fake provider can drop or cap retained requests.
- `core`: an approval that is being applied can no longer be expired by the wait timer — the timer stops the moment `approve` starts the apply, so a slow command is reported as `applied` instead of `expired`.
- `mcp`: `list_decisions`, `decide_fix`, `escalate_fix`; `get_findings` accepts `limit` / `offset`; `start_audit` accepts `userDecisionLines`; responses above 400,000 characters are replaced by a notice (reports return the on-disk path plus a summary).
- `mcp`: stdio MCP server with `start_audit`, `get_status`, `get_findings`, `list_pending`, `approve`, `reject`, plus `get_report` (json / markdown), `revalidate`, `export_report`, `revert`, `cancel_audit`, `get_skill`; `start_audit` accepts `scope`, `resume`, `contextFile`, `maxContextBytes`, `stateDir`, `reportDir`; status reports verdict counts and pending decisions.
- Zero runtime dependencies; runs on Node ≥ 22.18 via native TypeScript type stripping.
