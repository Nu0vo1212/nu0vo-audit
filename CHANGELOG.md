# Changelog

## 0.1.0 — 2026-12-30

First release. Licensed under Apache-2.0.

- `core`: audit orchestration (scout → reviewer → fixer), pluggable providers (`openai-compat`, `anthropic`, `fake`), approval queue with content-hash binding, JSONL logging, revert, caching, token budget with reservation, risk-based file ordering, sandboxed path checks, secret redaction.
- `core`: deterministic finding IDs — `finding_<16 hex>` = sha256(projectId, normalized path, title), independent of line, severity and status; duplicate titles on one file get a stable ordinal.
- `core`: per-file records under `<root>/.nu0vo/files/<path>.json` with findings, append-only `history` that is never trimmed, stage (`scouted` / `reviewed`), models and file hash; run records under `<root>/.nu0vo/runs/<auditId>.json`.
- `core`: `resume: true` reuses a record whenever the file content (hash) is unchanged — a model change does not discard it (the original models stay on the record and a `resumed` entry is appended to the history).
- `core`: `scope` — `all` (default), `working` (uncommitted changes + untracked), `ref` (files that differ from a git ref). Without git, every completed audit writes a file-hash snapshot (`<root>/.nu0vo/snapshots/snap_*.json`): `working` diffs against the newest snapshot, `ref` accepts a snapshot id or the audit id that produced it; with neither, `working` covers everything and `ref` fails with a clear error. The report carries `scopeSource`.
- `core`: `revalidate()` re-checks findings with the reviewer and records a verdict — `confirmed`, `false-positive` or `fixed`. Matching is by finding id (the reviewer echoes the id; the fallback requires identical category, line and title, no fuzzy line window). Passes whose inputs are unchanged are answered from `<root>/.nu0vo/revalidations/` without a model call (`cached` in the result).
- `core`: `contextFile` accepts a relative or absolute path, is passed through in full (cap `maxContextBytes`, default 1 MiB; missing/unreadable/oversized fail the audit instead of being dropped), and is delivered as a nonce-fenced DATA block in the user turn rather than the system prompt; fence markers inside the content are defused and the context is redacted and part of the cache key.
- `core`: `exportMarkdown()` / `exportJson()` write reports to `<root>/.nu0vo/reports/`; findings whose `file` points outside the project fall back to the scanned file, and every finding records the file hash it was found on.
- `mcp`: stdio MCP server with `start_audit`, `get_status`, `get_findings`, `list_pending`, `approve`, `reject`, plus `get_report` (json / markdown), `revalidate`, `export_report`, `revert`, `cancel_audit`, `get_skill`; `start_audit` accepts `scope`, `resume`, `contextFile`, `maxContextBytes`, `stateDir`, `reportDir`; status reports verdict counts.
- Zero runtime dependencies; runs on Node ≥ 22.18 via native TypeScript type stripping.
