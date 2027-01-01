# Changelog

## 0.2.0 — 2027-01-01

State, scope and revalidation release. License changed to Apache-2.0.

- `core`:
  - Deterministic finding IDs: `finding_<16 hex>` = sha256(projectId, normalized path, title), independent of line, severity and status; duplicate titles on one file get a stable ordinal.
  - Per-file records under `<root>/.nu0vo/files/<path>.json` with findings, append-only `history`, stage (`scouted` / `reviewed`), models and file hash; run records under `<root>/.nu0vo/runs/<auditId>.json`.
  - `resume: true` reuses records whose file hash and models still match (`reviewed` skips scout + review, `scouted` skips scout).
  - `scope`: `all` (default), `working` (uncommitted changes + untracked), `ref` (files that differ from a git ref). Bad refs or non-git directories fail the audit with a clear error.
  - `revalidate()` re-checks findings with the reviewer and records a verdict: `confirmed`, `false-positive` or `fixed`.
  - `exportMarkdown()` / `exportJson()` write reports to `<root>/.nu0vo/reports/`.
  - `contextFile` injects project context into prompts as data (must live inside the project root, size-capped, redacted) and is part of the cache key.
  - Findings whose `file` points outside the project fall back to the scanned file; every finding records the file hash it was found on.
- `mcp`: new `revalidate` and `export_report` tools; `get_report` accepts `format: "markdown"`; `start_audit` accepts `scope`, `resume`, `contextFile`, `stateDir`, `reportDir`; status reports verdict counts.
- License: Apache License 2.0 (was MIT).

## 0.1.0 — 2026-12-30

First release.

- `core`: audit orchestration (scout → reviewer → fixer), pluggable providers (`openai-compat`, `anthropic`, `fake`), approval queue with content-hash binding, JSONL logging, revert, caching, token budget with reservation, risk-based file ordering, sandboxed path checks, secret redaction.
- `mcp`: stdio MCP server with `start_audit`, `get_status`, `get_findings`, `list_pending`, `approve`, `reject`, plus `get_report`, `revert`, `get_skill`, `cancel_audit`.
- Zero runtime dependencies; runs on Node ≥ 22.18 via native TypeScript type stripping.
