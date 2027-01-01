# Changelog

## 0.1.0 — 2026-12-30

First release.

- `core`: audit orchestration (scout → reviewer → fixer), pluggable providers (`openai-compat`, `anthropic`, `fake`), approval queue with content-hash binding, JSONL logging, revert, caching, token budget with reservation, risk-based file ordering, sandboxed path checks, secret redaction.
- `mcp`: stdio MCP server with `start_audit`, `get_status`, `get_findings`, `list_pending`, `approve`, `reject`, plus `get_report`, `revert`, `get_skill`, `cancel_audit`.
- Zero runtime dependencies; runs on Node ≥ 22.18 via native TypeScript type stripping.
