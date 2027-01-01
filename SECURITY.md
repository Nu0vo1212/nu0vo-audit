# Security Policy

## Reporting a vulnerability

Open a private security advisory on GitHub, or contact the maintainer directly.

Please include: affected version, reproduction steps, and the impact you observed.

## Scope

This project runs model-generated file edits and shell commands **only after a
human or main-agent approval**. Reports about:

- sandbox/path escapes (`resolveInRoot`),
- secret leakage to model providers (`.env`, keys, PEM),
- approval bypasses (content-hash binding, expiry, stale checks),
- sub-agent privilege escalation (getting `approve`/`reject` access)

are in scope and treated as high priority.

## Not a sandbox

Nu0vo Security Audit is an **approval gate**, not an OS sandbox. Approved
commands run with the privileges of the process that started the audit. Run
audits against code you are willing to have modified, and review every diff and
command before approving.
