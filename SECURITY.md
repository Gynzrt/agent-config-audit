# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (latest) | ✅ |

Until 1.0, only the latest release receives fixes.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report privately through GitHub: **Security → Report a vulnerability** on this repository
(GitHub private vulnerability reporting). Include:

- the version (`agent-config-audit --version`) and OS;
- a minimal config file that reproduces the problem — **replace every real secret with a fake value**;
- what happened and what you expected.

You can expect an acknowledgement within 7 days and a fix or mitigation plan within 30 days for confirmed issues.
Reporters are credited in the changelog unless they prefer otherwise.

## In scope

- A secret being printed **unredacted** in any output format.
- The tool executing, importing or fetching anything from the files it scans (it must only read them).
- Crashes or hangs on crafted input (e.g. denial of service through a malicious config).
- False negatives that let a clearly dangerous configuration pass a documented rule.

## Out of scope

- Findings in third-party MCP servers themselves — please report those to their maintainers.
- Missing rules for risks that are listed on the roadmap but not implemented yet.

## Design guarantees

- No network access and no telemetry.
- Config files are parsed as data only; nothing in them is executed.
- Evidence strings for secrets show at most the first 4 characters and the length.
