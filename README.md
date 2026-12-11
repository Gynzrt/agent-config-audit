# agent-config-audit

**[Tiếng Việt](README.vi.md)**

Offline, dependency-free security auditor for **AI agent and MCP (Model Context Protocol) server configuration**.
It reads the JSON files that wire tools into Claude, Cursor, VS Code, Windsurf, Gemini CLI and friends, and reports
the mistakes that turn a coding assistant into an attack path:

- API keys and tokens written straight into `.mcp.json` and then committed to git;
- `npx -y some-server` / `uvx some-server` / `docker run image` that silently execute **whatever version is newest**
  every time the editor starts (supply-chain risk);
- remote MCP servers reached over plain `http://`;
- credentials embedded in server URLs (`?token=...`, `user:pass@host`).

No network calls, no telemetry, no LLM in the loop: the same input always gives the same result, so it can run as a
CI gate.

> Status: **v0.1 (alpha)**. Rule IDs may still change before 1.0.

## Why

MCP configs are small files with large blast radius. A single entry decides which program runs on the developer's
machine, with which arguments, credentials and network access. They are copied from READMEs, shared across teams and
committed to repositories, which makes them a natural place for leaked secrets and unpinned dependencies.
Generic secret scanners do not know which strings in these files are **executed**; this tool does.

## Install

Python 3.9+ on Windows, macOS or Linux. No runtime dependencies.

```bash
pip install git+https://github.com/Gynzrt/agent-config-audit
```

Or run from a checkout without installing: `PYTHONPATH=src python -m agent_config_audit`.

## Usage

```bash
agent-config-audit                      # scan the current repository
agent-config-audit path/to/project      # scan a directory (finds .mcp.json, .cursor/mcp.json, .vscode/mcp.json, ...)
agent-config-audit --user               # also scan your own client configs (Claude Desktop, Claude Code, Cursor, ...)
agent-config-audit --format json -o report.json
agent-config-audit --fail-on medium     # exit 1 on medium or worse (default: high)
agent-config-audit --list-rules
```

Exit codes: `0` nothing at or above `--fail-on`, `1` findings, `2` usage or read error.

## Example

Running against [`examples/insecure-project`](examples/insecure-project/.mcp.json):

```text
$ agent-config-audit examples/insecure-project
HIGH  ACA102  examples/insecure-project/.mcp.json:15
    env 'ANALYTICS_API_KEY' of server 'analytics' contains a literal secret.
    evidence: env ANALYTICS_API_KEY=demo...(28 chars)
    fix: Replace the value with a reference such as "${env:ANALYTICS_API_KEY}" (VS Code) or set it in the environment of the MCP client, and keep this file free of secrets.

HIGH  ACA301  examples/insecure-project/.mcp.json:18
    Server 'team-wiki' connects to wiki.internal.example.com over http.
    evidence: http://wiki.internal.example.com/mcp/sse
    fix: Use https:// (or wss://) for every server that is not on this machine.

HIGH  ACA302  examples/insecure-project/.mcp.json:18
    URL of server 'team-wiki' contains query parameter 'token' (demo...(14 chars)).
    evidence: query parameter 'token' (demo...(14 chars))
    fix: Move the credential to an Authorization header that references an environment variable, and rotate the exposed value.

MEDIUM  ACA201  examples/insecure-project/.mcp.json:5
    Server 'filesystem' runs npm package '@modelcontextprotocol/server-filesystem' with no version; every launch may execute a different release.
    evidence: npx -y @modelcontextprotocol/server-filesystem /home/dev/projects
    fix: Pin an exact, reviewed version: '@modelcontextprotocol/server-filesystem@<exact-version>'.

MEDIUM  ACA202  examples/insecure-project/.mcp.json:9
    Server 'github' runs image 'ghcr.io/github/github-mcp-server' with no tag (implicit 'latest').
    evidence: docker run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server
    fix: Reference the image by digest: 'ghcr.io/github/github-mcp-server@sha256:<digest>'.

MEDIUM  ACA201  examples/insecure-project/.mcp.json:14
    Server 'analytics' runs PyPI package 'analytics-mcp' with no exact version; every launch may execute a different release.
    evidence: uvx analytics-mcp
    fix: Pin an exact, reviewed version: 'analytics-mcp==<exact-version>'.

Scanned 1 file(s), 4 server(s): 3 high, 3 medium.
```

The fixed version, [`examples/safe-project.mcp.json`](examples/safe-project.mcp.json), reports no findings.
Secrets are **always redacted** in every output format.

## Rules

| ID | Severity | What it catches |
|---|---|---|
| ACA101 | critical | Value matching a real provider credential format (Anthropic, OpenAI, GitHub, AWS, Google, Slack, Stripe, Hugging Face, private keys, JWT) |
| ACA102 | high | Env var / header whose name says *secret* holding a literal value instead of `${env:VAR}`, `$VAR`, `%VAR%`, `${input:id}`, `op://...` |
| ACA201 | medium | `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`, `pipx run` on a package without an exact version |
| ACA202 | medium / low | `docker`/`podman run` image without a digest (`latest` or no tag = medium, other tag = low) |
| ACA301 | high | Remote server over `http://` or `ws://` (loopback addresses are allowed) |
| ACA302 | high | Password or secret query parameter inside the server URL |

Supported files: `.mcp.json`, `mcp.json` (`.cursor/`, `.vscode/`), `claude_desktop_config.json`, `mcp_config.json`
(Windsurf), `cline_mcp_settings.json`, `.vscode/settings.json` (`mcp.servers`), `.gemini/settings.json`,
`~/.claude.json` (including per-project servers). JSON with comments and trailing commas is accepted.

## Use in CI

```yaml
- run: pip install git+https://github.com/Gynzrt/agent-config-audit
- run: agent-config-audit --fail-on high
```

## Related work

[mcp-scan](https://github.com/invariantlabs-ai/mcp-scan) and Cisco's
[mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) inspect *running* servers and tool descriptions, partly
with remote or LLM-based analysis. agent-config-audit is complementary: it is a static linter for the configuration
files themselves, works fully offline and is designed to block bad configs before they are merged.

## Roadmap

SARIF output for GitHub code scanning, inline suppressions, rules for over-broad filesystem roots, privileged
containers, auto-approved tools, and hidden-instruction detection in tool descriptions and agent instruction files.

## Security

Found a vulnerability in the tool itself? See [SECURITY.md](SECURITY.md). Please do not open a public issue.

## License

MIT — see [LICENSE](LICENSE).
