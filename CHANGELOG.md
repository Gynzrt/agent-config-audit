# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/)
and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0]

### Added
- Core architecture: config discovery, tolerant JSON/JSONC parsing, normalised `ServerSpec`, rule registry, reporters.
- Support for Claude Desktop, Claude Code (`.mcp.json`, `~/.claude.json`), Cursor, VS Code (`mcp.json`, `settings.json`),
  Windsurf, Cline and Gemini CLI config shapes.
- Rules: ACA101 known-format secret, ACA102 hard-coded credential, ACA201 unpinned package, ACA202 unpinned
  container image, ACA301 unencrypted remote transport, ACA302 credential in URL.
- Text and JSON output with redacted evidence, `--fail-on`, `--rule`/`--skip`, `--user`, `--list-rules`.
- Test suite (pytest) and CI on Linux, Windows and macOS.
