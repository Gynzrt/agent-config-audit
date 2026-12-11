"""Turn MCP client configuration files into normalised ServerSpec objects.

Supported shapes:
  * {"mcpServers": {...}}                 Claude Desktop, Claude Code (.mcp.json), Cursor, Windsurf, Cline, Gemini CLI
  * {"projects": {"<path>": {"mcpServers": {...}}}}   Claude Code user file (~/.claude.json)
  * {"servers": {...}}                    VS Code .vscode/mcp.json
  * {"mcp": {"servers": {...}}}           VS Code settings.json
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple

from . import jsonc
from .models import ServerSpec


class ConfigError(Exception):
    pass


@dataclass
class ConfigFile:
    path: str
    text: str
    servers: List[ServerSpec] = field(default_factory=list)

    def line_of(self, *needles: str) -> Optional[int]:
        """1-based line of the first needle, searching each next needle after the previous one."""
        pos = 0
        found = None
        for needle in needles:
            if not needle:
                continue
            i = self.text.find(needle, pos)
            if i == -1:
                break
            found, pos = i, i + len(needle)
        return None if found is None else self.text.count("\n", 0, found) + 1


def _str_map(value) -> Dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): v if isinstance(v, str) else str(v) for k, v in value.items() if v is not None}


def _str_list(value) -> List[str]:
    if isinstance(value, list):
        return [v if isinstance(v, str) else str(v) for v in value]
    if isinstance(value, str):
        return [value]
    return []


def _server_maps(doc: dict) -> Iterator[Tuple[str, dict]]:
    if isinstance(doc.get("mcpServers"), dict):
        yield "mcpServers", doc["mcpServers"]
    if isinstance(doc.get("servers"), dict):
        yield "vscode", doc["servers"]
    mcp = doc.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
        yield "vscode", mcp["servers"]
    projects = doc.get("projects")
    if isinstance(projects, dict):
        for proj in projects.values():
            if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
                yield "mcpServers", proj["mcpServers"]


def parse_servers(doc, source: str) -> List[ServerSpec]:
    if not isinstance(doc, dict):
        return []
    out: List[ServerSpec] = []
    for client, servers in _server_maps(doc):
        for name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl")
            out.append(ServerSpec(
                name=str(name),
                source=source,
                client=client,
                command=spec.get("command") if isinstance(spec.get("command"), str) else None,
                args=_str_list(spec.get("args")),
                env=_str_map(spec.get("env")),
                url=url if isinstance(url, str) else None,
                headers=_str_map(spec.get("headers")),
                transport=spec.get("type") or spec.get("transport"),
                raw=spec,
            ))
    return out


def load_file(path: str) -> ConfigFile:
    try:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError("%s: cannot read (%s)" % (path, e)) from e
    try:
        doc = jsonc.loads(text)
    except ValueError as e:
        raise ConfigError("%s: invalid JSON (%s)" % (path, e)) from e
    return ConfigFile(path=path, text=text, servers=parse_servers(doc, path))
