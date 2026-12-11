"""Core data types shared by parsers, rules and reporters."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(
                "unknown severity %r (choose from: %s)" % (value, ", ".join(s.name.lower() for s in cls))
            ) from None

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name.lower()


@dataclass
class ServerSpec:
    """One MCP server entry, normalised across client config formats."""

    name: str
    source: str                      # path of the config file
    client: str                      # e.g. "mcpServers" (Claude/Cursor/Windsurf) or "vscode"
    command: Optional[str] = None
    args: List[str] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)
    url: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    transport: Optional[str] = None  # "stdio", "http", "sse"...
    raw: dict = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    message: str
    source: str
    server: Optional[str] = None
    line: Optional[int] = None
    evidence: Optional[str] = None   # always redacted for secrets
    remediation: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": str(self.severity),
            "message": self.message,
            "source": self.source,
            "server": self.server,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }
