import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from agent_config_audit import rules  # noqa: E402
from agent_config_audit.config import load_file  # noqa: E402


def fake(prefix: str, body: str, n: int) -> str:
    """Build a token-shaped test string at runtime so no real-looking secret is stored in the repository."""
    return prefix + (body * n)


@pytest.fixture
def scan(tmp_path):
    """scan(doc_or_text, name='.mcp.json') -> list of findings for that config."""
    def _scan(doc, name=".mcp.json", only=None):
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(doc if isinstance(doc, str) else json.dumps(doc, indent=2), encoding="utf-8")
        return rules.run(load_file(str(p)), enabled=only)
    return _scan


def servers(**entries):
    return {"mcpServers": entries}
