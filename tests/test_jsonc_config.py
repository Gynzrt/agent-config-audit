from agent_config_audit import jsonc
from agent_config_audit.config import ConfigError, load_file, parse_servers

import pytest


def test_jsonc_comments_and_trailing_commas():
    text = """{
      // line comment
      "a": "http://x//not-a-comment", /* block */
      "b": [1, 2,],
    }"""
    assert jsonc.loads(text) == {"a": "http://x//not-a-comment", "b": [1, 2]}


def test_jsonc_keeps_escaped_quotes():
    assert jsonc.loads('{"a": "say \\"hi\\", // still text",}') == {"a": 'say "hi", // still text'}


def test_bom_is_accepted():
    assert jsonc.loads("﻿{\"a\": 1}") == {"a": 1}


def test_parse_all_client_shapes():
    doc = {
        "mcpServers": {"a": {"command": "npx", "args": ["x"]}},
        "servers": {"b": {"type": "http", "url": "https://b.example"}},
        "mcp": {"servers": {"c": {"command": "uvx", "args": ["c"]}}},
        "projects": {"/p": {"mcpServers": {"d": {"serverUrl": "https://d.example"}}}},
    }
    got = {s.name: s for s in parse_servers(doc, "f")}
    assert set(got) == {"a", "b", "c", "d"}
    assert got["b"].client == "vscode" and got["b"].transport == "http"
    assert got["d"].url == "https://d.example"


def test_non_dict_entries_are_ignored():
    assert parse_servers({"mcpServers": {"a": "oops", "b": None}}, "f") == []
    assert parse_servers(["not", "a", "dict"], "f") == []


def test_invalid_json_raises(tmp_path):
    p = tmp_path / "mcp.json"
    p.write_text("{ nope", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_file(str(p))


def test_line_of(tmp_path):
    p = tmp_path / ".mcp.json"
    p.write_text('{\n "mcpServers": {\n  "a": {\n   "env": {"K": "v"}\n  }\n }\n}\n', encoding="utf-8")
    cfg = load_file(str(p))
    assert cfg.line_of("a", "K") == 4
    assert cfg.line_of("missing") is None
