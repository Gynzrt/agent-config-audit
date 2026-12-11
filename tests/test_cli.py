import json
import os

from agent_config_audit import __version__
from agent_config_audit.cli import main
from agent_config_audit.discovery import find_in_tree, user_config_paths

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def write(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")


def test_clean_project_exits_zero(tmp_path, capsys):
    write(tmp_path / ".mcp.json", {"mcpServers": {"a": {"command": "npx", "args": ["-y", "x@1.0.0"]}}})
    assert main([str(tmp_path)]) == 0
    assert "no findings" in capsys.readouterr().out


def test_findings_set_exit_code_by_threshold(tmp_path):
    write(tmp_path / ".mcp.json", {"mcpServers": {"a": {"command": "npx", "args": ["-y", "x"]}}})  # medium only
    assert main([str(tmp_path)]) == 0                       # default fail-on high
    assert main([str(tmp_path), "--fail-on", "medium"]) == 1
    assert main([str(tmp_path), "--fail-on", "never"]) == 0


def test_json_output_schema(tmp_path, capsys):
    write(tmp_path / ".vscode" / "mcp.json", {"servers": {"r": {"type": "http", "url": "http://mcp.example.com"}}})
    assert main([str(tmp_path), "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["version"] == __version__
    assert data["summary"]["high"] == 1
    f = data["findings"][0]
    assert f["rule_id"] == "ACA301" and f["line"] and f["server"] == "r"


def test_rule_filters(tmp_path):
    write(tmp_path / ".mcp.json", {"mcpServers": {"a": {"url": "http://mcp.example.com"}}})
    assert main([str(tmp_path), "--skip", "ACA301"]) == 0
    assert main([str(tmp_path), "--rule", "ACA201"]) == 0
    assert main([str(tmp_path), "--rule", "NOPE"]) == 2


def test_errors(tmp_path, capsys):
    assert main([str(tmp_path / "missing")]) == 2
    bad = tmp_path / "mcp.json"
    bad.write_text("{", encoding="utf-8")
    assert main([str(bad)]) == 2
    assert main([str(tmp_path), "--fail-on", "bogus"]) == 2


def test_output_file(tmp_path):
    write(tmp_path / "proj" / ".mcp.json", {"mcpServers": {}})
    out = tmp_path / "r.json"
    assert main([str(tmp_path / "proj"), "--format", "json", "-o", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["findings"] == []


def test_list_rules(capsys):
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    for rid in ("ACA101", "ACA102", "ACA201", "ACA202", "ACA301", "ACA302"):
        assert rid in out


def test_discovery_skips_dependencies(tmp_path):
    write(tmp_path / ".cursor" / "mcp.json", {})
    write(tmp_path / ".vscode" / "settings.json", {})
    write(tmp_path / "other" / "settings.json", {})          # not an MCP location
    write(tmp_path / "node_modules" / "pkg" / ".mcp.json", {})
    found = sorted(os.path.relpath(p, tmp_path).replace("\\", "/") for p in find_in_tree(str(tmp_path)))
    assert found == [".cursor/mcp.json", ".vscode/settings.json"]


def test_user_paths_per_platform():
    win = user_config_paths(home="H", platform="win32", environ={"APPDATA": "A"})
    assert os.path.join("A", "Claude", "claude_desktop_config.json") in win
    mac = user_config_paths(home="H", platform="darwin", environ={})
    assert any("Application Support" in p for p in mac)
    lin = user_config_paths(home="H", platform="linux", environ={})
    assert os.path.join("H", ".config", "Claude", "claude_desktop_config.json") in lin


def test_bundled_example_reports_every_rule(capsys):
    assert main([EXAMPLES, "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert {f["rule_id"] for f in data["findings"]} == {"ACA102", "ACA201", "ACA202", "ACA301", "ACA302"}
