import pytest

from conftest import servers


def ids(found):
    return [f.rule_id for f in found]


@pytest.mark.parametrize("command,args", [
    ("npx", ["-y", "@modelcontextprotocol/server-filesystem", "/data"]),
    ("npx", ["-y", "some-mcp@latest"]),
    ("npx", ["some-mcp@^1.2.0"]),
    ("npx.cmd", ["--yes", "--package", "some-mcp", "some-bin"]),
    ("bunx", ["some-mcp"]),
    ("pnpm", ["dlx", "some-mcp@1"]),
    ("uvx", ["mcp-server-fetch"]),
    ("uvx", ["--from", "mcp-server-git>=1.0", "mcp-server-git"]),
    ("uv", ["tool", "run", "mcp-server-time"]),
    ("pipx", ["run", "mcp-thing"]),
    ("C:\\Program Files\\nodejs\\npx.cmd", ["-y", "x-mcp"]),
])
def test_unpinned_packages(scan, command, args):
    assert ids(scan(servers(s={"command": command, "args": args}))) == ["ACA201"]


@pytest.mark.parametrize("command,args", [
    ("npx", ["-y", "@modelcontextprotocol/server-filesystem@2025.1.14", "/data"]),
    ("npx", ["-y", "some-mcp@1.2.3"]),
    ("npx", ["-y", "./local-server.js"]),
    ("uvx", ["mcp-server-fetch==0.6.2"]),
    ("uvx", ["--from", "mcp-server-git==1.0.0", "mcp-server-git"]),
    ("pipx", ["run", "--spec", "git+https://example.com/x.git@" + "a" * 40, "x"]),
    ("node", ["server.js"]),
    ("python", ["-m", "my_server"]),
])
def test_pinned_or_local_is_ok(scan, command, args):
    assert ids(scan(servers(s={"command": command, "args": args}))) == []


def test_command_written_as_one_string(scan):
    assert ids(scan(servers(s={"command": "npx -y some-mcp"}))) == ["ACA201"]


@pytest.mark.parametrize("args,severity", [
    (["run", "-i", "--rm", "mcp/github"], "medium"),
    (["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/org/server:latest"], "medium"),
    (["run", "-i", "--rm", "-v", "/a:/b", "ghcr.io/org/server:1.4"], "low"),
])
def test_docker_images(scan, args, severity):
    found = scan(servers(s={"command": "docker", "args": args}))
    assert ids(found) == ["ACA202"] and str(found[0].severity) == severity


def test_docker_digest_is_ok(scan):
    img = "ghcr.io/org/server@sha256:" + "0" * 64
    assert scan(servers(s={"command": "docker", "args": ["run", "-i", img]})) == []
