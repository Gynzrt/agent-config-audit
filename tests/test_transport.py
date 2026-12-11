import pytest

from conftest import servers


@pytest.mark.parametrize("url", ["http://mcp.example.com/sse", "ws://10.0.0.5:9000/mcp", "http://192.168.1.20/mcp"])
def test_remote_plaintext(scan, url):
    assert [f.rule_id for f in scan(servers(s={"url": url}))] == ["ACA301"]


@pytest.mark.parametrize("url", ["http://localhost:3000/mcp", "http://127.0.0.1:8080", "http://[::1]:9/x",
                                 "http://0.0.0.0:8000", "https://mcp.example.com", "wss://mcp.example.com"])
def test_local_or_encrypted_is_ok(scan, url):
    assert scan(servers(s={"url": url})) == []


def test_plaintext_with_auth_header_is_called_out(scan):
    found = scan(servers(s={"url": "http://mcp.example.com", "headers": {"Authorization": "${env:T}"}}))
    assert "credentials" in found[0].message


@pytest.mark.parametrize("url", [
    "https://mcp.example.com/sse?token=abcdef123456",
    "https://mcp.example.com/sse?x=1&api_key=k-1234567890",
    "https://user:hunter2pass@mcp.example.com/sse",
])
def test_credential_in_url(scan, url):
    found = scan(servers(s={"url": url}))
    assert [f.rule_id for f in found] == ["ACA302"]
    assert "hunter2pass" not in found[0].evidence and "abcdef123456" not in found[0].evidence


def test_reference_in_url_is_ok(scan):
    assert scan(servers(s={"url": "https://mcp.example.com/sse?token=${env:MCP_TOKEN}"})) == []


def test_windsurf_server_url_key(scan):
    assert [f.rule_id for f in scan(servers(s={"serverUrl": "http://mcp.example.com/sse"}))] == ["ACA301"]
