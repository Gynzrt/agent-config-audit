import pytest

from agent_config_audit.redact import is_literal_secret_value, is_placeholder, is_reference, redact
from conftest import fake, servers

TOKENS = {
    "Anthropic API key": fake("sk-ant-api03-", "Ab1_", 12),
    "OpenAI API key": fake("sk-proj-", "Ab12", 12),
    "GitHub token": fake("gh" + "p_", "Ab12", 10),
    "AWS access key ID": "AKIA" + "ABCDEFGH" * 2,
    "Google API key": "AIza" + fake("", "Ab1_x", 7),
    "Hugging Face token": fake("hf_", "Abcd", 9),
}


@pytest.mark.parametrize("label,token", list(TOKENS.items()))
def test_known_token_in_env(scan, label, token):
    found = scan(servers(s={"command": "x", "env": {"WHATEVER": token}}))
    hits = [f for f in found if f.rule_id == "ACA101"]
    assert len(hits) == 1 and label in hits[0].message
    assert token not in hits[0].evidence, "secret must be redacted"


def test_known_token_in_args_header_and_url(scan):
    t = TOKENS["GitHub token"]
    found = scan(servers(
        a={"command": "node", "args": ["--token", t]},
        b={"url": "https://h.example/mcp", "headers": {"Authorization": "Bearer " + t}},
    ))
    assert sorted(f.server for f in found if f.rule_id == "ACA101") == ["a", "b"]


def test_known_token_reported_once_not_twice(scan):
    found = scan(servers(s={"env": {"GITHUB_TOKEN": TOKENS["GitHub token"]}}))
    assert [f.rule_id for f in found] == ["ACA101"]


def test_literal_secret_by_name(scan):
    found = scan(servers(s={"command": "x", "env": {"MY_SERVICE_API_KEY": "s3cr3t-value-123456"}}))
    assert [f.rule_id for f in found] == ["ACA102"]
    assert "s3cr3t-value-123456" not in found[0].evidence


@pytest.mark.parametrize("value", [
    "${env:API_KEY}", "${API_KEY}", "$API_KEY", "%API_KEY%", "${input:api-key}", "op://vault/item/field",
    "", "<your-api-key>", "YOUR_API_KEY", "your-key-here", "xxxxxxxx", "changeme", "Bearer ${env:TOKEN}",
])
def test_references_and_placeholders_are_not_flagged(scan, value):
    assert scan(servers(s={"command": "x", "env": {"API_KEY": value}})) == []


@pytest.mark.parametrize("name", ["API_URL", "TOKEN_ENDPOINT", "MAX_TOKENS", "AUTH_REGION", "CLIENT_ID"])
def test_non_secret_names_are_not_flagged(scan, name):
    assert scan(servers(s={"command": "x", "env": {name: "some-long-literal-value"}})) == []


def test_literal_bearer_header(scan):
    found = scan(servers(s={"url": "https://h.example", "headers": {"Authorization": "Bearer abcdef1234567890"}}))
    assert [f.rule_id for f in found] == ["ACA102"]


def test_redact_helpers():
    assert redact("short") == "****"
    assert redact("abcdefghijklmnop") == "abcd...(16 chars)"
    assert is_reference("${env:X}") and not is_reference("plain")
    assert is_placeholder("<token>") and not is_placeholder("k8s-prod-7f3a9")
    assert not is_literal_secret_value("abc")
