"""ACA1xx — credentials written directly into agent configuration."""
from __future__ import annotations

import re
from typing import Iterable, Iterator, Tuple

from ..config import ConfigFile
from ..models import Finding, ServerSpec, Severity
from ..redact import is_literal_secret_value, redact
from . import rule

# Well-known token formats. Order matters: more specific prefixes first.
KNOWN_TOKENS = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
]

SECRET_NAME = re.compile(
    r"(api[_-]?key|apikey|secret|token|passw(or)?d|passwd|pwd|auth|credential|private[_-]?key|"
    r"access[_-]?key|session|cookie|bearer|signature)",
    re.I,
)
NOT_SECRET_NAME = re.compile(r"(_url|_uri|_path|_file|_dir|_host|_endpoint|_region|_id|token_type|max_tokens)$", re.I)


def _values(server: ServerSpec) -> Iterator[Tuple[str, str]]:
    """(location label, value) for every string the server config carries."""
    for k, v in server.env.items():
        yield "env " + k, v
    for k, v in server.headers.items():
        yield "header " + k, v
    for i, a in enumerate(server.args):
        yield "args[%d]" % i, a
    if server.url:
        yield "url", server.url
    if server.command:
        yield "command", server.command


def find_known_token(value: str):
    for label, rx in KNOWN_TOKENS:
        m = rx.search(value)
        if m:
            return label, m.group(0)
    return None


@rule("ACA101", "Known-format secret in config", Severity.CRITICAL)
def known_token(cfg: ConfigFile, server: ServerSpec) -> Iterable[Finding]:
    """A value matches the format of a real provider credential (Anthropic, OpenAI, GitHub, AWS, ...).
    Anyone who can read the file - or the git history it was committed to - can use it."""
    for where, value in _values(server):
        hit = find_known_token(value)
        if not hit:
            continue
        label, token = hit
        yield Finding(
            rule_id="ACA101", title="Known-format secret in config", severity=Severity.CRITICAL,
            message="%s found in %s of server '%s'." % (label, where, server.name),
            source=cfg.path, server=server.name, line=cfg.line_of(server.name, token),
            evidence="%s: %s" % (where, redact(token)),
            remediation="Revoke/rotate this credential now, then load it from the environment or a secret manager "
                        "(e.g. \"${env:VAR}\" in VS Code, or set it in the shell that starts the client).",
        )


@rule("ACA102", "Hard-coded credential in env/header", Severity.HIGH)
def secret_literal(cfg: ConfigFile, server: ServerSpec) -> Iterable[Finding]:
    """An environment variable or HTTP header whose name says it holds a secret contains a literal value
    instead of a reference to a variable or secret store."""
    for kind, mapping in (("env", server.env), ("header", server.headers)):
        for key, value in mapping.items():
            if not SECRET_NAME.search(key) or NOT_SECRET_NAME.search(key):
                continue
            if not is_literal_secret_value(value) or find_known_token(value):
                continue  # references/placeholders are fine; known formats are reported by ACA101
            yield Finding(
                rule_id="ACA102", title="Hard-coded credential in env/header", severity=Severity.HIGH,
                message="%s '%s' of server '%s' contains a literal secret." % (kind, key, server.name),
                source=cfg.path, server=server.name, line=cfg.line_of(server.name, key),
                evidence="%s %s=%s" % (kind, key, redact(value)),
                remediation="Replace the value with a reference such as \"${env:%s}\" (VS Code) or set it in the "
                            "environment of the MCP client, and keep this file free of secrets." % key,
            )
