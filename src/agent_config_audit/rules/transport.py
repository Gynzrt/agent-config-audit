"""ACA3xx — how the client talks to remote MCP servers."""
from __future__ import annotations

import ipaddress
from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

from ..config import ConfigFile
from ..models import Finding, ServerSpec, Severity
from ..redact import is_literal_secret_value, redact
from . import rule

SECRET_PARAMS = {"token", "access_token", "api_key", "apikey", "key", "auth", "secret", "password", "pass",
                 "client_secret", "session", "sig", "signature", "code"}


def is_loopback(host: str) -> bool:
    host = (host or "").strip("[]").lower()
    if host in ("localhost", "") or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


@rule("ACA301", "Remote MCP server over unencrypted transport", Severity.HIGH)
def plaintext_transport(cfg: ConfigFile, server: ServerSpec) -> Iterable[Finding]:
    """A remote (non-loopback) server is reached over http:// or ws://. Tool calls, results and any
    Authorization header travel in clear text and can be read or modified on the network."""
    if not server.url:
        return
    parts = urlsplit(server.url)
    if parts.scheme.lower() not in ("http", "ws") or is_loopback(parts.hostname or ""):
        return
    has_auth = any(k.lower() in ("authorization", "x-api-key", "cookie") for k in server.headers)
    yield Finding(
        rule_id="ACA301", title="Remote MCP server over unencrypted transport",
        severity=Severity.HIGH,
        message="Server '%s' connects to %s over %s%s." % (
            server.name, parts.hostname, parts.scheme,
            " and sends credentials in headers" if has_auth else ""),
        source=cfg.path, server=server.name, line=cfg.line_of(server.name, server.url),
        evidence="%s://%s%s" % (parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path),
        remediation="Use https:// (or wss://) for every server that is not on this machine.",
    )


@rule("ACA302", "Credential embedded in server URL", Severity.HIGH)
def credential_in_url(cfg: ConfigFile, server: ServerSpec) -> Iterable[Finding]:
    """The server URL carries a password (user:pass@host) or a secret query parameter (?token=...).
    URLs end up in logs, proxies, shell history and screenshots."""
    if not server.url:
        return
    parts = urlsplit(server.url)
    leaks = []
    if parts.password and is_literal_secret_value(parts.password, min_len=4):
        leaks.append("password in user-info (%s)" % redact(parts.password))
    for k, v in parse_qsl(parts.query, keep_blank_values=False):
        if k.lower() in SECRET_PARAMS and is_literal_secret_value(v):
            leaks.append("query parameter '%s' (%s)" % (k, redact(v)))
    if not leaks:
        return
    yield Finding(
        rule_id="ACA302", title="Credential embedded in server URL", severity=Severity.HIGH,
        message="URL of server '%s' contains %s." % (server.name, "; ".join(leaks)),
        source=cfg.path, server=server.name, line=cfg.line_of(server.name, "url"),
        evidence=", ".join(leaks),
        remediation="Move the credential to an Authorization header that references an environment variable, "
                    "and rotate the exposed value.",
    )
