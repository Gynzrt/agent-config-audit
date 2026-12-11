"""Render findings as human-readable text or machine-readable JSON."""
from __future__ import annotations

import json
from collections import Counter
from typing import List, Sequence

from . import __version__
from .models import Finding, Severity

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m", Severity.HIGH: "\033[1;31m", Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m", Severity.INFO: "\033[37m",
}
_RESET = "\033[0m"


def sort_findings(findings: Sequence[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.source, f.line or 0, f.rule_id))


def summary(findings: Sequence[Finding]) -> dict:
    c = Counter(str(f.severity) for f in findings)
    return {s.name.lower(): c.get(s.name.lower(), 0) for s in sorted(Severity, reverse=True)}


def text(findings: Sequence[Finding], files: Sequence[str], servers: int, errors: Sequence[str],
         color: bool = False) -> str:
    out = []
    for f in sort_findings(findings):
        sev = f.severity.name
        if color:
            sev = _COLORS[f.severity] + sev + _RESET
        loc = f.source + (":%d" % f.line if f.line else "")
        out.append("%s  %s  %s" % (sev, f.rule_id, loc))
        out.append("    %s" % f.message)
        if f.evidence:
            out.append("    evidence: %s" % f.evidence)
        if f.remediation:
            out.append("    fix: %s" % f.remediation)
        out.append("")
    for e in errors:
        out.append("ERROR  %s" % e)
    s = summary(findings)
    counts = ", ".join("%d %s" % (n, k) for k, n in s.items() if n) or "no findings"
    out.append("Scanned %d file(s), %d server(s): %s." % (len(files), servers, counts))
    return "\n".join(out)


def to_json(findings: Sequence[Finding], files: Sequence[str], servers: int, errors: Sequence[str]) -> str:
    return json.dumps({
        "tool": "agent-config-audit",
        "version": __version__,
        "files": list(files),
        "servers": servers,
        "summary": summary(findings),
        "findings": [f.to_dict() for f in sort_findings(findings)],
        "errors": list(errors),
    }, indent=2, ensure_ascii=False)
