"""Command line interface.

    agent-config-audit [PATH ...] [--user] [--format text|json] [--fail-on SEVERITY] [--output FILE]
    agent-config-audit --list-rules

Exit codes: 0 = no finding at or above --fail-on, 1 = findings, 2 = usage or read error.
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__, report
from . import rules as rules_mod
from .config import ConfigError, load_file
from .discovery import resolve_targets
from .models import Severity


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-config-audit",
        description="Offline security audit of AI agent / MCP server configuration files.",
    )
    p.add_argument("paths", nargs="*", help="files or directories to scan (default: current directory)")
    p.add_argument("--user", action="store_true",
                   help="also scan this user's MCP client configs (Claude, Cursor, VS Code, Windsurf, Gemini CLI)")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--output", "-o", help="write the report to a file instead of stdout")
    p.add_argument("--fail-on", default="high", metavar="SEVERITY",
                   help="exit 1 if a finding has this severity or higher: info, low, medium, high, critical, "
                        "or 'never' (default: high)")
    p.add_argument("--rule", action="append", dest="only", metavar="ID", help="run only these rule IDs")
    p.add_argument("--skip", action="append", default=[], metavar="ID", help="skip these rule IDs")
    p.add_argument("--no-color", action="store_true", help="disable colored text output")
    p.add_argument("--list-rules", action="store_true", help="list available rules and exit")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def list_rules() -> str:
    lines = []
    for r in rules_mod.all_rules():
        lines.append("%s  %-8s  %s" % (r.id, r.severity.name.lower(), r.title))
        first = r.description.split("\n")[0] if r.description else ""
        if first:
            lines.append("    " + " ".join(r.description.split()))
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_rules:
        print(list_rules())
        return 0
    fail_on = None
    if args.fail_on.lower() != "never":
        try:
            fail_on = Severity.parse(args.fail_on)
        except ValueError as e:
            print("agent-config-audit: " + str(e), file=sys.stderr)
            return 2
    known = {r.id for r in rules_mod.all_rules()}
    unknown = [r for r in (args.only or []) + args.skip if r not in known]
    if unknown:
        print("agent-config-audit: unknown rule id(s): " + ", ".join(unknown), file=sys.stderr)
        return 2

    try:
        files = resolve_targets(args.paths or ["."], include_user=args.user)
    except FileNotFoundError as e:
        print("agent-config-audit: no such file or directory: %s" % e, file=sys.stderr)
        return 2

    findings, errors, servers = [], [], 0
    for path in files:
        try:
            cfg = load_file(path)
        except ConfigError as e:
            errors.append(str(e))
            continue
        servers += len(cfg.servers)
        findings += rules_mod.run(cfg, enabled=args.only, disabled=args.skip)

    if args.format == "json":
        out = report.to_json(findings, files, servers, errors)
    else:
        color = not args.no_color and not args.output and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        out = report.text(findings, files, servers, errors, color=color)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out + "\n")
    else:
        try:
            print(out)
        except UnicodeEncodeError:  # legacy Windows console code page
            sys.stdout.write(out.encode(sys.stdout.encoding or "ascii", "replace").decode(sys.stdout.encoding or "ascii") + "\n")

    if errors and not findings:
        return 2
    if fail_on is not None and any(f.severity >= fail_on for f in findings):
        return 1
    return 0
