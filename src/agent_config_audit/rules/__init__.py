"""Rule registry. A rule is a function (ConfigFile, ServerSpec) -> iterable of Finding.

Rule ID ranges:
  ACA1xx  secrets & credentials
  ACA2xx  supply chain (what code gets executed)
  ACA3xx  transport / network exposure
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, List

from ..config import ConfigFile
from ..models import Finding, ServerSpec, Severity

RuleFunc = Callable[[ConfigFile, ServerSpec], Iterable[Finding]]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    func: RuleFunc
    description: str


REGISTRY: List[Rule] = []


def rule(rule_id: str, title: str, severity: Severity):
    def deco(func: RuleFunc) -> RuleFunc:
        if any(r.id == rule_id for r in REGISTRY):
            raise ValueError("duplicate rule id " + rule_id)
        REGISTRY.append(Rule(rule_id, title, severity, func, (func.__doc__ or "").strip()))
        return func
    return deco


def all_rules() -> List[Rule]:
    # import side effect registers the built-in rules
    from . import secrets, supply_chain, transport  # noqa: F401
    return sorted(REGISTRY, key=lambda r: r.id)


def run(cfg: ConfigFile, enabled: Iterable[str] = None, disabled: Iterable[str] = ()) -> List[Finding]:
    enabled_set = set(enabled) if enabled else None
    disabled_set = set(disabled)
    findings: List[Finding] = []
    for r in all_rules():
        if r.id in disabled_set or (enabled_set is not None and r.id not in enabled_set):
            continue
        for server in cfg.servers:
            findings.extend(r.func(cfg, server))
    return findings
