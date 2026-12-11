"""Helpers to never print a secret in full, and to tell real values from references/placeholders."""
from __future__ import annotations

import re

_REFERENCE = re.compile(
    r"""^(
        \$\{[^}]+\}            # ${VAR}, ${env:VAR}, ${input:id}
      | \$[A-Za-z_][A-Za-z0-9_]*   # $VAR
      | %[A-Za-z_][A-Za-z0-9_]*%   # %VAR% (Windows)
      | \{\{[^}]+\}\}          # {{ template }}
      | op://\S+               # 1Password secret reference
    )$""",
    re.X,
)
_PLACEHOLDER = re.compile(
    r"^(<.*>|\[.*\]|x{3,}|\*{3,}|\.{3,}|changeme|change-me|todo|tbd|none|null|dummy|placeholder|redacted)$"
    r"|^(your|my|insert|enter|put)[-_ ]"
    r"|[-_ ](here|goes[-_ ]here)$"
    r"|placeholder",
    re.I,
)


def is_reference(value: str) -> bool:
    """True if the value points to a secret stored elsewhere instead of containing it."""
    v = value.strip()
    return bool(_REFERENCE.match(v)) or v.startswith("Bearer ${") or v.startswith("Bearer $")


def is_placeholder(value: str) -> bool:
    v = value.strip()
    return not v or bool(_PLACEHOLDER.search(v))


def is_literal_secret_value(value: str, min_len: int = 8) -> bool:
    v = value.strip()
    if v.lower().startswith("bearer "):
        v = v[7:].strip()
    return len(v) >= min_len and not is_reference(v) and not is_placeholder(v)


def redact(value: str) -> str:
    v = value.strip()
    if len(v) <= 8:
        return "****"
    return "%s...(%d chars)" % (v[:4], len(v))
