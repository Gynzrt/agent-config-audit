"""Find MCP configuration files in a project tree or in the user's known client locations."""
from __future__ import annotations

import os
import sys
from typing import Iterable, List

# File names that are MCP configs wherever they appear in a repository.
PROJECT_FILES = {
    ".mcp.json",                    # Claude Code (project scope)
    "mcp.json",                     # .cursor/mcp.json, .vscode/mcp.json, generic
    "claude_desktop_config.json",
    "mcp_config.json",              # Windsurf
    "cline_mcp_settings.json",
}
# settings.json files only matter inside these folders (VS Code / Gemini CLI).
SETTINGS_DIRS = {".vscode", ".gemini"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", ".mypy_cache"}


def find_in_tree(root: str) -> List[str]:
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = os.path.basename(dirpath)
        for fn in sorted(filenames):
            if fn in PROJECT_FILES or (fn == "settings.json" and base in SETTINGS_DIRS):
                found.append(os.path.join(dirpath, fn))
    return found


def user_config_paths(home: str = None, platform: str = None, environ=None) -> List[str]:
    """Known per-user MCP config locations for the current OS (existing or not)."""
    home = home or os.path.expanduser("~")
    platform = platform or sys.platform
    environ = os.environ if environ is None else environ
    j = os.path.join
    paths = [
        j(home, ".claude.json"),                              # Claude Code
        j(home, ".cursor", "mcp.json"),                       # Cursor
        j(home, ".codeium", "windsurf", "mcp_config.json"),   # Windsurf
        j(home, ".gemini", "settings.json"),                  # Gemini CLI
    ]
    if platform.startswith("win"):
        appdata = environ.get("APPDATA") or j(home, "AppData", "Roaming")
        paths += [j(appdata, "Claude", "claude_desktop_config.json"),
                  j(appdata, "Code", "User", "settings.json"),
                  j(appdata, "Code", "User", "mcp.json")]
    elif platform == "darwin":
        sup = j(home, "Library", "Application Support")
        paths += [j(sup, "Claude", "claude_desktop_config.json"),
                  j(sup, "Code", "User", "settings.json"),
                  j(sup, "Code", "User", "mcp.json")]
    else:
        cfg = environ.get("XDG_CONFIG_HOME") or j(home, ".config")
        paths += [j(cfg, "Claude", "claude_desktop_config.json"),
                  j(cfg, "Code", "User", "settings.json"),
                  j(cfg, "Code", "User", "mcp.json")]
    return paths


def resolve_targets(targets: Iterable[str], include_user: bool = False) -> List[str]:
    files: List[str] = []
    for t in targets:
        if os.path.isdir(t):
            files += find_in_tree(t)
        elif os.path.isfile(t):
            files.append(t)
        else:
            raise FileNotFoundError(t)
    if include_user:
        files += [p for p in user_config_paths() if os.path.isfile(p)]
    seen, unique = set(), []
    for f in files:
        key = os.path.normcase(os.path.abspath(f))
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
