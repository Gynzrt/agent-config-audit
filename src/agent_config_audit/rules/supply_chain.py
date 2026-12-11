"""ACA2xx — the config downloads and runs code whose version is not pinned.

`npx -y some-server` fetches whatever version is newest at launch time. A compromised or typosquatted
release then runs with the agent's permissions on the next start - without any change to the config.
"""
from __future__ import annotations

import os
import re
from typing import Iterable, List, Optional

from ..config import ConfigFile
from ..models import Finding, ServerSpec, Severity
from . import rule

EXACT_VERSION = re.compile(r"^v?\d+\.\d+\.\d+([\-+][0-9A-Za-z.\-]+)?$")
LOCAL_PATH = re.compile(r"^(\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/]|~[\\/]|file:)|\.(m?js|cjs|ts|py)$", re.I)


def _base(cmd: Optional[str]) -> str:
    if not cmd:
        return ""
    b = os.path.basename(cmd.replace("\\", "/")).lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if b.endswith(ext):
            b = b[: -len(ext)]
    return b


def _argv(server: ServerSpec) -> List[str]:
    """command + args as one list; also handles commands written as a single string ("npx -y pkg")."""
    if server.command and " " in server.command.strip() and not server.args:
        return server.command.split()
    return ([server.command] if server.command else []) + list(server.args)


def split_npm_spec(spec: str):
    """'@scope/name@1.2.3' -> ('@scope/name', '1.2.3'); 'name' -> ('name', None)."""
    at = spec.rfind("@")
    if at > 0:
        return spec[:at], spec[at + 1:]
    return spec, None


def _npm_package(argv: List[str]) -> Optional[str]:
    """Package that npx/bunx/pnpm dlx/yarn dlx will fetch, or None."""
    i = 0
    tool = _base(argv[0])
    i = 1
    if tool in ("pnpm", "yarn", "bun") and len(argv) > 1 and argv[1] in ("dlx", "x"):
        i = 2
    elif tool not in ("npx", "bunx"):
        return None
    while i < len(argv):
        a = argv[i]
        if a in ("-p", "--package") and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith("--package="):
            return a.split("=", 1)[1]
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def _python_package(argv: List[str]) -> Optional[str]:
    tool = _base(argv[0])
    rest = argv[1:]
    if tool == "uv" and rest[:2] == ["tool", "run"]:
        rest, tool = rest[2:], "uvx"
    elif tool == "pipx" and rest[:1] == ["run"]:
        rest = rest[1:]
    elif tool != "uvx":
        return None
    i = 0
    while i < len(rest):
        a = rest[i]
        if a in ("--from", "--spec", "--with") and i + 1 < len(rest):
            return rest[i + 1]
        if a.startswith(("--from=", "--spec=")):
            return a.split("=", 1)[1]
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def _python_pinned(spec: str) -> bool:
    if "==" in spec:
        return EXACT_VERSION.match(spec.split("==", 1)[1].strip()) is not None
    if "@" in spec and not spec.startswith("git+"):
        return EXACT_VERSION.match(spec.rsplit("@", 1)[1]) is not None
    if spec.startswith("git+"):
        return re.search(r"@[0-9a-f]{40}$", spec) is not None   # pinned to a full commit
    return False


@rule("ACA201", "Unpinned package executed at launch", Severity.MEDIUM)
def unpinned_package(cfg: ConfigFile, server: ServerSpec) -> Iterable[Finding]:
    """The server is started with npx / bunx / pnpm dlx / yarn dlx / uvx / pipx run on a package without an exact
    version, so a new (possibly malicious) release is executed automatically."""
    argv = _argv(server)
    if not argv:
        return
    pkg = _npm_package(argv)
    ecosystem = "npm"
    if pkg is None:
        pkg = _python_package(argv)
        ecosystem = "PyPI"
    if not pkg or LOCAL_PATH.search(pkg):
        return
    if ecosystem == "npm":
        name, version = split_npm_spec(pkg)
        if version and EXACT_VERSION.match(version):
            return
        why = "no version" if not version else "version '%s' is not exact" % version
        fixed = "%s@<exact-version>" % name
    else:
        if _python_pinned(pkg):
            return
        name = re.split(r"[=<>~!@\[]", pkg, 1)[0]
        why = "no exact version"
        fixed = "%s==<exact-version>" % name
    yield Finding(
        rule_id="ACA201", title="Unpinned package executed at launch", severity=Severity.MEDIUM,
        message="Server '%s' runs %s package '%s' with %s; every launch may execute a different release."
                % (server.name, ecosystem, name, why),
        source=cfg.path, server=server.name, line=cfg.line_of(server.name, pkg),
        evidence=" ".join(argv)[:200],
        remediation="Pin an exact, reviewed version: '%s'." % fixed,
    )


DOCKER_VALUE_FLAGS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "--name", "-p", "--publish", "--network", "--net",
    "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform", "-l", "--label", "--cpus", "-m", "--memory",
    "--add-host", "--cap-add", "--cap-drop", "--device", "--pull", "--restart", "--security-opt", "--hostname", "-h",
    "--ulimit", "--tmpfs", "--shm-size", "--pids-limit", "--log-driver", "--log-opt", "--dns", "--gpus",
}


def docker_image(argv: List[str]) -> Optional[str]:
    if _base(argv[0]) not in ("docker", "podman", "nerdctl"):
        return None
    try:
        i = argv.index("run") + 1
    except ValueError:
        return None
    while i < len(argv):
        a = argv[i]
        if a in DOCKER_VALUE_FLAGS:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


@rule("ACA202", "Container image not pinned by digest", Severity.MEDIUM)
def unpinned_image(cfg: ConfigFile, server: ServerSpec) -> Iterable[Finding]:
    """The server runs a container image by mutable tag. Without '@sha256:<digest>' the registry decides what runs."""
    argv = _argv(server)
    image = docker_image(argv) if argv else None
    if not image or "@sha256:" in image:
        return
    last = image.rsplit("/", 1)[-1]
    tag = last.split(":", 1)[1] if ":" in last else None
    if tag is None or tag == "latest":
        sev, why = Severity.MEDIUM, "no tag (implicit 'latest')" if tag is None else "tag 'latest'"
    else:
        sev, why = Severity.LOW, "mutable tag '%s'" % tag
    yield Finding(
        rule_id="ACA202", title="Container image not pinned by digest", severity=sev,
        message="Server '%s' runs image '%s' with %s." % (server.name, image, why),
        source=cfg.path, server=server.name, line=cfg.line_of(server.name, image),
        evidence=" ".join(argv)[:200],
        remediation="Reference the image by digest: '%s@sha256:<digest>'." % image.split("@")[0],
    )
