"""Fills a source target's git submodules where the target lives, once, when it's added.

Agents read the target read-only and build in copies of it (`workcopy.refresh`), so a submodule nobody filled in
the target itself would be empty everywhere (arc-node's `forge-std`). A target folder can hold several
repositories, so every directory with a `.gitmodules` is filled, not only the top. Hooks and `ext::` transports
are off: the target's own git config never runs a command (ADR-0011).
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any


from hackbot.core.git_safe import git_env as _git_env

Runner = Callable[[list[str], Path], "tuple[int, str]"]
_ARGV = [
    "git",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.sshCommand=false",
    "-c", "core.askPass=false",
    "-c", "core.gitProxy=",
    "-c", "credential.helper=",
    "-c", "core.pager=cat",
    "-c", "protocol.allow=never",
    "-c", "protocol.ext.allow=never",
    "-c", "protocol.https.allow=always",
    "submodule", "update", "--init", "--recursive", "--checkout",
]
_SKIP_DIRS = {".git", "node_modules", "target", "dist", "build", "__pycache__", ".venv", "venv", "vendor", ".cargo", ".pytest_cache"}
_FORBIDDEN_EXACT_KEYS = frozenset({
    "core.fsmonitor",
    "core.sshcommand",
    "core.askpass",
    "core.gitproxy",
    "core.hookspath",
    "core.pager",
    "credential.helper",
    "include.path",
})


def _is_forbidden_config_entry(key: str, value: str) -> bool:
    """Return True if a git config key/value can execute host commands or include external config."""
    k = key.strip().lower()
    if k in _FORBIDDEN_EXACT_KEYS:
        return True
    if k.startswith("credential.") and k.endswith(".helper"):
        return True
    if k.startswith("includeif.") and k.endswith(".path") and k.count(".") >= 2:
        return True
    if k.startswith("filter.") and k.count(".") >= 2 and k.rsplit(".", 1)[1] in ("smudge", "clean", "process"):
        return True
    if k.startswith("remote.") and k.count(".") >= 2 and k.rsplit(".", 1)[1] in ("uploadpack", "receivepack"):
        return True
    if k.startswith("submodule.") and k.endswith(".update") and k.count(".") >= 2 and value.lstrip().startswith("!"):
        return True
    return False


def _collect_git_configs(repo_dir: Path) -> tuple[list[Path], str | None]:
    """Collect `.git/config`, `config.worktree`, `.git/modules/**/config`, and `.gitmodules` without following symlinks."""
    configs: list[Path] = []
    seen: set[Path] = set()

    def _add_file(p: Path) -> str | None:
        if p.is_symlink():
            return f"refused submodule init: symlinked git config {p}"
        if p.is_file():
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                configs.append(p)
        return None

    gitmodules = repo_dir / ".gitmodules"
    err = _add_file(gitmodules)
    if err:
        return [], err

    dot = repo_dir / ".git"
    if dot.is_symlink():
        return [], f"refused submodule init: symlinked .git at {dot}"
    if not dot.exists():
        return configs, None

    if dot.is_dir():
        gitdir = dot
    elif dot.is_file():
        try:
            text = dot.read_text(encoding="utf-8", errors="replace").strip()
        except OSError as exc:
            return [], f"refused submodule init: unreadable .git file {dot}: {exc}"
        if not text.startswith("gitdir:"):
            return [], f"refused submodule init: invalid .git file {dot}"
        gitdir = (repo_dir / text[len("gitdir:"):].strip()).resolve()
        if not gitdir.is_dir():
            return [], f"refused submodule init: missing gitdir {gitdir}"
    else:
        return [], f"refused submodule init: unsupported .git entry {dot}"

    dirs_to_scan = [gitdir]
    commondir_file = gitdir / "commondir"
    if commondir_file.is_symlink():
        return [], f"refused submodule init: symlinked commondir {commondir_file}"
    if commondir_file.is_file():
        try:
            common = (gitdir / commondir_file.read_text(encoding="utf-8").strip()).resolve()
        except OSError as exc:
            return [], f"refused submodule init: unreadable commondir {commondir_file}: {exc}"
        if common != gitdir.resolve():
            dirs_to_scan.append(common)

    for gdir in dirs_to_scan:
        for name in ("config", "config.worktree"):
            err = _add_file(gdir / name)
            if err:
                return [], err
        modules_dir = gdir / "modules"
        if modules_dir.is_symlink():
            return [], f"refused submodule init: symlinked modules dir {modules_dir}"
        if modules_dir.is_dir():
            for walk_root, dirnames, filenames in os.walk(modules_dir, followlinks=False):
                wpath = Path(walk_root)
                for dname in dirnames:
                    if (wpath / dname).is_symlink():
                        return [], f"refused submodule init: symlinked module dir {wpath / dname}"
                for fname in filenames:
                    if fname in ("config", "config.worktree"):
                        err = _add_file(wpath / fname)
                        if err:
                            return [], err
    return configs, None


def _inspect_config_file(cfg: Path) -> str | None:
    """Read a git config file without hooks or includes and fail closed on any unsafe key."""
    try:
        proc = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "config", "--no-includes", "--file", str(cfg), "--list", "-z"],
            capture_output=True,
            env=_git_env(),
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"refused submodule init: failed to inspect {cfg}: {exc}"
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()[-300:]
        return f"refused submodule init: failed to parse git config {cfg}: {err}"
    raw = proc.stdout.decode("utf-8", "replace")
    for entry in raw.split("\0"):
        if not entry:
            continue
        key, _, value = entry.partition("\n")
        if _is_forbidden_config_entry(key, value):
            return f"refused submodule init: unsafe git config key {key!r} in {cfg}"
    return None


def _validate_repo_configs(repo_dir: Path) -> str | None:
    configs, err = _collect_git_configs(repo_dir)
    if err:
        return err
    for cfg in configs:
        err = _inspect_config_file(cfg)
        if err:
            return err
    return None


def _run(argv: list[str], cwd: Path) -> tuple[int, str]:
    proc = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, env=_git_env(), timeout=1800, check=False)
    return proc.returncode, (proc.stderr or proc.stdout)[-400:]


def init_submodules(repo_root: Path, *, run: Runner = _run) -> list[dict[str, Any]]:
    """One entry per directory with a `.gitmodules`: its path, whether filling it worked, and why not."""
    done: list[dict[str, Any]] = []
    for dirpath, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith("."))
        if ".gitmodules" not in files:
            continue
        here = Path(dirpath)
        rel = here.relative_to(repo_root).as_posix()
        config_err = _validate_repo_configs(here)
        if config_err:
            done.append({"path": rel, "ok": False, "note": config_err})
            continue
        try:
            code, out = run(list(_ARGV), here)
        except (OSError, subprocess.TimeoutExpired) as exc:
            code, out = 1, str(exc)
        done.append({"path": rel, "ok": code == 0, "note": "" if code == 0 else out.strip()})
    return done
