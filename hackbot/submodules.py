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


Runner = Callable[[list[str], Path], "tuple[int, str]"]
_ARGV = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never", "submodule", "update", "--init", "--recursive"]
_SKIP_DIRS = {".git", "node_modules", "target", "dist", "build", "__pycache__", ".venv", "venv", "vendor", ".cargo", ".pytest_cache"}


def _run(argv: list[str], cwd: Path) -> tuple[int, str]:
    proc = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=1800, check=False)
    return proc.returncode, (proc.stderr or proc.stdout)[-400:]


def init_submodules(repo_root: Path, *, run: Runner = _run) -> list[dict[str, Any]]:
    """One entry per directory with a `.gitmodules`: its path, whether filling it worked, and why not."""
    done: list[dict[str, Any]] = []
    for dirpath, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith("."))
        if ".gitmodules" not in files:
            continue
        here = Path(dirpath)
        try:
            code, out = run(list(_ARGV), here)
        except (OSError, subprocess.TimeoutExpired) as exc:
            code, out = 1, str(exc)
        done.append({"path": here.relative_to(repo_root).as_posix(), "ok": code == 0, "note": "" if code == 0 else out.strip()})
    return done
