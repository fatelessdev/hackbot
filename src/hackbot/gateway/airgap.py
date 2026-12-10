"""The bubblewrap command Daemon builds for an `hbSandbox`, for commands Daemon never sees.

An agent on Antigravity (agent 4 by default) runs its own tools on the host, so `hb build` sandboxes its builds itself
(`hackbot-implementation-spec.md` §3.7). It must give them exactly what Daemon gives agent 2's commands, or a proof
can pass for one agent and fail for the other: this mirrors `buildAirgapBwrapArgv` in Daemon's
`droid/src/sandbox/hackbotAirgapPolicy.ts`, and `tests/test_airgap.py` compares the two.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from hackbot.core.config import DEFAULT_GATEWAY_SOCKET_PATH
from hackbot.core.paths import CACHE, CACHE_ENV, SANDBOX_PATH, TOOLS

HB_SOCKET_PATH = DEFAULT_GATEWAY_SOCKET_PATH

SYSTEM_RO_BINDS = (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/ld.so.cache",
    "/etc/alternatives",
    "/etc/localtime",
)
NETWORK_RO_BINDS = ("/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/gai.conf")
OFFLINE_ENV = (
    ("CARGO_NET_OFFLINE", "true"),
    ("GOPROXY", "off"),
    ("FOUNDRY_OFFLINE", "true"),
    ("PIP_NO_INDEX", "1"),
    ("NPM_CONFIG_OFFLINE", "true"),
)


def system_binary(name: str) -> str:
    for d in ("/usr/bin", "/bin", "/usr/local/bin"):
        candidate = os.path.join(d, name)
        if os.path.exists(candidate):
            return candidate
    return name


def sandbox_socket_path(hb_sandbox: Mapping[str, Any] | None) -> str:
    """The gateway socket this sandbox binds and exposes as ``HB_SOCKET``.

    Defaults to the shared ``/run/hackbot/hb.sock``; a per-run/per-variant spec may override it with
    ``hbSandbox['socketPath']`` so an experiment worktree reaches its own isolated gateway instead of
    production's. The in-sandbox path equals the host path (``connect(2)`` needs the bound inode)."""
    return str((hb_sandbox or {}).get("socketPath") or HB_SOCKET_PATH)


def sandbox_environment(
    cap_token: str | None,
    allow_network: bool,
    *,
    session_id: str | None = None,
    session_title: str | None = None,
    cargo_target_dir: str | None = None,
    surface: str | None = None,
    socket_path: str = HB_SOCKET_PATH,
) -> list[tuple[str, str]]:
    env: list[tuple[str, str]] = [("PATH", SANDBOX_PATH), ("HOME", "/tmp"), ("HB_SOCKET", socket_path)]
    for name, value in (
        ("HB_CAP_TOKEN", cap_token),
        ("HB_SURFACE", surface),
        ("HB_SESSION_ID", session_id),
        ("HB_SESSION_TITLE", session_title),
    ):
        if value:
            env.append((name, value))
    env.extend(CACHE_ENV.items())
    if cargo_target_dir:
        env.append(("CARGO_TARGET_DIR", cargo_target_dir))
    if not allow_network:
        env.extend(OFFLINE_ENV)
    return env


def bwrap_argv(
    hb_sandbox: Mapping[str, Any] | None,
    cwd: str,
    command: Sequence[str],
    cap_token: str | None,
    *,
    session_id: str | None = None,
    session_title: str | None = None,
    extra_read_only: Sequence[str] = (),
    unit: str | None = None,
    properties: Sequence[str] = (),
    extra_env: Sequence[tuple[str, str]] = (),
) -> list[str]:
    """`systemd-run ... -- bwrap ... -- <command>` as Daemon runs an `Execute` for this sandbox. The gateway's own
    builds also name the scope (`unit`), set its limits from the start (`properties`) and add the caller's variables
    after the sandbox's (`extra_env`); left at their defaults, the command is Daemon's."""
    sb = dict(hb_sandbox or {})
    allow_network = sb.get("allowNetwork") is True
    argv: list[str] = []
    if sb.get("cgroupSlice"):
        argv += [system_binary("systemd-run"), "--user", "--scope", "--collect", "--quiet", f"--slice={sb['cgroupSlice']}", "--property=OOMPolicy=continue"]
        argv += ([f"--unit={unit}"] if unit else []) + [f"--property={p}" for p in properties] + ["--"]
    argv += [system_binary("bwrap"), "--unshare-all"]
    if allow_network:
        argv.append("--share-net")
    argv += ["--die-with-parent", "--new-session", "--clearenv", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for d in SYSTEM_RO_BINDS:
        argv += ["--ro-bind-try", d, d]
    if allow_network:
        for f in NETWORK_RO_BINDS:
            argv += ["--ro-bind-try", f, f]
    if sb.get("toolsDir"):
        argv += ["--ro-bind-try", str(sb["toolsDir"]), TOOLS]
    if sb.get("cacheDir"):
        Path(sb["cacheDir"]).mkdir(parents=True, exist_ok=True)
        argv += ["--bind" if allow_network else "--ro-bind", str(sb["cacheDir"]), CACHE]
    else:
        argv += ["--tmpfs", CACHE]
    argv += ["--symlink", f"{CACHE}/svm", "/tmp/.svm"]
    if sb.get("hostsFile"):
        argv += ["--ro-bind", str(sb["hostsFile"]), "/etc/hosts"]
    for f in extra_read_only:
        argv += ["--ro-bind", f, f]
    ro = [str(p) for p in sb.get("readOnlyRoots") or []]
    rw = [str(p) for p in sb.get("writableRoots") or []]
    if ro or rw:
        # A later mount hides an earlier one over the same path: outermost first (a stable sort, as in Daemon).
        mounts = [("--ro-bind", d) for d in ro] + [("--bind", d) for d in rw]
        mounts.sort(key=lambda m: len(os.path.abspath(m[1]).split(os.sep)))
        for flag, d in mounts:
            argv += [flag, d, d]
    else:
        argv += ["--bind", cwd, cwd]
    if sb.get("cargoTargetDir"):
        Path(sb["cargoTargetDir"]).mkdir(parents=True, exist_ok=True)
        argv += ["--bind", str(sb["cargoTargetDir"]), str(sb["cargoTargetDir"])]
    socket_path = sandbox_socket_path(sb)
    argv += ["--bind-try", socket_path, socket_path, "--chdir", cwd]
    for name, value in sandbox_environment(
        cap_token,
        allow_network,
        session_id=session_id,
        session_title=session_title,
        cargo_target_dir=sb.get("cargoTargetDir") or None,
        surface=sb.get("surface") or None,
        socket_path=socket_path,
    ):
        argv += ["--setenv", name, value]
    for name, value in extra_env:
        argv += ["--setenv", name, value]
    return argv + ["--", *command]


def find_token_file(start: Path) -> Path | None:
    """The nearest `.hb-token` at or above *start*: a host agent's work folder sits beside it."""
    for d in (start, *start.parents):
        candidate = d / ".hb-token"
        if candidate.is_file():
            return candidate
    return None
