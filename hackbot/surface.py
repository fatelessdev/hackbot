"""Unified SurfaceRunner abstraction and hardened Arch Linux bwrap environment builders."""

from __future__ import annotations

import os
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hackbot.cache import CACHE, CACHE_ENV, SANDBOX_PATH, TOOLS, ensure_program_cache
from hackbot.config import HackbotConfig, NEUTRAL_CACHE_MOUNTS, get_config


@dataclass(slots=True)
class SurfaceExecResult:
    exit_code: int
    stdout: str
    stderr: str
    command: list[str]
    sandboxed: bool
    stopped: str = ""  # "idle" (no output, no CPU) or "ceiling" (last-resort wall clock); "" when it ended itself


def neutral_cache_env(cap_token: str, cfg: HackbotConfig | None = None) -> dict[str, str]:
    """Brake 1's whole environment: offline, every cache in the program cache, writable `bin`s last on `PATH`."""
    c = cfg or get_config()
    return {
        "PATH": SANDBOX_PATH,
        "HOME": "/tmp",
        "HB_SOCKET": str(c.gateway_socket_path),
        "HB_CAP_TOKEN": cap_token,
        **CACHE_ENV,
        "CARGO_NET_OFFLINE": "true",
        "GOPROXY": "off",
        "FOUNDRY_OFFLINE": "true",
        "PIP_NO_INDEX": "1",
        "NPM_CONFIG_OFFLINE": "true",
    }


def build_bwrap_argv(
    inner_cmd: list[str],
    run_cwd: Path,
    cap_token: str,
    cfg: HackbotConfig | None = None,
    *,
    home_dir: Path | None = None,
    cache_dir: Path | None = None,
    tools_dir: Path | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Brake 1's sandbox (ADR-0011): no network, read-only host tools at `/opt/hb-tools`, the program cache at
    `/opt/hb-cache` through a throwaway overlay (what a command writes there is gone when it ends), and nothing from
    the Operator's home. *home_dir* is unused: kept so callers that pass it don't break."""
    c = cfg or get_config()
    tools = tools_dir or c.hb_tools_root
    argv: list[str] = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]
    for sys_dir in ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ssl", "/etc/ca-certificates", "/etc/ld.so.cache", "/etc/alternatives", "/etc/localtime"):
        if Path(sys_dir).exists():
            argv.extend(["--ro-bind", sys_dir, sys_dir])
    if Path(tools).is_dir():
        argv.extend(["--ro-bind", str(tools), TOOLS])
    if cache_dir is not None:
        ensure_program_cache(cache_dir, Path(tools))
        argv.extend(["--overlay-src", str(cache_dir), "--tmp-overlay", CACHE])
    else:
        argv.extend(["--tmpfs", CACHE])
    # Foundry looks for solc in $HOME/.svm (HOME=/tmp): point it at the cache's.
    argv.extend(["--symlink", f"{CACHE}/svm", "/tmp/.svm"])

    sock_str = str(c.gateway_socket_path)
    # RW bind required: Linux connect() on AF_UNIX requires W_OK on socket inode (--ro-bind triggers EROFS)
    argv.extend(["--bind-try", sock_str, sock_str])
    cwd_str = str(run_cwd.resolve())
    argv.extend(["--bind", cwd_str, cwd_str, "--chdir", cwd_str])

    env = neutral_cache_env(cap_token, c)
    for k, v in env.items():
        argv.extend(["--setenv", k, v])

    argv.append("--")
    argv.extend(inner_cmd)
    return argv, env


class SurfaceRunner(ABC):
    """Shared execution interface across code, web3, and live multi-actor web targets."""

    surface_type: str
    cache_dir: Path | None = None  # the claim's program cache, set by Brake 1 (ADR-0011)

    def __init__(self, config: HackbotConfig | None = None) -> None:
        self.config = config or get_config()

    @abstractmethod
    def run_verification_cmd(
        self,
        cmd: list[str],
        cwd: Path,
        cap_token: str,
        *,
        use_bwrap: bool = False,
        idle_s: float | None = None,
        ceiling_s: float | None = None,
    ) -> SurfaceExecResult:
        raise NotImplementedError

    def _exec_subprocess(
        self,
        cmd: list[str],
        cwd: Path,
        cap_token: str,
        *,
        use_bwrap: bool,
        idle_s: float,
        ceiling_s: float,
    ) -> SurfaceExecResult:
        if use_bwrap and os.name == "posix":
            argv, env = build_bwrap_argv(cmd, cwd, cap_token, self.config, cache_dir=self.cache_dir)
            run_env = env
        else:
            argv = cmd
            run_env = {**os.environ, **neutral_cache_env(cap_token, self.config)} if os.name == "posix" else os.environ.copy()
        code, out, err, stopped = run_watched(argv, cwd, run_env, idle_s=idle_s, ceiling_s=ceiling_s)
        return SurfaceExecResult(
            exit_code=code,
            stdout=out,
            stderr=err,
            command=argv,
            sandboxed=bool(use_bwrap and os.name == "posix"),
            stopped=stopped,
        )

    def _limits(self, idle_s: float | None, ceiling_s: float | None) -> tuple[float, float]:
        web = self.surface_type == "web"
        return (
            idle_s if idle_s is not None else (self.config.brake1_idle_s_web if web else self.config.brake1_idle_s_code),
            ceiling_s if ceiling_s is not None else (self.config.brake1_ceiling_s_web if web else self.config.brake1_ceiling_s_code),
        )


def _tree_cpu(root: int) -> float:
    """CPU-seconds used by *root* and everything under it (bwrap starts its own session, so not one process group)."""
    kids: dict[int, list[int]] = {}
    cpu: dict[int, float] = {}
    tick = os.sysconf("SC_CLK_TCK")
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat", encoding="utf-8") as fh:
                rest = fh.read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        pid = int(d)
        kids.setdefault(int(rest[1]), []).append(pid)
        cpu[pid] = (int(rest[11]) + int(rest[12])) / tick
    total, todo = 0.0, [root]
    while todo:
        pid = todo.pop()
        total += cpu.get(pid, 0.0)
        todo.extend(kids.get(pid, []))
    return total


def run_cpu(folder: Path, token_hash: str) -> float:
    """CPU-seconds used right now by this user's processes that belong to one run: its folder on their command line,
    or its capability token in their environment (bwrap passes `HB_CAP_TOKEN` in; children inherit it)."""
    from hackbot.util import hash_cap_token

    me, tick, total = os.getuid(), os.sysconf("SC_CLK_TCK"), 0.0
    needle = str(folder).encode()
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            if os.stat(f"/proc/{d}").st_uid != me:
                continue
            with open(f"/proc/{d}/cmdline", "rb") as fh:
                mine = needle in fh.read()
            if not mine and token_hash:
                with open(f"/proc/{d}/environ", "rb") as fh:
                    for var in fh.read().split(b"\0"):
                        if var.startswith(b"HB_CAP_TOKEN="):
                            mine = hash_cap_token(var[13:].decode("utf-8", "replace")) == token_hash
                            break
            if mine:
                with open(f"/proc/{d}/stat", encoding="utf-8") as fh:
                    rest = fh.read().rsplit(")", 1)[1].split()
                total += (int(rest[11]) + int(rest[12])) / tick
        except OSError:
            continue
    return total


def _kill_tree(root: int) -> None:
    import signal

    pids, todo = [], [root]
    kids: dict[int, list[int]] = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                with open(f"/proc/{d}/stat", encoding="utf-8") as fh:
                    kids.setdefault(int(fh.read().rsplit(")", 1)[1].split()[1]), []).append(int(d))
            except OSError:
                pass
    while todo:
        pid = todo.pop()
        pids.append(pid)
        todo.extend(kids.get(pid, []))
    for pid in reversed(pids):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def run_watched(
    argv: list[str], cwd: Path, env: dict[str, str], *, idle_s: float, ceiling_s: float, poll_s: float = 0.25
) -> tuple[int, str, str, str]:
    """Runs *argv* until it ends, or until it has written nothing and used under 0.2 CPU-seconds for *idle_s*
    (stuck), or until *ceiling_s* has passed however busy it is (a last resort). An honest slow build keeps going.
    Returns (exit code, stdout, stderr, why it was stopped or "")."""
    import threading
    import time

    proc = subprocess.Popen(argv, cwd=str(cwd), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    chunks: dict[str, list[bytes]] = {"out": [], "err": []}
    heard = [time.monotonic()]

    def pump(stream: Any, key: str) -> None:
        for data in iter(lambda: stream.read1(65536), b""):
            chunks[key].append(data)
            heard[0] = time.monotonic()

    threads = [threading.Thread(target=pump, args=(proc.stdout, "out"), daemon=True), threading.Thread(target=pump, args=(proc.stderr, "err"), daemon=True)]
    for t in threads:
        t.start()
    start = time.monotonic()
    busy_at, busy_cpu, stopped = start, 0.0, ""
    while proc.poll() is None:
        time.sleep(poll_s)
        now = time.monotonic()
        cpu = _tree_cpu(proc.pid) if os.name == "posix" else busy_cpu
        if cpu - busy_cpu >= 0.2:
            busy_at, busy_cpu = now, cpu
        if now - start >= ceiling_s:
            stopped = "ceiling"
        elif now - max(heard[0], busy_at) >= idle_s:
            stopped = "idle"
        if stopped:
            _kill_tree(proc.pid)
            break
    code = proc.wait()
    for t in threads:
        t.join(timeout=5)
    out = b"".join(chunks["out"]).decode("utf-8", "replace")
    err = b"".join(chunks["err"]).decode("utf-8", "replace")
    return (code if not stopped else (code or -9)), out, err, stopped


class CodeSurfaceRunner(SurfaceRunner):
    surface_type = "code"

    def run_verification_cmd(
        self,
        cmd: list[str],
        cwd: Path,
        cap_token: str,
        *,
        use_bwrap: bool = False,
        idle_s: float | None = None,
        ceiling_s: float | None = None,
    ) -> SurfaceExecResult:
        idle, ceiling = self._limits(idle_s, ceiling_s)
        return self._exec_subprocess(cmd, cwd, cap_token, use_bwrap=use_bwrap, idle_s=idle, ceiling_s=ceiling)


class Web3SurfaceRunner(SurfaceRunner):
    surface_type = "web3"

    def run_verification_cmd(
        self,
        cmd: list[str],
        cwd: Path,
        cap_token: str,
        *,
        use_bwrap: bool = False,
        idle_s: float | None = None,
        ceiling_s: float | None = None,
    ) -> SurfaceExecResult:
        idle, ceiling = self._limits(idle_s, ceiling_s)
        return self._exec_subprocess(cmd, cwd, cap_token, use_bwrap=use_bwrap, idle_s=idle, ceiling_s=ceiling)


class WebSurfaceRunner(SurfaceRunner):
    surface_type = "web"

    def run_verification_cmd(
        self,
        cmd: list[str],
        cwd: Path,
        cap_token: str,
        *,
        use_bwrap: bool = False,
        idle_s: float | None = None,
        ceiling_s: float | None = None,
    ) -> SurfaceExecResult:
        idle, ceiling = self._limits(idle_s, ceiling_s)
        return self._exec_subprocess(cmd, cwd, cap_token, use_bwrap=use_bwrap, idle_s=idle, ceiling_s=ceiling)


def get_surface_runner(surface_type: str, config: HackbotConfig | None = None) -> SurfaceRunner:
    mapping: dict[str, type[SurfaceRunner]] = {
        "code": CodeSurfaceRunner,
        "web3": Web3SurfaceRunner,
        "web": WebSurfaceRunner,
    }
    cls = mapping.get(surface_type)
    if cls is None:
        raise ValueError(f"unsupported surface_type: {surface_type!r}")
    return cls(config)
