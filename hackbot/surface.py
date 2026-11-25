"""Unified SurfaceRunner abstraction and hardened Arch Linux bwrap environment builders."""

from __future__ import annotations

import os
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hackbot.config import HackbotConfig, NEUTRAL_CACHE_MOUNTS, get_config


@dataclass(slots=True)
class SurfaceExecResult:
    exit_code: int
    stdout: str
    stderr: str
    command: list[str]
    sandboxed: bool


def neutral_cache_env(cap_token: str, cfg: HackbotConfig | None = None) -> dict[str, str]:
    """Strict minimal environment allowlist passed inside hardened bwrap."""
    c = cfg or get_config()
    return {
        "PATH": "/opt/hb-cache/cargo/bin:/opt/hb-cache/foundry/bin:/opt/hb-cache/gobin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/tmp",
        "HB_SOCKET": str(c.gateway_socket_path),
        "HB_CAP_TOKEN": cap_token,
        "RUSTUP_HOME": "/opt/hb-cache/rustup",
        "CARGO_HOME": "/opt/hb-cache/cargo",
        "CARGO_NET_OFFLINE": "true",
        "GOMODCACHE": "/opt/hb-cache/gomod",
        "GOCACHE": "/tmp/go-cache",
        "GOPROXY": "off",
        "FOUNDRY_DIR": "/opt/hb-cache/foundry",
        "FOUNDRY_OFFLINE": "true",
    }


def build_bwrap_argv(
    inner_cmd: list[str],
    run_cwd: Path,
    cap_token: str,
    cfg: HackbotConfig | None = None,
    *,
    home_dir: Path | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Build hardened bubblewrap argv per hackbot-implementation-spec.md §4.4."""
    c = cfg or get_config()
    h = home_dir or Path.home()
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
    for sys_dir in ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ssl", "/etc/ca-certificates"):
        if Path(sys_dir).exists():
            argv.extend(["--ro-bind", sys_dir, sys_dir])

    for host_tilde, opt_mount, _env_key in NEUTRAL_CACHE_MOUNTS:
        rel = host_tilde.removeprefix("~/")
        host_path = h / rel
        if host_path.exists():
            argv.extend(["--ro-bind", str(host_path), opt_mount])
    # Offline forge reads its pre-fetched solc builds from $HOME/.svm (HOME=/tmp here).
    if (h / ".svm").is_dir():
        argv.extend(["--ro-bind", str(h / ".svm"), "/tmp/.svm"])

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
        timeout_s: float = 120.0,
    ) -> SurfaceExecResult:
        raise NotImplementedError

    def _exec_subprocess(
        self,
        cmd: list[str],
        cwd: Path,
        cap_token: str,
        *,
        use_bwrap: bool,
        timeout_s: float,
    ) -> SurfaceExecResult:
        if use_bwrap and os.name == "posix":
            argv, env = build_bwrap_argv(cmd, cwd, cap_token, self.config)
            run_env = env
        else:
            argv = cmd
            run_env = {**os.environ, **neutral_cache_env(cap_token, self.config)} if os.name == "posix" else os.environ.copy()
        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return SurfaceExecResult(
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            command=argv,
            sandboxed=bool(use_bwrap and os.name == "posix"),
        )


class CodeSurfaceRunner(SurfaceRunner):
    surface_type = "code"

    def run_verification_cmd(
        self,
        cmd: list[str],
        cwd: Path,
        cap_token: str,
        *,
        use_bwrap: bool = False,
        timeout_s: float = 120.0,
    ) -> SurfaceExecResult:
        return self._exec_subprocess(cmd, cwd, cap_token, use_bwrap=use_bwrap, timeout_s=timeout_s)


class Web3SurfaceRunner(SurfaceRunner):
    surface_type = "web3"

    def run_verification_cmd(
        self,
        cmd: list[str],
        cwd: Path,
        cap_token: str,
        *,
        use_bwrap: bool = False,
        timeout_s: float = 180.0,
    ) -> SurfaceExecResult:
        return self._exec_subprocess(cmd, cwd, cap_token, use_bwrap=use_bwrap, timeout_s=timeout_s)


class WebSurfaceRunner(SurfaceRunner):
    surface_type = "web"

    def run_verification_cmd(
        self,
        cmd: list[str],
        cwd: Path,
        cap_token: str,
        *,
        use_bwrap: bool = False,
        timeout_s: float = 120.0,
    ) -> SurfaceExecResult:
        return self._exec_subprocess(cmd, cwd, cap_token, use_bwrap=use_bwrap, timeout_s=timeout_s)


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
