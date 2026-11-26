"""One cache per program: what hunters download and build lands here and later runs reuse it (ADR-0011).

Mounted at `/opt/hb-cache`: writable for `code`/`web3` hunters, through a throwaway overlay for Brake 1. Host
toolchains (`hb`, Foundry, the rustup proxies, a read-only Rust base) live in the tools folder, mounted read-only at
`/opt/hb-tools`; the Operator's own `~/.cargo`, `~/go`, `~/.foundry` and `~/.svm` are never mounted.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from hackbot.config import HackbotConfig
    from hackbot.store import HuntStore

CACHE = "/opt/hb-cache"
TOOLS = "/opt/hb-tools"
SUBDIRS = ("bin", "cargo", "gomod", "gobin", "gocache", "svm", "rustup/toolchains", "foundry", "pip", "uv", "npm", "zig", "gradle", "xdg")

# Inside the sandbox, every cache a toolchain knows how to move lives in the program cache.
CACHE_ENV = {
    "RUSTUP_HOME": f"{CACHE}/rustup",
    "CARGO_HOME": f"{CACHE}/cargo",
    "GOMODCACHE": f"{CACHE}/gomod",
    "GOBIN": f"{CACHE}/gobin",
    "GOCACHE": f"{CACHE}/gocache",
    "FOUNDRY_DIR": f"{CACHE}/foundry",
    "PIP_CACHE_DIR": f"{CACHE}/pip",
    "UV_CACHE_DIR": f"{CACHE}/uv",
    "NPM_CONFIG_CACHE": f"{CACHE}/npm",
    "ZIG_GLOBAL_CACHE_DIR": f"{CACHE}/zig",
    "GRADLE_USER_HOME": f"{CACHE}/gradle",
    "XDG_CACHE_HOME": f"{CACHE}/xdg",
}
# System and read-only tools first; what a hunter installed last, so it can never shadow `sh`, `cargo` or `hb`.
SANDBOX_PATH = ":".join(
    [f"{TOOLS}/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/sbin", "/sbin",
     f"{CACHE}/bin", f"{CACHE}/cargo/bin", f"{CACHE}/gobin", f"{CACHE}/foundry/bin"]
)


def program_cache_dir(var_dir: Path, program_id: str) -> Path:
    return var_dir / "program-caches" / program_id


def ensure_program_cache(cache_dir: Path, tools_dir: Path) -> Path:
    """Creates the cache's folders (an overlay's source must exist) and links the read-only Rust toolchains into its
    `rustup`, so `rustup` works there and a target's `rust-toolchain.toml` can still install another one."""
    for sub in SUBDIRS:
        (cache_dir / sub).mkdir(parents=True, exist_ok=True)
    base = tools_dir / "rustup"
    if (base / "toolchains").is_dir():
        for tc in (base / "toolchains").iterdir():
            link = cache_dir / "rustup" / "toolchains" / tc.name
            if not link.exists() and not link.is_symlink():
                os.symlink(f"{TOOLS}/rustup/toolchains/{tc.name}", link)
        settings = base / "settings.toml"
        if settings.is_file() and not (cache_dir / "rustup" / "settings.toml").exists():
            shutil.copyfile(settings, cache_dir / "rustup" / "settings.toml")
    return cache_dir


def _hostnames(entries: list[str]) -> set[str]:
    """Concrete host names from scope entries: URLs, `host:port`, `*.domain` (its bare domain); not IPs or ranges."""
    import ipaddress
    from urllib.parse import urlsplit

    out: set[str] = set()
    for raw in entries:
        entry = str(raw).strip().lower()
        if not entry:
            continue
        host = urlsplit(entry if "://" in entry else f"//{entry}").hostname or ""
        host = host.removeprefix("*.").strip(".")
        if not host or "*" in host or "/" in entry.split("://")[-1].split("/")[0]:
            continue
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        if "." in host:
            out.add(host)
    return out


BUILD_SLICE = "hackbot-builds.slice"


def work_path(cfg: "HackbotConfig", target_id: str, role: str) -> Path:
    """Agent 2, 3 or 4's fixed work folder for a target (spec §3.6); its parent holds a host agent's `.hb-token`."""
    return cfg.work_dir / f"{target_id}-{role}" / "target"


def role_sandbox(cfg: "HackbotConfig", store: "HuntStore", target_id: str, role: str) -> dict[str, object]:
    """Daemon's `hbSandbox` for a v7 role (spec §3.11): the target read-only for everyone; scouts write only the shared
    folder and have no network; agents 2, 3 and 4 also write their work folder, get the network on source targets,
    run each command in its own scope under `hackbot-builds.slice` and keep a warm Cargo build folder per role."""
    tgt = store.get_target(target_id)
    if tgt is None:
        raise KeyError(f"target {target_id} not found")
    agent = role in ("prover", "checker", "tiebreaker")
    out = run_sandbox(cfg, store, target_id, hunter=agent)
    out["readOnlyRoots"] = [str(tgt["source_path"])]
    out["writableRoots"] = [str(work_path(cfg, target_id, role)), str(tgt["shared_folder"])] if agent else [str(tgt["shared_folder"])]
    if agent:
        out["cgroupSlice"] = BUILD_SLICE
        out["cargoTargetDir"] = str(Path(str(out["cacheDir"])) / "targets" / role)
    return out


def run_sandbox(cfg: "HackbotConfig", store: "HuntStore", target_id: str, *, hunter: bool) -> dict[str, object]:
    """Daemon's `hbSandbox` for one run (ADR-0011). Network only for hunters on `code`/`web3` targets; every run gets its
    program's cache and the read-only tools folder; a program that also lists live hosts gets a hosts file pointing
    them nowhere, so a stray request fails at once and the agent uses `hb` (the gateway can't see what bypasses it)."""
    tgt = store.get_target(target_id)
    prog = store.get_program(str(tgt["program_id"])) if tgt else None
    program_id = str(prog["program_id"]) if prog else "_none"
    cache = ensure_program_cache(program_cache_dir(cfg.var_dir, program_id), Path(cfg.hb_tools_root))
    out: dict[str, object] = {
        "allowNetwork": bool(hunter and tgt and tgt["surface_type"] in ("code", "web3")),
        "cacheDir": str(cache),
        "toolsDir": str(cfg.hb_tools_root),
    }
    if prog:
        import json

        scope = json.loads(str(prog["scope_json"] or "{}"))
        names = _hostnames(list(scope.get("include") or []) + list(scope.get("exclude") or []))
        names |= _hostnames(store.read_twin_sidecar(str(prog["handle"]), "hosts"))
        if names:
            hosts = cfg.var_dir / "hosts" / f"{program_id}.hosts"
            hosts.parent.mkdir(parents=True, exist_ok=True)
            lines = ["127.0.0.1 localhost", "::1 localhost"] + [f"{ip} {n}" for n in sorted(names) for ip in ("0.0.0.0", "::")]
            hosts.write_text("\n".join(lines) + "\n", encoding="utf-8")
            out["hostsFile"] = str(hosts)
    return out
