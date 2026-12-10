"""Surface-agnostic sandbox paths, work/notes folders, and program cache helpers (Hackbot v8)."""

from __future__ import annotations

import ipaddress
import os
import shutil
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

CACHE = "/opt/hb-cache"
TOOLS = "/opt/hb-tools"
BUILD_SLICE = "hackbot-builds.slice"
SUBDIRS = (
    "bin",
    "cargo",
    "gomod",
    "gobin",
    "gocache",
    "svm",
    "rustup/toolchains",
    "foundry",
    "pip",
    "uv",
    "npm",
    "zig",
    "gradle",
    "xdg",
)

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

SANDBOX_PATH = ":".join(
    [
        f"{TOOLS}/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/local/sbin",
        "/usr/sbin",
        "/sbin",
        f"{CACHE}/bin",
        f"{CACHE}/cargo/bin",
        f"{CACHE}/gobin",
        f"{CACHE}/foundry/bin",
    ]
)


def program_cache_dir(var_dir: Path, program_id: str) -> Path:
    return var_dir / "program-caches" / program_id


def build_targets_dir(var_dir: Path, program_id: str) -> Path:
    return var_dir / "build-targets" / program_id


def role_cache_dir(var_dir: Path, program_id: str, role: str) -> Path:
    return build_targets_dir(var_dir, program_id) / f"{role}-cache"


def ensure_program_cache(cache_dir: Path, tools_dir: Path) -> Path:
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


def work_path(cfg: "HackbotConfig", target_id: str, role: str) -> Path:
    return cfg.work_dir / f"{target_id}-{role}" / "target"


def notes_path(cfg: "HackbotConfig", target_id: str, role: str) -> Path:
    return cfg.work_dir / target_id / "notes" / role


def droid_session_slug_dir(cfg: "HackbotConfig", target_id: str, role: str) -> Path | None:
    """Return ``<droid_sessions_dir>/<cwd-slug>`` for the target/role notes dir when it exists."""
    try:
        npath = notes_path(cfg, target_id, role)
        slug = str(npath).replace("/", "-")
        cand = cfg.droid_sessions_dir / slug
        return cand if cand.is_dir() else None
    except Exception:
        return None


def find_droid_session_file(
    sessions_root: Path,
    filename: str,
    *,
    expected_slug_dir: Path | None = None,
) -> Path | None:
    """Resolve an exact filename under *sessions_root* without glob/rglob wildcard expansion.

    Checks *expected_slug_dir* first when supplied, then walks *sessions_root* matching exact
    basenames. Returns ``None`` if *filename* contains path separators or does not exist.
    """
    if not filename or "/" in filename or "\\" in filename or filename in (".", ".."):
        return None
    if expected_slug_dir is not None:
        try:
            direct = expected_slug_dir / filename
            if direct.is_file():
                return direct
        except OSError:
            pass
    try:
        if not sessions_root.is_dir():
            return None
        for dirpath, _dirnames, filenames in os.walk(sessions_root):
            if filename in filenames:
                cand = Path(dirpath) / filename
                if cand.is_file():
                    return cand
    except OSError:
        return None
    return None


def run_token_file(cfg: "HackbotConfig", target_id: str, role: str, run_id: str | None = None) -> Path:
    """Host-agent `.hb-token` location; per-`run_id` isolation for concurrent final_gate runs (§3.7 #4)."""
    if run_id and role in ("final_gate",):
        return cfg.work_dir / target_id / role / run_id / ".hb-token"
    return work_path(cfg, target_id, role).parent / ".hb-token"


def program_of(store: "HuntStore", target_id: str) -> str:
    tgt = store.get_target(target_id)
    prog = store.get_program(str(tgt["program_id"])) if tgt else None
    return str(prog["program_id"]) if prog else "_none"


def _hostnames(entries: list[str]) -> set[str]:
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


def run_sandbox(cfg: "HackbotConfig", store: "HuntStore", target_id: str, *, hunter: bool) -> dict[str, object]:
    """Base `hbSandbox` dictionary passed to Droid's `hackbot-airgap` profile."""
    from hackbot.core.util import safe_json_loads

    tgt = store.get_target(target_id)
    prog = store.get_program(str(tgt["program_id"])) if tgt else None
    program_id = program_of(store, target_id)
    surface = str(tgt["surface_type"]) if tgt else "code"
    cache = ensure_program_cache(program_cache_dir(cfg.var_dir, program_id), Path(cfg.hb_tools_root))
    out: dict[str, object] = {
        "allowNetwork": bool(hunter and surface in ("code", "web3")),
        "cacheDir": str(cache),
        "toolsDir": str(cfg.hb_tools_root),
        "surface": surface,
    }
    if prog:
        scope = safe_json_loads(prog["scope_json"], {})
        hosts = sorted(_hostnames(list(scope.get("in_scope") or []) + list(scope.get("out_of_scope") or [])))
        if hosts:
            hosts_dir = cfg.var_dir / "sandbox-hosts"
            hosts_dir.mkdir(parents=True, exist_ok=True)
            hf = hosts_dir / f"{program_id}.hosts"
            lines = ["127.0.0.1 localhost", "::1 localhost", *(f"0.0.0.0 {h}" for h in hosts)]
            text = "\n".join(lines) + "\n"
            if not hf.exists() or hf.read_text(encoding="utf-8") != text:
                hf.write_text(text, encoding="utf-8")
            out["hostsFile"] = str(hf)
    return out
