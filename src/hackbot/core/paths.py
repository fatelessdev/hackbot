"""Surface-agnostic sandbox paths, work/notes folders, and program cache helpers (Hackbot v8)."""

from __future__ import annotations

import errno
import ipaddress
import logging
import os
import shutil
import stat
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

log = logging.getLogger(__name__)

_HAS_POSIX_NOFOLLOW: bool = hasattr(os, "O_NOFOLLOW") and (os.open in getattr(os, "supports_dir_fd", set()))
_O_CLOEXEC: int = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY: int = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)


class SafePathError(PermissionError):
    """Raised when a host-side path escapes its allowed root or traverses a symlink."""


def _normalize_rel_parts(root: Path, rel_or_dest: Path | str, *, allow_root: bool = False) -> tuple[Path, tuple[str, ...]]:
    """Resolve ``root`` strictly and return ``(root_resolved, rel_parts)`` strictly inside ``root``.

    Rejects NUL bytes, ``..`` traversal components, and absolute paths outside ``root``.
    """
    raw_str = os.fspath(rel_or_dest)
    if "\x00" in raw_str:
        log.warning("security: refusing path with NUL byte under root=%s", root)
        raise SafePathError(f"path contains NUL byte: {rel_or_dest!r}")

    try:
        root_resolved = Path(root).resolve(strict=True)
    except OSError as exc:
        log.warning("security: safe write root does not exist or is invalid: root=%s err=%s", root, exc)
        raise SafePathError(f"root directory is not accessible: {root}") from exc
    if not root_resolved.is_dir():
        log.warning("security: safe write root is not a directory: root=%s", root_resolved)
        raise SafePathError(f"root is not a directory: {root_resolved}")

    candidate = Path(raw_str)
    if candidate.is_absolute():
        rel: Path | None = None
        for base in (Path(root), root_resolved):
            try:
                rel = candidate.relative_to(base)
                break
            except ValueError:
                continue
        if rel is None:
            log.warning("security: refusing path outside root: dest=%s root=%s", candidate, root_resolved)
            raise SafePathError(f"path {candidate} escapes root {root_resolved}")
    else:
        rel = candidate

    parts: list[str] = []
    for part in rel.parts:
        if part in ("", "."):
            continue
        if part == ".." or "/" in part or "\\" in part:
            log.warning("security: refusing traversal component %r in path=%s root=%s", part, rel_or_dest, root_resolved)
            raise SafePathError(f"path traversal component {part!r} not allowed under {root_resolved}")
        parts.append(part)

    if not parts and not allow_root:
        log.warning("security: refusing empty relative path targeting root=%s", root_resolved)
        raise SafePathError(f"path {rel_or_dest!r} targets root directory {root_resolved}")

    return root_resolved, tuple(parts)


def _walk_dirfd(root_resolved: Path, dir_parts: tuple[str, ...], *, create: bool) -> int:
    """Open ``root_resolved`` and walk ``dir_parts`` component-by-component with ``dir_fd`` + ``O_NOFOLLOW``."""
    cur_fd = os.open(root_resolved, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        for part in dir_parts:
            try:
                next_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        log.warning("security: refusing symlink/non-dir component %r under %s", part, root_resolved)
                        raise SafePathError(f"refusing to traverse symlink or non-directory {part!r} under {root_resolved}") from exc
                    raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    log.warning("security: refusing symlink/non-dir component %r under %s", part, root_resolved)
                    raise SafePathError(f"refusing to traverse symlink or non-directory {part!r} under {root_resolved}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _walk_fallback(root_resolved: Path, dir_parts: tuple[str, ...], *, create: bool) -> Path:
    """Non-POSIX fallback when ``O_NOFOLLOW`` / ``dir_fd`` is unavailable."""
    cur = root_resolved
    for part in dir_parts:
        cur = cur / part
        if cur.is_symlink():
            log.warning("security: refusing symlink component %s under %s", cur, root_resolved)
            raise SafePathError(f"refusing to traverse symlink {cur} under {root_resolved}")
        if not cur.exists():
            if not create:
                raise FileNotFoundError(str(cur))
            cur.mkdir(exist_ok=True)
        elif not cur.is_dir():
            log.warning("security: refusing non-directory component %s under %s", cur, root_resolved)
            raise SafePathError(f"non-directory component {cur} under {root_resolved}")
        if cur.is_symlink() or not cur.resolve().is_relative_to(root_resolved):
            log.warning("security: directory %s escaped root %s", cur, root_resolved)
            raise SafePathError(f"directory {cur} escapes root {root_resolved}")
    return cur


def safe_mkdir(root: Path, rel_or_dest: Path | str) -> Path:
    """Create directory ``rel_or_dest`` strictly under ``root`` without following symlinks."""
    root_resolved, parts = _normalize_rel_parts(root, rel_or_dest, allow_root=True)
    if not parts:
        return root_resolved
    if _HAS_POSIX_NOFOLLOW:
        fd = _walk_dirfd(root_resolved, parts, create=True)
        os.close(fd)
        return root_resolved.joinpath(*parts)
    return _walk_fallback(root_resolved, parts, create=True)


def safe_check_existing_path(root: Path, rel_or_dest: Path | str) -> Path:
    """Verify an existing file or directory ``rel_or_dest`` stays strictly under ``root`` with zero symlinks."""
    root_resolved, parts = _normalize_rel_parts(root, rel_or_dest, allow_root=True)
    if not parts:
        return root_resolved
    if _HAS_POSIX_NOFOLLOW:
        parent_fd = _walk_dirfd(root_resolved, parts[:-1], create=False)
        try:
            name = parts[-1]
            try:
                st = os.lstat(name, dir_fd=parent_fd)
            except FileNotFoundError:
                raise
            if stat.S_ISLNK(st.st_mode):
                log.warning("security: refusing symlink path %s under %s", rel_or_dest, root_resolved)
                raise SafePathError(f"refusing symlink path {rel_or_dest} under {root_resolved}")
            if stat.S_ISDIR(st.st_mode):
                fd = os.open(name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=parent_fd)
                os.close(fd)
            elif stat.S_ISREG(st.st_mode):
                fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=parent_fd)
                os.close(fd)
            else:
                log.warning("security: refusing special file %s under %s", rel_or_dest, root_resolved)
                raise SafePathError(f"refusing non-regular path {rel_or_dest} under {root_resolved}")
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                log.warning("security: refusing symlink path %s under %s", rel_or_dest, root_resolved)
                raise SafePathError(f"refusing symlink path {rel_or_dest} under {root_resolved}") from exc
            raise
        finally:
            os.close(parent_fd)
        return root_resolved.joinpath(*parts)

    parent = _walk_fallback(root_resolved, parts[:-1], create=False)
    target = parent / parts[-1]
    if target.is_symlink():
        log.warning("security: refusing symlink path %s under %s", target, root_resolved)
        raise SafePathError(f"refusing symlink path {target} under {root_resolved}")
    if not target.exists():
        raise FileNotFoundError(str(target))
    if not target.resolve().is_relative_to(root_resolved):
        log.warning("security: path %s escaped root %s", target, root_resolved)
        raise SafePathError(f"path {target} escapes root {root_resolved}")
    return target


def safe_write_bytes(root: Path, rel_or_dest: Path | str, data: bytes, *, mode: int = 0o600) -> Path:
    """Write ``data`` to ``rel_or_dest`` strictly inside ``root``, rejecting any symlink component."""
    root_resolved, parts = _normalize_rel_parts(root, rel_or_dest, allow_root=False)
    parent_parts, filename = parts[:-1], parts[-1]
    final_path = root_resolved.joinpath(*parts)

    if _HAS_POSIX_NOFOLLOW:
        parent_fd = _walk_dirfd(root_resolved, parent_parts, create=True)
        try:
            try:
                fd = os.open(
                    filename,
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW | _O_CLOEXEC,
                    mode,
                    dir_fd=parent_fd,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    log.warning("security: refusing to write through symlink %s under %s", final_path, root_resolved)
                    raise SafePathError(f"refusing to write through symlink: {final_path}") from exc
                raise
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    log.warning("security: refusing to write to non-regular file %s", final_path)
                    raise SafePathError(f"refusing to write to non-regular file: {final_path}")
            except Exception:
                os.close(fd)
                raise
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        finally:
            os.close(parent_fd)
        return final_path

    parent = _walk_fallback(root_resolved, parent_parts, create=True)
    target = parent / filename
    if target.is_symlink():
        log.warning("security: refusing to write through symlink %s under %s", target, root_resolved)
        raise SafePathError(f"refusing to write through symlink: {target}")
    if target.exists() and not target.resolve().is_relative_to(root_resolved):
        log.warning("security: write target %s escaped root %s", target, root_resolved)
        raise SafePathError(f"write target {target} escapes root {root_resolved}")
    target.write_bytes(data)
    return target


def safe_write_text(
    root: Path,
    rel_or_dest: Path | str,
    text: str,
    *,
    encoding: str = "utf-8",
    errors: str = "strict",
    mode: int = 0o600,
) -> Path:
    """Write ``text`` to ``rel_or_dest`` strictly inside ``root``, rejecting any symlink component."""
    return safe_write_bytes(root, rel_or_dest, text.encode(encoding, errors=errors), mode=mode)


def _open_read_fd_under_root(root: Path, rel_or_dest: Path | str) -> int:
    root_resolved, parts = _normalize_rel_parts(root, rel_or_dest, allow_root=False)
    parent_parts, filename = parts[:-1], parts[-1]
    final_path = root_resolved.joinpath(*parts)
    parent_fd = _walk_dirfd(root_resolved, parent_parts, create=False)
    try:
        try:
            fd = os.open(filename, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                log.warning("security: refusing to read through symlink %s under %s", final_path, root_resolved)
                raise SafePathError(f"refusing to read through symlink: {final_path}") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                log.warning("security: refusing to read non-regular file %s", final_path)
                raise SafePathError(f"refusing to read non-regular file: {final_path}")
        except Exception:
            os.close(fd)
            raise
        return fd
    finally:
        os.close(parent_fd)


def safe_read_text(
    root: Path,
    rel_or_dest: Path | str,
    *,
    encoding: str = "utf-8",
    errors: str = "strict",
) -> str:
    """Read text from ``rel_or_dest`` strictly inside ``root``, rejecting any symlink component."""
    if _HAS_POSIX_NOFOLLOW:
        fd = _open_read_fd_under_root(root, rel_or_dest)
        with os.fdopen(fd, "rb") as fh:
            return fh.read().decode(encoding, errors=errors)

    root_resolved, parts = _normalize_rel_parts(root, rel_or_dest, allow_root=False)
    parent = _walk_fallback(root_resolved, parts[:-1], create=False)
    target = parent / parts[-1]
    if target.is_symlink():
        log.warning("security: refusing to read through symlink %s under %s", target, root_resolved)
        raise SafePathError(f"refusing to read through symlink: {target}")
    if not target.resolve(strict=True).is_relative_to(root_resolved):
        log.warning("security: read target %s escaped root %s", target, root_resolved)
        raise SafePathError(f"read target {target} escapes root {root_resolved}")
    return target.read_text(encoding=encoding, errors=errors)


def safe_copy_file(
    root: Path,
    src: Path,
    dest: Path,
    *,
    src_root: Path | None = None,
    mode: int = 0o600,
) -> Path:
    """Copy regular file ``src`` to ``dest`` strictly inside ``root`` without following symlinks."""
    root_resolved, parts = _normalize_rel_parts(root, dest, allow_root=False)
    parent_parts, filename = parts[:-1], parts[-1]
    final_path = root_resolved.joinpath(*parts)

    if _HAS_POSIX_NOFOLLOW:
        if src_root is not None:
            src_fd = _open_read_fd_under_root(src_root, src)
        else:
            try:
                src_fd = os.open(src, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    log.warning("security: refusing to copy from symlink source %s", src)
                    raise SafePathError(f"refusing to copy from symlink source: {src}") from exc
                raise
            try:
                if not stat.S_ISREG(os.fstat(src_fd).st_mode):
                    log.warning("security: refusing to copy non-regular source %s", src)
                    raise SafePathError(f"refusing to copy non-regular source: {src}")
            except Exception:
                os.close(src_fd)
                raise

        try:
            parent_fd = _walk_dirfd(root_resolved, parent_parts, create=True)
            try:
                try:
                    dst_fd = os.open(
                        filename,
                        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW | _O_CLOEXEC,
                        mode,
                        dir_fd=parent_fd,
                    )
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        log.warning("security: refusing to copy into symlink destination %s under %s", final_path, root_resolved)
                        raise SafePathError(f"refusing to write through symlink: {final_path}") from exc
                    raise
                try:
                    if not stat.S_ISREG(os.fstat(dst_fd).st_mode):
                        log.warning("security: refusing to copy to non-regular destination %s", final_path)
                        raise SafePathError(f"refusing to write to non-regular file: {final_path}")
                except Exception:
                    os.close(dst_fd)
                    raise
                with os.fdopen(src_fd, "rb") as src_fh, os.fdopen(dst_fd, "wb") as dst_fh:
                    src_fd = -1  # owned by src_fh now
                    shutil.copyfileobj(src_fh, dst_fh)
            finally:
                os.close(parent_fd)
        finally:
            if src_fd >= 0:
                os.close(src_fd)
        return final_path

    if src_root is not None:
        src_root_res, src_parts = _normalize_rel_parts(src_root, src, allow_root=False)
        src_parent = _walk_fallback(src_root_res, src_parts[:-1], create=False)
        src_path = src_parent / src_parts[-1]
        if src_path.is_symlink() or not src_path.resolve(strict=True).is_relative_to(src_root_res):
            raise SafePathError(f"refusing to copy from symlink or out-of-root source: {src}")
    else:
        src_path = Path(src)
        if src_path.is_symlink():
            raise SafePathError(f"refusing to copy from symlink source: {src}")

    parent = _walk_fallback(root_resolved, parent_parts, create=True)
    target = parent / filename
    if target.is_symlink():
        raise SafePathError(f"refusing to write through symlink: {target}")
    if target.exists() and not target.resolve().is_relative_to(root_resolved):
        raise SafePathError(f"write target {target} escapes root {root_resolved}")
    with src_path.open("rb") as src_fh, target.open("wb") as dst_fh:
        shutil.copyfileobj(src_fh, dst_fh)
    return target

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
