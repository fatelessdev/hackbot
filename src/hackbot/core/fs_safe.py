"""Shared workspace path confinement and symlink-safe ``O_NOFOLLOW`` file copy helpers."""

from __future__ import annotations

from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Iterable

from hackbot.core.paths import SafePathError, safe_copy_file


class PathConfinementError(ValueError):
    """Raised when a candidate path attempts to escape allowed workspace roots."""


def _resolve_roots(allowed_roots: Iterable[Path | None]) -> list[Path]:
    resolved_roots: list[Path] = []
    for root in allowed_roots:
        if root is None:
            continue
        try:
            resolved_roots.append(Path(root).resolve(strict=False))
        except (OSError, RuntimeError):
            continue
    if not resolved_roots:
        raise PathConfinementError("no allowed workspace directories configured")
    return resolved_roots


def _resolve_confined_with_root(
    candidate: Any,
    allowed_roots: Iterable[Path | None],
    *,
    require_file: bool = False,
    allow_absolute: bool = True,
) -> tuple[Path, Path]:
    if isinstance(candidate, Path):
        raw = str(candidate).strip()
    elif isinstance(candidate, str):
        raw = candidate.strip()
    else:
        raise PathConfinementError("path must be a non-empty string")
    if not raw:
        raise PathConfinementError("path must be non-empty")
    if "\x00" in raw:
        raise PathConfinementError("path contains a NUL byte")
    if raw.startswith("~") or raw.startswith("\\") or PureWindowsPath(raw).drive:
        raise PathConfinementError("path is outside allowed workspace directories")
    if ".." in PurePosixPath(raw.replace("\\", "/")).parts:
        raise PathConfinementError("path may not contain '..' traversal")

    resolved_roots = _resolve_roots(allowed_roots)
    cand_path = Path(raw)
    if cand_path.is_absolute():
        if not allow_absolute:
            raise PathConfinementError("path must be relative to the allowed workspace")
        try:
            non_strict = cand_path.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise PathConfinementError("path is outside allowed workspace directories") from exc
        matching_root = next(
            (r for r in resolved_roots if non_strict == r or non_strict.is_relative_to(r)),
            None,
        )
        if matching_root is None:
            raise PathConfinementError("path is outside allowed workspace directories")
        try:
            strict_target = cand_path.resolve(strict=True)
        except FileNotFoundError:
            raise FileNotFoundError("path not found in allowed workspace") from None
        except (OSError, RuntimeError) as exc:
            raise PathConfinementError("path is outside allowed workspace directories") from exc
        if strict_target != matching_root and not strict_target.is_relative_to(matching_root):
            raise PathConfinementError("path resolves outside allowed workspace directories")
        if require_file and not strict_target.is_file():
            raise ValueError("path is not a regular file in allowed workspace")
        return strict_target, matching_root

    found_non_file = False
    for root in resolved_roots:
        joined = root / raw
        try:
            non_strict = joined.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise PathConfinementError("path is outside allowed workspace directories") from exc
        if non_strict != root and not non_strict.is_relative_to(root):
            raise PathConfinementError("path resolves outside allowed workspace directories")
        if not joined.exists():
            continue
        try:
            strict_target = joined.resolve(strict=True)
        except FileNotFoundError:
            continue
        except (OSError, RuntimeError) as exc:
            raise PathConfinementError("path is outside allowed workspace directories") from exc
        if strict_target != root and not strict_target.is_relative_to(root):
            raise PathConfinementError("path resolves outside allowed workspace directories")
        if require_file and not strict_target.is_file():
            found_non_file = True
            continue
        return strict_target, root

    if found_non_file:
        raise ValueError("path is not a regular file in allowed workspace")
    raise FileNotFoundError("path not found in allowed workspace")


def resolve_confined_path(
    candidate: Any,
    allowed_roots: Iterable[Path | None],
    *,
    require_file: bool = False,
    allow_absolute: bool = True,
) -> Path:
    """Resolve *candidate* strictly inside one of *allowed_roots*.

    Rejects NUL bytes, ``~`` expansion, Windows drives, ``..`` traversal, and
    symlinks whose targets resolve outside every allowed root. Raises
    ``PathConfinementError`` identically for existing and non-existing
    out-of-workspace paths so callers never expose a host file-existence oracle.
    """
    resolved, _root = _resolve_confined_with_root(
        candidate,
        allowed_roots,
        require_file=require_file,
        allow_absolute=allow_absolute,
    )
    return resolved


def copy_confined_file(
    src: Path | str,
    dest: Path | str,
    *,
    src_roots: Iterable[Path | None],
    dest_root: Path,
    mode: int = 0o600,
) -> Path:
    """Copy a workspace-confined regular file into ``dest_root`` using ``dir_fd`` + ``O_NOFOLLOW``."""
    resolved_src, matching_root = _resolve_confined_with_root(src, src_roots, require_file=True)
    try:
        return safe_copy_file(
            dest_root,
            resolved_src,
            Path(dest),
            src_root=matching_root,
            mode=mode,
        )
    except SafePathError as exc:
        raise PathConfinementError(str(exc)) from exc
