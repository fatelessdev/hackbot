"""Unit tests for symlink-safe host filesystem helpers in `hackbot.core.paths`."""

from __future__ import annotations

from pathlib import Path

import pytest

from hackbot.core import paths
from hackbot.core.paths import (
    SafePathError,
    safe_check_existing_path,
    safe_copy_file,
    safe_mkdir,
    safe_read_text,
    safe_write_bytes,
    safe_write_text,
)


@pytest.mark.parametrize("use_posix", [True, False])
def test_safe_write_read_mkdir_copy_legitimate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_posix: bool) -> None:
    if use_posix and not paths._HAS_POSIX_NOFOLLOW:
        pytest.skip("POSIX O_NOFOLLOW/dir_fd not available")
    monkeypatch.setattr(paths, "_HAS_POSIX_NOFOLLOW", use_posix)

    root = tmp_path / "shared"
    root.mkdir()

    nested_dir = safe_mkdir(root, root / "a" / "b")
    assert nested_dir.is_dir()

    written = safe_write_text(root, Path("a/b/hello.txt"), "hello world\n")
    assert written == root.resolve() / "a" / "b" / "hello.txt"
    assert safe_read_text(root, written) == "hello world\n"

    raw = safe_write_bytes(root, root / "bin" / "data.bin", b"\x00\x01\x02")
    assert raw.read_bytes() == b"\x00\x01\x02"

    copied = safe_copy_file(root, raw, root / "copy" / "data.bin", src_root=root)
    assert copied.read_bytes() == b"\x00\x01\x02"

    assert safe_check_existing_path(root, "a/b/hello.txt") == written
    assert safe_check_existing_path(root, root / "a" / "b") == nested_dir


@pytest.mark.parametrize("use_posix", [True, False])
def test_safe_write_rejects_dangling_and_existing_file_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_posix: bool
) -> None:
    if use_posix and not paths._HAS_POSIX_NOFOLLOW:
        pytest.skip("POSIX O_NOFOLLOW/dir_fd not available")
    monkeypatch.setattr(paths, "_HAS_POSIX_NOFOLLOW", use_posix)

    root = tmp_path / "shared"
    root.mkdir()
    outside_new = tmp_path / "outside-new.txt"
    outside_existing = tmp_path / "outside-existing.txt"
    outside_existing.write_text("ORIGINAL", encoding="utf-8")

    (root / "dangling.txt").symlink_to(outside_new)
    (root / "existing.txt").symlink_to(outside_existing)

    with pytest.raises(SafePathError):
        safe_write_text(root, root / "dangling.txt", "PWNED")
    assert not outside_new.exists()

    with pytest.raises(SafePathError):
        safe_write_text(root, root / "existing.txt", "PWNED")
    assert outside_existing.read_text(encoding="utf-8") == "ORIGINAL"


@pytest.mark.parametrize("use_posix", [True, False])
def test_safe_write_and_mkdir_reject_symlinked_intermediate_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_posix: bool
) -> None:
    if use_posix and not paths._HAS_POSIX_NOFOLLOW:
        pytest.skip("POSIX O_NOFOLLOW/dir_fd not available")
    monkeypatch.setattr(paths, "_HAS_POSIX_NOFOLLOW", use_posix)

    root = tmp_path / "shared"
    root.mkdir()
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()

    (root / "sub").symlink_to(outside_dir)

    with pytest.raises(SafePathError):
        safe_write_text(root, root / "sub" / "nested" / "canary.txt", "PWNED")
    assert not (outside_dir / "nested").exists()

    with pytest.raises(SafePathError):
        safe_mkdir(root, root / "sub" / "created")
    assert not (outside_dir / "created").exists()


@pytest.mark.parametrize("use_posix", [True, False])
def test_safe_helpers_reject_traversal_and_outside_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_posix: bool
) -> None:
    if use_posix and not paths._HAS_POSIX_NOFOLLOW:
        pytest.skip("POSIX O_NOFOLLOW/dir_fd not available")
    monkeypatch.setattr(paths, "_HAS_POSIX_NOFOLLOW", use_posix)

    root = tmp_path / "shared"
    root.mkdir()
    outside = tmp_path / "escape.txt"

    with pytest.raises(SafePathError):
        safe_write_text(root, Path("../escape.txt"), "PWNED")
    with pytest.raises(SafePathError):
        safe_write_text(root, outside, "PWNED")
    with pytest.raises(SafePathError):
        safe_write_text(root, root / ".." / "escape.txt", "PWNED")
    with pytest.raises(SafePathError):
        safe_check_existing_path(root, outside)
    assert not outside.exists()


@pytest.mark.parametrize("use_posix", [True, False])
def test_safe_read_and_copy_reject_symlinked_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_posix: bool
) -> None:
    if use_posix and not paths._HAS_POSIX_NOFOLLOW:
        pytest.skip("POSIX O_NOFOLLOW/dir_fd not available")
    monkeypatch.setattr(paths, "_HAS_POSIX_NOFOLLOW", use_posix)

    root = tmp_path / "shared"
    root.mkdir()
    secret = tmp_path / "host-secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")

    (root / "leak.txt").symlink_to(secret)
    with pytest.raises(SafePathError):
        safe_read_text(root, root / "leak.txt")
    with pytest.raises(SafePathError):
        safe_copy_file(root, root / "leak.txt", root / "copied.txt", src_root=root)
    assert not (root / "copied.txt").exists()
