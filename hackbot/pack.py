"""Secret-redacting evidence bundle sealer and SHA-256 verifier."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
from pathlib import Path
from typing import Any

from hackbot.util import sha256_dir

MAX_BUNDLE_FILES = 100
MAX_BUNDLE_BYTES = 32 * 1024 * 1024  # 32 MiB

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer\s+)?[A-Za-z0-9\-._~+/]+=*"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), "[REDACTED_JWT]"),
    (re.compile(r"\bhb_[A-Za-z0-9_-]{16,}\b"), "[REDACTED_HB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
)

_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "password",
        "passwd",
        "app_password",
        "otp_app_password",
        "cap_token",
        "token",
        "secret",
        "jwt_raw",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "private_key",
        "client_secret",
        "session_token",
    }
)


def redact_text(text: str, *, extra_secrets: list[str] | None = None) -> str:
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    home = str(Path.home())
    if home and len(home) > 3:
        out = out.replace(home, "/home/operator")
        user = os.environ.get("USERNAME") or os.environ.get("USER")
        if user and len(user) > 2:
            out = re.sub(rf"(?i)/home/{re.escape(user)}\b", "/home/operator", out)
            out = re.sub(rf"(?i)C:\\Users\\{re.escape(user)}\b", r"C:\\Users\\operator", out)
    for sec in extra_secrets or []:
        if sec and len(sec) >= 6:
            out = out.replace(sec, "[REDACTED]")
    return out


def redact_data(obj: Any, *, extra_secrets: list[str] | None = None) -> Any:
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).strip().lower() in _SENSITIVE_KEYS:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_data(v, extra_secrets=extra_secrets)
        return cleaned
    if isinstance(obj, list):
        return [redact_data(x, extra_secrets=extra_secrets) for x in obj]
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets=extra_secrets)
    return obj


def seal_bundle(
    source_dir: Path,
    dest_dir: Path,
    *,
    metadata: dict[str, Any] | None = None,
    extra_secrets: list[str] | None = None,
    max_files: int = MAX_BUNDLE_FILES,
    max_bytes: int = MAX_BUNDLE_BYTES,
) -> tuple[Path, str]:
    """Copy *source_dir* into *dest_dir*, redact secrets from text/JSON files, and compute bundle_sha256."""
    if source_dir.is_symlink():
        raise ValueError("symlinks are forbidden in evidence bundles")
    if not source_dir.exists() or not source_dir.is_dir():
        raise ValueError(f"bundle source directory missing: {source_dir}")

    collected: list[tuple[Path, Path]] = []
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(source_dir, followlinks=False):
        dir_root = Path(dirpath)
        for d in dirnames:
            if (dir_root / d).is_symlink():
                raise ValueError("symlinks are forbidden in evidence bundles")
        for fn in filenames:
            p = dir_root / fn
            if p.is_symlink():
                raise ValueError("symlinks are forbidden in evidence bundles")
            rel = p.relative_to(source_dir)
            if rel.name == "manifest.json":
                continue
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                continue
            total_bytes += st.st_size
            collected.append((p, rel))
            if len(collected) > max_files:
                raise ValueError(f"evidence bundle exceeds {max_files} files")
            if total_bytes > max_bytes:
                raise ValueError(f"evidence bundle exceeds {max_bytes} bytes")
    collected.sort(key=lambda item: item[1].as_posix())

    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    text_exts = {".txt", ".md", ".json", ".yaml", ".yml", ".py", ".rs", ".go", ".sol", ".ts", ".js", ".log", ".sh"}
    for p, rel in collected:
        target = dest_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = p.read_bytes()
        try:
            raw = raw_bytes.decode("utf-8")
            is_text = b"\x00" not in raw_bytes
        except UnicodeDecodeError:
            raw, is_text = "", False
        if is_text or p.suffix.lower() in text_exts:
            raw = raw or raw_bytes.decode("utf-8", errors="replace")
            if p.suffix.lower() == ".json":
                try:
                    parsed = json.loads(raw)
                    sanitized = json.dumps(redact_data(parsed, extra_secrets=extra_secrets), indent=2)
                except ValueError:
                    sanitized = redact_text(raw, extra_secrets=extra_secrets)
            else:
                sanitized = redact_text(raw, extra_secrets=extra_secrets)
            target.write_text(sanitized, encoding="utf-8")
        else:
            shutil.copy2(p, target)

    if metadata is not None:
        meta_path = dest_dir / "claim_metadata.json"
        meta_path.write_text(
            json.dumps(redact_data(metadata, extra_secrets=extra_secrets), indent=2, sort_keys=True),
            encoding="utf-8",
        )

    digest = sha256_dir(dest_dir)
    manifest = {
        "bundle_sha256": digest,
        "files": [p.relative_to(dest_dir).as_posix() for p in sorted(dest_dir.rglob("*")) if p.is_file()],
    }
    (dest_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return dest_dir, digest


def verify_bundle_sha256(bundle_dir: Path, expected_sha256: str) -> tuple[bool, str]:
    """Recompute directory hash excluding manifest.json and verify integrity."""
    if not bundle_dir.exists() or not bundle_dir.is_dir():
        return False, "bundle directory missing"
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.exists():
        return False, "manifest.json missing"
    # Hash content files excluding manifest.json
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for p in sorted(bundle_dir.rglob("*")):
            if p.is_file() and p.name != "manifest.json":
                rel = p.relative_to(bundle_dir)
                t = tmp / rel
                t.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, t)
        actual = sha256_dir(tmp)
    if actual != expected_sha256:
        return False, f"bundle_sha256 mismatch: expected={expected_sha256} actual={actual}"
    return True, "ok"
