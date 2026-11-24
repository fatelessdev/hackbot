"""Deterministic hashing, ULID, path normalization, and JSON/YAML utilities."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_INT_RE = re.compile(r"^\d+$")


def utc_now_iso(offset_seconds: int = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso_ts(value: str) -> datetime:
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def new_ulid(prefix: str = "") -> str:
    """Return a lexicographically sortable Crockford Base32 ULID, optionally prefixed."""
    ms = int(time.time() * 1000) & ((1 << 48) - 1)
    rand_bits = int.from_bytes(os.urandom(10), "big")
    val = (ms << 80) | rand_bits
    chars = []
    for _ in range(26):
        chars.append(_CROCKFORD[val & 31])
        val >>= 5
    ulid = "".join(reversed(chars))
    return f"{prefix}{ulid}" if prefix else ulid


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def sha256_dir(directory: Path) -> str:
    """Compute deterministic manifest hash over all regular files in *directory*."""
    h = hashlib.sha256()
    for p in sorted(directory.rglob("*")):
        if p.is_file():
            rel = p.relative_to(directory).as_posix()
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(sha256_file(p).encode("ascii"))
            h.update(b"\n")
    return h.hexdigest()


def compute_scope_hash(scope_obj: Any) -> str:
    canonical = json.dumps(scope_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256_text(canonical)


def compute_attempt_hash(hyp_id: str, probe_desc: str) -> str:
    norm = f"{hyp_id.strip()}::{' '.join(probe_desc.split()).lower()}"
    return sha256_text(norm)[:24]


def compute_dedup_fingerprint(
    program_id: str,
    root_cause_hash: str,
    endpoint_or_symbol: str,
    cwe: str,
) -> str:
    parts = [
        program_id.strip().lower(),
        root_cause_hash.strip().lower(),
        " ".join(endpoint_or_symbol.split()).lower(),
        cwe.strip().upper(),
    ]
    return sha256_text("|".join(parts))


def generate_cap_token() -> tuple[str, str]:
    raw = "hb_" + secrets.token_urlsafe(32)
    return raw, hash_cap_token(raw)


def hash_cap_token(token: str) -> str:
    return sha256_text(token.strip())


def canonical_path_shape(url_or_path: str) -> str:
    parsed = urlparse(url_or_path)
    path = parsed.path if (parsed.scheme or parsed.netloc) else url_or_path.split("?", 1)[0]
    segs = []
    for seg in path.split("/"):
        if not seg:
            continue
        if _INT_RE.match(seg):
            segs.append(":num")
        elif _UUID_RE.match(seg):
            segs.append(":uuid")
        elif _HEX_RE.match(seg):
            segs.append(":hex")
        else:
            segs.append(seg)
    return "/" + "/".join(segs)


def safe_json_dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True)


def safe_json_loads(raw: str | None, default: Any = None) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except ValueError:
        return default
