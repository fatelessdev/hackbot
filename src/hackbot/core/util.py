"""Deterministic hashing, ULID, path normalization, and JSON/YAML utilities."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import secrets
import time
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_ULID_RE = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}$")
_PREFIX_ULID_RE = re.compile(r"^[a-zA-Z]{1,16}[_-][0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_PREFIX_HEX_ID_RE = re.compile(r"^[a-zA-Z]{1,16}[_-][0-9a-fA-F]{8,}$")
_PREFIX_ALNUM_ID_RE = re.compile(r"^[a-zA-Z]{1,16}[_-](?=[a-zA-Z0-9]*\d)(?=[a-zA-Z0-9]*[a-zA-Z])[a-zA-Z0-9]{8,}$")
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$")
_B64URL_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,}$")
_DYNAMIC_SLUG_NUM_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]*[-_]\d+$")
_DYNAMIC_SLUG_RAND_RE = re.compile(
    r"^[a-zA-Z][a-zA-Z0-9_-]*[-_](?=[a-zA-Z0-9]*\d)(?=[a-zA-Z0-9]*[a-zA-Z])[a-zA-Z0-9]{6,}$"
)
_INT_RE = re.compile(r"^\d+$")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    counts = Counter(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_high_entropy_token(seg: str) -> bool:
    if _JWT_RE.match(seg):
        return True
    if not _B64URL_TOKEN_RE.match(seg):
        return False
    has_digit = any(ch.isdigit() for ch in seg)
    has_upper = any(ch.isupper() for ch in seg)
    has_lower = any(ch.islower() for ch in seg)
    # Require mixed character classes (digits + letters, or upper + lower + non-word/digit) so plain kebab-case words stay intact.
    if not ((has_digit and (has_upper or has_lower)) or (has_upper and has_lower)):
        return False
    return _shannon_entropy(seg) >= 3.5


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


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_scope_hash(scope_obj: Any) -> str:
    canonical = json.dumps(scope_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256_text(canonical)


def generate_cap_token(
    *,
    run_id: str | None = None,
    role: str | None = None,
    wave_epoch: int = 1,
    cand_id: int | None = None,
    allowed_ops: Iterable[str] | None = None,
) -> tuple[str, str]:
    """Mint a structured capability token (`hb_v2.<b64url(claims)>.<nonce>`) and its SHA-256 hash.

    Tokens are always verified against `runs.cap_token_hash` in SQLite so claims cannot be forged
    or altered without invalidating the hash lookup.
    """
    claims: dict[str, Any] = {
        "run_id": run_id,
        "role": role,
        "wave_epoch": max(1, int(wave_epoch or 1)),
        "cand_id": int(cand_id) if cand_id is not None else None,
        "allowed_ops": sorted({str(op) for op in allowed_ops}) if allowed_ops is not None else None,
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).decode("ascii").rstrip("=")
    nonce = secrets.token_urlsafe(24)
    raw = f"hb_v2.{encoded}.{nonce}"
    return raw, hash_cap_token(raw)


def parse_cap_token_claims(token: str | None) -> dict[str, Any] | None:
    """Decode embedded claims from a structured `hb_v2.<b64url(claims)>.<nonce>` token, or None if plain."""
    raw = (token or "").strip()
    if not raw.startswith("hb_v2."):
        return None
    parts = raw.split(".", 2)
    if len(parts) != 3 or not parts[1]:
        return None
    pad = "=" * (-len(parts[1]) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode((parts[1] + pad).encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def hash_cap_token(token: str) -> str:
    return sha256_text(token.strip())


PATH_PLACEHOLDER_NUM = ":num"
PATH_PLACEHOLDER_UUID = ":uuid"
PATH_PLACEHOLDER_ULID = ":ulid"
PATH_PLACEHOLDER_HEX = ":hex"
PATH_PLACEHOLDER_ID = ":id"
PATH_PLACEHOLDER_TOKEN = ":token"
PATH_PLACEHOLDER_SLUG = ":slug"
PATH_PLACEHOLDERS: tuple[str, ...] = (
    PATH_PLACEHOLDER_NUM,
    PATH_PLACEHOLDER_UUID,
    PATH_PLACEHOLDER_ULID,
    PATH_PLACEHOLDER_HEX,
    PATH_PLACEHOLDER_ID,
    PATH_PLACEHOLDER_TOKEN,
    PATH_PLACEHOLDER_SLUG,
)


_UNRESERVED_PCT_RE = re.compile(r"%([0-9A-Fa-f]{2})")


def _decode_unreserved_segment(seg: str) -> str:
    """Decode percent-encoded ASCII letters/digits/`-`/`_`/`~` while preserving reserved/traversal
    encodings (`%2F`, `%2E`, `%25`, `%3F`, `%20`, etc.) so `/%63ases/%63ase_<id>` canonicalizes
    cleanly to `/cases/:id` without collapsing path-traversal probes."""
    if "%" not in seg:
        return seg

    def _repl(m: re.Match[str]) -> str:
        code = int(m.group(1), 16)
        ch = chr(code)
        if ch.isalnum() or ch in ("-", "_", "~"):
            return ch
        return m.group(0)

    return _UNRESERVED_PCT_RE.sub(_repl, seg)


def canonical_path_shape(url_or_path: str) -> str:
    parsed = urlparse(url_or_path)
    path = parsed.path if (parsed.scheme or parsed.netloc) else url_or_path.split("?", 1)[0]
    segs = []
    for raw_seg in path.split("/"):
        if not raw_seg:
            continue
        seg = _decode_unreserved_segment(raw_seg)
        if _INT_RE.match(seg):
            segs.append(PATH_PLACEHOLDER_NUM)
        elif _UUID_RE.match(seg):
            segs.append(PATH_PLACEHOLDER_UUID)
        elif _ULID_RE.match(seg):
            segs.append(":ulid")
        elif _HEX_RE.match(seg):
            segs.append(PATH_PLACEHOLDER_HEX)
        elif _PREFIX_ULID_RE.match(seg) or _PREFIX_HEX_ID_RE.match(seg) or _PREFIX_ALNUM_ID_RE.match(seg):
            segs.append(PATH_PLACEHOLDER_ID)
        elif _is_high_entropy_token(seg):
            segs.append(":token")
        elif "." not in seg and (_DYNAMIC_SLUG_NUM_RE.match(seg) or _DYNAMIC_SLUG_RAND_RE.match(seg)):
            segs.append(":slug")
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


def resolve_hunt_budget_minutes(cfg: Any) -> float | None:
    """Return authoritative active hunt budget in minutes (`var/max-hunt-minutes` overrides config)."""
    budget_m = float(getattr(cfg, "max_hunt_minutes", 0) or 0)
    var_dir = getattr(cfg, "var_dir", None)
    if var_dir:
        budget_file = Path(var_dir) / "max-hunt-minutes"
        if budget_file.is_file():
            try:
                budget_m = float(budget_file.read_text(encoding="utf-8").strip())
            except (OSError, ValueError):
                pass
    return budget_m if budget_m > 0 else None


def compute_run_budget(
    cfg: Any,
    started_at: str | None,
    *,
    now: datetime | None = None,
    excluded_seconds: float = 0.0,
) -> dict[str, float] | None:
    """Compute canonical `{elapsed_m, budget_m, remaining_m}` for a run from its start timestamp,
    subtracting any excluded target lockout / WAF-freeze intervals."""
    budget_m = resolve_hunt_budget_minutes(cfg)
    if budget_m is None or not started_at:
        return None
    try:
        started = parse_iso_ts(str(started_at))
    except ValueError:
        return None
    ref_now = now if now is not None else datetime.now(timezone.utc)
    excluded_s = max(0.0, float(excluded_seconds or 0.0))
    elapsed_s = max(0.0, (ref_now - started).total_seconds() - excluded_s)
    elapsed_m = elapsed_s / 60.0
    out: dict[str, float] = {
        "elapsed_m": round(elapsed_m, 1),
        "budget_m": round(budget_m, 1),
        "remaining_m": round(max(0.0, budget_m - elapsed_m), 1),
    }
    if excluded_s > 0.0:
        out["excluded_m"] = round(excluded_s / 60.0, 1)
    return out
