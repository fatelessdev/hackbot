"""Small shared helpers: IDs, timestamps, hashing, URL shaping, JSON."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

# --------------------------------------------------------------------------- ids
ID_PREFIXES: dict[str, str] = {
    "program": "prg_",
    "target": "tgt_",
    "run": "run_",
    "claim": "clm_",
    "decision": "dec_",
    "flow": "flw_",
    "denial": "dnl_",
    "artifact": "art_",
    "symbol": "sym_",
    "endpoint": "ep_",
    "object": "obj_",
    "session": "ses_",
    "fact": "fct_",
    "hypothesis": "hyp_",
    "dead_end": "ded_",
}

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def ulid() -> str:
    """Return a 26-char Crockford-base32 ULID (48-bit ms time + 80-bit randomness)."""
    ts = int(time.time() * 1000) & ((1 << 48) - 1)
    rnd = int.from_bytes(secrets.token_bytes(10), "big")
    value = (ts << 80) | rnd
    chars = []
    for _ in range(26):
        chars.append(_CROCKFORD[value & 0x1F])
        value >>= 5
    return "".join(reversed(chars))


def new_id(kind_or_prefix: str) -> str:
    """``new_id("flow")`` or ``new_id("flw_")`` -> ``flw_01J...``."""
    prefix = ID_PREFIXES.get(kind_or_prefix, kind_or_prefix)
    if not prefix.endswith("_"):
        prefix += "_"
    return prefix + ulid()


# --------------------------------------------------------------------------- time
def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


# --------------------------------------------------------------------------- hashing
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: str | os.PathLike[str], chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def url_hash(url: str) -> str:
    return sha256_text(url)


# --------------------------------------------------------------------------- url shaping
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_INT_RE = re.compile(r"^\d+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_TOKENISH_RE = re.compile(r"^[A-Za-z0-9_\-]{24,}$")


def _shape_segment(seg: str) -> str:
    if not seg:
        return seg
    if _INT_RE.match(seg):
        return "{int}"
    if _UUID_RE.match(seg):
        return "{uuid}"
    if _HEX_RE.match(seg):
        return "{hex}"
    if _TOKENISH_RE.match(seg) and any(c.isdigit() for c in seg):
        return "{token}"
    return seg


def path_shape(url_or_path: str) -> str:
    """Normalise a path: ``/api/users/123/orders/<uuid>`` -> ``/api/users/{int}/orders/{uuid}``.

    Query keys are retained (sorted), values dropped.
    """
    parts = urlsplit(url_or_path)
    path = parts.path or "/"
    shaped = "/".join(_shape_segment(s) for s in path.split("/"))
    if parts.query:
        keys = sorted({kv.split("=", 1)[0] for kv in parts.query.split("&") if kv})
        if keys:
            shaped += "?" + "&".join(keys)
    return shaped


# --------------------------------------------------------------------------- json
def dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def loads_or(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if not isinstance(value, (str, bytes)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default
