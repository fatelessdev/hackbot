"""Web surface ACI helpers: YAML/Markdown submissions, compact 8-line cards, Auto-Signals, passive IDs & REA evidence_index."""

from __future__ import annotations

import gzip
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse, urlsplit

import yaml

from hackbot.core.report_lint import FLOW_ID_REF_RE as _FLOW_ID_REF_RE
from hackbot.core.util import canonical_path_shape, safe_json_loads, sha256_text

if TYPE_CHECKING:
    from hackbot.core.store import HuntStore

SECURITY_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "content-type",
        "location",
        "set-cookie",
        "etag",
        "x-csrf-token",
        "x-xsrf-token",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "content-security-policy",
        "x-frame-options",
        "strict-transport-security",
        "cache-control",
        "cf-cache-status",
        "x-cache",
        "x-cache-hits",
        "age",
        "vary",
        "surrogate-control",
        "cdn-cache-control",
        "www-authenticate",
        "x-ratelimit-remaining",
        "retry-after",
        "server",
    }
)

CACHE_METADATA_HEADERS: frozenset[str] = frozenset(
    {
        "cf-cache-status",
        "x-cache",
        "x-cache-hits",
        "x-cache-status",
        "x-varnish-cache",
        "akamai-cache-status",
        "fastly-cache-status",
        "age",
        "vary",
        "cache-control",
        "surrogate-control",
        "cdn-cache-control",
    }
)
_CACHE_LAYER_HEADERS: frozenset[str] = frozenset(
    {
        "cf-cache-status",
        "x-cache",
        "x-cache-hits",
        "x-cache-status",
        "x-varnish-cache",
        "akamai-cache-status",
        "fastly-cache-status",
        "surrogate-control",
        "cdn-cache-control",
    }
)
_CACHE_STATUS_HEADERS: tuple[str, ...] = (
    "cf-cache-status",
    "x-cache",
    "x-cache-status",
    "x-varnish-cache",
    "akamai-cache-status",
    "fastly-cache-status",
)
_CACHE_HIT_RE = re.compile(r"(?:^|[^a-z0-9])(?:hit|revalidated|tcp_hit|mem_hit|refresh_hit)(?:$|[^a-z0-9])", re.I)
_CACHE_NON_CACHEABLE_RE = re.compile(r"(?:^|[^a-z0-9])(?:dynamic|bypass|private|no-cache)(?:$|[^a-z0-9])", re.I)
_STATIC_EXT_RE = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|zip|wasm)(?:$)",
    re.I,
)
_DECEPTION_PATH_RE = re.compile(
    r"(?:;|%2f|%2e%2e).*\.(?:css|js|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|txt|xml|pdf|avif)$"
    r"|\.(?:css|js|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|txt|xml|pdf|avif)$",
    re.I,
)
_STATIC_CT_PREFIXES: tuple[str, ...] = ("image/", "audio/", "video/", "font/")
_STATIC_CT_SUBSTRINGS: tuple[str, ...] = ("text/css", "javascript", "application/wasm")
_DYNAMIC_CT_SUBSTRINGS: tuple[str, ...] = ("text/html", "application/xhtml", "application/json", "+json")
_UNKEYED_CANDIDATE_HEADERS: frozenset[str] = frozenset(
    {
        "x-forwarded-host",
        "x-forwarded-scheme",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-original-url",
        "x-rewrite-url",
        "x-host",
        "forwarded",
        "x-forwarded-server",
        "x-http-host-override",
        "x-original-host",
    }
)
_IGNORED_UNKEYED_HEADERS: frozenset[str] = frozenset(
    {
        "x-requested-with",
        "x-csrf-token",
        "x-xsrf-token",
        "x-api-key",
        "x-auth-token",
        "x-correlation-id",
        "x-request-id",
        "x-trace-id",
        "x-forwarded-for",
    }
)
_TRIVIAL_REFLECT_VALUES: frozenset[str] = frozenset(
    {
        "http",
        "https",
        "true",
        "false",
        "null",
        "none",
        "auto",
        "gzip",
        "deflate",
        "br",
        "utf-8",
        "json",
        "html",
        "text",
        "keep-alive",
        "close",
    }
)

_ID_KEY_RE = re.compile(
    r"^(?:id|uuid|slug|(?:[a-z][a-z0-9]*_)?(?:id|uuid|slug)|(?:org|project|team|workspace|account|user|tenant|invoice|order|invite|document|file|member|role|draft|request|approval|checkout|payment|ticket|session|workflow)Id)$"
)
_CSRF_KEY_RE = re.compile(r"(?i)^(?:x_?)?(?:csrf|xsrf|anti_?forgery|state_?token|nonce|approval_?token|invite_?token)(?:_?token)?$")
_ETAG_KEY_RE = re.compile(r"(?i)^(?:etag|e_tag|version_?tag|revision_?tag|concurrency_?token)$")
_UUID_VAL_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_ULID_VAL_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
_NUMERIC_ID_RE = re.compile(r"^\d{4,}$")
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9._~+/=-]{8,}$|^[0-9a-fA-F]{12,}$")
_PREFIXED_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{1,15}_[A-Za-z0-9_-]{2,}$")
_TRIVIAL_ARTIFACT_VALUES: frozenset[str] = frozenset(
    {
        "true", "false", "null", "none", "ok", "yes", "no", "error", "success", "failed",
        "draft", "paid", "pending", "approved", "rejected", "finalized", "completed", "cancelled",
        "active", "inactive", "open", "closed", "done", "user", "admin", "staff", "guest", "unauth",
        "order", "orders", "item", "items", "data", "status", "result", "value", "type", "kind",
    }
)
_COOKIE_ATTR_NAMES: frozenset[str] = frozenset(
    {"path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "priority", "partitioned"}
)
_RESP_CSRF_HEADERS: frozenset[str] = frozenset({"x-csrf-token", "x-xsrf-token"})
_REQ_CSRF_HEADERS: frozenset[str] = frozenset({"x-csrf-token", "x-xsrf-token"})
_SESSION_COOKIE_RE = re.compile(r"(?:^|[\s;,])(session|sess|sid|token|auth|jwt|csrf|access_token)=", re.I)
_NOOP_ZERO_KEYS = ("affected", "updated", "deleted", "modified", "count", "rowsAffected", "changed")
_NOOP_HARD_FALSE_KEYS: frozenset[str] = frozenset(
    {"ok", "success", "applied", "enrolled", "granted", "replacement_available"}
)
_NOOP_UPSERT_FALSE_KEYS: frozenset[str] = frozenset({"created", "updated", "changed"})
_NOOP_POSITIVE_BOOL_KEYS: frozenset[str] = frozenset(
    {"created", "updated", "changed", "applied", "enrolled", "granted"}
)
_NOOP_FALSE_KEYS: frozenset[str] = _NOOP_HARD_FALSE_KEYS | _NOOP_UPSERT_FALSE_KEYS

_PRIVILEGED_ACTORS: frozenset[str] = frozenset(
    {
        "admin",
        "staff",
        "moderator",
        "mod",
        "operator",
        "superadmin",
        "superuser",
        "owner",
        "manager",
        "reviewer",
        "approver",
    }
)


def is_privileged_actor(actor: str) -> bool:
    """Return True when `actor` denotes an elevated/admin principal."""
    low = (actor or "").strip().lower()
    if low in _PRIVILEGED_ACTORS:
        return True
    return any(tag in low for tag in ("admin", "staff", "super", "mod", "operator"))

# Canonical volatile-field matcher shared across flow diffing, sweep masking, and semantic extraction.
VOLATILE_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:ts|time|timestamp|datetime|date|created|createdat|updated|updatedat|modified|"
    r"expires?|exp|iat|nbf|nonce|csrf|xsrf|request_?id|req_?id|trace_?id|span_?id|correlation_?id|"
    r"etag|last_?modified|session_?id|sid|jti|seq|cursor|version|revision)(?:$|_)|^(?:now|today|server_?time)$"
)


_SUBMISSION_KNOWN_KEYS: frozenset[str] = frozenset(
    {
        "verdict", "decision", "title", "at", "locations", "version", "story", "reason",
        "rule", "drop_rule", "proof_flows", "control_flows", "no_control_reason",
        "oob_hits", "artifacts", "severity", "cvss", "cwe", "report", "report_path",
        "file", "hold_reason", "primitive_summary", "origin_tag", "chain_of", "duplicate_of",
    }
)

_YAML_FREETEXT_SCALAR_KEYS: frozenset[str] = frozenset(
    {
        "reason", "story", "title", "hold_reason", "primitive_summary",
        "no_control_reason", "cvss", "cwe", "origin_tag", "version",
    }
)

_BINARY_CT_PREFIXES = ("image/", "audio/", "video/", "font/")
_BINARY_CT_SUBSTRINGS = (
    "octet-stream", "wasm", "application/pdf", "application/zip",
    "application/gzip", "application/x-gzip", "protobuf", "woff",
    "truetype", "opentype", "font-sfnt", "msdownload", "vnd.ms-",
)


def is_binary_response(content_type: str | None, raw_body: bytes | None) -> bool:
    """True when an HTTP response is binary (fonts, WASM, images, PDFs, archives, or NUL/control bytes)."""
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct:
        if any(ct.startswith(p) for p in _BINARY_CT_PREFIXES):
            return True
        if any(s in ct for s in _BINARY_CT_SUBSTRINGS):
            return True
    if not raw_body:
        return False
    sample = raw_body[:4096]
    if b"\x00" in sample:
        return True
    ctl = sum(1 for b in sample if (b < 0x20 and b not in (9, 10, 13)) or b == 0x7F)
    return (ctl / len(sample)) > 0.10


def sanitize_http_header_value(value: str, *, max_len: int = 300) -> str:
    """Sanitize a header value to strict RFC 9110 printable ASCII (`0x20..0x7e`, zero CTL/NUL/CR/LF)."""
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E else " " for ch in (value or ""))
    return " ".join(cleaned.split())[:max_len]


def _repair_unquoted_yaml_colons(yaml_text: str) -> str:
    """Auto-quote single-line free-text YAML scalar values containing an unquoted `: ` (e.g. `reason: foo: bar`)."""
    out_lines: list[str] = []
    for line in yaml_text.splitlines():
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*):\s+(.+)$", line)
        if m and m.group(1) in _YAML_FREETEXT_SCALAR_KEYS:
            key, val = m.group(1), m.group(2).strip()
            if val and val[0] not in ('"', "'", "[", "{", "|", ">") and (": " in val or val.endswith(":")):
                out_lines.append(f"{key}: {json.dumps(val, ensure_ascii=False)}")
                continue
        out_lines.append(line)
    return "\n".join(out_lines)


def _safe_load_submission_yaml(yaml_text: str, *, source_name: str) -> Any:
    """Load YAML frontmatter/header with one-pass auto-repair for unquoted colons and actionable error text."""
    try:
        return yaml.safe_load(yaml_text)
    except yaml.YAMLError as first_exc:
        repaired = _repair_unquoted_yaml_colons(yaml_text)
        if repaired != yaml_text:
            try:
                return yaml.safe_load(repaired)
            except yaml.YAMLError:
                pass
        mark = getattr(first_exc, "problem_mark", None)
        loc = f" (line {mark.line + 1}, col {mark.column + 1})" if mark is not None else ""
        problem = str(getattr(first_exc, "problem", None) or first_exc).strip()
        raise ValueError(
            f"YAML parse error in {source_name!r}{loc}: {problem}. "
            'Quote scalar values containing ": " in YAML (e.g. reason: "step 1: ...").'
        ) from None


def parse_markdown_submission(file_path: str | Path) -> dict[str, Any]:
    """Parse a Markdown/YAML submission file with fenced frontmatter (`---\\n...\\n---\\n<body>`)
    OR bare top-of-file `key: value` YAML lines (separated by a blank line or entire YAML document)."""
    path = Path(file_path)
    raw = path.read_text(encoding="utf-8")
    meta: dict[str, Any] = {}
    body = raw
    m = re.match(r"\A---\s*\n(.*?)\n---\s*\n?(.*)\Z", raw, re.S)
    if m:
        loaded = _safe_load_submission_yaml(m.group(1), source_name=path.name) or {}
        if isinstance(loaded, dict):
            meta = dict(loaded)
        body = m.group(2).strip()
    else:
        # Accept bare YAML files (leading key: value header block before blank line, or whole-file YAML)
        stripped = raw.lstrip()
        head, sep, rest = stripped.partition("\n\n")
        # If there is a blank line followed by non-YAML prose, try header+body split first so YAML doesn't swallow prose
        rest_looks_yaml = bool(rest.strip()) and bool(re.match(r"^[A-Za-z_][A-Za-z0-9_-]*\s*:", rest.lstrip()))
        if sep and not rest_looks_yaml:
            candidates = [(head, rest), (stripped, "")]
        elif sep:
            candidates = [(stripped, ""), (head, rest)]
        else:
            candidates = [(stripped, "")]
        last_yaml_err: ValueError | None = None
        for yaml_chunk, trailing_body in candidates:
            if ":" not in yaml_chunk:
                continue
            try:
                loaded = _safe_load_submission_yaml(yaml_chunk, source_name=path.name)
            except ValueError as exc:
                last_yaml_err = exc
                continue
            if isinstance(loaded, dict) and any(str(k) in _SUBMISSION_KNOWN_KEYS for k in loaded):
                meta = dict(loaded)
                body = trailing_body.strip()
                last_yaml_err = None
                break
        if not meta and last_yaml_err is not None and any(
            re.search(rf"^{k}\s*:", stripped, re.M) for k in ("verdict", "decision", "title", "reason")
        ):
            raise last_yaml_err
    if body:
        meta.setdefault("story", body)
        meta.setdefault("body", body)
    return meta


def normalize_artifact_value(value: str, *, artifact_class: str = "dataflow_id") -> str:
    """Normalize an artifact value for exact producer-to-consumer matching."""
    v = str(value or "").strip()
    if artifact_class == "etag_version":
        if v.startswith(("W/", "w/")):
            v = v[2:].strip()
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1].strip()
    return v


def is_matchable_artifact_value(value: str, *, artifact_class: str = "dataflow_id", explicit_key: bool = False) -> bool:
    """Return True only for structured values that meet minimum length (>= 4) or typed ID/token patterns."""
    raw = str(value or "").strip()
    if not raw or len(raw) > 256:
        return False
    norm = normalize_artifact_value(raw, artifact_class=artifact_class)
    if not norm or norm.lower() in _TRIVIAL_ARTIFACT_VALUES:
        return False
    if artifact_class == "etag_version":
        # ETags are explicitly typed header values (e.g. `"v1-abc"` or `"v1"` with quotes len >= 4).
        return len(norm) >= 2 and (len(raw) >= 4 or len(norm) >= 4)
    if len(norm) < 4:
        return False
    if _UUID_VAL_RE.match(norm) or _ULID_VAL_RE.match(norm) or _NUMERIC_ID_RE.match(norm):
        return True
    if _PREFIXED_ID_RE.match(norm) or _HIGH_ENTROPY_TOKEN_RE.match(norm):
        return True
    if artifact_class in ("csrf_token", "cookie_state"):
        return len(norm) >= 4
    if explicit_key and len(norm) >= 4:
        return True
    return False


def _parse_set_cookie_pairs(raw_header: str) -> list[tuple[str, str]]:
    """Parse one or more Set-Cookie header values into (cookie_name, cookie_value) pairs."""
    pairs: list[tuple[str, str]] = []
    if not raw_header:
        return pairs
    # Split multiple Set-Cookie headers joined by newline or comma (avoiding commas inside Expires=Day, DD ...)
    parts = re.split(r"\r?\n|,(?=\s*[A-Za-z0-9_.-]+=)", raw_header)
    for part in parts:
        first = part.split(";", 1)[0].strip()
        if "=" not in first:
            continue
        k, v = first.split("=", 1)
        k = k.strip()
        v = v.strip()
        if not k or k.lower() in _COOKIE_ATTR_NAMES:
            continue
        pairs.append((k, v))
    return pairs


def _parse_cookie_header_pairs(raw_header: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if not raw_header:
        return pairs
    for chunk in raw_header.split(";"):
        chunk = chunk.strip()
        if "=" not in chunk:
            continue
        k, v = chunk.split("=", 1)
        k, v = k.strip(), v.strip()
        if k and v:
            pairs.append((k, v))
    return pairs


def _walk_json_artifacts(
    parsed: Any,
    *,
    is_response: bool,
    max_items: int = 48,
) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _emit(artifact_class: str, locator_path: str, field_name: str, val: str) -> None:
        sig = (artifact_class, locator_path, val)
        if sig in seen or len(found) >= max_items:
            return
        seen.add(sig)
        found.append(
            {
                "artifact_class": artifact_class,
                "location_kind": "json_body",
                "locator_path": locator_path,
                "field": field_name,
                "value": val,
            }
        )

    def _walk(node: Any, json_path: str = "$", field_prefix: str = "", depth: int = 0) -> None:
        if depth > 6 or len(found) >= max_items:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                key = str(k)
                next_jpath = f"{json_path}.{key}"
                next_field = f"{field_prefix}.{key}" if field_prefix else key
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    val = str(v).strip()
                    if not val or len(val) > 256:
                        continue
                    if _CSRF_KEY_RE.match(key):
                        if is_matchable_artifact_value(val, artifact_class="csrf_token", explicit_key=True):
                            _emit("csrf_token", next_jpath, next_field, val)
                    elif _ETAG_KEY_RE.match(key):
                        if is_matchable_artifact_value(val, artifact_class="etag_version", explicit_key=True):
                            _emit("etag_version", next_jpath, next_field, val)
                    elif _ID_KEY_RE.match(key):
                        if is_matchable_artifact_value(val, artifact_class="dataflow_id", explicit_key=True):
                            _emit("dataflow_id", next_jpath, next_field, val)
                    elif not is_response:
                        # Request fields may bind to any producer value under an arbitrary parameter name
                        if is_matchable_artifact_value(val, artifact_class="dataflow_id", explicit_key=False):
                            _emit("dataflow_id", next_jpath, next_field, val)
                    else:
                        # Response fields with typed UUID/ULID/high-entropy values under generic keys (e.g. token/ref)
                        if (
                            _UUID_VAL_RE.match(val)
                            or _ULID_VAL_RE.match(val)
                            or _PREFIXED_ID_RE.match(val)
                            or (_HIGH_ENTROPY_TOKEN_RE.match(val) and "token" in key.lower())
                        ):
                            cls = "csrf_token" if "csrf" in key.lower() or "xsrf" in key.lower() else "dataflow_id"
                            _emit(cls, next_jpath, next_field, val)
                elif isinstance(v, (dict, list)):
                    _walk(v, next_jpath, next_field, depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:10]):
                _walk(item, f"{json_path}[{idx}]", f"{field_prefix}[{idx}]", depth + 1)

    _walk(parsed)
    return found


def extract_response_artifacts(
    status: int,
    headers: dict[str, Any] | None,
    body: str | None,
    content_type: str | None = None,
) -> list[dict[str, str]]:
    """Extract typed `(artifact_class, location_kind, locator_path, field, value)` records from an HTTP response.

    SSE (`text/event-stream`) and HTTP 101 WebSocket transcripts are parsed per line (`data:` prefix stripped), up to
    20 JSON frames, so IDs minted over realtime channels reach the provenance graph like any JSON response."""
    if not (200 <= int(status or 0) < 400 or int(status or 0) == 101):
        return []
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(artifact_class: str, location_kind: str, locator_path: str, field_name: str, value: str) -> None:
        sig = (artifact_class, locator_path, value)
        if sig in seen:
            return
        seen.add(sig)
        out.append(
            {
                "artifact_class": artifact_class,
                "location_kind": location_kind,
                "locator_path": locator_path,
                "field": field_name,
                "value": value,
            }
        )

    # 1. Response headers: ETag, X-CSRF-Token, X-XSRF-Token, Location, Set-Cookie
    for raw_k, raw_v in (headers or {}).items():
        k = str(raw_k)
        low = k.lower()
        vals = raw_v if isinstance(raw_v, (list, tuple)) else [raw_v]
        for item_v in vals:
            v = str(item_v or "").strip()
            if not v:
                continue
            if low == "etag":
                if is_matchable_artifact_value(v, artifact_class="etag_version", explicit_key=True):
                    _add("etag_version", "resp_header", "header:ETag", "ETag", v)
            elif low in _RESP_CSRF_HEADERS:
                if is_matchable_artifact_value(v, artifact_class="csrf_token", explicit_key=True):
                    _add("csrf_token", "resp_header", f"header:{k}", k, v)
            elif low == "location":
                loc_path = urlparse(v).path or ""
                for seg in (s for s in loc_path.split("/") if s):
                    if is_matchable_artifact_value(seg, artifact_class="dataflow_id", explicit_key=False):
                        _add("dataflow_id", "resp_header", "header:Location", "Location", seg)
            elif low == "set-cookie":
                for ck_name, ck_val in _parse_set_cookie_pairs(v):
                    cls = "csrf_token" if ("csrf" in ck_name.lower() or "xsrf" in ck_name.lower()) else "cookie_state"
                    if is_matchable_artifact_value(ck_val, artifact_class=cls, explicit_key=True):
                        _add(cls, "cookie", f"cookie:{ck_name}", ck_name, ck_val)

    # 2. Response JSON body (one document), or JSON frames of an SSE stream / WebSocket transcript
    if body:
        ct = (content_type or "").lower()
        roots: list[Any] = []
        if "text/event-stream" in ct or int(status or 0) == 101:
            for raw_ln in body.splitlines():
                ln = raw_ln.strip()
                if ln.startswith("data:"):
                    ln = ln[5:].strip()
                if ln.startswith(("{", "[")):
                    try:
                        roots.append(json.loads(ln))
                    except (ValueError, TypeError):
                        continue
                if len(roots) >= 20:
                    break
        elif body.lstrip().startswith(("{", "[")):
            try:
                roots.append(json.loads(body))
            except (ValueError, TypeError):
                pass
        for parsed in roots:
            for item in _walk_json_artifacts(parsed, is_response=True):
                _add(item["artifact_class"], item["location_kind"], item["locator_path"], item["field"], item["value"])
    return out


def extract_request_artifacts(
    url: str,
    headers: dict[str, Any] | None,
    body: str | None,
) -> list[dict[str, str]]:
    """Extract typed `(artifact_class, location_kind, locator_path, field, value)` records consumed by an HTTP request."""
    from urllib.parse import parse_qsl

    out: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(artifact_class: str, location_kind: str, locator_path: str, field_name: str, value: str) -> None:
        sig = (artifact_class, locator_path, value)
        if sig in seen:
            return
        seen.add(sig)
        out.append(
            {
                "artifact_class": artifact_class,
                "location_kind": location_kind,
                "locator_path": locator_path,
                "field": field_name,
                "value": value,
            }
        )

    pu = urlparse(url or "")
    segs = [s for s in (pu.path or "").split("/") if s]
    for idx, seg in enumerate(segs):
        if is_matchable_artifact_value(seg, artifact_class="dataflow_id", explicit_key=False):
            _add("dataflow_id", "url_path", f"url_path:{idx}", f"path[{idx}]", seg)
    if pu.query:
        for qk, qv in parse_qsl(pu.query, keep_blank_values=False):
            cls = "csrf_token" if ("csrf" in qk.lower() or "xsrf" in qk.lower()) else "dataflow_id"
            explicit = bool(_ID_KEY_RE.match(qk) or _CSRF_KEY_RE.match(qk))
            if is_matchable_artifact_value(qv, artifact_class=cls, explicit_key=explicit):
                _add(cls, "url_query", f"url_query:{qk}", qk, qv)

    for raw_k, raw_v in (headers or {}).items():
        k = str(raw_k)
        low = k.lower()
        v = str(raw_v or "").strip()
        if not v:
            continue
        if low == "if-match":
            if is_matchable_artifact_value(v, artifact_class="etag_version", explicit_key=True):
                _add("etag_version", "req_header", "header:If-Match", "If-Match", v)
        elif low in _REQ_CSRF_HEADERS:
            if is_matchable_artifact_value(v, artifact_class="csrf_token", explicit_key=True):
                _add("csrf_token", "req_header", f"header:{k}", k, v)
        elif low == "x-idempotency-key":
            if is_matchable_artifact_value(v, artifact_class="dataflow_id", explicit_key=True):
                _add("dataflow_id", "req_header", f"header:{k}", k, v)
        elif low == "cookie":
            for ck_name, ck_val in _parse_cookie_header_pairs(v):
                cls = "csrf_token" if ("csrf" in ck_name.lower() or "xsrf" in ck_name.lower()) else "cookie_state"
                if is_matchable_artifact_value(ck_val, artifact_class=cls, explicit_key=True):
                    _add(cls, "cookie", f"cookie:{ck_name}", ck_name, ck_val)

    if body and isinstance(body, str):
        stripped = body.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(body)
            except (ValueError, TypeError):
                parsed = None
            if parsed is not None:
                for item in _walk_json_artifacts(parsed, is_response=False):
                    _add(
                        item["artifact_class"],
                        item["location_kind"],
                        item["locator_path"],
                        item["field"],
                        item["value"],
                    )
    return out


def _hdr_lookup_all(headers: dict[str, Any], name: str) -> list[str]:
    low = name.lower()
    vals: list[str] = []
    for k, v in (headers or {}).items():
        if str(k).lower() == low:
            if isinstance(v, (list, tuple)):
                for item in v:
                    s = str(item)
                    if s:
                        vals.append(s)
            elif v is not None:
                s = str(v)
                if s:
                    vals.append(s)
    return vals


def _hdr_lookup(headers: dict[str, Any], name: str) -> str | None:
    vals = _hdr_lookup_all(headers, name)
    return vals[0] if vals else None


def mask_volatile(node: Any, depth: int = 0, *, max_depth: int = 6, max_list: int = 50) -> Any:
    """Recursively mask volatile JSON keys (timestamps, request IDs, nonces, etags) across dicts and bounded lists."""
    if depth > max_depth:
        return "<deep>"
    if isinstance(node, dict):
        return {
            k: (
                "<masked>"
                if isinstance(k, str) and VOLATILE_KEY_RE.search(k)
                else mask_volatile(v, depth + 1, max_depth=max_depth, max_list=max_list)
            )
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [mask_volatile(x, depth + 1, max_depth=max_depth, max_list=max_list) for x in node[:max_list]]
    return node


def _is_noop_dict(obj: dict[str, Any], depth: int = 0) -> bool:
    if depth > 4:
        return False
    if not obj:
        return True
    # Bool-safe integer zero counts (strictly excluding bool so False != 0)
    for k in _NOOP_ZERO_KEYS:
        if k in obj:
            v = obj[k]
            if (isinstance(v, int) and not isinstance(v, bool) and v == 0) or v in (None, []):
                return True
    # Explicit boolean failure keys
    if any(obj.get(k) is False for k in _NOOP_HARD_FALSE_KEYS):
        return True
    # Upsert-sensitive boolean keys (`created`/`updated`/`changed`) with positive-evidence guard
    if any(obj.get(k) is False for k in _NOOP_UPSERT_FALSE_KEYS):
        has_pos_bool = any(obj.get(pk) is True for pk in _NOOP_POSITIVE_BOOL_KEYS)
        has_pos_count = any(
            isinstance(obj.get(ck), int) and not isinstance(obj.get(ck), bool) and obj[ck] > 0
            for ck in _NOOP_ZERO_KEYS
        )
        if not (has_pos_bool or has_pos_count):
            return True
    # GraphQL errors / null-data / nested-data no-op detection
    errs = obj.get("errors")
    has_gql_errors = isinstance(errs, list) and len(errs) > 0
    if "data" in obj:
        data = obj["data"]
        if data is None:
            return True
        if isinstance(data, dict):
            if not data:
                return True

            def _is_noop_val(val: Any) -> bool:
                if val is None or val is False or val == [] or val == {}:
                    return True
                if isinstance(val, int) and not isinstance(val, bool) and val == 0:
                    return True
                if isinstance(val, dict):
                    return _is_noop_dict(val, depth + 1)
                return False

            if all(_is_noop_val(v) for v in data.values()):
                return True
        elif has_gql_errors and data in (False, [], ""):
            return True
    elif has_gql_errors:
        return True
    return False


def is_silent_noop(method: str, status: int, body: str) -> bool:
    """Canonical detector for state-changing HTTP 200/201/202 responses (never 204) that performed no actual mutation."""
    if method.upper() not in ("POST", "PUT", "PATCH", "DELETE") or status not in (200, 201, 202):
        return False
    s = (body or "").strip()
    if s in ("", "{}", "[]", "null", "false"):
        return True
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except ValueError:
            return False
        if isinstance(obj, dict):
            return _is_noop_dict(obj)
    return False


def _parse_cc_directives(cache_control: str | None) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for part in (cache_control or "").split(","):
        tok = part.strip()
        if not tok:
            continue
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k.strip().lower()] = v.strip().strip('"')
        else:
            out[tok.lower()] = None
    return out


def _positive_int(val: str | None) -> int:
    if not val:
        return 0
    for seg in str(val).split(","):
        s = seg.strip()
        if s.isdigit():
            n = int(s)
            if n > 0:
                return n
    return 0


def extract_cache_headers(resp_headers: dict[str, Any]) -> dict[str, str]:
    """Return present cache-related response headers (normalized lowercase keys, truncated values)."""
    out: dict[str, str] = {}
    for k, v in (resp_headers or {}).items():
        low = str(k).lower()
        if low in CACHE_METADATA_HEADERS:
            out[low] = str(v)[:160]
    return out


def has_caching_evidence(resp_headers: dict[str, Any]) -> bool:
    """True when response headers show evidence of a CDN/reverse-proxy caching layer."""
    for k, v in (resp_headers or {}).items():
        low = str(k).lower()
        if low in _CACHE_LAYER_HEADERS and str(v).strip():
            return True
        if low == "age" and _positive_int(str(v)) > 0:
            return True
    cc = _parse_cc_directives(_hdr_lookup(resp_headers, "cache-control"))
    if "s-maxage" in cc and _positive_int(cc.get("s-maxage")) > 0:
        return True
    return False


def is_cache_hit(resp_headers: dict[str, Any]) -> bool:
    """True when the response says it was served from a cache (HIT-style status header, X-Cache-Hits > 0, or Age > 0)."""
    return _is_cacheable_response(resp_headers)[1]


def _is_cacheable_response(resp_headers: dict[str, Any]) -> tuple[bool, bool]:
    """Return (is_cacheable, is_cache_hit) from response headers."""
    cc = _parse_cc_directives(_hdr_lookup(resp_headers, "cache-control"))
    if "private" in cc or "no-store" in cc:
        return False, False

    is_hit = False
    for hname in _CACHE_STATUS_HEADERS:
        hv = _hdr_lookup(resp_headers, hname)
        if hv and _CACHE_HIT_RE.search(hv):
            is_hit = True
            break
    if not is_hit and _positive_int(_hdr_lookup(resp_headers, "x-cache-hits")) > 0:
        is_hit = True
    if not is_hit and _positive_int(_hdr_lookup(resp_headers, "age")) > 0:
        is_hit = True

    if is_hit:
        return True, True

    for hname in _CACHE_STATUS_HEADERS:
        hv = _hdr_lookup(resp_headers, hname)
        if hv and _CACHE_NON_CACHEABLE_RE.search(hv):
            return False, False

    if has_caching_evidence(resp_headers):
        return True, False
    if "public" in cc:
        return True, False
    if _positive_int(cc.get("max-age")) > 0 or _positive_int(cc.get("s-maxage")) > 0:
        return True, False
    return False, False


def _is_dynamic_content(content_type: str | None, resp_body: str) -> bool:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct:
        if any(s in ct for s in _DYNAMIC_CT_SUBSTRINGS):
            return True
        if any(ct.startswith(p) for p in _STATIC_CT_PREFIXES) or any(s in ct for s in _STATIC_CT_SUBSTRINGS):
            return False
    stripped = (resp_body or "").lstrip()[:64].lower()
    return stripped.startswith(("{", "[", "<!doctype", "<html"))


def _is_static_response(path: str, content_type: str | None, resp_body: str) -> bool:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if any(ct.startswith(p) for p in _STATIC_CT_PREFIXES) or any(s in ct for s in _STATIC_CT_SUBSTRINGS):
        return True
    if _STATIC_EXT_RE.search(path or "") and not _is_dynamic_content(content_type, resp_body):
        return True
    return False


def compute_cache_signals(
    *,
    actor: str,
    method: str,
    url: str,
    req_headers: dict[str, Any],
    status: int,
    resp_headers: dict[str, Any],
    resp_body: str,
) -> list[str]:
    """Deterministic web cache auto-signals (CACHE_HIT_AUTHENTICATED, UNKEYED_HEADER_REFLECTED, CACHE_DECEPTION_CANDIDATE)."""
    signals: list[str] = []
    is_cacheable, is_hit = _is_cacheable_response(resp_headers)
    if not is_cacheable:
        return signals

    pu = urlsplit(url)
    raw_path = pu.path or "/"
    ct = _hdr_lookup(resp_headers, "content-type") or ""
    is_auth_actor = bool(actor) and actor.lower() not in ("unauth", "direct")

    # 1. CACHE_HIT_AUTHENTICATED
    if is_auth_actor and 200 <= status < 300 and is_hit and not _is_static_response(raw_path, ct, resp_body):
        signals.append("CACHE_HIT_AUTHENTICATED")

    # 2. UNKEYED_HEADER_REFLECTED:<header>
    vary_raw = _hdr_lookup(resp_headers, "vary") or ""
    vary_tokens = {v.strip().lower() for v in vary_raw.split(",") if v.strip()}
    if "*" not in vary_tokens and req_headers:
        loc = _hdr_lookup(resp_headers, "location") or ""
        req_host = (pu.hostname or "").lower()
        req_scheme = (pu.scheme or "").lower()
        body_sample = resp_body[:65_536] if resp_body else ""
        for rk, rv in req_headers.items():
            hdr_low = str(rk).lower().strip()
            if not hdr_low or hdr_low in vary_tokens or hdr_low.startswith("x-hb-"):
                continue
            if hdr_low not in _UNKEYED_CANDIDATE_HEADERS:
                if not hdr_low.startswith("x-") or hdr_low in _IGNORED_UNKEYED_HEADERS:
                    continue
            val = str(rv or "").strip()
            if len(val) < 6:
                continue
            val_low = val.lower()
            if val_low == req_host:
                continue
            reflected = False
            if hdr_low in ("x-forwarded-scheme", "x-forwarded-proto") and val_low in ("http", "https"):
                if req_scheme and val_low != req_scheme and loc.lower().startswith(f"{val_low}://"):
                    reflected = True
            elif val_low not in _TRIVIAL_REFLECT_VALUES:
                boundary_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(val)}(?![A-Za-z0-9_])")
                if (loc and boundary_re.search(loc)) or (body_sample and boundary_re.search(body_sample)):
                    reflected = True
            if reflected:
                tag = f"UNKEYED_HEADER_REFLECTED:{hdr_low}"
                if tag not in signals:
                    signals.append(tag)

    # 3. CACHE_DECEPTION_CANDIDATE
    if (
        is_auth_actor
        and 200 <= status < 300
        and resp_body.strip()
        and _DECEPTION_PATH_RE.search(raw_path)
        and _is_dynamic_content(ct, resp_body)
    ):
        signals.append("CACHE_DECEPTION_CANDIDATE")

    return signals


def compute_auto_signals(
    store: "HuntStore",
    *,
    target_id: str,
    actor: str,
    method: str,
    url: str,
    req_headers: dict[str, str],
    status: int,
    resp_headers: dict[str, Any],
    resp_body: str,
    body_hash: str,
    req_body: str | None = None,
) -> list[str]:
    """Deterministic Gateway Auto-Signals (implementation.md §3.4)."""
    signals: list[str] = []

    # 1. Cross-actor CANARY_LEAK detection (gated on 2xx or WebSocket 101, excluding request-body reflection)
    if resp_body and (200 <= status < 300 or status == 101):
        req_body_s = (
            req_body
            if isinstance(req_body, str)
            else (json.dumps(req_body) if req_body is not None else "")
        )
        for obj in store.list_actor_objects(target_id):
            canary = str(obj["canary_token"] or "").strip()
            owner = str(obj["actor"] or "")
            if canary and owner != actor and canary in resp_body and not (req_body_s and canary in req_body_s):
                tag = f"CANARY_LEAK:{owner}:{canary}"
                if tag not in signals:
                    signals.append(tag)

    # 2. EMPTY_200_NOOP on state-changing verb
    if is_silent_noop(method, status, resp_body):
        signals.append("EMPTY_200_NOOP")

    # 3. SAME_BODY_AS_OWNER (non-trivial 200 matching user_a on same endpoint)
    if status == 200 and actor != "user_a" and len(resp_body.encode("utf-8")) >= 32:
        host = urlparse(url).hostname or ""
        shape = canonical_path_shape(url)
        row = store.conn.execute(
            """
            SELECT flow_id FROM observations
            WHERE target_id=? AND actor_profile='user_a' AND host=? AND method=? AND path_shape=? AND status=200 AND body_hash=?
            ORDER BY ts DESC LIMIT 1
            """,
            (target_id, host, method.upper(), shape, body_hash),
        ).fetchone()
        if row is not None:
            signals.append(f"SAME_BODY_AS_OWNER:{row['flow_id']}")

    # 4. CORS_REFLECTS_ORIGIN_WITH_CREDS
    req_origin = _hdr_lookup(req_headers, "origin")
    acao = _hdr_lookup(resp_headers, "access-control-allow-origin")
    acac = (_hdr_lookup(resp_headers, "access-control-allow-credentials") or "").lower()
    if acao and acac == "true" and ((req_origin and acao == req_origin) or acao == "*"):
        signals.append("CORS_REFLECTS_ORIGIN_WITH_CREDS")

    # 5. COOKIE_MISSING_FLAGS (inspect every Set-Cookie value individually)
    for set_cookie in _hdr_lookup_all(resp_headers, "set-cookie"):
        if _SESSION_COOKIE_RE.search(set_cookie):
            low_c = set_cookie.lower()
            missing = [f for f in ("httponly", "secure") if f not in low_c]
            if missing:
                sig = f"COOKIE_MISSING_FLAGS:{','.join(missing)}"
                if sig not in signals:
                    signals.append(sig)

    # 6. GRAPHQL_INTROSPECTION_OPEN
    if '"__schema"' in resp_body and '"types"' in resp_body:
        signals.append("GRAPHQL_INTROSPECTION_OPEN")

    # 7. OPEN_REDIRECT_EXTERNAL
    if status in (301, 302, 303, 307, 308):
        loc = _hdr_lookup(resp_headers, "location")
        if loc and loc.startswith(("http://", "https://", "//")):
            loc_host = (urlparse(loc if "://" in loc else f"https:{loc}").hostname or "").lower()
            req_host = (urlparse(url).hostname or "").lower()
            if loc_host and req_host and loc_host != req_host and not loc_host.endswith(f".{req_host}"):
                signals.append(f"OPEN_REDIRECT_EXTERNAL:{loc_host}")

    # 8. CSWSH_ORIGIN_ACCEPTED (cross-origin authenticated WebSocket 101 handshake)
    if status == 101 and req_origin:
        has_auth = bool(_hdr_lookup(req_headers, "cookie") or _hdr_lookup(req_headers, "authorization"))
        if has_auth:
            orig_clean = req_origin.strip().lower()
            is_cross_origin = orig_clean == "null"
            if not is_cross_origin:
                op = urlparse(orig_clean)
                tp = urlparse(url)
                o_scheme = op.scheme
                t_scheme = {"ws": "http", "wss": "https"}.get(tp.scheme.lower(), tp.scheme.lower())
                o_port = op.port or (443 if o_scheme == "https" else 80)
                t_port = tp.port or (443 if t_scheme == "https" else 80)
                o_host = (op.hostname or "").lower()
                t_host = (tp.hostname or "").lower()
                is_cross_origin = bool(o_host and t_host) and (o_scheme, o_host, o_port) != (t_scheme, t_host, t_port)
            if is_cross_origin:
                signals.append("CSWSH_ORIGIN_ACCEPTED")

    # 9. Web cache signals (CACHE_HIT_AUTHENTICATED, UNKEYED_HEADER_REFLECTED, CACHE_DECEPTION_CANDIDATE)
    for csig in compute_cache_signals(
        actor=actor,
        method=method,
        url=url,
        req_headers=req_headers,
        status=status,
        resp_headers=resp_headers,
        resp_body=resp_body,
    ):
        if csig not in signals:
            signals.append(csig)

    return signals


def persist_observation(
    store: "HuntStore",
    flows_dir: Path,
    *,
    target_id: str,
    actor: str,
    method: str,
    url: str,
    req_headers: dict[str, Any] | None,
    req_body: str | None,
    status: int,
    resp_headers: dict[str, Any] | None,
    resp_body: str,
    content_type: str | None = None,
    raw_resp_bytes: bytes | None = None,
    flow_payload: dict[str, Any] | None = None,
    extra_entities: dict[str, Any] | None = None,
    host: str | None = None,
    scope_status: str = "in_scope",
    unreliable: int = 0,
    stitch_workflow: bool = True,
    flow_id: str | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Shared observation persistence across proxy, browser, gateway, and Stage 0.

    Writes `<flows_dir>/<flow_id>.json.gz`, computes full 64-char SHA-256 `body_hash`,
    extracts `auto_ids`, evaluates all `compute_auto_signals()` + `extract_high_signal_markers()`,
    inserts the SQLite `Observation`, and optionally stitches multi-step workflows.
    """
    import gzip

    from hackbot.core.models import Observation
    from hackbot.core.util import new_ulid, safe_json_dumps, utc_now_iso

    flow_id = flow_id or new_ulid("flow_")
    flows_dir.mkdir(parents=True, exist_ok=True)
    flow_path = flows_dir / f"{flow_id}.json.gz"
    meth = str(method or "GET").upper()
    ct = str(content_type if content_type is not None else (_hdr_lookup(resp_headers or {}, "content-type") or ""))
    req_hdrs_clean: dict[str, str] = {str(k): str(v) for k, v in (req_headers or {}).items()}
    resp_hdrs_clean: dict[str, Any] = dict(resp_headers or {})
    body_text = str(resp_body or "")
    body_bytes = raw_resp_bytes if raw_resp_bytes is not None else body_text.encode("utf-8")

    payload_to_write = (
        dict(flow_payload)
        if flow_payload is not None
        else {
            "actor": actor,
            "url": url,
            "method": meth,
            "status": int(status),
            "content_type": ct,
            "request_headers": req_hdrs_clean,
            "request_body": req_body,
            "response_headers": resp_hdrs_clean,
            "response_body": body_text,
        }
    )
    with gzip.open(flow_path, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps(payload_to_write, ensure_ascii=True))

    body_hash = sha256_text(body_text)
    is_binary = is_binary_response(ct, body_bytes)
    resp_artifacts = [] if is_binary else extract_response_artifacts(int(status), resp_hdrs_clean, body_text, ct)
    auto_ids = [a for a in resp_artifacts if a["artifact_class"] == "dataflow_id"]
    auto_signals = compute_auto_signals(
        store,
        target_id=target_id,
        actor=actor,
        method=meth,
        url=url,
        req_headers=req_hdrs_clean,
        status=int(status),
        resp_headers=resp_hdrs_clean,
        resp_body="" if is_binary else body_text,
        body_hash=body_hash,
        req_body=req_body,
    )
    markers = [] if is_binary else (extract_high_signal_markers(body_text) if 200 <= int(status) < 600 else [])
    signals: list[str] = list(dict.fromkeys([*auto_signals, *markers]))

    entities_obj: dict[str, Any] = {}
    if extra_entities:
        entities_obj.update(extra_entities)
    entities_obj["auto_ids"] = auto_ids
    if signals:
        prev_sigs = entities_obj.get("signals")
        if isinstance(prev_sigs, list):
            entities_obj["signals"] = list(dict.fromkeys([*(str(s) for s in prev_sigs if s), *signals]))
        else:
            entities_obj["signals"] = signals
    if has_caching_evidence(resp_hdrs_clean):
        cache_hdrs = extract_cache_headers(resp_hdrs_clean)
        if cache_hdrs:
            entities_obj["cache_headers"] = cache_hdrs

    pu = urlparse(url)
    obs_host = (host if host is not None else (pu.hostname or "")).lower()
    obs = Observation(
        flow_id=flow_id,
        ts=utc_now_iso(),
        target_id=target_id,
        actor_profile=actor,
        host=obs_host,
        method=meth,
        path_shape=canonical_path_shape(url),
        status=int(status),
        content_type=ct or None,
        body_hash=body_hash,
        body_len=len(body_bytes),
        flow_file_ref=str(flow_path),
        entities_json=safe_json_dumps(entities_obj),
        scope_status=scope_status,
        unreliable=int(unreliable),
        run_id=run_id,
    )
    store.insert_observation(obs)

    if stitch_workflow and meth in ("POST", "PUT", "PATCH", "DELETE") and 200 <= int(status) < 400:
        try:
            from hackbot.surfaces.web import workflow as wf_mod

            wf_req_hdrs = payload_to_write.get("request_headers")
            wf_mod.record_step_and_stitch(
                store,
                target_id=target_id,
                actor=actor,
                method=meth,
                status=int(status),
                url=url,
                request_body=req_body,
                flow_id=flow_id,
                path_shape=obs.path_shape,
                request_headers=wf_req_hdrs if isinstance(wf_req_hdrs, dict) else req_hdrs_clean,
                resp_headers=resp_hdrs_clean,
                auto_ids=resp_artifacts,
            )
        except Exception:
            pass

    return {
        "flow_id": flow_id,
        "flow_path": str(flow_path),
        "body_hash": body_hash,
        "auto_ids": auto_ids,
        "resp_artifacts": resp_artifacts,
        "signals": signals,
        "observation": obs,
        "is_binary": is_binary,
    }


CDN_NOISE_HEADERS: frozenset[str] = frozenset(
    {
        "report-to",
        "nel",
        "cf-ray",
        "alt-svc",
        "server-timing",
        "expect-ct",
        "priority",
        "x-amz-cf-id",
        "x-amz-cf-pop",
        "x-served-by",
        "x-timer",
    }
)


def strip_cdn_noise_headers(headers: dict[str, Any]) -> dict[str, Any]:
    """Drop verbose CDN telemetry headers while preserving security-relevant cache headers (cf-cache-status, x-cache, x-cache-hits)."""
    return {k: v for k, v in (headers or {}).items() if str(k).lower() not in CDN_NOISE_HEADERS}


_HIGH_SIGNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_LEAK", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("API_SECRET_KEY", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35})\b")),
    ("SQL_ERROR_LEAK", re.compile(r"(?:SQLSTATE\[|sqlite3\.OperationalError|psycopg2\.|java\.sql\.SQLException|MySQLSyntaxErrorException)", re.I)),
    ("STACK_TRACE_LEAK", re.compile(r"Traceback \(most recent call last\):")),
)


def extract_high_signal_markers(body_text: str) -> list[str]:
    """Extract generic real-world high-signal response markers (private keys, cloud/API secrets, SQL/stack traces)."""
    if not body_text:
        return []
    out: list[str] = []
    seen: set[str] = set()
    sample = body_text[:65_536]
    for kind, pat in _HIGH_SIGNAL_PATTERNS:
        if pat.search(sample) and kind not in seen:
            seen.add(kind)
            out.append(kind)
            if len(out) >= 8:
                return out
    return out


_HTML_SCRIPT_STYLE_RE = re.compile(r"(?is)<(?:script|style)[^>]*>.*?</(?:script|style)>")
_HTML_HIDDEN_INPUT_RE = re.compile(r"(?i)<input\b[^>]*type=[\"']hidden[\"'][^>]*>")
_HTML_BLOCK_BREAK_RE = re.compile(r"(?i)</?(?:p|div|li|tr|td|th|h[1-6]|br|section|article|main|header|footer|pre)\b[^>]*>")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_HREF_RE = re.compile(r"""(?i)\b(?:href|action)=["']([^"'#]{1,200})["']""")
_ROLE_ENUM_JSON_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:role|roles|status|state|tier|plan|level|scope|scopes|perm|perms|permission|permissions|access|privilege|kind|type)(?:$|_)"
)
_PURE_NOISE_LINE_RE = re.compile(r"^(?:[0-9a-f-]{16,}|[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.Z+-]+|\d+)$", re.I)
_DYN_ID_NORM_RE = re.compile(
    r"\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-z]{2,12}_[0-9a-f]{6,}|[0-9a-f]{16,}|\d{3,})\b",
    re.I,
)


def _norm_unit_template(text: str) -> str:
    """Normalize dynamic per-user IDs / UUIDs / hex / counters into templates."""
    return _DYN_ID_NORM_RE.sub("<ID>", text)


def _norm_link_template(href: str) -> str:
    raw = (href or "").strip()
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        pu = urlparse(raw)
        path_norm = _DYN_ID_NORM_RE.sub("{id}", canonical_path_shape(pu.path or "/"))
        return f"{(pu.hostname or '').lower()}{path_norm}"
    return _DYN_ID_NORM_RE.sub("{id}", canonical_path_shape(raw.split("?", 1)[0]))


def extract_semantic_units(body_text: str, content_type: str = "") -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Extract normalized `(template_key, display_text)` semantic units and links for monotonic delta detection.

    Normalizes dynamic IDs (`acct_*`, UUIDs, hex, counters) so per-actor IDs do not churn, and tracks JSON
    structural key/state transitions (`empty` <-> `set`, booleans, role/status enums) instead of raw text churn.
    """
    sample = (body_text or "")[:65_536]
    if not sample.strip():
        return [], []
    ct = (content_type or "").lower()
    units: list[tuple[str, str]] = []
    seen_u: set[str] = set()
    links: list[tuple[str, str]] = []
    seen_l: set[str] = set()

    if "json" in ct or sample.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(sample)
        except ValueError:
            parsed = None
        if parsed is not None:
            def _add_unit(tpl: str, disp: str) -> None:
                if tpl not in seen_u and len(units) < 120:
                    seen_u.add(tpl)
                    units.append((tpl, disp[:180]))

            def _walk(node: Any, prefix: str = "", depth: int = 0) -> None:
                if depth > 4 or len(units) >= 120:
                    return
                if isinstance(node, dict):
                    for k, v in node.items():
                        ks = str(k)
                        if VOLATILE_KEY_RE.search(ks):
                            continue
                        p = f"{prefix}.{ks}" if prefix else ks
                        if isinstance(v, dict):
                            _add_unit(f"json:{p}:dict", f"{p}={{...}}")
                            _walk(v, p, depth + 1)
                        elif isinstance(v, list):
                            st = "nonempty" if len(v) > 0 else "empty"
                            _add_unit(f"json:{p}:list={st}", f"{p}=[{len(v)} items]")
                            if v:
                                _walk(v[0], f"{p}[]", depth + 1)
                        elif isinstance(v, bool):
                            _add_unit(f"json:{p}:bool={str(v).lower()}", f"{p}={str(v).lower()}")
                        elif v is None or (isinstance(v, str) and not v.strip()):
                            _add_unit(f"json:{p}:empty", f"{p}=empty")
                        else:
                            vs = str(v).strip()
                            if _ROLE_ENUM_JSON_KEY_RE.search(ks) and len(vs) <= 40:
                                _add_unit(f"json:{p}={_norm_unit_template(vs).lower()}", f"{p}={vs}")
                            else:
                                _add_unit(f"json:{p}:set", f"{p}={vs[:140]}")
                elif isinstance(node, list):
                    st = "nonempty" if len(node) > 0 else "empty"
                    _add_unit(f"json:{prefix or 'root'}:list={st}", f"{prefix or 'root'}=[{len(node)} items]")
                    if node:
                        _walk(node[0], f"{prefix}[]", depth + 1)

            _walk(parsed)
            return units, []

    for lm in _HTML_HREF_RE.finditer(sample):
        href = lm.group(1).strip()
        if href and not href.startswith(("javascript:", "mailto:", "data:")):
            ltpl = _norm_link_template(href)
            if ltpl and ltpl not in seen_l:
                seen_l.add(ltpl)
                links.append((ltpl, href[:160]))
                if len(links) >= 60:
                    break

    cleaned = _HTML_SCRIPT_STYLE_RE.sub("\n", sample)
    cleaned = _HTML_HIDDEN_INPUT_RE.sub("", cleaned)
    cleaned = _HTML_BLOCK_BREAK_RE.sub("\n", cleaned)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    for raw_ln in cleaned.splitlines():
        ln = " ".join(raw_ln.split()).strip()
        if len(ln) < 6 or _PURE_NOISE_LINE_RE.match(ln):
            continue
        clipped = ln[:180]
        tpl = _norm_unit_template(clipped)
        if tpl not in seen_u:
            seen_u.add(tpl)
            units.append((tpl, clipped))
            if len(units) >= 120:
                break
    return units, links


def compute_response_delta(
    baseline_units: set[str],
    baseline_links: set[str],
    cur_units: list[tuple[str, str]],
    cur_links: list[tuple[str, str]],
    *,
    mutate_baseline: bool = True,
) -> dict[str, list[str]] | None:
    """Return genuinely new structural text blocks or links relative to an endpoint's monotonic baseline.

    Requires >= 30% template overlap with the baseline when the baseline is multi-line so unrelated templates
    (e.g. login redirect or error page) neither fire noisy diffs nor pollute the baseline.
    When `mutate_baseline=True` (default), newly seen templates are merged into the baseline so each
    structural state transition fires at most once per endpoint.
    """
    new_u = [(t, d) for t, d in cur_units if t not in baseline_units]
    new_l = [(t, d) for t, d in cur_links if t not in baseline_links]
    if not new_u and not new_l:
        return None
    if len(baseline_units) >= 4 and cur_units:
        overlap = sum(1 for t, _ in cur_units if t in baseline_units) / max(1, min(len(baseline_units), len(cur_units)))
        if overlap < 0.30:
            return None
    if mutate_baseline:
        baseline_units.update(t for t, _ in new_u)
        baseline_links.update(t for t, _ in new_l)
    new_lines = [d for _, d in new_u]
    new_links = [d for _, d in new_l]
    if len(new_lines) > 12 and not new_links:
        new_lines = new_lines[:4]
    out: dict[str, list[str]] = {}
    if new_lines:
        out["new_lines"] = new_lines[:6]
    if new_links:
        out["new_links"] = new_links[:6]
    return out or None


def _extract_flow_parts(flow: dict[str, Any]) -> tuple[int | None, str, dict[str, str], str]:
    """Normalize either a `_read_obs_flow` bundle or a flat response dict into `(status, content_type, headers, body)`."""
    if not isinstance(flow, dict):
        return None, "", {}, ""
    inner = flow.get("flow") if isinstance(flow.get("flow"), dict) else flow
    obs = flow.get("observation") if isinstance(flow.get("observation"), dict) else {}
    raw_status = inner.get("status", obs.get("status", flow.get("status")))
    status = int(raw_status) if raw_status is not None else None
    raw_hdrs = inner.get("response_headers")
    if not isinstance(raw_hdrs, dict):
        raw_hdrs = inner.get("headers") if isinstance(inner.get("headers"), dict) else {}
    cleaned_hdrs = strip_cdn_noise_headers(raw_hdrs)
    headers = {str(k).lower(): str(v) for k, v in cleaned_hdrs.items()}
    ct = str(inner.get("content_type") or obs.get("content_type") or headers.get("content-type") or "")
    raw_body = inner.get("response_body") if "response_body" in inner else inner.get("body")
    if raw_body is None:
        body = ""
    elif isinstance(raw_body, str):
        body = raw_body
    else:
        body = json.dumps(raw_body, sort_keys=True, ensure_ascii=True)
    return status, ct, headers, body


def _try_parse_json(body: str) -> tuple[bool, Any]:
    s = (body or "").strip()
    if s[:1] not in ("{", "["):
        return False, None
    try:
        return True, json.loads(s)
    except ValueError:
        return False, None


def _diff_json_nodes(
    a: Any,
    b: Any,
    *,
    path: str,
    added_keys: dict[str, Any],
    changed_values: dict[str, dict[str, Any]],
    removed_keys: dict[str, Any],
    max_list: int,
    max_diffs: int,
) -> None:
    if len(added_keys) + len(changed_values) + len(removed_keys) >= max_diffs:
        return
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a.keys()) | set(b.keys()), key=str):
            if len(added_keys) + len(changed_values) + len(removed_keys) >= max_diffs:
                return
            p = f"{path}.{k}" if path else str(k)
            if k not in a:
                added_keys[p] = b[k]
            elif k not in b:
                removed_keys[p] = a[k]
            else:
                _diff_json_nodes(
                    a[k],
                    b[k],
                    path=p,
                    added_keys=added_keys,
                    changed_values=changed_values,
                    removed_keys=removed_keys,
                    max_list=max_list,
                    max_diffs=max_diffs,
                )
        return
    if isinstance(a, list) and isinstance(b, list):
        limit = min(max(len(a), len(b)), max_list)
        for i in range(limit):
            if len(added_keys) + len(changed_values) + len(removed_keys) >= max_diffs:
                return
            p = f"{path}[{i}]"
            if i >= len(a):
                added_keys[p] = b[i]
            elif i >= len(b):
                removed_keys[p] = a[i]
            else:
                _diff_json_nodes(
                    a[i],
                    b[i],
                    path=p,
                    added_keys=added_keys,
                    changed_values=changed_values,
                    removed_keys=removed_keys,
                    max_list=max_list,
                    max_diffs=max_diffs,
                )
        return
    if (type(a) is bool) != (type(b) is bool) or a != b:
        changed_values[path or "$"] = {"before": a, "after": b}


def diff_flows(
    flow_a: dict[str, Any],
    flow_b: dict[str, Any],
    *,
    max_list: int = 50,
    max_diffs: int = 100,
) -> dict[str, Any]:
    """Structurally diff two HTTP flows across masked JSON trees/arrays, HTML semantic blocks/links, and headers."""
    status_a, ct_a, hdrs_a, body_a = _extract_flow_parts(flow_a)
    status_b, ct_b, hdrs_b, body_b = _extract_flow_parts(flow_b)

    header_diffs: dict[str, dict[str, Any]] = {}
    for hk in sorted(set(hdrs_a.keys()) | set(hdrs_b.keys())):
        va = hdrs_a.get(hk)
        vb = hdrs_b.get(hk)
        if va != vb:
            header_diffs[hk] = {"before": va, "after": vb}

    added_keys: dict[str, Any] = {}
    changed_values: dict[str, dict[str, Any]] = {}
    removed_keys: dict[str, Any] = {}
    html_diff: dict[str, list[str]] = {
        "added_lines": [],
        "removed_lines": [],
        "added_links": [],
        "removed_links": [],
    }

    ok_a, json_a = _try_parse_json(body_a)
    ok_b, json_b = _try_parse_json(body_b)
    if ok_a and ok_b:
        masked_a = mask_volatile(json_a, max_list=max_list)
        masked_b = mask_volatile(json_b, max_list=max_list)
        _diff_json_nodes(
            masked_a,
            masked_b,
            path="",
            added_keys=added_keys,
            changed_values=changed_values,
            removed_keys=removed_keys,
            max_list=max_list,
            max_diffs=max_diffs,
        )
    else:
        units_a, links_a = extract_semantic_units(body_a, ct_a)
        units_b, links_b = extract_semantic_units(body_b, ct_b)
        ua_keys = {t for t, _ in units_a}
        ub_keys = {t for t, _ in units_b}
        la_keys = {t for t, _ in links_a}
        lb_keys = {t for t, _ in links_b}
        html_diff["added_lines"] = [d for t, d in units_b if t not in ua_keys][:max_diffs]
        html_diff["removed_lines"] = [d for t, d in units_a if t not in ub_keys][:max_diffs]
        html_diff["added_links"] = [d for t, d in links_b if t not in la_keys][:max_diffs]
        html_diff["removed_links"] = [d for t, d in links_a if t not in lb_keys][:max_diffs]

    status_changed = status_a != status_b
    has_html = any(bool(v) for v in html_diff.values())
    changed = bool(status_changed or added_keys or changed_values or removed_keys or has_html or header_diffs)
    return {
        "status_before": status_a,
        "status_after": status_b,
        "status_changed": status_changed,
        "added_keys": added_keys,
        "changed_values": changed_values,
        "removed_keys": removed_keys,
        "html_diff": html_diff,
        "header_diffs": header_diffs,
        "changed": changed,
    }


def has_genuine_state_change(
    before_body: str | None,
    after_body: str | None,
    *,
    content_type: str = "",
) -> bool:
    """Return True iff `after_body` differs structurally from `before_body` after volatile-field masking."""
    if before_body is None or after_body is None:
        return False
    diff = diff_flows(
        {"body": before_body, "content_type": content_type},
        {"body": after_body, "content_type": content_type},
    )
    if diff["added_keys"] or diff["changed_values"] or diff["removed_keys"] or any(diff["html_diff"].values()):
        return True
    ok_a, _ = _try_parse_json(before_body)
    ok_b, _ = _try_parse_json(after_body)
    if ok_a and ok_b:
        return False
    # For short plain-text bodies (non-JSON, non-HTML) below semantic-unit length floor, fall back to normalized text.
    if "<" not in before_body and "<" not in after_body:
        return " ".join(before_body.split()) != " ".join(after_body.split())
    return False


def inspected_flows_path(var_dir: Path, target_id: str) -> Path:
    return Path(var_dir) / f"inspected-flows-{target_id}.txt"


def load_inspected_flows(var_dir: Path, target_id: str) -> set[str]:
    p = inspected_flows_path(var_dir, target_id)
    if not p.is_file():
        return set()
    try:
        return {ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()}
    except OSError:
        return set()


def record_inspected_flow(var_dir: Path, target_id: str, flow_id: str) -> None:
    fid = (flow_id or "").strip()
    if not fid:
        return
    p = inspected_flows_path(var_dir, target_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(fid + "\n")


def find_unreviewed_proxy_alerts(
    store: "HuntStore",
    target_id: str,
    *,
    seen_flow_ids: set[str] | None = None,
    require_strong_delta: bool = False,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Return unreviewed high-signal / response-delta proxy flows never inspected via `hb obs get` or cited in a verdict."""
    cited_flows: set[str] = set(seen_flow_ids or set())
    for row in store.conn.execute(
        """
        SELECT v.proof_artifacts_json, v.reason
        FROM verdicts v
        JOIN candidates c ON c.cand_id = v.cand_id
        WHERE c.target_id = ?
        """,
        (target_id,),
    ).fetchall():
        for blob in (row["proof_artifacts_json"], row["reason"]):
            if blob:
                cited_flows.update(_FLOW_ID_REF_RE.findall(str(blob)))

    obs_rows = store.conn.execute(
        """
        SELECT flow_id, ts, actor_profile, method, path_shape, content_type, entities_json
        FROM observations
        WHERE target_id = ?
          AND (entities_json LIKE '%"signals"%' OR entities_json LIKE '%"delta"%')
        ORDER BY ts ASC
        """,
        (target_id,),
    ).fetchall()
    if not obs_rows:
        return []

    # Any high-signal marker already covered by a cited/inspected flow should not re-alert on duplicate flows.
    covered_signals: set[str] = set()
    for r in obs_rows:
        if str(r["flow_id"]) in cited_flows:
            ent = safe_json_loads(r["entities_json"], {})
            if isinstance(ent, dict):
                for sg in ent.get("signals") or []:
                    covered_signals.add(str(sg))

    sig_alerts: list[dict[str, Any]] = []
    link_alerts: list[dict[str, Any]] = []
    other_alerts: list[dict[str, Any]] = []
    seen_sigs: set[str] = set()
    seen_delta_keys: set[str] = set()

    for r in obs_rows:
        fid = str(r["flow_id"])
        if fid in cited_flows:
            continue
        ent = safe_json_loads(r["entities_json"], {})
        if not isinstance(ent, dict):
            continue
        # SAME_BODY_AS_OWNER and bare COOKIE_MISSING_FLAGS are low-precision informational hints
        # (never standalone exploitable proof alerts) and must not trigger blocking Stop-hook gates.
        raw_sigs = [
            str(s)
            for s in (ent.get("signals") or [])
            if str(s)
            and not str(s).startswith(("SAME_BODY_AS_OWNER:", "COOKIE_MISSING_FLAGS:"))
            and str(s) not in covered_signals
        ]
        fresh_sigs = [s for s in raw_sigs if s not in seen_sigs]
        delta = ent.get("delta") if isinstance(ent.get("delta"), dict) else None
        new_links = [str(x) for x in (delta.get("new_links") or []) if str(x)] if delta else []
        new_lines = [str(x) for x in (delta.get("new_lines") or []) if str(x)] if delta else []
        is_json = "json" in str(r["content_type"] or "").lower()

        if fresh_sigs:
            seen_sigs.update(fresh_sigs)
            item: dict[str, Any] = {
                "flow_id": fid,
                "method": str(r["method"]),
                "path": str(r["path_shape"]),
                "actor": str(r["actor_profile"]),
                "signals": fresh_sigs[:4],
            }
            if new_links:
                item["new_links"] = new_links[:4]
            if new_lines:
                item["new_lines"] = new_lines[:3]
            sig_alerts.append(item)
            continue

        if not delta or (not new_links and not new_lines):
            continue
        # Strong delta = newly unlocked links OR a new non-JSON (HTML/text) semantic line.
        is_strong = bool(new_links) or (not is_json and bool(new_lines))
        if require_strong_delta and not is_strong:
            continue
        dkey = f"{r['path_shape']}|{'|'.join(new_links[:3])}|{'|'.join(_norm_unit_template(x) for x in new_lines[:2])}"
        if dkey in seen_delta_keys:
            continue
        seen_delta_keys.add(dkey)
        item = {
            "flow_id": fid,
            "method": str(r["method"]),
            "path": str(r["path_shape"]),
            "actor": str(r["actor_profile"]),
        }
        if new_links:
            item["new_links"] = new_links[:4]
        if new_lines:
            item["new_lines"] = new_lines[:3]
        if new_links:
            link_alerts.append(item)
        else:
            other_alerts.append(item)

    link_alerts.sort(key=lambda a: (-len(a.get("new_links") or []), -len(a.get("new_lines") or [])))
    combined = [*sig_alerts, *link_alerts, *other_alerts]
    return combined[: max(1, int(limit))]


_SSRF_FORM_FIELDS: frozenset[str] = frozenset(
    {
        "url", "website", "webhook", "webhook_url", "callback", "callback_url",
        "target_url", "import_url", "fetch_url", "pdf_url", "image_url", "avatar_url",
        "endpoint", "redirect_url", "source_url", "feed_url", "remote_url",
    }
)
_RACE_SSRF_PATH_RE = re.compile(
    r"(?:^|/)(?:webhooks?|coupons?|redeem|vouchers?|credits?|quotas?|balances?|"
    r"transfers?|withdraw(?:als?)?|exports?|imports?|bundles?|pdf|render|preview|proxy)(?:/|$)",
    re.I,
)
_OAUTH_PATH_RE = re.compile(
    r"(?:^|/)(?:\.well-known/openid-configuration|oauth2?/(?:authorize|token|callback)|"
    r"oidc(?:/|$)|saml2?(?:/|$)|sso/callback)(?:/|$|\?)",
    re.I,
)
_GRAPHQL_PATH_RE = re.compile(r"(?:^|/)(?:graphql|gql)(?:/|$)", re.I)
_REVERSE_PROXY_HEADERS: frozenset[str] = frozenset(
    {
        "via",
        "cf-ray",
        "x-amz-cf-id",
        "x-amz-cf-pop",
        "x-fastly-request-id",
        "x-served-by",
        "x-varnish",
        "x-akamai-transformed",
        "x-envoy-upstream-service-time",
        "x-haproxy-server",
        "x-nginx-proxy",
    }
)
_REVERSE_PROXY_SERVER_RE = re.compile(
    r"\b(?:nginx|haproxy|envoy|cloudflare|cloudfront|varnish|akamai|fastly|apache|trafficserver|ats|caddy|traefik|openresty|awselb|alb)\b",
    re.I,
)


def recommend_micro_skills(
    store: "HuntStore",
    target_id: str,
    *,
    shared: Path | None = None,
    forms: list[dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    """High-precision deterministic micro-skill recommendations backed by hard wire/artifact evidence."""
    t = store.get_target(target_id)
    if t is None:
        return []
    p = store.get_program(str(t["program_id"]))
    program_id = str(p["program_id"]) if p else str(t["program_id"])
    if shared is None and t["shared_folder"]:
        shared = Path(str(t["shared_folder"]))

    routes = store.read_twin_sidecar(program_id, "routes")
    gql_ops = store.read_twin_sidecar(program_id, "graphql_ops")
    sinks = store.read_twin_sidecar(program_id, "sinks")

    if forms is None and shared is not None:
        from hackbot.surfaces.web import html_forms

        forms = html_forms.read_forms_artifact(shared)
    forms = forms or []

    # 1. Inspect stored sessions via strict 3-part JWT parser (never fires on opaque Bearer tokens!)
    from hackbot.surfaces.web.jwt_proto import describe_session_auth

    sessions = store.list_sessions(target_id)
    jwt_actors = [str(s["actor_profile"]) for s in sessions if describe_session_auth(s).get("auth_kind") == "jwt"]

    # 2. Inspect observed HTTP traffic (2xx/3xx paths, content-types, signals, cache headers)
    obs_rows = store.conn.execute(
        "SELECT path_shape, status, content_type, entities_json, flow_file_ref FROM observations WHERE target_id=? LIMIT 2000",
        (target_id,),
    ).fetchall()
    obs_paths = [str(r["path_shape"] or "") for r in obs_rows if 200 <= int(r["status"] or 0) < 400]
    obs_cts = [str(r["content_type"] or "").lower() for r in obs_rows]
    all_paths = list(dict.fromkeys([*routes, *obs_paths]))

    # Check Stage-0 captured pages for JWKS/OIDC JSON or .wasm artifacts
    captured_pages: list[dict[str, Any]] = []
    if shared is not None:
        pages_idx = shared / "site-repo" / "pages" / "index.json"
        if pages_idx.is_file():
            pdata = safe_json_loads(pages_idx.read_text(encoding="utf-8", errors="replace"), {})
            if isinstance(pdata, dict) and isinstance(pdata.get("pages"), list):
                captured_pages = [pg for pg in pdata["pages"] if isinstance(pg, dict)]
    page_paths = [str(pg.get("path") or "") for pg in captured_pages]
    all_paths_with_pages = list(dict.fromkeys([*all_paths, *page_paths]))

    recs: list[dict[str, str]] = []

    # Skill 1: bb-web-jwt-proto (decoded 3-part JWT, JWKS /keys, gRPC/Protobuf, or WASM)
    jwt_reasons: list[str] = []
    if jwt_actors:
        jwt_reasons.append(f"decoded JWT session ({', '.join(jwt_actors[:3])})")
    if any("jwks" in rp.lower() or rp.lower().rstrip("/").endswith("/keys") for rp in all_paths_with_pages):
        jwt_reasons.append("JWKS/keys endpoint")
    if any("grpc" in ct or "protobuf" in ct or "application/wasm" in ct for ct in obs_cts):
        jwt_reasons.append("gRPC/Protobuf/WASM wire content-type")
    if any(rp.lower().endswith(".wasm") for rp in all_paths_with_pages) or (
        shared is not None and (shared / "js").is_dir() and any((shared / "js").glob("*.wasm"))
    ):
        jwt_reasons.append("WASM artifact")
    if jwt_reasons:
        recs.append({"skill": "bb-web-jwt-proto", "reason": "; ".join(jwt_reasons[:2])})

    # Skill 2: bb-web-graphql (GraphQL ops, introspection signal, or /graphql JSON endpoint)
    gql_reasons: list[str] = []
    if gql_ops:
        gql_reasons.append(f"{len(gql_ops)} GraphQL op(s)")
    if any(_GRAPHQL_PATH_RE.search(rp) for rp in all_paths_with_pages):
        gql_reasons.append("/graphql route")
    if any('"GRAPHQL_INTROSPECTION_OPEN"' in str(r["entities_json"] or "") for r in obs_rows):
        gql_reasons.append("open GraphQL introspection")
    if gql_reasons:
        recs.append({"skill": "bb-web-graphql", "reason": "; ".join(gql_reasons[:2])})

    # Skill 3: bb-web-oauth (OIDC discovery, OAuth authorize/token/callback, SAML/SSO)
    oauth_matches = [rp for rp in all_paths_with_pages if _OAUTH_PATH_RE.search(rp)]
    if oauth_matches:
        recs.append({"skill": "bb-web-oauth", "reason": f"OAuth/OIDC/SSO endpoint ({oauth_matches[0]})"})

    # Skill 4: bb-web-spa-xss (JS sinks or >= 50 KB JS bundle corpus)
    js_bytes = 0
    if shared is not None:
        for js_dir in (shared / "js", shared / "site-repo" / "js"):
            if js_dir.is_dir():
                js_bytes += sum(f.stat().st_size for f in js_dir.glob("*.js") if f.is_file())
    if sinks or js_bytes >= 50_000:
        why = f"{len(sinks)} JS sink(s)" if sinks else f"{js_bytes // 1024} KB JS bundle corpus"
        recs.append({"skill": "bb-web-spa-xss", "reason": why})

    # Skill 5: bb-web-races-ssrf (explicit URL/webhook form input OR quota/credit/import/export/webhook route)
    race_ssrf_reasons: list[str] = []
    ssrf_fields_found: list[str] = []
    for frm in forms:
        for fld in frm.get("fields") or []:
            if isinstance(fld, dict):
                fname = str(fld.get("name") or "").strip().lower()
                if fname in _SSRF_FORM_FIELDS and fname not in ssrf_fields_found:
                    ssrf_fields_found.append(fname)
    if ssrf_fields_found:
        race_ssrf_reasons.append(f"URL/webhook form field ({', '.join(ssrf_fields_found[:3])})")
    rs_routes: list[str] = []
    for rp in all_paths_with_pages:
        if _RACE_SSRF_PATH_RE.search(rp):
            norm_rp = _norm_link_template(rp)
            if norm_rp not in rs_routes:
                rs_routes.append(norm_rp)
    if rs_routes:
        race_ssrf_reasons.append(f"stateful/import/export route ({', '.join(rs_routes[:2])})")
    if race_ssrf_reasons:
        recs.append({"skill": "bb-web-races-ssrf", "reason": "; ".join(race_ssrf_reasons[:2])})

    # Skill 6: bb-web-realtime (HTTP 101 WebSocket upgrades, text/event-stream SSE, or ws:// / wss:// routes)
    rt_reasons: list[str] = []
    if any(int(r["status"] or 0) == 101 for r in obs_rows):
        rt_reasons.append("WebSocket upgrade (HTTP 101)")
    if any("text/event-stream" in ct for ct in obs_cts):
        rt_reasons.append("SSE stream (text/event-stream)")
    if any(rp.lower().startswith(("ws://", "wss://")) for rp in all_paths_with_pages):
        rt_reasons.append("ws:// or wss:// route")
    if rt_reasons:
        recs.append({"skill": "bb-web-realtime", "reason": "; ".join(rt_reasons[:2])})

    # Skill 7: bb-web-cache (only when observed wire headers or cache signals confirm a caching layer)
    cache_reasons: list[str] = []
    cache_hdr_seen: list[str] = []
    for r in obs_rows:
        ent = safe_json_loads(r["entities_json"], {})
        if not isinstance(ent, dict):
            continue
        sigs = ent.get("signals") or []
        for s in sigs:
            ss = str(s)
            if ss == "CACHE_HIT_AUTHENTICATED" or ss == "CACHE_DECEPTION_CANDIDATE" or ss.startswith("UNKEYED_HEADER_REFLECTED:"):
                if ss not in cache_reasons:
                    cache_reasons.append(ss)
        chdrs = ent.get("cache_headers")
        if isinstance(chdrs, dict) and has_caching_evidence(chdrs):
            for hk in chdrs:
                if hk in _CACHE_LAYER_HEADERS or hk == "age":
                    if hk not in cache_hdr_seen:
                        cache_hdr_seen.append(hk)
    if not cache_reasons and not cache_hdr_seen:
        inspected = 0
        for r in obs_rows:
            if inspected >= 100 or cache_hdr_seen:
                break
            fref = str(r["flow_file_ref"] or "").strip()
            if not fref:
                continue
            fpath = Path(fref)
            if not fpath.is_file():
                continue
            inspected += 1
            try:
                with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                    raw_flow = json.loads(gz.read())
                rh = raw_flow.get("response_headers") or raw_flow.get("headers") or {}
                if isinstance(rh, dict) and has_caching_evidence(rh):
                    for hk in extract_cache_headers(rh):
                        if hk in _CACHE_LAYER_HEADERS or hk == "age":
                            if hk not in cache_hdr_seen:
                                cache_hdr_seen.append(hk)
            except Exception:
                continue
    if cache_hdr_seen:
        cache_reasons.append(f"cache headers ({', '.join(cache_hdr_seen[:3])})")
    if cache_reasons:
        recs.append({"skill": "bb-web-cache", "reason": "; ".join(cache_reasons[:2])})

    # Skill 8: bb-web-desync (only when observed wire headers confirm a reverse-proxy or CDN layer)
    proxy_reasons: list[str] = []
    proxy_hdrs_seen: list[str] = []
    proxy_servers_seen: list[str] = []
    inspected_proxy = 0
    for r in obs_rows:
        if inspected_proxy >= 100 or (proxy_hdrs_seen and proxy_servers_seen):
            break
        fref = str(r["flow_file_ref"] or "").strip()
        if not fref:
            continue
        fpath = Path(fref)
        if not fpath.is_file():
            continue
        inspected_proxy += 1
        try:
            with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                raw_flow = json.loads(gz.read())
            rh = raw_flow.get("response_headers") or raw_flow.get("headers") or {}
            if isinstance(rh, dict):
                for hk, hv in rh.items():
                    low_k = str(hk).lower()
                    if low_k in _REVERSE_PROXY_HEADERS and low_k not in proxy_hdrs_seen:
                        proxy_hdrs_seen.append(low_k)
                    elif low_k == "server":
                        m = _REVERSE_PROXY_SERVER_RE.search(str(hv or ""))
                        if m:
                            srv = m.group(0).lower()
                            if srv not in proxy_servers_seen:
                                proxy_servers_seen.append(srv)
        except Exception:
            continue
    if proxy_hdrs_seen:
        proxy_reasons.append(f"reverse-proxy/CDN headers ({', '.join(proxy_hdrs_seen[:3])})")
    if proxy_servers_seen:
        proxy_reasons.append(f"proxy Server header ({', '.join(proxy_servers_seen[:2])})")
    if proxy_reasons:
        recs.append({"skill": "bb-web-desync", "reason": "; ".join(proxy_reasons[:2])})

    return recs


def filter_security_headers(headers: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if str(k).lower() in SECURITY_HEADER_NAMES:
            out[str(k)] = str(v)[:240]
    return out


def persist_body_file(scratch_dir: Path, flow_id: str, body: str) -> str:
    from hackbot.core.paths import safe_write_text

    scratch_dir.mkdir(parents=True, exist_ok=True)
    path = safe_write_text(scratch_dir, scratch_dir / "bodies" / f"{flow_id}.txt", body, encoding="utf-8", errors="replace")
    return str(path)


def build_compact_receipt(
    *,
    flow_id: str,
    status: int,
    elapsed_ms: int,
    content_type: str | None,
    resp_headers: dict[str, Any],
    resp_body: str,
    body_file: str,
    auto_ids: list[dict[str, str]],
    signals: list[str],
    final_url: str,
    redirect_chain: list[dict[str, Any]],
    is_waf: bool,
    deferred: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compact <= 1.5 KB response card with disk-backed body_file and elapsed_ms."""
    preview = " ".join(resp_body[:500].split()) if resp_body else ""
    return {
        "ok": not is_waf,
        "error": "waf_frozen" if is_waf else None,
        "flow_id": flow_id,
        "status": status,
        "elapsed_ms": elapsed_ms,
        "content_type": content_type,
        "size_bytes": len(resp_body.encode("utf-8")),
        "headers": filter_security_headers(resp_headers),
        "preview": preview,
        "body_file": body_file,
        "auto_ids": auto_ids,
        "signals": signals,
        "final_url": final_url,
        "redirect_chain": redirect_chain,
        **({"redirect_deferred": deferred} if deferred else {}),
    }


_EVIDENCE_COLLECTIONS: tuple[str, ...] = (
    "routes",
    "forms",
    "pages",
    "graphql_ops",
    "feature_flags",
    "sinks",
    "flows",
    "objects",
    "unknowns",
)


@dataclass(frozen=True)
class _EvidenceIndexContext:
    store: "HuntStore"
    target_id: str
    target: Any
    program: Any
    twin_key: str | None
    shared_dir: Path
    matcher: Callable[[str], bool] | None


def _compile_evidence_filter(filter_str: str | None) -> Callable[[str], bool] | None:
    if not filter_str:
        return None
    try:
        pat = re.compile(filter_str, re.I)
        return lambda s: pat.search(s) is not None
    except re.error:
        needle = filter_str.lower()
        return lambda s: needle in s.lower()


def _filter_and_page(
    items_iter: Iterable[str],
    matcher: Callable[[str], bool],
    offset: int,
    limit: int,
    *,
    count_only: bool = False,
) -> tuple[int, list[str]]:
    total = 0
    page: list[str] = []
    end = offset + limit
    for item in items_iter:
        if matcher(item):
            if not count_only and offset <= total < end:
                page.append(item)
            total += 1
    return total, page


def _format_flow_row(r: Any) -> str:
    return f"{r['flow_id']} {r['actor_profile']} {r['method']} {r['host']}{r['path_shape']} -> {r['status']} ({r['body_len']}B)"


def _format_object_row(r: Any) -> str:
    return f"{r['actor']}:{r['entity_type']}.{r['field_name']}={r['value']}"


def _format_form_entry(f: dict[str, Any]) -> str:
    return (
        f"{f.get('method', 'GET')} {f.get('action_path', '/')} fields=["
        + ",".join(str(x.get("name") or "") for x in (f.get("fields") or []) if isinstance(x, dict) and x.get("name"))
        + "]"
        + (f" hidden={f.get('hidden_fields')}" if f.get("hidden_fields") else "")
    )


def _format_page_entry(pg: dict[str, Any]) -> str:
    return f"{pg.get('path', '/')} [{pg.get('status', 200)}, {pg.get('bytes', 0)}B] -> {pg.get('file', '')}"


def _page_single_collection(
    ctx: _EvidenceIndexContext,
    collection: str,
    *,
    offset: int,
    limit: int,
    count_only: bool = False,
) -> tuple[int, list[str]] | None:
    store = ctx.store
    matcher = ctx.matcher

    if collection == "flows":
        # Full SQL-backed count & pagination (no silent 500-row cap!)
        if matcher is None:
            total = store.count_observations(ctx.target_id)
            if count_only or offset >= total:
                return total, []
            rows = store.page_observation_summaries(ctx.target_id, offset=offset, limit=limit)
            return total, [_format_flow_row(r) for r in rows]
        return store.filter_observation_summaries(
            ctx.target_id,
            _format_flow_row,
            matcher,
            offset=offset,
            limit=limit,
            count_only=count_only,
        )

    if collection == "objects":
        pid = str(ctx.target["program_id"])
        if matcher is None:
            total = store.count_actor_objects(ctx.target_id, program_id=pid)
            if count_only or offset >= total:
                return total, []
            rows = store.page_actor_object_summaries(ctx.target_id, offset=offset, limit=limit, program_id=pid)
            return total, [_format_object_row(r) for r in rows]
        return store.filter_actor_object_summaries(
            ctx.target_id,
            _format_object_row,
            matcher,
            offset=offset,
            limit=limit,
            count_only=count_only,
            program_id=pid,
        )

    if collection == "unknowns":
        rows = store.conn.execute(
            "SELECT summary FROM facts WHERE program_id=? AND (target_id IS NULL OR target_id=?) AND fact_kind='unknown' AND superseded_by IS NULL ORDER BY created_at DESC",
            (ctx.target["program_id"], ctx.target_id),
        ).fetchall()
        items = [str(r["summary"]) for r in rows]
        idx_path = ctx.shared_dir / "evidence-index.json"
        if idx_path.is_file():
            data = safe_json_loads(idx_path.read_text(encoding="utf-8"), {})
            raw_unknowns = data.get("unknowns") if isinstance(data, dict) else None
            if raw_unknowns:
                seen = set(items)
                for u in raw_unknowns:
                    s = str(u).strip()
                    if s and s not in seen:
                        seen.add(s)
                        items.append(s)
        if matcher is not None:
            return _filter_and_page(items, matcher, offset, limit, count_only=count_only)
        total = len(items)
        return (total, []) if count_only else (total, items[offset : offset + limit])

    if collection in ("routes", "graphql_ops", "feature_flags", "sinks") and ctx.program is not None:
        sidecar_key = "flags" if collection == "feature_flags" else collection
        program_id = str(ctx.program["program_id"])
        if matcher is None and count_only:
            return store.count_twin_sidecar(program_id, sidecar_key, twin_key=ctx.twin_key), []
        return store.page_twin_sidecar(
            program_id,
            sidecar_key,
            offset=offset,
            limit=limit,
            twin_key=ctx.twin_key,
            matcher=matcher,
            count_only=count_only,
        )

    if collection == "forms":
        from hackbot.surfaces.web import html_forms

        forms = html_forms.read_forms_artifact(ctx.shared_dir)
        if matcher is not None:
            return _filter_and_page((_format_form_entry(f) for f in forms), matcher, offset, limit, count_only=count_only)
        total = len(forms)
        if count_only:
            return total, []
        return total, [_format_form_entry(f) for f in forms[offset : offset + limit]]

    if collection == "pages":
        pages_idx = ctx.shared_dir / "site-repo" / "pages" / "index.json"
        data = safe_json_loads(pages_idx.read_text(encoding="utf-8", errors="replace"), {}) if pages_idx.is_file() else {}
        raw_pages = data.get("pages") if isinstance(data, dict) and isinstance(data.get("pages"), list) else []
        pages_list = [pg for pg in raw_pages if isinstance(pg, dict)]
        if matcher is not None:
            return _filter_and_page((_format_page_entry(pg) for pg in pages_list), matcher, offset, limit, count_only=count_only)
        total = len(pages_list)
        if count_only:
            return total, []
        return total, [_format_page_entry(pg) for pg in pages_list[offset : offset + limit]]

    return None


def page_evidence_index(
    store: "HuntStore",
    target_id: str,
    collection: str,
    *,
    filter_str: str | None = None,
    offset: int = 0,
    limit: int = 25,
) -> dict[str, Any]:
    """REA summary-first retained evidence index paging (`all|routes|graphql_ops|feature_flags|sinks|flows|objects|unknowns|forms|pages`)."""
    t = store.get_target(target_id)
    if t is None:
        return {"ok": False, "error": f"target {target_id} not found"}
    p = store.get_program(str(t["program_id"]))
    twin_key = store.twin_key_for_program(p) if p is not None else None
    ctx = _EvidenceIndexContext(
        store=store,
        target_id=target_id,
        target=t,
        program=p,
        twin_key=twin_key,
        shared_dir=Path(str(t["shared_folder"])),
        matcher=_compile_evidence_filter(filter_str),
    )
    lim = max(1, min(int(limit), 100))
    off = max(0, int(offset))

    if collection == "all":
        summary: dict[str, int] = {}
        for col_name in _EVIDENCE_COLLECTIONS:
            res = _page_single_collection(ctx, col_name, offset=0, limit=1, count_only=True)
            summary[col_name] = int(res[0]) if res is not None else 0
        return {
            "ok": True,
            "collection": "all",
            "counts": summary,
            "total": sum(summary.values()),
            "hint": "Pass a collection name (e.g. `hb evidence-index routes|forms|pages|flows|objects|unknowns`) to inspect items.",
        }

    res = _page_single_collection(ctx, collection, offset=off, limit=lim, count_only=False)
    if res is None:
        return {
            "ok": False,
            "error": f"invalid collection {collection!r}; choose from all, routes, graphql_ops, feature_flags, sinks, flows, objects, unknowns, forms, pages",
        }
    total, page = res
    return {
        "ok": True,
        "collection": collection,
        "total": total,
        "offset": off,
        "limit": lim,
        "has_more": off + lim < total,
        "items": page,
    }

