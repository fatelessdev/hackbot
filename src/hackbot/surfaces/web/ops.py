"""Web surface ACI helpers: YAML/Markdown submissions, compact 8-line cards, Auto-Signals, passive IDs & REA evidence_index."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import yaml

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
        "www-authenticate",
        "x-ratelimit-remaining",
        "retry-after",
        "server",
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
    """Extract typed `(artifact_class, location_kind, locator_path, field, value)` records from an HTTP response."""
    if not (200 <= int(status or 0) < 400):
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
        v = str(raw_v or "").strip()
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

    # 2. Response JSON body
    if body:
        ct = (content_type or "").lower()
        stripped = body.lstrip()
        if stripped.startswith(("{", "[")) and (not ct or "json" in ct or stripped.startswith(("{", "["))):
            try:
                parsed = json.loads(body)
            except (ValueError, TypeError):
                parsed = None
            if parsed is not None:
                for item in _walk_json_artifacts(parsed, is_response=True):
                    _add(
                        item["artifact_class"],
                        item["location_kind"],
                        item["locator_path"],
                        item["field"],
                        item["value"],
                    )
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


def _hdr_lookup(headers: dict[str, Any], name: str) -> str | None:
    low = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == low:
            return str(v)
    return None


def _is_empty_200_noop(method: str, status: int, body: str) -> bool:
    if method.upper() not in ("POST", "PUT", "PATCH", "DELETE") or status != 200:
        return False
    s = body.strip()
    if s in ("", "{}", "[]", "null", "true"):
        return True
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except ValueError:
            return False
        if isinstance(obj, dict):
            if not obj:
                return True
            for k in _NOOP_ZERO_KEYS:
                if k in obj and obj[k] in (0, False, None, []):
                    return True
            data = obj.get("data")
            if isinstance(data, dict) and data and all(v in (None, False, 0, [], {}) for v in data.values()):
                return True
    return False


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
) -> list[str]:
    """Deterministic Gateway Auto-Signals (implementation.md §3.4)."""
    signals: list[str] = []

    # 1. Cross-actor CANARY_LEAK detection
    if resp_body:
        for obj in store.list_actor_objects(target_id):
            canary = str(obj["canary_token"] or "").strip()
            owner = str(obj["actor"] or "")
            if canary and owner != actor and canary in resp_body:
                tag = f"CANARY_LEAK:{owner}:{canary}"
                if tag not in signals:
                    signals.append(tag)

    # 2. EMPTY_200_NOOP on state-changing verb
    if _is_empty_200_noop(method, status, resp_body):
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

    # 5. COOKIE_MISSING_FLAGS
    set_cookie = _hdr_lookup(resp_headers, "set-cookie")
    if set_cookie and _SESSION_COOKIE_RE.search(set_cookie):
        low_c = set_cookie.lower()
        missing = [f for f in ("httponly", "secure") if f not in low_c]
        if missing:
            signals.append(f"COOKIE_MISSING_FLAGS:{','.join(missing)}")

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

    return signals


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


_LINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local_path", re.compile(r"(?:/home/[A-Za-z0-9_.-]+|/opt/hb-tools|/var/flows|/tmp/hb-)")),
    ("pseudo_header", re.compile(r"\bX-HB-(?:Actor|Flow-Id)\s*:", re.I)),
    ("raw_jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b")),
    ("raw_bearer", re.compile(r"\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{20,}", re.I)),
    ("raw_cookie", re.compile(r"\b(?:Cookie|Set-Cookie)\s*:\s*[^\n]*(?:session|sid|token|auth)=[A-Za-z0-9._~+/=-]{16,}", re.I)),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "truncated_hex",
        re.compile(
            r"(?:\b(?:[0-9a-f]{4,}(?:\.\.\.|\u2026)[0-9a-f]{3,}\b|(?=[0-9a-f]*\d)[0-9a-f]{6,}(?:\.\.\.|\u2026)(?![A-Za-z0-9]))|(?<![A-Za-z0-9])(?:\.\.\.|\u2026)(?=[0-9a-f]*\d)[0-9a-f]{6,}\b)",
            re.I,
        ),
    ),
)
_CVSS_VEC_RE = re.compile(r"\bCVSS:3\.[01]/[A-Z:/]+\b")
_CVSS_LINE_SCORE_RE = re.compile(
    r"\b(CVSS:3\.[01]/[A-Z:/]+)`?\s*(?:[=:\-—,|]\s*(?:\*\*)?|\(\s*(?:\*\*)?)(\d{1,2}\.\d)(?:\*\*)?"
)
_CVSS_SCORE_BEFORE_VEC_RE = re.compile(
    r"(?i)(?<!\d)(\d{1,2}\.\d)(?:\*\*)?(?:\s*(?:[,|/\-—:\(\[]\s*)+|\s+)(?:`|\*\*)?(CVSS:3\.[01]/[A-Z:/]+)\b"
)
_DECLARED_SEV_RE = re.compile(
    r"(?im)^[\s>|*-]*(?:(?:\*\*)?severity(?:\*\*)?\s*(?:[:\-—]|\|)\s*(?:\*\*)?(low|medium|high|critical)\b|(?:\*\*)?(low|medium|high|critical)\s*[\-—:(]\s*cvss\b)"
)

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
_VOLATILE_JSON_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:ts|time|timestamp|datetime|date|created|createdat|updated|updatedat|modified|"
    r"expires?|exp|iat|nbf|nonce|csrf|xsrf|request_?id|req_?id|trace_?id|span_?id|etag|jti|seq|cursor)(?:$|_)"
)
_ROLE_ENUM_JSON_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:role|roles|status|state|tier|plan|level|scope|scopes|perm|perms|permission|permissions|access|privilege|kind|type)(?:$|_)"
)
_PURE_NOISE_LINE_RE = re.compile(r"^(?:[0-9a-f-]{16,}|[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.Z+-]+|\d+)$", re.I)
_DYN_ID_NORM_RE = re.compile(
    r"\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-z]{2,12}_[0-9a-f]{6,}|[0-9a-f]{16,}|\d{3,})\b",
    re.I,
)
_FLOW_ID_REF_RE = re.compile(r"\bflow_[0-9A-Za-z]{10,}\b")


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
                        if _VOLATILE_JSON_KEY_RE.search(ks):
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
        # SAME_BODY_AS_OWNER is a low-precision informational hint (fires on identical
        # public/error pages across actors) and must not create blocking Stop-hook alerts.
        raw_sigs = [
            str(s)
            for s in (ent.get("signals") or [])
            if str(s) and not str(s).startswith("SAME_BODY_AS_OWNER:") and str(s) not in covered_signals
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
    handle = str(p["handle"]) if p else target_id
    if shared is None and t["shared_folder"]:
        shared = Path(str(t["shared_folder"]))

    routes = store.read_twin_sidecar(handle, "routes")
    gql_ops = store.read_twin_sidecar(handle, "graphql_ops")
    sinks = store.read_twin_sidecar(handle, "sinks")

    if forms is None and shared is not None:
        from hackbot.surfaces.web import html_forms

        forms = html_forms.read_forms_artifact(shared)
    forms = forms or []

    # 1. Inspect stored sessions via strict 3-part JWT parser (never fires on opaque Bearer tokens!)
    from hackbot.surfaces.web.jwt_proto import describe_session_auth

    sessions = store.conn.execute(
        "SELECT actor_profile, headers_json, jwt_raw FROM sessions WHERE target_id=?",
        (target_id,),
    ).fetchall()
    jwt_actors = [str(s["actor_profile"]) for s in sessions if describe_session_auth(s).get("auth_kind") == "jwt"]

    # 2. Inspect observed HTTP traffic (2xx/3xx paths, content-types, signals)
    obs_rows = store.conn.execute(
        "SELECT path_shape, status, content_type, entities_json FROM observations WHERE target_id=? LIMIT 2000",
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

    return recs


def lint_report_text(markdown: str, *, existing_flow_ids: set[str] | None = None) -> dict[str, Any]:
    """Check a vulnerability report for leaked paths/tokens, truncated hex digests, nonexistent flow IDs, CVSS score/severity mismatch, and §8 sections."""
    text = markdown or ""
    findings: list[dict[str, Any]] = []
    from hackbot.core import cvss as _cvss

    for lineno, line in enumerate(text.splitlines(), 1):
        for kind, pat in _LINT_PATTERNS:
            for m in pat.finditer(line):
                findings.append({"line": lineno, "kind": kind, "match": m.group(0)[:80]})
        if existing_flow_ids is not None:
            for fm in _FLOW_ID_REF_RE.finditer(line):
                fid = fm.group(0)
                if fid not in existing_flow_ids:
                    findings.append({"line": lineno, "kind": "nonexistent_flow_id", "match": fid})
        seen_cvss_pairs: set[tuple[str, str]] = set()
        cvss_pairs: list[tuple[str, str]] = [(m.group(1), m.group(2)) for m in _CVSS_LINE_SCORE_RE.finditer(line)]
        for m in _CVSS_SCORE_BEFORE_VEC_RE.finditer(line):
            score_s, vec_s = m.group(1), m.group(2)
            # Ignore literal "CVSS 3.1" / "CVSS 3.0" version labels immediately preceding the vector (not a numeric score).
            if score_s in ("3.0", "3.1") and line[: m.start(1)].rstrip().lower().endswith("cvss"):
                continue
            cvss_pairs.append((vec_s, score_s))
        for vec_s, score_s in cvss_pairs:
            if (vec_s, score_s) in seen_cvss_pairs:
                continue
            seen_cvss_pairs.add((vec_s, score_s))
            try:
                expected = _cvss.base_score(vec_s)
                written = float(score_s)
                if abs(written - expected) >= 0.05:
                    findings.append(
                        {
                            "line": lineno,
                            "kind": "cvss_score_mismatch",
                            "match": f"prose score {written:.1f} != authoritative {expected:.1f} for {vec_s}",
                        }
                    )
            except _cvss.CvssError:
                pass

    # Cross-check CVSS 3.1 vector vs declared Severity label when both appear in the report (parity with hb verdict)
    vec_m = _CVSS_VEC_RE.search(text)
    sev_m = _DECLARED_SEV_RE.search(text)
    if vec_m and sev_m:
        declared_sev = (sev_m.group(1) or sev_m.group(2) or "").lower()
        why = _cvss.check(declared_sev, vec_m.group(0))
        if why:
            findings.append({"line": 0, "kind": "cvss_severity_mismatch", "match": why[:160]})

    # Advisory §8 structure & CVSS flow-grounding warnings
    low = text.lower()
    warnings: list[str] = []
    if vec_m and not _FLOW_ID_REF_RE.search(text):
        try:
            v_parts = dict(seg.split(":", 1) for seg in _cvss.normalize(vec_m.group(0)).split("/")[1:] if ":" in seg)
            hi = [f"{k}:{v_parts[k]}" for k in ("C", "I", "A") if v_parts.get(k) == "H"]
            if v_parts.get("S") == "C":
                hi.append("S:C")
            if hi:
                warnings.append(f"high-impact CVSS metrics ({', '.join(hi)}) have no cited flow_id in report body")
        except _cvss.CvssError:
            pass
    if len(text.splitlines()) >= 6:
        for label, tokens in (
            ("Severity / CVSS / CWE", ("cvss:", "cwe-")),
            ("Steps to Reproduce", ("steps to reproduce", "reproduction")),
            ("Negative Control", ("negative control", "control:")),
            ("Impact", ("impact",)),
        ):
            if not any(tok in low for tok in tokens):
                warnings.append(f"missing recommended §8 section: {label}")

    return {
        "ok": len(findings) == 0,
        "clean": len(findings) == 0,
        "issue_count": len(findings),
        "issues": findings,
        **({"warnings": warnings} if warnings else {}),
    }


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
    lim = max(1, min(int(limit), 100))
    off = max(0, int(offset))

    if collection == "all":
        summary: dict[str, int] = {}
        for col_name in ("routes", "forms", "pages", "graphql_ops", "feature_flags", "sinks", "flows", "objects", "unknowns"):
            sub = page_evidence_index(store, target_id, col_name, filter_str=filter_str, offset=0, limit=1)
            summary[col_name] = int(sub.get("total") or 0) if sub.get("ok") else 0
        return {
            "ok": True,
            "collection": "all",
            "counts": summary,
            "total": sum(summary.values()),
            "hint": "Pass a collection name (e.g. `hb evidence-index routes|forms|pages|flows|objects|unknowns`) to inspect items.",
        }

    if collection == "flows":
        # Full SQL-backed count & pagination (no silent 500-row cap!)
        all_rows = list(store.iter_observations(target_id))
        items = [
            f"{r['flow_id']} {r['actor_profile']} {r['method']} {r['host']}{r['path_shape']} -> {r['status']} ({r['body_len']}B)"
            for r in all_rows
        ]
    elif collection == "unknowns":
        rows = store.conn.execute(
            "SELECT summary FROM facts WHERE program_id=? AND (target_id IS NULL OR target_id=?) AND fact_kind='unknown' AND superseded_by IS NULL ORDER BY created_at DESC",
            (t["program_id"], target_id),
        ).fetchall()
        items = [str(r["summary"]) for r in rows]
        idx_path = Path(str(t["shared_folder"])) / "evidence-index.json"
        if idx_path.is_file():
            data = safe_json_loads(idx_path.read_text(encoding="utf-8"), {})
            for u in data.get("unknowns") or []:
                s = str(u).strip()
                if s and s not in items:
                    items.append(s)
    elif collection in ("routes", "graphql_ops", "feature_flags", "sinks") and p is not None:
        sidecar_key = "flags" if collection == "feature_flags" else collection
        items = store.read_twin_sidecar(str(p["handle"]), sidecar_key)
    elif collection == "objects":
        objs = store.list_actor_objects(target_id)
        items = [f"{r['actor']}:{r['entity_type']}.{r['field_name']}={r['value']}" for r in objs]
    elif collection == "forms":
        from hackbot.surfaces.web import html_forms

        forms = html_forms.read_forms_artifact(Path(str(t["shared_folder"])))
        items = [
            f"{f.get('method', 'GET')} {f.get('action_path', '/')} fields=["
            + ",".join(str(x.get("name") or "") for x in (f.get("fields") or []) if isinstance(x, dict) and x.get("name"))
            + "]"
            + (f" hidden={f.get('hidden_fields')}" if f.get("hidden_fields") else "")
            for f in forms
        ]
    elif collection == "pages":
        pages_idx = Path(str(t["shared_folder"])) / "site-repo" / "pages" / "index.json"
        data = safe_json_loads(pages_idx.read_text(encoding="utf-8", errors="replace"), {}) if pages_idx.is_file() else {}
        pages_list = data.get("pages") if isinstance(data, dict) and isinstance(data.get("pages"), list) else []
        items = [
            f"{pg.get('path', '/')} [{pg.get('status', 200)}, {pg.get('bytes', 0)}B] -> {pg.get('file', '')}"
            for pg in pages_list
            if isinstance(pg, dict)
        ]
    else:
        return {
            "ok": False,
            "error": f"invalid collection {collection!r}; choose from all, routes, graphql_ops, feature_flags, sinks, flows, objects, unknowns, forms, pages",
        }

    if filter_str:
        try:
            pat = re.compile(filter_str, re.I)
            items = [x for x in items if pat.search(x)]
        except re.error:
            needle = filter_str.lower()
            items = [x for x in items if needle in x.lower()]
    total = len(items)
    page = items[off : off + lim]
    return {
        "ok": True,
        "collection": collection,
        "total": total,
        "offset": off,
        "limit": lim,
        "has_more": off + lim < total,
        "items": page,
    }

