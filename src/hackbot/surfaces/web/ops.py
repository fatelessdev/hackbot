"""Web surface ACI helpers: YAML/Markdown submissions, compact 8-line cards, Auto-Signals, passive IDs & REA evidence_index."""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse, urlsplit

import yaml

from hackbot.core.util import canonical_path_shape, safe_json_loads, sha256_text

if TYPE_CHECKING:
    from hackbot.core.store import HuntStore

SECURITY_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "content-type",
        "location",
        "set-cookie",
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
    r"^(?:id|uuid|slug|(?:[a-z]+_)?(?:id|uuid|slug)|(?:org|project|team|workspace|account|user|tenant|invoice|order|invite|document|file|member|role)Id)$"
)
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


def extract_auto_ids(status: int, body: str, content_type: str | None = None) -> list[dict[str, str]]:
    """Passively extract created/returned entity IDs from 200/201 JSON/GraphQL responses."""
    if status not in (200, 201) or not body:
        return []
    ct = (content_type or "").lower()
    stripped = body.lstrip()
    if ct and "json" not in ct and not stripped.startswith(("{", "[")):
        return []
    if not stripped.startswith(("{", "[")):
        return []
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return []

    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _walk(node: Any, prefix: str = "", depth: int = 0) -> None:
        if depth > 4 or len(found) >= 12:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                key = str(k)
                path = f"{prefix}.{key}" if prefix else key
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    val = str(v).strip()
                    if val and len(val) <= 128 and _ID_KEY_RE.match(key):
                        sig = (path, val)
                        if sig not in seen:
                            seen.add(sig)
                            found.append({"field": path, "value": val})
                elif isinstance(v, (dict, list)):
                    _walk(v, path, depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:5]):
                _walk(item, f"{prefix}[{idx}]", depth + 1)

    _walk(parsed)
    return found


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
            if len(val) < 4:
                continue
            val_low = val.lower()
            if val_low == req_host:
                continue
            reflected = False
            if hdr_low in ("x-forwarded-scheme", "x-forwarded-proto") and val_low in ("http", "https"):
                if req_scheme and val_low != req_scheme and loc.lower().startswith(f"{val_low}://"):
                    reflected = True
            elif val_low not in _TRIVIAL_REFLECT_VALUES:
                if (loc and val in loc) or (body_sample and val in body_sample):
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

    # 8. Web cache signals (CACHE_HIT_AUTHENTICATED, UNKEYED_HEADER_REFLECTED, CACHE_DECEPTION_CANDIDATE)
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

    # Skill 6: bb-web-cache (only when observed wire headers or cache signals confirm a caching layer)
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
    bodies = scratch_dir / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    path = bodies / f"{flow_id}.txt"
    path.write_text(body, encoding="utf-8", errors="replace")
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

