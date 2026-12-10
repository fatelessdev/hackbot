"""Surface-agnostic HTTP flow utilities: loading, hop-by-hop stripping, HAR 1.2 & cURL export, and FTS5 extraction."""

from __future__ import annotations

import gzip
import http.cookies
import json
import re
import shlex
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

from hackbot.core.redact import (
    CREDENTIAL_HEADERS,
    PRIVATE_KEY_HEADER_RE,
    is_sensitive_key,
    redact_body_text,
    redact_text,
)

FTS_MAX_BODY_CHARS = 262_144  # 256 KiB per flow body cap for SQLite FTS5
FTS_MAX_HEADERS_CHARS = 65_536

HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
    }
)

_BINARY_MIME_PREFIXES: tuple[str, ...] = (
    "image/",
    "audio/",
    "video/",
    "font/",
)

_BINARY_MIME_EXACT: frozenset[str] = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-bzip2",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/wasm",
        "application/x-protobuf",
        "application/protobuf",
        "application/grpc",
        "application/vnd.ms-fontobject",
        "application/font-woff",
        "application/font-woff2",
    }
)

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)


def is_binary_content_type(content_type: str | None, sample_text: str | None = None) -> bool:
    """Return True if *content_type* or *sample_text* indicates binary non-text data."""
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct:
        if any(ct.startswith(pref) for pref in _BINARY_MIME_PREFIXES):
            return True
        if ct in _BINARY_MIME_EXACT:
            return True
    if sample_text and "\x00" in sample_text[:1024]:
        return True
    return False


def strip_hop_by_hop_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """Strip HTTP hop-by-hop, framing, and HTTP/2 pseudo-headers so httpx/curl recompute valid framing."""
    if not isinstance(headers, dict):
        return {}
    extra_hop: set[str] = set()
    for k, v in headers.items():
        if str(k).lower() == "connection" and v is not None:
            for tok in str(v).split(","):
                t = tok.strip().lower()
                if t:
                    extra_hop.add(t)
    cleaned: dict[str, str] = {}
    for k, v in headers.items():
        ks = str(k).strip()
        if not ks or ks.startswith(":"):
            continue
        kl = ks.lower()
        if kl in HOP_BY_HOP_HEADERS or kl in extra_hop:
            continue
        cleaned[ks] = "" if v is None else str(v)
    return cleaned


def _stringify_body(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, str):
        return val
    return json.dumps(val, ensure_ascii=True)


def load_raw_flow(flow_file_ref: str | Path | None) -> dict[str, Any]:
    """Read and normalize a stored flow JSON (gzipped or plain) from *flow_file_ref*."""
    if not flow_file_ref:
        return {}
    fpath = Path(str(flow_file_ref))
    if not fpath.is_file():
        return {}
    try:
        try:
            with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                raw = json.loads(gz.read())
        except (OSError, gzip.BadGzipFile):
            raw = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    req_hdrs = raw.get("request_headers")
    resp_hdrs = raw.get("response_headers") if "response_headers" in raw else raw.get("headers")
    req_body = _stringify_body(raw.get("request_body"))
    resp_raw = raw.get("response_body") if "response_body" in raw else raw.get("body")
    resp_body = _stringify_body(resp_raw)
    return {
        "url": raw.get("url"),
        "method": raw.get("method"),
        "actor": raw.get("actor"),
        "status": raw.get("status"),
        "content_type": raw.get("content_type"),
        "source": raw.get("source") or raw.get("via"),
        "request_headers": {str(k): str(v) for k, v in req_hdrs.items()} if isinstance(req_hdrs, dict) else {},
        "request_body": req_body,
        "response_headers": {str(k): str(v) for k, v in resp_hdrs.items()} if isinstance(resp_hdrs, dict) else {},
        "response_body": "" if resp_body is None else resp_body,
        **({"race_burst": raw["race_burst"]} if isinstance(raw.get("race_burst"), dict) else {}),
    }


def format_headers_text(headers: dict[str, Any] | None) -> str:
    """Format a header mapping as newline-separated `Key: Value` lines."""
    if not isinstance(headers, dict) or not headers:
        return ""
    return "\n".join(f"{k}: {v}" for k, v in headers.items())


def extract_fts_fields(
    raw_flow: dict[str, Any],
    *,
    content_type: str | None = None,
    max_body_chars: int = FTS_MAX_BODY_CHARS,
) -> tuple[str, str, str, str]:
    """Extract bounded `(req_headers, resp_headers, req_body, resp_body)` text for SQLite FTS5 indexing."""
    req_hdrs = raw_flow.get("request_headers") if isinstance(raw_flow, dict) else None
    resp_hdrs = raw_flow.get("response_headers") if isinstance(raw_flow, dict) else None
    req_hdrs_txt = format_headers_text(req_hdrs)[:FTS_MAX_HEADERS_CHARS]
    resp_hdrs_txt = format_headers_text(resp_hdrs)[:FTS_MAX_HEADERS_CHARS]

    req_ct = ""
    if isinstance(req_hdrs, dict):
        for k, v in req_hdrs.items():
            if str(k).lower() == "content-type":
                req_ct = str(v)
                break
    resp_ct = content_type or (str(raw_flow.get("content_type") or "") if isinstance(raw_flow, dict) else "")
    if not resp_ct and isinstance(resp_hdrs, dict):
        for k, v in resp_hdrs.items():
            if str(k).lower() == "content-type":
                resp_ct = str(v)
                break

    raw_req = raw_flow.get("request_body") if isinstance(raw_flow, dict) else None
    raw_resp = raw_flow.get("response_body") if isinstance(raw_flow, dict) else None

    req_body_txt = ""
    if isinstance(raw_req, str) and raw_req and not is_binary_content_type(req_ct, raw_req):
        req_body_txt = raw_req[:max_body_chars]

    resp_body_txt = ""
    if isinstance(raw_resp, str) and raw_resp and not is_binary_content_type(resp_ct, raw_resp):
        resp_body_txt = raw_resp[:max_body_chars]

    return req_hdrs_txt, resp_hdrs_txt, req_body_txt, resp_body_txt


def extract_fts_trigram_terms(pattern: str) -> list[str]:
    """Extract guaranteed-present literal substrings (>= 3 chars) for FTS5 trigram candidate filtering.

    Matches the linear case-insensitive substring / `a|b` alternation contract of `obs list`:
    returns `[term]` for a single literal term of length >= 3, or `[]` for multi-term `a|b`
    alternation or short (< 3 char) terms so the caller scans without dropping matches.
    """
    pat = (pattern or "").strip()
    if len(pat) < 3:
        return []
    if "|" in pat:
        terms = [t for t in pat.split("|") if t]
        if len(terms) == 1 and len(terms[0]) >= 3:
            return [terms[0]]
        return []
    return [pat]


def _redact_pem_blocks(text: str) -> str:
    if not text or "PRIVATE KEY-----" not in text:
        return text
    out = _PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    return PRIVATE_KEY_HEADER_RE.sub("[REDACTED_PRIVATE_KEY]", out)


def _redact_url(url: str, *, extra_secrets: list[str] | None = None) -> str:
    """Scrub userinfo, sensitive query parameters, and secret patterns from *url* using `core.redact`."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return _redact_pem_blocks(redact_text(url, extra_secrets=extra_secrets))
    netloc = parts.netloc
    if "@" in netloc:
        _, hostport = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{hostport}"
    path = redact_text(parts.path, extra_secrets=extra_secrets)
    fragment = redact_text(parts.fragment, extra_secrets=extra_secrets) if parts.fragment else ""
    if parts.query:
        red_pairs: list[tuple[str, str]] = []
        for qk, qv in parse_qsl(parts.query, keep_blank_values=True):
            if is_sensitive_key(qk):
                red_pairs.append((qk, "[REDACTED]"))
            else:
                red_pairs.append((qk, redact_text(qv, extra_secrets=extra_secrets)))
        query = urlencode(red_pairs, doseq=True)
    else:
        query = ""
    return _redact_pem_blocks(urlunsplit((parts.scheme, netloc, path, query, fragment)))


def _redact_headers(headers: dict[str, str], *, extra_secrets: list[str] | None = None) -> dict[str, str]:
    """Scrub credential headers and secret patterns using unified `core.redact` rules."""
    cleaned: dict[str, str] = {}
    for k, v in headers.items():
        kl = str(k).lower()
        if kl in CREDENTIAL_HEADERS or is_sensitive_key(str(k)):
            cleaned[k] = "[REDACTED]"
        else:
            cleaned[k] = _redact_pem_blocks(redact_text(str(v), extra_secrets=extra_secrets))
    return cleaned


def _redact_flow_body(
    body: str | None,
    content_type: str = "",
    *,
    extra_secrets: list[str] | None = None,
) -> str | None:
    """Scrub JSON, form-urlencoded, PEM private keys, and secret patterns from an HTTP body."""
    if not body:
        return body
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct == "application/x-www-form-urlencoded" and "=" in body:
        red_pairs: list[tuple[str, str]] = []
        for fk, fv in parse_qsl(body, keep_blank_values=True):
            if is_sensitive_key(fk):
                red_pairs.append((fk, "[REDACTED]"))
            else:
                red_pairs.append((fk, _redact_pem_blocks(redact_text(fv, extra_secrets=extra_secrets))))
        return urlencode(red_pairs, doseq=True)
    red = redact_body_text(body, extra_secrets=extra_secrets)
    return _redact_pem_blocks(red) if red is not None else None


def build_curl_command(
    flow: dict[str, Any],
    *,
    redact: bool = False,
    extra_secrets: list[str] | None = None,
) -> str:
    """Render a POSIX shell-escaped, runnable cURL command for a captured flow."""
    method = str(flow.get("method") or "GET").upper()
    url = str(flow.get("url") or "").strip()
    if redact:
        url = _redact_url(url, extra_secrets=extra_secrets)
    headers = strip_hop_by_hop_headers(flow.get("request_headers"))
    # Also strip internal Hackbot routing header so exported cURL runs cleanly outside proxy
    headers = {k: v for k, v in headers.items() if k.lower() != "x-hb-actor"}
    req_ct = _header_get_ci(headers, "content-type")
    if redact:
        headers = _redact_headers(headers, extra_secrets=extra_secrets)

    req_body = flow.get("request_body")
    body_str = _stringify_body(req_body)
    if body_str is not None and redact:
        body_str = _redact_flow_body(body_str, req_ct, extra_secrets=extra_secrets)

    parts: list[str] = ["curl"]
    if method != "GET" or (body_str is not None and body_str != ""):
        parts.extend(["-X", shlex.quote(method)])
    for k, v in headers.items():
        parts.extend(["-H", shlex.quote(f"{k}: {v}")])
    if body_str is not None and body_str != "":
        parts.extend(["--data-raw", shlex.quote(body_str)])
    parts.append(shlex.quote(url))
    return " ".join(parts)


def _header_get_ci(headers: dict[str, str], name: str) -> str:
    low = name.lower()
    for k, v in headers.items():
        if k.lower() == low:
            return v
    return ""


def _parse_req_cookies(cookie_hdr: str, *, redact: bool = False) -> list[dict[str, str]]:
    if not cookie_hdr:
        return []
    out: list[dict[str, str]] = []
    for part in cookie_hdr.split(";"):
        chunk = part.strip()
        if not chunk:
            continue
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            out.append({"name": k.strip(), "value": "[REDACTED]" if redact else v.strip()})
        else:
            out.append({"name": chunk, "value": ""})
    return out


def _parse_resp_cookies(set_cookie_val: str, *, redact: bool = False) -> list[dict[str, str]]:
    if not set_cookie_val:
        return []
    jar = http.cookies.SimpleCookie()
    try:
        jar.load(set_cookie_val)
    except http.cookies.CookieError:
        return []
    out: list[dict[str, str]] = []
    for name, morsel in jar.items():
        out.append({"name": name, "value": "[REDACTED]" if redact else str(morsel.value)})
    return out


def _status_text(code: int) -> str:
    try:
        return HTTPStatus(code).phrase
    except ValueError:
        return ""


def build_har_archive(
    entries: list[dict[str, Any]],
    *,
    redact: bool = False,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Build a valid HAR 1.2 archive dict from normalized flow dicts with full un-truncated bodies."""
    har_entries: list[dict[str, Any]] = []
    for item in entries:
        ts = str(item.get("ts") or "1970-01-01T00:00:00Z")
        method = str(item.get("method") or "GET").upper()
        raw_url = str(item.get("url") or "")
        url = _redact_url(raw_url, extra_secrets=extra_secrets) if redact else raw_url
        status = int(item.get("status") or 0)

        req_hdrs = dict(item.get("request_headers") or {})
        resp_hdrs = dict(item.get("response_headers") or {})
        req_cookies = _parse_req_cookies(_header_get_ci(req_hdrs, "cookie"), redact=redact)
        resp_cookies = _parse_resp_cookies(_header_get_ci(resp_hdrs, "set-cookie"), redact=redact)

        req_ct = _header_get_ci(req_hdrs, "content-type") or "application/octet-stream"
        resp_ct = str(item.get("content_type") or _header_get_ci(resp_hdrs, "content-type") or "application/octet-stream")

        if redact:
            req_hdrs = _redact_headers(req_hdrs, extra_secrets=extra_secrets)
            resp_hdrs = _redact_headers(resp_hdrs, extra_secrets=extra_secrets)

        req_body = _stringify_body(item.get("request_body"))
        resp_body = _stringify_body(item.get("response_body")) or ""
        if redact:
            if req_body is not None:
                req_body = _redact_flow_body(req_body, req_ct, extra_secrets=extra_secrets) or ""
            resp_body = _redact_flow_body(resp_body, resp_ct, extra_secrets=extra_secrets) or ""

        parsed_u = urlparse(raw_url)
        query_items: list[dict[str, str]] = []
        for qk, qv in parse_qsl(parsed_u.query, keep_blank_values=True):
            if redact and is_sensitive_key(qk):
                qv = "[REDACTED]"
            elif redact:
                qv = redact_text(qv, extra_secrets=extra_secrets)
            query_items.append({"name": qk, "value": qv})

        req_bytes_len = len(req_body.encode("utf-8")) if req_body else 0
        resp_bytes_len = len(resp_body.encode("utf-8"))

        har_req: dict[str, Any] = {
            "method": method,
            "url": url,
            "httpVersion": "HTTP/1.1",
            "cookies": req_cookies,
            "headers": [{"name": k, "value": v} for k, v in req_hdrs.items()],
            "queryString": query_items,
            "headersSize": -1,
            "bodySize": req_bytes_len,
        }
        if req_body is not None and req_body != "":
            har_req["postData"] = {"mimeType": req_ct, "text": req_body}

        har_resp: dict[str, Any] = {
            "status": status,
            "statusText": _status_text(status),
            "httpVersion": "HTTP/1.1",
            "cookies": resp_cookies,
            "headers": [{"name": k, "value": v} for k, v in resp_hdrs.items()],
            "content": {
                "size": resp_bytes_len,
                "mimeType": resp_ct,
                "text": resp_body,
            },
            "redirectURL": _header_get_ci(resp_hdrs, "location"),
            "headersSize": -1,
            "bodySize": resp_bytes_len,
        }

        har_entries.append(
            {
                "startedDateTime": ts,
                "time": 0,
                "request": har_req,
                "response": har_resp,
                "cache": {},
                "timings": {"send": 0, "wait": 0, "receive": 0},
            }
        )

    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "hackbot", "version": "0.3.0"},
            "entries": har_entries,
        }
    }
