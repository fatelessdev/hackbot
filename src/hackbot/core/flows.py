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
from urllib.parse import parse_qsl, urlparse

from hackbot.core.redact import is_sensitive_key, redact_body_text, redact_data, redact_text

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

_REGEX_META_RE = re.compile(r"[\\^$.*+?()\[\]{}|]")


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

    Returns an empty list if *pattern* is too short (< 3 chars) or uses regex alternation/constructs
    where no literal substring is guaranteed to appear in every match.
    """
    pat = (pattern or "").strip()
    if len(pat) < 3:
        return []
    if not _REGEX_META_RE.search(pat):
        return [pat]
    # Regex with alternation or lookaround/backref: fall back to full scan so we never drop matches.
    if "|" in pat:
        return []
    # Extract contiguous non-meta literal segments outside (...) and [...] not followed by ?, *, or {0
    terms: list[str] = []
    buf: list[str] = []
    paren_depth = 0
    in_bracket = False
    i = 0
    n = len(pat)

    def _flush() -> None:
        if len(buf) >= 3:
            terms.append("".join(buf))
        buf.clear()

    while i < n:
        ch = pat[i]
        if ch == "\\":
            _flush()
            i += 2
            continue
        if in_bracket:
            if ch == "]":
                in_bracket = False
            i += 1
            continue
        if ch == "[":
            _flush()
            in_bracket = True
            i += 1
            continue
        if ch == "(":
            _flush()
            paren_depth += 1
            i += 1
            continue
        if ch == ")":
            _flush()
            paren_depth = max(0, paren_depth - 1)
            i += 1
            continue
        if paren_depth > 0:
            i += 1
            continue
        if ch in "^$.*+?{}":
            if ch in "*?" and buf:
                # The immediately preceding literal char is optional
                buf.pop()
            elif ch == "{" and buf and i + 1 < n and pat[i + 1] == "0":
                buf.pop()
            _flush()
            i += 1
            continue
        buf.append(ch)
        i += 1
    _flush()
    # Deduplicate preserving longest terms first (up to 4 terms for fast FTS5 intersection)
    uniq = list(dict.fromkeys(sorted(terms, key=len, reverse=True)))
    return uniq[:4]


def build_curl_command(flow: dict[str, Any], *, redact: bool = False) -> str:
    """Render a POSIX shell-escaped, runnable cURL command for a captured flow."""
    method = str(flow.get("method") or "GET").upper()
    url = str(flow.get("url") or "").strip()
    if redact:
        url = redact_text(url)
    headers = strip_hop_by_hop_headers(flow.get("request_headers"))
    # Also strip internal Hackbot routing header so exported cURL runs cleanly outside proxy
    headers = {k: v for k, v in headers.items() if k.lower() != "x-hb-actor"}
    if redact:
        headers = redact_data(headers)

    req_body = flow.get("request_body")
    body_str = _stringify_body(req_body)
    if body_str is not None and redact:
        body_str = redact_body_text(body_str)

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


def build_har_archive(entries: list[dict[str, Any]], *, redact: bool = False) -> dict[str, Any]:
    """Build a valid HAR 1.2 archive dict from normalized flow dicts with full un-truncated bodies."""
    har_entries: list[dict[str, Any]] = []
    for item in entries:
        ts = str(item.get("ts") or "1970-01-01T00:00:00Z")
        method = str(item.get("method") or "GET").upper()
        url = str(item.get("url") or "")
        if redact:
            url = redact_text(url)
        status = int(item.get("status") or 0)

        req_hdrs = dict(item.get("request_headers") or {})
        resp_hdrs = dict(item.get("response_headers") or {})
        req_cookies = _parse_req_cookies(_header_get_ci(req_hdrs, "cookie"), redact=redact)
        resp_cookies = _parse_resp_cookies(_header_get_ci(resp_hdrs, "set-cookie"), redact=redact)

        if redact:
            req_hdrs = redact_data(req_hdrs)
            resp_hdrs = redact_data(resp_hdrs)

        req_body = _stringify_body(item.get("request_body"))
        resp_body = _stringify_body(item.get("response_body")) or ""
        if redact:
            if req_body is not None:
                req_body = redact_body_text(req_body) or ""
            resp_body = redact_body_text(resp_body) or ""

        parsed_u = urlparse(url)
        query_items: list[dict[str, str]] = []
        for qk, qv in parse_qsl(parsed_u.query, keep_blank_values=True):
            if redact and is_sensitive_key(qk):
                qv = "[REDACTED]"
            elif redact:
                qv = redact_text(qv)
            query_items.append({"name": qk, "value": qv})

        req_ct = _header_get_ci(req_hdrs, "content-type") or "application/octet-stream"
        resp_ct = str(item.get("content_type") or _header_get_ci(resp_hdrs, "content-type") or "application/octet-stream")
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
