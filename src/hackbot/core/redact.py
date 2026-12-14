"""Secrets, PII, and the Operator's home taken out of text that leaves the host (Neon's packet, reports, notifications)."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, unquote_plus, urlsplit, urlunsplit

MIN_SESSION_SECRET_LEN = 12
_SKIP_HOMES: frozenset[str] = frozenset({"", "/", "/tmp", "/var/tmp", "/root"})
_SKIP_HOME_USERS: frozenset[str] = frozenset({"root", "tmp", "operator", "nobody"})

_PLACEHOLDER_RE = re.compile(r"^(?:\[REDACTED(?:_[A-Z0-9_]+)?(?::[0-9a-f]{6,16})?\]|<[^>\r\n]+>)$")

# 1. Multiline and \n-escaped PEM private keys (including OpenSSH / PGP / EC / RSA / PKCS8)
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_TRUNCATED_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:(?:\\r?\\n|\r?\n)[A-Za-z0-9+/=]{16,})+"
)
_PEM_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")

# 2. Digest & AWS4-HMAC-SHA256 Authorization / Proxy-Authorization (spans full header line up to CR/LF or escaped \r/\n)
_AUTH_DIGEST_RE = re.compile(
    r"(?i)((?:proxy-)?authorization[ \t]*[:=][ \t]*(?:digest|aws4-hmac-sha256)[ \t]+)"
    r"(?!\[REDACTED(?:_[A-Z0-9_]+)?(?::[0-9a-f]{6,16})?\]|<[^>\r\n]+>)"
    r"(?:[^\r\n\\]|\\(?![rn]))+"
)
# 3. Bearer / Basic / Token / ApiKey Authorization & raw Authorization values
_AUTH_SCHEME_RE = re.compile(
    r"(?i)((?:proxy-)?authorization[ \t]*[:=][ \t]*(?:bearer|basic|token|apikey)[ \t]+)"
    r"(?!\[REDACTED(?:_[A-Z0-9_]+)?(?::[0-9a-f]{6,16})?\]|<[^>\r\n]+>)[A-Za-z0-9\-._~+/\u2026]+=*"
)
_AUTH_RAW_RE = re.compile(
    r"(?i)((?:proxy-)?authorization[ \t]*[:=][ \t]*)"
    r"(?!(?:bearer|basic|token|apikey|digest|aws4-hmac-sha256)\b|\[REDACTED(?:_[A-Z0-9_]+)?(?::[0-9a-f]{6,16})?\]|<[^>\r\n]+>)"
    r"[A-Za-z0-9\-._~+/\u2026]{12,}=*"
)
# 4. Custom auth / CSRF / API-key headers (including arbitrary x-*-key / x-*-token / x-*-secret)
_CUSTOM_AUTH_HEADER_RE = re.compile(
    r"(?im)(?:^|(?<=[\s`\"'])|(?<=\\n)|(?<=\\r))("
    r"(?:(?!x-(?:cache|sort|primary|foreign)-key\b)x-(?:[a-z0-9-]+-)?(?:key|token|secret)|"
    r"x-session-id|api-key)"
    r"[ \t]*:[ \t]*)(?![ \t]*(?:\[REDACTED(?:_[A-Z0-9_]+)?(?::[0-9a-f]{6,16})?\]|<[^>\r\n]+>))"
    r"(?:[^\s\r\n`\"'\\]|\\(?![rn\"]))(?:[^\r\n`\"'\\]|\\(?![rn\"]))*"
)
# 5. Cookie / Set-Cookie headers (stop at backtick/double-quote or escaped \r/\n boundaries so markdown prose and headers survive)
_COOKIE_HEADER_RE = re.compile(r'(?i)((?:set-)?cookie[ \t]*[:=][ \t]*)((?:[^\r\n`"\\]|\\(?![rn"]))+)')
# 6. Signed and unsigned (alg:none) JWTs
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.(?:[A-Za-z0-9_-]{4,}\b|(?![A-Za-z0-9_-]))"
)
# 7. Modern provider & cloud API keys / tokens
_HB_TOKEN_RE = re.compile(r"\bhb_[A-Za-z0-9_-]{16,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b")
_GH_TOKEN_RE = re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_STRIPE_KEY_RE = re.compile(r"\b(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,})\b")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")
_SLACK_TOKEN_RE = re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,})\b")
_ANTHROPIC_KEY_RE = re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b")
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}\b")
_MODERN_PROVIDER_KEY_RE = re.compile(
    r"\b(?:"
    r"glpat-[A-Za-z0-9_-]{20,}"
    r"|npm_[A-Za-z0-9]{30,}"
    r"|pypi-[A-Za-z0-9_-]{30,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|pplx-[A-Za-z0-9]{20,}"
    r"|re_[A-Za-z0-9_]{20,}"
    r"|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}"
    r"|dapi[0-9a-f]{32}"
    r"|lin_api_[A-Za-z0-9]{20,}"
    r"|sbp_[0-9a-f]{32,}"
    r")\b"
)
# 8. HTML _csrf hidden inputs
_CSRF_INPUT_1_RE = re.compile(
    r"""(?i)(<input\b[^>]*\bname\s*=\s*["']?_csrf["']?[^>]*\bvalue\s*=\s*["'])([^"']{8,})(["'])"""
)
_CSRF_INPUT_2_RE = re.compile(
    r"""(?i)(<input\b[^>]*\bvalue\s*=\s*["'])([^"']{8,})(["'][^>]*\bname\s*=\s*["']?_csrf["']?)"""
)
# 9. URL query secrets & embedded JSON secrets
_URL_QUERY_PARAM_RE = re.compile(r"([?&])([A-Za-z0-9_.-]+)=([^&\s\"'<>#]+)")
_JSON_KV_RE = re.compile(r'(?i)(?<!\\)"([A-Za-z0-9_.-]+)"(\s*:\s*)"((?:\\.|[^"\\\r\n]){4,})"')
_ESCAPED_JSON_KV_RE = re.compile(
    r'(?i)\\"([A-Za-z0-9_.-]+)\\"(\s*:\s*)\\"((?:\\\\\\"|\\\\(?!\\")|[^"\\\r\n]|\\(?![\\"])){4,})\\"'
)
# 10. Luhn-validated payment cards (PAN)
_CARD_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:"
    r"[2-6]\d{3}(?:[ -]?\d{4}){3}(?:[ -]?\d{3})?"
    r"|3[47]\d{2}[ -]?\d{6}[ -]?\d{5}"
    r"|4\d{12}(?:\d{3}){0,2}"
    r"|3(?:0[0-5]|[68]\d)\d{11,13}"
    r")"
    r"(?![A-Za-z0-9_-])"
)
# 11. US Social Security Numbers (strictly hyphenated valid SSA ranges)
_SSN_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![A-Za-z0-9-])"
)
# 12. Email addresses (replaced with deterministic short-hash tag [REDACTED_EMAIL:a1b2c3])
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-/])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24})(?![A-Za-z0-9._%+-])"
)
# Local / internal paths
_LOCAL_HOME_UNIX_RE = re.compile(r"/home/(?!operator(?:/|$|[^A-Za-z0-9_.-]))[A-Za-z0-9_.-]+")
_LOCAL_HOME_WIN_RE = re.compile(r"(?i)C:\\Users\\(?!operator(?:\\|$|[^A-Za-z0-9_.-]))[A-Za-z0-9_.-]+")
_INTERNAL_PATH_RE = re.compile(r"(?:/opt/hb-tools|/var/flows|/tmp/hb-)[^\s\"'`<>]*")
_FORM_KEY_RE = re.compile(r"^[A-Za-z0-9_.%\[\]-]+$")

from hackbot.core.transport import scrub_proxy_credentials_in_text

CREDENTIAL_HEADERS: frozenset[str] = frozenset({"authorization", "cookie", "proxy-authorization"})

AUTH_DIGEST_SECRET_RE = _AUTH_DIGEST_RE
AUTH_SCHEME_SECRET_RE = _AUTH_SCHEME_RE
AUTH_RAW_SECRET_RE = _AUTH_RAW_RE
COOKIE_HEADER_RE = _COOKIE_HEADER_RE
API_KEY_HEADER_RE = _CUSTOM_AUTH_HEADER_RE
JWT_RE = _JWT_RE
HB_TOKEN_RE = _HB_TOKEN_RE
AWS_ACCESS_KEY_RE = _AWS_KEY_RE
GITHUB_TOKEN_RE = _GH_TOKEN_RE
STRIPE_LIVE_KEY_RE = _STRIPE_KEY_RE
ANTHROPIC_API_KEY_RE = _ANTHROPIC_KEY_RE
OPENAI_API_KEY_RE = _OPENAI_KEY_RE
GOOGLE_API_KEY_RE = _GOOGLE_API_KEY_RE
SLACK_TOKEN_RE = _SLACK_TOKEN_RE
MODERN_PROVIDER_KEY_RE = _MODERN_PROVIDER_KEY_RE
PRIVATE_KEY_BLOCK_RE = _PEM_BLOCK_RE
PRIVATE_KEY_HEADER_RE = _PEM_HEADER_RE
URL_CREDENTIALS_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]{1,15}://)([^:@/\s\"'<>]+):([^@/\s\"'<>]+)@")
SSN_RE = _SSN_RE
EMAIL_RE = _EMAIL_RE

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_PEM_BLOCK_RE, "[REDACTED_PRIVATE_KEY]"),
    (_PEM_TRUNCATED_RE, "[REDACTED_PRIVATE_KEY]"),
    (_PEM_HEADER_RE, "[REDACTED_PRIVATE_KEY]"),
    (_AUTH_DIGEST_RE, r"\1[REDACTED]"),
    (_AUTH_SCHEME_RE, r"\1[REDACTED]"),
    (_AUTH_RAW_RE, r"\1[REDACTED]"),
    (_CUSTOM_AUTH_HEADER_RE, r"\1[REDACTED]"),
    (_JWT_RE, "[REDACTED_JWT]"),
    (_HB_TOKEN_RE, "[REDACTED_HB_TOKEN]"),
    (_AWS_KEY_RE, "[REDACTED_AWS_KEY]"),
    (_GH_TOKEN_RE, "[REDACTED_GH_TOKEN]"),
    (_STRIPE_KEY_RE, "[REDACTED_STRIPE_KEY]"),
    (_GOOGLE_API_KEY_RE, "[REDACTED_GOOGLE_KEY]"),
    (_SLACK_TOKEN_RE, "[REDACTED_SLACK_TOKEN]"),
    (_ANTHROPIC_KEY_RE, "[REDACTED_API_KEY]"),
    (_OPENAI_KEY_RE, "[REDACTED_API_KEY]"),
    (_MODERN_PROVIDER_KEY_RE, "[REDACTED_API_KEY]"),
    (URL_CREDENTIALS_RE, r"\1[REDACTED]@"),
    (_CSRF_INPUT_1_RE, r"\1[REDACTED]\3"),
    (_CSRF_INPUT_2_RE, r"\1[REDACTED]\3"),
    (_SSN_RE, "[REDACTED_SSN]"),
)

_SENSITIVE_KEY_TOKENS = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "pincode",
        "secret",
        "token",
        "credential",
        "credentials",
        "cookie",
        "authorization",
        "bearer",
        "csrf",
        "xsrf",
        "jwt",
    }
)
_SENSITIVE_KEY_COMPACT = frozenset(
    {
        "setcookie",
        "apikey",
        "xapikey",
        "privatekey",
        "accesskey",
        "sessionid",
        "proxyauthorization",
    }
)
_SENSITIVE_CODE_PREFIXES = frozenset(
    {
        "join",
        "invite",
        "invitation",
        "referral",
        "verification",
        "verify",
        "reset",
        "recovery",
        "otp",
        "mfa",
        "totp",
        "auth",
        "access",
        "activation",
        "enrollment",
        "pass",
    }
)
_BENIGN_CODE_PREFIXES = frozenset(
    {
        "status",
        "error",
        "http",
        "response",
        "reason",
        "exit",
        "return",
        "country",
        "currency",
        "postal",
        "zip",
        "area",
        "language",
        "locale",
        "region",
        "product",
        "category",
        "plan",
        "tier",
        "promo",
        "coupon",
        "discount",
        "postal",
        "state",
        "city",
    }
)
_BENIGN_X_KEY_PREFIXES = frozenset({"cache", "sort", "primary", "foreign"})
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def is_sensitive_key(key: str) -> bool:
    """Case- and separator-agnostic secret-key classifier (handles snake_case, kebab-case, camelCase).

    Avoids lab-specific field names and false positives on benign `*_code` fields (e.g. `status_code`,
    `country_code`, `error_code`, `http_code`, `auth_error_code`).
    """
    raw = str(key or "").strip()
    if not raw:
        return False
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", raw).lower()
    tokens = [t for t in _KEY_TOKEN_SPLIT_RE.split(spaced) if t]
    if not tokens:
        return False
    if tokens[-1] == "code" and len(tokens) >= 2 and tokens[-2] in _BENIGN_CODE_PREFIXES:
        return False
    compact = "".join(tokens)
    if compact in _SENSITIVE_KEY_COMPACT:
        return True
    tok_set = set(tokens)
    if tok_set & _SENSITIVE_KEY_TOKENS:
        return True
    if "key" in tok_set and (tok_set & {"api", "private", "access", "signing", "encryption", "master"}):
        return True
    if tokens[0] == "x" and tokens[-1] == "key" and len(tokens) >= 2:
        if not (len(tokens) >= 3 and tokens[-2] in _BENIGN_X_KEY_PREFIXES):
            return True
    if tokens[-1] == "code" and len(tokens) >= 2 and (set(tokens[:-1]) & _SENSITIVE_CODE_PREFIXES):
        return True
    return False


def is_placeholder(val: str) -> bool:
    s = (val or "").strip()
    return not s or bool(_PLACEHOLDER_RE.fullmatch(s))


_is_placeholder = is_placeholder


def is_extractable_session_secret(val: Any) -> bool:
    """Return True if *val* is a non-trivial session secret (>= 12 chars, >= 4 distinct chars, not a placeholder).

    Prevents common short words in `cookies_json` (e.g. 'active', 'bearer', 'dark', 'en-US') from
    corrupting report prose.
    """
    s = str(val or "").strip()
    if len(s) < MIN_SESSION_SECRET_LEN:
        return False
    if _is_placeholder(s):
        return False
    if len(set(s)) < 4:
        return False
    return True


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_valid_card_iin(digits: str) -> bool:
    n = len(digits)
    if digits.startswith("4") and n in (13, 16, 19):
        return True
    if n == 15 and digits[:2] in ("34", "37"):
        return True
    if n == 16:
        p2 = int(digits[:2])
        p4 = int(digits[:4])
        if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
            return True
        if digits.startswith("6011") or digits.startswith("65") or 644 <= int(digits[:3]) <= 649:
            return True
        if 3528 <= p4 <= 3589:
            return True
    if 14 <= n <= 16 and (300 <= int(digits[:3]) <= 305 or digits[:2] in ("36", "38")):
        return True
    return False


def _redact_card_in_text(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = re.sub(r"[ -]", "", raw)
    if _is_valid_card_iin(digits) and _luhn_valid(digits):
        return "[REDACTED_CARD]"
    return raw


def _email_tag(email: str) -> str:
    digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:6]
    return f"[REDACTED_EMAIL:{digest}]"


def _is_url_userinfo_email(text: str, start: int) -> bool:
    """Return True if *start* sits inside URL authority userinfo (e.g. `https://user:pass@host`)."""
    prefix = text[max(0, start - 64) : start]
    scheme_idx = prefix.rfind("://")
    if scheme_idx < 0:
        return False
    between = prefix[scheme_idx + 3 :]
    return not any(ch in between for ch in (" ", "\t", "\r", "\n", "/", "?", "#"))


def _redact_email_in_text(match: re.Match[str]) -> str:
    if _is_url_userinfo_email(match.string, match.start()):
        return match.group(0)
    return _email_tag(match.group(1))


def _cookie_value_is_redacted(val: str) -> bool:
    s = (val or "").strip()
    if _is_placeholder(s):
        return True
    segs = [seg.strip() for seg in s.split(";") if seg.strip()]
    if not segs:
        return True
    has_kv = False
    for seg in segs:
        if "=" not in seg:
            continue
        k, _, v = seg.partition("=")
        kl = k.strip().lower()
        if kl in ("path", "domain", "expires", "max-age", "samesite", "priority"):
            continue
        has_kv = True
        if not _is_placeholder(v.strip()):
            return False
    return has_kv


def _redact_url_query_in_text(match: re.Match[str]) -> str:
    sep, key, val = match.group(1), match.group(2), match.group(3)
    if is_sensitive_key(key) and not _is_placeholder(val):
        return f"{sep}{key}=[REDACTED]"
    return match.group(0)


def _redact_json_kv_in_text(match: re.Match[str]) -> str:
    key, colon, val = match.group(1), match.group(2), match.group(3)
    if is_sensitive_key(key) and not _is_placeholder(val):
        q = '\\"' if match.re is _ESCAPED_JSON_KV_RE else '"'
        return f"{q}{key}{q}{colon}{q}[REDACTED]{q}"
    return match.group(0)


def _redact_home_paths(text: str) -> str:
    out = text
    home = str(Path.home()).rstrip("/\\")
    if home and home not in _SKIP_HOMES and len(home) > 3:
        out = re.sub(
            rf"(?<![A-Za-z0-9_.-]){re.escape(home)}(?=/|\\|$|[^A-Za-z0-9_.-])",
            "/home/operator",
            out,
        )
        user = (os.environ.get("USERNAME") or os.environ.get("USER") or "").strip()
        if user and len(user) > 2 and user.lower() not in _SKIP_HOME_USERS:
            out = re.sub(
                rf"(?i)/home/{re.escape(user)}(?=/|$|[^A-Za-z0-9_.-])",
                "/home/operator",
                out,
            )
            out = re.sub(
                rf"(?i)C:\\Users\\{re.escape(user)}(?=\\|$|[^A-Za-z0-9_.-])",
                r"C:\\Users\\operator",
                out,
            )
    out = _LOCAL_HOME_UNIX_RE.sub("/home/operator", out)
    out = _LOCAL_HOME_WIN_RE.sub(r"C:\\Users\\operator", out)
    out = _INTERNAL_PATH_RE.sub("[REDACTED_PATH]", out)
    return out


def _redact_cookie_header_in_text(m: re.Match[str]) -> str:
    """Redact raw cookie values inside `Cookie:` / `Set-Cookie:` header snippets while preserving
    cookie attribute flags (`HttpOnly`, `Path`, `SameSite`, `Secure`, `Max-Age`) and trailing prose."""
    prefix, raw_val = m.group(1), m.group(2)
    if _cookie_value_is_redacted(raw_val):
        return m.group(0)
    is_set_cookie = prefix.strip().lower().startswith("set-cookie")
    if is_set_cookie:
        segs = raw_val.split(";")
        first_name, eq, first_val = segs[0].strip().partition("=")
        attrs = "; ".join(s.strip() for s in segs[1:] if s.strip())
        if eq and first_name:
            red_first = f"{first_name}={first_val}" if _is_placeholder(first_val) else f"{first_name}=[REDACTED]"
        else:
            red_first = "[REDACTED]"
        return f"{prefix}{red_first}; {attrs}" if attrs else f"{prefix}{red_first}"
    parts: list[str] = []
    for seg in raw_val.split(";"):
        s = seg.strip()
        if not s:
            continue
        name, eq, val = s.partition("=")
        if eq and name:
            parts.append(f"{name}={val}" if _is_placeholder(val) else f"{name}=[REDACTED]")
        else:
            parts.append("[REDACTED]")
    return f"{prefix}{'; '.join(parts)}" if parts else f"{prefix}[REDACTED]"


def redact_text(text: str, *, extra_secrets: list[str] | None = None) -> str:
    out = scrub_proxy_credentials_in_text(text)
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    out = _COOKIE_HEADER_RE.sub(_redact_cookie_header_in_text, out)
    out = _CARD_CANDIDATE_RE.sub(_redact_card_in_text, out)
    out = _EMAIL_RE.sub(_redact_email_in_text, out)
    out = _URL_QUERY_PARAM_RE.sub(_redact_url_query_in_text, out)
    out = _JSON_KV_RE.sub(_redact_json_kv_in_text, out)
    out = _ESCAPED_JSON_KV_RE.sub(_redact_json_kv_in_text, out)
    out = _redact_home_paths(out)
    for sec in extra_secrets or []:
        if is_extractable_session_secret(sec):
            out = out.replace(sec, "[REDACTED]")
    return out


def redact_url(url: str, *, extra_secrets: list[str] | None = None) -> str:
    """Scrub userinfo credentials, sensitive query parameters, and embedded secrets/PII from a URL."""
    raw = str(url or "")
    if not raw:
        return raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return redact_text(raw, extra_secrets=extra_secrets)

    netloc = parts.netloc
    if "@" in netloc:
        _userinfo, hostport = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{hostport}"

    path = redact_text(parts.path, extra_secrets=extra_secrets)
    query = parts.query
    if query:
        redacted_pairs: list[str] = []
        for seg in query.split("&"):
            if "=" in seg:
                k, v = seg.split("=", 1)
                decoded_k = unquote_plus(k)
                decoded_v = unquote_plus(v)
                if is_sensitive_key(decoded_k) and not _is_placeholder(decoded_v):
                    redacted_pairs.append(f"{k}=[REDACTED]")
                else:
                    red_v = redact_text(decoded_v, extra_secrets=extra_secrets)
                    if red_v != decoded_v:
                        redacted_pairs.append(f"{k}={quote_plus(red_v, safe='[]:_-')}")
                    else:
                        redacted_pairs.append(f"{k}={redact_text(v, extra_secrets=extra_secrets)}")
            else:
                redacted_pairs.append(redact_text(seg, extra_secrets=extra_secrets))
        query = "&".join(redacted_pairs)

    fragment = redact_text(parts.fragment, extra_secrets=extra_secrets) if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, path, query, fragment))


def redact_headers(headers: dict[str, Any], *, extra_secrets: list[str] | None = None) -> dict[str, Any]:
    """Unified HTTP header redactor using `is_sensitive_key()` while preserving cookie names,
    Set-Cookie attributes, and Authorization/Proxy-Authorization schemes."""
    out: dict[str, Any] = {}
    for k, v in (headers or {}).items():
        ks = str(k)
        kl = ks.lower()
        if kl == "cookie":
            sv = str(v)
            parts = []
            for seg in sv.split(";"):
                name, eq, _val = seg.strip().partition("=")
                if eq and name:
                    parts.append(f"{name}=[REDACTED]")
            out[k] = "; ".join(parts) if parts else "[REDACTED]"
        elif kl == "set-cookie":
            def _redact_one_sc(raw_sc: str) -> str:
                segs = raw_sc.split(";")
                first_name, eq, _val = segs[0].strip().partition("=")
                attrs = "; ".join(s.strip() for s in segs[1:] if s.strip())
                red = f"{first_name}=[REDACTED]" if (eq and first_name) else "[REDACTED]"
                return f"{red}; {attrs}" if attrs else red

            if isinstance(v, list):
                out[k] = [_redact_one_sc(str(item)) for item in v]
            else:
                out[k] = _redact_one_sc(str(v))
        elif kl in ("authorization", "proxy-authorization"):
            sv = str(v).strip()
            parts = sv.split(None, 1)
            out[k] = f"{parts[0]} [REDACTED]" if len(parts) == 2 else "[REDACTED]"
        elif is_sensitive_key(ks):
            out[k] = "[REDACTED]"
        elif kl in ("location", "referer", "referrer") and isinstance(v, str):
            out[k] = redact_url(v, extra_secrets=extra_secrets)
        elif isinstance(v, str):
            out[k] = redact_text(v, extra_secrets=extra_secrets)
        else:
            out[k] = redact_data(v, extra_secrets=extra_secrets)
    return out


def redact_data(obj: Any, *, extra_secrets: list[str] | None = None) -> Any:
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            kl = ks.lower()
            if kl in ("request_headers", "response_headers", "headers") and isinstance(v, dict):
                cleaned[k] = redact_headers(v, extra_secrets=extra_secrets)
            elif is_sensitive_key(ks):
                cleaned[k] = "[REDACTED]"
            elif kl in ("url", "location", "referer", "referrer") and isinstance(v, str):
                cleaned[k] = redact_url(v, extra_secrets=extra_secrets)
            else:
                cleaned[k] = redact_data(v, extra_secrets=extra_secrets)
        return cleaned
    if isinstance(obj, list):
        return [redact_data(x, extra_secrets=extra_secrets) for x in obj]
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets=extra_secrets)
    return obj


class _JsonObjectPairs(list):
    """Distinct marker for JSON objects decoded via `object_pairs_hook` so `{}` != `[]` and duplicate keys survive."""


def _redact_json_pairs(node: Any, *, extra_secrets: list[str] | None = None) -> Any:
    if isinstance(node, _JsonObjectPairs):
        return _JsonObjectPairs(
            (k, "[REDACTED]" if is_sensitive_key(str(k)) else _redact_json_pairs(v, extra_secrets=extra_secrets))
            for k, v in node
        )
    if isinstance(node, list):
        return [_redact_json_pairs(x, extra_secrets=extra_secrets) for x in node]
    if isinstance(node, str):
        return redact_text(node, extra_secrets=extra_secrets)
    return node


def _dump_json_pairs(node: Any) -> str:
    if isinstance(node, _JsonObjectPairs):
        return "{" + ", ".join(f"{json.dumps(k, ensure_ascii=True)}: {_dump_json_pairs(v)}" for k, v in node) + "}"
    if isinstance(node, list):
        return "[" + ", ".join(_dump_json_pairs(x) for x in node) + "]"
    return json.dumps(node, ensure_ascii=True)


def _looks_like_form_urlencoded(body: str) -> bool:
    if not body or "\n" in body or "\r" in body:
        return False
    stripped = body.strip()
    if not stripped or stripped[0] in ("{", "[", "<") or "=" not in stripped:
        return False
    segs = stripped.split("&")
    for seg in segs:
        if "=" not in seg:
            return False
        k, _v = seg.split("=", 1)
        if not k or not _FORM_KEY_RE.fullmatch(k):
            return False
    return True


def _redact_form_urlencoded(body: str, *, extra_secrets: list[str] | None = None) -> str:
    """Pair-preserving `application/x-www-form-urlencoded` body redactor (preserves duplicate keys & order)."""
    out_segs: list[str] = []
    for seg in body.split("&"):
        if "=" not in seg:
            out_segs.append(redact_text(seg, extra_secrets=extra_secrets))
            continue
        k, v = seg.split("=", 1)
        decoded_k = unquote_plus(k)
        decoded_v = unquote_plus(v)
        if is_sensitive_key(decoded_k) and not _is_placeholder(decoded_v):
            out_segs.append(f"{k}=[REDACTED]")
        else:
            red_dec = redact_text(decoded_v, extra_secrets=extra_secrets)
            if red_dec != decoded_v:
                out_segs.append(f"{k}={quote_plus(red_dec, safe='[]:_-')}")
            else:
                out_segs.append(f"{k}={redact_text(v, extra_secrets=extra_secrets)}")
    return "&".join(out_segs)


def redact_body_text(
    body: str | None,
    *,
    content_type: str | None = None,
    extra_secrets: list[str] | None = None,
) -> str | None:
    """Single-source HTTP body redactor for verifier/evidence-pack views.

    - Parses JSON with `object_pairs_hook=_JsonObjectPairs` so duplicate keys (e.g. parser-differential
      PoCs like `{"role":"user","role":"admin"}`) and `{}` vs `[]` are preserved verbatim while every
      sensitive key and secret/PII pattern is scrubbed.
    - Scrubs `application/x-www-form-urlencoded` payloads pair-by-pair (preserving duplicate keys and
      order) while redacting sensitive keys and embedded secrets/PII in values.
    """
    if not body:
        return body
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if body.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(body, object_pairs_hook=_JsonObjectPairs)
        except ValueError:
            return redact_text(body, extra_secrets=extra_secrets)
        if isinstance(parsed, (_JsonObjectPairs, list)):
            redacted = _redact_json_pairs(parsed, extra_secrets=extra_secrets)
            if redacted == parsed and redact_text(body, extra_secrets=extra_secrets) == body:
                return body
            return _dump_json_pairs(redacted)
    if ct == "application/x-www-form-urlencoded" or (not ct and _looks_like_form_urlencoded(body)):
        return _redact_form_urlencoded(body, extra_secrets=extra_secrets)
    return redact_text(body, extra_secrets=extra_secrets)


def _mask_cookie_snippet(prefix: str, value: str) -> str:
    segs = [s.strip() for s in value.split(";") if s.strip()]
    masked: list[str] = []
    for seg in segs[:3]:
        name, eq, _val = seg.partition("=")
        if eq and name.strip():
            masked.append(f"{name.strip()}=[REDACTED_PREVIEW]")
    if masked:
        return f"{prefix}{'; '.join(masked)}"[:80]
    return f"{prefix}[REDACTED_PREVIEW]"[:80]


def _mask_snippet(kind: str, raw_match: str, *, extra_secrets: list[str] | None = None) -> str:
    """Ensure no raw secret or PII material ever survives in `scan_secret_leaks()` output."""
    if kind == "private_key":
        return raw_match.strip()[:80]
    if kind == "local_path":
        masked = _LOCAL_HOME_UNIX_RE.sub("/home/[REDACTED]", raw_match)
        masked = _LOCAL_HOME_WIN_RE.sub(r"C:\\Users\\[REDACTED]", masked)
        masked = _INTERNAL_PATH_RE.sub("[REDACTED_PATH]", masked)
        return masked[:80]
    if kind == "session_secret":
        return "[REDACTED_SESSION_SECRET]"
    if kind == "credit_card":
        return "[REDACTED_CARD]"
    if kind == "ssn":
        return "[REDACTED_SSN]"
    masked = redact_text(raw_match, extra_secrets=extra_secrets).strip()
    if not masked or masked == raw_match.strip():
        return "[REDACTED_PREVIEW]"
    return masked[:80]


_SCAN_DIRECT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local_path", _LOCAL_HOME_UNIX_RE),
    ("local_path", _LOCAL_HOME_WIN_RE),
    ("local_path", _INTERNAL_PATH_RE),
    ("private_key", _PEM_HEADER_RE),
    ("raw_jwt", _JWT_RE),
    ("raw_bearer", _AUTH_DIGEST_RE),
    ("raw_bearer", _AUTH_SCHEME_RE),
    ("raw_bearer", _AUTH_RAW_RE),
    ("auth_header", _CUSTOM_AUTH_HEADER_RE),
    ("api_key", _HB_TOKEN_RE),
    ("api_key", _AWS_KEY_RE),
    ("api_key", _GH_TOKEN_RE),
    ("api_key", _STRIPE_KEY_RE),
    ("api_key", _GOOGLE_API_KEY_RE),
    ("api_key", _SLACK_TOKEN_RE),
    ("api_key", _ANTHROPIC_KEY_RE),
    ("api_key", _OPENAI_KEY_RE),
    ("api_key", _MODERN_PROVIDER_KEY_RE),
    ("url_credentials", URL_CREDENTIALS_RE),
    ("csrf_input", _CSRF_INPUT_1_RE),
    ("csrf_input", _CSRF_INPUT_2_RE),
    ("ssn", _SSN_RE),
)


def scan_secret_leaks(text: str, *, extra_secrets: list[str] | None = None) -> dict[str, Any]:
    """Fail-closed secret, PII, & local-path leak scanner.

    Lives in `hackbot.core.redact` so `runtime/` and `surfaces/` share one source of truth
    without violating architecture boundaries. Every returned `snippet` / `match` is masked so
    raw secret/PII values never escape into UI payloads or logs.
    """
    raw = text or ""
    issues: list[dict[str, Any]] = []
    clean_secrets = [s for s in (extra_secrets or []) if is_extractable_session_secret(s)]

    for lineno, line in enumerate(raw.splitlines(), 1):
        seen_on_line: set[tuple[str, str]] = set()

        def _add(kind: str, snippet: str) -> None:
            key = (kind, snippet)
            if key not in seen_on_line:
                seen_on_line.add(key)
                issues.append({"line": lineno, "kind": kind, "snippet": snippet, "match": snippet})

        for kind, pat in _SCAN_DIRECT_PATTERNS:
            for m in pat.finditer(line):
                _add(kind, _mask_snippet(kind, m.group(0), extra_secrets=clean_secrets))

        for m in _CARD_CANDIDATE_RE.finditer(line):
            digits = re.sub(r"[ -]", "", m.group(0))
            if _is_valid_card_iin(digits) and _luhn_valid(digits):
                _add("credit_card", "[REDACTED_CARD]")

        for m in _EMAIL_RE.finditer(line):
            if not _is_url_userinfo_email(line, m.start()):
                _add("pii_email", _email_tag(m.group(1)))

        for m in _COOKIE_HEADER_RE.finditer(line):
            prefix, val = m.group(1), m.group(2)
            if not _cookie_value_is_redacted(val):
                _add("raw_cookie", _mask_cookie_snippet(prefix, val))

        for m in _URL_QUERY_PARAM_RE.finditer(line):
            sep, key, val = m.group(1), m.group(2), m.group(3)
            if is_sensitive_key(key) and not _is_placeholder(val):
                _add("url_secret", f"{sep}{key}=[REDACTED_PREVIEW]"[:80])

        for pat in (_JSON_KV_RE, _ESCAPED_JSON_KV_RE):
            for m in pat.finditer(line):
                key, val = m.group(1), m.group(3)
                if is_sensitive_key(key) and not _is_placeholder(val):
                    _add("json_secret", f'"{key}": "[REDACTED_PREVIEW]"'[:80])

        for sec in clean_secrets:
            if sec in line:
                _add("session_secret", "[REDACTED_SESSION_SECRET]")
                break

    return {
        "ok": len(issues) == 0,
        "clean": len(issues) == 0,
        "issue_count": len(issues),
        "issues": issues,
    }
