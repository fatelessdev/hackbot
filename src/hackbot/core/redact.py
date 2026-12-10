"""Secrets and the Operator's home taken out of text that leaves the host (Neon's packet, reports, notifications)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token|digest)\s+)"
            r"(?!\[REDACTED\]|<[^>]+>)[A-Za-z0-9\-._~+/\u2026]+=*"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)(authorization\s*[:=]\s*)"
            r"(?!(?:bearer|basic|token|digest)\b|\[REDACTED\]|<[^>]+>)[A-Za-z0-9\-._~+/\u2026]{12,}=*"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), "[REDACTED_JWT]"),
    (re.compile(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bhb_[A-Za-z0-9_-]{16,}\b"), "[REDACTED_HB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxox[bp]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED_GOOGLE_KEY]"),
    (
        re.compile(r"(?i)([a-z][a-z0-9+.-]{1,15}://)([^:@/\s\"'<>]+):([^@/\s\"'<>]+)@"),
        r"\1[REDACTED]@",
    ),
    (
        re.compile(
            r"""(?i)(<input\b[^>]*\bname\s*=\s*["']?_csrf["']?[^>]*\bvalue\s*=\s*["'])([^"']{8,})(["'])"""
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r"""(?i)(<input\b[^>]*\bvalue\s*=\s*["'])([^"']{8,})(["'][^>]*\bname\s*=\s*["']?_csrf["']?)"""
        ),
        r"\1[REDACTED]\3",
    ),
)

_SENSITIVE_KEY_TOKENS = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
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
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def is_sensitive_key(key: str) -> bool:
    """Case- and separator-agnostic secret-key classifier (handles snake_case, kebab-case, camelCase).

    Avoids lab-specific field names and false positives on benign `*_code` fields (e.g. `status_code`, `country_code`).
    """
    raw = str(key or "").strip()
    if not raw:
        return False
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", raw).lower()
    tokens = [t for t in _KEY_TOKEN_SPLIT_RE.split(spaced) if t]
    if not tokens:
        return False
    compact = "".join(tokens)
    if compact in _SENSITIVE_KEY_COMPACT:
        return True
    tok_set = set(tokens)
    if tok_set & _SENSITIVE_KEY_TOKENS:
        return True
    if "key" in tok_set and (tok_set & {"api", "private", "access", "signing", "encryption", "master"}):
        return True
    if tokens[-1] == "code" and len(tokens) >= 2 and (set(tokens[:-1]) & _SENSITIVE_CODE_PREFIXES):
        return True
    return False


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
            if is_sensitive_key(str(k)):
                cleaned[k] = "[REDACTED]"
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


def redact_body_text(body: str | None, *, extra_secrets: list[str] | None = None) -> str | None:
    """Single-source HTTP body redactor for verifier/evidence-pack views.

    Parses JSON with `object_pairs_hook=_JsonObjectPairs` so duplicate keys (e.g. parser-differential
    PoCs like `{"role":"user","role":"admin"}`) are preserved verbatim while
    every sensitive key and secret pattern is still scrubbed.
    """
    if not body:
        return body
    if body.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(body, object_pairs_hook=_JsonObjectPairs)
        except ValueError:
            return redact_text(body, extra_secrets=extra_secrets)
        if isinstance(parsed, (_JsonObjectPairs, list)):
            return _dump_json_pairs(_redact_json_pairs(parsed, extra_secrets=extra_secrets))
    return redact_text(body, extra_secrets=extra_secrets)
