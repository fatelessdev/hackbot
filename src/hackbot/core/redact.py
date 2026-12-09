"""Secrets and the Operator's home taken out of text that leaves the host (Neon's packet, reports, notifications)."""

from __future__ import annotations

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
    (re.compile(r"\bhb_[A-Za-z0-9_-]{16,}\b"), "[REDACTED_HB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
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

_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "set_cookie",
        "x-api-key",
        "x-auth-token",
        "password",
        "passwd",
        "app_password",
        "otp_app_password",
        "cap_token",
        "token",
        "secret",
        "jwt_raw",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "private_key",
        "client_secret",
        "session_token",
        "container_credential",
        "join_code",
        "_csrf",
        "csrf_token",
        "partner_code",
        "introducer_code",
        "invited_by",
        "invitation_code",
        "invite_code",
    }
)
SENSITIVE_KEYS = _SENSITIVE_KEYS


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
            if str(k).strip().lower() in _SENSITIVE_KEYS:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_data(v, extra_secrets=extra_secrets)
        return cleaned
    if isinstance(obj, list):
        return [redact_data(x, extra_secrets=extra_secrets) for x in obj]
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets=extra_secrets)
    return obj
