"""Scope hash verification, CDN/cloud/SSO blocklist, default self-lockout protection, and researcher alias validation (v8)."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

from hackbot.core.util import compute_scope_hash

METADATA_BLOCKED_HOSTS: tuple[str, ...] = (
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
)

THIRD_PARTY_BLOCKED_HOSTS: tuple[str, ...] = (
    "*.cloudflare.com",
    "*.cloudflareinsights.com",
    "*.cloudfront.net",
    "*.fastly.net",
    "*.akamaized.net",
    "*.akamaihd.net",
    "*.amazonaws.com",
    "*.googleapis.com",
    "accounts.google.com",
    "login.microsoftonline.com",
    "*.okta.com",
    "*.auth0.com",
    "*.duosecurity.com",
)

# Default protected self-lockout paths (v8 T3.2): prevents agents from killing their own session cookies.
DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS: tuple[str, ...] = (
    "/logout*",
    "/signout*",
    "/sign-out*",
    "/delete-account*",
    "/account/delete*",
    "/revoke-all*",
    "/sessions/revoke*",
)

PLATFORM_ALIAS_DOMAINS: dict[str, str] = {
    "bugcrowd": "bugcrowdninja.com",
    "hackerone": "wearehackerone.com",
    "yeswehack": "yeswehack.ninja",
    "intigriti": "intigriti.me",
}

ELIGIBLE_ANTI_AI_STATUSES: frozenset[str] = frozenset({"allowed", "restricted"})


def is_anti_ai_eligible(status: str | None, *, allow_local_fixture: bool = False) -> bool:
    """Return True only when local fixture mode is enabled or program anti_ai_status is explicitly eligible."""
    if allow_local_fixture:
        return True
    return str(status or "unknown").strip().lower() in ELIGIBLE_ANTI_AI_STATUSES


@dataclass(slots=True)
class ScopeDecision:
    allowed: bool
    reason: str
    matched_rule: str | None = None


def _host_matches(host: str, pattern: str) -> bool:
    h = host.lower().strip().rstrip(".")
    p = pattern.lower().strip().rstrip(".")
    if p.startswith("*."):
        suffix = p[2:]
        return h == suffix or h.endswith("." + suffix)
    return fnmatch.fnmatch(h, p)


def _normal_path(raw: str) -> str:
    """Lower case, decoded, one slash at a time: /LOGOUT, //logout and /%6Cogout are all /logout."""
    p = unquote(raw or "/").lower()
    p = re.sub(r"/{2,}", "/", p)
    return p if p.startswith("/") else "/" + p


def _parse_entry(entry: str, *, strip_port: bool = False) -> tuple[str, str]:
    """Parse a scope entry into normalized (host_pattern, path_pattern).

    ``strip_port=True`` is used for EXCLUSIONS only: `admin.example.com:443` must exclude the host on every
    port (fail closed). Includes keep the port so a port-qualified include never broadens to all ports."""
    e = entry.strip()
    if "://" in e:
        p = urlparse(e)
        e_host = (p.hostname or "").lower()
        e_path = _normal_path(p.path) if p.path not in ("", "/") else ""
    else:
        e_host, _, rest = e.partition("/")
        e_host = e_host.lower()
        if strip_port:
            e_host = e_host.rsplit("]:", 1)[0] + "]" if e_host.startswith("[") and "]:" in e_host else (
                e_host.rsplit(":", 1)[0] if e_host.count(":") == 1 else e_host
            )
        e_path = _normal_path(rest) if rest else ""
    if e_path == "/":
        e_path = ""
    return e_host, e_path


def _entry_matches(host: str, path: str, entry: str, *, strip_port: bool = False) -> bool:
    """A scope entry: a host glob, or a URL whose host and path (a prefix, or a glob) both have to match."""
    e_host, e_path = _parse_entry(entry, strip_port=strip_port)
    if not e_host or not _host_matches(host, e_host):
        return False
    if not e_path:
        return True
    if any(c in e_path for c in "*?["):
        return fnmatch.fnmatchcase(path, e_path)
    return path == e_path.rstrip("/") or path.startswith(e_path.rstrip("/") + "/")


def _is_private_or_metadata_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        # Anything not on the public internet, CGNAT (100.64/10) and IPv4-mapped forms included.
        mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
        return not ip.is_global or ip.is_multicast or (mapped is not None and not mapped.is_global)
    except ValueError:
        return False


def validate_researcher_alias(
    email: str,
    platform: str,
    researcher_handle: str,
) -> tuple[bool, str]:
    """Enforce real researcher handle alias on YesWeHack, Intigriti, Bugcrowd, and HackerOne."""
    e = email.strip().lower()
    h = researcher_handle.strip().lower()
    plat = platform.strip().lower()
    if "@" not in e:
        return False, "invalid email address"
    local, domain = e.rsplit("@", 1)
    expected_domain = PLATFORM_ALIAS_DOMAINS.get(plat)
    if expected_domain:
        if domain == expected_domain:
            if h and (local == h or local.startswith(f"{h}+")):
                return True, f"valid {expected_domain} alias"
            return False, f"{plat} alias {e} does not match researcher handle {h!r}"
        return (
            False,
            f"platform {plat} test accounts must use <handle>+tag@{expected_domain} (never create a 2nd account)",
        )
    return True, "non-bounty-platform signup allowed"


class ScopeChecker:
    """Enforces immutable approved_scope_hash, Anti-AI eligibility, inclusions, exclusions, self-lockout paths, and blocklists."""

    def __init__(
        self,
        scope_json: str | dict[str, Any],
        approved_scope_hash: str,
        *,
        anti_ai_status: str,
        allow_local_fixture: bool = False,
    ) -> None:
        self.scope_obj: dict[str, Any] = (
            json.loads(scope_json) if isinstance(scope_json, str) else dict(scope_json)
        )
        computed = compute_scope_hash(self.scope_obj)
        if computed != approved_scope_hash:
            raise ValueError(
                f"approved_scope_hash mismatch: expected={approved_scope_hash} computed={computed}"
            )
        self.approved_scope_hash = approved_scope_hash
        self.anti_ai_status = str(anti_ai_status or "unknown").strip().lower()
        self.allow_local_fixture = allow_local_fixture
        self.include: list[str] = [str(x) for x in self.scope_obj.get("include", [])]
        self.exclude: list[str] = [str(x) for x in self.scope_obj.get("exclude", [])]
        custom_blocked = [str(x) for x in self.scope_obj.get("blocked_paths", [])]
        allow_self_lockout = bool(self.scope_obj.get("allow_self_lockout_paths", False))
        self.blocked_paths: list[str] = (
            custom_blocked
            if allow_self_lockout
            else list(dict.fromkeys([*DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS, *custom_blocked]))
        )

    def _has_exact_host_include(self, host: str) -> bool:
        h = host.lower().strip().rstrip(".")
        for inc in self.include:
            e_host, _ = _parse_entry(inc)
            if not e_host or any(c in e_host for c in "*?["):
                continue
            if h == e_host.rstrip("."):
                return True
        return False

    def check_host(self, host: str) -> ScopeDecision:
        """Validate a host for TLS CONNECT without checking request paths."""
        if not is_anti_ai_eligible(self.anti_ai_status, allow_local_fixture=self.allow_local_fixture):
            return ScopeDecision(
                False,
                f"anti_ai_denied: program anti_ai_status={self.anti_ai_status!r} is not eligible for active testing (run `hb hq verify-policy`)",
                self.anti_ai_status,
            )
        h = host.strip().lower().strip("[]")
        if not h:
            return ScopeDecision(False, "missing hostname")

        if not self.allow_local_fixture and _is_private_or_metadata_ip(h):
            return ScopeDecision(False, f"private/loopback/metadata IP blocked: {h}")

        for pat in METADATA_BLOCKED_HOSTS:
            if _host_matches(h, pat):
                return ScopeDecision(False, f"cloud metadata blocklist hit: {pat}", pat)

        if not self._has_exact_host_include(h):
            for pat in THIRD_PARTY_BLOCKED_HOSTS:
                if _host_matches(h, pat):
                    return ScopeDecision(False, f"hardcoded CDN/cloud/SSO blocklist hit: {pat}", pat)

        for ex in self.exclude:
            e_host, e_path = _parse_entry(ex, strip_port=True)
            if e_host and not e_path and _host_matches(h, e_host):
                return ScopeDecision(False, f"explicit program exclusion matched: {ex}", ex)

        for inc in self.include:
            e_host, _ = _parse_entry(inc)
            if e_host and _host_matches(h, e_host):
                return ScopeDecision(True, "in_scope", inc)

        return ScopeDecision(False, f"host {h!r} is outside approved scope")

    def check_url(self, url: str) -> ScopeDecision:
        if not is_anti_ai_eligible(self.anti_ai_status, allow_local_fixture=self.allow_local_fixture):
            return ScopeDecision(
                False,
                f"anti_ai_denied: program anti_ai_status={self.anti_ai_status!r} is not eligible for active testing (run `hb hq verify-policy`)",
                self.anti_ai_status,
            )
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return ScopeDecision(False, f"unsupported URL scheme: {parsed.scheme!r}")
        host = (parsed.hostname or "").lower()
        if not host:
            return ScopeDecision(False, "missing hostname")

        if not self.allow_local_fixture and _is_private_or_metadata_ip(host):
            return ScopeDecision(False, f"private/loopback/metadata IP blocked: {host}")

        for pat in METADATA_BLOCKED_HOSTS:
            if _host_matches(host, pat):
                return ScopeDecision(False, f"cloud metadata blocklist hit: {pat}", pat)

        if not self._has_exact_host_include(host):
            for pat in THIRD_PARTY_BLOCKED_HOSTS:
                if _host_matches(host, pat):
                    return ScopeDecision(False, f"hardcoded CDN/cloud/SSO blocklist hit: {pat}", pat)

        path = _normal_path(parsed.path)
        for ex in self.exclude:
            if _entry_matches(host, path, ex, strip_port=True):
                return ScopeDecision(False, f"explicit program exclusion matched: {ex}", ex)

        for bp in self.blocked_paths:
            norm_bp = _normal_path(bp).rstrip("/") or "/"
            if fnmatch.fnmatchcase(path, norm_bp) or fnmatch.fnmatchcase(path, bp.lower()):
                return ScopeDecision(False, f"blocked sensitive/self-lockout path pattern: {bp}", bp)

        for inc in self.include:
            if _entry_matches(host, path, inc):
                return ScopeDecision(True, "in_scope", inc)

        return ScopeDecision(False, f"host {host!r} is outside approved scope")
