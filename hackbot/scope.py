"""Scope hash verification, CDN/cloud/SSO blocklist, and researcher alias validation."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from hackbot.util import compute_scope_hash

HARDCODED_BLOCKED_HOSTS: tuple[str, ...] = (
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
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


def _is_private_or_metadata_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        return False


def validate_researcher_alias(
    email: str,
    platform: str,
    researcher_handle: str,
) -> tuple[bool, str]:
    """Enforce real researcher handle alias on Bugcrowd/HackerOne (forbids 2nd accounts)."""
    e = email.strip().lower()
    h = researcher_handle.strip().lower()
    if "@" not in e:
        return False, "invalid email address"
    local, domain = e.rsplit("@", 1)
    if platform == "bugcrowd" and domain == "bugcrowdninja.com":
        if local == h or local.startswith(f"{h}+"):
            return True, "valid bugcrowdninja alias"
        return False, f"bugcrowd alias {e} does not match researcher handle {h!r}"
    if platform == "hackerone" and domain == "wearehackerone.com":
        if local == h or local.startswith(f"{h}+"):
            return True, "valid wearehackerone alias"
        return False, f"hackerone alias {e} does not match researcher handle {h!r}"
    if platform in ("bugcrowd", "hackerone"):
        return (
            False,
            f"platform {platform} test accounts must use <handle>+tag@{'bugcrowdninja.com' if platform == 'bugcrowd' else 'wearehackerone.com'} (never create a 2nd account)",
        )
    return True, "non-h1/bugcrowd platform signup allowed"


class ScopeChecker:
    """Enforces immutable approved_scope_hash, inclusions, exclusions, and blocklists."""

    def __init__(
        self,
        scope_json: str | dict[str, Any],
        approved_scope_hash: str,
        *,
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
        self.allow_local_fixture = allow_local_fixture
        self.include: list[str] = [str(x) for x in self.scope_obj.get("include", [])]
        self.exclude: list[str] = [str(x) for x in self.scope_obj.get("exclude", [])]
        self.blocked_paths: list[str] = [str(x) for x in self.scope_obj.get("blocked_paths", [])]

    def check_url(self, url: str) -> ScopeDecision:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return ScopeDecision(False, f"unsupported URL scheme: {parsed.scheme!r}")
        host = (parsed.hostname or "").lower()
        if not host:
            return ScopeDecision(False, "missing hostname")

        if not self.allow_local_fixture and _is_private_or_metadata_ip(host):
            return ScopeDecision(False, f"private/loopback/metadata IP blocked: {host}")

        for pat in HARDCODED_BLOCKED_HOSTS:
            if _host_matches(host, pat):
                return ScopeDecision(False, f"hardcoded CDN/cloud/SSO blocklist hit: {pat}", pat)

        for ex in self.exclude:
            if _host_matches(host, ex) or fnmatch.fnmatch(url.lower(), ex.lower()):
                return ScopeDecision(False, f"explicit program exclusion matched: {ex}", ex)

        path = parsed.path or "/"
        for bp in self.blocked_paths:
            if fnmatch.fnmatch(path, bp):
                return ScopeDecision(False, f"blocked sensitive path pattern: {bp}", bp)

        for inc in self.include:
            inc_host = urlparse(inc).hostname if "://" in inc else inc.split("/", 1)[0]
            if inc_host and _host_matches(host, inc_host):
                return ScopeDecision(True, "in_scope", inc)

        return ScopeDecision(False, f"host {host!r} is outside approved scope")
