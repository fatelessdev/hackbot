"""Scope hash verification, CDN/cloud/SSO blocklist, and researcher alias validation."""

from __future__ import annotations

import fnmatch
import re
import ipaddress
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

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


def _normal_path(raw: str) -> str:
    """Lower case, decoded, one slash at a time: /LOGOUT, //logout and /%6Cogout are all /logout."""
    p = unquote(raw or "/").lower()
    p = re.sub(r"/{2,}", "/", p)
    return p if p.startswith("/") else "/" + p


def _entry_matches(host: str, path: str, entry: str) -> bool:
    """A scope entry: a host glob, or a URL whose host and path (a prefix, or a glob) both have to match."""
    e = entry.strip()
    if "://" in e:
        p = urlparse(e)
        e_host, e_path = (p.hostname or "").lower(), _normal_path(p.path) if p.path not in ("", "/") else ""
    else:
        e_host, _, rest = e.partition("/")
        e_path = _normal_path(rest) if rest else ""
    if not e_host or not _host_matches(host, e_host.lower()):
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

        path = _normal_path(parsed.path)
        for ex in self.exclude:
            if _entry_matches(host, path, ex):
                return ScopeDecision(False, f"explicit program exclusion matched: {ex}", ex)

        for bp in self.blocked_paths:
            if fnmatch.fnmatchcase(path, _normal_path(bp).rstrip("/") or "/") or fnmatch.fnmatchcase(path, bp.lower()):
                return ScopeDecision(False, f"blocked sensitive path pattern: {bp}", bp)

        for inc in self.include:
            if _entry_matches(host, path, inc):
                return ScopeDecision(True, "in_scope", inc)

        return ScopeDecision(False, f"host {host!r} is outside approved scope")
