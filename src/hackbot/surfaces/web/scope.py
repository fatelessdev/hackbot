"""Scope hash verification, CDN/cloud/SSO blocklist, default self-lockout protection, and researcher alias validation (v8)."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import posixpath
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

from hackbot.core.models import is_anti_ai_eligible
from hackbot.core.net import is_private_or_metadata_ip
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

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
_VALID_HOST_CHARS_RE = re.compile(r"^[a-z0-9._\-*?\[\]]+$")
_IPV4_LIKE_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)+$")


@dataclass(slots=True)
class ScopeDecision:
    allowed: bool
    reason: str
    matched_rule: str | None = None


@dataclass(slots=True)
class _ParsedScopeEntry:
    raw: str
    scheme: str  # "", "http", or "https"
    host: str  # lowercase host, wildcard glob, IP literal, or CIDR
    port: int | None  # explicit port, or default port when scheme is explicit
    path: str  # normalized path, or "" if whole host
    is_cidr: bool = False


def _effective_port(scheme: str, port: int | None) -> int | None:
    if port is not None:
        return port
    return _DEFAULT_PORTS.get(scheme.lower())


def _parse_port(raw_port: str, entry: str) -> int:
    if not raw_port or not raw_port.isdigit():
        raise ValueError(f"invalid port {raw_port!r} in scope entry {entry!r}")
    port = int(raw_port)
    if port < 1 or port > 65535:
        raise ValueError(f"port out of range (1..65535) in scope entry {entry!r}: {port}")
    return port


def _validate_host_pattern(host: str, entry: str) -> str:
    h = host.lower().strip().rstrip(".")
    if not h:
        raise ValueError(f"missing host in scope entry {entry!r}")
    # Valid IPv4 or IPv6 literal
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    if ":" in h:
        raise ValueError(f"malformed IPv6 or host {h!r} in scope entry {entry!r}")
    if _IPV4_LIKE_RE.match(h):
        raise ValueError(f"invalid IPv4 address {h!r} in scope entry {entry!r}")
    if h in ("*", "*.", "*.*") or ".." in h or h.startswith("."):
        raise ValueError(f"malformed host pattern {h!r} in scope entry {entry!r}")
    if h.startswith("*."):
        suffix = h[2:]
        if not suffix or "." not in suffix or suffix.startswith("."):
            raise ValueError(f"malformed wildcard host {h!r} in scope entry {entry!r}")
    if not _VALID_HOST_CHARS_RE.match(h):
        raise ValueError(f"invalid characters in host {h!r} in scope entry {entry!r}")
    if "." not in h and h != "localhost":
        raise ValueError(f"host {h!r} must be a valid domain, IP, CIDR, or localhost in scope entry {entry!r}")
    return h


def _parse_scope_entry(entry: str) -> _ParsedScopeEntry:
    """Parse and validate a single scope rule (URL, host[:port][/path], wildcard, IP, or CIDR)."""
    raw = str(entry).strip()
    if not raw:
        raise ValueError("empty scope entry")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ValueError(f"scope entry contains whitespace or control characters: {entry!r}")

    if "://" in raw:
        scheme_part, _, remainder = raw.partition("://")
        scheme = scheme_part.lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"unsupported URL scheme {scheme!r} in scope entry {entry!r}")
        if not remainder or remainder.startswith("/"):
            raise ValueError(f"missing hostname in URL scope entry {entry!r}")
        authority, slash, path_rest = remainder.partition("/")
        if "@" in authority:
            raise ValueError(f"userinfo not allowed in scope entry {entry!r}")
        if "?" in authority or "#" in authority:
            raise ValueError(f"missing path separator before query/fragment in scope entry {entry!r}")
        if authority.startswith("["):
            end_bracket = authority.find("]")
            if end_bracket == -1:
                raise ValueError(f"unclosed IPv6 bracket in scope entry {entry!r}")
            host_part = authority[1:end_bracket]
            port_tail = authority[end_bracket + 1 :]
            if port_tail:
                if not port_tail.startswith(":"):
                    raise ValueError(f"malformed IPv6 authority in scope entry {entry!r}")
                port: int | None = _parse_port(port_tail[1:], entry)
            else:
                port = _DEFAULT_PORTS[scheme]
            try:
                ipaddress.ip_address(host_part)
            except ValueError as exc:
                raise ValueError(f"invalid IPv6 address {host_part!r} in scope entry {entry!r}") from exc
            host = host_part.lower()
        else:
            if authority.count(":") > 1:
                raise ValueError(f"malformed host:port in scope entry {entry!r} (wrap IPv6 in brackets)")
            if ":" in authority:
                host_part, port_str = authority.split(":", 1)
                port = _parse_port(port_str, entry)
            else:
                host_part = authority
                port = _DEFAULT_PORTS[scheme]
            host = _validate_host_pattern(host_part, entry)
        path_clean = path_rest.split("#", 1)[0].split("?", 1)[0]
        norm_e = _normal_path(path_clean) if (slash and path_clean) else "/"
        e_path = "" if norm_e == "/" else norm_e
        return _ParsedScopeEntry(raw=raw, scheme=scheme, host=host, port=port, path=e_path)

    # Reject malformed scheme-like strings such as "http:/example.com" or "javascript:alert(1)"
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:/", raw):
        raise ValueError(f"malformed URL scheme in scope entry {entry!r}")

    # Check bare IPv4/IPv6 CIDR BEFORE splitting on '/'
    if "/" in raw:
        head, _, tail = raw.partition("/")
        head_clean = head.strip("[]")
        is_ip_head = False
        try:
            ipaddress.ip_address(head_clean)
            is_ip_head = True
        except ValueError:
            is_ip_head = False
        if is_ip_head:
            try:
                net = ipaddress.ip_network(raw, strict=False)
                return _ParsedScopeEntry(raw=raw, scheme="", host=str(net), port=None, path="", is_cidr=True)
            except ValueError as exc:
                # If tail looks like a CIDR prefix (digits/sign) or head is unbracketed IPv6, reject as invalid CIDR.
                if ":" in head_clean or re.fullmatch(r"[+-]?[0-9]+", tail) or "/" in tail and tail.split("/", 1)[0].isdigit():
                    raise ValueError(f"invalid CIDR {raw!r}: {exc}") from exc
        elif _IPV4_LIKE_RE.match(head_clean):
            raise ValueError(f"invalid IPv4/CIDR {raw!r}")

    # Check bare IPv6 literal without brackets or path
    try:
        ip_obj = ipaddress.ip_address(raw)
        return _ParsedScopeEntry(raw=raw, scheme="", host=str(ip_obj), port=None, path="")
    except ValueError:
        pass

    authority, slash, path_rest = raw.partition("/")
    if "@" in authority:
        raise ValueError(f"userinfo not allowed in scope entry {entry!r}")
    if authority.startswith("["):
        end_bracket = authority.find("]")
        if end_bracket == -1:
            raise ValueError(f"unclosed IPv6 bracket in scope entry {entry!r}")
        host_part = authority[1:end_bracket]
        port_tail = authority[end_bracket + 1 :]
        if port_tail:
            if not port_tail.startswith(":"):
                raise ValueError(f"malformed IPv6 authority in scope entry {entry!r}")
            port = _parse_port(port_tail[1:], entry)
        else:
            port = None
        try:
            ipaddress.ip_address(host_part)
        except ValueError as exc:
            raise ValueError(f"invalid IPv6 address {host_part!r} in scope entry {entry!r}") from exc
        host = host_part.lower()
    else:
        if authority.count(":") > 1:
            raise ValueError(f"malformed host:port in scope entry {entry!r}")
        if ":" in authority:
            host_part, port_str = authority.split(":", 1)
            port = _parse_port(port_str, entry)
        else:
            host_part = authority
            port = None
        host = _validate_host_pattern(host_part, entry)

    path_clean = path_rest.split("#", 1)[0].split("?", 1)[0]
    norm_e = _normal_path(path_clean) if (slash and path_clean) else "/"
    e_path = "" if norm_e == "/" else norm_e
    return _ParsedScopeEntry(raw=raw, scheme="", host=host, port=port, path=e_path)


def validate_scope_entry(entry: str) -> str:
    """Validate a scope include/exclude entry and return the stripped canonical string."""
    parsed = _parse_scope_entry(entry)
    return parsed.raw


def validate_scope_entries(entries: list[str] | tuple[str, ...], *, kind: str = "include") -> list[str]:
    """Validate every entry in a scope list; raise ValueError with a clear message on the first invalid rule."""
    validated: list[str] = []
    for raw in entries:
        try:
            validated.append(validate_scope_entry(str(raw)))
        except ValueError as exc:
            raise ValueError(f"invalid {kind} scope entry {raw!r}: {exc}") from exc
    return validated


def _host_matches(host: str, pattern: str) -> bool:
    h = host.lower().strip().strip("[]").rstrip(".")
    p = pattern.lower().strip().strip("[]").rstrip(".")
    if not h or not p:
        return False
    if "/" in p:
        try:
            net = ipaddress.ip_network(p, strict=False)
            ip = ipaddress.ip_address(h)
            return ip.version == net.version and ip in net
        except ValueError:
            return False
    if not any(c in p for c in "*?["):
        try:
            return ipaddress.ip_address(h) == ipaddress.ip_address(p)
        except ValueError:
            pass
    if p.startswith("*."):
        suffix = p[2:]
        return bool(suffix) and h.endswith("." + suffix) and len(h) > len(suffix) + 1
    return fnmatch.fnmatch(h, p)


def _normal_path(raw: str) -> str:
    """Canonicalize URL paths: bounded percent-decoding, slash/backslash normalization, and dot-segment resolution."""
    p = raw or "/"
    for _ in range(3):
        decoded = unquote(p)
        if decoded == p:
            break
        p = decoded
    p = p.lower().replace("\\", "/")
    p = re.sub(r"/{2,}", "/", p)
    had_trailing_slash = p.endswith("/") or p.endswith("/.") or p.endswith("/..") or p in (".", "..")
    if not p.startswith("/"):
        p = "/" + p
    p = posixpath.normpath(p)
    p = re.sub(r"/{2,}", "/", p)
    if not p.startswith("/"):
        p = "/" + p
    if had_trailing_slash and p != "/" and not p.endswith("/"):
        p += "/"
    return p


def _entry_matches(
    host: str,
    path: str,
    entry: str,
    *,
    scheme: str = "",
    port: int | None = None,
    strip_port: bool = False,
) -> bool:
    """A scope entry: host glob, CIDR, or URL whose scheme, host, port, and path (prefix or glob) must match.

    ``strip_port=True`` is used for EXCLUSIONS only: `admin.example.com:443` must exclude the host on every
    port (fail closed). Includes keep port matching so a port-qualified include never broadens to all ports.
    """
    try:
        parsed = _parse_scope_entry(entry)
    except ValueError:
        return False
    if parsed.scheme and scheme and scheme.lower() != parsed.scheme:
        return False
    if not strip_port and parsed.port is not None and port is not None and port != parsed.port:
        return False
    if not _host_matches(host, parsed.host):
        return False
    if not parsed.path:
        return True
    norm_path = _normal_path(path)
    if any(c in parsed.path for c in "*?["):
        return fnmatch.fnmatchcase(norm_path, parsed.path)
    e_base = parsed.path.rstrip("/")
    return norm_path == e_base or norm_path.startswith(e_base + "/")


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
        h = host.lower().strip().strip("[]").rstrip(".")
        for inc in self.include:
            try:
                parsed = _parse_scope_entry(inc)
            except ValueError:
                continue
            if not parsed.host or parsed.is_cidr or any(c in parsed.host for c in "*?["):
                continue
            if h == parsed.host.rstrip("."):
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
        h = (host or "").strip().strip("[]").lower().rstrip(".")
        if not h:
            return ScopeDecision(False, "missing hostname")

        if not self.allow_local_fixture and is_private_or_metadata_ip(h):
            return ScopeDecision(False, f"private/loopback/metadata IP blocked: {h}")

        for pat in METADATA_BLOCKED_HOSTS:
            if _host_matches(h, pat):
                return ScopeDecision(False, f"cloud metadata blocklist hit: {pat}", pat)

        if not self._has_exact_host_include(h):
            for pat in THIRD_PARTY_BLOCKED_HOSTS:
                if _host_matches(h, pat):
                    return ScopeDecision(False, f"hardcoded CDN/cloud/SSO blocklist hit: {pat}", pat)

        for ex in self.exclude:
            try:
                parsed = _parse_scope_entry(ex)
            except ValueError:
                continue
            if parsed.host and not parsed.path and _host_matches(h, parsed.host):
                return ScopeDecision(False, f"explicit program exclusion matched: {ex}", ex)

        for inc in self.include:
            try:
                parsed = _parse_scope_entry(inc)
            except ValueError:
                continue
            if parsed.host and _host_matches(h, parsed.host):
                return ScopeDecision(True, "in_scope", inc)

        return ScopeDecision(False, f"host {h!r} is outside approved scope")

    def allows_scheme_host_port(self, scheme: str, host: str, port: int | None = None) -> bool:
        """Return True iff at least one approved include rule can match `(scheme, host, port)` (ignoring path)."""
        if not self.check_host(host).allowed:
            return False
        scheme_low = (scheme or "").strip().lower()
        effective_port = _effective_port(scheme_low, port)
        for inc in self.include:
            try:
                parsed = _parse_scope_entry(inc)
            except ValueError:
                continue
            if parsed.scheme and scheme_low and scheme_low != parsed.scheme:
                continue
            if parsed.port is not None and effective_port is not None and effective_port != parsed.port:
                continue
            if parsed.host and _host_matches(host, parsed.host):
                return True
        return False

    def check_url(self, url: str) -> ScopeDecision:
        if not is_anti_ai_eligible(self.anti_ai_status, allow_local_fixture=self.allow_local_fixture):
            return ScopeDecision(
                False,
                f"anti_ai_denied: program anti_ai_status={self.anti_ai_status!r} is not eligible for active testing (run `hb hq verify-policy`)",
                self.anti_ai_status,
            )
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https", "ws", "wss"):
            return ScopeDecision(False, f"unsupported URL scheme: {parsed.scheme!r}")
        host = (parsed.hostname or "").lower()
        if not host:
            return ScopeDecision(False, "missing hostname")
        try:
            raw_port = parsed.port
        except ValueError as exc:
            return ScopeDecision(False, f"invalid URL port: {exc}")
        if raw_port is not None and (raw_port < 1 or raw_port > 65535):
            return ScopeDecision(False, f"invalid URL port: {raw_port}")
        # A WebSocket upgrade rides its HTTP(S) origin: `ws`/`wss` match `http`/`https` scope entries (same default ports).
        scheme = {"ws": "http", "wss": "https"}.get(parsed.scheme.lower(), parsed.scheme.lower())
        effective_port = _effective_port(scheme, raw_port)

        if not self.allow_local_fixture and is_private_or_metadata_ip(host):
            return ScopeDecision(False, f"private/loopback/metadata IP blocked: {host}")

        for pat in METADATA_BLOCKED_HOSTS:
            if _host_matches(host, pat):
                return ScopeDecision(False, f"cloud metadata blocklist hit: {pat}", pat)

        if not self._has_exact_host_include(host):
            for pat in THIRD_PARTY_BLOCKED_HOSTS:
                if _host_matches(host, pat):
                    return ScopeDecision(False, f"hardcoded CDN/cloud/SSO blocklist hit: {pat}", pat)

        path = _normal_path(parsed.path)
        path_no_trailing = path.rstrip("/") or "/"
        for ex in self.exclude:
            if _entry_matches(host, path, ex, scheme=scheme, port=effective_port, strip_port=True):
                return ScopeDecision(False, f"explicit program exclusion matched: {ex}", ex)

        for bp in self.blocked_paths:
            norm_bp = _normal_path(bp).rstrip("/") or "/"
            if (
                fnmatch.fnmatchcase(path, norm_bp)
                or fnmatch.fnmatchcase(path_no_trailing, norm_bp)
                or fnmatch.fnmatchcase(path, bp.lower())
            ):
                return ScopeDecision(False, f"blocked sensitive/self-lockout path pattern: {bp}", bp)

        for inc in self.include:
            if _entry_matches(host, path, inc, scheme=scheme, port=effective_port):
                return ScopeDecision(True, "in_scope", inc)

        return ScopeDecision(False, f"host {host!r} is outside approved scope")
