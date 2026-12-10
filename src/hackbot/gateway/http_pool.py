"""Synchronous per-origin HTTP session pool with TTL-bounded DNS pinning cache."""

from __future__ import annotations

import http.cookiejar
import ipaddress
import socket
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

try:
    from curl_cffi import CurlOpt
    from curl_cffi.requests import Session as CurlSession
except ImportError:  # pragma: no cover - depends on the host install
    CurlOpt = None  # type: ignore[assignment,misc]
    CurlSession = None  # type: ignore[assignment,misc]

from hackbot.surfaces.registry import load_surface_module

_web_scope = load_surface_module("web", "scope")
_is_private_or_metadata_ip = _web_scope._is_private_or_metadata_ip

CURL_IMPERSONATE = "chrome"
DEFAULT_DNS_TTL_SECONDS = 30.0
DEFAULT_MAX_SESSIONS = 32


def _headers_to_dict(headers: Any) -> dict[str, str]:
    try:
        return {str(k): str(v) for k, v in headers.items()}
    except AttributeError:
        return {}


def _header_get(headers: dict[str, Any], name: str) -> str | None:
    low = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == low:
            return str(v)
    return None


def format_curl_resolve_pin(host: str, port: int, ips: list[str]) -> str:
    """Build a `CURLOPT_RESOLVE` entry pinning ALL SSRF-validated IPs with IPv4 first (then IPv6)
    so libcurl's Happy Eyeballs never deadlocks on a single blackholed IPv6 address while still supporting IPv6-only hosts."""
    deduped = list(dict.fromkeys(str(ip).strip() for ip in ips if str(ip).strip()))
    ordered = [ip for ip in deduped if ":" not in ip] + [ip for ip in deduped if ":" in ip]
    rendered = ",".join(ip if ":" not in ip else f"[{ip}]" for ip in ordered)
    return f"{host}:{port}:{rendered}"


def _order_and_dedupe_ips(ips: list[str]) -> tuple[str, ...]:
    deduped = list(dict.fromkeys(str(ip).strip() for ip in ips if str(ip).strip()))
    ordered = [ip for ip in deduped if ":" not in ip] + [ip for ip in deduped if ":" in ip]
    return tuple(ordered)


def resolve_and_verify_ips(
    host: str,
    port: int,
    *,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    allow_local_fixture_scope: bool = False,
) -> list[str]:
    """Resolve *host* via *resolver* and verify every returned IPv4, IPv6, and IPv4-mapped IPv6
    address is public unless ``allow_local_fixture_scope=True``."""
    clean_host = (host or "").strip().strip("[]")
    if not clean_host:
        raise PermissionError("missing hostname for DNS check")
    if not allow_local_fixture_scope and _is_private_or_metadata_ip(clean_host):
        raise PermissionError(f"DNS resolved to blocked private/metadata IP: {clean_host}")
    infos = resolver(clean_host, port, type=socket.SOCK_STREAM)
    validated: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_raw = str(sockaddr[0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(ip_raw)
        except ValueError:
            raise PermissionError(f"DNS resolved to unparseable IP address: {ip_raw}") from None
        if not allow_local_fixture_scope:
            if _is_private_or_metadata_ip(ip_raw):
                raise PermissionError(f"DNS resolved to blocked private/metadata IP: {ip_raw}")
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                if _is_private_or_metadata_ip(str(addr.ipv4_mapped)):
                    raise PermissionError(f"DNS resolved to blocked private/metadata IP: {ip_raw}")
        validated.append(ip_raw)
    ordered = list(_order_and_dedupe_ips(validated))
    if not ordered:
        raise PermissionError(f"DNS resolved to a blocked address: {ordered}")
    return ordered


class DnsPinCache:
    """Thread-safe TTL cache of SSRF-validated DNS resolution results.

    Cache entries are keyed by ``(host_lower, port, allow_local_fixture_scope)`` so
    fixture-mode lookups never leak into production resolution.
    """

    def __init__(
        self,
        *,
        resolver: Callable[..., list[Any]] = socket.getaddrinfo,
        ttl_s: float = DEFAULT_DNS_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._resolver = resolver
        self.ttl_s = max(0.0, float(ttl_s))
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._entries: dict[tuple[str, int, bool], tuple[tuple[str, ...], float]] = {}

    def resolve(
        self,
        host: str,
        port: int,
        *,
        allow_local_fixture_scope: bool = False,
    ) -> list[str]:
        clean_host = (host or "").strip().strip("[]")
        if not clean_host:
            raise PermissionError("missing hostname for DNS check")
        key = (clean_host.lower(), int(port), bool(allow_local_fixture_scope))
        now = self._clock()
        if self.ttl_s > 0.0:
            with self._lock:
                cached = self._entries.get(key)
                if cached is not None:
                    ips_tuple, expires_at = cached
                    if now < expires_at:
                        return list(ips_tuple)
                    self._entries.pop(key, None)

        # Release lock while performing network DNS resolution.
        ips = resolve_and_verify_ips(
            clean_host,
            int(port),
            resolver=self._resolver,
            allow_local_fixture_scope=bool(allow_local_fixture_scope),
        )
        if self.ttl_s > 0.0:
            expires_at = self._clock() + self.ttl_s
            with self._lock:
                self._entries[key] = (tuple(ips), expires_at)
        return ips

    def resolve_url(
        self,
        url: str,
        *,
        allow_local_fixture_scope: bool = False,
    ) -> tuple[str, int, list[str]]:
        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().strip("[]")
        if not host:
            raise PermissionError("missing hostname for DNS check")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        ips = self.resolve(host, port, allow_local_fixture_scope=allow_local_fixture_scope)
        return host, port, ips

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


class _DiscardCookieJar(http.cookiejar.CookieJar):
    """No-op cookie jar so shared httpx.Client instances never store or replay Set-Cookie headers."""

    def extract_cookies(self, response: Any, request: Any) -> None:  # type: ignore[override]
        return None

    def add_cookie_header(self, request: Any) -> None:  # type: ignore[override]
        return None


@dataclass
class _PooledSession:
    session: Any
    in_use: int = 0
    retired: bool = False


class GatewayHttpPool:
    """Thread-safe bounded LRU pool of synchronous per-origin HTTP sessions.

    Uses ``curl_cffi.requests.Session`` with Chrome TLS/HTTP2 impersonation,
    ``CURLOPT_RESOLVE`` pinning, ``use_thread_local_curl=True``, and
    ``discard_cookies=True`` when installed, and falls back to a shared
    synchronous ``httpx.Client`` with disabled cookie storage otherwise.
    """

    def __init__(
        self,
        *,
        dns_cache: DnsPinCache | None = None,
        resolver: Callable[..., list[Any]] = socket.getaddrinfo,
        dns_ttl_s: float = DEFAULT_DNS_TTL_SECONDS,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        allow_local_fixture_scope: bool = False,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._owns_dns_cache = dns_cache is None
        self.dns_cache = dns_cache or DnsPinCache(resolver=resolver, ttl_s=dns_ttl_s, clock=clock)
        self.max_sessions = max(1, int(max_sessions))
        self.allow_local_fixture_scope = bool(allow_local_fixture_scope)
        self._lock = threading.RLock()
        self._sessions: OrderedDict[tuple[str, int, tuple[str, ...], float], _PooledSession] = OrderedDict()
        self._httpx_clients: dict[float, _PooledSession] = {}

    def __enter__(self) -> "GatewayHttpPool":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    @staticmethod
    def _close_quietly(client: Any) -> None:
        try:
            client.close()
        except Exception:
            pass

    def _checkout_curl_session(
        self,
        host: str,
        port: int,
        ips: list[str],
        timeout_s: float,
    ) -> _PooledSession:
        pin_tuple = _order_and_dedupe_ips(ips)
        if not pin_tuple:
            raise PermissionError(f"DNS resolved to a blocked address: {ips}")
        host_key = host.lower()
        key = (host_key, int(port), pin_tuple, float(timeout_s))
        to_close: list[Any] = []

        with self._lock:
            entry = self._sessions.get(key)
            if entry is not None:
                self._sessions.move_to_end(key)
                entry.in_use += 1
                return entry

            # Retire any existing sessions for the same (host, port, timeout_s) whose IP pin changed.
            stale_keys = [
                k for k in self._sessions
                if k[0] == host_key and k[1] == int(port) and k[3] == float(timeout_s) and k[2] != pin_tuple
            ]
            for sk in stale_keys:
                stale = self._sessions.pop(sk)
                stale.retired = True
                if stale.in_use == 0:
                    to_close.append(stale.session)

            pin = format_curl_resolve_pin(host, int(port), list(pin_tuple))
            assert CurlSession is not None
            session = CurlSession(
                impersonate=CURL_IMPERSONATE,
                verify=True,
                allow_redirects=False,
                timeout=float(timeout_s),
                trust_env=False,
                use_thread_local_curl=True,
                discard_cookies=True,
                curl_options={CurlOpt.RESOLVE: [pin]},
            )
            entry = _PooledSession(session=session, in_use=1)
            self._sessions[key] = entry
            self._sessions.move_to_end(key)

            while len(self._sessions) > self.max_sessions:
                _, evicted = self._sessions.popitem(last=False)
                evicted.retired = True
                if evicted.in_use == 0:
                    to_close.append(evicted.session)

        for sess in to_close:
            self._close_quietly(sess)
        return entry

    def _checkout_httpx_client(self, timeout_s: float) -> _PooledSession:
        t_key = float(timeout_s)
        with self._lock:
            entry = self._httpx_clients.get(t_key)
            if entry is None:
                client = httpx.Client(
                    verify=True,
                    follow_redirects=False,
                    timeout=t_key,
                    trust_env=False,
                    cookies=_DiscardCookieJar(),
                )
                entry = _PooledSession(session=client, in_use=0)
                self._httpx_clients[t_key] = entry
            entry.in_use += 1
            return entry

    def _release_entry(self, entry: _PooledSession) -> None:
        should_close = False
        with self._lock:
            entry.in_use = max(0, entry.in_use - 1)
            if entry.retired and entry.in_use == 0:
                should_close = True
        if should_close:
            self._close_quietly(entry.session)

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: str | None,
        *,
        timeout_s: float = 15.0,
        resolved_ips: list[str] | None = None,
        allow_local_fixture_scope: bool | None = None,
    ) -> dict[str, Any]:
        """Send one synchronous HTTP request (never follows redirects, never persists cookies)."""
        allow_local = self.allow_local_fixture_scope if allow_local_fixture_scope is None else bool(allow_local_fixture_scope)
        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().strip("[]")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if resolved_ips is None:
            ips = self.dns_cache.resolve(host, port, allow_local_fixture_scope=allow_local)
        else:
            ips = list(resolved_ips)
            if not ips:
                raise PermissionError(f"DNS resolved to a blocked address: {ips}")

        data = body.encode("utf-8") if body is not None else None

        if CurlSession is not None:
            entry = self._checkout_curl_session(host, port, ips, float(timeout_s))
            try:
                resp = entry.session.request(
                    method,
                    url,
                    headers=headers,
                    data=data,
                    allow_redirects=False,
                    verify=True,
                    impersonate=CURL_IMPERSONATE,
                    timeout=float(timeout_s),
                )
            finally:
                self._release_entry(entry)
            transport = "curl_cffi"
        else:
            entry = self._checkout_httpx_client(float(timeout_s))
            try:
                resp = entry.session.request(method, url, headers=headers, content=data)
            finally:
                self._release_entry(entry)
            transport = "httpx"

        hdrs = _headers_to_dict(resp.headers)
        return {
            "status": int(resp.status_code),
            "headers": hdrs,
            "body": resp.text,
            "content_type": _header_get(hdrs, "content-type"),
            "transport": transport,
        }

    def close(self) -> None:
        """Close all pooled sessions/clients and clear the owned DNS cache."""
        to_close: list[Any] = []
        with self._lock:
            for entry in self._sessions.values():
                entry.retired = True
                if entry.in_use == 0:
                    to_close.append(entry.session)
            self._sessions.clear()
            for entry in self._httpx_clients.values():
                entry.retired = True
                if entry.in_use == 0:
                    to_close.append(entry.session)
            self._httpx_clients.clear()
        for client in to_close:
            self._close_quietly(client)
        if self._owns_dns_cache:
            self.dns_cache.clear()
