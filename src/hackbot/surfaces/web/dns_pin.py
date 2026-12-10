"""Shared DNS-pinning `httpcore.AsyncNetworkBackend` and `httpx.AsyncHTTPTransport` factory.

Resolves each target hostname once, rejects any non-public/private/metadata/multicast IP
when `allow_local_fixture_scope` is False, and dials the validated IP directly while
preserving the original HTTP `Host` header and TLS SNI (`server_hostname`).
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import ipaddress
import socket
import ssl
from typing import Any, Awaitable, Callable, Iterator

import httpcore
from httpcore._backends.auto import AutoBackend
import httpx

from hackbot.core.net import is_private_or_metadata_ip

_PINNED_DNS_OVERRIDE: contextvars.ContextVar[dict[tuple[str, int], list[str]] | None] = contextvars.ContextVar(
    "hb_pinned_dns_override",
    default=None,
)

SyncDnsResolver = Callable[..., list[Any]]
AsyncDnsResolver = Callable[[str, int], Awaitable[list[str]]]


def _normalize_host(host: str) -> str:
    return (host or "").strip().strip("[]").rstrip(".").lower()


def _order_and_validate_ips(
    host: str,
    ips: list[str],
    *,
    allow_local_fixture_scope: bool,
) -> list[str]:
    cleaned: list[str] = []
    for raw in ips:
        raw_clean = str(raw).strip().strip("[]")
        if "%" in raw_clean:
            raise PermissionError(f"DNS returned zone-scoped IP {raw_clean!r} for {host}")
        ip_str = raw_clean
        if not ip_str:
            continue
        try:
            ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise PermissionError(f"DNS resolved to an invalid address {ip_str!r} for {host}") from exc
        if not allow_local_fixture_scope and is_private_or_metadata_ip(ip_str):
            raise PermissionError(f"DNS resolved to a blocked address: {ips}")
        if ip_str not in cleaned:
            cleaned.append(ip_str)
    if not cleaned:
        raise PermissionError(f"DNS returned no addresses for {host}")
    # Order IPv4 before IPv6 (matching format_curl_resolve_pin) so blackholed IPv6 doesn't stall dials.
    return [ip for ip in cleaned if ":" not in ip] + [ip for ip in cleaned if ":" in ip]


@contextlib.contextmanager
def pinned_dns_context(pins: dict[tuple[str, int], list[str]] | None) -> Iterator[None]:
    """Bind pre-validated `(host_lower, port) -> [ip, ...]` pins for the current async task."""
    if not pins:
        yield
        return
    normalized: dict[tuple[str, int], list[str]] = {}
    existing = _PINNED_DNS_OVERRIDE.get()
    if existing:
        normalized.update(existing)
    for (host, port), ips in pins.items():
        if ips:
            normalized[(_normalize_host(host), int(port))] = list(ips)
    token = _PINNED_DNS_OVERRIDE.set(normalized)
    try:
        yield
    finally:
        _PINNED_DNS_OVERRIDE.reset(token)


class PinnedDNSNetworkBackend(httpcore.AsyncNetworkBackend):
    """`httpcore.AsyncNetworkBackend` that resolves once, validates all IPs, and dials the pinned IP."""

    def __init__(
        self,
        *,
        allow_local_fixture_scope: bool = False,
        dns_resolver: SyncDnsResolver | None = None,
        async_resolver: AsyncDnsResolver | None = None,
        backend: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self.allow_local_fixture_scope = allow_local_fixture_scope
        self.dns_resolver = dns_resolver
        self.async_resolver = async_resolver
        self._backend: httpcore.AsyncNetworkBackend = backend or AutoBackend()

    async def _resolve_host(self, host: str, port: int) -> list[str]:
        if self.async_resolver is not None:
            return [str(ip).split("%", 1)[0] for ip in await self.async_resolver(host, port)]
        if self.dns_resolver is not None:
            infos = self.dns_resolver(host, port, type=socket.SOCK_STREAM)
            return [str(info[4][0]).split("%", 1)[0] for info in infos]
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return [str(info[4][0]).split("%", 1)[0] for info in infos]

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raw_host = _normalize_host(host)
        if not raw_host:
            raise PermissionError("missing hostname")

        # Direct IP literals do not require DNS resolution, but still undergo SSRF validation.
        try:
            ipaddress.ip_address(raw_host)
            raw_ips = [raw_host]
        except ValueError:
            overrides = _PINNED_DNS_OVERRIDE.get()
            pinned = overrides.get((raw_host, int(port))) if overrides else None
            if pinned:
                raw_ips = list(pinned)
            else:
                raw_ips = await self._resolve_host(raw_host, int(port))

        validated_ips = _order_and_validate_ips(
            raw_host,
            raw_ips,
            allow_local_fixture_scope=self.allow_local_fixture_scope,
        )

        last_exc: Exception | None = None
        for idx, ip in enumerate(validated_ips):
            try:
                return await self._backend.connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
                last_exc = exc
                if idx + 1 >= len(validated_ips):
                    raise
        assert last_exc is not None  # pragma: no cover
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        return await self._backend.connect_unix_socket(
            path,
            timeout=timeout,
            socket_options=socket_options,
        )

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class PinnedDNSAsyncHTTPTransport(httpx.AsyncHTTPTransport):
    """`httpx.AsyncHTTPTransport` wired with `PinnedDNSNetworkBackend`."""

    def __init__(
        self,
        *,
        allow_local_fixture_scope: bool = False,
        dns_resolver: SyncDnsResolver | None = None,
        async_resolver: AsyncDnsResolver | None = None,
        backend: httpcore.AsyncNetworkBackend | None = None,
        verify: ssl.SSLContext | str | bool = True,
        cert: Any = None,
        trust_env: bool = False,
        http1: bool = True,
        http2: bool = False,
        limits: httpx.Limits | None = None,
        local_address: str | None = None,
        retries: int = 0,
        socket_options: Any = None,
    ) -> None:
        kwargs: dict[str, Any] = {
            "verify": verify,
            "cert": cert,
            "trust_env": trust_env,
            "http1": http1,
            "http2": http2,
            "local_address": local_address,
            "retries": retries,
            "socket_options": socket_options,
        }
        if limits is not None:
            kwargs["limits"] = limits
        super().__init__(**kwargs)
        self._pinned_backend = PinnedDNSNetworkBackend(
            allow_local_fixture_scope=allow_local_fixture_scope,
            dns_resolver=dns_resolver,
            async_resolver=async_resolver,
            backend=backend,
        )
        self._pool._network_backend = self._pinned_backend  # type: ignore[attr-defined]


def attach_pinned_dns_backend(
    client: httpx.AsyncClient,
    *,
    allow_local_fixture_scope: bool = False,
    dns_resolver: SyncDnsResolver | None = None,
    async_resolver: AsyncDnsResolver | None = None,
    backend: httpcore.AsyncNetworkBackend | None = None,
) -> PinnedDNSNetworkBackend | None:
    """Attach `PinnedDNSNetworkBackend` to an existing `httpx.AsyncClient`'s default transport pool."""
    transport = getattr(client, "_transport", None)
    pool = getattr(transport, "_pool", None) if isinstance(transport, httpx.AsyncHTTPTransport) else None
    if pool is None or not hasattr(pool, "_network_backend"):
        return None
    pinned = PinnedDNSNetworkBackend(
        allow_local_fixture_scope=allow_local_fixture_scope,
        dns_resolver=dns_resolver,
        async_resolver=async_resolver,
        backend=backend,
    )
    pool._network_backend = pinned  # type: ignore[attr-defined]
    return pinned


def create_pinned_async_transport(
    *,
    allow_local_fixture_scope: bool = False,
    dns_resolver: SyncDnsResolver | None = None,
    async_resolver: AsyncDnsResolver | None = None,
    backend: httpcore.AsyncNetworkBackend | None = None,
    verify: ssl.SSLContext | str | bool = True,
    cert: Any = None,
    trust_env: bool = False,
    http1: bool = True,
    http2: bool = False,
    limits: httpx.Limits | None = None,
    local_address: str | None = None,
    retries: int = 0,
    socket_options: Any = None,
) -> PinnedDNSAsyncHTTPTransport:
    """Create a DNS-pinned `httpx.AsyncHTTPTransport` that enforces SSRF checks before TCP dial."""
    return PinnedDNSAsyncHTTPTransport(
        allow_local_fixture_scope=allow_local_fixture_scope,
        dns_resolver=dns_resolver,
        async_resolver=async_resolver,
        backend=backend,
        verify=verify,
        cert=cert,
        trust_env=trust_env,
        http1=http1,
        http2=http2,
        limits=limits,
        local_address=local_address,
        retries=retries,
        socket_options=socket_options,
    )


def build_tls_client_context(
    *,
    alpn_protocols: list[str] | tuple[str, ...] | None = None,
    verify_tls: bool = True,
) -> ssl.SSLContext:
    """Create a TLS client `SSLContext` with optional ALPN protocols."""
    if verify_tls:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if alpn_protocols:
        ctx.set_alpn_protocols(list(alpn_protocols))
    return ctx


def set_tcp_nodelay(writer: asyncio.StreamWriter) -> None:
    """Enable `TCP_NODELAY` on an `asyncio.StreamWriter`'s underlying socket."""
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


async def resolve_and_validate_ips(
    host: str,
    port: int,
    *,
    allow_local_fixture_scope: bool = False,
    pinned_ips: list[str] | None = None,
    dns_resolver: SyncDnsResolver | None = None,
    async_resolver: AsyncDnsResolver | None = None,
) -> list[str]:
    """Resolve (or accept `pinned_ips`), enforce SSRF/private-IP rules, and return IPv4-first validated IPs."""
    raw_host = _normalize_host(host)
    if not raw_host:
        raise PermissionError("missing hostname")
    if "%" in raw_host:
        raise PermissionError(f"IPv6 zone identifier not allowed in host {raw_host!r}")

    if pinned_ips is not None:
        raw_ips = list(pinned_ips)
    else:
        try:
            ipaddress.ip_address(raw_host)
            raw_ips = [raw_host]
        except ValueError:
            overrides = _PINNED_DNS_OVERRIDE.get()
            override_ips = overrides.get((raw_host, int(port))) if overrides else None
            if override_ips:
                raw_ips = list(override_ips)
            elif async_resolver is not None:
                raw_ips = [str(ip) for ip in await async_resolver(raw_host, int(port))]
            elif dns_resolver is not None:
                infos = dns_resolver(raw_host, int(port), type=socket.SOCK_STREAM)
                raw_ips = [str(info[4][0]) for info in infos]
            else:
                infos = await asyncio.get_running_loop().getaddrinfo(raw_host, int(port), type=socket.SOCK_STREAM)
                raw_ips = [str(info[4][0]) for info in infos]

    return _order_and_validate_ips(
        raw_host,
        raw_ips,
        allow_local_fixture_scope=allow_local_fixture_scope,
    )


async def open_pinned_asyncio_connection(
    host: str,
    port: int,
    *,
    use_tls: bool = False,
    ssl_context: ssl.SSLContext | None = None,
    alpn_protocols: list[str] | tuple[str, ...] | None = None,
    verify_tls: bool = True,
    timeout: float = 20.0,
    tcp_nodelay: bool = True,
    pinned_ips: list[str] | None = None,
    allow_local_fixture_scope: bool = False,
    dns_resolver: SyncDnsResolver | None = None,
    async_resolver: AsyncDnsResolver | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
    """Open a DNS-pinned `asyncio` TCP/TLS connection with SSRF validation, explicit SNI, and optional `TCP_NODELAY`.

    Returns ``(reader, writer, connected_ip)``.
    """
    raw_host = _normalize_host(host)
    validated_ips = await resolve_and_validate_ips(
        raw_host,
        port,
        allow_local_fixture_scope=allow_local_fixture_scope,
        pinned_ips=pinned_ips,
        dns_resolver=dns_resolver,
        async_resolver=async_resolver,
    )
    tls_ctx = (
        ssl_context
        if ssl_context is not None
        else (build_tls_client_context(alpn_protocols=alpn_protocols, verify_tls=verify_tls) if use_tls else None)
    )

    last_exc: Exception | None = None
    for ip in validated_ips:
        try:
            if tls_ctx is not None:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, ssl=tls_ctx, server_hostname=raw_host),
                    timeout=timeout,
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=timeout,
                )
            if tcp_nodelay:
                set_tcp_nodelay(writer)
            return reader, writer, ip
        except Exception as exc:
            last_exc = exc
    raise RuntimeError(f"failed to connect to pinned address for {raw_host}:{port}: {last_exc}") from last_exc

