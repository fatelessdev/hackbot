"""Single-source SSRF IP classification and DNS host validation (stdlib-only)."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urlparse


def is_private_or_metadata_ip(host: str) -> bool:
    """Return True if *host* is a non-public IP literal (private, loopback, link-local, CGNAT, multicast, reserved, or IPv4-mapped private)."""
    cleaned = (host or "").strip().strip("[]")
    if "%" in cleaned:
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
    return not ip.is_global or ip.is_multicast or (mapped is not None and not mapped.is_global)


def verify_resolved_host_public(url: str, *, resolver: Any = None) -> list[str]:
    """Resolve *url*'s hostname and reject empty results, IPv6 zone IDs, unparseable IPs, or any non-public address.

    Raises ``PermissionError`` (subclass of ``OSError``) on any rejected/non-public host.
    Returns deduplicated validated IP strings ordered IPv4-first, then IPv6.
    """
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise PermissionError("missing hostname")
    if "%" in host:
        raise PermissionError(f"IPv6 zone identifier not allowed in host {host!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    getaddr = resolver or socket.getaddrinfo
    infos = getaddr(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise PermissionError(f"DNS returned no addresses for {host}")
    validated: list[str] = []
    for info in infos:
        raw_ip = str(info[4][0]).strip().strip("[]")
        if "%" in raw_ip:
            raise PermissionError(f"DNS returned zone-scoped IP {raw_ip!r} for host {host}")
        try:
            ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise PermissionError(f"invalid IP {raw_ip!r} for host {host}") from exc
        if is_private_or_metadata_ip(raw_ip):
            raise PermissionError(f"non-public IP {raw_ip} for host {host}")
        if raw_ip not in validated:
            validated.append(raw_ip)
    if not validated:
        raise PermissionError(f"DNS returned no addresses for {host}")
    return [ip for ip in validated if ":" not in ip] + [ip for ip in validated if ":" in ip]
