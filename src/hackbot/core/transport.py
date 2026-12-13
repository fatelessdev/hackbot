"""Shared upstream proxy, custom CA bundle, and mTLS transport configuration for Hackbot web transports.

Pure core module (stdlib + ``hackbot.core.*`` only) so ``WebScopeProxy``, ``gateway/server.py``,
``surfaces/web/race.py``, ``surfaces/web/stage0.py``, and ``surfaces/web/browse.py`` all share
identical validation, credential redaction, SSRF/proxy-DNS rules, and client kwargs builders.
"""

from __future__ import annotations

import ipaddress
import os
import re
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ALLOWED_PROXY_SCHEMES: frozenset[str] = frozenset({"http", "https", "socks5", "socks5h"})
PROXY_URL_CREDS_RE: re.Pattern[str] = re.compile(
    r"(?i)\b((?:https?|socks5h?)://)([^\s/@\"'<>`]+)@"
)
_METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "fd00:ec2::254",
    }
)


def _normalize_optional_str(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = str(raw).strip()
    return cleaned or None


def _normalize_optional_path(raw: str | Path | None) -> Path | None:
    if raw is None:
        return None
    if isinstance(raw, Path):
        return raw if str(raw).strip() else None
    cleaned = str(raw).strip()
    return Path(cleaned) if cleaned else None


def _default_proxy_port(scheme: str) -> int:
    low = scheme.lower()
    if low == "https":
        return 443
    if low in ("socks5", "socks5h"):
        return 1080
    return 8080


def redact_proxy_url(raw_url: str | None) -> str | None:
    """Return ``raw_url`` with any embedded username/password replaced by ``[REDACTED]``."""
    cleaned = _normalize_optional_str(raw_url)
    if cleaned is None:
        return None
    if "://[REDACTED]@" in cleaned:
        return cleaned
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return scrub_proxy_credentials_in_text(cleaned)
    if parsed.username is None and parsed.password is None:
        return cleaned
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port_part = f":{parsed.port}" if parsed.port is not None else ""
    path_part = parsed.path or ""
    query_part = f"?{parsed.query}" if parsed.query else ""
    frag_part = f"#{parsed.fragment}" if parsed.fragment else ""
    return f"{parsed.scheme}://[REDACTED]@{host}{port_part}{path_part}{query_part}{frag_part}"


def scrub_proxy_credentials_in_text(text: str) -> str:
    """Scrub embedded ``user[:pass]@`` credentials from any proxy URLs appearing in *text*."""
    if "@" not in text or "://" not in text:
        return text
    return PROXY_URL_CREDS_RE.sub(r"\1[REDACTED]@", text)


def scrub_proxy_credentials_in_data(obj: Any) -> Any:
    """Recursively scrub embedded proxy URL credentials from dicts, lists, tuples, and strings."""
    if isinstance(obj, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in obj.items():
            if str(k) == "upstream_proxy" and isinstance(v, str):
                cleaned[k] = redact_proxy_url(v)
            else:
                cleaned[k] = scrub_proxy_credentials_in_data(v)
        return cleaned
    if isinstance(obj, list):
        return [scrub_proxy_credentials_in_data(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(scrub_proxy_credentials_in_data(x) for x in obj)
    if isinstance(obj, str):
        return scrub_proxy_credentials_in_text(obj)
    return obj


def is_metadata_or_link_local_host(host: str) -> bool:
    """Return True if ``host`` is a cloud metadata hostname or link-local/metadata IP literal."""
    cleaned = (host or "").strip().strip("[]").lower().rstrip(".")
    if not cleaned:
        return True
    if cleaned in _METADATA_HOSTNAMES:
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_link_local or str(ip) in _METADATA_HOSTNAMES)


def is_literal_private_or_metadata_host(host: str) -> bool:
    """Return True if ``host`` is a metadata hostname or a non-global IP literal (loopback/RFC1918/link-local)."""
    cleaned = (host or "").strip().strip("[]").lower().rstrip(".")
    if not cleaned:
        return True
    if cleaned in _METADATA_HOSTNAMES or cleaned in ("localhost",) or cleaned.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or str(ip) in _METADATA_HOSTNAMES
    )


def _validate_readable_file(path: Path, label: str) -> None:
    if not path.exists():
        raise ValueError(f"{label} does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"{label} is not a regular file: {path}")
    if not os.access(path, os.R_OK):
        raise ValueError(f"{label} is not readable: {path}")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"{label} could not be read ({path}): {exc}") from exc
    if b"-----BEGIN " not in raw:
        raise ValueError(f"{label} does not appear to contain PEM data: {path}")


@dataclass(frozen=True, slots=True)
class UpstreamTransportConfig:
    """Immutable shared upstream proxy, custom CA, and mTLS configuration."""

    upstream_proxy: str | None = None
    upstream_ca_bundle: Path | None = None
    client_cert: Path | None = None
    client_key: Path | None = None
    client_key_password: str | None = None
    upstream_verify_tls: bool = True
    upstream_proxy_dns: bool = False

    def __post_init__(self) -> None:
        proxy = _normalize_optional_str(self.upstream_proxy)
        ca_bundle = _normalize_optional_path(self.upstream_ca_bundle)
        cert = _normalize_optional_path(self.client_cert)
        key = _normalize_optional_path(self.client_key)
        password = self.client_key_password if self.client_key_password != "" else None

        object.__setattr__(self, "upstream_proxy", proxy)
        object.__setattr__(self, "upstream_ca_bundle", ca_bundle)
        object.__setattr__(self, "client_cert", cert)
        object.__setattr__(self, "client_key", key)
        object.__setattr__(self, "client_key_password", password)
        object.__setattr__(self, "upstream_verify_tls", bool(self.upstream_verify_tls))
        object.__setattr__(self, "upstream_proxy_dns", bool(self.upstream_proxy_dns))

        if proxy is not None:
            parsed = urlparse(proxy)
            scheme = (parsed.scheme or "").lower()
            if scheme not in ALLOWED_PROXY_SCHEMES:
                allowed = ", ".join(sorted(ALLOWED_PROXY_SCHEMES))
                raise ValueError(f"unsupported upstream_proxy scheme {parsed.scheme!r} (expected one of: {allowed})")
            if not parsed.hostname:
                raise ValueError(f"upstream_proxy is missing a hostname: {redact_proxy_url(proxy)!r}")
            try:
                port = parsed.port
            except ValueError as exc:
                raise ValueError(f"upstream_proxy has an invalid port: {exc}") from exc
            if port is not None and not (1 <= port <= 65535):
                raise ValueError(f"upstream_proxy port out of range: {port}")

        if ca_bundle is not None:
            _validate_readable_file(ca_bundle, "upstream_ca_bundle")
            try:
                ssl.create_default_context(cafile=str(ca_bundle))
            except (OSError, ssl.SSLError) as exc:
                raise ValueError(f"invalid upstream_ca_bundle PEM ({ca_bundle}): {exc}") from exc

        if key is not None and cert is None:
            raise ValueError("client_key requires client_cert to also be configured")

        if cert is not None:
            _validate_readable_file(cert, "client_cert")
        if key is not None:
            _validate_readable_file(key, "client_key")
        if cert is not None:
            try:
                probe_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                probe_ctx.load_cert_chain(
                    certfile=str(cert),
                    keyfile=str(key) if key is not None else None,
                    password=password,
                )
            except (OSError, ssl.SSLError, TypeError) as exc:
                raise ValueError(f"invalid or mismatched client_cert/client_key: {exc}") from exc

    @property
    def uses_remote_proxy_dns(self) -> bool:
        """True when target DNS resolution is delegated to the upstream proxy."""
        if not self.upstream_proxy:
            return False
        return bool(self.upstream_proxy_dns or self.upstream_proxy.lower().startswith("socks5h://"))

    @property
    def is_default_tls(self) -> bool:
        """True when strict system TLS verification is active with no custom CA or client cert."""
        return self.upstream_verify_tls and self.upstream_ca_bundle is None and self.client_cert is None

    @property
    def is_configured(self) -> bool:
        """True if any non-default proxy, CA, mTLS, or insecure TLS option is active."""
        return bool(self.upstream_proxy is not None or not self.is_default_tls or self.upstream_proxy_dns)

    @property
    def redacted_proxy_url(self) -> str | None:
        return redact_proxy_url(self.upstream_proxy)

    def proxy_host_port(self) -> tuple[str, int] | None:
        if not self.upstream_proxy:
            return None
        parsed = urlparse(self.upstream_proxy)
        host = (parsed.hostname or "").strip().strip("[]")
        port = parsed.port or _default_proxy_port(parsed.scheme)
        return host, port

    def safe_summary(self) -> dict[str, Any]:
        """Credential-free summary safe to write to ``proxy.json`` and ``events.jsonl``."""
        return {
            "upstream_proxy": self.redacted_proxy_url,
            "upstream_verify_tls": self.upstream_verify_tls,
            "upstream_ca_bundle": str(self.upstream_ca_bundle) if self.upstream_ca_bundle else None,
            "client_cert_configured": self.client_cert is not None,
            "upstream_proxy_dns": self.uses_remote_proxy_dns,
        }


def build_ssl_context(cfg: UpstreamTransportConfig) -> ssl.SSLContext:
    """Build an ``ssl.SSLContext`` for ``httpx`` honoring custom CA, mTLS, and TLS verification."""
    cafile = str(cfg.upstream_ca_bundle) if cfg.upstream_ca_bundle is not None else None
    ctx = ssl.create_default_context(cafile=cafile)
    if not cfg.upstream_verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if cfg.client_cert is not None:
        ctx.load_cert_chain(
            certfile=str(cfg.client_cert),
            keyfile=str(cfg.client_key) if cfg.client_key is not None else None,
            password=cfg.client_key_password,
        )
    return ctx


def build_httpx_kwargs(
    cfg: UpstreamTransportConfig,
    *,
    always_ssl_context: bool = False,
) -> dict[str, Any]:
    """Build ``httpx.AsyncClient`` transport kwargs with ``trust_env=False`` always enforced."""
    verify: bool | ssl.SSLContext = (
        build_ssl_context(cfg) if (always_ssl_context or not cfg.is_default_tls) else True
    )
    kwargs: dict[str, Any] = {
        "verify": verify,
        "trust_env": False,
    }
    if cfg.upstream_proxy is not None:
        kwargs["proxy"] = cfg.upstream_proxy
    return kwargs


def build_curl_cffi_kwargs(cfg: UpstreamTransportConfig) -> dict[str, Any]:
    """Build ``curl_cffi`` ``AsyncSession`` transport kwargs with ``trust_env=False`` always enforced."""
    verify: bool | str
    if not cfg.upstream_verify_tls:
        verify = False
    elif cfg.upstream_ca_bundle is not None:
        verify = str(cfg.upstream_ca_bundle)
    else:
        verify = True

    kwargs: dict[str, Any] = {
        "verify": verify,
        "trust_env": False,
    }
    if cfg.upstream_proxy is not None:
        proxy_url = cfg.upstream_proxy
        if cfg.upstream_proxy_dns and proxy_url.lower().startswith("socks5://"):
            proxy_url = "socks5h://" + proxy_url[len("socks5://") :]
        kwargs["proxy"] = proxy_url
    if cfg.client_cert is not None:
        if cfg.client_key is not None:
            kwargs["cert"] = (str(cfg.client_cert), str(cfg.client_key))
        else:
            kwargs["cert"] = str(cfg.client_cert)
    return kwargs


def build_pd_httpx_flags(cfg: UpstreamTransportConfig) -> list[str]:
    """Build CLI flags for ProjectDiscovery ``pd-httpx``."""
    if cfg.upstream_proxy is not None:
        return ["-http-proxy", cfg.upstream_proxy]
    return []


def build_agent_browser_flags(cfg: UpstreamTransportConfig) -> list[str]:
    """Build CLI flags for ``agent-browser``."""
    flags: list[str] = []
    if cfg.upstream_proxy is not None:
        flags.extend(["--proxy", cfg.upstream_proxy])
    if not cfg.upstream_verify_tls:
        flags.append("--ignore-https-errors")
    return flags


def build_agent_browser_env(cfg: UpstreamTransportConfig) -> dict[str, str]:
    """Build CA/TLS environment variables for ``agent-browser``."""
    env: dict[str, str] = {}
    if cfg.upstream_ca_bundle is not None:
        ca = str(cfg.upstream_ca_bundle)
        env["SSL_CERT_FILE"] = ca
        env["NODE_EXTRA_CA_CERTS"] = ca
        env["REQUESTS_CA_BUNDLE"] = ca
        env["CURL_CA_BUNDLE"] = ca
        # agent-browser refuses combining --ignore-https-errors with AGENT_BROWSER_CA_CERT.
        if cfg.upstream_verify_tls:
            env["AGENT_BROWSER_CA_CERT"] = ca
    if not cfg.upstream_verify_tls:
        env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"
    return env
