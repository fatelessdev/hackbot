"""Local Transparent HTTP/HTTPS Scope, Rate, Safe-Harbor & Immutable-Flow Proxy (`surfaces/web/proxy.py`).

Replaces the `bwrap --unshare-net` + `hb.sock` RPC HTTP bottleneck for web hunting:
agents run native `curl`, `python3` (`httpx`, `requests`, `urllib`, `curl_cffi`), `websockets`,
and `agent-browser` with `HTTP_PROXY` / `HTTPS_PROXY` + `SSL_CERT_FILE` pointing here.

Transparently enforces all 5 security & integrity invariants on every HTTP, HTTPS (`CONNECT`),
redirect hop, and WebSocket upgrade:
1. Fail-closed `ScopeChecker(scope_json, approved_scope_hash, anti_ai_status=...)` (blocks out-of-scope hosts/paths
   AND self-lockout paths like `/logout*` with HTTP 403 JSON).
2. Per-host `<= 2.0 RPS` active pacing (`<= 8.0 RPS` static/browser assets) + `RateAndWafGuard` AIMD 429 step-down and 900s WAF freeze (returns HTTP 429 + Retry-After).
3. Auto-injected `programs.required_headers_json` (e.g. `X-YesWeHack`) + optional `X-HB-Actor`
   session header injection (stripped before upstream) + `>= 3` consecutive 401 `session_expired` breaker.
4. DNS/IP SSRF guard (`verify_resolved_host_public`) blocking RFC1918, loopback, link-local,
   and `169.254.169.254` unless `allow_local_fixture_scope=True`.
5. Immutable unredacted flow persistence (`flows/*.json.gz` + SQLite `observations`) returning
   `X-HB-Flow-Id: flow_...` on every response for `final_gate` ground-truth verification.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import datetime as dt
import gzip
import hmac
import http.cookiejar
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import stat
import struct
import tempfile
import threading
import time
import zlib
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import urljoin, urlparse

try:
    from compression import zstd as _stdlib_zstd
except ImportError:  # pragma: no cover - Python < 3.14
    _stdlib_zstd = None  # type: ignore[assignment]

try:
    import brotli as _brotli
except ImportError:
    _brotli = None  # type: ignore[assignment]

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from websockets.exceptions import PayloadTooBig, ProtocolError as WsProtocolError
from websockets.frames import Frame as WsFrame, Opcode as WsOpcode

from hackbot.core.models import Fact, Observation, is_anti_ai_eligible
from hackbot.core.redact import is_placeholder
from hackbot.core.store import validate_actor_profile
from hackbot.core.transport import (
    UpstreamTransportConfig,
    build_httpx_kwargs,
    build_ssl_context,
    is_literal_private_or_metadata_host,
    is_metadata_or_link_local_host,
)
from hackbot.core.util import canonical_path_shape, new_ulid, safe_json_loads, sha256_text, utc_now_iso
from hackbot.core.net import verify_resolved_host_public
from hackbot.surfaces.web.dns_pin import create_pinned_async_transport, pinned_dns_context
from hackbot.surfaces.web.scope import ScopeChecker

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_SYSTEM_CA_CANDIDATES: tuple[str, ...] = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
)
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_MAX_BODY_BYTES = 8 * 1024 * 1024  # 8 MiB per request/response
_MAX_AUTO_INFERRED_SESSIONS = 12  # Cap auto-registered script-managed principals to prevent fuzz bloat
_EXTRA_AUTH_HEADERS = ("x-api-key", "x-auth-token", "x-session-token")
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_GZIP_MAGIC = b"\x1f\x8b"
_SUPPORTED_ENCODINGS = tuple(
    enc
    for enc, ok in (
        ("gzip", True),
        ("deflate", True),
        ("zstd", _stdlib_zstd is not None),
        ("br", _brotli is not None),
    )
    if ok
)
_SUPPORTED_ACCEPT_ENCODING = ", ".join(_SUPPORTED_ENCODINGS)
log = logging.getLogger("hackbot.proxy")


def _normalize_accept_encoding(raw: str) -> str:
    """Restrict outgoing Accept-Encoding strictly to encodings the proxy actually decodes."""
    low = (raw or "").strip().lower()
    if low == "identity":
        return "identity"
    return _SUPPORTED_ACCEPT_ENCODING


def _ensure_decoded_body(raw_body: bytes, content_encoding: str) -> tuple[bytes, bool]:
    """Guarantee decoded bytes for gzip/deflate/zstd/br (and magic-sniffed zstd/gzip).

    Returns `(body_bytes, decoded_ok)`. When `decoded_ok` is False (unsupported encoding),
    the caller MUST preserve `Content-Encoding` rather than handing undecoded binary as plaintext.
    """
    if not raw_body:
        return raw_body, True
    encodings = [e.strip().lower() for e in (content_encoding or "").split(",") if e.strip() and e.strip().lower() != "identity"]
    if not encodings:
        # Defensive sniff: some origins emit zstd/gzip bytes without a header or after httpx pass-through
        if raw_body.startswith(_ZSTD_MAGIC) and _stdlib_zstd is not None:
            try:
                return _stdlib_zstd.decompress(raw_body)[:_MAX_BODY_BYTES], True
            except Exception:
                return raw_body, False
        return raw_body, True

    cur = raw_body
    for enc in reversed(encodings):
        if enc in ("gzip", "x-gzip"):
            if cur.startswith(_GZIP_MAGIC):
                try:
                    cur = gzip.decompress(cur)[:_MAX_BODY_BYTES]
                except Exception:
                    return raw_body, False
            # Else httpx already decompressed gzip into resp.content
        elif enc == "deflate":
            # httpx already decodes standard deflate; leave intact unless clearly zlib-framed
            try:
                if len(cur) >= 2 and cur[0] == 0x78 and cur[1] in (0x01, 0x5E, 0x9C, 0xDA):
                    cur = zlib.decompress(cur)[:_MAX_BODY_BYTES]
            except Exception:
                pass
        elif enc == "zstd":
            if _stdlib_zstd is None:
                return raw_body, False
            if cur.startswith(_ZSTD_MAGIC):
                try:
                    cur = _stdlib_zstd.decompress(cur)[:_MAX_BODY_BYTES]
                except Exception:
                    return raw_body, False
        elif enc == "br":
            if _brotli is None:
                return raw_body, False
            try:
                cur = _brotli.decompress(cur)[:_MAX_BODY_BYTES]
            except Exception:
                return raw_body, False
        else:
            return raw_body, False
    return cur, True


class _NoOpCookieJar(http.cookiejar.CookieJar):
    """Stateless cookie jar for `WebScopeProxy`'s shared `httpx.AsyncClient`.

    Prevents upstream `Set-Cookie` headers from one actor/request from ever persisting
    inside httpx and silently leaking onto subsequent `direct`, `unauth`, or `X-HB-Actor`
    requests (cross-tenant session contamination root cause).
    """

    def extract_cookies(self, response: Any, request: Any) -> None:
        return None

    def set_cookie(self, cookie: Any) -> None:
        return None

    def add_cookie_header(self, request: Any) -> None:
        return None


def _parse_cookie_header(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (raw or "").split(";"):
        k, sep, v = part.partition("=")
        k = k.strip()
        if sep and k:
            out[k] = v.strip()
    return out


_ALLOWED_PROXY_HOSTS = frozenset({"127.0.0.1", "::1"})


def proxy_state_dir(cfg: "HackbotConfig") -> Path:
    return cfg.var_dir / "proxies"


def proxy_ca_dir(cfg: "HackbotConfig") -> Path:
    return cfg.data_dir / "proxy-ca"


def validate_proxy_url(proxy_url: str) -> tuple[str, int]:
    """Validate that proxy_url is an http:// loopback (127.0.0.1 or ::1) URL with a valid TCP port."""
    raw = (proxy_url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme != "http":
        raise ValueError(f"invalid proxy_url scheme (expected http): {proxy_url!r}")
    if parsed.username or parsed.password:
        raise ValueError(f"proxy_url must not contain credentials: {proxy_url!r}")
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        raise ValueError(f"proxy_url must not contain path/query/fragment: {proxy_url!r}")
    host = parsed.hostname or ""
    if host not in _ALLOWED_PROXY_HOSTS:
        raise ValueError(f"proxy_url host must be loopback (127.0.0.1 or ::1), got {host!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid proxy_url port: {proxy_url!r}") from exc
    if port is None or not (1 <= port <= 65535):
        raise ValueError(f"invalid proxy_url port: {proxy_url!r}")
    return host, int(port)


def validate_proxy_ca_bundle(cfg: "HackbotConfig", ca_bundle: str | Path) -> Path:
    """Verify ca_bundle is a regular non-symlink file inside the host-owned proxy CA directory."""
    raw = str(ca_bundle or "").strip()
    if not raw:
        raise ValueError("missing proxy ca_bundle path")
    ca_path = Path(raw)
    if ca_path.is_symlink():
        raise ValueError(f"proxy ca_bundle must not be a symlink: {ca_path}")
    try:
        st = os.lstat(ca_path)
    except OSError as exc:
        raise ValueError(f"proxy ca_bundle is not accessible: {ca_path} ({exc})") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"proxy ca_bundle must be a regular file: {ca_path}")
    allowed_dir = proxy_ca_dir(cfg).resolve()
    resolved = ca_path.resolve()
    if not resolved.is_relative_to(allowed_dir):
        raise ValueError(f"proxy ca_bundle {resolved} is outside host CA directory {allowed_dir}")
    if resolved.name == "ca.key":
        raise ValueError("proxy ca_bundle must not reference CA private key")
    if not resolved.is_file():
        raise ValueError(f"proxy ca_bundle is not a regular file: {resolved}")
    return resolved


def validate_proxy_socket(cfg: "HackbotConfig", target_id: str, socket_path: str | Path) -> Path:
    """Verify socket_path is not a symlink and matches the expected host-owned proxy socket path."""
    raw = str(socket_path or "").strip()
    if not raw:
        raise ValueError("missing proxy socket path")
    sock_path = Path(raw)
    if sock_path.is_symlink():
        raise ValueError(f"proxy socket must not be a symlink: {sock_path}")
    expected = proxy_socket_path(cfg, target_id)
    if sock_path.parent.resolve() != expected.parent.resolve() or sock_path.name != expected.name:
        raise ValueError(f"proxy socket {sock_path} does not match expected host socket {expected}")
    try:
        st = os.lstat(sock_path)
    except FileNotFoundError:
        return expected
    except OSError as exc:
        raise ValueError(f"proxy socket is not accessible: {sock_path} ({exc})") from exc
    if not stat.S_ISSOCK(st.st_mode):
        raise ValueError(f"proxy socket is not a UNIX socket: {sock_path}")
    return expected


def probe_proxy_socket_sync(socket_path: str, *, timeout_s: float = 1.5) -> tuple[bool, str]:
    """Synchronously verify the local scope proxy AF_UNIX listener is accepting connections."""
    sp = (socket_path or "").strip()
    if not sp:
        return False, "empty proxy_socket"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout_s)
        sock.connect(sp)
        return True, "ok"
    except OSError as exc:
        return False, f"{sp} unreachable ({exc})"
    finally:
        sock.close()


async def probe_proxy_socket(socket_path: str, *, timeout_s: float = 1.5) -> tuple[bool, str]:
    """Asynchronously verify the local scope proxy AF_UNIX listener is accepting connections."""
    sp = (socket_path or "").strip()
    if not sp:
        return False, "empty proxy_socket"
    try:
        _r, writer = await asyncio.wait_for(asyncio.open_unix_connection(sp), timeout=timeout_s)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return True, "ok"
    except Exception as exc:
        return False, f"{sp} unreachable ({exc})"


def probe_proxy_url_sync(proxy_url: str, *, timeout_s: float = 1.5) -> tuple[bool, str]:
    """Synchronously verify the local scope proxy TCP listener is accepting connections."""
    try:
        host, port = validate_proxy_url(proxy_url)
    except ValueError as exc:
        return False, str(exc)
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return True, "ok"
    except OSError as exc:
        return False, f"{host}:{port} unreachable ({exc})"


async def probe_proxy_url(proxy_url: str, *, timeout_s: float = 1.5) -> tuple[bool, str]:
    """Asynchronously verify the local scope proxy TCP listener is accepting connections."""
    try:
        host, port = validate_proxy_url(proxy_url)
    except ValueError as exc:
        return False, str(exc)
    try:
        _r, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout_s)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return True, "ok"
    except Exception as exc:
        return False, f"{host}:{port} unreachable ({exc})"


# --------------------------------------------------------------------------- Local CA & Leaf Cert Minting
class ProxyCA:
    """Manages a persistent local Hackbot Root CA + combined system/local CA bundle + dynamic leaf certs."""

    def __init__(self, ca_dir: Path) -> None:
        self.ca_dir = ca_dir
        self.ca_dir.mkdir(parents=True, exist_ok=True)
        self.cert_path = self.ca_dir / "ca.pem"
        self.key_path = self.ca_dir / "ca.key"
        self.bundle_path = self.ca_dir / "ca-bundle.pem"
        self._leaf_dir = Path(tempfile.mkdtemp(prefix="hb-proxy-certs-"))
        self._leaf_cache: dict[str, ssl.SSLContext] = {}
        self._lock = threading.Lock()
        self._ca_cert, self._ca_key = self._load_or_create_ca()
        self._write_combined_bundle()

    def _load_or_create_ca(self) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
        if self.cert_path.is_file() and self.key_path.is_file():
            cert = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
            key = serialization.load_pem_private_key(self.key_path.read_bytes(), password=None)
            assert isinstance(key, rsa.RSAPrivateKey)
            return cert, key

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = dt.datetime.now(dt.timezone.utc)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Hackbot Local Web Proxy"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Hackbot Local Scope Proxy CA"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )
        self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        os.chmod(self.cert_path, 0o644)
        return cert, key

    def _write_combined_bundle(self) -> None:
        parts: list[str] = []
        for cand in _SYSTEM_CA_CANDIDATES:
            p = Path(cand)
            if p.is_file():
                parts.append(p.read_text(encoding="utf-8", errors="replace").rstrip())
                break
        parts.append(self.cert_path.read_text(encoding="utf-8").rstrip())
        self.bundle_path.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
        os.chmod(self.bundle_path, 0o644)

    def ssl_context_for_host(self, host: str) -> ssl.SSLContext:
        clean = (host or "localhost").strip().lower().strip("[]")
        with self._lock:
            cached = self._leaf_cache.get(clean)
            if cached is not None:
                return cached

            leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            now = dt.datetime.now(dt.timezone.utc)
            san_entries: list[x509.GeneralName] = []
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(clean)))
            except ValueError:
                san_entries.append(x509.DNSName(clean))
            leaf_cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, clean[:64])]))
                .issuer_name(self._ca_cert.subject)
                .public_key(leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()), critical=False)
                .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(self._ca_key, hashes.SHA256())
            )
            slug = sha256_text(clean)[:16]
            cfile = self._leaf_dir / f"{slug}.pem"
            kfile = self._leaf_dir / f"{slug}.key"
            cfile.write_bytes(
                leaf_cert.public_bytes(serialization.Encoding.PEM)
                + self._ca_cert.public_bytes(serialization.Encoding.PEM)
            )
            kfile.write_bytes(
                leaf_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cfile), keyfile=str(kfile))
            self._leaf_cache[clean] = ctx
            return ctx

    def cleanup(self) -> None:
        import shutil

        shutil.rmtree(self._leaf_dir, ignore_errors=True)


# --------------------------------------------------------------------------- HTTP/1.1 Stream Helpers
async def _read_http_request(reader: asyncio.StreamReader) -> tuple[str, str, str, list[tuple[str, str]], bytes] | None:
    try:
        header_block = await reader.readuntil(b"\r\n\r\n")
    except (asyncio.IncompleteReadError, ConnectionError, asyncio.LimitOverrunError):
        return None
    lines = header_block.decode("iso-8859-1", errors="replace").split("\r\n")
    if not lines or not lines[0].strip():
        return None
    parts = lines[0].split(" ", 2)
    if len(parts) < 2:
        return None
    method = parts[0].strip().upper()
    target = parts[1].strip()
    version = parts[2].strip() if len(parts) > 2 else "HTTP/1.1"
    headers: list[tuple[str, str]] = []
    content_length = 0
    is_chunked = False
    for line in lines[1:]:
        if not line:
            continue
        k, sep, v = line.partition(":")
        if not sep:
            continue
        name, val = k.strip(), v.strip()
        headers.append((name, val))
        low = name.lower()
        if low == "content-length":
            try:
                content_length = max(0, min(_MAX_BODY_BYTES, int(val)))
            except ValueError:
                content_length = 0
        elif low == "transfer-encoding" and "chunked" in val.lower():
            is_chunked = True

    body = b""
    if is_chunked:
        chunks: list[bytes] = []
        total = 0
        while True:
            size_line = await reader.readline()
            if not size_line:
                break
            size_hex = size_line.split(b";", 1)[0].strip()
            try:
                sz = int(size_hex, 16)
            except ValueError:
                break
            if sz == 0:
                await reader.readuntil(b"\r\n")
                break
            data = await reader.readexactly(sz)
            await reader.readexactly(2)  # trailing CRLF
            total += len(data)
            if total <= _MAX_BODY_BYTES:
                chunks.append(data)
        body = b"".join(chunks)
    elif content_length > 0:
        body = await reader.readexactly(content_length)
    return method, target, version, headers, body


def _is_websocket_upgrade(method: str, headers: list[tuple[str, str]]) -> bool:
    """True when an HTTP/1.1 request is a valid RFC 6455 WebSocket upgrade handshake."""
    if method.upper() != "GET":
        return False
    has_ws_upgrade = False
    has_conn_upgrade = False
    for k, v in headers:
        low = k.lower()
        if low == "upgrade" and "websocket" in v.lower():
            has_ws_upgrade = True
        elif low == "connection" and "upgrade" in v.lower():
            has_conn_upgrade = True
    return has_ws_upgrade and has_conn_upgrade


async def _read_http_response_head(
    reader: asyncio.StreamReader,
    *,
    timeout_s: float = 15.0,
) -> tuple[str, int, str, list[tuple[str, str]]] | None:
    """Read an HTTP/1.1 response status line and headers up to CRLFCRLF."""
    try:
        header_block = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout_s)
    except (asyncio.IncompleteReadError, ConnectionError, asyncio.LimitOverrunError, asyncio.TimeoutError):
        return None
    lines = header_block.decode("iso-8859-1", errors="replace").split("\r\n")
    if not lines or not lines[0].strip():
        return None
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    version = parts[0].strip()
    status = int(parts[1])
    reason = parts[2].strip() if len(parts) > 2 else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        k, sep, v = line.partition(":")
        if not sep:
            continue
        headers.append((k.strip(), v.strip()))
    return version, status, reason, headers


async def _read_ws_frame(
    reader: asyncio.StreamReader,
    *,
    mask: bool,
    max_size: int = _MAX_BODY_BYTES,
    timeout_s: float = 30.0,
) -> WsFrame | None:
    """Parse one RFC 6455 WebSocket frame from an asyncio StreamReader using `websockets.frames.Frame.parse`."""

    def _read_exact(n: int) -> Any:
        data = yield n
        return data

    gen = WsFrame.parse(_read_exact, mask=mask, max_size=max_size)
    try:
        needed = next(gen)
        while True:
            chunk = await asyncio.wait_for(reader.readexactly(needed), timeout=timeout_s)
            needed = gen.send(chunk)
    except StopIteration as done:
        return done.value
    except (
        asyncio.IncompleteReadError,
        ConnectionError,
        EOFError,
        asyncio.TimeoutError,
        PayloadTooBig,
        WsProtocolError,
    ):
        return None


async def _peek_first_byte(transport: asyncio.BaseTransport, *, timeout_s: float = 15.0) -> bytes:
    """Peek 1 byte from a paused asyncio TCP transport without consuming it from the kernel buffer."""
    sock = transport.get_extra_info("socket")
    if sock is None:
        return b"\x16"
    fd = sock.fileno()
    if fd < 0:
        return b""
    dup_fd = os.dup(fd)
    peek_sock = socket.socket(fileno=dup_fd)
    peek_sock.setblocking(False)
    loop = asyncio.get_running_loop()
    try:
        try:
            return peek_sock.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            pass
        except OSError:
            return b""

        fut: asyncio.Future[bytes] = loop.create_future()

        def _on_readable() -> None:
            if fut.done():
                return
            try:
                fut.set_result(peek_sock.recv(1, socket.MSG_PEEK))
            except BlockingIOError:
                return
            except OSError:
                fut.set_result(b"")

        loop.add_reader(dup_fd, _on_readable)
        try:
            return await asyncio.wait_for(fut, timeout=timeout_s)
        except asyncio.TimeoutError:
            return b""
        finally:
            with contextlib.suppress(Exception):
                loop.remove_reader(dup_fd)
    finally:
        with contextlib.suppress(OSError):
            peek_sock.close()


def _build_json_response(status: int, reason: str, payload: dict[str, Any], *, extra_headers: dict[str, str] | None = None) -> bytes:
    raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    hdrs = [
        f"HTTP/1.1 {status} {reason}",
        "Content-Type: application/json",
        f"Content-Length: {len(raw)}",
        "Connection: close",
    ]
    for k, v in (extra_headers or {}).items():
        hdrs.append(f"{k}: {v}")
    return ("\r\n".join(hdrs) + "\r\n\r\n").encode("iso-8859-1") + raw


def proxy_env_vars(proxy_url: str, ca_bundle: Path, *, allow_local_fixture_scope: bool = False) -> dict[str, str]:
    """Standard environment variables respected natively by curl, httpx, requests, urllib, node, and Chromium."""
    ca = str(ca_bundle)
    no_proxy = "" if allow_local_fixture_scope else "127.0.0.1,localhost,::1"
    # Chromium implicitly bypasses 127.0.0.1/localhost unless `<-loopback>` is passed via --proxy-bypass / AGENT_BROWSER_PROXY_BYPASS.
    ab_bypass = "<-loopback>" if allow_local_fixture_scope else no_proxy
    return {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
        "HB_PROXY_URL": proxy_url,
        "AGENT_BROWSER_PROXY": proxy_url,
        "AGENT_BROWSER_PROXY_BYPASS": ab_bypass,
        "SSL_CERT_FILE": ca,
        "REQUESTS_CA_BUNDLE": ca,
        "CURL_CA_BUNDLE": ca,
        "NODE_EXTRA_CA_CERTS": ca,
        "AGENT_BROWSER_CA_CERT": ca,
    }


def _validate_target_id_segment(target_id: str, *, label: str) -> str:
    tid = str(target_id or "").strip()
    if not tid or "/" in tid or "\\" in tid or ".." in tid or tid in (".", ".."):
        raise ValueError(f"invalid target_id for {label}: {target_id!r}")
    return tid


def proxy_state_path(cfg: "HackbotConfig", target_id: str) -> Path:
    tid = _validate_target_id_segment(target_id, label="proxy state")
    return proxy_state_dir(cfg) / f"{tid}.json"


def proxy_socket_path(cfg: "HackbotConfig", target_id: str) -> Path:
    """Per-target host-owned AF_UNIX proxy socket path (defaults to ``<var_dir>/proxies/<target_id>.sock``).

    Linux enforces a 108-byte ``sun_path`` limit for ``AF_UNIX`` sockets; if the host path
    exceeds 104 UTF-8 bytes (e.g., deep temp paths in tests), fall back to a deterministic short
    socket path under ``tempfile.gettempdir()``.
    """
    tid = _validate_target_id_segment(target_id, label="proxy socket")
    candidate = proxy_state_dir(cfg) / f"{tid}.sock"
    if len(str(candidate).encode("utf-8")) <= 104:
        return candidate
    digest = sha256_text(str(candidate.resolve()))[:16]
    return Path(tempfile.gettempdir()) / f"hb-proxy-{digest}.sock"


def proxy_control_dir(cfg: "HackbotConfig") -> Path:
    return cfg.var_dir / "run"


def proxy_control_socket_path(cfg: "HackbotConfig", target_id: str) -> Path:
    tid = _validate_target_id_segment(target_id, label="proxy control socket")
    return proxy_control_dir(cfg) / f"{tid}.proxy.ctl.sock"


def proxy_control_token_path(cfg: "HackbotConfig", target_id: str) -> Path:
    tid = _validate_target_id_segment(target_id, label="proxy control token")
    return proxy_control_dir(cfg) / f"{tid}.proxy.ctl.token"


def read_proxy_state(cfg: "HackbotConfig", target_id: str) -> dict[str, Any] | None:
    """Read host-owned `<var_dir>/proxies/<target_id>.json` if present; returns a dict (empty on corrupt JSON) or None if absent."""
    pjson = proxy_state_path(cfg, target_id)
    if not pjson.is_file():
        return None
    data = safe_json_loads(pjson.read_text(encoding="utf-8", errors="replace"), {})
    return data if isinstance(data, dict) else {}


class EphemeralWebScopeProxy:
    """Runs a `WebScopeProxy` on a dedicated daemon thread with its own asyncio event loop.

    Used by standalone `collect_live_stage0` / `hb stage0` when no orchestrator-managed proxy exists.
    """

    def __init__(
        self,
        store: "HuntStore",
        cfg: "HackbotConfig",
        target_id: str,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        allow_local_fixture_scope: bool = False,
        dns_resolver: Callable[..., list[Any]] | None = None,
        upstream_transport: UpstreamTransportConfig | None = None,
    ) -> None:
        self._proxy = WebScopeProxy(
            store,
            cfg,
            target_id,
            host=host,
            port=port,
            allow_local_fixture_scope=allow_local_fixture_scope,
            dns_resolver=dns_resolver,
            upstream_transport=upstream_transport,
        )
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self.info: dict[str, Any] = {}

    @property
    def url(self) -> str:
        return self._proxy.url

    @property
    def ca_bundle(self) -> Path:
        raw = str(self.info.get("ca_bundle") or "").strip()
        return Path(raw) if raw else self._proxy.ca_bundle

    def start(self, *, timeout_s: float = 10.0) -> dict[str, Any]:
        ready = threading.Event()
        err_box: list[BaseException] = []
        loop = asyncio.new_event_loop()
        self._loop = loop

        def _runner() -> None:
            asyncio.set_event_loop(loop)
            try:
                self.info = loop.run_until_complete(self._proxy.start())
            except BaseException as exc:
                err_box.append(exc)
                ready.set()
                loop.close()
                return
            ready.set()
            try:
                loop.run_forever()
            finally:
                with contextlib.suppress(Exception):
                    loop.run_until_complete(self._proxy.stop())
                with contextlib.suppress(Exception):
                    loop.run_until_complete(loop.shutdown_asyncgens())
                loop.close()

        thread = threading.Thread(
            target=_runner,
            name=f"hb-stage0-proxy-{self._proxy.target_id}",
            daemon=True,
        )
        self._thread = thread
        thread.start()
        if not ready.wait(timeout=timeout_s):
            self.stop()
            raise RuntimeError(f"web_proxy_dead: timed out starting ephemeral scope proxy for {self._proxy.target_id}")
        if err_box:
            raise RuntimeError(
                f"web_proxy_dead: ephemeral scope proxy failed to start for {self._proxy.target_id}: {err_box[0]}"
            ) from err_box[0]
        return self.info

    def stop(self, *, timeout_s: float = 5.0) -> None:
        loop = self._loop
        thread = self._thread
        self._loop = None
        self._thread = None
        if loop is not None and not loop.is_closed():
            with contextlib.suppress(Exception):
                loop.call_soon_threadsafe(loop.stop)
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_s)


# --------------------------------------------------------------------------- WebScopeProxy
class WebScopeProxy:
    """Async local HTTP/HTTPS MITM forward proxy enforcing scope, SSRF, RPS/WAF, headers, and immutable flows."""

    def __init__(
        self,
        store: "HuntStore",
        cfg: "HackbotConfig",
        target_id: str,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        allow_local_fixture_scope: bool = False,
        dns_resolver: Callable[..., list[Any]] | None = None,
        upstream_transport: UpstreamTransportConfig | None = None,
        notifier: Callable[[str, dict[str, Any]], Any] | None = None,
        run_id: str | None = None,
        stream_idle_timeout_s: float = 30.0,
        reauth_coordinator: Any = None,
        require_proxy_auth: bool = False,
    ) -> None:
        from hackbot.core.notify import dispatch_webhooks
        from hackbot.gateway.server import RateAndWafGuard
        from hackbot.runtime.sessions import SessionReauthCoordinator

        self.store = store
        self.cfg = cfg
        self.target_id = target_id
        self.run_id = run_id
        self.require_proxy_auth = bool(require_proxy_auth)
        self.host = host
        self.requested_port = port
        self.allow_local_fixture_scope = allow_local_fixture_scope
        self.dns_resolver = dns_resolver
        self.upstream_transport: UpstreamTransportConfig = (
            upstream_transport if upstream_transport is not None else cfg.upstream_transport()
        )
        self.notifier: Callable[[str, dict[str, Any]], Any] = notifier or (
            lambda title, detail: dispatch_webhooks(cfg, title, detail, store=store)
        )
        self.stream_idle_timeout_s = max(0.05, float(stream_idle_timeout_s))
        self._reauth = reauth_coordinator if reauth_coordinator is not None else SessionReauthCoordinator(cfg)

        t = store.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        p = store.get_program(str(t["program_id"]))
        if p is None:
            raise KeyError(f"program for {target_id} not found")
        self.target = dict(t)
        self.program = dict(p)
        self._program_id = str(t["program_id"])
        self.shared_folder = Path(str(t["shared_folder"]))
        self.shared_folder.mkdir(parents=True, exist_ok=True)
        self.checker = ScopeChecker(
            str(p["scope_json"]),
            str(p["approved_scope_hash"]),
            anti_ai_status=str(p["anti_ai_status"]),
            allow_local_fixture=allow_local_fixture_scope,
        )
        self.required_headers: dict[str, str] = dict(safe_json_loads(self.program.get("required_headers_json"), {}) or {})
        self.program_max_rps = float(self.program.get("max_rps") or cfg.max_rps_per_host)
        self._config_reload_ttl: float = 2.0
        self._last_config_check: float = time.monotonic()
        self._loaded_updated_at: str = str(self.program.get("updated_at") or "")
        self._loaded_scope_hash: str = str(self.program.get("approved_scope_hash") or "")
        self._loaded_required_headers_json: str = str(self.program.get("required_headers_json") or "{}")
        self._loaded_max_rps: float = self.program_max_rps
        self._loaded_anti_ai_status: str = str(self.program.get("anti_ai_status") or "unknown").strip().lower()
        self.guard = RateAndWafGuard(cfg, store=self.store)
        self._auth_fail_streak: dict[tuple[str, str], int] = {}
        self._session_seen_updated: dict[tuple[str, str], str] = {}
        self._auth_fail_updated_at: dict[tuple[str, str], str] = {}
        self._repeat_err_window: dict[tuple[str, str, str, int, str], collections.deque[float]] = {}
        self._seen_signals: set[str] = set()
        self._path_baselines: dict[tuple[str, str, str, str, str], tuple[set[str], set[str]]] = {}
        self.ca = ProxyCA(proxy_ca_dir(cfg))
        self._server: asyncio.AbstractServer | None = None
        self._unix_server: asyncio.AbstractServer | None = None
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._ctl_server: asyncio.AbstractServer | None = None
        self._ctl_token: str = ""
        self.control_socket_path: Path = proxy_control_socket_path(cfg, target_id)
        self._ctl_token_path: Path = proxy_control_token_path(cfg, target_id)
        self._client: httpx.AsyncClient | None = None
        self.port: int = port
        self.socket_path: Path = proxy_socket_path(cfg, target_id)
        self._last_error: str | None = None
        self._stopped_at: str | None = None

    def is_alive(self) -> bool:
        """True only while both TCP and AF_UNIX proxy servers are actively bound and serving."""
        return (
            self._server is not None
            and self._server.is_serving()
            and bool(self._server.sockets)
            and self._unix_server is not None
            and self._unix_server.is_serving()
            and bool(self._unix_server.sockets)
            and self._client is not None
            and not self._client.is_closed
        )

    def diagnostic_state(self) -> dict[str, Any]:
        """Structured runtime diagnostics attached to `web_proxy_dead` logs and events."""
        return {
            "pid": os.getpid(),
            "port": int(self.port),
            "server_present": self._server is not None,
            "is_serving": bool(self._server is not None and self._server.is_serving()),
            "sockets_count": len(self._server.sockets) if (self._server is not None and self._server.sockets) else 0,
            "client_present": self._client is not None,
            "client_closed": bool(self._client is not None and self._client.is_closed),
            "active_connections": len(self._active_writers),
            "last_error": self._last_error,
            "stopped_at": self._stopped_at,
        }

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def ca_bundle(self) -> Path:
        return self.ca.bundle_path

    def env(self) -> dict[str, str]:
        return proxy_env_vars(self.url, self.ca_bundle, allow_local_fixture_scope=self.allow_local_fixture_scope)

    async def start(self) -> dict[str, Any]:
        if self.upstream_transport.upstream_proxy is not None:
            httpx_kwargs = build_httpx_kwargs(self.upstream_transport, always_ssl_context=True)
            self._client = httpx.AsyncClient(
                follow_redirects=False,
                timeout=httpx.Timeout(self.cfg.http_timeout_seconds),
                cookies=_NoOpCookieJar(),
                **httpx_kwargs,
            )
        else:
            self._client = httpx.AsyncClient(
                transport=create_pinned_async_transport(
                    verify=build_ssl_context(self.upstream_transport),
                    trust_env=False,
                    allow_local_fixture_scope=self.allow_local_fixture_scope,
                    dns_resolver=self.dns_resolver,
                ),
                follow_redirects=False,
                timeout=httpx.Timeout(self.cfg.http_timeout_seconds),
                cookies=_NoOpCookieJar(),
                trust_env=False,
            )
        self._server = await asyncio.start_server(self._handle_client, self.host, self.requested_port)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        # Bind host-only 0600 Unix control socket in 0700 `<var_dir>/run` (outside all bwrap sandbox mounts)
        # with a host-only 0600 random token so sandboxed agents can neither reach nor unfreeze WAF locks.
        ctl_dir = proxy_control_dir(self.cfg)
        ctl_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(ctl_dir, 0o700)
        with contextlib.suppress(OSError):
            self.control_socket_path.unlink(missing_ok=True)
        self._ctl_token = secrets.token_hex(24)
        self._ctl_token_path.write_text(self._ctl_token, encoding="utf-8")
        os.chmod(self._ctl_token_path, 0o600)
        ctl_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            ctl_raw = str(self.control_socket_path)
            if len(os.fsencode(ctl_raw)) >= 104 and hasattr(os, "O_DIRECTORY") and Path("/proc/self/fd").is_dir():
                dfd = os.open(str(self.control_socket_path.parent), os.O_RDONLY | os.O_DIRECTORY)
                try:
                    ctl_sock.bind(f"/proc/self/fd/{dfd}/{self.control_socket_path.name}")
                finally:
                    os.close(dfd)
            else:
                ctl_sock.bind(ctl_raw)
            os.chmod(self.control_socket_path, 0o600)
            ctl_sock.listen(64)
            ctl_sock.setblocking(False)
            self._ctl_server = await asyncio.start_unix_server(
                self._handle_control_client,
                sock=ctl_sock,
            )
        except Exception:
            ctl_sock.close()
            raise
        # Persist proxy metadata and AF_UNIX socket exclusively in host-owned `<var_dir>/proxies/` (0o700 dir)
        # and point `ca_bundle` at the host-owned CA bundle (`0o644`) outside all agent `writableRoots`.
        state_dir = proxy_state_dir(self.cfg)
        state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(state_dir, 0o700)
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            self.socket_path.unlink(missing_ok=True)
        self._unix_server = await asyncio.start_unix_server(self._handle_client, path=str(self.socket_path))
        os.chmod(self.socket_path, 0o600)
        state_file = proxy_state_path(self.cfg, self.target_id)
        upstream_summary = self.upstream_transport.safe_summary()
        info = {
            "ok": True,
            "target_id": self.target_id,
            "proxy_url": self.url,
            "proxy_socket": str(self.socket_path),
            "control_socket": str(self.control_socket_path),
            "pid": os.getpid(),
            "ca_cert": str(self.ca.cert_path),
            "ca_bundle": str(self.ca_bundle),
            "allow_local_fixture_scope": self.allow_local_fixture_scope,
            "upstream_transport": upstream_summary,
            "started_at": utc_now_iso(),
        }
        fd = os.open(state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(info, indent=2, sort_keys=True))
        os.chmod(state_file, 0o600)
        eff_host_rps = self.cfg.effective_host_rps(self.program_max_rps)
        self.store.append_event(
            "web_proxy_started",
            {
                "target_id": self.target_id,
                "proxy_url": self.url,
                "proxy_socket": str(self.socket_path),
                "control_socket": str(self.control_socket_path),
                "pid": os.getpid(),
                "program_max_rps": self.program_max_rps,
                "effective_host_rps": eff_host_rps,
                "vpn_mode": self.cfg.vpn_mode,
                "upstream_transport": upstream_summary,
            },
        )
        if self.program_max_rps > eff_host_rps + 1e-6:
            log.info(
                "web_proxy_rps_clamped target=%s program_max_rps=%.2f effective_host_rps=%.2f vpn_mode=%s",
                self.target_id,
                self.program_max_rps,
                eff_host_rps,
                self.cfg.vpn_mode,
            )
        if not self.upstream_transport.upstream_verify_tls:
            log.warning("web_proxy_insecure_tls target=%s upstream_verify_tls=False", self.target_id)
            self.store.append_event(
                "web_proxy_insecure_tls",
                {"target_id": self.target_id, "upstream_transport": upstream_summary},
            )
        log.info(
            "web_proxy_started target=%s url=%s socket=%s ctl=%s pid=%d upstream_proxy=%s",
            self.target_id,
            self.url,
            self.socket_path,
            self.control_socket_path,
            os.getpid(),
            upstream_summary["upstream_proxy"],
        )
        return info

    async def stop(self) -> None:
        was_running = self._server is not None or self._unix_server is not None or self._ctl_server is not None
        self._stopped_at = utc_now_iso()
        if self._ctl_server is not None:
            self._ctl_server.close()
            await self._ctl_server.wait_closed()
            self._ctl_server = None
        if self._server is not None:
            self._server.close()
            for w in list(self._active_writers):
                with contextlib.suppress(Exception):
                    w.close()
            await self._server.wait_closed()
            self._server = None
        if self._unix_server is not None:
            self._unix_server.close()
            await self._unix_server.wait_closed()
            self._unix_server = None
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        with contextlib.suppress(OSError):
            self.socket_path.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            self.control_socket_path.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            self._ctl_token_path.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            proxy_state_path(self.cfg, self.target_id).unlink(missing_ok=True)
        self.ca.cleanup()
        if was_running:
            log.info("web_proxy_stopped target=%s url=%s socket=%s", self.target_id, self.url, self.socket_path)

    def _maybe_reload_program_config(self, *, force: bool = False) -> bool:
        """Hot-reload scope, required headers, max_rps, and anti_ai_status from SQLite on a 2s TTL.

        Failure-safe: transient SQLite/parse errors log a warning and retain the last valid
        ScopeChecker, required_headers, and program_max_rps rather than failing open.
        """
        now = time.monotonic()
        if not force and (now - self._last_config_check) < self._config_reload_ttl:
            return False
        self._last_config_check = now
        try:
            p = self.store.get_program(self._program_id)
            if p is None:
                log.warning(
                    "web_proxy_config_reload_missing target=%s program=%s (retaining last valid config)",
                    self.target_id,
                    self._program_id,
                )
                return False
            new_updated_at = str(p["updated_at"] or "")
            new_scope_hash = str(p["approved_scope_hash"] or "")
            new_headers_json = str(p["required_headers_json"] or "{}")
            new_max_rps = float(p["max_rps"] or self.cfg.max_rps_per_host)
            new_anti_ai_status = str(p["anti_ai_status"] or "unknown").strip().lower()
            if (
                new_updated_at == self._loaded_updated_at
                and new_scope_hash == self._loaded_scope_hash
                and new_headers_json == self._loaded_required_headers_json
                and new_max_rps == self._loaded_max_rps
                and new_anti_ai_status == self._loaded_anti_ai_status
            ):
                return False
            new_checker = ScopeChecker(
                str(p["scope_json"]),
                new_scope_hash,
                anti_ai_status=new_anti_ai_status,
                allow_local_fixture=self.allow_local_fixture_scope,
            )
            parsed_hdrs = safe_json_loads(new_headers_json, {})
            if not isinstance(parsed_hdrs, dict):
                raise ValueError("required_headers_json must decode to an object")
            new_headers = {str(k): str(v) for k, v in parsed_hdrs.items()}
            new_program = dict(p)
            # Atomic swap after all new config objects are validated and constructed
            self.checker = new_checker
            self.required_headers = new_headers
            self.program_max_rps = new_max_rps
            self.program = new_program
            self._loaded_updated_at = new_updated_at
            self._loaded_scope_hash = new_scope_hash
            self._loaded_required_headers_json = new_headers_json
            self._loaded_max_rps = new_max_rps
            self._loaded_anti_ai_status = new_anti_ai_status
            log.info(
                "web_proxy_config_reloaded target=%s scope_hash=%s max_rps=%.2f anti_ai=%s",
                self.target_id,
                new_scope_hash[:12],
                new_max_rps,
                new_anti_ai_status,
            )
            return True
        except Exception as exc:
            log.warning(
                "web_proxy_config_reload_failed target=%s error=%s (retaining last valid config)",
                self.target_id,
                exc,
            )
            return False

    def _notify(self, title: str, payload: dict[str, Any]) -> None:
        try:
            self.notifier(title, payload)
        except Exception as exc:
            log.warning("proxy_notify_failed target=%s title=%s error=%s", self.target_id, title, exc)

    def _record_waf_freeze(self, host: str, status: int, *, reason: str) -> None:
        now_iso = utc_now_iso()
        expires_iso = utc_now_iso(self.cfg.waf_freeze_seconds)
        self.store.open_lockout(
            self.target_id,
            "waf_freeze",
            scope_key=host.lower(),
            reason=reason,
            started_at=now_iso,
            expires_at=expires_iso,
        )
        self.store.append_event("waf_freeze", {"target_id": self.target_id, "host": host, "status": status, "via": "proxy"})
        self._notify(
            "Hackbot WAF Cooldown Triggered",
            {
                "target_id": self.target_id,
                "host": host,
                "status": status,
                "freeze_s": self.cfg.waf_freeze_seconds,
                "source": "proxy",
            },
        )

    def _verify_control_peer(self, writer: asyncio.StreamWriter, token: str) -> tuple[bool, str]:
        if hasattr(socket, "SO_PEERCRED"):
            raw_sock = writer.get_extra_info("socket")
            if raw_sock is not None:
                try:
                    cred = raw_sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                    _pid, uid, _gid = struct.unpack("3i", cred)
                    if uid != os.getuid():
                        return False, "unauthorized: peer uid mismatch"
                except OSError:
                    pass
        if not self._ctl_token or not token or not hmac.compare_digest(token, self._ctl_token):
            return False, "unauthorized: host-only control token required"
        return True, "ok"

    async def _handle_control_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            req = safe_json_loads(line.decode("utf-8", errors="replace").strip(), None)
            if not isinstance(req, dict):
                reply: dict[str, Any] = {"ok": False, "error": "invalid JSON request"}
            else:
                ok_auth, auth_err = self._verify_control_peer(writer, str(req.get("token") or ""))
                if not ok_auth:
                    reply = {"ok": False, "error": auth_err}
                else:
                    cmd = str(req.get("cmd") or req.get("op") or "").strip().lower()
                    if cmd == "status":
                        reply = {
                            "ok": True,
                            "target_id": self.target_id,
                            "proxy_url": self.url,
                            "control_socket": str(self.control_socket_path),
                            "frozen_hosts": self.guard.frozen_hosts(),
                        }
                    elif cmd == "unfreeze":
                        host_raw = req.get("host")
                        norm_host = str(host_raw).strip().lower() if host_raw and str(host_raw).strip() else None
                        unfrozen = self.guard.unfreeze(norm_host)
                        if norm_host:
                            self.store.close_lockouts(
                                self.target_id,
                                kind="waf_freeze",
                                scope_key=norm_host,
                                cleared_by="operator",
                            )
                        else:
                            self.store.close_lockouts(
                                self.target_id,
                                kind="waf_freeze",
                                cleared_by="operator",
                            )
                        self.store.append_event(
                            "waf_unfrozen",
                            {"target_id": self.target_id, "hosts": unfrozen, "host_filter": norm_host, "via": "proxy_ctl"},
                        )
                        reply = {
                            "ok": True,
                            "target_id": self.target_id,
                            "unfrozen": unfrozen,
                            "frozen_hosts": self.guard.frozen_hosts(),
                        }
                    else:
                        reply = {"ok": False, "error": f"unknown control command: {cmd!r}"}
            writer.write((json.dumps(reply, sort_keys=True) + "\n").encode("utf-8"))
            await writer.drain()
        except Exception as exc:
            with contextlib.suppress(Exception):
                writer.write((json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n").encode("utf-8"))
                await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    def _check_scope_and_resolve(self, url: str, host_only: bool = False) -> tuple[bool, str, list[str]]:
        if not self.allow_local_fixture_scope:
            prog = self.store.get_program(str(self.target["program_id"]))
            cur_status = str(prog["anti_ai_status"]).strip().lower() if prog else "unknown"
            self.checker.anti_ai_status = cur_status
            if not is_anti_ai_eligible(cur_status):
                self.store.append_event(
                    "anti_ai_denied",
                    {
                        "target_id": self.target_id,
                        "url": url,
                        "anti_ai_status": cur_status,
                        "via": "proxy",
                    },
                )
                return False, f"anti_ai_denied: program anti_ai_status={cur_status!r} blocks active traffic (run `hb hq verify-policy {self.target_id} --status allowed|restricted`)", []
        if host_only:
            dec = self.checker.check_host((urlparse(url).hostname or "").lower())
        else:
            dec = self.checker.check_url(url)
        if not dec.allowed:
            self.store.append_event("scope_denied", {"target_id": self.target_id, "url": url, "reason": dec.reason, "via": "proxy"})
            return False, f"scope_denied: {dec.reason}", []
        target_host = (urlparse(url).hostname or "").strip().strip("[]")
        if is_metadata_or_link_local_host(target_host):
            reason = f"link-local/metadata host blocked: {target_host}"
            self.store.append_event("ssrf_denied", {"target_id": self.target_id, "url": url, "reason": reason, "via": "proxy"})
            return False, f"ssrf_denied: {reason}", []
        if not self.allow_local_fixture_scope:
            if self.upstream_transport.uses_remote_proxy_dns:
                if is_literal_private_or_metadata_host(target_host):
                    reason = f"literal private/metadata host blocked: {target_host}"
                    self.store.append_event("ssrf_denied", {"target_id": self.target_id, "url": url, "reason": reason, "via": "proxy"})
                    return False, f"ssrf_denied: {reason}", []
                proxy_hp = self.upstream_transport.proxy_host_port()
                if proxy_hp is not None:
                    proxy_host, proxy_port = proxy_hp
                    try:
                        if is_metadata_or_link_local_host(proxy_host):
                            raise OSError(f"upstream proxy host is link-local/metadata: {proxy_host}")
                        getaddr = self.dns_resolver or socket.getaddrinfo
                        infos = getaddr(proxy_host, proxy_port, type=socket.SOCK_STREAM)
                        if not infos:
                            raise OSError(f"DNS returned no addresses for upstream proxy host {proxy_host}")
                        for info in infos:
                            ip_str = str(info[4][0]).split("%", 1)[0]
                            if is_metadata_or_link_local_host(ip_str):
                                raise OSError(f"upstream proxy resolved to link-local/metadata IP {ip_str}")
                    except Exception as exc:
                        self.store.append_event("ssrf_denied", {"target_id": self.target_id, "url": url, "reason": str(exc), "via": "proxy"})
                        return False, f"ssrf_denied: {exc}", []
                return True, "ok", []
            try:
                ips = verify_resolved_host_public(url, resolver=self.dns_resolver)
            except Exception as exc:
                self.store.append_event("ssrf_denied", {"target_id": self.target_id, "url": url, "reason": str(exc), "via": "proxy"})
                return False, f"ssrf_denied: {exc}", []
            return True, "ok", ips
        return True, "ok", []

    def _check_scope_and_ssrf(self, url: str, host_only: bool = False) -> tuple[bool, str]:
        ok, err, _ips = self._check_scope_and_resolve(url, host_only=host_only)
        return ok, err

    def _resolve_run_id(
        self,
        incoming: list[tuple[str, str]],
        *,
        tunnel_run_id: str | None = None,
    ) -> tuple[str | None, str | None]:
        """Extract and verify `X-HB-Run-Id` or `Proxy-Authorization: Basic <run_id[:cap_token]>` against SQLite."""
        from hackbot.core.util import hash_cap_token

        raw_run_id: str | None = None
        raw_secret: str | None = None
        for k, v in incoming:
            low = k.lower()
            if low == "proxy-authorization":
                val = v.strip()
                if val.lower().startswith("basic "):
                    b64 = val[6:].strip()
                    try:
                        decoded = base64.b64decode(b64).decode("utf-8", errors="strict")
                    except Exception:
                        return None, "proxy_auth_invalid: malformed Proxy-Authorization"
                    if ":" in decoded:
                        u, pw = decoded.split(":", 1)
                        raw_run_id = u.strip() or None
                        raw_secret = pw.strip() or None
                    else:
                        raw_run_id = decoded.strip() or None
            elif low == "x-hb-run-id" and not raw_run_id:
                raw_run_id = v.strip() or None

        if not raw_run_id:
            return tunnel_run_id, None

        row = self.store.get_run(raw_run_id)
        if row is None or str(row["target_id"]) != self.target_id:
            return None, f"proxy_auth_denied: unknown or cross-target run_id {raw_run_id!r}"
        if raw_secret and row["cap_token_hash"] and hash_cap_token(raw_secret) != str(row["cap_token_hash"]):
            return None, f"proxy_auth_denied: invalid proxy credential for run_id {raw_run_id!r}"
        return raw_run_id, None

    def _merge_actor_and_required_headers(
        self,
        incoming: list[tuple[str, str]],
        *,
        run_id: str | None = None,
        preserve_ws_headers: bool = False,
    ) -> tuple[dict[str, str], str, str | None]:
        """Strip hop-by-hop + `X-HB-Actor` + `X-HB-Run-Id`, merge stored actor session if requested, and enforce safe-harbor headers."""
        actor = "direct"
        run_key = str(run_id or "")
        out: dict[str, str] = {}
        for k, v in incoming:
            low = k.lower()
            if low in ("host", "content-length", "x-hb-run-id"):
                continue
            if low in _HOP_BY_HOP:
                if preserve_ws_headers and low in ("connection", "upgrade"):
                    out[k] = v
                continue
            if low == "x-hb-actor":
                actor = v.strip() or "direct"
                continue
            if low == "x-hb-run-id":
                continue
            if low == "accept-encoding":
                if not preserve_ws_headers:
                    out["Accept-Encoding"] = _normalize_accept_encoding(v)
                continue
            out[k] = v
        if not preserve_ws_headers and not any(k.lower() == "accept-encoding" for k in out):
            out["Accept-Encoding"] = _SUPPORTED_ACCEPT_ENCODING

        # Explicit unauthenticated actor: strip any ambient auth/cookie headers.
        if actor.lower() == "unauth":
            actor = "unauth"
            for k in [hk for hk in out if hk.lower() in ("cookie", "authorization")]:
                out.pop(k, None)
        # Named actor session injection (`curl -H "X-HB-Actor: user_b" ...`)
        elif actor.lower() != "direct":
            try:
                actor = validate_actor_profile(actor)
            except ValueError as exc:
                return out, actor, f"invalid_actor_name: {exc}"
            sess = self.store.get_session(self.target_id, actor)
            if sess is None:
                has_manual_cred = any(k.lower() in ("cookie", "authorization") for k in out)
                if not has_manual_cred:
                    return (
                        out,
                        actor,
                        f"session_not_set: actor {actor!r} has no stored session; run `hb session import {actor} --from-flow <flow_id>` or `hb session set {actor} --cookies-stdin` first",
                    )
            else:
                if str(sess["status"] if "status" in sess.keys() else "valid") == "expired":
                    return out, actor, f"session_expired: actor {actor!r} session is expired"
                updated_at = str(sess["updated_at"] if "updated_at" in sess.keys() else "")
                streak_key = (run_key, actor)
                if self._session_seen_updated.get(streak_key) != updated_at:
                    self._auth_fail_streak[streak_key] = 0
                    self._session_seen_updated[streak_key] = updated_at
                    self._reauth.clear_actor_state(self.target_id, actor)
                stored_hdrs = dict(safe_json_loads(sess["headers_json"], {}) or {})
                stored_cookies = dict(safe_json_loads(sess["cookies_json"], {}) or {})
                existing_lower = {k.lower() for k in out}
                for hk, hv in stored_hdrs.items():
                    if str(hk).lower() == "cookie":
                        for ck, cv in _parse_cookie_header(str(hv)).items():
                            stored_cookies.setdefault(ck, cv)
                        continue
                    if str(hk).lower() not in existing_lower:
                        out[str(hk)] = str(hv)
                        existing_lower.add(str(hk).lower())
                if sess["jwt_raw"] and "authorization" not in existing_lower:
                    out["Authorization"] = f"Bearer {sess['jwt_raw']}"
                    existing_lower.add("authorization")
                if stored_cookies:
                    existing_cookie_key = next((k for k in out if k.lower() == "cookie"), None)
                    merged_cookies = _parse_cookie_header(out.pop(existing_cookie_key)) if existing_cookie_key else {}
                    # Chosen actor's stored cookies ALWAYS override any colliding ambient client cookie!
                    for ck, cv in stored_cookies.items():
                        merged_cookies[str(ck)] = str(cv)
                    out["Cookie"] = "; ".join(f"{ck}={cv}" for ck, cv in merged_cookies.items())

        # When no X-HB-Actor header is sent, infer principal from auth material if present so
        # script-managed credentials (e.g. helper scripts carrying Authorization/Cookie) are cleanly
        # attributed instead of lumped into `direct`.
        if actor.lower() == "direct":
            actor = self._infer_direct_actor(out)

        # Always enforce program safe-harbor headers (required_headers_json cannot be omitted or overridden).
        for rk, rv in self.required_headers.items():
            for existing in [k for k in out if k.lower() == rk.lower()]:
                out.pop(existing, None)
            out[rk] = str(rv)
        return out, actor, None

    # Mutating auth/registration/session endpoints mint credentials for arbitrary identities (e.g. testing
    # another user's login or signing up a throwaway account under X-HB-Actor: user_a). Never let their
    # Set-Cookie add/overwrite the named actor's stored SQLite session jar (preserves sliding-session
    # renewal on normal app routes while closing cross-actor session poisoning). Explicit logout /
    # session-DELETE responses (2xx/3xx) still apply `Max-Age=0` cookie deletions only.
    _AUTH_TRANSITION_PATH_RE = re.compile(
        r"(?:^|/)(?:login|log-in|signin|sign-in|signup|sign-up|register|registration|"
        r"logout|log-out|signout|sign-out|sessions?|accounts?|"
        r"auth(?:/(?:login|signin|signup|register|token|session))?|oauth/token)(?:/|$)",
        re.IGNORECASE,
    )
    _LOGOUT_PATH_RE = re.compile(r"(?:^|/)(?:logout|log-out|signout|sign-out)(?:/|$)", re.IGNORECASE)

    def _rotate_actor_cookies(
        self,
        actor: str,
        host: str,
        status: int,
        resp_headers: httpx.Headers,
        *,
        has_auth_override: bool,
        method: str = "GET",
        path_shape: str = "",
    ) -> None:
        """Persist per-actor `Set-Cookie` sliding-session updates and `Max-Age=0` deletions into SQLite.

        Strictly excludes `direct`, `unauth`, ephemeral `auth_*`, manual `auth_override` requests,
        5xx responses, and cookie additions/overwrites on mutating auth/login/signup/session endpoints
        (prevents cross-account rebinding while still honoring `Max-Age=0` deletions on explicit logout
        or `DELETE` session revocation).
        """
        if has_auth_override or actor in ("direct", "unauth") or actor.startswith("auth_") or status >= 500:
            return
        m_upper = method.upper()
        p_norm = path_shape or ""
        is_auth_transition = m_upper in ("POST", "PUT", "PATCH", "DELETE") and bool(
            self._AUTH_TRANSITION_PATH_RE.search(p_norm)
        )
        allow_delete_only = is_auth_transition and (200 <= status < 400) and (
            m_upper == "DELETE" or bool(self._LOGOUT_PATH_RE.search(p_norm))
        )
        if is_auth_transition and not allow_delete_only:
            return
        set_cookies = resp_headers.get_list("set-cookie")
        if not set_cookies:
            return
        sess_row = self.store.get_session(self.target_id, actor)
        if sess_row is None:
            return
        existing_status = str(sess_row["status"] if "status" in sess_row.keys() else "valid")
        if existing_status.lower() == "expired":
            return
        existing_cookies = dict(safe_json_loads(sess_row["cookies_json"], {}) or {})
        existing_headers = dict(safe_json_loads(sess_row["headers_json"], {}) or {})
        existing_jwt = str(sess_row["jwt_raw"]) if sess_row["jwt_raw"] else None
        existing_expires_at = str(sess_row["expires_at"]) if sess_row["expires_at"] else None

        from hackbot.runtime.sessions import apply_set_cookie_rotation

        updated_cookies, updated_names, deleted_names = apply_set_cookie_rotation(
            existing_cookies,
            set_cookies,
            request_host=host,
        )
        if allow_delete_only:
            if not deleted_names:
                return
            updated_cookies = {k: v for k, v in existing_cookies.items() if k not in set(deleted_names)}
            updated_names = []
        if not updated_names and not deleted_names:
            return
        self.store.save_session(
            self.target_id,
            actor,
            cookies=updated_cookies,
            headers=existing_headers,
            jwt_raw=existing_jwt,
            expires_at=existing_expires_at,
            status=existing_status,
            merge=False,
        )
        refreshed = self.store.get_session(self.target_id, actor)
        if refreshed is not None:
            refreshed_at = str(refreshed["updated_at"] or "")
            for rk_key in [k for k in self._session_seen_updated if k[1] == actor]:
                self._session_seen_updated[rk_key] = refreshed_at
            self._session_seen_updated[("", actor)] = refreshed_at
        self.store.append_event(
            "session_cookie_rotated",
            {
                "target_id": self.target_id,
                "actor": actor,
                "updated_cookie_names": updated_names,
                "deleted_cookie_names": deleted_names,
            },
        )

    def _infer_direct_actor(self, hdrs: dict[str, str]) -> str:
        """Attribute direct requests carrying auth headers/cookies to a matching stored actor or stable `auth_<hash8>`."""
        auth_val = ""
        cookie_val = ""
        extra_auth: list[tuple[str, str]] = []
        for k, v in hdrs.items():
            kl = k.lower()
            sv = v.strip()
            if not sv:
                continue
            if kl == "authorization":
                auth_val = sv
            elif kl == "cookie":
                cookie_val = sv
            elif kl in _EXTRA_AUTH_HEADERS:
                extra_auth.append((kl, sv))
        if not auth_val and not cookie_val and not extra_auth:
            return "direct"
        # First match against stored SQLite sessions for this target
        try:
            req_cookies = _parse_cookie_header(cookie_val) if cookie_val else {}
            req_bearer = auth_val[7:].strip() if auth_val.lower().startswith("bearer ") else ""
            extra_map = dict(extra_auth)
            for sess in self.store.list_sessions(self.target_id):
                profile = str(sess["actor_profile"])
                if req_bearer and sess["jwt_raw"] and str(sess["jwt_raw"]).strip() == req_bearer:
                    return profile
                sh = dict(safe_json_loads(sess["headers_json"], {}) or {})
                for hk, hv in sh.items():
                    hkl = str(hk).lower()
                    if hkl == "authorization" and auth_val and str(hv).strip() == auth_val:
                        return profile
                    if hkl in extra_map and str(hv).strip() == extra_map[hkl]:
                        return profile
                sc = dict(safe_json_loads(sess["cookies_json"], {}) or {})
                if sc and req_cookies and all(req_cookies.get(str(ck)) == str(cv) for ck, cv in sc.items()):
                    return profile
        except Exception:
            pass
        extra_str = "|".join(f"{k}={v}" for k, v in sorted(extra_auth))
        material = f"auth={auth_val}|cookie={cookie_val}|extra={extra_str}"
        return f"auth_{sha256_text(material)[:8]}"

    def _auto_register_inferred_actor(self, actor: str, hdrs: dict[str, str]) -> None:
        """Auto-save a 2xx-verified script-managed credential (`auth_<hash8>`) into SQLite `sessions`
        (capped at `_MAX_AUTO_INFERRED_SESSIONS`) so `hb session list`, `hb sweep --mode authz-matrix`,
        and AttackGraph auth-unknown resolution work even when agents use custom `api.py` helpers."""
        if not actor.startswith("auth_"):
            return
        try:
            if self.store.get_session(self.target_id, actor) is not None:
                return
            existing_auto = sum(
                1 for s in self.store.list_sessions(self.target_id) if str(s["actor_profile"]).startswith("auth_")
            )
            if existing_auto >= _MAX_AUTO_INFERRED_SESSIONS:
                return
            cookies: dict[str, str] = {}
            saved_hdrs: dict[str, str] = {}
            jwt_raw: str | None = None
            for k, v in hdrs.items():
                kl = k.lower()
                sv = v.strip()
                if not sv or is_placeholder(sv):
                    continue
                if kl == "cookie":
                    for ck, cv in _parse_cookie_header(sv).items():
                        if not is_placeholder(cv):
                            cookies[ck] = cv
                elif kl == "authorization":
                    tok_part = sv[7:].strip() if sv.lower().startswith("bearer ") else sv
                    if is_placeholder(tok_part):
                        continue
                    saved_hdrs["Authorization"] = sv
                    if sv.lower().startswith("bearer "):
                        jwt_raw = tok_part or None
                elif kl in _EXTRA_AUTH_HEADERS:
                    saved_hdrs[k] = sv
            if not cookies and not saved_hdrs and not jwt_raw:
                return
            self.store.save_session(
                self.target_id,
                actor,
                cookies=cookies,
                headers=saved_hdrs,
                jwt_raw=jwt_raw,
                status="valid",
            )
        except Exception:
            pass

    def _count_running_web_hunters(self) -> int:
        try:
            row = self.store.conn.execute(
                "SELECT COUNT(*) AS c FROM runs WHERE target_id = ? AND status = 'running' "
                "AND role IN ('cartographer', 'web_broad', 'web_deep', 'chainer')",
                (self.target_id,),
            ).fetchone()
            return int(row["c"]) if row is not None else 0
        except Exception:
            return 0

    def _should_challenge_connect_auth(self, connect_headers: list[tuple[str, str]]) -> bool:
        """Issue RFC 9110 `407 Proxy-Authenticate: Basic` on unauthenticated `CONNECT` when run attribution requires it.

        Browsers (Chromium/`agent-browser`) never send `Proxy-Authorization` preemptively on `CONNECT` until challenged
        with `407`. Challenging only when `require_proxy_auth=True` or when `>= 2` concurrent web hunters are active
        (so `_resolve_request_run_id` cannot disambiguate a single run) preserves zero-auth Stage 0 / host tools while
        giving multi-hunter Chromium sessions exact per-run attribution.
        """
        if self.require_proxy_auth:
            return True
        if self._count_running_web_hunters() >= 2:
            return True
        return False

    def _resolve_request_run_id(self, incoming: list[tuple[str, str]]) -> str | None:
        for k, v in incoming:
            if k.lower() == "x-hb-run-id":
                cand = v.strip()
                if cand:
                    try:
                        row = self.store.conn.execute(
                            "SELECT run_id FROM runs WHERE run_id = ? AND target_id = ?",
                            (cand, self.target_id),
                        ).fetchone()
                        if row is not None:
                            return str(row["run_id"])
                    except Exception:
                        pass
                    return None
        if self.run_id:
            return self.run_id
        try:
            rows = self.store.conn.execute(
                "SELECT run_id FROM runs WHERE target_id = ? AND status = 'running' "
                "AND role IN ('cartographer', 'web_broad', 'web_deep', 'chainer')",
                (self.target_id,),
            ).fetchall()
            if len(rows) == 1:
                return str(rows[0]["run_id"])
        except Exception:
            pass
        return None

    def _persist_flow(
        self,
        *,
        actor: str,
        method: str,
        url: str,
        req_headers: dict[str, str],
        req_body: bytes,
        status: int,
        resp_headers: dict[str, Any],
        resp_body: bytes,
        auth_override: bool = False,
        run_id: str | None = None,
        flow_id: str | None = None,
        extra_flow_fields: dict[str, Any] | None = None,
        unreliable: int = 0,
    ) -> tuple[str, list[str], dict[str, list[str]] | None]:
        from hackbot.surfaces.web import ops as web_ops

        def _maybe_b64(raw: bytes, content_type: str) -> str | None:
            if not raw:
                return None
            if b"\x00" in raw or web_ops.is_binary_response(content_type, raw):
                return base64.b64encode(raw).decode("ascii")
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                return base64.b64encode(raw).decode("ascii")
            return None

        body_text = resp_body.decode("utf-8", errors="replace")
        req_text = req_body.decode("utf-8", errors="replace") if req_body else None
        req_ct = web_ops._hdr_lookup(req_headers, "content-type") or ""
        ct = web_ops._hdr_lookup(resp_headers, "content-type") or ""
        req_b64 = _maybe_b64(req_body, req_ct)
        resp_b64 = _maybe_b64(resp_body, ct)
        pu = urlparse(url)
        is_binary = web_ops.is_binary_response(ct, resp_body)
        delta: dict[str, list[str]] | None = None
        req_path = pu.path or "/"
        if not is_binary and method.upper() == "GET" and 200 <= status < 300 and body_text.strip():
            exact_key = (str(run_id or ""), actor, (pu.hostname or "").lower(), "GET", req_path)
            cur_units, cur_links = web_ops.extract_semantic_units(body_text, ct)
            base = self._path_baselines.get(exact_key)
            if base is None:
                if len(self._path_baselines) < 512 and (cur_units or cur_links):
                    self._path_baselines[exact_key] = (
                        {tpl for tpl, _ in cur_units},
                        {tpl for tpl, _ in cur_links},
                    )
            else:
                delta = web_ops.compute_response_delta(base[0], base[1], cur_units, cur_links, mutate_baseline=True)
        extra_entities: dict[str, Any] = {}
        if auth_override:
            extra_entities["auth_override"] = True
        if delta:
            extra_entities["delta"] = delta
        flow_doc: dict[str, Any] = {
            "actor": actor,
            "run_id": run_id,
            "via": "web_proxy",
            "url": url,
            "method": method,
            "status": status,
            "content_type": ct,
            "request_headers": req_headers,
            "request_body": req_text,
            "response_headers": resp_headers,
            "response_body": body_text,
        }
        if req_b64 is not None:
            flow_doc["request_body_b64"] = req_b64
        if resp_b64 is not None:
            flow_doc["response_body_b64"] = resp_b64
        if extra_flow_fields:
            flow_doc.update(extra_flow_fields)
        persisted = web_ops.persist_observation(
            self.store,
            self.cfg.flows_dir,
            target_id=self.target_id,
            actor=actor,
            method=method,
            url=url,
            req_headers=req_headers,
            req_body=req_text,
            status=status,
            resp_headers=resp_headers,
            resp_body=body_text,
            content_type=ct,
            raw_resp_bytes=resp_body,
            flow_payload=flow_doc,
            extra_entities=extra_entities,
            unreliable=unreliable,
            stitch_workflow=True,
            flow_id=flow_id,
            run_id=run_id,
        )
        flow_id = str(persisted["flow_id"])
        auto_ids = persisted["auto_ids"]
        signals = list(persisted["signals"])
        obs = persisted["observation"]
        # Passively harvest resource IDs returned in named authenticated 2xx JSON responses into `actor_objects`
        # (excluding `unauth`, unattributed `direct`, manual `auth_override`, and ephemeral `auth_*` sessions) so `hb obj list` and `fk-graft` stay clean.
        if (
            auto_ids
            and not auth_override
            and 200 <= status < 300
            and actor
            and actor.lower() not in ("unauth", "direct")
            and not actor.lower().startswith("auth_")
        ):
            try:
                from hackbot.core.models import ActorObject

                existing_objs = self.store.list_actor_objects(self.target_id, actor=actor)
                if len(existing_objs) < 100:
                    seen_pairs = {(str(o["field_name"]), str(o["value"])) for o in existing_objs}
                    entity_hint = next(
                        (seg for seg in reversed((pu.path or "/").strip("/").split("/")) if seg and not seg.startswith("{")),
                        "resource",
                    )[:48]
                    added_here = 0
                    for item in auto_ids:
                        if added_here >= 6 or len(existing_objs) + added_here >= 100:
                            break
                        raw_field = str(item.get("field") or "id").split(".")[-1].split("[")[0].strip()
                        val = str(item.get("value") or "").strip()
                        if not raw_field or len(val) < 3 or val.lower() in ("true", "false", "null", "none"):
                            continue
                        if (raw_field, val) in seen_pairs:
                            continue
                        seen_pairs.add((raw_field, val))
                        self.store.insert_actor_object(
                            ActorObject(
                                obj_id=new_ulid("obj_"),
                                program_id=str(self.program["program_id"]),
                                target_id=self.target_id,
                                actor=actor,
                                entity_type=entity_hint,
                                field_name=raw_field,
                                value=val,
                                parent_org_id=None,
                                read_verify_flow_id=flow_id,
                                canary_token=None,
                                created_at=obs.ts,
                            )
                        )
                        added_here += 1
            except Exception:
                pass
        return flow_id, signals, delta

    async def _forward_http(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        url: str,
        headers: list[tuple[str, str]],
        body: bytes,
        *,
        tunnel_run_id: str | None = None,
        pre_resolved_pin: tuple[str, int, list[str]] | None = None,
    ) -> bool:
        """Enforce all 5 invariants and forward one HTTP/HTTPS request. Returns True to keep connection alive."""
        self._maybe_reload_program_config()
        run_id, auth_err = self._resolve_run_id(headers, tunnel_run_id=tunnel_run_id)
        if auth_err:
            writer.write(
                _build_json_response(
                    407,
                    "Proxy Authentication Required",
                    {"ok": False, "error": auth_err},
                    extra_headers={
                        "Proxy-Authenticate": 'Basic realm="hackbot"',
                        "X-HB-Proxy-Error": str(auth_err),
                    },
                )
            )
            await writer.drain()
            return False
        if run_id is None:
            run_id = self._resolve_request_run_id(headers)

        pu = urlparse(url)
        host = (pu.hostname or "").lower().rstrip(".")
        port = pu.port or (443 if pu.scheme == "https" else 80)
        if (
            pre_resolved_pin is not None
            and pre_resolved_pin[0] == host
            and pre_resolved_pin[1] == port
            and pre_resolved_pin[2]
        ):
            dec = self.checker.check_url(url)
            if not dec.allowed:
                self.store.append_event("scope_denied", {"target_id": self.target_id, "url": url, "reason": dec.reason, "via": "proxy"})
                ok, err, pinned_ips = False, f"scope_denied: {dec.reason}", []
            else:
                ok, err, pinned_ips = True, "ok", list(pre_resolved_pin[2])
        else:
            ok, err, pinned_ips = self._check_scope_and_resolve(url)
        if not ok:
            writer.write(
                _build_json_response(
                    403,
                    "Forbidden",
                    {"ok": False, "error": err, "url": url},
                    extra_headers={"X-HB-Proxy-Error": str(err)},
                )
            )
            await writer.drain()
            return False

        path_shape = canonical_path_shape(pu.path or "/")
        frozen = self.guard.frozen_remaining(host)
        if frozen > 0:
            writer.write(
                _build_json_response(
                    429,
                    "Too Many Requests",
                    {"ok": False, "error": f"waf_frozen ({frozen}s remaining)", "retry_after_s": frozen},
                    extra_headers={
                        "Retry-After": str(int(frozen)),
                        "X-HB-Proxy-Error": f"waf_frozen ({frozen}s remaining)",
                    },
                )
            )
            await writer.drain()
            return False

        # Smoothly pace requests to stay <= effective_host_rps (static/browser GET/HEAD uses a dedicated 8 RPS / burst-20 bucket; skips delay on local loopback fixtures).
        is_local = host in ("127.0.0.1", "localhost", "::1")
        if not is_local:
            from hackbot.gateway.server import is_static_asset_request

            static_req = is_static_asset_request(method, pu.path or "/")
            for _ in range(30):
                allowed, reason, wait_s = self.guard.check_and_consume(
                    host,
                    self.program_max_rps,
                    path_shape=path_shape,
                    is_static_asset=static_req,
                )
                if allowed:
                    break
                if reason in ("waf_frozen", "endpoint_rate_limited"):
                    writer.write(
                        _build_json_response(
                            429,
                            "Too Many Requests",
                            {"ok": False, "error": f"{reason} ({wait_s}s remaining)", "retry_after_s": wait_s},
                            extra_headers={
                                "Retry-After": str(max(1, int(wait_s))),
                                "X-HB-Proxy-Error": f"{reason} ({wait_s}s remaining)",
                            },
                        )
                    )
                    await writer.drain()
                    return False
                await asyncio.sleep(min(max(wait_s, 0.05), 1.5))

        fwd_headers, actor, sess_err = self._merge_actor_and_required_headers(headers, run_id=run_id)
        stripped_unauth_auth = actor == "unauth" and any(
            k.lower() in ("cookie", "authorization") for k, _ in headers
        )
        has_auth_override = (
            actor not in ("direct", "unauth")
            and not actor.startswith("auth_")
            and any(k.lower() == "authorization" for k, _ in headers)
        )
        if sess_err:
            err_status = 400 if sess_err.startswith("invalid_actor") else 401
            err_reason = "Bad Request" if err_status == 400 else "Unauthorized"
            writer.write(
                _build_json_response(
                    err_status,
                    err_reason,
                    {"ok": False, "error": sess_err},
                    extra_headers={"X-HB-Proxy-Error": str(sess_err)},
                )
            )
            await writer.drain()
            return False

        assert self._client is not None
        stream_timeout = httpx.Timeout(
            connect=self.cfg.http_timeout_seconds,
            read=max(self.cfg.http_timeout_seconds, self.stream_idle_timeout_s),
            write=self.cfg.http_timeout_seconds,
            pool=self.cfg.http_timeout_seconds,
        )
        pin_map = {(host, port): pinned_ips} if pinned_ips else None
        try:
            with pinned_dns_context(pin_map):
                async with self._client.stream(
                    method,
                    url,
                    headers=fwd_headers,
                    content=body if body else None,
                    timeout=stream_timeout,
                ) as resp:
                    status = int(resp.status_code)
                    ct_lower = (resp.headers.get("content-type") or "").lower()
                    if "text/event-stream" in ct_lower:
                        flow_id = new_ulid("flow_")
                        sse_out_lines = [f"HTTP/1.1 {status} {resp.reason_phrase or 'OK'}"]
                        resp_hdrs: dict[str, str] = {}
                        for raw_k, raw_v in resp.headers.raw:
                            k = raw_k.decode("iso-8859-1", errors="replace")
                            v = raw_v.decode("iso-8859-1", errors="replace")
                            low = k.lower()
                            if low in _HOP_BY_HOP or low in ("content-length", "content-encoding"):
                                continue
                            sse_out_lines.append(f"{k}: {v}")
                            resp_hdrs[k] = v
                        sse_out_lines.append(f"X-HB-Flow-Id: {flow_id}")
                        if stripped_unauth_auth:
                            sse_out_lines.append("X-HB-Note: stripped_manual_auth_for_unauth_actor")
                        sse_out_lines.append("Transfer-Encoding: chunked")
                        sse_out_lines.append("Connection: close")
                        writer.write(("\r\n".join(sse_out_lines) + "\r\n\r\n").encode("iso-8859-1"))
                        await writer.drain()

                        captured_chunks: list[bytes] = []
                        captured_len = 0
                        ait = resp.aiter_bytes().__aiter__()
                        try:
                            while True:
                                try:
                                    chunk = await asyncio.wait_for(ait.__anext__(), timeout=self.stream_idle_timeout_s)
                                except (StopAsyncIteration, asyncio.TimeoutError):
                                    break
                                if not chunk:
                                    continue
                                if captured_len < _MAX_BODY_BYTES:
                                    remain = _MAX_BODY_BYTES - captured_len
                                    captured_chunks.append(chunk[:remain])
                                    captured_len += min(len(chunk), remain)
                                try:
                                    writer.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                                    await writer.drain()
                                except (ConnectionError, BrokenPipeError, asyncio.CancelledError):
                                    break
                        finally:
                            with contextlib.suppress(ConnectionError, BrokenPipeError, OSError):
                                writer.write(b"0\r\n\r\n")
                                await writer.drain()

                        sse_body = b"".join(captured_chunks)[:_MAX_BODY_BYTES]
                        self._rotate_actor_cookies(
                            actor,
                            host,
                            status,
                            resp.headers,
                            has_auth_override=has_auth_override,
                            method=method,
                            path_shape=path_shape,
                        )
                        if actor.startswith("auth_") and 200 <= status < 300:
                            self._auto_register_inferred_actor(actor, fwd_headers)
                        self._persist_flow(
                            actor=actor,
                            method=method,
                            url=url,
                            req_headers=fwd_headers,
                            req_body=body,
                            status=status,
                            resp_headers=resp_hdrs,
                            resp_body=sse_body,
                            auth_override=has_auth_override,
                            run_id=run_id,
                            flow_id=flow_id,
                        )
                        return False

                    raw_content = await resp.aread()
                    resp_headers_obj = resp.headers
                    reason_phrase = resp.reason_phrase or "OK"
        except Exception as exc:
            err_detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            log.warning("upstream_error target=%s method=%s url=%s error=%s", self.target_id, method, url, err_detail)
            err_payload = {"ok": False, "error": f"upstream_error: {err_detail}"}
            err_bytes = json.dumps(err_payload, ensure_ascii=True).encode("utf-8")
            err_flow_id: str | None = None
            try:
                err_flow_id, _, _ = self._persist_flow(
                    actor=actor,
                    method=method,
                    url=url,
                    req_headers=fwd_headers,
                    req_body=body,
                    status=502,
                    resp_headers={"Content-Type": "application/json", "X-HB-Proxy-Error": f"upstream_error: {err_detail}"},
                    resp_body=err_bytes,
                    auth_override=has_auth_override,
                    run_id=run_id,
                    extra_flow_fields={"upstream_error": err_detail},
                    unreliable=1,
                )
            except Exception:
                err_flow_id = None
            extra_err_hdrs = {"X-HB-Proxy-Error": f"upstream_error: {err_detail}"}
            if err_flow_id:
                extra_err_hdrs["X-HB-Flow-Id"] = err_flow_id
            writer.write(_build_json_response(502, "Bad Gateway", err_payload, extra_headers=extra_err_hdrs))
            await writer.drain()
            return False

        orig_ce = resp_headers_obj.get("content-encoding", "").strip()
        resp_body, decoded_ok = _ensure_decoded_body(raw_content[:_MAX_BODY_BYTES], orig_ce)
        resp_hdrs: dict[str, str | list[str]] = {}
        hdr_keys_by_low: dict[str, str] = {}
        for k, v in resp_headers_obj.multi_items():
            low = k.lower()
            if decoded_ok and low in ("content-encoding", "transfer-encoding"):
                continue
            existing_key = hdr_keys_by_low.get(low)
            if existing_key is None:
                hdr_keys_by_low[low] = k
                resp_hdrs[k] = v
            else:
                cur = resp_hdrs[existing_key]
                if isinstance(cur, list):
                    cur.append(v)
                else:
                    resp_hdrs[existing_key] = [cur, v]
        if orig_ce and decoded_ok:
            resp_hdrs["X-HB-Upstream-Content-Encoding"] = orig_ce

        # Feed RateAndWafGuard (triggers 900s waf_freeze on WAF signatures or >=4 distinct 429 paths in 60s; AIMD halves host RPS on plain 429)
        from hackbot.core.models import Fact
        from hackbot.gateway.server import classify_rate_or_waf

        def _record_proxy_waf_fact(waf_status: int) -> None:
            self.store.insert_fact(
                Fact(
                    fact_id=new_ulid("fact_"),
                    program_id=str(self.program["program_id"]),
                    target_id=self.target_id,
                    fact_kind="waf",
                    summary=(
                        f"HTTP {waf_status} rate/WAF block on {host} (proxy); "
                        f"host frozen for {self.cfg.waf_freeze_seconds}s"
                    ),
                    created_at=utc_now_iso(),
                    run_id=run_id,
                )
            )

        is_waf = False
        rate_waf = classify_rate_or_waf(status, resp_body.decode("utf-8", errors="replace"), resp_hdrs)
        if rate_waf == "waf_freeze":
            is_waf = True
            self.guard.trigger_waf_freeze(host, target_id=self.target_id, status=status, source="proxy")
            _record_proxy_waf_fact(status)
            self._record_waf_freeze(host, status, reason=f"HTTP {status} WAF block on {host} ({path_shape})")
        elif rate_waf == "endpoint_429":
            ra_raw = resp_headers_obj.get("retry-after", "").strip()
            ep_cooldown = 60.0
            if ra_raw.isdigit():
                ep_cooldown = max(1.0, min(60.0, float(int(ra_raw))))
            ep_outcome, _until = self.guard.trigger_endpoint_429(
                host,
                path_shape,
                cooldown_s=ep_cooldown,
                target_id=self.target_id,
                status=status,
                source="proxy",
            )
            if ep_outcome == "waf_freeze":
                is_waf = True
                _record_proxy_waf_fact(status)
                self._record_waf_freeze(host, status, reason=f"HTTP {status} multi-endpoint 429 escalation on {host} ({path_shape})")
            else:
                self.store.append_event(
                    "endpoint_429_cooldown",
                    {
                        "target_id": self.target_id,
                        "host": host,
                        "path_shape": path_shape,
                        "status": status,
                        "via": "proxy",
                    },
                )
        else:
            self.guard.record_clean_response(host)

        # Per-actor Set-Cookie sliding-session rotation (strictly excludes direct/unauth/auth_*/auth_override/auth-mint).
        self._rotate_actor_cookies(
            actor,
            host,
            status,
            resp_headers_obj,
            has_auth_override=has_auth_override,
            method=method,
            path_shape=path_shape,
        )

        # Only trip `session_expired` when >= 3 consecutive 401/login-redirects occur on paths where
        # this actor's own stored session (never a manual Authorization override) previously succeeded (2xx),
        # so multi-auth realms and manual JWT probes never brick a valid stored session.
        if not has_auth_override and actor not in ("direct", "unauth") and not actor.startswith("auth_"):
            sess_row = self.store.get_session(self.target_id, actor)
            sess_updated = str(sess_row["updated_at"] or "") if sess_row is not None else ""
            streak_key = (str(run_id or ""), actor)
            if not hasattr(self, "_auth_fail_updated_at"):
                self._auth_fail_updated_at = {}
            if sess_updated and self._auth_fail_updated_at.get(streak_key) not in (None, sess_updated):
                self._auth_fail_streak[streak_key] = 0
            loc = resp_headers_obj.get("location", "")
            is_auth_fail = status == 401 or (status in (301, 302, 303, 307, 308) and "/login" in loc.lower())
            if is_auth_fail:
                prior_ok = self.store.conn.execute(
                    "SELECT 1 FROM observations WHERE target_id = ? AND LOWER(actor_profile) = LOWER(?) "
                    "AND path_shape = ? AND status BETWEEN 200 AND 299 "
                    "AND entities_json NOT LIKE '%\"auth_override\": true%' LIMIT 1",
                    (self.target_id, actor, path_shape),
                ).fetchone()
                if prior_ok is not None:
                    self._auth_fail_updated_at[streak_key] = sess_updated
                    streak = self._auth_fail_streak.get(streak_key, 0) + 1
                    self._auth_fail_streak[streak_key] = streak
                    if streak >= 3:
                        from hackbot.runtime.sessions import handle_session_expired

                        def _clear_proxy_streak(_tid: str, act: str) -> None:
                            for k in [key for key in self._auth_fail_streak if key[1] == act]:
                                self._auth_fail_streak[k] = 0
                            self._auth_fail_streak[streak_key] = 0
                            for k in [key for key in self._auth_fail_updated_at if key[1] == act]:
                                self._auth_fail_updated_at.pop(k, None)

                        await asyncio.to_thread(
                            handle_session_expired,
                            self.store,
                            self.cfg,
                            self.target_id,
                            actor,
                            streak=streak,
                            via="proxy",
                            status=status,
                            path_shape=path_shape,
                            reauth_coordinator=self._reauth,
                            clear_streak_cb=_clear_proxy_streak,
                            notifier=self._notify,
                        )
            elif 200 <= status < 400:
                self._auth_fail_streak[streak_key] = 0
                self._auth_fail_updated_at.pop(streak_key, None)
        elif actor.startswith("auth_") and 200 <= status < 300:
            self._auto_register_inferred_actor(actor, fwd_headers)

        flow_id, markers, delta = self._persist_flow(
            actor=actor,
            method=method,
            url=url,
            req_headers=fwd_headers,
            req_body=body,
            status=status,
            resp_headers=resp_hdrs,
            resp_body=resp_body,
            auth_override=has_auth_override,
            run_id=run_id,
            unreliable=1 if (is_waf or status == 429) else 0,
        )

        # Build clean HTTP/1.1 response back to caller, stamping immutable X-HB-Flow-Id, high-signal markers & semantic deltas!
        extra_out: list[tuple[str, str]] = [("X-HB-Flow-Id", flow_id)]
        if stripped_unauth_auth:
            extra_out.append(("X-HB-Note", "stripped_manual_auth_for_unauth_actor"))
        if markers:
            extra_out.append(("X-HB-Signals", ", ".join(markers[:4])))
            # Preserve Turn 56 noise guard: SAME_BODY_AS_OWNER is a low-precision informational hint
            # (fires on identical public/error pages across actors) and must not spam X-HB-New-Signal.
            new_markers = [
                m
                for m in markers
                if not m.startswith("SAME_BODY_AS_OWNER:") and m not in self._seen_signals
            ]
            if new_markers:
                self._seen_signals.update(new_markers)
                extra_out.append(("X-HB-New-Signal", ", ".join(new_markers[:3])))
        if delta:
            from hackbot.surfaces.web import ops as web_ops

            d_parts: list[str] = []
            if delta.get("new_links"):
                d_parts.append("links=" + ",".join(delta["new_links"][:4]))
            if delta.get("new_lines"):
                d_parts.append("lines=" + " | ".join(delta["new_lines"][:3]))
            delta_hdr = web_ops.sanitize_http_header_value(" ; ".join(d_parts), max_len=300)
            if delta_hdr:
                extra_out.append(("X-HB-Delta", delta_hdr))
        if status in (401, 403, 405, 422):
            body_hash = sha256_text(resp_body.decode("utf-8", errors="replace"))
            now_m = time.monotonic()
            adv_key = (host, method, path_shape, status, body_hash)
            dq = self._repeat_err_window.setdefault(adv_key, collections.deque())
            dq.append(now_m)
            while dq and (now_m - dq[0]) > 180.0:
                dq.popleft()
            if len(self._repeat_err_window) > 512:
                stale = [k for k, v in self._repeat_err_window.items() if not v or (now_m - v[-1]) > 180.0]
                for k in stale:
                    self._repeat_err_window.pop(k, None)
            if len(dq) >= 25:
                extra_out.append(("X-HB-Advisory", f"repeated_4xx_body; count={len(dq)}; gate_unchanged"))
        if status in (301, 302, 303, 307, 308) and resp_headers_obj.get("location"):
            next_url = urljoin(url, resp_headers_obj["location"])
            if not self.checker.check_url(next_url).allowed:
                extra_out.append(("X-HB-Redirect-Out-Of-Scope", next_url))

        out_lines = [f"HTTP/1.1 {status} {reason_phrase}"]
        for raw_k, raw_v in resp_headers_obj.raw:
            k = raw_k.decode("iso-8859-1", errors="replace")
            v = raw_v.decode("iso-8859-1", errors="replace")
            low = k.lower()
            if low in _HOP_BY_HOP or low == "content-length":
                continue
            if decoded_ok and low == "content-encoding":
                continue
            out_lines.append(f"{k}: {v}")
        from hackbot.surfaces.web import ops as web_ops

        for k, v in extra_out:
            safe_v = web_ops.sanitize_http_header_value(str(v), max_len=512)
            if safe_v:
                out_lines.append(f"{k}: {safe_v}")
        client_wants_close = any(
            k.lower() in ("connection", "proxy-connection") and "close" in v.lower()
            for k, v in headers
        )
        out_lines.append(f"Content-Length: {len(resp_body)}")
        out_lines.append("Connection: close" if client_wants_close else "Connection: keep-alive")
        writer.write(("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1") + resp_body)
        await writer.drain()
        return not client_wants_close

    async def _forward_websocket(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        url: str,
        headers: list[tuple[str, str]],
        *,
        is_tls_upstream: bool,
        tunnel_run_id: str | None = None,
        pre_resolved_pin: tuple[str, int, list[str]] | None = None,
    ) -> None:
        """Enforce scope/SSRF/RPS/WAF/actor/safe-harbor guards, dial upstream, and relay RFC 6455 frames."""
        run_id, auth_err = self._resolve_run_id(headers, tunnel_run_id=tunnel_run_id)
        if auth_err:
            writer.write(
                _build_json_response(
                    407,
                    "Proxy Authentication Required",
                    {"ok": False, "error": auth_err, "url": url},
                    extra_headers={
                        "Proxy-Authenticate": 'Basic realm="hackbot"',
                        "X-HB-Proxy-Error": str(auth_err),
                    },
                )
            )
            await writer.drain()
            return
        if run_id is None:
            run_id = self._resolve_request_run_id(headers)
        pu = urlparse(url)
        ws_scheme = "wss" if is_tls_upstream else "ws"
        host = (pu.hostname or "").lower()
        port = pu.port or (443 if is_tls_upstream else 80)
        default_port = 443 if is_tls_upstream else 80
        authority = f"{host}:{port}" if port != default_port else host
        path_and_query = (pu.path or "/") + (f"?{pu.query}" if pu.query else "")
        ws_url = f"{ws_scheme}://{authority}{path_and_query}"

        ws_ips: list[str] = []
        if (
            pre_resolved_pin is not None
            and pre_resolved_pin[0] == host.lower().rstrip(".")
            and pre_resolved_pin[1] == port
        ):
            dec = self.checker.check_url(ws_url)
            if not dec.allowed:
                self.store.append_event("scope_denied", {"target_id": self.target_id, "url": ws_url, "reason": dec.reason, "via": "proxy"})
                ok, err = False, f"scope_denied: {dec.reason}"
            else:
                ok, err, ws_ips = True, "ok", list(pre_resolved_pin[2])
        else:
            ok, err, ws_ips = self._check_scope_and_resolve(ws_url)
        if not ok:
            writer.write(
                _build_json_response(
                    403,
                    "Forbidden",
                    {"ok": False, "error": err, "url": ws_url},
                    extra_headers={"X-HB-Proxy-Error": str(err)},
                )
            )
            await writer.drain()
            return

        path_shape = canonical_path_shape(pu.path or "/")
        frozen = self.guard.frozen_remaining(host)
        if frozen > 0:
            writer.write(
                _build_json_response(
                    429,
                    "Too Many Requests",
                    {"ok": False, "error": f"waf_frozen ({frozen}s remaining)", "retry_after_s": frozen},
                    extra_headers={
                        "Retry-After": str(int(frozen)),
                        "X-HB-Proxy-Error": f"waf_frozen ({frozen}s remaining)",
                    },
                )
            )
            await writer.drain()
            return

        is_local = host in ("127.0.0.1", "localhost", "::1")
        if not is_local:
            for _ in range(30):
                allowed, reason, wait_s = self.guard.check_and_consume(host, self.program_max_rps, path_shape=path_shape)
                if allowed:
                    break
                if reason in ("waf_frozen", "endpoint_rate_limited"):
                    writer.write(
                        _build_json_response(
                            429,
                            "Too Many Requests",
                            {"ok": False, "error": f"{reason} ({wait_s}s remaining)", "retry_after_s": wait_s},
                            extra_headers={
                                "Retry-After": str(max(1, int(wait_s))),
                                "X-HB-Proxy-Error": f"{reason} ({wait_s}s remaining)",
                            },
                        )
                    )
                    await writer.drain()
                    return
                await asyncio.sleep(min(max(wait_s, 0.05), 1.5))

        fwd_headers, actor, sess_err = self._merge_actor_and_required_headers(
            headers, run_id=run_id, preserve_ws_headers=True
        )
        has_auth_override = (
            actor not in ("direct", "unauth")
            and not actor.startswith("auth_")
            and any(k.lower() == "authorization" for k, _ in headers)
        )
        if sess_err:
            err_status = 400 if sess_err.startswith("invalid_actor") else 401
            err_reason = "Bad Request" if err_status == 400 else "Unauthorized"
            writer.write(
                _build_json_response(
                    err_status,
                    err_reason,
                    {"ok": False, "error": sess_err},
                    extra_headers={"X-HB-Proxy-Error": str(sess_err)},
                )
            )
            await writer.drain()
            return

        up_ssl: ssl.SSLContext | None = None
        if is_tls_upstream:
            up_ssl = build_ssl_context(self.upstream_transport)

        dial_host = ws_ips[0] if ws_ips else host
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    dial_host,
                    port,
                    ssl=up_ssl,
                    server_hostname=host if up_ssl is not None else None,
                ),
                timeout=self.cfg.http_timeout_seconds,
            )
        except Exception as exc:
            err_detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            log.warning("ws_upstream_error target=%s url=%s error=%s", self.target_id, ws_url, err_detail)
            writer.write(_build_json_response(502, "Bad Gateway", {"ok": False, "error": f"upstream_error: {err_detail}"}))
            await writer.drain()
            return

        try:
            req_lines = [f"GET {path_and_query} HTTP/1.1", f"Host: {authority}"]
            for k, v in fwd_headers.items():
                # Strip permessage-deflate negotiation so relayed RFC 6455 frames remain uncompressed & inspectable.
                if k.lower() == "sec-websocket-extensions":
                    continue
                req_lines.append(f"{k}: {v}")
            up_writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("iso-8859-1"))
            await up_writer.drain()

            head = await _read_http_response_head(up_reader, timeout_s=self.cfg.http_timeout_seconds)
            if head is None:
                writer.write(_build_json_response(502, "Bad Gateway", {"ok": False, "error": "upstream_ws_handshake_eof"}))
                await writer.drain()
                return
            _ver, status, reason, resp_hdr_list = head
            resp_hdrs: dict[str, str] = {k: v for k, v in resp_hdr_list}
            flow_id = new_ulid("flow_")

            if status != 101:
                cl = 0
                for k, v in resp_hdr_list:
                    if k.lower() == "content-length" and v.isdigit():
                        cl = min(_MAX_BODY_BYTES, int(v))
                        break
                err_body = b""
                if cl > 0:
                    with contextlib.suppress(Exception):
                        err_body = await asyncio.wait_for(up_reader.readexactly(cl), timeout=5.0)
                self._persist_flow(
                    actor=actor,
                    method="GET",
                    url=ws_url,
                    req_headers=fwd_headers,
                    req_body=b"",
                    status=status,
                    resp_headers=resp_hdrs,
                    resp_body=err_body,
                    auth_override=has_auth_override,
                    run_id=run_id,
                    flow_id=flow_id,
                )
                out_lines = [f"HTTP/1.1 {status} {reason or 'Error'}"]
                for k, v in resp_hdr_list:
                    if k.lower() == "content-length":
                        continue
                    out_lines.append(f"{k}: {v}")
                out_lines.append(f"X-HB-Flow-Id: {flow_id}")
                out_lines.append(f"Content-Length: {len(err_body)}")
                out_lines.append("Connection: close")
                writer.write(("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1") + err_body)
                await writer.drain()
                return

            if actor.startswith("auth_"):
                self._auto_register_inferred_actor(actor, fwd_headers)

            # Relay 101 Switching Protocols response with immutable X-HB-Flow-Id
            out_lines = [f"HTTP/1.1 101 {reason or 'Switching Protocols'}"]
            for k, v in resp_hdr_list:
                out_lines.append(f"{k}: {v}")
            out_lines.append(f"X-HB-Flow-Id: {flow_id}")
            writer.write(("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1"))
            await writer.drain()

            frames: list[dict[str, Any]] = []
            transcript_lines: list[str] = []
            captured_bytes = 0

            def _record_frame(direction: str, frame: WsFrame) -> None:
                nonlocal captured_bytes
                opcode_name = frame.opcode.name.lower()
                raw_data = bytes(frame.data)
                entry: dict[str, Any] = {
                    "direction": direction,
                    "opcode": opcode_name,
                    "fin": bool(frame.fin),
                    "size": len(raw_data),
                    "ts": utc_now_iso(),
                }
                if frame.opcode == WsOpcode.TEXT:
                    txt = raw_data.decode("utf-8", errors="replace")
                    if captured_bytes + len(raw_data) <= _MAX_BODY_BYTES:
                        entry["data"] = txt
                        transcript_lines.append(txt)
                        captured_bytes += len(raw_data)
                    else:
                        entry["truncated"] = True
                elif frame.opcode == WsOpcode.BINARY:
                    b64 = base64.b64encode(raw_data).decode("ascii")
                    if captured_bytes + len(b64) <= _MAX_BODY_BYTES:
                        entry["data_b64"] = b64
                        transcript_lines.append(f"[binary:{len(raw_data)}b] {b64}")
                        captured_bytes += len(b64)
                    else:
                        entry["truncated"] = True
                elif frame.opcode == WsOpcode.CONT:
                    txt = raw_data.decode("utf-8", errors="replace")
                    if captured_bytes + len(raw_data) <= _MAX_BODY_BYTES:
                        entry["data"] = txt
                        transcript_lines.append(txt)
                        captured_bytes += len(raw_data)
                elif frame.opcode == WsOpcode.CLOSE and len(raw_data) >= 2:
                    entry["code"] = int.from_bytes(raw_data[:2], "big")
                    if len(raw_data) > 2:
                        entry["reason"] = raw_data[2:].decode("utf-8", errors="replace")
                if len(frames) < 4096:
                    frames.append(entry)

            async def _pump(
                src: asyncio.StreamReader,
                dst: asyncio.StreamWriter,
                *,
                direction: str,
                in_mask: bool,
                out_mask: bool,
            ) -> None:
                while True:
                    frame = await _read_ws_frame(src, mask=in_mask, timeout_s=self.stream_idle_timeout_s)
                    if frame is None:
                        break
                    _record_frame(direction, frame)
                    try:
                        dst.write(frame.serialize(mask=out_mask))
                        await dst.drain()
                    except (ConnectionError, BrokenPipeError, OSError):
                        break
                    if frame.opcode == WsOpcode.CLOSE:
                        break

            c2s = asyncio.create_task(
                _pump(reader, up_writer, direction="c2s", in_mask=True, out_mask=True)
            )
            s2c = asyncio.create_task(
                _pump(up_reader, writer, direction="s2c", in_mask=False, out_mask=False)
            )
            try:
                done, pending = await asyncio.wait({c2s, s2c}, return_when=asyncio.FIRST_COMPLETED)
                if pending:
                    # Allow brief grace window for peer close-handshake frame before cancelling.
                    await asyncio.wait(pending, timeout=0.5)
            finally:
                # Also runs when this handler itself is cancelled (proxy stop): never orphan a pump holding sockets.
                for task in (c2s, s2c):
                    if not task.done():
                        task.cancel()
                        with contextlib.suppress(asyncio.CancelledError, Exception):
                            await task
            for task in done:
                with contextlib.suppress(Exception):
                    task.result()

            if not any(k.lower() == "content-type" for k in resp_hdrs):
                resp_hdrs["Content-Type"] = "application/websocket"
            transcript_bytes = "\n".join(transcript_lines).encode("utf-8", errors="replace")[:_MAX_BODY_BYTES]
            self._persist_flow(
                actor=actor,
                method="GET",
                url=ws_url,
                req_headers=fwd_headers,
                req_body=b"",
                status=101,
                resp_headers=resp_hdrs,
                resp_body=transcript_bytes,
                auth_override=has_auth_override,
                run_id=run_id,
                flow_id=flow_id,
                extra_flow_fields={"ws_frames": frames},
            )
        finally:
            with contextlib.suppress(Exception):
                up_writer.close()
                await up_writer.wait_closed()

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
        connect_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        tunnel_run_id, auth_err = self._resolve_run_id(connect_headers or [])
        if auth_err:
            writer.write(
                _build_json_response(
                    407,
                    "Proxy Authentication Required",
                    {"ok": False, "error": auth_err},
                    extra_headers={
                        "Proxy-Authenticate": 'Basic realm="hackbot"',
                        "X-HB-Proxy-Error": str(auth_err),
                    },
                )
            )
            await writer.drain()
            return
        if tunnel_run_id is None and self._should_challenge_connect_auth(connect_headers or []):
            writer.write(
                _build_json_response(
                    407,
                    "Proxy Authentication Required",
                    {"ok": False, "error": "proxy_auth_required: authenticate CONNECT with run_id:cap_token"},
                    extra_headers={
                        "Proxy-Authenticate": 'Basic realm="hackbot"',
                        "X-HB-Proxy-Error": "proxy_auth_required",
                    },
                )
            )
            await writer.drain()
            return
        if target.startswith("["):
            host, _, rest = target[1:].partition("]")
            port_str = rest[1:] if rest.startswith(":") else ""
            port = int(port_str) if port_str.isdigit() else 443
        else:
            host, sep, port_str = target.rpartition(":")
            if not sep:
                host, port = target, 443
            else:
                host = host.strip("[]")
                port = int(port_str) if port_str.isdigit() else 443
        self._maybe_reload_program_config()
        host_fmt = f"[{host}]" if ":" in host else host
        probe_url = f"https://{host_fmt}:{port}/" if port != 443 else f"https://{host_fmt}/"
        ok, err, connect_ips = self._check_scope_and_resolve(probe_url, host_only=True)
        if not ok:
            writer.write(_build_json_response(403, "Forbidden", {"ok": False, "error": err, "url": probe_url}))
            await writer.drain()
            return
        frozen = self.guard.frozen_remaining(host.lower())
        if frozen > 0:
            writer.write(
                _build_json_response(
                    429,
                    "Too Many Requests",
                    {"ok": False, "error": f"waf_frozen ({frozen}s remaining)", "retry_after_s": frozen},
                    extra_headers={"Retry-After": str(int(frozen))},
                )
            )
            await writer.drain()
            return

        transport = writer.transport
        transport.pause_reading()
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()

        # Peek the first byte inside the CONNECT tunnel to distinguish TLS (0x16) from
        # plaintext HTTP/1.1 (e.g. Python `websockets` sending `ws://` through HTTP CONNECT).
        first_byte = await _peek_first_byte(transport, timeout_s=self.cfg.http_timeout_seconds)
        transport.resume_reading()
        if not first_byte:
            return

        is_tls = first_byte == b"\x16"
        if is_tls:
            # If the target's approved scope only allows explicit `http://` for this host:port
            # (never `https://`), abort before MITM TLS handshake so probing tools (e.g. `pd-httpx`)
            # observe a clean TLS failure rather than a false-positive HTTP 403 over HTTPS.
            if not self.checker.allows_scheme_host_port("https", host, port):
                return
            # Upgrade client connection to TLS with our dynamically minted leaf cert for `host`
            ssl_ctx = self.ca.ssl_context_for_host(host)
            loop = asyncio.get_running_loop()
            protocol = transport.get_protocol()
            try:
                new_transport = await loop.start_tls(transport, protocol, ssl_ctx, server_side=True)
            except Exception as exc:
                log.warning("proxy_tls_handshake_failed target=%s host=%s error=%s", self.target_id, host, exc)
                return
            # Python's StreamReaderProtocol only suppresses the SSLProtocol `eof_received()` warning when
            # `_over_ssl` is True; `loop.start_tls()` does not flip it after upgrading a plain TCP stream.
            if hasattr(protocol, "_over_ssl"):
                protocol._over_ssl = True  # type: ignore[attr-defined]
            writer._transport = new_transport  # type: ignore[attr-defined]
            reader._transport = new_transport  # type: ignore[attr-defined]

        # Serve HTTP/1.1 (and WebSocket Upgrade) requests inside the tunnel
        scheme = "https" if is_tls else "http"
        default_port = 443 if is_tls else 80
        authority = f"{host_fmt}:{port}" if port != default_port else host_fmt
        connect_pin: tuple[str, int, list[str]] | None = (
            (host.lower().rstrip("."), port, connect_ips) if connect_ips else None
        )
        while True:
            req = await _read_http_request(reader)
            if req is None:
                break
            method, path_or_url, _ver, headers, body = req
            full_url = path_or_url if "://" in path_or_url else f"{scheme}://{authority}{path_or_url if path_or_url.startswith('/') else '/' + path_or_url}"
            if _is_websocket_upgrade(method, headers):
                await self._forward_websocket(
                    reader,
                    writer,
                    full_url,
                    headers,
                    is_tls_upstream=is_tls,
                    tunnel_run_id=tunnel_run_id,
                    pre_resolved_pin=connect_pin,
                )
                break
            keep = await self._forward_http(
                writer,
                method,
                full_url,
                headers,
                body,
                tunnel_run_id=tunnel_run_id,
                pre_resolved_pin=connect_pin,
            )
            connect_pin = None
            if not keep:
                break

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._active_writers.add(writer)
        try:
            while True:
                req = await _read_http_request(reader)
                if req is None:
                    break
                method, target, _ver, headers, body = req
                if method == "CONNECT":
                    await self._handle_connect(reader, writer, target, connect_headers=headers)
                    break
                if "://" in target:
                    full_url = target
                else:
                    host_hdr = next((v for k, v in headers if k.lower() == "host"), "")
                    if not host_hdr:
                        writer.write(_build_json_response(400, "Bad Request", {"ok": False, "error": "missing Host header"}))
                        await writer.drain()
                        break
                    full_url = f"http://{host_hdr}{target if target.startswith('/') else '/' + target}"
                if _is_websocket_upgrade(method, headers):
                    is_tls = full_url.lower().startswith(("https://", "wss://"))
                    await self._forward_websocket(reader, writer, full_url, headers, is_tls_upstream=is_tls)
                    break
                keep = await self._forward_http(writer, method, full_url, headers, body)
                if not keep:
                    break
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.CancelledError):
            pass
        except Exception as exc:
            log.warning("proxy_client_error target=%s error=%s", self.target_id, exc)
        finally:
            self._active_writers.discard(writer)
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()
