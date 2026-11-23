"""Deterministic scope & egress policy engine.

Layers, evaluated in this order by :meth:`ScopeEngine.preflight`:

1. global panic flag                      (hook ``panic``)
2. scheme restriction (http/https)        (hook ``scheme``)
3. approved-scope binding (hash check)    (hook ``scope_binding``)
4. host policy: deny wins, then exact / label-boundary wildcard / CIDR allow (hook ``host``)
5. port / method / path policy            (hooks ``port`` / ``method`` / ``path``)
6. Host header vs URL authority (421)     (hook ``host_header``)
7. per-target 429/503 circuit breaker     (hook ``breaker``)
8. pre-connect DNS + SSRF IP guard        (hook ``ip_guard``)

Every decision is a :class:`hackbot.models.ScopeDecision`; nothing here dials out.
"""

from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import json
import os
import random
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from .models import ApprovedScope, ScopeDecision

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}

# Explicit block list on top of ipaddress' is_global / is_private semantics.
_BLOCKED_NETS: tuple[ipaddress._BaseNetwork, ...] = tuple(  # type: ignore[attr-defined]
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",  # CGNAT
        "127.0.0.0/8",
        "169.254.0.0/16",  # link-local / cloud metadata
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",  # ULA, includes fd00:ec2::254 (AWS IMDSv6)
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
)


def normalize_host(host: str) -> str:
    """Lowercase, strip trailing dot and brackets, IDNA-encode."""
    host = (host or "").strip().strip("[]").rstrip(".").lower()
    if not host:
        return host
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _unwrap_ip(ip: ipaddress._BaseAddress) -> list[ipaddress._BaseAddress]:  # type: ignore[name-defined]
    """Return the address plus any embedded IPv4 (mapped, 6to4, teredo)."""
    out = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            out.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            out.append(ip.sixtofour)
        if ip.teredo is not None:
            out.extend(ip.teredo)
    return out


def ip_is_blocked(ip_str: str) -> str | None:
    """Return a reason string if *ip_str* is non-public, else None."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return f"unparseable ip {ip_str!r}"
    for cand in _unwrap_ip(ip):
        for net in _BLOCKED_NETS:
            if cand.version == net.version and cand in net:
                return f"{cand} in blocked range {net}"
        if cand.is_loopback:
            return f"{cand} is loopback"
        if cand.is_link_local:
            return f"{cand} is link-local"
        if cand.is_multicast:
            return f"{cand} is multicast"
        if cand.is_unspecified:
            return f"{cand} is unspecified"
        if cand.is_reserved:
            return f"{cand} is reserved"
        if cand.is_private:
            return f"{cand} is private"
        if not cand.is_global:
            return f"{cand} is not globally routable"
    return None


def wildcard_match(host: str, pattern: str) -> bool:
    """Label-boundary wildcard. ``*.example.com`` matches ``a.example.com`` and
    ``a.b.example.com`` but NOT ``example.com`` nor ``evil-example.com``."""
    host = normalize_host(host)
    pattern = pattern.strip().lower().rstrip(".")
    if not pattern.startswith("*."):
        return host == normalize_host(pattern)
    suffix = "." + normalize_host(pattern[2:])
    return host.endswith(suffix) and len(host) > len(suffix)


def _host_in_cidrs(host: str, cidrs: Iterable[str]) -> str | None:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    for c in cidrs:
        try:
            if ip in ipaddress.ip_network(c, strict=False):
                return c
        except ValueError:
            continue
    return None


def _authority(url_parts: Any) -> tuple[str, int]:
    host = normalize_host(url_parts.hostname or "")
    port = url_parts.port or DEFAULT_PORTS.get((url_parts.scheme or "").lower(), 0)
    return host, port


# --------------------------------------------------------------------------- panic
class PanicFlag:
    """Process-wide kill switch, optionally persisted to a flag file."""

    def __init__(self, flag_file: Path | None = None) -> None:
        self._event = threading.Event()
        self.flag_file = flag_file
        self.reason: str | None = None
        self.set_at: float | None = None
        self._callbacks: list[Any] = []
        if flag_file is not None and flag_file.exists():
            self._event.set()
            self.reason = "persisted panic flag"
            self.set_at = flag_file.stat().st_mtime

    def on_panic(self, cb: Any) -> None:
        self._callbacks.append(cb)

    def trigger(self, reason: str = "manual") -> None:
        self._event.set()
        self.reason = reason
        self.set_at = time.time()
        if self.flag_file is not None:
            try:
                self.flag_file.parent.mkdir(parents=True, exist_ok=True)
                self.flag_file.write_text(json.dumps({"reason": reason, "ts": self.set_at}))
            except OSError:
                pass
        for cb in list(self._callbacks):
            try:
                cb(reason)
            except Exception:
                pass

    def clear(self) -> None:
        self._event.clear()
        self.reason = None
        self.set_at = None
        if self.flag_file is not None:
            try:
                self.flag_file.unlink()
            except FileNotFoundError:
                pass

    @property
    def active(self) -> bool:
        return self._event.is_set()


# --------------------------------------------------------------------------- rate limiting
@dataclass
class _Bucket:
    rate: float
    capacity: float = 1.0
    tokens: float = 1.0
    last: float = field(default_factory=time.monotonic)
    # breaker state
    recent_throttles: list[float] = field(default_factory=list)
    trips: int = 0
    paused_until: float = 0.0


class RateLimiter:
    """Per-key jittered token bucket + 429/503 circuit breaker."""

    def __init__(
        self,
        default_rps: float = 1.5,
        jitter_ms: tuple[int, int] = (100, 350),
        *,
        throttle_threshold: int = 3,
        throttle_window_s: float = 60.0,
        base_backoff_s: float = 30.0,
        max_backoff_s: float = 900.0,
    ) -> None:
        self.default_rps = max(0.01, float(default_rps))
        self.jitter_ms = jitter_ms
        self.throttle_threshold = throttle_threshold
        self.throttle_window_s = throttle_window_s
        self.base_backoff_s = base_backoff_s
        self.max_backoff_s = max_backoff_s
        self._buckets: dict[str, _Bucket] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._mutex = threading.Lock()

    def _bucket(self, key: str, rps: float | None = None) -> _Bucket:
        with self._mutex:
            b = self._buckets.get(key)
            if b is None:
                r = float(rps or self.default_rps)
                b = _Bucket(rate=r, capacity=max(1.0, r), tokens=1.0)
                self._buckets[key] = b
            elif rps:
                b.rate = float(rps)
                b.capacity = max(1.0, b.rate)
            return b

    def set_rate(self, key: str, rps: float) -> None:
        self._bucket(key, rps)

    def paused_for(self, key: str) -> float:
        b = self._buckets.get(key)
        if b is None:
            return 0.0
        return max(0.0, b.paused_until - time.monotonic())

    def _refill(self, b: _Bucket) -> None:
        now = time.monotonic()
        b.tokens = min(b.capacity, b.tokens + (now - b.last) * b.rate)
        b.last = now

    def _jitter(self) -> float:
        lo, hi = self.jitter_ms
        return random.uniform(lo, hi) / 1000.0

    async def acquire(self, key: str, rps: float | None = None, panic: PanicFlag | None = None) -> float:
        """Wait for a token (plus jitter). Returns seconds waited.

        Raises :class:`BreakerOpen` if the key is paused, :class:`Panicked` on panic.
        """
        b = self._bucket(key, rps)
        lock = self._locks.setdefault(key, asyncio.Lock())
        waited = 0.0
        async with lock:
            pause = self.paused_for(key)
            if pause > 0:
                raise BreakerOpen(key, pause)
            self._refill(b)
            if b.tokens < 1.0:
                delay = (1.0 - b.tokens) / b.rate
                await asyncio.sleep(delay)
                waited += delay
                self._refill(b)
            b.tokens -= 1.0
            j = self._jitter()
            await asyncio.sleep(j)
            waited += j
            if panic is not None and panic.active:
                raise Panicked(panic.reason or "panic")
        return waited

    def record_status(self, key: str, status: int | None) -> dict[str, Any]:
        """Feed an upstream status; trips the breaker on bursts of 429/503."""
        b = self._bucket(key)
        now = time.monotonic()
        if status in (429, 503):
            b.recent_throttles = [t for t in b.recent_throttles if now - t <= self.throttle_window_s]
            b.recent_throttles.append(now)
            # immediate soft backoff: halve the rate
            b.rate = max(0.05, b.rate / 2.0)
            if len(b.recent_throttles) >= self.throttle_threshold:
                b.trips += 1
                backoff = min(self.max_backoff_s, self.base_backoff_s * (2 ** (b.trips - 1)))
                backoff *= random.uniform(0.9, 1.2)
                b.paused_until = now + backoff
                b.recent_throttles.clear()
                return {"tripped": True, "pause_s": round(backoff, 1), "trips": b.trips, "rate": b.rate}
            return {"tripped": False, "throttles": len(b.recent_throttles), "rate": b.rate}
        if status is not None and 200 <= status < 400:
            # slow recovery toward default rate
            b.rate = min(self.default_rps, b.rate * 1.1)
            if b.trips and now > b.paused_until + self.max_backoff_s:
                b.trips = 0
        return {"tripped": False, "rate": b.rate}

    def reset(self, key: str | None = None) -> None:
        with self._mutex:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)

    def snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        return {
            k: {
                "rate": round(b.rate, 3),
                "tokens": round(b.tokens, 3),
                "trips": b.trips,
                "paused_s": round(max(0.0, b.paused_until - now), 1),
            }
            for k, b in self._buckets.items()
        }


class BreakerOpen(Exception):
    def __init__(self, key: str, pause_s: float) -> None:
        super().__init__(f"circuit breaker open for {key}: {pause_s:.1f}s remaining")
        self.key = key
        self.pause_s = pause_s


class Panicked(Exception):
    pass


# --------------------------------------------------------------------------- engine
class ScopeEngine:
    """Compiles approved scopes and evaluates egress requests against them."""

    def __init__(
        self,
        *,
        store: Any = None,
        scopes_dir: str | os.PathLike[str] | None = None,
        allow_private: bool = False,
        default_rps: float = 1.5,
        jitter_ms: tuple[int, int] = (100, 350),
        panic_flag_file: str | os.PathLike[str] | None = None,
        resolver: Any = None,
    ) -> None:
        self.store = store
        self.scopes_dir = Path(scopes_dir).expanduser() if scopes_dir else None
        self.allow_private = bool(allow_private)
        self.scopes: dict[str, ApprovedScope] = {}
        self.panic = PanicFlag(Path(panic_flag_file) if panic_flag_file else None)
        self.limiter = RateLimiter(default_rps, jitter_ms)
        self._resolver = resolver or socket.getaddrinfo

    @classmethod
    def from_config(cls, config: Any, store: Any = None) -> "ScopeEngine":
        data_dir = Path(config.data_dir)
        return cls(
            store=store,
            scopes_dir=data_dir / "scopes",
            allow_private=getattr(config, "allow_private_targets", False),
            default_rps=config.default_rps,
            jitter_ms=tuple(config.jitter_ms),  # type: ignore[arg-type]
            panic_flag_file=data_dir / "PANIC",
        )

    # ------------------------------------------------------------------ loading
    @staticmethod
    def parse_scope(source: Any, program_id: str | None = None) -> ApprovedScope:
        """Accept ApprovedScope | dict | JSON/YAML path | JSON/YAML text."""
        if isinstance(source, ApprovedScope):
            scope = source
        else:
            data: Any = source
            if isinstance(source, (str, os.PathLike)) and Path(source).expanduser().is_file():
                p = Path(source).expanduser()
                text = p.read_text(encoding="utf-8")
                if p.suffix.lower() in (".yaml", ".yml"):
                    import yaml  # type: ignore

                    data = yaml.safe_load(text)
                else:
                    data = json.loads(text)
            elif isinstance(source, str):
                try:
                    data = json.loads(source)
                except ValueError:
                    import yaml  # type: ignore

                    data = yaml.safe_load(source)
            if not isinstance(data, dict):
                raise ValueError("scope source must be a mapping")
            data = dict(data)
            # Accept a flat "hosts" list mixing exact and wildcard entries.
            hosts = data.pop("hosts", None) or data.pop("in_scope", None)
            if hosts:
                data.setdefault("exact_hosts", [])
                data.setdefault("wildcard_patterns", [])
                for h in hosts:
                    (data["wildcard_patterns"] if str(h).startswith("*.") else data["exact_hosts"]).append(h)
            deny = data.pop("out_of_scope", None)
            if deny:
                data.setdefault("deny_hosts", [])
                data.setdefault("deny_patterns", [])
                for h in deny:
                    (data["deny_patterns"] if str(h).startswith("*.") else data["deny_hosts"]).append(h)
            scope = ApprovedScope.from_dict(data)
        if program_id:
            scope.program_id = program_id
        for pat in list(scope.wildcard_patterns) + list(scope.deny_patterns):
            if pat.startswith("*") and not pat.startswith("*."):
                raise ValueError(f"wildcard {pat!r} must be of form *.domain")
            if "*" in pat[1:]:
                raise ValueError(f"wildcard {pat!r} may only have a leading '*.' label")
        scope.compute_hash()
        return scope

    def register(self, scope: ApprovedScope) -> ApprovedScope:
        if not scope.program_id:
            raise ValueError("scope.program_id required")
        if not scope.scope_hash:
            scope.compute_hash()
        self.scopes[scope.program_id] = scope
        if scope.rate_limit_rps:
            self.limiter.set_rate(scope.program_id, scope.rate_limit_rps)
        return scope

    def load_scope(self, source: Any, program_id: str | None = None, *, persist: bool = True) -> ApprovedScope:
        scope = self.parse_scope(source, program_id)
        self.register(scope)
        if persist and self.scopes_dir is not None:
            self.scopes_dir.mkdir(parents=True, exist_ok=True)
            out = self.scopes_dir / f"{scope.program_id}.json"
            out.write_text(json.dumps(scope.to_dict(), sort_keys=True, indent=2), encoding="utf-8")
            if os.name == "posix":
                os.chmod(out, 0o600)
        return scope

    def load_persisted(self) -> int:
        n = 0
        if self.scopes_dir is None or not self.scopes_dir.is_dir():
            return 0
        for p in sorted(self.scopes_dir.glob("*.json")):
            try:
                self.register(self.parse_scope(p, p.stem))
                n += 1
            except (ValueError, OSError):
                continue
        return n

    def scope_for(self, *, program_id: str | None = None, target_id: str | None = None) -> tuple[ApprovedScope | None, str | None]:
        if program_id is None and target_id and self.store is not None:
            t = self.store.get_target(target_id)
            program_id = t["program_id"] if t else None
        if program_id is None:
            return None, None
        scope = self.scopes.get(program_id)
        if scope is None and self.scopes_dir is not None:
            p = self.scopes_dir / f"{program_id}.json"
            if p.is_file():
                scope = self.register(self.parse_scope(p, program_id))
        return scope, program_id

    def _binding_ok(self, scope: ApprovedScope, program_id: str) -> ScopeDecision | None:
        """Scope must match the approved hash recorded on the program row."""
        if self.store is None:
            return None
        prog = self.store.get_program(program_id)
        if prog is None:
            return ScopeDecision.deny(f"unknown program {program_id}", "scope_binding")
        approved = prog.get("approved_scope_hash")
        if not approved:
            return ScopeDecision.deny(f"program {program_id} has no approved scope (SCOPE_SIGNOFF pending)", "scope_binding")
        if approved != scope.scope_hash:
            return ScopeDecision.deny(
                f"scope hash mismatch: loaded {str(scope.scope_hash)[:12]} != approved {approved[:12]}", "scope_binding"
            )
        return None

    # ------------------------------------------------------------------ checks
    def check_host(self, host: str, scope: ApprovedScope) -> ScopeDecision:
        host = normalize_host(host)
        if not host:
            return ScopeDecision.deny("empty host", "host")
        for h in scope.deny_hosts:
            if host == normalize_host(h):
                return ScopeDecision.deny(f"host {host} explicitly denied", "host", f"deny:host:{h}")
        for p in scope.deny_patterns:
            if wildcard_match(host, p):
                return ScopeDecision.deny(f"host {host} matches deny pattern", "host", f"deny:wildcard:{p}")
        hit = _host_in_cidrs(host, scope.deny_cidrs)
        if hit:
            return ScopeDecision.deny(f"ip {host} in denied cidr", "host", f"deny:cidr:{hit}")
        for h in scope.exact_hosts:
            if host == normalize_host(h):
                return ScopeDecision.allow("exact host match", "host", f"allow:host:{h}")
        for p in scope.wildcard_patterns:
            if wildcard_match(host, p):
                return ScopeDecision.allow("wildcard match", "host", f"allow:wildcard:{p}")
        hit = _host_in_cidrs(host, scope.allowed_cidrs)
        if hit:
            return ScopeDecision.allow("cidr match", "host", f"allow:cidr:{hit}")
        return ScopeDecision.deny(f"host {host} not in approved scope", "host")

    @staticmethod
    def check_host_header(url: str, host_header: str | None) -> ScopeDecision:
        """Reject Host headers that disagree with the URL authority (421 Misdirected)."""
        if not host_header:
            return ScopeDecision.allow("no explicit Host header", "host_header")
        parts = urlsplit(url)
        url_host, url_port = _authority(parts)
        hh = host_header.strip()
        if hh.startswith("["):
            h, _, rest = hh[1:].partition("]")
            hh_host, hh_port = h, (int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else url_port)
        elif hh.count(":") == 1:
            h, p = hh.split(":", 1)
            hh_host, hh_port = h, (int(p) if p.isdigit() else -1)
        else:
            hh_host, hh_port = hh, url_port
        if normalize_host(hh_host) != url_host or hh_port != url_port:
            return ScopeDecision.deny(
                f"Host header {host_header!r} != URL authority {url_host}:{url_port}", "host_header", status_code=421
            )
        return ScopeDecision.allow("Host header matches authority", "host_header")

    def check_url(
        self,
        url: str,
        *,
        target_id: str | None = None,
        program_id: str | None = None,
        method: str = "GET",
        host_header: str | None = None,
    ) -> ScopeDecision:
        """Pure policy check (no DNS, no rate limiting)."""
        if self.panic.active:
            return ScopeDecision.deny(f"panic active: {self.panic.reason}", "panic", status_code=503)
        try:
            parts = urlsplit(url)
        except ValueError as exc:
            return ScopeDecision.deny(f"unparseable url: {exc}", "scheme")
        scheme = (parts.scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES:
            return ScopeDecision.deny(f"scheme {scheme!r} not allowed", "scheme")
        if parts.username or parts.password:
            return ScopeDecision.deny("userinfo in URL not allowed", "scheme")
        scope, pid = self.scope_for(program_id=program_id, target_id=target_id)
        if scope is None:
            return ScopeDecision.deny(f"no approved scope loaded for program {pid or '?'} (target {target_id})", "scope_binding")
        if scheme not in {s.lower() for s in scope.allowed_schemes}:
            return ScopeDecision.deny(f"scheme {scheme} not allowed by program scope", "scheme")
        binding = self._binding_ok(scope, pid)  # type: ignore[arg-type]
        if binding is not None:
            return binding
        try:
            host, port = _authority(parts)
        except ValueError as exc:
            return ScopeDecision.deny(f"bad port: {exc}", "port")
        hd = self.check_host(host, scope)
        if not hd.allowed:
            return hd
        allowed_ports = set(scope.allowed_ports) | {80, 443} if not scope.allowed_ports else set(scope.allowed_ports)
        if port not in allowed_ports:
            return ScopeDecision.deny(f"port {port} not allowed", "port", f"ports:{sorted(allowed_ports)}")
        m = method.upper()
        if m == "CONNECT":
            pass  # tunnel establishment is governed by host/port policy only
        elif scope.allowed_methods and m not in {x.upper() for x in scope.allowed_methods}:
            return ScopeDecision.deny(f"method {m} not allowed", "method")
        path = parts.path or "/"
        for pat in scope.deny_paths:
            if fnmatch.fnmatchcase(path, pat):
                return ScopeDecision.deny(f"path {path} denied", "path", f"deny:path:{pat}")
        if scope.allowed_paths and m != "CONNECT":
            if not any(fnmatch.fnmatchcase(path, pat) for pat in scope.allowed_paths):
                return ScopeDecision.deny(f"path {path} not in allowed paths", "path")
        hh = self.check_host_header(url, host_header)
        if not hh.allowed:
            return hh
        return ScopeDecision.allow("in scope", "host", hd.matched_rule)

    def check_ip(self, host: str, port: int) -> ScopeDecision:
        """Resolve *host* and reject any non-public address (SSRF guard)."""
        host = normalize_host(host)
        try:
            infos = self._resolver(host, port, 0, socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError) as exc:
            return ScopeDecision.deny(f"dns resolution failed for {host}: {exc}", "ip_guard")
        ips = sorted({info[4][0] for info in infos})
        if not ips:
            return ScopeDecision.deny(f"no addresses for {host}", "ip_guard")
        if not self.allow_private:
            for ip in ips:
                why = ip_is_blocked(ip)
                if why:
                    return ScopeDecision.deny(f"SSRF guard: {host} -> {why}", "ip_guard", resolved_ips=ips)
        return ScopeDecision.allow("resolved to public addresses", "ip_guard", resolved_ips=ips)

    async def check_ip_async(self, host: str, port: int) -> ScopeDecision:
        return await asyncio.to_thread(self.check_ip, host, port)

    def breaker_key(self, *, target_id: str | None, program_id: str | None, host: str) -> str:
        return target_id or program_id or normalize_host(host)

    def check_breaker(self, key: str) -> ScopeDecision:
        pause = self.limiter.paused_for(key)
        if pause > 0:
            return ScopeDecision.deny(f"WAF circuit breaker open ({pause:.0f}s left)", "breaker", status_code=429)
        return ScopeDecision.allow("breaker closed", "breaker")

    async def preflight(
        self,
        url: str,
        *,
        target_id: str | None = None,
        program_id: str | None = None,
        method: str = "GET",
        host_header: str | None = None,
        resolve: bool = True,
    ) -> ScopeDecision:
        """Full pre-connect gate: policy + Host/SNI + breaker + DNS/SSRF guard."""
        d = self.check_url(url, target_id=target_id, program_id=program_id, method=method, host_header=host_header)
        if not d.allowed:
            return d
        parts = urlsplit(url)
        host, port = _authority(parts)
        b = self.check_breaker(self.breaker_key(target_id=target_id, program_id=program_id, host=host))
        if not b.allowed:
            return b
        if resolve:
            ipd = await self.check_ip_async(host, port)
            if not ipd.allowed:
                return ipd
            d.resolved_ips = ipd.resolved_ips
        return d

    async def preflight_connect(
        self, host: str, port: int, *, target_id: str | None = None, program_id: str | None = None
    ) -> ScopeDecision:
        """Gate for proxy CONNECT tunnels (host:port, no path/method)."""
        scheme = "https" if port == 443 else "http"
        url = f"{scheme}://{host}:{port}/" if ":" not in host else f"{scheme}://[{host}]:{port}/"
        return await self.preflight(url, target_id=target_id, program_id=program_id, method="CONNECT")

    # ------------------------------------------------------------------ status
    def status(self) -> dict[str, Any]:
        return {
            "panic": self.panic.active,
            "panic_reason": self.panic.reason,
            "allow_private": self.allow_private,
            "programs_loaded": sorted(self.scopes),
            "scope_hashes": {k: v.scope_hash for k, v in self.scopes.items()},
            "limiter": self.limiter.snapshot(),
        }
