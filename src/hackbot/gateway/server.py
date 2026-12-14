"""Trusted host Capability Gateway (AF_UNIX /run/hackbot/hb.sock + in-process RPC core), Hackbot v7."""

from __future__ import annotations

import asyncio
import concurrent.futures
import gzip
import importlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Awaitable, Callable, TypeVar
from urllib.parse import urljoin, urlparse

import httpx

from curl_cffi.requests import AsyncSession as CurlAsyncSession

from hackbot.core.config import HackbotConfig, get_config
from hackbot.core.flows import (
    build_curl_command,
    build_har_archive,
    format_headers_text,
    load_raw_flow,
    normalize_raw_flow,
)
from hackbot.core.models import (
    CLOSURE_FACT_KINDS,
    FACT_KINDS,
    ActorObject,
    Fact,
    Observation,
    ProjectionContext,
    is_anti_ai_eligible,
    normalize_fact_kind,
)
from hackbot.core.net import is_private_or_metadata_ip
from hackbot.core.notify import dispatch_webhooks_async
from hackbot.core.redact import (
    CREDENTIAL_HEADERS,
    redact_body_text,
    redact_data,
    redact_headers,
    redact_text,
    redact_url,
)
from hackbot.core.store import HuntStore, is_valid_session_id, validate_actor_profile
from hackbot.gateway import hostexec
from hackbot.gateway.http_pool import (
    CURL_IMPERSONATE,
    DnsPinCache,
    GatewayHttpPool,
    format_curl_resolve_pin,
    resolve_and_verify_ips,
)
from hackbot.gateway.ops import _NETWORK_SYNC_OPS, LIVE_NETWORK_OPS, ROLE_OPS, ROLE_PROJECTIONS, V7Ops


def _surface_module(surface: str, submodule: str) -> Any:
    return importlib.import_module(f"hackbot.surfaces.{surface}.{submodule}")

_web_scope = _surface_module("web", "scope")
_web_sweep = _surface_module("web", "sweep")
ScopeChecker = _web_scope.ScopeChecker
validate_researcher_alias = _web_scope.validate_researcher_alias
ParameterSweeper = _web_sweep.ParameterSweeper
from hackbot.core.util import (
    canonical_path_shape,
    hash_cap_token,
    new_ulid,
    parse_cap_token_claims,
    safe_json_dumps,
    safe_json_loads,
    sha256_text,
    utc_now_iso,
)

# What a WAF or rate limiter answers with, not who hosts the site: a plain 403 from an app behind Cloudflare isn't one.
_WAF_SIGNATURES = (
    "attention required! | cloudflare",
    "cf-chl",
    "challenge-platform",
    "cf-mitigated",
    "just a moment...",
    "/cdn-cgi/challenge",
    "incapsula incident",
    "request unsuccessful. incapsula",
    "sucuri website firewall",
    "the requested url was rejected",
    "akamai ghost",
    "awswaf",
    "rate limit exceeded",
    "too many requests",
)
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_ASYNC_OPS = frozenset({"static", "build_start", "build_poll", "race", "desync", "js_extract"})

log = logging.getLogger("hackbot.gateway")

_T = TypeVar("_T")


from hackbot.runtime.sessions import (
    SessionReauthCoordinator,
    check_sessions as _svc_check_sessions,
    delete_session as _svc_delete_session,
    handle_session_expired as _svc_handle_session_expired,
    import_session as _svc_import_session,
    list_sessions as _svc_list_sessions,
    normalize_session_credentials,
    set_session as _svc_set_session,
)


def read_gzipped_flow_json(flow_file_ref: str | Path) -> dict[str, Any]:
    """Read and parse a gzipped JSON flow file from disk."""
    fpath = Path(str(flow_file_ref))
    if not fpath.is_file():
        raise FileNotFoundError(f"flow file missing: {fpath}")
    with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
        raw = json.loads(gz.read())
    if not isinstance(raw, dict):
        raise ValueError(f"flow file {fpath} did not contain a JSON object")
    return raw


_WAF_HOST_MARKERS = (
    "attention required! | cloudflare",
    "cf-chl",
    "challenge-platform",
    "cf-mitigated",
    "just a moment...",
    "/cdn-cgi/challenge",
    "incapsula",
    "sucuri",
    "akamai",
    "awswaf",
    "datadome",
    "perimeterx",
    "rate limit exceeded",
)
_LOGIN_REDIRECT_RE = re.compile(r"(?i)(?:^|/)(?:login|signin|sign-in|auth/login|sso/login)(?:$|[/?#])")


def is_waf_response(status: int, body: str) -> bool:
    lower = body.lower()
    return status == 429 or (status in (403, 503) and any(sig in lower for sig in _WAF_SIGNATURES))


def classify_rate_or_waf(status: int, body: str, headers: dict[str, Any] | None = None) -> str | None:
    """Distinguish host-wide WAF freeze (`waf_freeze`) from single-endpoint 60s 429 cooldown (`endpoint_429`)."""
    lower = (body or "").lower()
    hdr_blob = " ".join(f"{k}:{v}" for k, v in (headers or {}).items()).lower()
    if status in (403, 503) and any(sig in lower for sig in _WAF_SIGNATURES):
        return "waf_freeze"
    if status == 429:
        if any(m in lower or m in hdr_blob for m in _WAF_HOST_MARKERS):
            return "waf_freeze"
        return "endpoint_429"
    return None


def run_coro_blocking(coro: Awaitable[_T]) -> _T:
    """Run *coro* to completion from sync code, even when called on a running event loop's thread."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)  # type: ignore[arg-type]
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()  # type: ignore[arg-type]


@dataclass(slots=True)
class _TokenBucket:
    rate: float
    capacity: float
    tokens: float
    last_ts: float

    def consume(self, now: float) -> tuple[bool, float]:
        elapsed = max(0.0, now - self.last_ts)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.last_ts = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True, 0.0
        wait_s = (1.0 - self.tokens) / self.rate if self.rate > 0 else 1.0
        return False, wait_s


_STATIC_ASSET_SUFFIXES: frozenset[str] = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".css",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
    }
)
_AIMD_MIN_MULTIPLIER = 0.25
_AIMD_RECOVERY_STEP = 0.1
_AIMD_RECOVERY_INTERVAL_S = 60.0
_ENDPOINT_429_ESCALATION_PATHS = 4


def is_static_asset_request(method: str, path: str) -> bool:
    """Return True for GET/HEAD requests to static/browser subresource extensions."""
    if str(method or "").upper() not in ("GET", "HEAD"):
        return False
    clean = str(path or "").split("?", 1)[0].split("#", 1)[0]
    seg = clean.rsplit("/", 1)[-1].lower()
    if "." not in seg:
        return False
    return f".{seg.rsplit('.', 1)[-1]}" in _STATIC_ASSET_SUFFIXES


class RateAndWafGuard:
    """Enforces no-VPN <= 2.0 RPS/host active (<= 5.0 global), <= 8.0 RPS static/browser assets, AIMD 429 step-down, and 15-min WAF freezes."""

    def __init__(
        self,
        config: HackbotConfig,
        *,
        clock: Callable[[], float] | None = None,
        store: HuntStore | None = None,
        wall_clock: Callable[[], float] | None = None,
    ) -> None:
        self.config = config
        self.clock = clock or time.monotonic
        self.store = store
        self.wall_clock = wall_clock or (clock if clock is not None else time.time)
        eff_global = config.effective_global_rps()
        self._global = _TokenBucket(
            rate=eff_global,
            capacity=max(5.0, eff_global),
            tokens=max(5.0, eff_global),
            last_ts=self.clock(),
        )
        self._hosts: dict[str, _TokenBucket] = {}
        self._static_hosts: dict[str, _TokenBucket] = {}
        self._aimd_mult: dict[str, float] = {}
        self._aimd_last_429: dict[str, float] = {}
        self._aimd_last_recovery: dict[str, float] = {}
        self._frozen_until: dict[str, float] = {}
        self._endpoint_cooldown: dict[tuple[str, str], float] = {}
        self._recent_429_paths: dict[str, list[tuple[float, str]]] = {}
        self._lock = threading.RLock()

    def aimd_multiplier(self, host: str) -> float:
        with self._lock:
            return self._aimd_mult.get(host.lower(), 1.0)

    def effective_host_rps(self, host: str, program_max_rps: float) -> float:
        base = self.config.effective_host_rps(program_max_rps)
        mult = self._aimd_mult.get(host.lower(), 1.0)
        if mult >= 1.0:
            return base
        return max(0.05, min(base, max(0.2, base * mult)))

    def record_clean_response(self, host: str) -> float:
        """Gradually step AIMD multiplier back toward 1.0 (+0.1 per 60s of clean non-429/non-WAF traffic)."""
        with self._lock:
            h = host.lower()
            cur = self._aimd_mult.get(h, 1.0)
            if cur >= 1.0:
                return 1.0
            now = self.clock()
            last_429 = self._aimd_last_429.get(h, 0.0)
            last_rec = self._aimd_last_recovery.get(h, last_429)
            if (now - last_429) < _AIMD_RECOVERY_INTERVAL_S or (now - last_rec) < _AIMD_RECOVERY_INTERVAL_S:
                return cur
            steps = max(1, int((now - last_rec) // _AIMD_RECOVERY_INTERVAL_S))
            nxt = min(1.0, round(cur + _AIMD_RECOVERY_STEP * steps, 2))
            if nxt >= 1.0:
                self._aimd_mult.pop(h, None)
                self._aimd_last_429.pop(h, None)
                self._aimd_last_recovery.pop(h, None)
                return 1.0
            self._aimd_mult[h] = nxt
            self._aimd_last_recovery[h] = now
            return nxt

    def frozen_remaining(self, host: str) -> float:
        h = host.lower()
        local_rem = 0.0
        until = self._frozen_until.get(h)
        if until is not None:
            local_rem = max(0.0, round(until - self.clock(), 2))
        store_rem = 0.0
        if self.store is not None:
            now_epoch = self.wall_clock()
            db_until = self.store.get_waf_freeze(h, now_epoch=now_epoch)
            if db_until is not None:
                store_rem = max(0.0, round(db_until - now_epoch, 2))
        return max(local_rem, store_rem)

    def check_and_consume(
        self,
        host: str,
        program_max_rps: float,
        *,
        path_shape: str | None = None,
        is_static_asset: bool = False,
    ) -> tuple[bool, str, float]:
        with self._lock:
            return self._check_and_consume(
                host,
                program_max_rps,
                path_shape=path_shape,
                is_static_asset=is_static_asset,
            )

    def _check_and_consume(
        self,
        host: str,
        program_max_rps: float,
        *,
        path_shape: str | None = None,
        is_static_asset: bool = False,
    ) -> tuple[bool, str, float]:
        now = self.clock()
        h = host.lower()
        frozen_at = self._frozen_until.get(h)
        if frozen_at is not None and now >= frozen_at:
            del self._frozen_until[h]
        rem = self.frozen_remaining(h)
        if rem > 0.0:
            return False, "waf_frozen", rem
        if path_shape is not None:
            ep_key = (h, path_shape)
            ep_until = self._endpoint_cooldown.get(ep_key)
            if ep_until is not None and now < ep_until:
                return False, "endpoint_rate_limited", round(ep_until - now, 2)
            if ep_until is not None and now >= ep_until:
                del self._endpoint_cooldown[ep_key]

        eff_rps = self.effective_host_rps(h, program_max_rps)
        if is_static_asset:
            mult = self._aimd_mult.get(h, 1.0)
            static_base = max(self.config.max_rps_static_per_host, eff_rps)
            static_rate = max(1.0, static_base * mult)
            static_cap = max(2.0, 20.0 * mult)
            sbucket = self._static_hosts.get(h)
            if sbucket is None:
                sbucket = _TokenBucket(
                    rate=static_rate,
                    capacity=static_cap,
                    tokens=static_cap,
                    last_ts=now,
                )
                self._static_hosts[h] = sbucket
            elif abs(sbucket.rate - static_rate) > 1e-6 or abs(sbucket.capacity - static_cap) > 1e-6:
                elapsed = max(0.0, now - sbucket.last_ts)
                sbucket.tokens = min(static_cap, sbucket.tokens + elapsed * sbucket.rate)
                sbucket.rate = static_rate
                sbucket.capacity = static_cap
                sbucket.last_ts = now
            ok_s, wait_s = sbucket.consume(now)
            if not ok_s:
                return False, "host_rate_limit", round(wait_s, 2)
            return True, "ok", 0.0

        cap = max(1.0, min(6.0, eff_rps * 2.5))
        bucket = self._hosts.get(h)
        if bucket is None:
            bucket = _TokenBucket(
                rate=eff_rps,
                capacity=cap,
                tokens=cap,
                last_ts=now,
            )
            self._hosts[h] = bucket
        elif abs(bucket.rate - eff_rps) > 1e-6 or abs(bucket.capacity - cap) > 1e-6:
            elapsed = max(0.0, now - bucket.last_ts)
            bucket.tokens = min(cap, bucket.tokens + elapsed * bucket.rate)
            bucket.rate = eff_rps
            bucket.capacity = cap
            bucket.last_ts = now

        # The host's own limit first: a request it refuses costs the global budget nothing.
        ok_h, wait_h = bucket.consume(now)
        if not ok_h:
            return False, "host_rate_limit", round(wait_h, 2)
        ok_g, wait_g = self._global.consume(now)
        if not ok_g:
            bucket.tokens += 1.0  # not sent after all
            return False, "global_rate_limit", round(wait_g, 2)
        return True, "ok", 0.0

    def trigger_waf_freeze(
        self,
        host: str,
        *,
        target_id: str | None = None,
        status: int | None = None,
        source: str = "http",
    ) -> float:
        with self._lock:
            h = host.lower()
            until = self.clock() + self.config.waf_freeze_seconds
            self._frozen_until[h] = until
            if self.store is not None:
                now_epoch = self.wall_clock()
                until_epoch = now_epoch + self.config.waf_freeze_seconds
                self.store.set_waf_freeze(
                    h,
                    until_epoch,
                    target_id=target_id,
                    status=status,
                    source=source,
                    started_at_epoch=now_epoch,
                )
            return until

    def trigger_endpoint_429(
        self,
        host: str,
        path_shape: str,
        *,
        cooldown_s: float = 60.0,
        target_id: str | None = None,
        status: int | None = None,
        source: str = "http",
    ) -> tuple[str, float]:
        """Apply single-endpoint cooldown + AIMD host step-down (halve RPS); escalate to 15-min freeze if >=4 distinct paths hit 429 in 60s."""
        with self._lock:
            now = self.clock()
            h = host.lower()
            until = now + cooldown_s
            self._endpoint_cooldown[(h, path_shape)] = until
            cur_mult = self._aimd_mult.get(h, 1.0)
            self._aimd_mult[h] = max(_AIMD_MIN_MULTIPLIER, cur_mult * 0.5)
            self._aimd_last_429[h] = now
            self._aimd_last_recovery[h] = now
            window_s = max(60.0, cooldown_s)
            recent = [(ts, p) for ts, p in self._recent_429_paths.get(h, []) if now - ts <= window_s]
            recent.append((now, path_shape))
            self._recent_429_paths[h] = recent
            distinct_paths = {p for _, p in recent}
            if len(distinct_paths) >= _ENDPOINT_429_ESCALATION_PATHS:
                return "waf_freeze", self.trigger_waf_freeze(h, target_id=target_id, status=status, source=source)
            return "endpoint_429", until

    def frozen_hosts(self) -> dict[str, float]:
        now = self.clock()
        out = {h: round(t - now, 1) for h, t in self._frozen_until.items() if t > now}
        if self.store is not None:
            for h, rem in self.store.list_active_waf_freezes(now_epoch=self.wall_clock()).items():
                out[h] = max(out.get(h, 0.0), rem)
        return out

    def unfreeze(self, host: str | None = None) -> list[str]:
        """Clear active WAF freeze(s), endpoint 429 cooldowns, and AIMD backoff for *host* (or all hosts if None)."""
        with self._lock:
            now = self.clock()
            if host is not None and str(host).strip():
                h = str(host).strip().lower()
                until = self._frozen_until.pop(h, None)
                self._recent_429_paths.pop(h, None)
                self._aimd_mult.pop(h, None)
                self._aimd_last_429.pop(h, None)
                self._aimd_last_recovery.pop(h, None)
                self._static_hosts.pop(h, None)
                for k in [k for k in self._endpoint_cooldown if k[0] == h]:
                    self._endpoint_cooldown.pop(k, None)
                cleared_db = (
                    self.store.clear_waf_freeze(h, now_epoch=self.wall_clock())
                    if self.store is not None
                    else []
                )
                return [h] if ((until is not None and until > now) or h in cleared_db) else []
            unfrozen = {h for h, until in self._frozen_until.items() if until > now}
            self._frozen_until.clear()
            self._endpoint_cooldown.clear()
            self._recent_429_paths.clear()
            self._aimd_mult.clear()
            self._aimd_last_429.clear()
            self._aimd_last_recovery.clear()
            self._static_hosts.clear()
            if self.store is not None:
                unfrozen.update(self.store.clear_waf_freeze(None, now_epoch=self.wall_clock()))
            return sorted(unfrozen)


HttpTransportFn = Callable[[str, str, dict[str, str], str | None], dict[str, Any]]
AsyncHttpTransportFn = Callable[[str, str, dict[str, str], str | None], Awaitable[dict[str, Any]]]
NotifierFn = Callable[[str, dict[str, Any]], Any]


def _headers_to_dict(headers: Any) -> dict[str, str]:
    try:
        return {str(k): str(v) for k, v in headers.items()}
    except AttributeError:
        return {}


def header_get(headers: dict[str, Any], name: str) -> str | None:
    low = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == low:
            return str(v)
    return None


async def resolve_for_pin(host: str, port: int) -> list[str]:
    """The addresses a request will be pinned to (tests replace this)."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(i[4][0]).split("%", 1)[0] for i in infos]


def verify_resolved_host_public(
    url: str,
    *,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> list[str]:
    """Resolve hostname via DNS and block any private, loopback, or cloud-metadata IP."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().strip("[]")
    if not host:
        raise PermissionError("missing hostname for DNS check")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return resolve_and_verify_ips(host, port, resolver=resolver, allow_local_fixture_scope=False)


class GatewayHandler(V7Ops):
    """In-process RPC dispatcher serving both the AF_UNIX daemon and offline tests."""

    def __init__(
        self,
        store: HuntStore,
        *,
        config: HackbotConfig | None = None,
        http_transport: HttpTransportFn | None = None,
        async_http_transport: AsyncHttpTransportFn | None = None,
        notifier: NotifierFn | None = None,
        clock: Callable[[], float] | None = None,
        allow_local_fixture_scope: bool = False,
        dns_resolver: Callable[..., list[Any]] = socket.getaddrinfo,
        subprocess_runner: hostexec.SubprocessRunner | None = None,
    ) -> None:
        self.store = store
        self.config = config or store.config
        # Separate fast SQLite metadata RPCs from slow rate-limited network/I/O workflows so sleeping sweeps,
        # probes, or crawls never starve `status`, `fact`, `obs`, `candidate`, or `verdict` calls.
        # Each store write is serialized by HuntStore's RLock, and RateAndWafGuard takes its own lock.
        fast_workers = max(1, int(self.config.gateway_fast_workers))
        network_workers = max(1, int(self.config.gateway_network_workers))
        self._fast_worker = concurrent.futures.ThreadPoolExecutor(
            max_workers=fast_workers, thread_name_prefix="hb-fast"
        )
        self._network_worker = concurrent.futures.ThreadPoolExecutor(
            max_workers=network_workers, thread_name_prefix="hb-network"
        )
        self.sweeper = ParameterSweeper(store)
        self.guard = RateAndWafGuard(self.config, clock=clock, store=self.store)
        self.http_transport = http_transport or self._default_http_transport
        # Injectable async burst transport (None -> hb race opens a real shared HTTP/2 CurlAsyncSession).
        self.async_http_transport = async_http_transport
        # Per-host >= 15s cooldown so a race burst or desync probe can't be hammered back-to-back.
        self._race_cooldown: dict[str, float] = {}
        self._desync_cooldown: dict[str, float] = {}
        self._notify_worker = concurrent.futures.ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="hb-notify"
        )
        self.notifier = notifier or (
            lambda title, data: dispatch_webhooks_async(
                self.config, title, data, store=self.store, executor=self._notify_worker
            )
        )
        self.allow_local_fixture_scope = allow_local_fixture_scope
        self.dns_resolver = dns_resolver
        self._dns_cache = DnsPinCache(
            resolver=lambda *a, **kw: self.dns_resolver(*a, **kw),
            clock=clock,
        )
        self._http_pool = GatewayHttpPool(
            dns_cache=self._dns_cache,
            allow_local_fixture_scope=allow_local_fixture_scope,
            upstream_transport=self.config.upstream_transport(),
            clock=clock,
        )
        self._native_exec = subprocess_runner is None
        self.subprocess_runner: hostexec.SubprocessRunner = subprocess_runner or hostexec.run_bounded_subprocess
        # One static analyzer at a time across all agents (semgrep/forge can each take GBs of RAM).
        self.heavy_compute = asyncio.Semaphore(1)
        # Consecutive 401/login-redirect tracker per (target_id, actor) for session_expired circuit breaker.
        self._auth_fail_streak: dict[tuple[str, str], int] = {}
        self._reauth = SessionReauthCoordinator(self.config, clock=clock)
        # Track flows inspected via `hb obs get` so the Stop #1 coverage gate knows which alerts were already reviewed.
        self._inspected_flows: dict[str, set[str]] = {}
        # Lazy host-managed `interactsh-client` lifecycle manager (started on first `oob_new`).
        self._oob_manager: Any = None
        self.init_v7()

    def close(self) -> None:
        try:
            if self._oob_manager is not None:
                self._oob_manager.stop()
                self._oob_manager = None
        finally:
            try:
                self._fast_worker.shutdown(wait=True, cancel_futures=True)
            finally:
                try:
                    self._network_worker.shutdown(wait=True, cancel_futures=True)
                finally:
                    try:
                        self._notify_worker.shutdown(wait=True, cancel_futures=False)
                    finally:
                        try:
                            self._http_pool.close()
                        finally:
                            self._dns_cache.clear()

    def _default_http_transport(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: str | None,
        *,
        resolved_ips: list[str] | None = None,
    ) -> dict[str, Any]:
        return self._http_pool.request(
            method,
            url,
            headers,
            body,
            timeout_s=self.config.http_timeout_seconds,
            resolved_ips=resolved_ips,
            allow_local_fixture_scope=self.allow_local_fixture_scope,
            upstream_transport=self.config.upstream_transport(),
        )

    def _authenticate(self, raw_token: str | None) -> tuple[dict[str, Any] | None, str | None]:
        if not raw_token:
            return None, "missing capability token"
        row = self.store.get_run_by_token_hash(hash_cap_token(raw_token))
        if row is None:
            return None, "invalid capability token"
        if str(row["status"]) not in ("queued", "running"):
            return None, f"inactive run status={row['status']}"
        run_dict = dict(row)
        role = str(run_dict["role"])
        proj = ROLE_PROJECTIONS.get(role)
        base_ops = proj.allowed_ops if proj is not None else frozenset()
        claims = parse_cap_token_claims(raw_token)
        wave_epoch = max(1, int(run_dict.get("wave_epoch") or 1), int(run_dict.get("wave") or 1))
        cand_id = int(run_dict["current_cand_id"]) if run_dict.get("current_cand_id") is not None else None
        allowed_ops = base_ops
        if claims is not None:
            c_rid = claims.get("run_id")
            if c_rid and str(c_rid) != str(run_dict["run_id"]):
                return None, "capability token run_id mismatch"
            c_role = claims.get("role")
            if c_role and str(c_role) != role:
                return None, "capability token role mismatch"
            if claims.get("wave_epoch") is not None:
                wave_epoch = max(1, int(claims["wave_epoch"]))
            if claims.get("cand_id") is not None and cand_id is None:
                cand_id = int(claims["cand_id"])
            if isinstance(claims.get("allowed_ops"), list):
                allowed_ops = base_ops & frozenset(str(o) for o in claims["allowed_ops"])
        run_dict["_cap"] = ProjectionContext(
            run_id=str(run_dict["run_id"]),
            role=role,
            wave_epoch=wave_epoch,
            cand_id=cand_id,
            allowed_ops=allowed_ops,
        )
        return run_dict, None

    def _scope_checker_for_target(self, target_id: str) -> tuple[dict[str, Any], dict[str, Any], ScopeChecker]:
        t = self.store.get_target(target_id)
        if not t:
            raise KeyError(f"target {target_id} not found")
        p = self.store.get_program(str(t["program_id"]))
        if not p:
            raise KeyError(f"program {t['program_id']} not found")
        checker = ScopeChecker(
            str(p["scope_json"]),
            str(p["approved_scope_hash"]),
            anti_ai_status=str(p["anti_ai_status"]),
            allow_local_fixture=self.allow_local_fixture_scope,
        )
        return dict(p), dict(t), checker

    def assemble_session_headers(
        self,
        prog: dict[str, Any],
        target_id: str,
        actor: str,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], str | None]:
        """Merge the program's required (safe-harbor) headers with the actor's stored session (cookies / JWT /
        headers). Returns ``(headers, expired_error)``; ``expired_error`` is set when the actor's session is expired.
        Caller-supplied ``extra_headers`` never override the program's required safe-harbor marks."""
        has_auth_override = bool(
            extra_headers and any(str(k).lower() in CREDENTIAL_HEADERS and str(v).strip() for k, v in extra_headers.items())
        )
        headers: dict[str, str] = dict(safe_json_loads(prog.get("required_headers_json"), {}))
        sess = self.store.get_session(target_id, actor)
        if sess:
            sess_status = str(sess["status"]) if "status" in sess.keys() else "valid"
            if sess_status == "expired" and not has_auth_override:
                return headers, f"session_expired: actor {actor!r} session is expired (refresh before retrying)"
            headers.update(safe_json_loads(sess["headers_json"], {}))
            cookies = safe_json_loads(sess["cookies_json"], {})
            if cookies and "Cookie" not in headers:
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            if sess["jwt_raw"] and "Authorization" not in headers:
                headers["Authorization"] = f"Bearer {sess['jwt_raw']}"
        if extra_headers:
            required = {k.lower() for k in safe_json_loads(prog.get("required_headers_json"), {})}
            for k, v in extra_headers.items():
                if k.lower() in required:
                    continue
                headers = {hk: hv for hk, hv in headers.items() if hk.lower() != k.lower()}
                headers[k] = v
        return headers, None

    def _read_flow_json(self, flow_file_ref: Any, *, raise_on_error: bool = False) -> dict[str, Any] | None:
        if not flow_file_ref:
            if raise_on_error:
                raise FileNotFoundError("flow file ref is empty")
            return None
        try:
            return read_gzipped_flow_json(flow_file_ref)
        except (OSError, ValueError):
            if raise_on_error:
                raise
            return None

    def _execute_paced_http(
        self,
        run: dict[str, Any],
        target_id: str,
        actor: str,
        method: str,
        url: str,
        body: str | None = None,
        *,
        extra_headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> dict[str, Any]:
        """Execute a scoped HTTP request with single-retry pacing on normal ``host_rate_limit`` spacing."""
        res = self._execute_scoped_http(
            run,
            target_id,
            actor,
            method,
            url,
            body,
            extra_headers=extra_headers,
            follow_redirects=follow_redirects,
        )
        if res.get("ok") is False and res.get("error") == "host_rate_limit":
            wait_s = float(res.get("retry_after_s") or 0.0)
            if 0.0 < wait_s <= 3.0 and self.guard.clock is time.monotonic:
                time.sleep(wait_s + 0.05)
                res = self._execute_scoped_http(
                    run,
                    target_id,
                    actor,
                    method,
                    url,
                    body,
                    extra_headers=extra_headers,
                    follow_redirects=follow_redirects,
                )
        return res

    def _preflight(self, payload: Any) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
        """Return ``(op, run, early_response)``; *early_response* ends the request when set."""
        if not isinstance(payload, dict):
            return "", None, {"ok": False, "error": "request must be a JSON object"}
        op = str(payload.get("op", "")).strip()
        if op == "status" and not payload.get("token"):
            # Host / hackbot-hq Mission Control status summary
            return op, None, self._op_status(payload)

        run, auth_err = self._authenticate(payload.get("token"))
        if auth_err or run is None:
            log.warning("auth_denied op=%s error=%s", op, auth_err)
            self.store.append_event("auth_denied", {"op": op, "error": auth_err})
            return op, None, {"ok": False, "error": auth_err or "unauthorized"}
        # A scout subagent carries its lead's token; Daemon sets HB_SESSION_ID/HB_SESSION_TITLE, `hb` passes them on.
        cap = run.get("_cap")
        sid = payload.get("session_id")
        if sid is not None and sid != "":
            if not isinstance(sid, str) or not is_valid_session_id(sid):
                log.warning("invalid_session_id op=%s run=%s", op, run["run_id"])
                return op, None, {"ok": False, "error": "invalid session_id"}
        else:
            sid = None
        title = payload.get("session_title")
        run = dict(self.store.caller_run(self.store.get_run(run["run_id"]), sid, str(title) if title else None))
        role = str(run["role"])
        proj = ROLE_PROJECTIONS.get(role)
        if isinstance(cap, ProjectionContext) and cap.role == role:
            run["_cap"] = cap
        else:
            run["_cap"] = ProjectionContext(
                run_id=str(run["run_id"]),
                role=role,
                wave_epoch=max(1, int(run.get("wave_epoch") or 1), int(run.get("wave") or 1)),
                cand_id=int(run["current_cand_id"]) if run.get("current_cand_id") is not None else None,
                allowed_ops=proj.allowed_ops if proj is not None else frozenset(),
            )
        eff_cap: ProjectionContext = run["_cap"]
        if op not in eff_cap.allowed_ops:
            log.warning("role_denied run=%s role=%s op=%s", run["run_id"], run["role"], op)
            self.store.append_event("role_denied", {"run_id": run["run_id"], "role": run["role"], "op": op})
            return op, run, {"ok": False, "error": f"op {op!r} isn't open to the {run['role']} role"}
        if op in LIVE_NETWORK_OPS and self._is_live_network_disabled(run):
            log.warning("offline_network_denied run=%s role=%s op=%s", run["run_id"], run["role"], op)
            self.store.append_event("offline_network_denied", {"run_id": run["run_id"], "role": run["role"], "op": op})
            return op, run, {
                "ok": False,
                "error": f"op {op!r} requires live network access (disabled for offline {run['role']!r} run)",
            }
        if op in LIVE_NETWORK_OPS and not self.allow_local_fixture_scope:
            anti_ai_err = self._check_anti_ai_for_run(run, op)
            if anti_ai_err is not None:
                return op, run, anti_ai_err
        self.store.touch_run(str(run["run_id"]))
        return op, run, None

    def _check_anti_ai_for_run(self, run: dict[str, Any], op: str) -> dict[str, Any] | None:
        """Fail-closed Anti-AI eligibility gate for live gateway network ops against web/mobile targets."""
        t = self.store.get_target(str(run["target_id"]))
        if t is None or str(t["surface_type"]) not in ("web", "mobile"):
            return None
        p = self.store.get_program(str(t["program_id"]))
        cur_status = str(p["anti_ai_status"]).strip().lower() if p is not None else "unknown"
        if not is_anti_ai_eligible(cur_status):
            log.warning(
                "anti_ai_denied run=%s target=%s op=%s status=%s",
                run["run_id"],
                run["target_id"],
                op,
                cur_status,
            )
            self.store.append_event(
                "anti_ai_denied",
                {
                    "run_id": run["run_id"],
                    "target_id": str(run["target_id"]),
                    "op": op,
                    "anti_ai_status": cur_status,
                    "via": "gateway",
                },
            )
            return {
                "ok": False,
                "error": f"anti_ai_denied: program anti_ai_status={cur_status!r} blocks live network op {op!r} (run `hb hq verify-policy {run['target_id']} --status allowed|restricted`)",
            }
        return None

    def _is_live_network_disabled(self, run: dict[str, Any]) -> bool:
        """True when a web/mobile run is strictly offline (0-RPS), closing the `/run/hackbot/hb.sock` host bridge."""
        t = self.store.get_target(str(run["target_id"]))
        if t is None or str(t["surface_type"]) not in ("web", "mobile"):
            return False
        if str(run["role"]) == "final_gate":
            return True
        web_pipe = _surface_module("web", "pipeline")
        if hasattr(web_pipe, "variant_role_options"):
            opts = web_pipe.variant_role_options(self.config, self.store, run=run, target=t) or {}
            if opts.get("allow_live_web_tools") is False:
                return True
        return False

    def handle_rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        op, run, early = self._preflight(payload)
        if early is not None or run is None:
            return early or {"ok": False, "error": "unauthorized"}
        if op in _ASYNC_OPS:
            return run_coro_blocking(self._dispatch_async(run, op, payload))
        return self._dispatch_sync(run, op, payload)

    async def handle_rpc_async(self, payload: dict[str, Any], conn: dict[str, Any] | None = None) -> dict[str, Any]:
        """Event-loop entry point: long-running subprocess ops never block other connections. *conn* is the socket
        connection's own state, kept by GatewayServer."""
        op, run, early = self._preflight(payload)
        if early is not None or run is None:
            return early or {"ok": False, "error": "unauthorized"}
        if op in _ASYNC_OPS:
            return await self._dispatch_async(run, op, payload, conn)
        # Route slow network/I/O workflows to `_network_worker` and fast metadata RPCs to `_fast_worker`.
        executor = self._network_worker if op in _NETWORK_SYNC_OPS else self._fast_worker
        return await asyncio.get_running_loop().run_in_executor(executor, self._dispatch_sync, run, op, payload)

    _HUNTER_BUDGET_ROLES: frozenset[str] = frozenset({"cartographer", "web_broad", "web_deep", "chainer"})
    _BUDGET_REVEAL_THRESHOLD_M: float = 15.0

    def _attach_hunter_budget(self, run: dict[str, Any], op: str, res: dict[str, Any]) -> dict[str, Any]:
        """Surface authoritative `budget_remaining_m` on hunter tool responses ONLY once the final
        15-minute wrap-up window is reached (matching Turn-83 clock-hiding across steers, coverage,
        and compaction briefs; `hb status` still reports exact telemetry)."""
        if not isinstance(res, dict) or op == "status":
            return res
        if str(run.get("role") or "") not in self._HUNTER_BUDGET_ROLES:
            return res
        if "budget_remaining_m" in res:
            return res
        budget = self._run_budget_info(run)
        if isinstance(budget, dict) and budget.get("remaining_m") is not None:
            rem = round(float(budget["remaining_m"]), 1)
            if rem <= self._BUDGET_REVEAL_THRESHOLD_M:
                res["budget_remaining_m"] = rem
        return res

    def _persist_large_sweep_output(self, run: dict[str, Any], mode: str, res: dict[str, Any]) -> dict[str, Any]:
        """Save full JSON of large sweep results (> 8 KiB) into the sandbox-readable `<notes>/scratch/`
        folder so Droid's 16 KiB stdout truncation never conceals sweep rows behind unreadable host paths."""
        if not isinstance(res, dict):
            return res
        try:
            serialized = json.dumps(res, ensure_ascii=True, indent=2)
        except (TypeError, ValueError):
            return res
        if len(serialized.encode("utf-8")) <= 8_000:
            return res
        try:
            scratch = self.notes_path(str(run["target_id"]), str(run["role"]), run_id=str(run["run_id"])) / "scratch"
            scratch.mkdir(parents=True, exist_ok=True)
            safe_mode = re.sub(r"[^A-Za-z0-9._-]+", "_", mode or "sweep").strip("_") or "sweep"
            out_path = scratch / f"sweep-{safe_mode}-{new_ulid('swp_')}.json"
            out_path.write_text(serialized + "\n", encoding="utf-8")
            res["full_output_file"] = str(out_path)
        except OSError:
            pass
        return res

    async def _dispatch_async(
        self, run: dict[str, Any], op: str, payload: dict[str, Any], conn: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        try:
            if op == "static":
                return self._attach_hunter_budget(run, op, await self._op_static(run, payload))
            if op == "race":
                return self._attach_hunter_budget(run, op, await self._op_race(run, payload))
            if op == "desync":
                return self._attach_hunter_budget(run, op, await self._op_desync(run, payload))
            if op == "build_start":
                return await self._op_build_start(run, payload)
            if op == "build_poll":
                return await self._op_build_poll(run, payload)
            if op == "js_extract":
                return self._attach_hunter_budget(run, op, await self._op_js_extract(run, payload))
            return {"ok": False, "error": f"unknown async op {op!r}"}
        except Exception as exc:
            log.error("gateway_error (async) op=%s run=%s: %s", op, run["run_id"], exc)
            self.store.append_event("gateway_error", {"op": op, "run_id": run["run_id"], "error": str(exc)})
            return {"ok": False, "error": str(exc)}

    def _dispatch_sync(self, run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            if op == "status":
                return self._op_status(payload, run=run)
            if op in self.V7_SYNC_OPS:
                return self._attach_hunter_budget(run, op, getattr(self, f"_op_{op}")(run, payload))
            if op == "sweep":
                mode = str(payload.get("mode") or payload.get("kind") or "id_swap").strip()
                res = self._op_sweep(run, payload)
                res = self._persist_large_sweep_output(run, mode, res)
                return self._attach_hunter_budget(run, op, res)
            if op == "probe":
                return self._attach_hunter_budget(run, op, self._op_probe(run, payload))
            if op == "crawl":
                return self._attach_hunter_budget(run, op, self._op_crawl(run, payload))
            if op == "obs":
                return self._attach_hunter_budget(run, op, self._op_obs(run, payload))
            if op == "fact":
                return self._attach_hunter_budget(run, op, self._op_fact(run, payload))
            if op == "obj":
                return self._attach_hunter_budget(run, op, self._op_obj(run, payload))
            if op == "session_list":
                return self._op_session_list(run, payload)
            if op == "session_set":
                return self._op_session_set(run, payload)
            if op == "session_import":
                return self._op_session_import(run, payload)
            if op == "session_check":
                return self._op_session_check(run, payload)
            if op == "session_delete":
                return self._op_session_delete(run, payload)
            if op in ("oob_new", "oob_poll", "oob_list"):
                return self._attach_hunter_budget(run, op, self._op_oob(run, op, payload))
            if op in ("js_mirror", "js_decompile"):
                return self._attach_hunter_budget(run, op, self._op_js(run, op, payload))
            if op == "jwt":
                return self._attach_hunter_budget(run, op, self._op_jwt(run, payload))
            if op == "proto":
                return self._attach_hunter_budget(run, op, self._op_proto(run, payload))
            if op == "oracle_replay":
                return self._op_oracle_replay(run, payload)
            return {"ok": False, "error": f"unknown op {op!r}"}
        except Exception as exc:
            log.error("gateway_error op=%s run=%s: %s", op, run["run_id"], exc)
            self.store.append_event("gateway_error", {"op": op, "run_id": run["run_id"], "error": str(exc)})
            return {"ok": False, "error": str(exc)}

    def _op_status(self, payload: dict[str, Any], *, run: dict[str, Any] | None = None) -> dict[str, Any]:
        """Host counters plus the authenticated caller's own hunt budget. Unauthenticated socket callers
        (``hb hq`` / host checks) receive host counters only."""
        out: dict[str, Any] = {
            "ok": True,
            "vpn_mode": self.config.vpn_mode,
            "frozen_hosts": self.guard.frozen_hosts(),
        }
        if run is not None:
            out["context_tokens"] = int(run.get("context_tokens") or 0)
            budget = self._run_budget_info(run)
            if budget is not None:
                out["budget"] = budget
        return out

    def _execute_scoped_http(
        self,
        run: dict[str, Any],
        target_id: str,
        actor: str,
        method: str,
        url: str,
        body: str | None = None,
        extra_headers: dict[str, str] | None = None,
        *,
        follow_redirects: bool = True,
        via_browser: bool = False,
    ) -> dict[str, Any]:
        prog, tgt, checker = self._scope_checker_for_target(target_id)
        dec = checker.check_url(url)
        if not dec.allowed:
            self.store.append_event("scope_denied", {"target_id": target_id, "url": url, "reason": dec.reason})
            return {"ok": False, "error": f"scope denied: {dec.reason}"}

        host = urlparse(url).hostname or ""
        req_path_shape = canonical_path_shape(url)
        ok, rl_reason, retry_s = self.guard.check_and_consume(
            host,
            float(prog["max_rps"]),
            path_shape=req_path_shape,
            is_static_asset=is_static_asset_request(method, urlparse(url).path or "/"),
        )
        if not ok:
            return {"ok": False, "error": rl_reason, "retry_after_s": retry_s}

        has_auth_override = bool(
            extra_headers and any(str(k).lower() in CREDENTIAL_HEADERS and str(v).strip() for k, v in extra_headers.items())
        )
        headers, expired_err = self.assemble_session_headers(prog, target_id, actor, extra_headers)
        if expired_err:
            return {"ok": False, "error": expired_err}
        sess = self.store.get_session(target_id, actor)

        # Every hop (including the first) is DNS-checked; every redirect hop is
        # re-checked against scope, the rate/WAF guard, and the request budget.
        chain: list[dict[str, Any]] = []
        deferred: dict[str, Any] | None = None
        cur_url, cur_method, cur_body = url, method.upper(), body
        hop_host = host
        req_t0 = time.perf_counter()
        while True:
            resolved_ips: list[str] | None = None
            if not self.allow_local_fixture_scope and not self.config.upstream_transport().uses_remote_proxy_dns:
                try:
                    _, _, resolved_ips = self._dns_cache.resolve_url(cur_url, allow_local_fixture_scope=False)
                except OSError as exc:
                    self.store.append_event("ssrf_denied", {"target_id": target_id, "url": cur_url, "error": str(exc)})
                    return {"ok": False, "error": f"ssrf denied: {exc}", "redirect_chain": chain}
            try:
                if self.http_transport == self._default_http_transport:
                    resp = self._default_http_transport(
                        cur_method,
                        cur_url,
                        headers,
                        cur_body,
                        resolved_ips=resolved_ips,
                    )
                else:
                    resp = self.http_transport(cur_method, cur_url, headers, cur_body)
            except Exception as exc:
                elapsed_ms = int(round((time.perf_counter() - req_t0) * 1000))
                self.store.append_event(
                    "http_transport_error",
                    {"target_id": target_id, "actor": actor, "url": cur_url, "elapsed_ms": elapsed_ms, "error": str(exc)[:240]},
                )
                return {"ok": False, "error": f"transport_error: {exc}", "elapsed_ms": elapsed_ms, "redirect_chain": chain}
            status = int(resp.get("status", 0))
            if is_waf_response(status, str(resp.get("body", ""))) or not follow_redirects or status not in _REDIRECT_STATUSES:
                break
            location = header_get(resp.get("headers") or {}, "location")
            if not location:
                break
            next_url = urljoin(cur_url, location)
            if len(chain) >= self.config.max_redirect_hops:
                chain.append({"url": cur_url, "status": status, "location": next_url})
                return {"ok": False, "error": f"redirect limit {self.config.max_redirect_hops} exceeded", "redirect_chain": chain}
            next_dec = checker.check_url(next_url)
            if not next_dec.allowed:
                chain.append({"url": cur_url, "status": status, "location": next_url})
                self.store.append_event("scope_denied", {"target_id": target_id, "url": next_url, "reason": next_dec.reason, "via": "redirect"})
                return {"ok": False, "error": f"redirect scope denied: {next_dec.reason}", "status": status, "redirect_chain": chain}
            next_host = urlparse(next_url).hostname or ""
            # A rate-limited hop is not followed now; the 3xx is
            # returned with the pending Location so the agent can fetch it later.
            ok, rl_reason, retry_s = self.guard.check_and_consume(
                next_host,
                float(prog["max_rps"]),
                path_shape=canonical_path_shape(next_url),
                is_static_asset=is_static_asset_request(cur_method, urlparse(next_url).path or "/"),
            )
            if not ok:
                deferred = {"location": next_url, "reason": rl_reason, "retry_after_s": retry_s}
                break
            chain.append({"url": cur_url, "status": status, "location": next_url})
            if next_host.lower() != hop_host.lower():
                headers = {k: v for k, v in headers.items() if k.lower() not in CREDENTIAL_HEADERS}
            if status == 303 or (status in (301, 302) and cur_method == "POST"):
                cur_method, cur_body = "GET", None
            cur_url, hop_host = next_url, next_host

        elapsed_ms = int(round((time.perf_counter() - req_t0) * 1000))
        resp_body = str(resp.get("body", ""))
        resp_headers = dict(resp.get("headers") or {})
        rate_waf = classify_rate_or_waf(status, resp_body, resp_headers)
        is_waf = False
        endpoint_429 = False
        if rate_waf == "waf_freeze":
            is_waf = True
            self._record_waf_freeze(prog, target_id, hop_host, status, run_id=str(run["run_id"]) if run and run["run_id"] else None)
        elif rate_waf == "endpoint_429":
            ep_outcome, _until = self.guard.trigger_endpoint_429(hop_host, canonical_path_shape(cur_url))
            if ep_outcome == "waf_freeze":
                is_waf = True
                self._record_waf_freeze(prog, target_id, hop_host, status, run_id=str(run["run_id"]) if run and run["run_id"] else None)
            else:
                endpoint_429 = True
                self.store.append_event("endpoint_429_cooldown", {"target_id": target_id, "host": hop_host, "path_shape": canonical_path_shape(cur_url)})
        else:
            self.guard.record_clean_response(hop_host)

        # Only trip `session_expired` when >= 3 consecutive 401/login-redirects occur on paths where
        # this actor's own stored session (never a manual Authorization override) previously succeeded (2xx),
        # so multi-auth realms and manual JWT probes never brick a valid stored session.
        streak_key = (target_id, actor)
        loc_hdr = header_get(resp_headers, "location") or ""
        is_auth_fail = status == 401 or (
            status in (301, 302, 303, 307) and bool(_LOGIN_REDIRECT_RE.search(urlparse(loc_hdr).path or ""))
        ) or any(
            h["status"] in (301, 302, 303, 307) and bool(_LOGIN_REDIRECT_RE.search(urlparse(str(h.get("location") or "")).path or ""))
            for h in chain
        )
        session_tripped = False
        if sess and not has_auth_override and is_auth_fail:
            sess_updated = str(sess["updated_at"] or "")
            if not hasattr(self, "_auth_fail_updated_at"):
                self._auth_fail_updated_at: dict[tuple[str, str], str] = {}
            if sess_updated and self._auth_fail_updated_at.get(streak_key) not in (None, sess_updated):
                self._auth_fail_streak.pop(streak_key, None)
            prior_ok = self.store.conn.execute(
                "SELECT 1 FROM observations WHERE target_id = ? AND LOWER(actor_profile) = LOWER(?) "
                "AND path_shape = ? AND status BETWEEN 200 AND 299 "
                "AND entities_json NOT LIKE '%\"auth_override\": true%' LIMIT 1",
                (target_id, actor, req_path_shape),
            ).fetchone()
            if prior_ok is not None:
                self._auth_fail_updated_at[streak_key] = sess_updated
                streak = self._auth_fail_streak.get(streak_key, 0) + 1
                self._auth_fail_streak[streak_key] = streak
                if streak >= 3:
                    session_tripped = True
                    _svc_handle_session_expired(
                        self.store,
                        self.config,
                        target_id,
                        actor,
                        streak=streak,
                        via="gateway",
                        status=status,
                        path_shape=req_path_shape,
                        reauth_coordinator=self._reauth,
                        clear_streak_cb=self._clear_actor_streak,
                        notifier=self.notifier,
                    )
        elif not has_auth_override and not is_auth_fail and 200 <= status < 400:
            self._auth_fail_streak.pop(streak_key, None)
            if hasattr(self, "_auth_fail_updated_at"):
                self._auth_fail_updated_at.pop(streak_key, None)

        sanitized_req_headers = {
            k: ("[REDACTED]" if str(k).lower() in CREDENTIAL_HEADERS else v)
            for k, v in (extra_headers or {}).items()
        }
        recorded_actor = actor
        if has_auth_override and str(actor).strip().lower() in ("unauth", "direct"):
            cred_sig = "|".join(
                f"{str(k).lower()}={str(v).strip()}"
                for k, v in sorted((extra_headers or {}).items(), key=lambda kv: str(kv[0]).lower())
                if str(k).lower() in CREDENTIAL_HEADERS and str(v).strip()
            )
            recorded_actor = f"auth_{sha256_text(cred_sig)[:8]}"
        web_ops = _surface_module("web", "ops")
        extra_ent: dict[str, Any] = {"elapsed_ms": elapsed_ms}
        if has_auth_override:
            extra_ent["auth_override"] = True
        persisted = web_ops.persist_observation(
            self.store,
            self.config.flows_dir,
            target_id=target_id,
            actor=recorded_actor,
            method=method.upper(),
            url=cur_url,
            req_headers=headers,
            req_body=body,
            status=status,
            resp_headers=resp_headers,
            resp_body=resp_body,
            content_type=resp.get("content_type"),
            flow_payload={
                "url": url,
                "method": method.upper(),
                "actor": recorded_actor,
                "via": "gateway_http",
                "status": status,
                "content_type": resp.get("content_type"),
                "request_body": body,
                "request_headers": sanitized_req_headers,
                "response_headers": resp_headers,
                "response_body": resp_body,
                "elapsed_ms": elapsed_ms,
                "final_url": cur_url,
                "redirect_chain": chain,
            },
            extra_entities=extra_ent,
            host=hop_host,
            unreliable=1 if is_waf else 0,
            stitch_workflow=True,
            run_id=str(run["run_id"]) if run and run["run_id"] else None,
        )
        flow_id = str(persisted["flow_id"])
        auto_ids = persisted["auto_ids"]
        signals = list(persisted["signals"])
        body_file = web_ops.persist_body_file(
            self.notes_path(target_id, str(run["role"]), run_id=str(run["run_id"])) / "scratch", flow_id, resp_body
        )
        receipt = web_ops.build_compact_receipt(
            flow_id=flow_id,
            status=status,
            elapsed_ms=elapsed_ms,
            content_type=resp.get("content_type"),
            resp_headers=resp_headers,
            resp_body=resp_body,
            body_file=body_file,
            auto_ids=auto_ids,
            signals=signals,
            final_url=cur_url,
            redirect_chain=chain,
            is_waf=is_waf,
            deferred=deferred,
        )
        if endpoint_429 and receipt["ok"]:
            receipt["ok"] = False
            receipt["error"] = "endpoint_rate_limited"
            receipt["retry_after_s"] = 60.0
        if session_tripped:
            receipt.setdefault("signals", []).append(f"SESSION_EXPIRED:{actor}")
        return receipt

    def _record_waf_freeze(
        self,
        prog: dict[str, Any],
        target_id: str,
        host: str,
        status: int,
        *,
        source: str = "http",
        run_id: str | None = None,
    ) -> None:
        self.guard.trigger_waf_freeze(host, target_id=target_id, status=status, source=source)
        now_iso = utc_now_iso()
        self.store.open_lockout(
            target_id,
            "waf_freeze",
            scope_key=host.lower(),
            reason=f"HTTP {status} rate/WAF block on {host} ({source})",
            started_at=now_iso,
            expires_at=utc_now_iso(self.config.waf_freeze_seconds),
        )
        self.store.insert_fact(
            Fact(
                fact_id=new_ulid("fact_"),
                program_id=str(prog["program_id"]),
                target_id=target_id,
                fact_kind="waf",
                summary=f"HTTP {status} rate/WAF block on {host} ({source}); host frozen for {self.config.waf_freeze_seconds}s",
                created_at=now_iso,
                run_id=run_id,
            )
        )
        self.store.append_event("waf_freeze", {"host": host, "status": status, "target_id": target_id, "source": source})
        self.notifier(
            "Hackbot WAF Cooldown Triggered",
            {"host": host, "status": status, "freeze_s": self.config.waf_freeze_seconds, "source": source},
        )

    def _op_sweep(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tid = str(run["target_id"])
        raw_mode = str(payload.get("mode") or payload.get("kind") or "id_swap").strip()
        mode = {
            "authz_matrix": "authz-matrix",
            "fk_graft": "fk-graft",
            "parser_diff": "parser-diff",
            "error_precedence": "error-precedence",
            "cache_poison": "cache-poison",
            "cache_deception": "cache-deception",
        }.get(raw_mode, raw_mode)
        url = str(payload.get("url") or "")
        method = str(payload.get("method", "GET"))
        owner = str(payload.get("actor_owner") or payload.get("from_actor") or "user_a")
        probe = str(payload.get("actor_probe") or payload.get("as_actor") or "user_b")
        req_body = payload.get("body")
        _strip_hdrs = CREDENTIAL_HEADERS | frozenset({"host", "content-length", "transfer-encoding"})
        req_headers_acc: dict[str, str] = {}

        # Resolve flow_id across ALL sweep modes (not only fk-graft) so `hb sweep <flow_id> --mode authz-matrix` works.
        flow_id = payload.get("flow_id")
        if not flow_id and url.startswith("flow_"):
            flow_id = url
            url = ""
        if flow_id and mode != "workflow":
            obs = self.store.get_observation(str(flow_id))
            if not obs or str(obs["target_id"]) != tid:
                return {"ok": False, "error": f"flow {flow_id!r} not found for this target"}
            raw = self._read_flow_json(obs["flow_file_ref"])
            if raw is not None:
                url = url or str(raw.get("url") or "")
                method = str(raw.get("method") or obs["method"] or method)
                if req_body is None:
                    req_body = raw.get("request_body")
                raw_req_hdrs = raw.get("request_headers")
                if isinstance(raw_req_hdrs, dict):
                    for hk, hv in raw_req_hdrs.items():
                        if str(hk).lower() not in _strip_hdrs:
                            req_headers_acc[str(hk)] = str(hv)
            if not url:
                url = f"https://{obs['host']}{obs['path_shape']}"
                method = str(obs["method"] or method)

        payload_hdrs = payload.get("headers")
        if isinstance(payload_hdrs, dict):
            for hk, hv in payload_hdrs.items():
                if str(hk).lower() not in _strip_hdrs:
                    req_headers_acc[str(hk)] = str(hv)
        req_headers: dict[str, str] | None = req_headers_acc or None

        # A raw-string body (e.g. error-precedence's malformed JSON) is sent verbatim; a dict is JSON-encoded.
        # Pace smoothly on normal host_rate_limit spacing (never retrying waf_frozen or endpoint_429).
        follow_redirs = mode not in ("cache-poison", "cache-deception")

        def caller(
            actor: str,
            method: str,
            url: str,
            body: Any,
            headers: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            body_str = body if (body is None or isinstance(body, str)) else json.dumps(body)
            merged_hdrs: dict[str, str] = {}
            if isinstance(body_str, str) and body_str.lstrip().startswith(("{", "[")):
                merged_hdrs["Content-Type"] = "application/json"
            if headers:
                for hk, hv in headers.items():
                    low = str(hk).lower()
                    if low in CREDENTIAL_HEADERS and (mode != "workflow" or low != "cookie"):
                        continue
                    if low in ("host", "content-length", "transfer-encoding"):
                        continue
                    if low == "content-type":
                        merged_hdrs = {k: v for k, v in merged_hdrs.items() if k.lower() != "content-type"}
                    merged_hdrs[str(hk)] = str(hv)
            return self._execute_paced_http(
                run,
                tid,
                actor,
                method,
                url,
                body_str,
                extra_headers=merged_hdrs or None,
                follow_redirects=follow_redirs,
            )

        if mode in ("id_swap", "matrix", "soft404", "error-precedence", "cache-poison", "cache-deception") and not url.strip():
            return {
                "ok": False,
                "error": (
                    f"sweep --mode {mode} requires a target URL or flow_id "
                    "(pass `<url|flow_id>`; `--mode autorize|authz-matrix|fk-graft|workflow` can run without a target)"
                ),
            }

        resume_id = str(payload.get("resume") or "").strip() or None

        if mode == "id_swap":
            ckpt_meta: dict[str, Any] = {}
            try:
                findings = self.sweeper.sweep_id_swap(
                    tid,
                    url,
                    caller,
                    method=method,
                    actor_owner=owner,
                    actor_probe=probe,
                    body=req_body,
                    headers=req_headers,
                    resume_checkpoint_id=resume_id,
                    checkpoint_out=ckpt_meta,
                )
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "findings": [asdict(f) for f in findings], **ckpt_meta}
        if mode == "matrix":
            stored_actors = [
                str(r["actor_profile"])
                for r in self.store.list_sessions(tid)
                if not str(r["actor_profile"]).startswith("auth_")
                and (str(r["status"]) if "status" in r.keys() else "valid") != "expired"
            ]
            actors = tuple(payload.get("actors") or (stored_actors if stored_actors else ("user_a", "user_b", "admin")))
            res = self.sweeper.diff_status_matrix(url, method, actors, caller, body=req_body, headers=req_headers)
            rows = res.get("matrix") or {}
            if rows and all("error" in v for v in rows.values()):
                first_err = next((str(v.get("error") or "") for v in rows.values() if v.get("error")), "all actors failed")
                return {"ok": False, "error": f"all actors errored: {first_err}", **res}
            return {"ok": True, **res}
        if mode == "authz-matrix":
            stored_actors = [
                str(r["actor_profile"])
                for r in self.store.list_sessions(tid)
                if not str(r["actor_profile"]).startswith("auth_")
                and (str(r["status"]) if "status" in r.keys() else "valid") != "expired"
            ]
            default_actors = ("unauth", *stored_actors) if stored_actors else ("unauth", "user_a", "user_b", "admin")
            actors = tuple(payload.get("actors") or default_actors)
            if not url.strip():
                return self.sweeper.authz_matrix_auto_surface(
                    tid,
                    caller,
                    owner_actor=owner,
                    actors=actors,
                    limit=int(payload.get("limit") or 15),
                    path_filter=str(payload.get("path_filter") or "").strip() or None,
                )
            try:
                res = self.sweeper.authz_matrix(
                    tid,
                    url,
                    caller,
                    method=method,
                    body=req_body,
                    headers=req_headers,
                    actors=actors,
                    resume_checkpoint_id=resume_id,
                )
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            rows = res.get("matrix") or {}
            if rows and all("error" in v for v in rows.values()) and not res.get("incomplete"):
                first_err = next((str(v.get("error") or "") for v in rows.values() if v.get("error")), "all actors failed")
                return {"ok": False, "error": f"all actors errored: {first_err}", **res}
            return {"ok": True, **res}
        if mode == "fk-graft":
            if not url.strip():
                return self.sweeper.fk_graft_auto_surface(
                    tid,
                    caller,
                    from_actor=owner,
                    as_actor=probe,
                    limit=int(payload.get("limit") or 15),
                    path_filter=str(payload.get("path_filter") or "").strip() or None,
                )
            res = self.sweeper.fk_graft(
                tid, url, method, req_body, caller, from_actor=owner, as_actor=probe, headers=req_headers
            )
            if res.get("skipped") or (not res.get("grafted_fields") and not res.get("matched_owner_fields")):
                return {
                    **res,
                    "ok": False,
                    "error": (
                        f"no matching {owner!r} object fields found in request body; nothing was grafted "
                        "(verify `hb obj list` and `--actor-owner`)"
                    ),
                }
            if int(res.get("status") or 0) == 415:
                return {
                    **res,
                    "ok": False,
                    "error": "fk-graft target returned HTTP 415 Unsupported Media Type; payload was not parsed",
                }
            return {"ok": True, **res}
        if mode == "soft404":
            eff_actor = str((payload.get("actors") or [None])[0] or owner).strip() or owner
            return {"ok": True, **self.sweeper.calibrate_soft404(url, caller, actor=eff_actor)}
        if mode == "error-precedence":
            eff_actor = str((payload.get("actors") or [None])[0] or owner).strip() or owner
            return {
                "ok": True,
                **self.sweeper.error_precedence(
                    url, caller, method=method, body=req_body, headers=req_headers, actor=eff_actor
                ),
            }
        if mode == "workflow":
            wf_mod = _surface_module("web", "workflow")
            return wf_mod.run_workflow_sweep(
                self.store, tid, {**payload, "actor_owner": owner, "actor_probe": probe}, caller
            )
        if mode == "autorize":
            probe_actors = tuple(payload.get("actors") or ("unauth", probe))
            return {
                "ok": True,
                **self.sweeper.autorize_replay(
                    tid,
                    caller,
                    owner_actor=owner,
                    probe_actors=probe_actors,
                    limit=int(payload.get("limit") or 25),
                    path_filter=str(payload.get("path_filter") or "").strip() or None,
                ),
            }
        if mode == "cache-poison":
            eff_actor = str((payload.get("actors") or [None])[0] or payload.get("actor_owner") or "unauth").strip() or "unauth"
            return self.sweeper.cache_poison_probe(url, caller, actor=eff_actor, method=method)
        if mode == "cache-deception":
            eff_owner = str((payload.get("actors") or [None])[0] or owner).strip() or owner
            return self.sweeper.cache_deception_probe(tid, url, caller, actor_owner=eff_owner, actor_unauth="unauth", method=method)
        if mode == "parser-diff":
            eff_actor = str((payload.get("actors") or [None])[0] or owner).strip() or owner
            if not url.strip():
                return self.sweeper.parser_diff_auto_surface(
                    tid,
                    caller,
                    actor=eff_actor,
                    limit=int(payload.get("limit") or 10),
                    path_filter=str(payload.get("path_filter") or "").strip() or None,
                )
            return self.sweeper.parser_diff(
                tid,
                url,
                caller,
                method=method,
                actor=eff_actor,
                body=req_body,
                headers=req_headers,
                resume_checkpoint_id=resume_id,
            )
        return {"ok": False, "error": f"unknown sweep mode {mode!r}"}

    def _op_crawl(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        crawl_mod = _surface_module("web", "crawl")
        return crawl_mod.crawl_authenticated(self, run, payload)

    def _op_probe(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        """Scoped, RPS-paced batch prober (JSON mutations, path discovery with soft-404/wildcard collapse, or header fuzzing)."""
        tid = str(run["target_id"])
        base_url = str(payload.get("url") or "").strip()
        if not base_url:
            return {"ok": False, "error": "probe requires a target `url`"}
        method = str(payload.get("method") or "GET").upper()
        raw_actor = str(payload.get("actor") or "").strip()
        base_body = payload.get("base_body")
        extra_headers = payload.get("headers") if isinstance(payload.get("headers"), dict) else None
        has_auth_override = bool(
            extra_headers and any(str(k).lower() in CREDENTIAL_HEADERS and str(v).strip() for k, v in extra_headers.items())
        )
        actor = raw_actor if raw_actor else ("unauth" if has_auth_override else "user_a")
        actor_label = "custom_header" if (has_auth_override and not raw_actor) else actor

        def paced_call(
            a: str,
            m: str,
            u: str,
            b: Any = None,
            hdrs: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            body = b if (b is None or isinstance(b, str)) else json.dumps(b)
            merged_hdrs = dict(extra_headers or {})
            if hdrs:
                merged_hdrs.update(hdrs)
            if body is not None and not any(k.lower() == "content-type" for k in merged_hdrs):
                if body.lstrip().startswith(("{", "[")):
                    merged_hdrs["Content-Type"] = "application/json"
            return self._execute_paced_http(
                run,
                tid,
                a,
                m,
                u,
                body,
                extra_headers=merged_hdrs or None,
                follow_redirects=False,
            )

        resume_id = str(payload.get("resume") or "").strip() or None

        # Mode 1: JSON body mutation replay (`ParameterSweeper.replay_set`)
        mutations = payload.get("mutations")
        if isinstance(mutations, list) and mutations:
            capped = [m for m in mutations[:30] if isinstance(m, dict)]
            if not capped:
                return {"ok": False, "error": "mutations must be a non-empty list of JSON objects"}
            eff_method = method if method != "GET" else "POST"
            ckpt_meta: dict[str, Any] = {}
            try:
                outcomes = self.sweeper.replay_set(
                    base_url,
                    eff_method,
                    actor,
                    capped,
                    lambda a, m, u, b: paced_call(a, m, u, b),
                    base_body=base_body if isinstance(base_body, dict) else None,
                    target_id=tid,
                    resume_checkpoint_id=resume_id,
                    checkpoint_out=ckpt_meta,
                )
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            return {
                "ok": True,
                "mode": "mutations",
                "url": base_url,
                "method": eff_method,
                "actor": actor_label,
                **({"auth_override": True} if has_auth_override else {}),
                "total_sent": len(outcomes),
                "outcomes": outcomes,
                **ckpt_meta,
            }

        # Mode 2: Header value probing with no-header baseline collapse
        header_name = str(payload.get("header_name") or "").strip()
        values = payload.get("values")
        if header_name and isinstance(values, list) and values:
            supplied = len(values)
            truncated = supplied > 25
            base_res = paced_call(actor, method, base_url, base_body)
            if base_res.get("ok") is False and base_res.get("flow_id") is None:
                return {"ok": False, "error": str(base_res.get("error") or "baseline request failed")}
            base_status = int(base_res.get("status", 0))
            base_sig = _web_sweep.body_signature(_web_sweep.receipt_body(base_res))
            interesting: list[dict[str, Any]] = []
            collapsed = 0
            stopped_reason: str | None = None
            sent = 0
            for raw_val in values[:25]:
                val = str(raw_val)
                res = paced_call(actor, method, base_url, base_body, {header_name: val})
                sent += 1
                if res.get("ok") is False and res.get("flow_id") is None:
                    err = str(res.get("error") or "")
                    if any(k in err for k in ("waf_frozen", "rate_limit", "budget", "session_expired")):
                        stopped_reason = err
                        break
                    interesting.append({"value": val, "error": err})
                    continue
                st = int(res.get("status", 0))
                rbody = _web_sweep.receipt_body(res)
                sig = _web_sweep.body_signature(rbody)
                if st == base_status and sig == base_sig:
                    collapsed += 1
                    if base_status == 401 and collapsed >= 3 and not interesting:
                        stopped_reason = "auth_gated_early_stop"
                        break
                else:
                    interesting.append(
                        {
                            "value": val,
                            "status": st,
                            "body_len": len(rbody),
                            "flow_id": res.get("flow_id"),
                            "preview": " ".join(rbody[:240].split()),
                            "signals": res.get("signals", []),
                        }
                    )
            return {
                "ok": True,
                "mode": "headers",
                "url": base_url,
                "method": method,
                "actor": actor_label,
                **({"auth_override": True} if has_auth_override else {}),
                "header_name": header_name,
                "baseline": {"status": base_status, "flow_id": base_res.get("flow_id")},
                "supplied": supplied,
                "truncated": truncated,
                "total_sent": sent,
                "collapsed_baseline_count": collapsed,
                "interesting": interesting,
                **({"stopped_reason": stopped_reason} if stopped_reason else {}),
            }

        # Mode 3: Scoped path discovery with per-parent soft-404 / parameterized-route wildcard collapse
        paths = payload.get("paths")
        if isinstance(paths, list) and paths:
            supplied = len(paths)
            truncated = supplied > 40
            parsed_base = urlparse(base_url)
            origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
            base_prefix = parsed_base.path.rstrip("/")
            resolved_urls: list[str] = []
            for p in paths[:40]:
                ps = str(p).strip()
                if not ps:
                    continue
                if ps.startswith(("http://", "https://")):
                    resolved_urls.append(ps)
                elif ps.startswith("/"):
                    resolved_urls.append(f"{origin}{ps}")
                else:
                    resolved_urls.append(f"{origin}{base_prefix}/{ps}")
            # Calibrate nonexistent baseline per unique parent directory so catch-all SPA / `{id}` wildcard routes collapse automatically.
            parent_baselines: dict[str, tuple[int, str]] = {}
            interesting = []
            collapsed = 0
            stopped_reason = None
            sent = 0
            for target_url in resolved_urls:
                up = urlparse(target_url)
                parent = (up.path.rsplit("/", 1)[0] or "") if "/" in up.path else ""
                bkey = f"{up.scheme}://{up.netloc}{parent}"
                if bkey not in parent_baselines:
                    bogus_url = f"{bkey}/hb-nonexistent-9c3f1a"
                    bres = paced_call(actor, method, bogus_url, None)
                    if bres.get("ok") is False and bres.get("flow_id") is None:
                        err = str(bres.get("error") or "")
                        if any(k in err for k in ("waf_frozen", "rate_limit", "budget", "session_expired")):
                            stopped_reason = err
                            break
                        parent_baselines[bkey] = (-1, "")
                    else:
                        parent_baselines[bkey] = (
                            int(bres.get("status", 0)),
                            _web_sweep.body_signature(_web_sweep.receipt_body(bres)),
                        )
                res = paced_call(actor, method, target_url, base_body)
                sent += 1
                if res.get("ok") is False and res.get("flow_id") is None:
                    err = str(res.get("error") or "")
                    if any(k in err for k in ("waf_frozen", "rate_limit", "budget", "session_expired")):
                        stopped_reason = err
                        break
                    interesting.append({"url": target_url, "error": err})
                    continue
                st = int(res.get("status", 0))
                rbody = _web_sweep.receipt_body(res)
                sig = _web_sweep.body_signature(rbody)
                b_st, b_sig = parent_baselines.get(bkey, (-1, ""))
                if st == b_st and sig == b_sig:
                    collapsed += 1
                    continue
                if st == 404 and b_st == 404:
                    collapsed += 1
                    continue
                interesting.append(
                    {
                        "url": target_url,
                        "status": st,
                        "body_len": len(rbody),
                        "flow_id": res.get("flow_id"),
                        "preview": " ".join(rbody[:240].split()),
                        "signals": res.get("signals", []),
                    }
                )
            return {
                "ok": True,
                "mode": "paths",
                "base_url": base_url,
                "method": method,
                "actor": actor_label,
                **({"auth_override": True} if has_auth_override else {}),
                "supplied": supplied,
                "truncated": truncated,
                "total_sent": sent,
                "collapsed_baseline_count": collapsed,
                "interesting": interesting,
                **({"stopped_reason": stopped_reason} if stopped_reason else {}),
            }

        # Mode 4: Arjun-style batched binary-search parameter miner (`query`, `json`, `form`, `both`, or `all`)
        mine_mode = str(payload.get("mine_params") or "").strip().lower()
        if mine_mode in ("query", "json", "form", "both", "all"):
            param_names = payload.get("param_names") if isinstance(payload.get("param_names"), list) else None
            vocab_names = (
                None
                if param_names is not None
                else _web_sweep.harvest_target_param_names(self.store, tid)
            )
            if mine_mode == "both":
                locations: tuple[str, ...] = ("query", "json")
            elif mine_mode == "all":
                locations = ("query", "json", "form")
            else:
                locations = (mine_mode,)
            all_discovered: list[dict[str, Any]] = []
            total_reqs = 0
            per_loc: dict[str, Any] = {}
            stopped_reasons: list[str] = []
            incomplete_warnings: list[str] = []
            last_checkpoint_id: str | None = None
            resumed_from: str | None = None
            checkpoint_completed = False
            loc_start_idx = 0
            if resume_id and len(locations) > 1:
                ckpt_row = self.store.get_sweep_checkpoint(resume_id)
                if ckpt_row is None:
                    return {"ok": False, "error": f"checkpoint {resume_id!r} not found"}
                if param_names is not None:
                    cand_names = [str(n).strip() for n in param_names if str(n).strip()][:120]
                else:
                    seen_p: set[str] = set()
                    cand_names = []
                    for src in (vocab_names or [], list(_web_sweep.CURATED_PARAM_NAMES)):
                        for raw_n in src:
                            n = str(raw_n).strip()
                            if not n or n in seen_p:
                                continue
                            seen_p.add(n)
                            cand_names.append(n)
                            if len(cand_names) >= 120:
                                break
                        if len(cand_names) >= 120:
                            break
                for l_idx, cand_loc in enumerate(locations):
                    eff_m = method.upper()
                    if cand_loc in ("json", "form") and eff_m == "GET":
                        eff_m = "POST"
                    h = _web_sweep.compute_sweep_params_hash(
                        "mine_parameters",
                        url=base_url,
                        method=eff_m,
                        actor=actor,
                        location=cand_loc,
                        base_body=base_body if isinstance(base_body, dict) else None,
                        names=cand_names,
                        step=15,
                    )
                    if h == str(ckpt_row["params_hash"]):
                        loc_start_idx = l_idx
                        break
            for l_idx, loc in enumerate(locations):
                if l_idx < loc_start_idx:
                    continue
                loc_caller = (
                    (lambda a, m, u, b: paced_call(a, m, u, b, {"Content-Type": "application/x-www-form-urlencoded"}))
                    if loc == "form"
                    else (lambda a, m, u, b: paced_call(a, m, u, b))
                )
                use_resume = resume_id if (resume_id and l_idx == loc_start_idx) else None
                try:
                    mres = _web_sweep.mine_parameters(
                        base_url,
                        loc_caller,
                        method=method,
                        actor=actor,
                        location=loc,
                        param_names=param_names,
                        vocab_names=vocab_names,
                        base_body=base_body if isinstance(base_body, dict) else None,
                        store=self.store,
                        target_id=tid,
                        resume_checkpoint_id=use_resume,
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                if not mres.get("ok"):
                    return mres
                total_reqs += int(mres.get("requests_sent") or 0)
                all_discovered.extend(mres.get("discovered") or [])
                if mres.get("checkpoint_id"):
                    last_checkpoint_id = str(mres["checkpoint_id"])
                if mres.get("resumed_from"):
                    resumed_from = str(mres["resumed_from"])
                    checkpoint_completed = bool(mres.get("checkpoint_completed"))
                sr_raw = str(mres.get("stopped_reason") or "")
                get_only_skip = (
                    mine_mode in ("both", "all")
                    and method == "GET"
                    and loc in ("json", "form")
                    and sr_raw == "baseline_rejected_405"
                )
                per_loc[loc] = {
                    "params_total": mres.get("params_total"),
                    "params_tested": mres.get("params_tested"),
                    "vocab_count": mres.get("vocab_count", 0),
                    "requests_sent": mres.get("requests_sent"),
                    "discovered_count": len(mres.get("discovered") or []),
                    **({"checkpoint_id": mres["checkpoint_id"]} if mres.get("checkpoint_id") else {}),
                    **(
                        {"skipped": True, "skipped_reason": "get_only_endpoint_405"}
                        if get_only_skip
                        else ({"incomplete": True, "stopped_reason": sr_raw} if sr_raw else {})
                    ),
                }
                if sr_raw and not get_only_skip:
                    stopped_reasons.append(f"{loc}:{sr_raw}")
                    incomplete_warnings.append(str(mres.get("warning") or f"INCOMPLETE ({sr_raw})"))
                    # Hard-stop remaining locations on rate-limit/WAF/budget; continue across locations on per-location rejections (e.g. form CSRF vs json!)
                    if any(tok in sr_raw for tok in ("waf_frozen", "rate_limit", "budget", "session_expired")):
                        break
            return {
                "ok": True,
                "mode": "mine_params",
                "mine_location": mine_mode,
                "url": base_url,
                "method": method,
                "actor": actor_label,
                **({"auth_override": True} if has_auth_override else {}),
                "vocab_harvested_count": len(vocab_names or []),
                "requests_sent": total_reqs,
                "per_location": per_loc,
                "discovered": all_discovered,
                **({"checkpoint_id": last_checkpoint_id} if last_checkpoint_id else {}),
                **({"resumed_from": resumed_from, "checkpoint_completed": checkpoint_completed} if resumed_from else {}),
                **(
                    {
                        "incomplete": True,
                        "stopped_reason": "; ".join(stopped_reasons),
                        "warning": " | ".join(incomplete_warnings),
                    }
                    if stopped_reasons
                    else {}
                ),
            }

        return {"ok": False, "error": "probe requires one of: `paths`, `mutations`, `mine_params`, or `header_name` + `values`"}

    def _read_obs_flow(
        self,
        tid: str,
        fid: str,
        *,
        brief: bool = False,
        body_only: bool = False,
        raw_headers: bool = False,
        redact_secrets: bool = False,
        max_body: int | None = None,
        full: bool = False,
    ) -> dict[str, Any] | None:
        row = self.store.get_observation(fid)
        if not row or row["target_id"] != tid:
            return None
        web_ops = _surface_module("web", "ops")
        seen_t = self._inspected_flows.setdefault(tid, set())
        if fid not in seen_t:
            seen_t.add(fid)
            try:
                web_ops.record_inspected_flow(self.config.var_dir, tid, fid)
            except OSError:
                pass
        return read_obs_flow(
            self.store,
            tid,
            fid,
            brief=brief,
            body_only=body_only,
            raw_headers=raw_headers,
            redact_secrets=redact_secrets,
            max_body=max_body,
            full=full,
            flow_reader=self._read_flow_json,
        )

    @staticmethod
    def _match_status_filter(status: int, status_filter: str) -> bool:
        return _match_status_filter(status, status_filter)

    _OBS_MAX_PATTERN_LEN = 256
    _OBS_MAX_BODY_CHARS = 32_768

    def _allowed_judge_flow_ids(self, run: dict[str, Any]) -> set[str]:
        """Return flow_ids visible to an assigned-candidate judge (`final_gate`):
        flows cited by its assigned/verdicted candidate(s) or produced by its `oracle_replay` calls."""
        tid = str(run["target_id"])
        rid = str(run["run_id"])
        cand_ids: set[int] = set()
        if run.get("current_cand_id") is not None:
            cand_ids.add(int(run["current_cand_id"]))
        cap = self._run_cap(run)
        if cap.cand_id is not None:
            cand_ids.add(int(cap.cand_id))
        for vr in self.store.conn.execute("SELECT DISTINCT cand_id FROM verdicts WHERE run_id = ?", (rid,)).fetchall():
            cand_ids.add(int(vr[0]))

        allowed: set[str] = set()
        flow_rx = re.compile(r"\bflow_[A-Za-z0-9_-]{4,}\b")
        for cid in cand_ids:
            cand = self.store.get_candidate(cid)
            if cand is None or str(cand["target_id"]) != tid:
                continue
            for v in self.store.list_verdicts_with_models(cid):
                pa = safe_json_loads(v["proof_artifacts_json"], {})
                if isinstance(pa, dict):
                    for key in ("proof_flows", "control_flows"):
                        for fid in pa.get(key) or []:
                            s = str(fid).strip()
                            if s:
                                allowed.add(s)
            for txt in (cand["attacker_story"], cand["new_evidence"]):
                if txt:
                    allowed.update(flow_rx.findall(str(txt)))
            draft = self.store.get_draft(cid)
            if draft is not None and draft["markdown"]:
                allowed.update(flow_rx.findall(str(draft["markdown"])))
            for rep in self.store.list_oracle_replays(tid, cand_id=cid):
                allowed.add(str(rep["parent_flow_id"]))
                allowed.add(str(rep["replay_flow_id"]))
            # Host-only evidence-pack flow allowlist (written by host `pipeline.py` under `<var_dir>/candidates/`):
            # lets `final_gate` inspect flows the host itself surfaced in `evidence-<cid>.json` without ever
            # trusting agent-writable files inside `notes/final_gate/`.
            pack_allow = self.config.var_dir / "candidates" / f"{tid}-cand-{cid}-pack-flows.json"
            if pack_allow.is_file():
                for fid in safe_json_loads(pack_allow.read_text(encoding="utf-8", errors="replace"), []) or []:
                    s = str(fid).strip()
                    if s:
                        allowed.add(s)
        for rep in self.store.list_oracle_replays(tid, run_id=rid):
            allowed.add(str(rep["parent_flow_id"]))
            allowed.add(str(rep["replay_flow_id"]))
        for obs in self.store.conn.execute(
            "SELECT flow_id FROM observations WHERE target_id = ? AND run_id = ?",
            (tid, rid),
        ).fetchall():
            allowed.add(str(obs["flow_id"]))
        return allowed

    def _judge_is_blind(self, run: dict[str, Any]) -> bool:
        cid = run.get("current_cand_id")
        if cid is None:
            return True
        cand = self.store.get_candidate(int(cid))
        if cand is None:
            return True
        return self._blind(run, cand)

    def _op_obs(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "list"))
        tid = str(run["target_id"])
        role = str(run["role"])
        proj = ROLE_PROJECTIONS.get(role)
        # Keep `final_gate` candidate-flow-scoped while blind (before `hb prior`), then unlock
        # target-wide redacted HTTP observations post-prior so the judge can empirically verify
        # negative controls and target-wide evidence without breaking narrative isolation.
        scoped_flows: set[str] | None = (
            self._allowed_judge_flow_ids(run)
            if (proj is not None and proj.obs_scope == "assigned_candidate" and self._judge_is_blind(run))
            else None
        )
        redact_secrets = role == "final_gate"
        if action == "diff":
            flow_ids = payload.get("flow_ids")
            flow_a = str(payload.get("flow_a") or (flow_ids[0] if isinstance(flow_ids, list) and len(flow_ids) >= 1 else "") or "").strip()
            flow_b = str(payload.get("flow_b") or (flow_ids[1] if isinstance(flow_ids, list) and len(flow_ids) >= 2 else "") or "").strip()
            if not flow_a or not flow_b:
                return {"ok": False, "error": "obs diff requires flow_a and flow_b"}
            if scoped_flows is not None:
                for fid in (flow_a, flow_b):
                    if fid not in scoped_flows:
                        return {
                            "ok": False,
                            "error": f"{role} isolation: flow {fid!r} is outside your assigned candidate's cited flows or oracle replays",
                        }
            raw_headers = bool(payload.get("raw_headers"))
            fa = self._read_obs_flow(tid, flow_a, raw_headers=raw_headers, redact_secrets=redact_secrets)
            if fa is None:
                return {"ok": False, "error": f"flow {flow_a} not found"}
            fb = self._read_obs_flow(tid, flow_b, raw_headers=raw_headers, redact_secrets=redact_secrets)
            if fb is None:
                return {"ok": False, "error": f"flow {flow_b} not found"}
            web_ops = _surface_module("web", "ops")
            diff = web_ops.diff_flows(fa, fb)
            if redact_secrets:
                diff = redact_data(diff)
            return {"ok": True, "flow_a": flow_a, "flow_b": flow_b, **diff}
        if action == "jwt":
            fid = str(payload.get("flow_id") or "").strip()
            if not fid:
                return {"ok": False, "error": "obs jwt requires flow_id"}
            if scoped_flows is not None and fid not in scoped_flows:
                return {
                    "ok": False,
                    "error": f"{role} isolation: flow {fid!r} is outside your assigned candidate's cited flows or oracle replays",
                }
            t_row = self.store.get_target(tid)
            shared = Path(str(t_row["shared_folder"])) if (t_row and t_row["shared_folder"]) else None
            jwt_mod = _surface_module("web", "jwt_proto")
            return jwt_mod.inspect_flow_jwts(
                self.store,
                tid,
                fid,
                pubkey_flow_id=str(payload.get("pubkey_flow_id") or "").strip() or None,
                shared_folder=shared,
            )
        if action == "export":
            raw_ids = payload.get("flow_ids")
            if isinstance(raw_ids, list):
                fids = [str(x).strip() for x in raw_ids if str(x).strip()]
            else:
                one = str(payload.get("flow_id") or "").strip()
                fids = [one] if one else []
            if scoped_flows is not None:
                denied = [fid for fid in fids if fid not in scoped_flows]
                if denied:
                    return {
                        "ok": False,
                        "error": f"{role} isolation: flows {denied} are outside your assigned candidate's cited flows or oracle replays",
                        "denied": denied,
                    }
            fmt = str(payload.get("format") or "har").strip().lower()
            redact = bool(payload.get("redact")) or redact_secrets
            return export_obs_flows(self.store, tid, fids, fmt=fmt, redact=redact)
        if action == "get":
            brief = bool(payload.get("brief"))
            body_only = bool(payload.get("body_only"))
            raw_headers = bool(payload.get("raw_headers"))
            full = bool(payload.get("full"))
            max_body_raw = payload.get("max_body")
            max_body = int(max_body_raw) if max_body_raw is not None else None
            flow_ids = payload.get("flow_ids")
            if isinstance(flow_ids, list) and len(flow_ids) > 1:
                items: list[dict[str, Any]] = []
                missing: list[str] = []
                denied: list[str] = []
                for fid in flow_ids[:25]:
                    sfid = str(fid)
                    if scoped_flows is not None and sfid not in scoped_flows:
                        denied.append(sfid)
                        continue
                    got = self._read_obs_flow(
                        tid,
                        sfid,
                        brief=brief,
                        body_only=body_only,
                        raw_headers=raw_headers,
                        redact_secrets=redact_secrets,
                        max_body=max_body,
                        full=full,
                    )
                    if got is None:
                        missing.append(sfid)
                    else:
                        items.append(got)
                if denied and not items:
                    return {
                        "ok": False,
                        "error": f"{role} isolation: flows {denied} are outside your assigned candidate's cited flows or oracle replays",
                        "denied": denied,
                    }
                return {
                    "ok": len(items) > 0,
                    "flows": items,
                    "missing": missing,
                    **({"denied": denied} if denied else {}),
                    **({"error": f"flows not found: {missing}"} if not items else {}),
                }
            fid = str(flow_ids[0]) if (isinstance(flow_ids, list) and flow_ids) else str(payload.get("flow_id") or "")
            if not fid:
                return {"ok": False, "error": "obs get requires flow_id"}
            if scoped_flows is not None and fid not in scoped_flows:
                return {
                    "ok": False,
                    "error": f"{role} isolation: flow {fid!r} is outside your assigned candidate's cited flows or oracle replays",
                }
            got = self._read_obs_flow(
                tid,
                fid,
                brief=brief,
                body_only=body_only,
                raw_headers=raw_headers,
                redact_secrets=redact_secrets,
                max_body=max_body,
                full=full,
            )
            if got is None:
                return {"ok": False, "error": f"flow {fid} not found"}
            return got

        return list_obs_flows(
            self.store,
            tid,
            payload,
            redact_secrets=redact_secrets,
            max_body_chars=self._OBS_MAX_BODY_CHARS,
            scoped_flows=scoped_flows,
            flow_reader=self._read_flow_json,
        )

    def _op_fact(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "brief"))
        tid = str(run["target_id"])
        cap = self._run_cap(run)
        rid = str(run["run_id"])
        run_wave = max(cap.wave_epoch, int(run.get("wave") or 1))
        t = self.store.get_target(tid)
        if not t:
            return {"ok": False, "error": "target not found"}
        if action == "brief":
            return {"ok": True, "brief_lines": self.store.compile_target_brief(tid, cap=cap, run_id=rid)}
        if action == "add":
            try:
                kind = normalize_fact_kind(str(payload.get("fact_kind", "architecture")))
            except ValueError as exc:
                return {"ok": False, "error": f"{exc} (recommended: {', '.join(FACT_KINDS)})"}
            flow = str(payload.get("proof_flow_id") or "").strip() or None
            is_closure = kind in CLOSURE_FACT_KINDS
            if is_closure and str(t["surface_type"]) in ("web", "mobile") and not flow:
                return {
                    "ok": False,
                    "error": f"{kind} facts on {t['surface_type']} targets require --flow <flow_id> citing the observed HTTP flow that proved the closure",
                }
            if flow:
                obs = self.store.conn.execute(
                    "SELECT target_id, method, path_shape, status, unreliable, scope_status FROM observations WHERE flow_id=?",
                    (flow,),
                ).fetchone()
                if obs is None:
                    return {"ok": False, "error": f"no captured flow {flow!r}: --flow takes a flow_id from hb obs (or leave it out)"}
                if str(obs["target_id"]) != tid:
                    return {
                        "ok": False,
                        "error": f"flow {flow!r} belongs to target {obs['target_id']!r}, not active target {tid!r}",
                    }
                if is_closure:
                    obs_method = str(obs["method"] or "").upper()
                    obs_status = int(obs["status"] or 0)
                    obs_unreliable = int(obs["unreliable"] or 0)
                    obs_scope = str(obs["scope_status"] or "")
                    if obs_scope != "in_scope":
                        return {
                            "ok": False,
                            "error": f"cannot record {kind} fact from out-of-scope flow {flow!r} (scope_status={obs_scope!r})",
                        }
                    if obs_unreliable == 1:
                        return {
                            "ok": False,
                            "error": f"cannot record {kind} fact from unreliable/WAF-blocked flow {flow!r} ({obs_method} {obs['path_shape']} -> {obs_status})",
                        }
                    if obs_method in ("OPTIONS", "HEAD"):
                        return {
                            "ok": False,
                            "error": f"cannot record {kind} fact from {obs_method} preflight/metadata flow {flow!r} ({obs['path_shape']})",
                        }
                    if obs_status in (0, 422, 429) or obs_status >= 500:
                        return {
                            "ok": False,
                            "error": (
                                f"cannot record {kind} fact from HTTP {obs_status} flow {flow!r} "
                                f"({obs_method} {obs['path_shape']}): status {obs_status} does not prove a closure"
                            ),
                        }
                    if kind == "ruled_out" and 200 <= obs_status < 300:
                        _denial_claim_re = re.compile(
                            r"\b(?:40[01345]|415|422|role[- ]gated|forbidden|unauthorized|denied|rejected|blocked|invalid_choice|not allowed)\b",
                            re.I,
                        )
                        if _denial_claim_re.search(str(payload.get("summary") or "")):
                            return {
                                "ok": False,
                                "error": (
                                    f"cannot record ruled_out denial/gate claim anchored to HTTP {obs_status} flow {flow!r} "
                                    f"({obs_method} {obs['path_shape']}): a 2xx response contradicts a blocked/4xx closure claim"
                                ),
                            }
            summary_text = str(payload["summary"]).strip()
            existing = self.store.conn.execute(
                "SELECT fact_id FROM facts WHERE program_id=? AND target_id=? AND fact_kind=? AND summary=? AND COALESCE(wave, 1)=? LIMIT 1",
                (str(t["program_id"]), tid, kind, summary_text, run_wave),
            ).fetchone()
            if existing is not None:
                return {"ok": True, "fact_id": str(existing["fact_id"]), "deduplicated": True}
            fact = Fact(
                fact_id=new_ulid("fact_"),
                program_id=str(t["program_id"]),
                target_id=tid,
                commit_sha=payload.get("commit_sha"),
                fact_kind=kind,
                summary=summary_text,
                proof_flow_id=flow,
                created_at=utc_now_iso(),
                run_id=rid,
                wave=run_wave,
                wave_epoch=run_wave,
            )
            self.store.insert_fact(fact)
            out_fact: dict[str, Any] = {"ok": True, "fact_id": fact.fact_id}
            # Automatic host oracle control check on `ruled_out` web closures when a live WebScopeProxy is available.
            if kind == "ruled_out" and str(t["surface_type"]) == "web" and flow:
                proxy_mod = _surface_module("web", "proxy")
                if proxy_mod.proxy_state_path(self.config, tid).is_file():
                    oracle_mod = _surface_module("web", "oracle")
                    obs = self.store.get_observation(flow)
                    parent_method = str(obs["method"] or "GET").upper() if obs is not None else "GET"
                    if parent_method not in ("GET", "HEAD", "OPTIONS"):
                        out_fact["oracle_check"] = {
                            "ok": True,
                            "skipped": True,
                            "refuted": False,
                            "reason": "mutating_method_not_auto_replayed",
                            "method": parent_method,
                            "flow_id": flow,
                        }
                        return out_fact
                    parent_actor = str(obs["actor_profile"]) if obs is not None else "direct"
                    swap_actor: str | None = None
                    if parent_actor not in ("unauth", "direct"):
                        low_sum = summary_text.lower()
                        unauth_claim = any(
                            tok in low_sum
                            for tok in ("unauth", "without auth", "no auth", "anonymous", "logged out", "requires auth", "public")
                        )
                        cross_actor_claim = (
                            (obs is not None and int(obs["status"] or 0) in (401, 403))
                            or any(
                                tok in low_sum
                                for tok in ("cross", "tenant", "org", "idor", "bola", "role", "admin", "officer", "other user", "another", "user_b", "different")
                            )
                        )
                        named_peers = sorted(
                            str(s["actor_profile"])
                            for s in self.store.list_sessions(tid)
                            if not str(s["actor_profile"]).startswith("auth_")
                            and (str(s["status"]) if "status" in s.keys() else "valid") != "expired"
                            and str(s["actor_profile"]) != parent_actor
                        )
                        parent_status = int(obs["status"] or 0) if obs is not None else 0
                        # When replaying a 401/403 access denial, NEVER swap to the object's owner
                        # (e.g., swapping user_b's 403 to owner user_a produces a legitimate 200 and
                        # falsely marks a valid cross-tenant denial as refuted).
                        eligible_peers = list(named_peers)
                        if parent_status in (401, 403):
                            owner_actors: set[str] = set()
                            flow_url = ""
                            if obs is not None and obs["flow_file_ref"]:
                                rf = self._read_flow_json(str(obs["flow_file_ref"]))
                                if isinstance(rf, dict):
                                    flow_url = str(rf.get("url") or "")
                            haystack = f"{flow_url} {obs['path_shape'] if obs is not None else ''}"
                            for aobj in self.store.list_actor_objects(tid):
                                oid = str(aobj["value"] or "").strip()
                                if oid and len(oid) >= 3 and oid in haystack:
                                    owner_actors.add(str(aobj["actor"] or "").strip())
                            if not owner_actors and parent_actor != "user_a":
                                # In standard 2-actor (user_a owner / user_b attacker) hunts, user_a
                                # is the default resource owner when ownership wasn't explicitly registered.
                                owner_actors.add("user_a")
                            eligible_peers = [p for p in eligible_peers if p not in owner_actors]
                        if not unauth_claim and cross_actor_claim and eligible_peers:
                            swap_actor = "user_b" if "user_b" in eligible_peers else ("user_a" if "user_a" in eligible_peers else eligible_peers[0])
                        else:
                            swap_actor = "unauth"
                    verifier = oracle_mod.OracleVerifier(
                        self.store,
                        self.config,
                        allow_local_fixture_scope=self.allow_local_fixture_scope,
                    )
                    spec: dict[str, Any] = {"flow_id": flow}
                    if swap_actor:
                        spec["actor"] = swap_actor
                    else:
                        spec["idempotency"] = True
                    check = verifier.replay(
                        tid,
                        spec,
                        run_id=rid,
                        fact_id=fact.fact_id,
                        closure_check=True,
                        fact_summary=summary_text,
                    )
                    out_fact["oracle_check"] = check
            return out_fact
        rows = self.store.search_facts(str(payload.get("query", "*")), program_id=str(t["program_id"]), cap=cap, run_id=rid)
        return {"ok": True, "facts": [dict(r) for r in rows]}

    def _op_oracle_replay(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        """Host-executed deterministic replay anchored to an existing `flow_id` via `WebScopeProxy`."""
        tid = str(run["target_id"])
        t = self.store.get_target(tid)
        if t is None or str(t["surface_type"]) != "web":
            return {"ok": False, "error": "oracle_replay is only available on web targets"}
        oracle_mod = _surface_module("web", "oracle")
        cand_raw = payload.get("cand_id")
        cand_id = int(cand_raw) if cand_raw is not None else (int(run["current_cand_id"]) if run.get("current_cand_id") is not None else None)
        fact_id = str(payload.get("fact_id") or "").strip() or None
        verifier = oracle_mod.OracleVerifier(
            self.store,
            self.config,
            allow_local_fixture_scope=self.allow_local_fixture_scope,
        )
        spec = {
            "flow_id": payload.get("flow_id"),
            "url": payload.get("url") or payload.get("target_url"),
            "actor": payload.get("actor"),
            "header_override": payload.get("header_override"),
            "param_override": payload.get("param_override"),
            "idempotency": bool(payload.get("idempotency", False)),
        }
        return verifier.replay(
            tid,
            spec,
            run_id=str(run["run_id"]),
            cand_id=cand_id,
            fact_id=fact_id,
            closure_check=bool(payload.get("closure_check", False)),
        )

    def _clear_actor_streak(self, target_id: str, actor: str) -> None:
        self._auth_fail_streak.pop((target_id, actor), None)
        if hasattr(self, "_auth_fail_updated_at"):
            self._auth_fail_updated_at.pop((target_id, actor), None)
        self._reauth.clear_actor_state(target_id, actor)

    def _op_session_list(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        return _svc_list_sessions(self.store, str(run["target_id"]))

    def _op_session_set(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tid = str(run["target_id"])
        target_hint = str(payload.get("target_id") or "").strip()
        if target_hint.startswith("tgt_") and target_hint != tid:
            return {"ok": False, "error": f"cross-target session_set refused (run belongs to {tid}, not {target_hint})"}
        raw_actor = str(payload.get("actor") or payload.get("actor_profile") or "")
        try:
            actor = validate_actor_profile(raw_actor)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        lease = self.store.acquire_actor_lease(tid, actor, str(run["run_id"]))
        if not lease.get("ok"):
            self.store.append_event(
                "actor_lease_denied",
                {"target_id": tid, "run_id": run["run_id"], "actor": actor, "owner_run_id": lease.get("owner_run_id")},
            )
            return {
                "ok": False,
                "error": str(lease.get("error") or "actor_lease_denied"),
                "owner_run_id": lease.get("owner_run_id"),
            }
        res = _svc_set_session(
            self.store,
            tid,
            actor,
            cookies_raw=payload.get("cookies") if "cookies" in payload else payload.get("cookies_json"),
            headers_raw=payload.get("headers"),
            jwt_raw=payload.get("jwt_raw"),
            expires_at=str(payload["expires_at"]) if payload.get("expires_at") else None,
            merge=bool(payload.get("merge", False)),
            run_id=str(run["run_id"]),
            clear_streak_cb=self._clear_actor_streak,
        )
        if res.get("ok"):
            res["fencing_token"] = lease.get("fencing_token")
            res["lease_expires_at"] = lease.get("expires_at")
        return res

    def _op_session_import(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        """Import actor session credentials directly from a captured flow_id (Set-Cookie / JSON bearer token / request auth)."""
        tid = str(run["target_id"])
        target_hint = str(payload.get("target_id") or "").strip()
        if target_hint.startswith("tgt_") and target_hint != tid:
            return {"ok": False, "error": f"cross-target session_import refused (run belongs to {tid}, not {target_hint})"}
        return _svc_import_session(
            self.store,
            tid,
            str(payload.get("actor") or payload.get("actor_profile") or ""),
            str(payload.get("flow_id") or ""),
            merge=bool(payload.get("merge", False)),
            run_id=str(run["run_id"]),
            clear_streak_cb=self._clear_actor_streak,
            flow_loader=lambda ref: self._read_flow_json(ref, raise_on_error=True),
        )

    def _op_session_check(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tid = str(run["target_id"])
        target_hint = str(payload.get("target_id") or "").strip()
        actor_raw = str(payload.get("actor") or payload.get("actor_profile") or "").strip()
        if target_hint.startswith("tgt_") and target_hint != tid:
            return {"ok": False, "error": f"cross-target session_check refused (run belongs to {tid}, not {target_hint})"}
        if target_hint and not target_hint.startswith("tgt_") and not actor_raw:
            actor_raw = target_hint
        probe = bool(payload.get("probe", False))
        if probe and self._is_live_network_disabled(run):
            return {
                "ok": False,
                "error": f"op 'session_check --probe' requires live network access (disabled for offline {run['role']!r} run)",
            }
        return _svc_check_sessions(
            self.store,
            tid,
            actor=actor_raw or None,
            probe=probe,
            probe_url=str(payload.get("url") or "").strip() or None,
            cfg=self.config,
            clear_streak_cb=self._clear_actor_streak,
        )

    def _op_session_delete(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tid = str(run["target_id"])
        target_hint = str(payload.get("target_id") or "").strip()
        if target_hint.startswith("tgt_") and target_hint != tid:
            return {"ok": False, "error": f"cross-target session_delete refused (run belongs to {tid}, not {target_hint})"}
        return _svc_delete_session(
            self.store,
            tid,
            str(payload.get("actor") or payload.get("actor_profile") or ""),
            run_id=str(run["run_id"]),
            clear_streak_cb=self._clear_actor_streak,
        )

    async def _op_race(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        race_mod = _surface_module("web", "race")
        return await race_mod.execute_race_burst(self, run, payload)

    async def _op_desync(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        desync_mod = _surface_module("web", "desync")
        return await desync_mod.execute_desync_probe(self, run, payload)

    def _op_oob(self, run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
        oob_mod = _surface_module("web", "oob")
        if self._oob_manager is None:
            self._oob_manager = oob_mod.InteractshManager(self.config)
        return oob_mod.handle_oob_op(
            self.store,
            self.config,
            run,
            op,
            payload,
            manager=self._oob_manager,
            allow_local_fixture_scope=self.allow_local_fixture_scope,
        )

    def _op_js(self, run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
        js_mod = _surface_module("web", "js_intel")
        return js_mod.handle_js_op(self, run, op, payload)

    async def _op_js_extract(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        js_mod = _surface_module("web", "js_intel")
        return await js_mod.extract_async(self, run, payload)

    def _op_jwt(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action") or "inspect").strip().lower()
        if str(run["role"]) in ("verifier", "final_gate") and action != "inspect":
            return {"ok": False, "error": f"jwt {action!r} is read-only for the {run['role']} role; only jwt inspect is allowed"}
        jp_mod = _surface_module("web", "jwt_proto")
        return jp_mod.handle_jwt_op(
            payload,
            store=self.store,
            run=run,
            allowed_roots=self._allowed_workspace_roots(run),
        )

    def _op_proto(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action") or "decode").strip().lower()
        if str(run["role"]) in ("verifier", "final_gate") and action != "decode":
            return {"ok": False, "error": f"proto {action!r} is read-only for the {run['role']} role; only proto decode is allowed"}
        jp_mod = _surface_module("web", "jwt_proto")
        return jp_mod.handle_proto_op(self.store, run, payload)

    def _op_obj(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "list"))
        tid = str(run["target_id"])
        if action == "add":
            if str(run["role"]) in ("verifier", "final_gate"):
                return {"ok": False, "error": f"obj add is read-only for the {run['role']} role; use obj list"}
            email = payload.get("signup_email")
            if email:
                p = self.store.get_program(str(self.store.get_target(tid)["program_id"]))
                if p:
                    if int(p["auto_signup_allowed"]) == 0:
                        return {"ok": False, "error": "program disallows automated signup"}
                    if self.store.count_target_sessions(tid) >= self.config.max_auto_signup_accounts:
                        return {"ok": False, "error": f"max {self.config.max_auto_signup_accounts} test accounts reached"}
                    # The handle is the Operator's (HACKBOT_RESEARCHER_HANDLE), never the agent's word.
                    ok_alias, msg = validate_researcher_alias(str(email), str(p["platform"]), self.config.researcher_handle)
                    if not ok_alias:
                        return {"ok": False, "error": msg}
            t_row = self.store.get_target(tid)
            pid = str(t_row["program_id"]) if t_row is not None else ""
            obj = ActorObject(
                obj_id=new_ulid("obj_"),
                program_id=pid,
                target_id=tid,
                actor=str(payload.get("actor", "user_a")),
                entity_type=str(payload["entity_type"]),
                field_name=str(payload["field_name"]),
                value=str(payload["value"]),
                parent_org_id=payload.get("parent_org_id"),
                read_verify_flow_id=payload.get("read_verify_flow_id"),
                canary_token=payload.get("canary_token"),
                created_at=utc_now_iso(),
            )
            self.store.insert_actor_object(obj)
            return {"ok": True, "obj_id": obj.obj_id}
        rows = self.store.list_actor_objects(tid, actor=payload.get("actor"))
        return {"ok": True, "actor_objects": [dict(r) for r in rows]}

    # ------------------------------------------------------------------ hb static
    def _run_workspace(self, run: dict[str, Any]) -> Path:
        """What the caller works on: agents 2, 3 and 4 their work folder, scouts the read-only target."""
        if str(run["role"]) in ("prover", "checker", "tiebreaker"):
            return self.work_path(str(run["target_id"]), str(run["role"]))
        return Path(str(self.store.get_target(str(run["target_id"]))["source_path"]))

    @staticmethod
    def _unexpected_args(payload: dict[str, Any], allowed: set[str]) -> dict[str, Any] | None:
        extra = sorted(set(payload) - allowed - {"op", "token", "session_id", "session_title"})
        if extra:
            return {"ok": False, "error": f"unsupported arguments: {extra}"}
        return None

    def _native_exec_error(self) -> dict[str, Any] | None:
        if self._native_exec and os.name != "posix":
            return {"ok": False, "error": "host tool execution requires the Arch/Linux gateway (bwrap + prlimit)"}
        return None

    async def _op_static(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tool = str(payload.get("tool", ""))
        if tool not in hostexec.STATIC_TOOLS:
            return {"ok": False, "error": f"unsupported static tool {tool!r}; allowed: {list(hostexec.STATIC_TOOLS)}"}
        if err := self._unexpected_args(payload, {"tool", "subpath"} | ({"ruleset"} if tool == "semgrep" else set())):
            return err
        if err := self._native_exec_error():
            return err

        run_cwd = self._run_workspace(run)
        try:
            target = hostexec.resolve_workspace_subpath(run_cwd, payload.get("subpath", "."))
        except (ValueError, OSError) as exc:
            self.store.append_event("static_denied", {"run_id": run["run_id"], "subpath": str(payload.get("subpath"))[:300], "error": str(exc)})
            return {"ok": False, "error": f"subpath denied: {exc}"}
        root = run_cwd.resolve()

        config_paths: list[str] | None = None
        ruleset: str | None = None
        if tool == "semgrep":
            ruleset = str(payload.get("ruleset") or "default")
            try:
                config_paths = hostexec.resolve_semgrep_ruleset(ruleset, self.config.semgrep_rules_dir)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}

        try:
            await asyncio.wait_for(self.heavy_compute.acquire(), timeout=self.config.static_queue_timeout_seconds)
        except asyncio.TimeoutError:
            return {"ok": False, "error": "heavy_compute queue timeout; another static analysis is still running"}
        scratch: Path | None = None
        try:
            scratch_mount: Path | None = None
            if tool == "slither":
                scratch_mount = target if target.is_dir() else target.parent
                scratch = await asyncio.to_thread(
                    hostexec.make_scratch_copy, scratch_mount, self.config.var_dir / "static-scratch"
                )
            argv, _env = hostexec.build_static_argv(
                self.config,
                tool,
                run_cwd=root,
                target=target,
                config_paths=config_paths,
                scratch=scratch,
                scratch_mount=scratch_mount,
            )
            self.store.append_event("static_start", {"run_id": run["run_id"], "tool": tool, "ruleset": ruleset})
            res = await self.subprocess_runner(
                argv, env=hostexec.host_launch_env(), timeout_s=float(self.config.static_timeout_seconds)
            )
        finally:
            self.heavy_compute.release()
            if scratch is not None:
                shutil.rmtree(scratch, ignore_errors=True)

        parse = hostexec.parse_semgrep_output if tool == "semgrep" else hostexec.parse_slither_output
        parsed = parse(res.stdout, path_root=root, max_findings=self.config.static_max_findings)
        out: dict[str, Any] = {
            "ok": not res.timed_out and "parse_error" not in parsed,
            "tool": tool,
            "subpath": str(target.relative_to(root)).replace("\\", "/") or ".",
            "exit_code": res.returncode,
            "timed_out": res.timed_out,
            **parsed,
            "stderr_tail": res.stderr.decode("utf-8", errors="replace")[-2000:],
        }
        if ruleset:
            out["ruleset"] = ruleset
        if res.timed_out:
            out["error"] = f"{tool} exceeded {self.config.static_timeout_seconds}s"
        elif "parse_error" in parsed:
            out["error"] = parsed["parse_error"]
        self.store.append_event(
            "static_done",
            {"run_id": run["run_id"], "tool": tool, "findings": len(out.get("findings", [])), "exit_code": res.returncode},
        )
        return hostexec.bound_json_payload(out, self.config.static_max_output_bytes)


def _sd_notify(state: str) -> bool:
    """Send a systemd readiness/lifecycle datagram to $NOTIFY_SOCKET when supervised under Type=notify."""
    addr = os.environ.get("NOTIFY_SOCKET", "").strip()
    if not addr:
        return False
    sock_addr: str | bytes = ("\0" + addr[1:]) if addr.startswith("@") else addr
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.settimeout(1.0)
        sock.connect(sock_addr)
        sock.sendall(state.encode("utf-8"))
        return True
    except OSError:
        return False
    finally:
        sock.close()


class GatewayServer:
    """Arch Linux AF_UNIX daemon hosting GatewayHandler strictly on /run/hackbot/hb.sock (0600)."""

    def __init__(self, handler: GatewayHandler, socket_path: Path | None = None) -> None:
        self.handler = handler
        self.socket_path = socket_path or handler.config.gateway_socket_path
        self._server: asyncio.AbstractServer | None = None
        self._seed_loop: asyncio.Task | None = None

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn: dict[str, Any] = {"socket": writer.get_extra_info("socket")}
        try:
            while line := await reader.readline():
                try:
                    req = json.loads(line.decode("utf-8"))
                except ValueError:
                    resp = {"ok": False, "error": "malformed json request"}
                else:
                    try:
                        resp = await self.handler.handle_rpc_async(req, conn)
                    except Exception as exc:
                        resp = {"ok": False, "error": f"gateway error: {exc}"}
                writer.write((json.dumps(resp, ensure_ascii=True) + "\n").encode("utf-8"))
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def start(self) -> None:
        if os.name != "posix":
            raise RuntimeError("GatewayServer AF_UNIX daemon requires Arch/Linux POSIX runtime; use GatewayHandler directly in offline Windows tests")
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        if self.socket_path.exists():
            self.socket_path.unlink()
        self._server = await asyncio.start_unix_server(self._handle_conn, path=str(self.socket_path))
        os.chmod(self.socket_path, 0o600)
        self.handler.build_jobs.clear_leftovers()
        self._seed_loop = asyncio.get_running_loop().create_task(self._check_seeds())
        log.info("gateway daemon listening on %s", self.socket_path)
        _sd_notify("READY=1")

    async def _check_seeds(self) -> None:
        seeds = _surface_module("code", "seeds")

        while True:
            try:
                self.handler.check_seeds()
            except Exception as exc:
                self.handler.store.append_event("seed_check_error", {"error": str(exc)})
            await asyncio.sleep(seeds.CHECK_S)

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        _sd_notify("STOPPING=1")
        if self._seed_loop is not None:
            self._seed_loop.cancel()
            self._seed_loop = None
        self.handler.close()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self.socket_path.exists():
            self.socket_path.unlink()
        log.info("gateway daemon stopped (%s)", self.socket_path)


def _match_status_filter(status: int, status_filter: str) -> bool:
    for part in str(status_filter).split(","):
        tok = part.strip().lower()
        if not tok:
            continue
        if len(tok) == 3 and tok.endswith("xx") and tok[0].isdigit():
            lo = int(tok[0]) * 100
            if lo <= status < lo + 100:
                return True
        elif tok.isdigit() and status == int(tok):
            return True
    return False


def read_obs_flow(
    store: HuntStore,
    tid: str,
    fid: str,
    *,
    brief: bool = False,
    body_only: bool = False,
    raw_headers: bool = False,
    redact_secrets: bool = False,
    max_body: int | None = None,
    full: bool = False,
    flow_reader: Callable[[Any], dict[str, Any] | None] | None = None,
) -> dict[str, Any] | None:
    """Read a captured observation and its flow payload from HuntStore + `flows/*.json.gz`."""
    row = store.get_observation(fid)
    if not row or row["target_id"] != tid:
        return None
    obs_dict = dict(row)
    web_ops = _surface_module("web", "ops")
    flow_payload: dict[str, Any] = {}
    max_chars: int | None = None if full else (max(256, int(max_body)) if max_body is not None else 32_768)
    raw_req_str: str | None = None
    raw_resp_str = ""
    actual_body_len: Any = obs_dict.get("body_len")
    truncated = False

    raw = (
        normalize_raw_flow(flow_reader(obs_dict.get("flow_file_ref")))
        if flow_reader is not None
        else load_raw_flow(obs_dict.get("flow_file_ref"))
    )
    if raw:
        raw_req_str = raw.get("request_body")
        raw_resp_str = str(raw.get("response_body") or "")
        actual_body_len = len(raw_resp_str.encode("utf-8"))
        if max_chars is not None:
            truncated = (len(raw_resp_str) > max_chars) or (raw_req_str is not None and len(raw_req_str) > max_chars)
        resp_hdrs_dict = dict(raw.get("response_headers") or {})
        if not raw_headers:
            resp_hdrs_dict = web_ops.strip_cdn_noise_headers(resp_hdrs_dict)
        flow_payload = {
            "ts": obs_dict.get("ts"),
            "url": raw.get("url") or f"https://{obs_dict['host']}{obs_dict['path_shape']}",
            "method": raw.get("method") or obs_dict["method"],
            "actor": raw.get("actor") or obs_dict["actor_profile"],
            "status": raw.get("status") if raw.get("status") is not None else obs_dict["status"],
            "body_len": actual_body_len,
            "source": raw.get("source"),
            "request_headers": dict(raw.get("request_headers") or {}),
            "request_body": (raw_req_str[:max_chars] if max_chars is not None else raw_req_str) if raw_req_str is not None else None,
            "response_headers": resp_hdrs_dict,
            "response_body": raw_resp_str[:max_chars] if max_chars is not None else raw_resp_str,
            "body_truncated": truncated,
            **({"race_burst": raw["race_burst"]} if isinstance(raw.get("race_burst"), dict) else {}),
        }

    entities = safe_json_loads(obs_dict.get("entities_json"), {})
    obs_dict.pop("flow_file_ref", None)
    obs_dict.pop("fts_indexed", None)

    extra_secrets = store.active_session_secrets(tid) if redact_secrets else []
    req_ct = header_get(flow_payload.get("request_headers") or {}, "content-type") if flow_payload else None
    resp_ct = (
        header_get(flow_payload.get("response_headers") or {}, "content-type")
        if flow_payload
        else obs_dict.get("content_type")
    ) or obs_dict.get("content_type")

    if redact_secrets:
        if obs_dict.get("path_shape"):
            obs_dict["path_shape"] = redact_url(str(obs_dict["path_shape"]), extra_secrets=extra_secrets)
        entities = redact_data(entities, extra_secrets=extra_secrets)
        if "entities_json" in obs_dict:
            obs_dict["entities_json"] = json.dumps(entities, ensure_ascii=True)

    if redact_secrets and flow_payload:
        if flow_payload.get("url"):
            flow_payload["url"] = redact_url(str(flow_payload["url"]), extra_secrets=extra_secrets)
        flow_payload["request_headers"] = redact_headers(
            flow_payload.get("request_headers") or {}, extra_secrets=extra_secrets
        )
        flow_payload["response_headers"] = redact_headers(
            flow_payload.get("response_headers") or {}, extra_secrets=extra_secrets
        )
        if flow_payload.get("request_body") is not None:
            red_req = redact_body_text(raw_req_str, content_type=req_ct, extra_secrets=extra_secrets) or ""
            flow_payload["request_body"] = red_req[:max_chars] if max_chars is not None else red_req
        red_resp = redact_body_text(raw_resp_str, content_type=resp_ct, extra_secrets=extra_secrets) or ""
        flow_payload["response_body"] = red_resp[:max_chars] if max_chars is not None else red_resp
        if isinstance(flow_payload.get("race_burst"), dict):
            flow_payload["race_burst"] = redact_data(flow_payload["race_burst"], extra_secrets=extra_secrets)

    if body_only:
        out_body = (
            (redact_body_text(raw_resp_str, content_type=resp_ct, extra_secrets=extra_secrets) or "")
            if redact_secrets
            else raw_resp_str
        )
        return {
            "ok": True,
            "flow_id": fid,
            "status": flow_payload.get("status", obs_dict["status"]),
            "content_type": obs_dict.get("content_type"),
            "body_len": actual_body_len,
            "body_truncated": truncated,
            "body": out_body[:max_chars] if max_chars is not None else out_body,
        }
    if brief:
        resp_hdrs_map = flow_payload.get("response_headers") or {}
        sc_val = header_get(resp_hdrs_map, "set-cookie")
        req_prev = raw_req_str[:300] if raw_req_str else None
        resp_prev = " ".join(raw_resp_str[:500].split())
        if redact_secrets:
            if sc_val:
                sc_val = "[REDACTED]"
            req_prev = (
                (redact_body_text(raw_req_str, content_type=req_ct, extra_secrets=extra_secrets) or "")[:300]
                if raw_req_str
                else None
            )
            resp_prev = " ".join(
                (redact_body_text(raw_resp_str, content_type=resp_ct, extra_secrets=extra_secrets) or "")[:500].split()
            )
        brief_url = flow_payload.get("url") or f"https://{obs_dict['host']}{obs_dict['path_shape']}"
        if redact_secrets:
            brief_url = redact_url(str(brief_url), extra_secrets=extra_secrets)
        return {
            "ok": True,
            "flow_id": fid,
            "ts": obs_dict.get("ts"),
            "actor": flow_payload.get("actor", obs_dict.get("actor_profile")),
            "method": flow_payload.get("method", obs_dict.get("method")),
            "url": brief_url,
            "status": flow_payload.get("status", obs_dict.get("status")),
            "content_type": obs_dict.get("content_type"),
            "body_len": actual_body_len,
            "location": header_get(resp_hdrs_map, "location"),
            "set_cookie": sc_val,
            "request_body_preview": req_prev,
            "response_body_preview": resp_prev,
            "signals": entities.get("signals", []) if isinstance(entities, dict) else [],
        }
    return {"ok": True, "observation": obs_dict, "entities": entities, "flow": flow_payload}


def export_obs_flows(
    store: HuntStore,
    tid: str | None,
    flow_ids: list[str],
    *,
    fmt: str = "har",
    redact: bool = False,
) -> dict[str, Any]:
    """Export one or more captured flows with full un-truncated bodies as HAR 1.2 or POSIX cURL."""
    if fmt not in ("har", "curl"):
        return {"ok": False, "error": f"unsupported export format {fmt!r}; expected 'har' or 'curl'"}
    if not flow_ids:
        return {"ok": False, "error": "obs export requires at least one flow_id"}

    entries: list[dict[str, Any]] = []
    found_ids: list[str] = []
    missing: list[str] = []
    for fid in flow_ids:
        row = store.get_observation(fid)
        if not row or (tid is not None and row["target_id"] != tid):
            missing.append(fid)
            continue
        obs = dict(row)
        raw = load_raw_flow(obs.get("flow_file_ref"))
        entry = {
            "flow_id": fid,
            "ts": obs.get("ts"),
            "url": raw.get("url") or f"https://{obs['host']}{obs['path_shape']}",
            "method": raw.get("method") or obs["method"],
            "actor": raw.get("actor") or obs["actor_profile"],
            "status": raw.get("status") if raw.get("status") is not None else obs["status"],
            "content_type": raw.get("content_type") or obs.get("content_type"),
            "request_headers": dict(raw.get("request_headers") or {}),
            "request_body": raw.get("request_body"),
            "response_headers": dict(raw.get("response_headers") or {}),
            "response_body": str(raw.get("response_body") or ""),
        }
        entries.append(entry)
        found_ids.append(fid)

    if not entries:
        return {"ok": False, "error": f"flows not found: {missing}", "missing": missing}

    if fmt == "har":
        return {
            "ok": True,
            "format": "har",
            "count": len(entries),
            "flow_ids": found_ids,
            "missing": missing,
            "redacted": redact,
            "har": build_har_archive(entries, redact=redact),
        }

    commands = [build_curl_command(e, redact=redact) for e in entries]
    return {
        "ok": True,
        "format": "curl",
        "count": len(entries),
        "flow_ids": found_ids,
        "missing": missing,
        "redacted": redact,
        "commands": commands,
        "curl": "\n\n".join(commands),
    }


_OBS_MAX_PATTERN_LEN = 256
_OBS_MAX_BODY_SCANS = 1500


def list_obs_flows(
    store: HuntStore,
    tid: str,
    payload: dict[str, Any],
    *,
    redact_secrets: bool = False,
    max_body_chars: int | None = None,
    scoped_flows: set[str] | None = None,
    flow_reader: Callable[[Any], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """List/search observations for *tid* with FTS5-backed `--header-grep` and `--body-grep` (bounded to `_OBS_MAX_BODY_SCANS` = 1,500 scanned candidates per call)."""
    limit = max(1, min(int(payload.get("limit", 50)), 200))
    offset = max(0, int(payload.get("offset", 0)))
    flt = str(payload.get("filter") or "").strip()
    path_flt = str(payload.get("path") or "").strip()
    status_flt = str(payload.get("status") or "").strip() if payload.get("status") is not None else ""
    method_flt = str(payload.get("method") or "").strip().upper()
    actor_flt = str(payload.get("actor") or "").strip().lower()
    since_flt = str(payload.get("since") or "").strip()
    header_grep = str(payload.get("header_grep") or "").strip()
    body_grep = str(payload.get("body_grep") or "").strip()
    summary_mode = bool(payload.get("summary"))

    for field_name, pat_val in (("filter", flt), ("path", path_flt), ("header_grep", header_grep), ("body_grep", body_grep)):
        if len(pat_val) > _OBS_MAX_PATTERN_LEN:
            return {
                "ok": False,
                "error": f"obs list {field_name} pattern exceeds maximum length ({_OBS_MAX_PATTERN_LEN} chars)",
            }

    def _compile(pattern: str) -> Callable[[str], bool]:
        low = pattern.lower()
        if "|" in low:
            terms = tuple(t for t in low.split("|") if t)
            if len(terms) > 1:
                def _match_any(hay: str) -> bool:
                    hl = hay.lower()
                    return any(t in hl for t in terms)
                return _match_any
            if len(terms) == 1:
                term = terms[0]
                return lambda hay: term in hay.lower()
        return lambda hay: low in hay.lower()

    flt_fn = _compile(flt) if flt else None
    path_fn = _compile(path_flt) if path_flt else None
    header_fn = _compile(header_grep) if header_grep else None
    body_fn = _compile(body_grep) if body_grep else None

    extra_secrets = store.active_session_secrets(tid) if redact_secrets else []

    def _redact_obs_row(row_dict: dict[str, Any]) -> dict[str, Any]:
        clean = {k: v for k, v in row_dict.items() if k not in ("flow_file_ref", "fts_indexed")}
        if redact_secrets:
            if clean.get("path_shape"):
                clean["path_shape"] = redact_url(str(clean["path_shape"]), extra_secrets=extra_secrets)
            if clean.get("entities_json"):
                ents = safe_json_loads(clean["entities_json"], {})
                clean["entities_json"] = json.dumps(redact_data(ents, extra_secrets=extra_secrets), ensure_ascii=True)
        return clean

    has_any_filter = any((flt_fn, path_fn, status_flt, method_flt, actor_flt, since_flt, header_fn, body_fn, summary_mode, offset > 0))
    if not has_any_filter and scoped_flows is None:
        rows = [_redact_obs_row(dict(r)) for r in store.list_observations(tid, limit=limit)]
        total_row = store.conn.execute("SELECT COUNT(*) FROM observations WHERE target_id=?", (tid,)).fetchone()
        total = int(total_row[0]) if total_row is not None else len(rows)
        return {"ok": True, "observations": rows, "total": total, "has_more": total > len(rows)}

    fts_candidates: set[str] | None = None
    if (header_fn or body_fn) and not redact_secrets:
        fts_candidates = store.search_observations_fts(
            tid,
            header_query=header_grep or None,
            body_query=body_grep or None,
        )

    candidate_ids: set[str] | None = fts_candidates
    if scoped_flows is not None:
        candidate_ids = set(scoped_flows) if candidate_ids is None else (candidate_ids & scoped_flows)

    row_iter = (
        store.iter_observations_by_ids(tid, candidate_ids)
        if candidate_ids is not None
        else store.iter_observations(tid)
    )

    matched: list[dict[str, Any]] = []
    summary_buckets: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    scanned_bodies = 0
    scanned_truncated = False
    for r in row_iter:
        d_full = dict(r)
        if scoped_flows is not None and str(d_full.get("flow_id") or "") not in scoped_flows:
            continue
        if method_flt and str(d_full.get("method") or "").upper() != method_flt:
            continue
        if actor_flt and str(d_full.get("actor_profile") or "").lower() != actor_flt:
            continue
        if status_flt and not _match_status_filter(int(d_full.get("status") or 0), status_flt):
            continue
        if since_flt and str(d_full.get("ts") or "") < since_flt:
            continue
        full_path = f"{d_full.get('host', '')}{d_full.get('path_shape', '')}"
        if path_fn and not path_fn(str(d_full.get("path_shape") or "")) and not path_fn(full_path):
            continue
        if flt_fn:
            hay = f"{d_full.get('flow_id', '')} {d_full.get('actor_profile', '')} {d_full.get('method', '')} {full_path} {d_full.get('status', '')}"
            if not flt_fn(hay):
                continue

        if header_fn or body_fn:
            if scanned_bodies >= _OBS_MAX_BODY_SCANS:
                scanned_truncated = True
                break
            scanned_bodies += 1
            fid = str(d_full.get("flow_id") or "")
            fts_row = None if (redact_secrets or flow_reader is not None) else store.get_observation_fts(fid)
            if fts_row is not None:
                req_h = str(fts_row["req_headers"] or "")
                resp_h = str(fts_row["resp_headers"] or "")
                req_b = str(fts_row["req_body"] or "")
                resp_b = str(fts_row["resp_body"] or "")
            else:
                raw = (
                    normalize_raw_flow(flow_reader(d_full.get("flow_file_ref")))
                    if flow_reader is not None
                    else load_raw_flow(d_full.get("flow_file_ref"))
                )
                req_hdr_map = dict(raw.get("request_headers") or {})
                resp_hdr_map = dict(raw.get("response_headers") or {})
                req_ct = header_get(req_hdr_map, "content-type")
                resp_ct = header_get(resp_hdr_map, "content-type") or d_full.get("content_type")
                if redact_secrets:
                    req_hdr_map = redact_headers(req_hdr_map, extra_secrets=extra_secrets)
                    resp_hdr_map = redact_headers(resp_hdr_map, extra_secrets=extra_secrets)
                req_h = format_headers_text(req_hdr_map)
                resp_h = format_headers_text(resp_hdr_map)
                req_b = str(raw.get("request_body") or "")
                resp_b = str(raw.get("response_body") or "")
                if redact_secrets:
                    if req_b:
                        req_b = redact_body_text(req_b, content_type=req_ct, extra_secrets=extra_secrets) or ""
                    if resp_b:
                        resp_b = redact_body_text(resp_b, content_type=resp_ct, extra_secrets=extra_secrets) or ""
            if max_body_chars is not None:
                req_b = req_b[:max_body_chars]
                resp_b = resp_b[:max_body_chars]
            if header_fn:
                hdr_hay = f"{req_h}\n{resp_h}" if (req_h and resp_h) else (req_h or resp_h)
                if not header_fn(hdr_hay):
                    continue
            if body_fn:
                body_hay = f"{req_b}\n{resp_b}" if (req_b and resp_b) else (req_b or resp_b)
                if not body_fn(body_hay):
                    continue

        d_clean = _redact_obs_row(d_full)
        if summary_mode:
            skey = (
                str(d_clean.get("method") or ""),
                str(d_clean.get("path_shape") or ""),
                str(d_clean.get("actor_profile") or ""),
                int(d_clean.get("status") or 0),
            )
            b = summary_buckets.get(skey)
            if b is None:
                summary_buckets[skey] = {
                    "method": skey[0],
                    "path_shape": skey[1],
                    "actor": skey[2],
                    "status": skey[3],
                    "count": 1,
                    "latest_flow_id": d_clean.get("flow_id"),
                    "max_body_len": int(d_clean.get("body_len") or 0),
                }
            else:
                b["count"] += 1
                b["max_body_len"] = max(b["max_body_len"], int(d_clean.get("body_len") or 0))
        else:
            matched.append(d_clean)

    if summary_mode:
        groups = sorted(summary_buckets.values(), key=lambda x: (-x["count"], x["path_shape"], x["method"]))
        out: dict[str, Any] = {
            "ok": True,
            "summary": groups[offset : offset + limit],
            "total_groups": len(groups),
            "offset": offset,
            "limit": limit,
        }
        if header_fn or body_fn:
            out["bodies_scanned"] = scanned_bodies
            out["scanned_truncated"] = scanned_truncated
            out["fts_used"] = fts_candidates is not None
            out["fts_candidate_count"] = len(fts_candidates) if fts_candidates is not None else None
        return out

    total = len(matched)
    page = matched[offset : offset + limit]
    out = {
        "ok": True,
        "observations": page,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": offset + limit < total,
    }
    if header_fn or body_fn:
        out["bodies_scanned"] = scanned_bodies
        out["scanned_truncated"] = scanned_truncated
        out["fts_used"] = fts_candidates is not None
        out["fts_candidate_count"] = len(fts_candidates) if fts_candidates is not None else None
    return out

