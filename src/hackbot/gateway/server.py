"""Trusted host Capability Gateway (AF_UNIX /run/hackbot/hb.sock + in-process RPC core), Hackbot v7."""

from __future__ import annotations

import asyncio
import concurrent.futures
import gzip
import ipaddress
import json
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

try:
    from curl_cffi import CurlOpt
    from curl_cffi.requests import AsyncSession as CurlAsyncSession
except ImportError:  # pragma: no cover - depends on the host install
    CurlAsyncSession = None  # type: ignore[assignment,misc]

from hackbot.core.config import HackbotConfig, get_config
from hackbot.core.models import FACT_KINDS, ActorObject, Fact, Observation
from hackbot.core.store import HuntStore
from hackbot.gateway import hostexec
from hackbot.gateway.ops import ROLE_OPS, V7Ops
from hackbot.surfaces.registry import load_surface_module

_web_browse = load_surface_module("web", "browse")
_web_scope = load_surface_module("web", "scope")
_web_sweep = load_surface_module("web", "sweep")
BrowserABroker = _web_browse.BrowserABroker
BountyChromeSubmitter = _web_browse.BountyChromeSubmitter
ScopeChecker = _web_scope.ScopeChecker
_is_private_or_metadata_ip = _web_scope._is_private_or_metadata_ip
validate_researcher_alias = _web_scope.validate_researcher_alias
ParameterSweeper = _web_sweep.ParameterSweeper
from hackbot.core.util import (
    canonical_path_shape,
    hash_cap_token,
    new_ulid,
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
_CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
_ASYNC_OPS = frozenset({"static", "recon", "build_start", "build_poll", "race"})
CURL_IMPERSONATE = "chrome"

_T = TypeVar("_T")


_WAF_HOST_MARKERS = (
    "cf-ray",
    "cloudflare",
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


class RateAndWafGuard:
    """Enforces raw-ISP <= 0.8 RPS/host, <= 2.5 RPS global, and 15-min WAF cooldowns."""

    def __init__(self, config: HackbotConfig, *, clock: Callable[[], float] | None = None) -> None:
        self.config = config
        self.clock = clock or time.monotonic
        self._global = _TokenBucket(
            rate=config.max_rps_global,
            capacity=max(2.5, config.max_rps_global),
            tokens=max(2.5, config.max_rps_global),
            last_ts=self.clock(),
        )
        self._hosts: dict[str, _TokenBucket] = {}
        self._frozen_until: dict[str, float] = {}
        self._endpoint_cooldown: dict[tuple[str, str], float] = {}
        self._recent_429_paths: dict[str, list[tuple[float, str]]] = {}
        self._leases: dict[str, int] = {}
        self._lock = threading.RLock()

    def frozen_remaining(self, host: str) -> float:
        until = self._frozen_until.get(host.lower())
        if until is None:
            return 0.0
        return max(0.0, round(until - self.clock(), 2))

    def lease(self, hosts: list[str]) -> None:
        """Reserve *hosts* for a rate-capped recon subprocess; direct requests wait until release."""
        for h in hosts:
            self._leases[h.lower()] = self._leases.get(h.lower(), 0) + 1

    def release(self, hosts: list[str]) -> None:
        for h in hosts:
            left = self._leases.get(h.lower(), 0) - 1
            if left > 0:
                self._leases[h.lower()] = left
            else:
                self._leases.pop(h.lower(), None)

    def check_and_consume(self, host: str, program_max_rps: float, *, path_shape: str | None = None) -> tuple[bool, str, float]:
        with self._lock:
            return self._check_and_consume(host, program_max_rps, path_shape=path_shape)

    def _check_and_consume(self, host: str, program_max_rps: float, *, path_shape: str | None = None) -> tuple[bool, str, float]:
        now = self.clock()
        h = host.lower()
        frozen_at = self._frozen_until.get(h)
        if frozen_at is not None and now < frozen_at:
            return False, "waf_frozen", round(frozen_at - now, 2)
        if frozen_at is not None and now >= frozen_at:
            del self._frozen_until[h]
        if path_shape is not None:
            ep_key = (h, path_shape)
            ep_until = self._endpoint_cooldown.get(ep_key)
            if ep_until is not None and now < ep_until:
                return False, "endpoint_rate_limited", round(ep_until - now, 2)
            if ep_until is not None and now >= ep_until:
                del self._endpoint_cooldown[ep_key]
        if self._leases.get(h):
            return False, "recon_in_progress", 1.0

        eff_rps = self.config.effective_host_rps(program_max_rps)
        bucket = self._hosts.get(h)
        if bucket is None or abs(bucket.rate - eff_rps) > 1e-6:
            bucket = _TokenBucket(
                rate=eff_rps,
                capacity=max(1.0, eff_rps * 2.0),
                tokens=max(1.0, eff_rps * 2.0),
                last_ts=now,
            )
            self._hosts[h] = bucket

        # The host's own limit first: a request it refuses costs the global budget nothing.
        ok_h, wait_h = bucket.consume(now)
        if not ok_h:
            return False, "host_rate_limit", round(wait_h, 2)
        ok_g, wait_g = self._global.consume(now)
        if not ok_g:
            bucket.tokens += 1.0  # not sent after all
            return False, "global_rate_limit", round(wait_g, 2)
        return True, "ok", 0.0

    def trigger_waf_freeze(self, host: str) -> float:
        with self._lock:
            until = self.clock() + self.config.waf_freeze_seconds
            self._frozen_until[host.lower()] = until
            return until

    def trigger_endpoint_429(self, host: str, path_shape: str, *, cooldown_s: float = 60.0) -> tuple[str, float]:
        """Apply a 60s single-endpoint cooldown; escalate to 15-min host WAF freeze if >=2 distinct endpoints hit 429 in 60s."""
        with self._lock:
            now = self.clock()
            h = host.lower()
            until = now + cooldown_s
            self._endpoint_cooldown[(h, path_shape)] = until
            recent = [(ts, p) for ts, p in self._recent_429_paths.get(h, []) if now - ts <= cooldown_s]
            recent.append((now, path_shape))
            self._recent_429_paths[h] = recent
            distinct_paths = {p for _, p in recent}
            if len(distinct_paths) >= 2:
                return "waf_freeze", self.trigger_waf_freeze(h)
            return "endpoint_429", until

    def frozen_hosts(self) -> dict[str, float]:
        now = self.clock()
        return {h: round(t - now, 1) for h, t in self._frozen_until.items() if t > now}


HttpTransportFn = Callable[[str, str, dict[str, str], str | None], dict[str, Any]]
AsyncHttpTransportFn = Callable[[str, str, dict[str, str], str | None], Awaitable[dict[str, Any]]]
NotifierFn = Callable[[str, dict[str, Any]], None]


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


async def async_http_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None,
    *,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Send exactly one request (never follows redirects).

    Uses ``curl_cffi`` with a Chrome TLS/HTTP2 fingerprint when installed and
    falls back to ``httpx.AsyncClient`` otherwise. Proxy environment variables
    are ignored by both.
    """
    data = body.encode("utf-8") if body is not None else None
    if CurlAsyncSession is not None:
        # Resolved once, checked, then pinned: no second lookup can answer with another address (DNS rebinding).
        parsed = urlparse(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        ips = await resolve_for_pin(str(parsed.hostname), port)
        if not ips or any(_is_private_or_metadata_ip(ip) for ip in ips):
            raise PermissionError(f"DNS resolved to a blocked address: {ips}")
        pin = f"{parsed.hostname}:{port}:{ips[0] if ':' not in ips[0] else '[' + ips[0] + ']'}"
        async with CurlAsyncSession(
            impersonate=CURL_IMPERSONATE,
            verify=True,
            allow_redirects=False,
            timeout=timeout_s,
            trust_env=False,
            curl_options={CurlOpt.RESOLVE: [pin]},
        ) as session:
            resp = await session.request(
                method,
                url,
                headers=headers,
                data=data,
                allow_redirects=False,
                verify=True,
                impersonate=CURL_IMPERSONATE,
                timeout=timeout_s,
            )
        transport = "curl_cffi"
    else:
        async with httpx.AsyncClient(verify=True, follow_redirects=False, timeout=timeout_s, trust_env=False) as client:
            resp = await client.request(method, url, headers=headers, content=data)
        transport = "httpx"
    hdrs = _headers_to_dict(resp.headers)
    return {
        "status": int(resp.status_code),
        "headers": hdrs,
        "body": resp.text,
        "content_type": header_get(hdrs, "content-type"),
        "transport": transport,
    }


def default_http_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None,
    *,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    return run_coro_blocking(async_http_request(method, url, headers, body, timeout_s=timeout_s))


def send_discord_webhook(webhook_url: str, title: str, payload: dict[str, Any]) -> bool:
    if not webhook_url:
        return False
    body = {
        "content": f"**{title}**\n```json\n{json.dumps(payload, indent=2, default=str)[:1800]}\n```"
    }
    try:
        httpx.post(webhook_url, json=body, timeout=5.0)
        return True
    except Exception:
        return False


def verify_resolved_host_public(
    url: str,
    *,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> None:
    """Resolve hostname via DNS and block any private, loopback, or cloud-metadata IP."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().strip("[]")
    if not host:
        raise PermissionError("missing hostname for DNS check")
    if _is_private_or_metadata_ip(host):
        raise PermissionError(f"DNS resolved to blocked private/metadata IP: {host}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    infos = resolver(host, port, type=socket.SOCK_STREAM)
    for info in infos:
        sockaddr = info[4]
        ip_raw = str(sockaddr[0]).split("%", 1)[0]
        if _is_private_or_metadata_ip(ip_raw):
            raise PermissionError(f"DNS resolved to blocked private/metadata IP: {ip_raw}")
        try:
            addr = ipaddress.ip_address(ip_raw)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                if _is_private_or_metadata_ip(str(addr.ipv4_mapped)):
                    raise PermissionError(f"DNS resolved to blocked private/metadata IP: {ip_raw}")
        except ValueError:
            raise PermissionError(f"DNS resolved to unparseable IP address: {ip_raw}") from None


class GatewayHandler(V7Ops):
    """In-process RPC dispatcher serving both the AF_UNIX daemon and offline tests."""

    def __init__(
        self,
        store: HuntStore,
        *,
        config: HackbotConfig | None = None,
        browser: BrowserABroker | None = None,
        submitter: BountyChromeSubmitter | None = None,
        http_transport: HttpTransportFn | None = None,
        async_http_transport: AsyncHttpTransportFn | None = None,
        notifier: NotifierFn | None = None,
        clock: Callable[[], float] | None = None,
        allow_local_fixture_scope: bool = False,
        use_agent_browser: bool = False,
        dns_resolver: Callable[..., list[Any]] = socket.getaddrinfo,
        subprocess_runner: hostexec.SubprocessRunner | None = None,
    ) -> None:
        self.store = store
        self.config = config or store.config
        self.browser = browser or BrowserABroker(store, config=self.config, use_agent_browser=use_agent_browser)
        # A few at once: one slow target never holds up another agent's call. Each store write is one statement and its
        # commit (SQLite is serialized), and the rate guard takes its own lock.
        self._sync_worker = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="hb-sync")
        self.submitter = submitter or BountyChromeSubmitter(self.config)
        self.sweeper = ParameterSweeper(store)
        self.guard = RateAndWafGuard(self.config, clock=clock)
        self.http_transport = http_transport or self._default_http_transport
        # Injectable async burst transport (None -> hb race opens a real shared HTTP/2 CurlAsyncSession).
        self.async_http_transport = async_http_transport
        # Per-host >= 15s cooldown so a race burst can't be hammered back-to-back (core-foundation.md §3.3).
        self._race_cooldown: dict[str, float] = {}
        self.notifier = notifier or (lambda title, data: send_discord_webhook(self.config.discord_webhook_url, title, data))
        self.allow_local_fixture_scope = allow_local_fixture_scope
        self.dns_resolver = dns_resolver
        self._native_exec = subprocess_runner is None
        self.subprocess_runner: hostexec.SubprocessRunner = subprocess_runner or hostexec.run_bounded_subprocess
        # One static analyzer at a time across all agents (semgrep/forge can each take GBs of RAM).
        self.heavy_compute = asyncio.Semaphore(1)
        # One recon subprocess at a time so per-process -rlm caps are also the per-host cap.
        self.recon_slot = asyncio.Semaphore(1)
        # Consecutive 401/login-redirect tracker per (target_id, actor) for session_expired circuit breaker.
        self._auth_fail_streak: dict[tuple[str, str], int] = {}
        self.init_v7()

    def _default_http_transport(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: str | None,
    ) -> dict[str, Any]:
        return default_http_transport(method, url, headers, body, timeout_s=self.config.http_timeout_seconds)

    def _authenticate(self, raw_token: str | None) -> tuple[dict[str, Any] | None, str | None]:
        if not raw_token:
            return None, "missing capability token"
        row = self.store.get_run_by_token_hash(hash_cap_token(raw_token))
        if row is None:
            return None, "invalid capability token"
        if str(row["status"]) not in ("queued", "running"):
            return None, f"inactive run status={row['status']}"
        return dict(row), None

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
        headers: dict[str, str] = dict(safe_json_loads(prog.get("required_headers_json"), {}))
        sess = self.store.get_session(target_id, actor)
        if sess:
            sess_status = str(sess["status"]) if "status" in sess.keys() else "valid"
            if sess_status == "expired":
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
            self.store.append_event("auth_denied", {"op": op, "error": auth_err})
            return op, None, {"ok": False, "error": auth_err or "unauthorized"}
        # A scout subagent carries its lead's token; Daemon sets HB_SESSION_ID/HB_SESSION_TITLE, `hb` passes them on.
        sid = payload.get("session_id")
        title = payload.get("session_title")
        run = dict(self.store.caller_run(self.store.get_run(run["run_id"]), str(sid) if sid else None, str(title) if title else None))
        if op not in ROLE_OPS.get(str(run["role"]), frozenset()):
            self.store.append_event("role_denied", {"run_id": run["run_id"], "role": run["role"], "op": op})
            return op, run, {"ok": False, "error": f"op {op!r} isn't open to the {run['role']} role"}
        self.store.touch_run(str(run["run_id"]))
        return op, run, None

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
        # Off the event loop: a slow fetch never stalls another agent's call or a running scan.
        return await asyncio.get_running_loop().run_in_executor(self._sync_worker, self._dispatch_sync, run, op, payload)

    async def _dispatch_async(
        self, run: dict[str, Any], op: str, payload: dict[str, Any], conn: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        try:
            if op == "static":
                return await self._op_static(run, payload)
            if op == "race":
                return await self._op_race(run, payload)
            if op == "build_start":
                return await self._op_build_start(run, payload)
            if op == "build_poll":
                return await self._op_build_poll(run, payload)
            return await self._op_recon(run, payload)
        except Exception as exc:
            self.store.append_event("gateway_error", {"op": op, "run_id": run["run_id"], "error": str(exc)})
            return {"ok": False, "error": str(exc)}

    def _dispatch_sync(self, run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            if op == "status":
                return self._op_status(payload)
            if op in self.V7_SYNC_OPS:
                return getattr(self, f"_op_{op}")(run, payload)
            if op == "fetch":
                return self._op_fetch(run, payload)
            if op == "replay":
                return self._op_replay(run, payload)
            if op == "sweep":
                return self._op_sweep(run, payload)
            if op == "browse":
                return self._op_browse(run, payload)
            if op == "obs":
                return self._op_obs(run, payload)
            if op == "obs_get":
                return self._op_obs(run, {**payload, "action": "get"})
            if op == "obs_list":
                return self._op_obs(run, {**payload, "action": "list"})
            if op == "fact":
                return self._op_fact(run, payload)
            if op == "fact_add":
                return self._op_fact(run, {**payload, "action": "add", "fact_kind": payload.get("kind") or payload.get("fact_kind") or "architecture", "summary": payload.get("text") or payload.get("summary") or ""})
            if op == "fact_list":
                return self._op_fact(run, {**payload, "action": "list"})
            if op == "obj":
                return self._op_obj(run, payload)
            if op == "obj_add":
                return self._op_obj(run, {**payload, "action": "add", "canary_token": payload.get("canary") or payload.get("canary_token"), "read_verify_flow_id": payload.get("flow_id") or payload.get("read_verify_flow_id")})
            if op == "obj_list":
                return self._op_obj(run, {**payload, "action": "list"})
            if op == "session_list":
                return self._op_session_list(run, payload)
            if op in ("oob_new", "oob_poll"):
                return self._op_oob(run, op, payload)
            if op in ("js_mirror", "js_decompile", "js_extract", "js_unlock_flags"):
                return self._op_js(run, op, payload)
            if op == "jwt":
                return self._op_jwt(run, payload)
            if op == "proto":
                return self._op_proto(run, payload)
            return {"ok": False, "error": f"unknown op {op!r}"}
        except Exception as exc:
            self.store.append_event("gateway_error", {"op": op, "run_id": run["run_id"], "error": str(exc)})
            return {"ok": False, "error": str(exc)}

    def _op_status(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Host counters only. Anything holding the socket may ask, a blind reviewer's sandbox included:
        targets, runs and candidates are read by the host from the database (``hb status``, ``hb hq``)."""
        return {
            "ok": True,
            "vpn_mode": self.config.vpn_mode,
            "frozen_hosts": self.guard.frozen_hosts(),
        }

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
        ok, rl_reason, retry_s = self.guard.check_and_consume(host, float(prog["max_rps"]), path_shape=req_path_shape)
        if not ok:
            return {"ok": False, "error": rl_reason, "retry_after_s": retry_s}

        headers: dict[str, str] = dict(safe_json_loads(prog.get("required_headers_json"), {}))
        sess = self.store.get_session(target_id, actor)
        if sess:
            sess_status = str(sess["status"]) if "status" in sess.keys() else "valid"
            if sess_status == "expired":
                return {"ok": False, "error": f"session_expired: actor {actor!r} session is expired (refresh before retrying)"}
            headers.update(safe_json_loads(sess["headers_json"], {}))
            cookies = safe_json_loads(sess["cookies_json"], {})
            if cookies and "Cookie" not in headers:
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            if sess["jwt_raw"] and "Authorization" not in headers:
                headers["Authorization"] = f"Bearer {sess['jwt_raw']}"
        if extra_headers:
            # Case-blind, and never over the program's required headers (its safe-harbor marks).
            required = {k.lower() for k in safe_json_loads(prog.get("required_headers_json"), {})}
            for k, v in extra_headers.items():
                if k.lower() in required:
                    continue
                headers = {hk: hv for hk, hv in headers.items() if hk.lower() != k.lower()}
                headers[k] = v

        # Optional `--via-browser` fallback: route through Browser A TLS stack when WAF blocks curl_cffi.
        if via_browser:
            if not self.allow_local_fixture_scope:
                try:
                    verify_resolved_host_public(url, resolver=self.dns_resolver)
                except OSError as exc:
                    self.store.append_event("ssrf_denied", {"target_id": target_id, "url": url, "error": str(exc)})
                    return {"ok": False, "error": f"ssrf denied: {exc}"}
            return self.browser.run_action(
                target_id,
                actor,
                "fetch_via_browser",
                {"url": url, "method": method.upper(), "headers": headers, "body": body},
                checker,
                workspace_dir=self._writable_dir(run),
                allow_local_fixture_scope=self.allow_local_fixture_scope,
                dns_resolver=self.dns_resolver,
            )

        # Every hop (including the first) is DNS-checked; every redirect hop is
        # re-checked against scope, the rate/WAF guard, and the request budget.
        chain: list[dict[str, Any]] = []
        deferred: dict[str, Any] | None = None
        cur_url, cur_method, cur_body = url, method.upper(), body
        hop_host = host
        req_t0 = time.perf_counter()
        while True:
            if not self.allow_local_fixture_scope:
                try:
                    verify_resolved_host_public(cur_url, resolver=self.dns_resolver)
                except OSError as exc:
                    self.store.append_event("ssrf_denied", {"target_id": target_id, "url": cur_url, "error": str(exc)})
                    return {"ok": False, "error": f"ssrf denied: {exc}", "redirect_chain": chain}
            resp = self.http_transport(cur_method, cur_url, headers, cur_body)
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
            ok, rl_reason, retry_s = self.guard.check_and_consume(next_host, float(prog["max_rps"]), path_shape=canonical_path_shape(next_url))
            if not ok:
                deferred = {"location": next_url, "reason": rl_reason, "retry_after_s": retry_s}
                break
            chain.append({"url": cur_url, "status": status, "location": next_url})
            if next_host.lower() != hop_host.lower():
                headers = {k: v for k, v in headers.items() if k.lower() not in _CREDENTIAL_HEADERS}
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
            self._record_waf_freeze(prog, target_id, hop_host, status)
        elif rate_waf == "endpoint_429":
            ep_outcome, _until = self.guard.trigger_endpoint_429(hop_host, canonical_path_shape(cur_url))
            if ep_outcome == "waf_freeze":
                is_waf = True
                self._record_waf_freeze(prog, target_id, hop_host, status)
            else:
                endpoint_429 = True
                self.store.append_event("endpoint_429_cooldown", {"target_id": target_id, "host": hop_host, "path_shape": canonical_path_shape(cur_url)})

        # >= 3 consecutive 401 or login-redirect responses trip the `session_expired` circuit breaker.
        streak_key = (target_id, actor)
        loc_hdr = header_get(resp_headers, "location") or ""
        is_auth_fail = status == 401 or (
            status in (301, 302, 303, 307) and bool(_LOGIN_REDIRECT_RE.search(urlparse(loc_hdr).path or ""))
        ) or any(
            h["status"] in (301, 302, 303, 307) and bool(_LOGIN_REDIRECT_RE.search(urlparse(str(h.get("location") or "")).path or ""))
            for h in chain
        )
        session_tripped = False
        if sess and is_auth_fail:
            streak = self._auth_fail_streak.get(streak_key, 0) + 1
            self._auth_fail_streak[streak_key] = streak
            if streak >= 3:
                session_tripped = True
                self.store.set_session_status(target_id, actor, "expired")
                self.store.append_event("session_expired", {"target_id": target_id, "actor": actor, "streak": streak})
        elif not is_auth_fail and 200 <= status < 400:
            self._auth_fail_streak.pop(streak_key, None)

        flow_id = new_ulid("flow_")
        self.config.flows_dir.mkdir(parents=True, exist_ok=True)
        flow_path = self.config.flows_dir / f"{flow_id}.json.gz"
        with gzip.open(flow_path, "wt", encoding="utf-8") as gz:
            gz.write(
                json.dumps(
                    {
                        "url": url,
                        "method": method.upper(),
                        "actor": actor,
                        "request_body": body,
                        "request_headers": {k: v for k, v in (extra_headers or {}).items() if k.lower() not in _CREDENTIAL_HEADERS},
                        **resp,
                        "elapsed_ms": elapsed_ms,
                        "final_url": cur_url,
                        "redirect_chain": chain,
                    },
                    ensure_ascii=True,
                )
            )

        body_hash = sha256_text(resp_body)
        web_ops = load_surface_module("web", "ops")
        auto_ids = web_ops.extract_auto_ids(status, resp_body, resp.get("content_type"))
        signals = web_ops.compute_auto_signals(
            self.store,
            target_id=target_id,
            actor=actor,
            method=method.upper(),
            url=cur_url,
            req_headers=headers,
            status=status,
            resp_headers=resp_headers,
            resp_body=resp_body,
            body_hash=body_hash,
        )
        body_file = web_ops.persist_body_file(self.notes_path(target_id, str(run["role"])) / "scratch", flow_id, resp_body)

        obs = Observation(
            flow_id=flow_id,
            ts=utc_now_iso(),
            target_id=target_id,
            actor_profile=actor,
            host=hop_host,  # where the response came from, after any redirects
            method=method.upper(),
            path_shape=canonical_path_shape(cur_url),
            status=status,
            content_type=resp.get("content_type"),
            body_hash=body_hash,
            body_len=len(resp_body.encode("utf-8")),
            flow_file_ref=str(flow_path),
            entities_json=safe_json_dumps({"auto_ids": auto_ids, "signals": signals, "elapsed_ms": elapsed_ms}),
            scope_status="in_scope",
            unreliable=1 if is_waf else 0,
        )
        self.store.insert_observation(obs)
        # Add-On A (T4.3): passive 0-token multi-step workflow stitching on 2xx state-changing requests.
        try:
            wf_mod = load_surface_module("web", "workflow")
            wf_mod.record_step_and_stitch(
                self.store,
                target_id=target_id,
                actor=actor,
                method=method.upper(),
                status=status,
                url=cur_url,
                request_body=body,
            )
        except Exception:
            pass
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

    def _record_waf_freeze(self, prog: dict[str, Any], target_id: str, host: str, status: int, *, source: str = "http") -> None:
        self.guard.trigger_waf_freeze(host)
        self.store.insert_fact(
            Fact(
                fact_id=new_ulid("fact_"),
                program_id=str(prog["program_id"]),
                target_id=target_id,
                fact_kind="waf",
                summary=f"HTTP {status} rate/WAF block on {host} ({source}); host frozen for {self.config.waf_freeze_seconds}s",
                created_at=utc_now_iso(),
            )
        )
        self.store.append_event("waf_freeze", {"host": host, "status": status, "target_id": target_id, "source": source})
        self.notifier(
            "Hackbot WAF Cooldown Triggered",
            {"host": host, "status": status, "freeze_s": self.config.waf_freeze_seconds, "source": source},
        )

    def _op_fetch(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        return self._execute_scoped_http(
            run,
            str(run["target_id"]),
            str(payload.get("actor", "user_a")),
            str(payload.get("method", "GET")),
            str(payload["url"]),
            body=payload.get("body"),
            extra_headers=payload.get("headers"),
            follow_redirects=bool(payload.get("follow_redirects", True)),
            via_browser=bool(payload.get("via_browser", False)),
        )

    def _op_replay(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        flow_id = str(payload["flow_id"])
        obs = self.store.get_observation(flow_id)
        if not obs or obs["target_id"] != run["target_id"]:
            return {"ok": False, "error": f"flow {flow_id} not found for target"}
        raw: dict[str, Any] = {}
        fpath = Path(str(obs["flow_file_ref"]))
        if fpath.exists():
            with gzip.open(fpath, "rt", encoding="utf-8") as gz:
                raw = json.loads(gz.read())
        url = str(payload.get("url") or raw.get("url") or f"https://{obs['host']}{obs['path_shape']}")
        method = str(payload.get("method") or obs["method"])
        actor = str(payload.get("actor") or obs["actor_profile"])
        muts = payload.get("mutations")
        if isinstance(muts, list):
            base_body = safe_json_loads(raw.get("request_body"), {}) if isinstance(raw.get("request_body"), str) else {}
            res = self.sweeper.replay_set(
                url,
                method,
                actor,
                muts,
                lambda a, m, u, b: self._execute_scoped_http(run, str(run["target_id"]), a, m, u, json.dumps(b) if b is not None else None, raw.get("request_headers") or None),
                base_body=base_body,
            )
            return {"ok": True, "results": res}
        body = payload.get("body") if payload.get("body") is not None else raw.get("request_body")
        return self._execute_scoped_http(run, str(run["target_id"]), actor, method, url, body=body, extra_headers=raw.get("request_headers") or None)

    def _op_sweep(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tid = str(run["target_id"])
        mode = str(payload.get("mode", "id_swap"))
        url = str(payload.get("url") or "")
        method = str(payload.get("method", "GET"))
        owner = str(payload.get("actor_owner", "user_a"))
        probe = str(payload.get("actor_probe", "user_b"))

        # A raw-string body (e.g. error-precedence's malformed JSON) is sent verbatim; a dict is JSON-encoded.
        def caller(a: str, m: str, u: str, b: Any) -> dict[str, Any]:
            body = b if (b is None or isinstance(b, str)) else json.dumps(b)
            return self._execute_scoped_http(run, tid, a, m, u, body)

        if mode == "id_swap":
            findings = self.sweeper.sweep_id_swap(tid, url, caller, method=method, actor_owner=owner, actor_probe=probe)
            return {"ok": True, "findings": [asdict(f) for f in findings]}
        if mode == "matrix":
            actors = tuple(payload.get("actors") or ("user_a", "user_b", "admin"))
            return {"ok": True, **self.sweeper.diff_status_matrix(url, method, actors, caller)}
        if mode == "authz-matrix":
            actors = tuple(payload.get("actors") or ("unauth", "user_a", "user_b", "admin"))
            return {"ok": True, **self.sweeper.authz_matrix(tid, url, caller, method=method, actors=actors)}
        if mode == "fk-graft":
            base_url, base_method, base_body = url, method, payload.get("body")
            flow_id = payload.get("flow_id")
            if flow_id:
                obs = self.store.get_observation(str(flow_id))
                if not obs or str(obs["target_id"]) != tid:
                    return {"ok": False, "error": f"flow {flow_id!r} not found for this target"}
                fpath = Path(str(obs["flow_file_ref"]))
                if fpath.exists():
                    with gzip.open(fpath, "rt", encoding="utf-8") as gz:
                        raw = json.loads(gz.read())
                    base_url = str(raw.get("url") or url)
                    base_method = str(raw.get("method") or obs["method"])
                    base_body = raw.get("request_body")
            return {"ok": True, **self.sweeper.fk_graft(tid, base_url, base_method, base_body, caller, from_actor=owner, as_actor=probe)}
        if mode == "soft404":
            return {"ok": True, **self.sweeper.calibrate_soft404(url, caller, actor=owner)}
        if mode == "error-precedence":
            return {"ok": True, **self.sweeper.error_precedence(url, caller, method=method, actor=owner)}
        if mode == "workflow":
            wf_mod = load_surface_module("web", "workflow")
            return wf_mod.run_workflow_sweep(self.store, tid, payload, caller)
        return {"ok": False, "error": f"unknown sweep mode {mode!r}"}

    def _op_browse(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tid = str(run["target_id"])
        prog, tgt, checker = self._scope_checker_for_target(tid)
        args = dict(payload.get("args") or {})
        # Allow top-level fields (url, selector, ref, value, js, commands, path, message, subaction, etc.)
        for k in (
            "url", "selector", "ref", "value", "text", "key", "js", "expression", "commands", "bail",
            "path", "annotate", "message", "msg", "subaction", "name", "http_only", "secure", "id",
            "fiber_id", "tool", "params", "clear", "interactive", "enable", "react_devtools", "init_scripts",
        ):
            if k in payload and k not in args and payload[k] is not None:
                args[k] = payload[k]
        if args.get("url"):
            url_str = str(args["url"])
            dec = checker.check_url(url_str)
            if not dec.allowed:
                self.store.append_event("scope_denied", {"target_id": tid, "url": url_str, "reason": dec.reason, "via": "browse"})
                return {"ok": False, "error": f"scope denied: {dec.reason}"}
            if not self.allow_local_fixture_scope:
                verify_resolved_host_public(url_str, resolver=self.dns_resolver)
            host = urlparse(url_str).hostname or ""
            # Core-foundation §3: Browser A page loads respect WAF freeze without throttling SPA assets at 0.8 RPS.
            remaining = self.guard.frozen_remaining(host)
            if remaining > 0:
                return {"ok": False, "error": f"waf_frozen ({remaining}s remaining)", "retry_after_s": remaining}
        required_headers = dict(safe_json_loads(prog.get("required_headers_json"), {}) or {})
        return self.browser.run_action(
            tid,
            str(payload.get("actor", "user_a")),
            str(payload.get("action", "goto")),
            args,
            checker,
            workspace_dir=self._writable_dir(run),
            required_headers=required_headers,
            allow_local_fixture_scope=self.allow_local_fixture_scope,
            dns_resolver=self.dns_resolver,
        )

    def _op_obs(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "list"))
        tid = str(run["target_id"])
        if action == "get":
            fid = str(payload["flow_id"])
            row = self.store.get_observation(fid)
            if not row or row["target_id"] != tid:
                return {"ok": False, "error": f"flow {fid} not found"}
            return {"ok": True, "observation": dict(row)}
        return {"ok": True, "observations": [dict(r) for r in self.store.list_observations(tid, limit=int(payload.get("limit", 50)))]}

    def _op_fact(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "brief"))
        tid = str(run["target_id"])
        t = self.store.get_target(tid)
        if not t:
            return {"ok": False, "error": "target not found"}
        if action == "brief":
            return {"ok": True, "brief_lines": self.store.compile_target_brief(tid)}
        if action == "add":
            kind = str(payload.get("fact_kind", "architecture"))
            if kind not in FACT_KINDS:
                return {"ok": False, "error": f"fact_kind must be one of: {', '.join(FACT_KINDS)} (got {kind!r})"}
            flow = payload.get("proof_flow_id")
            if flow and not self.store.conn.execute("SELECT 1 FROM observations WHERE flow_id=?", (str(flow),)).fetchone():
                return {"ok": False, "error": f"no captured flow {flow!r}: --flow takes a flow_id from hb obs (or leave it out)"}
            fact = Fact(
                fact_id=new_ulid("fact_"),
                program_id=str(t["program_id"]),
                target_id=tid,
                commit_sha=payload.get("commit_sha"),
                fact_kind=kind,
                summary=str(payload["summary"]),
                proof_flow_id=payload.get("proof_flow_id"),
                created_at=utc_now_iso(),
            )
            self.store.insert_fact(fact)
            return {"ok": True, "fact_id": fact.fact_id}
        rows = self.store.search_facts(str(payload.get("query", "*")), program_id=str(t["program_id"]))
        return {"ok": True, "facts": [dict(r) for r in rows]}

    def _op_session_list(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tid = str(run["target_id"])
        rows = self.store.conn.execute(
            "SELECT session_id, actor_profile, expires_at, updated_at FROM sessions WHERE target_id=? ORDER BY actor_profile",
            (tid,),
        ).fetchall()
        return {"ok": True, "sessions": [dict(r) for r in rows]}

    async def _op_race(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        race_mod = load_surface_module("web", "race")
        return await race_mod.execute_race_burst(self, run, payload)

    def _op_oob(self, run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
        oob_mod = load_surface_module("web", "oob")
        return oob_mod.handle_oob_op(self.store, self.config, run, op, payload)

    def _op_js(self, run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
        js_mod = load_surface_module("web", "js_intel")
        return js_mod.handle_js_op(self, run, op, payload)

    def _op_jwt(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        jp_mod = load_surface_module("web", "jwt_proto")
        return jp_mod.handle_jwt_op(payload)

    def _op_proto(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        jp_mod = load_surface_module("web", "jwt_proto")
        return jp_mod.handle_proto_op(self.store, run, payload)

    def _op_obj(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "list"))
        tid = str(run["target_id"])
        if action == "add":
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
            obj = ActorObject(
                obj_id=new_ulid("obj_"),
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

    def _writable_dir(self, run: dict[str, Any]) -> Path:
        """Where the caller's files go: agents 2, 3 and 4 their work folder, scouts the shared folder (no role
        writes the target)."""
        if str(run["role"]) in ("prover", "checker", "tiebreaker"):
            return self.work_path(str(run["target_id"]), str(run["role"]))
        return Path(str(self.store.get_target(str(run["target_id"]))["shared_folder"]))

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

    # ------------------------------------------------------------------ hb recon
    async def _op_recon(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", ""))
        allowed = {"subdomains": {"domain"}, "archive": {"domain"}, "well_known": {"url"}, "probe": {"targets"}, "crawl": {"url", "depth"}}
        if action not in allowed:
            return {"ok": False, "error": f"unsupported recon action {action!r}; allowed: {list(hostexec.RECON_ACTIONS)}"}
        if err := self._unexpected_args(payload, {"action"} | allowed[action]):
            return err
        if err := self._native_exec_error():
            return err
        tid = str(run["target_id"])
        prog, tgt, checker = self._scope_checker_for_target(tid)
        try:
            await asyncio.wait_for(self.recon_slot.acquire(), timeout=self.config.recon_timeout_seconds)
        except asyncio.TimeoutError:
            return {"ok": False, "error": "recon queue timeout; another recon job is still running"}
        try:
            if action == "subdomains":
                return await self._recon_subdomains(prog, checker, payload)
            if action == "archive":
                return await self._recon_archive(prog, checker, payload)
            if action == "well_known":
                loop = asyncio.get_running_loop()
                return await loop.run_in_executor(self._sync_worker, self._well_known_sweep, run, tid, payload)
            if action == "probe":
                return await self._recon_probe(prog, tid, checker, payload)
            return await self._recon_crawl(prog, tid, checker, payload)
        finally:
            self.recon_slot.release()

    async def _recon_archive(self, prog: dict[str, Any], checker: ScopeChecker, payload: dict[str, Any]) -> dict[str, Any]:
        """Passive historical-URL discovery via gau (archive providers only); in-scope URLs merged into twin routes."""
        try:
            domain = hostexec.normalize_hostname(payload.get("domain"))
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if not checker.check_url(f"https://{domain}/").allowed and not checker.check_url(f"https://sub.{domain}/").allowed:
            self.store.append_event("scope_denied", {"domain": domain, "via": "recon_archive"})
            return {"ok": False, "error": "scope denied: domain not in program scope"}
        urls: set[str] = set()
        dropped = 0
        max_rows = self.config.recon_max_rows

        def on_line(line: str) -> bool:
            nonlocal dropped
            row = hostexec.parse_json_line(line)
            u = str((row.get("url") if row else line) or "").strip()
            if not u or "://" not in u:
                return True
            if checker.check_url(u).allowed:
                urls.add(u[:300])
            else:
                dropped += 1
            return len(urls) < max_rows

        res = await self._run_recon_tool(hostexec.build_gau_argv(self.config, domain), on_line)
        found = sorted(urls)
        if found:
            self.store.merge_twin_sidecar(str(prog["handle"]), "routes", sorted({canonical_path_shape(u) for u in found}))
        self.store.append_event("recon_archive", {"domain": domain, "urls": len(found), "dropped": dropped})
        return {
            "ok": not res.timed_out or bool(found),
            "action": "archive",
            "domain": domain,
            "urls": found[:200],
            "count": len(found),
            "out_of_scope_dropped": dropped,
            "truncated": res.stopped_early,
            "timed_out": res.timed_out,
        }

    def _well_known_sweep(self, run: dict[str, Any], tid: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Probe ~25 curated well-known paths at <= 0.8 RPS, dropping any that match the app's soft-404 baseline."""
        base_url = str(payload.get("url") or "")
        _prog, _tgt, checker = self._scope_checker_for_target(tid)
        dec = checker.check_url(base_url)
        if not dec.allowed:
            return {"ok": False, "error": f"scope denied: {dec.reason}"}
        parsed = urlparse(base_url)
        origin = f"{parsed.scheme or 'https'}://{parsed.netloc}"

        def caller(a: str, m: str, u: str, b: Any) -> dict[str, Any]:
            body = b if (b is None or isinstance(b, str)) else json.dumps(b)
            return self._execute_scoped_http(run, tid, a, m, u, body)

        soft = self.sweeper.calibrate_soft404(base_url, caller)
        baseline_sig = soft.get("baseline_sig")
        hits: list[dict[str, Any]] = []
        min_interval = 1.0 / 0.8  # >= 1.25s between requests
        for path in hostexec.WELL_KNOWN_PATHS:
            time.sleep(min_interval)
            reply = caller("user_a", "GET", origin + path, None)
            if reply.get("ok") is False and reply.get("flow_id") is None:
                err = str(reply.get("error", ""))
                hits.append({"path": path, "error": err})
                if any(k in err for k in ("waf_frozen", "rate_limit", "budget")):
                    break
                continue
            status = int(reply.get("status", 0))
            is_soft = bool(soft.get("soft404")) and _web_sweep.body_signature(_web_sweep.receipt_body(reply)) == baseline_sig
            if 200 <= status < 400 and not is_soft:
                hits.append({"path": path, "status": status, "flow_id": reply.get("flow_id"), "size_bytes": reply.get("size_bytes")})
        real = [h for h in hits if h.get("status")]
        self.store.append_event("recon_well_known", {"target_id": tid, "hits": len(real), "soft404": bool(soft.get("soft404"))})
        return {"ok": True, "action": "well_known", "base_url": base_url, "soft404": bool(soft.get("soft404")), "hits": hits, "paths_probed": len(hostexec.WELL_KNOWN_PATHS)}

    def _recon_headers(self, prog: dict[str, Any]) -> list[tuple[str, str]]:
        required = safe_json_loads(prog.get("required_headers_json"), {}) or {}
        return hostexec.sanitize_recon_headers(required if isinstance(required, dict) else {}, self.config.recon_user_agent)

    def _admit_live_target(self, checker: ScopeChecker, url: str) -> str | None:
        """Scope + resolved-IP + WAF-freeze admission for a target a recon tool will contact."""
        dec = checker.check_url(url)
        if not dec.allowed:
            return f"scope denied: {dec.reason}"
        if not self.allow_local_fixture_scope:
            try:
                verify_resolved_host_public(url, resolver=self.dns_resolver)
            except OSError as exc:
                return f"ssrf denied: {exc}"
        host = urlparse(url).hostname or ""
        remaining = self.guard.frozen_remaining(host)
        if remaining > 0:
            return f"waf_frozen ({remaining}s remaining)"
        return None

    async def _run_recon_tool(
        self,
        tool_argv: list[str],
        on_line: hostexec.LineCallback,
        *,
        extra_ro_binds: list[tuple[str, str]] | None = None,
    ) -> hostexec.ProcResult:
        argv, _env = hostexec.wrap_recon_argv(self.config, tool_argv, extra_ro_binds=extra_ro_binds or [])
        return await self.subprocess_runner(
            argv,
            env=hostexec.host_launch_env(),
            timeout_s=float(self.config.recon_timeout_seconds),
            on_stdout_line=on_line,
        )

    async def _recon_subdomains(self, prog: dict[str, Any], checker: ScopeChecker, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            domain = hostexec.normalize_hostname(payload.get("domain"))
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        dec = checker.check_url(f"https://{domain}/")
        if not dec.allowed and not checker.check_url(f"https://sub.{domain}/").allowed:
            self.store.append_event("scope_denied", {"domain": domain, "reason": dec.reason, "via": "recon_subdomains"})
            return {"ok": False, "error": f"scope denied: {dec.reason}"}

        hosts: set[str] = set()
        dropped = 0
        max_rows = self.config.recon_max_rows

        def on_line(line: str) -> bool:
            nonlocal dropped
            row = hostexec.parse_json_line(line)
            raw_host = row.get("host") if row else line
            try:
                host = hostexec.normalize_hostname(raw_host)
            except ValueError:
                return True
            if checker.check_url(f"https://{host}/").allowed:
                hosts.add(host)
            else:
                dropped += 1
            return len(hosts) < max_rows

        binds: list[tuple[str, str]] = []
        provider = None
        if self.config.subfinder_provider_config.is_file():
            provider = "/tmp/subfinder-provider-config.yaml"
            binds.append((str(self.config.subfinder_provider_config), provider))
        res = await self._run_recon_tool(
            hostexec.build_subfinder_argv(self.config, domain, provider_config=provider), on_line, extra_ro_binds=binds
        )
        found = sorted(hosts)
        if found:
            self.store.merge_twin_sidecar(str(prog["handle"]), "hosts", found)
        self.store.append_event("recon_subdomains", {"domain": domain, "hosts": len(found), "dropped": dropped})
        return {
            "ok": not res.timed_out or bool(found),
            "action": "subdomains",
            "domain": domain,
            "hosts": found,
            "count": len(found),
            "out_of_scope_dropped": dropped,
            "truncated": res.stopped_early,
            "timed_out": res.timed_out,
        }

    def _persist_recon_observation(self, target_id: str, tool: str, url: str, method: str, status: int, row: dict[str, Any], *, unreliable: bool) -> str:
        flow_id = new_ulid("flow_")
        self.config.flows_dir.mkdir(parents=True, exist_ok=True)
        flow_path = self.config.flows_dir / f"{flow_id}.json.gz"
        row_json = json.dumps(row, ensure_ascii=True, default=str)
        with gzip.open(flow_path, "wt", encoding="utf-8") as gz:
            gz.write(json.dumps({"url": url, "method": method, "actor": "recon", "status": status, "source": tool, "row": row}, ensure_ascii=True, default=str))
        resp_headers = (row.get("response") or {}).get("headers") or {}
        content_type = row.get("content_type") or header_get(resp_headers, "content-type") or header_get(resp_headers, "content_type")
        self.store.insert_observation(
            Observation(
                flow_id=flow_id,
                ts=utc_now_iso(),
                target_id=target_id,
                actor_profile="recon",
                host=urlparse(url).hostname or "",
                method=method,
                path_shape=canonical_path_shape(url),
                status=status,
                content_type=str(content_type) if content_type else None,
                body_hash=sha256_text(row_json),
                body_len=int(row.get("content_length") or 0) if str(row.get("content_length") or "0").isdigit() else 0,
                flow_file_ref=str(flow_path),
                scope_status="in_scope",
                unreliable=1 if unreliable else 0,
            )
        )
        return flow_id

    def _finish_recon_waf(self, prog: dict[str, Any], tid: str, waf_hits: dict[str, int], tool: str) -> None:
        for host, status in waf_hits.items():
            self._record_waf_freeze(prog, tid, host, status, source=f"recon:{tool}")

    async def _recon_probe(self, prog: dict[str, Any], tid: str, checker: ScopeChecker, payload: dict[str, Any]) -> dict[str, Any]:
        targets = payload.get("targets")
        if not isinstance(targets, list) or not targets:
            return {"ok": False, "error": "targets must be a non-empty list"}
        if len(targets) > self.config.recon_max_probe_targets:
            return {"ok": False, "error": f"at most {self.config.recon_max_probe_targets} probe targets per call"}
        admitted: list[tuple[str, str]] = []
        rejected: list[dict[str, str]] = []
        for t in targets:
            try:
                arg, url = hostexec.normalize_recon_target(t)
            except ValueError as exc:
                rejected.append({"target": str(t)[:200], "reason": str(exc)})
                continue
            if reason := self._admit_live_target(checker, url):
                rejected.append({"target": str(t)[:200], "reason": reason})
                continue
            admitted.append((arg, url))
        if not admitted:
            return {"ok": False, "error": "no probe targets passed scope/SSRF/WAF admission", "rejected": rejected}

        rate = hostexec.recon_rate_args(self.config.recon_rps(float(prog["max_rps"])))
        hosts = sorted({urlparse(u).hostname or "" for _, u in admitted})
        rows: list[tuple[str, int, dict[str, Any]]] = []
        waf_hits: dict[str, int] = {}
        dropped = 0
        max_rows = self.config.recon_max_rows

        def on_line(line: str) -> bool:
            nonlocal dropped
            row = hostexec.parse_json_line(line)
            if row is None:
                return True
            url = str(row.get("url") or "")
            status = int(row.get("status_code") or 0) if str(row.get("status_code") or "0").isdigit() else 0
            host = urlparse(url).hostname or (hosts[0] if len(hosts) == 1 else "")
            if is_waf_response(status, json.dumps(row, default=str)):
                waf_hits[host] = status
                rows.append((url, status, row))
                return False
            if not url or not checker.check_url(url).allowed:
                dropped += 1
                return True
            rows.append((url, status, row))
            return len(rows) < max_rows

        self.guard.lease(hosts)
        try:
            res = await self._run_recon_tool(
                hostexec.build_pd_httpx_argv(self.config, [a for a, _ in admitted], rate, self._recon_headers(prog)), on_line
            )
        finally:
            self.guard.release(hosts)
        if not waf_hits and b"429" in res.stderr and b"too many requests" in res.stderr.lower():
            waf_hits.update({h: 429 for h in hosts})

        results = []
        for url, status, row in rows:
            flow_id = self._persist_recon_observation(tid, "pd-httpx", url, "GET", status, row, unreliable=bool(waf_hits))
            results.append(
                {
                    "flow_id": flow_id,
                    "url": url,
                    "status_code": status,
                    "title": str(row.get("title") or "")[:200],
                    "webserver": str(row.get("webserver") or "")[:100],
                    "content_type": str(row.get("content_type") or "")[:100],
                    "location": str(row.get("location") or "")[:300],
                }
            )
        live = sorted({urlparse(u).hostname or "" for u, s, _ in rows if s and not waf_hits} - {""})
        if live:
            self.store.merge_twin_sidecar(str(prog["handle"]), "hosts", live)
        self._finish_recon_waf(prog, tid, waf_hits, "pd-httpx")
        self.store.append_event("recon_probe", {"target_id": tid, "rows": len(results), "waf_hosts": sorted(waf_hits)})
        return {
            "ok": not waf_hits,
            "error": "waf_frozen" if waf_hits else None,
            "action": "probe",
            "results": results,
            "rejected": rejected,
            "out_of_scope_dropped": dropped,
            "waf_hosts": sorted(waf_hits),
            "truncated": res.stopped_early and not waf_hits,
            "timed_out": res.timed_out,
            "rate_limit_minute": rate.rate_limit_minute,
        }

    async def _recon_crawl(self, prog: dict[str, Any], tid: str, checker: ScopeChecker, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            _, url = hostexec.normalize_recon_target(payload.get("url"), require_url=True)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        try:
            depth = int(payload.get("depth", 2))
        except (TypeError, ValueError):
            return {"ok": False, "error": "depth must be an integer"}
        if not 1 <= depth <= self.config.recon_max_crawl_depth:
            return {"ok": False, "error": f"depth must be between 1 and {self.config.recon_max_crawl_depth}"}
        if reason := self._admit_live_target(checker, url):
            return {"ok": False, "error": reason}

        host = urlparse(url).hostname or ""
        rate = hostexec.recon_rate_args(self.config.recon_rps(float(prog["max_rps"])))
        seen: set[str] = set()
        rows: list[tuple[str, str, int, dict[str, Any]]] = []
        waf_hits: dict[str, int] = {}
        dropped = 0
        max_rows = max(1, self.config.recon_max_rows)

        def on_line(line: str) -> bool:
            nonlocal dropped
            row = hostexec.parse_json_line(line)
            if row is None:
                return True
            req = row.get("request") if isinstance(row.get("request"), dict) else {}
            resp = row.get("response") if isinstance(row.get("response"), dict) else {}
            endpoint = str(req.get("endpoint") or "")
            method = str(req.get("method") or "GET").upper()[:10]
            status = int(resp.get("status_code") or 0) if str(resp.get("status_code") or "0").isdigit() else 0
            if is_waf_response(status, json.dumps(resp, default=str)):
                waf_hits[urlparse(endpoint).hostname or host] = status
                return False
            if not endpoint or endpoint in seen:
                return True
            if not checker.check_url(endpoint).allowed:
                dropped += 1
                return True
            seen.add(endpoint)
            rows.append((endpoint, method, status, {"request": {k: req.get(k) for k in ("method", "endpoint", "tag", "attribute", "source")}, "response": {"status_code": status, "headers": resp.get("headers") or {}}}))
            return len(rows) < max_rows

        self.guard.lease([host])
        try:
            res = await self._run_recon_tool(
                hostexec.build_katana_argv(
                    self.config,
                    url,
                    depth,
                    rate,
                    self._recon_headers(prog),
                    blocked_paths=checker.blocked_paths,
                    excluded=checker.exclude,
                    crawl_seconds=self.config.recon_timeout_seconds - 30,
                ),
                on_line,
            )
        finally:
            self.guard.release([host])
        if not waf_hits and b"429" in res.stderr and b"too many requests" in res.stderr.lower():
            waf_hits[host] = 429

        results = []
        routes: list[str] = []
        for endpoint, method, status, row in rows:
            flow_id = self._persist_recon_observation(tid, "katana", endpoint, method, status, row, unreliable=bool(waf_hits))
            results.append({"flow_id": flow_id, "url": endpoint, "method": method, "status_code": status})
            routes.append(f"{urlparse(endpoint).hostname}{canonical_path_shape(endpoint)}")
        if routes:
            self.store.merge_twin_sidecar(str(prog["handle"]), "routes", routes)
        self._finish_recon_waf(prog, tid, waf_hits, "katana")
        self.store.append_event("recon_crawl", {"target_id": tid, "url": url, "rows": len(results), "waf_hosts": sorted(waf_hits)})
        return {
            "ok": not waf_hits,
            "error": "waf_frozen" if waf_hits else None,
            "action": "crawl",
            "url": url,
            "depth": depth,
            "results": results,
            "out_of_scope_dropped": dropped,
            "waf_hosts": sorted(waf_hits),
            "truncated": res.stopped_early and not waf_hits,
            "timed_out": res.timed_out,
            "rate_limit_minute": rate.rate_limit_minute,
        }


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

    async def _check_seeds(self) -> None:
        seeds = load_surface_module("code", "seeds")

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
        if self._seed_loop is not None:
            self._seed_loop.cancel()
            self._seed_loop = None
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self.socket_path.exists():
            self.socket_path.unlink()
