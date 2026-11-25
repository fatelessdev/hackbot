"""Trusted host Capability Gateway (AF_UNIX /run/hackbot/hb.sock + in-process RPC core)."""

from __future__ import annotations

import asyncio
import concurrent.futures
import gzip
import ipaddress
import json
import os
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

from hackbot import hostexec
from hackbot.browse import BrowserABroker, BountyChromeSubmitter
from hackbot.config import HackbotConfig, get_config
from hackbot.models import FACT_KINDS, ActorObject, Claim, Fact, Observation, with_floor
from hackbot.pack import seal_bundle
from hackbot.scope import ScopeChecker, _is_private_or_metadata_ip, validate_researcher_alias
from hackbot.slicer import TargetSlicer
from hackbot.store import HuntStore
from hackbot.sweep import ParameterSweeper
from hackbot.util import (
    canonical_path_shape,
    compute_attempt_hash,
    compute_dedup_fingerprint,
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
_ASYNC_OPS = frozenset({"static", "recon"})
CURL_IMPERSONATE = "chrome"

_T = TypeVar("_T")


def is_waf_response(status: int, body: str) -> bool:
    lower = body.lower()
    return status == 429 or (status in (403, 503) and any(sig in lower for sig in _WAF_SIGNATURES))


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

    def check_and_consume(self, host: str, program_max_rps: float) -> tuple[bool, str, float]:
        with self._lock:
            return self._check_and_consume(host, program_max_rps)

    def _check_and_consume(self, host: str, program_max_rps: float) -> tuple[bool, str, float]:
        now = self.clock()
        h = host.lower()
        frozen_at = self._frozen_until.get(h)
        if frozen_at is not None and now < frozen_at:
            return False, "waf_frozen", round(frozen_at - now, 2)
        if frozen_at is not None and now >= frozen_at:
            del self._frozen_until[h]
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

    def frozen_hosts(self) -> dict[str, float]:
        now = self.clock()
        return {h: round(t - now, 1) for h, t in self._frozen_until.items() if t > now}


HttpTransportFn = Callable[[str, str, dict[str, str], str | None], dict[str, Any]]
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


BLIND_CLAIM_FIELDS = (
    "claim_id", "severity_est", "cvss_vector", "cwe", "precommitted_bar", "repro_cmd", "neg_control_cmd",
    "bundle_sha256", "mech_gate_status", "mech_gate_json", "falsifier_verdict", "clarification_q", "clarification_a",
)


class GatewayHandler:
    """Stateless/in-process RPC dispatcher serving both AF_UNIX daemon and offline tests."""

    def __init__(
        self,
        store: HuntStore,
        *,
        config: HackbotConfig | None = None,
        browser: BrowserABroker | None = None,
        submitter: BountyChromeSubmitter | None = None,
        http_transport: HttpTransportFn | None = None,
        notifier: NotifierFn | None = None,
        clock: Callable[[], float] | None = None,
        allow_local_fixture_scope: bool = False,
        dns_resolver: Callable[..., list[Any]] = socket.getaddrinfo,
        subprocess_runner: hostexec.SubprocessRunner | None = None,
    ) -> None:
        self.store = store
        self.config = config or store.config
        self.browser = browser or BrowserABroker(store, config=self.config)
        # A few at once: one slow target never holds up another agent's call. Each store write is one statement and its
        # commit (SQLite is serialized), and the rate guard takes its own lock.
        self._sync_worker = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="hb-sync")
        self.submitter = submitter or BountyChromeSubmitter(self.config)
        self.sweeper = ParameterSweeper(store)
        self.slicer = TargetSlicer(store, self.config)
        self.guard = RateAndWafGuard(self.config, clock=clock)
        self.http_transport = http_transport or self._default_http_transport
        self.notifier = notifier or (lambda title, data: send_discord_webhook(self.config.discord_webhook_url, title, data))
        self.allow_local_fixture_scope = allow_local_fixture_scope
        self.dns_resolver = dns_resolver
        self.on_claim_submitted: Callable[[str], None] | None = None
        self._native_exec = subprocess_runner is None
        self.subprocess_runner: hostexec.SubprocessRunner = subprocess_runner or hostexec.run_bounded_subprocess
        # One static analyzer at a time across all agents (semgrep/forge can each take GBs of RAM).
        self.heavy_compute = asyncio.Semaphore(1)
        # One recon subprocess at a time so per-process -rlm caps are also the per-host cap.
        self.recon_slot = asyncio.Semaphore(1)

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

        scope_role = str(run["token_scope"])
        if run["task_kind"] == "brake1_verify" and op not in ("status", "fetch", "replay", "sweep", "browse", "obs"):
            # Brake 1 re-runs the hunter's commands: they may reach the target, never file, close or teach anything.
            self.store.append_event("brake1_scope_denied", {"run_id": run["run_id"], "op": op})
            return op, run, {"ok": False, "error": f"a Brake 1 check can't use op={op!r}"}
        if scope_role == "falsifier":
            if op not in ("status", "obs", "claim"):
                self.store.append_event("falsifier_scope_denied", {"run_id": run["run_id"], "op": op})
                return op, run, {"ok": False, "error": f"falsifier token forbidden for op={op!r}"}
            if op == "claim" and str(payload.get("action", "get")) != "get":
                return op, run, {"ok": False, "error": "falsifier token can only read scoped claim"}
        return op, run, None

    def handle_rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        op, run, early = self._preflight(payload)
        if early is not None or run is None:
            return early or {"ok": False, "error": "unauthorized"}
        if op in _ASYNC_OPS:
            return run_coro_blocking(self._dispatch_async(run, op, payload))
        return self._dispatch_sync(run, op, payload)

    async def handle_rpc_async(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Event-loop entry point: long-running subprocess ops never block other connections."""
        op, run, early = self._preflight(payload)
        if early is not None or run is None:
            return early or {"ok": False, "error": "unauthorized"}
        if op in _ASYNC_OPS:
            return await self._dispatch_async(run, op, payload)
        # Off the event loop: a slow fetch never stalls another agent's call or a running scan.
        return await asyncio.get_running_loop().run_in_executor(self._sync_worker, self._dispatch_sync, run, op, payload)

    async def _dispatch_async(self, run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            if op == "static":
                return await self._op_static(run, payload)
            return await self._op_recon(run, payload)
        except Exception as exc:
            self.store.append_event("gateway_error", {"op": op, "run_id": run["run_id"], "error": str(exc)})
            return {"ok": False, "error": str(exc)}

    def _dispatch_sync(self, run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            if op == "status":
                return self._op_status(payload)
            if op == "slice":
                return self._op_slice(run, payload)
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
            if op == "fact":
                return self._op_fact(run, payload)
            if op == "obj":
                return self._op_obj(run, payload)
            if op == "attempt":
                return self._op_attempt(run, payload)
            if op == "fast_pass_done":
                return self._op_fast_pass_done(run, payload)
            if op == "claim":
                return self._op_claim(run, payload)
            if op == "dead_end":
                return self._op_dead_end(run, payload)
            return {"ok": False, "error": f"unknown op {op!r}"}
        except Exception as exc:
            self.store.append_event("gateway_error", {"op": op, "run_id": run["run_id"], "error": str(exc)})
            return {"ok": False, "error": str(exc)}

    def _op_status(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Host counters only. Anything holding the socket may ask, a blind reviewer's sandbox included:
        targets, runs and claims are read by the host from the database (``hb status``, ``hb hq``)."""
        return {
            "ok": True,
            "vpn_mode": self.config.vpn_mode,
            "deep_swarm_max": self.config.deep_swarm_max,
            "frozen_hosts": self.guard.frozen_hosts(),
        }

    def _op_slice(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "list"))
        if action == "show":
            hyp_id = str(payload.get("hyp_id", ""))
            h = self.store.get_hypothesis(hyp_id)
            if not h:
                for cand in self.store.list_hypotheses(str(run["target_id"])):
                    spec = safe_json_loads(cand["slice_spec_json"], {})
                    if isinstance(spec, dict) and spec.get("slice_id") == hyp_id:
                        h = cand
                        break
            if not h:
                return {"ok": False, "error": f"hypothesis {hyp_id} not found"}
            if h["target_id"] != run["target_id"]:
                return {"ok": False, "error": "cross-target slice access denied"}
            d = dict(h)
            d["slice_spec"] = safe_json_loads(h["slice_spec_json"], {})
            return {"ok": True, "hypothesis": d}
        rows = self.store.list_hypotheses(str(run["target_id"]))
        return {"ok": True, "hypotheses": [dict(r) for r in rows]}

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
    ) -> dict[str, Any]:
        prog, tgt, checker = self._scope_checker_for_target(target_id)
        if int(tgt["spent_reqs"]) >= int(tgt["budget_reqs"]):
            return {"ok": False, "error": "target request budget exhausted"}

        dec = checker.check_url(url)
        if not dec.allowed:
            self.store.append_event("scope_denied", {"target_id": target_id, "url": url, "reason": dec.reason})
            return {"ok": False, "error": f"scope denied: {dec.reason}"}

        host = urlparse(url).hostname or ""
        ok, rl_reason, retry_s = self.guard.check_and_consume(host, float(prog["max_rps"]))
        if not ok:
            return {"ok": False, "error": rl_reason, "retry_after_s": retry_s}

        headers: dict[str, str] = dict(safe_json_loads(prog.get("required_headers_json"), {}))
        sess = self.store.get_session(target_id, actor)
        if sess:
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

        # Every hop (including the first) is DNS-checked; every redirect hop is
        # re-checked against scope, the rate/WAF guard, and the request budget.
        chain: list[dict[str, Any]] = []
        deferred: dict[str, Any] | None = None
        cur_url, cur_method, cur_body = url, method.upper(), body
        hop_host = host
        while True:
            if not self.allow_local_fixture_scope:
                try:
                    verify_resolved_host_public(cur_url, resolver=self.dns_resolver)
                except OSError as exc:
                    self.store.append_event("ssrf_denied", {"target_id": target_id, "url": cur_url, "error": str(exc)})
                    return {"ok": False, "error": f"ssrf denied: {exc}", "redirect_chain": chain}
            self.store.increment_spent_reqs(target_id, 1)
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
            # A rate-limited or over-budget hop is not followed now; the 3xx is
            # returned with the pending Location so the agent can fetch it later.
            ok, rl_reason, retry_s = self.guard.check_and_consume(next_host, float(prog["max_rps"]))
            cur_tgt = self.store.get_target(target_id)
            if ok and cur_tgt is not None and int(cur_tgt["spent_reqs"]) >= int(cur_tgt["budget_reqs"]):
                ok, rl_reason, retry_s = False, "target request budget exhausted", 0.0
            if not ok:
                deferred = {"location": next_url, "reason": rl_reason, "retry_after_s": retry_s}
                break
            chain.append({"url": cur_url, "status": status, "location": next_url})
            if next_host.lower() != hop_host.lower():
                headers = {k: v for k, v in headers.items() if k.lower() not in _CREDENTIAL_HEADERS}
            if status == 303 or (status in (301, 302) and cur_method == "POST"):
                cur_method, cur_body = "GET", None
            cur_url, hop_host = next_url, next_host

        resp_body = str(resp.get("body", ""))
        is_waf = is_waf_response(status, resp_body)
        if is_waf:
            self._record_waf_freeze(prog, target_id, hop_host, status)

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
                        "final_url": cur_url,
                        "redirect_chain": chain,
                    },
                    ensure_ascii=True,
                )
            )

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
            body_hash=sha256_text(resp_body),
            body_len=len(resp_body.encode("utf-8")),
            flow_file_ref=str(flow_path),
            scope_status="in_scope",
            unreliable=1 if is_waf else 0,
        )
        self.store.insert_observation(obs)
        return {
            "ok": not is_waf,
            "error": "waf_frozen" if is_waf else None,
            "flow_id": flow_id,
            "status": status,
            "body": resp_body[:8192],
            "headers": resp.get("headers", {}),
            "final_url": cur_url,
            "redirect_chain": chain,
            **({"redirect_deferred": deferred} if deferred else {}),
        }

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
        url = str(payload["url"])
        method = str(payload.get("method", "GET"))
        caller = lambda a, m, u, b: self._execute_scoped_http(run, tid, a, m, u, json.dumps(b) if b is not None else None)
        if mode == "id_swap":
            findings = self.sweeper.sweep_id_swap(
                tid,
                url,
                caller,
                method=method,
                actor_owner=str(payload.get("actor_owner", "user_a")),
                actor_probe=str(payload.get("actor_probe", "user_b")),
            )
            return {"ok": True, "findings": [asdict(f) for f in findings]}
        actors = tuple(payload.get("actors") or ("user_a", "user_b", "admin"))
        return {"ok": True, **self.sweeper.diff_status_matrix(url, method, actors, caller)}

    def _op_browse(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tid = str(run["target_id"])
        prog, tgt, checker = self._scope_checker_for_target(tid)
        if int(tgt["spent_reqs"]) >= int(tgt["budget_reqs"]):
            return {"ok": False, "error": "target request budget exhausted"}
        args = dict(payload.get("args") or {})
        if args.get("url"):
            url_str = str(args["url"])
            dec = checker.check_url(url_str)
            if not dec.allowed:
                self.store.append_event("scope_denied", {"target_id": tid, "url": url_str, "reason": dec.reason, "via": "browse"})
                return {"ok": False, "error": f"scope denied: {dec.reason}"}
            if not self.allow_local_fixture_scope:
                verify_resolved_host_public(url_str, resolver=self.dns_resolver)
            host = urlparse(url_str).hostname or ""
            ok, rl_reason, retry_s = self.guard.check_and_consume(host, float(prog["max_rps"]))
            if not ok:
                return {"ok": False, "error": rl_reason, "retry_after_s": retry_s}
        self.store.increment_spent_reqs(tid, 1)
        return self.browser.run_action(
            tid,
            str(payload.get("actor", "user_a")),
            str(payload.get("action", "goto")),
            args,
            checker,
            workspace_dir=self._run_workspace(run),
        )

    def _op_obs(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "list"))
        tid = str(run["target_id"])
        if action == "get":
            fid = str(payload["flow_id"])
            row = self.store.get_observation(fid)
            if not row or row["target_id"] != tid:
                return {"ok": False, "error": f"flow {fid} not found"}
            if run["token_scope"] == "falsifier" and run["scoped_claim_id"]:
                claim = self.store.get_claim(str(run["scoped_claim_id"]))
                hyp = self.store.get_hypothesis(str(claim["hyp_id"])) if claim else None
                allowed_fid = str(hyp["proof_flow_id"] or "") if hyp else ""
                if fid != allowed_fid:  # no proof flow: nothing to read
                    return {"ok": False, "error": "falsifier flow access limited to scoped claim proof"}
            return {"ok": True, "observation": dict(row)}
        if run["token_scope"] == "falsifier":
            return {"ok": False, "error": "falsifier token must read specific proof flow_id via obs get"}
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

    def _foreign_hyp_error(self, run: dict[str, Any], hyp_id: str) -> dict[str, Any] | None:
        """A run's capability token reaches only its own target's hypotheses."""
        hyp = self.store.get_hypothesis(hyp_id)
        if not hyp or hyp["target_id"] != run["target_id"]:
            return {"ok": False, "error": f"invalid hyp_id {hyp_id}"}
        return None

    def _op_attempt(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        hyp_id = str(payload["hyp_id"])
        if err := self._foreign_hyp_error(run, hyp_id):
            return err
        probe = str(payload["probe"])
        h_val = compute_attempt_hash(hyp_id, probe)
        hashes = self.store.append_attempt_hash(hyp_id, h_val)
        return {"ok": True, "hyp_id": hyp_id, "probe_hash": h_val, "total_hashes": len(hashes)}

    def _op_fast_pass_done(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        if str(run["task_kind"]) != "fast_pass":
            return {"ok": False, "error": "only a fast_pass run hands its slice on; close yours with hb dead-end or a claim"}
        hyp_id = str(payload["hyp_id"])
        if err := self._foreign_hyp_error(run, hyp_id):
            return err
        self.store.mark_fast_pass_done(hyp_id)
        return {"ok": True, "hyp_id": hyp_id, "fast_pass_done": 1, "status": "queued"}

    def _resolve_bundle_dir(self, run: dict[str, Any], raw_bundle_val: Any) -> Path:
        if not isinstance(raw_bundle_val, str) or not raw_bundle_val.strip():
            raise ValueError("raw_bundle_dir must be a non-empty path inside the run workspace")
        raw = raw_bundle_val.strip()
        if "\x00" in raw:
            raise ValueError("bundle path contains a NUL byte")
        if raw.startswith("~"):
            raise ValueError("bundle path may not use '~'")

        run_cwd = self._run_workspace(run).resolve(strict=True)
        is_rel = not raw.startswith(("/", "\\")) and not PureWindowsPath(raw).drive and not Path(raw).is_absolute()
        if is_rel:
            target = hostexec.resolve_workspace_subpath(run_cwd, raw)
            cur = run_cwd
            for part in PurePosixPath(raw.replace("\\", "/")).parts:
                if part in ("", "."):
                    continue
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError("symlinks are forbidden in bundle paths")
        else:
            if ".." in PurePosixPath(raw.replace("\\", "/")).parts:
                raise ValueError("bundle path may not contain '..' traversal")
            p = Path(raw)
            if p.is_symlink():
                raise ValueError("symlinks are forbidden in bundle paths")
            target = p.resolve(strict=True)
            if not target.is_relative_to(run_cwd):
                raise ValueError("bundle path resolves outside the run workspace")
            rel_parts: tuple[str, ...] = ()
            cur = run_cwd
            try:
                rel_parts = p.relative_to(run_cwd).parts
            except ValueError:
                unres_root = self._run_workspace(run)
                try:
                    rel_parts = p.relative_to(unres_root).parts
                    cur = unres_root
                except ValueError:
                    rel_parts = ()
            for part in rel_parts:
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError("symlinks are forbidden in bundle paths")

        if target == run_cwd:
            raise ValueError("bundle directory must be a subdirectory inside the run workspace, not the workspace root")
        if not target.is_dir():
            raise ValueError("bundle path must be an existing directory")
        return target

    def _op_claim(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "submit"))
        if action == "get":
            cid = str(payload["claim_id"])
            if run["token_scope"] == "falsifier" and str(run["scoped_claim_id"]) != cid:
                return {"ok": False, "error": "falsifier token locked to scoped_claim_id"}
            row = self.store.get_claim(cid)
            if not row or (run["token_scope"] != "falsifier" and row["target_id"] != run["target_id"]):
                return {"ok": False, "error": f"claim {cid} not found"}
            if run["token_scope"] == "falsifier":  # blind: never who built it
                return {"ok": True, "claim": {k: row[k] for k in BLIND_CLAIM_FIELDS}}
            return {"ok": True, "claim": dict(row)}

        tid = str(run["target_id"])
        t = self.store.get_target(tid)
        if not t:
            return {"ok": False, "error": "target not found"}
        hyp_id = str(payload["hyp_id"])
        hyp = self.store.get_hypothesis(hyp_id)
        if not hyp or hyp["target_id"] != tid:
            return {"ok": False, "error": f"invalid hyp_id {hyp_id}"}

        refused = self._unrunnable_commands(str(payload.get("repro_cmd") or ""), str(payload.get("neg_control_cmd") or ""))
        if refused:
            self.store.append_event("claim_commands_refused", {"run_id": run["run_id"], "error": refused})
            return {"ok": False, "error": refused}

        cwe = str(payload["cwe"])
        root_cause_hash = str(payload["root_cause_hash"])
        endpoint = str(payload.get("endpoint_or_symbol") or hyp["endpoint_or_commit"])
        dedup_fp = compute_dedup_fingerprint(str(t["program_id"]), root_cause_hash, endpoint, cwe)
        if self.store.has_dedup_fingerprint(dedup_fp):
            return {"ok": False, "error": f"duplicate claim blocked (dedup_fingerprint={dedup_fp})"}

        try:
            raw_bundle = self._resolve_bundle_dir(run, payload.get("raw_bundle_dir"))
        except (ValueError, OSError) as exc:
            self.store.append_event("claim_bundle_denied", {"run_id": run["run_id"], "error": str(exc)})
            return {"ok": False, "error": f"bundle path denied: {exc}"}

        claim_id = new_ulid("clm_")
        sealed_dest = self.config.bundles_dir / claim_id
        try:
            _, digest = seal_bundle(
                raw_bundle,
                sealed_dest,
                metadata={
                    "claim_id": claim_id,
                    "target_id": tid,
                    "hyp_id": hyp_id,
                    "severity_est": payload["severity_est"],
                    "cwe": cwe,
                    "endpoint_or_symbol": endpoint,
                },
            )
        except ValueError as exc:
            shutil.rmtree(sealed_dest, ignore_errors=True)
            self.store.append_event("claim_bundle_denied", {"run_id": run["run_id"], "error": str(exc)})
            return {"ok": False, "error": f"bundle seal denied: {exc}"}
        authored_by = str(payload.get("authored_by") or ("neon" if run["model_family"] == "google" else "opus" if run["model_family"] == "anthropic" else "workhorse"))
        claim = Claim(
            claim_id=claim_id,
            target_id=tid,
            hyp_id=hyp_id,
            builder_run_id=str(run["run_id"]),
            builder_family=str(run["model_family"]),
            authored_by=authored_by,
            severity_est=str(payload["severity_est"]),
            cvss_vector=str(payload["cvss_vector"]),
            cwe=cwe,
            root_cause_hash=root_cause_hash,
            dedup_fingerprint=dedup_fp,
            precommitted_bar=with_floor(str(payload.get("precommitted_bar") or hyp["precommitted_bar"]), str(t["campaign_mode"])),
            repro_cmd=str(payload["repro_cmd"]),
            neg_control_cmd=str(payload["neg_control_cmd"]),
            bundle_dir=str(sealed_dest),
            bundle_sha256=digest,
            created_at=utc_now_iso(),
        )
        self.store.insert_claim(claim)
        self.store.set_claim_words(claim_id, str(payload.get("title") or ""), str(payload.get("summary") or ""))
        # On fast_pass, NEVER permanently mark dead_end; claim is recorded and slice remains conveyor-eligible unless full kill
        if run["task_kind"] != "fast_pass":
            self.store.mark_hypothesis_status(hyp_id, "claimed")
        else:
            self.store.mark_fast_pass_done(hyp_id)

        if self.on_claim_submitted is not None:
            self.on_claim_submitted(claim_id)
        return {"ok": True, "claim_id": claim_id, "bundle_sha256": digest, "dedup_fingerprint": dedup_fp}

    def _op_dead_end(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        if str(run["task_kind"]) == "fast_pass":
            return {"ok": False, "error": "fast_pass runs may NEVER mark a slice dead_end; call fast_pass_done instead"}
        hyp_id = str(payload["hyp_id"])
        if err := self._foreign_hyp_error(run, hyp_id):
            return err
        reason = str(payload.get("reason", "exhausted"))
        self.store.mark_hypothesis_status(hyp_id, "dead_end", blocker_reason=reason)
        return {"ok": True, "hyp_id": hyp_id, "status": "dead_end"}

    # ------------------------------------------------------------------ hb static
    def _unrunnable_commands(self, repro: str, neg: str) -> str:
        """Why Brake 1 couldn't run these, or "". It runs them from the top of a fresh copy, so a path into any
        run folder (or a swarm's clean clone) doesn't exist there; refused now, before the slice spends a strike."""
        if not repro.strip() or not neg.strip():
            return "repro_cmd and neg_control_cmd can't be empty"
        if repro.strip() == neg.strip():
            return "repro_cmd and neg_control_cmd are the same command; the control must run the same check where the bug doesn't happen"
        roots = {str(self.config.work_dir), str(self.config.work_dir.resolve()), str(Path.home() / ".cache" / "droid-clean-clones")}
        for name, cmd in (("repro_cmd", repro), ("neg_control_cmd", neg)):
            if any(r in cmd for r in roots):
                return f"{name} names a run folder by its full path; Brake 1 runs it from the top of a fresh copy, so use paths relative to your run folder"
        return ""

    def _run_workspace(self, run: dict[str, Any]) -> Path:
        return self.config.work_dir / str(run["run_id"])

    @staticmethod
    def _unexpected_args(payload: dict[str, Any], allowed: set[str]) -> dict[str, Any] | None:
        extra = sorted(set(payload) - allowed - {"op", "token"})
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
        allowed = {"subdomains": {"domain"}, "probe": {"targets"}, "crawl": {"url", "depth"}}
        if action not in allowed:
            return {"ok": False, "error": f"unsupported recon action {action!r}; allowed: {list(hostexec.RECON_ACTIONS)}"}
        if err := self._unexpected_args(payload, {"action"} | allowed[action]):
            return err
        if err := self._native_exec_error():
            return err
        tid = str(run["target_id"])
        prog, tgt, checker = self._scope_checker_for_target(tid)
        if int(tgt["spent_reqs"]) >= int(tgt["budget_reqs"]):
            return {"ok": False, "error": "target request budget exhausted"}

        try:
            await asyncio.wait_for(self.recon_slot.acquire(), timeout=self.config.recon_timeout_seconds)
        except asyncio.TimeoutError:
            return {"ok": False, "error": "recon queue timeout; another recon job is still running"}
        try:
            if action == "subdomains":
                return await self._recon_subdomains(prog, checker, payload)
            if action == "probe":
                return await self._recon_probe(prog, tid, checker, payload)
            return await self._recon_crawl(prog, tid, checker, payload)
        finally:
            self.recon_slot.release()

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
        tgt_now = self.store.get_target(tid)
        if len(targets) > int(tgt_now["budget_reqs"]) - int(tgt_now["spent_reqs"]):
            return {"ok": False, "error": "more probe targets than the target's request budget has left"}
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
        self.store.increment_spent_reqs(tid, max(len(rows), len(admitted)))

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
        # Each row is a request katana made: the crawl stops where the target's budget does.
        left = int(self.store.get_target(tid)["budget_reqs"]) - int(self.store.get_target(tid)["spent_reqs"])
        max_rows = max(1, min(self.config.recon_max_rows, left))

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
        self.store.increment_spent_reqs(tid, max(1, len(rows)))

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

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while line := await reader.readline():
                try:
                    req = json.loads(line.decode("utf-8"))
                except ValueError:
                    resp = {"ok": False, "error": "malformed json request"}
                else:
                    try:
                        resp = await self.handler.handle_rpc_async(req)
                    except Exception as exc:
                        resp = {"ok": False, "error": f"gateway error: {exc}"}
                writer.write((json.dumps(resp, ensure_ascii=True) + "\n").encode("utf-8"))
                await writer.drain()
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

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self.socket_path.exists():
            self.socket_path.unlink()
