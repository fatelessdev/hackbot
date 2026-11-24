"""Trusted host Capability Gateway (AF_UNIX /run/hackbot/hb.sock + in-process RPC core)."""

from __future__ import annotations

import asyncio
import gzip
import ipaddress
import json
import os
import socket
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from hackbot.browse import BrowserABroker, BountyChromeSubmitter
from hackbot.config import HackbotConfig, get_config
from hackbot.models import ActorObject, Claim, Fact, Observation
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

_WAF_SIGNATURES = (
    "cloudflare",
    "attention required",
    "cf-ray",
    "rate limit exceeded",
    "too many requests",
    "access denied",
)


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

    def check_and_consume(self, host: str, program_max_rps: float) -> tuple[bool, str, float]:
        now = self.clock()
        h = host.lower()
        frozen_at = self._frozen_until.get(h)
        if frozen_at is not None and now < frozen_at:
            return False, "waf_frozen", round(frozen_at - now, 2)
        if frozen_at is not None and now >= frozen_at:
            del self._frozen_until[h]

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

        ok_g, wait_g = self._global.consume(now)
        if not ok_g:
            return False, "global_rate_limit", round(wait_g, 2)
        ok_h, wait_h = bucket.consume(now)
        if not ok_h:
            return False, "host_rate_limit", round(wait_h, 2)
        return True, "ok", 0.0

    def trigger_waf_freeze(self, host: str) -> float:
        until = self.clock() + self.config.waf_freeze_seconds
        self._frozen_until[host.lower()] = until
        return until

    def frozen_hosts(self) -> dict[str, float]:
        now = self.clock()
        return {h: round(t - now, 1) for h, t in self._frozen_until.items() if t > now}


HttpTransportFn = Callable[[str, str, dict[str, str], str | None], dict[str, Any]]
NotifierFn = Callable[[str, dict[str, Any]], None]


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
    ) -> None:
        self.store = store
        self.config = config or store.config
        self.browser = browser or BrowserABroker(store, config=self.config)
        self.submitter = submitter or BountyChromeSubmitter(self.config)
        self.sweeper = ParameterSweeper(store)
        self.slicer = TargetSlicer(store, self.config)
        self.guard = RateAndWafGuard(self.config, clock=clock)
        self.http_transport = http_transport or self._default_httpx_transport
        self.notifier = notifier or (lambda title, data: send_discord_webhook(self.config.discord_webhook_url, title, data))
        self.allow_local_fixture_scope = allow_local_fixture_scope
        self.dns_resolver = dns_resolver
        self.on_claim_submitted: Callable[[str], None] | None = None

    def _default_httpx_transport(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: str | None,
    ) -> dict[str, Any]:
        if not self.allow_local_fixture_scope:
            verify_resolved_host_public(url, resolver=self.dns_resolver)
        resp = httpx.request(method, url, headers=headers, content=body, timeout=15.0, follow_redirects=False)
        return {
            "status": resp.status_code,
            "headers": dict(resp.headers),
            "body": resp.text,
            "content_type": resp.headers.get("content-type"),
        }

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

    def handle_rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            return {"ok": False, "error": "request must be a JSON object"}
        op = str(payload.get("op", "")).strip()
        if op == "status" and not payload.get("token"):
            # Host / hackbot-hq Mission Control status summary
            return self._op_status(payload)

        run, auth_err = self._authenticate(payload.get("token"))
        if auth_err or run is None:
            self.store.append_event("auth_denied", {"op": op, "error": auth_err})
            return {"ok": False, "error": auth_err or "unauthorized"}

        scope_role = str(run["token_scope"])
        if scope_role == "falsifier":
            if op not in ("status", "obs", "claim"):
                self.store.append_event("falsifier_scope_denied", {"run_id": run["run_id"], "op": op})
                return {"ok": False, "error": f"falsifier token forbidden for op={op!r}"}
            if op == "claim" and str(payload.get("action", "get")) != "get":
                return {"ok": False, "error": "falsifier token can only read scoped claim"}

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
        targets = [dict(r) for r in self.store.list_targets()]
        runs = [dict(r) for r in self.store.list_runs()]
        claims = [dict(r) for r in self.store.list_claims()]
        return {
            "ok": True,
            "vpn_mode": self.config.vpn_mode,
            "deep_swarm_max": self.config.deep_swarm_max,
            "frozen_hosts": self.guard.frozen_hosts(),
            "targets": targets,
            "active_runs": [r for r in runs if r["status"] in ("queued", "running")],
            "claims": claims,
            "bootstrap_vdps_cleared": self.store.count_triaged_bootstrap_vdps(),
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
            headers.update(extra_headers)

        self.store.increment_spent_reqs(target_id, 1)
        resp = self.http_transport(method.upper(), url, headers, body)
        status = int(resp.get("status", 0))
        resp_body = str(resp.get("body", ""))
        lower_body = resp_body.lower()
        is_waf = status == 429 or (
            status in (403, 503) and any(sig in lower_body for sig in _WAF_SIGNATURES)
        )
        if is_waf:
            self.guard.trigger_waf_freeze(host)
            self.store.insert_fact(
                Fact(
                    fact_id=new_ulid("fact_"),
                    program_id=str(prog["program_id"]),
                    target_id=target_id,
                    fact_kind="waf",
                    summary=f"HTTP {status} rate/WAF block on {host}; host frozen for {self.config.waf_freeze_seconds}s",
                    created_at=utc_now_iso(),
                )
            )
            self.store.append_event("waf_freeze", {"host": host, "status": status, "target_id": target_id})
            self.notifier("Hackbot WAF Cooldown Triggered", {"host": host, "status": status, "freeze_s": self.config.waf_freeze_seconds})

        flow_id = new_ulid("flow_")
        self.config.flows_dir.mkdir(parents=True, exist_ok=True)
        flow_path = self.config.flows_dir / f"{flow_id}.json.gz"
        with gzip.open(flow_path, "wt", encoding="utf-8") as gz:
            gz.write(json.dumps({"url": url, "method": method.upper(), "actor": actor, **resp}, ensure_ascii=True))

        obs = Observation(
            flow_id=flow_id,
            ts=utc_now_iso(),
            target_id=target_id,
            actor_profile=actor,
            host=host,
            method=method.upper(),
            path_shape=canonical_path_shape(url),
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
        }

    def _op_fetch(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        return self._execute_scoped_http(
            run,
            str(run["target_id"]),
            str(payload.get("actor", "user_a")),
            str(payload.get("method", "GET")),
            str(payload["url"]),
            body=payload.get("body"),
            extra_headers=payload.get("headers"),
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
                lambda a, m, u, b: self._execute_scoped_http(run, str(run["target_id"]), a, m, u, json.dumps(b) if b is not None else None),
                base_body=base_body,
            )
            return {"ok": True, "results": res}
        body_override = payload.get("body")
        return self._execute_scoped_http(run, str(run["target_id"]), actor, method, url, body=body_override)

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
                if allowed_fid and fid != allowed_fid:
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
            fact = Fact(
                fact_id=new_ulid("fact_"),
                program_id=str(t["program_id"]),
                target_id=tid,
                commit_sha=payload.get("commit_sha"),
                fact_kind=str(payload.get("fact_kind", "architecture")),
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
                    ok_alias, msg = validate_researcher_alias(
                        str(email),
                        str(p["platform"]),
                        str(payload.get("researcher_handle", "")),
                    )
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
        hyp_id = str(payload["hyp_id"])
        if err := self._foreign_hyp_error(run, hyp_id):
            return err
        self.store.mark_fast_pass_done(hyp_id)
        return {"ok": True, "hyp_id": hyp_id, "fast_pass_done": 1, "status": "queued"}

    def _op_claim(self, run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action", "submit"))
        if action == "get":
            cid = str(payload["claim_id"])
            if run["token_scope"] == "falsifier" and str(run["scoped_claim_id"]) != cid:
                return {"ok": False, "error": "falsifier token locked to scoped_claim_id"}
            row = self.store.get_claim(cid)
            if not row or (run["token_scope"] != "falsifier" and row["target_id"] != run["target_id"]):
                return {"ok": False, "error": f"claim {cid} not found"}
            return {"ok": True, "claim": dict(row)}

        tid = str(run["target_id"])
        t = self.store.get_target(tid)
        if not t:
            return {"ok": False, "error": "target not found"}
        hyp_id = str(payload["hyp_id"])
        hyp = self.store.get_hypothesis(hyp_id)
        if not hyp or hyp["target_id"] != tid:
            return {"ok": False, "error": f"invalid hyp_id {hyp_id}"}

        cwe = str(payload["cwe"])
        root_cause_hash = str(payload["root_cause_hash"])
        endpoint = str(payload.get("endpoint_or_symbol") or hyp["endpoint_or_commit"])
        dedup_fp = compute_dedup_fingerprint(str(t["program_id"]), root_cause_hash, endpoint, cwe)
        if self.store.has_dedup_fingerprint(dedup_fp):
            return {"ok": False, "error": f"duplicate claim blocked (dedup_fingerprint={dedup_fp})"}

        claim_id = new_ulid("clm_")
        raw_bundle = Path(str(payload["raw_bundle_dir"]))
        sealed_dest = self.config.bundles_dir / claim_id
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
            precommitted_bar=str(payload.get("precommitted_bar") or hyp["precommitted_bar"]),
            repro_cmd=str(payload["repro_cmd"]),
            neg_control_cmd=str(payload["neg_control_cmd"]),
            bundle_dir=str(sealed_dest),
            bundle_sha256=digest,
            created_at=utc_now_iso(),
        )
        self.store.insert_claim(claim)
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
                        resp = self.handler.handle_rpc(req)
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
