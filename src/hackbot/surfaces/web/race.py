"""Bounded single-shot HTTP/2 race burst (`hb race`, implementation.md §3.3 / core-foundation.md §3).

A race fires `<= 10` requests over ONE shared HTTP/2 `CurlAsyncSession` via `asyncio.gather` so the burst
spread stays `< 25 ms`, then enforces a `>= 15s` per-host cooldown. The gateway injects an async transport in
tests; in production the real shared `CurlAsyncSession` (curl_cffi Chrome TLS, DNS-pinned) is opened here.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from curl_cffi import CurlOpt

from hackbot.core.models import Observation
from hackbot.core.net import is_private_or_metadata_ip
from hackbot.core.transport import (
    UpstreamTransportConfig,
    build_curl_cffi_kwargs,
    is_literal_private_or_metadata_host,
    is_metadata_or_link_local_host,
)
from hackbot.core.util import (
    canonical_path_shape,
    new_ulid,
    safe_json_dumps,
    sha256_text,
    utc_now_iso,
)

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.gateway.server import GatewayHandler

MAX_BURST = 10
MIN_COOLDOWN_S = 15.0
MAX_SPREAD_MS = 25


def _apply_set_overrides(body: Any, headers: dict[str, str], overrides: dict[str, Any]) -> tuple[Any, dict[str, str]]:
    """Apply dot-path overrides (`body.field`, `headers.X-Foo`, or top-level JSON field) to a replayed race flow."""
    hdrs = dict(headers)
    parsed_body: Any = body
    was_json_str = False
    if isinstance(body, str) and body.strip().startswith("{"):
        try:
            parsed_body = json.loads(body)
            was_json_str = True
        except ValueError:
            parsed_body = body
    for key, val in overrides.items():
        if key.startswith("headers."):
            hdrs[key[len("headers."):]] = str(val)
            continue
        path = key[len("body."):] if key.startswith("body.") else key
        if isinstance(parsed_body, dict):
            cur = parsed_body
            parts = path.split(".")
            for part in parts[:-1]:
                nxt = cur.get(part)
                if not isinstance(nxt, dict):
                    nxt = {}
                    cur[part] = nxt
                cur = nxt
            cur[parts[-1]] = val
    if was_json_str and isinstance(parsed_body, dict):
        return json.dumps(parsed_body), hdrs
    return parsed_body, hdrs


async def execute_race_burst(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    url = str(payload.get("url") or "")
    method = str(payload.get("method", "POST")).upper()
    actor = str(payload.get("actor", "user_a"))
    count = max(2, min(int(payload.get("count") or 8), MAX_BURST))
    extra_headers = dict(payload.get("headers") or {})
    body = payload.get("body")
    flow_id = payload.get("flow_id")
    if flow_id:
        obs = handler.store.get_observation(str(flow_id))
        if not obs or str(obs["target_id"]) != target_id:
            return {"ok": False, "error": f"flow {flow_id!r} not found for this target"}
        fpath = Path(str(obs["flow_file_ref"]))
        if fpath.exists():
            with gzip.open(fpath, "rt", encoding="utf-8") as gz:
                raw = json.loads(gz.read())
            url = url or str(raw.get("url") or "")
            method = str(payload.get("method") or raw.get("method") or obs["method"] or "POST").upper()
            if body is None:
                body = raw.get("request_body")
            raw_hdrs = raw.get("request_headers")
            if isinstance(raw_hdrs, dict):
                for hk, hv in raw_hdrs.items():
                    if hk.lower() not in ("host", "content-length", "cookie", "authorization") and hk not in extra_headers:
                        extra_headers[hk] = str(hv)
        elif not url:
            url = f"https://{obs['host']}{obs['path_shape']}"
            method = str(payload.get("method") or obs["method"] or "POST").upper()
    if isinstance(payload.get("set"), dict) and payload["set"]:
        body, extra_headers = _apply_set_overrides(body, extra_headers, payload["set"])
    if not url:
        return {"ok": False, "error": "race requires a url or flow_id"}

    prog, _tgt, checker = handler._scope_checker_for_target(target_id)
    dec = checker.check_url(url)
    if not dec.allowed:
        handler.store.append_event("scope_denied", {"target_id": target_id, "url": url, "via": "race", "reason": dec.reason})
        return {"ok": False, "error": f"scope denied: {dec.reason}"}

    host = (urlparse(url).hostname or "").lower()
    upstream_fn = getattr(handler.config, "upstream_transport", None)
    transport_cfg = upstream_fn() if callable(upstream_fn) else UpstreamTransportConfig()
    if not handler.allow_local_fixture_scope:
        if transport_cfg.uses_remote_proxy_dns:
            if is_literal_private_or_metadata_host(host):
                handler.store.append_event("ssrf_denied", {"target_id": target_id, "url": url, "via": "race", "error": f"literal private/metadata host blocked: {host}"})
                return {"ok": False, "error": f"ssrf denied: literal private/metadata host blocked: {host}"}
        else:
            from hackbot.gateway.server import verify_resolved_host_public

            try:
                verify_resolved_host_public(url, resolver=handler.dns_resolver)
            except OSError as exc:
                handler.store.append_event("ssrf_denied", {"target_id": target_id, "url": url, "via": "race", "error": str(exc)})
                return {"ok": False, "error": f"ssrf denied: {exc}"}

    frozen = handler.guard.frozen_remaining(host)
    if frozen > 0:
        return {"ok": False, "error": f"waf_frozen ({frozen}s remaining)", "retry_after_s": frozen}

    # Auto-infer JSON Content-Type when caller passes a JSON object/array body without explicit Content-Type
    if isinstance(body, str) and body.lstrip().startswith(("{", "[")):
        if not any(k.lower() == "content-type" for k in extra_headers):
            extra_headers["Content-Type"] = "application/json"

    headers, expired = handler.assemble_session_headers(prog, target_id, actor, extra_headers)
    if expired:
        return {"ok": False, "error": expired}

    now = time.monotonic()
    last = handler._race_cooldown.get(host)
    if last is not None and now - last < MIN_COOLDOWN_S:
        return {"ok": False, "error": "race_cooldown", "retry_after_s": round(MIN_COOLDOWN_S - (now - last), 2)}
    handler._race_cooldown[host] = now

    transport = handler.async_http_transport
    starts: list[float] = []

    if transport is not None:
        async def _call(_i: int) -> dict[str, Any]:
            starts.append(time.perf_counter())
            return await transport(method, url, dict(headers), body)

        raw = await asyncio.gather(*[_call(i) for i in range(count)], return_exceptions=True)
    else:
        raw = await _shared_session_burst(handler, method, url, headers, body, count, starts)

    spread_ms = int(round((max(starts) - min(starts)) * 1000)) if len(starts) >= 2 else 0
    statuses: list[int] = [int(resp.get("status", 0)) for resp in raw if not isinstance(resp, BaseException)]
    success = [s for s in statuses if 200 <= s < 300]
    burst_meta = {
        "source": "race",
        "burst_count": count,
        "burst_spread_ms": spread_ms,
        "within_window": spread_ms < MAX_SPREAD_MS,
        "success_count": len(success),
        "statuses": statuses,
    }

    _NOOP_FALSE_KEYS = frozenset(
        {"ok", "success", "applied", "enrolled", "granted", "created", "replacement_available", "changed", "updated"}
    )

    def _is_negative_noop_2xx(rbody: str) -> bool:
        s = (rbody or "").strip()
        if not s or s in ("{}", "[]", "null", "false"):
            return True
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
            except ValueError:
                return False
            if isinstance(parsed, dict):
                if not parsed:
                    return True
                if any(k in parsed and parsed[k] is False for k in _NOOP_FALSE_KEYS):
                    return True
        return False

    from hackbot.gateway.server import classify_rate_or_waf

    run_id = str(run["run_id"]) if run and run["run_id"] else None
    path_shape = canonical_path_shape(url)
    waf_freeze_recorded = False
    endpoint_429_recorded = False

    results: list[dict[str, Any]] = []
    success_body_hashes: set[str] = set()
    substantive_success = 0
    for i, resp in enumerate(raw):
        if isinstance(resp, BaseException):
            results.append({"index": i, "error": str(resp)})
            continue
        status = int(resp.get("status", 0))
        rbody = str(resp.get("body", ""))
        resp_headers = dict(resp.get("headers") or {})
        rate_waf = classify_rate_or_waf(status, rbody, resp_headers)
        resp_is_waf = False
        if rate_waf == "waf_freeze":
            resp_is_waf = True
            if not waf_freeze_recorded:
                waf_freeze_recorded = True
                handler._record_waf_freeze(prog, target_id, host, status, source="race", run_id=run_id)
        elif rate_waf == "endpoint_429":
            if not endpoint_429_recorded:
                endpoint_429_recorded = True
                ep_outcome, _until = handler.guard.trigger_endpoint_429(host, path_shape)
                if ep_outcome == "waf_freeze":
                    resp_is_waf = True
                    if not waf_freeze_recorded:
                        waf_freeze_recorded = True
                        handler._record_waf_freeze(prog, target_id, host, status, source="race", run_id=run_id)
                else:
                    handler.store.append_event(
                        "endpoint_429_cooldown",
                        {"target_id": target_id, "host": host, "path_shape": path_shape, "via": "race"},
                    )
            elif waf_freeze_recorded:
                resp_is_waf = True
        bhash = sha256_text(rbody)[:16]
        if 200 <= status < 300:
            success_body_hashes.add(bhash)
            if not _is_negative_noop_2xx(rbody):
                substantive_success += 1
        flow_id = _persist_race_flow(
            handler,
            target_id,
            str(run["role"]),
            actor,
            method,
            url,
            headers,
            body,
            resp,
            burst_meta=burst_meta,
            run_id=run_id,
            unreliable=1 if resp_is_waf else 0,
        )
        results.append(
            {
                "index": i,
                "status": status,
                "flow_id": flow_id,
                "size_bytes": len(rbody.encode("utf-8")),
                "body_hash": bhash,
                "body_preview": " ".join(rbody[:180].split()),
            }
        )

    signals: list[str] = []
    if substantive_success >= 2:
        signals.append(f"RACE_MULTI_SUCCESS:{substantive_success}")
    if len(success_body_hashes) >= 2:
        signals.append(f"RACE_DISTINCT_2XX_BODIES:{len(success_body_hashes)}")
    handler.store.append_event(
        "race_burst",
        {"target_id": target_id, "url": url, "count": count, "spread_ms": spread_ms, "success": len(success)},
    )
    err_or_5xx = sum(
        1 for r in results if ("error" in r) or (int(r.get("status") or 0) >= 500)
    )
    all_unavailable = count > 0 and err_or_5xx == count
    out: dict[str, Any] = {
        "ok": not all_unavailable,
        "url": url,
        "method": method,
        "count": count,
        "burst_spread_ms": spread_ms,
        "within_window": spread_ms < MAX_SPREAD_MS,
        "statuses": statuses,
        "success_count": len(success),
        "distinct_2xx_bodies": len(success_body_hashes),
        "signals": signals,
        "results": results,
    }
    if all_unavailable:
        out["error"] = (
            f"race_target_unavailable: all {count} burst requests returned 5xx or transport errors "
            f"(statuses={statuses}); target may be restarting or rate-shedding"
        )
    return out


async def _shared_session_burst(
    handler: "GatewayHandler",
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None,
    count: int,
    starts: list[float],
) -> list[Any]:
    """Fire *count* requests over ONE shared HTTP/2 curl_cffi session (Chrome TLS, DNS-pinned to the checked IPs)."""
    from hackbot.gateway import server as _srv

    data = body.encode("utf-8") if isinstance(body, str) else (body if body is None else str(body).encode("utf-8"))
    timeout_s = float(handler.config.http_timeout_seconds)
    upstream_fn = getattr(handler.config, "upstream_transport", None)
    transport_cfg = upstream_fn() if callable(upstream_fn) else UpstreamTransportConfig()
    parsed = urlparse(url)
    hostname = str(parsed.hostname or "")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if is_metadata_or_link_local_host(hostname):
        raise PermissionError(f"blocked link-local/metadata host: {hostname}")

    if transport_cfg.uses_remote_proxy_dns:
        if not handler.allow_local_fixture_scope and is_literal_private_or_metadata_host(hostname):
            raise PermissionError(f"literal private/metadata host blocked: {hostname}")
        proxy_hp = transport_cfg.proxy_host_port()
        if proxy_hp is not None:
            proxy_host, proxy_port = proxy_hp
            if is_metadata_or_link_local_host(proxy_host):
                raise PermissionError(f"upstream proxy host is link-local/metadata: {proxy_host}")
            proxy_ips = await _srv.resolve_for_pin(proxy_host, proxy_port)
            if not proxy_ips or any(is_metadata_or_link_local_host(ip) for ip in proxy_ips):
                raise PermissionError(f"upstream proxy DNS resolved to a blocked address: {proxy_ips}")

    curl_kwargs = build_curl_cffi_kwargs(transport_cfg)
    curl_options: dict[Any, Any] = {}
    if not transport_cfg.uses_remote_proxy_dns:
        ips = await _srv.resolve_for_pin(hostname, port)
        # Same test-mode fixture exemption as the gateway's single-request transport: loopback/private
        # pins are blocked in production but reachable under --allow-local-scope so local race labs work.
        if not ips or (not handler.allow_local_fixture_scope and any(is_private_or_metadata_ip(ip) for ip in ips)):
            raise PermissionError(f"DNS resolved to a blocked address: {ips}")
        pin = _srv.format_curl_resolve_pin(hostname, port, ips)
        curl_options[CurlOpt.RESOLVE] = [pin]
    if transport_cfg.client_key_password is not None:
        curl_options[CurlOpt.KEYPASSWD] = transport_cfg.client_key_password
    session_kwargs: dict[str, Any] = {
        "impersonate": _srv.CURL_IMPERSONATE,
        "allow_redirects": False,
        "timeout": timeout_s,
        **curl_kwargs,
    }
    if curl_options:
        session_kwargs["curl_options"] = curl_options
    async with _srv.CurlAsyncSession(**session_kwargs) as session:

        async def _one(_i: int) -> dict[str, Any]:
            starts.append(time.perf_counter())
            resp = await session.request(
                method,
                url,
                headers=headers,
                data=data,
                allow_redirects=False,
                verify=curl_kwargs["verify"],
                impersonate=_srv.CURL_IMPERSONATE,
                timeout=timeout_s,
            )
            hdrs = _srv._headers_to_dict(resp.headers)
            return {"status": int(resp.status_code), "headers": hdrs, "body": resp.text, "content_type": _srv.header_get(hdrs, "content-type")}

        return await asyncio.gather(*[_one(i) for i in range(count)], return_exceptions=True)


def _persist_race_flow(
    handler: "GatewayHandler",
    target_id: str,
    role: str,
    actor: str,
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None,
    resp: dict[str, Any],
    *,
    burst_meta: dict[str, Any] | None = None,
    run_id: str | None = None,
    unreliable: int = 0,
) -> str:
    flow_id = new_ulid("flow_")
    handler.config.flows_dir.mkdir(parents=True, exist_ok=True)
    flow_path = handler.config.flows_dir / f"{flow_id}.json.gz"
    resp_body = str(resp.get("body", ""))
    meta = dict(burst_meta or {"source": "race"})
    with gzip.open(flow_path, "wt", encoding="utf-8") as gz:
        gz.write(
            json.dumps(
                {
                    "url": url,
                    "method": method,
                    "actor": actor,
                    "request_headers": dict(headers),
                    "request_body": body,
                    "race_burst": meta,
                    "source": "race",
                    **resp,
                },
                ensure_ascii=True,
            )
        )
    handler.store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=utc_now_iso(),
            target_id=target_id,
            actor_profile=actor,
            host=urlparse(url).hostname or "",
            method=method,
            path_shape=canonical_path_shape(url),
            status=int(resp.get("status", 0)),
            content_type=resp.get("content_type"),
            body_hash=sha256_text(resp_body),
            body_len=len(resp_body.encode("utf-8")),
            flow_file_ref=str(flow_path),
            entities_json=safe_json_dumps(meta),
            scope_status="in_scope",
            unreliable=unreliable,
            run_id=run_id,
        )
    )
    return flow_id
