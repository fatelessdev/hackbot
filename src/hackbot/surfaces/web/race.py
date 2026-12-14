"""Bounded single-shot HTTP/2 & last-byte synchronized concurrency burst (`hb race`).

Supports single-endpoint and heterogeneous multi-endpoint batches (`2..10` requests)
within one 15-second per-host cooldown window:
- `auto` (default): HTTP/2 single-packet synchronization via pure-Python `h2` over one
  DNS-pinned TLS connection, automatically falling back to HTTP/1.1 `last_byte` when
  ALPN negotiates `http/1.1`, the target is plaintext HTTP, or the batch spans multiple origins.
- `h2_single_packet`: requires single-origin HTTPS with ALPN `h2`; stages headers and
  body prefixes, sends a warmup `PING`, and writes all final `END_STREAM` frames in one TCP write.
- `last_byte`: opens one DNS-pinned socket per request, holds the final byte at a barrier,
  and flushes all final bytes together.
- `gather`: fires via `asyncio.gather` over one shared DNS-pinned `CurlAsyncSession`.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import gzip
import json
import time
import zlib
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from curl_cffi import CurlOpt

from hackbot.core.models import Observation
from hackbot.core.transport import (
    UpstreamTransportConfig,
    build_curl_cffi_kwargs,
    build_ssl_context,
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
from hackbot.surfaces.web.dns_pin import (
    build_tls_client_context,
    open_pinned_asyncio_connection,
    resolve_and_validate_ips,
)
from hackbot.surfaces.web.ops import is_silent_noop

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.gateway.server import GatewayHandler

MAX_BURST = 10
MIN_COOLDOWN_S = 15.0
MAX_SPREAD_MS = 25
VALID_SYNC_MODES = frozenset({"auto", "h2_single_packet", "last_byte", "gather"})
_HOP_BY_HOP_HEADERS = frozenset(
    {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "host"}
)


@dataclass
class _RaceRequestSpec:
    url: str
    method: str
    actor: str
    extra_headers: dict[str, str]
    body: str | None
    headers: dict[str, str] = field(default_factory=dict)
    scheme: str = "https"
    host: str = ""
    port: int = 443
    path_and_query: str = "/"

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)

    @property
    def authority(self) -> str:
        default_port = 443 if self.scheme == "https" else 80
        return self.host if self.port == default_port else f"{self.host}:{self.port}"

    @property
    def body_bytes(self) -> bytes:
        if self.body is None:
            return b""
        if isinstance(self.body, bytes):
            return self.body
        return str(self.body).encode("utf-8")


@dataclass
class _BurstOutcome:
    responses: list[Any]
    sync_mode_used: str
    alpn_protocol: str | None
    gate_write_us: int
    starts: list[float]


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


def _resolve_single_spec(
    handler: "GatewayHandler",
    target_id: str,
    item: dict[str, Any],
    *,
    default_actor: str,
    item_label: str = "race",
) -> tuple[_RaceRequestSpec | None, str | None]:
    url = str(item.get("url") or "")
    explicit_method = item.get("method")
    method = str(explicit_method or "POST").upper()
    actor = str(item.get("actor") or default_actor or "user_a")
    extra_headers = dict(item.get("headers") or {})
    body = item.get("body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    flow_id = item.get("flow_id")
    if flow_id:
        obs = handler.store.get_observation(str(flow_id))
        if not obs or str(obs["target_id"]) != target_id:
            return None, f"flow {flow_id!r} not found for this target"
        fpath = Path(str(obs["flow_file_ref"]))
        if fpath.exists():
            with gzip.open(fpath, "rt", encoding="utf-8") as gz:
                raw = json.loads(gz.read())
            url = url or str(raw.get("url") or "")
            method = str(explicit_method or raw.get("method") or obs["method"] or "POST").upper()
            if body is None:
                body = raw.get("request_body")
            raw_hdrs = raw.get("request_headers")
            if isinstance(raw_hdrs, dict):
                for hk, hv in raw_hdrs.items():
                    if hk.lower() not in ("host", "content-length", "cookie", "authorization") and hk not in extra_headers:
                        extra_headers[hk] = str(hv)
        elif not url:
            url = f"https://{obs['host']}{obs['path_shape']}"
            method = str(explicit_method or obs["method"] or "POST").upper()
    if isinstance(item.get("set"), dict) and item["set"]:
        body, extra_headers = _apply_set_overrides(body, extra_headers, item["set"])
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    if not url:
        return None, f"{item_label} requires a url or flow_id"

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None, f"{item_label} has invalid url {url!r}"
    port = parsed.port or (443 if scheme == "https" else 80)
    path_and_query = parsed.path or "/"
    if parsed.query:
        path_and_query = f"{path_and_query}?{parsed.query}"

    # Auto-infer Content-Type when caller passes a structured/JSON or form-encoded body without explicit Content-Type
    if isinstance(body, (dict, list)) or (isinstance(body, str) and body.lstrip().startswith(("{", "["))):
        if not any(k.lower() == "content-type" for k in extra_headers):
            extra_headers["Content-Type"] = "application/json"
    elif (
        isinstance(body, str)
        and body.strip()
        and "=" in body
        and "\n" not in body
        and not body.lstrip().startswith("<")
    ):
        if not any(k.lower() == "content-type" for k in extra_headers):
            extra_headers["Content-Type"] = "application/x-www-form-urlencoded"

    return (
        _RaceRequestSpec(
            url=url,
            method=method,
            actor=actor,
            extra_headers=extra_headers,
            body=body if body is None or isinstance(body, str) else str(body),
            scheme=scheme,
            host=host,
            port=port,
            path_and_query=path_and_query,
        ),
        None,
    )


async def _resolve_and_pin_ips(handler: "GatewayHandler", host: str, port: int) -> list[str]:
    from hackbot.gateway import server as _srv

    # Same test-mode fixture exemption as the gateway's single-request transport: loopback/private
    # pins are blocked in production but reachable under --allow-local-scope so local race labs work.
    return await resolve_and_validate_ips(
        host,
        port,
        allow_local_fixture_scope=handler.allow_local_fixture_scope,
        async_resolver=_srv.resolve_for_pin,
    )


def _decode_body_bytes(raw: bytes, headers: dict[str, str]) -> str:
    enc = ""
    for k, v in headers.items():
        if k.lower() == "content-encoding":
            enc = v.lower().strip()
            break
    data = raw
    if enc == "gzip" and raw:
        try:
            data = gzip.decompress(raw)
        except OSError:
            data = raw
    elif enc == "deflate" and raw:
        try:
            data = zlib.decompress(raw)
        except zlib.error:
            try:
                data = zlib.decompress(raw, -zlib.MAX_WBITS)
            except zlib.error:
                data = raw
    return data.decode("utf-8", errors="replace")


async def execute_race_burst(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    default_actor = str(payload.get("actor", "user_a"))
    sync_mode = str(payload.get("sync_mode") or "auto").strip().lower()
    if sync_mode not in VALID_SYNC_MODES:
        return {
            "ok": False,
            "error": f"invalid sync_mode {sync_mode!r}; expected one of {', '.join(sorted(VALID_SYNC_MODES))}",
        }

    raw_requests = payload.get("requests")
    specs: list[_RaceRequestSpec] = []
    is_multi_endpoint = False

    if raw_requests is not None:
        if not isinstance(raw_requests, list):
            return {"ok": False, "error": "requests must be a list of request objects"}
        if len(raw_requests) < 2 or len(raw_requests) > MAX_BURST:
            return {"ok": False, "error": f"requests batch must contain between 2 and {MAX_BURST} items (got {len(raw_requests)})"}
        for idx, item in enumerate(raw_requests):
            if not isinstance(item, dict):
                return {"ok": False, "error": f"requests[{idx}] must be an object"}
            spec, err = _resolve_single_spec(
                handler, target_id, item, default_actor=default_actor, item_label=f"requests[{idx}]"
            )
            if err or spec is None:
                return {"ok": False, "error": err or f"invalid requests[{idx}]"}
            specs.append(spec)
        is_multi_endpoint = len({(s.method, s.url) for s in specs}) > 1
    else:
        count = max(2, min(int(payload.get("count") or 8), MAX_BURST))
        spec, err = _resolve_single_spec(handler, target_id, payload, default_actor=default_actor, item_label="race")
        if err or spec is None:
            return {"ok": False, "error": err or "race requires a url or flow_id"}
        specs = [
            _RaceRequestSpec(
                url=spec.url,
                method=spec.method,
                actor=spec.actor,
                extra_headers=dict(spec.extra_headers),
                body=spec.body,
                scheme=spec.scheme,
                host=spec.host,
                port=spec.port,
                path_and_query=spec.path_and_query,
            )
            for _ in range(count)
        ]

    # Fail-closed validation of EVERY item before touching cooldowns or opening any socket.
    prog, _tgt, checker = handler._scope_checker_for_target(target_id)
    upstream_fn = getattr(handler.config, "upstream_transport", None)
    transport_cfg = upstream_fn() if callable(upstream_fn) else UpstreamTransportConfig()
    for spec in specs:
        dec = checker.check_url(spec.url)
        if not dec.allowed:
            handler.store.append_event(
                "scope_denied", {"target_id": target_id, "url": spec.url, "via": "race", "reason": dec.reason}
            )
            return {"ok": False, "error": f"scope denied: {dec.reason}"}

        if not handler.allow_local_fixture_scope:
            if transport_cfg.uses_remote_proxy_dns:
                if is_literal_private_or_metadata_host(spec.host):
                    handler.store.append_event(
                        "ssrf_denied",
                        {"target_id": target_id, "url": spec.url, "via": "race", "error": f"literal private/metadata host blocked: {spec.host}"},
                    )
                    return {"ok": False, "error": f"ssrf denied: literal private/metadata host blocked: {spec.host}"}
            else:
                from hackbot.gateway.server import verify_resolved_host_public

                try:
                    verify_resolved_host_public(spec.url, resolver=handler.dns_resolver)
                except OSError as exc:
                    handler.store.append_event(
                        "ssrf_denied", {"target_id": target_id, "url": spec.url, "via": "race", "error": str(exc)}
                    )
                    return {"ok": False, "error": f"ssrf denied: {exc}"}

        frozen = handler.guard.frozen_remaining(spec.host)
        if frozen > 0:
            return {"ok": False, "error": f"waf_frozen ({frozen}s remaining)", "retry_after_s": frozen}

        headers, expired = handler.assemble_session_headers(prog, target_id, spec.actor, spec.extra_headers)
        if expired:
            return {"ok": False, "error": expired}
        spec.headers = headers

    unique_origins = list(dict.fromkeys(spec.origin for spec in specs))
    is_single_origin = len(unique_origins) == 1
    is_https_only = all(spec.scheme == "https" for spec in specs)
    if sync_mode == "h2_single_packet" and (not is_single_origin or not is_https_only):
        return {
            "ok": False,
            "error": "h2_single_packet requires all requests to target a single https (scheme, host, port) origin",
        }

    # Check per-host cooldown across all unique hosts before recording new timestamps.
    unique_hosts = list(dict.fromkeys(spec.host for spec in specs))
    now = time.monotonic()
    for host in unique_hosts:
        last = handler._race_cooldown.get(host)
        if last is not None and now - last < MIN_COOLDOWN_S:
            return {"ok": False, "error": "race_cooldown", "retry_after_s": round(MIN_COOLDOWN_S - (now - last), 2)}
    for host in unique_hosts:
        handler._race_cooldown[host] = now

    transport = handler.async_http_transport
    if transport is not None:
        outcome = await _mock_transport_burst(transport, specs)
    elif sync_mode == "gather":
        outcome = await _shared_session_burst(handler, specs)
    elif sync_mode == "last_byte":
        outcome = await _h1_last_byte_burst(handler, specs)
    elif sync_mode == "h2_single_packet":
        try:
            outcome = await _h2_single_packet_burst(handler, specs, allow_h1_fallback=False)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    else:
        # sync_mode == "auto": honor configured upstream_proxy via CurlAsyncSession; otherwise
        # prefer HTTP/2 single-packet on single-origin HTTPS, else HTTP/1.1 last-byte.
        if transport_cfg.upstream_proxy:
            outcome = await _shared_session_burst(handler, specs)
        elif is_single_origin and is_https_only:
            outcome = await _h2_single_packet_burst(handler, specs, allow_h1_fallback=True)
        else:
            outcome = await _h1_last_byte_burst(handler, specs)

    count = len(specs)
    raw = outcome.responses
    starts = outcome.starts
    spread_ms = int(round((max(starts) - min(starts)) * 1000)) if len(starts) >= 2 else 0
    statuses: list[int] = [int(resp.get("status", 0)) for resp in raw if not isinstance(resp, BaseException)]
    success = [s for s in statuses if 200 <= s < 300]
    burst_meta = {
        "source": "race",
        "burst_count": count,
        "burst_spread_ms": spread_ms,
        "within_window": spread_ms < MAX_SPREAD_MS,
        "sync_mode_used": outcome.sync_mode_used,
        "alpn_protocol": outcome.alpn_protocol,
        "gate_write_us": outcome.gate_write_us,
        "multi_endpoint": is_multi_endpoint,
        "success_count": len(success),
        "statuses": statuses,
    }

    from hackbot.gateway.server import classify_rate_or_waf

    run_id = str(run["run_id"]) if run and run["run_id"] else None
    waf_freeze_hosts: set[str] = set()
    endpoint_429_keys: set[tuple[str, str]] = set()
    results: list[dict[str, Any]] = []
    success_body_hashes: set[str] = set()
    substantive_success = 0
    pure_queue_ack_success = 0
    for i, (spec, resp) in enumerate(zip(specs, raw)):
        if isinstance(resp, BaseException):
            results.append({"index": i, "url": spec.url, "method": spec.method, "actor": spec.actor, "error": str(resp)})
            continue
        status = int(resp.get("status", 0))
        rbody = str(resp.get("body", ""))
        resp_headers = dict(resp.get("headers") or {})
        rate_waf = classify_rate_or_waf(status, rbody, resp_headers)
        resp_is_waf = False
        spec_host = spec.host
        spec_path_shape = canonical_path_shape(spec.url)
        if rate_waf == "waf_freeze":
            resp_is_waf = True
            if spec_host not in waf_freeze_hosts:
                waf_freeze_hosts.add(spec_host)
                handler._record_waf_freeze(prog, target_id, spec_host, status, source="race", run_id=run_id)
        elif rate_waf == "endpoint_429":
            ep_key = (spec_host, spec_path_shape)
            if ep_key not in endpoint_429_keys:
                endpoint_429_keys.add(ep_key)
                ep_outcome, _until = handler.guard.trigger_endpoint_429(spec_host, spec_path_shape)
                if ep_outcome == "waf_freeze":
                    resp_is_waf = True
                    if spec_host not in waf_freeze_hosts:
                        waf_freeze_hosts.add(spec_host)
                        handler._record_waf_freeze(prog, target_id, spec_host, status, source="race", run_id=run_id)
                else:
                    handler.store.append_event(
                        "endpoint_429_cooldown",
                        {"target_id": target_id, "host": spec_host, "path_shape": spec_path_shape, "via": "race"},
                    )
            elif spec_host in waf_freeze_hosts:
                resp_is_waf = True
        bhash = sha256_text(rbody)[:16]
        if 200 <= status < 300:
            success_body_hashes.add(bhash)
            if _is_pure_queue_ack(rbody):
                pure_queue_ack_success += 1
            elif not is_silent_noop(spec.method, status, rbody):
                substantive_success += 1
        flow_id = _persist_race_flow(
            handler,
            target_id,
            str(run["role"]),
            spec.actor,
            spec.method,
            spec.url,
            spec.headers,
            spec.body,
            resp,
            burst_meta=burst_meta,
            run_id=run_id,
            unreliable=1 if (resp_is_waf or status == 429) else 0,
        )
        entry: dict[str, Any] = {
            "index": i,
            "url": spec.url,
            "method": spec.method,
            "actor": spec.actor,
            "status": status,
            "flow_id": flow_id,
            "size_bytes": len(rbody.encode("utf-8")),
            "body_hash": bhash,
            "body_preview": " ".join(rbody[:180].split()),
        }
        if "receipt_ms" in resp:
            entry["receipt_ms"] = resp["receipt_ms"]
        results.append(entry)

    signals: list[str] = []
    if substantive_success >= 2:
        signals.append(f"RACE_MULTI_SUCCESS:{substantive_success}")
    if len(success_body_hashes) >= 2:
        signals.append(f"RACE_DISTINCT_2XX_BODIES:{len(success_body_hashes)}")
    status_counts: dict[str, int] = {}
    for st_code in statuses:
        k_st = str(st_code)
        status_counts[k_st] = status_counts.get(k_st, 0) + 1
    primary = specs[0]
    handler.store.append_event(
        "race_burst",
        {
            "target_id": target_id,
            "url": primary.url,
            "count": count,
            "spread_ms": spread_ms,
            "sync_mode_used": outcome.sync_mode_used,
            "alpn_protocol": outcome.alpn_protocol,
            "gate_write_us": outcome.gate_write_us,
            "success": len(success),
            "status_counts": dict(sorted(status_counts.items())),
        },
    )
    err_or_5xx = sum(1 for r in results if ("error" in r) or (int(r.get("status") or 0) >= 500))
    all_unavailable = count > 0 and err_or_5xx == count
    all_invalid_media = count > 0 and sum(1 for r in results if int(r.get("status") or 0) == 415) == count
    all_validation_rejected = count > 0 and sum(1 for r in results if int(r.get("status") or 0) in (400, 422)) == count
    out: dict[str, Any] = {
        "ok": not all_unavailable and not all_invalid_media and not all_validation_rejected,
        "url": primary.url,
        "method": primary.method,
        "count": count,
        "multi_endpoint": is_multi_endpoint,
        "sync_mode_used": outcome.sync_mode_used,
        "alpn_protocol": outcome.alpn_protocol,
        "gate_write_us": outcome.gate_write_us,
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
    elif all_invalid_media:
        out["error"] = (
            f"race_invalid_media_type: all {count} burst requests returned HTTP 415 Unsupported Media Type "
            f"(statuses={statuses}); set an explicit Content-Type header matching the endpoint"
        )
    elif all_validation_rejected:
        out["error"] = (
            f"race_invalid_request: all {count} burst requests returned HTTP 400/422 validation error "
            f"(statuses={statuses}); fix the request body/schema before racing — this is NOT a valid negative race test"
        )
    return out


_PURE_QUEUE_ACK_KEYS = frozenset({"status", "state", "queued", "accepted", "ok", "message"})
_PURE_QUEUE_ACK_STATES = frozenset({"queued", "accepted", "pending", "enqueued", "scheduled"})


def _is_pure_queue_ack(body: str) -> bool:
    """Return True for generic idempotent async queue acknowledgements (e.g. `{"status":"queued"}`)
    that carry no unique job/receipt/object identifier or state mutation payload."""
    s = (body or "").strip()
    if not s.startswith("{") or len(s) > 256:
        return False
    try:
        obj = json.loads(s)
    except ValueError:
        return False
    if not isinstance(obj, dict) or not obj:
        return False
    low_keys = {str(k).lower() for k in obj.keys()}
    if not low_keys.issubset(_PURE_QUEUE_ACK_KEYS):
        return False
    for k, v in obj.items():
        lk = str(k).lower()
        if lk in ("status", "state") and isinstance(v, str) and v.strip().lower() in _PURE_QUEUE_ACK_STATES:
            return True
        if lk in ("queued", "accepted") and v is True:
            return True
    return False


async def _mock_transport_burst(transport: Any, specs: list[_RaceRequestSpec]) -> _BurstOutcome:
    starts: list[float] = []
    t_base = time.perf_counter()

    async def _call(spec: _RaceRequestSpec) -> dict[str, Any]:
        t0 = time.perf_counter()
        starts.append(t0)
        resp = await transport(spec.method, spec.url, dict(spec.headers), spec.body)
        if isinstance(resp, dict):
            resp = dict(resp)
            resp.setdefault("receipt_ms", round((time.perf_counter() - t0) * 1000, 2))
        return resp

    raw = await asyncio.gather(*[_call(s) for s in specs], return_exceptions=True)
    gate_write_us = int(round((max(starts) - min(starts)) * 1_000_000)) if len(starts) >= 2 else int(round((time.perf_counter() - t_base) * 1_000_000))
    return _BurstOutcome(
        responses=list(raw),
        sync_mode_used="gather",
        alpn_protocol=None,
        gate_write_us=gate_write_us,
        starts=starts,
    )


async def _h2_single_packet_burst(
    handler: "GatewayHandler",
    specs: list[_RaceRequestSpec],
    *,
    allow_h1_fallback: bool,
) -> _BurstOutcome:
    """Pack all final HTTP/2 END_STREAM frames into one TCP write over a single DNS-pinned TLS socket."""
    import h2.config
    import h2.connection
    import h2.events
    import h2.exceptions
    from hackbot.gateway import server as _srv

    primary = specs[0]
    timeout_s = float(handler.config.http_timeout_seconds)
    upstream_fn = getattr(handler.config, "upstream_transport", None)
    transport_cfg = upstream_fn() if callable(upstream_fn) else UpstreamTransportConfig()
    ordered_ips = await _resolve_and_pin_ips(handler, primary.host, primary.port)
    alpn_offer = ["h2", "http/1.1"] if allow_h1_fallback else ["h2"]
    custom_ssl_ctx = None
    if not transport_cfg.is_default_tls:
        custom_ssl_ctx = build_ssl_context(transport_cfg)
        custom_ssl_ctx.set_alpn_protocols(alpn_offer)
    reader, writer, _connected_ip = await open_pinned_asyncio_connection(
        primary.host,
        primary.port,
        use_tls=True,
        ssl_context=custom_ssl_ctx,
        alpn_protocols=alpn_offer,
        timeout=timeout_s,
        tcp_nodelay=True,
        pinned_ips=ordered_ips,
        allow_local_fixture_scope=handler.allow_local_fixture_scope,
    )
    ssl_obj = writer.get_extra_info("ssl_object")
    alpn = ssl_obj.selected_alpn_protocol() if ssl_obj is not None else None
    if alpn != "h2":
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        if allow_h1_fallback:
            return await _h1_last_byte_burst(handler, specs, detected_alpn=alpn)
        raise RuntimeError(f"h2_single_packet requires ALPN 'h2', but server negotiated {alpn!r}")

    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
    try:
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        # Read server initial SETTINGS frame so remote flow-control/settings are applied.
        settings_deadline = time.monotonic() + min(timeout_s, 2.0)
        got_remote_settings = False
        while not got_remote_settings and time.monotonic() < settings_deadline:
            rem = max(0.05, settings_deadline - time.monotonic())
            try:
                chunk = await asyncio.wait_for(reader.read(65535), timeout=rem)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            for ev in conn.receive_data(chunk):
                if isinstance(ev, h2.events.RemoteSettingsChanged):
                    got_remote_settings = True
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    raise RuntimeError(f"HTTP/2 connection terminated during handshake (error_code={ev.error_code})")
            outbound = conn.data_to_send()
            if outbound:
                writer.write(outbound)
                await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        # Stage HEADERS and body prefixes (holding back final byte / END_STREAM for every stream).
        stream_ids: list[int] = []
        final_chunks: dict[int, bytes] = {}
        for spec in specs:
            sid = conn.get_next_available_stream_id()
            stream_ids.append(sid)
            body_bytes = spec.body_bytes

            h2_headers: list[tuple[str, str]] = [
                (":method", spec.method),
                (":authority", spec.authority),
                (":scheme", spec.scheme),
                (":path", spec.path_and_query),
            ]
            has_content_length = False
            for hk, hv in spec.headers.items():
                low = hk.lower()
                if low in _HOP_BY_HOP_HEADERS or low.startswith(":"):
                    continue
                if low == "content-length":
                    has_content_length = True
                    h2_headers.append((low, str(len(body_bytes))))
                    continue
                h2_headers.append((low, str(hv)))
            if body_bytes and not has_content_length:
                h2_headers.append(("content-length", str(len(body_bytes))))

            conn.send_headers(sid, h2_headers, end_stream=False)
            if len(body_bytes) > 1:
                prefix = body_bytes[:-1]
                pos = 0
                while pos < len(prefix):
                    max_chunk = max(1, min(conn.max_outbound_frame_size, conn.local_flow_control_window(sid) or 16384))
                    part = prefix[pos : pos + max_chunk]
                    conn.send_data(sid, part, end_stream=False)
                    pos += len(part)
                final_chunks[sid] = body_bytes[-1:]
            elif len(body_bytes) == 1:
                final_chunks[sid] = body_bytes
            else:
                final_chunks[sid] = b""

        staged_bytes = conn.data_to_send()
        if staged_bytes:
            writer.write(staged_bytes)
            await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        # Warmup PING to confirm staged prefixes have been delivered before the single-packet gate flush.
        ping_payload = b"hb-race1"
        conn.ping(ping_payload)
        writer.write(conn.data_to_send())
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        # Track per-stream response state (in case a server replies early on any stream).
        resp_status: dict[int, int] = {}
        resp_headers: dict[int, dict[str, str]] = {sid: {} for sid in stream_ids}
        resp_bodies: dict[int, bytearray] = {sid: bytearray() for sid in stream_ids}
        resp_errors: dict[int, Exception] = {}
        resp_receipt_ms: dict[int, float] = {}
        completed: set[int] = set()

        def _process_h2_events(events: list[Any], t_ref: float | None) -> bool:
            ping_acked = False
            for ev in events:
                if isinstance(ev, h2.events.PingAckReceived):
                    ping_acked = True
                elif isinstance(ev, h2.events.ResponseReceived):
                    sid = ev.stream_id
                    if sid in resp_headers:
                        hdrs: dict[str, str] = {}
                        for hk, hv in ev.headers:
                            k = hk.decode("utf-8", errors="replace") if isinstance(hk, bytes) else str(hk)
                            v = hv.decode("utf-8", errors="replace") if isinstance(hv, bytes) else str(hv)
                            if k == ":status":
                                try:
                                    resp_status[sid] = int(v)
                                except ValueError:
                                    resp_status[sid] = 0
                            elif not k.startswith(":"):
                                hdrs[k] = v
                        resp_headers[sid] = hdrs
                elif isinstance(ev, h2.events.DataReceived):
                    sid = ev.stream_id
                    if sid in resp_bodies:
                        resp_bodies[sid].extend(ev.data)
                    if ev.flow_controlled_length > 0:
                        conn.acknowledge_received_data(ev.flow_controlled_length, sid)
                elif isinstance(ev, h2.events.StreamEnded):
                    sid = ev.stream_id
                    if sid in resp_bodies:
                        completed.add(sid)
                        if t_ref is not None:
                            resp_receipt_ms[sid] = round((time.perf_counter() - t_ref) * 1000, 2)
                elif isinstance(ev, h2.events.StreamReset):
                    sid = ev.stream_id
                    if sid in resp_bodies:
                        resp_errors[sid] = RuntimeError(f"HTTP/2 stream {sid} reset (error_code={ev.error_code})")
                        completed.add(sid)
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    for sid in stream_ids:
                        if sid not in completed:
                            resp_errors[sid] = RuntimeError(f"HTTP/2 connection terminated (error_code={ev.error_code})")
                            completed.add(sid)
            return ping_acked

        ping_deadline = time.monotonic() + min(timeout_s, 0.25)
        while time.monotonic() < ping_deadline:
            rem = max(0.01, ping_deadline - time.monotonic())
            try:
                chunk = await asyncio.wait_for(reader.read(65535), timeout=rem)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            acked = _process_h2_events(conn.receive_data(chunk), t_ref=None)
            outbound = conn.data_to_send()
            if outbound:
                writer.write(outbound)
                await asyncio.wait_for(writer.drain(), timeout=timeout_s)
            if acked:
                break

        # Pack ALL final END_STREAM frames into ONE single contiguous buffer and write in ONE call.
        for sid in stream_ids:
            if sid not in completed:
                conn.send_data(sid, final_chunks[sid], end_stream=True)
        gate_bytes = conn.data_to_send()

        t_gate_start = time.perf_counter()
        if gate_bytes:
            writer.write(gate_bytes)
            await asyncio.wait_for(writer.drain(), timeout=timeout_s)
        t_gate_end = time.perf_counter()
        gate_write_us = int(round((t_gate_end - t_gate_start) * 1_000_000))
        starts = [t_gate_start] + [t_gate_end] * max(0, len(specs) - 1)

        # Collect responses for all streams.
        resp_deadline = time.monotonic() + timeout_s
        while len(completed) < len(stream_ids) and time.monotonic() < resp_deadline:
            rem = max(0.05, resp_deadline - time.monotonic())
            try:
                chunk = await asyncio.wait_for(reader.read(65535), timeout=rem)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            _process_h2_events(conn.receive_data(chunk), t_ref=t_gate_end)
            outbound = conn.data_to_send()
            if outbound:
                writer.write(outbound)
                await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        responses: list[Any] = []
        for sid in stream_ids:
            if sid in resp_errors:
                responses.append(resp_errors[sid])
            elif sid not in resp_status:
                responses.append(TimeoutError(f"HTTP/2 stream {sid} timed out waiting for response"))
            else:
                hdrs = resp_headers[sid]
                body_text = _decode_body_bytes(bytes(resp_bodies[sid]), hdrs)
                responses.append(
                    {
                        "status": resp_status[sid],
                        "headers": hdrs,
                        "body": body_text,
                        "content_type": _srv.header_get(hdrs, "content-type"),
                        "receipt_ms": resp_receipt_ms.get(sid, round((time.perf_counter() - t_gate_end) * 1000, 2)),
                    }
                )

        return _BurstOutcome(
            responses=responses,
            sync_mode_used="h2_single_packet",
            alpn_protocol="h2",
            gate_write_us=gate_write_us,
            starts=starts,
        )
    finally:
        try:
            conn.close_connection()
            bye = conn.data_to_send()
            if bye:
                writer.write(bye)
        except Exception:
            pass
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def _build_h1_request_bytes(spec: _RaceRequestSpec) -> bytes:
    body_bytes = spec.body_bytes
    lines = [f"{spec.method} {spec.path_and_query} HTTP/1.1", f"Host: {spec.authority}", "Connection: close"]
    has_cl = False
    for hk, hv in spec.headers.items():
        low = hk.lower()
        if low in ("host", "connection"):
            continue
        if low == "content-length":
            has_cl = True
            lines.append(f"Content-Length: {len(body_bytes)}")
            continue
        lines.append(f"{hk}: {hv}")
    if not has_cl and (body_bytes or spec.method in ("POST", "PUT", "PATCH")):
        lines.append(f"Content-Length: {len(body_bytes)}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head + body_bytes


async def _read_h1_response(reader: asyncio.StreamReader, timeout_s: float) -> dict[str, Any]:
    from hackbot.gateway import server as _srv

    deadline = time.monotonic() + timeout_s
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        rem = max(0.05, deadline - time.monotonic())
        chunk = await asyncio.wait_for(reader.read(65536), timeout=rem)
        if not chunk:
            break
        buf.extend(chunk)
    head_bytes, sep, remainder = bytes(buf).partition(b"\r\n\r\n")
    if not sep:
        raise EOFError("incomplete HTTP/1.1 response headers")
    header_lines = head_bytes.decode("latin-1", errors="replace").split("\r\n")
    status_parts = header_lines[0].split(" ", 2)
    status = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
    hdrs: dict[str, str] = {}
    for line in header_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip()] = v.strip()

    te = (_srv.header_get(hdrs, "transfer-encoding") or "").lower()
    cl_raw = _srv.header_get(hdrs, "content-length")

    if status in (204, 304) or (100 <= status < 200):
        raw_body = b""
    elif "chunked" in te:
        body_buf = bytearray()
        stream_buf = bytearray(remainder)

        async def _ensure_bytes(n: int) -> None:
            while len(stream_buf) < n:
                rem = max(0.05, deadline - time.monotonic())
                c = await asyncio.wait_for(reader.read(65536), timeout=rem)
                if not c:
                    raise EOFError("unexpected EOF in chunked body")
                stream_buf.extend(c)

        async def _read_line() -> bytes:
            while b"\r\n" not in stream_buf:
                rem = max(0.05, deadline - time.monotonic())
                c = await asyncio.wait_for(reader.read(65536), timeout=rem)
                if not c:
                    raise EOFError("unexpected EOF in chunked size line")
                stream_buf.extend(c)
            idx = stream_buf.index(b"\r\n")
            line = bytes(stream_buf[:idx])
            del stream_buf[: idx + 2]
            return line

        while True:
            size_line = (await _read_line()).split(b";", 1)[0].strip()
            chunk_len = int(size_line, 16)
            if chunk_len == 0:
                break
            await _ensure_bytes(chunk_len + 2)
            body_buf.extend(stream_buf[:chunk_len])
            del stream_buf[: chunk_len + 2]
        raw_body = bytes(body_buf)
    elif cl_raw is not None and cl_raw.strip().isdigit():
        cl = int(cl_raw.strip())
        body_buf = bytearray(remainder)
        while len(body_buf) < cl:
            rem = max(0.05, deadline - time.monotonic())
            c = await asyncio.wait_for(reader.read(min(65536, cl - len(body_buf))), timeout=rem)
            if not c:
                break
            body_buf.extend(c)
        raw_body = bytes(body_buf[:cl])
    else:
        body_buf = bytearray(remainder)
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            try:
                c = await asyncio.wait_for(reader.read(65536), timeout=rem)
            except asyncio.TimeoutError:
                break
            if not c:
                break
            body_buf.extend(c)
        raw_body = bytes(body_buf)

    text = _decode_body_bytes(raw_body, hdrs)
    return {
        "status": status,
        "headers": hdrs,
        "body": text,
        "content_type": _srv.header_get(hdrs, "content-type"),
    }


async def _h1_last_byte_burst(
    handler: "GatewayHandler",
    specs: list[_RaceRequestSpec],
    *,
    detected_alpn: str | None = None,
) -> _BurstOutcome:
    """Open one DNS-pinned socket per request, hold the final byte at a barrier, and flush together."""
    timeout_s = float(handler.config.http_timeout_seconds)
    upstream_fn = getattr(handler.config, "upstream_transport", None)
    transport_cfg = upstream_fn() if callable(upstream_fn) else UpstreamTransportConfig()
    if transport_cfg.is_default_tls:
        ssl_ctx = build_tls_client_context(alpn_protocols=["http/1.1"])
    else:
        ssl_ctx = build_ssl_context(transport_cfg)
        ssl_ctx.set_alpn_protocols(["http/1.1"])

    # Pin each unique (host, port) once before opening any sockets.
    pin_cache: dict[tuple[str, int], list[str]] = {}
    for spec in specs:
        key = (spec.host, spec.port)
        if key not in pin_cache:
            pin_cache[key] = await _resolve_and_pin_ips(handler, spec.host, spec.port)

    conns: list[tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes] | Exception] = []
    alpn_observed: str | None = detected_alpn

    async def _stage_one(spec: _RaceRequestSpec) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]:
        nonlocal alpn_observed
        ips = pin_cache[(spec.host, spec.port)]
        raw_req = _build_h1_request_bytes(spec)
        prefix, last_byte = raw_req[:-1], raw_req[-1:]
        reader, writer, _connected_ip = await open_pinned_asyncio_connection(
            spec.host,
            spec.port,
            use_tls=spec.scheme == "https",
            ssl_context=ssl_ctx if spec.scheme == "https" else None,
            timeout=timeout_s,
            tcp_nodelay=True,
            pinned_ips=ips,
            allow_local_fixture_scope=handler.allow_local_fixture_scope,
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is not None and alpn_observed is None:
            alpn_observed = ssl_obj.selected_alpn_protocol() or "http/1.1"
        writer.write(prefix)
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)
        return reader, writer, last_byte

    staged = await asyncio.gather(*[_stage_one(s) for s in specs], return_exceptions=True)
    conns = list(staged)

    starts: list[float] = []
    ready_writers: list[asyncio.StreamWriter] = []
    try:
        # Release all final bytes together in a tight synchronous loop.
        t_gate_start = time.perf_counter()
        for item in conns:
            if not isinstance(item, BaseException):
                _reader, writer, last_byte = item
                starts.append(time.perf_counter())
                writer.write(last_byte)
                ready_writers.append(writer)
        if ready_writers:
            await asyncio.gather(
                *[asyncio.wait_for(w.drain(), timeout=timeout_s) for w in ready_writers],
                return_exceptions=True,
            )
        t_gate_end = time.perf_counter()
        gate_write_us = int(round((t_gate_end - t_gate_start) * 1_000_000))

        async def _collect_one(item: Any) -> Any:
            if isinstance(item, BaseException):
                return item
            reader, _writer, _lb = item
            try:
                resp = await _read_h1_response(reader, timeout_s)
                resp["receipt_ms"] = round((time.perf_counter() - t_gate_end) * 1000, 2)
                return resp
            except Exception as exc:
                return exc

        responses = list(await asyncio.gather(*[_collect_one(c) for c in conns]))
        return _BurstOutcome(
            responses=responses,
            sync_mode_used="last_byte",
            alpn_protocol=alpn_observed,
            gate_write_us=gate_write_us,
            starts=starts,
        )
    finally:
        for item in conns:
            if not isinstance(item, BaseException):
                _r, w, _lb = item
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass


async def _shared_session_burst(
    handler: "GatewayHandler",
    specs: list[_RaceRequestSpec],
) -> _BurstOutcome:
    """Fire requests over ONE shared HTTP/2 curl_cffi session via asyncio.gather (Chrome TLS, DNS-pinned to the checked IPs)."""
    from hackbot.gateway import server as _srv

    timeout_s = float(handler.config.http_timeout_seconds)
    upstream_fn = getattr(handler.config, "upstream_transport", None)
    transport_cfg = upstream_fn() if callable(upstream_fn) else UpstreamTransportConfig()
    starts: list[float] = []

    if transport_cfg.uses_remote_proxy_dns:
        proxy_hp = transport_cfg.proxy_host_port()
        if proxy_hp is not None:
            proxy_host, proxy_port = proxy_hp
            if is_metadata_or_link_local_host(proxy_host):
                raise PermissionError(f"upstream proxy host is link-local/metadata: {proxy_host}")
            proxy_ips = await _srv.resolve_for_pin(proxy_host, proxy_port)
            if not proxy_ips or any(is_metadata_or_link_local_host(ip) for ip in proxy_ips):
                raise PermissionError(f"upstream proxy DNS resolved to a blocked address: {proxy_ips}")

    pins: list[str] = []
    seen_hp: set[tuple[str, int]] = set()
    for spec in specs:
        if is_metadata_or_link_local_host(spec.host):
            raise PermissionError(f"blocked link-local/metadata host: {spec.host}")
        if transport_cfg.uses_remote_proxy_dns:
            if not handler.allow_local_fixture_scope and is_literal_private_or_metadata_host(spec.host):
                raise PermissionError(f"literal private/metadata host blocked: {spec.host}")
            continue
        hp = (spec.host, spec.port)
        if hp in seen_hp:
            continue
        seen_hp.add(hp)
        ips = await _resolve_and_pin_ips(handler, spec.host, spec.port)
        pins.append(_srv.format_curl_resolve_pin(spec.host, spec.port, ips))

    curl_kwargs = build_curl_cffi_kwargs(transport_cfg)
    curl_options: dict[Any, Any] = {}
    if pins:
        curl_options[CurlOpt.RESOLVE] = pins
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

        async def _one(spec: _RaceRequestSpec) -> dict[str, Any]:
            t0 = time.perf_counter()
            starts.append(t0)
            req_headers = dict(spec.headers)
            if spec.body is None:
                data: bytes | None = None
            elif isinstance(spec.body, bytes):
                data = spec.body
            elif isinstance(spec.body, (dict, list)):
                data = json.dumps(spec.body).encode("utf-8")
                if not any(k.lower() == "content-type" for k in req_headers):
                    req_headers["Content-Type"] = "application/json"
            elif isinstance(spec.body, str):
                data = spec.body.encode("utf-8")
                if spec.body.lstrip().startswith(("{", "[")) and not any(k.lower() == "content-type" for k in req_headers):
                    req_headers["Content-Type"] = "application/json"
            else:
                data = str(spec.body).encode("utf-8")
            resp = await session.request(
                spec.method,
                spec.url,
                headers=req_headers,
                data=data,
                allow_redirects=False,
                verify=curl_kwargs["verify"],
                impersonate=_srv.CURL_IMPERSONATE,
                timeout=timeout_s,
            )
            hdrs = _srv._headers_to_dict(resp.headers)
            return {
                "status": int(resp.status_code),
                "headers": hdrs,
                "body": resp.text,
                "content_type": _srv.header_get(hdrs, "content-type"),
                "receipt_ms": round((time.perf_counter() - t0) * 1000, 2),
            }

        raw = list(await asyncio.gather(*[_one(s) for s in specs], return_exceptions=True))
        gate_write_us = int(round((max(starts) - min(starts)) * 1_000_000)) if len(starts) >= 2 else 0
        return _BurstOutcome(
            responses=raw,
            sync_mode_used="gather",
            alpn_protocol=None,
            gate_write_us=gate_write_us,
            starts=starts,
        )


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
    resp_headers = dict(resp.get("headers") or {})
    meta = dict(burst_meta or {"source": "race"})
    from hackbot.core.flows import write_flow_gz

    write_flow_gz(
        flow_path,
        {
            "url": url,
            "method": method,
            "actor": actor,
            "via": "race_burst",
            "status": int(resp.get("status", 0)),
            "content_type": resp.get("content_type"),
            "request_headers": dict(headers),
            "request_body": body,
            "response_headers": resp_headers,
            "response_body": resp_body,
            "elapsed_ms": int(resp.get("elapsed_ms") or 0),
            "race_burst": meta,
            "source": "race",
        },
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
