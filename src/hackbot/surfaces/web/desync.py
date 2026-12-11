"""Bounded host-layer HTTP/1.1 & HTTP/2 protocol framing diagnostic engine (`hb desync`).

Explicitly classified as an internal host-layer addition (not an external protocol bridge),
following the async engine pattern in `src/hackbot/surfaces/web/race.py`.

All checks are strictly bounded (at most 1 baseline control + 2 timing probes, >= 15s per-host
cooldown) and non-destructive (timing-differential / self-differential probes only; never queues
secondary requests onto shared connections). Every control and probe exchange is persisted to
`flows/*.json.gz` and SQLite `observations` so `WebSurfaceDriver.validate_proof` accepts the
returned `control_flow_id` and `probe_flow_id`.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import ssl
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import h2.config
import h2.connection
import h2.events
import h2.exceptions

from hackbot.core.models import Observation
from hackbot.core.net import is_private_or_metadata_ip
from hackbot.core.util import (
    canonical_path_shape,
    new_ulid,
    safe_json_dumps,
    sha256_text,
    utc_now_iso,
)

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.gateway.server import GatewayHandler

VALID_MODES: frozenset[str] = frozenset({"cl-te", "te-cl", "h2-cl", "h2-te"})
H1_MODES: frozenset[str] = frozenset({"cl-te", "te-cl"})
H2_MODES: frozenset[str] = frozenset({"h2-cl", "h2-te"})

MAX_PROBES = 2
MIN_COOLDOWN_S = 15.0
DEFAULT_PROBE_TIMEOUT_S = 5.0
MIN_PROBE_TIMEOUT_S = 0.2
MAX_PROBE_TIMEOUT_S = 15.0
MAX_RESPONSE_BYTES = 131_072
TIMING_DELTA_THRESHOLD_MS = 250

_RESERVED_FRAMING_HEADERS = frozenset(
    {"host", "content-length", "transfer-encoding", "connection", "te", "keep-alive", "upgrade"}
)


def _escape_wire_bytes(raw: bytes, *, limit: int = 2048) -> str:
    """Return an ASCII-escaped wire representation safe for JSON/SQLite evidence logs."""
    clipped = raw[:limit]
    escaped = clipped.decode("latin-1").encode("unicode_escape").decode("ascii")
    if len(raw) > limit:
        escaped += f"...(+{len(raw) - limit} bytes)"
    return escaped


def _sanitize_header_name(name: str) -> str:
    return "".join(ch for ch in str(name) if 0x21 <= ord(ch) <= 0x7E and ch != ":")


def _sanitize_header_value(val: str) -> str:
    return "".join(ch if 0x20 <= ord(ch) <= 0x7E else " " for ch in str(val)).strip()


def _format_target_path(parsed: Any) -> str:
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _host_header(parsed: Any) -> str:
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = 443 if parsed.scheme == "https" else 80
    if port and port != default_port:
        return f"{host}:{port}"
    return host


def _build_ssl_context(handler: "GatewayHandler", alpn_protocols: list[str]) -> ssl.SSLContext:
    custom = getattr(handler, "desync_ssl_context", None)
    if isinstance(custom, ssl.SSLContext):
        ctx = custom
    elif handler.allow_local_fixture_scope:
        ctx = ssl._create_unverified_context()
    else:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_alpn_protocols(alpn_protocols)
    return ctx


def _build_h1_wire_request(
    method: str,
    parsed: Any,
    headers: dict[str, str],
    *,
    kind: str,
) -> tuple[bytes, list[tuple[str, str]], bytes]:
    """Construct raw HTTP/1.1 wire bytes preserving exact framing headers."""
    target_path = _format_target_path(parsed)
    wire_headers: list[tuple[str, str]] = [("Host", _host_header(parsed))]
    for hk, hv in headers.items():
        clean_k = _sanitize_header_name(hk)
        if not clean_k or clean_k.lower() in _RESERVED_FRAMING_HEADERS:
            continue
        wire_headers.append((clean_k, _sanitize_header_value(hv)))
    wire_headers.append(("Connection", "close"))

    if kind == "control":
        body = b"a=1\n"
        wire_headers.append(("Content-Type", "application/x-www-form-urlencoded"))
        wire_headers.append(("Content-Length", str(len(body))))
    elif kind == "cl-te":
        # Non-destructive CL.TE timing diagnostic: CL matches exact 4-byte body ("1\r\nA"),
        # which is an incomplete chunked stream (no terminating 0\r\n\r\n and no smuggled prefix).
        body = b"1\r\nA"
        wire_headers.append(("Transfer-Encoding", "chunked"))
        wire_headers.append(("Content-Length", str(len(body))))
    elif kind == "te-cl":
        # Non-destructive TE.CL timing diagnostic: chunked body is complete ("0\r\n\r\n", 5 bytes),
        # while Content-Length declares 6 bytes so a CL back-end waits for 1 missing byte.
        body = b"0\r\n\r\n"
        wire_headers.append(("Transfer-Encoding", "chunked"))
        wire_headers.append(("Content-Length", "6"))
    else:
        raise ValueError(f"unsupported HTTP/1.1 framing kind: {kind!r}")

    lines = [f"{method} {target_path} HTTP/1.1"]
    lines.extend(f"{k}: {v}" for k, v in wire_headers)
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head + body, wire_headers, body


def _parse_h1_response(raw: bytes) -> tuple[int, dict[str, str], str]:
    if not raw:
        return 0, {}, ""
    head_bytes, sep, body_bytes = raw.partition(b"\r\n\r\n")
    if not sep:
        head_bytes, sep, body_bytes = raw.partition(b"\n\n")
    head_text = head_bytes.decode("latin-1", errors="replace")
    lines = head_text.splitlines()
    status = 0
    if lines:
        parts = lines[0].split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    resp_headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            resp_headers[k.strip()] = v.strip()
    body_text = body_bytes.decode("utf-8", errors="replace")
    return status, resp_headers, body_text


async def _send_h1_exchange(
    handler: "GatewayHandler",
    pin_ip: str,
    port: int,
    parsed: Any,
    method: str,
    headers: dict[str, str],
    *,
    kind: str,
    timeout_s: float,
) -> dict[str, Any]:
    raw_req, wire_headers, req_body = _build_h1_wire_request(method, parsed, headers, kind=kind)
    is_tls = parsed.scheme == "https"
    ssl_ctx = _build_ssl_context(handler, ["http/1.1"]) if is_tls else None
    t0 = time.perf_counter()
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    negotiated = "http/1.1"
    timed_out = False
    transport_error: str | None = None
    chunks: list[bytes] = []
    total_read = 0
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                pin_ip,
                port,
                ssl=ssl_ctx,
                server_hostname=parsed.hostname if is_tls else None,
            ),
            timeout=timeout_s,
        )
        if is_tls:
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is not None:
                alpn = ssl_obj.selected_alpn_protocol()
                negotiated = alpn or "http/1.1"
        writer.write(raw_req)
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        deadline = t0 + timeout_s
        while total_read < MAX_RESPONSE_BYTES:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                timed_out = True
                break
            try:
                chunk = await asyncio.wait_for(reader.read(min(8192, MAX_RESPONSE_BYTES - total_read)), timeout=remaining)
            except asyncio.TimeoutError:
                timed_out = True
                break
            if not chunk:
                break
            chunks.append(chunk)
            total_read += len(chunk)
    except asyncio.TimeoutError:
        timed_out = True
    except OSError as exc:
        transport_error = str(exc)
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except Exception:
                pass

    elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
    raw_resp = b"".join(chunks)
    status, resp_headers, resp_body = _parse_h1_response(raw_resp)
    ct = next((v for k, v in resp_headers.items() if k.lower() == "content-type"), None)
    return {
        "kind": kind,
        "status": status,
        "headers": resp_headers,
        "body": resp_body,
        "content_type": ct,
        "elapsed_ms": elapsed_ms,
        "timed_out": timed_out,
        "reset_error_code": None,
        "transport_error": transport_error,
        "negotiated_protocol": negotiated,
        "wire_request_escaped": _escape_wire_bytes(raw_req),
        "wire_headers": [[k, v] for k, v in wire_headers],
        "wire_body_len": len(req_body),
    }


def _build_h2_headers_and_body(
    method: str,
    parsed: Any,
    headers: dict[str, str],
    *,
    kind: str,
) -> tuple[list[tuple[str, str]], bytes]:
    pseudo: list[tuple[str, str]] = [
        (":method", method),
        (":path", _format_target_path(parsed)),
        (":scheme", parsed.scheme or "https"),
        (":authority", _host_header(parsed)),
    ]
    extra: list[tuple[str, str]] = []
    for hk, hv in headers.items():
        clean_k = _sanitize_header_name(hk).lower()
        if not clean_k or clean_k.startswith(":") or clean_k in _RESERVED_FRAMING_HEADERS:
            continue
        extra.append((clean_k, _sanitize_header_value(hv)))

    if kind == "control":
        body = b"a=1\n"
        framing = [
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", str(len(body))),
        ]
    elif kind == "h2-cl":
        # Non-destructive H2.CL timing diagnostic: declared content-length exceeds 4-byte DATA frame.
        body = b"a=1\n"
        framing = [
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", "10"),
        ]
    elif kind == "h2-te":
        # Non-destructive H2.TE timing diagnostic: transfer-encoding: chunked with incomplete chunk body.
        body = b"1\r\nA"
        framing = [
            ("transfer-encoding", "chunked"),
        ]
    else:
        raise ValueError(f"unsupported HTTP/2 framing kind: {kind!r}")

    return pseudo + extra + framing, body


async def _send_h2_exchange(
    handler: "GatewayHandler",
    pin_ip: str,
    port: int,
    parsed: Any,
    method: str,
    headers: dict[str, str],
    *,
    kind: str,
    timeout_s: float,
) -> dict[str, Any]:
    h2_headers, req_body = _build_h2_headers_and_body(method, parsed, headers, kind=kind)
    is_tls = parsed.scheme == "https"
    ssl_ctx = _build_ssl_context(handler, ["h2"]) if is_tls else None
    t0 = time.perf_counter()
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    negotiated = "h2" if is_tls else "h2c"
    timed_out = False
    reset_error_code: int | None = None
    transport_error: str | None = None
    status = 0
    resp_headers: dict[str, str] = {}
    body_chunks: list[bytes] = []
    body_len = 0

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                pin_ip,
                port,
                ssl=ssl_ctx,
                server_hostname=parsed.hostname if is_tls else None,
            ),
            timeout=timeout_s,
        )
        if is_tls:
            ssl_obj = writer.get_extra_info("ssl_object")
            alpn = ssl_obj.selected_alpn_protocol() if ssl_obj is not None else None
            negotiated = alpn or "none"
            if alpn != "h2":
                elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
                return {
                    "kind": kind,
                    "status": 0,
                    "headers": {},
                    "body": "",
                    "content_type": None,
                    "elapsed_ms": elapsed_ms,
                    "timed_out": False,
                    "reset_error_code": None,
                    "transport_error": f"alpn_mismatch: expected 'h2', negotiated {alpn!r}",
                    "negotiated_protocol": negotiated,
                    "wire_request_escaped": _escape_wire_bytes(
                        json.dumps({"headers": h2_headers, "body_len": len(req_body)}).encode("utf-8")
                    ),
                    "wire_headers": [[k, v] for k, v in h2_headers],
                    "wire_body_len": len(req_body),
                }

        cfg = h2.config.H2Configuration(
            client_side=True,
            header_encoding="utf-8",
            validate_outbound_headers=False,
            normalize_outbound_headers=False,
        )
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()
        stream_id = conn.get_next_available_stream_id()
        conn.send_headers(stream_id, h2_headers, end_stream=(len(req_body) == 0))
        if req_body:
            conn.send_data(stream_id, req_body, end_stream=True)

        writer.write(conn.data_to_send())
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        deadline = t0 + timeout_s
        stream_ended = False
        while not stream_ended:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                timed_out = True
                break
            try:
                data = await asyncio.wait_for(reader.read(8192), timeout=remaining)
            except asyncio.TimeoutError:
                timed_out = True
                break
            if not data:
                break
            events = conn.receive_data(data)
            for ev in events:
                if isinstance(ev, h2.events.ResponseReceived):
                    for hk, hv in ev.headers:
                        sk = hk.decode("latin-1") if isinstance(hk, bytes) else str(hk)
                        sv = hv.decode("latin-1") if isinstance(hv, bytes) else str(hv)
                        if sk == ":status":
                            if sv.isdigit():
                                status = int(sv)
                        else:
                            resp_headers[sk] = sv
                elif isinstance(ev, h2.events.DataReceived):
                    if body_len < MAX_RESPONSE_BYTES:
                        take = ev.data[: MAX_RESPONSE_BYTES - body_len]
                        body_chunks.append(take)
                        body_len += len(take)
                    conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    if ev.stream_id == stream_id:
                        stream_ended = True
                elif isinstance(ev, h2.events.StreamReset):
                    if ev.stream_id == stream_id:
                        reset_error_code = int(ev.error_code)
                        stream_ended = True
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    reset_error_code = int(ev.error_code)
                    stream_ended = True
            pending = conn.data_to_send()
            if pending:
                writer.write(pending)
                await asyncio.wait_for(writer.drain(), timeout=max(0.1, deadline - time.perf_counter()))
        try:
            conn.close_connection()
            closing = conn.data_to_send()
            if closing:
                writer.write(closing)
                await asyncio.wait_for(writer.drain(), timeout=0.2)
        except Exception:
            pass
    except asyncio.TimeoutError:
        timed_out = True
    except (OSError, h2.exceptions.H2Error) as exc:
        transport_error = str(exc)
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except Exception:
                pass

    elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
    resp_body = b"".join(body_chunks).decode("utf-8", errors="replace")
    ct = next((v for k, v in resp_headers.items() if k.lower() == "content-type"), None)
    wire_summary = (
        "\r\n".join(f"{k}: {v}" for k, v in h2_headers).encode("latin-1")
        + b"\r\n\r\n"
        + req_body
    )
    return {
        "kind": kind,
        "status": status,
        "headers": resp_headers,
        "body": resp_body,
        "content_type": ct,
        "elapsed_ms": elapsed_ms,
        "timed_out": timed_out,
        "reset_error_code": reset_error_code,
        "transport_error": transport_error,
        "negotiated_protocol": negotiated,
        "wire_request_escaped": _escape_wire_bytes(wire_summary),
        "wire_headers": [[k, v] for k, v in h2_headers],
        "wire_body_len": len(req_body),
    }


def _persist_desync_flow(
    handler: "GatewayHandler",
    target_id: str,
    actor: str,
    method: str,
    url: str,
    headers: dict[str, str],
    exchange: dict[str, Any],
    *,
    mode: str,
    role_kind: str,
    signals: list[str],
    run_id: str | None = None,
) -> str:
    flow_id = new_ulid("flow_")
    handler.config.flows_dir.mkdir(parents=True, exist_ok=True)
    flow_path = handler.config.flows_dir / f"{flow_id}.json.gz"
    resp_body = str(exchange.get("body") or "")
    desync_meta = {
        "source": "desync",
        "mode": mode,
        "kind": role_kind,
        "negotiated_protocol": exchange.get("negotiated_protocol"),
        "elapsed_ms": int(exchange.get("elapsed_ms") or 0),
        "timed_out": bool(exchange.get("timed_out")),
        "reset_error_code": exchange.get("reset_error_code"),
        "transport_error": exchange.get("transport_error"),
        "wire_request_escaped": exchange.get("wire_request_escaped"),
        "wire_headers": exchange.get("wire_headers") or [],
        "wire_body_len": int(exchange.get("wire_body_len") or 0),
        "signals": list(signals),
    }
    with gzip.open(flow_path, "wt", encoding="utf-8") as gz:
        gz.write(
            json.dumps(
                {
                    "url": url,
                    "method": method,
                    "actor": actor,
                    "via": "desync_probe",
                    "request_headers": dict(headers),
                    "request_body": exchange.get("wire_request_escaped"),
                    "source": "desync",
                    "desync": desync_meta,
                    "status": int(exchange.get("status") or 0),
                    "response_headers": dict(exchange.get("headers") or {}),
                    "response_body": resp_body,
                    "content_type": exchange.get("content_type"),
                    "elapsed_ms": int(exchange.get("elapsed_ms") or 0),
                    "negotiated_protocol": exchange.get("negotiated_protocol"),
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
            status=int(exchange.get("status") or 0),
            content_type=exchange.get("content_type"),
            body_hash=sha256_text(resp_body),
            body_len=len(resp_body.encode("utf-8")),
            flow_file_ref=str(flow_path),
            entities_json=safe_json_dumps(desync_meta),
            scope_status="in_scope",
            unreliable=0,
            run_id=run_id,
        )
    )
    return flow_id


def _is_cdn_framing_rejection(exchange: dict[str, Any]) -> bool:
    """True when a CDN/reverse-proxy edge cleanly rejected malformed framing with a standard
    400/408/413/414/431 error page (e.g. Cloudflare 400 Bad Request) rather than desynchronizing."""
    status = int(exchange.get("status") or 0)
    if status not in (400, 408, 413, 414, 431):
        return False
    hdrs = {str(k).lower(): str(v).lower() for k, v in (exchange.get("headers") or {}).items()}
    server = hdrs.get("server", "")
    is_edge = any(tok in server for tok in ("cloudflare", "akamai", "fastly", "cloudfront", "varnish", "awselb")) or (
        "cf-ray" in hdrs
    )
    if not is_edge:
        return False
    body_low = str(exchange.get("body") or "").lower()
    return (
        not body_low.strip()
        or "400 bad request" in body_low
        or "cloudflare" in body_low
        or "request timeout" in body_low
        or "<title>400" in body_low
        or "<title>408" in body_low
    )


async def execute_desync_probe(
    handler: "GatewayHandler",
    run: dict[str, Any],
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Execute a bounded, non-destructive HTTP/1.1 or HTTP/2 framing diagnostic."""
    target_id = str(run["target_id"])
    url = str(payload.get("url") or "").strip()
    mode = str(payload.get("mode") or "cl-te").strip().lower()
    method = str(payload.get("method") or "POST").strip().upper()
    actor = str(payload.get("actor") or "user_a").strip()
    extra_headers = dict(payload.get("headers") or {})

    if not url:
        return {"ok": False, "error": "desync requires a url"}
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"ok": False, "error": f"desync requires a valid http(s) url, got {url!r}"}
    if mode not in VALID_MODES:
        return {"ok": False, "error": f"invalid desync mode {mode!r}; expected one of {sorted(VALID_MODES)}"}

    raw_probes = payload.get("probes")
    probe_count = max(1, min(int(raw_probes if raw_probes is not None else 1), MAX_PROBES))

    raw_timeout = payload.get("timeout")
    default_to = min(DEFAULT_PROBE_TIMEOUT_S, float(handler.config.http_timeout_seconds))
    timeout_s = max(
        MIN_PROBE_TIMEOUT_S,
        min(float(raw_timeout if raw_timeout is not None else default_to), MAX_PROBE_TIMEOUT_S),
    )

    # 1. Scope check
    prog, _tgt, checker = handler._scope_checker_for_target(target_id)
    dec = checker.check_url(url)
    if not dec.allowed:
        handler.store.append_event("scope_denied", {"target_id": target_id, "url": url, "via": "desync", "reason": dec.reason})
        return {"ok": False, "error": f"scope denied: {dec.reason}"}

    # 2. Public DNS check (fail-closed in production)
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    from hackbot.gateway import server as _srv

    if not handler.allow_local_fixture_scope:
        try:
            _srv.verify_resolved_host_public(url, resolver=handler.dns_resolver)
        except OSError as exc:
            handler.store.append_event("ssrf_denied", {"target_id": target_id, "url": url, "via": "desync", "error": str(exc)})
            return {"ok": False, "error": f"ssrf denied: {exc}"}

    # 3. WAF freeze check
    frozen = handler.guard.frozen_remaining(host)
    if frozen > 0:
        return {"ok": False, "error": f"waf_frozen ({frozen}s remaining)", "retry_after_s": frozen}

    # 4. Per-host >= 15s cooldown check
    now = handler.guard.clock()
    cooldowns = getattr(handler, "_desync_cooldown", None)
    if cooldowns is None:
        cooldowns = {}
        handler._desync_cooldown = cooldowns
    last = cooldowns.get(host)
    if last is not None and now - last < MIN_COOLDOWN_S:
        return {
            "ok": False,
            "error": "desync_cooldown",
            "retry_after_s": round(MIN_COOLDOWN_S - (now - last), 2),
        }

    # 5. Safe-harbor headers & actor session assembly
    headers, expired = handler.assemble_session_headers(prog, target_id, actor, extra_headers)
    if expired:
        return {"ok": False, "error": expired}

    # 6. DNS IP pinning right before opening any socket
    try:
        ips = await _srv.resolve_for_pin(host, port)
    except OSError as exc:
        handler.store.append_event("ssrf_denied", {"target_id": target_id, "url": url, "via": "desync", "error": str(exc)})
        return {"ok": False, "error": f"ssrf denied: {exc}"}
    if not ips or (not handler.allow_local_fixture_scope and any(is_private_or_metadata_ip(ip) for ip in ips)):
        err_msg = f"DNS resolved to a blocked address: {ips}"
        handler.store.append_event("ssrf_denied", {"target_id": target_id, "url": url, "via": "desync", "error": err_msg})
        return {"ok": False, "error": f"ssrf denied: {err_msg}"}
    pin_ip = ips[0]
    cooldowns[host] = now

    send_fn = _send_h1_exchange if mode in H1_MODES else _send_h2_exchange
    run_id = str(run["run_id"]) if run and run.get("run_id") else None

    # 6. Execute 1 baseline control + up to MAX_PROBES (<= 2) diagnostic timing probes
    control_ex = await send_fn(handler, pin_ip, port, parsed, method, headers, kind="control", timeout_s=timeout_s)
    control_flow_id = _persist_desync_flow(
        handler,
        target_id,
        actor,
        method,
        url,
        headers,
        control_ex,
        mode=mode,
        role_kind="control",
        signals=[],
        run_id=run_id,
    )

    if mode in H2_MODES and str(control_ex.get("transport_error") or "").startswith("alpn_mismatch:"):
        return {
            "ok": False,
            "error": str(control_ex["transport_error"]),
            "url": url,
            "mode": mode,
            "negotiated_protocol": control_ex.get("negotiated_protocol"),
            "control_flow_id": control_flow_id,
        }

    probe_records: list[dict[str, Any]] = []
    all_signals: list[str] = []
    control_ms = int(control_ex.get("elapsed_ms") or 0)
    control_status = int(control_ex.get("status") or 0)

    for idx in range(probe_count):
        probe_ex = await send_fn(handler, pin_ip, port, parsed, method, headers, kind=mode, timeout_s=timeout_s)
        probe_ms = int(probe_ex.get("elapsed_ms") or 0)
        delta_ms = probe_ms - control_ms
        probe_status = int(probe_ex.get("status") or 0)
        p_signals: list[str] = []
        cdn_rejected = _is_cdn_framing_rejection(probe_ex)

        if not cdn_rejected:
            if probe_ex.get("timed_out") and not control_ex.get("timed_out"):
                p_signals.append(f"DESYNC_PROBE_TIMEOUT:{mode}")
            if delta_ms >= TIMING_DELTA_THRESHOLD_MS and not control_ex.get("timed_out"):
                p_signals.append(f"DESYNC_TIMING_DELTA:{mode}:{delta_ms}ms")
            if probe_ex.get("reset_error_code") is not None:
                p_signals.append(f"H2_STREAM_RESET:{probe_ex['reset_error_code']}")
            if control_status and probe_status and probe_status != control_status:
                p_signals.append(f"DESYNC_STATUS_DIFF:{control_status}->{probe_status}")

        for sig in p_signals:
            if sig not in all_signals:
                all_signals.append(sig)

        pfid = _persist_desync_flow(
            handler,
            target_id,
            actor,
            method,
            url,
            headers,
            probe_ex,
            mode=mode,
            role_kind=f"probe_{idx + 1}",
            signals=p_signals,
            run_id=run_id,
        )
        probe_records.append(
            {
                "index": idx,
                "flow_id": pfid,
                "status": probe_status,
                "elapsed_ms": probe_ms,
                "timing_delta_ms": delta_ms,
                "timed_out": bool(probe_ex.get("timed_out")),
                "reset_error_code": probe_ex.get("reset_error_code"),
                "transport_error": probe_ex.get("transport_error"),
                "negotiated_protocol": probe_ex.get("negotiated_protocol"),
                "signals": p_signals,
            }
        )

    primary = probe_records[0]
    handler.store.append_event(
        "desync_probe",
        {
            "target_id": target_id,
            "url": url,
            "mode": mode,
            "control_flow_id": control_flow_id,
            "probe_flow_id": primary["flow_id"],
            "timing_delta_ms": primary["timing_delta_ms"],
            "signals": all_signals,
        },
    )

    return {
        "ok": True,
        "url": url,
        "method": method,
        "mode": mode,
        "actor": actor,
        "negotiated_protocol": primary["negotiated_protocol"] or control_ex.get("negotiated_protocol"),
        "control_flow_id": control_flow_id,
        "probe_flow_id": primary["flow_id"],
        "probe_flow_ids": [p["flow_id"] for p in probe_records],
        "control_status": control_status,
        "probe_status": primary["status"],
        "control_elapsed_ms": control_ms,
        "probe_elapsed_ms": primary["elapsed_ms"],
        "timing_delta_ms": primary["timing_delta_ms"],
        "timed_out": primary["timed_out"],
        "signals": all_signals,
        "probes": probe_records,
    }
