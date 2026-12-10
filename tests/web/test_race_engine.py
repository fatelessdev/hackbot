"""Loopback HTTP/2 single-packet, HTTP/1.1 last-byte fallback, fail-closed multi-endpoint,
and CLI tests for `src/hackbot/surfaces/web/race.py` and `hb race`."""

from __future__ import annotations

import asyncio
import datetime
import gzip
import io
import json
import socket
import ssl
import threading
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import h2.config
import h2.connection
import h2.events
import pytest

from hackbot import cli as hb_cli
from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.gateway import server as gw_server
from hackbot.gateway.server import GatewayHandler
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target


def _seed_wildcard_web_target(
    store: HuntStore, target_id: str = "tgt_wc", *, anti_ai_status: str = "allowed"
) -> tuple[str, str]:
    prog = make_program(
        f"prg_{target_id}",
        platform="bugcrowd",
        handle="acme-wc",
        scope_obj={"include": ["*.example.com"], "exclude": [], "blocked_paths": []},
        max_rps=0.8,
        anti_ai_status=anti_ai_status,
    )
    store.upsert_program(prog)
    shared = store.config.work_dir / target_id / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    tgt = make_target(target_id, prog.program_id, surface_type="web", status="scouting", shared_folder=str(shared))
    store.upsert_target(tgt)
    return prog.program_id, tgt.target_id


def _generate_self_signed_cert(tmp_path: Path, hostname: str = "api.example.com") -> tuple[Path, Path]:
    """Generate an ephemeral self-signed TLS cert+key with SAN for *hostname* and 127.0.0.1."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname), x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "server.crt"
    key_path = tmp_path / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _LoopbackTLSServer:
    """Runs an asyncio TLS server (HTTP/2 or HTTP/1.1) on a background event-loop thread."""

    def __init__(self, cert_path: Path, key_path: Path, alpn_protocols: list[str], handler_coro: Any) -> None:
        self.cert_path = cert_path
        self.key_path = key_path
        self.alpn_protocols = alpn_protocols
        self.handler_coro = handler_coro
        self.port = 0
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.base_events.Server | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._error: BaseException | None = None

    def start(self) -> int:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5.0)
        if self._error is not None:
            raise self._error
        return self.port

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)

        async def _serve() -> None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
            ctx.set_alpn_protocols(self.alpn_protocols)
            self._server = await asyncio.start_server(self.handler_coro, "127.0.0.1", 0, ssl=ctx)
            sock = self._server.sockets[0]
            self.port = int(sock.getsockname()[1])
            self._ready.set()

        try:
            loop.run_until_complete(_serve())
            loop.run_forever()
        except BaseException as exc:
            self._error = exc
            self._ready.set()
        finally:
            if self._server is not None:
                self._server.close()
                loop.run_until_complete(self._server.wait_closed())
            loop.close()

    def stop(self) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def test_h2_single_packet_delivers_heterogeneous_end_stream_in_one_tcp_read(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert_path, key_path = _generate_self_signed_cert(tmp_path, "api.example.com")
    monkeypatch.setenv("SSL_CERT_FILE", str(cert_path))

    async def _pin_loopback(_host: str, _port: int) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(gw_server, "resolve_for_pin", _pin_loopback)

    read_end_stream_batches: list[list[int]] = []
    received_requests: dict[int, dict[str, Any]] = {}

    async def _h2_server_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        await writer.drain()

        streams: dict[int, dict[str, Any]] = {}
        try:
            while True:
                chunk = await reader.read(65535)
                if not chunk:
                    break
                events = conn.receive_data(chunk)
                ended_in_this_read: list[int] = []
                for ev in events:
                    if isinstance(ev, h2.events.RequestReceived):
                        hdrs = {k: v for k, v in ev.headers}
                        streams[ev.stream_id] = {
                            "method": hdrs.get(":method", ""),
                            "path": hdrs.get(":path", ""),
                            "headers": hdrs,
                            "body": bytearray(),
                        }
                    elif isinstance(ev, h2.events.DataReceived):
                        if ev.stream_id in streams:
                            streams[ev.stream_id]["body"].extend(ev.data)
                        if ev.flow_controlled_length > 0:
                            conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2.events.StreamEnded):
                        ended_in_this_read.append(ev.stream_id)
                        req_info = streams[ev.stream_id]
                        received_requests[ev.stream_id] = {
                            "method": req_info["method"],
                            "path": req_info["path"],
                            "body": bytes(req_info["body"]).decode("utf-8"),
                        }
                        resp_body = json.dumps(
                            {"ok": True, "stream_id": ev.stream_id, "path": req_info["path"], "echo": received_requests[ev.stream_id]["body"]}
                        ).encode("utf-8")
                        conn.send_headers(
                            ev.stream_id,
                            [(":status", "200"), ("content-type", "application/json"), ("content-length", str(len(resp_body)))],
                        )
                        conn.send_data(ev.stream_id, resp_body, end_stream=True)
                if ended_in_this_read:
                    read_end_stream_batches.append(ended_in_this_read)
                outbound = conn.data_to_send()
                if outbound:
                    writer.write(outbound)
                    await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    srv = _LoopbackTLSServer(cert_path, key_path, ["h2", "http/1.1"], _h2_server_handler)
    port = srv.start()
    try:
        _prog, tid = seed_web_target(store)
        tok = seed_run(store, run_id="run_h2", target_id=tid, role="web_deep")
        gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

        res = gw.handle_rpc(
            {
                "token": tok,
                "op": "race",
                "sync_mode": "auto",
                "requests": [
                    {
                        "url": f"https://api.example.com:{port}/api/coupon/apply",
                        "method": "POST",
                        "actor": "user_a",
                        "body": {"code": "SAVE50"},
                    },
                    {
                        "url": f"https://api.example.com:{port}/api/checkout",
                        "method": "POST",
                        "actor": "user_a",
                        "body": {"cart_id": "cart_42"},
                    },
                ],
            }
        )
        assert res["ok"] is True, res
        assert res["sync_mode_used"] == "h2_single_packet"
        assert res["alpn_protocol"] == "h2"
        assert res["multi_endpoint"] is True
        assert res["count"] == 2
        assert res["success_count"] == 2
        assert isinstance(res["gate_write_us"], int) and res["gate_write_us"] >= 0
        assert res["within_window"] is True and res["burst_spread_ms"] < 25

        # Wire-level assertion: both END_STREAM frames arrived in ONE TCP read on the server.
        assert len(read_end_stream_batches) == 1, f"Expected single TCP read for END_STREAMs, got {read_end_stream_batches}"
        assert len(read_end_stream_batches[0]) == 2

        # Verify both heterogeneous endpoints received their full bodies and persisted telemetry.
        paths_seen = {info["path"] for info in received_requests.values()}
        assert paths_seen == {"/api/coupon/apply", "/api/checkout"}
        assert len(res["results"]) == 2
        assert all("receipt_ms" in r and r["receipt_ms"] >= 0 for r in res["results"])
        assert {r["url"] for r in res["results"]} == {
            f"https://api.example.com:{port}/api/coupon/apply",
            f"https://api.example.com:{port}/api/checkout",
        }
        obs = store.get_observation(res["results"][0]["flow_id"])
        assert obs is not None
        with gzip.open(Path(str(obs["flow_file_ref"])), "rt", encoding="utf-8") as gz:
            flow_doc = json.loads(gz.read())
        assert flow_doc["race_burst"]["sync_mode_used"] == "h2_single_packet"
        assert flow_doc["race_burst"]["alpn_protocol"] == "h2"
        assert isinstance(flow_doc["race_burst"]["gate_write_us"], int)
    finally:
        srv.stop()


def test_auto_falls_back_to_h1_last_byte_when_alpn_is_http11(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert_path, key_path = _generate_self_signed_cert(tmp_path, "api.example.com")
    monkeypatch.setenv("SSL_CERT_FILE", str(cert_path))

    async def _pin_loopback(_host: str, _port: int) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(gw_server, "resolve_for_pin", _pin_loopback)

    seen_paths: list[str] = []

    async def _h1_server_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = bytearray()
            while b"\r\n\r\n" not in raw:
                chunk = await reader.read(65535)
                if not chunk:
                    return
                raw.extend(chunk)
            head, _, rest = bytes(raw).partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            _method, path, _ver = lines[0].split(" ", 2)
            cl = 0
            for ln in lines[1:]:
                if ln.lower().startswith("content-length:"):
                    cl = int(ln.split(":", 1)[1].strip())
            body_buf = bytearray(rest)
            while len(body_buf) < cl:
                c = await reader.read(cl - len(body_buf))
                if not c:
                    break
                body_buf.extend(c)
            seen_paths.append(path)
            payload = json.dumps({"ok": True, "path": path, "len": len(body_buf)}).encode("utf-8")
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                + payload
            )
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    srv = _LoopbackTLSServer(cert_path, key_path, ["http/1.1"], _h1_server_handler)
    port = srv.start()
    try:
        _prog, tid = seed_web_target(store)
        tok = seed_run(store, run_id="run_h1", target_id=tid, role="web_deep")
        gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

        res = gw.handle_rpc(
            {
                "token": tok,
                "op": "race",
                "sync_mode": "auto",
                "requests": [
                    {"url": f"https://api.example.com:{port}/step1", "method": "POST", "body": '{"a":1}'},
                    {"url": f"https://api.example.com:{port}/step2", "method": "POST", "body": '{"b":2}'},
                ],
            }
        )
        assert res["ok"] is True, res
        assert res["sync_mode_used"] == "last_byte"
        assert res["alpn_protocol"] == "http/1.1"
        assert res["count"] == 2 and res["success_count"] == 2
        assert isinstance(res["gate_write_us"], int) and res["gate_write_us"] >= 0
        assert set(seen_paths) == {"/step1", "/step2"}

        # Explicit h2_single_packet against an HTTP/1.1-only origin fails cleanly.
        gw._race_cooldown.clear()
        res_strict = gw.handle_rpc(
            {
                "token": tok,
                "op": "race",
                "sync_mode": "h2_single_packet",
                "url": f"https://api.example.com:{port}/step1",
                "count": 2,
            }
        )
        assert res_strict["ok"] is False
        assert "h2" in res_strict["error"]
    finally:
        srv.stop()


def test_multi_endpoint_fail_closed_scope_ssrf_waf_and_session(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = _seed_wildcard_web_target(store, "tgt_fc")
    tok = seed_run(store, run_id="run_fc", target_id=tid, role="web_deep")
    transport_calls = 0

    async def _never_called(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        nonlocal transport_calls
        transport_calls += 1
        return {"status": 200, "headers": {}, "body": "ok"}

    # 1. Out-of-scope URL in second batch item -> fail closed, no transport calls, no cooldown consumed.
    def _dns_public(host: str, port: int = 443, **_: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        async_http_transport=_never_called,
        allow_local_fixture_scope=False,
        dns_resolver=_dns_public,
    )
    res_oos = gw.handle_rpc(
        {
            "token": tok,
            "op": "race",
            "requests": [
                {"url": "https://api.example.com/redeem", "method": "POST"},
                {"url": "https://evil-out-of-scope.org/steal", "method": "POST"},
            ],
        }
    )
    assert res_oos["ok"] is False and "scope denied" in res_oos["error"]
    assert transport_calls == 0
    assert gw._race_cooldown == {}

    # 2. Private IP resolution on second batch item -> fail closed with ssrf denied.
    def _dns_mixed(host: str, port: int = 443, **_: Any) -> list[Any]:
        if host == "internal.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    gw_ssrf = GatewayHandler(
        store,
        config=tmp_cfg,
        async_http_transport=_never_called,
        allow_local_fixture_scope=False,
        dns_resolver=_dns_mixed,
    )
    res_ssrf = gw_ssrf.handle_rpc(
        {
            "token": tok,
            "op": "race",
            "requests": [
                {"url": "https://api.example.com/redeem", "method": "POST"},
                {"url": "https://internal.example.com/admin", "method": "POST"},
            ],
        }
    )
    assert res_ssrf["ok"] is False and "ssrf denied" in res_ssrf["error"]
    assert transport_calls == 0
    assert gw_ssrf._race_cooldown == {}

    # 3. WAF-frozen host in batch -> fail closed with waf_frozen.
    gw_waf = GatewayHandler(
        store,
        config=tmp_cfg,
        async_http_transport=_never_called,
        allow_local_fixture_scope=False,
        dns_resolver=_dns_public,
    )
    gw_waf.guard._frozen_until["frozen.example.com"] = gw_waf.guard.clock() + 300.0
    res_waf = gw_waf.handle_rpc(
        {
            "token": tok,
            "op": "race",
            "requests": [
                {"url": "https://api.example.com/redeem", "method": "POST"},
                {"url": "https://frozen.example.com/checkout", "method": "POST"},
            ],
        }
    )
    assert res_waf["ok"] is False and "waf_frozen" in res_waf["error"]
    assert transport_calls == 0
    assert gw_waf._race_cooldown == {}

    # 4. Expired actor session in second batch item -> fail closed.
    store.save_session(tid, "user_b", cookies={"s": "dead"}, headers={}, status="expired")
    res_exp = gw.handle_rpc(
        {
            "token": tok,
            "op": "race",
            "requests": [
                {"url": "https://api.example.com/redeem", "method": "POST", "actor": "user_a"},
                {"url": "https://api.example.com/checkout", "method": "POST", "actor": "user_b"},
            ],
        }
    )
    assert res_exp["ok"] is False and "expired" in res_exp["error"].lower()
    assert transport_calls == 0
    assert gw._race_cooldown == {}


def test_single_origin_bounds_and_shared_cooldown(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _prog, tid = _seed_wildcard_web_target(store, "tgt_bounds")
    tok = seed_run(store, run_id="run_bounds", target_id=tid, role="web_deep")
    seen: list[tuple[str, str]] = []

    async def _mock_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        seen.append((method, url))
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok":true}'}

    gw = GatewayHandler(store, config=tmp_cfg, async_http_transport=_mock_http, allow_local_fixture_scope=True)

    # Cross-origin rejected for explicit h2_single_packet.
    res_cross = gw.handle_rpc(
        {
            "token": tok,
            "op": "race",
            "sync_mode": "h2_single_packet",
            "requests": [
                {"url": "https://api.example.com/a", "method": "POST"},
                {"url": "https://app.example.com/b", "method": "POST"},
            ],
        }
    )
    assert res_cross["ok"] is False and "single https" in res_cross["error"]
    assert seen == []

    # Invalid batch lengths (< 2 and > 10) rejected.
    res_small = gw.handle_rpc({"token": tok, "op": "race", "requests": [{"url": "https://api.example.com/a"}]})
    assert res_small["ok"] is False
    res_large = gw.handle_rpc(
        {"token": tok, "op": "race", "requests": [{"url": f"https://api.example.com/r{i}"} for i in range(11)]}
    )
    assert res_large["ok"] is False

    # Invalid sync_mode rejected.
    res_bad_sync = gw.handle_rpc({"token": tok, "op": "race", "url": "https://api.example.com/a", "sync_mode": "bogus"})
    assert res_bad_sync["ok"] is False

    # Valid multi-endpoint batch succeeds in one call and consumes one cooldown window.
    res_ok = gw.handle_rpc(
        {
            "token": tok,
            "op": "race",
            "requests": [
                {"url": "https://api.example.com/apply", "method": "POST", "body": {"code": "X"}},
                {"url": "https://api.example.com/checkout", "method": "POST", "body": {"id": 1}},
            ],
        }
    )
    assert res_ok["ok"] is True and res_ok["count"] == 2 and res_ok["multi_endpoint"] is True
    assert len(seen) == 2

    # Immediate second burst hits the 15s cooldown.
    res_cd = gw.handle_rpc({"token": tok, "op": "race", "url": "https://api.example.com/apply", "count": 2})
    assert res_cd["ok"] is False and res_cd["error"] == "race_cooldown"


def test_cli_race_flags_sync_req_plan_file_and_stdin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class _FakeClient:
        cap_token = "tok_test"

        def call(self, op: str, **params: Any) -> dict[str, Any]:
            calls.append((op, params))
            return {"ok": True}

    parser = hb_cli.build_parser()
    cfg = HackbotConfig()
    cl = _FakeClient()

    # 1. Legacy single-endpoint with --sync
    args1 = parser.parse_args(
        ["race", "https://api.example.com/redeem", "-X", "POST", "--count", "6", "--sync", "h2_single_packet", "--body", '{"k":1}']
    )
    hb_cli.dispatch(args1, cl, cfg)  # type: ignore[arg-type]
    assert calls[-1] == (
        "race",
        {
            "url": "https://api.example.com/redeem",
            "method": "POST",
            "actor": "user_a",
            "headers": None,
            "body": '{"k":1}',
            "count": 6,
            "sync_mode": "h2_single_packet",
        },
    )

    # 2. Repeatable --req
    args2 = parser.parse_args(
        [
            "race",
            "--sync",
            "auto",
            "--req",
            '{"url":"https://api.example.com/a","method":"POST"}',
            "--req",
            '{"url":"https://api.example.com/b","method":"GET"}',
        ]
    )
    hb_cli.dispatch(args2, cl, cfg)  # type: ignore[arg-type]
    assert calls[-1][0] == "race"
    assert calls[-1][1]["sync_mode"] == "auto"
    assert len(calls[-1][1]["requests"]) == 2
    assert calls[-1][1]["requests"][1]["method"] == "GET"

    # 3. --plan-file with sync_mode
    plan = tmp_path / "plan.json"
    plan.write_text(
        json.dumps(
            {
                "sync_mode": "last_byte",
                "requests": [
                    {"url": "https://api.example.com/p1", "method": "POST"},
                    {"url": "https://api.example.com/p2", "method": "POST"},
                ],
            }
        ),
        encoding="utf-8",
    )
    args3 = parser.parse_args(["race", "--plan-file", str(plan)])
    hb_cli.dispatch(args3, cl, cfg)  # type: ignore[arg-type]
    assert calls[-1][1]["sync_mode"] == "last_byte"
    assert len(calls[-1][1]["requests"]) == 2

    # 4. --json-stdin batch without positional url
    monkeypatch.setattr(
        hb_cli.sys,
        "stdin",
        io.StringIO(json.dumps([{"url": "https://api.example.com/s1"}, {"url": "https://api.example.com/s2"}])),
    )
    args4 = parser.parse_args(["race", "--json-stdin"])
    hb_cli.dispatch(args4, cl, cfg)  # type: ignore[arg-type]
    assert len(calls[-1][1]["requests"]) == 2


def test_shared_pinned_asyncio_connection_enforces_ssrf_and_tls_alpn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Shared `dns_pin.open_pinned_asyncio_connection` rejects private IPs by default and negotiates TLS+ALPN+TCP_NODELAY."""
    from hackbot.surfaces.web import dns_pin

    # 1. Fail-closed SSRF rejection when allow_local_fixture_scope=False
    with pytest.raises(PermissionError):
        asyncio.run(
            dns_pin.open_pinned_asyncio_connection(
                "race-lab.local",
                443,
                use_tls=True,
                pinned_ips=["127.0.0.1"],
                allow_local_fixture_scope=False,
            )
        )

    # 2. Loopback TLS ALPN + SNI + TCP_NODELAY under allow_local_fixture_scope=True
    cert_pem, key_pem = _generate_self_signed_cert(tmp_path, "race-lab.local")
    monkeypatch.setenv("SSL_CERT_FILE", str(cert_pem))
    server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ssl.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))
    server_ssl.set_alpn_protocols(["h2", "http/1.1"])

    async def _run() -> tuple[str, str | None, int]:
        async def _echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.close()
            await writer.wait_closed()

        srv = await asyncio.start_server(_echo_handler, "127.0.0.1", 0, ssl=server_ssl)
        port = srv.sockets[0].getsockname()[1]
        try:
            _reader, writer, connected_ip = await dns_pin.open_pinned_asyncio_connection(
                "race-lab.local",
                port,
                use_tls=True,
                alpn_protocols=["h2", "http/1.1"],
                timeout=5.0,
                tcp_nodelay=True,
                pinned_ips=["127.0.0.1"],
                allow_local_fixture_scope=True,
            )
            try:
                ssl_obj = writer.get_extra_info("ssl_object")
                alpn = ssl_obj.selected_alpn_protocol() if ssl_obj is not None else None
                sock = writer.get_extra_info("socket")
                nodelay = int(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))
                return connected_ip, alpn, nodelay
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            srv.close()
            await srv.wait_closed()

    connected_ip, alpn, nodelay = asyncio.run(_run())
    assert connected_ip == "127.0.0.1"
    assert alpn == "h2"
    assert nodelay != 0


def test_h2_packaging_and_install_script_parity() -> None:
    """Verify h2>=4.1 is wired across pyproject.toml and deploy/arch/install-arch.sh (both venvs + canonical zipapp)."""
    repo_root = Path(__file__).resolve().parents[2]
    pyproject_text = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    install_text = (repo_root / "deploy" / "arch" / "install-arch.sh").read_text(encoding="utf-8")

    assert '"h2>=4.1"' in pyproject_text
    assert 'semgrep slither-analyzer solc-select "h2>=4.1"' in install_text
    assert 'pyjwt cryptography blackboxprotobuf "h2>=4.1"' in install_text
    assert '"${REPO_ROOT}/scripts/build-hb-zipapp.sh" "${HB_TOOLS}/bin/hb"' in install_text
    assert "python -m zipapp" not in install_text

