"""Unit and gateway tests for the host-layer `hb desync` engine and `bb-web-desync` micro-skill.

Covers:
1. Role ACLs (`cartographer`, `web_broad`, `web_deep`, `chainer` allowed; `verifier`, `final_gate`, offline runs denied).
2. Policy enforcement: scope exclusion, RFC1918/metadata IP blocking, WAF freeze, >=15s per-host cooldown, safe-harbor & actor headers, and <=2 probe cap.
3. Local mock HTTP/1.1 (TCP + TLS ALPN `http/1.1`) and HTTP/2 (TLS ALPN `h2`) listeners verifying raw wire framing preservation, timing delta reporting, and SQLite + `flows/*.json.gz` persistence.
4. `WebSurfaceDriver.validate_proof` acceptance of persisted `probe_flow_id` and `control_flow_id`.
5. CLI surface filtering (`web`/`mobile` only) and `recommend_micro_skills` reverse-proxy/CDN detection.
"""

from __future__ import annotations

import asyncio
import datetime
import gzip
import json
import socket
import ssl
from pathlib import Path
from typing import Any

import h2.config
import h2.connection
import h2.events
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from hackbot.cli import build_parser
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation, SessionRecord
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, sha256_text, utc_now_iso
from hackbot.gateway.ops import LIVE_NETWORK_OPS, ROLE_OPS
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime.prompts import WEB_SKILLS
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web import ops as web_ops
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_self_signed_tls_contexts(tmp_path: Path, alpn: list[str]) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"cert_{'_'.join(alpn).replace('/', '_')}.pem"
    key_path = tmp_path / f"key_{'_'.join(alpn).replace('/', '_')}.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server_ctx.set_alpn_protocols(alpn)

    client_ctx = ssl.create_default_context(cafile=str(cert_path))
    client_ctx.set_alpn_protocols(alpn)
    return server_ctx, client_ctx


def _seed_local_gateway(
    cfg: HackbotConfig,
    store: HuntStore,
    *,
    include: list[str] | None = None,
    allow_local: bool = True,
    required_headers: dict[str, str] | None = None,
    clock_fn: Any = None,
    dns_resolver: Any = None,
) -> tuple[str, str, GatewayHandler]:
    inc = include or ["127.0.0.1", "localhost"]
    prog = make_program(
        "prg_desync",
        platform="hackerone",
        handle="acme-h1",
        scope_obj={"include": inc, "exclude": ["admin.example.com"], "blocked_paths": []},
        max_rps=0.8,
        anti_ai_status="allowed",
    )
    prog.required_headers_json = json.dumps(required_headers or {"X-HackerOne-Research": "hb-test"})
    store.upsert_program(prog)
    shared = cfg.work_dir / "tgt_desync" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    tgt = make_target("tgt_desync", prog.program_id, surface_type="web", status="scouting", shared_folder=str(shared))
    store.upsert_target(tgt)
    tid = tgt.target_id
    tok = seed_run(store, run_id="run_deep_1", target_id=tid, role="web_deep")
    store.upsert_session(
        SessionRecord(
            session_id="sess_user_a_1",
            program_id=prog.program_id,
            target_id=tid,
            actor_profile="user_a",
            cookies_json=json.dumps({"sid": "sess_user_a"}),
            headers_json=json.dumps({"X-Actor-Token": "tok-a"}),
            updated_at=utc_now_iso(),
        )
    )
    gw = GatewayHandler(
        store,
        config=cfg,
        allow_local_fixture_scope=allow_local,
        clock=clock_fn,
        dns_resolver=dns_resolver or socket.getaddrinfo,
    )
    return tid, tok, gw


# --------------------------------------------------------------------------- 1. Role ACLs & Offline Gating
def test_desync_role_acls_and_offline_gating(tmp_cfg: HackbotConfig, store: HuntStore, monkeypatch: pytest.MonkeyPatch) -> None:
    assert "desync" in LIVE_NETWORK_OPS
    for allowed_role in ("cartographer", "web_broad", "web_deep", "chainer"):
        assert "desync" in ROLE_OPS[allowed_role]
    for denied_role in ("verifier", "final_gate"):
        assert "desync" not in ROLE_OPS[denied_role]

    _, tid = seed_web_target(store, anti_ai_status="allowed")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    try:
        for i, denied_role in enumerate(("verifier", "final_gate")):
            tok = seed_run(store, run_id=f"run_denied_{i}", target_id=tid, role=denied_role)
            res = gw.handle_rpc({"token": tok, "op": "desync", "url": "http://127.0.0.1:9999/", "mode": "cl-te"})
            assert not res["ok"]
            assert "isn't open to the" in res["error"]

        # Offline web_broad run must be denied by _preflight because desync is in LIVE_NETWORK_OPS
        tok_broad = seed_run(store, run_id="run_broad_off", target_id=tid, role="web_broad")
        monkeypatch.setattr(gw, "_is_live_network_disabled", lambda _run: True)
        res_off = gw.handle_rpc({"token": tok_broad, "op": "desync", "url": "http://127.0.0.1:9999/", "mode": "cl-te"})
        assert not res_off["ok"]
        assert "requires live network access" in res_off["error"]
    finally:
        gw.close()


# --------------------------------------------------------------------------- 2. Scope, SSRF, WAF Freeze, Cooldown
def test_desync_policy_scope_ssrf_waf_and_cooldown(tmp_cfg: HackbotConfig, store: HuntStore) -> None:
    now = [1000.0]

    def private_dns(host: str, port: int, **_: Any) -> list[Any]:
        if host == "meta.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]

    tid, tok, gw = _seed_local_gateway(
        tmp_cfg,
        store,
        include=["app.example.com", "meta.example.com"],
        allow_local=False,
        clock_fn=lambda: now[0],
        dns_resolver=private_dns,
    )

    async def _run() -> None:
        # Out of scope
        res_oos = await gw.handle_rpc_async(
            {"token": tok, "op": "desync", "url": "https://evil.other.com/api", "mode": "cl-te"}
        )
        assert not res_oos["ok"]
        assert "scope denied" in res_oos["error"]

        # Private / metadata IP blocked when allow_local_fixture_scope=False
        res_ssrf = await gw.handle_rpc_async(
            {"token": tok, "op": "desync", "url": "https://meta.example.com/api", "mode": "cl-te"}
        )
        assert not res_ssrf["ok"]
        assert "ssrf denied" in res_ssrf["error"]

        # WAF-frozen host refused
        gw.allow_local_fixture_scope = True
        gw.guard.trigger_waf_freeze("app.example.com")
        res_waf = await gw.handle_rpc_async(
            {"token": tok, "op": "desync", "url": "https://app.example.com/api", "mode": "cl-te"}
        )
        assert not res_waf["ok"]
        assert "waf_frozen" in res_waf["error"]

        # Cooldown enforced (>= 15s per host)
        gw.guard.unfreeze("app.example.com")
        gw._desync_cooldown["app.example.com"] = now[0] - 5.0
        res_cd = await gw.handle_rpc_async(
            {"token": tok, "op": "desync", "url": "https://app.example.com/api", "mode": "cl-te"}
        )
        assert not res_cd["ok"]
        assert res_cd["error"] == "desync_cooldown"
        assert res_cd["retry_after_s"] == pytest.approx(10.0, abs=0.2)

    try:
        asyncio.run(_run())
    finally:
        gw.close()


# --------------------------------------------------------------------------- 3. Mock HTTP/1.1 Listener (CL.TE & TE.CL)
def test_desync_h1_cl_te_and_te_cl_wire_framing_and_validate_proof(tmp_cfg: HackbotConfig, store: HuntStore) -> None:
    received_raw: list[bytes] = []

    async def handle_h1(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=2.0)
            received_raw.append(data)
            low = data.lower()
            has_te = b"transfer-encoding: chunked" in low
            has_cl4 = b"content-length: 4" in low
            has_cl6 = b"content-length: 6" in low
            if has_te and has_cl4:
                # Simulate CL.TE back-end delay waiting for terminating chunk
                await asyncio.sleep(0.35)
                writer.write(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\ntimeout")
            elif has_te and has_cl6:
                # Simulate TE.CL back-end hang waiting for 6th byte
                await asyncio.sleep(2.0)
                return
            else:
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    now = [2000.0]
    tid, tok, gw = _seed_local_gateway(
        tmp_cfg,
        store,
        include=["127.0.0.1"],
        allow_local=True,
        required_headers={"X-Safe-Harbor": "yes"},
        clock_fn=lambda: now[0],
    )

    async def _run() -> None:
        server = await asyncio.start_server(handle_h1, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            # CL.TE probe (also test probe cap: requesting 99 clamps to 2)
            res_clte = await gw.handle_rpc_async(
                {
                    "token": tok,
                    "op": "desync",
                    "url": f"http://127.0.0.1:{port}/submit",
                    "mode": "cl-te",
                    "actor": "user_a",
                    "headers": {"X-Safe-Harbor": "tampered", "X-Custom": "val"},
                    "timeout": 1.2,
                    "probes": 99,
                }
            )
            assert res_clte["ok"] is True
            assert res_clte["mode"] == "cl-te"
            assert res_clte["negotiated_protocol"] == "http/1.1"
            assert len(res_clte["probes"]) == 2  # clamped to MAX_PROBES=2
            assert res_clte["control_status"] == 200
            assert res_clte["probe_status"] == 504
            assert res_clte["timing_delta_ms"] >= 250
            assert any(s.startswith("DESYNC_TIMING_DELTA:cl-te:") for s in res_clte["signals"])
            assert "DESYNC_STATUS_DIFF:200->504" in res_clte["signals"]

            # Verify raw wire bytes preserved exact framing + safe-harbor + actor headers
            assert len(received_raw) == 3  # 1 control + 2 probes
            probe_wire = received_raw[1]
            assert b"Transfer-Encoding: chunked\r\n" in probe_wire
            assert b"Content-Length: 4\r\n" in probe_wire
            assert b"X-Safe-Harbor: yes\r\n" in probe_wire
            assert b"X-Actor-Token: tok-a\r\n" in probe_wire
            assert b"Cookie: sid=sess_user_a\r\n" in probe_wire
            assert probe_wire.endswith(b"\r\n\r\n1\r\nA")

            # Verify immutable flow persistence & WebSurfaceDriver.validate_proof acceptance
            c_obs = store.get_observation(res_clte["control_flow_id"])
            p_obs = store.get_observation(res_clte["probe_flow_id"])
            assert c_obs is not None and p_obs is not None
            assert Path(str(c_obs["flow_file_ref"])).is_file()
            assert Path(str(p_obs["flow_file_ref"])).is_file()
            with gzip.open(Path(str(p_obs["flow_file_ref"])), "rt", encoding="utf-8") as gz:
                p_flow = json.loads(gz.read())
            assert p_flow["desync"]["mode"] == "cl-te"
            assert p_flow["desync"]["negotiated_protocol"] == "http/1.1"
            assert "Transfer-Encoding: chunked" in p_flow["desync"]["wire_request_escaped"]

            # validate_proof must accept control_flow_id + probe_flow_id
            run_row = store.get_run_by_token_hash(__import__("hackbot.core.util", fromlist=["hash_cap_token"]).hash_cap_token(tok))
            cand_id = store.add_candidate(
                target_id=tid,
                reporter=run_row,
                title="CL.TE desync on /submit",
                locations=["http://127.0.0.1/submit"],
                shipped_version="live",
                attacker_story="Timing differential on CL.TE framing.",
                already_checked="",
                new_evidence="",
                chain_of=[],
            )
            cand_row = store.get_candidate(cand_id)
            proof = driver_for("web").validate_proof(
                tmp_cfg,
                store,
                run_row,
                cand_row,
                {
                    "proof_flows": [res_clte["probe_flow_id"]],
                    "control_flows": [res_clte["control_flow_id"]],
                    "severity": "medium",
                    "cvss": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    "cwe": "CWE-444",
                },
            )
            assert proof["cwe"] == "CWE-444"

            # Advance clock past 15s cooldown and run TE.CL timeout probe
            now[0] += 16.0
            res_tecl = await gw.handle_rpc_async(
                {
                    "token": tok,
                    "op": "desync",
                    "url": f"http://127.0.0.1:{port}/submit",
                    "mode": "te-cl",
                    "actor": "user_a",
                    "timeout": 0.4,
                }
            )
            assert res_tecl["ok"] is True
            assert res_tecl["timed_out"] is True
            assert "DESYNC_PROBE_TIMEOUT:te-cl" in res_tecl["signals"]
            tecl_wire = received_raw[-1]
            assert b"Transfer-Encoding: chunked\r\n" in tecl_wire
            assert b"Content-Length: 6\r\n" in tecl_wire
            assert tecl_wire.endswith(b"\r\n\r\n0\r\n\r\n")

    try:
        asyncio.run(_run())
    finally:
        gw.close()


# --------------------------------------------------------------------------- 4. Mock HTTP/2 TLS (ALPN h2) Listener
def test_desync_h2_cl_and_h2_te_over_tls_alpn(tmp_path: Path, tmp_cfg: HackbotConfig, store: HuntStore) -> None:
    server_ctx, client_ctx = _make_self_signed_tls_contexts(tmp_path, ["h2"])
    received_h2: list[tuple[list[tuple[str, str]], bytes]] = []

    async def handle_h2(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        cfg_srv = h2.config.H2Configuration(
            client_side=False,
            header_encoding="utf-8",
            validate_inbound_headers=False,
        )
        conn = h2.connection.H2Connection(config=cfg_srv)
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        await writer.drain()

        streams: dict[int, dict[str, Any]] = {}
        buf = bytearray()
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        preface_done = False
        try:
            while True:
                data = await asyncio.wait_for(reader.read(8192), timeout=2.0)
                if not data:
                    break
                buf.extend(data)
                chunks_to_feed: list[bytes] = []
                if not preface_done:
                    if len(buf) < len(preface):
                        continue
                    chunks_to_feed.append(bytes(buf[: len(preface)]))
                    del buf[: len(preface)]
                    preface_done = True
                while len(buf) >= 9:
                    flen = int.from_bytes(buf[:3], "big")
                    if len(buf) < 9 + flen:
                        break
                    chunks_to_feed.append(bytes(buf[: 9 + flen]))
                    del buf[: 9 + flen]
                for chunk in chunks_to_feed:
                    for ev in conn.receive_data(chunk):
                        if isinstance(ev, h2.events.RequestReceived):
                            streams[ev.stream_id] = {"headers": list(ev.headers), "body": bytearray()}
                            # Simulate a permissive H2 front-end that forwards content-length without validating length
                            if ev.stream_id in conn.streams:
                                conn.streams[ev.stream_id]._expected_content_length = None
                        elif isinstance(ev, h2.events.DataReceived):
                            streams[ev.stream_id]["body"].extend(ev.data)
                            conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        elif isinstance(ev, h2.events.StreamEnded):
                            st = streams[ev.stream_id]
                            hdrs = [(str(k), str(v)) for k, v in st["headers"]]
                            body_b = bytes(st["body"])
                            received_h2.append((hdrs, body_b))
                            hdr_map = {k.lower(): v for k, v in hdrs}
                            if hdr_map.get("content-length") == "10" and len(body_b) == 4:
                                await asyncio.sleep(0.35)
                                conn.send_headers(ev.stream_id, [(":status", "504"), ("content-type", "text/plain")])
                                conn.send_data(ev.stream_id, b"h2cl-delay", end_stream=True)
                            elif hdr_map.get("transfer-encoding") == "chunked":
                                await asyncio.sleep(0.35)
                                conn.reset_stream(ev.stream_id, error_code=1)
                            else:
                                conn.send_headers(ev.stream_id, [(":status", "200"), ("content-type", "text/plain")])
                                conn.send_data(ev.stream_id, b"h2-ok", end_stream=True)
                    out = conn.data_to_send()
                    if out:
                        writer.write(out)
                        await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    now = [3000.0]
    tid, tok, gw = _seed_local_gateway(
        tmp_cfg,
        store,
        include=["127.0.0.1"],
        allow_local=True,
        clock_fn=lambda: now[0],
    )
    gw.desync_ssl_context = client_ctx  # type: ignore[attr-defined]

    async def _run() -> None:
        server = await asyncio.start_server(handle_h2, "127.0.0.1", 0, ssl=server_ctx)
        port = server.sockets[0].getsockname()[1]
        async with server:
            res_h2cl = await gw.handle_rpc_async(
                {
                    "token": tok,
                    "op": "desync",
                    "url": f"https://127.0.0.1:{port}/api",
                    "mode": "h2-cl",
                    "actor": "user_a",
                    "timeout": 1.5,
                }
            )
            assert res_h2cl["ok"] is True
            assert res_h2cl["negotiated_protocol"] == "h2"
            assert res_h2cl["control_status"] == 200
            assert res_h2cl["probe_status"] == 504
            assert res_h2cl["timing_delta_ms"] >= 250
            assert any(s.startswith("DESYNC_TIMING_DELTA:h2-cl:") for s in res_h2cl["signals"])
            assert store.get_observation(res_h2cl["control_flow_id"]) is not None
            assert store.get_observation(res_h2cl["probe_flow_id"]) is not None

            # Verify server received exact mismatched content-length: 10 with 4-byte body
            probe_hdrs, probe_body = received_h2[-1]
            assert ("content-length", "10") in [(k.lower(), v) for k, v in probe_hdrs]
            assert probe_body == b"a=1\n"

            now[0] += 16.0
            res_h2te = await gw.handle_rpc_async(
                {
                    "token": tok,
                    "op": "desync",
                    "url": f"https://127.0.0.1:{port}/api",
                    "mode": "h2-te",
                    "actor": "user_a",
                    "timeout": 1.5,
                }
            )
            assert res_h2te["ok"] is True
            assert res_h2te["negotiated_protocol"] == "h2"
            assert "H2_STREAM_RESET:1" in res_h2te["signals"]
            assert any(s.startswith("DESYNC_TIMING_DELTA:h2-te:") for s in res_h2te["signals"])
            te_hdrs, te_body = received_h2[-1]
            assert ("transfer-encoding", "chunked") in [(k.lower(), v) for k, v in te_hdrs]
            assert te_body == b"1\r\nA"

    try:
        asyncio.run(_run())
    finally:
        gw.close()


# --------------------------------------------------------------------------- 5. CLI Surface Filtering & Micro-Skill
def test_cli_desync_surface_filtering_and_skill_budget() -> None:
    web_parser = build_parser(surface="web")
    args = web_parser.parse_args(["desync", "https://example.com/api", "--mode", "h2-cl", "--actor", "user_a"])
    assert args.cmd == "desync"
    assert args.mode == "h2-cl"
    assert args.actor == "user_a"

    mobile_parser = build_parser(surface="mobile")
    margs = mobile_parser.parse_args(["desync", "https://example.com/api", "--mode", "te-cl"])
    assert margs.cmd == "desync"

    code_parser = build_parser(surface="code")
    with pytest.raises(SystemExit):
        code_parser.parse_args(["desync", "https://example.com/api"])

    skill_path = REPO_ROOT / "skills" / "bb-web-desync" / "SKILL.md"
    assert skill_path.is_file()
    assert len(skill_path.read_text(encoding="utf-8").splitlines()) <= 30
    assert "bb-web-desync" in WEB_SKILLS["web_deep"]


# --------------------------------------------------------------------------- 6. Deterministic recommend_micro_skills
def test_recommend_micro_skills_bb_web_desync_on_reverse_proxy_headers(tmp_path: Path, store: HuntStore) -> None:
    _, tid = seed_web_target(store, anti_ai_status="allowed")
    # Plain response with no reverse-proxy/CDN headers -> no bb-web-desync
    f1 = tmp_path / "f1.json.gz"
    with gzip.open(f1, "wt", encoding="utf-8") as gz:
        json.dump({"response_headers": {"Content-Type": "application/json"}}, gz)
    store.insert_observation(
        Observation(
            flow_id=new_ulid("flow_"),
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="unauth",
            host="app.example.com",
            method="GET",
            path_shape="/api/ping",
            status=200,
            content_type="application/json",
            body_hash=sha256_text("{}"),
            body_len=2,
            flow_file_ref=str(f1),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )
    recs_plain = web_ops.recommend_micro_skills(store, tid)
    assert all(r["skill"] != "bb-web-desync" for r in recs_plain)

    # Response with reverse-proxy/CDN headers -> recommends bb-web-desync
    f2 = tmp_path / "f2.json.gz"
    with gzip.open(f2, "wt", encoding="utf-8") as gz:
        json.dump({"response_headers": {"Via": "1.1 varnish", "Server": "nginx/1.25.3"}}, gz)
    store.insert_observation(
        Observation(
            flow_id=new_ulid("flow_"),
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="unauth",
            host="app.example.com",
            method="GET",
            path_shape="/api/items",
            status=200,
            content_type="application/json",
            body_hash=sha256_text("[]"),
            body_len=2,
            flow_file_ref=str(f2),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )
    recs_proxy = web_ops.recommend_micro_skills(store, tid)
    assert any(r["skill"] == "bb-web-desync" for r in recs_proxy)
