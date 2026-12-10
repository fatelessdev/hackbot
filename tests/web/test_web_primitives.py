"""T3.3 core web offensive & offline decompilation primitives: FK-graft read-back, HTTP/2 race burst,
OOB mock poll, JWT inspect/tamper, Protobuf decode, .js.map + GraphQL AST extract + evidence-index, and
the well-known soft404 filter. All offline / loopback-fake; no live sockets, no real subprocess tools."""

from __future__ import annotations

import asyncio
import base64
import gzip
import json
import math
import resource
import time
from pathlib import Path
from typing import Any, Callable

import pytest
import yaml

from hackbot import cli as hb_cli
from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Observation
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, utc_now_iso
from hackbot.gateway import hostexec
from hackbot.gateway.server import _ASYNC_OPS, GatewayHandler
from hackbot.surfaces.web import js_intel, jwt_proto
from tests.seed import seed_run, seed_web_target


def _public(host: str, port: int, **_: Any) -> list[Any]:
    import socket

    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _mkgw(
    store: HuntStore,
    cfg: HackbotConfig,
    *,
    http: Callable[..., dict[str, Any]] | None = None,
    async_http: Callable[..., Any] | None = None,
    runner: Any | None = None,
    clock_step: float = 5.0,
) -> GatewayHandler:
    tick = [1000.0]

    def clock() -> float:
        tick[0] += clock_step
        return tick[0]

    return GatewayHandler(
        store,
        config=cfg,
        http_transport=http,
        async_http_transport=async_http,
        subprocess_runner=runner,
        clock=clock,
        allow_local_fixture_scope=True,
        dns_resolver=_public,
    )


def _obj(store: HuntStore, tid: str, *, actor: str, field: str, value: str, canary: str) -> None:
    store.insert_actor_object(
        ActorObject(
            obj_id=new_ulid("obj_"),
            target_id=tid,
            actor=actor,
            entity_type="account",
            field_name=field,
            value=value,
            canary_token=canary,
            created_at=utc_now_iso(),
        )
    )


# --------------------------------------------------------------------------- FK-graft
def test_fk_graft_grafts_owner_id_and_reads_back_the_canary(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _prog, tid = seed_web_target(store)
    _obj(store, tid, actor="user_a", field="account_id", value="acct_A", canary="CANARY_A")
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")

    def http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        leaked = "acct_A" in (body or "")
        payload = {"account_id": "acct_A", "secret": "CANARY_A"} if leaked else {"account_id": "acct_B"}
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": json.dumps(payload)}

    gw = _mkgw(store, tmp_cfg, http=http)
    res = gw.handle_rpc(
        {
            "token": tok,
            "op": "sweep",
            "mode": "fk-graft",
            "url": "https://api.example.com/v1/accounts",
            "method": "POST",
            "body": {"account_id": "acct_B", "note": "x"},
            "actor_owner": "user_a",
            "actor_probe": "user_b",
        }
    )
    assert res["ok"] is True
    assert {"field": "account_id", "from": "acct_B", "to": "acct_A"} in res["grafted_fields"]
    assert res["canary_leak"] is True
    assert res["cross_tenant_write"] is True
    assert any(str(s).startswith("CANARY_LEAK:user_a") for s in res["canary_signals"])


# --------------------------------------------------------------------------- race burst
def test_race_burst_is_within_the_window_and_then_cools_down(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    calls = [0]

    async def async_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        calls[0] += 1
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": "ok"}

    gw = _mkgw(store, tmp_cfg, async_http=async_http)
    res = gw.handle_rpc({"token": tok, "op": "race", "url": "https://api.example.com/redeem", "method": "POST", "count": 8})
    assert res["ok"] is True
    assert res["count"] == 8 and calls[0] == 8
    assert res["within_window"] is True and res["burst_spread_ms"] < 25
    assert res["success_count"] == 8

    # A second immediate burst to the same host is refused by the >= 15s cooldown.
    res2 = gw.handle_rpc({"token": tok, "op": "race", "url": "https://api.example.com/redeem", "method": "POST", "count": 4})
    assert res2["ok"] is False and res2["error"] == "race_cooldown" and res2["retry_after_s"] > 0


# --------------------------------------------------------------------------- OOB
def _write_fake_interactsh(bin_path: Path, registered_domain: str = "dcb317ts9rg8mbcav6sg346ij5xxt14aj.oast.fun") -> Path:
    script = (
        "#!/usr/bin/env python3\n"
        "import json, signal, sys, time\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "psf = args[args.index('-psf') + 1] if '-psf' in args else ''\n"
        "out = args[args.index('-o') + 1] if '-o' in args else ''\n"
        f"dom = {registered_domain!r}\n"
        "uid = dom.split('.', 1)[0]\n"
        "if psf:\n"
        "    Path(psf).write_text(dom + '\\n', encoding='utf-8')\n"
        "if out:\n"
        "    # Emit bare-domain startup DNS noise just like real interactsh-client v1.4.1\n"
        "    with open(out, 'a', encoding='utf-8') as fh:\n"
        "        fh.write(json.dumps({'protocol': 'dns', 'unique-id': uid, 'full-id': uid, 'remote-address': '198.51.100.1', 'raw-request': f'A? {dom}'}) + '\\n')\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
        "while True:\n"
        "    time.sleep(0.1)\n"
    )
    bin_path.write_text(script, encoding="utf-8")
    bin_path.chmod(0o755)
    return bin_path


def test_oob_allocates_a_canary_and_polls_new_interactions_once(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")

    # 1. Missing binary fails loudly (NEVER fabricates an unregistered .oast.fun host!)
    tmp_cfg.interactsh_bin = str(tmp_path / "missing-interactsh-client")
    gw_missing = _mkgw(store, tmp_cfg)
    try:
        err = gw_missing.handle_rpc({"token": tok, "op": "oob_new", "label": "pdf-export"})
        assert err["ok"] is False and err["daemon_alive"] is False
        assert "oob_daemon_unavailable" in err["error"]
    finally:
        gw_missing.close()

    # 2. Live interactsh-client lifecycle: allocates unique sub-labels over one daemon, filters startup
    #    bare-domain noise, isolates probes, matches sub-subdomain exfil, and fails loudly if daemon dies.
    fake_bin = _write_fake_interactsh(tmp_path / "fake-interactsh-client")
    tmp_cfg.interactsh_bin = str(fake_bin)
    gw = _mkgw(store, tmp_cfg)
    try:
        allocated = gw.handle_rpc({"token": tok, "op": "oob_new", "label": "pdf-export"})
        assert allocated["ok"] is True and allocated["daemon_alive"] is True
        probe_id = allocated["probe_id"]
        canary1 = allocated["canary_host"]
        assert canary1.endswith(".dcb317ts9rg8mbcav6sg346ij5xxt14aj.oast.fun")
        assert allocated["canary_https_url"] == f"https://{canary1}"
        assert "--noproxy" not in allocated["hint"]

        allocated2 = gw.handle_rpc({"token": tok, "op": "oob_new", "label": "webhook"})
        assert allocated2["ok"] is True
        probe_id_2 = allocated2["probe_id"]
        canary2 = allocated2["canary_host"]
        assert canary2 != canary1

        # Bare-domain startup DNS noise must NEVER leak into probe hits
        initial = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": probe_id})
        assert initial["ok"] is True and initial["daemon_alive"] is True and initial["hits"] == []

        sub1 = canary1.split(".", 1)[0]
        uid = "dcb317ts9rg8mbcav6sg346ij5xxt14aj"
        interactions = gw._oob_manager.interactions_file
        assert interactions is not None and interactions.name.startswith("interactions-sess_")
        with interactions.open("a", encoding="utf-8") as fh:
            # Exact hit for probe 1
            fh.write(
                json.dumps(
                    {
                        "protocol": "http",
                        "unique-id": uid,
                        "full-id": f"{sub1}.{uid}",
                        "remote-address": "203.0.113.9",
                        "raw-request": f"GET /ssrf HTTP/1.1\r\nHost: {canary1}\r\n\r\n",
                    }
                )
                + "\n"
            )
            # Sub-subdomain DNS exfil hit for probe 1
            fh.write(
                json.dumps(
                    {
                        "protocol": "dns",
                        "unique-id": uid,
                        "full-id": f"exfil-token.{sub1}.{uid}",
                        "remote-address": "203.0.113.10",
                        "raw-request": f"A? exfil-token.{canary1}",
                    }
                )
                + "\n"
            )

        polled = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": probe_id})
        assert polled["ok"] is True and polled["new"] == 2 and len(polled["hits"]) == 2
        assert {h["protocol"] for h in polled["hits"]} == {"http", "dns"}

        # Probe 2 stays completely isolated (0 cross-contaminated hits)
        polled2 = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": probe_id_2})
        assert polled2["ok"] is True and polled2["new"] == 0 and polled2["hits"] == []

        again = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": probe_id})
        assert again["ok"] is True and again["new"] == 0 and len(again["hits"]) == 2  # de-duped, still surfaced

        # If daemon dies, an active hunter's oob_poll fails loudly instead of silently pretending (store_cache
        # reads are for offline review roles only); persisted hits stay attached to the error.
        gw._oob_manager.stop()
        cached = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": probe_id})
        assert cached["ok"] is False and cached["daemon_alive"] is False
        assert "oob_daemon_not_running" in cached["error"] and len(cached["hits"]) == 2

        dead = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": probe_id_2})
        assert dead["ok"] is False and dead["daemon_alive"] is False
        assert "oob_daemon_not_running" in dead["error"]
    finally:
        gw.close()


# --------------------------------------------------------------------------- JWT
def _jwt(header: dict[str, Any], payload: dict[str, Any], sig: str = "sig") -> str:
    def seg(o: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).rstrip(b"=").decode()

    return f"{seg(header)}.{seg(payload)}.{sig}"


def test_jwt_inspect_flags_and_tamper_variants(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    gw = _mkgw(store, tmp_cfg)
    token = _jwt({"alg": "RS256", "kid": "k1", "typ": "JWT"}, {"sub": "u1", "role": "user"})

    ins = gw.handle_rpc({"token": tok, "op": "jwt", "action": "inspect", "jwt": token})
    assert ins["ok"] is True
    assert "ASYMMETRIC_CONFUSABLE" in ins["flags"] and "HAS_KID" in ins["flags"]

    notes_dir = gw.notes_path(tid, "web_deep")
    notes_dir.mkdir(parents=True, exist_ok=True)
    pub = notes_dir / "pub.pem"
    pub.write_bytes(b"-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n")
    tam = gw.handle_rpc(
        {"token": tok, "op": "jwt", "action": "tamper", "jwt": token, "mode": "all", "claims": {"role": "admin"}, "pubkey_file": str(pub)}
    )
    assert tam["ok"] is True
    assert tam["variants"]["alg_none"]["token"].endswith(".")
    assert "hs256" in tam["variants"]
    # The alg:none + admin claim decodes back to the injected role.
    claim_payload = tam["variants"]["claim"]["token"].split(".")[1]
    decoded = json.loads(base64.urlsafe_b64decode(claim_payload + "=" * (-len(claim_payload) % 4)))
    assert decoded["role"] == "admin"
    assert "jku" not in tam["variants"]
    assert any("hb oob new" in w for w in tam["warnings"])


def test_jwt_jku_uses_registered_oob_canary_and_has_no_unregistered_fallback(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    gw = _mkgw(store, tmp_cfg)
    token = _jwt({"alg": "RS256", "jku": "https://target.example.com/jwks.json", "typ": "JWT"}, {"sub": "u1"})

    # Without any registered OOB probe or --jku-url, jku tamper fails loudly instead of inventing CANARY.oast.fun
    missing = gw.handle_rpc({"token": tok, "op": "jwt", "action": "tamper", "jwt": token, "mode": "jku"})
    assert missing["ok"] is False
    assert any("hb oob new" in w for w in missing["warnings"])

    # Once a live OOB probe is registered in SQLite, jwt tamper resolves its canary_host automatically
    store.add_oob_probe(
        target_id=tid,
        run_id="run_wb",
        label="jwt-jku",
        canary_host="p123456abcdef.dcb3bp8ib7grueiph460s1fjmtbbm6h8w.oast.me",
    )
    resolved = gw.handle_rpc({"token": tok, "op": "jwt", "action": "tamper", "jwt": token, "mode": "jku"})
    assert resolved["ok"] is True
    assert resolved["variants"]["jku"]["jku_url"] == "https://p123456abcdef.dcb3bp8ib7grueiph460s1fjmtbbm6h8w.oast.me/jwks.json"
    jku_hdr = json.loads(
        base64.urlsafe_b64decode(
            resolved["variants"]["jku"]["token"].split(".")[0] + "=" * (-len(resolved["variants"]["jku"]["token"].split(".")[0]) % 4)
        )
    )
    assert jku_hdr["jku"] == "https://p123456abcdef.dcb3bp8ib7grueiph460s1fjmtbbm6h8w.oast.me/jwks.json"


# --------------------------------------------------------------------------- Protobuf
def test_proto_decode_recovers_fields_without_a_schema(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    pytest.importorskip("blackboxprotobuf")
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    gw = _mkgw(store, tmp_cfg)
    # Protobuf wire bytes for field #1 (varint) = 150.
    res = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": "089601"})
    assert res["ok"] is True
    assert str(res["decoded"]["1"]) == "150"
    assert res["grpc_web_framed"] is False


def test_proto_encode_decode_roundtrip_and_bytes_conversion(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    pytest.importorskip("blackboxprotobuf")
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    gw = _mkgw(store, tmp_cfg)

    # field 1 = varint 150, field 2 = bytes b"hello", field 3 = raw non-UTF8 bytes b"\xff\x00\xab"
    raw_hex = "089601120568656c6c6f1a03ff00ab"
    dec = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": raw_hex})
    assert dec["ok"] is True
    assert dec["decoded"]["1"] == 150
    assert dec["decoded"]["2"] == "68656c6c6f"
    assert dec["decoded"]["3"] == "ff00ab"

    # Re-encode directly from decoded output + typedef (hex bytes -> raw bytes round-trip)
    enc = gw.handle_rpc(
        {
            "token": tok,
            "op": "proto",
            "action": "encode",
            "message": dec["decoded"],
            "typedef": dec["typedef"],
        }
    )
    assert enc["ok"] is True
    assert enc["hex"] == raw_hex
    assert enc["grpc_web_framed"] is False
    assert enc["gzip_compressed"] is False
    assert enc["grpc_web_text"] is False

    # Also accepts JSON strings and typedef entries without explicit "name"
    enc_tampered = gw.handle_rpc(
        {
            "token": tok,
            "op": "proto",
            "action": "encode",
            "message": json.dumps({"1": 999, "2": "admin"}),
            "typedef": json.dumps({"1": {"type": "int"}, "2": {"type": "bytes"}}),
            "grpc_web": True,
        }
    )
    assert enc_tampered["ok"] is True
    assert enc_tampered["grpc_web_framed"] is True
    dec_tampered = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": enc_tampered["hex"]})
    assert dec_tampered["ok"] is True
    assert dec_tampered["grpc_web_framed"] is True
    assert dec_tampered["decoded"]["1"] == 999
    assert bytes.fromhex(dec_tampered["decoded"]["2"]) == b"admin"


def test_proto_grpc_web_text_flow_parts_and_concatenated_chunks(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    pytest.importorskip("blackboxprotobuf")
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    gw = _mkgw(store, tmp_cfg)

    # Request frame: field 1 = 42 (08 2a) -> 5-byte header + 2 bytes = 7 bytes (base64 ends with ==)
    req_msg = bytes.fromhex("082a")
    req_frame = b"\x00" + len(req_msg).to_bytes(4, "big") + req_msg
    req_b64 = base64.b64encode(req_frame).decode("ascii")
    assert req_b64.endswith("==")

    # Response: data frame (field 1 = 150) + trailer frame (0x80) as two concatenated padded base64 chunks
    resp_msg = bytes.fromhex("089601")
    resp_data_frame = b"\x00" + len(resp_msg).to_bytes(4, "big") + resp_msg
    trailer_bytes = b"grpc-status: 0\r\ngrpc-message: ok\r\n"
    resp_trailer_frame = b"\x80" + len(trailer_bytes).to_bytes(4, "big") + trailer_bytes
    resp_b64 = base64.b64encode(resp_data_frame).decode("ascii") + base64.b64encode(resp_trailer_frame).decode("ascii")
    assert "=" in resp_b64.rstrip("=")

    flow_id = new_ulid("flow_")
    fpath = tmp_path / f"{flow_id}.json.gz"
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        gz.write(
            json.dumps(
                {
                    "actor": "user_a",
                    "via": "web_proxy",
                    "url": "https://target.example.com/pkg.Svc/GetUser",
                    "method": "POST",
                    "status": 200,
                    "content_type": "application/grpc-web-text",
                    "request_headers": {"Content-Type": "application/grpc-web-text"},
                    "request_body": req_b64,
                    "response_headers": {"Content-Type": "application/grpc-web-text"},
                    "response_body": resp_b64,
                }
            )
        )
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            target_id=tid,
            actor_profile="user_a",
            ts=utc_now_iso(),
            method="POST",
            host="target.example.com",
            path_shape="/pkg.Svc/GetUser",
            status=200,
            content_type="application/grpc-web-text",
            body_hash="proto_h1",
            body_len=len(resp_b64),
            flow_file_ref=str(fpath),
            scope_status="in_scope",
        )
    )

    # Default auto selects request_body when both carry grpc-web-text
    dec_auto = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": flow_id})
    assert dec_auto["ok"] is True
    assert dec_auto["decoded"]["1"] == 42
    assert dec_auto["grpc_web_framed"] is True
    assert dec_auto["grpc_web_text"] is True

    # Explicit part="response" decodes response_body + concatenated base64 trailer chunk
    dec_resp = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": flow_id, "part": "response"})
    assert dec_resp["ok"] is True
    assert dec_resp["decoded"]["1"] == 150
    assert dec_resp["grpc_web_framed"] is True
    assert dec_resp["grpc_web_text"] is True
    assert dec_resp["trailers"] == {"grpc-status": "0", "grpc-message": "ok"}

    # Inline concatenated grpc-web-text string works with and without grpc_web_text flag
    dec_inline = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": resp_b64, "grpc_web_text": True})
    assert dec_inline["ok"] is True
    assert dec_inline["decoded"]["1"] == 150
    assert dec_inline["trailers"]["grpc-status"] == "0"


def test_proto_gzip_frames_multiframe_trailers_and_size_cap(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("blackboxprotobuf")
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    gw = _mkgw(store, tmp_cfg)

    # Encode with --gzip and --grpc-web-text, then decode back
    enc_gz = gw.handle_rpc(
        {
            "token": tok,
            "op": "proto",
            "action": "encode",
            "message": {"1": 777},
            "typedef": {"1": {"type": "int"}},
            "gzip": True,
            "grpc_web_text": True,
        }
    )
    assert enc_gz["ok"] is True
    assert enc_gz["grpc_web_framed"] is True
    assert enc_gz["gzip_compressed"] is True
    assert enc_gz["grpc_web_text"] is True
    assert bytes.fromhex(enc_gz["hex"])[0] == 0x01

    dec_gz = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": enc_gz["base64"], "grpc_web_text": True})
    assert dec_gz["ok"] is True
    assert dec_gz["decoded"]["1"] == 777
    assert dec_gz["grpc_web_framed"] is True
    assert dec_gz["gzip_compressed"] is True

    # Multi-frame payload: uncompressed frame 1 + gzip-compressed frame 2 + 0x80 trailer frame
    f1_body = bytes.fromhex("0801")
    f2_body = gzip.compress(bytes.fromhex("0802"))
    tr_body = b"grpc-status: 0\r\nx-custom: trace-1\r\n"
    multi = (
        b"\x00" + len(f1_body).to_bytes(4, "big") + f1_body
        + b"\x01" + len(f2_body).to_bytes(4, "big") + f2_body
        + b"\x80" + len(tr_body).to_bytes(4, "big") + tr_body
    )
    dec_multi = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": multi.hex()})
    assert dec_multi["ok"] is True
    assert dec_multi["grpc_web_framed"] is True
    assert dec_multi["gzip_compressed"] is True
    assert len(dec_multi["frames"]) == 2
    assert dec_multi["frames"][0]["decoded"]["1"] == 1
    assert dec_multi["frames"][1]["decoded"]["1"] == 2
    assert dec_multi["trailers"] == {"grpc-status": "0", "x-custom": "trace-1"}

    # Bounded gzip decompression cap rejects oversized decompressed frames
    monkeypatch.setattr(jwt_proto, "_MAX_GZIP_DECOMPRESSED_BYTES", 64)
    bomb_body = gzip.compress(b"A" * 256)
    bomb_frame = b"\x01" + len(bomb_body).to_bytes(4, "big") + bomb_body
    bomb_res = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": bomb_frame.hex()})
    assert bomb_res["ok"] is False
    assert "max decompressed size" in bomb_res["error"]


def test_proto_raw_fallback_when_prefix_matches_flag_without_valid_frame_length(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    pytest.importorskip("blackboxprotobuf")
    # Frame header starts with 0x00, claims length 0x99 (exceeds buffer) -> _parse_grpc_web_frames returns None
    bad_framed = b"\x00\x00\x00\x00\x99\x08\x96\x01"
    assert jwt_proto._parse_grpc_web_frames(bad_framed) is None
    # Short 3-byte payload starting with 0x01 cannot be a 5-byte frame -> returns None cleanly
    assert jwt_proto._parse_grpc_web_frames(b"\x01\x02\x03") is None

    # If raw decode is invoked on a non-framed protobuf payload, it decodes cleanly with grpc_web_framed=False
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    gw = _mkgw(store, tmp_cfg)
    # 0x00-prefixed invalid frame length falls through cleanly to raw decoder (returns structured error on invalid wire)
    res = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": bad_framed.hex()})
    assert res["ok"] is False
    assert "protobuf decode failed" in res["error"]


def test_proto_readonly_roles_reject_encode_and_allow_decode(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    pytest.importorskip("blackboxprotobuf")
    _prog, tid = seed_web_target(store)
    gw = _mkgw(store, tmp_cfg)

    for role in ("verifier", "final_gate"):
        tok = seed_run(store, run_id=f"run_{role}", target_id=tid, role=role)
        enc = gw.handle_rpc(
            {
                "token": tok,
                "op": "proto",
                "action": "encode",
                "message": {"1": 150},
                "typedef": {"1": {"type": "int"}},
            }
        )
        assert enc["ok"] is False
        assert "read-only" in enc["error"]

        dec = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": "089601"})
        assert dec["ok"] is True
        assert dec["decoded"]["1"] == 150


def test_proto_cli_parser_supports_decode_flags_and_encode() -> None:
    parser = hb_cli.build_parser()
    ns_dec = parser.parse_args(["proto", "decode", "flow_123", "--part", "response", "--grpc-web-text"])
    assert ns_dec.cmd == "proto"
    assert ns_dec.sub == "decode"
    assert ns_dec.data == "flow_123"
    assert ns_dec.part == "response"
    assert ns_dec.grpc_web_text is True

    ns_enc = parser.parse_args(
        [
            "proto",
            "encode",
            "--message-json",
            '{"1": 150}',
            "--typedef-json",
            '{"1": {"type": "int"}}',
            "--grpc-web",
            "--gzip",
            "--grpc-web-text",
        ]
    )
    assert ns_enc.cmd == "proto"
    assert ns_enc.sub == "encode"
    assert ns_enc.message_json == '{"1": 150}'
    assert ns_enc.typedef_json == '{"1": {"type": "int"}}'
    assert ns_enc.grpc_web is True
    assert ns_enc.gzip is True
    assert ns_enc.grpc_web_text is True


# --------------------------------------------------------------------------- JS pure helpers
def test_sourcemap_unpack_and_graphql_reconstruct_are_pure(tmp_path: Path) -> None:
    out = tmp_path / "out"
    smap = json.dumps(
        {"version": 3, "sources": ["webpack:///src/App.tsx", "../../../../etc/evil.ts"], "sourcesContent": ["export const x = 1;", "bad"]}
    )
    written = js_intel.unpack_sourcemap(smap, out)
    assert len(written) == 2
    assert (out / "src/App.tsx").read_text() == "export const x = 1;"
    assert not any(".." in Path(w).parts for w in written)  # traversal stripped

    ops = js_intel.reconstruct_graphql('const q = gql`query GetUser { user { id email } }`; mutation Pay { pay { ok } }')
    names = {(o["type"], o["name"]) for o in ops}
    assert ("query", "GetUser") in names and ("mutation", "Pay") in names


# --------------------------------------------------------------------------- JS decompile + extract (fake tools)
def _dummy_tool(tmp_path: Path, name: str) -> str:
    p = tmp_path / name
    p.write_text("#!/bin/sh\n")
    p.chmod(0o755)
    return str(p)


def test_js_decompile_unpacks_maps_and_extract_builds_evidence_index(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    shared = Path(store.get_target(tid)["shared_folder"])
    jsdir = shared / "js"
    jsdir.mkdir(parents=True, exist_ok=True)
    (jsdir / "app.js").write_text('const q = gql`query GetMe { me { id } }`; fetch("/api/v2/users");', encoding="utf-8")
    (jsdir / "app.js.map").write_text(
        json.dumps({"version": 3, "sources": ["webpack:///src/secret.ts"], "sourcesContent": ["const token='x';"]}), encoding="utf-8"
    )

    # jsluice is "available" (dummy bin) and served by the injected runner; ast-grep/wakaru stay absent -> unknowns[].
    tmp_cfg.jsluice_bin = _dummy_tool(tmp_path, "jsluice")
    tmp_cfg.ast_grep_bin = "/nonexistent/ast-grep"
    tmp_cfg.wakaru_bin = "/nonexistent/wakaru"

    async def runner(argv: list[str], *, env: dict[str, str], timeout_s: float, on_stdout_line: Any = None) -> hostexec.ProcResult:
        if tmp_cfg.jsluice_bin in argv and "urls" in argv:
            return hostexec.ProcResult(0, b'{"url":"/api/v2/users"}\n', b"")
        return hostexec.ProcResult(0, b"", b"")

    gw = _mkgw(store, tmp_cfg, runner=runner)

    dec = gw.handle_rpc({"token": tok, "op": "js_decompile", "path": None})
    assert dec["ok"] is True
    assert dec["sourcemaps_unpacked"] and dec["sourcemaps_unpacked"][0]["sources_written"] == 1
    assert any("wakaru" in u for u in dec["unknowns"])
    assert (jsdir / "decompiled" / "app-src" / "src/secret.ts").is_file()

    ext = gw.handle_rpc({"token": tok, "op": "js_extract", "path": None, "diff_prev": False})
    assert ext["ok"] is True
    assert ("query", "GetMe") in {(o["type"], o["name"]) for o in ext["graphql_ops"]}
    assert ext["summary"]["routes"] >= 1
    assert any("ast-grep" in u for u in ext["unknowns"])
    idx = json.loads((shared / "evidence-index.json").read_text())
    assert "query GetMe" in idx["graphql_ops"] and "/api/v2/users" in idx["routes"]


def _extract_tool_argv(wrapped: list[str]) -> list[str]:
    """Return the inner tool argv after `bwrap ... --`."""
    idx = wrapped.index("--")
    return wrapped[idx + 1 :]


def test_js_extract_batches_jsluice_with_bounded_concurrency_and_filename_fallback(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    shared = Path(store.get_target(tid)["shared_folder"])
    jsdir = shared / "js"
    jsdir.mkdir(parents=True, exist_ok=True)
    for i in range(120):
        (jsdir / f"chunk_{i:03d}.js").write_text(f'fetch("/api/v1/item/{i}");\n', encoding="utf-8")

    tmp_cfg.jsluice_bin = _dummy_tool(tmp_path, "jsluice")
    tmp_cfg.ast_grep_bin = "/nonexistent/ast-grep"

    url_chunk_sizes: list[int] = []
    secret_chunk_sizes: list[int] = []
    in_flight = 0
    max_in_flight = 0

    async def runner(argv: list[str], *, env: dict[str, str], timeout_s: float, on_stdout_line: Any = None) -> hostexec.ProcResult:
        nonlocal in_flight, max_in_flight
        # Verify base directory is mounted read-only rather than per-file binds.
        assert "--ro-bind-try" in argv and str(jsdir) in argv
        tool_argv = _extract_tool_argv(argv)
        assert tool_argv[0] == tmp_cfg.jsluice_bin
        mode = tool_argv[1]
        assert tool_argv[2:4] == ["-c", str(js_intel._JSLUICE_INNER_CONCURRENCY)]
        paths = tool_argv[4:]
        assert 1 <= len(paths) <= js_intel._JSLUICE_BATCH_SIZE

        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        try:
            await asyncio.sleep(0.01)
            if mode == "urls":
                url_chunk_sizes.append(len(paths))
                lines = [json.dumps({"url": f"/api/v1/batch/{len(url_chunk_sizes)}"})]
                return hostexec.ProcResult(0, ("\n".join(lines) + "\n").encode(), b"")
            assert mode == "secrets"
            secret_chunk_sizes.append(len(paths))
            lines = [
                json.dumps({"kind": "aws_key", "filename": paths[-1]}),
                json.dumps({"kind": "generic_token"}),  # no filename -> fallback to chunk[0].name
            ]
            return hostexec.ProcResult(0, ("\n".join(lines) + "\n").encode(), b"")
        finally:
            in_flight -= 1

    gw = _mkgw(store, tmp_cfg, runner=runner)
    res = asyncio.run(gw.handle_rpc_async({"token": tok, "op": "js_extract", "path": None}))
    assert res["ok"] is True
    assert res["summary"]["files_scanned"] == 120
    assert sorted(url_chunk_sizes) == [20, 50, 50]
    assert sorted(secret_chunk_sizes) == [20, 50, 50]
    assert 2 <= max_in_flight <= 4
    assert res["summary"]["secrets"] == 6  # 2 per chunk * 3 chunks
    # Verify dead single-file _jsluice helper is deleted and secrets strip full host paths to basename.
    assert not hasattr(js_intel, "_jsluice")
    assert js_intel._secret_entry({"kind": "aws_key", "filename": "/home/host/work/js/chunk_049.js"}, "fallback.js") == {
        "file": "chunk_049.js",
        "kind": "aws_key",
    }
    assert js_intel._secret_entry({"kind": "generic_token"}, "chunk_000.js") == {
        "file": "chunk_000.js",
        "kind": "generic_token",
    }


def test_js_extract_single_pass_ast_grep_rules_and_error_fallbacks(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    from hackbot.surfaces.web import spa_analyzer

    # Legacy inline-rule shims are replaced outright by the bundled ast-grep rule pack (`AGENTS.md §2`).
    assert not hasattr(js_intel, "_SINK_INLINE_RULES_YAML")
    assert not hasattr(js_intel, "_SINK_PATTERNS")
    assert spa_analyzer.AST_GREP_CONFIG_PATH.is_file()
    rule_docs: list[dict[str, Any]] = []
    for rf in sorted((spa_analyzer.AST_GREP_RULES_DIR / "rules").glob("*.yml")):
        for doc in yaml.safe_load_all(rf.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("id"):
                rule_docs.append(doc)
    ids = [str(d["id"]) for d in rule_docs]
    assert len(ids) == len(set(ids))
    assert len(rule_docs) >= 15

    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    shared = Path(store.get_target(tid)["shared_folder"])
    jsdir = shared / "js"
    jsdir.mkdir(parents=True, exist_ok=True)
    (jsdir / "a.js").write_text("eval(x); el.innerHTML = y;", encoding="utf-8")
    (jsdir / "b.tsx").write_text("const d = { dangerouslySetInnerHTML: { __html: x } };", encoding="utf-8")

    tmp_cfg.jsluice_bin = "/nonexistent/jsluice"
    tmp_cfg.ast_grep_bin = _dummy_tool(tmp_path, "ast-grep")

    ast_calls: list[list[str]] = []

    async def ok_runner(argv: list[str], *, env: dict[str, str], timeout_s: float, on_stdout_line: Any = None) -> hostexec.ProcResult:
        tool_argv = _extract_tool_argv(argv)
        ast_calls.append(tool_argv)
        payload = [
            {"ruleId": "postmessage-wildcard-send", "file": str(jsdir / "b.tsx"), "range": {"start": {"line": 0}}},
            {"ruleId": "dom-xss-eval", "file": str(jsdir / "a.js"), "range": {"start": {"line": 0}}},
            {"ruleId": "dom-xss-eval", "file": str(jsdir / "b.tsx"), "range": {"start": {"line": 0}}},
            {"ruleId": "dom-xss-dangerously-set-inner-html", "file": str(jsdir / "b.tsx"), "range": {"start": {"line": 0}}},
        ]
        return hostexec.ProcResult(0, json.dumps(payload).encode(), b"")

    gw = _mkgw(store, tmp_cfg, runner=ok_runner)
    res = asyncio.run(gw.handle_rpc_async({"token": tok, "op": "js_extract"}))
    assert res["ok"] is True
    assert len(ast_calls) == 1
    assert ast_calls[0] == [
        tmp_cfg.ast_grep_bin,
        "scan",
        "--config",
        str(spa_analyzer.AST_GREP_CONFIG_PATH),
        "--json",
        str(jsdir),
    ]
    by_sink = {s["sink"]: s["count"] for s in res["summary"]["sinks"]}
    assert by_sink["dangerouslySetInnerHTML"] == 1
    assert by_sink["eval"] == 2
    assert by_sink["postmessage_send"] == 1
    assert by_sink["innerHTML_assign"] == 1

    # Non-zero exit code -> records unknown and falls back cleanly to pure-Python static sink scan
    async def nonzero_runner(argv: list[str], *, env: dict[str, str], timeout_s: float, on_stdout_line: Any = None) -> hostexec.ProcResult:
        return hostexec.ProcResult(2, b'[{"ruleId": "dom-xss-eval"}]', b"parse error")

    gw_err = _mkgw(store, tmp_cfg, runner=nonzero_runner)
    res_err = asyncio.run(gw_err.handle_rpc_async({"token": tok, "op": "js_extract"}))
    assert res_err["ok"] is True
    assert any("ast-grep scan failed (rc=2)" in u for u in res_err["unknowns"])
    err_sinks = {s["sink"] for s in res_err["summary"]["sinks"]}
    assert {"eval", "innerHTML_assign", "dangerouslySetInnerHTML"}.issubset(err_sinks)

    # Non-JSON stdout -> records unknown and falls back cleanly to pure-Python static sink scan
    async def bad_json_runner(argv: list[str], *, env: dict[str, str], timeout_s: float, on_stdout_line: Any = None) -> hostexec.ProcResult:
        return hostexec.ProcResult(0, b"not valid json at all", b"")

    gw_bad = _mkgw(store, tmp_cfg, runner=bad_json_runner)
    res_bad = asyncio.run(gw_bad.handle_rpc_async({"token": tok, "op": "js_extract"}))
    assert res_bad["ok"] is True
    assert any("non-JSON" in u for u in res_bad["unknowns"])
    bad_sinks = {s["sink"] for s in res_bad["summary"]["sinks"]}
    assert {"eval", "innerHTML_assign", "dangerouslySetInnerHTML"}.issubset(bad_sinks)


def test_js_extract_async_and_sync_dispatch_avoid_sync_worker_on_async_path(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hackbot.gateway.ops import _NETWORK_SYNC_OPS

    assert "js_extract" in _ASYNC_OPS
    assert "js_extract" not in _NETWORK_SYNC_OPS
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    shared = Path(store.get_target(tid)["shared_folder"])
    jsdir = shared / "js"
    jsdir.mkdir(parents=True, exist_ok=True)
    (jsdir / "main.js").write_text('const q = `query Ping { ping }`; fetch("/api/v1/ping");', encoding="utf-8")

    tmp_cfg.jsluice_bin = _dummy_tool(tmp_path, "jsluice")
    tmp_cfg.ast_grep_bin = _dummy_tool(tmp_path, "ast-grep")

    async def runner(argv: list[str], *, env: dict[str, str], timeout_s: float, on_stdout_line: Any = None) -> hostexec.ProcResult:
        tool_argv = _extract_tool_argv(argv)
        if tool_argv[0] == tmp_cfg.jsluice_bin and tool_argv[1] == "urls":
            return hostexec.ProcResult(0, b'{"url":"/api/v1/ping"}\n', b"")
        if tool_argv[0] == tmp_cfg.ast_grep_bin:
            return hostexec.ProcResult(0, b'[{"ruleId":"dom-xss-eval"}]', b"")
        return hostexec.ProcResult(0, b"", b"")

    gw = _mkgw(store, tmp_cfg, runner=runner)

    # Guard: _dispatch_sync must never be called for js_extract.
    def _fail_sync(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("js_extract must not route through _dispatch_sync / _fast_worker / _network_worker")

    monkeypatch.setattr(gw, "_dispatch_sync", _fail_sync)

    res_async = asyncio.run(gw.handle_rpc_async({"token": tok, "op": "js_extract"}))
    res_sync = gw.handle_rpc({"token": tok, "op": "js_extract"})

    assert res_async["ok"] is True and res_sync["ok"] is True
    assert res_async["summary"] == res_sync["summary"]
    assert res_async["summary"]["routes"] == 1
    assert res_async["summary"]["sinks"] == [{"sink": "eval", "count": 1}]
    assert res_async["summary"]["graphql_ops"] == 1


def test_js_extract_400_file_benchmark_spawn_count_and_latency(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_deep")
    shared = Path(store.get_target(tid)["shared_folder"])
    jsdir = shared / "js"
    jsdir.mkdir(parents=True, exist_ok=True)
    n_files = 400
    for i in range(n_files):
        (jsdir / f"bundle_{i:03d}.js").write_text(f'fetch("/api/v2/r/{i}");\n', encoding="utf-8")

    tmp_cfg.jsluice_bin = _dummy_tool(tmp_path, "jsluice")
    tmp_cfg.ast_grep_bin = _dummy_tool(tmp_path, "ast-grep")

    spawns = {"jsluice_urls": 0, "jsluice_secrets": 0, "ast_grep": 0}

    async def runner(argv: list[str], *, env: dict[str, str], timeout_s: float, on_stdout_line: Any = None) -> hostexec.ProcResult:
        tool_argv = _extract_tool_argv(argv)
        await asyncio.sleep(0.005)
        if tool_argv[0] == tmp_cfg.jsluice_bin:
            mode = tool_argv[1]
            if mode == "urls":
                spawns["jsluice_urls"] += 1
                return hostexec.ProcResult(0, f'{{"url":"/api/v2/b/{spawns["jsluice_urls"]}"}}\n'.encode(), b"")
            spawns["jsluice_secrets"] += 1
            return hostexec.ProcResult(0, b"", b"")
        if tool_argv[0] == tmp_cfg.ast_grep_bin:
            spawns["ast_grep"] += 1
            return hostexec.ProcResult(0, b'[{"ruleId":"dom-xss-inner-html"}]', b"")
        raise AssertionError(f"unexpected tool argv: {tool_argv}")

    gw = _mkgw(store, tmp_cfg, runner=runner)
    t0 = time.perf_counter()
    res = asyncio.run(gw.handle_rpc_async({"token": tok, "op": "js_extract"}))
    elapsed_s = time.perf_counter() - t0

    expected_chunks = math.ceil(n_files / js_intel._JSLUICE_BATCH_SIZE)
    assert res["ok"] is True
    assert res["summary"]["files_scanned"] == n_files
    assert spawns["jsluice_urls"] == expected_chunks == 8
    assert spawns["jsluice_secrets"] == expected_chunks == 8
    assert spawns["ast_grep"] == 1
    assert sum(spawns.values()) == 2 * expected_chunks + 1 == 17
    assert res["summary"]["routes"] == 8 + n_files
    assert res["summary"]["sinks"] == [{"sink": "innerHTML_assign", "count": 1}]
    # With 16 jsluice batches at concurrency 4 + 1 ast-grep call (~25ms simulated sleep), wall-clock stays tiny.
    assert elapsed_s < 2.0, f"400-file js_extract took too long: {elapsed_s:.3f}s"


# --------------------------------------------------------------------------- RAM ceiling
def test_peak_rss_stays_under_1_5gb() -> None:
    peak_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports ru_maxrss in KiB.
    assert peak_kb < 1.5 * 1024 * 1024
