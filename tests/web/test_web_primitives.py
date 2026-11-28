"""T3.3 core web offensive & offline decompilation primitives: FK-graft read-back, HTTP/2 race burst,
OOB mock poll, JWT inspect/tamper, Protobuf decode, .js.map + GraphQL AST extract + evidence-index, and
the well-known soft404 filter. All offline / loopback-fake; no live sockets, no real subprocess tools."""

from __future__ import annotations

import base64
import json
import resource
from pathlib import Path
from typing import Any, Callable

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, utc_now_iso
from hackbot.gateway import hostexec
from hackbot.gateway.server import GatewayHandler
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
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_broad")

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
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_broad")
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
def test_oob_allocates_a_canary_and_polls_new_interactions_once(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_broad")
    gw = _mkgw(store, tmp_cfg)

    allocated = gw.handle_rpc({"token": tok, "op": "oob_new", "label": "pdf-export"})
    assert allocated["ok"] is True
    probe_id = allocated["probe_id"]
    assert allocated["canary_host"].endswith(".oast.fun")

    session = Path(tmp_cfg.var_dir) / "oob" / f"{probe_id}.jsonl"
    session.parent.mkdir(parents=True, exist_ok=True)
    session.write_text(
        json.dumps({"protocol": "dns", "remote-address": "203.0.113.9", "raw-request": "A? canary.oast.fun"}) + "\n",
        encoding="utf-8",
    )

    polled = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": probe_id})
    assert polled["ok"] is True and polled["new"] == 1
    assert polled["hits"][0]["protocol"] == "dns" and polled["hits"][0]["remote_ip"] == "203.0.113.9"

    again = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": probe_id})
    assert again["new"] == 0 and len(again["hits"]) == 1  # de-duped, still surfaced


# --------------------------------------------------------------------------- JWT
def _jwt(header: dict[str, Any], payload: dict[str, Any], sig: str = "sig") -> str:
    def seg(o: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).rstrip(b"=").decode()

    return f"{seg(header)}.{seg(payload)}.{sig}"


def test_jwt_inspect_flags_and_tamper_variants(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_broad")
    gw = _mkgw(store, tmp_cfg)
    token = _jwt({"alg": "RS256", "kid": "k1", "typ": "JWT"}, {"sub": "u1", "role": "user"})

    ins = gw.handle_rpc({"token": tok, "op": "jwt", "action": "inspect", "jwt": token})
    assert ins["ok"] is True
    assert "ASYMMETRIC_CONFUSABLE" in ins["flags"] and "HAS_KID" in ins["flags"]

    pub = tmp_path / "pub.pem"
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


# --------------------------------------------------------------------------- Protobuf
def test_proto_decode_recovers_fields_without_a_schema(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    pytest.importorskip("blackboxprotobuf")
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_broad")
    gw = _mkgw(store, tmp_cfg)
    # Protobuf wire bytes for field #1 (varint) = 150.
    res = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": "089601"})
    assert res["ok"] is True
    assert str(res["decoded"]["1"]) == "150"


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
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_broad")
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


# --------------------------------------------------------------------------- well-known soft404 filter
def test_well_known_drops_soft404s_and_keeps_real_hits(store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    import hackbot.gateway.server as srv

    monkeypatch.setattr(srv.time, "sleep", lambda *_a, **_k: None)
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_wb", target_id=tid, role="web_broad")

    def http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        if url.rstrip("/").endswith("/robots.txt"):
            return {"status": 200, "headers": {"content-type": "text/plain"}, "body": "User-agent: *\nDisallow: /admin"}
        # Everything else (incl. the two soft404 calibration tokens) returns the same generic 200 page.
        return {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html><body>not found</body></html>"}

    gw = _mkgw(store, tmp_cfg, http=http, clock_step=10.0)
    res = gw.handle_rpc({"token": tok, "op": "recon", "action": "well_known", "url": "https://api.example.com/"})
    assert res["ok"] is True and res["soft404"] is True
    hit_paths = {h["path"] for h in res["hits"] if h.get("status")}
    assert "/robots.txt" in hit_paths
    assert "/graphql" not in hit_paths and "/.env" not in hit_paths  # soft-404 baseline dropped


# --------------------------------------------------------------------------- RAM ceiling
def test_peak_rss_stays_under_1_5gb() -> None:
    peak_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports ru_maxrss in KiB.
    assert peak_kb < 1.5 * 1024 * 1024
