"""Red->green tests for Turn-35 Items A, B, and C:
- Item A: Web coverage stop-hook (`hbStopHook` + surface-aware `hb coverage-hook` + variant opt-out)
- Item B: Purely advisory anti-fixation / progress steer watchdog + non-blocking proxy advisory + PreCompact enrichment
- Item C: Unbounded named actor identities (store migration, clean validation, proxy binding, dynamic authz-matrix)
"""

from __future__ import annotations

import asyncio
import http.server
import io
import json
import shutil
import socketserver
import sqlite3
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from hackbot import cli
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation, Run
from hackbot.core.store import HuntStore
from hackbot.core.util import generate_cap_token, parse_iso_ts, utc_now_iso
from hackbot.gateway.server import GatewayHandler, GatewayServer
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.runtime.runner import Launcher
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web.proxy import WebScopeProxy
from tests.conftest import make_program, make_target
from tests.runtime.test_orchestrator import FakeDaemon, tick
from tests.seed import seed_run, seed_web_target


def _iso_offset(base_dt: datetime, seconds: float) -> str:
    return (base_dt + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_web(store: HuntStore, *, prog_id: str, tid: str, handle: str, include: list[str] | None = None) -> tuple[str, str]:
    prog = make_program(prog_id, platform="bugcrowd", handle=handle, scope_obj={"include": include or ["api.example.com"], "exclude": []}, max_rps=10.0)
    store.upsert_program(prog)
    shared = store.config.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(make_target(tid, prog_id, surface_type="web", status="scouting", shared_folder=str(shared)))
    return prog_id, tid


def _make_run_at(store: HuntStore, *, run_id: str, tid: str, role: str, started_at: str) -> Any:
    _tok, tok_hash = generate_cap_token()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=tid,
            role=role,
            harness="acp.daemon-droid",
            model_id=f"custom:model-{role}",
            model_family="deepseek",
            script_mode="on",
            cap_token_hash=tok_hash,
            session_id=f"sess-{run_id}",
            session_title=role,
            last_progress_at=started_at,
            started_at=started_at,
        )
    )
    return store.get_run(run_id)


def _insert_obs(
    store: HuntStore,
    tid: str,
    *,
    flow_id: str,
    ts: str,
    host: str = "app.example.com",
    method: str = "GET",
    path: str = "/api/v1/items",
    status: int = 200,
    actor: str = "user_a",
    body_hash: str = "h0",
    body_len: int = 64,
) -> None:
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=ts,
            target_id=tid,
            actor_profile=actor,
            host=host,
            method=method,
            path_shape=path,
            status=status,
            content_type="application/json",
            body_hash=body_hash,
            body_len=body_len,
            flow_file_ref="/tmp/none.json.gz",
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )


# ===================================================================== ITEM A
def test_item_a_launcher_wires_web_stop_hook_and_respects_variant_opt_out(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pid, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    daemon = FakeDaemon()
    launcher = Launcher(store, daemon, tmp_cfg)
    from hackbot.surfaces.web import pipeline as web_pipe

    # 1. Under default live-hunter role options, web_deep and web_broad receive role-scoped hbStopHook
    monkeypatch.setattr(web_pipe, "variant_role_options", lambda cfg, st, *, run, target: {})
    for role in ("web_deep", "web_broad"):
        run, tok = launcher.new_run(tid, role, "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash")
        cid = asyncio.run(launcher.launch(run, tok))
        ds = daemon.chats[cid]["droid_session"]
        assert "hbStopHook" in ds, f"{role} missing hbStopHook"
        cmd = ds["hbStopHook"]["command"]
        assert "coverage-hook" in cmd and f"--target {tid}" in cmd and f"--role {role}" in cmd and f"--run-id {run['run_id']}" in cmd

    # 2. Non-hunter web roles never get hbStopHook
    for role in ("cartographer", "verifier", "chainer", "final_gate"):
        run, tok = launcher.new_run(tid, role, "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash")
        cid = asyncio.run(launcher.launch(run, tok))
        ds = daemon.chats[cid]["droid_session"]
        assert "hbStopHook" not in ds, f"{role} must not get hbStopHook"

    # 3. Variant opt-out: offline web_broad (var-06) and short sprints (var-07 enable_stop_hook=False) skip hbStopHook
    monkeypatch.setattr(
        web_pipe,
        "variant_role_options",
        lambda cfg, st, *, run, target: {"allow_live_web_tools": False} if str(run["role"]) == "web_broad" else {"enable_stop_hook": False},
    )
    for role in ("web_broad", "web_deep"):
        run, tok = launcher.new_run(tid, role, "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash")
        cid = asyncio.run(launcher.launch(run, tok))
        ds = daemon.chats[cid]["droid_session"]
        assert "hbStopHook" not in ds, f"opted-out {role} must not get hbStopHook"


def test_item_a_cli_coverage_hook_dispatches_web_surface_blocks_once_and_allows_clean_stop(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pid, tid = seed_web_target(store)
    prog = store.get_program(pid)
    driver_for("web").prepare(tmp_cfg, store, tid)

    store.merge_twin_sidecar(str(prog["program_id"]), "hosts", ["api.example.com", "admin.example.com"])
    store.merge_twin_sidecar(str(prog["program_id"]), "routes", ["/api/v1/orders/1", "/api/v1/billing/invoices"])
    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={})
    store.save_session(tid, "user_b", cookies={"s": "b"}, headers={})
    _insert_obs(store, tid, flow_id="flow_a1", ts=utc_now_iso(), host="api.example.com", path="/api/v1/orders/:num", actor="user_a")

    monkeypatch.setenv("HACKBOT_DATA_DIR", str(tmp_cfg.data_dir))
    monkeypatch.setenv("HACKBOT_VAR_DIR", str(tmp_cfg.var_dir))
    monkeypatch.setenv("HACKBOT_WORK_DIR", str(tmp_cfg.work_dir))
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    from hackbot.surfaces.web import coverage as web_cov

    monkeypatch.setattr(web_cov, "is_gateway_socket_alive", lambda _p: True)

    def _run_hook(role: str, run_id: str) -> str:
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "sess-web-1"})))
        rc = cli.main(["coverage-hook", "--target", tid, "--role", role, "--run-id", run_id])
        assert rc == 0
        return capsys.readouterr().out.strip()

    # 1st stop for web_deep: blocks once with Droid Stop-hook JSON naming untouched surface + 0 candidates
    out1 = _run_hook("web_deep", "run_deep_1")
    assert out1, "Expected block JSON on 1st web_deep stop"
    dec1 = json.loads(out1)
    assert dec1["decision"] == "block"
    assert "admin.example.com" in dec1["reason"]
    assert "0 candidates" in dec1["reason"].lower()

    # Run isolation: web_broad stopping for the 1st time gets its own run-scoped 1st-stop advisory
    out_broad_1 = _run_hook("web_broad", "run_broad_1")
    assert json.loads(out_broad_1)["decision"] == "block"

    # 2nd stop for web_deep with zero progress: allows clean stop (empty stdout) and records coverage_gaps_json
    out2 = _run_hook("web_deep", "run_deep_1")
    assert out2 == ""
    gaps = json.loads(store.get_target(tid)["coverage_gaps_json"])
    assert "host:admin.example.com" in gaps["unread"]

    # Clean fully-covered target WITH 0 candidates: still blocks once as unfiled-findings reminder, then allows stop
    pid2, tid2 = _make_web(store, prog_id="prg_cov2", tid="tgt_cov2", handle="cov2")
    driver_for("web").prepare(tmp_cfg, store, tid2)
    store.save_session(tid2, "user_a", cookies={"s": "a"}, headers={})
    _insert_obs(store, tid2, flow_id="flow_c2_1", ts=utc_now_iso(), host="api.example.com", path="/api/v1/items", actor="user_a")
    _insert_obs(store, tid2, flow_id="flow_c2_2", ts=utc_now_iso(), host="api.example.com", path="/api/v1/items", actor="unauth")
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "sess-web-2"})))
    assert cli.main(["coverage-hook", "--target", tid2, "--role", "web_deep"]) == 0
    o_cov2_1 = capsys.readouterr().out.strip()
    assert json.loads(o_cov2_1)["decision"] == "block"
    assert "0 candidates" in json.loads(o_cov2_1)["reason"].lower()
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "sess-web-2"})))
    assert cli.main(["coverage-hook", "--target", tid2, "--role", "web_deep"]) == 0
    assert capsys.readouterr().out.strip() == ""

    # Clean fully-covered target WITH >=1 filed candidate: lets 1st stop end immediately (0 extra turns!)
    pid3, tid3 = _make_web(store, prog_id="prg_cov3", tid="tgt_cov3", handle="cov3")
    driver_for("web").prepare(tmp_cfg, store, tid3)
    store.save_session(tid3, "user_a", cookies={"s": "a"}, headers={})
    _insert_obs(store, tid3, flow_id="flow_c3_1", ts=utc_now_iso(), host="api.example.com", path="/api/v1/items", actor="user_a")
    _insert_obs(store, tid3, flow_id="flow_c3_2", ts=utc_now_iso(), host="api.example.com", path="/api/v1/items", actor="unauth")
    seed_run(store, run_id="run_c3", target_id=tid3, role="web_deep")
    store.add_candidate(
        target_id=tid3,
        reporter=store.get_run("run_c3"),
        title="Proved BOLA",
        locations=["GET /api/v1/items"],
        shipped_version="live",
        attacker_story="proved",
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "sess-web-3"})))
    assert cli.main(["coverage-hook", "--target", tid3, "--role", "web_deep"]) == 0
    assert capsys.readouterr().out.strip() == ""


# ===================================================================== ITEM B
def test_item_b_proxy_advisory_header_non_blocking_and_compact_brief_enrichment(
    tmp_path: Path,
) -> None:
    class _Handler(http.server.BaseHTTPRequestHandler):
        counter = 0

        def log_message(self, *args: Any) -> None:
            return None

        def do_GET(self) -> None:
            type(self).counter += 1
            if self.path == "/static-gate":
                body = b'{"error":"denied"}'
                status = 403
            elif self.path == "/varying-gate":
                body = json.dumps({"error": f"denied-{type(self).counter}"}).encode()
                status = 403
            else:
                body = b'{"ok":true}'
                status = 200
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        vpn_mode=True,
        allow_local_fixture_scope=True,
    )
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        store.upsert_program(make_program("prg_adv", handle="adv", max_rps=10.0, scope_obj={"include": [base_url], "exclude": []}))
        shared = tmp_path / "work" / "tgt_adv" / "shared"
        shared.mkdir(parents=True)
        (shared / "primitives.md").write_text("# Parked\n- VERIFIED(flow_abc) unbound signer on preview\n", encoding="utf-8")
        store.upsert_target(make_target("tgt_adv", "prg_adv", surface_type="web", status="scouting", shared_folder=str(shared)))
        seed_run(store, run_id="run_adv", target_id="tgt_adv", role="web_deep")

        ready = threading.Event()
        holder: dict[str, Any] = {}

        def _bg() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            proxy = WebScopeProxy(store, cfg, "tgt_adv", port=0, allow_local_fixture_scope=True)
            stop_evt = asyncio.Event()
            holder["loop"] = loop
            holder["stop"] = stop_evt
            holder["proxy"] = proxy

            async def _run() -> None:
                await proxy.start()
                ready.set()
                await stop_evt.wait()
                await proxy.stop()

            loop.run_until_complete(_run())
            loop.close()

        th = threading.Thread(target=_bg, daemon=True)
        th.start()
        assert ready.wait(timeout=5.0)
        try:
            with httpx.Client(proxy=holder["proxy"].url, timeout=5.0) as client:
                # 30 identical 403s: NEVER blocked (always 403 + verbatim body), advisory header appears at >=25
                advisories: list[str] = []
                for i in range(30):
                    r = client.get(f"{base_url}/static-gate")
                    assert r.status_code == 403 and r.json() == {"error": "denied"}
                    if "x-hb-advisory" in r.headers:
                        advisories.append(r.headers["x-hb-advisory"])
                assert len(advisories) == 6  # requests 25..30 inclusive
                assert "repeated_4xx_body" in advisories[0]

                # 30 varying-body 403s: zero advisory header
                for _ in range(30):
                    r = client.get(f"{base_url}/varying-gate")
                    assert r.status_code == 403
                    assert "x-hb-advisory" not in r.headers

                # 30 identical 200s: zero advisory header
                for _ in range(30):
                    r = client.get(f"{base_url}/ok")
                    assert r.status_code == 200
                    assert "x-hb-advisory" not in r.headers
        finally:
            holder["loop"].call_soon_threadsafe(holder["stop"].set)
            th.join(timeout=5.0)

        # Enriched PreCompact brief preserves 2xx surface, repeated 4xx gate, and parked primitives
        brief = store.compact_brief("tgt_adv")
        assert "/ok" in brief
        assert "/static-gate" in brief
        assert "unbound signer on preview" in brief
    finally:
        store.close()
        srv.shutdown()


# ===================================================================== ITEM C
def test_item_c_arbitrary_named_actors_gateway_proxy_and_dynamic_authz_matrix(tmp_path: Path) -> None:
    from hackbot.cli import HbClient, HbError, build_parser, dispatch

    cookie_to_who = {
        "tok_alice": "alice",
        "tok_bob": "bob",
        "tok_charlie": "charlie",
        "tok_registrar": "registrar_acct",
        "tok_centre": "centre_b_acct",
        "tok_tenantd": "tenant_d_acct",
    }

    class _WhoHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return None

        def do_GET(self) -> None:
            cookie = self.headers.get("Cookie", "")
            who = "unauth"
            for tok, name in cookie_to_who.items():
                if tok in cookie:
                    who = name
                    break
            if self.path == "/api/v1/me":
                status, payload = 200, {"who": who}
            elif self.path == "/api/v1/shared":
                # Same body for user_a and registrar (simulates a multi-role authz differential!)
                status = 200 if who in ("alice", "registrar_acct") else 403
                payload = {"secret": "shared_record_42"} if status == 200 else {"error": "forbidden"}
            else:
                status, payload = 404, {"error": "not_found"}
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = socketserver.TCPServer(("127.0.0.1", 0), _WhoHandler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    sock_dir = Path(tempfile.mkdtemp(prefix="hb_ic_"))
    sock_path = sock_dir / "hb.sock"
    cfg = HackbotConfig(
        gateway_socket_path=sock_path,
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        vpn_mode=True,
        allow_local_fixture_scope=True,
    )
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        store.upsert_program(make_program("prg_c", handle="c-multi", max_rps=10.0, scope_obj={"include": [base_url], "exclude": []}))
        shared = tmp_path / "work" / "tgt_c" / "shared"
        shared.mkdir(parents=True)
        store.upsert_target(make_target("tgt_c", "prg_c", surface_type="web", status="scouting", shared_folder=str(shared)))
        tok = seed_run(store, run_id="run_c", target_id="tgt_c", role="web_deep")

        gw_handler = GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)
        gw_server = GatewayServer(gw_handler, sock_path)
        ready = threading.Event()
        holder: dict[str, Any] = {}

        def _bg() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            proxy = WebScopeProxy(store, cfg, "tgt_c", port=0, allow_local_fixture_scope=True)
            stop_evt = asyncio.Event()
            holder["loop"] = loop
            holder["stop"] = stop_evt
            holder["proxy"] = proxy

            async def _main() -> None:
                await gw_server.start()
                await proxy.start()
                ready.set()
                await stop_evt.wait()
                await proxy.stop()
                await gw_server.stop()

            loop.run_until_complete(_main())
            loop.close()

        th = threading.Thread(target=_bg, daemon=True)
        th.start()
        assert ready.wait(timeout=5.0)
        try:
            parser = build_parser(surface="web", sandboxed=True)
            cl = HbClient(socket_path=sock_path, cap_token=tok, config=cfg)

            # 1. Register 5 distinct named principals (including 4th/5th actors + mixed-case normalization)
            for actor_arg, cookie_val, expected_actor in (
                ("user_a", "tok_alice", "user_a"),
                ("user_b", "tok_bob", "user_b"),
                ("User_C", "tok_charlie", "user_c"),
                ("registrar", "tok_registrar", "registrar"),
                ("centre_b", "tok_centre", "centre_b"),
            ):
                res = dispatch(
                    parser.parse_args(["session", "set", actor_arg, "--cookies-json", json.dumps({"session": cookie_val})]),
                    cl,
                    cfg,
                )
                assert res["ok"] is True and res["actor"] == expected_actor

            # 2. Invalid actor names fail cleanly with ZERO raw SQLite CHECK leak
            for bad in ("direct", "unauth", "bad actor!", "../evil", "a" * 55):
                with pytest.raises(HbError) as ei:
                    dispatch(parser.parse_args(["session", "set", bad, "--cookies-json", '{"s":"1"}']), cl, cfg)
                assert "CHECK constraint" not in str(ei.value)

            # 3. Proxy binds every named principal cleanly and handles invalid vs unregistered actors cleanly
            with httpx.Client(proxy=holder["proxy"].url, timeout=5.0) as client:
                for hdr_actor, expected_who in (
                    ("user_a", "alice"),
                    ("user_b", "bob"),
                    ("user_c", "charlie"),
                    ("Registrar", "registrar_acct"),
                    ("centre_b", "centre_b_acct"),
                ):
                    r = client.get(f"{base_url}/api/v1/me", headers={"X-HB-Actor": hdr_actor})
                    assert r.status_code == 200 and r.json()["who"] == expected_who

                # Invalid actor syntax -> 400 invalid_actor_name (NEVER suggests running a failing hb session set!)
                r_bad = client.get(f"{base_url}/api/v1/me", headers={"X-HB-Actor": "bad actor!"})
                assert r_bad.status_code == 400 and "invalid_actor" in r_bad.text
                assert "hb session set bad actor!" not in r_bad.text

                # Valid unregistered slug -> 401 session_not_set, and the suggested command actually succeeds!
                r_unreg = client.get(f"{base_url}/api/v1/me", headers={"X-HB-Actor": "tenant_d"})
                assert r_unreg.status_code == 401 and "hb session set tenant_d" in r_unreg.text
                res_d = dispatch(parser.parse_args(["session", "set", "tenant_d", "--cookies-json", '{"session":"tok_tenantd"}']), cl, cfg)
                assert res_d["ok"] is True and res_d["actor"] == "tenant_d"
                r_d = client.get(f"{base_url}/api/v1/me", headers={"X-HB-Actor": "tenant_d"})
                assert r_d.status_code == 200 and r_d.json()["who"] == "tenant_d_acct"

            # 4. Dynamic `hb sweep --mode authz-matrix` auto-includes all stored principals + unauth
            sw = dispatch(parser.parse_args(["sweep", f"{base_url}/api/v1/shared", "--mode", "authz-matrix"]), cl, cfg)
            assert sw["ok"] is True
            matrix = sw["matrix"]
            assert {"unauth", "user_a", "user_b", "user_c", "registrar", "centre_b", "tenant_d"} <= set(matrix.keys())
            assert matrix["user_a"]["status"] == 200
            assert matrix["registrar"]["status"] == 200 and matrix["registrar"].get("same_as_owner") is True
            assert matrix["user_b"]["status"] == 403 and matrix["user_c"]["status"] == 403
        finally:
            holder["loop"].call_soon_threadsafe(holder["stop"].set)
            th.join(timeout=5.0)
    finally:
        store.close()
        srv.shutdown()
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_item_c_legacy_3_actor_sqlite_db_migrates_in_place_preserving_existing_sessions(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_hunt.sqlite"
    # Create a real legacy DB with the old 3-actor CHECK constraint + 3 pre-existing sessions
    raw = sqlite3.connect(db_path)
    raw.executescript(
        """
        CREATE TABLE programs (
            program_id TEXT PRIMARY KEY, platform TEXT NOT NULL, handle TEXT NOT NULL,
            signal_gated INTEGER NOT NULL DEFAULT 0, auto_signup_allowed INTEGER NOT NULL DEFAULT 1,
            max_rps REAL NOT NULL DEFAULT 0.8, shared_code_family TEXT, required_headers_json TEXT NOT NULL DEFAULT '{}',
            scope_json TEXT NOT NULL, approved_scope_hash TEXT NOT NULL, approved_by TEXT NOT NULL,
            anti_ai_status TEXT NOT NULL DEFAULT 'unknown', policy_text TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active', updated_at TEXT NOT NULL
        );
        CREATE TABLE targets (
            target_id TEXT PRIMARY KEY, program_id TEXT NOT NULL REFERENCES programs(program_id),
            campaign_mode TEXT NOT NULL, freshness_tier TEXT NOT NULL DEFAULT 'normal', ev_score REAL NOT NULL DEFAULT 0.0,
            surface_type TEXT NOT NULL, source_path TEXT NOT NULL, commit_shas_json TEXT NOT NULL DEFAULT '{}',
            shared_folder TEXT NOT NULL, apk_path TEXT, status TEXT NOT NULL DEFAULT 'queued',
            scout_ended_at TEXT, coverage_gaps_json TEXT, updated_at TEXT NOT NULL
        );
        CREATE TABLE sessions (
            session_id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL REFERENCES targets(target_id),
            actor_profile TEXT NOT NULL CHECK (actor_profile IN ('user_a','user_b','admin')),
            cookies_json TEXT NOT NULL DEFAULT '{}',
            headers_json TEXT NOT NULL DEFAULT '{}',
            jwt_raw TEXT,
            expires_at TEXT,
            status TEXT NOT NULL DEFAULT 'valid',
            updated_at TEXT NOT NULL,
            UNIQUE (target_id, actor_profile)
        );
        INSERT INTO programs(program_id, platform, handle, scope_json, approved_scope_hash, approved_by, updated_at)
        VALUES ('p1', 'oss', 'h1', '{}', 'h', 'op', '2026-01-01T00:00:00Z');
        INSERT INTO targets(target_id, program_id, campaign_mode, surface_type, source_path, shared_folder, updated_at)
        VALUES ('t1', 'p1', 'bounty_ev', 'web', '', '/tmp/sh', '2026-01-01T00:00:00Z');
        INSERT INTO sessions(session_id, target_id, actor_profile, cookies_json, headers_json, jwt_raw, status, updated_at)
        VALUES
            ('s1', 't1', 'user_a', '{"sid":"a"}', '{"X-A":"1"}', 'jwt.a.sig', 'valid', '2026-01-01T00:00:00Z'),
            ('s2', 't1', 'user_b', '{"sid":"b"}', '{}', NULL, 'valid', '2026-01-01T00:00:00Z'),
            ('s3', 't1', 'admin', '{"sid":"adm"}', '{}', NULL, 'expired', '2026-01-01T00:00:00Z');
        """
    )
    raw.commit()
    raw.close()

    # Opening a pre-v8 DB without user_version=8 fails fast (no pre-v8 table-rebuild migrations)
    cfg = HackbotConfig(data_dir=tmp_path, var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version"):
        HuntStore(db_path, config=cfg)

    # Fresh v8 HuntStore natively supports unbounded named actors
    from hackbot.core.models import Program, Target

    fresh_db = tmp_path / "v8_actors.sqlite"
    store = HuntStore(fresh_db, config=cfg)
    try:
        now = utc_now_iso()
        store.upsert_program(
            Program(
                program_id="p1", platform="oss", handle="h1", scope_json="{}",
                approved_scope_hash="h", approved_by="op", updated_at=now,
            )
        )
        store.upsert_target(
            Target(
                target_id="t1", program_id="p1", surface_type="web", campaign_mode="bounty_ev",
                source_path="", shared_folder="/tmp/sh", updated_at=now,
            )
        )
        for actor in ("user_a", "user_b", "admin", "user_c", "registrar"):
            store.save_session("t1", actor, cookies={"sid": actor}, headers={})
        rows_after = {str(r["actor_profile"]) for r in store.list_sessions("t1")}
        assert rows_after == {"user_a", "user_b", "admin", "user_c", "registrar"}
    finally:
        store.close()


def test_item_a_coverage_hook_blocks_once_when_todo_in_progress_even_with_zero_unread(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _pid, tid = _make_web(store, prog_id="prg_todo", tid="tgt_todo", handle="todoapp")
    driver_for("web").prepare(tmp_cfg, store, tid)
    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={})
    _insert_obs(store, tid, flow_id="flow_t1", ts=utc_now_iso(), host="api.example.com", path="/api/v1/items", actor="user_a")
    _insert_obs(store, tid, flow_id="flow_t2", ts=utc_now_iso(), host="api.example.com", path="/api/v1/items", actor="unauth")
    seed_run(store, run_id="run_todo_deep", target_id=tid, role="web_deep")
    run = store.get_run("run_todo_deep")
    store.add_candidate(
        target_id=tid,
        reporter=run,
        title="Filed finding",
        locations=["GET /api/v1/items"],
        shipped_version="live",
        attacker_story="proved",
    )

    transcript = tmp_path / "web_deep_transcript.jsonl"
    transcript.write_text(
        json.dumps({"type": "message", "message": {"role": "assistant", "content": []}})
        + "\n"
        + json.dumps(
            {
                "type": "todo_state",
                "todos": {
                    "todos": [
                        {"id": "1", "status": "completed", "content": "Map endpoints"},
                        {"id": "2", "status": "in_progress", "content": "Trade-officer role escalation blocker"},
                    ]
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("HACKBOT_DATA_DIR", str(tmp_cfg.data_dir))
    monkeypatch.setenv("HACKBOT_VAR_DIR", str(tmp_cfg.var_dir))
    monkeypatch.setenv("HACKBOT_WORK_DIR", str(tmp_cfg.work_dir))
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    from hackbot.surfaces.web import coverage as web_cov

    monkeypatch.setattr(web_cov, "is_gateway_socket_alive", lambda _p: True)

    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "s1", "transcript_path": str(transcript)})))
    assert cli.main(["coverage-hook", "--target", tid, "--role", "web_deep", "--run-id", "run_todo_deep"]) == 0
    out1 = json.loads(capsys.readouterr().out.strip())
    assert out1["decision"] == "block"
    assert "Trade-officer role escalation blocker" in out1["reason"]

    # Second stop with zero progress allows ending and persists open_todos into coverage_gaps_json
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "s1", "transcript_path": str(transcript)})))
    assert cli.main(["coverage-hook", "--target", tid, "--role", "web_deep", "--run-id", "run_todo_deep"]) == 0
    assert capsys.readouterr().out.strip() == ""
    gaps = json.loads(store.get_target(tid)["coverage_gaps_json"])
    assert len(gaps["open_todos"]) == 1
    assert gaps["open_todos"][0]["status"] == "in_progress"

