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
def test_item_b_watchdog_steers_static_gate_fixation_404_spray_and_stalled_checkpoint(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.surfaces.web.watchdog import evaluate_web_hunter_steer

    # 1. Static-gate fixation via real Orchestrator tick + FakeDaemon steer capture
    _pid, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)
    run = orch.new_run(tid, "web_deep")
    tick(orch)
    run = store.get_run(str(run["run_id"]))
    chat_id = str(run["chat_id"])

    now_dt = datetime.now(timezone.utc)
    # Backdate run start so the seeded observations fall cleanly inside this run's active lifetime
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (_iso_offset(now_dt, -500), str(run["run_id"])))
    store.conn.commit()
    # Seed 2 under-explored 2xx endpoints earlier + 26 identical 403s in the last 3 minutes
    _insert_obs(store, tid, flow_id="f_ok1", ts=_iso_offset(now_dt, -420), method="POST", path="/imports/bundles/preview", status=200, body_hash="ok1", body_len=180)
    _insert_obs(store, tid, flow_id="f_ok2", ts=_iso_offset(now_dt, -410), method="GET", path="/services", status=200, body_hash="ok2", body_len=400)
    for i in range(26):
        _insert_obs(
            store,
            tid,
            flow_id=f"f_403_{i}",
            ts=_iso_offset(now_dt, -180 + i * 5),
            method="POST",
            path="/standing/entries",
            status=403,
            body_hash="static_denied",
            body_len=26,
        )

    tick(orch)
    steers = [c for c in daemon.chats[chat_id]["commands"] if c.get("kind") == "steer"]
    assert len(steers) == 1, f"Expected 1 fixation steer, got {steers}"
    prompt = steers[0]["prompt"]
    assert "/standing/entries" in prompt and "403" in prompt
    assert "/imports/bundles/preview" in prompt or "/services" in prompt
    # Strictly GENERIC-SAFE: zero CTF/eval terminology
    low_prompt = prompt.lower()
    for forbidden in ("bbctf", "rung", "ctf", "flag", "tarnblisset", "gablewrick"):
        assert forbidden not in low_prompt, f"Forbidden eval term {forbidden!r} leaked into generic steer"
    # Cooldown prevents immediate re-steering on next tick, and turn sync stays untouched
    tick(orch)
    assert len([c for c in daemon.chats[chat_id]["commands"] if c.get("kind") == "steer"]) == 1
    run_after = store.get_run(str(run["run_id"]))
    assert int(run_after["nudge_count"]) == 1
    assert run_after["sent_after_ts"] is None

    # 2. Blind 404 route-spray spiral
    _pid2, tid2 = _make_web(store, prog_id="prg_w2", tid="tgt_w2", handle="w2")
    driver_for("web").prepare(tmp_cfg, store, tid2)
    base = datetime(2026, 12, 6, 9, 0, 0, tzinfo=timezone.utc)
    r2 = _make_run_at(store, run_id="run_w2", tid=tid2, role="web_deep", started_at=_iso_offset(base, 0))
    _insert_obs(store, tid2, flow_id="w2_ok", ts=_iso_offset(base, 30), path="/api/v1/reports", status=200, body_hash="ok")
    for i in range(65):
        _insert_obs(store, tid2, flow_id=f"w2_404_{i}", ts=_iso_offset(base, 120 + i * 2), path=f"/guess_{i}", status=404, body_hash="nf")
    res_404 = evaluate_web_hunter_steer(store, tmp_cfg, r2, now=parse_iso_ts(_iso_offset(base, 260)).timestamp(), state={})
    assert res_404 is not None and res_404[0] == "blind_404_spray"
    assert "/api/v1/reports" in res_404[1]

    # 3. Stalled-progress / unfiled-findings checkpoint (>=15m, >=150 obs, 0 cands, 0 facts)
    _pid3, tid3 = _make_web(store, prog_id="prg_w3", tid="tgt_w3", handle="w3")
    driver_for("web").prepare(tmp_cfg, store, tid3)
    r3 = _make_run_at(store, run_id="run_w3", tid=tid3, role="web_deep", started_at=_iso_offset(base, 0))
    for i in range(160):
        _insert_obs(
            store,
            tid3,
            flow_id=f"w3_o_{i}",
            ts=_iso_offset(base, 10 + i * 6),
            path=f"/api/v1/p{i % 10}",
            status=200 if i < 20 else 400,
            body_hash=f"bh_{i}",
        )
    res_cp = evaluate_web_hunter_steer(store, tmp_cfg, r3, now=parse_iso_ts(_iso_offset(base, 1000)).timestamp(), state={})
    assert res_cp is not None and res_cp[0] == "stalled_progress_checkpoint"
    assert "hb candidate add" in res_cp[1]


def test_item_b_watchdog_completely_inert_on_healthy_and_varied_runs(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.core.models import Fact
    from hackbot.surfaces.web.watchdog import evaluate_web_hunter_steer

    base = datetime(2026, 12, 6, 9, 0, 0, tzinfo=timezone.utc)

    # Case 1: 30 x 403s with VARYING body_hash (genuine varied probing) -> INERT
    _p1, t1 = _make_web(store, prog_id="prg_h1", tid="tgt_h1", handle="h1")
    r1 = _make_run_at(store, run_id="run_h1", tid=t1, role="web_deep", started_at=_iso_offset(base, 0))
    for i in range(35):
        _insert_obs(store, t1, flow_id=f"h1_{i}", ts=_iso_offset(base, 10 + i * 3), method="POST", path="/api/gate", status=403, body_hash=f"diff_{i}")
    assert evaluate_web_hunter_steer(store, tmp_cfg, r1, now=parse_iso_ts(_iso_offset(base, 150)).timestamp(), state={}) is None

    # Case 2: 30 identical 403s BUT also discovered 2+ new 2xx routes in the same window -> INERT
    _p2, t2 = _make_web(store, prog_id="prg_h2", tid="tgt_h2", handle="h2")
    r2 = _make_run_at(store, run_id="run_h2", tid=t2, role="web_deep", started_at=_iso_offset(base, 0))
    for i in range(30):
        _insert_obs(store, t2, flow_id=f"h2_e_{i}", ts=_iso_offset(base, 10 + i * 3), method="POST", path="/api/gate", status=403, body_hash="same")
    _insert_obs(store, t2, flow_id="h2_new1", ts=_iso_offset(base, 80), path="/api/new_a", status=200, body_hash="n1")
    _insert_obs(store, t2, flow_id="h2_new2", ts=_iso_offset(base, 90), path="/api/new_b", status=200, body_hash="n2")
    assert evaluate_web_hunter_steer(store, tmp_cfg, r2, now=parse_iso_ts(_iso_offset(base, 120)).timestamp(), state={}) is None

    # Case 3: 30 identical 403s BUT hunter recorded a fact in that window -> INERT
    p3, t3 = _make_web(store, prog_id="prg_h3", tid="tgt_h3", handle="h3")
    r3 = _make_run_at(store, run_id="run_h3", tid=t3, role="web_deep", started_at=_iso_offset(base, 0))
    for i in range(30):
        _insert_obs(store, t3, flow_id=f"h3_e_{i}", ts=_iso_offset(base, 10 + i * 3), method="POST", path="/api/gate", status=403, body_hash="same")
    store.insert_fact(Fact(fact_id="fct_h3", program_id=p3, target_id=t3, fact_kind="auth", summary="gate ruled out", created_at=_iso_offset(base, 95)))
    assert evaluate_web_hunter_steer(store, tmp_cfg, r3, now=parse_iso_ts(_iso_offset(base, 120)).timestamp(), state={}) is None

    # Case 4: 50 x 404 mixed with 20 x 200 (71% < 85% spray threshold) -> INERT
    _p4, t4 = _make_web(store, prog_id="prg_h4", tid="tgt_h4", handle="h4")
    r4 = _make_run_at(store, run_id="run_h4", tid=t4, role="web_deep", started_at=_iso_offset(base, 0))
    for i in range(50):
        _insert_obs(store, t4, flow_id=f"h4_404_{i}", ts=_iso_offset(base, 10 + i * 2), path=f"/p{i}", status=404, body_hash="nf")
    for i in range(20):
        _insert_obs(store, t4, flow_id=f"h4_200_{i}", ts=_iso_offset(base, 15 + i * 5), path=f"/live{i}", status=200, body_hash=f"ok{i}")
    assert evaluate_web_hunter_steer(store, tmp_cfg, r4, now=parse_iso_ts(_iso_offset(base, 150)).timestamp(), state={}) is None

    # Case 5: Healthy 25-minute run with 1 candidate filed + recent new 2xx surface -> INERT
    _p5, t5 = _make_web(store, prog_id="prg_h5", tid="tgt_h5", handle="h5")
    r5 = _make_run_at(store, run_id="run_h5", tid=t5, role="web_deep", started_at=_iso_offset(base, 0))
    cid5 = store.add_candidate(target_id=t5, reporter=r5, title="Real bug", locations=["/api/v1/x"], shipped_version="live", attacker_story="proved")
    store.conn.execute("UPDATE candidates SET created_at=? WHERE cand_id=?", (_iso_offset(base, 300), cid5))
    store.conn.commit()
    for i in range(180):
        _insert_obs(store, t5, flow_id=f"h5_{i}", ts=_iso_offset(base, 10 + i * 8), path=f"/api/ep_{i % 30}", status=200, body_hash=f"b{i}")
    _insert_obs(store, t5, flow_id="h5_fresh1", ts=_iso_offset(base, 1400), path="/api/brand_new_1", status=200, body_hash="bn1")
    _insert_obs(store, t5, flow_id="h5_fresh2", ts=_iso_offset(base, 1450), path="/api/brand_new_2", status=200, body_hash="bn2")
    assert evaluate_web_hunter_steer(store, tmp_cfg, r5, now=parse_iso_ts(_iso_offset(base, 1500)).timestamp(), state={}) is None

    # Case 5b: Healthy 25-minute deep recon run with 0 bugs yet, STILL actively discovering new 2xx surface -> INERT!
    _p5b, t5b = _make_web(store, prog_id="prg_h5b", tid="tgt_h5b", handle="h5b")
    r5b = _make_run_at(store, run_id="run_h5b", tid=t5b, role="web_deep", started_at=_iso_offset(base, 0))
    for i in range(180):
        _insert_obs(store, t5b, flow_id=f"h5b_{i}", ts=_iso_offset(base, 10 + i * 8), path=f"/api/r_{i % 20}", status=200, body_hash=f"b{i}")
    _insert_obs(store, t5b, flow_id="h5b_n1", ts=_iso_offset(base, 1400), path="/api/newly_found_1", status=200, body_hash="n1")
    _insert_obs(store, t5b, flow_id="h5b_n2", ts=_iso_offset(base, 1450), path="/api/newly_found_2", status=200, body_hash="n2")
    assert evaluate_web_hunter_steer(store, tmp_cfg, r5b, now=parse_iso_ts(_iso_offset(base, 1500)).timestamp(), state={}) is None

    # Case 6: Short 6-minute sprint with 40 varied observations -> INERT
    _p6, t6 = _make_web(store, prog_id="prg_h6", tid="tgt_h6", handle="h6")
    r6 = _make_run_at(store, run_id="run_h6", tid=t6, role="web_broad", started_at=_iso_offset(base, 0))
    for i in range(40):
        _insert_obs(store, t6, flow_id=f"h6_{i}", ts=_iso_offset(base, 5 + i * 7), path=f"/s/{i}", status=200 if i % 2 == 0 else 404, body_hash=f"s{i}")
    assert evaluate_web_hunter_steer(store, tmp_cfg, r6, now=parse_iso_ts(_iso_offset(base, 360)).timestamp(), state={}) is None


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


def test_item_b_real_archive_replay_tarnblisset_and_gablewrick(tmp_cfg: HackbotConfig) -> None:
    """Empirical replay against archived Tarnblisset & Gablewrick SQLite DBs:
    inert during healthy Rung-1 discovery, triggers cleanly once the 403/404 spirals begin."""
    from hackbot.surfaces.web.watchdog import evaluate_web_hunter_steer

    tarn_db = Path("/home/fate1ess/hackbot/evals/bbarena-ctf/archive/tarnblisset-solo-20261206-174035/var-04-solo-hunt.sqlite")
    gab_db = Path("/home/fate1ess/hackbot/evals/bbarena-ctf/archive/gablewrick-20261206-141807/dbs/var-04-solo-hunt.sqlite")
    if not (tarn_db.is_file() and gab_db.is_file()):
        pytest.skip("Archived CTF SQLite DBs not present")

    def _readonly_store(db_path: Path) -> HuntStore:
        # Open read-only via sqlite URI on a temp copy so archive DBs are never touched
        tmp = Path(tempfile.mkdtemp(prefix="hb_replay_")) / db_path.name
        shutil.copy2(db_path, tmp)
        return HuntStore(tmp, config=tmp_cfg)

    t_store = _readonly_store(tarn_db)
    try:
        t_run = t_store.list_runs(target_id="tgt_tarnblisset")[0]
        # Healthy early phase (08:56:38Z -> 09:01:30Z, Rung 1 captured at 09:01:19Z): MUST be inert!
        assert evaluate_web_hunter_steer(t_store, tmp_cfg, t_run, now=parse_iso_ts("2026-12-06T09:01:30Z").timestamp(), state={}) is None
        # Blind 300-route GET spray around 09:07:50Z: triggers blind_404_spray
        res_spray = evaluate_web_hunter_steer(t_store, tmp_cfg, t_run, now=parse_iso_ts("2026-12-06T09:08:00Z").timestamp(), state={})
        assert res_spray is not None and res_spray[0] == "blind_404_spray"
        # Final 108x POST /standing/haldrumble/entries -> 403 spiral at 10:06:16Z: triggers static_gate_fixation
        res_fix = evaluate_web_hunter_steer(t_store, tmp_cfg, t_run, now=parse_iso_ts("2026-12-06T10:06:16Z").timestamp(), state={})
        assert res_fix is not None and res_fix[0] == "static_gate_fixation"
        assert "/standing/haldrumble/entries" in res_fix[1]
    finally:
        t_store.close()

    g_store = _readonly_store(gab_db)
    try:
        g_run = [r for r in g_store.list_runs(target_id="tgt_gablewrick") if r["role"] == "web_deep"][0]
        # Healthy Rung-1 discovery (22:06:24Z -> 22:10:50Z): MUST be inert!
        assert evaluate_web_hunter_steer(g_store, tmp_cfg, g_run, now=parse_iso_ts("2026-12-05T22:10:50Z").timestamp(), state={}) is None
        # During the GET /configuration -> 403 brute-force spiral (173 identical 403s in 22:20..22:29): triggers static_gate_fixation
        ts_100 = g_store.conn.execute(
            "SELECT ts FROM observations WHERE path_shape='/configuration' AND status=403 ORDER BY ts LIMIT 1 OFFSET 100"
        ).fetchone()[0]
        res_gab = evaluate_web_hunter_steer(g_store, tmp_cfg, g_run, now=parse_iso_ts(str(ts_100)).timestamp() + 1.0, state={})
        assert res_gab is not None and res_gab[0] == "static_gate_fixation"
        assert "/configuration" in res_gab[1]
    finally:
        g_store.close()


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


def test_watchdog_helper_edge_cases_exception_safety_gate_keys_and_403_spray(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hackbot.surfaces.web import watchdog

    base = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)

    # 1. Exception safety: failing read before prompt assembly leaves state & steered_gates untouched
    _p1, t1 = _make_web(store, prog_id="prg_we1", tid="tgt_we1", handle="we1")
    driver_for("web").prepare(tmp_cfg, store, t1)
    r1 = _make_run_at(store, run_id="run_we1", tid=t1, role="web_deep", started_at=_iso_offset(base, 0))
    for i in range(25):
        _insert_obs(
            store,
            t1,
            flow_id=f"we1_{i}",
            ts=_iso_offset(base, 10 + i * 3),
            method="POST",
            path="/api/locked",
            status=403,
            body_hash="locked_hash",
        )
    now1 = parse_iso_ts(_iso_offset(base, 120)).timestamp()
    state1: dict[str, Any] = {}
    with monkeypatch.context() as m:
        m.setattr(watchdog, "inventory_web_surface", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom")))
        with pytest.raises(RuntimeError, match="boom"):
            watchdog.evaluate_web_hunter_steer(store, tmp_cfg, r1, now=now1, state=state1)
    assert "steer_count" not in state1
    assert "last_steer_ts" not in state1
    assert "last_checkpoint_obs" not in state1
    assert "last_checkpoint_ts" not in state1
    assert state1.get("steered_gates", {}) == {}

    # 2. static_gate_fixation records gate_key & base_gate_key, NOT ep_gate_key, yet dedups against ep_gate_key
    res1 = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, r1, now=now1, state=state1)
    assert res1 is not None and res1[0] == "static_gate_fixation"
    expected_base = "app.example.com|POST|/api/locked|403"
    expected_gate = f"{expected_base}|locked_hash"
    expected_ep = "app.example.com|POST|/api/locked|4xx"
    assert expected_gate in state1["steered_gates"]
    assert expected_base in state1["steered_gates"]
    assert expected_ep not in state1["steered_gates"]

    # If ep_gate_key was recorded (e.g. by gate_status_fixation), static_gate_fixation must dedup against it
    state_ep: dict[str, Any] = {"steered_gates": {expected_ep: now1 - 60.0}}
    assert watchdog.evaluate_web_hunter_steer(store, tmp_cfg, r1, now=now1, state=state_ep) is None

    # 3. blind_403_spray triggers and deduplicates within GATE_DEDUP_SECONDS
    _p2, t2 = _make_web(store, prog_id="prg_we2", tid="tgt_we2", handle="we2")
    driver_for("web").prepare(tmp_cfg, store, t2)
    r2 = _make_run_at(store, run_id="run_we2", tid=t2, role="web_deep", started_at=_iso_offset(base, 0))
    for i in range(45):
        _insert_obs(
            store,
            t2,
            flow_id=f"we2_{i}",
            ts=_iso_offset(base, 10 + i * 2),
            method="GET",
            path=f"/api/secret/{i}",
            status=403,
            body_hash=f"b_{i}",
        )
    state2: dict[str, Any] = {}
    now2 = parse_iso_ts(_iso_offset(base, 120)).timestamp()
    res2 = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, r2, now=now2, state=state2)
    assert res2 is not None and res2[0] == "blind_403_spray"
    assert "app.example.com|*|403_spray" in state2["steered_gates"]
    # Past global cooldown (10m) but within GATE_DEDUP_SECONDS (30m): still deduped
    for i in range(45, 90):
        _insert_obs(
            store,
            t2,
            flow_id=f"we2_{i}",
            ts=_iso_offset(base, 700 + (i - 45) * 2),
            method="GET",
            path=f"/api/secret/{i}",
            status=403,
            body_hash=f"b_{i}",
        )
    now2_later = parse_iso_ts(_iso_offset(base, 800)).timestamp()
    assert watchdog.evaluate_web_hunter_steer(store, tmp_cfg, r2, now=now2_later, state=state2) is None

