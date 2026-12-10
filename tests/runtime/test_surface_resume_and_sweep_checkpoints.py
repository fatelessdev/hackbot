"""Tests for surface-aware Orchestrator.resume(), targeted HQ/CLI retry, proxy restoration, and SQLite sweep checkpoints."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Observation
from hackbot.core.store import HuntStore
from hackbot.core.util import parse_iso_ts, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import hq
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.surfaces.web import sweep as web_sweep
from tests.conftest import make_program, make_target
from tests.runtime.test_orchestrator import FakeDaemon, tick
from tests.seed import seed_run


def _make_repo(root: Path) -> Path:
    import subprocess

    root.mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "lib.rs").write_text("pub fn transfer() {}\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@test"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "test"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
    return root


def _seed_web_target_with_scope(
    store: HuntStore,
    tmp_path: Path,
    tid: str,
    *,
    surface_type: str = "web",
    status: str = "paused",
    url: str = "http://127.0.0.1:18999",
) -> Path:
    pid = f"prg_{tid}"
    store.upsert_program(
        make_program(
            pid,
            handle=f"prog-{tid}",
            scope_obj={"include": [url, "api.example.com"], "exclude": [], "blocked_paths": ["/logout*"]},
        )
    )
    shared = tmp_path / f"shared_{tid}"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        make_target(
            tid,
            pid,
            surface_type=surface_type,
            status=status,
            source_path="",
            shared_folder=str(shared),
        )
    )
    return shared


# ------------------------------------------------------------------ 1. Targeted & Global HQ/CLI Retry + Surface-Aware Resume
def test_cli_hq_retry_targeted_unpauses_only_that_web_target_restores_proxy_and_respawns_errored_roles(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    tmp_cfg.web_variant = "template-1"
    tmp_cfg.web_proxy_enabled = True
    tmp_cfg.allow_local_fixture_scope = True

    shared_a = _seed_web_target_with_scope(store, tmp_path, "tgt_web_a", status="paused")
    _seed_web_target_with_scope(store, tmp_path, "tgt_web_b", status="paused")

    # Stage 0 dossier already written and cartographer completed (`done`); web_broad errored; web_deep done.
    (shared_a / "surface-dossier.md").write_text("# Surface Dossier\n- /api/v1/items\n", encoding="utf-8")
    seed_run(store, run_id="run_carto_a", target_id="tgt_web_a", role="cartographer")
    store.update_run_status("run_carto_a", "done", ended=True)
    seed_run(store, run_id="run_deep_a", target_id="tgt_web_a", role="web_deep")
    store.update_run_status("run_deep_a", "done", ended=True)
    seed_run(store, run_id="run_broad_a", target_id="tgt_web_a", role="web_broad")
    store.update_run_status("run_broad_a", "errored", ended=True)

    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, follow_hq=True, notifier=lambda *a: None)
    orch.paused_why["tgt_web_a"] = "web_proxy_dead: old proxy died"
    orch.paused_why["tgt_web_b"] = "other pause"
    hq.write_settings(tmp_cfg, paused=False, hunting=["tgt_web_a", "tgt_web_b"])

    # Run `hb hq retry tgt_web_a` via CLI dispatch
    client = hb.HbClient(config=tmp_cfg)
    client.cap_token = None
    out = hb.dispatch(hb.build_parser().parse_args(["hq", "retry", "tgt_web_a"]), client, tmp_cfg)
    assert out["ok"] is True
    assert out["retry_targets"] == ["tgt_web_a"]
    assert out["settings"]["retry_targets"] == ["tgt_web_a"]

    async def _run_tick() -> None:
        try:
            await orch.tick()
            # Only tgt_web_a resumed; tgt_web_b remains paused
            assert store.get_target("tgt_web_a")["status"] == "scouting"
            assert store.get_target("tgt_web_b")["status"] == "paused"
            assert "tgt_web_a" not in orch.paused_why
            assert "tgt_web_b" in orch.paused_why
            # Fresh WebScopeProxy restored and <shared>/proxy.json written before dispatch
            assert "tgt_web_a" in orch._web_proxies and orch._web_proxies["tgt_web_a"].is_alive()
            pjson = shared_a / "proxy.json"
            assert pjson.is_file()
            pdata = json.loads(pjson.read_text(encoding="utf-8"))
            assert pdata["proxy_url"] == orch._web_proxies["tgt_web_a"].url
            # Errored web_broad respawned; completed cartographer and web_deep were NOT reset/respawned
            runs_a = store.list_runs(target_id="tgt_web_a")
            broad_runs = [r for r in runs_a if r["role"] == "web_broad"]
            deep_runs = [r for r in runs_a if r["role"] == "web_deep"]
            carto_runs = [r for r in runs_a if r["role"] == "cartographer"]
            assert len(broad_runs) == 2 and any(r["status"] == "running" for r in broad_runs)
            assert len(deep_runs) == 1 and deep_runs[0]["status"] == "done"
            assert len(carto_runs) == 1 and carto_runs[0]["status"] == "done"
            # retry_targets cleared in hq.json after consumption
            assert hq.read_settings(tmp_cfg)["retry_targets"] == []
        finally:
            for p in list(orch._web_proxies.values()):
                await p.stop()

    asyncio.run(_run_tick())


def test_cli_hq_retry_global_and_legacy_hq_json_resume_all_surfaces(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    repo_code = _make_repo(tmp_path / "repo_code")
    repo_web3 = _make_repo(tmp_path / "repo_web3")
    shared_code = tmp_path / "shared_code"
    shared_web3 = tmp_path / "shared_web3"
    shared_code.mkdir()
    shared_web3.mkdir()
    store.upsert_program(make_program("prg_src", handle="src-prog"))
    store.upsert_target(make_target("tgt_code", "prg_src", surface_type="code", status="paused", source_path=str(repo_code), shared_folder=str(shared_code)))
    store.upsert_target(make_target("tgt_web3", "prg_src", surface_type="web3", status="paused", source_path=str(repo_web3), shared_folder=str(shared_web3)))
    _seed_web_target_with_scope(store, tmp_path, "tgt_web", surface_type="web", status="paused")
    _seed_web_target_with_scope(store, tmp_path, "tgt_mobile", surface_type="mobile", status="paused")
    # Mobile already has a live web_deep run attached so resume keeps it attached without launching Phase-2 mobile prompts
    seed_run(store, run_id="run_mob_deep", target_id="tgt_mobile", role="web_deep")
    store.set_run_session("run_mob_deep", chat_id="chat_mob_deep")

    daemon = FakeDaemon()
    daemon.chats["chat_mob_deep"] = {
        "model": tmp_cfg.web_deep[1],
        "messages": [],
        "commands": [],
    }
    daemon.sessions["chat_mob_deep"] = {
        "status": "idle",
        "lastTurnOutcome": {"finishedAt": utc_now_iso(), "status": "completed"},
    }
    orch = Orchestrator(store, daemon, config=tmp_cfg, follow_hq=True, notifier=lambda *a: None)
    hq.write_settings(tmp_cfg, paused=False, hunting=["tgt_code", "tgt_web3", "tgt_web", "tgt_mobile"])

    # Global `hb hq retry` with no arguments
    client = hb.HbClient(config=tmp_cfg)
    client.cap_token = None
    out = hb.dispatch(hb.build_parser().parse_args(["hq", "retry"]), client, tmp_cfg)
    assert out["ok"] is True
    assert set(out["retry_targets"]) == {"tgt_code", "tgt_web3", "tgt_web", "tgt_mobile"}
    assert out["settings"]["retry_targets"] == []

    tick(orch)
    for tid in ("tgt_code", "tgt_web3", "tgt_web", "tgt_mobile"):
        assert store.get_target(tid)["status"] != "paused"

    # Legacy hq.json missing `retry_targets` still triggers global retry
    store.set_target_status("tgt_web", "paused")
    store.set_target_status("tgt_mobile", "paused")
    hq.settings_path(tmp_cfg).write_text(
        json.dumps({"paused": False, "hunting": ["tgt_web", "tgt_mobile"], "max_parallel": 2, "auto_submit": False, "retry": out["settings"]["retry"] + 1}),
        encoding="utf-8",
    )
    tick(orch)
    assert store.get_target("tgt_web")["status"] != "paused"
    assert store.get_target("tgt_mobile")["status"] != "paused"


def test_set_hunting_on_paused_target_queues_targeted_retry(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _seed_web_target_with_scope(store, tmp_path, "tgt_paused_hunt", status="paused")
    res = hq.set_hunting(store, tmp_cfg, "tgt_paused_hunt", True)
    assert res["ok"] is True
    assert res["settings"]["retry"] == 1
    assert res["settings"]["retry_targets"] == ["tgt_paused_hunt"]
    assert "tgt_paused_hunt" in res["settings"]["hunting"]


# ------------------------------------------------------------------ 2. Pause Triggers, Stage Restoration, Live Runs & Frontier Lock
def test_web_resume_from_all_pause_triggers_stage_computation_and_frontier_lock(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    tmp_cfg.web_variant = "var-04-solo"
    tmp_cfg.web_proxy_enabled = False
    shared = _seed_web_target_with_scope(store, tmp_path, "tgt_triggers", status="scouting")
    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=["tgt_triggers"], notifier=lambda *a: None)

    # Start web_deep
    tick(orch)
    deep = store.live_run("tgt_triggers", "web_deep")
    assert deep is not None

    # A. Pause via _handle_turn_failure (fatal error) -> resume keeps live session attached and sends continuation prompt if idle
    asyncio.run(orch._handle_turn_failure(deep, "web_deep failed: 500", "fatal", now=1000.0))
    assert store.get_target("tgt_triggers")["status"] == "paused"
    daemon.finish(deep["chat_id"])
    orch.sessions = asyncio.run(daemon.list_sessions())
    orch.sessions = {str(s["chatId"]): s for s in orch.sessions}
    before_msgs = len(daemon.chat_of(store, deep)["messages"])
    resumed = orch.resume(["tgt_triggers"])
    assert resumed == ["tgt_triggers"]
    assert store.get_target("tgt_triggers")["status"] == "scouting"
    asyncio.run(orch.flush())
    assert len(daemon.chat_of(store, deep)["messages"]) == before_msgs + 1
    assert "Continue where you stopped" in daemon.chat_of(store, deep)["messages"][-1]

    # B. Pause via _maybe_steer_web_hunter (HTTP 410) -> resume clears gone_410_paused flag
    now_iso = utc_now_iso()
    for i, p in enumerate(("/api/a", "/api/b", "/api/a", "/api/b", "/api/c")):
        store.insert_observation(
            Observation(
                flow_id=f"flow_410_{i}",
                ts=now_iso,
                target_id="tgt_triggers",
                actor_profile="user_a",
                host="api.example.com",
                method="GET",
                path_shape=p,
                status=410,
                content_type="text/plain",
                body_hash="h",
                body_len=4,
                flow_file_ref="/tmp/none.json.gz",
                entities_json="{}",
                scope_status="in_scope",
                unreliable=0,
            )
        )
    asyncio.run(orch._maybe_steer_web_hunter(deep, now=parse_iso_ts(now_iso).timestamp() + 1.0))
    assert store.get_target("tgt_triggers")["status"] == "paused"
    assert orch._web_watchdog_state[str(deep["run_id"])].get("gone_410_paused") is True
    orch.resume(["tgt_triggers"])
    assert store.get_target("tgt_triggers")["status"] == "scouting"
    assert not orch._web_watchdog_state[str(deep["run_id"])].get("gone_410_paused")

    # C. Pause via replace() frontier stall (2nd rotation) -> resume restarts web_deep on its OWN configured frontier model!
    asyncio.run(orch.replace(deep, "stalled once"))
    deep2 = store.live_run("tgt_triggers", "web_deep")
    assert deep2 is not None and deep2["model_id"] == tmp_cfg.web_deep[1]
    asyncio.run(orch.replace(deep2, "stalled twice"))
    assert store.get_target("tgt_triggers")["status"] == "paused"
    orch.resume(["tgt_triggers"])
    tick(orch)
    deep3 = store.live_run("tgt_triggers", "web_deep")
    assert deep3 is not None
    assert deep3["model_id"] == tmp_cfg.web_deep[1]  # Frontier no-downgrade lock preserved!

    # D. Stage restoration: verifying (dossier + queued candidate) and chaining (chainer run exists)
    (shared / "surface-dossier.md").write_text("# Dossier\n", encoding="utf-8")
    cid = store.add_candidate(
        target_id="tgt_triggers",
        reporter=deep3,
        title="IDOR on orders",
        locations=["GET /api/orders/1"],
        shipped_version="live",
        attacker_story="user_b reads user_a order",
    )
    store.set_target_status("tgt_triggers", "paused")
    orch.resume(["tgt_triggers"])
    assert store.get_target("tgt_triggers")["status"] == "verifying"

    # Candidate-holding verifier stays attached and receives candidate continuation prompt when idle
    seed_run(store, run_id="run_ver_hold", target_id="tgt_triggers", role="verifier")
    store.set_run_session("run_ver_hold", chat_id="chat_ver_hold")
    daemon.chats["chat_ver_hold"] = {"model": tmp_cfg.verifier[1], "messages": [], "commands": []}
    daemon.sessions["chat_ver_hold"] = {"status": "idle", "lastTurnOutcome": {"finishedAt": utc_now_iso(), "status": "completed"}}
    store.set_current_cand("run_ver_hold", cid)
    store.set_target_status("tgt_triggers", "paused")
    orch.sessions = {"chat_ver_hold": {"chatId": "chat_ver_hold", "status": "idle", "lastTurnOutcome": {"finishedAt": utc_now_iso(), "status": "completed"}}}
    orch.resume(["tgt_triggers"])
    asyncio.run(orch.flush())
    assert any(f"Continue with candidate {cid}" in m for m in daemon.chats["chat_ver_hold"]["messages"])

    # Chainer run -> stage restored to `chaining`
    seed_run(store, run_id="run_chainer_1", target_id="tgt_triggers", role="chainer")
    store.set_target_status("tgt_triggers", "paused")
    orch.resume(["tgt_triggers"])
    assert store.get_target("tgt_triggers")["status"] == "chaining"


def test_proxy_startup_failure_on_resume_fails_closed(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_cfg.web_proxy_enabled = True
    tmp_cfg.allow_local_fixture_scope = True
    _seed_web_target_with_scope(store, tmp_path, "tgt_fail_closed", status="paused")

    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=["tgt_fail_closed"], notifier=lambda *a: None)

    async def _boom(tid: str) -> Any:
        raise OSError("address already in use")

    monkeypatch.setattr(orch, "_start_web_proxy", _boom)
    orch.resume(["tgt_fail_closed"])
    assert store.get_target("tgt_fail_closed")["status"] == "scouting"
    tick(orch)
    # Must re-pause and spawn ZERO live-network runs (never fall back to direct egress!)
    assert store.get_target("tgt_fail_closed")["status"] == "paused"
    assert "failed to start scope proxy" in orch.paused_why["tgt_fail_closed"]
    assert store.list_runs(target_id="tgt_fail_closed", status="running") == []


# ------------------------------------------------------------------ 3. SQLite Sweep Checkpoints & Resumption
def _seed_gateway_web_run(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, tid: str = "tgt_swp") -> tuple[GatewayHandler, str]:
    _seed_web_target_with_scope(store, tmp_path, tid, status="scouting", url="https://api.example.com")
    tok = seed_run(store, run_id=f"run_{tid}", target_id=tid, role="web_deep")
    handler = GatewayHandler(store, config=tmp_cfg)
    return handler, tok


def test_sweep_id_swap_checkpoint_resume_and_params_hash_validation(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler, tok = _seed_gateway_web_run(store, tmp_cfg, tmp_path, "tgt_idswap")
    for i in range(4):
        store.insert_actor_object(
            ActorObject(
                obj_id=f"obj_{i}",
                target_id="tgt_idswap",
                actor="user_a",
                entity_type="order",
                field_name="order_id",
                value=str(100 + i),
                canary_token=f"CANARY_{i}",
                created_at=utc_now_iso(),
            )
        )

    calls: list[str] = []
    block_on_third = True

    def fake_exec(run: Any, tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        calls.append(url)
        if block_on_third and url.endswith("/102"):
            return {"ok": False, "error": "waf_frozen: host cooling down"}
        idx = int(url.rsplit("/", 1)[-1]) - 100
        return {"ok": True, "status": 200, "body": f"leaked CANARY_{idx}", "flow_id": f"flow_{idx}"}

    monkeypatch.setattr(handler, "_execute_scoped_http", fake_exec)

    # First run stops on index 2 (/102) due to waf_frozen
    res1 = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "id_swap", "url": "https://api.example.com/orders/{order_id}", "method": "GET"}
    )
    assert res1["ok"] is True
    assert res1["incomplete"] is True
    assert "waf_frozen" in res1["stopped_reason"]
    ckpt_id = res1["checkpoint_id"]
    assert ckpt_id.startswith("chk_")
    row = store.get_sweep_checkpoint(ckpt_id)
    assert row is not None and row["status"] == "incomplete" and int(row["cursor_index"]) == 2
    assert calls == [
        "https://api.example.com/orders/100",
        "https://api.example.com/orders/101",
        "https://api.example.com/orders/102",
    ]

    # Mismatched endpoint/method/actor must be rejected
    bad = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "id_swap", "url": "https://api.example.com/other/{order_id}", "method": "GET", "resume": ckpt_id}
    )
    assert bad["ok"] is False and "params_hash mismatch" in bad["error"]

    # Resume after cooldown: skips /100 and /101, continues from /102 and /103, merges all 4 findings, marks complete
    block_on_third = False
    calls.clear()
    res2 = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "id_swap", "url": "https://api.example.com/orders/{order_id}", "method": "GET", "resume": ckpt_id}
    )
    assert res2["ok"] is True
    assert not res2.get("incomplete")
    assert res2["resumed_from"] == ckpt_id and res2["checkpoint_completed"] is True
    assert calls == ["https://api.example.com/orders/102", "https://api.example.com/orders/103"]
    assert len(res2["findings"]) == 4
    assert all(f["canary_hit"] is True for f in res2["findings"])
    row2 = store.get_sweep_checkpoint(ckpt_id)
    assert row2 is not None and row2["status"] == "complete"


def test_replay_set_and_authz_matrix_checkpoint_and_resume(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler, tok = _seed_gateway_web_run(store, tmp_cfg, tmp_path, "tgt_rep_am")

    # 1. replay_set via `hb probe --mutations-json` + `--resume`
    rep_calls: list[dict[str, Any]] = []
    fail_rep = True

    def fake_rep(run: Any, tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        parsed = json.loads(body) if isinstance(body, str) else {}
        rep_calls.append(parsed)
        if fail_rep and parsed.get("role") == "admin":
            return {"ok": False, "error": "budget_exhausted"}
        return {"ok": True, "status": 200, "body": f"ok:{parsed.get('role')}", "flow_id": f"flow_r_{parsed.get('role')}"}

    monkeypatch.setattr(handler, "_execute_scoped_http", fake_rep)
    muts = [{"role": "user"}, {"role": "staff"}, {"role": "admin"}, {"role": "superadmin"}]
    r1 = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/profile", "method": "POST", "mutations": muts}
    )
    assert r1["ok"] is True and r1["incomplete"] is True and r1["checkpoint_id"].startswith("chk_")
    assert len(rep_calls) == 3

    fail_rep = False
    rep_calls.clear()
    r2 = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/profile", "method": "POST", "mutations": muts, "resume": r1["checkpoint_id"]}
    )
    assert r2["ok"] is True and not r2.get("incomplete") and r2["checkpoint_completed"] is True
    assert [c["role"] for c in rep_calls] == ["admin", "superadmin"]
    assert len(r2["outcomes"]) == 4
    assert store.get_sweep_checkpoint(r1["checkpoint_id"])["status"] == "complete"

    # 2. authz_matrix via `hb sweep --mode authz-matrix` + `--resume`
    am_calls: list[str] = []
    fail_am = True

    def fake_am(run: Any, tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        am_calls.append(actor)
        if fail_am and actor == "user_b":
            return {"ok": False, "error": "session_expired: user_b cookie invalid"}
        if actor == "unauth":
            return {"ok": True, "status": 401, "body": "unauthorized", "flow_id": "flow_unauth"}
        return {"ok": True, "status": 200, "body": '{"secret":"alice_data"}', "flow_id": f"flow_{actor}"}

    monkeypatch.setattr(handler, "_execute_scoped_http", fake_am)
    actors = ["unauth", "user_a", "user_b", "admin"]
    a1 = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "authz-matrix", "url": "https://api.example.com/vault", "actors": actors}
    )
    assert a1["ok"] is True and a1["incomplete"] is True and a1["checkpoint_id"].startswith("chk_")
    assert am_calls == ["unauth", "user_a", "user_b"]

    fail_am = False
    am_calls.clear()
    a2 = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "authz-matrix", "url": "https://api.example.com/vault", "actors": actors, "resume": a1["checkpoint_id"]}
    )
    assert a2["ok"] is True and not a2.get("incomplete") and a2["checkpoint_completed"] is True
    assert am_calls == ["user_b", "admin"]
    assert a2["matrix"]["user_b"]["same_as_owner"] is True
    assert set(a2["matrix"].keys()) == set(actors)
    assert store.get_sweep_checkpoint(a1["checkpoint_id"])["status"] == "complete"


def test_mine_parameters_checkpoint_resume_and_cli_flags(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Verify CLI parsers accept `--resume` on both `hb sweep` and `hb probe`
    parser = hb.build_parser()
    sw_args = parser.parse_args(["sweep", "https://api.example.com/orders/{id}", "--resume", "chk_123"])
    pb_args = parser.parse_args(["probe", "https://api.example.com/search", "--mine-params", "query", "--resume", "chk_456"])
    assert sw_args.resume == "chk_123"
    assert pb_args.resume == "chk_456"

    handler, tok = _seed_gateway_web_run(store, tmp_cfg, tmp_path, "tgt_mine")
    params = [f"p{i}" for i in range(30)]
    probed_urls: list[str] = []
    stop_second_chunk = True

    def fake_mine(run: Any, tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        probed_urls.append(url)
        if stop_second_chunk and "p15=" in url:
            return {"ok": False, "error": "rate_limit_exceeded"}
        if "p2=" in url:
            return {"ok": True, "status": 200, "body": '{"hit":"p2_found"}', "flow_id": "flow_p2"}
        if "p22=" in url:
            return {"ok": True, "status": 200, "body": '{"hit":"p22_found"}', "flow_id": "flow_p22"}
        return {"ok": True, "status": 200, "body": '{"ok":true}', "flow_id": "flow_base"}

    monkeypatch.setattr(handler, "_execute_scoped_http", fake_mine)

    # First run: chunk 0..14 discovers p2; chunk 15..29 stops on rate_limit
    m1 = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/search", "mine_params": "query", "param_names": params}
    )
    assert m1["ok"] is True
    assert m1["incomplete"] is True
    assert "rate_limit" in m1["stopped_reason"]
    ckpt_id = m1["checkpoint_id"]
    assert ckpt_id.startswith("chk_")
    assert [d["param"] for d in m1["discovered"]] == ["p2"]
    row = store.get_sweep_checkpoint(ckpt_id)
    assert row is not None and row["status"] == "incomplete" and int(row["cursor_index"]) == 15

    # Mismatched actor rejected
    bad = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/search", "actor": "user_b", "mine_params": "query", "param_names": params, "resume": ckpt_id}
    )
    assert bad["ok"] is False and "params_hash mismatch" in bad["error"]

    # Resume: skips chunk 0..14 (never sends p2= again), probes chunk 15..29, discovers p22, merges p2+p22, marks complete
    stop_second_chunk = False
    probed_urls.clear()
    m2 = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/search", "mine_params": "query", "param_names": params, "resume": ckpt_id}
    )
    assert m2["ok"] is True
    assert not m2.get("incomplete")
    assert m2["resumed_from"] == ckpt_id and m2["checkpoint_completed"] is True
    assert all("p2=" not in u for u in probed_urls)
    assert {d["param"] for d in m2["discovered"]} == {"p2", "p22"}
    assert store.get_sweep_checkpoint(ckpt_id)["status"] == "complete"
