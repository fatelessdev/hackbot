"""Fault-injection tests for the 9 v8 Orchestrator & Resilience Fixes (T2.4 / implementation.md §3.7)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import stat
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.paths import work_path
from hackbot.core.store import HuntStore
from hackbot.core.util import hash_cap_token
from hackbot.runtime import hq
from hackbot.runtime.ipc import build_airgap_droid_session
from hackbot.runtime.orchestrator import FRONTIER_LOCKED_ROLES, Orchestrator
from hackbot.runtime.runner import Launcher
from tests.conftest import make_program, make_target
from tests.runtime.test_orchestrator import FakeDaemon, TID, add_candidate, live, tick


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


def _make_world(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path):
    src = _make_repo(tmp_path / "src")
    shared = tmp_path / "shared"
    shared.mkdir()
    store.upsert_program(make_program("prg_res", handle="res-prog"))
    store.upsert_target(make_target(TID, "prg_res", surface_type="code", status="queued", source_path=str(src), shared_folder=str(shared)))
    daemon = FakeDaemon()
    told: list[tuple[str, dict[str, Any]]] = []
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[TID], notifier=lambda t, d: told.append((t, d)))
    return orch, daemon, store, src, shared, told


def test_1_turn_sync_state_persists_in_sqlite_across_restart(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon, store, _, _, told = _make_world(store, tmp_cfg, tmp_path)
    tick(orch)
    cid = add_candidate(store)
    prover = live(store, "prover")
    daemon.finish(prover["chat_id"])
    tick(orch)
    assert store.get_candidate(cid)["status"] == "proving"
    row = store.get_run(prover["run_id"])
    assert row["sent_after_ts"] is not None

    # First idle end without a verdict -> nudge_count persisted to SQLite
    daemon.finish(prover["chat_id"])
    tick(orch)
    row_after = store.get_run(prover["run_id"])
    assert int(row_after["nudge_count"]) == 1
    assert row_after["last_seen_turn_ts"] is not None

    # Restart Orchestrator fresh from SQLite — it hydrates turn_seen/sent_at/nudged_idle without duplicating messages!
    orch2 = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[TID], notifier=lambda t, d: told.append((t, d)))
    before_count = len(daemon.chat_of(store, prover)["messages"])
    tick(orch2)
    assert len(daemon.chat_of(store, prover)["messages"]) == before_count


def test_2_non_blocking_flush_requeues_without_freezing_tick(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon, store, _, _, _ = _make_world(store, tmp_cfg, tmp_path)
    tick(orch)
    cid = add_candidate(store)
    prover = live(store, "prover")
    daemon.finish(prover["chat_id"])
    daemon.fail_sends = 1  # simulate transient IPC failure
    tick(orch)
    # Failed send stays queued in outbox (retry_next_tick) instead of sleeping 45s inside tick()
    assert any(item[0] == "send" and item[1] == prover["run_id"] for item in orch.outbox)
    # Next tick succeeds cleanly
    tick(orch)
    assert not any(item[0] == "send" and item[1] == prover["run_id"] for item in orch.outbox)
    assert f"Candidate {cid}" in daemon.chat_of(store, prover)["messages"][0]


def test_3_frontier_no_downgrade_lock_covers_all_frontier_roles(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    assert {"tiebreaker", "web_deep", "verifier", "chainer", "final_gate"} <= FRONTIER_LOCKED_ROLES
    orch, daemon, store, _, _, told = _make_world(store, tmp_cfg, tmp_path)
    tick(orch)
    cid = add_candidate(store)
    store.set_candidate_status(cid, "tiebreak")
    tick(orch)
    tb = live(store, "tiebreaker")
    daemon.finish(tb["chat_id"])
    tick(orch)
    daemon.finish(tb["chat_id"])
    tick(orch)
    daemon.finish(tb["chat_id"])
    tick(orch)
    assert store.get_target(TID)["status"] == "paused"
    assert not [r for r in store.list_runs(target_id=TID, role="tiebreaker") if r["model_id"] != tmp_cfg.tiebreaker[1]]


def test_4_transient_429_retries_before_pausing_and_safety_refusal_classified(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    orch, daemon, store, _, _, told = _make_world(store, tmp_cfg, tmp_path)
    tick(orch)
    add_candidate(store)
    prover = live(store, "prover")
    daemon.finish(prover["chat_id"])
    tick(orch)

    # First transient 429 -> retry 1/2, NOT paused
    daemon.finish(prover["chat_id"], error="429: rate limit exceeded")
    tick(orch)
    assert store.get_target(TID)["status"] == "scouting"
    assert int(store.get_run(prover["run_id"])["retry_count"]) == 1

    # Second transient 503 -> retry 2/2, still NOT paused
    orch.retry_after.clear()
    daemon.finish(prover["chat_id"], error="503 service unavailable")
    tick(orch)
    assert store.get_target(TID)["status"] == "scouting"
    assert int(store.get_run(prover["run_id"])["retry_count"]) == 2

    # Third transient 529 -> exhausted retries, NOW pauses
    orch.retry_after.clear()
    daemon.finish(prover["chat_id"], error="529 overloaded")
    tick(orch)
    assert store.get_target(TID)["status"] == "paused"

    # Separate test: safety refusal classification pauses immediately with safety_refusal tag
    orch.resume()
    tick(orch)
    daemon.finish(prover["chat_id"], error="content_policy: I cannot assist with this request")
    tick(orch)
    assert store.get_target(TID)["status"] == "paused"
    assert "safety_refusal" in orch.paused_why[TID]


def test_5_per_run_id_final_gate_token_isolation_and_airgap_droid_shield_false(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    ds = build_airgap_droid_session(
        role="web_deep",
        hb_sandbox={"surface": "web"},
        hb_pre_compact_hook={"command": "hb compact-brief --target t1", "timeout": 15},
    )
    assert ds["droidShieldEnabled"] is False
    assert ds["hbSandbox"]["surface"] == "web"
    assert ds["hbPreCompactHook"]["command"] == "hb compact-brief --target t1"

    store.upsert_program(make_program("prg_fg", handle="fg-prog"))
    shared = tmp_path / "shared_web"
    shared.mkdir()
    store.upsert_target(make_target("tgt_web_fg", "prg_fg", surface_type="web", status="scouting", shared_folder=str(shared)))
    daemon = FakeDaemon()
    launcher = Launcher(store, daemon, tmp_cfg)
    r1, tok1 = launcher.new_run("tgt_web_fg", "final_gate", "agy", "gemini-4-neon-high")
    r2, tok2 = launcher.new_run("tgt_web_fg", "final_gate", "agy", "gemini-4-neon-high")
    asyncio.run(launcher.launch(r1, tok1))
    asyncio.run(launcher.launch(r2, tok2))
    # Web final_gate launches inside bwrap (never host full-access) with per-run isolated capability tokens
    chats = list(daemon.chats.values())
    assert len(chats) == 2
    for call, run_row, tok in zip(chats, (r1, r2), (tok1, tok2)):
        assert call.get("access") != "full-access"
        ds_call = call.get("droid_session") or {}
        sb = ds_call.get("hbSandbox") or {}
        assert sb.get("allowNetwork") is False
        assert hash_cap_token(str(ds_call.get("hbCapToken") or "")) == run_row["cap_token_hash"]
        assert str(shared) not in list(sb.get("readOnlyRoots") or [])
    assert not (tmp_cfg.work_dir / "tgt_web_fg" / "final_gate" / str(r1["run_id"]) / ".hb-token").exists()


def test_6_paused_with_zero_active_runs_skips_list_sessions_and_lazy_web_spawn(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    shared = tmp_path / "web_shared"
    shared.mkdir()
    store.upsert_program(make_program("prg_w", handle="web-prog", anti_ai_status="allowed"))
    store.upsert_target(make_target("tgt_web_1", "prg_w", surface_type="web", status="queued", shared_folder=str(shared)))
    daemon = FakeDaemon()
    list_calls = 0
    orig_list = daemon.list_sessions

    async def counting_list():
        nonlocal list_calls
        list_calls += 1
        return await orig_list()

    daemon.list_sessions = counting_list  # type: ignore[method-assign]
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=["tgt_web_1"])
    orch.follow_hq = True
    hq.write_settings(tmp_cfg, paused=True, hunting=[])
    tick(orch)
    assert list_calls == 0  # §3.7 #9: paused + 0 active runs skips IPC polling completely!

    # Unpause -> default unified web variant (`var-04-solo`) spawns ONLY `web_deep` (no cartographer/verifier at T+0)
    hq.write_settings(tmp_cfg, paused=False, hunting=["tgt_web_1"])
    tick(orch)
    roles = [str(r["role"]) for r in store.list_runs(target_id="tgt_web_1")]
    assert roles == ["web_deep"]


def test_7_final_gate_nudged_reaped_restarted_with_candidate_and_connection_error_retried(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    import concurrent.futures
    from hackbot.core.models import Observation
    from hackbot.core.util import utc_now_iso
    from hackbot.surfaces import registry as surf_reg

    # 1. Registry bootstrap race lock under concurrent calls
    surf_reg._BOOTSTRAPPED = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        drivers = list(ex.map(lambda _: surf_reg.driver_for("web"), range(16)))
    assert all(d.surface_types == ("web",) for d in drivers)

    shared = tmp_cfg.var_dir / "shared_fg_resilience"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_program(make_program("prg_fg", handle="fg-prog"))
    store.upsert_target(make_target("tgt_fg", "prg_fg", surface_type="web", status="scouting", shared_folder=str(shared)))
    store.insert_observation(
        Observation(
            flow_id="flow_fg_1",
            ts=utc_now_iso(),
            target_id="tgt_fg",
            actor_profile="user_b",
            host="app.example.com",
            method="GET",
            path_shape="/api/orders/1",
            status=200,
            content_type="application/json",
            body_hash="h",
            body_len=12,
            flow_file_ref="/tmp/none.json.gz",
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )
    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=["tgt_fg"], notifier=lambda *a: None)
    # Prevent Stage 0 spawn; attach a tiebreak candidate + final_gate directly
    seed_run_row = store.insert_run
    from tests.seed import seed_run
    seed_run(store, run_id="run_deep_src", target_id="tgt_fg", role="web_deep")
    store.update_run_status("run_deep_src", "done", ended=True)
    cid = store.add_candidate(
        target_id="tgt_fg",
        reporter=store.get_run("run_deep_src"),
        title="Cross-tenant order exposure",
        locations=["GET /api/orders/{id}"],
        shipped_version="live",
        attacker_story="user_b reads user_a order",
    )
    store.set_candidate_status(cid, "tiebreak")

    # 2. final_gate ending Turn 1 without verdict receives concrete nudge (never silently dropped)
    fg = orch.new_run("tgt_fg", "final_gate")
    tick(orch)
    fg = store.get_run(str(fg["run_id"]))
    from hackbot.surfaces.web.pipeline import prepare_final_gate_candidate
    prepare_final_gate_candidate(store, tmp_cfg, "tgt_fg", store.get_candidate(cid), fg)
    fg = store.get_run(str(fg["run_id"]))
    assert int(fg["current_cand_id"]) == cid

    # Simulate transient Connection error -> retried rather than immediate pause
    daemon.finish(fg["chat_id"], error="Connection error.")
    tick(orch)
    assert store.get_target("tgt_fg")["status"] == "scouting"
    assert int(store.get_run(str(fg["run_id"]))["retry_count"]) == 1
    assert str(fg["run_id"]) in orch.retry_after

    # Simulate Daemon reaping session for session_inactivity (`lastTurnOutcome=null`, status="idle") past stall_timeout
    orch.retry_after.clear()
    orch.queued.clear()
    orch.outbox.clear()
    daemon.frames[str(fg["chat_id"])] = {"reset": [{"role": "assistant", "parts": [{"kind": "text", "text": "reading evidence"}]}]}
    daemon.sessions[str(fg["chat_id"])] = {"status": "idle", "lastTurnOutcome": None}
    old_iso = "2020-01-01T00:00:00Z"
    store.conn.execute("UPDATE runs SET last_progress_at=? WHERE run_id=?", (old_iso, str(fg["run_id"])))
    store.conn.commit()
    tick(orch)
    # First reap/idle pass nudges once with final_gate verdict format
    fg_after = store.get_run(str(fg["run_id"]))
    assert int(fg_after["nudge_count"]) == 1
    fg_msgs = daemon.chats[str(fg["chat_id"])]["messages"]
    assert any("--file approve" in str(m) for m in fg_msgs)

    # Still reaped & idle past another stall_timeout -> rotated and fresh final_gate immediately receives candidate!
    orch.queued.clear()
    daemon.sessions[str(fg["chat_id"])] = {"status": "idle", "lastTurnOutcome": None}
    store.conn.execute("UPDATE runs SET last_progress_at=? WHERE run_id=?", (old_iso, str(fg["run_id"])))
    store.conn.commit()
    tick(orch)
    assert store.get_run(str(fg["run_id"]))["status"] == "rotated"
    fg2 = store.live_run("tgt_fg", "final_gate")
    assert fg2 is not None and str(fg2["run_id"]) != str(fg["run_id"])
    assert int(fg2["current_cand_id"]) == cid
