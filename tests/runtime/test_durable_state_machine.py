"""Unit tests for the durable SQLite state machine and atomic transitions (Requirements 1-8)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation
from hackbot.core.store import FINAL_STATUSES, HuntStore
from hackbot.core.util import parse_iso_ts, utc_now_iso
from hackbot.runtime import pipeline as rt_pipeline
from hackbot.runtime.orchestrator import MAX_SEND_TRIES, NUDGE_SILENT_WEB, Orchestrator
from hackbot.surfaces.web.pipeline import _dispatch_template1_web_target
from hackbot.variants.relay import dispatch_relay_target, save_relay_state
from tests.conftest import make_program, make_target
from tests.runtime.test_orchestrator import FakeDaemon
from tests.seed import seed_run


class _FakeProxy:
    def __init__(self, url: str = "http://127.0.0.1:18999") -> None:
        self.url = url
        self.alive = True
        self.stopped = False

    def is_alive(self) -> bool:
        return self.alive

    async def stop(self) -> None:
        self.stopped = True
        self.alive = False


def _make_web_target(
    store: HuntStore,
    tmp_path: Path,
    *,
    program_id: str = "prg_sm",
    target_id: str = "tgt_sm",
    status: str = "scouting",
) -> tuple[str, Path]:
    shared = tmp_path / f"shared_{target_id}"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_program(
        make_program(
            program_id,
            platform="bugcrowd",
            handle=f"handle-{program_id}",
            scope_obj={"include": ["app.example.com"], "exclude": [], "blocked_paths": ["/logout"]},
        )
    )
    store.upsert_target(
        make_target(target_id, program_id, surface_type="web", status=status, shared_folder=str(shared))
    )
    return target_id, shared


# ------------------------------------------------------------------ Req 1: resume() for web/mobile
def test_req1_resume_restores_paused_web_target_status_nudges_and_restores_proxy(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: Any
) -> None:
    tid, _ = _make_web_target(store, tmp_path, program_id="prg_w1", target_id="tgt_w1", status="paused")

    # Seed a live verifier holding a candidate
    seed_run(store, run_id="run_ver_resume", target_id=tid, role="verifier")
    store.set_run_session("run_ver_resume", chat_id="chat_ver_1")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_ver_resume"),
        title="IDOR",
        locations=["GET /api/x"],
        shipped_version="live",
        attacker_story="cross-tenant",
    )
    store.set_candidate_status(cid, "checking")
    store.set_current_cand("run_ver_resume", cid)

    daemon = FakeDaemon()
    daemon.chats["chat_ver_1"] = {"messages": [], "commands": []}
    daemon.sessions["chat_ver_1"] = {"status": "idle", "lastTurnOutcome": {"finishedAt": "2020-01-01T00:00:01Z", "status": "completed"}}

    tmp_cfg.web_proxy_enabled = True
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)
    orch.paused_why[tid] = "transient outage"

    orch.resume()
    assert tid not in orch.paused_why
    assert store.get_target(tid)["status"] == "scouting"
    assert any(item[0] == "send" and item[1] == "run_ver_resume" and f"candidate {cid}" in item[2] for item in orch.outbox)

    # Also test chaining status restoration when a chainer ran, plus proxy restoration via _check_web_proxies()
    tid2, _ = _make_web_target(store, tmp_path, program_id="prg_w2", target_id="tgt_w2", status="paused")
    seed_run(store, run_id="run_chainer_done", target_id=tid2, role="chainer")
    store.update_run_status("run_chainer_done", "done", ended=True)
    orch.paused_why[tid2] = "manual pause"

    started_proxies: list[str] = []

    async def fake_start_proxy(target_id: str) -> Any:
        started_proxies.append(target_id)
        p = _FakeProxy(f"http://127.0.0.1:18{len(started_proxies):03d}")
        orch._web_proxies[target_id] = p
        return p

    monkeypatch.setattr(orch, "_start_web_proxy", fake_start_proxy)
    orch.resume()
    assert store.get_target(tid2)["status"] == "chaining"
    assert tid2 not in orch.paused_why

    asyncio.run(orch._check_web_proxies())
    assert tid2 in started_proxies
    assert tid2 in orch._web_proxies


# ------------------------------------------------------------------ Req 2: verifier/jury checking requeue + startup orphan sweep
def test_req2_verifier_checking_requeued_on_recover_replace_dead_proxy_and_orphan_sweep(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    tid, _ = _make_web_target(store, tmp_path, program_id="prg_v2", target_id="tgt_v2", status="scouting")
    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)

    # 1. _recover_starts(): verifier run with no chat_id -> candidate reverted from checking -> queued
    seed_run(store, run_id="run_ver_nochat", target_id=tid, role="verifier")
    v1 = store.get_run("run_ver_nochat")
    c1 = store.add_candidate(
        target_id=tid, reporter=v1, title="Bug 1", locations=["/a"], shipped_version="live", attacker_story="s1"
    )
    store.set_candidate_status(c1, "checking")
    store.set_current_cand("run_ver_nochat", c1)

    # Orphaned web checking candidate (no live run) & orphaned proving candidate
    c_orphan_web = store.add_candidate(
        target_id=tid, reporter=v1, title="Orphan web checking", locations=["/b"], shipped_version="live", attacker_story="s2"
    )
    store.set_candidate_status(c_orphan_web, "checking")
    c_orphan_proving = store.add_candidate(
        target_id=tid, reporter=v1, title="Orphan proving", locations=["/c"], shipped_version="live", attacker_story="s3"
    )
    store.set_candidate_status(c_orphan_proving, "proving")

    # Code target with candidate waiting in checking for checker MUST NOT be reverted by startup sweep
    store.upsert_program(make_program("prg_code_sw", handle="code-sw"))
    store.upsert_target(make_target("tgt_code_sw", "prg_code_sw", surface_type="code", status="verifying", shared_folder=str(tmp_path / "shared_c")))
    seed_run(store, run_id="run_code_lead", target_id="tgt_code_sw", role="scout_lead")
    code_rep = store.get_run("run_code_lead")
    store.update_run_status("run_code_lead", "ended", ended=True)
    c_code_checking = store.add_candidate(
        target_id="tgt_code_sw", reporter=code_rep, title="Code waiting for checker", locations=["a.py:1"], shipped_version="v1", attacker_story="s"
    )
    store.set_candidate_status(c_code_checking, "checking")

    orch._recover_starts()
    assert store.get_candidate(c1)["status"] == "queued"
    assert store.get_candidate(c_orphan_web)["status"] == "queued"
    assert store.get_candidate(c_orphan_proving)["status"] == "queued"
    assert store.get_candidate(c_code_checking)["status"] == "checking"

    # 2. replace(): rotating a verifier holding a checking candidate reverts it to queued
    store.set_target_status(tid, "scouting")
    seed_run(store, run_id="run_ver_rot", target_id=tid, role="verifier")
    store.set_run_session("run_ver_rot", chat_id="chat_v2")
    daemon.chats["chat_v2"] = {"messages": [], "commands": []}
    daemon.sessions["chat_v2"] = {"status": "running"}
    store.set_candidate_status(c1, "checking")
    store.set_current_cand("run_ver_rot", c1)
    asyncio.run(orch.replace(store.get_run("run_ver_rot"), "stuck"))
    assert store.get_candidate(c1)["status"] == "queued"

    # 3. _hard_fail_dead_proxy(): jury/verifier holding checking candidate reverts it to queued
    store.set_target_status(tid, "scouting")
    seed_run(store, run_id="run_jury_proxy", target_id=tid, role="jury")
    store.set_run_session("run_jury_proxy", chat_id="chat_v3")
    daemon.chats["chat_v3"] = {"messages": [], "commands": []}
    daemon.sessions["chat_v3"] = {"status": "running"}
    store.set_candidate_status(c1, "checking")
    store.set_current_cand("run_jury_proxy", c1)
    asyncio.run(orch._hard_fail_dead_proxy(tid, "http://127.0.0.1:18080", "died"))
    assert store.get_candidate(c1)["status"] == "queued"


# ------------------------------------------------------------------ Req 3: sent_after_ts deferred to flush & cleared on drop
def test_req3_sent_after_ts_persists_only_after_flush_and_clears_on_drop(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    tid, _ = _make_web_target(store, tmp_path, program_id="prg_s3", target_id="tgt_s3", status="scouting")
    seed_run(store, run_id="run_s3", target_id=tid, role="verifier")
    store.set_run_session("run_s3", chat_id="chat_s3")
    run = store.get_run("run_s3")

    daemon = FakeDaemon()
    daemon.chats["chat_s3"] = {"messages": [], "commands": []}
    daemon.finish("chat_s3")
    finished_at = daemon.sessions["chat_s3"]["lastTurnOutcome"]["finishedAt"]

    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)
    orch.sessions = {"chat_s3": daemon.sessions["chat_s3"]}

    # post() does NOT persist sent_after_ts to SQLite yet (safe across crash between post & flush)
    orch.post(run, "Verify candidate 1")
    assert orch.sent_after["run_s3"] == finished_at
    assert store.get_run("run_s3")["sent_after_ts"] is None

    # Failing MAX_SEND_TRIES times drops the message and clears sent_after_ts in memory & SQLite
    daemon.fail_sends = MAX_SEND_TRIES
    for _ in range(MAX_SEND_TRIES):
        asyncio.run(orch.flush())
    assert "run_s3" not in orch.sent_after
    assert store.get_run("run_s3")["sent_after_ts"] is None
    assert orch.idle(store.get_run("run_s3")) is True

    # Successful flush persists sent_after_ts to SQLite
    orch.post(store.get_run("run_s3"), "Verify candidate 1 retry")
    assert store.get_run("run_s3")["sent_after_ts"] is None
    asyncio.run(orch.flush())
    assert store.get_run("run_s3")["sent_after_ts"] == finished_at


# ------------------------------------------------------------------ Req 4: SQLite hydration & persisted Pipeline nudged_cand_id
def test_req4_restart_hydrates_timers_watchdog_and_persisted_nudged_cand_id(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    tid, _ = _make_web_target(store, tmp_path, program_id="prg_h4", target_id="tgt_h4", status="scouting")
    seed_run(store, run_id="run_h4", target_id=tid, role="verifier")
    store.set_run_session("run_h4", chat_id="chat_h4")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_h4"),
        title="SQLi",
        locations=["/q"],
        shipped_version="live",
        attacker_story="sqli",
    )
    store.set_current_cand("run_h4", cid)

    retry_iso = "2026-12-10T10:00:00Z"
    silent_iso = "2026-12-10T09:50:00Z"
    unatt_iso = "2026-12-10T09:55:00Z"
    wd_state = {"fixation_nudged": True, "count": 2}
    store.update_run_sync(
        "run_h4",
        retry_after_at=retry_iso,
        silent_nudge_at=silent_iso,
        silent_nudge_cand_id=cid,
        unattended_count=2,
        unattended_at=unatt_iso,
        nudged_cand_id=cid,
        watchdog_state_json=json.dumps(wd_state),
    )

    daemon = FakeDaemon()
    orch2 = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)
    assert orch2.retry_after["run_h4"] == parse_iso_ts(retry_iso).timestamp()
    assert orch2.nudged_silent["run_h4"] == (parse_iso_ts(silent_iso).timestamp(), cid)
    assert orch2.told_unattended["run_h4"] == (2, parse_iso_ts(unatt_iso).timestamp())
    assert orch2._web_watchdog_state["run_h4"] == wd_state
    assert orch2.pipeline.was_nudged(store.get_run("run_h4")) is True
    assert not hasattr(orch2.pipeline, "_nudged")

    # Pre-v8 DB without user_version=8 fails fast on HuntStore init (no _add_columns migration);
    # fresh v8 HuntStore natively carries all 7 durable timer/watchdog columns in runs.
    legacy_db = tmp_path / "legacy.sqlite"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute(
        """
        CREATE TABLE runs (
            run_id TEXT PRIMARY KEY, target_id TEXT NOT NULL, role TEXT NOT NULL, harness TEXT NOT NULL,
            model_id TEXT NOT NULL, model_family TEXT NOT NULL, chat_id TEXT, session_id TEXT,
            session_title TEXT, parent_run_id TEXT, script_mode TEXT NOT NULL, cap_token_hash TEXT UNIQUE,
            current_cand_id INTEGER, verdicts_seen_at TEXT, status TEXT NOT NULL DEFAULT 'running',
            last_progress_at TEXT NOT NULL, started_at TEXT NOT NULL, ended_at TEXT
        )
        """
    )
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version"):
        HuntStore(legacy_db, config=tmp_cfg)
    cols = {r[1] for r in store.conn.execute("PRAGMA table_info(runs)")}
    for col in (
        "retry_after_at",
        "silent_nudge_at",
        "silent_nudge_cand_id",
        "unattended_count",
        "unattended_at",
        "nudged_cand_id",
        "watchdog_state_json",
    ):
        assert col in cols


# ------------------------------------------------------------------ Req 5: silent-stall timeout for busy non-candidate web roles
def test_req5_silent_busy_web_deep_steered_once_then_replaced(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    tid, _ = _make_web_target(store, tmp_path, program_id="prg_st5", target_id="tgt_st5", status="scouting")
    tmp_cfg.stall_timeout_seconds = 60

    seed_run(store, run_id="run_wd_stall", target_id=tid, role="web_deep")
    store.set_run_session("run_wd_stall", chat_id="chat_wd_stall")
    old_iso = "2020-01-01T00:00:00Z"
    store.conn.execute("UPDATE runs SET last_progress_at=? WHERE run_id=?", (old_iso, "run_wd_stall"))
    store.conn.commit()

    daemon = FakeDaemon()
    daemon.chats["chat_wd_stall"] = {"messages": [], "commands": []}
    daemon.sessions["chat_wd_stall"] = {"status": "running"}

    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)
    orch._recovered = True
    orch.sessions = {"chat_wd_stall": daemon.sessions["chat_wd_stall"]}

    # First silent window -> steer once and persist silent_nudge_at
    t1 = parse_iso_ts("2020-01-01T00:02:00Z").timestamp()
    asyncio.run(orch._watch_agent(store.get_run("run_wd_stall"), daemon.sessions["chat_wd_stall"], t1))
    steers = [c for c in daemon.chats["chat_wd_stall"]["commands"] if c.get("kind") == "steer"]
    assert len(steers) == 1
    assert steers[0]["prompt"] == NUDGE_SILENT_WEB
    assert store.get_run("run_wd_stall")["silent_nudge_at"] is not None
    assert store.get_run("run_wd_stall")["status"] == "running"

    # Second silent window -> replace() rotates the run
    t2 = t1 + tmp_cfg.stall_timeout_seconds + 1
    asyncio.run(orch._watch_agent(store.get_run("run_wd_stall"), daemon.sessions["chat_wd_stall"], t2))
    assert store.get_run("run_wd_stall")["status"] == "rotated"


# ------------------------------------------------------------------ Req 6: 410 breaker calls _pause() and proxy stays alive for wrap-up
def test_req6_410_breaker_calls_pause_and_keeps_proxy_alive_during_wrapup(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    tid, _ = _make_web_target(store, tmp_path, program_id="prg_410", target_id="tgt_410", status="scouting")
    seed_run(store, run_id="run_410", target_id=tid, role="web_deep")
    store.set_run_session("run_410", chat_id="chat_410")

    now_iso = utc_now_iso()
    for i in range(6):
        store.insert_observation(
            Observation(
                flow_id=f"flow_410_{i}",
                ts=now_iso,
                target_id=tid,
                actor_profile="user_a",
                host="app.example.com",
                method="GET",
                path_shape=f"/api/v1/path_{i % 3}",
                status=410,
                content_type="application/json",
                body_hash=f"h{i}",
                body_len=10,
                flow_file_ref="/tmp/none.json.gz",
                entities_json="{}",
                scope_status="in_scope",
                unreliable=0,
            )
        )

    daemon = FakeDaemon()
    daemon.chats["chat_410"] = {"messages": [], "commands": []}
    daemon.sessions["chat_410"] = {"status": "running"}
    notified: list[tuple[str, dict[str, Any]]] = []
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid], notifier=lambda t, d: notified.append((t, d)))
    proxy = _FakeProxy()
    orch._web_proxies[tid] = proxy

    now_ts = parse_iso_ts(now_iso).timestamp()
    asyncio.run(orch._maybe_steer_web_hunter(store.get_run("run_410"), now_ts))

    # _pause() was called: target paused, paused_why set, notifier invoked, hunter steered
    assert store.get_target(tid)["status"] == "paused"
    assert "target_gone_410" in orch.paused_why.get(tid, "")
    assert notified and "410" in notified[0][1]["why"]
    assert any(c.get("kind") == "steer" and "410 Gone" in c.get("prompt", "") for c in daemon.chats["chat_410"]["commands"])

    # Proxy stays alive while run_410 is still wrapping up
    asyncio.run(orch._cleanup_finished_web_proxies())
    assert tid in orch._web_proxies and not proxy.stopped

    # Once wrap-up deadline expires, proxy is stopped
    orch._proxy_wrapup_deadlines[tid] = 0.0
    asyncio.run(orch._cleanup_finished_web_proxies())
    assert tid not in orch._web_proxies and proxy.stopped

    # Also verify proxy stops immediately when live runs exit
    proxy2 = _FakeProxy()
    orch._web_proxies[tid] = proxy2
    store.update_run_status("run_410", "done", ended=True)
    asyncio.run(orch._cleanup_finished_web_proxies())
    assert tid not in orch._web_proxies and proxy2.stopped


# ------------------------------------------------------------------ Req 7 & 8: held in FINAL_STATUSES + template1 & relay error caps
def test_req7_and_req8_held_is_final_and_template1_and_relay_pause_on_error_cap(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    assert "held" in FINAL_STATUSES
    assert rt_pipeline.is_final("held") is True

    # Template-1 stage respawn cap
    tid, _ = _make_web_target(store, tmp_path, program_id="prg_t1", target_id="tgt_t1", status="scouting")
    tmp_cfg.max_role_error_retries = 2
    for i in range(2):
        rid = f"run_carto_err_{i}"
        seed_run(store, run_id=rid, target_id=tid, role="cartographer")
        store.update_run_status(rid, "errored", ended=True)

    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)
    _dispatch_template1_web_target(orch, tid)
    assert store.get_target(tid)["status"] == "paused"
    assert "cartographer errored 2 times" in orch.paused_why.get(tid, "")

    # Relay variant pauses when all waves errored without any done web_deep
    tid2, shared_rel = _make_web_target(store, tmp_path, program_id="prg_rel", target_id="tgt_rel", status="scouting")
    tmp_cfg.relay_max_waves = 2
    for i in range(2):
        rid = f"run_rel_err_{i}"
        seed_run(store, run_id=rid, target_id=tid2, role="web_deep")
        store.update_run_status(rid, "errored", ended=True)
    save_relay_state(
        shared_rel,
        {
            "started_at": utc_now_iso(),
            "current_wave": 2,
            "waves": [
                {"wave": 1, "run_id": "run_rel_err_0", "ended_at": utc_now_iso()},
                {"wave": 2, "run_id": "run_rel_err_1", "ended_at": utc_now_iso()},
            ],
        },
    )
    dispatch_relay_target(orch, tid2)
    assert store.get_target(tid2)["status"] == "paused"
    assert "errored without finishing" in orch.paused_why.get(tid2, "")
