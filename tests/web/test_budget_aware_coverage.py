"""Tests for the budget-aware, progress-gated, run-scoped web coverage state machine."""

from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from hackbot import cli
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Fact, Observation, Run
from hackbot.core.store import HuntStore
from hackbot.core.util import generate_cap_token, utc_now_iso
from hackbot.runtime.runner import coverage_hook_command
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web import coverage as web_cov
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web.watchdog import evaluate_web_hunter_steer
from tests.conftest import make_program, make_target


def _iso_ago(minutes: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _setup_web_target(
    store: HuntStore,
    cfg: HackbotConfig,
    *,
    prog_id: str = "prg_cov_sm",
    tid: str = "tgt_cov_sm",
    handle: str = "cov-sm",
    status: str = "scouting",
) -> tuple[str, str]:
    store.upsert_program(
        make_program(
            prog_id,
            platform="bugcrowd",
            handle=handle,
            scope_obj={"include": ["https://api.example.test/"], "exclude": []},
            max_rps=10.0,
        )
    )
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        make_target(tid, prog_id, surface_type="web", status=status, shared_folder=str(shared))
    )
    driver_for("web").prepare(cfg, store, tid)
    if status != "scouting":
        store.update_target_status(tid, status)
    return prog_id, tid


def _insert_run(
    store: HuntStore,
    *,
    run_id: str,
    tid: str,
    role: str = "web_deep",
    status: str = "running",
    started_at: str | None = None,
    ended_at: str | None = None,
) -> None:
    _tok, tok_hash = generate_cap_token()
    ts = started_at or utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=tid,
            role=role,
            harness="acp.daemon-droid",
            model_id="custom:model-test",
            model_family="deepseek",
            script_mode="on",
            cap_token_hash=tok_hash,
            session_id=f"sess-{run_id}",
            session_title=role,
            status=status,
            last_progress_at=ts,
            started_at=ts,
            ended_at=ended_at,
        )
    )


def _insert_obs(
    store: HuntStore,
    tid: str,
    *,
    flow_id: str,
    path: str = "/api/v1/items",
    actor: str = "user_a",
    host: str = "api.example.test",
    method: str = "GET",
    status: int = 200,
    ts: str | None = None,
    body_hash: str = "bh1",
) -> None:
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=ts or utc_now_iso(),
            target_id=tid,
            actor_profile=actor,
            host=host,
            method=method,
            path_shape=path,
            status=status,
            content_type="application/json",
            body_hash=body_hash,
            body_len=64,
            flow_file_ref="/tmp/none.json.gz",
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )


def test_run_id_propagation_and_legacy_role_state_path_removed(tmp_cfg: HackbotConfig) -> None:
    cmd = coverage_hook_command(tmp_cfg, "tgt_1", role="web_deep", run_id="run_abc123")
    assert "--target tgt_1" in cmd
    assert "--role web_deep" in cmd
    assert "--run-id run_abc123" in cmd

    sp = web_cov.state_path(tmp_cfg.var_dir, "tgt_1", run_id="run_abc123")
    assert sp.name == "web-coverage-tgt_1-run_abc123.json"

    with pytest.raises(TypeError):
        web_cov.state_path(tmp_cfg.var_dir, "tgt_1", role="web_deep")  # type: ignore[call-arg]


def test_remaining_hunt_minutes_prefers_run_id_then_live_then_newest_never_oldest(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tmp_cfg.max_hunt_minutes = 60
    _pid, tid = _setup_web_target(store, tmp_cfg, prog_id="prg_rem", tid="tgt_rem", handle="rem")

    # Oldest run started 55m ago (5m remaining); newer run started 10m ago (50m remaining).
    _insert_run(store, run_id="run_old", tid=tid, role="web_deep", status="done", started_at=_iso_ago(55), ended_at=_iso_ago(30))
    _insert_run(store, run_id="run_new", tid=tid, role="web_deep", status="done", started_at=_iso_ago(10), ended_at=_iso_ago(5))

    # Explicit run_id lookup
    rem_old = web_cov._remaining_hunt_minutes(tmp_cfg, store, tid, role="web_deep", run_id="run_old")
    assert rem_old is not None and 2.0 <= rem_old <= 8.0

    # No live run and no run_id: MUST pick runs[0] (newest), never runs[-1] (oldest)
    rem_newest = web_cov._remaining_hunt_minutes(tmp_cfg, store, tid, role="web_deep")
    assert rem_newest is not None and 45.0 <= rem_newest <= 55.0

    # Live run takes precedence over ended runs when run_id is omitted
    _insert_run(store, run_id="run_live", tid=tid, role="web_deep", status="running", started_at=_iso_ago(2))
    rem_live = web_cov._remaining_hunt_minutes(tmp_cfg, store, tid, role="web_deep")
    assert rem_live is not None and 55.0 <= rem_live <= 60.0


def test_state_machine_blocks_stop2_and_stop3_with_progress_then_exits_on_zero_progress(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tmp_cfg.max_hunt_minutes = 60
    pid, tid = _setup_web_target(store, tmp_cfg, prog_id="prg_prog", tid="tgt_prog", handle="prog")
    store.merge_twin_sidecar("prog", "routes", ["/api/v1/orders/1", "/api/v1/billing/2", "/api/v1/admin/3"])
    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={})
    _insert_run(store, run_id="run_prog_1", tid=tid, role="web_deep", status="running", started_at=_iso_ago(15))
    _insert_obs(store, tid, flow_id="f1", path="/api/v1/orders/{id}", actor="user_a")

    # Stop #1: 45m remaining (> 10m floor), untouched routes + 0 candidates -> BLOCK
    r1 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_prog_1")
    assert r1["block"] is True and r1["stop_count"] == 1 and r1["zero_progress_stops"] == 0

    # Progress via new observation -> Stop #2 MUST STILL BLOCK (no unconditional Stop #2 exit!)
    _insert_obs(store, tid, flow_id="f2", path="/api/v1/billing/{id}", actor="user_a")
    r2 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_prog_1")
    assert r2["block"] is True and r2["stop_count"] == 2 and r2["zero_progress_stops"] == 0
    assert r2["progress_deltas"]["observations"] == 1

    # Progress via inspected flow -> Stop #3 MUST STILL BLOCK
    web_ops.record_inspected_flow(tmp_cfg.var_dir, tid, "f2")
    r3 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_prog_1")
    assert r3["block"] is True and r3["stop_count"] == 3 and r3["zero_progress_stops"] == 0
    assert r3["progress_deltas"]["inspected_flows"] == 1

    # Progress via new fact -> Stop #4 MUST STILL BLOCK
    store.insert_fact(
        Fact(
            fact_id="fct_p1",
            program_id=pid,
            target_id=tid,
            fact_kind="unknown",
            summary="Checking admin gate",
            created_at=utc_now_iso(),
        )
    )
    r4 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_prog_1")
    assert r4["block"] is True and r4["stop_count"] == 4 and r4["zero_progress_stops"] == 0
    assert r4["progress_deltas"]["facts"] == 1

    # Stop #5 with ZERO progress -> reaches MAX_ZERO_PROGRESS_STOPS cap and exits cleanly
    r5 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_prog_1")
    assert r5["block"] is False
    assert r5["exit_reason"] == "zero_progress_cap"
    assert r5["zero_progress_stops"] == web_cov.MAX_ZERO_PROGRESS_STOPS
    assert store.get_target(tid)["scout_ended_at"] is not None

    # Retried run_prog_2 gets completely fresh run-scoped stop state (does not inherit run_prog_1 stops)
    _insert_run(store, run_id="run_prog_2", tid=tid, role="web_deep", status="running", started_at=_iso_ago(1))
    r_retry = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_prog_2")
    assert r_retry["block"] is True and r_retry["stop_count"] == 1


def test_state_machine_requires_deeper_route_group_probing_above_budget_floor(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tmp_cfg.max_hunt_minutes = 60
    _pid, tid = _setup_web_target(store, tmp_cfg, prog_id="prg_depth", tid="tgt_depth", handle="depth")
    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={})
    _insert_run(store, run_id="run_depth", tid=tid, role="web_deep", status="running", started_at=_iso_ago(10))
    # Only 1 non-recon hit on /api/v1/items, plus unauth hit on /api/v1/other (both shallow: 1 hit each)
    _insert_obs(store, tid, flow_id="fd1", path="/api/v1/items", actor="user_a")
    _insert_obs(store, tid, flow_id="fd2", path="/api/v1/other", actor="unauth")
    store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_depth"),
        title="Filed bug",
        locations=["GET /api/v1/items"],
        shipped_version="live",
        attacker_story="proved",
    )

    # All hosts/actors/routes touched and 1 candidate filed, but route groups only have 1 hit each with 50m left -> BLOCK
    r1 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_depth")
    assert r1["block"] is True
    assert "/api/v1/items" in r1["shallow_route_groups"]
    assert "/api/v1/other" in r1["shallow_route_groups"]
    assert "lightly probed" in r1["reason"].lower()

    # Probe both route groups a second time -> shallow gaps clear -> clean exit!
    _insert_obs(store, tid, flow_id="fd3", path="/api/v1/items", actor="unauth")
    _insert_obs(store, tid, flow_id="fd4", path="/api/v1/other", actor="user_a")
    r2 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_depth")
    assert r2["block"] is False
    assert r2["exit_reason"] == "gaps_cleared"
    assert r2["shallow_route_groups"] == []


def test_state_machine_allows_clean_exit_below_budget_floor(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    tmp_cfg.max_hunt_minutes = 60
    _pid, tid = _setup_web_target(store, tmp_cfg, prog_id="prg_floor", tid="tgt_floor", handle="floor")
    store.merge_twin_sidecar("floor", "routes", ["/api/v1/untouched"])
    # 55m elapsed -> 5m remaining (<= 10m exit floor)
    _insert_run(store, run_id="run_floor", tid=tid, role="web_deep", status="running", started_at=_iso_ago(55))
    _insert_obs(store, tid, flow_id="ff1", path="/api/v1/items", actor="user_a")

    res = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_floor")
    assert res["block"] is False
    assert res["exit_reason"] == "budget_floor"
    assert store.get_target(tid)["scout_ended_at"] is not None


@pytest.mark.parametrize("target_status", ["paused", "captcha_paused", "done"])
def test_paused_or_done_target_fails_open_without_mutating_stop_state_or_scout_ended(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch, target_status: str
) -> None:
    tmp_cfg.max_hunt_minutes = 60
    db_status = "paused" if target_status == "captcha_paused" else target_status
    _pid, tid = _setup_web_target(
        store, tmp_cfg, prog_id=f"prg_{target_status}", tid=f"tgt_{target_status}", handle=target_status, status=db_status
    )
    store.merge_twin_sidecar(target_status, "routes", ["/api/v1/untouched"])
    _insert_run(store, run_id=f"run_{target_status}", tid=tid, role="web_deep", status="running", started_at=_iso_ago(5))
    if target_status == "captcha_paused":
        real_get_target = store.get_target

        def _fake_get_target(target_id: str):
            row = real_get_target(target_id)
            if row is not None and target_id == tid:
                d = dict(row)
                d["status"] = "captcha_paused"
                return d
            return row

        monkeypatch.setattr(store, "get_target", _fake_get_target)

    res = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id=f"run_{target_status}")
    assert res["block"] is False
    assert res["skipped_target_status"] == target_status
    assert not web_cov.state_path(tmp_cfg.var_dir, tid, run_id=f"run_{target_status}").exists()
    assert store.get_target(tid)["scout_ended_at"] is None


@pytest.mark.parametrize("aux_role", ["web_broad", "cartographer"])
def test_auxiliary_roles_never_stamp_scout_ended_while_web_deep_incomplete(
    store: HuntStore, tmp_cfg: HackbotConfig, aux_role: str
) -> None:
    tmp_cfg.max_hunt_minutes = 60
    _pid, tid = _setup_web_target(store, tmp_cfg, prog_id=f"prg_aux_{aux_role}", tid=f"tgt_aux_{aux_role}", handle=f"aux-{aux_role}")
    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={})
    _insert_obs(store, tid, flow_id=f"fa1_{aux_role}", path="/api/v1/items", actor="user_a")
    _insert_obs(store, tid, flow_id=f"fa2_{aux_role}", path="/api/v1/items", actor="unauth")
    _insert_run(store, run_id=f"run_aux_{aux_role}", tid=tid, role=aux_role, status="running", started_at=_iso_ago(5))
    store.add_candidate(
        target_id=tid,
        reporter=store.get_run(f"run_aux_{aux_role}"),
        title="Filed bug",
        locations=["GET /api/v1/items"],
        shipped_version="live",
        attacker_story="proved",
    )

    # 1. web_deep not started yet -> auxiliary role exits cleanly without stamping scout_ended_at
    r1 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role=aux_role, run_id=f"run_aux_{aux_role}")
    assert r1["block"] is False
    assert store.get_target(tid)["scout_ended_at"] is None

    # 2. web_deep currently running -> still does NOT stamp scout_ended_at
    _insert_run(store, run_id=f"run_deep_{aux_role}", tid=tid, role="web_deep", status="running", started_at=_iso_ago(2))
    r2 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role=aux_role, run_id=f"run_aux_{aux_role}")
    assert r2["block"] is False
    assert store.get_target(tid)["scout_ended_at"] is None

    # 3. Once web_deep completes, scout_ended_at may be stamped
    store.update_run_status(f"run_deep_{aux_role}", "done", ended=True)
    r3 = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role=aux_role, run_id=f"run_aux_{aux_role}")
    assert r3["block"] is False
    assert store.get_target(tid)["scout_ended_at"] is not None


def test_cli_coverage_hook_fails_open_when_default_gateway_socket_unlinked(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _pid, tid = _setup_web_target(store, tmp_cfg, prog_id="prg_sock", tid="tgt_sock", handle="sock")
    store.merge_twin_sidecar("sock", "routes", ["/api/v1/untouched"])
    _insert_run(store, run_id="run_sock_1", tid=tid, role="web_deep", status="running", started_at=_iso_ago(5))

    # Ensure gateway_socket_path is unlinked (as GatewayServer.stop does) and HACKBOT_SOCKET is unset
    tmp_cfg.gateway_socket_path.unlink(missing_ok=True)
    assert not tmp_cfg.gateway_socket_path.exists()
    monkeypatch.delenv("HACKBOT_SOCKET", raising=False)
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.setenv("HACKBOT_DATA_DIR", str(tmp_cfg.data_dir))
    monkeypatch.setenv("HACKBOT_VAR_DIR", str(tmp_cfg.var_dir))
    monkeypatch.setenv("HACKBOT_WORK_DIR", str(tmp_cfg.work_dir))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "sess-unlinked"})))

    assert cli.main(["coverage-hook", "--target", tid, "--role", "web_deep", "--run-id", "run_sock_1"]) == 0
    assert capsys.readouterr().out.strip() == ""
    assert not web_cov.state_path(tmp_cfg.var_dir, tid, run_id="run_sock_1").exists()
    assert store.get_target(tid)["scout_ended_at"] is None
    events = [
        json.loads(line)
        for line in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    down_events = [e for e in events if e.get("kind") == "web_coverage_gateway_down"]
    assert down_events, f"Expected web_coverage_gateway_down event, got {events}"
    assert down_events[-1]["target_id"] == tid and down_events[-1]["run_id"] == "run_sock_1"


def test_watchdog_never_fires_low_budget_checkpoint_on_unlimited_hunt(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tmp_cfg.max_hunt_minutes = 0
    _pid, tid = _setup_web_target(store, tmp_cfg, prog_id="prg_unlim", tid="tgt_unlim", handle="unlim")

    now_dt = datetime.now(timezone.utc)
    # 235 minutes elapsed (which previously tripped the hardcoded `or 240` fallback at 5m remaining!)
    started_iso = (now_dt - timedelta(minutes=235)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _insert_run(store, run_id="run_unlim", tid=tid, role="web_deep", status="running", started_at=started_iso)
    # Seed 30 varied 200 observations (enough to satisfy total_obs >= 20, without triggering fixation/spray/stalled)
    for i in range(30):
        _insert_obs(
            store,
            tid,
            flow_id=f"fu_{i}",
            path=f"/api/v1/resource_{i}",
            status=200,
            ts=(now_dt - timedelta(minutes=200 - i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            body_hash=f"h_{i}",
        )

    run = store.get_run("run_unlim")
    state: dict[str, object] = {"last_checkpoint_ts": now_dt.timestamp() - 60.0, "last_checkpoint_obs": 30}
    decision = evaluate_web_hunter_steer(store, tmp_cfg, run, now=now_dt.timestamp(), state=state)
    assert decision is None
    assert not state.get("low_budget_steered")
