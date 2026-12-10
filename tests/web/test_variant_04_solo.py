"""Variant 04 (`var-04-solo`) tests: DeepSeek V4.1 Flash testing default + prod toggle,
0-token deterministic Step 0 (`<= 200`-line dossier + `auto-signals.json`), single unbroken `web_deep`
session, max-1 `needs_repro` bounce from `final_gate`, and CLI `--variant` selection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hackbot.cli import build_parser
from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.variants.solo import (
    dispatch_solo_target,
    request_needs_repro_bounce,
    run_deterministic_step0,
    start_solo_target,
)
from tests.seed import seed_run, seed_web_target


def test_var04_defaults_to_deepseek_v41_flash_high_until_prod_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HACKBOT_PROD_MODELS", raising=False)
    monkeypatch.delenv("HACKBOT_WEB_VARIANT", raising=False)
    monkeypatch.delenv("HACKBOT_WEB_DEEP", raising=False)
    monkeypatch.delenv("HACKBOT_FINAL_GATE", raising=False)
    test_cfg = HackbotConfig()
    assert test_cfg.web_variant == "var-04-solo"
    assert test_cfg.role_reasoning == "high"
    assert test_cfg.web_deep[1] == "custom:opencode-go-deepseek-v4.1-flash"
    assert test_cfg.final_gate[1] == "custom:opencode-go-deepseek-v4.1-flash"
    assert test_cfg.script_mode_for("web_deep") == "on"

    monkeypatch.setenv("HACKBOT_PROD_MODELS", "1")
    prod_cfg = HackbotConfig()
    assert prod_cfg.web_deep[1] == "custom:claude-plan-opus-4-8"
    assert prod_cfg.final_gate == ("agy", "gemini-4-neon-high")


def test_cli_orchestrator_accepts_variant_flag() -> None:
    parser = build_parser(sandboxed=False)
    ns = parser.parse_args(["orchestrator", "--variant", "relay", "--target", "tgt_x", "--once"])
    assert ns.variant == "relay"
    assert ns.target == ["tgt_x"]
    assert ns.once is True


def test_var04_step0_single_hunter_and_max_one_needs_repro_bounce(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _pid, tid = seed_web_target(store)
    step0 = run_deterministic_step0(store, tmp_cfg, tid, extra_signals=[{"flow_id": "flow_s0", "signals": ["CORS_REFLECTS_ORIGIN_WITH_CREDS"]}])
    assert step0["ok"] is True and step0["llm_tokens_used"] == 0
    dossier = Path(step0["dossier_path"])
    assert dossier.is_file() and len(dossier.read_text(encoding="utf-8").splitlines()) <= 200
    assert (dossier.parent / "primitives.md").is_file()
    sigs = json.loads(Path(step0["auto_signals_path"]).read_text(encoding="utf-8"))
    assert sigs["llm_tokens_used"] == 0 and sigs["signal_count"] == 1

    class FakeOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.spawned: list[str] = []
            self.posted: list[tuple[str, str]] = []

        def new_run(self, t_id: str, role: str) -> None:
            self.spawned.append(role)
            seed_run(store, run_id=f"run_solo_{role}_{len(self.spawned)}", target_id=t_id, role=role)

        def post(self, run, text: str) -> None:
            self.posted.append((str(run["role"]), text))

    orch = FakeOrch()
    start_solo_target(orch, tid)
    assert orch.spawned == ["web_deep"]

    deep_run = store.live_run(tid, "web_deep")
    cid = store.add_candidate(
        target_id=tid, reporter=deep_run, title="AuthZ bypass", locations=["POST /api/admin"], shipped_version="live", attacker_story="proven"
    )
    store.set_candidate_status(cid, "tiebreak")
    dispatch_solo_target(orch, tid)
    assert "final_gate" in orch.spawned

    b1 = request_needs_repro_bounce(orch, tid, cid, "Attach negative control flow for user_a")
    assert b1["bounced"] is True and b1["bounces"] == 1
    assert store.get_candidate(cid)["status"] == "queued"
    assert orch.posted and orch.posted[-1][0] == "web_deep"

    b2 = request_needs_repro_bounce(orch, tid, cid, "One more question")
    assert b2["bounced"] is False and "max 1 bounce" in b2["reason"]


def test_var04_resume_respawns_web_deep_after_errored_run(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """Resuming a paused var-04-solo target after an errored/ended web_deep must respawn web_deep, not mark target done."""
    _pid, tid = seed_web_target(store)
    store.set_target_status(tid, "scouting")
    seed_run(store, run_id="run_solo_err_1", target_id=tid, role="web_deep")
    store.update_run_status("run_solo_err_1", "errored", ended=True)

    class FakeOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.spawned: list[str] = []
            self.outbox: list[tuple[str, str, str]] = []

        def new_run(self, t_id: str, role: str) -> None:
            self.spawned.append(role)
            seed_run(store, run_id=f"run_solo_resumed_{role}_{len(self.spawned)}", target_id=t_id, role=role)

    orch = FakeOrch()
    dispatch_solo_target(orch, tid)
    assert orch.spawned == ["web_deep"], f"Expected respawn of web_deep, got {orch.spawned}"
    assert store.get_target(tid)["status"] != "done"

    live = store.live_run(tid, "web_deep")
    assert live is not None
    store.update_run_status(str(live["run_id"]), "done", ended=True)
    dispatch_solo_target(orch, tid)
    assert store.get_target(tid)["status"] == "done"


def test_var04_rerun_launches_epoch2_web_deep_clears_bounces_and_routes_needs_repro(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Rerunning a `done` solo target increments `hunt_epoch`, clears `solo-bounces.json`, launches a fresh
    `web_deep` run in `hunt_epoch=2` after `web_broad`, and routes `final_gate` `unproved` verdicts through
    `request_needs_repro_bounce()` once per candidate in the active epoch."""
    from hackbot.runtime import hq
    from hackbot.runtime.runner import Launcher
    from hackbot.surfaces.registry import driver_for
    from hackbot.surfaces.web.pipeline import record_web_verdict
    from hackbot.variants.solo import read_bounces, record_bounce

    _pid, tid = seed_web_target(store)
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    launcher = Launcher(store, None, tmp_cfg)

    # Epoch 1: completed web_deep + prior bounce + prior unproved candidate
    e1_deep, _ = launcher.new_run(tid, "web_deep", *tmp_cfg.web_deep)
    assert int(e1_deep["hunt_epoch"]) == 1
    e1_fg, _ = launcher.new_run(tid, "final_gate", *tmp_cfg.final_gate)
    cid_old = store.add_candidate(
        target_id=tid,
        reporter=e1_deep,
        title="Epoch 1 unproved candidate",
        locations=["GET /api/v1/old"],
        shipped_version="live",
        attacker_story="old",
    )
    store.set_current_cand(str(e1_fg["run_id"]), cid_old)
    record_web_verdict(store, store.get_run(str(e1_fg["run_id"])), cid_old, "unproved", "Missing proof in epoch 1")
    record_bounce(shared, cid_old)
    assert read_bounces(shared) == {str(cid_old): 1}

    store.update_run_status(str(e1_fg["run_id"]), "done", ended=True)
    store.update_run_status(str(e1_deep["run_id"]), "done", ended=True)
    store.set_target_status(tid, "done")

    # Rerun via HQ -> increments hunt_epoch to 2 and queues target
    hq.set_hunting(store, tmp_cfg, tid, True)
    assert store.get_target(tid)["status"] == "queued"
    assert int(store.get_target(tid)["hunt_epoch"]) == 2

    # Prepare clears stale solo-bounces.json via reset_solo_state hook
    driver_for("web").prepare(tmp_cfg, store, tid)
    assert not (shared / "solo-bounces.json").exists()
    assert read_bounces(shared) == {}

    class FakeOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.spawned: list[tuple[str, int]] = []
            self.posted: list[tuple[str, str]] = []
            self.outbox: list[tuple[str, str, str]] = []

        def new_run(self, t_id: str, role: str):
            run, _tok = launcher.new_run(t_id, role, *getattr(tmp_cfg, role))
            self.spawned.append((role, int(run["hunt_epoch"])))
            return run

        def post(self, run, text: str) -> None:
            self.posted.append((str(run["role"]), text))

        def idle(self, run) -> bool:
            del run
            return True

    orch = FakeOrch()

    # Offline web_broad completes in epoch 2 -> dispatch must spawn fresh web_deep in epoch 2
    broad = orch.new_run(tid, "web_broad")
    assert int(broad["hunt_epoch"]) == 2
    store.update_run_status(str(broad["run_id"]), "done", ended=True)

    dispatch_solo_target(orch, tid)
    e2_deep = store.live_run(tid, "web_deep")
    assert e2_deep is not None
    assert int(e2_deep["hunt_epoch"]) == 2
    assert ("web_deep", 2) in orch.spawned
    assert store.get_target(tid)["status"] != "done"
    # Prior epoch's unproved candidate must NOT be bounced in epoch 2
    assert store.get_candidate(cid_old)["status"] == "unproved"
    assert orch.posted == []

    # Epoch 2 candidate marked unproved by final_gate -> dispatch routes single needs-repro bounce
    cid_new = store.add_candidate(
        target_id=tid,
        reporter=e2_deep,
        title="Epoch 2 IDOR",
        locations=["GET /api/v2/invoices"],
        shipped_version="live",
        attacker_story="user_b reads user_a invoice",
    )
    store.set_candidate_status(cid_new, "tiebreak")
    dispatch_solo_target(orch, tid)
    fg_run = store.live_run(tid, "final_gate")
    assert fg_run is not None and int(fg_run["hunt_epoch"]) == 2

    record_web_verdict(
        store,
        store.get_run(str(fg_run["run_id"])),
        cid_new,
        "unproved",
        "Attach negative control flow for user_a",
    )
    assert store.get_candidate(cid_new)["status"] == "unproved"

    dispatch_solo_target(orch, tid)
    assert store.get_candidate(cid_new)["status"] == "queued"
    assert read_bounces(shared) == {str(cid_new): 1}
    assert len(orch.posted) == 1
    assert orch.posted[0][0] == "web_deep"
    assert "Attach negative control flow for user_a" in orch.posted[0][1]

    # Second unproved verdict on same candidate in epoch 2 must NOT bounce again
    store.set_candidate_status(cid_new, "tiebreak")
    dispatch_solo_target(orch, tid)
    fg_run2 = store.live_run(tid, "final_gate")
    assert fg_run2 is not None
    record_web_verdict(
        store,
        store.get_run(str(fg_run2["run_id"])),
        cid_new,
        "unproved",
        "Still missing negative control",
    )
    dispatch_solo_target(orch, tid)
    assert store.get_candidate(cid_new)["status"] == "unproved"
    assert len(orch.posted) == 1
    # Historical epoch 1 runs remain intact
    assert len(store.list_runs(target_id=tid, hunt_epoch=1)) == 2
