"""Variant 04 (`var-04-solo`) tests: DeepSeek V4.1 Flash testing default + prod toggle,
0-token deterministic Step 0 (`<= 200`-line dossier + `auto-signals.json`), single unbroken `web_deep`
session, error retry cap, and CLI `--variant` selection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hackbot.cli import build_parser
from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.variants.solo import (
    dispatch_solo_target,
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


def test_var04_step0_single_hunter_and_final_gate_dispatch(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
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


def test_var04_pauses_target_when_web_deep_error_cap_reached(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """Solo variant pauses the target instead of respawning web_deep forever once errored runs hit max_role_error_retries."""
    _pid, tid = seed_web_target(store)
    store.set_target_status(tid, "scouting")
    tmp_cfg.max_role_error_retries = 2
    for i in range(2):
        rid = f"run_solo_err_{i}"
        seed_run(store, run_id=rid, target_id=tid, role="web_deep")
        store.update_run_status(rid, "errored", ended=True)

    class FakeOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.spawned: list[str] = []
            self.paused: list[tuple[str, str]] = []

        def new_run(self, t_id: str, role: str) -> None:
            self.spawned.append(role)

        def _pause(self, t_id: str, why: str) -> None:
            self.paused.append((t_id, why))
            store.set_target_status(t_id, "paused")

    orch = FakeOrch()
    dispatch_solo_target(orch, tid)
    assert orch.spawned == []
    assert store.get_target(tid)["status"] == "paused"
    assert orch.paused and "web_deep errored 2 times" in orch.paused[0][1]
