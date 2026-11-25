"""What Hackbot tells Daemon about each run's sandbox (ADR-0011)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hackbot.cache import run_sandbox
from hackbot.config import HackbotConfig
from hackbot.store import HuntStore
from tests.conftest import make_program, make_target


def _program(store: HuntStore, scope: dict[str, list[str]], surface: str) -> None:
    store.upsert_program(make_program("prg_sb", platform="oss", handle="sb", scope_obj=scope))
    store.upsert_target(make_target("tgt_sb", "prg_sb", surface_type=surface))


@pytest.mark.parametrize(("surface", "hunter", "net"), [("code", True, True), ("web3", True, True), ("web", True, False), ("code", False, False)])
def test_only_source_hunters_get_the_network(store: HuntStore, tmp_cfg: HackbotConfig, surface: str, hunter: bool, net: bool) -> None:
    _program(store, {"include": [], "exclude": []}, surface)
    sb = run_sandbox(tmp_cfg, store, "tgt_sb", hunter=hunter)
    assert sb["allowNetwork"] is net
    assert Path(sb["cacheDir"]).is_dir() and (Path(sb["cacheDir"]) / "svm").is_dir()
    assert sb["toolsDir"] == str(tmp_cfg.hb_tools_root) and "hostsFile" not in sb


def test_a_programs_live_hosts_point_nowhere_but_localhost_stays(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _program(store, {"include": ["https://app.example.com/login", "*.api.example.com", "10.0.0.0/8"], "exclude": ["admin.example.com:8443"]}, "code")
    twins = tmp_cfg.twins_dir / store.twin_key("sb")
    twins.mkdir(parents=True)
    (twins / "hosts.txt").write_text("cdn.example.com\n", encoding="utf-8")
    hosts = Path(run_sandbox(tmp_cfg, store, "tgt_sb", hunter=True)["hostsFile"]).read_text(encoding="utf-8").split("\n")
    assert "127.0.0.1 localhost" in hosts and "::1 localhost" in hosts
    for name in ("app.example.com", "api.example.com", "admin.example.com", "cdn.example.com"):
        assert f"0.0.0.0 {name}" in hosts and f":: {name}" in hosts
    assert not any("10.0.0.0" in h for h in hosts)


def test_dispatches_and_reviews_carry_the_sandbox_to_daemon(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.ipc import build_workstream_launch_options

    opts = build_workstream_launch_options(model_id="m", hb_sandbox={"allowNetwork": True, "cacheDir": "/c", "toolsDir": "/t"})
    assert opts["droidSession"]["hbSandbox"] == {"allowNetwork": True, "cacheDir": "/c", "toolsDir": "/t"}


def test_a_conveyor_dispatch_on_source_code_asks_daemon_for_the_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hackbot import hq, submodules
    from hackbot.runner import LaneScheduler

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    store = HuntStore(tmp_path / "x.db", config=cfg)
    repo = tmp_path / "ledger"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(n: i64) -> i64 {\n    set_total(n)\n}\n", encoding="utf-8")
    monkeypatch.setattr(submodules, "init_submodules", lambda root, **_k: [])
    added = hq.add_target(store, cfg, repo, "ledger")
    store.conn.execute("UPDATE hypotheses SET fast_pass_done=1")
    store.conn.commit()
    d = LaneScheduler(store, config=cfg).plan_dispatches(added["target"])[0]
    sb = d.launch_options["droidSession"]["hbSandbox"]
    assert d.run.task_kind == "conveyor" and sb["allowNetwork"] is True and Path(sb["cacheDir"]).is_dir()


def test_what_is_sent_to_daemon_carries_the_sandbox_for_chats_and_swarms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    from typing import Any

    from hackbot import hq, submodules
    from hackbot.runner import LaneScheduler

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    store = HuntStore(tmp_path / "x.db", config=cfg)
    repo = tmp_path / "ledger"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(n: i64) -> i64 {\n    set_total(n)\n}\n", encoding="utf-8")
    monkeypatch.setattr(submodules, "init_submodules", lambda root, **_k: [])
    added = hq.add_target(store, cfg, repo, "ledger")
    store.conn.execute("UPDATE hypotheses SET fast_pass_done=1")
    store.conn.commit()
    sched = LaneScheduler(store, config=cfg)
    d = sched.plan_dispatches(added["target"])[0]

    class Ipc:
        def __init__(self) -> None:
            self.sent: list[dict[str, Any]] = []

        async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True}

        async def create_chat(self, **kw: Any) -> dict[str, Any]:
            self.sent.append(kw["droid_session"])
            return {"chatId": "c1"}

        async def launch_workstream(self, **kw: Any) -> dict[str, Any]:
            self.sent.append(kw["launch_options"]["droidSession"])
            return {"chatId": "c2", "sessionId": "s2", "cwd": kw["cwd"]}

        async def send_message(self, chat_id: str, text: str) -> dict[str, Any]:
            return {"ok": True}

    ipc = Ipc()
    asyncio.run(sched.launch_via_ipc(ipc, d))
    d.run.task_kind = "deep_swarm"
    asyncio.run(sched.launch_via_ipc(ipc, d))
    assert [s["hbSandbox"]["allowNetwork"] for s in ipc.sent] == [True, True]
    assert all(Path(s["hbSandbox"]["cacheDir"]).is_dir() for s in ipc.sent)


# ---------------------------------------------------------------- the reporting bar (Operator, 2026-11-25)
@pytest.mark.parametrize(("mode", "floor"), [("bounty_ev", "Low+"), ("signal_bootstrap", "Medium+")])
def test_a_targets_slices_carry_its_bar_low_on_paid_medium_on_the_first_vdps(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, mode: str, floor: str) -> None:
    from hackbot.slicer import TargetSlicer

    store.upsert_program(make_program("prg_bar", platform="hackerone", handle="bar"))
    store.upsert_target(make_target("tgt_bar", "prg_bar", campaign_mode=mode))
    repo = tmp_path / "r"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(n: i64) -> i64 {\n    set_total(n)\n}\n", encoding="utf-8")
    _brief, hyps = TargetSlicer(store, tmp_cfg).slice_and_queue("tgt_bar", repo)
    assert hyps and all(h.precommitted_bar.startswith(floor + " ") for h in hyps)


@pytest.mark.parametrize(("mode", "severity", "verdict"), [("bounty_ev", "low", "submit_approved"), ("signal_bootstrap", "low", "hold"), ("signal_bootstrap", "medium", "submit_approved")])
def test_neons_approval_of_a_low_stands_on_paid_programs_only(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, mode: str, severity: str, verdict: str) -> None:
    from hackbot.gate import VerificationPipeline
    from hackbot.models import FinalSubmitGateDecision
    from tests.test_gate_watchdog_and_cli import _seed_claim_case

    _seed_claim_case(store, tmp_path, claim_id="clm_low", builder_family="deepseek")
    store.conn.execute("UPDATE targets SET campaign_mode=? WHERE target_id='tgt_gate'", (mode,))
    store.conn.execute("UPDATE claims SET severity_est=?, mech_gate_status='pass', falsifier_verdict='stage' WHERE claim_id='clm_low'", (severity,))
    store.conn.commit()
    decision = FinalSubmitGateDecision(
        claim_id="clm_low", program_handle="acme-sec", verdict="SUBMIT_APPROVED", policy_exclusion_check="pass",
        dedup_check="clear", polished_title="Finding", polished_markdown_path="", polished_markdown="## Summary\nIt is.",
    )
    assert VerificationPipeline(store, config=tmp_cfg).record_final_look("clm_low", decision) == verdict


# ---------------------------------------------------------------- every bar starts with the target's floor (Neon and Carbon, skills-7)
@pytest.mark.parametrize(("bar", "mode", "want"), [
    ("Low+ balance mismatch", "signal_bootstrap", "Medium+ balance mismatch"),
    ("Medium+ balance mismatch", "bounty_ev", "Low+ balance mismatch"),
    ("Verified cross-tenant exposure", "bounty_ev", "Low+ Verified cross-tenant exposure"),
])
def test_a_bar_always_carries_the_targets_floor(bar: str, mode: str, want: str) -> None:
    from hackbot.models import with_floor

    assert with_floor(bar, mode) == want


def test_a_hunters_own_bar_cannot_lower_a_calibration_vdps_floor(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.gateway import GatewayHandler
    from tests.test_gateway_and_pack import _seed_gw_env, _seed_run

    _seed_gw_env(store)
    store.conn.execute("UPDATE targets SET campaign_mode='signal_bootstrap' WHERE target_id='tgt_gw'")
    store.conn.commit()
    tok = _seed_run(store, run_id="run_bar", target_id="tgt_gw", task_kind="conveyor")
    ws = tmp_cfg.work_dir / "run_bar" / "bundle"
    ws.mkdir(parents=True)
    (ws / "p.txt").write_text("x", encoding="utf-8")
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"}, notifier=lambda t, d: None)
    res = gw.handle_rpc({"token": tok, "op": "claim", "action": "submit", "hyp_id": "hyp_gw_1", "raw_bundle_dir": "./bundle", "severity_est": "low",
                         "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "cwe": "CWE-639", "root_cause_hash": "rc_bar",
                         "repro_cmd": "python3 bundle/r.py", "neg_control_cmd": "python3 bundle/c.py", "precommitted_bar": "Low+ anything"})
    assert res["ok"], res
    assert store.get_claim(res["claim_id"])["precommitted_bar"] == "Medium+ anything"


def test_brake_2_is_told_the_targets_campaign_mode(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.gate import VerificationPipeline
    from tests.test_gate_watchdog_and_cli import _seed_claim_case

    _seed_claim_case(store, tmp_path, claim_id="clm_mode", builder_family="deepseek")
    ctx = VerificationPipeline(store, config=tmp_cfg)._policy_context(store.get_claim("clm_mode"))
    assert ctx["campaign_mode"] == "bounty_ev" and ctx["severity_floor"] == "Low+"
