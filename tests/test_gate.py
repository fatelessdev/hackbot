"""Neon's final look and filing on `reports` (spec §3.9, ADR-0009): an approval stands only when its checks and the
host's own facts agree; filing waits the Operator's ten minutes, says it started before clicking, never files twice,
stops at a CAPTCHA; the Operator's buttons stop the timer. Also the CLI parts that stay."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from hackbot import gate
from hackbot.config import HackbotConfig
from hackbot.models import FinalSubmitGateDecision
from hackbot.pipeline import record_verdict
from hackbot.store import HuntStore
from hackbot.util import utc_now_iso
from tests.conftest import make_program, make_target
from tests.seed import seed_run

TID = "tgt_gate"


def _report(store: HuntStore, *, mode: str = "bounty_ev", severity: str = "high", platform: str = "hackerone", minutes: int = 10) -> str:
    store.upsert_program(make_program("prg_gate", platform=platform, handle="acme-sec"))
    store.upsert_target(make_target(TID, "prg_gate", campaign_mode=mode, status="verifying"))
    seed_run(store, run_id="run_scout", target_id=TID)
    seed_run(store, run_id="run_prover", target_id=TID, role="prover")
    seed_run(store, run_id="run_checker", target_id=TID, role="checker")
    cid = store.add_candidate(target_id=TID, reporter=store.get_run("run_scout"), title="Owner check missing", locations=["src/lib.rs:1"],
                              shipped_version="v1", attacker_story="anyone moves funds")
    store.set_candidate_status(cid, "proving")
    store.set_current_cand("run_prover", cid)
    record_verdict(store, store.get_run("run_prover"), cid, "proved", "drained", exploit_cmd="cargo test exploit",
                   control_cmd="cargo test control", severity=severity)
    store.set_current_cand("run_checker", cid)
    record_verdict(store, store.get_run("run_checker"), cid, "proved", "reran it", report=("Owner check missing", "## Summary\nIt is."),
                   exploit_cmd="cargo test exploit", control_cmd="cargo test control", severity=severity,
                   cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", cwe="CWE-862", auto_submit_minutes=minutes)
    rep = store.report_for(cid)
    assert rep is not None
    return str(rep["report_id"])


def _decision(rid: str, **kw: Any) -> FinalSubmitGateDecision:
    base = dict(report_id=rid, program_handle="acme-sec", verdict="SUBMIT_APPROVED", policy_exclusion_check="pass", dedup_check="clear",
                polished_title="Owner check missing in transfer", polished_markdown="## Summary\nIt is.")
    return FinalSubmitGateDecision(**{**base, **kw})


class FakeSubmitter:
    def __init__(self, status: str = "auto_submitted_neon") -> None:
        self.status = status
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def submit_or_stage(self, platform: str, handle: str, fields: dict[str, str], *, click_submit: bool) -> dict[str, Any]:
        self.calls.append((platform, handle, fields))
        return {"status": self.status, "submission_url": "https://hackerone.com/reports/1" if self.status == "auto_submitted_neon" else None}


def test_neons_answer_is_the_last_json_for_this_report() -> None:
    text = 'Draft: {"report_id": "rep_1", "verdict": "HOLD"}\nFinal:\n```json\n{"report_id": "rep_1", "verdict": "submit_approved", "program_handle": "x"}\n```\n{"report_id": "rep_2", "verdict": "REJECT"}'
    d = gate.parse_final_decision(text, "rep_1")
    assert d is not None and d.verdict == "SUBMIT_APPROVED" and d.program_handle == "x"
    assert gate.parse_final_decision('{"report_id": "rep_1", "verdict": "MAYBE"}', "rep_1") is None


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"program_handle": "other"}, "another program"),
        ({"policy_exclusion_check": "unsure"}, "rules"),
        ({"dedup_check": "possible"}, "new"),
        ({"polished_markdown": " "}, "no report"),
    ],
)
def test_an_approval_that_disagrees_with_itself_is_held(store: HuntStore, change: dict[str, str], why: str) -> None:
    rid = _report(store)
    assert gate.record_final_look(store, rid, _decision(rid, **change)) == "HOLD"
    rep = store.get_report(rid)
    assert rep["neon_verdict"] == "HOLD" and why in rep["neon_note"] and rep["polished_title"] is None


@pytest.mark.parametrize(("mode", "severity", "verdict"), [("bounty_ev", "low", "SUBMIT_APPROVED"), ("signal_bootstrap", "low", "HOLD"), ("signal_bootstrap", "medium", "SUBMIT_APPROVED")])
def test_neons_approval_of_a_low_stands_on_paid_programs_only(store: HuntStore, mode: str, severity: str, verdict: str) -> None:
    rid = _report(store, mode=mode, severity=severity)
    assert gate.record_final_look(store, rid, _decision(rid)) == verdict


def test_the_packet_has_the_proof_and_no_secrets(store: HuntStore) -> None:
    rid = _report(store)
    store.conn.execute("UPDATE reports SET markdown=? WHERE report_id=?", (f"Authorization: Bearer sekrit123\nat {Path.home()}/x", rid))
    store.conn.commit()
    packet = json.dumps(gate.final_packet(store, rid))
    assert "cargo test exploit" in packet and "cargo test control" in packet and "acme-sec" in packet
    assert "sekrit123" not in packet and str(Path.home()) not in packet


def test_filing_waits_ten_minutes_then_files_once(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=10)
    gate.record_final_look(store, rid, _decision(rid))
    sub = FakeSubmitter()
    filer = gate.Filer(store, tmp_cfg, submitter=sub)  # type: ignore[arg-type]
    assert filer.file_due() == [] and sub.calls == []  # the Operator's ten minutes
    store.conn.execute("UPDATE reports SET auto_submit_after=? WHERE report_id=?", (utc_now_iso(-1), rid))
    store.conn.commit()

    checked = filer.due

    def held_right_after_the_check(rep: Any) -> bool:  # the Operator clicks Hold in Hackbot HQ meanwhile
        ok = checked(rep)
        store.set_operator_status(rid, "held")
        return ok

    filer.due = held_right_after_the_check  # type: ignore[method-assign]
    filer.file_due()
    assert sub.calls == []
    filer.due = checked  # type: ignore[method-assign]
    store.set_operator_status(rid, "pending")
    done = filer.file_due()
    assert [d["operator_status"] for d in done] == ["auto_submitted_neon"]
    assert sub.calls == [("hackerone", "acme-sec", {"title": "Owner check missing in transfer", "description": "## Summary\nIt is.", "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"})]
    assert store.get_report(rid)["submission_url"] == "https://hackerone.com/reports/1"
    assert filer.file_due() == [] and len(sub.calls) == 1


def test_a_crash_mid_filing_never_files_twice(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=0)
    gate.record_final_look(store, rid, _decision(rid))

    class Dies(FakeSubmitter):
        def submit_or_stage(self, *a: Any, **kw: Any) -> dict[str, Any]:
            super().submit_or_stage(*a, **kw)
            raise RuntimeError("browser went away")

    sub = Dies()
    filer = gate.Filer(store, tmp_cfg, submitter=sub)  # type: ignore[arg-type]
    assert filer.file_due() == []
    assert "didn't finish" in store.get_report(rid)["submit_note"]
    filer.file_due()
    assert len(sub.calls) == 1


def test_a_captcha_stops_filing_and_hands_it_over(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=0)
    gate.record_final_look(store, rid, _decision(rid))
    gate.Filer(store, tmp_cfg, submitter=FakeSubmitter("captcha_paused")).file_due()  # type: ignore[arg-type]
    rep = store.get_report(rid)
    assert rep["operator_status"] == "captcha_paused" and "CAPTCHA" in rep["submit_note"]


@pytest.mark.parametrize("held", ["hold", "neon", "platform"])
def test_nothing_files_that_the_operator_or_neon_held_or_that_has_no_platform(store: HuntStore, tmp_cfg: HackbotConfig, held: str) -> None:
    rid = _report(store, minutes=0, platform="oss" if held == "platform" else "hackerone")
    gate.record_final_look(store, rid, _decision(rid, verdict="HOLD") if held == "neon" else _decision(rid))
    sub = FakeSubmitter()
    filer = gate.Filer(store, tmp_cfg, submitter=sub)  # type: ignore[arg-type]
    if held == "hold":
        filer.operator_action(rid, "hold", note="wait")
    assert filer.file_due() == [] and sub.calls == []


def test_the_operators_buttons(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store)
    filer = gate.Filer(store, tmp_cfg, submitter=FakeSubmitter())  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="URL"):
        filer.operator_action(rid, "submitted")
    with pytest.raises(ValueError, match="unknown action"):
        filer.operator_action(rid, "maybe")
    assert filer.operator_action(rid, "submitted", url="https://h1/r/2")["operator_status"] == "approved"
    assert store.get_report(rid)["submission_url"] == "https://h1/r/2"
    store.set_operator_status(rid, "auto_submitted_neon")
    with pytest.raises(ValueError, match="already filed"):
        filer.operator_action(rid, "dismiss")


# ---------------------------------------------------------------- CLI
def test_cli_status_json(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    env = dict(os.environ)
    env["HACKBOT_DATA_DIR"] = str(tmp_path / "cli_data")
    env["HACKBOT_VAR_DIR"] = str(tmp_path / "cli_var")
    env["HACKBOT_WORK_DIR"] = str(tmp_path / "cli_work")
    env["HACKBOT_BOUNTY_CHROME_DIR"] = str(tmp_path / "cli_data" / "bounty-chrome")
    env["HACKBOT_SOCK"] = str(tmp_path / "nonexistent.sock")
    env.pop("HB_CAP_TOKEN", None)
    st = subprocess.run([sys.executable, "-m", "hackbot", "status", "--json"], cwd=repo_root, env=env, capture_output=True, text=True, check=True)
    out = json.loads(st.stdout)
    assert out["ok"] is True and out["candidates"] == [] and out["reports"] == []


def test_cli_browse_and_replay_flags() -> None:
    from hackbot.hb import build_parser, dispatch

    class RecordingClient:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict[str, Any]]] = []

        def call(self, op: str, **params: Any) -> dict[str, Any]:
            self.calls.append((op, params))
            return {"ok": True}

    parser = build_parser()
    cl = RecordingClient()
    dispatch(parser.parse_args(["browse", "user_a", "goto", "--url", "https://api.example.com/app"]), cl)  # type: ignore[arg-type]
    dispatch(parser.parse_args(["replay", "flow_1", "--set", "role=admin"]), cl)  # type: ignore[arg-type]
    assert cl.calls[0] == ("browse", {"action": "goto", "actor": "user_a", "args": {"url": "https://api.example.com/app"}})
    assert cl.calls[1][0] == "replay" and cl.calls[1][1]["mutations"] == [{"role": "admin"}]
