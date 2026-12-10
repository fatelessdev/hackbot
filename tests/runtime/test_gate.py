"""Filing on `reports` (ADR-0009): agent 4's decision, held under the target's bar; filing waits the Operator's ten
minutes, says it started before clicking, never files twice, stops at a CAPTCHA; the Operator's buttons stop the
timer. Also the CLI parts that stay."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from hackbot.runtime import gate
from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from tests.conftest import make_program, make_target
from tests.seed import proved_through_agent_4, seed_run

TID = "tgt_gate"
LOW = "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N"
MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
HIGH = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"


def _report(store: HuntStore, *, mode: str = "bounty_ev", severity: str = "high", platform: str = "hackerone", minutes: int = 10,
            filing: tuple[str, str | None] = ("approve", None)) -> str:
    store.upsert_program(make_program("prg_gate", platform=platform, handle="acme-sec"))
    store.upsert_target(make_target(TID, "prg_gate", campaign_mode=mode, status="verifying"))
    for run_id, role in (("run_scout", "scout_lead"), ("run_prover", "prover"), ("run_checker", "checker"), ("run_tiebreaker", "tiebreaker")):
        seed_run(store, run_id=run_id, target_id=TID, role=role)
    cid = store.add_candidate(target_id=TID, reporter=store.get_run("run_scout"), title="Owner check missing", locations=["src/lib.rs:1"],
                              shipped_version="v1", attacker_story="anyone moves funds")
    cvss = {"low": LOW, "medium": MEDIUM}.get(severity, HIGH)
    return proved_through_agent_4(store, cid, severity=severity, cvss=cvss, filing=filing, minutes=minutes)


class FakeSubmitter:
    def __init__(self, status: str = "auto_submitted_neon") -> None:
        self.status = status
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def submit_or_stage(self, platform: str, handle: str, fields: dict[str, str], *, click_submit: bool) -> dict[str, Any]:
        self.calls.append((platform, handle, fields))
        return {"status": self.status, "submission_url": "https://hackerone.com/reports/1" if self.status == "auto_submitted_neon" else None}


def test_agent_4s_hold_keeps_its_reason_and_files_nothing(store: HuntStore) -> None:
    rid = _report(store, filing=("hold", "Maybe a duplicate of the upstream advisory"))
    rep = store.get_report(rid)
    assert rep["written_by"] == "tiebreaker" and rep["neon_verdict"] == "HOLD"
    assert "duplicate" in rep["neon_note"] and rep["polished_title"] is None


@pytest.mark.parametrize(("mode", "severity", "verdict"), [("bounty_ev", "low", "SUBMIT_APPROVED"), ("signal_bootstrap", "low", "HOLD"), ("signal_bootstrap", "medium", "SUBMIT_APPROVED")])
def test_an_approved_low_stands_on_paid_programs_only(store: HuntStore, mode: str, severity: str, verdict: str) -> None:
    rid = _report(store, mode=mode, severity=severity)
    rep = store.get_report(rid)
    assert rep["neon_verdict"] == verdict
    if verdict == "HOLD":
        assert "bar" in rep["neon_note"]


def test_the_filed_report_is_agent_4s_with_secrets_redacted(store: HuntStore) -> None:
    store.upsert_program(make_program("prg_gate", platform="hackerone", handle="acme-sec"))
    store.upsert_target(make_target(TID, "prg_gate", status="verifying"))
    for run_id, role in (("run_scout", "scout_lead"), ("run_prover", "prover"), ("run_checker", "checker"), ("run_tiebreaker", "tiebreaker")):
        seed_run(store, run_id=run_id, target_id=TID, role=role)
    cid = store.add_candidate(target_id=TID, reporter=store.get_run("run_scout"), title="t", locations=["src/lib.rs:1"], shipped_version="v1", attacker_story="s")
    rid = proved_through_agent_4(store, cid, report=("Agent 4's title", f"Authorization: Bearer sekrit123\nat {Path.home()}/x"))
    rep = store.get_report(rid)
    assert rep["polished_title"] == "Agent 4's title"
    assert "sekrit123" not in rep["polished_markdown"] and str(Path.home()) not in rep["polished_markdown"]
    # A held report is copied from `markdown`: it is redacted when it is saved, not only when it is cleared.
    assert "sekrit123" not in rep["markdown"] and str(Path.home()) not in rep["markdown"]


def test_filing_waits_ten_minutes_then_files_once(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=10)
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
    assert sub.calls == [("hackerone", "acme-sec", {"title": "Owner check missing in transfer", "description": "## Summary\nIt is.", "cvss": HIGH})]
    assert store.get_report(rid)["submission_url"] == "https://hackerone.com/reports/1"
    assert filer.file_due() == [] and len(sub.calls) == 1


def test_a_crash_mid_filing_never_files_twice(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _report(store, minutes=0)

    class Dies(FakeSubmitter):
        def submit_or_stage(self, *a: Any, **kw: Any) -> dict[str, Any]:
            super().submit_or_stage(*a, **kw)
            raise RuntimeError("browser went away")

    sub = Dies()
    filer = gate.Filer(store, tmp_cfg, submitter=sub)  # type: ignore[arg-type]
    assert filer.file_due() == []
    assert "didn't finish" in store.list_reports()[0]["submit_note"]
    filer.file_due()
    assert len(sub.calls) == 1


def test_a_captcha_stops_filing_and_hands_it_over(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=0)
    gate.Filer(store, tmp_cfg, submitter=FakeSubmitter("captcha_paused")).file_due()  # type: ignore[arg-type]
    rep = store.get_report(rid)
    assert rep["operator_status"] == "captcha_paused" and "CAPTCHA" in rep["submit_note"]


@pytest.mark.parametrize("held", ["hold", "agent4", "platform"])
def test_nothing_files_that_the_operator_or_agent_4_held_or_that_has_no_platform(store: HuntStore, tmp_cfg: HackbotConfig, held: str) -> None:
    rid = _report(store, minutes=0, platform="oss" if held == "platform" else "hackerone",
                  filing=("hold", "check scope") if held == "agent4" else ("approve", None))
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
    assert filer.operator_action(rid, "approve")["operator_status"] == "approved"
    assert store.get_report(rid)["submission_url"] is None
    assert filer.operator_action(rid, "submitted", url="https://h1/r/2")["operator_status"] == "submitted"
    assert store.get_report(rid)["submission_url"] == "https://h1/r/2"
    with pytest.raises(ValueError, match="already filed"):
        filer.operator_action(rid, "dismiss")
    store.set_operator_status(rid, "auto_submitted_neon")
    with pytest.raises(ValueError, match="already filed"):
        filer.operator_action(rid, "dismiss")
    with pytest.raises(ValueError, match="already filed"):
        filer.operator_action(rid, "reopen")


def test_reopen_restores_pending_clears_auto_submit_after_and_blocks_invalid_states(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    rid = _report(store, minutes=10)
    filer = gate.Filer(store, tmp_cfg, submitter=FakeSubmitter())  # type: ignore[arg-type]
    assert store.get_report(rid)["auto_submit_after"] is not None

    with pytest.raises(ValueError, match="cannot be reopened"):
        filer.operator_action(rid, "reopen")

    filer.operator_action(rid, "approve")
    assert store.get_report(rid)["operator_status"] == "approved"
    res = filer.operator_action(rid, "reopen")
    assert res == {"report_id": rid, "operator_status": "pending"}
    rep = store.get_report(rid)
    assert rep["operator_status"] == "pending" and rep["auto_submit_after"] is None
    assert filer.due(rep) is False  # cleared auto_submit_after prevents silent auto-submit

    # Also allowed from dismissed
    store.conn.execute("UPDATE reports SET auto_submit_after=? WHERE report_id=?", (utc_now_iso(-5), rid))
    store.conn.commit()
    filer.operator_action(rid, "dismiss", note="oops")
    res2 = filer.operator_action(rid, "reopen")
    assert res2 == {"report_id": rid, "operator_status": "pending"}
    assert store.get_report(rid)["auto_submit_after"] is None


def test_retry_filing_clears_stop_note_and_requeues_for_next_tick(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=0)
    sub_cdp = FakeSubmitter("draft_staged_pending_cdp")
    filer_fail = gate.Filer(store, tmp_cfg, submitter=sub_cdp)  # type: ignore[arg-type]
    filer_fail.file_due()
    rep = store.get_report(rid)
    assert rep["submit_note"] and not filer_fail.due(rep)

    res = filer_fail.retry_filing(rid)
    assert res["operator_status"] == "pending" and res["report_id"] == rid
    rep = store.get_report(rid)
    assert rep["operator_status"] == "pending" and rep["submit_note"] == ""
    assert filer_fail.due(rep) is True

    events = [json.loads(line) for line in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    retry_events = [e for e in events if e.get("kind") == "filing_retry_requested"]
    assert len(retry_events) == 1 and retry_events[0]["report_id"] == rid

    sub_ok = FakeSubmitter("auto_submitted_neon")
    filer_ok = gate.Filer(store, tmp_cfg, submitter=sub_ok)  # type: ignore[arg-type]
    done = filer_ok.file_due()
    assert [d["operator_status"] for d in done] == ["auto_submitted_neon"]
    assert len(sub_ok.calls) == 1


def test_retry_filing_recovers_captcha_paused_and_rejects_filed_or_held_by_agent4(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    rid = _report(store, minutes=0)
    filer = gate.Filer(store, tmp_cfg, submitter=FakeSubmitter("captcha_paused"))  # type: ignore[arg-type]
    filer.file_due()
    assert store.get_report(rid)["operator_status"] == "captcha_paused"

    filer.retry_filing(rid)
    rep = store.get_report(rid)
    assert rep["operator_status"] == "pending" and rep["submit_note"] == "" and filer.due(rep) is True

    filer.operator_action(rid, "submitted", url="https://h1/r/99")
    with pytest.raises(ValueError, match="already filed"):
        filer.retry_filing(rid)

    store.set_operator_status(rid, "pending")
    store.set_final_look(rid, verdict="HOLD", note="agent 4 held", polished_title=None, polished_markdown=None)
    with pytest.raises(ValueError, match="not cleared"):
        filer.retry_filing(rid)


def test_legacy_reports_migration_splits_submitted_and_counts_bootstrap_vdps(tmp_path: Path, tmp_cfg: HackbotConfig) -> None:
    db_path = tmp_path / "legacy_reports.sqlite"
    store = HuntStore(db_path, config=tmp_cfg)
    store.upsert_program(make_program("prg_mig", platform="hackerone", handle="mig-sec"))
    store.upsert_target(make_target("tgt_mig", "prg_mig", campaign_mode="signal_bootstrap", status="verifying"))
    for run_id, role in (("run_s", "scout_lead"), ("run_p", "prover"), ("run_c", "checker"), ("run_t", "tiebreaker")):
        seed_run(store, run_id=run_id, target_id="tgt_mig", role=role)
    scout = store.get_run("run_s")
    c_filed = store.add_candidate(target_id="tgt_mig", reporter=scout, title="Filed bug", locations=["a.rs:1"], shipped_version="v1", attacker_story="s")
    c_unfiled = store.add_candidate(target_id="tgt_mig", reporter=scout, title="Unfiled bug", locations=["b.rs:1"], shipped_version="v1", attacker_story="s")
    c_pending = store.add_candidate(target_id="tgt_mig", reporter=scout, title="Pending bug", locations=["c.rs:1"], shipped_version="v1", attacker_story="s")
    store.close()

    # Recreate reports table with the legacy 6-value CHECK constraint (missing 'submitted')
    raw = sqlite3.connect(str(db_path))
    raw.executescript(
        f"""
        PRAGMA foreign_keys=OFF;
        DROP TABLE reports;
        CREATE TABLE reports (
            report_id TEXT PRIMARY KEY,
            cand_id INTEGER NOT NULL UNIQUE REFERENCES candidates(cand_id),
            written_by TEXT NOT NULL CHECK (written_by IN ('checker','tiebreaker','web_deep','verifier','chainer','final_gate')),
            self_proved INTEGER NOT NULL DEFAULT 0 CHECK (self_proved IN (0,1)),
            title TEXT NOT NULL,
            markdown TEXT NOT NULL,
            neon_verdict TEXT CHECK (neon_verdict IN ('SUBMIT_APPROVED','HOLD','REJECT')),
            neon_note TEXT,
            polished_title TEXT,
            polished_markdown TEXT,
            auto_submit_after TEXT,
            operator_status TEXT NOT NULL DEFAULT 'pending'
                CHECK (operator_status IN ('pending','approved','auto_submitted_neon','held','dismissed','captcha_paused')),
            submission_url TEXT,
            submit_note TEXT,
            operator_note TEXT,
            created_at TEXT NOT NULL
        );
        INSERT INTO reports(report_id, cand_id, written_by, self_proved, title, markdown, operator_status, submission_url, created_at)
        VALUES
            ('rep_filed', {c_filed}, 'tiebreaker', 0, 'Filed', 'md', 'approved', 'https://hackerone.com/reports/42', '2026-01-01T00:00:00Z'),
            ('rep_unfiled', {c_unfiled}, 'tiebreaker', 0, 'Unfiled', 'md', 'approved', NULL, '2026-01-01T00:00:00Z'),
            ('rep_pending', {c_pending}, 'tiebreaker', 0, 'Pending', 'md', 'pending', NULL, '2026-01-01T00:00:00Z');
        """
    )
    raw.commit()
    raw.close()

    migrated = HuntStore(db_path, config=tmp_cfg)
    try:
        assert migrated.get_report("rep_filed")["operator_status"] == "submitted"
        assert migrated.get_report("rep_filed")["submission_url"] == "https://hackerone.com/reports/42"
        assert migrated.get_report("rep_unfiled")["operator_status"] == "approved"
        assert migrated.get_report("rep_unfiled")["submission_url"] is None
        assert migrated.get_report("rep_pending")["operator_status"] == "pending"
        # Bootstrap VDP count includes only submitted + auto_submitted_neon, not unfiled approved.
        assert migrated.count_triaged_bootstrap_vdps() == 1
        migrated.set_operator_status("rep_unfiled", "submitted", submission_url="https://hackerone.com/reports/43")
        assert migrated.count_triaged_bootstrap_vdps() == 2
    finally:
        migrated.close()


# ---------------------------------------------------------------- CLI
def test_cli_status_json(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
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


def test_reconcile_expired_records_terminal_outcome_once_when_auto_submit_disabled(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    rid = _report(store, minutes=0, platform="hackerone", filing=("approve", None))
    store.conn.execute("UPDATE reports SET auto_submit_after=? WHERE report_id=?", (utc_now_iso(-5), rid))
    store.conn.commit()
    filer = gate.Filer(store, tmp_cfg, submitter=FakeSubmitter())  # type: ignore[arg-type]

    first = filer.reconcile_expired(auto_submit_enabled=False)
    second = filer.reconcile_expired(auto_submit_enabled=False)
    assert first == [{"report_id": rid, "outcome": "expired", "reason": "auto_submit_disabled"}]
    assert second == []
    rep = store.get_report(rid)
    assert "auto-submit disabled" in str(rep["submit_note"])
    events = [json.loads(line) for line in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    exp_events = [e for e in events if e.get("kind") == "auto_submit_expired"]
    assert len(exp_events) == 1 and exp_events[0]["report_id"] == rid


def test_filer_end_to_end_with_mock_browse_binary_fills_verifies_and_guards_failures(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.surfaces.web.browse import BountyChromeSubmitter, OpencodeBrowseDriver

    rid = _report(store, minutes=0, platform="hackerone")
    notifications: list[tuple[str, dict[str, Any]]] = []
    snap_calls = [0]

    def ok_browse(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if "navigate" in argv:
            return subprocess.CompletedProcess(argv, 0, '{"tab":"tab-9"}', "")
        if "snapshot" in argv:
            snap_calls[0] += 1
            if snap_calls[0] == 1:
                return subprocess.CompletedProcess(argv, 0, "HackerOne submit form", "")
            return subprocess.CompletedProcess(
                argv, 0, json.dumps({"url": "https://hackerone.com/reports/554433", "text": "Thank you for your report"}), ""
            )
        if "execute" in argv:
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    {
                        "platform": "hackerone",
                        "url": "https://hackerone.com/acme-sec/reports/new",
                        "staged": True,
                        "verified_fields": {
                            "title": "Owner check missing in transfer",
                            "description": "## Summary\nIt is.",
                            "cvss": HIGH,
                        },
                        "missing_fields": [],
                        "mismatched_fields": [],
                        "submit_button_found": True,
                        "clicked_submit": True,
                    }
                ),
                "",
            )
        raise AssertionError(f"unexpected argv: {argv}")

    submitter = BountyChromeSubmitter(tmp_cfg, driver=OpencodeBrowseDriver(browse_bin="/mock/browse", cmd_runner=ok_browse))
    filer = gate.Filer(store, tmp_cfg, submitter=submitter, notifier=lambda t, d: notifications.append((t, d)))
    done = filer.file_due()
    assert len(done) == 1 and done[0]["operator_status"] == "auto_submitted_neon"
    rep = store.get_report(rid)
    assert rep["operator_status"] == "auto_submitted_neon"
    assert rep["submission_url"] == "https://hackerone.com/reports/554433"

    # Now verify unconfirmed submit records `not_filed` with a clear reason and leaves report pending
    store.conn.execute("UPDATE reports SET operator_status='pending', submission_url=NULL, submit_note=NULL WHERE report_id=?", (rid,))
    store.conn.commit()

    def fail_confirm_browse(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if "navigate" in argv:
            return subprocess.CompletedProcess(argv, 0, '{"tab":"tab-10"}', "")
        if "snapshot" in argv:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps({"url": "https://hackerone.com/acme-sec/reports/new", "text": "Still on draft page"}), ""
            )
        if "execute" in argv:
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    {
                        "platform": "hackerone",
                        "url": "https://hackerone.com/acme-sec/reports/new",
                        "staged": True,
                        "verified_fields": {"title": "Owner check missing in transfer", "description": "## Summary\nIt is."},
                        "missing_fields": [],
                        "mismatched_fields": [],
                        "submit_button_found": True,
                        "clicked_submit": True,
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    fail_submitter = BountyChromeSubmitter(tmp_cfg, driver=OpencodeBrowseDriver(browse_bin="/mock/browse", cmd_runner=fail_confirm_browse))
    fail_filer = gate.Filer(store, tmp_cfg, submitter=fail_submitter, notifier=lambda t, d: notifications.append((t, d)))
    fail_done = fail_filer.file_due()
    assert len(fail_done) == 1 and fail_done[0]["operator_status"] == "pending"
    rep_after = store.get_report(rid)
    assert rep_after["operator_status"] == "pending"
    assert "post-submit verification failed" in str(rep_after["submit_note"])
    events = [json.loads(line) for line in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(e["kind"] == "not_filed" and e["report_id"] == rid and "post-submit verification failed" in e["reason"] for e in events)


def test_filer_captcha_creates_durable_browser_b_handoff_and_notifies(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=0)
    notifications: list[tuple[str, dict[str, Any]]] = []
    filer = gate.Filer(
        store,
        tmp_cfg,
        submitter=FakeSubmitter("captcha_paused"),  # type: ignore[arg-type]
        notifier=lambda t, d: notifications.append((t, d)),
    )
    done = filer.file_due()
    assert len(done) == 1 and done[0]["operator_status"] == "captcha_paused"
    hid = done[0]["handoff_id"]
    assert hid.startswith("hoff_")
    hoff = store.get_handoff(hid)
    assert hoff is not None and hoff["browser"] == "browser_b" and hoff["report_id"] == rid and hoff["status"] == "waiting_human"
    assert any(d.get("handoff_id") == hid for _, d in notifications)

    # Operator confirming submission resolves the Browser B handoff too
    filer.operator_action(rid, "submitted", url="https://hackerone.com/reports/777")
    assert store.get_handoff(hid)["status"] == "completed"
