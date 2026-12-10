"""Core report linter precision/recall corpus and blocking-gate enforcement tests."""

from __future__ import annotations

import json
from typing import Any

import pytest

from hackbot.core import cvss
from hackbot.core.config import HackbotConfig
from hackbot.core.redact import redact_text
from hackbot.core.report_lint import lint_report_text
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.runtime import gate, hq, pipeline
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web.pipeline import record_web_verdict
from tests.conftest import make_program, make_target
from tests.runtime.test_gate import FakeSubmitter, TID, _report
from tests.seed import prior, proved_through_agent_4, seed_run, seed_web_target

VALID_HIGH_VEC = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5 High
VALID_CRIT_VEC = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8 Critical


def test_ops_has_no_legacy_lint_report_text_export() -> None:
    assert not hasattr(web_ops, "lint_report_text")
    assert not hasattr(web_ops, "_LINT_PATTERNS")


def test_clean_redacted_reports_and_cvss_version_labels_have_zero_false_positives() -> None:
    # 1. Redacted /home/operator path from redact_text passes cleanly
    redacted = redact_text(
        "# Clean Finding\n\n"
        "**Severity:** High\n"
        f"**CVSS v3.1:** 7.5 (`{VALID_HIGH_VEC}`)\n\n"
        "PoC ran from /home/operator/work/poc.py\n"
        "Authorization: Bearer [REDACTED]\n"
        "Cookie: session=[REDACTED]\n"
    )
    res = lint_report_text(redacted)
    assert res["ok"] is True, res

    # 2. Markdown table with `| CVSS | 3.1 |` and prose `CVSS v3.1:` label
    table_md = (
        "# Finding\n\n"
        "| Field | Value |\n"
        "|---|---|\n"
        "| **Severity** | High |\n"
        "| CVSS | 3.1 |\n"
        f"| **CVSS v3.1** | `{VALID_HIGH_VEC}` |\n"
        "| **CVSS Score** | 7.5 |\n"
    )
    res_tbl = lint_report_text(table_md)
    assert res_tbl["ok"] is True, res_tbl


@pytest.mark.parametrize(
    ("label", "snippet", "expected_kind"),
    [
        ("basic_auth", "Authorization: Basic dXNlcjpwYXNzMTIzNA==", "raw_bearer"),
        ("bearer_auth", "Authorization: Bearer abcdef1234567890abcdef", "raw_bearer"),
        ("stripe_live", "key = sk_live_1234567890abcdef1234", "raw_secret_token"),
        ("aws_akia", "aws_key = AKIAIOSFODNN7EXAMPLE", "raw_secret_token"),
        ("ghp_token", "token = ghp_123456789012345678901234567890123456", "raw_secret_token"),
        ("gho_token", "token = gho_123456789012345678901234567890123456", "raw_secret_token"),
        ("ghu_token", "token = ghu_123456789012345678901234567890123456", "raw_secret_token"),
        ("ghs_token", "token = ghs_123456789012345678901234567890123456", "raw_secret_token"),
        ("google_aiza", "apiKey: AIzaSyD-1234567890abcdef1234567890abcde", "raw_secret_token"),
        ("hb_token", "token = hb_1234567890abcdef123456", "raw_secret_token"),
        ("urlencoded_cookie", "Cookie: session=abc%2Fdef%2B1234567890%3D%3D", "raw_cookie"),
        ("other_home_path", "Loaded /home/alice/secrets.txt", "local_path"),
        ("operator_suffix_path", "Loaded /home/operator-admin/secrets.txt", "local_path"),
        ("private_key", "-----BEGIN RSA PRIVATE KEY-----", "private_key"),
    ],
)
def test_secret_and_path_detection_corpus(label: str, snippet: str, expected_kind: str) -> None:
    res = lint_report_text(f"# Report\n\n{snippet}\n")
    assert res["ok"] is False, f"{label} should fail lint"
    assert any(i["kind"] == expected_kind for i in res["issues"]), f"{label}: got {res['issues']}"


def test_document_level_cvss_cross_line_multi_vector_and_explicit_errors() -> None:
    # 1. Cross-line score mismatch (score on line N, vector on line N+1)
    cross_bad = (
        "# Cross-line mismatch\n\n"
        "- **Severity:** High\n"
        "- **CVSS Score:** 9.8\n"
        f"- **CVSS Vector:** `{VALID_HIGH_VEC}`\n"
    )
    r_cross = lint_report_text(cross_bad)
    assert r_cross["ok"] is False
    assert any(i["kind"] == "cvss_score_mismatch" for i in r_cross["issues"])

    # 2. Cross-line matching score passes cleanly
    cross_good = cross_bad.replace("9.8", "7.5")
    assert lint_report_text(cross_good)["ok"] is True

    # 3. Conflicting CVSS vectors in the same report
    conflict_md = (
        "# Conflict\n\n"
        f"**Severity:** High\n**CVSS 3.1:** 7.5 (`{VALID_HIGH_VEC}`)\n\n"
        f"## Alternate\n**CVSS 3.1:** 9.8 (`{VALID_CRIT_VEC}`)\n"
    )
    r_conflict = lint_report_text(conflict_md)
    assert r_conflict["ok"] is False
    kinds = {i["kind"] for i in r_conflict["issues"]}
    assert "cvss_vector_conflict" in kinds
    assert "cvss_severity_mismatch" in kinds

    # 4. CVSS:3.0/ emits explicit unsupported_cvss_version (not swallowed)
    v30_md = "# Old CVSS\n\n**CVSS:** `CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`\n"
    r_v30 = lint_report_text(v30_md)
    assert r_v30["ok"] is False
    assert any(i["kind"] == "unsupported_cvss_version" for i in r_v30["issues"])
    with pytest.raises(cvss.UnsupportedCvssVersionError):
        cvss.parse("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")

    # 5. Malformed CVSS:3.1 vector emits explicit invalid_cvss_vector
    bad_vec_md = "# Bad CVSS\n\n**CVSS:** `CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`\n"
    r_bad = lint_report_text(bad_vec_md)
    assert r_bad["ok"] is False
    assert any(i["kind"] == "invalid_cvss_vector" for i in r_bad["issues"])

    # 6. Advisory §8 warnings remain non-blocking (ok=True)
    short_warn = "\n".join(
        [
            "# Minimal Valid Report",
            "**Severity:** High",
            f"**CVSS 3.1:** 7.5 (`{VALID_HIGH_VEC}`)",
            "Line 4",
            "Line 5",
            "Line 6",
        ]
    )
    r_warn = lint_report_text(short_warn)
    assert r_warn["ok"] is True
    assert r_warn.get("warnings")


def test_record_web_verdict_blocks_on_lint_failure_and_persists_when_fixed(store: HuntStore) -> None:
    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_deep_l", target_id=tid, role="web_deep")
    seed_run(store, run_id="run_fg_l", target_id=tid, role="final_gate")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_deep_l"),
        title="IDOR on orders",
        locations=["GET /api/v1/orders/{id}"],
        shipped_version="live",
        attacker_story="user_b reads user_a order",
    )
    store.set_current_cand("run_fg_l", cid)
    fg = store.get_run("run_fg_l")

    bad_md = f"# IDOR\n\n**Severity:** High\n**CVSS 3.1:** 9.8 (`{VALID_HIGH_VEC}`)\n\nSteps.\n"
    with pytest.raises(pipeline.VerdictRefused, match="cvss_score_mismatch"):
        record_web_verdict(
            store,
            fg,
            cid,
            "proved",
            "Verified",
            report=("IDOR on orders", bad_md),
            filing=("approve", None),
            severity="high",
            cvss_vector=VALID_HIGH_VEC,
            cwe="CWE-639",
        )
    # Candidate and report must not be committed on refusal
    assert store.report_for(cid) is None
    assert store.get_candidate(cid)["status"] == "queued"

    good_md = bad_md.replace("9.8", "7.5")
    msg, route = record_web_verdict(
        store,
        fg,
        cid,
        "proved",
        "Verified",
        report=("IDOR on orders", good_md),
        filing=("approve", None),
        severity="high",
        cvss_vector=VALID_HIGH_VEC,
        cwe="CWE-639",
    )
    assert route.status == "reported" and "cleared to file" in msg
    assert store.report_for(cid) is not None


def test_record_verdict_blocks_on_lint_failure_and_persists_when_fixed(store: HuntStore) -> None:
    store.upsert_program(make_program("prg_l", platform="hackerone", handle="acme-sec"))
    store.upsert_target(make_target(TID, "prg_l", status="verifying"))
    for run_id, role in (("run_scout", "scout_lead"), ("run_prover", "prover"), ("run_checker", "checker"), ("run_tiebreaker", "tiebreaker")):
        seed_run(store, run_id=run_id, target_id=TID, role=role)
    cid = store.add_candidate(
        target_id=TID,
        reporter=store.get_run("run_scout"),
        title="Auth bypass",
        locations=["src/auth.rs:10"],
        shipped_version="v1",
        attacker_story="unauthenticated access",
    )
    store.set_candidate_status(cid, "tiebreak")
    store.set_current_cand("run_tiebreaker", cid)
    prior(store, "run_tiebreaker", cid, stance="real", severity="high")
    tb = store.get_run("run_tiebreaker")

    # redact_text() now scrubs PEM private keys before linting; use a non-operator local path to verify blocking lint.
    leaking_md = "# Auth bypass\n\nLeaked host path: /home/alice/secrets.txt\n"
    with pytest.raises(pipeline.VerdictRefused, match="local_path"):
        pipeline.record_verdict(
            store,
            tb,
            cid,
            "proved",
            "Confirmed",
            report=("Auth bypass", leaking_md),
            filing=("approve", None),
            severity="high",
            cvss_vector=VALID_HIGH_VEC,
        )
    assert store.report_for(cid) is None
    assert store.get_candidate(cid)["status"] == "tiebreak"

    clean_md = f"# Auth bypass\n\n**Severity:** High\n**CVSS 3.1:** 7.5 (`{VALID_HIGH_VEC}`)\n"
    _msg, nxt = pipeline.record_verdict(
        store,
        tb,
        cid,
        "proved",
        "Confirmed",
        report=("Auth bypass", clean_md),
        filing=("approve", None),
        severity="high",
        cvss_vector=VALID_HIGH_VEC,
    )
    assert nxt.status == "reported"
    assert store.report_for(cid) is not None


def test_record_filing_downgrades_leaking_stored_report_to_hold(store: HuntStore) -> None:
    store.upsert_program(make_program("prg_f", platform="hackerone", handle="acme-sec"))
    store.upsert_target(make_target(TID, "prg_f", status="verifying"))
    seed_run(store, run_id="run_scout", target_id=TID, role="scout_lead")
    cid = store.add_candidate(
        target_id=TID,
        reporter=store.get_run("run_scout"),
        title="Leaked secret report",
        locations=["src/a.rs:1"],
        shipped_version="v1",
        attacker_story="s",
    )
    rid = store.add_report(
        cand_id=cid,
        written_by="tiebreaker",
        title="Leaked secret report",
        markdown="# Finding\n\nAuthorization: Basic dXNlcjpwYXNzMTIzNA==\n",
        self_proved=False,
        auto_submit_after=utc_now_iso(600),
    )
    out = pipeline.record_filing(store, rid, "approve", None, "high")
    rep = store.get_report(rid)
    assert "held for the Operator" in out
    assert rep["neon_verdict"] == "HOLD"
    assert "raw_bearer" in str(rep["neon_note"] or "")
    assert rep["auto_submit_after"] is None


def test_filer_blocks_auto_submit_when_polished_markdown_fails_lint(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store, minutes=0)
    # Tamper stored polished_markdown to inject a leak before auto-submit
    store.conn.execute(
        "UPDATE reports SET polished_markdown=?, auto_submit_after=? WHERE report_id=?",
        ("# Bug\n\nCookie: session=abc%2Fdef%2B1234567890%3D%3D\n", utc_now_iso(-1), rid),
    )
    store.conn.commit()

    sub = FakeSubmitter()
    notifications: list[tuple[str, dict[str, Any]]] = []
    filer = gate.Filer(store, tmp_cfg, submitter=sub, notifier=lambda t, d: notifications.append((t, d)))  # type: ignore[arg-type]
    res = filer.file_due()

    assert sub.calls == []
    assert len(res) == 1 and res[0]["status"] == "lint_blocked"
    rep = store.get_report(rid)
    assert "raw_cookie" in str(rep["submit_note"] or "")
    assert notifications and "lint failed" in notifications[0][0]
    events = [json.loads(line) for line in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(e.get("kind") == "not_filed" and e.get("report_id") == rid for e in events)


def test_hq_decide_blocks_approve_on_lint_failure_but_allows_hold_and_dismiss(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    rid = _report(store)
    cand_id = int(store.get_report(rid)["cand_id"])
    # Inject a secret into stored report
    store.conn.execute(
        "UPDATE reports SET polished_markdown=?, markdown=? WHERE report_id=?",
        ("# Bug\n\nkey = sk_live_1234567890abcdef1234\n", "# Bug\n\nkey = sk_live_1234567890abcdef1234\n", rid),
    )
    store.conn.commit()

    blocked = hq.decide(store, tmp_cfg, cand_id, "approve")
    assert blocked["ok"] is False
    assert "report" not in blocked
    assert any(i["kind"] == "raw_secret_token" for i in blocked["issues"])
    assert store.get_report(rid)["operator_status"] == "pending"

    held = hq.decide(store, tmp_cfg, cand_id, "hold", reason="Fixing leak first")
    assert held["ok"] is True
    assert store.get_report(rid)["operator_status"] == "held"

    dismissed = hq.decide(store, tmp_cfg, cand_id, "dismiss", reason="Not a bug")
    assert dismissed["ok"] is True
    assert store.get_report(rid)["operator_status"] == "dismissed"


def test_record_web_verdict_refuses_report_citing_nonexistent_flow_id(store: HuntStore) -> None:
    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_deep_nf", target_id=tid, role="web_deep")
    seed_run(store, run_id="run_fg_nf", target_id=tid, role="final_gate")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_deep_nf"),
        title="IDOR on invoices",
        locations=["GET /api/v1/invoices/{id}"],
        shipped_version="live",
        attacker_story="user_b reads user_a invoice",
    )
    store.set_current_cand("run_fg_nf", cid)
    md = f"# IDOR\n\n**Severity:** High\n**CVSS 3.1:** 7.5 (`{VALID_HIGH_VEC}`)\n\nProof: flow_deadbeef01 returns user_a data.\n"
    with pytest.raises(pipeline.VerdictRefused, match="nonexistent_flow_id"):
        record_web_verdict(
            store,
            store.get_run("run_fg_nf"),
            cid,
            "proved",
            "Verified",
            report=("IDOR on invoices", md),
            filing=("approve", None),
            severity="high",
            cvss_vector=VALID_HIGH_VEC,
            cwe="CWE-639",
        )
    assert store.report_for(cid) is None


def test_record_filing_lint_hold_syncs_candidate_status_to_held(store: HuntStore) -> None:
    store.upsert_program(make_program("prg_h", platform="hackerone", handle="acme-held"))
    store.upsert_target(make_target(TID, "prg_h", status="verifying"))
    seed_run(store, run_id="run_scout_h", target_id=TID, role="scout_lead")
    cid = store.add_candidate(
        target_id=TID, reporter=store.get_run("run_scout_h"), title="Leak", locations=["src/a.rs:1"], shipped_version="v1", attacker_story="s"
    )
    store.set_candidate_status(cid, "reported")
    rid = store.add_report(
        cand_id=cid, written_by="tiebreaker", title="Leak",
        markdown="# Finding\n\nAuthorization: Basic dXNlcjpwYXNzMTIzNA==\n", self_proved=False, auto_submit_after=utc_now_iso(600),
    )
    pipeline.record_filing(store, rid, "approve", None, "high")
    assert store.get_candidate(cid)["status"] == "held"
