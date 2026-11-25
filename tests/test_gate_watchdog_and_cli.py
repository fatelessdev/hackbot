from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import make_program, make_target

from hackbot.browse import BountyChromeSubmitter
from hackbot.config import HackbotConfig
from hackbot.gate import VerificationPipeline
from hackbot.models import Claim, CleanRoomFalsifyDecision, FinalSubmitGateDecision, Hypothesis, PostRunReviewDecision, Run
from hackbot.pack import seal_bundle
from hackbot.store import HuntStore
from hackbot.util import generate_cap_token, safe_json_dumps, utc_now_iso
from hackbot.watchdog import Watchdog


class FakeBountyDriver:
    def __init__(self, *, captcha: bool = False) -> None:
        self.captcha = captcha
        self.calls: list[dict[str, Any]] = []

    def inspect_and_fill_report(
        self,
        user_data_dir: Path,
        platform_url: str,
        fields: dict[str, str],
        *,
        click_submit: bool,
    ) -> dict[str, Any]:
        self.calls.append({"dir": str(user_data_dir), "url": platform_url, "fields": fields, "click_submit": click_submit})
        if self.captcha:
            return {"wall_detected": None, "page_text": "Cloudflare Turnstile: verify you are human"}
        if click_submit:
            return {"submitted": True, "submission_url": f"{platform_url}/987654"}
        return {"draft_url": f"{platform_url}#draft"}


def _seed_claim_case(
    store: HuntStore,
    tmp_path: Path,
    *,
    claim_id: str = "clm_gate1",
    builder_family: str = "zhipu",
    repro_cmd: str | None = None,
    neg_cmd: str | None = None,
    freshness: str = "fresh_0_48h",
) -> Path:
    prog = make_program("prg_gate", platform="hackerone", handle="acme-sec")
    store.upsert_program(prog)
    tgt = make_target("tgt_gate", "prg_gate", freshness_tier=freshness, ev_score=8.0)
    store.upsert_target(tgt)

    _, tok_hash = generate_cap_token()
    now = utc_now_iso()
    run_id = f"run_{claim_id}"
    hyp_id = f"hyp_{claim_id}"
    run = Run(
        run_id=run_id,
        target_id="tgt_gate",
        task_kind="conveyor",
        resource_class="heavy_compute",
        harness="acp.daemon-droid",
        model_id="custom:glm-5-3" if builder_family == "zhipu" else "custom:claude-plan-opus-4-8",
        model_family=builder_family,
        script_mode="off",
        cap_token_hash=tok_hash,
        token_scope="hunter",
        last_progress_at=now,
        started_at=now,
        status="completed",
    )
    store.insert_run(run)
    store.insert_hypothesis(
        Hypothesis(
            hyp_id=hyp_id,
            target_id="tgt_gate",
            source="slice",
            domain_skill="bb-hunt-code",
            endpoint_or_commit="src/lib.rs::transfer",
            boundary="missing owner check",
            title="Transfer authz bypass",
            slice_spec_json=safe_json_dumps({"slice_id": "sl_g1"}),
            precommitted_bar="Deterministic repro + neg control",
            status="claimed",
            updated_at=now,
        )
    )

    raw_dir = tmp_path / f"raw_{claim_id}"
    raw_dir.mkdir(exist_ok=True)
    (raw_dir / "proof.txt").write_text("evidence", encoding="utf-8")
    sealed_dir, digest = seal_bundle(raw_dir, tmp_path / "sealed" / claim_id, metadata={"claim_id": claim_id})

    # Brake 1 runs sandboxed on Linux, where the test venv isn't mounted
    py = "/usr/bin/python3" if os.name == "posix" else sys.executable.replace("\\", "/")
    r_cmd = repro_cmd if repro_cmd is not None else f'{py} -c "import sys; sys.exit(0)"'
    n_cmd = neg_cmd if neg_cmd is not None else f'{py} -c "import sys; sys.exit(1)"'
    store.insert_claim(
        Claim(
            claim_id=claim_id,
            target_id="tgt_gate",
            hyp_id=hyp_id,
            builder_run_id=run_id,
            builder_family=builder_family,
            authored_by="workhorse" if builder_family == "zhipu" else "opus",
            severity_est="high",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            cwe="CWE-285",
            root_cause_hash=f"rc_{claim_id}",
            dedup_fingerprint=f"fp_{claim_id}",
            precommitted_bar="Deterministic repro + neg control",
            repro_cmd=r_cmd,
            neg_control_cmd=n_cmd,
            bundle_dir=str(sealed_dir),
            bundle_sha256=digest,
            created_at=now,
        )
    )
    return raw_dir


def test_gate_brake1_brake2_opposite_family_and_brake3(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_ok", builder_family="zhipu")
    _seed_claim_case(store, tmp_path, claim_id="clm_no_neg", builder_family="anthropic", neg_cmd="")

    alerts: list[tuple[str, dict[str, Any]]] = []
    driver = FakeBountyDriver(captcha=False)
    pipe = VerificationPipeline(
        store,
        config=tmp_cfg,
        submitter=BountyChromeSubmitter(tmp_cfg, driver=driver),
        notifier=lambda title, data: alerts.append((title, data)),
    )

    # Brake 1 rejects empty neg_control_cmd (zero exemptions) and accepts valid repro + neg_control
    b_fail = pipe.run_brake1("clm_no_neg", tmp_path)
    assert not b_fail.passed
    b_pass = pipe.run_brake1("clm_ok", tmp_path)
    assert b_pass.passed

    # Brake 2 enforces falsifier_family != builder_family
    fal_run_1, _, packet_1 = pipe.prepare_clean_room_falsifier("clm_ok")
    assert fal_run_1.model_family != "zhipu"
    assert fal_run_1.token_scope == "falsifier"
    assert fal_run_1.scoped_claim_id == "clm_ok"
    assert packet_1["claim_id"] == "clm_ok"

    # Anthropic builder routes opposite family (agy / Neon)
    store.conn.execute("UPDATE claims SET mech_gate_status='pass' WHERE claim_id='clm_no_neg'")
    store.conn.commit()
    fal_run_2, _, _ = pipe.prepare_clean_room_falsifier("clm_no_neg")
    assert (fal_run_2.model_family, fal_run_2.harness) == ("google", "agy")  # Neon: Google's family, through agy

    # At most 1 NEEDS_CLARIFICATION allowed
    v1 = pipe.record_falsifier_verdict(
        "clm_ok",
        fal_run_1.model_id,
        CleanRoomFalsifyDecision(
            claim_id="clm_ok",
            token_scope="falsifier",
            verdict="NEEDS_CLARIFICATION",
            clarification_q="Verify empty DB fixture?",
            ratchet_note=None,
            severity_est="high",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            verified_repro_diff="repro=0 neg=1",
        ),
    )
    assert v1 == "needs_clarification"
    # A second question is no verdict (spec 3.5: the second pass must STAGE or REJECT), and changes nothing.
    assert (
        pipe.record_falsifier_verdict(
            "clm_ok",
            fal_run_1.model_id,
            CleanRoomFalsifyDecision(
                claim_id="clm_ok",
                token_scope="falsifier",
                verdict="NEEDS_CLARIFICATION",
                clarification_q="Second question blocked",
                ratchet_note=None,
                severity_est="high",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                verified_repro_diff="",
            ),
        )
        == "no_verdict"
    )
    assert store.get_claim("clm_ok")["clarification_q"] != "Second question blocked"

    pipe.attach_clarification_answer("clm_ok", "Confirmed against empty DB fixture.")
    v2 = pipe.record_falsifier_verdict(
        "clm_ok",
        fal_run_1.model_id,
        CleanRoomFalsifyDecision(
            claim_id="clm_ok",
            token_scope="falsifier",
            verdict="STAGE",
            clarification_q=None,
            ratchet_note=None,
            severity_est="high",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            verified_repro_diff="exit_code=0 / neg=1",
        ),
    )
    assert v2 == "stage"

    # Reject writes ratchet fact into facts table
    pipe.record_falsifier_verdict(
        "clm_no_neg",
        fal_run_2.model_id,
        CleanRoomFalsifyDecision(
            claim_id="clm_no_neg",
            token_scope="falsifier",
            verdict="REJECT",
            clarification_q=None,
            ratchet_note="Negative control did not fail under unauthenticated caller",
            severity_est="low",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:N",
            verified_repro_diff="exit_code=0 / neg=0",
        ),
    )
    assert any("Negative control" in r["summary"] for r in store.search_facts("Negative"))

    # Brake 3 (ADR-0009): Neon's approval is saved; silence past the timer files it, once
    store.conn.execute("UPDATE claims SET auto_submit_after=?, severity_est='high' WHERE claim_id='clm_ok'", (utc_now_iso(offset_seconds=-120),))
    store.conn.commit()
    approved = FinalSubmitGateDecision(
        claim_id="clm_ok", program_handle="acme-sec", verdict="SUBMIT_APPROVED", policy_exclusion_check="pass",
        dedup_check="clear", polished_title="Finding", polished_markdown_path="", polished_markdown="## Summary\nIt is.",
    )
    assert pipe.record_final_look("clm_ok", approved) == "submit_approved"
    assert store.get_claim("clm_ok")["human_status"] == "pending"
    filed = pipe.file_approved("clm_ok")
    assert filed["human_status"] == "auto_submitted_neon" and "987654" in filed["submission_url"]
    assert pipe.file_approved("clm_ok") is None

    # CAPTCHA wall sets captcha_paused immediately without bypass
    _seed_claim_case(store, tmp_path, claim_id="clm_cap")
    cap_pipe = VerificationPipeline(
        store,
        config=tmp_cfg,
        submitter=BountyChromeSubmitter(tmp_cfg, driver=FakeBountyDriver(captcha=True)),
        notifier=lambda t, d: alerts.append((t, d)),
    )
    with pytest.raises(ValueError, match="hasn't passed both brakes"):  # nothing unchecked is approved
        cap_pipe.apply_human_decision("clm_cap", "approve")
    store.conn.execute("UPDATE claims SET mech_gate_status='pass', falsifier_verdict='stage' WHERE claim_id='clm_cap'")
    store.conn.commit()
    cap_res = cap_pipe.apply_human_decision("clm_cap", "approve")
    assert cap_res["status"] == "captcha_paused"
    assert store.get_claim("clm_cap")["human_status"] == "captcha_paused"

    # Human hold & dismiss decisions update claim state
    assert cap_pipe.apply_human_decision("clm_cap", "hold", reason="Need clarification")["human_status"] == "held"
    assert cap_pipe.apply_human_decision("clm_cap", "dismiss", reason="Duplicate")["human_status"] == "dismissed"

    # A misspelled action is refused (never read as approve), and an auto-submitted claim stays final
    staged_before = len(driver.calls)
    with pytest.raises(ValueError, match="unsupported operator action"):
        pipe.apply_human_decision("clm_cap", "aprove")
    with pytest.raises(ValueError, match="already auto-submitted"):
        pipe.apply_human_decision("clm_ok", "approve")
    assert len(driver.calls) == staged_before
    assert store.get_claim("clm_ok")["human_status"] == "auto_submitted_neon"


def test_watchdog_stall_rotation_agy_backoff_and_post_run_review(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_claim_case(store, tmp_path, claim_id="clm_wd", freshness="fresh_0_48h")
    pipe = VerificationPipeline(store, config=tmp_cfg)
    alerts: list[tuple[str, dict[str, Any]]] = []
    wd = Watchdog(
        store,
        pipe,
        config=tmp_cfg,
        post_run_review_invoker=lambda d: PostRunReviewDecision(
            target_id=d["target_id"],
            trigger="zero_claims_passed_brake1",
            completed_runs=d["completed_runs"],
            claims_summary=d["claims_summary"],
            dead_ends=d["dead_ends"],
            new_facts=[],
            proposed_hypotheses=[
                {
                    "domain_skill": "bb-hunt-code",
                    "endpoint_or_commit": "src/batch.rs::batch_swap",
                    "boundary": "Missing self-transfer guard",
                    "precommitted_bar": "Medium+ balance mismatch",
                }
            ],
            target_action="PROMOTE_WORKSTREAM",
        ),
        notifier=lambda t, d: alerts.append((t, d)),
    )

    assert wd.should_trigger_post_run_review("tgt_gate") is True
    decision = wd.run_post_run_review("tgt_gate")
    assert decision.target_action == "PROMOTE_WORKSTREAM"
    assert store.get_target("tgt_gate")["exec_mode"] == "deep_swarm"
    assert any(h["source"] == "post_run_review" for h in store.list_hypotheses("tgt_gate"))

    # Verify DISPATCH_SLICE & ARCHIVE 3-way POST_RUN_REVIEW routing
    wd.post_run_review_invoker = lambda d: PostRunReviewDecision(
        target_id=d["target_id"],
        trigger="zero_claims_passed_brake1",
        completed_runs=d["completed_runs"],
        claims_summary=d["claims_summary"],
        dead_ends=d["dead_ends"],
        new_facts=[],
        proposed_hypotheses=[],
        target_action="DISPATCH_SLICE",
    )
    assert wd.run_post_run_review("tgt_gate").target_action == "DISPATCH_SLICE"
    assert store.get_target("tgt_gate")["exec_mode"] == "conveyor"

    wd.post_run_review_invoker = lambda d: PostRunReviewDecision(
        target_id=d["target_id"],
        trigger="zero_claims_passed_brake1",
        completed_runs=d["completed_runs"],
        claims_summary=d["claims_summary"],
        dead_ends=d["dead_ends"],
        new_facts=[],
        proposed_hypotheses=[],
        target_action="ARCHIVE",
    )
    assert wd.run_post_run_review("tgt_gate").target_action == "ARCHIVE"
    assert store.get_target("tgt_gate")["status"] == "archived"

    # Stalled running run rotates across model families on strike 3
    _, tok_h = generate_cap_token()
    stale = utc_now_iso(offset_seconds=-900)
    store.insert_run(
        Run(
            run_id="run_stale",
            target_id="tgt_gate",
            task_kind="conveyor",
            resource_class="heavy_compute",
            harness="acp.daemon-droid",
            model_id="custom:glm-5-3",
            model_family="zhipu",
            script_mode="off",
            cap_token_hash=tok_h,
            token_scope="hunter",
            last_progress_at=stale,
            started_at=stale,
            status="running",
            loop_strike_count=2,
        )
    )
    rot = wd.check_stalled_runs()
    assert rot and rot[0]["action"] == "rotate" and rot[0]["next_family"] not in ("", "zhipu")
    assert wd.record_agy_quota_failure("429 quota exceeded") == 60
    assert wd.record_agy_quota_failure("429 quota exceeded") == 120


def test_cli_status_and_arc_dry_run_json(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    arc_repo = Path(r"C:\Users\dashi\Documents\BB\blindtest-flash\repos\arc-node")
    sample_target = arc_repo if arc_repo.exists() else repo_root / "hackbot"

    env = dict(os.environ)
    env["HACKBOT_DATA_DIR"] = str(tmp_path / "cli_data")
    env["HACKBOT_VAR_DIR"] = str(tmp_path / "cli_var")
    env["HACKBOT_WORK_DIR"] = str(tmp_path / "cli_work")
    env["HACKBOT_BOUNTY_CHROME_DIR"] = str(tmp_path / "cli_data" / "bounty-chrome")
    env["HACKBOT_SOCK"] = str(tmp_path / "nonexistent.sock")
    env.pop("HB_CAP_TOKEN", None)

    st = subprocess.run(
        [sys.executable, "-m", "hackbot", "status", "--json"],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    st_json = json.loads(st.stdout)
    assert st_json["ok"] is True

    sl = subprocess.run(
        [sys.executable, "-m", "hackbot", "slice", "run", str(sample_target), "--program", "arc-oss", "--dry-run"],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    sl_json = json.loads(sl.stdout)
    assert sl_json["ok"] is True and sl_json["dry_run"] is True and sl_json["slice_count"] >= 1


def test_cli_skill_flags_and_foundry_cache_path() -> None:
    from hackbot.hb import build_parser, dispatch
    from hackbot.surface import neutral_cache_env

    class RecordingClient:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict[str, Any]]] = []

        def call(self, op: str, **params: Any) -> dict[str, Any]:
            self.calls.append((op, params))
            return {"ok": True}

    parser = build_parser()
    cl = RecordingClient()

    dispatch(parser.parse_args(["attempt", "hyp_1", "--probe", "self-transfer"]), cl)  # type: ignore[arg-type]
    dispatch(parser.parse_args(["browse", "user_a", "goto", "--url", "https://api.example.com/app"]), cl)  # type: ignore[arg-type]
    dispatch(parser.parse_args(["replay", "flow_1", "--set", "role=admin"]), cl)  # type: ignore[arg-type]

    assert cl.calls[0] == ("attempt", {"hyp_id": "hyp_1", "probe": "self-transfer"})
    assert cl.calls[1] == ("browse", {"action": "goto", "actor": "user_a", "args": {"url": "https://api.example.com/app"}})
    assert cl.calls[2][0] == "replay" and cl.calls[2][1]["mutations"] == [{"role": "admin"}]

    env = neutral_cache_env("tok_1")
    assert "/opt/hb-cache/foundry/bin" in env["PATH"].split(":")
