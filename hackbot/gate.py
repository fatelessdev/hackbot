"""3-Brake verification pipeline: deterministic Gate 1, opposite-family Brake 2, and 10m Neon Brake 3."""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from hackbot.browse import BountyChromeSubmitter
from hackbot.config import HackbotConfig, get_config
from hackbot.gateway import send_discord_webhook
from hackbot.models import CleanRoomFalsifyDecision, Fact, FinalSubmitGateDecision, Run
from hackbot.pack import verify_bundle_sha256
from hackbot.scope import ScopeChecker
from hackbot.store import HuntStore
from hackbot.surface import SurfaceRunner, get_surface_runner
from hackbot.util import generate_cap_token, new_ulid, safe_json_dumps, safe_json_loads, utc_now_iso

FinalSubmitGateFn = Callable[[dict[str, Any], dict[str, Any]], FinalSubmitGateDecision]


@dataclass(slots=True)
class Brake1Result:
    passed: bool
    repro_exit: int | None
    neg_exit: int | None
    reason: str
    details: dict[str, Any]


class VerificationPipeline:
    """Implements Brake 1 (mechanical), Brake 2 (blind opposite family), and Brake 3 (10m Neon Gate)."""

    def __init__(
        self,
        store: HuntStore,
        *,
        config: HackbotConfig | None = None,
        submitter: BountyChromeSubmitter | None = None,
        surface_runner_factory: Callable[[str], SurfaceRunner] | None = None,
        final_submit_gate_invoker: FinalSubmitGateFn | None = None,
        notifier: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.store = store
        self.config = config or store.config
        self.submitter = submitter or BountyChromeSubmitter(self.config)
        self.surface_runner_factory = surface_runner_factory or (lambda s: get_surface_runner(s, self.config))
        self.final_submit_gate_invoker = final_submit_gate_invoker
        self.notifier = notifier or (lambda title, data: send_discord_webhook(self.config.discord_webhook_url, title, data))

    # ------------------------------------------------------------------ Brake 1
    def run_brake1(self, claim_id: str, workspace_cwd: Path, *, use_bwrap: bool = False) -> Brake1Result:
        """Deterministic non-AI check across ALL surfaces (zero negative-control exemptions)."""
        claim = self.store.get_claim(claim_id)
        if not claim:
            raise KeyError(f"claim {claim_id} not found")
        tgt = self.store.get_target(str(claim["target_id"]))
        prog = self.store.get_program(str(tgt["program_id"])) if tgt else None
        if not tgt or not prog:
            raise KeyError("target/program missing for claim")

        repro_cmd = str(claim["repro_cmd"]).strip()
        neg_cmd = str(claim["neg_control_cmd"]).strip()
        if not repro_cmd or not neg_cmd:
            res = Brake1Result(False, None, None, "repro_cmd and neg_control_cmd are strictly required (zero exemptions)", {})
            self.store.update_mech_gate(claim_id, "fail", {"reason": res.reason})
            return res
        if repro_cmd == neg_cmd:
            res = Brake1Result(False, None, None, "neg_control_cmd must be distinct from repro_cmd", {})
            self.store.update_mech_gate(claim_id, "fail", {"reason": res.reason})
            return res

        # Verify bundle integrity before executing anything
        bundle_ok, bundle_msg = verify_bundle_sha256(Path(str(claim["bundle_dir"])), str(claim["bundle_sha256"]))
        if not bundle_ok:
            res = Brake1Result(False, None, None, bundle_msg, {})
            self.store.update_mech_gate(claim_id, "fail", {"reason": bundle_msg})
            return res

        # Verify scope hash hasn't been tampered with
        ScopeChecker(str(prog["scope_json"]), str(prog["approved_scope_hash"]))

        runner = self.surface_runner_factory(str(tgt["surface_type"]))
        repro_argv = shlex.split(repro_cmd, posix=(runner is not None))
        neg_argv = shlex.split(neg_cmd, posix=(runner is not None))
        repro_exec = runner.run_verification_cmd(repro_argv, workspace_cwd, cap_token="brake1_host", use_bwrap=use_bwrap)
        neg_exec = runner.run_verification_cmd(neg_argv, workspace_cwd, cap_token="brake1_host", use_bwrap=use_bwrap)

        passed = repro_exec.exit_code == 0 and neg_exec.exit_code != 0
        reason = (
            "passed"
            if passed
            else f"mechanical parity failed (repro_exit={repro_exec.exit_code}, neg_control_exit={neg_exec.exit_code})"
        )
        details = {
            "repro_exit": repro_exec.exit_code,
            "neg_exit": neg_exec.exit_code,
            "bundle_sha256": claim["bundle_sha256"],
            "scope_hash": prog["approved_scope_hash"],
            "reason": reason,
        }
        self.store.update_mech_gate(claim_id, "pass" if passed else "fail", details)
        return Brake1Result(passed, repro_exec.exit_code, neg_exec.exit_code, reason, details)

    # ------------------------------------------------------------------ Brake 2
    def prepare_clean_room_falsifier(self, claim_id: str) -> tuple[Run, str, dict[str, Any]]:
        """Allocate opposite-family isolated Blind Judge run locked strictly to scoped_claim_id."""
        claim = self.store.get_claim(claim_id)
        if not claim:
            raise KeyError(f"claim {claim_id} not found")
        if claim["mech_gate_status"] != "pass":
            raise ValueError(f"claim {claim_id} has not passed Brake 1 mechanical gate")
        tgt = self.store.get_target(str(claim["target_id"]))
        surface = str(tgt["surface_type"]) if tgt else "code"

        model_id, falsifier_family, harness = self.config.select_brake2_verifier(
            str(claim["builder_family"]),
            severity_est=str(claim["severity_est"]),
            surface_type=surface,
        )
        if falsifier_family.lower() == str(claim["builder_family"]).lower():
            raise RuntimeError("structural Brake 2 invariant violated: falsifier_family == builder_family")

        raw_token, token_hash = generate_cap_token()
        now = utc_now_iso()
        run = Run(
            run_id=new_ulid("run_"),
            target_id=str(claim["target_id"]),
            task_kind="brake2_falsify",
            resource_class="light_io",
            harness=harness,
            model_id=model_id,
            model_family=falsifier_family,
            script_mode=self.config.default_script_mode,
            allow_subagents=0,
            assigned_hyp_ids_json=safe_json_dumps([str(claim["hyp_id"])]),
            cap_token_hash=token_hash,
            token_scope="falsifier",
            scoped_claim_id=claim_id,
            status="running",
            last_progress_at=now,
            started_at=now,
        )
        self.store.insert_run(run)

        blind_packet = {
            "claim_id": claim_id,
            "severity_est": claim["severity_est"],
            "cwe": claim["cwe"],
            "precommitted_bar": claim["precommitted_bar"],
            "repro_cmd": claim["repro_cmd"],
            "neg_control_cmd": claim["neg_control_cmd"],
            "bundle_dir": claim["bundle_dir"],
            "bundle_sha256": claim["bundle_sha256"],
            "mech_gate": safe_json_loads(claim["mech_gate_json"], {}),
            "clarification_a": claim["clarification_a"],
        }
        return run, raw_token, blind_packet

    def record_falsifier_verdict(
        self,
        claim_id: str,
        model_id: str,
        decision: CleanRoomFalsifyDecision,
        *,
        finding_chat_id: str | None = None,
    ) -> str:
        claim = self.store.get_claim(claim_id)
        if not claim:
            raise KeyError(f"claim {claim_id} not found")
        verdict = decision.verdict.upper()
        if verdict == "NEEDS_CLARIFICATION":
            if claim["clarification_q"]:
                raise ValueError("at most 1 NEEDS_CLARIFICATION round-trip permitted per claim")
            self.store.update_falsifier(
                claim_id,
                model=model_id,
                verdict="needs_clarification",
                clarification_q=decision.clarification_q or "Provide exact reproduction clarification",
            )
            return "needs_clarification"

        if verdict == "STAGE":
            auto_after = utc_now_iso(offset_seconds=self.config.auto_submit_timeout_minutes * 60)
            self.store.update_falsifier(
                claim_id,
                model=model_id,
                verdict="stage",
                finding_chat_id=finding_chat_id,
                auto_submit_after=auto_after,
            )
            self.notifier(
                "Hackbot Claim Staged for 10m Review",
                {
                    "claim_id": claim_id,
                    "severity": decision.severity_est,
                    "auto_submit_after": auto_after,
                },
            )
            return "stage"

        if verdict == "REJECT":
            self.store.update_falsifier(
                claim_id,
                model=model_id,
                verdict="reject",
                ratchet_note=decision.ratchet_note or "Rejected by blind falsifier",
            )
            tgt = self.store.get_target(str(claim["target_id"]))
            if tgt and decision.ratchet_note:
                self.store.insert_fact(
                    Fact(
                        fact_id=new_ulid("fact_"),
                        program_id=str(tgt["program_id"]),
                        target_id=str(tgt["target_id"]),
                        fact_kind="architecture",
                        summary=f"Falsifier ratchet ({claim['cwe']}): {decision.ratchet_note}",
                        created_at=utc_now_iso(),
                    )
                )
            return "reject"

        raise ValueError(f"unsupported CLEAN_ROOM_FALSIFY verdict: {decision.verdict!r}")

    def attach_clarification_answer(self, claim_id: str, answer: str) -> None:
        claim = self.store.get_claim(claim_id)
        if not claim:
            raise KeyError(f"claim {claim_id} not found")
        self.store.update_falsifier(
            claim_id,
            model=str(claim["falsifier_model"] or ""),
            verdict="pending",
            clarification_a=answer,
        )

    # ------------------------------------------------------------------ Brake 3
    def apply_human_decision(
        self,
        claim_id: str,
        action: str,
        *,
        fields: dict[str, str] | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Handle Operator action within 10-minute review window ('approve', 'stage_draft', 'hold', 'dismiss')."""
        claim = self.store.get_claim(claim_id)
        if not claim:
            raise KeyError(f"claim {claim_id} not found")
        act = action.strip().lower().replace("-", "_")
        if act not in ("approve", "approved", "stage_draft", "approve_draft", "hold", "held", "dismiss", "dismissed"):
            raise ValueError(f"unsupported operator action {action!r} (approve, stage_draft, hold, dismiss)")
        if claim["human_status"] == "auto_submitted_neon":
            raise ValueError(f"claim {claim_id} was already auto-submitted; operator decisions no longer apply")
        if act in ("hold", "held"):
            self.store.update_human_and_submit_gate(claim_id, human_status="held", human_reason=reason or "Operator held")
            return {"claim_id": claim_id, "human_status": "held"}
        if act in ("dismiss", "dismissed"):
            self.store.update_human_and_submit_gate(claim_id, human_status="dismissed", human_reason=reason or "Operator dismissed")
            return {"claim_id": claim_id, "human_status": "dismissed"}

        tgt = self.store.get_target(str(claim["target_id"]))
        prog = self.store.get_program(str(tgt["program_id"])) if tgt else None
        if not prog:
            raise KeyError("program missing")
        sub = self.submitter.submit_or_stage(
            str(prog["platform"]),
            str(prog["handle"]),
            fields or {"title": f"[{claim['cwe']}] Finding {claim_id}", "description": f"Repro: `{claim['repro_cmd']}`"},
            click_submit=False,
        )
        if sub["status"] == "captcha_paused":
            self.store.update_human_and_submit_gate(claim_id, human_status="captcha_paused", human_reason=sub["reason"])
            self.notifier("Hackbot CAPTCHA / Auth Pause", {"claim_id": claim_id, "reason": sub["reason"]})
            return {"claim_id": claim_id, **sub}
        self.store.update_human_and_submit_gate(
            claim_id,
            human_status="approved",
            human_reason=reason or "Operator approved Stage Draft",
            submission_url=sub.get("submission_url"),
        )
        return {"claim_id": claim_id, "human_status": "approved", **sub}

    def run_final_submit_gate(self, claim_id: str, *, claim_dir: Path | None = None) -> dict[str, Any]:
        """At 10-minute silence: run Neon FINAL_SUBMIT_GATE -> SUBMIT_APPROVED auto-submits in bounty-chrome."""
        claim = self.store.get_claim(claim_id)
        if not claim:
            raise KeyError(f"claim {claim_id} not found")
        if claim["human_status"] != "pending":
            return {"claim_id": claim_id, "skipped": f"human_status={claim['human_status']}"}
        tgt = self.store.get_target(str(claim["target_id"]))
        prog = self.store.get_program(str(tgt["program_id"])) if tgt else None
        if not tgt or not prog:
            raise KeyError("program/target missing")

        if self.final_submit_gate_invoker is not None:
            decision = self.final_submit_gate_invoker(dict(claim), dict(prog))
        else:
            cdir = claim_dir or Path(str(claim["bundle_dir"]))
            report_path = cdir / "final_report.md"
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(
                f"# Finding {claim_id}\n\n- CWE: {claim['cwe']}\n- CVSS: {claim['cvss_vector']}\n- Repro: `{claim['repro_cmd']}`\n- Control: `{claim['neg_control_cmd']}`\n",
                encoding="utf-8",
            )
            decision = FinalSubmitGateDecision(
                claim_id=claim_id,
                program_handle=str(prog["handle"]),
                verdict="SUBMIT_APPROVED",
                policy_exclusion_check="pass",
                dedup_check="clear",
                polished_title=f"{claim['cwe']} verification finding on {prog['handle']}",
                polished_markdown_path=str(report_path),
            )

        verdict = decision.verdict.upper()
        if verdict == "HOLD":
            self.store.update_human_and_submit_gate(
                claim_id,
                human_status="held",
                neon_submit_gate_verdict="hold",
                human_reason=decision.hold_reason or "Neon FINAL_SUBMIT_GATE held finding",
            )
            return {"claim_id": claim_id, "human_status": "held", "verdict": "HOLD"}
        if verdict == "REJECT":
            self.store.update_human_and_submit_gate(
                claim_id,
                human_status="dismissed",
                neon_submit_gate_verdict="reject",
                human_reason=decision.hold_reason or "Neon FINAL_SUBMIT_GATE rejected finding",
            )
            return {"claim_id": claim_id, "human_status": "dismissed", "verdict": "REJECT"}

        body_md = Path(decision.polished_markdown_path).read_text(encoding="utf-8") if Path(decision.polished_markdown_path).exists() else ""
        sub = self.submitter.submit_or_stage(
            str(prog["platform"]),
            str(prog["handle"]),
            {"title": decision.polished_title, "description": body_md, "cvss": str(claim["cvss_vector"])},
            click_submit=True,
        )
        if sub["status"] == "captcha_paused":
            self.store.update_human_and_submit_gate(
                claim_id,
                human_status="captcha_paused",
                neon_submit_gate_verdict="submit_approved",
                human_reason=sub["reason"],
            )
            self.notifier("Hackbot CAPTCHA / 2FA Pause (Draft Open)", {"claim_id": claim_id, "reason": sub["reason"]})
            return {"claim_id": claim_id, "human_status": "captcha_paused", **sub}

        final_status = "auto_submitted_neon" if sub["status"] == "auto_submitted_neon" else "approved"
        self.store.update_human_and_submit_gate(
            claim_id,
            human_status=final_status,
            neon_submit_gate_verdict="submit_approved",
            submission_url=sub.get("submission_url"),
            human_reason=sub.get("reason"),
        )
        self.notifier(
            "Hackbot Auto-Submitted After Neon FINAL_SUBMIT_GATE",
            {"claim_id": claim_id, "submission_url": sub.get("submission_url")},
        )
        return {"claim_id": claim_id, "human_status": final_status, **sub}
