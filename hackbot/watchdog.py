"""Watchdog supervisor: stall/loop rotation, agy quota backoff, POST_RUN_REVIEW, and 10m timer sweep."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from hackbot.config import HackbotConfig, get_config
from hackbot.runner import next_model
from hackbot.gate import VerificationPipeline
from hackbot.gateway import send_discord_webhook
from hackbot.models import Fact, Hypothesis, PostRunReviewDecision, with_floor
from hackbot.pack import redact_text
from hackbot.store import HuntStore
from hackbot.util import new_ulid, parse_iso_ts, safe_json_dumps, safe_json_loads, utc_now_iso

PostRunReviewFn = Callable[[dict[str, Any]], PostRunReviewDecision]
_MOST_PROPOSED = {"PROMOTE_WORKSTREAM": 2, "DISPATCH_SLICE": 1, "ARCHIVE": 0}
_HUNT_SKILLS = ("bb-hunt-code", "bb-hunt-web", "bb-hunt-web3")
_FACT_KINDS = ("policy", "waf", "patched", "sibling", "architecture", "auth")


@dataclass(slots=True)
class Watchdog:
    store: HuntStore
    pipeline: VerificationPipeline
    config: HackbotConfig = field(default_factory=get_config)
    post_run_review_invoker: PostRunReviewFn | None = None
    notifier: Callable[[str, dict[str, Any]], None] | None = None
    agy_consecutive_failures: int = 0
    agy_cooldown_until: str | None = None

    def __post_init__(self) -> None:
        if self.notifier is None:
            self.notifier = lambda title, data: send_discord_webhook(self.config.discord_webhook_url, title, data)

    def check_stalled_runs(self, *, now_iso: str | None = None) -> list[dict[str, Any]]:
        """A strike each ``stall_timeout_seconds`` without progress: ``nudge`` at the first, ``rotate`` at the last.

        A hunter's slice then goes to another family (``rotate``); a reviewer or Neon isn't replaced quietly (``stuck``).
        """
        now_dt = parse_iso_ts(now_iso or utc_now_iso())
        actions: list[dict[str, Any]] = []
        for run in self.store.list_runs(status="running"):
            if run["task_kind"] == "brake1_verify":  # no agent to nudge: Brake 1 stops its own commands (surface.run_watched)
                continue
            idle_s = (now_dt - parse_iso_ts(str(run["last_progress_at"]))).total_seconds()
            strikes = int(run["loop_strike_count"]) + 1
            if idle_s < self.config.stall_timeout_seconds * strikes:
                continue
            if strikes < self.config.max_loop_strikes:
                self.store.update_run_status(str(run["run_id"]), "running", bump_strike=True)
                actions.append({"run_id": run["run_id"], "action": "nudge", "strike": strikes})
                continue
            if run["token_scope"] != "hunter":
                actions.append({"run_id": run["run_id"], "action": "stuck"})
                continue
            self.store.update_run_status(str(run["run_id"]), "rotated", ended_at=utc_now_iso(), bump_strike=True)
            tried = {str(run["model_family"]).lower()}
            for hyp_id in safe_json_loads(run["assigned_hyp_ids_json"], []):
                tried |= self.store.families_rotated_off(str(hyp_id))
            next_model, next_family = self.next_model(tried) or ("", "")
            self.store.append_event(
                "stall_rotation",
                {"run_id": run["run_id"], "target_id": run["target_id"], "old_family": run["model_family"], "next_model": next_model, "next_family": next_family},
            )
            self.notifier("Hackbot 2-Family Stall Rotation", {"run_id": run["run_id"], "next_model": next_model or "none left"})
            actions.append({"run_id": run["run_id"], "action": "rotate", "next_model": next_model, "next_family": next_family})
        return actions

    def next_model(self, tried: set[str]) -> tuple[str, str] | None:
        return next_model(self.config, tried)

    def record_agy_quota_failure(self, err_msg: str) -> int:
        """Exponential backoff + Discord notice when agy hits Google quota limits."""
        self.agy_consecutive_failures += 1
        backoff_s = min(3600, 60 * (2 ** (self.agy_consecutive_failures - 1)))
        self.agy_cooldown_until = utc_now_iso(offset_seconds=backoff_s)
        self.store.append_event("agy_quota_backoff", {"error": err_msg, "backoff_s": backoff_s})
        self.notifier("Hackbot agy Quota Backoff", {"backoff_s": backoff_s, "error": err_msg[:300]})
        return backoff_s

    def reset_agy_backoff(self) -> None:
        self.agy_consecutive_failures = 0
        self.agy_cooldown_until = None

    def should_trigger_post_run_review(self, target_id: str) -> bool:
        """Automatic trigger: fresh or high-EV Conveyor run ended with 0 claims passing Brake 1."""
        t = self.store.get_target(target_id)
        if not t:
            return False
        if t["freshness_tier"] != "fresh_0_48h" and float(t["ev_score"]) < 4.0:
            return False
        conv_done = self.store.conn.execute(
            "SELECT 1 FROM runs WHERE target_id=? AND task_kind='conveyor' AND status IN ('completed','ended') LIMIT 1",
            (target_id,),
        ).fetchone()
        if not conv_done:
            return False
        passing = self.store.conn.execute(
            "SELECT 1 FROM claims WHERE target_id=? AND mech_gate_status='pass' LIMIT 1",
            (target_id,),
        ).fetchone()
        return passing is None

    def post_run_digest(self, target_id: str) -> dict[str, Any]:
        return {
            "target_id": target_id,
            "trigger": "zero_claims_passed_brake1",
            "completed_runs": [str(r["run_id"]) for r in self.store.list_runs(target_id=target_id)],
            "claims_summary": [
                {"claim_id": c["claim_id"], "mech_gate_status": c["mech_gate_status"], "falsifier_verdict": c["falsifier_verdict"]}
                for c in self.store.list_claims(target_id=target_id)
            ],
            "dead_ends": [
                {"hyp_id": h["hyp_id"], "reason": h["blocker_reason"]}
                for h in self.store.list_hypotheses(target_id, status="dead_end")
            ],
            "target_brief": self.store.compile_target_brief(target_id, max_lines=40),
        }

    def run_post_run_review(self, target_id: str) -> PostRunReviewDecision:
        """The same review, called directly; the loop asks Neon itself (orchestrator.py). Its answer is checked the same way."""
        digest = self.post_run_digest(target_id)
        if self.post_run_review_invoker is not None:
            decision = self.post_run_review_invoker(digest)
        else:
            decision = PostRunReviewDecision(
                target_id=target_id,
                trigger="zero_claims_passed_brake1",
                completed_runs=digest["completed_runs"],
                claims_summary=digest["claims_summary"],
                dead_ends=digest["dead_ends"],
                new_facts=[],
                proposed_hypotheses=[],
                target_action="PROMOTE_WORKSTREAM" if digest["dead_ends"] else "ARCHIVE",
            )

        return self.apply_post_run_review(decision)

    def check_post_run_review(self, decision: PostRunReviewDecision) -> str:
        """Why *decision* can't be acted on, or "". What it proposes is cut to what can be hunted, and to the contract's number."""
        action = decision.target_action.upper()
        if action not in _MOST_PROPOSED:
            return f"unknown action {decision.target_action!r}"
        root = self._repo_root(decision.target_id)
        kept = [p for p in decision.proposed_hypotheses if isinstance(p, dict) and self._huntable(p, root)]
        decision.proposed_hypotheses = kept[: _MOST_PROPOSED[action]]
        if action != "ARCHIVE" and not decision.proposed_hypotheses:
            return "it named no place in the code to look"
        return ""

    def _repo_root(self, target_id: str) -> Path | None:
        for h in self.store.list_hypotheses(target_id):
            root = safe_json_loads(h["slice_spec_json"], {}).get("repo_root")
            if root and Path(str(root)).is_dir():
                return Path(str(root)).resolve()
        return None

    @staticmethod
    def _huntable(prop: dict[str, Any], root: Path | None) -> bool:
        where, what = str(prop.get("endpoint_or_commit") or "").strip(), str(prop.get("boundary") or "").strip()
        if not where or not what:
            return False
        if root is None:
            return True
        file = (root / where.split("::")[0].split("#")[0]).resolve()
        return file.is_relative_to(root) and file.is_file()

    def apply_post_run_review(self, decision: PostRunReviewDecision) -> PostRunReviewDecision:
        now, target_id = utc_now_iso(), decision.target_id
        tgt = self.store.get_target(target_id)
        root = self._repo_root(target_id)
        action = decision.target_action.upper()
        for prop in decision.proposed_hypotheses:
            skill = str(prop.get("domain_skill", ""))
            self.store.insert_hypothesis(
                Hypothesis(
                    hyp_id=new_ulid("hyp_"),
                    target_id=target_id,
                    source="post_run_review",
                    domain_skill=skill if skill in _HUNT_SKILLS else {"web3": "bb-hunt-web3", "web": "bb-hunt-web"}.get(str(tgt["surface_type"]) if tgt else "", "bb-hunt-code"),
                    endpoint_or_commit=str(prop.get("endpoint_or_commit", "")),
                    boundary=str(prop.get("boundary", "")),
                    title=str(prop.get("title") or prop.get("boundary") or "Neon follow-up"),
                    # The hunter's copy of the code is made from repo_root.
                    slice_spec_json=safe_json_dumps({**prop, **({"repo_root": str(root)} if root else {})}),
                    precommitted_bar=with_floor(str(prop.get("precommitted_bar") or "verified repro + neg_control"), str(tgt["campaign_mode"]) if tgt else ""),
                    fast_pass_done=1,
                    status="queued",
                    updated_at=now,
                )
            )
        for fact in decision.new_facts:
            summary = " ".join(str(fact.get("summary") or "").split()) if isinstance(fact, dict) else ""
            if summary and tgt:
                kind = str(fact.get("fact_kind"))
                self.store.insert_fact(
                    Fact(fact_id=new_ulid("fact_"), program_id=str(tgt["program_id"]), target_id=target_id, fact_kind=kind if kind in _FACT_KINDS else "architecture", summary=redact_text(summary)[:400], created_at=now)
                )
        if action == "PROMOTE_WORKSTREAM":
            self.store.conn.execute("UPDATE targets SET exec_mode='deep_swarm', status='queued', updated_at=? WHERE target_id=?", (now, target_id))
        elif action == "DISPATCH_SLICE":
            self.store.conn.execute("UPDATE targets SET exec_mode='conveyor', status='queued', updated_at=? WHERE target_id=?", (now, target_id))
        elif action == "ARCHIVE":
            self.store.conn.execute("UPDATE targets SET status='archived', updated_at=? WHERE target_id=?", (now, target_id))
        self.store.conn.commit()
        return decision

