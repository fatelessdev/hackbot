"""Watchdog supervisor: stall/loop rotation, agy quota backoff, POST_RUN_REVIEW, and 10m timer sweep."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from hackbot.config import HackbotConfig, get_config
from hackbot.gate import VerificationPipeline
from hackbot.gateway import send_discord_webhook
from hackbot.models import Hypothesis, PostRunReviewDecision
from hackbot.store import HuntStore
from hackbot.util import new_ulid, parse_iso_ts, safe_json_dumps, safe_json_loads, utc_now_iso

PostRunReviewFn = Callable[[dict[str, Any]], PostRunReviewDecision]
_ROTATION_CHAIN: tuple[tuple[str, str], ...] = (
    ("custom:glm-5-3", "zhipu"),
    ("custom:deepseek-v4-1-flash", "deepseek"),
    ("custom:muse-spark-1-3", "muse"),
    ("custom:mimo-v2-6-flash", "xiaomi"),
    ("custom:claude-plan-opus-4-8", "anthropic"),
)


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
        """Detect stalled/looping runs and recommend 2-Family Stall-Rotation."""
        now_dt = parse_iso_ts(now_iso or utc_now_iso())
        actions: list[dict[str, Any]] = []
        for run in self.store.list_runs(status="running"):
            last_dt = parse_iso_ts(str(run["last_progress_at"]))
            idle_s = (now_dt - last_dt).total_seconds()
            if idle_s < self.config.stall_timeout_seconds:
                continue
            strikes = int(run["loop_strike_count"]) + 1
            if strikes >= self.config.max_loop_strikes:
                next_model, next_family = self._next_family(str(run["model_family"]))
                self.store.update_run_status(str(run["run_id"]), "rotated", ended_at=utc_now_iso(), bump_strike=True)
                self.store.append_event(
                    "stall_rotation",
                    {"run_id": run["run_id"], "old_family": run["model_family"], "next_model": next_model, "next_family": next_family},
                )
                self.notifier("Hackbot 2-Family Stall Rotation", {"run_id": run["run_id"], "next_model": next_model})
                actions.append({"run_id": run["run_id"], "action": "rotate", "next_model": next_model, "next_family": next_family})
            else:
                self.store.update_run_status(str(run["run_id"]), "running", bump_strike=True)
                actions.append({"run_id": run["run_id"], "action": "nudge", "strike": strikes})
        return actions

    @staticmethod
    def _next_family(current_family: str) -> tuple[str, str]:
        cur = current_family.lower()
        for idx, (m, fam) in enumerate(_ROTATION_CHAIN):
            if fam == cur:
                return _ROTATION_CHAIN[(idx + 1) % len(_ROTATION_CHAIN)]
        return _ROTATION_CHAIN[1]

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

    def run_post_run_review(self, target_id: str) -> PostRunReviewDecision:
        digest = {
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

        now = utc_now_iso()
        action = decision.target_action.upper()
        for prop in decision.proposed_hypotheses:
            self.store.insert_hypothesis(
                Hypothesis(
                    hyp_id=new_ulid("hyp_"),
                    target_id=target_id,
                    source="post_run_review",
                    domain_skill=str(prop.get("domain_skill", "bb-hunt-code")),
                    endpoint_or_commit=str(prop.get("endpoint_or_commit", "")),
                    boundary=str(prop.get("boundary", "")),
                    title=str(prop.get("title") or prop.get("boundary") or "Neon follow-up"),
                    slice_spec_json=safe_json_dumps(prop),
                    precommitted_bar=str(prop.get("precommitted_bar", "Medium+ verified repro + neg_control")),
                    fast_pass_done=1,
                    status="queued",
                    updated_at=now,
                )
            )
        if action == "PROMOTE_WORKSTREAM":
            self.store.conn.execute("UPDATE targets SET exec_mode='deep_swarm', status='queued', updated_at=? WHERE target_id=?", (now, target_id))
        elif action == "DISPATCH_SLICE":
            self.store.conn.execute("UPDATE targets SET exec_mode='conveyor', status='queued', updated_at=? WHERE target_id=?", (now, target_id))
        elif action == "ARCHIVE":
            self.store.conn.execute("UPDATE targets SET status='archived', updated_at=? WHERE target_id=?", (now, target_id))
        self.store.conn.commit()
        return decision

    def sweep_expired_submit_timers(self, *, now_iso: str | None = None) -> list[dict[str, Any]]:
        """Trigger Neon FINAL_SUBMIT_GATE for any staged claim silent >= 10 minutes."""
        now_dt = parse_iso_ts(now_iso or utc_now_iso())
        results: list[dict[str, Any]] = []
        rows = self.store.list_claims(human_status="pending")
        for r in rows:
            if r["mech_gate_status"] != "pass" or r["falsifier_verdict"] != "stage":
                continue
            due = r["auto_submit_after"]
            if not due:
                continue
            if now_dt >= parse_iso_ts(str(due)):
                results.append(self.pipeline.run_final_submit_gate(str(r["claim_id"])))
        return results
