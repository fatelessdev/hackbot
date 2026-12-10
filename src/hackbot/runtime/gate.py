"""Filing (spec §2.1 point 6, ADR-0009).

Agent 4 says whether its report may be filed (`pipeline.record_filing`, which also holds what is under the target's
bar). Only a cleared report the Operator left alone past its ten minutes is filed, and only with HQ's auto-submit on.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from hackbot.core.config import HackbotConfig
from hackbot.core.redact import scan_secret_leaks
from hackbot.core.report_lint import format_lint_errors, lint_report_text
from hackbot.core.store import HuntStore
from hackbot.core.util import parse_iso_ts, utc_now_iso
from hackbot.surfaces.registry import driver_for

PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "yeswehack")
OPERATOR_ACTIONS = {
    "approve": "approved",
    "hold": "held",
    "dismiss": "dismissed",
    "submitted": "submitted",
    "reopen": "pending",
}


def _context(store: HuntStore, report_id: str) -> tuple[Any, Any, Any, Any, Any]:
    rep = store.get_report(report_id)
    if rep is None:
        raise KeyError(f"report {report_id} not found")
    cand = store.get_candidate(int(rep["cand_id"]))
    tgt = store.get_target(str(cand["target_id"]))
    prog = store.get_program(str(tgt["program_id"]))
    verdict = store.latest_verdict(int(cand["cand_id"]), str(rep["written_by"]))
    return rep, cand, tgt, prog, verdict


class Filer:
    """Files what agent 4 cleared once the Operator's ten minutes pass in silence (ADR-0009), and records the
    Operator's own actions on a report."""

    def __init__(
        self,
        store: HuntStore,
        cfg: HackbotConfig,
        *,
        submitter: Any | None = None,
        submitter_factory: Callable[[HackbotConfig], Any] | None = None,
        notifier: Callable[[str, dict[str, Any]], Any] | None = None,
    ) -> None:
        self.store = store
        self.cfg = cfg
        if submitter is not None:
            self.submitter = submitter
        elif submitter_factory is not None:
            self.submitter = submitter_factory(cfg)
        else:
            self.submitter = driver_for("web").make_submitter(cfg)
        self.notifier = notifier or (lambda _t, _d: None)

    def due(self, rep: Any) -> bool:
        if rep["operator_status"] != "pending" or rep["neon_verdict"] != "SUBMIT_APPROVED" or rep["submit_note"]:
            return False
        if not rep["auto_submit_after"] or parse_iso_ts(utc_now_iso()) < parse_iso_ts(str(rep["auto_submit_after"])):
            return False
        return bool(rep["polished_title"] and rep["polished_markdown"])

    def file_due(self) -> list[dict[str, Any]]:
        done = []
        for rep in self.store.list_reports(operator_status="pending"):
            if not self.due(rep):
                continue
            rep_, _cand, _tgt, prog, v = _context(self.store, str(rep["report_id"]))
            if prog["platform"] not in PLATFORMS:
                continue
            try:
                done.append(self._file(rep_, prog, v))
            except Exception as exc:  # the note _file left says it may have gone out: never tried twice
                self.store.append_event("file_error", {"report_id": rep["report_id"], "error": str(exc)})
                self.notifier("Hackbot couldn't file a report", {"report_id": rep["report_id"], "error": str(exc)})
        return done

    def reconcile_expired(self, *, auto_submit_enabled: bool = True) -> list[dict[str, Any]]:
        """Record a deterministic terminal outcome whenever a pending report's `auto_submit_after` deadline
        has passed without a submission (never leave expired deadlines silently pending with no event)."""
        now_ts = parse_iso_ts(utc_now_iso())
        outcomes: list[dict[str, Any]] = []
        for rep in self.store.list_reports(operator_status="pending"):
            due = rep["auto_submit_after"]
            if not due or rep["submit_note"]:
                continue
            if now_ts < parse_iso_ts(str(due)):
                continue
            rid = str(rep["report_id"])
            if rep["neon_verdict"] != "SUBMIT_APPROVED":
                reason = f"neon_verdict_{str(rep['neon_verdict'] or 'none').lower()}"
                self.store.clear_auto_submit_after(rid)
                self.store.append_event("auto_submit_skipped", {"report_id": rid, "reason": reason})
                outcomes.append({"report_id": rid, "outcome": "skipped", "reason": reason})
                continue
            _rep, _cand, _tgt, prog, _v = _context(self.store, rid)
            platform = str(prog["platform"]) if prog is not None else ""
            if platform not in PLATFORMS:
                reason = f"non_bounty_platform_{platform or 'none'}"
                self.store.clear_auto_submit_after(rid)
                self.store.append_event("auto_submit_skipped", {"report_id": rid, "reason": reason})
                outcomes.append({"report_id": rid, "outcome": "skipped", "reason": reason})
                continue
            if not auto_submit_enabled:
                note = "Auto-submit deadline passed with auto-submit disabled; waiting for Operator."
                self.store.set_submit_note(rid, note)
                self.store.append_event("auto_submit_expired", {"report_id": rid, "reason": "auto_submit_disabled"})
                outcomes.append({"report_id": rid, "outcome": "expired", "reason": "auto_submit_disabled"})
        return outcomes

    def _file(self, rep: Any, prog: Any, v: Any) -> dict[str, Any]:
        rid = str(rep["report_id"])
        lint_res = lint_report_text(str(rep["polished_markdown"] or ""))
        if not lint_res["ok"]:
            note = f"Blocked before submission: {format_lint_errors(lint_res)}"
            self.store.set_submit_note(rid, note)
            self.store.append_event("not_filed", {"report_id": rid, "reason": note, "issues": lint_res["issues"]})
            self.notifier(
                "Hackbot blocked a report from auto-submit (lint failed)",
                {"report_id": rid, "reason": note, "issues": lint_res["issues"]},
            )
            return {
                "report_id": rid,
                "operator_status": "pending",
                "status": "lint_blocked",
                "reason": note,
                "issues": lint_res["issues"],
            }
        cand = self.store.get_candidate(int(rep["cand_id"]))
        extra_secrets = self.store.active_session_secrets(str(cand["target_id"])) if cand else []
        title = str(rep["polished_title"] or rep["title"] or "")
        markdown = str(rep["polished_markdown"] or rep["markdown"] or "")
        audit = scan_secret_leaks(f"{title}\n{markdown}", extra_secrets=extra_secrets)
        if not audit["clean"]:
            note = (
                f"Secret check blocked filing: {audit['issue_count']} unredacted secret(s) detected. "
                "Scrub the report in Hackbot HQ before filing."
            )
            self.store.set_submit_note(rid, note)
            self.store.append_event("not_filed", {"report_id": rid, "reason": note, "secret_audit": audit})
            self.notifier("Hackbot blocked filing due to secret leak", {"report_id": rid, "reason": note})
            return {
                "report_id": rid,
                "operator_status": "pending",
                "status": "blocked_secret_leak",
                "reason": note,
                "secret_audit": audit,
            }
        # Said first: if this process dies after the click, the note stops a second report. Claimed in one statement,
        # so a hold from Hackbot HQ, or another filer, between `due` and here wins.
        if not self.store.claim_for_filing(rid, "Filing started and didn't finish. Check the platform before filing it again."):
            return {"report_id": rid, "status": "skipped"}
        sub = self.submitter.submit_or_stage(
            str(prog["platform"]),
            str(prog["handle"]),
            {"title": str(rep["polished_title"]), "description": str(rep["polished_markdown"]), "cvss": str((v["cvss_vector"] if v else "") or "")},
            click_submit=True,
        )
        if sub["status"] == "captcha_paused":
            cand = self.store.get_candidate(int(rep["cand_id"]))
            target_id = str(cand["target_id"]) if cand is not None else None
            reason = str(sub.get("reason") or "CAPTCHA, anti-bot check, 2FA, or login wall detected")
            handoff = self.store.create_handoff(
                browser="browser_b",
                target_id=target_id,
                report_id=rid,
                url=str(sub.get("target_url") or sub.get("submission_url") or ""),
                message=reason,
            )
            self.store.set_operator_status(rid, "captcha_paused", note=reason)
            self.store.set_submit_note(rid, "Stopped at a CAPTCHA, anti-bot check, 2FA or login: the draft is open for you.")
            self.store.append_event(
                "handoff_waiting",
                {
                    "handoff_id": handoff["handoff_id"],
                    "browser": "browser_b",
                    "target_id": target_id,
                    "report_id": rid,
                    "reason": reason,
                },
            )
            self.notifier(
                "Hackbot paused filing at a CAPTCHA or login",
                {"report_id": rid, "handoff_id": handoff["handoff_id"], "reason": reason},
            )
            return {"report_id": rid, "operator_status": "captcha_paused", "handoff_id": handoff["handoff_id"], **sub}
        if sub["status"] != "auto_submitted_neon":
            note = "Nothing was sent: " + str(sub.get("reason") or sub["status"])
            self.store.set_submit_note(rid, note)
            self.store.append_event("not_filed", {"report_id": rid, "reason": note})
            self.notifier("Hackbot couldn't file a report", {"report_id": rid, "reason": note})
            return {"report_id": rid, "operator_status": "pending", **sub}
        self.store.set_submit_note(rid, "")
        self.store.set_operator_status(rid, "auto_submitted_neon", submission_url=sub.get("submission_url"))
        self.store.append_event("filed", {"report_id": rid, "submission_url": sub.get("submission_url")})
        self.notifier("Hackbot filed a report agent 4 cleared", {"report_id": rid, "submission_url": sub.get("submission_url")})
        return {"report_id": rid, "operator_status": "auto_submitted_neon", **sub}

    def operator_action(self, report_id: str, action: str, *, note: str | None = None, url: str | None = None) -> dict[str, Any]:
        """HQ's decision buttons (spec §5): Approve, Hold, Not a bug, Submitted (with URL), Reopen. Any of them stops the timer."""
        rep = self.store.get_report(report_id)
        if rep is None:
            raise KeyError(f"report {report_id} not found")
        if rep["operator_status"] in ("submitted", "auto_submitted_neon"):
            raise ValueError(f"report {report_id} was already filed; nothing more to decide")
        status = OPERATOR_ACTIONS.get(action)
        if status is None:
            raise ValueError(f"unknown action {action!r}: {', '.join(OPERATOR_ACTIONS)}")
        clean_url = url.strip() if isinstance(url, str) else url
        if action == "submitted" and not clean_url:
            raise ValueError("Submitted needs the report's URL")
        if action == "reopen":
            if rep["operator_status"] not in ("approved", "dismissed"):
                raise ValueError(f"report {report_id} cannot be reopened from status {rep['operator_status']!r}")
            self.store.set_operator_status(report_id, status, note=note)
            self.store.clear_auto_submit_after(report_id)
        else:
            self.store.set_operator_status(report_id, status, note=note, submission_url=clean_url)
        resolved_status = "completed" if action in ("submitted", "approve") else "cancelled"
        for hoff in self.store.list_handoffs(status="waiting_human", report_id=report_id):
            self.store.resolve_handoff(str(hoff["handoff_id"]), status=resolved_status)
        self.store.append_event("operator_action", {"report_id": report_id, "action": action})
        return {"report_id": report_id, "operator_status": status}

    def retry_filing(self, report_id: str) -> dict[str, Any]:
        """Clear a stopped or CAPTCHA-paused filing state and re-queue for the next auto-submit tick."""
        rep = self.store.get_report(report_id)
        if rep is None:
            raise KeyError(f"report {report_id} not found")
        if rep["operator_status"] in ("submitted", "auto_submitted_neon"):
            raise ValueError(f"report {report_id} was already filed; nothing to retry")
        if rep["neon_verdict"] != "SUBMIT_APPROVED":
            raise ValueError(f"report {report_id} was not cleared for auto-submit")
        now = utc_now_iso()
        self.store.reset_for_retry(report_id, auto_submit_after=now)
        self.store.append_event("filing_retry_requested", {"report_id": report_id})
        return {"report_id": report_id, "operator_status": "pending", "auto_submit_after": now}
