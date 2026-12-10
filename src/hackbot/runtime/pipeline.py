"""The candidate pipeline (`hackbot-implementation-spec.md` §2.1): one queue per role and the routing table.

The gateway records verdicts (`record_verdict`, when an agent runs `hb verdict`); the orchestrator hands out work
(`Pipeline.dispatch`, on every tick). They are separate processes, so everything here is derived from the store:
a candidate's status says whose turn it is (`queued` agent 2, `checking` agent 3, `tiebreak` agent 4), and a run's
`current_cand_id` says what that agent holds.
"""

from __future__ import annotations

import re
import sqlite3
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from hackbot.core.git_safe import SAFE_GIT_ARGS, git_env
from hackbot.core.models import severity_floor
from hackbot.core.notify import collect_session_secrets, dispatch_webhooks_async, meets_severity_threshold
from hackbot.core.redact import redact_data, redact_text, scan_secret_leaks
from hackbot.core.report_lint import format_lint_errors, lint_report_text
from hackbot.core.store import FINAL_STATUSES, HuntStore
from hackbot.core.util import safe_json_loads, utc_now_iso

ROLE_NUMBER = {"prover": 2, "checker": 3, "tiebreaker": 4}
DROP_RULES = ("bar", "drop-list", "scope", "policy", "fixed", "intended", "guard-holds", "duplicate")
# The candidate status that means "this code role's turn".
ROLE_STATUS = {"prover": "proving", "checker": "checking", "tiebreaker": "tiebreak"}
WEB_TURN_END_ROLES = frozenset({"verifier", "final_gate"})
WAITING_STATUS = {"prover": "queued", "checker": "checking", "tiebreaker": "tiebreak"}
# Agents 3 and 4 (code) plus verifier and final_gate (web) record their own reading (`hb prior`) before seeing earlier work.
BLIND_ROLES = ("checker", "tiebreaker", "verifier", "final_gate")
# The statuses on which they see no earlier work until their own `hb prior`: every status before theirs, too.
BLIND_UNTIL_PRIOR = {
    "checker": ("queued", "proving", "checking"),
    "tiebreaker": ("queued", "proving", "checking", "tiebreak"),
    "verifier": ("queued", "verifying"),
    "final_gate": ("queued", "verifying", "tiebreak", "final_gate"),
}
FILING = ("approve", "hold")


def report_body(markdown: str) -> str:
    """The report's text outside its headings: empty means there is nothing to file."""
    return "\n".join(ln for ln in markdown.splitlines() if ln.strip() and not ln.lstrip().startswith("#")).strip()


def report_title(markdown: str, fallback: str) -> str:
    """The report's first line with text, without heading marks, list numbers or a bold `Title:` label."""
    for line in markdown.splitlines():
        text = re.sub(r"^\s*(?:#+|\d+\.|[-*])\s*", "", line)
        text = re.sub(r"^\**\s*title\s*:?\s*\**\s*:?\s*", "", text, flags=re.I).strip(" *#")
        if text:
            return text[:200]
    return fallback[:200]


# ------------------------------------------------------------------- routing (pure)
@dataclass(frozen=True, slots=True)
class Route:
    status: str  # the candidate's next status
    final_by: str | None = None
    self_proved: bool = False
    needs_report: bool = False  # agent 4's report, the one that is filed
    needs_draft: bool = False  # agent 3's report, which agent 4 edits

    def describe(self) -> str:
        return {
            "checking": "it goes to agent 3",
            "tiebreak": "it goes to agent 4",
            "closed": "closed",
            "reported": "reported",
            "held": "held for the Operator's review",
            "unproved": "goes to the Operator marked UNPROVED",
        }[self.status]


def same_drop(prover: sqlite3.Row | None, rule: str | None, duplicate_of: object, same_reason: bool) -> bool:
    """Agents 2 and 3 dropped it for the same reason: the same rule, the same original for a duplicate, and agent 3
    saying, after reading agent 2's reasons, that its own reason is the same."""
    if prover is None or prover["verdict"] != "drop" or not same_reason or prover["drop_rule"] != rule:
        return False
    return rule != "duplicate" or (prover["duplicate_of"] is not None and int(prover["duplicate_of"]) == int(duplicate_of or -1))


def route_after_checker(prover: str, checker: str, *, same_reason: bool = False) -> Route:
    """Master architecture §1.2: only a drop both agents give for the same reason is settled by agent 3. Everything
    else goes to agent 4; when both proved it, agent 3 writes the report first and agent 4 edits it."""
    if prover == "drop" and checker == "drop" and same_reason:
        return Route("closed", "checker")
    if prover == "proved" and checker == "proved":
        return Route("tiebreak", needs_draft=True)
    return Route("tiebreak")


def route_after_tiebreaker(verdict: str, *, only_prover: bool = False) -> Route:
    return {
        "proved": Route("reported", "tiebreaker", self_proved=only_prover, needs_report=True),
        "unproved": Route("unproved", "tiebreaker"),
        "drop": Route("closed", "tiebreaker"),
    }[verdict]


def route(role: str, verdict: str, prover_verdict: str | None, *, same_reason: bool = False, only_prover: bool = False) -> Route:
    if role == "prover":
        return Route("checking")
    if role == "checker":
        return route_after_checker(str(prover_verdict), verdict, same_reason=same_reason)
    return route_after_tiebreaker(verdict, only_prover=only_prover)


def proof_for_tiebreak(prover: sqlite3.Row | None, checker: sqlite3.Row | None) -> sqlite3.Row | None:
    """The proof agent 4 starts from: agent 3's if it proved (it saw agent 2's too), else agent 2's, else none."""
    for v in (checker, prover):
        if v is not None and v["verdict"] == "proved" and v["change_set_dir"]:
            return v
    return None


def earlier_proof(store: HuntStore, cand_id: int, role: str) -> sqlite3.Row | None:
    """The proof applied to agent 3's or 4's copy once it has recorded its own reading."""
    prover = store.latest_verdict(cand_id, "prover")
    if role == "checker":
        return prover if prover is not None and prover["verdict"] == "proved" and prover["change_set_dir"] else None
    return proof_for_tiebreak(prover, store.latest_verdict(cand_id, "checker"))


# ---------------------------------------------------------------- recording verdicts
class VerdictRefused(Exception):
    """`hb verdict` is refused; the message tells the agent what to fix."""


def record_verdict(
    store: HuntStore,
    run: sqlite3.Row,
    cand_id: int,
    verdict: str,
    reason: str,
    *,
    report: tuple[str, str] | None = None,
    filing: tuple[str, str | None] | None = None,
    auto_submit_minutes: int = 10,
    notifier: Callable[[str, dict[str, Any]], Any] | None = None,
    **fields: object,
) -> tuple[str, Route]:
    """Records the verdict of agent 2, 3 or 4 on the candidate it holds, moves the candidate on and frees the agent.
    *report* is `(title, markdown)`: agent 3's draft when agents 2 and 3 both proved it, agent 4's final report when
    it proves it. *filing* is agent 4's `(approve|hold, why)` on that report. The caller has already checked a
    `proved` verdict's commands and change set (spec §3.4, §3.6)."""
    role = str(run["role"])
    if role not in ROLE_STATUS:
        raise VerdictRefused(f"a {role} session can't record verdicts")
    if verdict not in ("drop", "proved", "unproved"):
        raise VerdictRefused(f"unknown verdict {verdict!r}: use drop, proved or unproved")
    if run["current_cand_id"] is None or int(run["current_cand_id"]) != int(cand_id):
        held = run["current_cand_id"]
        raise VerdictRefused(
            f"candidate {cand_id} isn't yours now; you hold candidate {held}" if held is not None else "you hold no candidate now"
        )
    cand = store.get_candidate(cand_id)
    if cand is None or cand["status"] != ROLE_STATUS[role]:
        raise VerdictRefused(f"candidate {cand_id} isn't waiting for agent {ROLE_NUMBER[role]}")
    if not reason.strip():
        raise VerdictRefused("--reason is required")
    if verdict == "drop" and fields.get("drop_rule") not in DROP_RULES:
        raise VerdictRefused(f"a drop needs --rule {'|'.join(DROP_RULES)}")
    if fields.get("drop_rule") == "duplicate" and not fields.get("duplicate_of"):
        raise VerdictRefused("--rule duplicate needs --duplicate-of N")
    if role in BLIND_ROLES and store.get_prior(cand_id, str(run["run_id"])) is None:
        raise VerdictRefused(
            f"record your own reading first: hb prior {cand_id} --stance real|drop|unsure "
            "--severity none|low|medium|high|critical --view \"...\"; it then shows you the earlier agents' work"
        )

    prover_v = store.latest_verdict(cand_id, "prover")
    checker_v = store.latest_verdict(cand_id, "checker")
    same = False
    if role == "checker" and verdict == "drop" and prover_v is not None and prover_v["verdict"] == "drop":
        if fields.get("same_reason") is None:
            raise VerdictRefused(
                f"agent 2 dropped candidate {cand_id} too: say whether your reason is the same as agent 2's with "
                "--same-reason yes|no (no sends it to agent 4)"
            )
        same = same_drop(prover_v, str(fields.get("drop_rule")), fields.get("duplicate_of"), bool(fields["same_reason"]))
        fields["same_reason"] = same  # as Hackbot judged it: a "yes" with another rule or original is no agreement
    elif "same_reason" in fields:
        fields.pop("same_reason")
    only_prover = all(v is None or v["verdict"] != "proved" for v in (prover_v, checker_v))
    nxt = route(role, verdict, prover_v["verdict"] if prover_v else None, same_reason=same, only_prover=only_prover)
    if nxt.needs_draft and report is None:
        raise VerdictRefused(
            f"agent 2 proved candidate {cand_id} too: write the report to your notes folder (report-{cand_id}.md) and "
            "pass --report; agent 4 reviews it and may change it before it is filed"
        )
    if nxt.needs_report and report is None:
        raise VerdictRefused(
            f"your proved verdict settles candidate {cand_id}: write the final report to your notes folder "
            f"(report-{cand_id}.md) and pass --report"
        )
    if nxt.needs_report and (filing is None or filing[0] not in FILING):
        raise VerdictRefused("say whether this report may be filed: --file approve, or --file hold --hold-reason \"...\"")
    if report is not None and not report_body(report[1]):
        raise VerdictRefused("the --report file has nothing but headings: write the whole report (format in bb-check) and pass it again")
    if filing is not None and filing[0] == "hold" and not (filing[1] or "").strip():
        raise VerdictRefused("--file hold needs --hold-reason \"...\": the Operator reads it")
    if verdict == "proved" and role != "prover" and "proof_author" not in fields:
        fields["proof_author"] = role

    session_secrets = store.active_session_secrets(str(cand["target_id"]))
    redacted_report: tuple[str, str] | None = None
    if nxt.status == "reported" and report is not None and filing is not None:
        title = redact_text(report[0], extra_secrets=session_secrets)
        markdown = redact_text(report[1], extra_secrets=session_secrets)  # the Operator's copy button copies these
        lint_res = lint_report_text(markdown, extra_secrets=session_secrets)
        if not lint_res["ok"]:
            raise VerdictRefused(format_lint_errors(lint_res))
        redacted_report = (title, markdown)

    store.add_verdict(cand_id=cand_id, run=run, verdict=verdict, reason=reason, **fields)
    store.set_candidate_status(cand_id, nxt.status, final_by=nxt.final_by)
    store.set_current_cand(run["run_id"], None)
    if nxt.needs_draft and report is not None:
        store.set_draft(
            cand_id=cand_id,
            run_id=str(run["run_id"]),
            title=redact_text(report[0], extra_secrets=session_secrets),
            markdown=redact_text(report[1], extra_secrets=session_secrets),
        )
    filed = ""
    if redacted_report is not None and filing is not None:
        title, markdown = redacted_report
        rid = store.add_report(
            cand_id=cand_id,
            written_by=str(nxt.final_by),
            title=title,
            markdown=markdown,
            self_proved=nxt.self_proved,
            auto_submit_after=utc_now_iso(auto_submit_minutes * 60),
        )
        filed = record_filing(store, rid, filing[0], filing[1], str(fields.get("severity") or ""), notifier=notifier)
    store.append_event("verdict", {"cand_id": int(cand_id), "role": role, "verdict": verdict, "next": nxt.status})
    return f"Recorded: candidate {cand_id} {nxt.describe()}{filed}.", nxt


def record_filing(
    store: HuntStore,
    report_id: str,
    decision: str,
    why: str | None,
    severity: str,
    *,
    notifier: Callable[[str, dict[str, Any]], Any] | None = None,
) -> str:
    """Agent 4's word on whether its report may be filed. The host still holds what is under the target's bar;
    nothing is filed before the Operator's ten minutes pass (`gate.Filer`)."""
    from hackbot.runtime.gate import PLATFORMS

    rep = store.get_report(report_id)
    cand = store.get_candidate(int(rep["cand_id"]))
    tgt = store.get_target(str(cand["target_id"]))
    prog = store.get_program(str(tgt["program_id"])) if tgt is not None else None
    floor = severity_floor(str(tgt["campaign_mode"]))
    allowed = ("medium", "high", "critical") if floor == "Medium+" else ("low", "medium", "high", "critical")
    verdict, note = ("SUBMIT_APPROVED", None) if decision == "approve" else ("HOLD", (why or "").strip())
    if verdict == "SUBMIT_APPROVED" and not report_body(str(rep["markdown"] or "")):
        verdict, note = "HOLD", "Not cleared to file: the report is empty."
    if verdict == "SUBMIT_APPROVED" and severity not in allowed:
        verdict, note = "HOLD", f"Not cleared to file: it's below this target's bar ({floor})."
    session_secrets = store.active_session_secrets(str(cand["target_id"]))
    if verdict == "SUBMIT_APPROVED":
        lint_res = lint_report_text(str(rep["markdown"] or ""), extra_secrets=session_secrets)
        if not lint_res["ok"]:
            verdict, note = "HOLD", f"Not cleared to file: {format_lint_errors(lint_res)}"
    platform = str(prog["platform"]) if prog is not None else ""
    if verdict == "SUBMIT_APPROVED":
        polished_title = redact_text(str(rep["title"]).strip(), extra_secrets=session_secrets)
        polished_markdown = redact_text(str(rep["markdown"]).strip(), extra_secrets=session_secrets)
        leak_audit = scan_secret_leaks(f"{polished_title}\n{polished_markdown}", extra_secrets=session_secrets)
        if not leak_audit["clean"]:
            verdict, note = "HOLD", f"Not cleared to file: secret check found {leak_audit['issue_count']} leak(s)."
            store.set_final_look(report_id, verdict=verdict, note=note, polished_title=None, polished_markdown=None)
        else:
            store.set_final_look(
                report_id, verdict=verdict, note=None,
                polished_title=polished_title, polished_markdown=polished_markdown,
            )
    else:
        store.set_final_look(report_id, verdict=verdict, note=note, polished_title=None, polished_markdown=None)
    if decision == "approve" and verdict == "HOLD":
        # An approve downgraded by an egress gate (empty / below bar / lint / secret check) is a hold: keep candidates.status in sync.
        store.set_candidate_status(int(cand["cand_id"]), "held")
    if verdict != "SUBMIT_APPROVED" or platform not in PLATFORMS:
        store.clear_auto_submit_after(report_id)
        skip_reason = (
            "held_for_operator"
            if verdict != "SUBMIT_APPROVED"
            else f"non_bounty_platform_{platform or 'none'}"
        )
        store.append_event("auto_submit_skipped", {"report_id": report_id, "reason": skip_reason})
    store.append_event("final_look", {"report_id": report_id, "verdict": verdict})
    latest_v = store.latest_verdict(int(rep["cand_id"]), str(rep["written_by"])) if rep["written_by"] else None
    eff_severity = str(severity or (latest_v["severity"] if latest_v is not None else "") or "").strip().lower()
    cwe = str(latest_v["cwe"] or "") if latest_v is not None else ""
    cvss_vector = str(latest_v["cvss_vector"] or "") if latest_v is not None else ""
    target_id = str(cand["target_id"]) if cand is not None else ""
    session_secrets = collect_session_secrets(store, target_id=target_id or None)
    extra_secrets = [
        s
        for s in (
            getattr(store.config, "otp_imap_app_password", ""),
            getattr(store.config, "generic_webhook_secret", ""),
            *session_secrets,
        )
        if s
    ]
    rep_title = redact_text(str(rep["title"] or "").strip(), extra_secrets=extra_secrets)
    summary_excerpt = redact_text(report_body(str(rep["markdown"] or ""))[:400], extra_secrets=extra_secrets)
    sev_label = eff_severity.upper() if eff_severity else "UNRATED"
    notify_title = (
        f"Finding ready for review [{sev_label}]: {rep_title}"
        if verdict == "SUBMIT_APPROVED"
        else f"Finding held for review [{sev_label}]: {rep_title}"
    )
    notify_payload: dict[str, Any] = {
        "event": "finding.submit_approved" if verdict == "SUBMIT_APPROVED" else "finding.held",
        "verdict": verdict,
        "report_id": str(report_id),
        "cand_id": int(rep["cand_id"]),
        "target_id": target_id,
        "surface": str(tgt["surface_type"]) if tgt is not None else "",
        "program": str(prog["handle"]) if prog is not None else "",
        "platform": platform,
        "severity": eff_severity,
        "cwe": cwe,
        "cvss_vector": cvss_vector,
        "report_title": rep_title,
        "summary": summary_excerpt,
        **({"hold_reason": redact_text(note, extra_secrets=extra_secrets)} if note else {}),
    }
    if notifier is not None:
        if meets_severity_threshold(eff_severity, store.config.notify_min_severity):
            notifier(
                redact_text(notify_title, extra_secrets=extra_secrets),
                redact_data(notify_payload, extra_secrets=extra_secrets),
            )
    else:
        dispatch_webhooks_async(
            store.config,
            notify_title,
            notify_payload,
            store=store,
            severity=eff_severity,
            extra_secrets=extra_secrets,
        )
    if verdict == "SUBMIT_APPROVED":
        if platform in PLATFORMS and rep["auto_submit_after"]:
            return f"; cleared to file (auto-submit after {rep['auto_submit_after']})"
        return "; cleared to file (saved locally; manual submission)"
    return f"; held for the Operator: {note}"


# ---------------------------------------------------------------- rerun matching
def parse_location(loc: str) -> tuple[str, int, int]:
    """`repo/path.rs:120-140` -> (path, 120, 140); no line range means the whole file."""
    text = loc.strip()
    path, sep, lines = text.rpartition(":")
    if sep and lines and all(part.isdigit() for part in lines.split("-", 1)):
        lo, _, hi = lines.partition("-")
        return path.strip("/"), int(lo), int(hi or lo)
    return text.strip("/"), 1, 10**9


def _repo_key(repo: str) -> str:
    """`commit_shas_json` keys are paths relative to the target; `""` or `"."` is a repository at its root."""
    return "" if repo in ("", ".") else repo.strip("/").removeprefix("./")


def repo_of(path: str, commit_shas: dict[str, str]) -> str | None:
    """The innermost repository holding *path*."""
    holding = [r for r in commit_shas if _repo_key(r) == "" or path == _repo_key(r) or path.startswith(_repo_key(r) + "/")]
    return max(holding, key=lambda r: len(_repo_key(r)), default=None)


def _changed(source: Path, repo: str, old: str, new: str, path_in_repo: str) -> bool:
    if old == new:
        return False
    done = subprocess.run(
        [
            "git",
            *SAFE_GIT_ARGS,
            "-C", str(source / repo),
            "diff", "--quiet", "--no-ext-diff", "--no-textconv",
            f"{old}..{new}", "--", path_in_repo,
        ],
        capture_output=True,
        env=git_env(),
        timeout=60,
        check=False,
    )
    return done.returncode != 0  # 1: changed; anything else (unknown commit): treat as changed


def rerun_check(store: HuntStore, target_id: str, locations: list[str], new_evidence: str) -> str | None:
    """Spec §2.1 point 9: refuses a candidate over a reported one on unchanged code, and asks for `--new-evidence`
    over a closed one whose files haven't changed. Returns the refusal, or None to accept."""
    t = store.get_target(target_id)
    if t is None:
        return "unknown target"
    source = Path(t["source_path"])
    now = safe_json_loads(t["commit_shas_json"], {})
    mine = [parse_location(loc) for loc in locations]
    for earlier in store.list_candidates(target_id):
        if earlier["status"] not in ("reported", "held", "closed"):
            continue
        theirs = [parse_location(loc) for loc in safe_json_loads(earlier["locations_json"], [])]
        overlap = [(p, a, b) for p, a, b in mine for q, c, d in theirs if p == q and a <= d and c <= b]
        if not overlap:
            continue
        then = safe_json_loads(earlier["repo_commits_json"], {})
        changed = False
        for path, _, _ in overlap:
            repo = repo_of(path, now)
            if repo is None or repo not in then:
                changed = True
                break
            rel = path[len(_repo_key(repo)) :].lstrip("/")
            if _changed(source, repo, str(then[repo]), str(now[repo]), rel):
                changed = True
                break
        if changed:
            continue
        if earlier["status"] == "reported":
            return f"candidate {earlier['cand_id']} already reports this code ({earlier['title']}) and it hasn't changed"
        if not new_evidence.strip():
            return (
                f"candidate {earlier['cand_id']} on this code was closed ({earlier['title']}); "
                "say what is new with --new-evidence \"...\" or leave it"
            )
    return None


# ---------------------------------------------------------------------- dispatching
class Agents(Protocol):
    """What the orchestrator does to sessions (Daemon IPC)."""

    def live_run(self, target_id: str, role: str) -> sqlite3.Row | None: ...
    def start(self, target_id: str, role: str) -> sqlite3.Row: ...
    def idle(self, run: sqlite3.Row) -> bool: ...
    def send(self, run: sqlite3.Row, text: str) -> None: ...
    def end(self, run: sqlite3.Row) -> None: ...


class Folders(Protocol):
    """Work folders (`workcopy.py`, spec §3.6). An earlier agent's proof is applied by the gateway at `hb prior`."""

    def work_path(self, target_id: str, role: str) -> Path: ...
    def refresh(self, target_id: str, role: str) -> Path: ...
    def remove(self, target_id: str) -> None: ...


COMPLETION_ROLES = ("prover", "checker", "tiebreaker", "verifier", "final_gate")


def complete_target(
    store: HuntStore,
    driver: Any,
    cfg: Any,
    target_id: str,
    *,
    meta: dict[str, Any] | None = None,
    end_run: Callable[[sqlite3.Row], None] | None = None,
) -> bool:
    """Close drained verifier/agent runs, remove transient workcopies, set target status `done`, and emit one `target_done` event."""
    t = store.get_target(target_id)
    if t is None or str(t["status"]) == "done":
        return False
    for role in COMPLETION_ROLES:
        for run in store.list_runs(target_id=target_id, role=role, status="running"):
            if end_run is not None:
                end_run(run)
            store.update_run_status(str(run["run_id"]), "ended", ended=True)
    if driver is not None:
        driver.remove_workcopies(cfg, target_id)
    store.set_target_status(target_id, "done")
    store.append_event("target_done", {"target_id": target_id, **(meta or {})})
    return True


class Pipeline:
    def __init__(self, store: HuntStore, agents: Agents, folders: Folders, *, log: Callable[[str], None] | None = None) -> None:
        self.store = store
        self.agents = agents
        self.folders = folders
        self.log = log or (lambda _msg: None)

    def dispatch(self, target_id: str) -> None:
        t = self.store.get_target(target_id)
        if t is None or t["status"] in ("done", "paused", "queued"):
            return
        if t["status"] == "scouting" and t["scout_ended_at"]:
            self.store.set_target_status(target_id, "verifying")
        for role in ("prover", "checker", "tiebreaker"):
            self._feed(target_id, role)
        t = self.store.get_target(target_id)
        if t["scout_ended_at"] and self.store.open_candidates(target_id) == 0:
            self._finish(target_id)

    def _next_for(self, target_id: str, role: str) -> sqlite3.Row | None:
        rows = self.store.list_candidates(target_id, status=WAITING_STATUS[role])
        held = {
            int(r["current_cand_id"])
            for r in self.store.list_runs(target_id=target_id, role=role)
            if r["current_cand_id"] is not None and r["status"] == "running"
        }
        return next((r for r in rows if int(r["cand_id"]) not in held), None)

    def _feed(self, target_id: str, role: str) -> None:
        run = self.agents.live_run(target_id, role)
        if run is not None and run["current_cand_id"] is not None:
            return
        cand = self._next_for(target_id, role)
        if cand is None:
            return
        if run is None:
            if role != "tiebreaker":
                return  # agents 2 and 3 start with the target; only agent 4 starts on demand
            run = self.agents.start(target_id, role)
        if not self.agents.idle(run):
            return  # the folder is replaced only between turns
        cand_id = int(cand["cand_id"])
        work = self.folders.refresh(target_id, role)
        if role == "prover":
            self.store.set_candidate_status(cand_id, "proving")
        self.store.set_current_cand(run["run_id"], cand_id)
        self.agents.send(run, self.candidate_message(role, cand, work))
        self.store.append_event("dispatch", {"cand_id": cand_id, "role": role, "run_id": run["run_id"]})

    def candidate_message(self, role: str, cand: sqlite3.Row, work: Path) -> str:
        n = int(cand["cand_id"])
        lines = [f"Candidate {n}: {cand['title']}", f"Read it with `hb candidate show {n}`."]
        if role in BLIND_ROLES:
            earlier = "agent 2's" if role == "checker" else "agents 2 and 3's"
            lines.append(
                f"For now it shows only the scout's candidate, and your copy has no earlier proof in it. Read the code and "
                f"form your own view without building anything, then record it with `hb prior {n} --stance real|drop|unsure "
                f"--severity none|low|medium|high|critical --view \"...\"`. That shows you {earlier} work, step by step, "
                "and applies the earlier proof to your copy. Your verdict then says where and why you changed your mind."
            )
        lines.append(f"Your fresh copy of the target is {work}.")
        lines.append(f"Finish with `hb verdict {n} drop|proved|unproved ...`.")
        return "\n".join(lines)

    def was_nudged(self, run: sqlite3.Row, cand_id: int | None = None) -> bool:
        """True if *run* was already nudged for *cand_id* (persisted in SQLite `runs.nudged_cand_id`)."""
        cid = run["current_cand_id"] if cand_id is None else cand_id
        if cid is None:
            return False
        fresh = self.store.get_run(str(run["run_id"]))
        row = fresh if fresh is not None else run
        return row["nudged_cand_id"] is not None and int(row["nudged_cand_id"]) == int(cid)

    def turn_ended(self, run: sqlite3.Row) -> bool:
        """An agent's turn ended still holding a candidate without a verdict: send one concrete nudge."""
        role = str(run["role"])
        if (role not in ROLE_STATUS and role not in WEB_TURN_END_ROLES) or run["current_cand_id"] is None:
            return False
        n = int(run["current_cand_id"])
        if self.was_nudged(run, n):
            return False
        self.store.update_run_sync(str(run["run_id"]), nudged_cand_id=n)
        if role == "final_gate":
            self.agents.send(
                run,
                f"You still hold candidate {n} with no verdict. Finish it now using one of:\n"
                f"1) Write verdict-{n}.md (YAML frontmatter: verdict: proved, proof_flows: [...], control_flows: [...], severity: <s >, cvss: \"CVSS:3.1/...\", cwe: CWE-..., reason: \"...\") and run:\n"
                f"hb verdict {n} verdict-{n}.md --report report-{n}.md --file approve   (or --file hold --hold-reason \"...\")\n"
                f"2) Or drop: hb verdict {n} drop --rule <bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate> --reason \"...\"\n"
                f"3) Or unproved: hb verdict {n} unproved --reason \"...\"\n"
                f"(Use hb obs get <flow_id> for raw captures; never inspect var/flows/ or /opt/hb-tools/bin/hb.)",
            )
            return True
        if role == "verifier":
            self.agents.send(
                run,
                f"You still hold candidate {n} with no verdict. Finish it now with one of:\n"
                f"hb verdict {n} verdict-{n}.md   # YAML frontmatter: verdict: proved|drop|unproved, proof_flows: [...], control_flows: [...], severity, cvss, cwe, reason (plus --report report-{n}.md if proved)\n"
                f"hb verdict {n} drop --rule <bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate> --reason \"...\" [--primitive-summary \"...\"]\n"
                f"hb verdict {n} unproved --reason \"...\" [--primitive-summary \"...\"]",
            )
            return True
        first = ""
        if role in BLIND_ROLES and self.store.get_prior(n, str(run["run_id"])) is None:
            first = f"First record your own reading: hb prior {n} --stance real|drop|unsure --severity <s> --view \"...\"\n"
        report = {"checker": f" [--report <notes folder>/report-{n}.md]", "tiebreaker": f" --report <notes folder>/report-{n}.md --file approve|hold"}
        self.agents.send(
            run,
            f"You still hold candidate {n} with no verdict. {first}Finish it with one of:\n"
            f"hb verdict {n} drop --rule <bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate> --reason \"...\""
            + (" [--same-reason yes|no]" if role == "checker" else "")
            + f"\nhb verdict {n} proved --exploit \"<cmd>\" --control \"<cmd>\" --severity <s> --cvss <vector> --cwe <CWE-N> --reason \"...\""
            + report.get(role, "")
            + f"\nhb verdict {n} unproved --reason \"<why it is real; what you tried; what blocked>\"",
        )
        return True

    def _finish(self, target_id: str) -> None:
        complete_target(self.store, None, None, target_id, end_run=self.agents.end)
        self.folders.remove(target_id)
        self.log(f"{target_id}: done")


def is_final(status: str) -> bool:
    return status in FINAL_STATUSES
