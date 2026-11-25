"""The candidate pipeline (`hackbot-implementation-spec.md` §2.1): one queue per role and the routing table.

The gateway records verdicts (`record_verdict`, when an agent runs `hb verdict`); the orchestrator hands out work
(`Pipeline.dispatch`, on every tick). They are separate processes, so everything here is derived from the store:
a candidate's status says whose turn it is (`queued` agent 2, `checking` agent 3, `tiebreak` agent 4), and a run's
`current_cand_id` says what that agent holds.
"""

from __future__ import annotations

import sqlite3
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from hackbot.store import FINAL_STATUSES, HuntStore
from hackbot.util import safe_json_loads, utc_now_iso

ROLE_NUMBER = {"prover": 2, "checker": 3, "tiebreaker": 4}
DROP_RULES = ("bar", "drop-list", "scope", "policy", "fixed", "intended", "guard-holds", "duplicate")
# The candidate status that means "this role's turn".
ROLE_STATUS = {"prover": "proving", "checker": "checking", "tiebreaker": "tiebreak"}
WAITING_STATUS = {"prover": "queued", "checker": "checking", "tiebreaker": "tiebreak"}


# ------------------------------------------------------------------- routing (pure)
@dataclass(frozen=True, slots=True)
class Route:
    status: str  # the candidate's next status
    final_by: str | None = None
    self_proved: bool = False
    needs_report: bool = False

    def describe(self) -> str:
        return {
            "checking": "it goes to agent 3",
            "tiebreak": "agents 2 and 3 don't settle it: it goes to agent 4",
            "closed": "closed",
            "reported": "reported; Neon gives it a final look",
            "unproved": "goes to the Operator marked UNPROVED",
        }[self.status]


def route_after_checker(prover: str, checker: str) -> Route:
    """Master architecture §1.2: agreement settles it, agent 3 proving what agent 2 couldn't settles it, anything else
    (disagreement, or both believing it real without a proof) goes to agent 4."""
    if prover == "drop" and checker == "drop":
        return Route("closed", "checker")
    if prover == "proved" and checker == "proved":
        return Route("reported", "checker", needs_report=True)
    if prover == "unproved" and checker == "proved":
        return Route("reported", "checker", self_proved=True, needs_report=True)
    return Route("tiebreak")


def route_after_tiebreaker(verdict: str) -> Route:
    return {
        "proved": Route("reported", "tiebreaker", needs_report=True),
        "unproved": Route("unproved", "tiebreaker"),
        "drop": Route("closed", "tiebreaker"),
    }[verdict]


def route(role: str, verdict: str, prover_verdict: str | None) -> Route:
    if role == "prover":
        return Route("checking")
    if role == "checker":
        return route_after_checker(str(prover_verdict), verdict)
    return route_after_tiebreaker(verdict)


def proof_for_tiebreak(prover: sqlite3.Row | None, checker: sqlite3.Row | None) -> sqlite3.Row | None:
    """The proof agent 4 starts from: agent 3's if it proved (it saw agent 2's too), else agent 2's, else none."""
    for v in (checker, prover):
        if v is not None and v["verdict"] == "proved" and v["change_set_dir"]:
            return v
    return None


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
    auto_submit_minutes: int = 10,
    **fields: object,
) -> tuple[str, Route]:
    """Records the verdict of agent 2, 3 or 4 on the candidate it holds, moves the candidate on and frees the agent.
    *report* is `(title, markdown)`, required when this `proved` makes the candidate final. The caller has already
    checked a `proved` verdict's commands and change set (spec §3.4, §3.6)."""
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

    prover_v = store.latest_verdict(cand_id, "prover")
    nxt = route(role, verdict, prover_v["verdict"] if prover_v else None)
    if nxt.needs_report and report is None:
        raise VerdictRefused(
            f"your proved verdict settles candidate {cand_id}: write the report to your shared folder "
            f"(report-{cand_id}.md) and pass --report"
        )
    if verdict == "proved" and role != "prover" and "proof_author" not in fields:
        fields["proof_author"] = role

    store.add_verdict(cand_id=cand_id, run=run, verdict=verdict, reason=reason, **fields)
    store.set_candidate_status(cand_id, nxt.status, final_by=nxt.final_by)
    store.set_current_cand(run["run_id"], None)
    if nxt.status == "reported" and report is not None:
        title, markdown = report
        store.add_report(
            cand_id=cand_id,
            written_by=str(nxt.final_by),
            title=title,
            markdown=markdown,
            self_proved=nxt.self_proved,
            auto_submit_after=utc_now_iso(auto_submit_minutes * 60),
        )
    store.append_event("verdict", {"cand_id": int(cand_id), "role": role, "verdict": verdict, "next": nxt.status})
    return f"Recorded: candidate {cand_id} {nxt.describe()}.", nxt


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
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(source / repo), "diff", "--quiet", f"{old}..{new}", "--", path_in_repo],
        capture_output=True,
        timeout=60,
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
        if earlier["status"] not in ("reported", "closed"):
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
    def final_look(self, report_id: str) -> None: ...


class Folders(Protocol):
    """Work folders (`workcopy.py`, spec §3.6)."""

    def work_path(self, target_id: str, role: str) -> Path: ...
    def refresh(self, target_id: str, role: str) -> Path: ...
    def apply(self, target_id: str, role: str, change_set_dir: str) -> list[str]: ...
    def remove(self, target_id: str) -> None: ...


class Pipeline:
    def __init__(self, store: HuntStore, agents: Agents, folders: Folders, *, log: Callable[[str], None] | None = None) -> None:
        self.store = store
        self.agents = agents
        self.folders = folders
        self.log = log or (lambda _msg: None)
        self._nudged: set[tuple[str, int]] = set()
        self._looked: set[str] = set()

    def dispatch(self, target_id: str) -> None:
        t = self.store.get_target(target_id)
        if t is None or t["status"] in ("done", "paused", "queued"):
            return
        if t["status"] == "scouting" and t["scout_ended_at"]:
            self.store.set_target_status(target_id, "verifying")
        for role in ("prover", "checker", "tiebreaker"):
            self._feed(target_id, role)
        for rep in self.store.list_reports(target_id=target_id):
            if rep["neon_verdict"] is None and rep["report_id"] not in self._looked:
                self._looked.add(rep["report_id"])
                self.agents.final_look(rep["report_id"])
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
        applied = ""
        if role == "checker":
            v = self.store.latest_verdict(cand_id, "prover")
            if v is not None and v["change_set_dir"]:
                errors = self.folders.apply(target_id, role, str(v["change_set_dir"]))
                applied = self._applied_line(2, errors)
        elif role == "tiebreaker":
            v = proof_for_tiebreak(self.store.latest_verdict(cand_id, "prover"), self.store.latest_verdict(cand_id, "checker"))
            if v is not None:
                errors = self.folders.apply(target_id, role, str(v["change_set_dir"]))
                applied = self._applied_line(ROLE_NUMBER[str(v["role"])], errors)
        if role == "prover":
            self.store.set_candidate_status(cand_id, "proving")
        self.store.set_current_cand(run["run_id"], cand_id)
        self.agents.send(run, self.candidate_message(role, cand, work, applied))
        self.store.append_event("dispatch", {"cand_id": cand_id, "role": role, "run_id": run["run_id"]})

    @staticmethod
    def _applied_line(agent: int, errors: list[str]) -> str:
        if errors:
            return f"Agent {agent}'s change set did NOT apply cleanly: {'; '.join(errors)[:600]}"
        return f"Agent {agent}'s change set is applied in it."

    def candidate_message(self, role: str, cand: sqlite3.Row, work: Path, applied: str) -> str:
        n = int(cand["cand_id"])
        lines = [f"Candidate {n}: {cand['title']}", f"Read it with `hb candidate show {n}`."]
        if role == "checker":
            lines.append("It carries agent 2's verdict, reasons, commands and output.")
        elif role == "tiebreaker":
            lines.append("It carries agents 2 and 3's verdicts, reasons, commands and output.")
        lines.append(f"Your fresh copy of the target is {work}. {applied}".strip())
        lines.append(f"Finish with `hb verdict {n} drop|proved|unproved ...`.")
        return "\n".join(lines)

    def turn_ended(self, run: sqlite3.Row) -> None:
        """An agent's turn ended still holding a candidate without a verdict: one nudge (spec §2.1 point 2)."""
        if run["role"] not in ROLE_STATUS or run["current_cand_id"] is None:
            return
        n = int(run["current_cand_id"])
        if (run["run_id"], n) in self._nudged:
            return
        self._nudged.add((run["run_id"], n))
        self.agents.send(
            run,
            f"You still hold candidate {n} with no verdict. Finish it with one of:\n"
            f"hb verdict {n} drop --rule <bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate> --reason \"...\"\n"
            f"hb verdict {n} proved --exploit \"<cmd>\" --control \"<cmd>\" --severity <s> --cvss <vector> --cwe <CWE-N> --reason \"...\""
            + (f" --report <shared folder>/report-{n}.md" if run["role"] != "prover" else "")
            + f"\nhb verdict {n} unproved --reason \"<why it is real; what you tried; what blocked>\"",
        )

    def _finish(self, target_id: str) -> None:
        for role in ("prover", "checker", "tiebreaker"):
            for run in self.store.list_runs(target_id=target_id, role=role, status="running"):
                self.agents.end(run)
                self.store.update_run_status(run["run_id"], "ended", ended=True)
        self.folders.remove(target_id)
        self.store.set_target_status(target_id, "done")
        self.store.append_event("target_done", {"target_id": target_id})
        self.log(f"{target_id}: done")


def is_final(status: str) -> bool:
    return status in FINAL_STATUSES
