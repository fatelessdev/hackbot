"""The v7 candidate pipeline: routing, the per-role queues, feedback to scouts and rerun matching (spec §2.1)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from hackbot.models import Run
from hackbot.pipeline import Pipeline, VerdictRefused, record_verdict, rerun_check, route_after_checker, route_after_tiebreaker
from hackbot.store import HuntStore
from hackbot.util import new_ulid, utc_now_iso
from tests.conftest import make_program, make_target

# Master architecture §1.2, written out independently of the code.
AFTER_CHECKER = {
    ("drop", "drop"): ("closed", False),
    ("proved", "proved"): ("reported", False),
    ("unproved", "proved"): ("reported", True),
    ("proved", "drop"): ("tiebreak", False),
    ("drop", "proved"): ("tiebreak", False),
    ("proved", "unproved"): ("tiebreak", False),
    ("unproved", "unproved"): ("tiebreak", False),
    ("unproved", "drop"): ("tiebreak", False),
    ("drop", "unproved"): ("tiebreak", False),
}


def test_routing_table() -> None:
    for (prover, checker), (status, self_proved) in AFTER_CHECKER.items():
        r = route_after_checker(prover, checker)
        assert (r.status, r.self_proved) == (status, self_proved), (prover, checker)
        assert r.needs_report == (status == "reported")
    assert route_after_tiebreaker("proved").status == "reported"
    assert route_after_tiebreaker("unproved").status == "unproved"
    assert route_after_tiebreaker("drop").status == "closed"


def _run(store: HuntStore, target_id: str, role: str, *, session_id: str | None = None) -> str:
    now = utc_now_iso()
    rid = new_ulid("run_")
    store.insert_run(
        Run(
            run_id=rid,
            target_id=target_id,
            role=role,
            harness="acp.daemon-droid",
            model_id=f"model-{role}",
            model_family="x",
            script_mode="off",
            last_progress_at=now,
            started_at=now,
            session_id=session_id or f"sess-{role}",
            session_title=role,
            cap_token_hash=f"hash-{rid}",
        )
    )
    return rid


class FakeAgents:
    def __init__(self, store: HuntStore) -> None:
        self.store = store
        self.sent: list[tuple[str, str]] = []
        self.busy: set[str] = set()
        self.started: list[str] = []
        self.ended: list[str] = []
        self.looked: list[str] = []

    def live_run(self, target_id, role):
        return self.store.live_run(target_id, role)

    def start(self, target_id, role):
        self.started.append(role)
        return self.store.get_run(_run(self.store, target_id, role))

    def idle(self, run):
        return run["role"] not in self.busy

    def send(self, run, text):
        self.sent.append((run["role"], text))

    def end(self, run):
        self.ended.append(run["role"])

    def final_look(self, report_id):
        self.looked.append(report_id)


class FakeFolders:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.log: list[tuple] = []

    def work_path(self, target_id, role):
        return self.root / f"{target_id}-{role}" / "target"

    def refresh(self, target_id, role):
        self.log.append(("refresh", role))
        return self.work_path(target_id, role)

    def apply(self, target_id, role, change_set_dir):
        self.log.append(("apply", role, change_set_dir))
        return []

    def remove(self, target_id):
        self.log.append(("remove", target_id))


def _verdict(store, role, cand_id, verdict, **kw):
    run = store.live_run("tgt_acme_1", role)
    if verdict == "drop":
        kw.setdefault("drop_rule", "guard-holds")
    return record_verdict(store, run, cand_id, verdict, kw.pop("reason", "because"), **kw)


def test_candidates_flow_through_agents_2_3_4(store: HuntStore, tmp_path: Path) -> None:
    store.upsert_program(make_program())
    store.upsert_target(make_target(status="scouting"))
    lead = store.get_run(_run(store, "tgt_acme_1", "scout_lead"))
    _run(store, "tgt_acme_1", "prover")
    _run(store, "tgt_acme_1", "checker")
    agents, folders = FakeAgents(store), FakeFolders(tmp_path)
    pipe = Pipeline(store, agents, folders)
    ids = [
        store.add_candidate(target_id="tgt_acme_1", reporter=lead, title=f"bug {i}", locations=[f"a.rs:{i}"], shipped_version="v1", attacker_story="s")
        for i in (1, 2, 3)
    ]

    pipe.dispatch("tgt_acme_1")
    assert store.get_candidate(ids[0])["status"] == "proving"
    assert agents.sent[-1][0] == "prover" and f"Candidate {ids[0]}" in agents.sent[-1][1]
    with pytest.raises(VerdictRefused):
        _verdict(store, "prover", ids[1], "drop")  # not the candidate it holds

    _verdict(store, "prover", ids[0], "proved", change_set_dir="/cs/1-prover", exploit_cmd="t1", control_cmd="t2")
    agents.busy.add("checker")
    pipe.dispatch("tgt_acme_1")
    assert store.live_run("tgt_acme_1", "checker")["current_cand_id"] is None  # busy: its folder isn't replaced mid-turn
    assert store.get_candidate(ids[1])["status"] == "proving"  # agent 2 moved on at once
    agents.busy.clear()
    pipe.dispatch("tgt_acme_1")
    assert ("apply", "checker", "/cs/1-prover") in folders.log

    _verdict(store, "checker", ids[0], "drop")
    assert store.get_candidate(ids[0])["status"] == "tiebreak"
    pipe.dispatch("tgt_acme_1")
    assert agents.started == ["tiebreaker"]
    assert ("apply", "tiebreaker", "/cs/1-prover") in folders.log
    with pytest.raises(VerdictRefused, match="report"):
        _verdict(store, "tiebreaker", ids[0], "proved", change_set_dir="/cs/1-tb")
    _verdict(store, "tiebreaker", ids[0], "proved", change_set_dir="/cs/1-tb", report=("Title", "# Report"))
    cand = store.get_candidate(ids[0])
    assert (cand["status"], cand["final_by"]) == ("reported", "tiebreaker")
    rep = store.report_for(ids[0])
    assert rep["written_by"] == "tiebreaker" and rep["auto_submit_after"] > rep["created_at"]

    # Candidate 2: both unproved -> agent 4 -> still unproved -> UNPROVED.
    _verdict(store, "prover", ids[1], "unproved")
    pipe.dispatch("tgt_acme_1")
    assert agents.looked == [rep["report_id"]]
    _verdict(store, "checker", ids[1], "unproved")
    pipe.dispatch("tgt_acme_1")
    _verdict(store, "tiebreaker", ids[1], "unproved")
    assert store.get_candidate(ids[1])["status"] == "unproved"

    # Candidate 3: agent 3 proves what agent 2 couldn't -> reported by agent 3, self-proved, no agent 4.
    pipe.dispatch("tgt_acme_1")
    _verdict(store, "prover", ids[2], "unproved")
    pipe.dispatch("tgt_acme_1")
    checker = store.live_run("tgt_acme_1", "checker")
    pipe.turn_ended(checker)
    pipe.turn_ended(checker)
    assert sum("still hold" in text for _, text in agents.sent) == 1
    _verdict(store, "checker", ids[2], "proved", change_set_dir="/cs/3-checker", report=("T3", "# R3"))
    assert store.report_for(ids[2])["self_proved"] == 1
    assert store.latest_verdict(ids[2], "checker")["proof_author"] == "checker"

    pipe.dispatch("tgt_acme_1")
    assert store.get_target("tgt_acme_1")["status"] == "scouting"  # the scout hasn't ended
    store.set_scout_ended("tgt_acme_1", {"unread": [], "reasons": ""})
    pipe.dispatch("tgt_acme_1")
    assert store.get_target("tgt_acme_1")["status"] == "done"
    assert sorted(agents.ended) == ["checker", "prover", "tiebreaker"]
    assert folders.log[-1] == ("remove", "tgt_acme_1")


def test_feedback_is_per_session_and_subagents_are_told_apart(store: HuntStore) -> None:
    store.upsert_program(make_program())
    store.upsert_target(make_target(status="scouting"))
    lead = store.get_run(_run(store, "tgt_acme_1", "scout_lead", session_id="lead-sess"))
    prover = store.get_run(_run(store, "tgt_acme_1", "prover"))
    sub = store.caller_run(lead, "sub-sess", "Worker: auth")
    assert (sub["role"], sub["parent_run_id"], sub["session_title"]) == ("scout_sub", lead["run_id"], "Worker: auth")
    assert store.caller_run(lead, "sub-sess", "Worker: auth")["run_id"] == sub["run_id"]
    assert store.caller_run(lead, "lead-sess", None)["run_id"] == lead["run_id"]
    assert store.caller_run(prover, "other", None)["run_id"] == prover["run_id"]  # only a lead's token spawns subagents

    c_sub = store.add_candidate(target_id="tgt_acme_1", reporter=sub, title="s", locations=["x:1"], shipped_version="v", attacker_story="a")
    c_lead = store.add_candidate(target_id="tgt_acme_1", reporter=lead, title="l", locations=["y:1"], shipped_version="v", attacker_story="a")
    assert store.get_candidate(c_sub)["reporter_title"] == "Worker: auth"
    for c in (c_sub, c_lead):
        store.set_candidate_status(c, "proving")
        store.set_current_cand(prover["run_id"], c)
        record_verdict(store, store.get_run(prover["run_id"]), c, "drop", "guard at a.rs:3", drop_rule="guard-holds")

    got = store.verdict_feedback(store.get_run(sub["run_id"]))
    assert [r["cand_id"] for r in got] == [c_sub]
    assert store.verdict_feedback(store.get_run(sub["run_id"])) == []  # cursor moved
    assert [r["cand_id"] for r in store.verdict_feedback(store.get_run(lead["run_id"]))] == [c_lead]


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _snapshot(repo: Path) -> str:
    _git(repo, "add", "-A")
    return _git(repo, "write-tree")  # a tree is enough for `git diff a..b`, and needs no author


def test_rerun_matching_uses_per_repository_commits(store: HuntStore, tmp_path: Path) -> None:
    target = tmp_path / "target"
    repo = target / "arc-node"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    (repo / "a.rs").write_text("".join(f"line {i}\n" for i in range(50)))
    (repo / "b.rs").write_text("b\n")
    old = _snapshot(repo)
    store.upsert_program(make_program())
    store.upsert_target(make_target(source_path=str(target), commit_shas_json=json.dumps({"arc-node": old})))
    lead = store.get_run(_run(store, "tgt_acme_1", "scout_lead"))

    closed = store.add_candidate(target_id="tgt_acme_1", reporter=lead, title="closed one", locations=["arc-node/a.rs:10-20"], shipped_version="v", attacker_story="a")
    store.set_candidate_status(closed, "closed")
    assert "new-evidence" in (rerun_check(store, "tgt_acme_1", ["arc-node/a.rs:15"], "") or "")
    assert rerun_check(store, "tgt_acme_1", ["arc-node/a.rs:15"], "fuzzing found input X") is None
    assert rerun_check(store, "tgt_acme_1", ["arc-node/a.rs:30-40"], "") is None  # no overlap
    assert rerun_check(store, "tgt_acme_1", ["arc-node/b.rs"], "") is None

    reported = store.add_candidate(target_id="tgt_acme_1", reporter=lead, title="reported one", locations=["arc-node/b.rs:1"], shipped_version="v", attacker_story="a")
    store.set_candidate_status(reported, "reported")
    assert "already reports" in (rerun_check(store, "tgt_acme_1", ["arc-node/b.rs"], "anything") or "")

    (repo / "a.rs").write_text("changed\n")
    new = _snapshot(repo)
    store.upsert_target(make_target(source_path=str(target), commit_shas_json=json.dumps({"arc-node": new})))
    assert rerun_check(store, "tgt_acme_1", ["arc-node/a.rs:15"], "") is None  # its file changed since
    assert "already reports" in (rerun_check(store, "tgt_acme_1", ["arc-node/b.rs:1"], "") or "")  # b.rs didn't
