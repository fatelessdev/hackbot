"""The v7 host loop against a fake Daemon (spec §2.1): how each role's session starts, candidates reaching agents
between turns in fresh work folders, a missing verdict nudged once and then the agent replaced, questions passed to
the scout once, agent 2's change set applied for agent 3, Neon's final look, a failed turn pausing the target until
"Try again", and the run's end removing the work folders."""

from __future__ import annotations

import asyncio
import json
import stat
import subprocess
from itertools import count
from pathlib import Path
from typing import Any

import pytest

from hackbot import hq, workcopy
from hackbot.cache import work_path
from hackbot.config import HackbotConfig
from hackbot.orchestrator import Orchestrator
from hackbot.pipeline import record_verdict
from hackbot.store import HuntStore
from hackbot.util import hash_cap_token
from tests.conftest import make_program, make_target

TID = "tgt_orc"


class FakeDaemon:
    """Daemon's IPC as the orchestrator uses it: chats, their sessions' turn state and transcripts."""

    def __init__(self) -> None:
        self.chats: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.frames: dict[str, dict[str, Any]] = {}
        self._n = count(1)
        self._t = count(1)

    def _new(self, **info: Any) -> str:
        cid = f"chat{next(self._n)}"
        self.chats[cid] = {**info, "messages": [], "commands": []}
        self.sessions[cid] = {"status": "running"}
        return cid

    async def launch_workstream(self, **kw: Any) -> dict[str, Any]:
        cid = self._new(kind="workstream", **kw)
        return {"chatId": cid, "sessionId": f"sess-{cid}"}

    async def create_chat(self, project_id, cwd, harness, model, reasoning, prompt, droid_session=None, kind="subagent", title=None, **kw):
        cid = self._new(kind="chat", cwd=cwd, harness=harness, model=model, prompt=prompt, droid_session=droid_session, title=title, **kw)
        return {"chatId": cid}

    async def queue_message(self, chat_id: str, text: str) -> None:
        self.chats[chat_id]["messages"].append(text)
        self.sessions[chat_id] = {**self.sessions[chat_id], "status": "running"}

    async def command(self, chat_id: str, command: dict[str, Any]) -> None:
        self.chats[chat_id]["commands"].append(command)

    async def list_sessions(self) -> list[dict[str, Any]]:
        return [{"chatId": c, **s} for c, s in self.sessions.items()]

    async def snapshot(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.frames.get(params["chatId"], {"reset": []})

    async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return {}  # the sidebar section

    def finish(self, chat_id: str, *, text: str = "", error: str = "") -> None:
        """The chat's turn ends (a later finishedAt each time), with what it said."""
        at = f"2020-01-01T00:{next(self._t) // 60:02d}:{next(self._t) % 60:02d}Z"
        self.sessions[chat_id] = {"status": "idle", "lastTurnOutcome": {"finishedAt": at, "status": "completed"}}
        parts = [{"kind": "text", "text": text}] + ([{"kind": "error", "message": error}] if error else [])
        self.frames[chat_id] = {"reset": [{"role": "assistant", "parts": parts}]}

    def chat_of(self, store: HuntStore, run: Any) -> dict[str, Any]:
        return self.chats[str(store.get_run(str(run["run_id"]))["chat_id"])]


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture()
def world(tmp_cfg: HackbotConfig, store: HuntStore, tmp_path: Path):
    src = tmp_path / "src"
    (src / "src").mkdir(parents=True)
    (src / "src" / "lib.rs").write_text("pub fn transfer(a: u64) -> u64 { a }\n")
    _git(src, "init", "-q")
    _git(src, "add", ".")
    _git(src, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    shared = tmp_path / "shared"
    store.upsert_program(make_program())
    store.upsert_target(make_target(TID, source_path=str(src), shared_folder=str(shared)))
    daemon = FakeDaemon()
    told: list[tuple[str, dict[str, Any]]] = []
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[TID], notifier=lambda t, d: told.append((t, d)))
    return orch, daemon, store, src, shared, told


def tick(orch: Orchestrator) -> None:
    asyncio.run(orch.tick())


def live(store: HuntStore, role: str) -> Any:
    return store.live_run(TID, role)


def add_candidate(store: HuntStore) -> int:
    return store.add_candidate(
        target_id=TID, reporter=live(store, "scout_lead"), title="transfer skips owner check",
        locations=["src/lib.rs:1"], shipped_version="v1", attacker_story="anyone moves funds",
    )


def test_roles_start_as_specified(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, _ = world
    tick(orch)
    assert store.get_target(TID)["status"] == "scouting" and shared.is_dir()
    assert store.commit_shas(TID) == {"": _git(src, "rev-parse", "HEAD")}  # what this run hunts

    lead = live(store, "scout_lead")
    ws = daemon.chat_of(store, lead)
    ds = ws["launch_options"]["droidSession"]
    assert ds["hbStopHook"]["command"].endswith(f"coverage-hook --target {TID}")
    assert ds["hbSandbox"]["readOnlyRoots"] == [str(src)] and ds["hbSandbox"]["writableRoots"] == [str(shared)]
    assert ws["extra_model_options"]["workstreamAgentModel"] == tmp_cfg.scout_sub[1]
    assert ws["cwd"] == str(src) and lead["session_id"] == f"sess-{lead['chat_id']}"

    prover = live(store, "prover")
    pc = daemon.chat_of(store, prover)
    assert pc["droid_session"]["sandboxProfile"] == "hackbot-airgap" and pc["cwd"] == str(shared)
    assert hash_cap_token(pc["droid_session"]["hbCapToken"]) == prover["cap_token_hash"]
    assert str(work_path(tmp_cfg, TID, "prover")) in pc["droid_session"]["hbSandbox"]["writableRoots"]

    checker = live(store, "checker")
    cc = daemon.chat_of(store, checker)
    assert cc["harness"] == "agy" and cc["access"] == "full-access" and cc["droid_session"] is None
    token_file = work_path(tmp_cfg, TID, "checker").parent / ".hb-token"
    assert cc["cwd"] == str(token_file.parent)
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert hash_cap_token(token_file.read_text()) == checker["cap_token_hash"]
    assert '<skill name="bb-check">' in cc["prompt"]

    for chat in (ws["prompt"], pc["prompt"], cc["prompt"]):
        assert "Pointer Envelope" in chat
        for hole in ("<target path>", "<shared folder>", "<work path>", "<target brief>", "<On a rerun"):
            assert hole not in chat, hole
    assert live(store, "tiebreaker") is None  # agent 4 starts when a candidate needs it


def test_candidates_reach_agents_between_turns_and_a_stuck_agent_is_replaced(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, told = world
    tick(orch)
    cid = add_candidate(store)
    prover = live(store, "prover")
    tick(orch)
    assert store.get_candidate(cid)["status"] == "queued"  # agent 2 is still on its first turn

    daemon.finish(prover["chat_id"])
    tick(orch)
    msgs = daemon.chat_of(store, prover)["messages"]
    assert len(msgs) == 1 and f"Candidate {cid}" in msgs[0] and str(work_path(tmp_cfg, TID, "prover")) in msgs[0]
    assert (work_path(tmp_cfg, TID, "prover") / "src" / "lib.rs").is_file()
    assert store.get_candidate(cid)["status"] == "proving"
    before = daemon.sessions[prover["chat_id"]]
    daemon.sessions[prover["chat_id"]] = {**before, "status": "idle"}  # Daemon hasn't shown the new turn yet
    tick(orch)
    assert len(msgs) == 1  # the turn that ended before the candidate is no answer to it
    daemon.sessions[prover["chat_id"]] = {**before, "status": "running"}
    tick(orch)
    assert len(msgs) == 1  # still working on it: nothing more

    daemon.finish(prover["chat_id"])  # ended its turn without a verdict: one nudge
    tick(orch)
    assert len(msgs) == 2 and f"hb verdict {cid} drop --rule" in msgs[1]
    tick(orch)
    assert len(msgs) == 2

    daemon.finish(prover["chat_id"])  # and again: replaced on a model no other role uses
    tick(orch)
    assert store.get_run(prover["run_id"])["status"] == "rotated"
    new = live(store, "prover")
    assert new["model_id"] == tmp_cfg.replacement_models[0][1]
    assert store.get_candidate(cid)["status"] == "queued"
    assert any("replaced" in t for t, _ in told)
    daemon.finish(new["chat_id"])
    tick(orch)
    assert f"Candidate {cid}" in daemon.chat_of(store, new)["messages"][0]
    assert store.get_run(new["run_id"])["current_cand_id"] == cid

    # A question from agent 3 reaches the scout lead once.
    ask_id = store.add_ask(cand_id=cid, from_run_id=live(store, "checker")["run_id"], question="which caller?")
    tick(orch)
    tick(orch)
    lead_msgs = daemon.chat_of(store, live(store, "scout_lead"))["messages"]
    assert len(lead_msgs) == 1 and "Agent 3 asks about candidate" in lead_msgs[0] and f"hb answer {ask_id}" in lead_msgs[0]


def test_proof_to_checker_report_to_neon_then_the_run_ends(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, _ = world
    tick(orch)
    cid = add_candidate(store)
    prover, checker = live(store, "prover"), live(store, "checker")
    daemon.finish(prover["chat_id"])
    daemon.finish(checker["chat_id"])
    tick(orch)

    # Agent 2 proves it with a new test file; its change set is saved as the gateway does.
    pwork = work_path(tmp_cfg, TID, "prover")
    (pwork / "tests").mkdir()
    (pwork / "tests" / "exploit.rs").write_text("#[test] fn exploit() {}\n")
    out = store.candidate_dir(cid) / "prover-patches"
    workcopy.capture(pwork, store.commit_shas(TID), out, source_path=src)
    record_verdict(store, store.get_run(prover["run_id"]), cid, "proved", "drained", change_set_dir=str(out),
                   exploit_cmd="cargo test --test exploit", control_cmd="cargo test --test control", severity="high")
    tick(orch)
    cwork = work_path(tmp_cfg, TID, "checker")
    assert (cwork / "tests" / "exploit.rs").is_file()
    assert "Agent 2's change set is applied in it." in daemon.chat_of(store, checker)["messages"][0]

    record_verdict(store, store.get_run(checker["run_id"]), cid, "proved", "reran it", report=("Owner check missing", "## Summary"),
                   change_set_dir=str(out), exploit_cmd="cargo test --test exploit", control_cmd="cargo test --test control",
                   severity="high", cvss_vector="CVSS:3.1/AV:N", cwe="CWE-862")
    rep = store.report_for(cid)
    tick(orch)
    neon = [c for c, info in daemon.chats.items() if (info.get("title") or "").startswith("[Hackbot] Neon's final look")]
    assert len(neon) == 1 and daemon.chats[neon[0]]["access"] == "supervised"
    assert rep["report_id"] in daemon.chats[neon[0]]["prompt"] and "exploit.rs" in daemon.chats[neon[0]]["prompt"]
    tick(orch)
    assert len([c for c in daemon.chats.values() if (c.get("title") or "").startswith("[Hackbot] Neon")]) == 1
    answer = {"report_id": rep["report_id"], "program_handle": "acme", "verdict": "SUBMIT_APPROVED", "policy_exclusion_check": "pass",
              "dedup_check": "clear", "polished_title": "Owner check missing in transfer", "polished_markdown": "## Summary\n..."}
    daemon.finish(neon[0], text="Here it is:\n" + json.dumps(answer))
    tick(orch)
    assert store.get_report(rep["report_id"])["neon_verdict"] == "SUBMIT_APPROVED"

    store.set_scout_ended(TID, {"unread": []})
    tick(orch)
    assert store.get_target(TID)["status"] == "done"
    assert all(r["status"] != "running" for r in store.list_runs(target_id=TID))
    assert not work_path(tmp_cfg, TID, "checker").parent.exists()  # with agent 3's token


def test_a_failed_turn_pauses_the_target_until_try_again(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, told = world
    orch.follow_hq = True
    hq.write_settings(tmp_cfg, paused=False, hunting=[TID])
    tick(orch)
    cid = add_candidate(store)
    prover = live(store, "prover")
    daemon.finish(prover["chat_id"])
    tick(orch)
    daemon.finish(prover["chat_id"], error="429: usage limit reached")
    tick(orch)
    assert store.get_target(TID)["status"] == "paused" and any("paused" in t for t, _ in told)
    assert len(daemon.chat_of(store, prover)["messages"]) == 1  # no nudge, no new model

    hq.write_settings(tmp_cfg, retry=1)
    tick(orch)
    assert store.get_target(TID)["status"] == "scouting"
    assert f"Continue with candidate {cid}" in daemon.chat_of(store, prover)["messages"][-1]
