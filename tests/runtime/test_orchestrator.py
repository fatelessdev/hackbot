"""The v7 host loop against a fake Daemon (spec §2.1): how each role's session starts, candidates reaching agents
between turns in fresh work folders, a missing verdict nudged once and then the agent replaced, questions passed to
the scout once, agents 3 and 4 reading for themselves before an earlier change set is applied, agent 4 on the host
filing its own report, a failed turn pausing the target until "Try again", and the run's end removing the work
folders."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import stat
import subprocess
from itertools import count
from pathlib import Path
from typing import Any

import pytest

from hackbot.surfaces.code import coverage
from hackbot.runtime import hq
from hackbot.surfaces.code import workcopy
from hackbot.core.paths import notes_path, work_path
from hackbot.core.config import HackbotConfig
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime.orchestrator import NUDGE_UNATTENDED, Orchestrator
from hackbot.runtime.pipeline import record_verdict
from hackbot.core.store import HuntStore
from hackbot.core.util import hash_cap_token
from tests.conftest import make_program, make_target

TID = "tgt_orc"


class FakeDaemon:
    """Daemon's IPC as the orchestrator uses it: chats, their sessions' turn state and transcripts."""

    def __init__(self) -> None:
        self.chats: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.frames: dict[str, dict[str, Any]] = {}
        # Daemon's per-chat queue freeze (`queue_paused`): set by an interrupt (and a restart that recovered rows);
        # a queued message never clears it, a steer or "send this row now" does.
        self.frozen: dict[str, list[tuple[str, str]]] = {}
        self.fail_sends = 0
        self._n = count(1)
        self._t = count(1)
        self._row = count(1)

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

    def _deliver(self, chat_id: str, text: str) -> None:
        self.chats[chat_id]["messages"].append(text)
        self.sessions[chat_id] = {**self.sessions[chat_id], "status": "running"}

    def _thaw(self, chat_id: str) -> None:
        for _row, text in self.frozen.pop(chat_id, []):
            self._deliver(chat_id, text)

    async def queue_message(self, chat_id: str, text: str) -> dict[str, Any]:
        if self.fail_sends:
            self.fail_sends -= 1
            raise ConnectionError("Daemon dropped the connection")
        row = f"row{next(self._row)}"
        if chat_id in self.frozen:
            self.frozen[chat_id].append((row, text))
        else:
            self._deliver(chat_id, text)
        return {"id": row}

    async def command(self, chat_id: str, command: dict[str, Any]) -> None:
        self.chats[chat_id]["commands"].append(command)
        if command["kind"] == "interrupt":
            self.frozen.setdefault(chat_id, [])
            self.finish(chat_id, status="interrupted")
        elif command["kind"] == "steer":
            self._thaw(chat_id)
            self.sessions[chat_id] = {**self.sessions[chat_id], "status": "running"}

    async def list_sessions(self) -> list[dict[str, Any]]:
        return [{"chatId": c, **s} for c, s in self.sessions.items()]

    async def snapshot(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.frames.get(params["chatId"], {"reset": []})

    async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "SteerQueuedMessageNow":
            rows = self.frozen.get(params["chatId"], [])
            if not any(r == params["id"] for r, _ in rows):
                return {"sent": False}
            self._thaw(params["chatId"])
            return {"sent": True}
        return {}  # the sidebar section

    def finish(self, chat_id: str, *, text: str = "", error: str = "", status: str = "completed") -> None:
        """The chat's turn ends (a later finishedAt each time), with what it said."""
        at = f"2020-01-01T00:{next(self._t) // 60:02d}:{next(self._t) % 60:02d}Z"
        self.sessions[chat_id] = {"status": "idle", "lastTurnOutcome": {"finishedAt": at, "status": status}}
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
    hook_state = coverage.state_path(tmp_cfg.var_dir, TID)
    hook_state.parent.mkdir(parents=True, exist_ok=True)
    hook_state.write_text(json.dumps({"scout_ended": True, "counted_stops": 2}))  # left by an earlier run
    tick(orch)
    assert store.get_target(TID)["status"] == "scouting" and shared.is_dir()
    assert store.commit_shas(TID) == {"": _git(src, "rev-parse", "HEAD")}  # what this run hunts
    assert not hook_state.exists()  # this scout's stops are counted afresh
    for role in ("prover", "checker", "tiebreaker"):  # Daemon binds them before any candidate fills them
        assert work_path(tmp_cfg, TID, role).is_dir(), role
        assert (notes_path(tmp_cfg, TID, role) / "scratch").is_dir(), role

    lead = live(store, "scout_lead")
    ws = daemon.chat_of(store, lead)
    tools = ws["launch_options"]["restrictToolIds"]
    assert "spawn-agent" in tools and "task-cli" not in tools  # subagents are workstream agents
    ds = ws["launch_options"]["droidSession"]
    assert ds["hbStopHook"]["command"].endswith(f"coverage-hook --target {TID}")
    # Daemon's environment has no Hackbot settings: the hook is told which store and folders this run uses.
    for k, v in (("HACKBOT_DATA_DIR", tmp_cfg.data_dir), ("HACKBOT_VAR_DIR", tmp_cfg.var_dir), ("HACKBOT_WORK_DIR", tmp_cfg.work_dir)):
        assert f"{k}={v}" in ds["hbStopHook"]["command"]
    assert ds["hbSandbox"]["readOnlyRoots"] == [str(src)] and ds["hbSandbox"]["writableRoots"] == [str(shared)]
    assert ws["extra_model_options"]["workstreamAgentModel"] == tmp_cfg.scout_sub[1]
    assert ws["cwd"] == str(src) and lead["session_id"] == f"sess-{lead['chat_id']}"

    prover = live(store, "prover")
    pc = daemon.chat_of(store, prover)
    assert pc["droid_session"]["sandboxProfile"] == "hackbot-airgap" and pc["cwd"] == str(notes_path(tmp_cfg, TID, "prover"))
    assert hash_cap_token(pc["droid_session"]["hbCapToken"]) == prover["cap_token_hash"]
    psb = pc["droid_session"]["hbSandbox"]
    assert psb["writableRoots"] == [str(work_path(tmp_cfg, TID, "prover")), str(notes_path(tmp_cfg, TID, "prover"))]
    assert psb["readOnlyRoots"] == [str(src), str(shared)]  # agent 2 reads the scout's notes

    checker = live(store, "checker")
    cc = daemon.chat_of(store, checker)
    assert (cc["harness"], cc["model"]) == tmp_cfg.checker == ("acp.daemon-droid", "custom:claude-plan-opus-4-8")
    assert cc["droid_session"]["sandboxProfile"] == "hackbot-airgap" and cc["cwd"] == str(notes_path(tmp_cfg, TID, "checker"))
    csb = cc["droid_session"]["hbSandbox"]
    assert csb["writableRoots"] == [str(work_path(tmp_cfg, TID, "checker")), str(notes_path(tmp_cfg, TID, "checker"))]
    assert csb["readOnlyRoots"] == [str(src)]  # not agent 2's notes, not the scout's
    assert str(shared) not in cc["prompt"] and str(notes_path(tmp_cfg, TID, "checker")) in cc["prompt"]

    for chat in (ws["prompt"], pc["prompt"], cc["prompt"]):
        assert "Pointer Envelope" in chat
        for hole in ("<target path>", "<shared folder>", "<work path>", "<notes folder>", "<target brief>", "<On a rerun"):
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


def test_both_prove_agent_3_drafts_agent_4_on_the_host_files_then_the_run_ends(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, _ = world
    gw = GatewayHandler(store, config=tmp_cfg)
    view = "transfer at src/lib.rs:1 has no owner check and the shipped commit is the one tested."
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
    proof = dict(change_set_dir=str(out), exploit_cmd="cargo test --test exploit", control_cmd="cargo test --test control",
                 severity="high", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", cwe="CWE-862")
    record_verdict(store, store.get_run(prover["run_id"]), cid, "proved", "drained", **proof)
    tick(orch)
    cwork = work_path(tmp_cfg, TID, "checker")
    assert f"hb prior {cid}" in daemon.chat_of(store, checker)["messages"][0]
    assert not (cwork / "tests" / "exploit.rs").exists()  # blind first: no earlier proof yet
    got = gw._op_prior(dict(store.get_run(checker["run_id"])), {"cand_id": cid, "stance": "real", "severity": "high", "view": view})
    assert got["ok"] and "Agent 2's change set is now applied" in got["applied"]
    assert (cwork / "tests" / "exploit.rs").is_file()

    # Both proved: agent 3's report is a draft, and agent 4 starts, on Antigravity on the host.
    record_verdict(store, store.get_run(checker["run_id"]), cid, "proved", "reran it", report=("Draft", "# Draft\nbody\n"), **proof)
    assert store.report_for(cid) is None and store.get_candidate(cid)["status"] == "tiebreak"
    tick(orch)
    tb = live(store, "tiebreaker")
    tc = daemon.chat_of(store, tb)
    assert (tc["harness"], tc["model"]) == tmp_cfg.tiebreaker == ("agy", "gemini-4-neon-high")
    assert tc["access"] == "full-access" and tc["droid_session"] is None
    token_file = work_path(tmp_cfg, TID, "tiebreaker").parent / ".hb-token"
    assert tc["cwd"] == str(token_file.parent) and stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert hash_cap_token(token_file.read_text()) == tb["cap_token_hash"]
    assert '<skill name="bb-check">' in tc["prompt"] and "unconfined on the Operator's machine" in tc["prompt"]
    daemon.finish(tb["chat_id"])
    tick(orch)
    twork = work_path(tmp_cfg, TID, "tiebreaker")
    assert f"hb prior {cid}" in tc["messages"][0] and not (twork / "tests" / "exploit.rs").exists()
    got = gw._op_prior(dict(store.get_run(tb["run_id"])), {"cand_id": cid, "stance": "real", "severity": "medium", "view": view})
    assert "Agent 3's change set is now applied" in got["applied"] and (twork / "tests" / "exploit.rs").is_file()
    assert got["candidate"]["agent_3_draft_report"]["markdown"] == "# Draft\nbody\n"
    draft = notes_path(tmp_cfg, TID, "tiebreaker") / f"report-{cid}.md"
    assert draft.read_text() == "# Draft\nbody\n" and str(draft) in got["draft"]
    assert str(shared) not in tc["prompt"] and str(draft.parent) in tc["prompt"]
    assert [s["agent"] for s in got["candidate"]["history"] if "verdict" in s] == ["agent 2", "agent 3"]

    record_verdict(store, store.get_run(tb["run_id"]), cid, "proved", "reran it; it is Medium", report=("Owner check missing", "# Final\nbody\n"),
                   filing=("approve", None), **{**proof, "severity": "medium", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"})
    rep = store.report_for(cid)
    assert (rep["written_by"], rep["neon_verdict"], rep["polished_markdown"]) == ("tiebreaker", "SUBMIT_APPROVED", "# Final\nbody")
    tick(orch)
    assert not [c for c in daemon.chats.values() if "final look" in (c.get("title") or "")]  # no separate final look

    store.set_scout_ended(TID, {"unread": []})
    tick(orch)
    assert store.get_target(TID)["status"] == "done"
    assert all(r["status"] != "running" for r in store.list_runs(target_id=TID))
    assert not work_path(tmp_cfg, TID, "tiebreaker").parent.exists()  # with agent 4's token


def test_a_failed_turn_pauses_the_target_until_try_again(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, told = world
    orch.follow_hq = True
    hq.write_settings(tmp_cfg, paused=False, hunting=[TID])
    tick(orch)
    cid = add_candidate(store)
    prover = live(store, "prover")
    daemon.finish(prover["chat_id"])
    tick(orch)
    daemon.finish(prover["chat_id"], error="401: invalid api key")
    tick(orch)
    assert store.get_target(TID)["status"] == "paused" and any("paused" in t for t, _ in told)
    assert len(daemon.chat_of(store, prover)["messages"]) == 1  # no nudge, no new model

    hq.write_settings(tmp_cfg, retry=1)
    tick(orch)
    assert store.get_target(TID)["status"] == "scouting"
    assert f"Continue with candidate {cid}" in daemon.chat_of(store, prover)["messages"][-1]


def test_an_interrupt_from_outside_hackbot_pauses_the_target_and_says_so(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, told = world
    orch.follow_hq = True
    hq.write_settings(tmp_cfg, paused=False, hunting=[TID])
    tick(orch)
    add_candidate(store)
    prover = live(store, "prover")
    daemon.finish(prover["chat_id"])
    tick(orch)
    daemon.finish(prover["chat_id"], status="interrupted")
    tick(orch)
    assert store.get_target(TID)["status"] == "paused"
    assert orch.paused_why[TID] == "agent 2's turn was interrupted outside Hackbot"


def test_an_agent_that_asks_is_stopped_told_to_go_on_and_keeps_getting_messages(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, told = world
    tick(orch)
    cid = add_candidate(store)
    chat = live(store, "prover")["chat_id"]
    daemon.finish(chat)
    tick(orch)
    msgs = daemon.chats[chat]["messages"]
    assert len(msgs) == 1

    daemon.sessions[chat] = {**daemon.sessions[chat], "status": "awaitingInput", "pendingInput": {"kind": "permission"}}
    tick(orch)
    cmds = daemon.chats[chat]["commands"]
    assert [c["kind"] for c in cmds] == ["interrupt", "steer"] and cmds[1]["prompt"] == NUDGE_UNATTENDED
    daemon.finish(chat, status="interrupted")  # Daemon's list shows the stopped turn: Hackbot stopped it, no failure
    tick(orch)
    assert store.get_target(TID)["status"] == "scouting" and len(msgs) == 1

    daemon.finish(chat)  # the next turn ends without a verdict: the nudge still gets through
    tick(orch)
    assert len(msgs) == 2 and f"You still hold candidate {cid}" in msgs[1]


def test_messages_survive_a_dropped_send_a_frozen_queue_and_a_restart(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, told = world
    tick(orch)
    cid = add_candidate(store)
    chat = live(store, "prover")["chat_id"]
    msgs = daemon.chats[chat]["messages"]
    daemon.fail_sends = 1
    daemon.finish(chat)
    tick(orch)
    assert msgs == [] and store.get_candidate(cid)["status"] == "proving"
    tick(orch)
    assert len(msgs) == 1 and f"Candidate {cid}" in msgs[0]  # sent again, not lost

    # Daemon froze the chat's queue (a restart that recovered rows): once the agent sits idle on it, it goes out.
    orch.cfg = dataclasses.replace(orch.cfg, stall_timeout_seconds=0)
    daemon.frozen[chat] = []
    daemon.finish(chat)
    tick(orch)
    assert len(msgs) == 1
    tick(orch)
    assert len(msgs) == 2 and f"You still hold candidate {cid}" in msgs[1]

    # Hackbot stopped between storing agent 4's run and starting its session.
    orphan = orch.new_run(TID, "tiebreaker")
    again = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[TID], notifier=lambda t, d: told.append((t, d)))
    tick(again)
    assert store.get_run(orphan["run_id"])["status"] == "errored" and store.get_target(TID)["status"] == "paused"
    again.resume()
    assert store.get_target(TID)["status"] == "scouting" and live(store, "tiebreaker") is None


def test_a_stuck_agent_4_pauses_the_target_and_is_never_swapped_for_another_model(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, told = world
    tick(orch)
    cid = add_candidate(store)
    store.set_candidate_status(cid, "tiebreak")
    tick(orch)
    tb = live(store, "tiebreaker")
    daemon.finish(tb["chat_id"])
    tick(orch)
    msgs = daemon.chat_of(store, tb)["messages"]
    assert f"Candidate {cid}" in msgs[0]
    daemon.finish(tb["chat_id"])
    tick(orch)
    assert f"You still hold candidate {cid}" in msgs[1]
    daemon.finish(tb["chat_id"])  # twice without a verdict
    tick(orch)
    assert store.get_run(tb["run_id"])["status"] == "rotated" and live(store, "tiebreaker") is None
    assert store.get_target(TID)["status"] == "paused" and "agent 4" in orch.paused_why[TID]
    assert not [r for r in store.list_runs(target_id=TID, role="tiebreaker") if r["model_id"] != tmp_cfg.tiebreaker[1]]
    assert store.get_candidate(cid)["status"] == "tiebreak"

    orch.resume()
    tick(orch)
    again = live(store, "tiebreaker")
    assert again is not None and again["run_id"] != tb["run_id"] and again["model_id"] == tmp_cfg.tiebreaker[1]


def test_hq_abort_run_and_stop_target_drain_interrupt_and_clear_settings(world, tmp_cfg: HackbotConfig) -> None:
    orch, daemon, store, src, shared, told = world
    orch.follow_hq = True
    hq.set_paused(tmp_cfg, False)
    hq.set_hunting(store, tmp_cfg, TID, True)
    tick(orch)

    cid = add_candidate(store)
    prover = live(store, "prover")
    daemon.finish(prover["chat_id"])
    tick(orch)
    assert store.get_candidate(cid)["status"] == "proving"
    assert store.get_run(prover["run_id"])["current_cand_id"] == cid

    # Abort the busy prover run via HQ settings
    hq.abort_run(store, tmp_cfg, str(prover["run_id"]))
    tick(orch)
    aborted = store.get_run(prover["run_id"])
    assert aborted["status"] == "aborted" and aborted["ended_at"] is not None
    assert aborted["current_cand_id"] is None
    assert store.get_candidate(cid)["status"] == "queued"
    assert any(c["kind"] == "interrupt" for c in daemon.chats[str(prover["chat_id"])]["commands"])
    assert hq.read_settings(tmp_cfg)["abort_runs"] == []

    # Attach a fake web proxy and stop the entire target via HQ settings
    proxy_stopped = {"called": False}

    class _DummyProxy:
        async def stop(self) -> None:
            proxy_stopped["called"] = True

    orch._web_proxies[TID] = _DummyProxy()
    hq.stop_target(store, tmp_cfg, TID)
    tick(orch)

    assert proxy_stopped["called"] is True and TID not in orch._web_proxies
    assert store.get_target(TID)["status"] == "paused"
    assert orch.paused_why[TID] == "Stopped by operator"
    assert store.list_runs(target_id=TID, status="running") == []
    assert hq.read_settings(tmp_cfg)["stop_targets"] == []


def test_sync_runs_records_context_tokens_and_enforces_time_and_token_budgets(world, tmp_cfg: HackbotConfig) -> None:
    from hackbot.core.util import utc_now_iso

    orch, daemon, store, src, shared, told = world
    tick(orch)
    prover = live(store, "prover")
    rid = str(prover["run_id"])
    store.set_run_session(rid, session_id="sess-prover-tok")

    # Write Droid session .settings.json with token telemetry
    slug = str(notes_path(tmp_cfg, TID, "prover")).replace("/", "-")
    sdir = tmp_cfg.droid_sessions_dir / slug
    sdir.mkdir(parents=True, exist_ok=True)
    sf = sdir / "sess-prover-tok.settings.json"
    sf.write_text(json.dumps({"lastCallTokenUsage": {"inputTokens": 12000, "cacheReadTokens": 3000}}), encoding="utf-8")

    tick(orch)
    assert store.get_run(rid)["context_tokens"] == 15000

    # Missing .settings.json preserves last known context_tokens without failing sync_runs
    sf.unlink()
    tick(orch)
    assert store.get_run(rid)["context_tokens"] == 15000
    assert store.get_run(rid)["status"] == "running"

    # Enforcing max_tokens_per_run terminates the run as budget_exceeded and notifies Discord
    orch.cfg = dataclasses.replace(orch.cfg, max_tokens_per_run=10000)
    tick(orch)
    ended = store.get_run(rid)
    assert ended["status"] == "budget_exceeded" and ended["ended_at"] is not None
    assert any(c["kind"] == "interrupt" for c in daemon.chats[str(prover["chat_id"])]["commands"])
    assert store.get_target(TID)["status"] == "paused"
    assert "token budget" in orch.paused_why[TID]
    assert any("token budget" in str(d.get("why", "")) for _, d in told)

    # Now verify wall-clock budget expiration releases current_cand_id and terminates the run
    orch.cfg = dataclasses.replace(orch.cfg, max_tokens_per_run=0, max_hunt_minutes=10)
    store.set_target_status(TID, "scouting")
    checker = live(store, "checker")
    cid = add_candidate(store)
    store.set_candidate_status(cid, "checking")
    store.set_current_cand(str(checker["run_id"]), cid)
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (utc_now_iso(offset_seconds=-900), str(checker["run_id"])))
    store.conn.commit()
    told.clear()

    tick(orch)
    chk_after = store.get_run(str(checker["run_id"]))
    assert chk_after["status"] == "budget_exceeded" and chk_after["ended_at"] is not None
    assert chk_after["current_cand_id"] is None
    assert store.get_candidate(cid)["status"] == "queued"
    assert any(c["kind"] == "interrupt" for c in daemon.chats[str(checker["chat_id"])]["commands"])
    assert store.get_target(TID)["status"] == "paused"
    assert "time budget" in orch.paused_why[TID]
    assert any("time budget" in str(d.get("why", "")) for _, d in told)


def test_sync_runs_subtracts_target_lockouts_and_gives_frontier_roles_grace_checkpoint(world, tmp_cfg: HackbotConfig) -> None:
    from hackbot.core.util import parse_iso_ts, utc_now_iso
    from hackbot.runtime.orchestrator import BUDGET_GRACE_PROMPT, BUDGET_GRACE_SECONDS

    orch, daemon, store, src, shared, told = world
    orch.cfg = dataclasses.replace(orch.cfg, max_tokens_per_run=0, max_hunt_minutes=10)
    tick(orch)

    # 1. A run started 15m ago with a 12m WAF lockout has only 3m active elapsed -> NOT budget_exceeded
    prover = live(store, "prover")
    prid = str(prover["run_id"])
    started_iso = utc_now_iso(offset_seconds=-900)
    started_ep = parse_iso_ts(started_iso).timestamp()
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (started_iso, prid))
    store.conn.commit()
    store.set_waf_freeze("api.example.com", started_ep + 780.0, target_id=TID, status=429, source="proxy", started_at_epoch=started_ep + 60.0)

    tick(orch)
    assert store.get_run(prid)["status"] == "running"

    # 2. Active FRONTIER_LOCKED_ROLES (tiebreaker/verifier/chainer/final_gate) hitting wall budget
    #    receive a clean grace checkpoint steer instead of immediate hard-kill, and only terminate after grace expires.
    store.conn.execute("DELETE FROM target_lockouts WHERE target_id=?", (TID,))
    store.conn.commit()
    # Keep prover fresh so only tiebreaker hits wall budget
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (utc_now_iso(), prid))
    store.conn.execute("UPDATE runs SET started_at=? WHERE target_id=? AND role!='tiebreaker'", (utc_now_iso(), TID))
    store.conn.commit()

    tb_run = orch.new_run(TID, "tiebreaker")
    asyncio.run(orch.flush())
    tb_id = str(tb_run["run_id"])
    tb_chat = str(store.get_run(tb_id)["chat_id"])
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (utc_now_iso(offset_seconds=-900), tb_id))
    store.conn.commit()

    tick(orch)
    assert store.get_run(tb_id)["status"] == "running"
    steers = [c for c in daemon.chats[tb_chat]["commands"] if c["kind"] == "steer" and BUDGET_GRACE_PROMPT in str(c.get("prompt", ""))]
    assert len(steers) == 1
    assert not any(c["kind"] == "interrupt" for c in daemon.chats[tb_chat]["commands"])

    # Still running within grace window (no duplicate steer)
    tick(orch)
    assert store.get_run(tb_id)["status"] == "running"
    steers2 = [c for c in daemon.chats[tb_chat]["commands"] if c["kind"] == "steer" and BUDGET_GRACE_PROMPT in str(c.get("prompt", ""))]
    assert len(steers2) == 1

    # Once grace window expires, terminate cleanly as budget_exceeded
    orch._budget_grace_sent[tb_id] -= BUDGET_GRACE_SECONDS + 5.0
    tick(orch)
    tb_after = store.get_run(tb_id)
    assert tb_after["status"] == "budget_exceeded" and tb_after["ended_at"] is not None
    assert any(c["kind"] == "interrupt" for c in daemon.chats[tb_chat]["commands"])

    assert store.get_target(TID)["status"] == "paused"
    assert "time budget" in orch.paused_why[TID]
    assert any("time budget" in str(d.get("why", "")) for _, d in told)

