"""The gateway's v7 ops (spec §3.2–3.8) through the real handler: roles, candidates and feedback, `proved` checks
against real `hb build` records and a real work folder, asking the scout, and builds lost with their connection."""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path

import pytest

from hackbot import buildrunner, hbops, workcopy
from hackbot.config import HackbotConfig
from hackbot.gateway import GatewayHandler
from hackbot.models import Run
from hackbot.store import HuntStore
from hackbot.util import hash_cap_token, new_ulid, utc_now_iso
from tests.conftest import make_program, make_target

TID = "tgt_v7"
GIB = 1 << 30


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def _run(store: HuntStore, role: str, token: str) -> str:
    now = utc_now_iso()
    rid = new_ulid("run_")
    store.insert_run(
        Run(
            run_id=rid,
            target_id=TID,
            role=role,
            harness="acp.daemon-droid",
            model_id=f"model-{role}",
            model_family="x",
            script_mode="off",
            last_progress_at=now,
            started_at=now,
            session_id=f"sess-{role}",
            session_title=role,
            cap_token_hash=hash_cap_token(token),
        )
    )
    return rid


class FakeWatch:
    def __init__(self, scope: Path) -> None:
        self.scope = scope

    def start(self) -> "FakeWatch":
        return self

    def current_bytes(self) -> int:
        return 100 << 20

    def close(self) -> buildrunner.ScopeStats:
        return buildrunner.ScopeStats(300 << 20, 0, None, 0, 0, None, True, 0.0)


@pytest.fixture()
def env(tmp_cfg: HackbotConfig, store: HuntStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = tmp_path / "src"
    (src / "src").mkdir(parents=True)
    (src / "src" / "lib.rs").write_text("pub fn transfer(a: u64) -> u64 { a }\n")
    (src / "Cargo.toml").write_text('[package]\nname = "t"\nversion = "0.1.0"\n')
    _git(src, "init", "-q")
    _git(src, "add", ".")
    _git(src, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    sha = _git(src, "rev-parse", "HEAD")
    shared = tmp_path / "shared"
    shared.mkdir()
    store.upsert_program(make_program())
    store.upsert_target(
        make_target(TID, status="scouting", source_path=str(src), shared_folder=str(shared), commit_shas_json=json.dumps({"": sha}))
    )
    handler = GatewayHandler(store, config=tmp_cfg)
    handler.admission = buildrunner.BuildAdmission(
        buildrunner.ProfileStore(tmp_cfg.var_dir / "build-profiles.json"), mem_available=lambda: 16 * GIB
    )
    monkeypatch.setattr(buildrunner, "peer_pid", lambda sock: 4242)
    monkeypatch.setattr(buildrunner, "scope_of", lambda pid: tmp_path / "hackbot-builds.slice" / "run-x.scope")
    monkeypatch.setattr(buildrunner.ScopeWatch, "open", classmethod(lambda cls, scope: FakeWatch(scope)))

    async def no_limits(scope, mem, swap):
        return "fake"

    monkeypatch.setattr(buildrunner, "set_scope_limits_async", no_limits)
    runs = {role: _run(store, role, f"tok-{role}") for role in ("scout_lead", "prover", "checker")}
    work = handler.work_path(TID, "prover")
    work.mkdir(parents=True)
    workcopy.refresh(src, work, work_root=tmp_cfg.work_dir)
    return handler, store, runs, work, shared


def call(handler: GatewayHandler, role: str, op: str, **kw):
    return handler.handle_rpc({"op": op, "token": f"tok-{role}", **kw})


def build(handler: GatewayHandler, role: str, cwd: Path, argv: list[str], exit_code: int, *, keep_open: bool = False, stdout: str = "ran"):
    conn: dict = {"socket": object()}

    async def go():
        got = await handler.handle_rpc_async({"op": "build_acquire", "token": f"tok-{role}", "argv": argv, "cwd": str(cwd)}, conn)
        if not got["ok"] or keep_open:
            return got
        return await handler.handle_rpc_async(
            {"op": "build_release", "token": f"tok-{role}", "exit_code": exit_code, "stdout": stdout, "stderr": ""}, conn
        )

    return asyncio.run(go()), conn


ADD = dict(action="add", title="transfer skips owner check", locations=["src/lib.rs:1"], version="0.1.0", story="anyone moves funds")


def test_roles_candidates_and_feedback(env) -> None:
    handler, store, runs, work, _ = env
    # A scout subagent carries the lead's token; Daemon's session id decides who it is.
    got = call(handler, "scout_lead", "candidate", **ADD, session_id="sess-sub1", session_title="MiMo sub 1")
    assert got["ok"] and got["feedback"] == []
    cand = store.get_candidate(got["cand_id"])
    assert cand["reporter_title"] == "MiMo sub 1"
    assert store.get_run(cand["reporter_run_id"])["parent_run_id"] == runs["scout_lead"]

    assert "only scouts" in call(handler, "prover", "candidate", **ADD)["error"]
    assert "isn't open" in call(handler, "scout_lead", "verdict", cand_id=got["cand_id"], verdict="drop")["error"]
    assert "isn't open" in call(handler, "prover", "answer", ask_id="x", answer="y")["error"]
    assert "isn't open" in call(handler, "prover", "sandbox_spec")["error"]
    assert "missing --story" in call(handler, "scout_lead", "candidate", **{**ADD, "story": ""})["error"]

    store.set_candidate_status(got["cand_id"], "proving")
    store.set_current_cand(runs["prover"], got["cand_id"])
    bad = call(handler, "prover", "verdict", cand_id=got["cand_id"], verdict="drop", rule="not-reachable", reason="x")
    assert "needs --rule bar|" in bad["error"]
    done = call(handler, "prover", "verdict", cand_id=got["cand_id"], verdict="drop", rule="guard-holds", reason="guarded by a modifier")
    assert done["ok"], done
    # The subagent hears about its own candidate on its next add; the lead doesn't.
    nxt = call(handler, "scout_lead", "candidate", **{**ADD, "locations": ["src/lib.rs:9"]}, session_id="sess-sub1")
    assert len(nxt["feedback"]) == 1 and "dropped by agent 2 (guard-holds)" in nxt["feedback"][0]
    assert call(handler, "scout_lead", "candidate", **{**ADD, "locations": ["src/lib.rs:20"]})["feedback"] == []

    # Two verdicts within one second both reach the scout.
    def drop(c: int) -> None:
        store.set_candidate_status(c, "proving")
        store.set_current_cand(runs["prover"], c)
        assert call(handler, "prover", "verdict", cand_id=c, verdict="drop", rule="intended", reason="documented")["ok"]

    drop(nxt["cand_id"])
    third = call(handler, "scout_lead", "candidate", **{**ADD, "locations": ["src/lib.rs:30"]}, session_id="sess-sub1")
    assert len(third["feedback"]) == 1
    drop(third["cand_id"])
    assert len(call(handler, "scout_lead", "candidate", **{**ADD, "locations": ["src/lib.rs:40"]}, session_id="sess-sub1")["feedback"]) == 1

    shown = call(handler, "prover", "candidate", action="show", cand_id=got["cand_id"])["candidate"]
    assert shown["verdicts"][0]["agent"] == "agent 2" and shown["story"] == "anyone moves funds"


def test_proved_needs_passing_builds_of_the_current_test_only_change(env) -> None:
    handler, store, runs, work, _ = env
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    proved = dict(cand_id=cid, verdict="proved", reason="drained", severity="high", cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", cwe="CWE-862",
                  exploit="cargo test --test exploit", control="cargo test --test control")

    assert "hold no candidate" in build(handler, "prover", work, ["cargo", "test"], 0)[0]["error"]
    store.set_candidate_status(cid, "proving")
    store.set_current_cand(runs["prover"], cid)
    assert "inside your work folder" in build(handler, "prover", work.parent.parent, ["cargo", "test"], 0)[0]["error"]

    (work / "tests").mkdir()
    (work / "tests" / "exploit.rs").write_text("#[test] fn exploit() {}\n")
    assert "--cvss: missing" in call(handler, "prover", "verdict", **{**proved, "cvss": "CVSS:3.1/AV:N"})["error"]
    assert "9.1 (critical), not high" in call(handler, "prover", "verdict", **{**proved, "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"})["error"]
    assert "no `hb build` run" in call(handler, "prover", "verdict", **proved)["error"]
    build(handler, "prover", work, ["cargo", "test", "--test", "exploit"], 0, stdout="running 0 tests\ntest result: ok. 0 passed; 0 failed")
    build(handler, "prover", work, ["cargo", "test", "--test", "control"], 0)
    assert "ran no tests" in call(handler, "prover", "verdict", **proved)["error"]
    assert build(handler, "prover", work, ["cargo", "test", "--test", "exploit"], 0)[0]["ok"]
    assert build(handler, "prover", work, ["cargo", "test", "--test", "control"], 101)[0]["ok"]
    refused = call(handler, "prover", "verdict", **proved)
    assert "exited 101" in refused["error"] and "(cd .) cargo test --test exploit" in refused["recent_passing_builds"]

    build(handler, "prover", work, ["cargo", "test", "--test", "control"], 0)
    (work / "tests" / "exploit.rs").write_text("#[test] fn exploit() { assert!(true) }\n")
    assert "changed after" in call(handler, "prover", "verdict", **proved)["error"]

    # Product code changed: the builds pass and match, but only tests may change.
    (work / "src" / "lib.rs").write_text("pub fn transfer(a: u64) -> u64 { a + 1 }\n")
    build(handler, "prover", work, ["cargo", "test", "--test", "exploit"], 0)
    build(handler, "prover", work, ["cargo", "test", "--test", "control"], 0)
    assert "only tests may change" in call(handler, "prover", "verdict", **proved)["error"]

    (work / "src" / "lib.rs").write_text("pub fn transfer(a: u64) -> u64 { a }\n")
    build(handler, "prover", work, ["cargo", "test", "--test", "exploit"], 0)
    build(handler, "prover", work, ["cargo", "test", "--test", "control"], 0)
    # A replacement agent 2 can't cite the builds of the session it replaced.
    successor = _run(store, "prover", "tok-prover-2")
    store.set_current_cand(successor, cid)
    cited = handler.handle_rpc({"op": "verdict", "token": "tok-prover-2", **proved})
    assert "no `hb build` run" in cited["error"], cited
    store.set_current_cand(successor, None)
    same = {**proved, "control": "cd . && hb build -- cargo test --test exploit"}
    assert "same command" in call(handler, "prover", "verdict", **same)["error"]
    ok = call(handler, "prover", "verdict", **proved)
    assert ok["ok"], ok
    v = store.latest_verdict(cid, "prover")
    assert v["exploit_cmd"] == "cargo test --test exploit" and v["severity"] == "high"
    patches = workcopy.load_patches(v["change_set_dir"])
    assert patches and Path(v["exploit_output_path"]).read_text().startswith("$ (cd .) cargo test --test exploit")
    assert store.get_candidate(cid)["status"] == "checking"


def test_a_running_build_is_progress_and_one_lost_with_its_connection_is_recorded_killed(env, monkeypatch: pytest.MonkeyPatch) -> None:
    handler, store, runs, work, _ = env
    monkeypatch.setattr(hbops, "BUILD_BEAT_S", 0.01)
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    store.set_candidate_status(cid, "proving")
    store.set_current_cand(runs["prover"], cid)
    conn: dict = {"socket": object()}

    async def long_build():
        got = await handler.handle_rpc_async({"op": "build_acquire", "token": "tok-prover", "argv": ["cargo", "build"], "cwd": str(work)}, conn)
        assert got["ok"] and handler.admission.running
        store.conn.execute("UPDATE runs SET last_progress_at='2000-01-01T00:00:00Z' WHERE run_id=?", (runs["prover"],))
        await asyncio.sleep(0.1)
        assert store.get_run(runs["prover"])["last_progress_at"] > "2001"  # the build counts as progress
        handler.connection_closed(conn)
        stamp = store.get_run(runs["prover"])["last_progress_at"]
        await asyncio.sleep(0.05)
        return stamp

    stamp = asyncio.run(long_build())
    assert store.get_run(runs["prover"])["last_progress_at"] == stamp  # and stops counting when it ends
    assert not handler.admission.running
    rec = [json.loads(x) for x in (store.candidate_dir(cid) / "builds.jsonl").read_text().splitlines()]
    assert rec[-1]["exit_code"] == -1 and rec[-1]["command"] == "cargo build"


def test_ask_waits_for_the_answer_and_not_after_the_scout_ends(env, monkeypatch: pytest.MonkeyPatch) -> None:
    handler, store, runs, work, _ = env
    monkeypatch.setattr(hbops, "ASK_POLL_S", 0.01)
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]

    async def ask_and_answer():
        asking = asyncio.create_task(handler.handle_rpc_async({"op": "ask", "token": "tok-checker", "cand_id": cid, "question": "which caller?"}))
        for _ in range(200):
            await asyncio.sleep(0.01)
            row = store.conn.execute("SELECT ask_id FROM asks WHERE status='open'").fetchone()
            if row:
                break
        assert call(handler, "scout_lead", "answer", ask_id=row["ask_id"], answer="the router")["ok"]
        return await asking

    assert asyncio.run(ask_and_answer())["answer"] == "the router"
    store.set_scout_ended(TID, [])
    t0 = asyncio.run(handler.handle_rpc_async({"op": "ask", "token": "tok-checker", "cand_id": cid, "question": "again?"}))
    assert t0["answer"] is None and "scout has finished" in t0["message"]


def test_host_agents_sandbox_spec_and_scope(env) -> None:
    handler, store, runs, work, shared = env
    _run(store, "tiebreaker", "tok-tiebreaker")
    for role in ("checker", "tiebreaker"):
        spec = call(handler, role, "sandbox_spec")["hbSandbox"]
        assert spec["cgroupSlice"] == "hackbot-builds.slice"
        assert str(handler.work_path(TID, role)) in spec["writableRoots"] and str(shared) in spec["writableRoots"]
        assert spec["cargoTargetDir"].endswith(f"/targets/{role}")
    scope = call(handler, "prover", "scope")
    assert scope["ok"] and scope["program"] == "acme" and scope["reporting_bar"]


def test_agents_3_and_4_read_for_themselves_then_see_the_whole_history(env) -> None:
    handler, store, runs, work, shared = env
    runs["tiebreaker"] = _run(store, "tiebreaker", "tok-tiebreaker")
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    store.set_candidate_status(cid, "proving")
    store.set_current_cand(runs["prover"], cid)
    assert call(handler, "prover", "verdict", cand_id=cid, verdict="drop", rule="guard-holds", reason="the modifier at lib.rs:1 stops it")["ok"]
    ask = store.add_ask(cand_id=cid, from_run_id=runs["checker"], question="which caller?")
    store.answer_ask(ask, "the router")

    # Agent 3, blind: no verdict on the candidate it is waiting for, in show or in list.
    store.set_current_cand(runs["checker"], cid)
    shown = call(handler, "checker", "candidate", action="show", cand_id=cid)["candidate"]
    assert "hb prior" in shown["earlier_work"] and "verdicts" not in shown and "history" not in shown
    listed = [c for c in call(handler, "checker", "candidate", action="list")["candidates"] if c["cand_id"] == cid]
    assert "verdicts" not in listed[0]
    assert "hb prior" in call(handler, "checker", "verdict", cand_id=cid, verdict="drop", rule="guard-holds", reason="x")["error"]
    assert "--stance" in call(handler, "checker", "prior", cand_id=cid, stance="maybe", severity="low", view="x" * 50)["error"]
    assert "--view" in call(handler, "checker", "prior", cand_id=cid, stance="drop", severity="none", view="looks fine")["error"]
    view = "The modifier at src/lib.rs:1 checks the owner on every path into transfer, so nobody else reaches it."
    got = call(handler, "checker", "prior", cand_id=cid, stance="drop", severity="none", view=view)
    assert got["ok"] and "No earlier agent proved it" in got["applied"]
    steps = got["candidate"]["history"]
    a2 = next(s for s in steps if s.get("verdict"))
    assert (a2["agent"], a2["model"], a2["rule"]) == ("agent 2", "model-prover", "guard-holds")
    assert any(s.get("asked_the_scout") == "which caller?" and s["answer"] == "the router" for s in steps)
    assert call(handler, "checker", "prior", cand_id=cid, stance="real", severity="high", view=view)["ok"]  # once recorded, kept
    assert store.get_prior(cid, runs["checker"])["stance"] == "drop"

    # Agent 3 drops it too: it must say whether for agent 2's reason; "no" sends it to agent 4.
    drop = dict(cand_id=cid, verdict="drop", rule="guard-holds", reason="the owner check holds on every path")
    assert "--same-reason" in call(handler, "checker", "verdict", **drop)["error"]
    assert call(handler, "checker", "verdict", **drop, same_reason="no")["ok"]
    assert store.get_candidate(cid)["status"] == "tiebreak"

    # Agent 4, blind too, then everything in order, agent 3's own reading included.
    store.set_current_cand(runs["tiebreaker"], cid)
    assert "hb prior" in call(handler, "tiebreaker", "candidate", action="show", cand_id=cid)["candidate"]["earlier_work"]
    got = call(handler, "tiebreaker", "prior", cand_id=cid, stance="unsure", severity="low", view=view)
    steps = got["candidate"]["history"]
    assert [s["agent"] for s in steps if "verdict" in s] == ["agent 2", "agent 3"]
    assert next(s for s in steps if "own_reading_first" in s)["own_reading_first"]["stance"] == "drop"
    assert next(s for s in steps if s.get("agent") == "agent 3" and "verdict" in s)["same_reason_as_agent_2"] is False
    assert call(handler, "tiebreaker", "verdict", cand_id=cid, verdict="drop", rule="guard-holds", reason="holds")["ok"]
    assert store.get_candidate(cid)["status"] == "closed"


def test_a_same_reason_drop_closes_without_agent_4(env) -> None:
    handler, store, runs, work, _ = env
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    store.set_candidate_status(cid, "proving")
    store.set_current_cand(runs["prover"], cid)
    assert call(handler, "prover", "verdict", cand_id=cid, verdict="drop", rule="fixed", reason="fixed in v0.2")["ok"]
    store.set_current_cand(runs["checker"], cid)
    call(handler, "checker", "prior", cand_id=cid, stance="drop", severity="none", view="The shipped lockfile pins v0.2, which has the fix at lib.rs:1.")
    # The same word but another rule is no agreement.
    assert call(handler, "checker", "verdict", cand_id=cid, verdict="drop", rule="intended", reason="documented", same_reason="yes")["ok"]
    assert store.get_candidate(cid)["status"] == "tiebreak"

    cid2 = call(handler, "scout_lead", "candidate", **{**ADD, "locations": ["src/lib.rs:5"]})["cand_id"]
    store.set_candidate_status(cid2, "proving")
    store.set_current_cand(runs["prover"], cid2)
    assert call(handler, "prover", "verdict", cand_id=cid2, verdict="drop", rule="fixed", reason="fixed in v0.2")["ok"]
    store.set_current_cand(runs["checker"], cid2)
    call(handler, "checker", "prior", cand_id=cid2, stance="drop", severity="none", view="The shipped lockfile pins v0.2, which has the fix at lib.rs:1.")
    assert call(handler, "checker", "verdict", cand_id=cid2, verdict="drop", rule="fixed", reason="v0.2 ships the fix", same_reason="yes")["ok"]
    cand = store.get_candidate(cid2)
    assert (cand["status"], cand["final_by"]) == ("closed", "checker")


@pytest.mark.parametrize(("output", "ran"), [
    ("running 1 test\ntest exploit ... ok\ntest result: ok. 1 passed; 0 failed", True),
    ("running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored", False),
    ("Ran 0 tests in 0.000s\n\nOK", False),
    ("collected 0 items\n\n===== no tests ran in 0.01s =====", False),
    ("===== 3 passed in 0.10s =====", True),
    ("ok  \tgithub.com/x/y\t0.01s [no tests to run]", False),
    ("Ran 2 tests in 0.1s", True),
    ("Suite result: ok. 2 passed; 0 failed; 0 skipped", True),
    ("built-it", None),
])
def test_output_that_shows_no_test_ran_is_told_apart(output: str, ran: bool | None) -> None:
    assert hbops.tests_ran(output) is ran


def _user_systemd_ok() -> bool:
    import shutil

    if not shutil.which("systemd-run"):
        return False
    try:
        return subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.mark.skipif(not _user_systemd_ok(), reason="needs systemd --user and systemd-run")
def test_hb_build_cli_in_a_real_scope_end_to_end(env, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import sys
    import tempfile
    import threading

    from hackbot.gateway import GatewayServer

    handler, store, runs, work, _ = env
    monkeypatch.undo()  # the real peer PID, cgroup scope, memory files and systemctl from here on
    handler.admission = buildrunner.BuildAdmission(buildrunner.ProfileStore(tmp_cfg.var_dir / "build-profiles.json"))
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    store.set_candidate_status(cid, "proving")
    store.set_current_cand(runs["prover"], cid)
    sock = Path(tempfile.mkdtemp(prefix="hb-e2e-", dir="/tmp")) / "hb.sock"
    loop = asyncio.new_event_loop()
    server = GatewayServer(handler, socket_path=sock)
    started = threading.Event()

    def serve() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(server.start())
        started.set()
        loop.run_forever()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert started.wait(10)
    repo = Path(__file__).resolve().parent.parent
    env_vars = {"PATH": "/usr/bin:/bin", "HB_SOCKET": str(sock), "HB_CAP_TOKEN": "tok-prover", "PYTHONPATH": str(repo)}
    env_vars.update({k: os.environ[k] for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS") if k in os.environ})
    hb = [sys.executable, "-m", "hackbot.hb"]
    try:
        scoped = ["systemd-run", "--user", "--scope", "--collect", "--quiet", "--slice=hackbot-builds.slice",
                  "--property=OOMPolicy=continue", "--"]
        res = subprocess.run([*scoped, *hb, "build", "--", "sh", "-c", "echo built-it ${HB_CAP_TOKEN:-no-token}; exit 3"],
                             cwd=work, env=env_vars, capture_output=True, text=True, timeout=120)
        assert res.returncode == 3, res
        assert "hb build: exit 3" in res.stderr
        assert "built-it no-token" in res.stdout  # the target's build code never holds the agent's token
        # Outside a scope under hackbot-builds.slice the gateway refuses.
        outside = subprocess.run([*hb, "build", "--", "true"], cwd=work, env=env_vars, capture_output=True, text=True, timeout=60)
        assert outside.returncode == 1 and "hackbot-builds.slice" in outside.stdout
        listed = subprocess.run([*hb, "candidate", "list"], cwd=work, env=env_vars, capture_output=True, text=True, timeout=60)
        assert json.loads(listed.stdout)["candidates"][0]["cand_id"] == cid
        # Agent 3 on the host has no HB_CAP_TOKEN: hb finds `.hb-token` above where it runs.
        host = work.parent.parent / "checker-home"
        (host / "target" / "src").mkdir(parents=True)
        (host / ".hb-token").write_text("tok-checker\n")
        no_token = {k: v for k, v in env_vars.items() if k != "HB_CAP_TOKEN"}
        shown = subprocess.run([*hb, "scope"], cwd=host / "target" / "src", env=no_token, capture_output=True, text=True, timeout=60)
        assert json.loads(shown.stdout)["ok"], shown.stdout
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)
    rec = [json.loads(x) for x in (store.candidate_dir(cid) / "builds.jsonl").read_text().splitlines()]
    assert len(rec) == 1 and rec[0]["exit_code"] == 3 and rec[0]["command"] == "sh -c 'echo built-it ${HB_CAP_TOKEN:-no-token}; exit 3'"
    assert rec[0]["cwd"] == "." and rec[0]["peak_bytes"] is not None
    assert not handler.admission.running


def test_coverage_hook_blocks_once_then_ends_the_scout(env, tmp_cfg: HackbotConfig, tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    import io
    import os
    import time

    from hackbot import hb

    handler, store, runs, work, _ = env
    src = Path(store.get_target(TID)["source_path"])
    tmp_cfg.droid_sessions_dir = tmp_path / "sessions"
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.setattr(hb, "_load_operator_env", lambda: None)
    slug = tmp_cfg.droid_sessions_dir / "-work"
    slug.mkdir(parents=True)
    lead = slug / "sess-scout_lead.jsonl"
    lib = str(src / "src" / "lib.rs")
    lead.write_text("".join(json.dumps(r) + "\n" for r in [
        {"type": "session_start", "id": "sess-scout_lead", "cwd": str(src)},
        {"type": "message", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "Read", "input": {"file_path": lib}}]}},
        {"type": "message", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "is_error": False, "content": "pub fn transfer(a: u64) -> u64 { a }"}]}},
        {"type": "message", "message": {"role": "assistant", "content": [{"type": "text", "text": "Cargo.toml has no code."}]}},
    ]))
    sub = slug / "sess-sub.jsonl"
    sub.write_text(json.dumps({"type": "session_start", "id": "sess-sub", "cwd": str(src), "callingSessionId": "sess-scout_lead"}) + "\n")

    def stop() -> str:
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "sess-scout_lead", "transcript_path": str(lead)})))
        assert hb.main(["coverage-hook", "--target", TID]) == 0
        return capsys.readouterr().out

    assert stop() == ""  # a subagent is still writing: not a counted stop
    old = time.time() - 3600
    os.utime(sub, (old, old))
    blocked = json.loads(stop())
    assert blocked["decision"] == "block" and "Cargo.toml" in blocked["reason"] and "lib.rs" not in blocked["reason"]
    assert store.get_target(TID)["scout_ended_at"] is None
    assert stop() == ""
    t = store.get_target(TID)
    gaps = json.loads(t["coverage_gaps_json"])
    assert t["scout_ended_at"] and any("Cargo.toml" in u for u in gaps["unread"]) and gaps["reasons"] == "Cargo.toml has no code."
    assert stop() == ""  # after the scout ended, every stop is allowed
