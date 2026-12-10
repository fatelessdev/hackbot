"""The gateway's v7 ops (spec §3.2–3.8) through the real handler: roles, candidates and feedback, `proved` checks
against real `hb build` records and a real work folder, asking the scout, builds that outlive their client, the pinned
toolchain and the seed build."""

from __future__ import annotations

import asyncio
import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from hackbot.surfaces.code import buildjobs
from hackbot.surfaces.code import buildrunner
from hackbot.gateway import ops as hbops
from hackbot.surfaces.code import seeds
from hackbot.surfaces.code import workcopy
from hackbot.core.paths import program_cache_dir
from hackbot.surfaces.code.driver import CodeSurfaceDriver
from hackbot.core.config import HackbotConfig
from hackbot.gateway.server import GatewayHandler
from hackbot.core.models import Run
from hackbot.core.store import HuntStore
from hackbot.core.util import hash_cap_token, new_ulid, utc_now_iso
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


# The command is the build's `FAKE_*` variables: what it prints, when it ends, its exit code. Each run also appends its
# role to a file in its Cargo build folder and in its cache's Go cache, as a stand-in for what it compiled.
FAKE = ('printf "%s" "$FAKE_OUT"; [ -n "$TARGET_DIR" ] && echo "$ROLE" >> "$TARGET_DIR/built-by"; '
        '[ -n "$CACHE_DIR" ] && echo "$ROLE" >> "$CACHE_DIR/gocache/built-by"; '
        'while [ -n "$FAKE_GATE" ] && [ ! -e "$FAKE_GATE" ]; do sleep 0.02; done; exit "${FAKE_CODE:-0}"')


async def fake_launch(job: buildjobs.Job, properties: list[str]) -> asyncio.subprocess.Process:
    env = {"PATH": "/usr/bin:/bin", **job.env, "ROLE": job.role, "TARGET_DIR": str(job.sandbox.get("cargoTargetDir") or ""),
           "CACHE_DIR": str(job.sandbox.get("cacheDir") or "")}
    with job.stdout_path.open("wb") as out, job.stderr_path.open("wb") as err:
        return await asyncio.create_subprocess_exec("sh", "-c", FAKE, cwd=job.cwd, env=env, stdin=asyncio.subprocess.DEVNULL,
                                                    stdout=out, stderr=err)


def fake_env(stdout: str, exit_code: int, gate: Path | None = None) -> dict[str, str]:
    return {"FAKE_OUT": stdout, "FAKE_CODE": str(exit_code), **({"FAKE_GATE": str(gate)} if gate else {})}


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
    handler.build_jobs.launch = fake_launch
    handler.seeds.enabled = False
    runs = {role: _run(store, role, f"tok-{role}") for role in ("scout_lead", "prover", "checker")}
    work = handler.work_path(TID, "prover")
    work.mkdir(parents=True)
    workcopy.refresh(src, work, work_root=tmp_cfg.work_dir)
    return handler, store, runs, work, shared


def call(handler: GatewayHandler, role: str, op: str, **kw):
    return handler.handle_rpc({"op": op, "token": f"tok-{role}", **kw})


async def follow(handler: GatewayHandler, role: str, cwd: Path, argv: list[str], env: dict[str, str]) -> dict:
    """What `hb build` does: start (or reattach), then poll to the end."""
    tok = f"tok-{role}"
    got = await handler.handle_rpc_async({"op": "build_start", "token": tok, "argv": argv, "cwd": str(cwd), "env": env})
    if not got["ok"]:
        return got
    offsets = {"out_off": got["out_off"], "err_off": got["err_off"], "note_off": 0}
    out, notes = b"", []
    while True:
        r = await handler.handle_rpc_async({"op": "build_poll", "token": tok, "job_id": got["job_id"], **offsets})
        if not r["ok"]:
            return r
        out += base64.b64decode(r["out"])
        notes += r["notes"]
        offsets = {k: r[k] for k in offsets}
        if r.get("complete"):
            return {**r, "stdout": out.decode(), "notes": notes, "reattached": got["reattached"]}
        await asyncio.sleep(0.01)


def build(handler: GatewayHandler, role: str, cwd: Path, argv: list[str], exit_code: int,
          stdout: str = "running 1 test\ntest result: ok. 1 passed; 0 failed") -> dict:
    return asyncio.run(follow(handler, role, cwd, argv, fake_env(stdout, exit_code)))


ADD = dict(action="add", title="transfer skips owner check", locations=["src/lib.rs:1"], version="0.1.0", story="anyone moves funds")


def test_roles_candidates_and_feedback(env) -> None:
    handler, store, runs, work, _ = env
    # A scout subagent carries the lead's token; Daemon's session id decides who it is.
    got = call(handler, "scout_lead", "candidate", **ADD, session_id="sess-sub1", session_title="MiMo sub 1")
    assert got["ok"] and got["feedback"] == []
    cand = store.get_candidate(got["cand_id"])
    assert cand["reporter_title"] == "MiMo sub 1"
    assert store.get_run(cand["reporter_run_id"])["parent_run_id"] == runs["scout_lead"]

    assert "only hunters" in call(handler, "prover", "candidate", **ADD)["error"]
    assert "isn't open" in call(handler, "scout_lead", "verdict", cand_id=got["cand_id"], verdict="drop")["error"]
    assert "isn't open" in call(handler, "prover", "ask", cand_id=got["cand_id"], question="y")["error"]
    assert "isn't open" in call(handler, "prover", "sandbox_spec")["error"]
    assert "missing --story" in call(handler, "scout_lead", "candidate", **{**ADD, "story": ""})["error"]

    store.set_candidate_status(got["cand_id"], "proving")
    store.set_current_cand(runs["prover"], got["cand_id"])
    bad = call(handler, "prover", "verdict", cand_id=got["cand_id"], verdict="drop", rule="not-reachable", reason="x")
    assert "needs --rule bar|" in bad["error"]
    done = call(handler, "prover", "verdict", cand_id=got["cand_id"], verdict="drop", rule="guard-holds", reason="guarded by a modifier")
    assert done["ok"], done
    # v8 after-r1 §1-§2: mid-run non-final drops are hidden from hunters until finalized (`closed`/`reported`/`unproved`).
    nxt = call(handler, "scout_lead", "candidate", **{**ADD, "locations": ["src/lib.rs:9"]}, session_id="sess-sub1")
    assert nxt["feedback"] == []
    # Once finalized (`closed`), the subagent sees feedback on its next add; the lead doesn't.
    store.set_candidate_status(got["cand_id"], "closed", final_by="checker")
    third = call(handler, "scout_lead", "candidate", **{**ADD, "locations": ["src/lib.rs:30"]}, session_id="sess-sub1")
    assert len(third["feedback"]) == 1 and "dropped by agent 2 (guard-holds)" in third["feedback"][0]
    assert call(handler, "scout_lead", "candidate", **{**ADD, "locations": ["src/lib.rs:20"]})["feedback"] == []

    shown = call(handler, "prover", "candidate", action="show", cand_id=got["cand_id"])["candidate"]
    assert shown["verdicts"][0]["agent"] == "agent 2" and shown["story"] == "anyone moves funds"


def test_proved_needs_passing_builds_of_the_current_test_only_change(env) -> None:
    handler, store, runs, work, _ = env
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    proved = dict(cand_id=cid, verdict="proved", reason="drained", severity="high", cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", cwe="CWE-862",
                  exploit="cargo test --test exploit", control="cargo test --test control")

    assert "hold no candidate" in build(handler, "prover", work, ["cargo", "test"], 0)["error"]
    store.set_candidate_status(cid, "proving")
    store.set_current_cand(runs["prover"], cid)
    assert "inside your work folder" in build(handler, "prover", work.parent.parent, ["cargo", "test"], 0)["error"]

    (work / "tests").mkdir()
    (work / "tests" / "exploit.rs").write_text("#[test] fn exploit() {}\n")
    assert "--cvss: missing" in call(handler, "prover", "verdict", **{**proved, "cvss": "CVSS:3.1/AV:N"})["error"]
    assert "9.1 (critical), not high" in call(handler, "prover", "verdict", **{**proved, "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"})["error"]
    assert "no `hb build` run" in call(handler, "prover", "verdict", **proved)["error"]
    build(handler, "prover", work, ["cargo", "test", "--test", "exploit"], 0, stdout="running 0 tests\ntest result: ok. 0 passed; 0 failed")
    build(handler, "prover", work, ["cargo", "test", "--test", "control"], 0)
    assert "no test that ran and passed" in call(handler, "prover", "verdict", **proved)["error"]
    assert build(handler, "prover", work, ["cargo", "test", "--test", "exploit"], 0)["ok"]
    assert build(handler, "prover", work, ["cargo", "test", "--test", "control"], 101)["ok"]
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
    # A report is read only from the agent's own notes folder, and taken out of it once recorded.
    stray = Path(store.get_target(TID)["shared_folder"]) / f"report-{cid}.md"
    stray.write_text("# Title\nbody\n")
    assert "notes folder" in call(handler, "prover", "verdict", **proved, report=str(stray))["error"]
    notes = handler.notes_path(TID, "prover")
    notes.mkdir(parents=True)
    (notes / f"report-{cid}.md").write_text("# Title\nbody\n")
    ok = call(handler, "prover", "verdict", **proved, report=str(notes / f"report-{cid}.md"))
    assert ok["ok"], ok
    assert not (notes / f"report-{cid}.md").exists()
    v = store.latest_verdict(cid, "prover")
    assert v["exploit_cmd"] == "cargo test --test exploit" and v["severity"] == "high"
    patches = workcopy.load_patches(v["change_set_dir"])
    assert patches and Path(v["exploit_output_path"]).read_text().startswith("$ (cd .) cargo test --test exploit")
    assert store.get_candidate(cid)["status"] == "checking"

    # Agent 3 can't read Hackbot's files: the history carries what each proof command printed.
    store.set_current_cand(runs["checker"], cid)
    got = call(handler, "checker", "prior", cand_id=cid, stance="real", severity="high",
               view="transfer at src/lib.rs:1 never checks the owner, and the shipped commit is the one tested.")
    a2 = next(s for s in got["candidate"]["history"] if s.get("verdict") == "proved")
    assert "test result: ok. 1 passed" in a2["exploit_output"] and a2["control_output"].startswith("$ (cd .) cargo test --test control")


def test_a_build_outlives_its_client_and_the_same_hb_build_returns_its_result(env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    handler, store, runs, work, _ = env
    monkeypatch.setattr(hbops, "BUILD_BEAT_S", 0.01)
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    store.set_candidate_status(cid, "proving")
    store.set_current_cand(runs["prover"], cid)
    exploit = ["cargo", "test", "--test", "exploit"]
    held = fake_env("test result: ok. 1 passed", 0, tmp_path / "gate")
    builds = store.candidate_dir(cid) / "builds.jsonl"

    def records() -> list[tuple[str, int]]:
        return [(r["command"], r["exit_code"]) for r in map(json.loads, builds.read_text().splitlines())]

    async def go() -> None:
        # The agent's command is killed at its timeout just after the build starts: nobody follows the build.
        first = await handler.handle_rpc_async({"op": "build_start", "token": "tok-prover", "argv": exploit, "cwd": str(work), "env": held})
        job = handler.build_jobs.jobs[first["job_id"]]
        store.conn.execute("UPDATE runs SET last_progress_at='2000-01-01T00:00:00Z' WHERE run_id=?", (runs["prover"],))
        await asyncio.sleep(0.1)
        assert job.state == "running" and store.get_run(runs["prover"])["last_progress_at"] > "2001"  # the build counts as progress
        (tmp_path / "gate").touch()
        await job.task
        assert records() == [("cargo test --test exploit", 0)]  # recorded with nobody following it
        stamp = store.get_run(runs["prover"])["last_progress_at"]
        await asyncio.sleep(0.05)
        assert store.get_run(runs["prover"])["last_progress_at"] == stamp  # and stops counting when it ends

        # The same hb build again returns its result, once.
        again = await follow(handler, "prover", work, exploit, held)
        assert again["reattached"] and again["exit_code"] == 0 and "1 passed" in again["stdout"]
        assert first["job_id"] not in handler.build_jobs.jobs and len(records()) == 1

        # A build nobody follows is stopped by the next build of another command: it holds the role's Cargo lock.
        stuck = await handler.handle_rpc_async({"op": "build_start", "token": "tok-prover", "argv": ["cargo", "build"], "cwd": str(work),
                                                "env": fake_env("", 0, tmp_path / "never")})
        await asyncio.sleep(0.05)
        handler.build_jobs.jobs[stuck["job_id"]].last_poll -= 60
        nxt = await follow(handler, "prover", work, ["cargo", "test", "--test", "control"], fake_env("ok", 0))
        assert any("stopped your earlier build `cargo build`" in n for n in nxt["notes"]) and nxt["exit_code"] == 0
        assert records()[1:] == [("cargo build", -1), ("cargo test --test control", 0)]
        assert not handler.admission.running and not handler.build_jobs.jobs

    asyncio.run(go())


def test_cargo_from_above_a_pinned_workspace_uses_its_toolchain(tmp_path: Path) -> None:
    work = tmp_path / "work"
    (work / "arc-node").mkdir(parents=True)
    pin = work / "arc-node" / "rust-toolchain.toml"
    pin.write_text('[toolchain]\nchannel = "1.93.0"\ncomponents = ["clippy", "rustfmt"]\n')
    top = ["cargo", "test", "--manifest-path", "arc-node/Cargo.toml"]
    assert buildjobs.pinned_toolchain(top, work, work, {}) == ("1.93.0", "arc-node/rust-toolchain.toml")
    # rustup finds it itself from inside the folder; a toolchain the agent named stays.
    assert buildjobs.pinned_toolchain(["cargo", "test", "--manifest-path=Cargo.toml"], work / "arc-node", work, {}) is None
    assert buildjobs.pinned_toolchain(["cargo", "+stable", *top[1:]], work, work, {}) is None
    assert buildjobs.pinned_toolchain(top, work, work, {"RUSTUP_TOOLCHAIN": "nightly"}) is None
    # The agent sees the value: no file from outside its work folder, and only a plain toolchain name.
    pin.write_text('[toolchain]\nchannel = "1.93.0 --x"\n')
    assert buildjobs.pinned_toolchain(top, work, work, {}) is None
    outside = tmp_path / "outside.toml"
    outside.write_text('[toolchain]\nchannel = "1.80.0"\n')
    pin.unlink()
    pin.symlink_to(outside)
    assert buildjobs.pinned_toolchain(top, work, work, {}) is None


def test_the_seed_is_built_once_and_each_role_folder_starts_from_a_copy(env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    handler, store, runs, work, _ = env
    monkeypatch.setattr(seeds, "COPY", ("cp", "-a", "--reflink=auto"))  # tmpfs can't reflink
    handler.seeds.enabled = True
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    store.set_candidate_status(cid, "proving")
    store.set_current_cand(runs["prover"], cid)
    base = program_cache_dir(handler.config.var_dir, "prg_acme")
    (base / "cargo" / "registry").mkdir(parents=True)
    (base / "cargo" / "registry" / "dep.crate").write_text("downloaded\n")
    first = build(handler, "prover", work, ["cargo", "test"], 0)
    assert first["exit_code"] == 0, first
    assert any("waiting for the seed build" in n for n in first["notes"]) and any("copy of the seed" in n for n in first["notes"])
    spec = CodeSurfaceDriver().role_sandbox(handler.config, store, TID, "prover")
    prover, prover_cache = Path(spec["cargoTargetDir"]), Path(spec["cacheDir"])
    seed = prover.parent / "seed"
    assert (seed / "built-by").read_text() == "seed\n"
    assert (prover / "built-by").read_text() == "seed\nprover\n"  # the seed's dependencies, then its own build
    # The role's cache has the program cache's downloads and the seed's builds; what the role compiled stays in it.
    assert (prover_cache / "cargo" / "registry" / "dep.crate").read_text() == "downloaded\n"
    assert (prover_cache / "gocache" / "built-by").read_text() == "seed\nprover\n"
    assert (base / "gocache" / "built-by").read_text() == "seed\n"
    state = json.loads((prover.parent / "seed.json").read_text())[TID]
    assert state["status"] == "done" and [(w["dir"], w["exit_code"]) for w in state["workspaces"]] == [(".", 0)]
    # Built once for these commits, and copied into a role's folder once.
    build(handler, "prover", work, ["cargo", "test"], 0)
    assert (seed / "built-by").read_text() == "seed\n" and (prover / "built-by").read_text() == "seed\nprover\nprover\n"

    # What is built: each outermost workspace, and each package under none.
    tree = tmp_path / "tree"
    for rel, body in (("arc-node", "[workspace]"), ("arc-node/crates/a", "[package]"), ("malachite/code", "[workspace]"),
                      ("malachite/code/fuzz", "[workspace]"), ("tool", "[package]"), ("tool/target/x", "[package]"), (".hidden", "[package]")):
        (tree / rel).mkdir(parents=True)
        (tree / rel / "Cargo.toml").write_text(body + "\n")
    assert seeds.cargo_roots(tree) == ["arc-node", "tool", "malachite/code"]


def test_ask_and_answer_removed_in_v8(env) -> None:
    handler, store, runs, work, _ = env
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    res_ask = asyncio.run(handler.handle_rpc_async({"op": "ask", "token": "tok-checker", "cand_id": cid, "question": "which caller?"}))
    assert res_ask["ok"] is False and "isn't open" in res_ask["error"]
    res_ans = call(handler, "scout_lead", "answer", ask_id="ask_1", answer="the router")
    assert res_ans["ok"] is False and "isn't open" in res_ans["error"]


def test_host_agents_sandbox_spec_and_scope(env) -> None:
    handler, store, runs, work, shared = env
    _run(store, "tiebreaker", "tok-tiebreaker")
    for role in ("checker", "tiebreaker"):
        spec = call(handler, role, "sandbox_spec")["hbSandbox"]
        assert spec["cgroupSlice"] == "hackbot-builds.slice"
        assert spec["writableRoots"] == [str(handler.work_path(TID, role)), str(handler.notes_path(TID, role))]
        # The scout's notes can carry agent 2's verdicts; agents 3 and 4 judge before they see those.
        assert str(shared) not in spec["readOnlyRoots"] + spec["writableRoots"]
        # Its own build folder and its own /opt/hb-cache, both outside the program cache.
        assert spec["cargoTargetDir"] == str(handler.config.var_dir / "build-targets" / "prg_acme" / role)
        assert spec["cacheDir"] == str(handler.config.var_dir / "build-targets" / "prg_acme" / f"{role}-cache")
    assert CodeSurfaceDriver().role_sandbox(handler.config, store, TID, "scout_lead")["cacheDir"] == str(program_cache_dir(handler.config.var_dir, "prg_acme"))
    prover = CodeSurfaceDriver().role_sandbox(handler.config, store, TID, "prover")
    assert str(shared) in prover["readOnlyRoots"] and str(shared) not in prover["writableRoots"]
    scope = call(handler, "prover", "scope")
    assert scope["ok"] and scope["program"] == "acme" and scope["reporting_bar"]


def test_agents_3_and_4_read_for_themselves_then_see_the_whole_history(env) -> None:
    handler, store, runs, work, shared = env
    runs["tiebreaker"] = _run(store, "tiebreaker", "tok-tiebreaker")
    cid = call(handler, "scout_lead", "candidate", **ADD)["cand_id"]
    store.set_candidate_status(cid, "proving")
    store.set_current_cand(runs["prover"], cid)
    assert call(handler, "prover", "verdict", cand_id=cid, verdict="drop", rule="guard-holds", reason="the modifier at lib.rs:1 stops it")["ok"]

    # Agent 4 judges this candidate later: while agent 3 holds it, agent 4 sees no earlier work on it either.
    agent4 = call(handler, "tiebreaker", "candidate", action="show", cand_id=cid)["candidate"]
    assert "hb prior" in agent4["earlier_work"] and "verdicts" not in agent4 and "history" not in agent4
    assert all("verdicts" not in c for c in call(handler, "tiebreaker", "candidate", action="list")["candidates"])

    # Agent 3, blind: no verdict on the candidate it is waiting for, in show or in list.
    store.set_current_cand(runs["checker"], cid)
    shown = call(handler, "checker", "candidate", action="show", cand_id=cid)["candidate"]
    assert "hb prior" in shown["earlier_work"] and "verdicts" not in shown and "history" not in shown
    listed = [c for c in call(handler, "checker", "candidate", action="list")["candidates"] if c["cand_id"] == cid]
    assert "verdicts" not in listed[0]
    assert "hb prior" in call(handler, "checker", "verdict", cand_id=cid, verdict="drop", rule="guard-holds", reason="x")["error"]
    assert "--stance" in call(handler, "checker", "prior", cand_id=cid, stance="maybe", severity="low", view="x" * 50)["error"]
    assert "--view" in call(handler, "checker", "prior", cand_id=cid, stance="drop", severity="none", view="looks fine")["error"]
    assert "--view" in call(handler, "checker", "prior", cand_id=cid, stance="drop", severity="none", view="fine " * 20)["error"]
    assert "needs a severity" in call(handler, "checker", "prior", cand_id=cid, stance="real", severity="none",
                                      view="The modifier at src/lib.rs:1 is missing on the router path, so anyone reaches it.")["error"]
    assert "before you build" in build(handler, "checker", handler.work_path(TID, "checker"), ["cargo", "test"], 0)["error"]
    view = "The modifier at src/lib.rs:1 checks the owner on every path into transfer, so nobody else reaches it."
    got = call(handler, "checker", "prior", cand_id=cid, stance="drop", severity="none", view=view)
    assert got["ok"] and "No earlier agent proved it" in got["applied"]
    steps = got["candidate"]["history"]
    a2 = next(s for s in steps if s.get("verdict"))
    assert (a2["agent"], a2["model"], a2["rule"]) == ("agent 2", "model-prover", "guard-holds")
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
    assert store.latest_verdict(cid, "checker")["same_reason"] == 0  # stored as judged, not as claimed

    cid2 = call(handler, "scout_lead", "candidate", **{**ADD, "locations": ["src/lib.rs:5"]})["cand_id"]
    store.set_candidate_status(cid2, "proving")
    store.set_current_cand(runs["prover"], cid2)
    selfdup = call(handler, "prover", "verdict", cand_id=cid2, verdict="drop", rule="duplicate", duplicate_of=cid2, reason="same")
    assert "this candidate itself" in selfdup["error"]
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
    # go test ./... without -v: one passing package is enough, whatever the others print.
    ("?   \tgithub.com/x/y/cmd\t[no test files]\nok  \tgithub.com/x/y/signer\t0.41s\n", True),
    ("ok  \tgithub.com/x/y\t(cached)\n", True),
    ("?   \tgithub.com/x/y\t[no test files]\n", False),
    ("=== RUN   TestX\n--- SKIP: TestX (0.00s)\nPASS\nok  \tgithub.com/x/y\t0.01s\n", False),
    ("=== RUN   TestX\n--- PASS: TestX (0.00s)\nPASS\nok  \tgithub.com/x/y\t0.01s\n", True),
    # All ignored or skipped, or an empty suite.
    ("running 1 test\ntest exploit ... ignored\n\ntest result: ok. 0 passed; 0 failed; 1 ignored", False),
    ("Suite result: ok. 0 passed; 0 failed; 0 skipped", False),
    ("===== 3 skipped in 0.02s =====", False),
    ("3 passed in 0.02s", True),
    ("Tests:       2 skipped, 2 total", False),
    ("Tests:       1 failed, 2 passed, 3 total", True),
    (" Tests  4 passed (4)", True),
    ("Ran 3 tests in 0.001s\n\nOK (skipped=3)", False),
    ("Summary [   0.51s] 3 tests run: 3 passed, 0 skipped", True),
    ("Summary [   0.01s] 0 tests run: 0 passed, 2 skipped", False),
])
def test_output_that_shows_no_test_ran_is_told_apart(output: str, ran: bool | None) -> None:
    assert hbops.tests_ran(output) is ran


@pytest.mark.parametrize(("saved", "ran"), [
    # The header is not output: a test named in the command proves nothing.
    ("$ (cd .) cargo test 'test result: ok. 1 passed'\nexit: 0\n--- stdout ---\n\n--- stderr ---\n", False),
    ("$ (cd .) cargo test --no-run\nexit: 0\n--- stdout ---\n\n--- stderr ---\n   Executable unittests src/lib.rs\n", False),
    # A known runner that printed no count shows no test ran; an unknown command can't tell.
    ("$ (cd .) go test -run TestExploit ./...\nexit: 0\n--- stdout ---\n\n--- stderr ---\n", False),
    ("$ (cd .) make check\nexit: 0\n--- stdout ---\nall good\n--- stderr ---\n", None),
    ("$ (cd signer) go test ./...\nexit: 0\n--- stdout ---\nok  \tgithub.com/x/y\t0.2s\n--- stderr ---\n", True),
])
def test_saved_build_output_is_judged_by_what_the_command_printed(saved: str, ran: bool | None) -> None:
    assert hbops.tests_ran(saved) is ran


def _user_systemd_ok() -> bool:
    import shutil

    if not shutil.which("systemd-run"):
        return False
    try:
        return subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.mark.skipif(not _user_systemd_ok() or not shutil.which("bwrap"), reason="needs systemd --user, systemd-run and bwrap")
def test_hb_build_cli_runs_in_the_roles_sandbox_end_to_end(env, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import sys
    import tempfile
    import threading

    from hackbot.gateway.server import GatewayServer

    handler, store, runs, work, _ = env
    monkeypatch.undo()  # the real cgroup scope, memory files and systemctl from here on
    handler.build_jobs.launch = buildjobs.launch_in_sandbox
    handler.admission = buildrunner.BuildAdmission(buildrunner.ProfileStore(tmp_cfg.var_dir / "build-profiles.json"))
    handler.notes_path(TID, "prover").mkdir(parents=True)  # the runner makes it before the agent starts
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
    repo = Path(__file__).resolve().parents[2]
    env_vars = {"PATH": "/usr/bin:/bin", "HB_SOCKET": str(sock), "HB_CAP_TOKEN": "tok-prover", "PYTHONPATH": str(repo / "src"), "FOO": "bar"}
    env_vars.update({k: os.environ[k] for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS") if k in os.environ})
    hb = [sys.executable, "-m", "hackbot.cli"]
    script = "echo built-it ${HB_CAP_TOKEN:-no-token} $FOO $CARGO_TARGET_DIR; exit 3"
    try:
        res = subprocess.run([*hb, "build", "--", "sh", "-c", script], cwd=work, env=env_vars, capture_output=True, text=True, timeout=120)
        assert res.returncode == 3, res
        assert "hb build: exit 3" in res.stderr
        # The target's build code never holds the agent's token; the agent's own variables reach it; it builds in the
        # role's own build folder.
        assert f"built-it no-token bar {tmp_cfg.var_dir / 'build-targets' / 'prg_acme' / 'prover'}" in res.stdout, res
        listed = subprocess.run([*hb, "candidate", "list"], cwd=work, env=env_vars, capture_output=True, text=True, timeout=60)
        assert json.loads(listed.stdout)["candidates"][0]["cand_id"] == cid
        # Agent 4 on the host has no HB_CAP_TOKEN: hb finds `.hb-token` above where it runs.
        host = work.parent.parent / "checker-home"
        (host / "target" / "src").mkdir(parents=True)
        (host / ".hb-token").write_text("tok-checker\n")
        no_token = {k: v for k, v in env_vars.items() if k != "HB_CAP_TOKEN"}
        shown = subprocess.run([*hb, "scope"], cwd=host / "target" / "src", env=no_token, capture_output=True, text=True, timeout=60)
        assert json.loads(shown.stdout)["ok"], shown.stdout
    finally:
        asyncio.run_coroutine_threadsafe(server.stop(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)
    rec = [json.loads(x) for x in (store.candidate_dir(cid) / "builds.jsonl").read_text().splitlines()]
    assert len(rec) == 1 and rec[0]["exit_code"] == 3 and rec[0]["command"] == f"sh -c '{script}'"
    assert rec[0]["cwd"] == "." and rec[0]["peak_bytes"] is not None
    assert not handler.admission.running


def test_coverage_hook_blocks_once_then_ends_the_scout(env, tmp_cfg: HackbotConfig, tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    import io
    import os
    import time

    from hackbot import cli as hb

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
