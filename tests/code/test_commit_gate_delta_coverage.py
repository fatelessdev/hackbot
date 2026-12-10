"""Pre-launch commit gate and delta coverage scoping tests."""

from __future__ import annotations

import asyncio
import io
import json
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.runtime import hq, runner
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.surfaces.code import coverage, workcopy
from tests.conftest import make_program, make_target
from tests.runtime.test_orchestrator import FakeDaemon


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


def _init_repo(repo_dir: Path, files: dict[str, str], msg: str = "init") -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo_dir, "init", "-q")
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", msg)
    return _git(repo_dir, "rev-parse", "HEAD")


def _commit_edits(repo_dir: Path, edits: dict[str, str], msg: str = "update") -> str:
    for rel, content in edits.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", msg)
    return _git(repo_dir, "rev-parse", "HEAD")


@pytest.mark.parametrize("surface_type", ["code", "web3"])
def test_unchanged_rerun_skips_llm_sessions_and_preserves_state(
    tmp_cfg: HackbotConfig, store: HuntStore, tmp_path: Path, surface_type: str
) -> None:
    tid = f"tgt_unchanged_{surface_type}"
    src = tmp_path / f"src_{surface_type}"
    sha1 = _init_repo(src, {"src/a.py": "a = 1\n", "src/b.py": "b = 2\n"})
    shared = tmp_path / f"shared_{surface_type}"
    shared.mkdir(parents=True, exist_ok=True)

    store.upsert_program(make_program())
    store.upsert_target(
        make_target(
            tid,
            surface_type=surface_type,
            source_path=str(src),
            shared_folder=str(shared),
            status="done",
            commit_shas_json=json.dumps({"": sha1}),
        )
    )
    store.set_scout_ended(tid, {"unread": [], "reasons": "all read"})

    # Existing coverage state from the finished audit must be preserved on unchanged rerun.
    cov_path = coverage.state_path(tmp_cfg.var_dir, tid)
    cov_path.parent.mkdir(parents=True, exist_ok=True)
    saved_state = {"counted_stops": 2, "scout_ended": True, "coverage_gaps": {"unread": [], "reasons": "all read"}}
    cov_path.write_text(json.dumps(saved_state), encoding="utf-8")

    # Operator triggers rerun via hq.set_hunting, then orchestrator runs start_targets.
    hq.set_hunting(store, tmp_cfg, tid, True)
    assert store.get_target(tid)["status"] == "queued"

    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid])
    asyncio.run(orch.start_targets())

    assert store.list_runs(target_id=tid) == []
    assert daemon.chats == {}
    assert store.get_target(tid)["status"] == "done"
    assert json.loads(cov_path.read_text(encoding="utf-8")) == saved_state
    assert store.last_audited_shas(tid) == {"": sha1}

    events = [
        json.loads(line)
        for line in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    skipped = [e for e in events if e["kind"] == "target_skipped_unchanged"]
    assert len(skipped) == 1
    assert skipped[0]["target_id"] == tid
    assert skipped[0]["commit_shas"] == {"": sha1}

    # `hb hq hunt <id> --force`: the same unchanged commit is re-audited in full (no skip, no delta manifest).
    from hackbot.cli import build_parser

    assert build_parser().parse_args(["hq", "hunt", tid, "--force"]).force is True
    hq.set_hunting(store, tmp_cfg, tid, True, force=True)
    prep = orch.launcher.prepare(tid)
    assert prep["skipped"] is False and "delta" not in prep
    assert store.get_target(tid)["scout_ended_at"] is None


def test_force_reaudit_rejected_for_web_targets(tmp_cfg: HackbotConfig, store: HuntStore) -> None:
    from tests.seed import seed_web_target

    _prog, tid = seed_web_target(store)
    with pytest.raises(ValueError, match="only applies to code/web3"):
        hq.set_hunting(store, tmp_cfg, tid, True, force=True)


def test_changed_rerun_writes_delta_manifest_preserves_prior_shas_and_scopes_stop1_coverage(
    tmp_cfg: HackbotConfig, store: HuntStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tid = "tgt_delta_rerun"
    src = tmp_path / "src"
    sha1 = _init_repo(
        src,
        {
            "src/a.py": "a = 1\n",
            "src/b.py": "b = 2\n",
            "src/c.py": "c = 3\n",
            "src/d.py": "d = 4\n",
            "src/e.py": "e = 5\n",
        },
    )
    shared = tmp_path / "shared"
    shared.mkdir(parents=True, exist_ok=True)

    store.upsert_program(make_program())
    store.upsert_target(
        make_target(
            tid,
            source_path=str(src),
            shared_folder=str(shared),
            status="done",
            commit_shas_json=json.dumps({"": sha1}),
        )
    )
    store.set_scout_ended(tid, {"unread": [], "reasons": "complete"})

    # Make a new commit editing exactly two files in the 5-file repository.
    sha2 = _commit_edits(src, {"src/a.py": "a = 10\na2 = 11\n", "src/c.py": "c = 30\n"}, msg="edit a and c")
    assert sha2 != sha1

    hq.set_hunting(store, tmp_cfg, tid, True)
    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid])
    asyncio.run(orch.start_targets())

    # Audit roles spawned.
    runs = store.list_runs(target_id=tid)
    assert {r["role"] for r in runs} == {"scout_lead", "prover", "checker"}
    assert store.get_target(tid)["status"] == "scouting"

    # Store records new HEAD in commit_shas and preserves sha1 in last_audited_shas.
    assert store.commit_shas(tid) == {"": sha2}
    assert store.last_audited_shas(tid) == {"": sha1}

    # delta-manifest.json written with only the two changed paths.
    manifest_path = shared / "delta-manifest.json"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["changed_files"] == ["src/a.py", "src/c.py"]
    assert manifest["prior_commit_shas"] == {"": sha1}
    assert manifest["commit_shas"] == {"": sha2}
    assert manifest["full_coverage_repos"] == []

    # runner.earlier_run returns prior audited commit SHAs (sha1), not new HEAD (sha2).
    earlier = runner.earlier_run(store, tid, shared)
    assert earlier is not None
    assert earlier["commit_shas"] == {"": sha1}
    assert earlier["delta_manifest_path"] == str(manifest_path)

    # Scout lead prompt cites prior audited SHA and delta-manifest.json.
    lead_run = store.live_run(tid, "scout_lead")
    lead_chat = daemon.chat_of(store, lead_run)
    assert sha1 in lead_chat["prompt"]
    assert str(manifest_path) in lead_chat["prompt"]
    assert f'judged on commits {json.dumps({"": sha1})}' in lead_chat["prompt"]

    # Create a lead transcript with zero file reads and invoke `hb coverage-hook` (Stop 1).
    lead_sid = str(lead_run["session_id"])
    sess_dir = tmp_cfg.droid_sessions_dir / "-target"
    sess_dir.mkdir(parents=True, exist_ok=True)
    transcript = sess_dir / f"{lead_sid}.jsonl"
    transcript.write_text(
        json.dumps({"type": "session_start", "id": lead_sid, "cwd": str(src)}) + "\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("HACKBOT_DATA_DIR", str(tmp_cfg.data_dir))
    monkeypatch.setenv("HACKBOT_VAR_DIR", str(tmp_cfg.var_dir))
    monkeypatch.setenv("HACKBOT_WORK_DIR", str(tmp_cfg.work_dir))
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(json.dumps({"session_id": lead_sid, "transcript_path": str(transcript)})),
    )

    rc = hb.main(["coverage-hook", "--target", tid])
    assert rc == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["decision"] == "block"
    reason = decision["reason"]
    # Stop 1 must report only the 2 changed files (src/a.py and src/c.py), not unchanged b/d/e.
    # Because both are under src/ and untouched, unread_list collapses src/ to "(2 files, 3 lines)".
    assert "2 files" in reason
    assert "5 files" not in reason

    # Also verify directly at file level that files_that_exist with the delta manifest returns only a.py and c.py.
    loaded = coverage.load_delta_manifest(shared, expected_commit_shas={"": sha2})
    assert coverage.files_that_exist(src, {"": sha2}, delta_manifest=loaded) == {
        "src/a.py": 2,
        "src/c.py": 1,
    }


def test_force_push_and_new_repo_fail_open_while_keeping_delta_for_other_repos(
    tmp_cfg: HackbotConfig, store: HuntStore, tmp_path: Path
) -> None:
    tid = "tgt_multi_repo"
    root = tmp_path / "multi"
    sha_same = _init_repo(root / "same", {"s1.py": "x = 1\n", "s2.py": "y = 2\n"})
    sha_fast_old = _init_repo(root / "fast", {"f1.py": "a = 1\n", "f2.py": "b = 2\n"})
    sha_force_new = _init_repo(root / "rebased", {"r1.py": "r = 1\n", "r2.py": "r = 2\n"})

    # Fast-forward `fast` repo editing only f1.py.
    sha_fast_new = _commit_edits(root / "fast", {"f1.py": "a = 99\n"}, msg="edit f1")
    # Add a brand new repo `added` not present in prior audited SHAs.
    sha_added = _init_repo(root / "added", {"n1.py": "n = 1\n"})

    # Simulate prior audited state where `rebased` had an unreachable commit SHA (force-push + GC).
    unreachable_sha = "deadbeef" * 5
    prior = {
        "same": sha_same,
        "fast": sha_fast_old,
        "rebased": unreachable_sha,
    }

    shared = tmp_path / "shared_multi"
    store.upsert_program(make_program())
    store.upsert_target(
        make_target(
            tid,
            source_path=str(root),
            shared_folder=str(shared),
            status="done",
            commit_shas_json=json.dumps(prior),
        )
    )
    store.set_scout_ended(tid, {"unread": [], "reasons": "done"})
    hq.set_hunting(store, tmp_cfg, tid, True)

    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid])
    asyncio.run(orch.start_targets())

    manifest = coverage.load_delta_manifest(shared, expected_commit_shas=store.commit_shas(tid))
    assert manifest is not None
    assert manifest["repos"]["same"]["mode"] == "unchanged"
    assert manifest["repos"]["fast"]["mode"] == "delta"
    assert manifest["repos"]["fast"]["changed_files"] == ["f1.py"]
    assert manifest["repos"]["rebased"]["mode"] == "full"
    assert manifest["repos"]["rebased"]["fallback_reason"] == "prior_commit_unreachable"
    assert manifest["repos"]["added"]["mode"] == "full"
    assert manifest["repos"]["added"]["fallback_reason"] == "new_repo"
    assert set(manifest["full_coverage_repos"]) == {"added", "rebased"}

    existing = coverage.files_that_exist(root, store.commit_shas(tid), delta_manifest=manifest)
    assert existing == {
        "added/n1.py": 1,
        "fast/f1.py": 1,
        "rebased/r1.py": 1,
        "rebased/r2.py": 1,
    }
    assert store.commit_shas(tid)["added"] == sha_added
    assert store.commit_shas(tid)["fast"] == sha_fast_new
    assert store.commit_shas(tid)["rebased"] == sha_force_new


def test_load_delta_manifest_fails_open_on_corrupt_or_stale_file(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    assert coverage.load_delta_manifest(shared) is None

    (shared / "delta-manifest.json").write_text("{not valid json", encoding="utf-8")
    assert coverage.load_delta_manifest(shared) is None

    (shared / "delta-manifest.json").write_text(
        json.dumps({"commit_shas": {"": "aaa"}, "repos": {"": {"mode": "delta", "changed_files": ["a.py"]}}}),
        encoding="utf-8",
    )
    assert coverage.load_delta_manifest(shared, expected_commit_shas={"": "bbb"}) is None
    assert coverage.load_delta_manifest(shared, expected_commit_shas={"": "aaa"}) is not None


def test_legacy_db_migrates_last_audited_shas_json(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE targets (
            target_id TEXT PRIMARY KEY,
            program_id TEXT NOT NULL,
            campaign_mode TEXT NOT NULL,
            freshness_tier TEXT NOT NULL DEFAULT 'normal',
            ev_score REAL NOT NULL DEFAULT 0.0,
            surface_type TEXT NOT NULL,
            source_path TEXT NOT NULL,
            commit_shas_json TEXT NOT NULL DEFAULT '{}',
            shared_folder TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            scout_ended_at TEXT,
            coverage_gaps_json TEXT,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()

    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version"):
        HuntStore(db_path)

    fresh_path = tmp_path / "v8.db"
    st = HuntStore(fresh_path)
    try:
        cols = {r[1] for r in st.conn.execute("PRAGMA table_info(targets)")}
        assert "last_audited_shas_json" in cols
    finally:
        st.close()
