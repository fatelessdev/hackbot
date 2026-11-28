"""The scout lead's coverage hook (implementation spec §3.5): what exists, what `Read` returned, the list, the stop."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from hackbot.surfaces.code import coverage
from hackbot.surfaces.code.coverage import child_transcripts, decide, files_that_exist, read_ranges, unread_for_lead, unread_list


def _write(root: Path, rel: str, data: str | bytes) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data.encode() if isinstance(data, str) else data)
    return p


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _lines(n: int, tag: str = "x") -> str:
    return "".join(f"{tag}{i}\n" for i in range(1, n + 1))


# Records shaped like real Droid transcripts (Eval #2), with fake content.
def _start(sid: str, cwd: str, calling: str | None = None) -> dict[str, Any]:
    rec: dict[str, Any] = {"type": "session_start", "id": sid, "title": "Worker: x", "owner": "o", "version": 2, "cwd": cwd}
    if calling:
        rec["callingSessionId"] = calling
    return rec


def _use(call_id: str, name: str = "Read", **inp: Any) -> dict[str, Any]:
    return {"type": "message", "id": f"m-{call_id}", "message": {"role": "assistant", "content": [
        {"type": "tool_use", "id": call_id, "name": name, "input": inp}]}}


def _result(call_id: str, content: str, reminder: str | None = None, is_error: bool = False) -> dict[str, Any]:
    block: dict[str, Any] = {"type": "tool_result", "tool_use_id": call_id, "is_error": is_error, "content": content}
    if reminder:
        block["model_content"] = f"{content}\n\n<system-reminder>{reminder}</system-reminder>"
    return {"type": "message", "id": f"r-{call_id}", "message": {"role": "user", "content": [block]}}


def _say(text: str) -> dict[str, Any]:
    return {"type": "message", "id": "t", "message": {"role": "assistant", "content": [{"type": "text", "text": text}]}}


def _session(root: Path, slug: str, sid: str, records: list[dict[str, Any]], settings: dict[str, Any] | None = None) -> Path:
    p = root / slug / f"{sid}.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    if settings is not None:
        p.with_name(f"{sid}.settings.json").write_text(json.dumps(settings), encoding="utf-8")
    return p


def _target(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Two repositories (one with a submodule, a binary, a symlink, and a nested repo in an untracked folder)
    plus a folder in no repository. Commits are tree objects, so no author identity is needed."""
    t = tmp_path / "target"
    app = t / "app"
    _write(app, "src/lib.rs", _lines(300, "lib"))
    _write(app, "src/util.rs", _lines(20, "util"))
    _write(app, "docs/a.md", _lines(5))
    _write(app, "docs/deep/b.md", _lines(7))
    _write(app, "logo.png", b"\x89PNG\r\n\x1a\n\0\0\0binary")
    _git(app.parent, "init", "-q", str(app))
    (app / "link.rs").symlink_to("src/util.rs")
    _git(app, "add", "-A")
    sub = app / "vendor" / "dep"
    _write(sub, "dep.rs", _lines(50))
    _git(sub.parent, "init", "-q", str(sub))
    _git(sub, "add", "-A")
    _git(app, "update-index", "--add", "--cacheinfo", f"160000,{_git(sub, 'write-tree')},vendor/dep")
    recorded = _git(app, "write-tree")
    _write(app, "src/util.rs", _lines(999))  # after the recorded commit: must not count
    _git(app, "add", "src/util.rs")
    gen = app / "tools" / "gen"
    _write(gen, "gen.py", _lines(4))
    _git(gen.parent, "init", "-q", str(gen))
    _git(gen, "add", "-A")
    signer = t / "signer"
    _write(signer, "main.go", _lines(10))
    _git(signer.parent, "init", "-q", str(signer))
    _git(signer, "add", "-A")
    _write(t, "notes/plan.txt", _lines(3))
    _write(t, "notes/blob.bin", b"\0\1\2")
    return t, {"app": recorded, "signer": _git(signer, "write-tree")}


def test_files_that_exist_lists_tracked_text_files_at_the_recorded_commit(tmp_path: Path) -> None:
    t, shas = _target(tmp_path)
    assert files_that_exist(t, shas) == {
        "app/docs/a.md": 5,
        "app/docs/deep/b.md": 7,
        "app/src/lib.rs": 300,
        "app/src/util.rs": 20,
        "app/tools/gen/gen.py": 4,
        "notes/plan.txt": 3,
        "signer/main.go": 10,
    }
    # the target root itself as the repository, recorded under "."
    _write(tmp_path / "solo", "a.rs", "fn a() {}")
    _git(tmp_path, "init", "-q", "solo")
    _git(tmp_path / "solo", "add", "-A")
    tree = _git(tmp_path / "solo", "write-tree")
    _write(tmp_path / "solo", "untracked/x.rs", _lines(9))
    assert files_that_exist(tmp_path / "solo", {".": tree}) == {"a.rs": 1}


def test_read_ranges_count_only_lines_read_returned(tmp_path: Path) -> None:
    f = "/t/app/src/lib.rs"
    records = [
        _start("s", "/t/app"),
        _use("c1", file_path=f), _result("c1", "3→pub fn a() {\n40→impl B {\n41→fn c() {",
                                         "[Outline: 3 declaration lines of 301; files over 200 lines open as an outline. "
                                         "Read with offset (and limit) for the lines you need]"),
        _use("c2", file_path=f, offset=100, limit=3), _result("c2", "l100\nl101\nl102", "[Showing lines 100-102 of 301 total lines]"),
        _use("c3", file_path=f, offset=-5), _result("c3", "a\nb\nc\nd\n", "[Showing lines 297-301 of 301 total lines]"),
        _use("c4", file_path=f, offset=0, limit=2, line_numbers=True), _result("c4", "1→a\n2→b", "[Showing lines 1-2 of 301 total lines]"),
        _use("c5", file_path="src/util.rs"), _result("c5", "u1\nu2\nu3\n"),
        _use("c6", file_path="/t/app/gone.rs"), _result("c6", "Error: Error reading file: ENOENT: no such file", is_error=True),
        _use("c7", file_path="/t/app/late.rs", offset=10, limit=5),  # interrupted: no result
        _use("c8", name="Grep", file_path="/t/app/grep.rs"), _result("c8", "a\nb"),
        _use("c9", file_path="/t/app/neg.rs", offset=-2), _result("c9", "y\nz"),
        _use("c10", file_path="/t/app/small.rs", line_numbers=True), _result("c10", "1→a\n2→b\n3→"),
    ]
    p = _session(tmp_path, "slug", "s", records)
    got = read_ranges([p], file_lines=lambda path: {"/t/app/neg.rs": 51}.get(path))
    assert got == {
        "/t/app/neg.rs": [(50, 51)],
        "/t/app/small.rs": [(1, 3)],
        "/t/app/src/lib.rs": [(1, 2), (100, 102), (297, 301)],
        "/t/app/src/util.rs": [(1, 4)],
    }


def test_child_transcripts_follow_calling_session_and_mission_id(tmp_path: Path) -> None:
    lead = _session(tmp_path, "-target", "lead", [_start("lead", "/t")],
                    {"tags": [{"name": "mission-v2", "metadata": {"kind": "orchestrator", "missionId": "lead"}}]})
    task_child = _session(tmp_path, "-target", "task", [_start("task", "/t", calling="lead")],
                          {"tags": [{"name": "subagent", "metadata": {"callingSessionId": "lead"}}]})
    spawned = _session(tmp_path, "-other-slug", "spawned", [_start("spawned", "/elsewhere")],
                       {"tags": [{"name": "mission-v2", "metadata": {"kind": "agent", "missionId": "lead"}}]})
    grandchild = _session(tmp_path, "-other-slug", "grand", [_start("grand", "/t", calling="spawned")])
    _session(tmp_path, "-target", "stranger", [_start("stranger", "/t", calling="someone-else")],
             {"tags": [{"name": "mission-v2", "metadata": {"missionId": "someone-else"}}]})
    assert child_transcripts(tmp_path, "lead") == [lead, *sorted([task_child, spawned, grandchild])]


def test_unread_list_collapses_untouched_folders_and_cuts_at_the_limit(tmp_path: Path) -> None:
    root = tmp_path / "t"
    existing = {"a/x.rs": 100, "a/b/c/one.rs": 10, "a/b/c/two.rs": 20, "a/b/d/three.rs": 5, "z/only.rs": 8,
                "top.rs": 4, "a/done.rs": 3}
    read = {str(root / "a/x.rs"): [(1, 40), (90, 95)], str(root / "a/b/d/three.rs"): [(2, 2)],
            str(root / "a/done.rs"): [(1, 4)], "/elsewhere/top.rs": [(1, 4)]}
    assert unread_list(existing, read, root) == [
        "a/b/c/ (2 files, 30 lines)",
        "z/ (1 file, 8 lines)",
        "a/b/d/three.rs: 1, 3-5",
        "a/x.rs: 41-89, 96-100",
        "top.rs: 1-4",
    ]
    many = {f"big/f{i:03}.rs": 10 for i in range(450)} | {"tail/t.rs": 2}
    out = unread_list(many, {str(root / "big" / f"f{i:03}.rs"): [(1, 1)] for i in range(450)}, root)
    assert len(out) == 400 and out[0] == "tail/ (1 file, 2 lines)" and out[1] == "big/f000.rs: 2-10"
    assert out[-1] == "and 52 more files under big/"


def test_coverage_hook_end_to_end_blocks_once_then_ends_the_scout(tmp_path: Path) -> None:
    t, shas = _target(tmp_path)
    sessions = tmp_path / "sessions"
    lib = str(t / "app/src/lib.rs")
    _session(sessions, "-t", "lead", [
        _start("lead", str(t)),
        _use("l1", file_path=lib), _result("l1", "1→pub fn a() {", "[Outline: 1 declaration lines of 301; files over 200 "
                                           "lines open as an outline. Read with offset (and limit) for the lines you need]"),
        _use("l2", file_path=str(t / "signer/main.go")), _result("l2", _lines(10)),
        _say("Left docs/ unread: documentation."),
    ])
    _session(sessions, "-t", "sub", [
        _start("sub", str(t), calling="lead"),
        _use("s1", file_path=lib, offset=1, limit=200), _result("s1", _lines(200).rstrip("\n"), "[Showing lines 1-200 of 301 total lines]"),
        _use("s2", file_path=str(t / "app/src/util.rs")), _result("s2", _lines(20)),
        _use("s3", file_path=str(t / "app/tools/gen/gen.py")), _result("s3", _lines(4)),
        _use("s4", file_path=str(t / "notes/plan.txt")), _result("s4", _lines(3)),
    ])
    calls: list[int] = []

    def unread() -> list[str]:
        calls.append(1)
        return unread_for_lead(t, shas, sessions, "lead")

    state: dict[str, Any] = {}
    for working, ask in ((True, False), (False, True)):
        decision, state = decide({**state, "subagent_working": working, "answering_ask": ask, "unread": unread})
        assert decision is None and state["counted_stops"] == 0 and not state["scout_ended"]
    assert calls == []
    expected = ["app/docs/ (2 files, 12 lines)", "app/src/lib.rs: 201-300"]
    decision, state = decide({**state, "unread": unread})
    assert decision == {"decision": "block", "reason": coverage.block_reason(expected)}
    assert decision["reason"].startswith(coverage.BLOCK_HEAD + "\n\napp/docs/ (2 files, 12 lines)\napp/src/lib.rs: 201-300\n\nRead the unread code")
    assert state["blocked_with"] == expected and not state["scout_ended"]
    last = coverage.last_assistant_text(sessions / "-t" / "lead.jsonl")
    decision, state = decide({**json.loads(json.dumps(state)), "unread": unread, "last_message": last})
    assert decision is None and state["scout_ended"] and state["counted_stops"] == 2
    assert state["coverage_gaps"] == {"unread": expected, "reasons": "Left docs/ unread: documentation."}
    assert decide({**state, "unread": unread}) == (None, state)
    # nothing unread at the first counted stop: the scout ends at once
    decision, fresh = decide({"unread": [], "last_message": "all read"})
    assert decision is None and fresh["scout_ended"] and fresh["coverage_gaps"] == {"unread": [], "reasons": "all read"}
