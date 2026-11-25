"""Brake 1 copies the clean target, so its git submodules must be filled where the target lives (DEPS-CONSENSUS v3.1 point 4)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hackbot.submodules import init_submodules


def _touch(root: Path, rel: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("", encoding="utf-8")


def test_every_repo_with_submodules_is_filled_even_one_level_down(tmp_path: Path) -> None:
    for rel in (".gitmodules", "arc-node/.gitmodules", "arc-node/node_modules/x/.gitmodules", "plain/README.md"):
        _touch(tmp_path, rel)
    seen: list[tuple[list[str], str]] = []
    done = init_submodules(tmp_path, run=lambda argv, cwd: seen.append((argv, cwd.as_posix())) or (0, ""))
    assert sorted(Path(c).relative_to(tmp_path).as_posix() for _a, c in seen) == [".", "arc-node"]
    argv = seen[0][0]
    assert argv[:1] == ["git"] and "core.hooksPath=/dev/null" in argv and "protocol.ext.allow=never" in argv
    assert argv[-4:] == ["submodule", "update", "--init", "--recursive"]
    assert all(d["ok"] for d in done)


def test_adding_a_target_fills_its_submodules_and_reports_failures(tmp_path: Path, monkeypatch: Any) -> None:
    from hackbot import hq, submodules
    from hackbot.config import HackbotConfig
    from hackbot.store import HuntStore

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    store = HuntStore(tmp_path / "x.db", config=cfg)
    repo = tmp_path / "ledger"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(n: i64) -> i64 {\n    set_total(n)\n}\n", encoding="utf-8")
    seen: list[Path] = []
    monkeypatch.setattr(submodules, "init_submodules", lambda root, **_k: seen.append(root) or [{"path": ".", "ok": False, "note": "offline"}])
    added = hq.add_target(store, cfg, repo, "ledger")
    assert seen == [repo.resolve()] and added["submodules"] == [{"path": ".", "ok": False, "note": "offline"}]


def test_a_hunters_copy_of_a_git_target_keeps_its_filled_submodules(tmp_path: Path, monkeypatch: Any) -> None:
    import subprocess

    from hackbot import hq, submodules
    from hackbot.config import HackbotConfig
    from hackbot.runner import LaneScheduler
    from hackbot.store import HuntStore

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    store = HuntStore(tmp_path / "x.db", config=cfg)
    repo = tmp_path / "vault"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(n: i64) -> i64 {\n    set_total(n)\n}\n", encoding="utf-8")
    (repo / ".gitmodules").write_text('[submodule "forge-std"]\n\tpath = lib/forge-std\n\turl = https://example.invalid/forge-std\n', encoding="utf-8")
    git = ["git", "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "-C", str(repo), "add", "."], check=True)
    subprocess.run([*git, "-C", str(repo), "commit", "-qm", "x"], check=True)
    (repo / "lib" / "forge-std" / "src").mkdir(parents=True)  # what `submodule update --init` left in the target
    (repo / "lib" / "forge-std" / "src" / "Test.sol").write_text("contract Test {}\n", encoding="utf-8")
    monkeypatch.setattr(submodules, "init_submodules", lambda root, **_k: [])
    added = hq.add_target(store, cfg, repo, "vault")
    store.conn.execute("UPDATE hypotheses SET fast_pass_done=1")
    store.conn.commit()
    ws = Path(LaneScheduler(store, config=cfg).plan_dispatches(added["target"])[0].pointer_envelope.workspace_dir)
    assert (ws / "lib" / "forge-std" / "src" / "Test.sol").is_file()


def test_a_whole_target_is_one_conveyor_assignment_over_every_file(tmp_path: Path, monkeypatch: Any) -> None:
    import json

    from hackbot import hq, submodules
    from hackbot.config import HackbotConfig
    from hackbot.hb import build_parser
    from hackbot.runner import LaneScheduler
    from hackbot.store import HuntStore

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    store = HuntStore(tmp_path / "x.db", config=cfg)
    repo = tmp_path / "multi"
    for name in ("a", "b"):
        (repo / name / "src").mkdir(parents=True)
        (repo / name / "src" / "lib.rs").write_text("pub fn transfer(n: i64) -> i64 {\n    set_total(n)\n}\n", encoding="utf-8")
    monkeypatch.setattr(submodules, "init_submodules", lambda root, **_k: [])
    added = hq.add_target(store, cfg, repo, "multi", whole=True)
    hyps = [dict(h) for h in store.list_hypotheses(added["target"])]
    assert added["slices"] == 1 and len(hyps) == 1 and hyps[0]["fast_pass_done"] == 1
    spec = json.loads(hyps[0]["slice_spec_json"])
    assert spec["repo_root"] == str(repo.resolve()) and spec["whole_target"] is True and hyps[0]["precommitted_bar"].startswith("Low+ ")
    (d,) = LaneScheduler(store, config=cfg).plan_dispatches(added["target"])
    assert d.run.task_kind == "conveyor"
    assert build_parser().parse_args(["hq", "add", "/r", "--whole"]).whole is True
