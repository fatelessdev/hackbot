"""Stage 0 must reach every language and every repository of a target (found preparing Eval #2 on Arc)."""

from __future__ import annotations

from pathlib import Path

import pytest

from hackbot.config import HackbotConfig
from hackbot.slicer import TargetSlicer
from hackbot.store import HuntStore


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_camel_case_state_changes_make_a_go_file_a_slice(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "svc/keys.go",
        "package svc\n\nfunc (s *Service) Rotate(id string) error {\n\tif err := s.VerifyCaller(id); err != nil {\n\t\treturn err\n\t}\n\treturn s.store.UpdateKey(id)\n}\n",
    )
    _brief, slices = TargetSlicer().slice_repo("p", tmp_path, patterns=[])
    assert [s.entry_points[0] for s in slices] == ["svc/keys.go::Rotate"]


def test_pascal_case_words_that_only_start_like_a_verb_are_not_state_changes(tmp_path: Path) -> None:
    _write(tmp_path, "a/cfg.go", "package a\n\nfunc Load() Settings {\n\treturn Settings{Updated: true}\n}\n")
    _brief, slices = TargetSlicer().slice_repo("p", tmp_path, patterns=[])
    assert slices == []


def test_a_folder_of_several_repositories_gives_each_its_share_of_slices(tmp_path: Path) -> None:
    for i in range(6):
        big = "".join(f"fn f{i}_{j}() {{ set_a(); update_b(); delete_c(); verify_d(); }}\n" for j in range(12))
        _write(tmp_path, f"big/src/m{i}.rs", big)
    (tmp_path / "big" / "Cargo.toml").write_text("[package]\nname='big'\n", encoding="utf-8")
    for i in range(2):
        _write(tmp_path, f"small/pkg/s{i}.go", f"package pkg\n\nfunc Do{i}() {{\n\tSetOwner()\n}}\n")
    (tmp_path / "small" / "go.mod").write_text("module small\n", encoding="utf-8")
    _brief, slices = TargetSlicer().slice_repo("p", tmp_path, patterns=[], max_slices=4)
    firsts = [s.entry_points[0].split("/", 1)[0] for s in slices]
    assert firsts.count("small") == 2 and firsts.count("big") == 2


def test_patterns_keep_to_the_surfaces_their_files_name(tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    tmp_cfg.repo_root = tmp_path / "repo"
    tmp_cfg.patterns_dir.mkdir(parents=True)
    (tmp_cfg.patterns_dir / "w.yaml").write_text(
        'id: "web-only"\ntitle: "Web only"\nsurfaces:\n  - "web"\nmatch_regex:\n  - "isAdmin"\n', encoding="utf-8"
    )
    rules = HuntStore(tmp_path / "x.db", config=tmp_cfg).load_patterns()
    assert [(r.pattern_id, r.name, r.surface_types) for r in rules] == [("web-only", "Web only", ["web"])]


def test_script_mode_comes_from_the_environment_for_eval_2(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HACKBOT_SCRIPT_MODE", "on")
    assert HackbotConfig().default_script_mode == "on"
    monkeypatch.setenv("HACKBOT_SCRIPT_MODE", "sideways")
    assert HackbotConfig().default_script_mode == "off"
    monkeypatch.delenv("HACKBOT_SCRIPT_MODE")
    assert HackbotConfig().default_script_mode == "off"
