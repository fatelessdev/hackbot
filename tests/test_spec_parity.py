"""Spec ↔ Code ↔ Skill 1:1 parity & budget invariants (`AGENTS.md` §3.3, Turn 67)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]

_STALE_SPEC_RE = re.compile(
    r"6 native[^\n]*hb_\*|8 native[^\n]*hb_\*"
    r"|\bhb_(?:state|finding|sweep_authz_fk_workflow|race_burst|oob_canary|js_decompile|http|browse|recon_js_subdomains)\b"
    r"|tool-schemas\.md"
    r"|hackbot-worktrees",
)
_EXCLUDED_LOGS = {"decision-log.md", "build-reconciliation-log.md"}
_CORE_WEB_SKILLS = {"bb-web-hunt", "bb-web-verify"}
_ALL_CAPS_BOOSTER_RE = re.compile(r"\b(?:MUST|CRITICAL|IMPORTANT|NEVER)\b")


def test_active_specs_and_docs_have_zero_stale_native_wrapper_or_worktree_refs() -> None:
    targets: list[Path] = [REPO_ROOT / "AGENTS.md", REPO_ROOT / "README.md"]
    targets.extend(sorted((REPO_ROOT / "docs").rglob("*.md")))
    targets.extend(sorted((REPO_ROOT / "skills").rglob("SKILL.md")))
    violations: list[str] = []
    for path in targets:
        if path.name in _EXCLUDED_LOGS or not path.is_file():
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            m = _STALE_SPEC_RE.search(line)
            if m:
                violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: stale ref {m.group(0)!r}")
    assert not violations, "Stale retired refs found:\n" + "\n".join(violations)


def test_web_skills_satisfy_droid_line_and_description_budgets() -> None:
    skill_files = sorted((REPO_ROOT / "skills").glob("bb-web-*/SKILL.md"))
    assert len(skill_files) >= 8
    for p in skill_files:
        txt = p.read_text(encoding="utf-8")
        lines = txt.splitlines()
        parts = txt.split("---", 2)
        assert len(parts) >= 3, f"Missing YAML frontmatter in {p}"
        fm = yaml.safe_load(parts[1]) or {}
        desc = str(fm.get("description") or "")
        assert 0 < len(desc) <= 200, f"{p.parent.name}: description length {len(desc)} > 200"
        cap = 55 if p.parent.name in _CORE_WEB_SKILLS else 30
        assert len(lines) <= cap, f"{p.parent.name}: {len(lines)} lines > {cap}"


def test_web_skill_registry_matches_specs_and_turn1_reminder_budget() -> None:
    """Every skill a web role auto-lists is a real budgeted SKILL.md, appears in both delivery specs, and the
    Turn-1 `name: description` reminder per role stays < 1,000 tokens (~4 chars/token)."""
    from hackbot.runtime.prompts import WEB_SKILLS

    delivery = (REPO_ROOT / "docs" / "specs" / "templates" / "tool-and-skill-delivery.md").read_text(encoding="utf-8")
    prompts_web = (REPO_ROOT / "docs" / "specs" / "prompts-web.md").read_text(encoding="utf-8")
    for role, skills in WEB_SKILLS.items():
        chars = 0
        for name in skills:
            path = REPO_ROOT / "skills" / name / "SKILL.md"
            assert path.is_file(), f"{role}: {name} has no SKILL.md"
            fm = yaml.safe_load(path.read_text(encoding="utf-8").split("---", 2)[1]) or {}
            chars += len(f"{name}: {fm.get('description') or ''}\n")
            assert f"| **`{name}`**" in delivery, f"{name} missing from tool-and-skill-delivery.md skill table"
            assert f"`{name}`" in prompts_web, f"{name} missing from prompts-web.md"
        assert chars < 4000, f"{role}: Turn-1 skill reminder {chars} chars (~{chars // 4} tokens) >= 1,000-token cap"


def test_web_skills_and_prompts_have_no_all_caps_boosters() -> None:
    """Active web skills (`skills/bb-web-*/SKILL.md`) and `docs/specs/prompts-web.md` must not use
    standalone ALL-CAPS boosters (`MUST`, `CRITICAL`, `IMPORTANT`, `NEVER`).
    Frozen `docs/specs/prompts.md` and v7 code skills (`bb-scout`, `bb-prove`, `bb-check`, `bb-domain-web3`)
    are intentionally excluded.
    """
    targets: list[Path] = sorted((REPO_ROOT / "skills").glob("bb-web-*/SKILL.md"))
    targets.append(REPO_ROOT / "docs" / "specs" / "prompts-web.md")
    violations: list[str] = []
    for path in targets:
        assert path.is_file(), f"Missing target file: {path}"
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            m = _ALL_CAPS_BOOSTER_RE.search(line)
            if m:
                violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: ALL-CAPS booster {m.group(0)!r}")
    assert not violations, "Standalone ALL-CAPS boosters found:\n" + "\n".join(violations)


def test_tracked_tests_have_zero_hardcoded_author_paths() -> None:
    forbidden = "/home/" + "fate1ess"
    violations: list[str] = []
    for path in sorted((REPO_ROOT / "tests").rglob("*.py")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if forbidden in line:
                violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: hardcoded {forbidden!r}")
    assert not violations, "Hardcoded author paths found in tracked tests:\n" + "\n".join(violations)


def test_no_test_outside_conftest_calls_set_config_none() -> None:
    violations: list[str] = []
    conftest_path = (REPO_ROOT / "tests" / "conftest.py").resolve()
    for path in sorted((REPO_ROOT / "tests").rglob("*.py")):
        if path.resolve() == conftest_path:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else node.func.attr
                if isinstance(node.func, ast.Attribute)
                else None
            )
            if (
                fn_name == "set_config"
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value is None
            ):
                violations.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno}: calls set_config(None) outside tests/conftest.py")
    assert not violations, "Disallowed set_config(None) calls found:\n" + "\n".join(violations)


def test_config_teardown_preserves_isolated_temp_db_path(
    tmp_path: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    import tests.conftest as conftest
    from hackbot.core.config import HackbotConfig, get_config, set_config

    host_db = (Path.home() / ".local" / "share" / "hackbot" / "hunt.sqlite").resolve()
    basetemp = tmp_path_factory.getbasetemp().resolve()

    # 1. Driving tmp_cfg teardown must restore the autouse isolated config instead of exposing host hunt.sqlite.
    tmp_cfg_fn = getattr(conftest.tmp_cfg, "__wrapped__", None) or getattr(
        conftest.tmp_cfg, "_fixture_function", conftest.tmp_cfg
    )
    gen = tmp_cfg_fn(tmp_path / "fixture-cfg")
    inner_cfg = next(gen)
    assert Path(get_config().db_path).resolve() == Path(inner_cfg.db_path).resolve()
    gen.close()

    after_fixture_db = Path(get_config().db_path).resolve()
    assert after_fixture_db != host_db
    assert after_fixture_db.is_relative_to(basetemp), f"{after_fixture_db} escaped pytest basetemp {basetemp}"

    # 2. Nested config override teardown must also restore the isolated config under pytest basetemp.
    prev = get_config()
    override = HackbotConfig(
        data_dir=tmp_path / "nested" / "data",
        var_dir=tmp_path / "nested" / "var",
        work_dir=tmp_path / "nested" / "work",
    )
    set_config(override)
    try:
        assert Path(get_config().db_path).resolve() == Path(override.db_path).resolve()
    finally:
        set_config(prev)

    after_nested_db = Path(get_config().db_path).resolve()
    assert after_nested_db != host_db
    assert after_nested_db.is_relative_to(basetemp), f"{after_nested_db} escaped pytest basetemp {basetemp}"
