"""Spec ↔ Code ↔ Skill 1:1 parity & budget invariants (`AGENTS.md` §3.3, Turn 67)."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]

_STALE_SPEC_RE = re.compile(
    r"6 native[^\n]*hb_\*|8 native[^\n]*hb_\*"
    r"|\bhb_(?:state|finding|sweep_authz_fk_workflow|race_burst|oob_canary|js_decompile|http|browse|recon_js_subdomains)\b"
    r"|tool-schemas\.md"
    r"|hackbot-worktrees",
)
_EXCLUDED_LOGS = {"decision-log.md", "build-reconciliation-log.md"}
_CORE_WEB_SKILLS = {"bb-web-hunt", "bb-web-verify", "bb-web-chain"}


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
