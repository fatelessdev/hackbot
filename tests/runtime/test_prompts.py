"""First messages come from docs/hackbot-agent-prompts.md: every placeholder Hackbot owns is filled, and what is
left is command syntax for the agent (or the subagent's area, which the scout lead fills)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from hackbot.runtime import prompts
from hackbot.core.config import HackbotConfig

AGENT_SYNTAX = {"<N>", "<command>", "<candidate>", "<question>", "<answer>", "<ask id>", "<area>"}
TARGET = {"source_path": "/t/src", "shared_folder": "/t/shared", "target_id": "tgt_x", "surface_type": "code"}
EARLIER = {"candidates_path": "/t/shared/earlier-run.json", "commit_shas": {"": "abc123"}}


def message(cfg: HackbotConfig, role: str, **kw) -> tuple[str, dict]:
    text = prompts.first_message(cfg, role=role, run_id="run1", target=TARGET, brief=["Rust lending protocol"],
                                 work_path=Path("/t/work/prover"), **kw)
    body, envelope = text.split("Pointer Envelope:\n```json\n")
    return body, json.loads(envelope.removesuffix("\n```"))


def test_every_role_gets_its_prompt_filled(tmp_cfg: HackbotConfig) -> None:
    for role in ("scout_lead", "prover", "checker", "tiebreaker"):
        body, env = message(tmp_cfg, role, earlier_run=EARLIER)
        left = set(re.findall(r"<[^<>\n]{1,60}>", body))
        assert left <= AGENT_SYNTAX, (role, left - AGENT_SYNTAX)
        assert "Rust lending protocol" in body and env["role"] == role and env["target_path"] == "/t/src"
    lead, env = message(tmp_cfg, "scout_lead", earlier_run=EARLIER)
    assert "/t/shared/earlier-run.json" in lead and env["earlier_run"] == EARLIER
    assert "Give each subagent this prompt" in lead and "/t/shared" in lead.split("Give each subagent this prompt")[1]
    first, _ = message(tmp_cfg, "scout_lead")
    assert "earlier-run" not in first and "On this rerun" not in first


def test_agents_2_to_4_are_told_their_candidate_comes_later(tmp_cfg: HackbotConfig) -> None:
    for role in ("prover", "checker", "tiebreaker"):
        body, _ = message(tmp_cfg, role)
        assert "you hold none and `hb verdict` is refused" in body and "then end your turn" in body, role
        assert "/t/work/prover` is empty until" in body, role
    lead, _ = message(tmp_cfg, "scout_lead")
    assert "you hold none" not in lead


def test_agents_2_to_4_judge_the_claimed_impact_along_a_bounded_set_of_paths(tmp_cfg: HackbotConfig) -> None:
    for role in ("prover", "checker", "tiebreaker"):
        body, _ = message(tmp_cfg, role)
        assert "in the same component and its direct callers" in body, role
        assert "quote the consuming manifest or lockfile line" in body, role
    assert "**Think for yourself.**" in prompts.skill_text(tmp_cfg, "bb-prove")
    assert "**Your own reading first (`hb prior`).**" in prompts.skill_text(tmp_cfg, "bb-check")


def test_agents_3_and_4_read_for_themselves_before_the_earlier_work(tmp_cfg: HackbotConfig) -> None:
    for role in ("checker", "tiebreaker"):
        body, env = message(tmp_cfg, role)
        assert "**Your own reading first.**" in body and "hb prior <N> --stance real|drop|unsure" in body, role
        assert any(c.startswith("hb prior <N>") for c in env["hb_cli_examples"]), role
    checker, _ = message(tmp_cfg, "checker")
    assert "--same-reason yes" in checker and "draft report" in checker


def test_severity_comes_only_from_what_the_test_proves(tmp_cfg: HackbotConfig) -> None:
    for skill in ("bb-prove", "bb-check"):
        text = prompts.skill_text(tmp_cfg, skill)
        assert "Severity only from what the test proves." in text and "do **not** score `A:H`" in text or "doesn't support `A:H`" in text, skill
    report = prompts.load_sections(tmp_cfg)[prompts.SECTION["report"]]
    assert "**not demonstrated by the test**" in report


def test_agent_4_is_warned_it_runs_on_the_host_and_decides_filing(tmp_cfg: HackbotConfig) -> None:
    body, _ = message(tmp_cfg, "tiebreaker")
    assert "anything else runs unconfined on the Operator's machine" in body
    assert "--file approve" in body and "--file hold --hold-reason" in body


def test_agy_gets_its_skills_inline(tmp_cfg: HackbotConfig) -> None:
    body, _ = message(tmp_cfg, "checker", inline_skills=True)
    for name in prompts.skills_for("checker"):
        assert f'<skill name="{name}">' in body and prompts.skill_text(tmp_cfg, name).strip()[:200] in body
    plain, _ = message(tmp_cfg, "checker")
    assert "<skill name=" not in plain


def test_web_deep_gets_active_chaining_skill_and_budget_parity(tmp_cfg: HackbotConfig) -> None:
    import yaml

    assert "bb-web-chain" in prompts.skills_for("web_deep")

    t = {
        "target_id": "tgt_web",
        "surface_type": "web",
        "source_path": "",
        "shared_folder": str(tmp_cfg.work_dir / "tgt_web" / "shared"),
    }
    msg = prompts.first_message(
        tmp_cfg,
        role="web_deep",
        run_id="run_web1",
        target=t,
        brief=["Brief"],
        work_path=tmp_cfg.work_dir / "tgt_web" / "web_deep",
        notes_path=tmp_cfg.work_dir / "tgt_web" / "notes" / "web_deep",
    )
    assert "bb-web-chain" in msg
    assert "chain" in msg.lower() and "primitive" in msg.lower()

    skills_root = tmp_cfg.repo_root / "skills"
    core = {"bb-web-hunt", "bb-web-verify", "bb-web-chain"}
    for skill_dir in sorted(skills_root.glob("bb-web-*")):
        raw = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
        _, fm, body = raw.split("---", 2)
        meta = yaml.safe_load(fm)
        desc = str(meta.get("description") or "")
        assert 0 < len(desc) <= 200, f"{skill_dir.name}: description {len(desc)} > 200"
        cap = 55 if skill_dir.name in core else 30
        assert len(raw.splitlines()) <= cap, f"{skill_dir.name}: {len(raw.splitlines())} lines > {cap}"

    hunt_txt = prompts.skill_text(tmp_cfg, "bb-web-hunt")
    chain_txt = prompts.skill_text(tmp_cfg, "bb-web-chain")
    assert "bb-web-chain" in hunt_txt and "chain" in hunt_txt.lower()
    assert "<shared>/primitives.md" in chain_txt
    assert "settled-ledger.md" in chain_txt
