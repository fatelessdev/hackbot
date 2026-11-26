"""First messages come from docs/hackbot-agent-prompts.md: every placeholder Hackbot owns is filled, and what is
left is command syntax for the agent (or the subagent's area, which the scout lead fills)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from hackbot import prompts
from hackbot.config import HackbotConfig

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


def test_agents_2_to_4_judge_the_claimed_impact_along_any_path(tmp_cfg: HackbotConfig) -> None:
    for role in ("prover", "checker", "tiebreaker"):
        body, _ = message(tmp_cfg, role)
        assert "any other path in the shipped code" in body or "along any path in the shipped code" in body, role
    checker, _ = message(tmp_cfg, "checker")
    assert "form your own view from the code before you lean on agent 2's reasoning" in checker
    for skill in ("bb-prove", "bb-check"):
        assert "**Think for yourself.**" in prompts.skill_text(tmp_cfg, skill), skill


def test_agy_gets_its_skills_inline(tmp_cfg: HackbotConfig) -> None:
    body, _ = message(tmp_cfg, "checker", inline_skills=True)
    for name in prompts.skills_for("checker"):
        assert f'<skill name="{name}">' in body and prompts.skill_text(tmp_cfg, name).strip()[:200] in body
    plain, _ = message(tmp_cfg, "checker")
    assert "<skill name=" not in plain
