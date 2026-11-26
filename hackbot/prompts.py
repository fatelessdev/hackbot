"""Each agent's first message (`hackbot-agent-prompts.md`, spec §3.1): the role's prompt as the document words it,
filled in, then the Pointer Envelope. The document is the only copy of the wording."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from hackbot.config import HackbotConfig

PROMPTS_DOC = "docs/hackbot-agent-prompts.md"
SECTION = {"scout_lead": 1, "scout_sub": 2, "coverage": 3, "prover": 4, "checker": 5, "tiebreaker": 6, "report": 7}
SKILLS = {
    "scout_lead": ("bb-scout",),
    "prover": ("bb-prove",),
    "checker": ("bb-check",),
    "tiebreaker": ("bb-check",),
}
DOMAIN_SKILL = "bb-domain-web3"
_RERUN = re.compile(r"`<On a rerun:.*?>`", re.S)

HB_EXAMPLES = {
    "scout_lead": [
        'hb candidate add --title "..." --at repo/path.rs:120-140 --version "<commit or tag>" --story "..."',
        "hb candidate list",
        'hb answer <ask id> "..."',
        "hb scope",
    ],
    "prover": [
        "hb scope",
        "hb candidate show <N>",
        "cd <repo> && hb build -- cargo test -p <crate> exploit_",
        'hb verdict <N> drop --rule guard-holds --reason "..."',
    ],
}
HB_EXAMPLES["checker"] = [
    "hb scope",
    "hb candidate show <N>",
    'hb prior <N> --stance real --severity low --view "..."',
    "cd <repo> && hb build -- cargo test -p <crate> exploit_",
    'hb ask <N> "..."',
    'hb verdict <N> drop --rule guard-holds --same-reason no --reason "..."',
]
HB_EXAMPLES["tiebreaker"] = [
    *HB_EXAMPLES["checker"][:-1],
    'hb verdict <N> proved ... --report <shared folder>/report-<N>.md --file approve --reason "..."',
]


def sections(doc: str) -> dict[int, str]:
    """`## N. Title` -> the section's quoted text (`> ` lines), paragraphs kept."""
    out: dict[int, str] = {}
    current: int | None = None
    lines: list[str] = []
    for line in doc.splitlines():
        m = re.match(r"^## (\d+)\.", line)
        if m:
            if current is not None:
                out[current] = "\n".join(lines).strip()
            current, lines = int(m.group(1)), []
        elif current is not None and line.startswith(">"):
            lines.append(line[1:].removeprefix(" "))
    if current is not None:
        out[current] = "\n".join(lines).strip()
    return out


def load_sections(cfg: HackbotConfig) -> dict[int, str]:
    return sections((cfg.repo_root / PROMPTS_DOC).read_text(encoding="utf-8"))


def skill_text(cfg: HackbotConfig, name: str) -> str:
    return (cfg.skills_dir / name / "SKILL.md").read_text(encoding="utf-8")


def skills_for(role: str) -> list[str]:
    """The role's skill plus the domain skill, which the prompts load only when a candidate is in contract or
    protocol code; any target may have some."""
    return [*SKILLS.get(role, ()), DOMAIN_SKILL] if role in SKILLS else []


def first_message(
    cfg: HackbotConfig,
    *,
    role: str,
    run_id: str,
    target: Any,
    brief: list[str],
    work_path: Path | None = None,
    script_mode: str = "off",
    earlier_run: dict[str, Any] | None = None,
    inline_skills: bool = False,
) -> str:
    """The role's prompt with its placeholders filled, the scout's subagent prompt for it to hand out, the brief,
    inlined skills for a harness that can't load Droid's (agy), and the Pointer Envelope."""
    texts = load_sections(cfg)
    text = texts[SECTION[role]]
    fills = {
        "<target path>": str(target["source_path"]),
        "<shared folder>": str(target["shared_folder"]),
        "<target brief>": "below",
        "<work path>": str(work_path) if work_path else "",
        "<which agent's>": "the candidate message says whose",
    }
    rerun = ""
    if earlier_run:
        rerun = f"On this rerun: the earlier run's candidates, verdicts and reasons are in {earlier_run['candidates_path']}, judged on commits {json.dumps(earlier_run['commit_shas'])}."
    text = _RERUN.sub(rerun, text)
    for key, value in fills.items():
        text = text.replace(key, value)
    parts = [text]
    if role == "scout_lead":
        sub = texts[SECTION["scout_sub"]]
        for key in ("<target path>", "<shared folder>"):
            sub = sub.replace(key, fills[key])
        parts.append("Give each subagent this prompt, with its area filled in:\n\n" + sub)
    if brief:
        parts.append("Target brief:\n" + "\n".join(brief))
    if inline_skills:
        names = skills_for(role)
        parts.append("Your skills are below; you don't need to load them. " + ", ".join(names) + ".")
        parts += [f"<skill name=\"{n}\">\n{skill_text(cfg, n)}\n</skill>" for n in names]
    envelope: dict[str, Any] = {
        "run_id": run_id,
        "role": role,
        "target_id": target["target_id"],
        "surface_type": target["surface_type"],
        "target_path": str(target["source_path"]),
        **({"work_path": str(work_path)} if work_path else {}),
        "shared_folder": str(target["shared_folder"]),
        "script_mode": script_mode,
        "target_brief_lines": brief,
        **({"earlier_run": earlier_run} if earlier_run else {}),
        "hb_cli_examples": HB_EXAMPLES.get(role, []),
    }
    parts.append("Pointer Envelope:\n```json\n" + json.dumps(envelope, indent=2) + "\n```")
    return "\n\n".join(parts)
