"""Each agent's first message (`hackbot-agent-prompts.md`, spec §3.1): the role's prompt as the document words it,
filled in, then the Pointer Envelope. The document is the only copy of the wording."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from hackbot.core.config import HackbotConfig

PROMPTS_DOC = "docs/specs/prompts.md"
PROMPTS_WEB_DOC = "docs/specs/prompts-web.md"
SECTION = {"scout_lead": 1, "scout_sub": 2, "coverage": 3, "prover": 4, "checker": 5, "tiebreaker": 6, "report": 7}
WEB_SECTION = {
    "cartographer": 1,
    "web_broad": 2,
    "web_deep": 3,
    "verifier": 4,
    "chainer": 5,
    "ideation": 6,
    "final_gate": 7,
    "report": 8,
}
SKILLS = {
    "scout_lead": ("bb-scout",),
    "prover": ("bb-prove",),
    "checker": ("bb-check",),
    "tiebreaker": ("bb-check",),
}
WEB_SKILLS: dict[str, tuple[str, ...]] = {
    "cartographer": ("bb-web-hunt",),
    "web_broad": ("bb-web-hunt", "bb-web-spa-xss", "bb-web-graphql"),
    "web_deep": ("bb-web-hunt", "bb-web-chain", "bb-web-graphql", "bb-web-oauth", "bb-web-spa-xss", "bb-web-races-ssrf", "bb-web-jwt-proto"),
    "verifier": ("bb-web-verify",),
    "jury": ("bb-web-verify",),
    "chainer": ("bb-web-chain",),
    "final_gate": ("bb-web-verify",),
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
    'hb verdict <N> proved ... --report <notes folder>/report-<N>.md --file approve --reason "..."',
]
_WEB_HUNTER_EXAMPLES = [
    'hb req GET "<in-scope-url>" --actor user_a   # clean JSON via WebScopeProxy (auto-sets flow_id, Content-Type, strips CDN noise; supports --json, --form, --stdin, --csrf-from)',
    'hb session import user_a --from-flow <login_flow_id> && hb crawl --actor user_a   # import creds zero-argv (or hb session set <actor> --cookies-stdin) + map logged-in pages, HTML forms, and OpenAPI schemas',
    "hb scope && hb session list && hb obj list && hb evidence-index && hb obs list --summary   # obs list also supports --path, --status, --actor, --body-grep",
    'hb sweep --mode autorize --actor-owner user_a --actor-probe user_b   # Autorize-style auto-replay of user_a 2xx endpoints as unauth & user_b (also --mode authz-matrix|fk-graft|workflow)',
    'hb probe "<url>" --actor user_a --mine-params both   # Arjun-style binary-search param miner (or --paths admin,debug for soft-404-collapsed path discovery)',
    'hb fact add ruled_out "<mechanism> — <why it holds>" --flow <flow_id>   # dead-end notebook (survives compaction)',
    'hb jwt inspect --token <jwt> && hb jwt tamper --actor user_a --mode alg_none --claims-json \'{"role":"admin"}\'',
    'hb race "<url>" -X POST --actor user_a --count 8 --body \'{"code":"WELCOME50"}\'',
    'hb oob new --label ssrf && hb oob list && hb oob poll --wait 10',
    'hb cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" && hb candidate add <notes folder>/cand-<slug>.md   # YAML frontmatter: title, at (list/url), version: live, then body story',
    'hb report lint <notes folder>/report-<slug>.md && hb verdict <N> <notes folder>/verdict-<N>.md --report <notes folder>/report-<slug>.md   # YAML frontmatter fenced with --- ... ---: verdict: proved, proof_flows: [...], control_flows: [...], severity: <low|medium|high|critical>, cvss: "CVSS:3.1/...", cwe: CWE-..., reason: "..."',
]
HB_EXAMPLES["cartographer"] = _WEB_HUNTER_EXAMPLES
HB_EXAMPLES["web_broad"] = _WEB_HUNTER_EXAMPLES
HB_EXAMPLES["web_deep"] = _WEB_HUNTER_EXAMPLES
HB_EXAMPLES["chainer"] = _WEB_HUNTER_EXAMPLES
HB_EXAMPLES["verifier"] = [
    "hb scope && hb candidate list && hb candidate show <N> && hb evidence-index",
    "hb obs get <flow_id1> <flow_id2> --brief   # batch brief summary (omit --brief for full headers/body; never read var/flows/ or /opt/hb-tools/bin/hb)",
    'hb jwt inspect --token <jwt> && hb cvss "CVSS:3.1/..."   # read-only JWT inspection & authoritative CVSS 3.1 calculator (copy its exact score; never hand-compute)',
    'hb report lint <notes folder>/report-<N>.md && hb verdict <N> <notes folder>/verdict-<N>.md   # YAML: verdict, proof_flows, control_flows, severity, cvss ("CVSS:3.1/..."), cwe, reason; attach --report <notes folder>/report-<N>.md if proved',
]
HB_EXAMPLES["final_gate"] = [
    "hb scope && hb candidate list && hb candidate show <N> && hb evidence-index",
    "hb obs get <flow_id1> <flow_id2> --brief   # batch brief summary (omit --brief for full headers & body, secrets auto-redacted; never read var/flows/, var/twins/, or /opt/hb-tools/bin/hb)",
    'hb jwt inspect --token <jwt> && hb cvss "CVSS:3.1/..."   # read-only JWT inspection & authoritative CVSS 3.1 calculator (copy its exact score; never hand-compute)',
    'hb report lint <notes folder>/report-<N>.md && hb verdict <N> <notes folder>/verdict-<N>.md --report <notes folder>/report-<N>.md --file approve   # YAML frontmatter fenced with --- ... ---: verdict: proved, proof_flows: [...], control_flows: [...], severity: <low|medium|high|critical matching CVSS>, cvss: "CVSS:3.1/...", cwe: CWE-..., reason: "..." (or --file hold --hold-reason "..." / drop --rule ... --reason "...")',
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


def load_sections(cfg: HackbotConfig, *, surface_type: str = "code") -> dict[int, str]:
    doc = PROMPTS_WEB_DOC if surface_type == "web" else PROMPTS_DOC
    return sections((cfg.repo_root / doc).read_text(encoding="utf-8"))


def skill_text(cfg: HackbotConfig, name: str) -> str:
    return (cfg.skills_dir / name / "SKILL.md").read_text(encoding="utf-8")


def skills_for(role: str) -> list[str]:
    """The role's skill(s). Code roles include `bb-domain-web3`; web roles return their exact `bb-web-*` list."""
    if role in WEB_SKILLS:
        return list(WEB_SKILLS[role])
    return [*SKILLS.get(role, ()), DOMAIN_SKILL] if role in SKILLS else []


def first_message(
    cfg: HackbotConfig,
    *,
    role: str,
    run_id: str,
    target: Any,
    brief: list[str],
    work_path: Path | None = None,
    notes_path: Path | None = None,
    script_mode: str = "off",
    earlier_run: dict[str, Any] | None = None,
    inline_skills: bool = False,
) -> str:
    """The role's prompt with its placeholders filled, the scout's subagent prompt for it to hand out, the brief,
    inlined skills for a harness that can't load Droid's (agy), and the Pointer Envelope."""
    surface = str(target["surface_type"])
    is_web = surface == "web" and role in WEB_SECTION
    texts = load_sections(cfg, surface_type="web" if is_web else "code")
    text = texts[WEB_SECTION[role] if is_web else SECTION[role]]
    fills = {
        "<target path>": str(target["source_path"]),
        "<shared folder>": str(target["shared_folder"]),
        "<target brief>": "below",
        "<work path>": str(work_path) if work_path else "",
        "<notes folder>": str(notes_path) if notes_path else "",
        "<which agent's>": "the candidate message says whose",
    }
    rerun = ""
    if earlier_run:
        rerun = f"On this rerun: the earlier run's candidates, verdicts and reasons are in {earlier_run['candidates_path']}, judged on commits {json.dumps(earlier_run['commit_shas'])}."
    text = _RERUN.sub(rerun, text)
    for key, value in fills.items():
        text = text.replace(key, value)
    parts = [text]
    if is_web and role in ("web_deep", "verifier", "chainer", "final_gate") and WEB_SECTION["report"] in texts:
        parts.append("Report format (§8):\n" + texts[WEB_SECTION["report"]])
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
    src_path = str(target["source_path"] or "").strip()
    envelope: dict[str, Any] = {
        "run_id": run_id,
        "role": role,
        "target_id": target["target_id"],
        "surface_type": target["surface_type"],
        **({"target_path": src_path} if src_path and surface not in ("web", "mobile") else {}),
        **({"work_path": str(work_path)} if work_path else {}),
        # Agents 3 and 4 get no shared folder: the scout's notes there can carry agent 2's verdicts.
        **({"shared_folder": str(target["shared_folder"])} if role not in ("checker", "tiebreaker") else {}),
        **({"notes_folder": str(notes_path)} if notes_path else {}),
        "script_mode": script_mode,
        "target_brief_lines": brief,
        **({"earlier_run": earlier_run} if earlier_run else {}),
        "hb_cli_examples": [
            ex.replace("<shared folder>", fills["<shared folder>"]).replace("<notes folder>", fills["<notes folder>"])
            for ex in HB_EXAMPLES.get(role, [])
        ],
    }
    parts.append("Pointer Envelope:\n```json\n" + json.dumps(envelope, indent=2) + "\n```")
    return "\n\n".join(parts)
