"""Each agent's first message (`hackbot-agent-prompts.md`, spec §3.1): the role's prompt as the document words it,
filled in, then the Pointer Envelope. The document is the only copy of the wording."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from hackbot.core.config import MAX_REPLAYS_PER_DOCKET, HackbotConfig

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
    "web_deep": ("bb-web-hunt", "bb-web-chain", "bb-web-graphql", "bb-web-oauth", "bb-web-spa-xss", "bb-web-races-ssrf", "bb-web-jwt-proto", "bb-web-cache", "bb-web-realtime", "bb-web-desync"),
    "verifier": ("bb-web-verify",),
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
    "hb status   # check exact remaining hunt budget (elapsed_m/budget_m/remaining_m) and filed candidate counts",
    'hb req GET "<in-scope-url>" --actor user_a -H "Accept: application/json"   # clean JSON via WebScopeProxy (also --body \'...\' | --json \'...\' | --form \'...\' | --stdin | --csrf-from)',
    'hb session import user_a --from-flow <login_flow_id> && hb crawl --actor user_a   # import creds zero-argv (or hb session set <actor> --cookies-stdin) + map logged-in pages, HTML forms, and OpenAPI schemas',
    'agent-browser --proxy "$HB_PROXY_URL" open "<in-scope-url>" && agent-browser snapshot -i   # JS-rendered / SPA / visual inspection (auto-trusts ProxyCA; chain commands in one shell call; pass `--headers \'{"X-HB-Actor":"user_a"}\'` for auth; `screenshot <notes folder>/scratch/shot.png` + Read)',
    "hb scope && hb session list && hb obj list && hb evidence-index && hb obs list --summary   # obs list supports --path, --status, --actor, --body-grep; use `hb obs jwt <flow_id>` for decoded JWTs",
    'hb sweep --mode authz-matrix --actors unauth,user_a,user_b   # auto-sweeps top 2xx endpoints when URL omitted (also `--mode autorize --actor-owner user_a --actor-probe user_b`, `--mode fk-graft`, `--mode parser-diff`, `--mode workflow`, or `<url|flow_id> --mode soft404|error-precedence`)',
    'hb probe "<url>" --actor user_a --mine-params both|form|all   # Target-vocab-first, stability-gated param miner (check `incomplete`/`stopped_reason`; or --paths admin,debug)',
    'hb fact add ruled_out "<mechanism> — <why it holds>" --flow <flow_id>   # dead-end notebook (survives compaction; requires --flow)',
    'hb jwt inspect --actor user_a && hb jwt tamper --actor user_a --mode hs256 --pubkey-file <pem> --claims-json \'{"role":"admin"}\'   # modes: all|alg_none|hs256|kid|jku|claim',
    'hb race "<url>" -X POST --actor user_a --count 8 --body \'{"code":"WELCOME50"}\'',
    'hb desync "<url>" --mode cl-te|te-cl|h2-cl|h2-te --actor user_a   # bounded host-layer HTTP/1.1 & HTTP/2 framing timing diagnostic',
    'hb oob new --label ssrf && hb oob list && hb oob poll --wait 10',
    'Specialist micro-skills — load via Skill() when matched: JWT/PEM/JWKS -> bb-web-jwt-proto | async/webhook/SSRF/race -> bb-web-races-ssrf | GraphQL -> bb-web-graphql | OAuth/SSO -> bb-web-oauth | SPA/XSS -> bb-web-spa-xss | CDN/cache headers -> bb-web-cache | WebSocket/SSE -> bb-web-realtime | reverse-proxy/CDN framing -> bb-web-desync',
    'hb cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" && hb candidate add <notes folder>/cand-<slug>.md   # YAML frontmatter (or bare key: value): title, at, version: live, then body story',
    'hb report lint <notes folder>/report-<slug>.md && hb verdict <N> <notes folder>/verdict-<N>.md --report <notes folder>/report-<slug>.md   # YAML (fenced --- or bare key: value): verdict: proved, proof_flows: [...], control_flows: [...], severity, cvss, cwe, reason',
]
HB_EXAMPLES["cartographer"] = _WEB_HUNTER_EXAMPLES
HB_EXAMPLES["web_broad"] = _WEB_HUNTER_EXAMPLES
HB_EXAMPLES["web_deep"] = _WEB_HUNTER_EXAMPLES
HB_EXAMPLES["chainer"] = _WEB_HUNTER_EXAMPLES
HB_EXAMPLES["verifier"] = [
    "hb scope && hb candidate list && hb candidate show <N> && hb evidence-index",
    "hb obs get <flow_id1> <flow_id2> --brief && hb obs jwt <flow_id>   # batch flow summary + host-side sealed-token JWT header/claims/signature check (never read var/flows/ or /opt/hb-tools/bin/hb)",
    'hb prior <N> --stance real|drop|unsure --severity none|low|medium|high|critical --view "..."   # record blind reading of raw flows before unlocking hunter story',
    f'hb oracle replay <flow_id> --actor unauth   # host-executed deterministic replay through WebScopeProxy (<= {MAX_REPLAYS_PER_DOCKET} per candidate)',
    'hb cvss "CVSS:3.1/..."   # authoritative CVSS 3.1 calculator (copy its exact score; never hand-compute)',
    'hb report lint <notes folder>/report-<N>.md && hb verdict <N> <notes folder>/verdict-<N>.md   # YAML (fenced --- or bare key: value): verdict, proof_flows, control_flows, severity, cvss ("CVSS:3.1/..."), cwe, reason; attach --report <notes folder>/report-<N>.md if proved',
]
HB_EXAMPLES["final_gate"] = [
    "hb scope && hb candidate list && hb candidate show <N> && hb evidence-index",
    "hb obs get <flow_id1> <flow_id2> --brief && hb obs jwt <flow_id> [--pubkey-flow <pk_flow_id>]   # batch flow inspection (secrets auto-redacted) + host-side sealed-token JWT header/claims/signature oracle (never read var/flows/, var/twins/, or /opt/hb-tools/bin/hb)",
    'hb prior <N> --stance real|drop|unsure --severity none|low|medium|high|critical --view "..."   # record blind reading of raw proof/control flows before unlocking hunter story & draft report',
    f'hb oracle replay <flow_id> --actor unauth   # host-executed deterministic negative control / parameter replay through WebScopeProxy (<= {MAX_REPLAYS_PER_DOCKET} per candidate)',
    'hb cvss "CVSS:3.1/..."   # authoritative CVSS 3.1 calculator (copy its exact score verbatim; bind every non-None C/I/A/S:C metric to a verified flow_id)',
    'hb report lint <notes folder>/report-<N>.md && hb verdict <N> <notes folder>/verdict-<N>.md --report <notes folder>/report-<N>.md --file approve   # YAML (fenced --- or bare key: value): verdict: proved, proof_flows: [...], control_flows: [...], severity, cvss, cwe, reason (or --file hold --hold-reason "..." / drop --rule ... --reason "...")',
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


def load_sections(cfg: HackbotConfig, *, surface_type: str = "code", role: str = "") -> dict[int, str]:
    from hackbot.surfaces.registry import driver_for, has_driver

    doc = driver_for(surface_type).prompt_doc(role) if has_driver(surface_type) else PROMPTS_DOC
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
    from hackbot.surfaces.registry import driver_for, has_driver

    surface = str(target["surface_type"])
    drv = driver_for(surface) if has_driver(surface) else driver_for("code")
    doc = drv.prompt_doc(role)
    is_web_doc = doc == PROMPTS_WEB_DOC and role in WEB_SECTION
    texts = sections((cfg.repo_root / doc).read_text(encoding="utf-8"))
    text = texts[WEB_SECTION[role] if is_web_doc else SECTION[role]]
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
        if earlier_run.get("delta_manifest_path"):
            rerun += f" Changed files since those commits are listed in {earlier_run['delta_manifest_path']}."
    text = _RERUN.sub(rerun, text)
    for key, value in fills.items():
        text = text.replace(key, value)
    parts = [text]
    if is_web_doc and role in ("web_deep", "verifier", "chainer", "final_gate") and WEB_SECTION["report"] in texts:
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
        **({"target_path": src_path} if src_path and drv.uses_workcopy else {}),
        **({"work_path": str(work_path)} if work_path else {}),
        # Verification / judge roles get no shared folder: hunter notes there can leak verdicts or unverified claims.
        **({"shared_folder": str(target["shared_folder"])} if role not in ("checker", "tiebreaker", "verifier", "final_gate") else {}),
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
