"""What Hackbot HQ shows and does: one composed reading, and the person's few actions.

Host side only, straight on the hunt database: nothing here is reachable through the gateway
socket, which sandboxed agents hold. Words are the page's own (plain, no internal terms).
"""

from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

from hackbot.core.config import HackbotConfig
from hackbot.core.report_lint import format_lint_errors, lint_report_text
from hackbot.runtime.gate import PLATFORMS, Filer
from hackbot.core.models import ANTI_AI_STATUSES, Fact, Program, Target, is_anti_ai_eligible
from hackbot.core.store import OPERATOR_NOTE, OPERATOR_NOTE_MAX, HuntStore
from hackbot.core.util import compute_scope_hash, new_ulid, parse_iso_ts, safe_json_loads, utc_now_iso

NOTE = OPERATOR_NOTE
ROLES = {
    "scout_lead": "Scout",
    "scout_sub": "Scout's helper",
    "prover": "Agent 2",
    "checker": "Agent 3",
    "tiebreaker": "Agent 4",
    # v8 Web / SPA / API roles
    "cartographer": "Cartographer",
    "web_broad": "Web Broad",
    "web_deep": "Web Deep",
    "verifier": "Verifier",
    "jury": "Jury",
    "chainer": "Chainer",
    "final_gate": "Final Gate",
}
DOING = {
    "scout_lead": "reading the code",
    "prover": "proving",
    "checker": "checking",
    "tiebreaker": "checking it last",
    "cartographer": "mapping the app",
    "web_broad": "auditing JS & endpoints",
    "web_deep": "hunting deep logic bugs",
    "verifier": "verifying evidence",
    "jury": "triaging evidence",
    "chainer": "chaining primitives",
    "final_gate": "final filing review",
}
STAGES = {  # a candidate's status, in words
    "queued": "waiting for agent 2", "proving": "agent 2 is proving it", "checking": "agent 3 is checking it",
    "tiebreak": "agent 4 is checking it last", "closed": "dropped", "reported": "report written", "held": "held for operator review", "unproved": "nobody could prove it",
}
RULES = {  # why a candidate was dropped (`hb verdict drop --rule`)
    "bar": "below the program's bar", "drop-list": "on the program's list of things it won't pay for", "scope": "out of scope",
    "policy": "against the program's rules", "fixed": "already fixed", "intended": "works as intended",
    "guard-holds": "a check stops it", "duplicate": "a duplicate",
}
SURFACES = {"code": "source code", "web3": "smart contracts", "web": "live web", "mobile": "mobile app"}
MAX_PARALLEL = 8
OPERATOR_EV = 5.0  # the person picked it: ranked with the best of what intake finds
KINDS = {  # the common weaknesses, in words
    "CWE-22": "Reaches files it shouldn't", "CWE-78": "Runs a command it shouldn't", "CWE-79": "Runs someone's script",
    "CWE-89": "Changes a database query", "CWE-190": "A number overflows", "CWE-285": "Missing permission check",
    "CWE-287": "Login can be skipped", "CWE-294": "An old message works again", "CWE-345": "Trusts who sent it without checking",
    "CWE-352": "Acts without your consent", "CWE-362": "Two things at once go wrong", "CWE-400": "Can be overloaded",
    "CWE-639": "Reaches someone else's data", "CWE-770": "No limit on what it uses", "CWE-839": "Takes a number it shouldn't",
    "CWE-841": "Steps can be skipped", "CWE-862": "Missing permission check", "CWE-863": "Wrong permission check",
    "CWE-918": "Makes requests for an attacker",
}


# ---------------------------------------------------------------- settings & heartbeat
def settings_path(cfg: HackbotConfig) -> Path:
    return cfg.var_dir / "hq.json"


def read_settings(cfg: HackbotConfig) -> dict[str, Any]:
    saved: Any = {}
    if settings_path(cfg).is_file():
        saved = safe_json_loads(settings_path(cfg).read_text(encoding="utf-8"), {})
    if not isinstance(saved, dict):
        saved = {}
    return {
        "paused": bool(saved.get("paused", True)),  # nothing hunts until the person says so
        "hunting": [str(t) for t in saved.get("hunting", [])],
        "max_parallel": max(1, min(MAX_PARALLEL, int(saved.get("max_parallel", 1)))),
        "auto_submit": bool(saved.get("auto_submit", False)),  # files nothing until the person says so
        "retry": int(saved.get("retry", 0)),  # bumped by "Try again": the loop clears what it paused
    }


def write_settings(cfg: HackbotConfig, **changes: Any) -> dict[str, Any]:
    now = {**read_settings(cfg), **changes}
    path = settings_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(now, indent=1), encoding="utf-8")
    tmp.replace(path)
    return now


def heartbeat_path(cfg: HackbotConfig) -> Path:
    return cfg.var_dir / "hq_heartbeat.json"


def read_heartbeat(cfg: HackbotConfig) -> dict[str, Any]:
    hb = safe_json_loads(heartbeat_path(cfg).read_text(encoding="utf-8"), {}) if heartbeat_path(cfg).is_file() else {}
    return hb if isinstance(hb, dict) else {}


def write_heartbeat(cfg: HackbotConfig, **state: Any) -> None:
    path = heartbeat_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"at": utc_now_iso(), **state}), encoding="utf-8")
    tmp.replace(path)


# ---------------------------------------------------------------- helpers
def _age(ts: str | None) -> int | None:
    return None if not ts else max(0, int((parse_iso_ts(utc_now_iso()) - parse_iso_ts(str(ts))).total_seconds()))


def model_name(model: Any) -> str:
    """``custom:opencode-go-deepseek-v4.1-flash`` as a person says it: ``DeepSeek V4.1 Flash``."""
    words = str(model or "").split("/")[-1].removeprefix("custom:").removeprefix("opencode-go-").removeprefix("claude-plan-").removesuffix("-contributor")
    if words != words.lower():
        return words
    if "neon" in words:
        return "Neon"
    known = {"deepseek": "DeepSeek", "glm": "GLM", "mimo": "MiMo", "gpt": "GPT", "opencode": "OpenCode"}
    out = " ".join(known.get(w, w[:1].upper() + w[1:]) for w in words.split("-") if w)
    out = re.sub(r"(?<=\d) (?=\d)", ".", out)
    return out.replace("GLM ", "GLM-").replace("GPT ", "GPT-")


def _split(rep: Any) -> bool:
    """The final reviewer held it (or the host did, under the target's bar): the person decides."""
    return str(rep["neon_verdict"] or "") in ("HOLD", "REJECT")


def _severity(store: HuntStore, rep: Any) -> str:
    v = store.latest_verdict(int(rep["cand_id"]), str(rep["written_by"]))
    return str(v["severity"] or "") if v else ""


def _final_reviewer(t: Any) -> str:
    """Who takes the last look before filing: Final Gate on web/mobile, Agent 4 (tiebreaker) on code/web3."""
    return ROLES["final_gate"] if t is not None and str(t["surface_type"]) in ("web", "mobile") else ROLES["tiebreaker"]


def filing(store: HuntStore, cfg: HackbotConfig, rep: Any) -> dict[str, Any]:
    """What happens to a report if the person says nothing: ``state``, ``in`` (seconds to go), ``words``."""
    def out(state: str, words: str, left: int | None = None) -> dict[str, Any]:
        return {"state": state, "words": words, "in": left}

    status = str(rep["operator_status"])
    cand = store.get_candidate(int(rep["cand_id"]))
    t = store.get_target(str(cand["target_id"])) if cand else None
    who = _final_reviewer(t)
    if status == "auto_submitted_neon":
        return out("filed", f"Filed for you after {who} cleared it.")
    if status == "captcha_paused":
        return out("captcha", "The platform wants a person: finish it in the bounty browser.")
    if status == "approved" and rep["submit_note"]:
        return out("stopped", str(rep["submit_note"]))
    if status != "pending":
        return out("none", "")
    prog = store.get_program(str(t["program_id"])) if t else None
    settings = read_settings(cfg)
    if rep["submit_note"]:
        return out("stopped", str(rep["submit_note"]))
    if not prog or prog["platform"] not in PLATFORMS:
        return out("yours", "It isn't on a bounty platform, so it won't file itself.")
    if _split(rep):
        return out("yours", f"{who} held it, so it won't file itself.")
    if not settings["auto_submit"]:
        return out("yours", "You file this one.")
    if settings["paused"]:
        return out("paused", "HQ paused: it won't file itself.")
    due = rep["auto_submit_after"]
    left = max(0, int((parse_iso_ts(str(due)) - parse_iso_ts(utc_now_iso())).total_seconds())) if due else 0
    when = f"in {left // 60 + 1}m" if left else "next"
    if not rep["neon_verdict"]:
        return out("yours", f"{who} gave no word on filing it, so it won't file itself.")
    return out("due", f"{who} cleared it. It files {when} unless you hold it.", left)


def _agent(r: Any) -> dict[str, Any]:
    role = str(r["role"])
    return {
        "run_id": r["run_id"],
        "target": r["target_id"],
        "role": ROLES.get(role, role),
        "doing": DOING.get(role, ""),
        "model": model_name(r["model_id"]),
        "chat": r["chat_id"],
        "candidate": r["current_cand_id"],
        "for": _age(r["started_at"]),
        "quiet": _age(r["last_progress_at"]),
    }


def _verdict(store: HuntStore, v: Any) -> dict[str, Any]:
    run = store.get_run(str(v["run_id"]))
    return {
        "who": ROLES.get(str(v["role"]), str(v["role"])),
        "model": model_name(run["model_id"]) if run else "",
        "chat": run["chat_id"] if run else None,
        "verdict": v["verdict"],
        "rule": v["drop_rule"],
        "why": RULES.get(str(v["drop_rule"]), "") if v["drop_rule"] else "",
        "reason": v["reason"],
        "duplicate_of": v["duplicate_of"],
        "severity": v["severity"],
        "age": _age(v["created_at"]),
    }


def _candidate_row(store: HuntStore, c: Any) -> dict[str, Any]:
    rep = store.report_for(int(c["cand_id"]))
    verdicts = [_verdict(store, v) for v in store.list_verdicts(int(c["cand_id"]))]
    return {
        "id": c["cand_id"],
        "title": c["title"],
        "where": safe_json_loads(c["locations_json"], []),
        "by": ROLES.get(str(c["reporter_title"]), str(c["reporter_title"])),
        "status": c["status"],
        "stage": STAGES.get(str(c["status"]), str(c["status"])),
        "verdicts": verdicts,
        "report": rep["report_id"] if rep else None,
        "age": _age(c["created_at"]),
    }


# ---------------------------------------------------------------- readings
_EVENTS = {
    "target_started": ("working", "Started"),
    "target_done": ("check", "Finished"),
    "target_paused": ("danger-triangle", "Stopped"),
    "target_resumed": ("working", "Going on"),
    "scout_ended": ("check", "The scout finished reading"),
    "candidate": ("pen-new-square", "New candidate"),
    "run_replaced": ("danger-triangle", "Replaced a stuck agent"),
    "waf_freeze": ("clock-circle", "Cooling down"),
    "filed": ("check", "Filed a report"),
    "not_filed": ("danger-triangle", "Couldn't file a report"),
    "file_error": ("danger-triangle", "Couldn't file a report"),
    "filing_retry_requested": ("working", "Retrying filing"),
    "handoff_waiting": ("danger-triangle", "Waiting for human browser action"),
    "handoff_completed": ("check", "Completed browser handoff"),
    # v8 web failure / steering / relay events (runtime/orchestrator.py, variants/relay.py, cli.py)
    "web_proxy_dead": ("danger-triangle", "The scope proxy stopped"),
    "target_gone_410": ("close-circle", "The target is gone (410)"),
    "hunter_steered": ("working", "Steered a hunter"),
    "safety_refusal": ("danger-triangle", "A model refused for safety"),
    "transient_retry": ("clock-circle", "Retrying after a hiccup"),
    "frontier_restarted": ("working", "Restarted the hunt frontier"),
    "run_ended_stuck": ("danger-triangle", "An agent ended stuck"),
    "outbox_error": ("danger-triangle", "Couldn't deliver a message"),
    "orchestrator_error": ("danger-triangle", "The orchestrator hit an error"),
    "relay_wave_started": ("working", "Started a relay wave"),
    "relay_wrapup_nudge": ("clock-circle", "Asked the relay to wrap up"),
    "web_coverage_gateway_down": ("danger-triangle", "Coverage check couldn't reach the gateway"),
    "operator_action": ("check", "You"),
    "operator": ("check", "You"),
}


def _event_target(store: HuntStore, e: dict[str, Any]) -> str:
    if e.get("target_id"):
        return str(e["target_id"])
    cand = e.get("cand_id")
    if cand is None and e.get("report_id"):
        rep = store.get_report(str(e["report_id"]))
        cand = rep["cand_id"] if rep else None
    if cand is None and e.get("run_id"):
        run = store.get_run(str(e["run_id"]))
        return str(run["target_id"]) if run else ""
    c = store.get_candidate(int(cand)) if cand is not None else None
    return str(c["target_id"]) if c else ""


def activity(store: HuntStore, cfg: HackbotConfig, *, limit: int = 3) -> list[dict[str, Any]]:
    """The last events in words, newest first. Only those that map cleanly: nothing is guessed."""
    path = cfg.events_log_path
    if not path.is_file():
        return []
    with path.open("rb") as f:
        f.seek(0, 2)
        f.seek(max(0, f.tell() - 512 * 1024))
        raw = f.read().decode("utf-8", errors="replace").splitlines()
    out: list[dict[str, Any]] = []
    for line in reversed(raw):
        e = safe_json_loads(line, None)
        if not isinstance(e, dict):
            continue
        kind = str(e.get("kind"))
        if kind == "verdict":
            words = {"proved": "proved it", "drop": "dropped it", "unproved": "couldn't prove it"}.get(str(e.get("verdict")), str(e.get("verdict")))
            icon, title = ("shield-check" if e.get("verdict") == "proved" else "close-circle"), f"{ROLES.get(str(e.get('role')), 'An agent')} {words}"
        elif kind == "final_look":
            who = _final_reviewer(store.get_target(_event_target(store, e)))
            icon, title = ("shield-check", f"{who} cleared a report") if e.get("verdict") == "SUBMIT_APPROVED" else ("info-circle", f"{who} held a report")
        elif kind in _EVENTS:
            icon, title = _EVENTS[kind]
            title = str(e.get("title") or title)
        else:
            continue
        cand = e.get("cand_id")
        if cand is None and e.get("report_id"):
            rep = store.get_report(str(e["report_id"]))
            cand = rep["cand_id"] if rep else None
        c = store.get_candidate(int(cand)) if cand is not None else None
        target = _event_target(store, e)
        under = f"{target} · {c['title']}" if c else str(e.get("why") or target or e.get("host") or "")
        out.append({"at": _age(e.get("ts")), "icon": icon, "title": title, "under": under, "candidate": c["cand_id"] if c else None, "target": target or None})
        if len(out) >= limit:
            break
    return out


def week(store: HuntStore) -> dict[str, Any]:
    since = parse_iso_ts(utc_now_iso()) - timedelta(days=7)
    rows = [c for t in store.list_targets() for c in store.list_candidates(str(t["target_id"])) if parse_iso_ts(str(c["created_at"])) >= since]
    count = {s: sum(1 for c in rows if c["status"] == s) for s in ("closed", "reported", "held", "unproved")}
    return {"candidates": len(rows), "dropped": count["closed"], "reported": count["reported"], "held": count["held"], "unproved": count["unproved"],
            "open": len(rows) - sum(count.values())}


def _target_warning(t: Any, prog: Any) -> str | None:
    """Persistent readiness warning for a target shown in Hackbot HQ."""
    surface = str(t["surface_type"])
    if surface in ("code", "web3"):
        source = str(t["source_path"] or "").strip()
        if source:
            repo = Path(source)
            if repo.is_dir():
                from hackbot.surfaces.registry import load_surface_module

                workcopy = load_surface_module("code", "workcopy")
                if not workcopy.head_shas(repo):
                    if not workcopy.repos(repo):
                        return "No git repository in it: agents can't prove anything here until it has a commit."
                    return "Git repository has no commits yet: agents can't prove anything here until it has a commit."
        return None
    if surface == "web" and prog is not None:
        anti_ai = str(prog["anti_ai_status"] or "unknown")
        if anti_ai in ("unknown", "restricted"):
            return f"anti_ai_status={anti_ai}: verify program AI policy manually before starting hunt"
    return None


def _target_row(store: HuntStore, t: Any, running: list[Any], settings: dict[str, Any], hb: dict[str, Any]) -> dict[str, Any]:
    tid = str(t["target_id"])
    prog = store.get_program(str(t["program_id"]))
    cands = store.list_candidates(tid)
    reports = store.list_reports(target_id=tid)
    gaps = safe_json_loads(t["coverage_gaps_json"], {}) or {}
    paused = hb.get("paused") if isinstance(hb.get("paused"), dict) else {}
    return {
        "id": tid,
        "name": prog["handle"] if prog else tid,
        "about": SURFACES.get(str(t["surface_type"]), str(t["surface_type"])),
        "surface": str(t["surface_type"]),
        "status": t["status"],
        "hunting": tid in settings["hunting"],
        "paused": (str(paused.get(tid) or "") or "Stopped") if t["status"] == "paused" else "",
        "warning": _target_warning(t, prog),
        "scout": {"ended": _age(t["scout_ended_at"]), "unread": len(gaps.get("unread") or []) if isinstance(gaps, dict) else 0},
        "queue": {s: sum(1 for c in cands if c["status"] == s) for s in ("queued", "proving", "checking", "tiebreak", "closed", "reported", "held", "unproved")},
        "agents": sum(1 for r in running if r["target_id"] == tid),
        "for_you": sum(1 for r in reports if r["operator_status"] in ("pending", "approved", "captcha_paused"))
        + len(store.list_handoffs(status="waiting_human", target_id=tid, browser="browser_a")),
        "age": _age(t["updated_at"]),
    }


def snapshot(store: HuntStore, cfg: HackbotConfig, *, frozen: dict[str, float] | None = None, gateway: bool = False) -> dict[str, Any]:
    settings = read_settings(cfg)
    hb = read_heartbeat(cfg)
    running = [r for r in store.list_runs(status="running") if r["role"] != "scout_sub"]
    waiting: list[dict[str, Any]] = []
    open_handoffs = store.list_handoffs(status="waiting_human")
    handoff_by_report = {str(h["report_id"]): h for h in open_handoffs if h["report_id"]}
    attached_handoffs: set[str] = set()
    for rep in [
        *store.list_reports(operator_status="pending"),
        *store.list_reports(operator_status="approved"),
        *store.list_reports(operator_status="captcha_paused"),
    ]:
        kind = "captcha" if rep["operator_status"] == "captcha_paused" else "split" if _split(rep) else "report"
        c = store.get_candidate(int(rep["cand_id"]))
        item: dict[str, Any] = {
            "kind": kind,
            "report": rep["report_id"],
            "candidate": rep["cand_id"],
            "target": c["target_id"],
            "severity": _severity(store, rep),
            "title": rep["polished_title"] or rep["title"],
            "age": _age(rep["created_at"]),
            "filing": filing(store, cfg, rep),
        }
        hoff = handoff_by_report.get(str(rep["report_id"]))
        if hoff is not None:
            item["handoff"] = hoff["handoff_id"]
            item["browser"] = hoff["browser"]
            item["url"] = hoff["url"]
            attached_handoffs.add(str(hoff["handoff_id"]))
        waiting.append(item)
    for h in open_handoffs:
        if str(h["handoff_id"]) in attached_handoffs:
            continue
        waiting.append(
            {
                "kind": "handoff",
                "handoff": h["handoff_id"],
                "browser": h["browser"],
                "target": h["target_id"],
                "actor": h["actor_profile"],
                "report": h["report_id"],
                "url": h["url"],
                "title": h["message"]
                or ("Human action required in Browser A" if h["browser"] == "browser_a" else "Human action required in Browser B"),
                "age": _age(h["created_at"]),
            }
        )
    paused = hb.get("paused") if isinstance(hb.get("paused"), dict) else {}
    for t in store.list_targets(status="paused"):
        waiting.append({"kind": "paused", "target": t["target_id"], "title": str(paused.get(str(t["target_id"])) or "Stopped"), "age": _age(t["updated_at"])})
    rank = {"captcha": 0, "handoff": 0, "report": 0, "split": 1, "paused": 2}
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    waiting.sort(key=lambda w: (rank[w["kind"]], sev.get(str(w.get("severity")), 9)))
    beat = _age(hb.get("at"))
    return {
        "ok": True,
        "settings": settings,
        "loop": {"alive": beat is not None and beat < 60, "beat": beat},
        "gateway": gateway,
        "cooling": [{"host": h, "for": int(s)} for h, s in sorted((frozen or {}).items())],
        "agents": [_agent(r) for r in running],
        "waiting": waiting,
        "targets": [_target_row(store, t, running, settings, hb) for t in store.list_targets()],
        "week": week(store),
        "activity": activity(store, cfg),
    }


def target_detail(store: HuntStore, target_id: str, cfg: HackbotConfig | None = None) -> dict[str, Any]:
    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    settings = read_settings(cfg or store.config)
    gaps = safe_json_loads(t["coverage_gaps_json"], {}) or {}
    order = {"tiebreak": 0, "checking": 1, "proving": 2, "queued": 3, "held": 4, "reported": 5, "unproved": 6, "closed": 7}
    cands = sorted((_candidate_row(store, c) for c in store.list_candidates(target_id)), key=lambda c: (order.get(str(c["status"]), 9), -int(c["id"])))
    runs = [r for r in reversed(store.list_runs(target_id=target_id)) if r["role"] != "scout_sub"]
    notes, learned = [], []
    for f in store.conn.execute("SELECT * FROM facts WHERE target_id=? AND superseded_by IS NULL ORDER BY created_at DESC", (target_id,)):
        text = str(f["summary"])
        item = {"id": f["fact_id"], "text": text.removeprefix(NOTE), "age": _age(f["created_at"])}
        (notes if text.startswith(NOTE) else learned).append(item)
    return {
        "ok": True,
        "id": target_id,
        "surface": str(t["surface_type"]),
        "status": t["status"],
        "hunting": target_id in settings["hunting"],
        "hq_paused": settings["paused"],
        "scout": {
            "ended": _age(t["scout_ended_at"]),
            "unread": (gaps.get("unread") or []) if isinstance(gaps, dict) else [],
            "reasons": (gaps.get("reasons") or "") if isinstance(gaps, dict) else "",
        },
        "candidates": cands,
        "agents": [{**_agent(r), "status": r["status"]} for r in runs],
        "notes": notes,
        "learned": learned,
    }


_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_MD_FENCE_RE = re.compile(r"^(`{3,}|~{3,})\s*([^\s`~]*)\s*$")
_MD_UL_RE = re.compile(r"^\s*[-*+]\s+(.*)$")
_MD_OL_RE = re.compile(r"^\s*\d+[.)]\s+(.*)$")
_MD_BQ_RE = re.compile(r"^\s*>\s?(.*)$")
_MD_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_MD_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_MD_BOLD_STAR_RE = re.compile(r"\*\*([^*]+)\*\*")
_MD_BOLD_UNDER_RE = re.compile(r"(?<!\w)__([^_]+)__(?!\w)")
_MD_ITALIC_STAR_RE = re.compile(r"(?<!\*)\*([^*\n]+)\*(?!\*)")
_MD_ITALIC_UNDER_RE = re.compile(r"(?<!\w)_([^_\n]+)_(?!\w)")
_MD_STRIKE_RE = re.compile(r"~~([^~]+)~~")

_BINARY_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".pdf",
    ".webm", ".mp4", ".mov", ".zip", ".gz", ".tar", ".tgz", ".wasm",
    ".bin", ".exe", ".so", ".dylib", ".ttf", ".woff", ".woff2",
})


def _strip_inline_markdown(text: str) -> str:
    """Remove raw inline Markdown markers while preserving snake_case identifiers."""
    out = _MD_LINK_RE.sub(lambda m: m.group(1) if m.group(1).strip() == m.group(2).strip() else f"{m.group(1)} ({m.group(2)})", text)
    out = _MD_INLINE_CODE_RE.sub(r"\1", out)
    out = _MD_BOLD_STAR_RE.sub(r"\1", out)
    out = _MD_BOLD_UNDER_RE.sub(r"\1", out)
    out = _MD_ITALIC_STAR_RE.sub(r"\1", out)
    out = _MD_ITALIC_UNDER_RE.sub(r"\1", out)
    out = _MD_STRIKE_RE.sub(r"\1", out)
    return out


def _split_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|") and not stripped.endswith(r"\|"):
        stripped = stripped[:-1]
    cells: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in stripped:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "|":
            cells.append(_strip_inline_markdown("".join(buf).strip()))
            buf = []
        else:
            buf.append(ch)
    cells.append(_strip_inline_markdown("".join(buf).strip()))
    return cells


def parse_markdown_blocks(markdown: str) -> list[dict[str, Any]]:
    """Parse Markdown into typed JSON blocks for host-rendered HQ views."""
    if not markdown or not markdown.strip():
        return []
    lines = markdown.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    blocks: list[dict[str, Any]] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        # Fenced code block
        fm = _MD_FENCE_RE.match(line.strip())
        if fm:
            fence_char = fm.group(1)[0]
            fence_len = len(fm.group(1))
            lang = fm.group(2).strip()
            code_lines: list[str] = []
            i += 1
            while i < n:
                close = lines[i].strip()
                if close.startswith(fence_char * fence_len) and set(close) == {fence_char}:
                    i += 1
                    break
                code_lines.append(lines[i])
                i += 1
            blocks.append({"type": "code", "lang": lang, "code": "\n".join(code_lines)})
            continue

        # ATX Heading
        hm = _MD_HEADING_RE.match(line.strip())
        if hm:
            blocks.append({
                "type": "heading",
                "level": len(hm.group(1)),
                "text": _strip_inline_markdown(hm.group(2).strip()),
            })
            i += 1
            continue

        # GFM Table (header + separator row)
        if "|" in line and i + 1 < n and _MD_TABLE_SEP_RE.match(lines[i + 1]):
            headers = _split_table_row(line)
            i += 2
            rows: list[list[str]] = []
            while i < n and lines[i].strip() and "|" in lines[i]:
                row = _split_table_row(lines[i])
                if len(row) < len(headers):
                    row.extend([""] * (len(headers) - len(row)))
                elif len(row) > len(headers):
                    row = row[: len(headers)]
                rows.append(row)
                i += 1
            blocks.append({"type": "table", "headers": headers, "rows": rows})
            continue

        # Blockquote
        bqm = _MD_BQ_RE.match(line)
        if bqm:
            bq_lines: list[str] = []
            while i < n:
                m = _MD_BQ_RE.match(lines[i])
                if not m:
                    break
                bq_lines.append(_strip_inline_markdown(m.group(1).strip()))
                i += 1
            blocks.append({"type": "blockquote", "text": "\n".join(l for l in bq_lines if l)})
            continue

        # Unordered or ordered list
        ulm = _MD_UL_RE.match(line)
        olm = _MD_OL_RE.match(line) if not ulm else None
        if ulm or olm:
            ordered = olm is not None
            pat = _MD_OL_RE if ordered else _MD_UL_RE
            items: list[str] = []
            while i < n:
                m = pat.match(lines[i])
                if m:
                    items.append(_strip_inline_markdown(m.group(1).strip()))
                    i += 1
                    continue
                if lines[i].startswith(("  ", "\t")) and items and lines[i].strip():
                    items[-1] = f"{items[-1]} {_strip_inline_markdown(lines[i].strip())}"
                    i += 1
                    continue
                break
            blocks.append({"type": "list", "ordered": ordered, "items": items})
            continue

        # Paragraph
        para_lines: list[str] = []
        while i < n:
            cur = lines[i]
            if not cur.strip():
                break
            if (
                _MD_FENCE_RE.match(cur.strip())
                or _MD_HEADING_RE.match(cur.strip())
                or _MD_BQ_RE.match(cur)
                or _MD_UL_RE.match(cur)
                or _MD_OL_RE.match(cur)
                or ("|" in cur and i + 1 < n and _MD_TABLE_SEP_RE.match(lines[i + 1]))
            ):
                break
            para_lines.append(_strip_inline_markdown(cur.strip()))
            i += 1
        if para_lines:
            blocks.append({"type": "paragraph", "text": " ".join(para_lines)})

    return blocks


def _output(path: Any, limit: int = 20_000) -> dict[str, Any]:
    if not path:
        return {"text": "", "total_bytes": 0, "truncated": False}
    try:
        p = Path(str(path))
        total_bytes = p.stat().st_size
        with p.open("rb") as f:
            raw = f.read(limit)
        return {
            "text": raw.decode("utf-8", errors="replace"),
            "total_bytes": total_bytes,
            "truncated": total_bytes > limit,
        }
    except OSError:
        return {"text": "(missing)", "total_bytes": 0, "truncated": False}


def _enrich_chain_of(store: HuntStore, raw_chain: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_chain, list):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw_chain:
        try:
            pid = int(entry)
        except (TypeError, ValueError):
            continue
        parent = store.get_candidate(pid)
        if parent is not None:
            status = str(parent["status"])
            out.append({
                "id": pid,
                "title": str(parent["title"]),
                "status": status,
                "stage": STAGES.get(status, status),
                "exists": True,
            })
        else:
            out.append({
                "id": pid,
                "title": f"Candidate {pid}",
                "status": "unknown",
                "stage": "unknown",
                "exists": False,
            })
    return out


def finding_detail(store: HuntStore, cand_id: int, cfg: HackbotConfig | None = None) -> dict[str, Any]:
    """One candidate: what the scout said, every verdict with its proof, and its report."""
    c = store.get_candidate(int(cand_id))
    if not c:
        raise KeyError(f"candidate {cand_id} not found")
    rep = store.report_for(int(cand_id))
    verdicts = []
    for v in store.list_verdicts(int(cand_id)):
        item = _verdict(store, v)
        if "primitive_summary" in v.keys() and v["primitive_summary"]:
            item["primitive_summary"] = str(v["primitive_summary"])
        if "origin_tag" in v.keys() and v["origin_tag"]:
            item["origin_tag"] = str(v["origin_tag"])
        if v["verdict"] == "proved":
            raw_artifacts = safe_json_loads(v["proof_artifacts_json"], {}) if "proof_artifacts_json" in v.keys() else {}
            web_proof = raw_artifacts if isinstance(raw_artifacts, dict) and any(raw_artifacts.get(k) for k in ("proof_flows", "oob_hits", "artifacts")) else None
            item |= {
                "exploit": {"cmd": v["exploit_cmd"], "out": _output(v["exploit_output_path"])},
                "control": {"cmd": v["control_cmd"], "out": _output(v["control_output_path"])},
                "web_proof": web_proof,
                "proof_by": ROLES.get(str(v["proof_author"] or v["role"]), str(v["proof_author"] or v["role"])),
                "cwe": v["cwe"],
                "kind": KINDS.get(str(v["cwe"]), ""),
                "cvss": v["cvss_vector"],
                "files": sorted(p.name for p in Path(str(v["change_set_dir"])).glob("*.patch")) if v["change_set_dir"] else [],
            }
        verdicts.append(item)
    report = None
    if rep:
        md = str(rep["polished_markdown"] or rep["markdown"] or "")
        report = {
            "id": rep["report_id"],
            "by": ROLES.get(str(rep["written_by"]), ""),
            "self_proved": bool(rep["self_proved"]),
            "title": rep["polished_title"] or rep["title"],
            "markdown": md,
            "blocks": parse_markdown_blocks(md),
            "neon": {"verdict": rep["neon_verdict"], "note": rep["neon_note"] or ""} if rep["neon_verdict"] else None,
            "split": _split(rep),
            "severity": _severity(store, rep),
            "filing": filing(store, cfg or store.config, rep),
            "operator": rep["operator_status"],
            "url": rep["submission_url"],
        }
    return {
        **_candidate_row(store, c),
        "ok": True,
        "target": c["target_id"],
        "story": c["attacker_story"],
        "version": c["shipped_version"],
        "already_checked": c["already_checked"],
        "new_evidence": c["new_evidence"],
        "chain_of": _enrich_chain_of(store, safe_json_loads(c["chain_of_json"], [])),
        "verdicts": verdicts,
        "report": report,
        "folder": str(store.candidate_dir(int(cand_id))),
    }


EVIDENCE_MAX_BYTES = 20_000
EVIDENCE_MAX_RESPONSE_BYTES = 65_536
EVIDENCE_MAX_FLOW_FILE_BYTES = 16 * 1024 * 1024
EVIDENCE_MAX_HEADER_COUNT = 64
EVIDENCE_MAX_HEADER_VALUE_CHARS = 2_048


def _read_flow_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        with gzip.open(path, "rb") as gz:
            raw_bytes = gz.read(EVIDENCE_MAX_FLOW_FILE_BYTES + 1)
        if len(raw_bytes) > EVIDENCE_MAX_FLOW_FILE_BYTES:
            return {}
        parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, ValueError):
        try:
            with path.open("rb") as f:
                raw_bytes = f.read(EVIDENCE_MAX_FLOW_FILE_BYTES + 1)
            if len(raw_bytes) > EVIDENCE_MAX_FLOW_FILE_BYTES:
                return {}
            parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            return parsed if isinstance(parsed, dict) else {}
        except (OSError, ValueError):
            return {}


def _cap_headers(
    raw: Any,
    *,
    max_count: int = EVIDENCE_MAX_HEADER_COUNT,
    max_value_chars: int = EVIDENCE_MAX_HEADER_VALUE_CHARS,
) -> tuple[dict[str, str], bool]:
    if not isinstance(raw, dict):
        return {}, False
    out: dict[str, str] = {}
    truncated = False
    for idx, (k, v) in enumerate(raw.items()):
        if idx >= max_count:
            truncated = True
            break
        key = str(k)[:256]
        val = str(v)
        if len(key) < len(str(k)) or len(val) > max_value_chars:
            truncated = True
            val = val[:max_value_chars]
        out[key] = val
    return out, truncated


def _json_byte_len(payload: dict[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


def _trim_str_field_to_fit(payload: dict[str, Any], field: str, budget: int) -> None:
    text = payload.get(field)
    if not isinstance(text, str) or not text:
        return
    if _json_byte_len(payload) <= budget:
        return
    lo, hi = 0, len(text)
    best = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        payload[field] = text[:mid]
        if _json_byte_len(payload) <= budget:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    payload[field] = text[:best]


def _cap_evidence_payload(payload: dict[str, Any], *, max_response_bytes: int) -> dict[str, Any]:
    """Ensure the serialized UTF-8 JSON response for `hb hq evidence` never exceeds `max_response_bytes`."""
    budget = max(512, int(max_response_bytes))
    if _json_byte_len(payload) <= budget:
        return payload
    payload["truncated"] = True
    for field in ("response_body", "request_body", "raw_request", "text"):
        if field in payload and _json_byte_len(payload) > budget:
            _trim_str_field_to_fit(payload, field, budget)
    for hdr_field in ("response_headers", "request_headers"):
        if hdr_field not in payload or _json_byte_len(payload) <= budget:
            continue
        hdrs = payload[hdr_field]
        if not isinstance(hdrs, dict):
            continue
        keys = list(hdrs.keys())
        while keys and _json_byte_len(payload) > budget:
            hdrs.pop(keys.pop(), None)
    return payload


def evidence_detail(
    store: HuntStore,
    cfg: HackbotConfig,
    cand_id: int,
    kind: str,
    ref: str,
    *,
    max_bytes: int = EVIDENCE_MAX_BYTES,
    max_response_bytes: int = EVIDENCE_MAX_RESPONSE_BYTES,
) -> dict[str, Any]:
    """Load on-demand HTTP flow details, raw OOB hit payload, or bounded candidate artifact preview."""
    c = store.get_candidate(int(cand_id))
    if not c:
        raise KeyError(f"candidate {cand_id} not found")
    ref = str(ref or "").strip()
    if not ref or "\x00" in ref:
        raise ValueError("evidence reference is required")

    if kind == "flow":
        obs = store.get_observation(ref)
        if not obs:
            raise KeyError(f"flow {ref} not found")
        if str(obs["target_id"]) != str(c["target_id"]):
            raise ValueError(f"flow {ref} does not belong to target {c['target_id']}")
        raw = _read_flow_json(Path(str(obs["flow_file_ref"] or "")))
        req_body_raw = raw.get("request_body")
        resp_body_raw = raw.get("response_body") if "response_body" in raw else raw.get("body")
        req_body_str = (
            req_body_raw
            if isinstance(req_body_raw, str)
            else (json.dumps(req_body_raw, indent=2) if req_body_raw is not None else "")
        )
        resp_body_str = (
            resp_body_raw
            if isinstance(resp_body_raw, str)
            else (json.dumps(resp_body_raw, indent=2) if resp_body_raw is not None else "")
        )
        req_hdrs, req_hdrs_trunc = _cap_headers(raw.get("request_headers"))
        resp_hdrs, resp_hdrs_trunc = _cap_headers(raw.get("response_headers") or raw.get("headers"))
        truncated = len(req_body_str) > max_bytes or len(resp_body_str) > max_bytes or req_hdrs_trunc or resp_hdrs_trunc
        return _cap_evidence_payload(
            {
                "ok": True,
                "kind": "flow",
                "ref": ref,
                "flow_id": str(obs["flow_id"]),
                "ts": str(obs["ts"]),
                "actor": str(raw.get("actor") or obs["actor_profile"]),
                "method": str(raw.get("method") or obs["method"]),
                "host": str(obs["host"]),
                "path_shape": str(obs["path_shape"]),
                "url": str(raw.get("url") or f"https://{obs['host']}{obs['path_shape']}"),
                "status": int(raw.get("status", obs["status"])),
                "content_type": str(obs["content_type"] or ""),
                "body_len": int(obs["body_len"]),
                "request_headers": req_hdrs,
                "request_body": req_body_str[:max_bytes],
                "response_headers": resp_hdrs,
                "response_body": resp_body_str[:max_bytes],
                "truncated": truncated,
            },
            max_response_bytes=max_response_bytes,
        )

    if kind == "oob":
        hit = store.get_oob_hit(ref)
        if not hit:
            raise KeyError(f"OOB hit {ref} not found")
        if str(hit["target_id"]) != str(c["target_id"]):
            raise ValueError(f"OOB hit {ref} does not belong to target {c['target_id']}")
        raw_req = str(hit["raw_request"] or "")
        return _cap_evidence_payload(
            {
                "ok": True,
                "kind": "oob",
                "ref": ref,
                "hit_id": str(hit["hit_id"]),
                "probe_id": str(hit["probe_id"]),
                "protocol": str(hit["protocol"]),
                "remote_ip": str(hit["remote_ip"] or ""),
                "received_at": str(hit["received_at"]),
                "raw_request": raw_req[:max_bytes],
                "truncated": len(raw_req) > max_bytes,
            },
            max_response_bytes=max_response_bytes,
        )

    if kind == "artifact":
        cand_dir = store.candidate_dir(int(cand_id)).resolve()
        raw_path = Path(ref)
        candidate_paths: list[Path] = []
        if raw_path.is_absolute():
            candidate_paths.append(raw_path)
        else:
            candidate_paths.append(cand_dir / raw_path)
            for v in store.list_verdicts(int(cand_id)):
                cs_dir = v["change_set_dir"]
                if cs_dir:
                    candidate_paths.append(Path(str(cs_dir)) / raw_path)

        resolved: Path | None = None
        for idx, p in enumerate(candidate_paths):
            try:
                rp = p.resolve()
            except OSError:
                continue
            if not rp.is_relative_to(cand_dir):
                if idx == 0:
                    raise ValueError("artifact path must stay inside the candidate folder")
                continue
            if rp.is_file():
                resolved = rp
                break

        if resolved is None:
            raise KeyError(f"artifact {ref} not found")

        total_bytes = resolved.stat().st_size
        with resolved.open("rb") as f:
            sample = f.read(max_bytes)
        is_binary = (resolved.suffix.lower() in _BINARY_EXTS) or (b"\x00" in sample)
        if is_binary:
            return _cap_evidence_payload(
                {
                    "ok": True,
                    "kind": "artifact",
                    "ref": ref,
                    "name": resolved.name,
                    "binary": True,
                    "total_bytes": total_bytes,
                    "truncated": False,
                    "text": "",
                },
                max_response_bytes=max_response_bytes,
            )
        return _cap_evidence_payload(
            {
                "ok": True,
                "kind": "artifact",
                "ref": ref,
                "name": resolved.name,
                "binary": False,
                "total_bytes": total_bytes,
                "truncated": total_bytes > max_bytes,
                "text": sample.decode("utf-8", errors="replace"),
            },
            max_response_bytes=max_response_bytes,
        )

    raise ValueError(f"unknown evidence kind: {kind}")


# ---------------------------------------------------------------- what the person does
def _mark(store: HuntStore, title: str, **payload: Any) -> None:
    store.append_event("operator", {"title": title, **payload})


def set_paused(cfg: HackbotConfig, paused: bool) -> dict[str, Any]:
    return {"ok": True, "settings": write_settings(cfg, paused=paused)}


def set_hunting(store: HuntStore, cfg: HackbotConfig, target_id: str, on: bool, *, force: bool = False) -> dict[str, Any]:
    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    if on and str(t["surface_type"]) in ("web", "mobile") and not getattr(cfg, "allow_local_fixture_scope", False):
        p = store.get_program(str(t["program_id"]))
        anti_ai = str(p["anti_ai_status"]).strip().lower() if p is not None else "unknown"
        if not is_anti_ai_eligible(anti_ai):
            store.set_target_status(target_id, "paused")
            store.append_event(
                "anti_ai_denied",
                {
                    "target_id": target_id,
                    "program_id": str(t["program_id"]),
                    "anti_ai_status": anti_ai,
                    "via": "hq",
                },
            )
            raise ValueError(
                f"anti_ai_denied: target {target_id!r} has anti_ai_status={anti_ai!r}; "
                f"run `hb hq verify-policy {target_id} --status allowed|restricted [--policy-file <path>]` before starting hunt"
            )
    if on and force:
        if str(t["surface_type"]) not in ("code", "web3"):
            raise ValueError("--force re-audits unchanged commits; it only applies to code/web3 targets")
        store.force_full_reaudit(target_id)
        _mark(store, "You forced a full re-audit", target_id=target_id)
    if on and t["status"] == "done":  # Start on a finished target hunts it again, as a rerun
        store.set_target_status(target_id, "queued")
    settings = read_settings(cfg)
    now = [x for x in settings["hunting"] if x != target_id]
    resumed = bool(on and settings["paused"])
    changes: dict[str, Any] = {"hunting": [*now, target_id] if on else now}
    if on:
        changes["paused"] = False
    return {"ok": True, "resumed": resumed, "settings": write_settings(cfg, **changes)}


def verify_web_policy(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    *,
    status: str,
    policy_text: str | None = None,
    policy_file: Path | None = None,
) -> dict[str, Any]:
    """Record operator-verified Anti-AI status (and optional policy text) for a registered web/mobile target."""
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    if p is None:
        raise KeyError(f"program for {target_id} not found")
    clean_status = str(status or "").strip().lower()
    if clean_status not in ANTI_AI_STATUSES:
        raise ValueError(f"invalid anti_ai_status {status!r}; expected one of: allowed, restricted, prohibited, unknown")
    if policy_file is not None and policy_text is not None and policy_text != "":
        raise ValueError("pass either --policy-file or --policy-text, not both")
    if policy_file is not None:
        fp = Path(policy_file).expanduser().resolve()
        if not fp.is_file():
            raise ValueError(f"policy file not found: {fp}")
        resolved_policy = fp.read_text(encoding="utf-8", errors="replace")
    elif policy_text is not None:
        resolved_policy = policy_text
    else:
        resolved_policy = str(p["policy_text"] or "")

    now = utc_now_iso()
    store.conn.execute(
        "UPDATE programs SET anti_ai_status=?, policy_text=?, updated_at=? WHERE program_id=?",
        (clean_status, resolved_policy, now, str(p["program_id"])),
    )
    store.conn.commit()

    new_target_status = str(t["status"])
    if is_anti_ai_eligible(clean_status) and new_target_status == "paused":
        store.set_target_status(target_id, "queued")
        new_target_status = "queued"
    elif not is_anti_ai_eligible(clean_status) and new_target_status not in ("paused", "done"):
        store.set_target_status(target_id, "paused")
        new_target_status = "paused"
        hunting = [x for x in read_settings(cfg)["hunting"] if x != target_id]
        write_settings(cfg, hunting=hunting)

    _mark(
        store,
        "You verified web policy",
        target_id=target_id,
        program_id=str(p["program_id"]),
        anti_ai_status=clean_status,
    )
    return {
        "ok": True,
        "target": target_id,
        "program": str(p["program_id"]),
        "anti_ai_status": clean_status,
        "target_status": new_target_status,
        "policy_length": len(resolved_policy),
    }


def set_auto_submit(store: HuntStore, cfg: HackbotConfig, on: bool) -> dict[str, Any]:
    _mark(store, "You turned auto-submit on" if on else "You turned auto-submit off")
    return {"ok": True, "settings": write_settings(cfg, auto_submit=on)}


def retry(cfg: HackbotConfig) -> dict[str, Any]:
    """Try again what the loop paused (a target's failed turn) without pausing everything first."""
    return {"ok": True, "settings": write_settings(cfg, retry=read_settings(cfg)["retry"] + 1)}


def set_limit(cfg: HackbotConfig, n: int) -> dict[str, Any]:
    return {"ok": True, "settings": write_settings(cfg, max_parallel=max(1, min(MAX_PARALLEL, n)))}


def add_note(store: HuntStore, target_id: str, text: str) -> dict[str, Any]:
    t = store.get_target(target_id)
    text = " ".join(text.split())
    if not t or not text:
        raise ValueError("a note needs a target and some words")
    fact = Fact(fact_id=new_ulid("fact_"), program_id=str(t["program_id"]), target_id=target_id, fact_kind="policy", summary=NOTE + text[:OPERATOR_NOTE_MAX], created_at=utc_now_iso())
    store.insert_fact(fact)
    return {"ok": True, "fact": fact.fact_id}


def forget(store: HuntStore, fact_id: str) -> dict[str, Any]:
    cur = store.conn.execute("UPDATE facts SET superseded_by=fact_id WHERE fact_id=? AND superseded_by IS NULL", (fact_id,))
    store.conn.commit()
    if not cur.rowcount:
        raise KeyError(f"fact {fact_id} not found")
    return {"ok": True}


def decide(store: HuntStore, cfg: HackbotConfig, cand_id: int, action: str, reason: str | None = None, url: str | None = None) -> dict[str, Any]:
    """A report's buttons: ``approve`` (the report is copied; nothing is submitted), ``hold``, ``dismiss`` (not a bug)
    or ``submitted`` (the person filed it, with its URL). Any of them stops the auto-submit timer."""
    rep = store.report_for(int(cand_id))
    if rep is None:
        raise ValueError("that candidate has no report")
    if action == "approve":
        _title, md = rep["polished_title"] or rep["title"], rep["polished_markdown"] or rep["markdown"]
        lint_res = lint_report_text(str(md or ""))
        if not lint_res["ok"]:
            return {
                "ok": False,
                "report_id": str(rep["report_id"]),
                "operator_status": str(rep["operator_status"]),
                "error": format_lint_errors(lint_res),
                "issues": lint_res["issues"],
                "issue_count": lint_res["issue_count"],
            }
    done = Filer(store, cfg).operator_action(str(rep["report_id"]), action, note=reason, url=url)
    c = store.get_candidate(int(cand_id))
    if action == "dismiss" and reason and reason.strip():
        t = store.get_target(str(c["target_id"]))
        store.insert_fact(Fact(fact_id=new_ulid("fact_"), program_id=str(t["program_id"]), target_id=str(c["target_id"]), fact_kind="architecture",
                               summary=f"Not a bug ({c['title']}): {' '.join(reason.split())[:300]}", created_at=utc_now_iso()))
    _mark(store, {"approve": "You approved a report", "hold": "You held a report", "dismiss": "You said it's not a bug",
                  "submitted": "You filed a report"}[action], cand_id=int(cand_id))
    if action == "approve":
        title, md = rep["polished_title"] or rep["title"], rep["polished_markdown"] or rep["markdown"]
        return {**done, "ok": True, "report": f"# {title}\n\n{md}\n"}
    return {**done, "ok": True}


def retry_filing(store: HuntStore, cfg: HackbotConfig, cand_id: int) -> dict[str, Any]:
    """Clear a stopped or CAPTCHA-paused filing state and re-queue auto-submit."""
    rep = store.report_for(int(cand_id))
    if rep is None:
        raise ValueError("that candidate has no report")
    done = Filer(store, cfg).retry_filing(str(rep["report_id"]))
    _mark(store, "You retried auto-submit", cand_id=int(cand_id))
    return {**done, "ok": True}


def complete_handoff(
    store: HuntStore,
    cfg: HackbotConfig,
    handoff_id: str,
    *,
    url: str | None = None,
    broker: Any | None = None,
) -> dict[str, Any]:
    """Complete a pending Browser A or Browser B human handoff."""
    hoff = store.get_handoff(handoff_id)
    if hoff is None:
        raise KeyError(f"handoff {handoff_id} not found")
    if str(hoff["status"]) != "waiting_human":
        raise ValueError(f"handoff {handoff_id} is already {hoff['status']}")
    if str(hoff["browser"]) == "browser_a":
        if broker is None:
            from hackbot.surfaces.registry import load_surface_module

            broker = load_surface_module("web", "browse").BrowserABroker(store, config=cfg)
        res = broker.complete_handoff(handoff_id)
        if res.get("ok"):
            _mark(store, "You completed a browser handoff", handoff_id=handoff_id, target_id=hoff["target_id"])
        return res

    # Browser B handoff (CAPTCHA / login / 2FA during report filing)
    report_id = str(hoff["report_id"]) if hoff["report_id"] else None
    if report_id and url:
        Filer(store, cfg).operator_action(report_id, "submitted", url=url)
    else:
        store.resolve_handoff(handoff_id, status="completed")
    store.append_event(
        "handoff_completed",
        {
            "handoff_id": handoff_id,
            "browser": "browser_b",
            "target_id": hoff["target_id"],
            "report_id": report_id,
            **({"submission_url": url} if url else {}),
        },
    )
    _mark(store, "You completed a report handoff", handoff_id=handoff_id, report_id=report_id)
    return {
        "ok": True,
        "handoff_id": handoff_id,
        "status": "completed",
        "browser": "browser_b",
        "report_id": report_id,
        **({"submission_url": url} if url else {}),
    }


def open_path(store: HuntStore, cfg: HackbotConfig, what: str) -> dict[str, Any]:
    """Opens a candidate's folder (change sets, outputs, reports), or the log, in the desktop's own app."""
    path = cfg.events_log_path if what == "log" else store.candidate_dir(int(what)) if what.isdigit() else None
    if path is None or not path.exists():
        raise ValueError("there's nothing to open yet")
    plat = sys.platform
    if plat == "darwin":
        launcher = "open"
    elif plat.startswith("linux"):
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            raise ValueError(f"cannot open {path} in a headless Linux session (no DISPLAY or WAYLAND_DISPLAY)")
        launcher = "xdg-open"
    else:
        raise ValueError(f"opening folders is not supported on platform {plat}")

    exe = shutil.which(launcher)
    if not exe:
        raise ValueError(f"file manager launcher '{launcher}' is not installed")

    try:
        proc = subprocess.Popen(
            [exe, str(path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    except OSError as exc:
        raise ValueError(f"failed to launch {launcher}: {exc}") from exc

    try:
        rc = proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        return {"ok": True, "path": str(path), "launcher": launcher}

    if rc != 0:
        err = (proc.stderr.read() if proc.stderr else "").strip()
        raise ValueError(err or f"{launcher} exited with status {rc}")
    return {"ok": True, "path": str(path), "launcher": launcher}


def start_loop() -> dict[str, Any]:
    done = subprocess.run(["systemctl", "--user", "start", "hackbot-orchestrator.service"], capture_output=True, text=True, timeout=20, check=False)
    if done.returncode:
        raise ValueError(done.stderr.strip() or "Hackbot's loop couldn't start")
    return {"ok": True}


def _mint_surface_target_id(store: HuntStore, slug: str, surface: str) -> str:
    """Mint a unique surface-qualified target_id (e.g. `tgt_acme_code`, `tgt_acme_web`)."""
    base = f"tgt_{slug}_{surface}"
    if store.get_target(base) is None:
        return base
    idx = 2
    while store.get_target(f"{base}_{idx}") is not None:
        idx += 1
    return f"{base}_{idx}"


def add_target(
    store: HuntStore,
    cfg: HackbotConfig,
    repo: Path,
    name: str,
    *,
    program_id: str | None = None,
) -> dict[str, Any]:
    """A local source folder (one repository or several) as a target, not hunted until the person starts it."""
    repo = repo.expanduser().resolve()
    name = "-".join(name.split()) or repo.name
    if not repo.is_dir():
        raise ValueError(f"{repo} isn't a folder")
    now = utc_now_iso()
    web3 = (repo / "foundry.toml").is_file()
    surface = "web3" if web3 else "code"
    linked_pid = (program_id or "").strip()
    if linked_pid:
        existing_prog = store.get_program(linked_pid)
        if existing_prog is None:
            raise ValueError(f"program {linked_pid!r} not found")
        pid = str(existing_prog["program_id"])
        tid = _mint_surface_target_id(store, name, surface)
    else:
        tid, pid = f"tgt_{name}", f"prg_{name}"
        if store.get_target(tid):
            raise ValueError(f"{name} is already a target")
        scope = {"include": [], "exclude": [], "blocked_paths": []}
        store.upsert_program(
            Program(
                program_id=pid,
                platform="oss",
                handle=name,
                scope_json=json.dumps(scope, sort_keys=True),
                approved_scope_hash=compute_scope_hash(scope),
                approved_by="operator",
                updated_at=now,
            )
        )
    store.upsert_target(Target(target_id=tid, program_id=pid, campaign_mode="bounty_ev", surface_type=surface, source_path=str(repo),
                               shared_folder=str(cfg.work_dir / tid / "shared"), ev_score=OPERATOR_EV, updated_at=now))
    from hackbot.surfaces.registry import load_surface_module
    submodules = load_surface_module("code", "submodules")
    workcopy = load_surface_module("code", "workcopy")

    # Work folders are copies of this folder, so its submodules are filled here, once.
    filled = submodules.init_submodules(repo)
    _mark(store, "You added a target", target_id=tid, program_id=pid, submodules=filled)
    out: dict[str, Any] = {"ok": True, "target": tid, "program": pid, "submodules": filled}
    if not workcopy.head_shas(repo):
        if not workcopy.repos(repo):
            out["warning"] = "No git repository in it: agents can't prove anything here until it has a commit."
        else:
            out["warning"] = "Git repository has no commits yet: agents can't prove anything here until it has a commit."
    return out


def add_web_target(
    store: HuntStore,
    cfg: HackbotConfig,
    *,
    from_catalog: str | None = None,
    platform: str = "yeswehack",
    handle: str | None = None,
    urls: list[str] | None = None,
    excludes: list[str] | None = None,
    import_files: list[str | Path] | None = None,
    import_format: str = "auto",
    headers: dict[str, str] | None = None,
    name: str = "",
    policy_text: str = "",
    campaign_mode: str = "bounty",
    max_rps: float = 0.8,
    allow_self_lockout: bool = False,
    program_id: str | None = None,
) -> dict[str, Any]:
    """Register a live web target (from catalog, scope import files, or manual scope)."""
    from hackbot.surfaces.registry import load_surface_module

    intake = load_surface_module("web", "intake")
    scope_mod = load_surface_module("web", "scope")
    in_scope = [u.strip() for u in (urls or []) if u.strip()]
    operator_excludes = [e.strip() for e in (excludes or []) if e.strip()]
    out_scope = list(dict.fromkeys(operator_excludes))
    operator_policy = (policy_text or "").strip()
    stale_warning: str | None = None
    classifications: list[tuple[str, list[str]]] = []
    imported_meta: dict[str, Any] | None = None

    if import_files:
        scope_import = load_surface_module("web", "scope_import")
        imported = scope_import.import_scope_files(import_files, fmt=import_format)
        in_scope = list(dict.fromkeys([*in_scope, *imported.include]))
        out_scope = list(dict.fromkeys([*out_scope, *imported.exclude]))
        imported_meta = {
            "files": [str(p) for p in import_files],
            "format": imported.format,
            "formats": list(imported.formats),
            "include_count": len(imported.include),
            "exclude_count": len(imported.exclude),
            "warnings": list(imported.warnings),
        }

    linked_pid = (program_id or "").strip()
    existing_prog = None
    if linked_pid:
        existing_prog = store.get_program(linked_pid)
        if existing_prog is None:
            raise ValueError(f"program {linked_pid!r} not found")

    if from_catalog:
        stale, age_h = intake.catalog_staleness(cfg)
        if stale:
            stale_warning = f"catalog is stale ({age_h}h old; run `hb intake sync`)"
        entry = intake.find_catalog_program(cfg, from_catalog, platform=platform if platform != "other" else None)
        if entry is None:
            raise ValueError(f"program {from_catalog!r} not found in local catalog (run `hb intake sync`)")
        platform = str(entry["platform"])
        handle = str(entry["handle"])
        in_scope = in_scope or list(entry.get("in_scope") or [])
        catalog_out_scope = [str(e).strip() for e in (entry.get("out_of_scope") or []) if str(e).strip()]
        out_scope = list(dict.fromkeys([*catalog_out_scope, *out_scope]))
        catalog_policy = str(entry.get("policy_text") or "")
        policy_text = policy_text or catalog_policy
        classifications.append(
            (str(entry.get("anti_ai_status") or "unknown"), list(entry.get("anti_ai_hits") or []))
        )
        if catalog_policy:
            classifications.append(intake.classify_anti_ai(catalog_policy))

    if operator_policy:
        classifications.append(intake.classify_anti_ai(operator_policy))

    existing_scope: dict[str, Any] = safe_json_loads(existing_prog["scope_json"], {}) if existing_prog is not None else {}
    existing_in_scope = [str(u).strip() for u in (existing_scope.get("include") or []) if str(u).strip()]
    existing_out_scope = [str(e).strip() for e in (existing_scope.get("exclude") or []) if str(e).strip()]
    merged_in_scope = list(dict.fromkeys([*existing_in_scope, *in_scope])) if existing_prog is not None else in_scope
    merged_out_scope = list(dict.fromkeys([*existing_out_scope, *out_scope])) if existing_prog is not None else out_scope

    clean_handle = "-".join((name or handle or (str(existing_prog["handle"]) if existing_prog is not None else "")).split()).strip()
    if not clean_handle:
        raise ValueError("add-web requires --from-catalog <handle> or --handle <name>")
    if not merged_in_scope:
        raise ValueError("add-web requires at least one in-scope --url, --import-file, or catalog entry with in_scope assets")

    merged_in_scope = scope_mod.validate_scope_entries(merged_in_scope, kind="include")
    merged_out_scope = scope_mod.validate_scope_entries(merged_out_scope, kind="exclude")

    effective_policy = policy_text or (str(existing_prog["policy_text"] or "") if existing_prog is not None else "")
    if existing_prog is not None:
        existing_status = str(existing_prog["anti_ai_status"] or "unknown").strip().lower()
        classifications.append((existing_status, []))
        existing_policy = str(existing_prog["policy_text"] or "").strip()
        if existing_policy:
            classifications.append(intake.classify_anti_ai(existing_policy))
    anti_ai, anti_ai_hits = intake.merge_anti_ai_status(*classifications)
    if anti_ai == "prohibited":
        raise ValueError(
            f"program {clean_handle!r} policy prohibits AI/automated testing ({'; '.join(anti_ai_hits)}); refused"
        )

    now = utc_now_iso()
    db_mode = "signal_bootstrap" if campaign_mode == "vdp" else "bounty_ev"
    db_plat = platform if platform in ("yeswehack", "intigriti", "hackerone", "bugcrowd", "oss", "local") else "oss"
    clean_rps = max(0.05, min(10.0, float(max_rps)))

    if existing_prog is not None:
        pid = str(existing_prog["program_id"])
        tid = _mint_surface_target_id(store, clean_handle, "web")
        scope: dict[str, Any] = dict(existing_scope)
        scope["include"] = merged_in_scope
        scope["exclude"] = merged_out_scope
        scope.setdefault("blocked_paths", [])
        if allow_self_lockout:
            scope["allow_self_lockout_paths"] = True
        merged_headers = dict(safe_json_loads(existing_prog["required_headers_json"], {}) or {})
        merged_headers.update(headers or {})
        prog_plat = str(existing_prog["platform"]) if (platform == "yeswehack" and not from_catalog and str(existing_prog["platform"]) != "oss") else db_plat
        store.upsert_program(
            Program(
                program_id=pid,
                platform=prog_plat,  # type: ignore[arg-type]
                handle=str(existing_prog["handle"]),
                signal_gated=int(existing_prog["signal_gated"]),
                auto_signup_allowed=int(existing_prog["auto_signup_allowed"]),
                max_rps=clean_rps,
                shared_code_family=existing_prog["shared_code_family"],
                scope_json=json.dumps(scope, sort_keys=True),
                approved_scope_hash=compute_scope_hash(scope),
                approved_by=str(existing_prog["approved_by"] or "operator"),
                required_headers_json=json.dumps(merged_headers, sort_keys=True),
                anti_ai_status=anti_ai,
                policy_text=effective_policy,
                status=str(existing_prog["status"] or "active"),
                updated_at=now,
            )
        )
        db_plat = prog_plat
    else:
        tid = f"tgt_{clean_handle}"
        pid = f"prg_{clean_handle}"
        if store.get_target(tid):
            raise ValueError(f"{clean_handle} is already a target")
        scope = {"include": merged_in_scope, "exclude": merged_out_scope, "blocked_paths": []}
        if allow_self_lockout:
            scope["allow_self_lockout_paths"] = True
        store.upsert_program(
            Program(
                program_id=pid,
                platform=db_plat,  # type: ignore[arg-type]
                handle=clean_handle,
                max_rps=clean_rps,
                scope_json=json.dumps(scope, sort_keys=True),
                approved_scope_hash=compute_scope_hash(scope),
                approved_by="operator",
                required_headers_json=json.dumps(headers or {}, sort_keys=True),
                anti_ai_status=anti_ai,
                policy_text=effective_policy,
                updated_at=now,
            )
        )
    store.upsert_target(
        Target(
            target_id=tid,
            program_id=pid,
            campaign_mode=db_mode,
            surface_type="web",
            source_path="",
            shared_folder=str(cfg.work_dir / tid / "shared"),
            ev_score=OPERATOR_EV,
            updated_at=now,
        )
    )
    _mark(store, "You added a web target", target_id=tid, program_id=pid, platform=db_plat, anti_ai_status=anti_ai)
    out: dict[str, Any] = {
        "ok": True,
        "target": tid,
        "program": pid,
        "platform": db_plat,
        "anti_ai_status": anti_ai,
        "in_scope_count": len(merged_in_scope),
        "out_of_scope_count": len(merged_out_scope),
    }
    warnings: list[str] = []
    if imported_meta is not None:
        out["imported"] = imported_meta
        warnings.extend(imported_meta["warnings"])
    if stale_warning:
        warnings.append(stale_warning)
    if anti_ai in ("unknown", "restricted"):
        warnings.append(
            f"anti_ai_status={anti_ai}: verify program AI policy manually with `hb hq verify-policy {tid} --status allowed|restricted` before starting hunt"
        )
    if warnings:
        out["warnings"] = warnings
    return out
