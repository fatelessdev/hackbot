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
import socket
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

from hackbot.core.config import (
    WEB_VARIANT_METADATA,
    HackbotConfig,
    normalize_web_variant,
    resolve_target_web_variant,
    web_variant_aliases,
    web_variant_label,
)
from hackbot.core.export import export_reports as _core_export_reports
from hackbot.core.flows import build_curl_command, load_raw_flow
from hackbot.core.models import ANTI_AI_STATUSES, Fact, Program, is_anti_ai_eligible
from hackbot.core.redact import (
    redact_body_text,
    redact_data,
    redact_headers,
    redact_text,
    redact_url,
    scan_secret_leaks,
)
from hackbot.core.report_lint import format_lint_errors, lint_report_text
from hackbot.core.store import OPERATOR_NOTE, OPERATOR_NOTE_MAX, HuntStore
from hackbot.core.util import compute_run_budget, compute_scope_hash, new_ulid, parse_iso_ts, safe_json_loads, utc_now_iso
from hackbot.runtime.gate import PLATFORMS, Filer
from hackbot.surfaces.registry import all_drivers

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
SURFACES: dict[str, str] = {
    surface: driver.surface_labels.get(surface, surface)
    for surface, driver in all_drivers().items()
}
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
    raw_default_variant = saved.get("default_web_variant")
    if isinstance(raw_default_variant, str) and raw_default_variant.strip():
        try:
            default_variant = normalize_web_variant(raw_default_variant)
        except ValueError:
            default_variant = normalize_web_variant(cfg.web_variant)
    else:
        default_variant = normalize_web_variant(cfg.web_variant)
    out: dict[str, Any] = {
        "paused": bool(saved.get("paused", True)),  # nothing hunts until the person says so
        "hunting": [str(t) for t in saved.get("hunting", [])],
        "max_parallel": max(1, min(MAX_PARALLEL, int(saved.get("max_parallel", 1)))),
        "auto_submit": bool(saved.get("auto_submit", False)),  # files nothing until the person says so
        "retry": int(saved.get("retry", 0)),  # bumped by "Try again": the loop clears what it paused
        "default_web_variant": default_variant,
        "stop_targets": [str(t) for t in saved.get("stop_targets", [])],
        "abort_runs": [str(r) for r in saved.get("abort_runs", [])],
    }
    retry_target = str(saved.get("retry_target") or "").strip()
    if retry_target:
        out["retry_target"] = retry_target
    return out


def write_settings(cfg: HackbotConfig, **changes: Any) -> dict[str, Any]:
    path = settings_path(cfg)
    saved: Any = {}
    if path.is_file():
        saved = safe_json_loads(path.read_text(encoding="utf-8"), {})
    if not isinstance(saved, dict):
        saved = {}
    had_explicit_variant = isinstance(saved.get("default_web_variant"), str) and bool(str(saved.get("default_web_variant")).strip())
    if "default_web_variant" in changes and changes["default_web_variant"] is not None:
        changes["default_web_variant"] = normalize_web_variant(str(changes["default_web_variant"]))
    now = {**read_settings(cfg), **changes}
    if not str(now.get("retry_target") or "").strip():
        now.pop("retry_target", None)
    to_save = dict(now)
    if "default_web_variant" not in changes and not had_explicit_variant:
        to_save.pop("default_web_variant", None)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(to_save, indent=1), encoding="utf-8")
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
    """Who takes the last look before filing: Final Gate on non-workcopy surfaces, Agent 4 (tiebreaker) on workcopy surfaces."""
    if t is None:
        return ROLES["tiebreaker"]
    from hackbot.surfaces.registry import driver_for, has_driver

    surface = str(t["surface_type"])
    if has_driver(surface) and driver_for(surface).uses_workcopy:
        return ROLES["tiebreaker"]
    return ROLES["final_gate"]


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
        note = str(rep["submit_note"] or "").strip()
        words = note or "The platform wants a person: finish it in the bounty browser."
        return {**out("captcha", words), "can_resume": True}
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


def _agent(r: Any, cfg: HackbotConfig | None = None, store: HuntStore | None = None) -> dict[str, Any]:
    role = str(r["role"])
    keys = r.keys() if hasattr(r, "keys") else ()
    context_tokens = int(r["context_tokens"] or 0) if "context_tokens" in keys else 0
    lockout_s = 0.0
    if store is not None and r["target_id"] and r["started_at"]:
        try:
            lockout_s = store.total_locked_seconds(
                str(r["target_id"]),
                parse_iso_ts(str(r["started_at"])).timestamp(),
                parse_iso_ts(utc_now_iso()).timestamp(),
            )
        except ValueError:
            lockout_s = 0.0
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
        "context_tokens": context_tokens,
        "budget": compute_run_budget(cfg, r["started_at"], excluded_seconds=lockout_s) if cfg is not None else None,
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


def _candidate_severity(store: HuntStore, rep: Any, verdicts: list[dict[str, Any]]) -> str:
    if rep is not None:
        sev = _severity(store, rep)
        if sev:
            return sev
    for v in reversed(verdicts):
        if v.get("verdict") == "proved" and v.get("severity"):
            return str(v["severity"])
    return ""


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
        "severity": _candidate_severity(store, rep, verdicts),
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
    "run_aborted": ("close-circle", "Aborted a run"),
    "budget_exceeded": ("clock-circle", "Budget reached"),
    "budget_grace_checkpoint": ("clock-circle", "Wrapping up before budget limit"),
    "waf_freeze": ("clock-circle", "Cooling down"),
    "session_expired": ("danger-triangle", "Session expired"),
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
    "anti_ai_policy_prohibited": ("danger-triangle", "Paused: program policy now prohibits AI"),
    "env_report_created": ("danger-triangle", "Environment failure reported"),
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


def list_variants(cfg: HackbotConfig) -> dict[str, Any]:
    """List registered web hunting variants, aliases, descriptions, and active default."""
    active_default = resolve_target_web_variant(None, cfg)
    items = [
        {
            "name": canonical,
            "label": str(meta["label"]),
            "description": str(meta["description"]),
            "aliases": web_variant_aliases(canonical),
            "web_deep_script_mode": bool(meta["web_deep_script_mode"]),
            "is_default": canonical == active_default,
        }
        for canonical, meta in WEB_VARIANT_METADATA.items()
    ]
    return {"ok": True, "default": active_default, "variants": items}


def _relay_summary(store: HuntStore, target_id: str, cfg: HackbotConfig) -> dict[str, Any] | None:
    """Build relay wave progress summary from SQLite `relay_state` and `runs`."""
    state = store.get_relay_state(target_id)
    if state is None:
        return None
    t = store.get_target(target_id)
    epoch = int(t["hunt_epoch"]) if (t is not None and t["hunt_epoch"] is not None) else None
    deep_runs = [
        r for r in store.list_runs(target_id=target_id, role="web_deep", hunt_epoch=epoch)
    ]
    deep_runs.sort(key=lambda r: (int(r["wave"] or 0), str(r["started_at"] or ""), str(r["run_id"])))
    waves: list[dict[str, Any]] = []
    for r in deep_runs:
        mid = str(r["model_id"] or "")
        status = str(r["status"] or "")
        waves.append(
            {
                "wave": int(r["wave"] or 0),
                "run_id": str(r["run_id"]),
                "model_id": mid,
                "model": model_name(mid) if mid else "",
                "status": status,
                "started_at": r["started_at"],
                "ended_at": r["ended_at"],
                "completed": bool(r["ended_at"]) or status in ("done", "failed", "cancelled"),
            }
        )
    current_wave = int(state["current_wave"] or 0)
    active_run_id = str(state["active_run_id"] or "")
    active_entry = (
        next((w for w in waves if w["run_id"] == active_run_id), None)
        if active_run_id
        else None
    )
    if active_entry is None:
        active_entry = next(
            (w for w in reversed(waves) if w["wave"] == current_wave),
            waves[-1] if waves else None,
        )
    handoff_reason = str(state["draining_reason"] or state["wrapup_trigger"] or "")
    return {
        "current_wave": current_wave,
        "max_waves": max(1, int(getattr(cfg, "relay_max_waves", 2))),
        "wave_state": str(state["wave_state"] or "idle"),
        "model": active_entry["model"] if active_entry else "",
        "model_id": active_entry["model_id"] if active_entry else "",
        "handoff_reason": handoff_reason,
        "started_at": state["started_at"],
        "completed_waves": sum(1 for w in waves if w["completed"]),
        "waves": waves,
    }


def _target_warning(t: Any, prog: Any) -> str | None:
    """Persistent readiness warning for a target shown in Hackbot HQ."""
    from hackbot.surfaces.registry import driver_for, has_driver

    surface = str(t["surface_type"])
    if not has_driver(surface):
        return None
    return driver_for(surface).target_warning(t, prog)


def _target_row(
    store: HuntStore,
    t: Any,
    running: list[Any],
    settings: dict[str, Any],
    cfg: HackbotConfig | None = None,
) -> dict[str, Any]:
    effective_cfg = cfg or store.config
    tid = str(t["target_id"])
    prog = store.get_program(str(t["program_id"]))
    cands = store.list_candidates(tid)
    reports = store.list_reports(target_id=tid)
    gaps = safe_json_loads(t["coverage_gaps_json"], {}) or {}
    pause_reason = store.latest_pause_reason(tid) if t["status"] == "paused" else ""
    is_web = str(t["surface_type"]) == "web"
    resolved_variant = resolve_target_web_variant(t, effective_cfg) if is_web else None
    return {
        "id": tid,
        "name": prog["handle"] if prog else tid,
        "about": SURFACES.get(str(t["surface_type"]), str(t["surface_type"])),
        "surface": str(t["surface_type"]),
        "status": t["status"],
        "hunting": tid in settings["hunting"],
        "paused": (pause_reason or "Stopped") if t["status"] == "paused" else "",
        "warning": _target_warning(t, prog),
        "web_variant": resolved_variant,
        "web_variant_label": web_variant_label(resolved_variant) if resolved_variant else None,
        "relay": _relay_summary(store, tid, effective_cfg) if is_web else None,
        "scout": {"ended": _age(t["scout_ended_at"]), "unread": len(gaps.get("unread") or []) if isinstance(gaps, dict) else 0},
        "queue": {s: sum(1 for c in cands if c["status"] == s) for s in ("queued", "proving", "checking", "tiebreak", "closed", "reported", "held", "unproved")},
        "agents": sum(1 for r in running if r["target_id"] == tid),
        "for_you": sum(1 for r in reports if r["operator_status"] in ("pending", "approved", "captcha_paused"))
        + len(store.list_handoffs(status="waiting_human", target_id=tid, browser="browser_a")),
        "age": _age(t["updated_at"]),
    }


def snapshot(
    store: HuntStore,
    cfg: HackbotConfig,
    *,
    frozen: dict[str, float] | None = None,
    gateway: bool = False,
    include_archived: bool = False,
) -> dict[str, Any]:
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
    for t in store.list_targets(status="paused"):
        tid = str(t["target_id"])
        waiting.append({"kind": "paused", "target": tid, "title": store.latest_pause_reason(tid) or "Stopped", "age": _age(t["updated_at"])})
    from hackbot.runtime import sessions as session_svc

    for srow in store.list_sessions():
        smeta = session_svc.describe_session_row(srow)
        if smeta["status"] == "expired" or smeta["jwt_expired"]:
            actor = str(smeta["actor"])
            tid = str(smeta["target_id"])
            waiting.append({
                "kind": "session_expired",
                "target": tid,
                "actor": actor,
                "title": f"{actor} session expired",
                "age": _age(srow["updated_at"]),
            })
    rank = {"captcha": 0, "handoff": 0, "report": 0, "session_expired": 1, "split": 1, "paused": 2}
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    waiting.sort(key=lambda w: (rank[w["kind"]], sev.get(str(w.get("severity")), 9)))
    beat = _age(hb.get("at"))
    all_targets = store.list_targets()
    archived_count = sum(1 for t in all_targets if t["status"] == "archived")
    visible_targets = all_targets if include_archived else [t for t in all_targets if t["status"] != "archived"]
    return {
        "ok": True,
        "settings": settings,
        "web_variants": list_variants(cfg)["variants"],
        "loop": {"alive": beat is not None and beat < 60, "beat": beat},
        "gateway": gateway,
        "cooling": [{"host": h, "for": int(s)} for h, s in sorted((frozen or {}).items())],
        "agents": [_agent(r, cfg, store) for r in running],
        "waiting": waiting,
        "targets": [_target_row(store, t, running, settings, cfg) for t in visible_targets],
        "archived_count": archived_count,
        "week": week(store),
        "activity": activity(store, cfg),
    }


def target_detail(store: HuntStore, target_id: str, cfg: HackbotConfig | None = None) -> dict[str, Any]:
    effective_cfg = cfg or store.config
    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    from hackbot.runtime import sessions as session_svc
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
    is_web = str(t["surface_type"]) == "web"
    resolved_variant = resolve_target_web_variant(t, effective_cfg) if is_web else None
    scope = safe_json_loads(p["scope_json"], {"include": [], "exclude": [], "blocked_paths": []}) if p else {"include": [], "exclude": [], "blocked_paths": []}
    if not isinstance(scope, dict):
        scope = {"include": [], "exclude": [], "blocked_paths": []}
    req_headers = safe_json_loads(p["required_headers_json"], {}) if p else {}
    if not isinstance(req_headers, dict):
        req_headers = {}
    paused_reason = (store.latest_pause_reason(target_id) or "Paused") if t["status"] == "paused" else ""
    sess_items = [
        {**s, "age": _age(s.get("updated_at"))}
        for s in session_svc.list_sessions(store, target_id)["sessions"]
    ]
    return {
        "ok": True,
        "id": target_id,
        "program_id": str(t["program_id"]),
        "surface": str(t["surface_type"]),
        "status": t["status"],
        "campaign_mode": str(t["campaign_mode"]),
        "source_path": str(t["source_path"]),
        "platform": str(p["platform"]) if p else "",
        "handle": str(p["handle"]) if p else "",
        "scope": scope,
        "max_rps": float(p["max_rps"]) if p else 2.0,
        "required_headers": req_headers,
        "policy_text": str(p["policy_text"]) if p else "",
        "anti_ai_status": str(p["anti_ai_status"]) if p else "unknown",
        "approved_scope_hash": str(p["approved_scope_hash"]) if p else "",
        "paused": paused_reason,
        "hunting": target_id in settings["hunting"],
        "hq_paused": settings["paused"],
        "web_variant": resolved_variant,
        "web_variant_label": web_variant_label(resolved_variant) if resolved_variant else None,
        "web_variants": list_variants(effective_cfg)["variants"] if is_web else [],
        "relay": _relay_summary(store, target_id, effective_cfg) if is_web else None,
        "scout": {
            "ended": _age(t["scout_ended_at"]),
            "unread": (gaps.get("unread") or []) if isinstance(gaps, dict) else [],
            "reasons": (gaps.get("reasons") or "") if isinstance(gaps, dict) else "",
        },
        "candidates": cands,
        "agents": [{**_agent(r, store.config, store), "status": r["status"]} for r in runs],
        "notes": notes,
        "learned": learned,
        "sessions": sess_items,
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


def _output(path: Any, limit: int = 20_000, *, extra_secrets: list[str] | None = None) -> dict[str, Any]:
    if not path:
        return {"text": "", "total_bytes": 0, "truncated": False}
    try:
        p = Path(str(path))
        total_bytes = p.stat().st_size
        with p.open("rb") as f:
            raw = f.read(limit)
        return {
            "text": redact_text(raw.decode("utf-8", errors="replace"), extra_secrets=extra_secrets),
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


HQ_FLOW_PREVIEW_CAP = 8_192


def _resolve_hq_flow(
    store: HuntStore,
    flow_id: str,
    *,
    max_body: int = HQ_FLOW_PREVIEW_CAP,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Resolve one flow_id for Hackbot HQ with fail-closed redacted headers, bounded 8 KiB body previews, and cURL."""
    fid = str(flow_id).strip()
    row = store.get_observation(fid)
    if not row:
        return {"flow_id": fid, "found": False}
    obs = dict(row)
    secrets = (
        extra_secrets
        if extra_secrets is not None
        else (store.active_session_secrets(str(obs["target_id"])) if obs.get("target_id") else [])
    )
    raw = load_raw_flow(obs.get("flow_file_ref"))
    raw_url = str(raw.get("url") or f"https://{obs['host']}{obs['path_shape']}")
    method = str(raw.get("method") or obs["method"] or "GET").upper()
    actor = str(raw.get("actor") or obs["actor_profile"] or "")
    status = int(raw.get("status") if raw.get("status") is not None else obs["status"])
    raw_req_hdrs = dict(raw.get("request_headers") or {})
    raw_resp_hdrs = dict(raw.get("response_headers") or {})
    req_body_full = raw.get("request_body")
    resp_body_full = str(raw.get("response_body") or "")

    req_ct = next((str(v) for k, v in raw_req_hdrs.items() if str(k).lower() == "content-type"), "")
    resp_ct = str(
        raw.get("content_type")
        or obs.get("content_type")
        or next((str(v) for k, v in raw_resp_hdrs.items() if str(k).lower() == "content-type"), "")
    )

    clean_url = redact_url(raw_url, extra_secrets=secrets)
    clean_req_hdrs = redact_headers(raw_req_hdrs, extra_secrets=secrets)
    clean_resp_hdrs = redact_headers(raw_resp_hdrs, extra_secrets=secrets)
    clean_req_body = (
        redact_body_text(req_body_full, content_type=req_ct, extra_secrets=secrets)
        if isinstance(req_body_full, str)
        else None
    )
    clean_resp_body = redact_body_text(resp_body_full, content_type=resp_ct, extra_secrets=secrets) or ""

    req_truncated = isinstance(clean_req_body, str) and len(clean_req_body) > max_body
    resp_truncated = len(clean_resp_body) > max_body
    req_preview = clean_req_body[:max_body] if isinstance(clean_req_body, str) else None
    resp_preview = clean_resp_body[:max_body]

    curl_flow = {
        "method": method,
        "url": raw_url,
        "request_headers": raw_req_hdrs,
        "request_body": req_body_full,
    }
    return {
        "flow_id": fid,
        "found": True,
        "ts": obs.get("ts"),
        "actor": actor,
        "method": method,
        "url": clean_url,
        "status": status,
        "content_type": raw.get("content_type") or obs.get("content_type"),
        "body_len": len(resp_body_full.encode("utf-8")) if raw else int(obs.get("body_len") or 0),
        "request_headers": clean_req_hdrs,
        "response_headers": clean_resp_hdrs,
        "request_body": req_preview,
        "request_body_truncated": req_truncated,
        "response_body": resp_preview,
        "response_body_truncated": resp_truncated,
        "curl": build_curl_command(curl_flow, redact=True, extra_secrets=secrets),
    }


def _enrich_web_proof(
    store: HuntStore,
    raw_artifacts: dict[str, Any],
    *,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Attach resolved HTTP transcript details + redacted cURL commands for `proof_flows` and `control_flows`."""
    enriched = redact_data(dict(raw_artifacts), extra_secrets=extra_secrets)
    if not isinstance(enriched, dict):
        enriched = {}
    proof_ids = raw_artifacts.get("proof_flows")
    if isinstance(proof_ids, list) and proof_ids:
        enriched["proof_flow_details"] = [
            _resolve_hq_flow(store, str(fid), extra_secrets=extra_secrets)
            for fid in proof_ids
            if str(fid).strip()
        ]
    control_ids = raw_artifacts.get("control_flows")
    if isinstance(control_ids, list) and control_ids:
        enriched["control_flow_details"] = [
            _resolve_hq_flow(store, str(fid), extra_secrets=extra_secrets)
            for fid in control_ids
            if str(fid).strip()
        ]
    return enriched


def _audit_finding_secrets(
    *,
    title: str,
    markdown: str,
    proof_outputs: list[str] | None = None,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Run `scan_secret_leaks()` on report markdown (preserving 1-indexed line numbers), title, and proof outputs."""
    issues: list[dict[str, Any]] = []
    md_scan = scan_secret_leaks(markdown, extra_secrets=extra_secrets)
    for item in md_scan["issues"]:
        issues.append({"line": item["line"], "kind": item["kind"], "snippet": item["snippet"]})
    title_scan = scan_secret_leaks(title, extra_secrets=extra_secrets)
    for item in title_scan["issues"]:
        issues.append({"line": 0, "kind": item["kind"], "snippet": item["snippet"]})
    for out_text in proof_outputs or []:
        if not out_text or out_text == "(missing)":
            continue
        out_scan = scan_secret_leaks(out_text, extra_secrets=extra_secrets)
        for item in out_scan["issues"]:
            issues.append({"line": 0, "kind": item["kind"], "snippet": item["snippet"]})
    return {
        "clean": len(issues) == 0,
        "issue_count": len(issues),
        "issues": issues,
    }
def finding_detail(store: HuntStore, cand_id: int, cfg: HackbotConfig | None = None) -> dict[str, Any]:
    """One candidate: what the scout said, every verdict with its proof, and its report."""
    c = store.get_candidate(int(cand_id))
    if not c:
        raise KeyError(f"candidate {cand_id} not found")
    extra_secrets = store.active_session_secrets(str(c["target_id"]))
    rep = store.report_for(int(cand_id))
    verdicts = []
    proof_outputs: list[str] = []
    for v in store.list_verdicts(int(cand_id)):
        item = _verdict(store, v)
        if "primitive_summary" in v.keys() and v["primitive_summary"]:
            item["primitive_summary"] = str(v["primitive_summary"])
        if "origin_tag" in v.keys() and v["origin_tag"]:
            item["origin_tag"] = str(v["origin_tag"])
        if v["verdict"] == "proved":
            raw_artifacts = safe_json_loads(v["proof_artifacts_json"], {}) if "proof_artifacts_json" in v.keys() else {}
            has_web_proof = isinstance(raw_artifacts, dict) and any(
                raw_artifacts.get(k) for k in ("proof_flows", "control_flows", "oob_hits", "artifacts")
            )
            web_proof = _enrich_web_proof(store, raw_artifacts, extra_secrets=extra_secrets) if has_web_proof else None
            exp_out = _output(v["exploit_output_path"], extra_secrets=extra_secrets)
            ctl_out = _output(v["control_output_path"], extra_secrets=extra_secrets)
            exp_text = exp_out.get("text", "")
            ctl_text = ctl_out.get("text", "")
            if exp_text and exp_text != "(missing)":
                proof_outputs.append(exp_text)
            if ctl_text and ctl_text != "(missing)":
                proof_outputs.append(ctl_text)
            exp_cmd = redact_text(str(v["exploit_cmd"]), extra_secrets=extra_secrets) if v["exploit_cmd"] else v["exploit_cmd"]
            ctl_cmd = redact_text(str(v["control_cmd"]), extra_secrets=extra_secrets) if v["control_cmd"] else v["control_cmd"]
            item |= {
                "exploit": {"cmd": exp_cmd, "out": exp_out},
                "control": {"cmd": ctl_cmd, "out": ctl_out},
                "web_proof": web_proof,
                "proof_by": ROLES.get(str(v["proof_author"] or v["role"]), str(v["proof_author"] or v["role"])),
                "cwe": v["cwe"],
                "kind": KINDS.get(str(v["cwe"]), ""),
                "cvss": v["cvss_vector"],
                "files": sorted(p.name for p in Path(str(v["change_set_dir"])).glob("*.patch")) if v["change_set_dir"] else [],
            }
        verdicts.append(item)
    report = None
    secret_audit: dict[str, Any] | None = None
    if rep:
        rep_title = str(rep["polished_title"] or rep["title"] or "")
        rep_markdown = str(rep["polished_markdown"] or rep["markdown"] or "")
        secret_audit = _audit_finding_secrets(
            title=rep_title,
            markdown=rep_markdown,
            proof_outputs=proof_outputs,
            extra_secrets=extra_secrets,
        )
        redacted_title = redact_text(rep_title, extra_secrets=extra_secrets)
        redacted_md = redact_text(rep_markdown, extra_secrets=extra_secrets)
        report = {
            "id": rep["report_id"],
            "by": ROLES.get(str(rep["written_by"]), ""),
            "self_proved": bool(rep["self_proved"]),
            "title": redacted_title,
            "markdown": redacted_md,
            "blocks": parse_markdown_blocks(redacted_md),
            "neon": {"verdict": rep["neon_verdict"], "note": rep["neon_note"] or ""} if rep["neon_verdict"] else None,
            "split": _split(rep),
            "severity": _severity(store, rep),
            "filing": filing(store, cfg or store.config, rep),
            "operator": rep["operator_status"],
            "url": rep["submission_url"],
            "secret_audit": secret_audit,
        }
    else:
        secret_audit = _audit_finding_secrets(
            title="",
            markdown="",
            proof_outputs=proof_outputs,
            extra_secrets=extra_secrets,
        )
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
        "secret_audit": secret_audit,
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
    extra_secrets = store.active_session_secrets(str(c["target_id"]))

    if kind == "flow":
        obs = store.get_observation(ref)
        if not obs:
            raise KeyError(f"flow {ref} not found")
        if str(obs["target_id"]) != str(c["target_id"]):
            raise ValueError(f"flow {ref} does not belong to target {c['target_id']}")
        raw = _read_flow_json(Path(str(obs["flow_file_ref"] or "")))
        raw_req_hdrs = raw.get("request_headers")
        raw_resp_hdrs = raw.get("response_headers") or raw.get("headers")
        req_ct = (
            next((str(v) for k, v in raw_req_hdrs.items() if str(k).lower() == "content-type"), "")
            if isinstance(raw_req_hdrs, dict)
            else ""
        )
        resp_ct = str(
            obs["content_type"]
            or raw.get("content_type")
            or (
                next((str(v) for k, v in raw_resp_hdrs.items() if str(k).lower() == "content-type"), "")
                if isinstance(raw_resp_hdrs, dict)
                else ""
            )
        )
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
        clean_req_body = redact_body_text(req_body_str, content_type=req_ct, extra_secrets=extra_secrets) or ""
        clean_resp_body = redact_body_text(resp_body_str, content_type=resp_ct, extra_secrets=extra_secrets) or ""
        clean_req_hdrs_raw = (
            redact_headers(raw_req_hdrs, extra_secrets=extra_secrets) if isinstance(raw_req_hdrs, dict) else raw_req_hdrs
        )
        clean_resp_hdrs_raw = (
            redact_headers(raw_resp_hdrs, extra_secrets=extra_secrets) if isinstance(raw_resp_hdrs, dict) else raw_resp_hdrs
        )
        req_hdrs, req_hdrs_trunc = _cap_headers(clean_req_hdrs_raw)
        resp_hdrs, resp_hdrs_trunc = _cap_headers(clean_resp_hdrs_raw)
        raw_url = str(raw.get("url") or f"https://{obs['host']}{obs['path_shape']}")
        clean_url = redact_url(raw_url, extra_secrets=extra_secrets)
        truncated = len(clean_req_body) > max_bytes or len(clean_resp_body) > max_bytes or req_hdrs_trunc or resp_hdrs_trunc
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
                "url": clean_url,
                "status": int(raw.get("status", obs["status"])),
                "content_type": str(obs["content_type"] or ""),
                "body_len": int(obs["body_len"]),
                "request_headers": req_hdrs,
                "request_body": clean_req_body[:max_bytes],
                "response_headers": resp_hdrs,
                "response_body": clean_resp_body[:max_bytes],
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
        raw_req = redact_text(str(hit["raw_request"] or ""), extra_secrets=extra_secrets)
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
        # Read a bounded boundary margin past max_bytes so secrets straddling max_bytes are fully redacted before slicing.
        with resolved.open("rb") as f:
            sample = f.read(max_bytes + 4_096)
        is_binary = (resolved.suffix.lower() in _BINARY_EXTS) or (b"\x00" in sample[:max_bytes])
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
        decoded = sample.decode("utf-8", errors="replace")
        clean_text = redact_text(decoded, extra_secrets=extra_secrets)
        return _cap_evidence_payload(
            {
                "ok": True,
                "kind": "artifact",
                "ref": ref,
                "name": resolved.name,
                "binary": False,
                "total_bytes": total_bytes,
                "truncated": total_bytes > max_bytes or len(clean_text) > max_bytes,
                "text": clean_text[:max_bytes],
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
    from hackbot.surfaces.registry import driver_for, has_driver

    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    if on and t["status"] == "archived":
        raise ValueError(f"target {target_id} is archived; unarchive it before starting")
    surface = str(t["surface_type"])
    uses_workcopy = has_driver(surface) and driver_for(surface).uses_workcopy
    if on and not uses_workcopy and not getattr(cfg, "allow_local_fixture_scope", False):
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
        if not uses_workcopy:
            raise ValueError("--force re-audits unchanged commits; it only applies to code/web3 targets")
        store.force_full_reaudit(target_id)
        _mark(store, "You forced a full re-audit", target_id=target_id)
    if on and t["status"] == "done":  # Start on a finished target hunts it again, as a rerun
        store.begin_hunt_epoch(target_id)
        store.set_target_status(target_id, "queued")
    elif on and t["status"] == "paused":
        prior = t["paused_from_status"] if "paused_from_status" in t.keys() and t["paused_from_status"] else None
        if prior in ("queued", "scouting", "verifying", "chaining"):
            next_status = str(prior)
        else:
            next_status = "verifying" if t["scout_ended_at"] else ("scouting" if store.list_runs(target_id=target_id) else "queued")
        store.resume_target_status(target_id, next_status, cleared_by="operator")
        store.append_event("target_resumed", {"target_id": target_id})
    settings = read_settings(cfg)
    now = [x for x in settings["hunting"] if x != target_id]
    resumed = bool(on and settings["paused"])
    changes: dict[str, Any] = {"hunting": [*now, target_id] if on else now}
    if on:
        changes["paused"] = False
    return {"ok": True, "resumed": resumed, "settings": write_settings(cfg, **changes)}


def stop_target(store: HuntStore, cfg: HackbotConfig, target_id: str) -> dict[str, Any]:
    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    cur = read_settings(cfg)
    hunting = [x for x in cur["hunting"] if x != target_id]
    stops = list(cur["stop_targets"])
    if target_id not in stops:
        stops.append(target_id)
    settings = write_settings(cfg, hunting=hunting, stop_targets=stops)
    _mark(store, "You stopped a target", target_id=target_id)
    return {"ok": True, "target": target_id, "settings": settings}


def abort_run(store: HuntStore, cfg: HackbotConfig, run_id: str) -> dict[str, Any]:
    run = store.get_run(run_id)
    if not run:
        raise KeyError(f"run {run_id} not found")
    cur = read_settings(cfg)
    aborts = list(cur["abort_runs"])
    if run_id not in aborts:
        aborts.append(run_id)
    settings = write_settings(cfg, abort_runs=aborts)
    _mark(store, "You aborted a run", run_id=run_id, target_id=str(run["target_id"]))
    return {"ok": True, "run_id": run_id, "settings": settings}


def session_set(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    actor: str,
    *,
    cookies: Any = None,
    headers: dict[str, str] | None = None,
    jwt_raw: str | None = None,
    merge: bool = False,
    probe: bool = False,
    probe_url: str | None = None,
) -> dict[str, Any]:
    """Update or create an actor session from Hackbot HQ (never echoes raw secret values)."""
    if not store.get_target(target_id):
        raise KeyError(f"target {target_id} not found")
    from hackbot.runtime import sessions as session_svc

    res = session_svc.set_session(
        store,
        target_id,
        actor,
        cookies_raw=cookies,
        headers_raw=headers,
        jwt_raw=jwt_raw,
        merge=merge,
    )
    if not res.get("ok"):
        raise ValueError(str(res.get("error") or "failed to save session"))
    if probe:
        chk = session_svc.check_sessions(store, target_id, actor=str(res["actor"]), probe=True, probe_url=probe_url, cfg=cfg)
        if chk.get("sessions"):
            s0 = chk["sessions"][0]
            res["status"] = s0["status"]
            if "probe" in s0:
                res["probe"] = s0["probe"]
    _mark(store, f"You updated {res['actor']} credentials", target_id=target_id, actor=res["actor"])
    return res


def session_check(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    actor: str | None = None,
    *,
    probe: bool = False,
    probe_url: str | None = None,
) -> dict[str, Any]:
    """Inspect (and optionally live-probe) actor sessions for a target from Hackbot HQ."""
    if not store.get_target(target_id):
        raise KeyError(f"target {target_id} not found")
    from hackbot.runtime import sessions as session_svc

    return session_svc.check_sessions(store, target_id, actor=actor, probe=probe, probe_url=probe_url, cfg=cfg)


def session_delete(store: HuntStore, cfg: HackbotConfig, target_id: str, actor: str) -> dict[str, Any]:
    """Delete an actor session from Hackbot HQ."""
    if not store.get_target(target_id):
        raise KeyError(f"target {target_id} not found")
    from hackbot.runtime import sessions as session_svc

    res = session_svc.delete_session(store, target_id, actor)
    if not res.get("ok"):
        raise ValueError(str(res.get("error") or "session not found"))
    _mark(store, f"You deleted {res['actor']} session", target_id=target_id, actor=res["actor"])
    return res


def verify_web_policy(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    *,
    status: str,
    policy_text: str | None = None,
    policy_file: Path | None = None,
) -> dict[str, Any]:
    """Record operator-verified Anti-AI status (and optional policy text) for a registered web target."""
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


def retry(
    cfg: HackbotConfig,
    target_id: str | None = None,
    *,
    store: HuntStore | None = None,
) -> dict[str, Any]:
    """Resume paused target(s) without pausing everything first. Defaults to all paused targets when `target_id` is omitted."""
    clean_tid = (target_id or "").strip() or None
    if clean_tid is not None and store is not None:
        if store.get_target(clean_tid) is None:
            raise KeyError(f"target {clean_tid} not found")
    settings = write_settings(cfg, retry=read_settings(cfg)["retry"] + 1, retry_target=clean_tid)
    out: dict[str, Any] = {"ok": True, "settings": settings}
    if clean_tid is not None:
        out["target"] = clean_tid
    return out


def _proxy_control_call(ctl_socket: Path, payload: dict[str, Any], *, timeout: float = 2.0) -> dict[str, Any]:
    """Send a single JSON-line command to a host-only proxy control socket synchronously and return the parsed reply."""
    import os

    if not ctl_socket.exists():
        raise ValueError(f"no live proxy control socket at {ctl_socket}")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        raw_path = str(ctl_socket)
        if len(os.fsencode(raw_path)) >= 104 and hasattr(os, "O_DIRECTORY") and Path("/proc/self/fd").is_dir():
            dfd = os.open(str(ctl_socket.parent), os.O_RDONLY | os.O_DIRECTORY)
            try:
                sock.connect(f"/proc/self/fd/{dfd}/{ctl_socket.name}")
            finally:
                os.close(dfd)
        else:
            sock.connect(raw_path)
        sock.sendall((json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            buf = sock.recv(4096)
            if not buf:
                break
            chunks.append(buf)
            if b"\n" in buf:
                break
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            raise ValueError(f"empty reply from proxy control socket {ctl_socket}")
        parsed = safe_json_loads(raw, None)
        if not isinstance(parsed, dict):
            raise ValueError(f"invalid JSON reply from proxy control socket: {raw[:200]}")
        return parsed
    except OSError as exc:
        raise ValueError(f"could not reach proxy control socket {ctl_socket}: {exc}") from exc
    finally:
        sock.close()


def unfreeze(store: HuntStore, cfg: HackbotConfig, target_id: str, *, host: str | None = None) -> dict[str, Any]:
    """Synchronously clear WAF freeze(s) on a target's live `WebScopeProxy` via its host-only control socket."""
    from hackbot.surfaces.registry import driver_for, has_driver

    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    surface = str(t["surface_type"])
    paths = driver_for(surface).proxy_control_paths(cfg, target_id) if has_driver(surface) else None
    if paths is None:
        raise ValueError(f"surface {surface!r} does not run a live scope proxy control socket")
    ctl_path, tok_path = paths
    if not tok_path.is_file():
        raise ValueError(f"missing host-only proxy control token for {target_id} ({tok_path})")
    token = tok_path.read_text(encoding="utf-8").strip()
    norm_host = host.strip().lower() if host and host.strip() else None
    resp = _proxy_control_call(ctl_path, {"cmd": "unfreeze", "host": norm_host, "token": token})
    if not resp.get("ok"):
        raise ValueError(str(resp.get("error") or "proxy unfreeze failed"))
    unfrozen = [str(h) for h in (resp.get("unfrozen") or [])]
    if norm_host:
        store.close_lockouts(target_id, kind="waf_freeze", scope_key=norm_host, cleared_by="operator")
    else:
        store.close_lockouts(target_id, kind="waf_freeze", cleared_by="operator")
    _mark(store, "You unfroze a target", target_id=target_id, hosts=unfrozen)
    return {
        "ok": True,
        "target_id": target_id,
        "unfrozen": unfrozen,
        "frozen_hosts": resp.get("frozen_hosts") or {},
    }


def set_limit(cfg: HackbotConfig, n: int) -> dict[str, Any]:
    return {"ok": True, "settings": write_settings(cfg, max_parallel=max(1, min(MAX_PARALLEL, n)))}


def set_default_variant(store: HuntStore, cfg: HackbotConfig, variant: str) -> dict[str, Any]:
    canonical = normalize_web_variant(variant)
    settings = write_settings(cfg, default_web_variant=canonical)
    label = web_variant_label(canonical)
    _mark(store, f"You set default web variant to {label}", default_web_variant=canonical)
    return {
        "ok": True,
        "default_web_variant": canonical,
        "web_variant_label": label,
        "settings": settings,
    }


def set_target_variant(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    variant: str,
) -> dict[str, Any]:
    canonical = normalize_web_variant(variant)
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    if str(t["surface_type"]) != "web":
        raise ValueError(f"target {target_id} is a {t['surface_type']} target; web variants apply only to web targets")
    settings = read_settings(cfg)
    is_resting = target_id not in settings["hunting"]
    is_paused = str(t["status"]) == "paused" or bool(settings["paused"])
    active_runs = store.list_runs(target_id=target_id, status="running")
    is_mid_run = bool(active_runs) or str(t["status"]) in ("scouting", "verifying", "chaining")
    if is_mid_run and not (is_resting and not active_runs) and not is_paused:
        raise ValueError(
            f"target {target_id} is mid-run (status={t['status']}, active_runs={len(active_runs)}); "
            "rest or pause the target before changing its web variant"
        )
    store.set_target_variant(target_id, canonical)
    label = web_variant_label(canonical)
    _mark(store, f"You set web variant to {label}", target_id=target_id, web_variant=canonical)
    return {
        "ok": True,
        "target": target_id,
        "web_variant": canonical,
        "web_variant_label": label,
    }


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


def scrub_report(store: HuntStore, cfg: HackbotConfig, cand_id: int) -> dict[str, Any]:
    """Re-run `redact_text()` with active session secrets on a candidate's stored report and drafts,
    persist the scrubbed text to SQLite, and return the updated `secret_audit`."""
    c = store.get_candidate(int(cand_id))
    if c is None:
        raise KeyError(f"candidate {cand_id} not found")
    rep = store.report_for(int(cand_id))
    if rep is None:
        raise ValueError("that candidate has no report")
    extra_secrets = store.active_session_secrets(str(c["target_id"]))
    clean_title = redact_text(str(rep["title"] or ""), extra_secrets=extra_secrets)
    clean_md = redact_text(str(rep["markdown"] or ""), extra_secrets=extra_secrets)
    clean_polished_title = (
        redact_text(str(rep["polished_title"]), extra_secrets=extra_secrets)
        if rep["polished_title"] is not None
        else None
    )
    clean_polished_md = (
        redact_text(str(rep["polished_markdown"]), extra_secrets=extra_secrets)
        if rep["polished_markdown"] is not None
        else None
    )
    rid = str(rep["report_id"])
    store.update_report_text(
        rid,
        title=clean_title,
        markdown=clean_md,
        polished_title=clean_polished_title,
        polished_markdown=clean_polished_md,
    )
    for draft in store.list_drafts(int(cand_id)):
        store.set_draft(
            cand_id=int(cand_id),
            run_id=str(draft["run_id"]),
            title=redact_text(str(draft["title"] or ""), extra_secrets=extra_secrets),
            markdown=redact_text(str(draft["markdown"] or ""), extra_secrets=extra_secrets),
        )
    effective_title = clean_polished_title if clean_polished_title is not None else clean_title
    effective_md = clean_polished_md if clean_polished_md is not None else clean_md
    audit = _audit_finding_secrets(title=effective_title, markdown=effective_md, extra_secrets=extra_secrets)
    if audit["clean"] and (
        str(rep["submit_note"] or "").startswith("Secret check blocked")
        or str(rep["submit_note"] or "").startswith("Blocked before submission:")
    ):
        store.set_submit_note(rid, "")
    _mark(store, "You scrubbed a report", cand_id=int(cand_id), clean=audit["clean"], issue_count=audit["issue_count"])
    return {
        "ok": True,
        "cand_id": int(cand_id),
        "report_id": rid,
        "clean": audit["clean"],
        "secret_audit": audit,
    }


_PLATFORM_SUBMIT_URLS = {
    "hackerone": "https://hackerone.com/{handle}/reports/new",
    "bugcrowd": "https://bugcrowd.com/engagements/{handle}/submissions/new",
    "intigriti": "https://app.intigriti.com/programs/{handle}/submit",
    "yeswehack": "https://yeswehack.com/programs/{handle}/report",
}


def decide(store: HuntStore, cfg: HackbotConfig, cand_id: int, action: str, reason: str | None = None, url: str | None = None) -> dict[str, Any]:
    """A report's decision buttons: ``approve`` (marks approved without submitting), ``hold``, ``dismiss`` (not a bug),
    ``submitted`` (the person filed it, with its URL), or ``reopen`` (restores pending without auto-submit). Any of them stops the auto-submit timer."""
    rep = store.report_for(int(cand_id))
    if rep is None:
        raise ValueError("that candidate has no report")
    c = store.get_candidate(int(cand_id))
    if action == "approve":
        extra_secrets = store.active_session_secrets(str(c["target_id"])) if c else []
        title = str(rep["polished_title"] or rep["title"] or "")
        md = str(rep["polished_markdown"] or rep["markdown"] or "")
        lint_res = lint_report_text(md, extra_secrets=extra_secrets)
        if not lint_res["ok"]:
            return {
                "ok": False,
                "report_id": str(rep["report_id"]),
                "operator_status": str(rep["operator_status"]),
                "error": format_lint_errors(lint_res),
                "issues": lint_res["issues"],
                "issue_count": lint_res["issue_count"],
            }
        audit = _audit_finding_secrets(title=title, markdown=md, extra_secrets=extra_secrets)
        if not audit["clean"]:
            return {
                "ok": False,
                "report_id": str(rep["report_id"]),
                "operator_status": str(rep["operator_status"]),
                "error": (
                    f"Secret check blocked approval: {audit['issue_count']} unredacted secret(s) detected. "
                    f"Run `hb hq scrub {int(cand_id)}` first."
                ),
                "issues": audit["issues"],
                "issue_count": audit["issue_count"],
                "secret_audit": audit,
            }
    done = Filer(store, cfg).operator_action(str(rep["report_id"]), action, note=reason, url=url)
    superseded = 0
    if action == "dismiss" and reason and reason.strip():
        t = store.get_target(str(c["target_id"]))
        store.insert_fact(Fact(fact_id=new_ulid("fact_"), program_id=str(t["program_id"]), target_id=str(c["target_id"]), fact_kind="architecture",
                               summary=f"Not a bug ({c['title']}): {' '.join(reason.split())[:300]}", created_at=utc_now_iso()))
    elif action == "reopen" and c is not None:
        superseded = store.supersede_dismissal_facts(str(c["target_id"]), str(c["title"]))
    _mark(store, {"approve": "You approved a report", "hold": "You held a report", "dismiss": "You said it's not a bug",
                  "submitted": "You filed a report", "reopen": "You reopened a report"}[action], cand_id=int(cand_id))
    if action == "approve":
        title = redact_text(str(rep["polished_title"] or rep["title"]))
        md = redact_text(str(rep["polished_markdown"] or rep["markdown"]))
        return {**done, "ok": True, "report": f"# {title}\n\n{md}\n"}
    if action == "reopen":
        return {**done, "ok": True, "superseded_facts": superseded}
    return {**done, "ok": True}


def bulk_decide(
    store: HuntStore,
    cfg: HackbotConfig,
    cand_ids: list[int],
    action: str,
    reason: str | None = None,
) -> dict[str, Any]:
    """Apply ``hold``, ``dismiss``, or ``reopen`` across multiple candidates."""
    if action not in ("hold", "dismiss", "reopen"):
        raise ValueError(f"unsupported bulk action {action!r}: hold, dismiss, reopen")
    seen: list[int] = []
    for raw in cand_ids:
        cid = int(raw)
        if cid not in seen:
            seen.append(cid)
    if not seen:
        raise ValueError("bulk action requires at least one candidate id")
    updated: list[int] = []
    skipped: list[dict[str, Any]] = []
    for cid in seen:
        c = store.get_candidate(cid)
        if c is None:
            skipped.append({"id": cid, "reason": f"candidate {cid} not found"})
            continue
        rep = store.report_for(cid)
        if rep is not None:
            try:
                decide(store, cfg, cid, action, reason=reason)
                updated.append(cid)
            except (KeyError, ValueError) as exc:
                skipped.append({"id": cid, "reason": str(exc.args[0]) if exc.args else str(exc)})
            continue
        if action == "hold":
            store.set_candidate_status(cid, "held")
            _mark(store, "You held a candidate", cand_id=cid)
            updated.append(cid)
        elif action == "dismiss":
            store.set_candidate_status(cid, "closed")
            if reason and reason.strip():
                t = store.get_target(str(c["target_id"]))
                if t is not None:
                    store.insert_fact(Fact(
                        fact_id=new_ulid("fact_"),
                        program_id=str(t["program_id"]),
                        target_id=str(c["target_id"]),
                        fact_kind="architecture",
                        summary=f"Not a bug ({c['title']}): {' '.join(reason.split())[:300]}",
                        created_at=utc_now_iso(),
                    ))
            _mark(store, "You said it's not a bug", cand_id=cid)
            updated.append(cid)
        else:
            if c["status"] in ("held", "closed"):
                store.set_candidate_status(cid, "queued")
                store.supersede_dismissal_facts(str(c["target_id"]), str(c["title"]))
                _mark(store, "You reopened a candidate", cand_id=cid)
                updated.append(cid)
            else:
                skipped.append({"id": cid, "reason": f"candidate {cid} cannot be reopened from status {c['status']!r}"})
    return {"ok": True, "action": action, "updated": updated, "skipped": skipped}


def edit_report(
    store: HuntStore,
    cand_id: int,
    *,
    title: str | None = None,
    markdown: str | None = None,
) -> dict[str, Any]:
    """Update a candidate report's polished title/markdown after passing text through ``redact_text``."""
    rep = store.report_for(int(cand_id))
    if rep is None:
        raise ValueError("that candidate has no report")
    if rep["operator_status"] in ("submitted", "auto_submitted_neon"):
        raise ValueError(f"report {rep['report_id']} was already filed; cannot edit")
    if title is None and markdown is None:
        raise ValueError("edit-report requires --title and/or --markdown-stdin")
    c = store.get_candidate(int(cand_id))
    extra_secrets = store.active_session_secrets(str(c["target_id"])) if c else []
    clean_title: str | None = None
    if title is not None:
        clean_title = redact_text(title.strip(), extra_secrets=extra_secrets)
        if not clean_title:
            raise ValueError("title cannot be empty")
    clean_md: str | None = None
    if markdown is not None:
        clean_md = redact_text(markdown, extra_secrets=extra_secrets)
        if not clean_md.strip():
            raise ValueError("markdown cannot be empty")
    rid = str(rep["report_id"])
    store.update_report_text(rid, polished_title=clean_title, polished_markdown=clean_md)
    _mark(store, "You edited a report", cand_id=int(cand_id))
    after = store.get_report(rid)
    return {
        "ok": True,
        "report_id": rid,
        "title": str(after["polished_title"] or after["title"]),
        "markdown": str(after["polished_markdown"] or after["markdown"]),
    }


def resume_captcha(
    store: HuntStore,
    cfg: HackbotConfig,
    cand_id: int,
    *,
    retry_filing: bool = False,
    submitter: Any | None = None,
) -> dict[str, Any]:
    """Focus/open the bounty browser session for a ``captcha_paused`` report, or retry filing."""
    rep = store.report_for(int(cand_id))
    if rep is None:
        raise ValueError("that candidate has no report")
    if rep["operator_status"] != "captcha_paused":
        raise ValueError(f"report {rep['report_id']} is not paused at a CAPTCHA")
    rid = str(rep["report_id"])
    c = store.get_candidate(int(cand_id))
    t = store.get_target(str(c["target_id"])) if c else None
    prog = store.get_program(str(t["program_id"])) if t else None
    platform = str(prog["platform"]) if prog else ""
    handle = str(prog["handle"]) if prog else ""
    url_tpl = _PLATFORM_SUBMIT_URLS.get(platform)
    url = url_tpl.format(handle=handle) if url_tpl and handle else ""

    if retry_filing:
        if not prog or platform not in PLATFORMS:
            raise ValueError("report is not on a supported bounty platform")
        store.set_operator_status(rid, "pending")
        store.set_submit_note(rid, "")
        store.clear_auto_submit_after(rid)
        verdict = store.latest_verdict(int(cand_id), str(rep["written_by"]))
        filer = Filer(store, cfg, submitter=submitter)
        refreshed = store.get_report(rid)
        if refreshed is not None and not refreshed["neon_verdict"]:
            raise ValueError("report has no final gate clearance for automated retry")
        res = filer._file(refreshed, prog, verdict)
        _mark(store, "You retried a CAPTCHA-paused filing", cand_id=int(cand_id))
        return {**res, "ok": True, "retried": True, "url": url}

    opened = False
    if url:
        browse_bin = Path.home() / ".local" / "bin" / "browse"
        cmd: list[str] | None = None
        if browse_bin.is_file():
            cmd = [str(browse_bin), "navigate", url]
        elif shutil.which("xdg-open"):
            cmd = ["xdg-open", url]
        if cmd is not None:
            try:
                subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                opened = True
            except OSError:
                opened = False
    note = (
        f"Bounty browser opened ({url}): finish the CAPTCHA, then save the URL or retry filing."
        if opened and url
        else (f"Open {url} in the bounty browser to finish the CAPTCHA, then save the URL or retry filing." if url else "Finish the CAPTCHA in the bounty browser, then save the URL or retry filing.")
    )
    store.set_submit_note(rid, note)
    _mark(store, "You resumed a CAPTCHA-paused filing", cand_id=int(cand_id))
    return {"ok": True, "report_id": rid, "operator_status": "captcha_paused", "opened": opened, "url": url, "note": note}


def export_reports(
    store: HuntStore,
    cfg: HackbotConfig,
    *,
    fmt: str = "markdown",
    output: str | Path | None = None,
    save: bool = False,
    target_id: str | None = None,
    cand_id: int | None = None,
    cand_ids: list[int] | None = None,
    operator_status: str | None = None,
    neon_verdict: str | None = None,
    min_severity: str | None = None,
) -> dict[str, Any]:
    """Read-only export for Hackbot HQ. Never mutates ``operator_status``."""
    out_target: str | Path | None = output
    if save and (out_target is None or not str(out_target).strip() or str(out_target).strip() == "-"):
        norm_fmt = str(fmt or "markdown").strip().lower()
        exports_dir = cfg.var_dir / "exports"
        if cand_id is not None and not cand_ids:
            stem = f"cand-{int(cand_id)}"
        elif cand_ids and len(cand_ids) == 1 and cand_id is None:
            stem = f"cand-{int(cand_ids[0])}"
        elif target_id:
            stem = re.sub(r"[^A-Za-z0-9._-]+", "-", str(target_id)).strip("-") or "target"
        else:
            stem = "all-reports"
        ext_map = {"sarif": ".sarif", "jsonl": ".jsonl", "html": ".html", "markdown": "-markdown"}
        out_target = exports_dir / f"{stem}{ext_map.get(norm_fmt, f'.{norm_fmt}')}"
    title = f"Hackbot Security Report — {target_id}" if target_id else "Hackbot Security Report"
    return _core_export_reports(
        store,
        fmt=fmt,
        output=out_target,
        target_id=target_id,
        cand_id=cand_id,
        cand_ids=cand_ids,
        operator_status=operator_status,
        neon_verdict=neon_verdict,
        min_severity=min_severity,
        title=title,
    )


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
            from hackbot.surfaces.registry import driver_for

            broker = driver_for("web").make_browser_broker(store, cfg)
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


def add_target(
    store: HuntStore,
    cfg: HackbotConfig,
    repo: Path,
    name: str,
    *,
    program_id: str | None = None,
) -> dict[str, Any]:
    """A local source folder (one repository or several) as a target, not hunted until the person starts it."""
    from hackbot.surfaces.registry import driver_for

    return driver_for("code").register_target(
        store,
        cfg,
        repo=repo,
        name=name,
        operator_ev=OPERATOR_EV,
        program_id=program_id,
    )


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
    policy_file: str | Path | None = None,
    campaign_mode: str = "bounty",
    max_rps: float = 2.0,
    allow_self_lockout: bool = False,
    variant: str | None = None,
    ev_score: float | None = None,
    freshness_tier: str | None = None,
    program_id: str | None = None,
) -> dict[str, Any]:
    """Register a live web target (from catalog, scope import files, or manual scope)."""
    from hackbot.surfaces.registry import driver_for

    return driver_for("web").register_target(
        store,
        cfg,
        from_catalog=from_catalog,
        platform=platform,
        handle=handle,
        urls=urls,
        excludes=excludes,
        import_files=import_files,
        import_format=import_format,
        headers=headers,
        name=name,
        policy_text=policy_text,
        policy_file=policy_file,
        campaign_mode=campaign_mode,
        max_rps=max_rps,
        allow_self_lockout=allow_self_lockout,
        ev_score=ev_score,
        freshness_tier=freshness_tier,
        operator_ev=OPERATOR_EV,
        program_id=program_id,
        variant=variant,
    )


def update_target(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    *,
    urls: list[str] | None = None,
    excludes: list[str] | None = None,
    clear_excludes: bool = False,
    headers: dict[str, str] | None = None,
    clear_headers: bool = False,
    max_rps: float | None = None,
    policy_text: str | None = None,
    allow_self_lockout: bool | None = None,
    campaign_mode: str | None = None,
) -> dict[str, Any]:
    """Live-edit target/program configuration via `SurfaceDriver.validate_target_update`."""
    from hackbot.surfaces.registry import driver_for, has_driver

    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    if not p:
        raise KeyError(f"program {t['program_id']} not found")

    surface = str(t["surface_type"])
    if not has_driver(surface):
        raise ValueError(f"unsupported surface {surface!r}")
    driver = driver_for(surface)

    scope = safe_json_loads(p["scope_json"], {})
    if not isinstance(scope, dict):
        scope = {}
    scope = dict(scope)
    scope.setdefault("include", [])
    scope.setdefault("exclude", [])
    scope.setdefault("blocked_paths", [])

    if urls is not None:
        scope["include"] = [u.strip() for u in urls if u.strip()]
    if clear_excludes:
        scope["exclude"] = []
    elif excludes is not None:
        scope["exclude"] = [e.strip() for e in excludes if e.strip()]
    if allow_self_lockout is not None:
        if allow_self_lockout:
            scope["allow_self_lockout_paths"] = True
        else:
            scope.pop("allow_self_lockout_paths", None)

    new_headers: dict[str, str]
    if clear_headers:
        new_headers = {}
    elif headers is not None:
        new_headers = dict(headers)
    else:
        raw_hdrs = safe_json_loads(p["required_headers_json"], {})
        new_headers = dict(raw_hdrs) if isinstance(raw_hdrs, dict) else {}

    new_max_rps = float(p["max_rps"])
    if max_rps is not None:
        val = float(max_rps)
        if val <= 0 or val > 10.0:
            raise ValueError(f"max_rps must be > 0 and <= 10.0 (got {val})")
        new_max_rps = max(0.05, min(10.0, val))

    new_campaign_mode = str(t["campaign_mode"])
    if campaign_mode is not None:
        mode_map = {
            "vdp": "signal_bootstrap",
            "signal_bootstrap": "signal_bootstrap",
            "bounty": "bounty_ev",
            "bounty_ev": "bounty_ev",
        }
        if campaign_mode not in mode_map:
            raise ValueError(f"invalid campaign_mode {campaign_mode!r}")
        new_campaign_mode = mode_map[campaign_mode]

    scope, new_policy_text, new_anti_ai = driver.validate_target_update(
        cfg,
        t,
        p,
        scope,
        policy_text=policy_text,
    )

    now = utc_now_iso()
    scope_json = json.dumps(scope, sort_keys=True)
    approved_scope_hash = compute_scope_hash(scope)

    store.upsert_program(
        Program(
            program_id=str(p["program_id"]),
            platform=str(p["platform"]),
            handle=str(p["handle"]),
            signal_gated=int(p["signal_gated"]),
            auto_signup_allowed=int(p["auto_signup_allowed"]),
            max_rps=new_max_rps,
            shared_code_family=p["shared_code_family"],
            required_headers_json=json.dumps(new_headers, sort_keys=True),
            scope_json=scope_json,
            approved_scope_hash=approved_scope_hash,
            approved_by=str(p["approved_by"]),
            anti_ai_status=new_anti_ai,
            policy_text=new_policy_text,
            status=str(p["status"]),
            updated_at=now,
        )
    )
    if new_campaign_mode != str(t["campaign_mode"]):
        store.conn.execute(
            "UPDATE targets SET campaign_mode=?, updated_at=? WHERE target_id=?",
            (new_campaign_mode, now, target_id),
        )
        store.conn.commit()
    _mark(store, "You updated a target", target_id=target_id, max_rps=new_max_rps)
    return {
        "ok": True,
        "target": target_id,
        "program": str(p["program_id"]),
        "scope": scope,
        "approved_scope_hash": approved_scope_hash,
        "max_rps": new_max_rps,
        "required_headers": new_headers,
        "policy_text": new_policy_text,
        "anti_ai_status": new_anti_ai,
        "campaign_mode": new_campaign_mode,
        "updated_at": now,
    }


def archive_target(store: HuntStore, cfg: HackbotConfig, target_id: str) -> dict[str, Any]:
    """Archive a target, removing it from `hq.json` hunting so the orchestrator stops hunting and closes its proxy."""
    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    store.archive_target(target_id)
    now_hunting = [x for x in read_settings(cfg)["hunting"] if x != target_id]
    settings = write_settings(cfg, hunting=now_hunting)
    _mark(store, "You archived a target", target_id=target_id)
    return {"ok": True, "target": target_id, "status": "archived", "settings": settings}


def unarchive_target(store: HuntStore, cfg: HackbotConfig, target_id: str) -> dict[str, Any]:
    """Restore an archived target to `queued` status (not hunted until started)."""
    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    store.unarchive_target(target_id, status="queued")
    _mark(store, "You unarchived a target", target_id=target_id)
    return {"ok": True, "target": target_id, "status": "queued"}


def delete_target(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    *,
    force: bool = False,
    purge_files: bool = False,
) -> dict[str, Any]:
    """Permanently delete a target and all dependent rows; refuses while agents are running unless `force=True`."""
    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    running = store.list_runs(target_id=target_id, status="running")
    if running and not force:
        raise ValueError(f"target {target_id} has {len(running)} running agent(s); pass --force to end them and delete")
    for r in running:
        store.update_run_status(str(r["run_id"]), "ended", ended=True)

    now_hunting = [x for x in read_settings(cfg)["hunting"] if x != target_id]
    settings = write_settings(cfg, hunting=now_hunting)
    deleted = store.delete_target(target_id)

    purged_path: str | None = None
    if purge_files:
        work_root = cfg.work_dir.resolve()
        raw_target_work = cfg.work_dir / target_id
        if not raw_target_work.is_symlink():
            target_work = raw_target_work.resolve()
            if target_work != work_root and work_root in target_work.parents and target_work.exists():
                shutil.rmtree(target_work)
                purged_path = str(target_work)

    _mark(store, "You deleted a target", target_id=target_id, program_deleted=deleted["program_deleted"])
    return {
        "ok": True,
        "target": target_id,
        "program": deleted["program_id"],
        "program_deleted": deleted["program_deleted"],
        "deleted_counts": deleted["deleted_counts"],
        "ended_runs": len(running),
        "purged_files": purged_path,
        "settings": settings,
    }
