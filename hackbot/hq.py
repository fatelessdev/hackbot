"""What Hackbot HQ shows and does: one composed reading, and the person's few actions.

Host side only, straight on the hunt database: nothing here is reachable through the gateway
socket, which sandboxed agents hold. Words are the page's own (plain, no internal terms).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path
from typing import Any

from hackbot.config import HackbotConfig
from hackbot.gate import PLATFORMS, VerificationPipeline
from hackbot.models import Fact, Program, Target
from hackbot.store import HuntStore
from hackbot.util import compute_scope_hash, new_ulid, parse_iso_ts, safe_json_loads, utc_now_iso

NOTE = "NOTE FROM THE OPERATOR: "
LANES = {"fast_pass": "quick", "conveyor": "deep", "deep_swarm": "swarm", "brake2_falsify": "review", "final_submit_gate": "review", "post_run_review": "review"}
SURFACES = {"code": "source code", "web3": "smart contracts", "web": "live web"}
MAX_PARALLEL = 8
OPERATOR_EV = 5.0  # the person picked it: worth Neon's review when it comes back empty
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


def write_heartbeat(cfg: HackbotConfig, **state: Any) -> None:
    path = heartbeat_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"at": utc_now_iso(), **state}), encoding="utf-8")
    tmp.replace(path)


# ---------------------------------------------------------------- helpers
def _age(ts: str | None) -> int | None:
    return None if not ts else max(0, int((parse_iso_ts(utc_now_iso()) - parse_iso_ts(str(ts))).total_seconds()))


def _hyps(run: Any) -> list[str]:
    return [str(h) for h in safe_json_loads(run["assigned_hyp_ids_json"], [])]


def _slice_name(h: Any) -> str:
    """Its entry point's last name: what a person would call it."""
    place = str(h["endpoint_or_commit"] or h["title"])
    return place.split("::")[-1].rsplit("/", 1)[-1] or str(h["title"])


def claim_stage(c: Any) -> str:
    """``checking`` | ``review`` | ``question`` | ``agreed`` | ``stopped`` | ``done`` (the person decided)."""
    if c["human_status"] in ("approved", "auto_submitted_neon"):
        return "done"
    if c["human_status"] == "dismissed" or c["mech_gate_status"] == "fail" or c["falsifier_verdict"] == "reject":
        return "stopped"
    if c["falsifier_verdict"] == "needs_clarification":
        return "question"
    if c["falsifier_verdict"] == "stage":
        return "agreed"
    return "review" if c["mech_gate_status"] == "pass" else "checking"


def slice_state(h: Any, claims: list[Any], running: list[Any]) -> str:
    """``you`` ``stuck`` ``swarm`` ``deep`` ``quick`` ``done`` ``skim`` ``none``: one per slice, the most pressing."""
    stages = [claim_stage(c) for c in claims]
    # Waiting for the person: not one they've put on hold.
    if any(claim_stage(c) in ("agreed", "question") and c["human_status"] in ("pending", "captcha_paused") for c in claims):
        return "you"
    mine = [r for r in running if h["hyp_id"] in _hyps(r)]
    if h["status"] == "blocked" or any(int(r["loop_strike_count"]) > 0 for r in mine):
        return "stuck"
    lanes = {LANES.get(str(r["task_kind"])) for r in mine}
    for lane in ("swarm", "deep", "quick"):
        if lane in lanes:
            return lane
    if "review" in stages or "checking" in stages:
        return "deep"
    if h["status"] == "dead_end" or (stages and all(s in ("stopped", "done") for s in stages)):
        return "done"
    return "skim" if int(h["fast_pass_done"]) else "none"


def _pass_words(run: Any, claims: list[Any]) -> str:
    if run["status"] == "running":
        return "working"
    if any(c["builder_run_id"] == run["run_id"] for c in claims):
        return "found something"
    return {"completed": "no lead", "errored": "failed", "rotated": "restarted", "ended": "stopped early"}.get(str(run["status"]), str(run["status"]))


def _split(claim: Any) -> bool:
    """A final look that disagreed: the reviewer staged it and a later note pushes back."""
    return claim_stage(claim) in ("agreed", "done") and str(claim["neon_submit_gate_verdict"] or "") in ("hold", "reject")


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


def filing(store: HuntStore, cfg: HackbotConfig, c: Any) -> dict[str, Any]:
    """What happens to an agreed finding if the person says nothing: ``state``, ``in`` (seconds to go), ``words``."""
    def out(state: str, words: str, left: int | None = None) -> dict[str, Any]:
        return {"state": state, "words": words, "in": left}

    if c["human_status"] == "auto_submitted_neon":
        return out("filed", "Filed for you after Neon agreed.")
    if c["human_status"] == "captcha_paused":
        return out("captcha", "The platform wants a person: finish it in the bounty browser.")
    if claim_stage(c) != "agreed" or c["human_status"] != "pending":
        return out("none", "")
    t = store.get_target(str(c["target_id"]))
    prog = store.get_program(str(t["program_id"])) if t else None
    verdict, settings = c["neon_submit_gate_verdict"], read_settings(cfg)
    if c["submit_note"]:
        return out("stopped", str(c["submit_note"]))
    if not prog or prog["platform"] not in PLATFORMS:
        return out("yours", "It isn't on a bounty platform, so it won't file itself.")
    if verdict in ("hold", "reject"):
        return out("yours", "Neon wasn't sure, so it won't file itself.")
    if not settings["auto_submit"]:
        return out("yours", "You file this one.")
    if settings["paused"]:
        return out("paused", "Paused: it won't file itself.")
    due = c["auto_submit_after"]
    left = max(0, int((parse_iso_ts(str(due)) - parse_iso_ts(utc_now_iso())).total_seconds())) if due else 0
    when = f"in {left // 60 + 1}m" if left else "next"
    if not verdict:
        return out("looking", f"Neon is looking. If it agrees, it files {when} unless you hold it.", left)
    return out("due", f"Neon agreed. It files {when} unless you hold it.", left)


def _claim_title(store: HuntStore, c: Any) -> str:
    if c["title"]:
        return str(c["title"])
    h = store.get_hypothesis(str(c["hyp_id"]))
    return str(h["boundary"] or h["title"]) if h else str(c["cwe"])


def _agent(store: HuntStore, r: Any) -> dict[str, Any]:
    hyps = [store.get_hypothesis(h) for h in _hyps(r)]
    return {
        "run_id": r["run_id"],
        "target": r["target_id"],
        "lane": LANES.get(str(r["task_kind"]), "other"),
        "model": model_name(r["model_id"]),
        "chat": r["chat_id"],
        "ask": next((str(h["boundary"]) for h in hyps if h), ""),
        "slice": ", ".join(_slice_name(h) for h in hyps if h),
        "for": _age(r["started_at"]),
        "quiet": _age(r["last_progress_at"]),
        "stuck": int(r["loop_strike_count"]) > 0,
    }


# ---------------------------------------------------------------- readings
_EVENTS = {
    "run_started": ("working", "Started"),
    "run_ended": ("check", "Finished"),
    "target_paused": ("danger-triangle", "Paused"),
    "stall_rotation": ("danger-triangle", "Restarted a stuck agent"),
    "waf_freeze": ("clock-circle", "Cooling down"),
    "operator": ("check", "You"),
}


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
        claim = store.get_claim(str(e["claim_id"])) if e.get("claim_id") else None
        under = f"{claim['target_id']} · {_claim_title(store, claim)}" if claim else str(e.get("under") or e.get("target_id") or e.get("host") or "")
        item = {"at": _age(e.get("ts")), "under": under, "claim": claim["claim_id"] if claim else None, "target": claim["target_id"] if claim else e.get("target_id")}
        if kind == "brake1":
            item |= {"icon": "check", "title": "Reproduced"} if e.get("passed") else {"icon": "close-circle", "title": "Stopped a false lead"}
        elif kind == "brake2":
            item |= {
                "stage": {"icon": "shield-check", "title": "Review agreed"},
                "reject": {"icon": "close-circle", "title": "Stopped a false lead"},
            }.get(str(e.get("verdict")), {"icon": "chat-round-line", "title": "Reviewer has a question"})
        elif kind == "final_look":
            item |= {"icon": "shield-check", "title": "Neon agreed"} if e.get("verdict") == "submit_approved" else {"icon": "info-circle", "title": "Neon wasn't sure"}
        elif kind == "post_run_review":
            item |= {
                "PROMOTE_WORKSTREAM": {"icon": "working", "title": "Neon asked for a swarm"},
                "DISPATCH_SLICE": {"icon": "working", "title": "Neon found one more place to look"},
            }.get(str(e.get("action")), {"icon": "check", "title": "Neon parked it: nothing left to try"})
        elif kind == "filed":
            item |= {"icon": "check", "title": "Filed a report"}
        elif kind in ("not_filed", "file_error"):
            item |= {"icon": "danger-triangle", "title": "Couldn't file a report"}
        elif kind in _EVENTS:
            icon, title = _EVENTS[kind]
            item |= {"icon": icon, "title": str(e.get("title") or title)}
        else:
            continue
        out.append(item)
        if len(out) >= limit:
            break
    return out


def week(store: HuntStore) -> dict[str, Any]:
    since = parse_iso_ts(utc_now_iso()) - timedelta(days=7)
    rows = [c for c in store.list_claims() if parse_iso_ts(str(c["created_at"])) >= since]
    stages = [claim_stage(c) for c in rows]
    order = {"stopped": 0, "checking": 1, "agreed": 2}
    leads = ["stopped" if s == "stopped" else "agreed" if s in ("agreed", "done") else "checking" for s in stages]
    return {
        "leads": sorted(leads, key=lambda s: order[s]),
        "not_reproduced": sum(1 for c in rows if c["mech_gate_status"] == "fail"),
        "disproved": sum(1 for c in rows if c["falsifier_verdict"] == "reject"),
        "by_you": sum(1 for c in rows if c["human_status"] == "dismissed" and c["mech_gate_status"] != "fail" and c["falsifier_verdict"] != "reject"),
    }


def _target_row(store: HuntStore, t: Any, running: list[Any], settings: dict[str, Any], hb: dict[str, Any]) -> dict[str, Any]:
    tid = str(t["target_id"])
    prog = store.get_program(str(t["program_id"]))
    claims = [c for c in store.list_claims(target_id=tid)]
    mine = [r for r in running if r["target_id"] == tid]
    strip = []
    for h in store.list_hypotheses(tid):
        own = [c for c in claims if c["hyp_id"] == h["hyp_id"]]
        strip.append({"id": h["hyp_id"], "name": _slice_name(h), "state": slice_state(h, own, mine)})
    order = ["you", "swarm", "deep", "stuck", "quick", "done", "skim", "none"]
    strip.sort(key=lambda s: order.index(s["state"]))
    lanes = [LANES.get(str(r["task_kind"]), "other") for r in mine]
    paused = str(hb.get("paused", {}).get(tid, "")) if isinstance(hb.get("paused"), dict) else ""
    return {
        "id": tid,
        "name": prog["handle"] if prog else tid,
        "about": SURFACES.get(str(t["surface_type"]), str(t["surface_type"])),
        "hunting": tid in settings["hunting"],
        "started": bool(mine) or any(s["state"] not in ("none",) for s in strip),
        "paused": paused or ("Parked: Neon found nothing left to try" if t["status"] == "archived" else ""),
        "strip": strip,
        "lanes": {k: lanes.count(k) for k in ("quick", "deep", "swarm", "review") if lanes.count(k)},
        "for_you": sum(1 for c in claims if claim_stage(c) == "agreed" and c["human_status"] in ("pending", "captcha_paused")),
        "questions": sum(1 for c in claims if claim_stage(c) == "question"),
        "age": _age(t["updated_at"]),
        "spent": int(t["spent_reqs"]),
        "budget": int(t["budget_reqs"]),
    }


def snapshot(store: HuntStore, cfg: HackbotConfig, *, frozen: dict[str, float] | None = None, gateway: bool = False) -> dict[str, Any]:
    settings = read_settings(cfg)
    hb = safe_json_loads(heartbeat_path(cfg).read_text(encoding="utf-8"), {}) if heartbeat_path(cfg).is_file() else {}
    hb = hb if isinstance(hb, dict) else {}
    running = list(store.list_runs(status="running"))
    agents = [_agent(store, r) for r in running]
    waiting: list[dict[str, Any]] = []
    for c in [*store.list_claims(human_status="pending"), *store.list_claims(human_status="captcha_paused")]:
        stage = claim_stage(c)
        if stage not in ("agreed", "question"):
            continue
        kind = "captcha" if c["human_status"] == "captcha_paused" else "question" if stage == "question" else "split" if _split(c) else "finding"
        waiting.append({"kind": kind, "claim": c["claim_id"], "target": c["target_id"], "severity": c["severity_est"], "title": c["clarification_q"] if kind == "question" else _claim_title(store, c), "age": _age(c["created_at"]), "filing": filing(store, cfg, c)})
    waiting += [{"kind": "stuck", "run": a["run_id"], "chat": a["chat"], "target": a["target"], "title": a["slice"] or a["target"], "ask": a["ask"], "quiet": a["quiet"], "lane": a["lane"]} for a in agents if a["stuck"]]
    rank = {"captcha": 0, "finding": 0, "split": 1, "question": 2, "stuck": 3}
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    waiting.sort(key=lambda w: (rank[w["kind"]], sev.get(str(w.get("severity")), 9)))
    beat = _age(hb.get("at"))
    return {
        "ok": True,
        "settings": settings,
        "loop": {"alive": beat is not None and beat < 60, "beat": beat, "reviews_paused": hb.get("reviews_paused") or "", "finals_paused": hb.get("finals_paused") or ""},
        "gateway": gateway,
        "cooling": [{"host": h, "for": int(s)} for h, s in sorted((frozen or {}).items())],
        "agents": agents,
        "waiting": waiting,
        "targets": [_target_row(store, t, running, settings, hb) for t in store.list_targets()],
        "week": week(store),
        "activity": activity(store, cfg),
    }


def target_detail(store: HuntStore, target_id: str) -> dict[str, Any]:
    t = store.get_target(target_id)
    if not t:
        raise KeyError(f"target {target_id} not found")
    claims = list(store.list_claims(target_id=target_id))
    runs = [r for r in reversed(store.list_runs(target_id=target_id)) if r["token_scope"] == "hunter"]
    running = [r for r in runs if r["status"] == "running"]
    slices = []
    for h in store.list_hypotheses(target_id):
        own = [c for c in claims if c["hyp_id"] == h["hyp_id"]]
        passes = [
            {"lane": LANES.get(str(r["task_kind"]), "other"), "words": _pass_words(r, own), "working": r["status"] == "running", "stuck": r["status"] == "running" and int(r["loop_strike_count"]) > 0, "quiet": _age(r["last_progress_at"]), "for": _age(r["started_at"]), "chat": r["chat_id"], "run": r["run_id"], "model": model_name(r["model_id"])}
            for r in runs
            if h["hyp_id"] in _hyps(r) and r["status"] != "queued"
        ]
        # The last go of each pass: what was tried before it is in its chat.
        last = list({p["lane"]: p for p in passes}.values())
        for c in own:
            if c["falsifier_verdict"] == "stage":
                last.append({"lane": "review", "words": "split" if _split(c) else "agreed", "claim": c["claim_id"], "chat": c["finding_chat_id"]})
            elif c["falsifier_verdict"] == "reject":
                last.append({"lane": "review", "words": "disproved", "claim": c["claim_id"], "chat": c["finding_chat_id"], "note": c["ratchet_note"]})
        slices.append({"id": h["hyp_id"], "name": _slice_name(h), "ask": h["boundary"], "where": h["endpoint_or_commit"], "state": slice_state(h, own, running), "reason": h["blocker_reason"], "passes": last, "claim": next((c["claim_id"] for c in own if claim_stage(c) in ("agreed", "question")), None)})
    order = ["you", "stuck", "swarm", "deep", "quick", "skim", "none", "done"]
    slices.sort(key=lambda s: order.index(s["state"]))
    notes, learned = [], []
    for f in store.conn.execute("SELECT * FROM facts WHERE target_id=? AND superseded_by IS NULL ORDER BY created_at DESC", (target_id,)):
        text = str(f["summary"])
        item = {"id": f["fact_id"], "text": text.removeprefix(NOTE), "age": _age(f["created_at"])}
        (notes if text.startswith(NOTE) else learned).append(item)
    return {"ok": True, "id": target_id, "slices": slices, "notes": notes, "learned": learned}


def finding_detail(store: HuntStore, claim_id: str, cfg: HackbotConfig | None = None) -> dict[str, Any]:
    c = store.get_claim(claim_id)
    if not c:
        raise KeyError(f"claim {claim_id} not found")
    run = store.get_run(str(c["builder_run_id"]))
    gate = safe_json_loads(c["mech_gate_json"], {}) or {}
    h = store.get_hypothesis(str(c["hyp_id"]))
    bundle = Path(str(c["bundle_dir"]))
    return {
        "ok": True,
        "claim": claim_id,
        "target": c["target_id"],
        "title": _claim_title(store, c),
        "summary": c["summary"],
        "severity": c["severity_est"],
        "stage": claim_stage(c),
        "split": _split(c),
        "filing": filing(store, cfg or store.config, c),
        "url": c["submission_url"],
        "human": c["human_status"],
        "cwe": c["cwe"],
        "kind": KINDS.get(str(c["cwe"]), ""),
        "where": h["endpoint_or_commit"] if h else "",
        "age": _age(c["created_at"]),
        "lane": LANES.get(str(run["task_kind"]), "") if run else "",
        "model": model_name(run["model_id"]) if run else "",
        "chat": run["chat_id"] if run else None,
        "repro": {"cmd": c["repro_cmd"], "exit": gate.get("repro_exit"), "out": gate.get("repro_out", "")},
        "control": {"cmd": c["neg_control_cmd"], "exit": gate.get("neg_exit"), "out": gate.get("neg_out", "")},
        "reviewer": {"model": model_name(c["falsifier_model"]), "verdict": c["falsifier_verdict"], "note": c["ratchet_note"] or "", "question": c["clarification_q"], "answer": c["clarification_a"]},
        "final": {"verdict": c["neon_submit_gate_verdict"], "note": c["human_reason"] or ""} if c["neon_submit_gate_verdict"] else None,
        "files": sorted(p.relative_to(bundle).as_posix() for p in bundle.rglob("*") if p.is_file()) if bundle.is_dir() else [],
        "bundle": str(bundle),
    }


def report_markdown(store: HuntStore, claim_id: str) -> str:
    """The report a person files by hand: what Hackbot measured, in its own words."""
    d = finding_detail(store, claim_id)
    said = f"{d['summary']}\n\n" if d.get("summary") else ""
    return (
        f"# {d['title']}\n\n{said}- Severity: {d['severity']}\n- Weakness: {d['cwe']}\n- Where: `{d['where']}`\n\n"
        f"## Reproduce\n\n```\n{d['repro']['cmd']}\n```\n\nExit {d['repro']['exit']}.\n\n{d['repro']['out']}\n\n"
        f"## Control (must fail)\n\n```\n{d['control']['cmd']}\n```\n\nExit {d['control']['exit']}.\n\n{d['control']['out']}\n"
    )


# ---------------------------------------------------------------- what the person does
def _mark(store: HuntStore, title: str, **payload: Any) -> None:
    store.append_event("operator", {"title": title, **payload})


def set_paused(cfg: HackbotConfig, paused: bool) -> dict[str, Any]:
    return {"ok": True, "settings": write_settings(cfg, paused=paused)}


def set_hunting(store: HuntStore, cfg: HackbotConfig, target_id: str, on: bool) -> dict[str, Any]:
    if not store.get_target(target_id):
        raise KeyError(f"target {target_id} not found")
    if on:  # Start brings a parked target back
        store.conn.execute("UPDATE targets SET status='queued' WHERE target_id=? AND status='archived'", (target_id,))
        store.conn.commit()
    now = [t for t in read_settings(cfg)["hunting"] if t != target_id]
    return {"ok": True, "settings": write_settings(cfg, hunting=[*now, target_id] if on else now)}


def set_auto_submit(store: HuntStore, cfg: HackbotConfig, on: bool) -> dict[str, Any]:
    _mark(store, "You turned auto-submit on" if on else "You turned auto-submit off")
    return {"ok": True, "settings": write_settings(cfg, auto_submit=on)}


def retry(cfg: HackbotConfig) -> dict[str, Any]:
    """Try again what the loop paused (a target's failed run, reviews, Neon) without pausing everything first."""
    return {"ok": True, "settings": write_settings(cfg, retry=read_settings(cfg)["retry"] + 1)}


def set_limit(cfg: HackbotConfig, n: int) -> dict[str, Any]:
    return {"ok": True, "settings": write_settings(cfg, max_parallel=max(1, min(MAX_PARALLEL, n)))}


def add_note(store: HuntStore, target_id: str, text: str) -> dict[str, Any]:
    t = store.get_target(target_id)
    text = " ".join(text.split())
    if not t or not text:
        raise ValueError("a note needs a target and some words")
    fact = Fact(fact_id=new_ulid("fact_"), program_id=str(t["program_id"]), target_id=target_id, fact_kind="policy", summary=NOTE + text[:400], created_at=utc_now_iso())
    store.insert_fact(fact)
    return {"ok": True, "fact": fact.fact_id}


def forget(store: HuntStore, fact_id: str) -> dict[str, Any]:
    cur = store.conn.execute("UPDATE facts SET superseded_by=fact_id WHERE fact_id=? AND superseded_by IS NULL", (fact_id,))
    store.conn.commit()
    if not cur.rowcount:
        raise KeyError(f"fact {fact_id} not found")
    return {"ok": True}


def answer(store: HuntStore, cfg: HackbotConfig, claim_id: str, text: str) -> dict[str, Any]:
    c = store.get_claim(claim_id)
    if not c or claim_stage(c) != "question" or not text.strip():
        raise ValueError("that finding has no open question")
    VerificationPipeline(store, config=cfg).attach_clarification_answer(claim_id, text.strip())
    _mark(store, "You answered the reviewer", claim_id=claim_id)
    return {"ok": True}


def decide(store: HuntStore, cfg: HackbotConfig, claim_id: str, action: str, reason: str | None = None) -> dict[str, Any]:
    """``approve`` (the report is copied; nothing is submitted), ``hold`` or ``dismiss``."""
    c = store.get_claim(claim_id)
    if not c or action not in ("approve", "hold", "dismiss"):
        raise ValueError("unknown finding or action")
    # A final look's note stays where it disagreed: approving or holding adds no words of its own.
    noted = c["human_reason"] if c["neon_submit_gate_verdict"] else None
    if action == "approve":
        if claim_stage(c) != "agreed":
            raise ValueError("only a finding that passed both checks can be approved")
        store.update_human_and_submit_gate(claim_id, human_status="approved", human_reason=reason or noted or "Approved in Hackbot HQ")
        _mark(store, "You approved a finding", claim_id=claim_id)
        saved = cfg.var_dir / "claims" / claim_id / "final_report.json"
        neon = safe_json_loads(saved.read_text(encoding="utf-8"), {}) if saved.is_file() else {}
        report = f"# {neon['title']}\n\n{neon['body']}\n" if neon.get("title") and neon.get("body") else report_markdown(store, claim_id)
        return {"ok": True, "report": report}
    VerificationPipeline(store, config=cfg).apply_human_decision(claim_id, action, reason=reason or noted)
    if action == "dismiss" and reason and reason.strip():
        t = store.get_target(str(c["target_id"]))
        store.insert_fact(Fact(fact_id=new_ulid("fact_"), program_id=str(t["program_id"]), target_id=str(c["target_id"]), fact_kind="architecture", summary=f"Not a bug ({_claim_title(store, c)}): {' '.join(reason.split())[:300]}", created_at=utc_now_iso()))
    _mark(store, "You held a finding" if action == "hold" else "You said it's not a bug", claim_id=claim_id)
    return {"ok": True}


def stop_run(store: HuntStore, run_id: str, *, skip: bool) -> dict[str, Any]:
    """A stuck agent: start its slice over, or skip the slice. Its gateway token dies with the run."""
    run = store.get_run(run_id)
    if not run or run["status"] != "running" or run["token_scope"] != "hunter":
        raise ValueError("that agent isn't running")
    store.update_run_status(run_id, "rotated", ended_at=utc_now_iso())
    for hyp_id in _hyps(run):
        if skip:
            store.mark_hypothesis_status(hyp_id, "dead_end", blocker_reason="skipped by you")
        elif run["task_kind"] != "fast_pass":
            store.mark_hypothesis_status(hyp_id, "queued")
    _mark(store, "You skipped a slice" if skip else "You restarted an agent", target_id=run["target_id"])
    return {"ok": True}


def open_path(store: HuntStore, cfg: HackbotConfig, what: str) -> dict[str, Any]:
    """Opens a finding's sealed evidence, or the log, in the desktop's own app."""
    c = None if what == "log" else store.get_claim(what)
    path = cfg.events_log_path if what == "log" else Path(str(c["bundle_dir"])) if c else None
    if path is None or not path.exists():
        raise ValueError("there's nothing to open yet")
    subprocess.Popen(["xdg-open", str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    return {"ok": True}


def start_loop() -> dict[str, Any]:
    done = subprocess.run(["systemctl", "--user", "start", "hackbot-orchestrator.service"], capture_output=True, text=True, timeout=20, check=False)
    if done.returncode:
        raise ValueError(done.stderr.strip() or "Hackbot's loop couldn't start")
    return {"ok": True}


async def ask(store: HuntStore, cfg: HackbotConfig, claim_id: str) -> dict[str, Any]:
    """A fresh chat with the reviewer's model over the sealed evidence alone: no stake in the finder's claim."""
    from hackbot.config import DEFAULT_DROID_HARNESS
    from hackbot.ipc import DaemonIpcClient

    c = store.get_claim(claim_id)
    if not c:
        raise KeyError(f"finding {claim_id} not found")
    model, _family, harness = cfg.select_brake2_verifier(str(c["builder_family"]), severity_est=str(c["severity_est"]))
    if harness != DEFAULT_DROID_HARNESS:
        raise ValueError("asking needs a reviewer that runs in Hackbot's sandbox")
    cwd = cfg.work_dir / f"ask_{claim_id}"
    shutil.rmtree(cwd, ignore_errors=True)  # one at a time per finding, never piling up
    shutil.copytree(Path(str(c["bundle_dir"])), cwd / "bundle", dirs_exist_ok=True)
    d = finding_detail(store, claim_id)
    (cwd / "finding.json").write_text(json.dumps({k: d[k] for k in ("title", "summary", "severity", "cwe", "where", "repro", "control", "reviewer", "final", "split")}, indent=1), encoding="utf-8")
    prompt = "Someone who isn't a security expert is deciding about the finding in finding.json; its sealed evidence is in bundle/. You didn't find it and have no stake in it. Read both, then say in three plain sentences what it is, the strongest reason it may not matter, and that you're ready for questions. Change nothing."
    async with DaemonIpcClient(cfg) as ipc:
        made = await ipc.spawn_detached_falsifier(claim_id, str(c["target_id"]), str(cwd), model, "high", prompt, harness=harness)
    return {"ok": True, "chat": made.get("chatId")}


def _whole_target_assignment(store: HuntStore, tid: str, repo: Path) -> dict[str, Any]:
    from hackbot.models import Hypothesis, with_floor

    spec = {
        "slice_id": f"whole_{tid}",
        "whole_target": True,
        "repo_root": str(repo),
        "entry_points": [],
        "bounded_ranges": [],
        "note": "Whole-target assignment: every file in this folder is in scope. Survey it, decide where to look, and hunt; there are no slices.",
    }
    hyp = Hypothesis(
        hyp_id=new_ulid("hyp_"), target_id=tid, source="slice", domain_skill="bb-hunt-code", endpoint_or_commit=".",
        boundary="the whole target", title=f"Whole target: {repo.name}", slice_spec_json=json.dumps(spec),
        precommitted_bar=with_floor("security impact with deterministic repro + neg_control", "bounty_ev"),
        attempt_hashes_json="[]", fast_pass_done=1, status="queued", updated_at=utc_now_iso(),
    )
    store.insert_hypothesis(hyp)
    return dict(store.get_hypothesis(hyp.hyp_id))


def add_target(store: HuntStore, cfg: HackbotConfig, repo: Path, name: str, *, whole: bool = False) -> dict[str, Any]:
    """A local source repository as a target: sliced, and not hunted until the person starts it. With *whole*, no
    slices: one Conveyor assignment over the whole folder, and the hunter decides where to look (Eval #2 test)."""

    repo = repo.expanduser().resolve()
    name = "-".join(name.split()) or repo.name
    if not repo.is_dir():
        raise ValueError(f"{repo} isn't a folder")
    tid, pid = f"tgt_{name}", f"prg_{name}"
    if store.get_target(tid):
        raise ValueError(f"{name} is already a target")
    scope = {"include": [], "exclude": [], "blocked_paths": []}
    now = utc_now_iso()
    web3 = (repo / "foundry.toml").is_file()
    store.upsert_program(Program(program_id=pid, platform="oss", handle=name, scope_json=json.dumps(scope, sort_keys=True), approved_scope_hash=compute_scope_hash(scope), approved_by="operator", updated_at=now))
    store.upsert_target(Target(target_id=tid, program_id=pid, campaign_mode="bounty_ev", surface_type="web3" if web3 else "code", exec_mode="conveyor", ev_score=OPERATOR_EV, updated_at=now))
    from hackbot.runner import LaneScheduler

    if whole:
        hyps = [_whole_target_assignment(store, tid, repo)]
    else:
        hyps = LaneScheduler(store, config=cfg).stage0_prepare(tid, repo_root=repo, max_slices=30)
    from hackbot import submodules

    # Brake 1 verifies from a clean copy of this folder, so its submodules are filled here, once (ADR-0011).
    filled = submodules.init_submodules(repo)
    _mark(store, "You added a target", target_id=tid, submodules=filled)
    return {"ok": True, "target": tid, "slices": len(hyps), "submodules": filled}
