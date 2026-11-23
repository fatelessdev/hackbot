"""Verification & Executive Gate module for Hackbot (v4.1).

Responsibilities:
    1. **Deterministic Mechanical Gate** (:func:`run_mechanical_gate`): runs
       BEFORE any LLM falsifier — verifies approved scope, real observations or
       code refs, zero ``unreliable`` flows, negative controls, repro/code ref,
       pre-committed bar, and root-cause / dead-end deduplication.
    2. **Cross-Family Blind Falsifier** (:func:`choose_falsifier_family`,
       :func:`build_blind_falsifier_prompt`, :func:`spawn_falsifier`): strictly
       enforces ``falsifier_family != builder_family`` and strips builder
       narrative/persuasion so the falsifier inspects only raw claim artifacts.
    3. **1-Rebuttal Cap & Brake 2 Split-Adjudication**: max 1 evidence-backed
       rebuttal; contested claims escalate via ``EXECUTIVE_REQUEST``
       (``BRAKE2_SPLIT_ADJUDICATE``). Confirmed claims auto-pack via
       :func:`hackbot.pack.pack_claim` for **Brake 3 Human-Only Final Submit**.
    4. **Budgeted Worker Escalation (``hb ask-neon`` / ``WORKER_ASK_NEON``)**:
       strictly capped at 1 escalation per ``(run_id, intent)`` with mandatory
       structured evidence (``flow_ids`` or ``code_refs`` + ``planned_action``).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from typing import Any, Sequence

from .ipc import DaemonIpcClient, FALSIFIER_SKILL
from .models import (
    ExecutiveRequest,
    WORKER_ASK_INTENTS,
    WorkerAskEvidence,
    WorkerAskRequest,
)
from .pack import pack_claim
from .store import CallerContext, HuntStore, NotFound
from .util import now_iso

MAX_REBUTTALS = 1
FALSIFIER_VERDICTS: tuple[str, ...] = ("confirmed", "disproved", "split")
HUMAN_DECISIONS: tuple[str, ...] = ("approved", "rejected", "deferred")

# Preferred blind falsifier family per builder family (never the same family!).
# Reflects the 5-model eval ranking: DeepSeek is default blind kill-gate;
# when DeepSeek itself built a claim, escalate falsification to Google (Neon).
DEFAULT_FALSIFIER_BY_BUILDER: dict[str, tuple[str, str, str]] = {
    # builder_family -> (falsifier_family, default_model_id, default_reasoning)
    "anthropic": ("deepseek", "deepseek-v3.2", "high"),
    "google": ("deepseek", "deepseek-v3.2", "high"),
    "zhipu": ("deepseek", "deepseek-v3.2", "high"),
    "xiaomi": ("deepseek", "deepseek-v3.2", "high"),
    "openai": ("deepseek", "deepseek-v3.2", "high"),
    "deepseek": ("google", "gemini-4-neon", "high"),
}

_FAMILY_ALIASES: dict[str, str] = {
    "claude": "anthropic",
    "opus": "anthropic",
    "sonnet": "anthropic",
    "haiku": "anthropic",
    "gemini": "google",
    "neon": "google",
    "hydrogen": "google",
    "glm": "zhipu",
    "muse": "zhipu",
    "mimo": "xiaomi",
    "gpt": "openai",
    "codex": "openai",
}


def normalize_family(family_or_model: str | None) -> str:
    raw = (family_or_model or "").strip().lower()
    if not raw:
        return "unknown"
    for alias, fam in _FAMILY_ALIASES.items():
        if alias in raw:
            return fam
    if "deepseek" in raw:
        return "deepseek"
    return raw


def choose_falsifier_family(builder_family: str | None, override_family: str | None = None) -> tuple[str, str, str]:
    """Select an independent falsifier ``(family, model_id, reasoning)`` guaranteed
    to differ from *builder_family*."""
    bf = normalize_family(builder_family)
    if override_family:
        of = normalize_family(override_family)
        if of == bf and bf != "unknown":
            raise ValueError(f"falsifier family {of!r} must differ from builder_family {bf!r}")
        if of == "google":
            return (of, "gemini-4-neon", "high")
        if of == "deepseek":
            return (of, "deepseek-v3.2", "high")
        if of == "anthropic":
            return (of, "claude-opus-5-5", "high")
        return (of, override_family, "high")
    return DEFAULT_FALSIFIER_BY_BUILDER.get(bf, ("deepseek", "deepseek-v3.2", "high"))


# --------------------------------------------------------------------------- 1. Mechanical Gate
def run_mechanical_gate(store: HuntStore, claim_id: str) -> dict[str, Any]:
    """Deterministic pre-falsifier checks. Updates ``claims.mech_gate_status``."""
    claim = store.get_claim(claim_id)
    if claim is None:
        raise NotFound(f"claim {claim_id}")

    target_id = claim["target_id"]
    target = store.get_target(target_id)
    program = store.get_program(target["program_id"]) if target else None
    gate_meta = dict(claim.get("mech_gate_json") or {})

    flow_ids = list(dict.fromkeys(gate_meta.get("flow_ids") or []))
    neg_ids = list(dict.fromkeys(gate_meta.get("negative_controls") or gate_meta.get("negative_control_flow_ids") or []))
    code_refs = list(dict.fromkeys(gate_meta.get("code_refs") or []))
    if claim.get("hyp_id"):
        hyp = store.get_hypothesis(claim["hyp_id"])
        if hyp:
            if hyp.get("proof_flow_id") and hyp["proof_flow_id"] not in flow_ids:
                flow_ids.append(hyp["proof_flow_id"])
            if hyp.get("code_ref") and hyp["code_ref"] not in code_refs:
                code_refs.append(hyp["code_ref"])

    checks: dict[str, dict[str, Any]] = {}

    # 1. Approved scope binding
    scope_ok = bool(program and program.get("approved_scope_hash") and program.get("status") == "approved")
    checks["approved_scope"] = {
        "ok": scope_ok,
        "detail": (
            f"program={program['program_id']} hash={str(program.get('approved_scope_hash'))[:12]}"
            if scope_ok and program
            else "program missing approved_scope_hash or status != approved"
        ),
    }

    # 2. Evidence exists (observations or code_refs)
    obs_rows: list[dict[str, Any]] = []
    missing_flows: list[str] = []
    wrong_target_flows: list[str] = []
    unreliable_flows: list[str] = []
    oos_flows: list[str] = []
    for fid in flow_ids:
        row = store.get_observation(fid)
        if row is None:
            missing_flows.append(fid)
            continue
        if row.get("target_id") != target_id:
            wrong_target_flows.append(fid)
            continue
        obs_rows.append(row)
        if row.get("unreliable"):
            unreliable_flows.append(fid)
        if row.get("scope_status") != "in_scope":
            oos_flows.append(fid)

    evidence_ok = (len(obs_rows) > 0 or len(code_refs) > 0) and not missing_flows and not wrong_target_flows
    checks["evidence_present"] = {
        "ok": evidence_ok,
        "flow_count": len(obs_rows),
        "code_ref_count": len(code_refs),
        "missing_flows": missing_flows,
        "wrong_target_flows": wrong_target_flows,
    }

    # 3. Zero unreliable observations (WAF / captcha / 5xx noise)
    checks["no_unreliable_flows"] = {
        "ok": len(unreliable_flows) == 0,
        "unreliable_flows": unreliable_flows,
    }

    # 4. All linked flows are in_scope
    checks["all_flows_in_scope"] = {
        "ok": len(oos_flows) == 0,
        "out_of_scope_flows": oos_flows,
    }

    # 5. Negative control required for live-HTTP claims (exempt if pure whitebox code_refs)
    valid_negs = []
    for fid in neg_ids:
        r = store.get_observation(fid)
        if r and r.get("target_id") == target_id and not r.get("unreliable") and r.get("scope_status") == "in_scope":
            valid_negs.append(fid)
    whitebox_only = len(obs_rows) == 0 and len(code_refs) > 0
    neg_ok = whitebox_only or len(valid_negs) > 0
    checks["negative_control"] = {
        "ok": neg_ok,
        "whitebox_exempt": whitebox_only,
        "valid_negative_controls": valid_negs,
    }

    # 6. Repro command or verified code reference
    repro_ok = bool((claim.get("repro_cmd") or "").strip()) or len(code_refs) > 0
    checks["repro_or_code_ref"] = {
        "ok": repro_ok,
        "has_repro_cmd": bool((claim.get("repro_cmd") or "").strip()),
        "code_refs": code_refs,
    }

    # 7. Pre-committed bar present
    bar_ok = bool((claim.get("precommitted_bar") or "").strip())
    checks["precommitted_bar"] = {"ok": bar_ok}

    # 8. Root-cause / dead-end deduplication
    rc_hash = (claim.get("root_cause_hash") or "").strip()
    dup_claim_id: str | None = None
    dead_end_hit: str | None = None
    if rc_hash:
        for other in store.list_claims(target_id=target_id, limit=500):
            if other["claim_id"] == claim_id:
                continue
            if other.get("root_cause_hash") == rc_hash and other.get("human_status") != "rejected":
                dup_claim_id = other["claim_id"]
                break
        if store.is_dead_end(target_id, rc_hash):
            dead_end_hit = rc_hash
    checks["not_duplicate_or_dead_end"] = {
        "ok": dup_claim_id is None and dead_end_hit is None,
        "duplicate_claim_id": dup_claim_id,
        "dead_end_hash": dead_end_hit,
    }

    failures = [name for name, res in checks.items() if not res["ok"]]
    passed = len(failures) == 0
    status = "passed" if passed else "failed"

    gate_meta.update(
        {
            "flow_ids": flow_ids,
            "negative_controls": neg_ids,
            "code_refs": code_refs,
            "checked_at": now_iso(),
            "passed": passed,
            "failures": failures,
            "checks": checks,
        }
    )
    store.update_claim(claim_id, mech_gate_status=status, mech_gate_json=gate_meta)
    return {
        "claim_id": claim_id,
        "target_id": target_id,
        "passed": passed,
        "status": status,
        "failures": failures,
        "checks": checks,
    }


# --------------------------------------------------------------------------- 2. Blind Cross-Family Falsifier
def build_blind_falsifier_prompt(store: HuntStore, claim_id: str) -> str:
    """Build a strictly blind falsifier prompt with ZERO builder narrative."""
    claim = store.get_claim(claim_id)
    if claim is None:
        raise NotFound(f"claim {claim_id}")
    gate_meta = claim.get("mech_gate_json") or {}
    payload = {
        "claim_id": claim["claim_id"],
        "target_id": claim["target_id"],
        "severity_est": claim.get("severity_est"),
        "cvss_vector": claim.get("cvss_vector"),
        "cwe": claim.get("cwe"),
        "root_cause_hash": claim.get("root_cause_hash"),
        "precommitted_bar": claim.get("precommitted_bar"),
        "repro_cmd": claim.get("repro_cmd"),
        "flow_ids": gate_meta.get("flow_ids") or [],
        "negative_controls": gate_meta.get("negative_controls") or [],
        "code_refs": gate_meta.get("code_refs") or [],
    }
    return (
        "You are an independent, blind adversarial falsifier (`bb-falsify`).\n"
        "Your ONLY job is to attempt to DISPROVE this claim using primary evidence "
        "(observations via `hb obs get`, target facts via `hb fact brief`, and repro/source verification).\n"
        "You do NOT see the builder's narrative. Verify reachability, real impact, scope, and negative controls.\n"
        "Return strict JSON: {\"verdict\": \"confirmed\"|\"disproved\"|\"split\", "
        "\"reason\": \"...\", \"counter_flow_ids\": [...], \"code_refs\": [...]}.\n\n"
        f"CLAIM_ARTIFACT_POINTERS:\n{json.dumps(payload, indent=2, sort_keys=True)}\n"
    )


async def spawn_falsifier(
    gateway: Any,
    claim_id: str,
    *,
    cwd: str,
    override_family: str | None = None,
    override_model: str | None = None,
    reasoning: str | None = None,
    project_id: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Enforce mechanical gate + cross-family independence and dispatch detached falsifier."""
    claim = gateway.store.get_claim(claim_id)
    if claim is None:
        raise NotFound(f"claim {claim_id}")
    if claim.get("mech_gate_status") != "passed":
        mech = run_mechanical_gate(gateway.store, claim_id)
        if not mech["passed"]:
            return {"dispatched": False, "reason": "mechanical_gate_failed", "mechanical_gate": mech}

    fam, default_model, default_reasoning = choose_falsifier_family(claim.get("builder_family"), override_family)
    model_id = override_model or default_model
    eff_reasoning = reasoning or default_reasoning
    prompt = build_blind_falsifier_prompt(gateway.store, claim_id)

    if dry_run:
        return {
            "dispatched": False,
            "dry_run": True,
            "claim_id": claim_id,
            "builder_family": normalize_family(claim.get("builder_family")),
            "falsifier_family": fam,
            "model_id": model_id,
            "reasoning": eff_reasoning,
            "allowed_skills": [FALSIFIER_SKILL],
            "prompt": prompt,
        }

    run = gateway.store.create_run(
        claim["target_id"],
        task_kind="falsifier",
        resource_class="light_io",
        harness="droid",
        model_id=model_id,
        model_family=fam,
        status="running",
    )
    async with DaemonIpcClient(gateway.config) as ipc:
        chat = await ipc.spawn_detached_falsifier(
            claim_id=claim_id,
            target_id=claim["target_id"],
            cwd=cwd,
            model=model_id,
            reasoning=eff_reasoning,
            prompt=prompt,
            project_id=project_id,
        )
    chat_id = chat.get("chatId")
    if chat_id:
        gateway.store.update_run(run["run_id"], chat_id=chat_id)
    return {
        "dispatched": True,
        "claim_id": claim_id,
        "run_id": run["run_id"],
        "chat_id": chat_id,
        "builder_family": normalize_family(claim.get("builder_family")),
        "falsifier_family": fam,
        "model_id": model_id,
    }


# --------------------------------------------------------------------------- 3. Verdicts, 1-Rebuttal Cap, Brake 2 & Brake 3
def record_falsifier_verdict(
    store: HuntStore,
    config: Any,
    claim_id: str,
    *,
    verdict: str,
    falsifier_family: str,
    reason: str = "",
    counter_flow_ids: list[str] | None = None,
    code_refs: list[str] | None = None,
) -> dict[str, Any]:
    verdict_l = verdict.strip().lower()
    if verdict_l not in FALSIFIER_VERDICTS:
        raise ValueError(f"verdict must be one of {FALSIFIER_VERDICTS}")

    claim = store.get_claim(claim_id)
    if claim is None:
        raise NotFound(f"claim {claim_id}")

    bf = normalize_family(claim.get("builder_family"))
    ff = normalize_family(falsifier_family)
    if bf != "unknown" and ff == bf:
        raise ValueError(f"cross-family violation: falsifier_family {ff!r} == builder_family {bf!r}")

    jury = dict(claim.get("jury_json") or {})
    history = list(jury.get("verdicts") or [])
    history.append(
        {
            "ts": now_iso(),
            "verdict": verdict_l,
            "falsifier_family": ff,
            "reason": reason,
            "counter_flow_ids": list(counter_flow_ids or []),
            "code_refs": list(code_refs or []),
        }
    )
    jury["verdicts"] = history
    jury["latest_falsifier_family"] = ff
    rebuttals = int(claim.get("rebuttal_count") or 0)

    out: dict[str, Any] = {
        "claim_id": claim_id,
        "verdict": verdict_l,
        "falsifier_family": ff,
        "rebuttal_count": rebuttals,
        "next_action": None,
    }

    if verdict_l == "confirmed":
        store.update_claim(claim_id, falsifier_verdict="confirmed", jury_json=jury, human_status="pending")
        packed = pack_claim(store, config, claim_id)
        out["next_action"] = "brake3_human_signoff"
        out["bundle"] = packed.to_dict()
        return out

    if verdict_l == "disproved" and rebuttals < MAX_REBUTTALS:
        store.update_claim(claim_id, falsifier_verdict="disproved", jury_json=jury)
        out["next_action"] = "rebuttal_allowed_once"
        return out

    # Either split OR disproved after rebuttal cap exhausted -> Brake 2 Executive Adjudication
    final_state = "split" if verdict_l == "split" else "disproved_final"
    store.update_claim(claim_id, falsifier_verdict=final_state, jury_json=jury)
    exec_req = ExecutiveRequest(
        kind="BRAKE2_SPLIT_ADJUDICATE",
        target_id=claim["target_id"],
        claim_id=claim_id,
        summary=f"Brake 2 adjudication required for {claim_id} ({final_state}): {reason[:200]}",
        flow_refs=list(counter_flow_ids or []),
        artifact_refs=[claim_id],
        payload={"falsifier_family": ff, "rebuttal_count": rebuttals, "reason": reason},
    )
    dec = store.record_decision(
        "BRAKE2_SPLIT_ADJUDICATE",
        f"falsifier:{ff}",
        "escalated",
        target_id=claim["target_id"],
        reason=reason,
        flow_refs=counter_flow_ids or [],
    )
    out["next_action"] = "brake2_split_adjudicate"
    out["executive_request"] = exec_req.to_dict()
    out["decision_id"] = dec["decision_id"]
    return out


def submit_rebuttal(
    store: HuntStore,
    claim_id: str,
    *,
    reason: str,
    new_flow_ids: list[str] | None = None,
    new_code_refs: list[str] | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Submit the single allowed evidence-backed rebuttal (hard cap: 1 per claim)."""
    claim = store.get_claim(claim_id)
    if claim is None:
        raise NotFound(f"claim {claim_id}")
    rebuttals = int(claim.get("rebuttal_count") or 0)
    if rebuttals >= MAX_REBUTTALS:
        raise ValueError(f"rebuttal cap ({MAX_REBUTTALS}) already exhausted for {claim_id}; escalate to Brake 2")

    flows = list(dict.fromkeys(new_flow_ids or []))
    refs = list(dict.fromkeys(new_code_refs or []))
    if not flows and not refs:
        raise ValueError("rebuttal requires at least one new flow_id or code_ref (no narrative-only rebuttals)")
    for fid in flows:
        obs = store.get_observation(fid)
        if obs is None or obs.get("target_id") != claim["target_id"]:
            raise ValueError(f"rebuttal flow {fid} is not an observation of {claim['target_id']}")
        if obs.get("unreliable"):
            raise ValueError(f"rebuttal flow {fid} is marked unreliable")

    gate_meta = dict(claim.get("mech_gate_json") or {})
    gate_meta["flow_ids"] = list(dict.fromkeys([*(gate_meta.get("flow_ids") or []), *flows]))
    gate_meta["code_refs"] = list(dict.fromkeys([*(gate_meta.get("code_refs") or []), *refs]))

    jury = dict(claim.get("jury_json") or {})
    rebuttal_list = list(jury.get("rebuttals") or [])
    rebuttal_list.append(
        {"ts": now_iso(), "run_id": run_id, "reason": reason, "new_flow_ids": flows, "new_code_refs": refs}
    )
    jury["rebuttals"] = rebuttal_list

    store.update_claim(
        claim_id,
        rebuttal_count=rebuttals + 1,
        falsifier_verdict="rebuttal_pending",
        mech_gate_json=gate_meta,
        jury_json=jury,
    )
    return {
        "claim_id": claim_id,
        "rebuttal_count": rebuttals + 1,
        "remaining_rebuttals": 0,
        "status": "rebuttal_pending",
    }


def record_human_decision(
    store: HuntStore,
    claim_id: str,
    *,
    decision: str,
    reason: str = "",
    decided_by: str = "human",
) -> dict[str, Any]:
    dec_l = decision.strip().lower()
    if dec_l not in HUMAN_DECISIONS:
        raise ValueError(f"human decision must be one of {HUMAN_DECISIONS}")
    claim = store.get_claim(claim_id)
    if claim is None:
        raise NotFound(f"claim {claim_id}")
    store.update_claim(claim_id, human_status=dec_l, human_reason=reason)
    audit = store.record_decision(
        "BRAKE3_HUMAN_SIGNOFF",
        decided_by,
        dec_l,
        target_id=claim["target_id"],
        reason=f"claim={claim_id} {reason}".strip(),
    )
    return {"claim_id": claim_id, "human_status": dec_l, "reason": reason, "decision_id": audit["decision_id"]}


# --------------------------------------------------------------------------- 4. Worker Escalation (hb ask-neon)
async def handle_ask_neon(gateway: Any, params: dict[str, Any], caller: CallerContext) -> dict[str, Any]:
    """Validate ``WORKER_ASK_NEON`` contract and enforce max 1 call per ``(run_id, intent)``."""
    from .gateway import E_DENIED, E_PARAMS, RpcError

    tid = gateway._target_of(params, caller)
    intent = str(params.get("intent") or "").strip().lower()
    if intent not in WORKER_ASK_INTENTS:
        raise RpcError(E_PARAMS, f"intent must be one of {WORKER_ASK_INTENTS}", "invalid_params")

    question = str(params.get("question") or "").strip()
    if not question:
        raise RpcError(E_PARAMS, "question required", "invalid_params")

    ev_raw = params.get("evidence") if isinstance(params.get("evidence"), dict) else {}
    flow_ids = list(dict.fromkeys(ev_raw.get("flow_ids") or params.get("flow_ids") or []))
    code_refs = list(dict.fromkeys(ev_raw.get("code_refs") or params.get("code_refs") or []))
    planned_action = str(ev_raw.get("planned_action") or params.get("planned_action") or "").strip()

    if not flow_ids and not code_refs:
        raise RpcError(E_PARAMS, "ask-neon requires at least one flow_id or code_ref in evidence", "invalid_params")
    if not planned_action:
        raise RpcError(E_PARAMS, "ask-neon requires evidence.planned_action", "invalid_params")

    for fid in flow_ids:
        obs = gateway.store.get_observation(fid)
        if obs is None or obs.get("target_id") != tid:
            raise RpcError(E_PARAMS, f"evidence flow {fid} is not an observation of {tid}", "invalid_params")

    kind_key = f"ASK_NEON:{intent}"
    if caller.run_id:
        prior = [
            d
            for d in gateway.store.list_decisions(target_id=tid, kind=kind_key, limit=200)
            if d.get("run_id") == caller.run_id
        ]
        if prior:
            raise RpcError(
                E_DENIED,
                f"ask-neon budget exhausted: run {caller.run_id} already escalated intent={intent!r} once",
                "escalation_budget_exhausted",
                prior_decision_id=prior[0]["decision_id"],
            )

    ask_req = WorkerAskRequest(
        intent=intent,
        target_id=tid,
        run_id=caller.run_id,
        question=question,
        evidence=WorkerAskEvidence(flow_ids=flow_ids, code_refs=code_refs, planned_action=planned_action),
    )
    dec = gateway.store.record_decision(
        kind_key,
        caller.run_id or "operator",
        "escalated",
        target_id=tid,
        run_id=caller.run_id,
        reason=f"{question} | planned={planned_action}",
        flow_refs=flow_ids,
    )

    forwarded_chat_id: str | None = None
    exec_chat_id = str(params.get("executive_chat_id") or os.environ.get("HACKBOT_EXECUTIVE_CHAT_ID") or "").strip()
    if exec_chat_id:
        try:
            async with DaemonIpcClient(gateway.config) as ipc:
                await ipc.send_message(exec_chat_id, json.dumps(ask_req.to_dict(), sort_keys=True), hold_for_turn_end=True)
            forwarded_chat_id = exec_chat_id
        except Exception:
            forwarded_chat_id = None

    return {
        "accepted": True,
        "decision_id": dec["decision_id"],
        "forwarded_chat_id": forwarded_chat_id,
        "request": ask_req.to_dict(),
    }


# --------------------------------------------------------------------------- Gateway RPC registration
def register(gateway: Any) -> None:
    """Register ``gate.*`` and ``ask_neon`` RPC handlers on :class:`hackbot.gateway.Gateway`."""
    from .gateway import E_PARAMS, RpcError

    async def m_mech(p: dict[str, Any], c: CallerContext) -> Any:
        claim_id = str(p.get("claim_id") or "").strip()
        if not claim_id:
            raise RpcError(E_PARAMS, "claim_id required", "invalid_params")
        claim = gateway.store.get_claim(claim_id)
        if claim is None:
            raise NotFound(f"claim {claim_id}")
        gateway.store.authorize_row(c, claim)
        return run_mechanical_gate(gateway.store, claim_id)

    async def m_falsify(p: dict[str, Any], c: CallerContext) -> Any:
        claim_id = str(p.get("claim_id") or "").strip()
        if not claim_id:
            raise RpcError(E_PARAMS, "claim_id required", "invalid_params")
        return await spawn_falsifier(
            gateway,
            claim_id,
            cwd=str(p.get("cwd") or os.getcwd()),
            override_family=p.get("falsifier_family"),
            override_model=p.get("model"),
            reasoning=p.get("reasoning"),
            project_id=p.get("project_id"),
            dry_run=bool(p.get("dry_run", False)),
        )

    async def m_verdict(p: dict[str, Any], c: CallerContext) -> Any:
        claim_id = str(p.get("claim_id") or "").strip()
        if not claim_id:
            raise RpcError(E_PARAMS, "claim_id required", "invalid_params")
        return await asyncio.to_thread(
            record_falsifier_verdict,
            gateway.store,
            gateway.config,
            claim_id,
            verdict=str(p.get("verdict") or ""),
            falsifier_family=str(p.get("falsifier_family") or "deepseek"),
            reason=str(p.get("reason") or ""),
            counter_flow_ids=list(p.get("counter_flow_ids") or []),
            code_refs=list(p.get("code_refs") or []),
        )

    async def m_rebut(p: dict[str, Any], c: CallerContext) -> Any:
        claim_id = str(p.get("claim_id") or "").strip()
        if not claim_id:
            raise RpcError(E_PARAMS, "claim_id required", "invalid_params")
        claim = gateway.store.get_claim(claim_id)
        if claim is None:
            raise NotFound(f"claim {claim_id}")
        gateway.store.authorize_row(c, claim)
        return submit_rebuttal(
            gateway.store,
            claim_id,
            reason=str(p.get("reason") or ""),
            new_flow_ids=list(p.get("new_flow_ids") or p.get("flow_ids") or []),
            new_code_refs=list(p.get("new_code_refs") or p.get("code_refs") or []),
            run_id=c.run_id,
        )

    async def m_human(p: dict[str, Any], c: CallerContext) -> Any:
        claim_id = str(p.get("claim_id") or "").strip()
        if not claim_id:
            raise RpcError(E_PARAMS, "claim_id required", "invalid_params")
        return record_human_decision(
            gateway.store,
            claim_id,
            decision=str(p.get("decision") or ""),
            reason=str(p.get("reason") or ""),
            decided_by=str(p.get("decided_by") or "human"),
        )

    async def m_queue(p: dict[str, Any], c: CallerContext) -> Any:
        tid = p.get("target_id")
        claims = gateway.store.list_claims(target_id=tid, limit=500)
        brake2 = [cl for cl in claims if cl.get("falsifier_verdict") in ("split", "disproved_final") and cl.get("human_status") == "pending"]
        brake3 = [cl for cl in claims if cl.get("falsifier_verdict") == "confirmed" and cl.get("human_status") == "pending"]
        pending_mech = [cl for cl in claims if cl.get("mech_gate_status") == "pending"]
        return {
            "pending_mechanical": pending_mech,
            "brake2_split_queue": brake2,
            "brake3_human_signoff_queue": brake3,
        }

    async def m_ask_neon(p: dict[str, Any], c: CallerContext) -> Any:
        return await handle_ask_neon(gateway, p, c)

    gateway.register_method("gate.mech", m_mech)
    gateway.register_method("gate.falsify", m_falsify, operator_only=True)
    gateway.register_method("gate.verdict", m_verdict, operator_only=True)
    gateway.register_method("gate.rebut", m_rebut)
    gateway.register_method("gate.human", m_human, operator_only=True)
    gateway.register_method("gate.queue", m_queue, operator_only=True)
    gateway.register_method("ask_neon", m_ask_neon)


# --------------------------------------------------------------------------- CLI entries (hb gate ... / hb ask-neon ...)
def ask_neon_cli(argv: Sequence[str], client: Any) -> Any:
    p = argparse.ArgumentParser(prog="hb ask-neon")
    p.add_argument("--target", default=None)
    p.add_argument("--intent", required=True, choices=WORKER_ASK_INTENTS)
    p.add_argument("--question", required=True)
    p.add_argument("--flow", dest="flow_ids", action="append", default=[])
    p.add_argument("--code-ref", dest="code_refs", action="append", default=[])
    p.add_argument("--planned", dest="planned_action", required=True)
    p.add_argument("--executive-chat-id", default=None)
    args = p.parse_args(list(argv))
    return client.call(
        "ask_neon",
        target_id=args.target,
        intent=args.intent,
        question=args.question,
        evidence={
            "flow_ids": args.flow_ids,
            "code_refs": args.code_refs,
            "planned_action": args.planned_action,
        },
        executive_chat_id=args.executive_chat_id,
    )


def cli(argv: Sequence[str], client: Any) -> Any:
    p = argparse.ArgumentParser(prog="hb gate")
    sub = p.add_subparsers(dest="sub", required=True)

    x = sub.add_parser("mech")
    x.add_argument("claim_id")

    x = sub.add_parser("falsify")
    x.add_argument("claim_id")
    x.add_argument("--cwd", default=None)
    x.add_argument("--family", dest="falsifier_family", default=None)
    x.add_argument("--model", default=None)
    x.add_argument("--reasoning", default=None)
    x.add_argument("--project-id", default=None)
    x.add_argument("--dry-run", action="store_true")

    x = sub.add_parser("verdict")
    x.add_argument("claim_id")
    x.add_argument("--verdict", required=True, choices=FALSIFIER_VERDICTS)
    x.add_argument("--family", dest="falsifier_family", default="deepseek")
    x.add_argument("--reason", default="")
    x.add_argument("--flow", dest="counter_flow_ids", action="append", default=[])
    x.add_argument("--code-ref", dest="code_refs", action="append", default=[])

    x = sub.add_parser("rebut")
    x.add_argument("claim_id")
    x.add_argument("--reason", required=True)
    x.add_argument("--flow", dest="new_flow_ids", action="append", default=[])
    x.add_argument("--code-ref", dest="new_code_refs", action="append", default=[])

    x = sub.add_parser("human")
    x.add_argument("claim_id")
    x.add_argument("--decision", required=True, choices=HUMAN_DECISIONS)
    x.add_argument("--reason", default="")
    x.add_argument("--by", dest="decided_by", default="human")

    x = sub.add_parser("queue")
    x.add_argument("--target", default=None)

    args = p.parse_args(list(argv))
    if args.sub == "mech":
        return client.call("gate.mech", claim_id=args.claim_id)
    if args.sub == "falsify":
        return client.call(
            "gate.falsify",
            claim_id=args.claim_id,
            cwd=args.cwd,
            falsifier_family=args.falsifier_family,
            model=args.model,
            reasoning=args.reasoning,
            project_id=args.project_id,
            dry_run=args.dry_run,
        )
    if args.sub == "verdict":
        return client.call(
            "gate.verdict",
            claim_id=args.claim_id,
            verdict=args.verdict,
            falsifier_family=args.falsifier_family,
            reason=args.reason,
            counter_flow_ids=args.counter_flow_ids,
            code_refs=args.code_refs,
        )
    if args.sub == "rebut":
        return client.call(
            "gate.rebut",
            claim_id=args.claim_id,
            reason=args.reason,
            new_flow_ids=args.new_flow_ids,
            new_code_refs=args.new_code_refs,
        )
    if args.sub == "human":
        return client.call(
            "gate.human",
            claim_id=args.claim_id,
            decision=args.decision,
            reason=args.reason,
            decided_by=args.decided_by,
        )
    if args.sub == "queue":
        return client.call("gate.queue", target_id=args.target)
    raise ValueError(f"unknown gate subcommand {args.sub!r}")


__all__ = [
    "MAX_REBUTTALS",
    "FALSIFIER_VERDICTS",
    "HUMAN_DECISIONS",
    "normalize_family",
    "choose_falsifier_family",
    "run_mechanical_gate",
    "build_blind_falsifier_prompt",
    "spawn_falsifier",
    "record_falsifier_verdict",
    "submit_rebuttal",
    "record_human_decision",
    "handle_ask_neon",
    "register",
    "cli",
    "ask_neon_cli",
]
