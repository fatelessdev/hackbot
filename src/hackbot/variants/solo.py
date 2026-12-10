"""Variant 04: Single-Frontier Minimalist (`var-04-solo`, docs/specs/variants/04-single-frontier-minimalist.md).

Zero multi-agent hunting coordination tax:
1. Step 0 — 0-Token Deterministic Host Recon Engine + conditional 0-RPS `site-repo/` offline decompile.
2. Step 1 — ONE Unbroken Hunter (`web_deep`, CodeMode + `PreCompact` + transparent `WebScopeProxy` + `hb` CLI).
3. Step 2 — Independent Fresh `final_gate` with at most ONE (`max_bounces=1`) `needs_repro` bounce.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.util import safe_json_loads
from hackbot.variants.common import (
    load_dossier_brief_parts,
    run_deterministic_step0 as _shared_step0,
    start_step0_and_optional_decompile,
)

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore


def _bounces_path(shared: Path) -> Path:
    return shared / "solo-bounces.json"


def read_bounces(shared: Path) -> dict[str, int]:
    p = _bounces_path(shared)
    if not p.is_file():
        return {}
    data = safe_json_loads(p.read_text(encoding="utf-8"), {})
    return {str(k): int(v) for k, v in data.items()} if isinstance(data, dict) else {}


def record_bounce(shared: Path, cand_id: int) -> int:
    bounces = read_bounces(shared)
    key = str(cand_id)
    bounces[key] = bounces.get(key, 0) + 1
    p = _bounces_path(shared)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(bounces, indent=2, sort_keys=True), encoding="utf-8")
    return bounces[key]


def run_deterministic_step0(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    *,
    extra_signals: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return _shared_step0(store, cfg, target_id, variant_name="var-04-solo", extra_signals=extra_signals)


def request_needs_repro_bounce(
    orch: Any,
    target_id: str,
    cand_id: int,
    question: str,
) -> dict[str, Any]:
    """Allow `final_gate` to bounce a candidate back to the unbroken `web_deep` session at most ONCE (`solo_max_bounces`)."""
    store: HuntStore = orch.store
    cfg = orch.cfg
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    used = read_bounces(shared).get(str(cand_id), 0)
    limit = int(getattr(cfg, "solo_max_bounces", 1))
    if used >= limit:
        return {"bounced": False, "reason": f"max {limit} bounce(s) already exhausted for candidate {cand_id}", "bounces": used}
    deep_live = store.live_run(target_id, "web_deep")
    if deep_live is None:
        return {"bounced": False, "reason": "no live web_deep session to bounce to", "bounces": used}
    count = record_bounce(shared, cand_id)
    store.set_candidate_status(cand_id, "queued")
    fg_live = store.live_run(target_id, "final_gate")
    if fg_live is not None and fg_live["current_cand_id"] is not None and int(fg_live["current_cand_id"]) == int(cand_id):
        store.set_current_cand(str(fg_live["run_id"]), None)
    orch.post(
        deep_live,
        f"Final Gate requested ONE targeted proof clarification for candidate {cand_id} (bounce {count}/{limit}): "
        f"{question.strip()}. Provide verified gateway flow_id / negative control and re-submit `hb verdict {cand_id}`.",
    )
    store.append_event("solo_needs_repro_bounce", {"target_id": target_id, "cand_id": cand_id, "bounce": count})
    return {"bounced": True, "bounces": count, "limit": limit}


def start_solo_target(orch: Any, target_id: str) -> None:
    """Variant 04 startup: 0-token Step 0 + conditional 0-RPS `site-repo/` offline audit -> `web_deep`."""
    if not start_step0_and_optional_decompile(orch, target_id, variant_name="var-04-solo"):
        orch.new_run(target_id, "web_deep")


def build_solo_first_message(
    cfg: "HackbotConfig",
    store: "HuntStore",
    *,
    run: Any,
    target: Any,
    base_text: str,
) -> str | None:
    """Variant 04 opening brief: conditional 0-RPS offline `web_broad` brief or unbroken `web_deep` brief."""
    role = str(run["role"])
    if role == "web_broad":
        from hackbot.surfaces.web.site_repo import build_decompile_first_message

        return build_decompile_first_message(cfg, store, run=run, target=target, base_text=base_text)
    if role != "web_deep":
        return None
    shared = Path(str(target["shared_folder"]))
    dossier_line, snippet, targets_snippet, _dossier = load_dossier_brief_parts(shared)
    extra = (
        "\n\n---\n"
        "## Variant 04 — Single-Frontier Minimalist Brief\n"
        f"{dossier_line}"
        "- You are the ONLY live hunter on this target. "
        "Drive discovery, multi-actor verification, and negative-control proof directly with `curl`/`python3`/`agent-browser` "
        "(`HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE`/`HB_PROXY_URL` are auto-exported) and `hb` CLI tools (`hb status`, `hb req`, `hb crawl`, `hb probe`, `hb session import`, `hb evidence-index`, `hb sweep`, `hb race`, `hb oob`, `hb jwt`, `hb cvss`, `hb report lint`). "
        "**File each proved bug immediately** via `hb candidate add` + `hb verdict <N> <notes>/verdict-<N>.md --report <notes>/report-<slug>.md` "
        "before moving to the next seam (never batch filings at the end).\n\n"
        f"{snippet}{targets_snippet}\n"
    )
    return base_text + extra


def dispatch_solo_target(orch: Any, target_id: str) -> None:
    """Variant 04 minimalist dispatch: ONE unbroken `web_deep` -> Fresh `final_gate` on `tiebreak` candidates."""
    store: HuntStore = orch.store
    cfg = orch.cfg
    t = store.get_target(target_id)
    if t is None:
        return
    shared = Path(str(t["shared_folder"]))
    cands = store.list_candidates(target_id)
    deep_live = store.live_run(target_id, "web_deep")

    # Wire max-`solo_max_bounces` `needs_repro` bounce from `final_gate` back to live `web_deep`.
    if deep_live is not None:
        limit = int(getattr(cfg, "solo_max_bounces", 1))
        bounces = read_bounces(shared)
        for c in cands:
            if str(c["status"]) != "unproved":
                continue
            cid = int(c["cand_id"])
            if bounces.get(str(cid), 0) >= limit:
                continue
            verdicts = store.list_verdicts_with_models(cid)
            if not verdicts:
                continue
            latest = verdicts[-1]
            if str(latest["role"]) == "final_gate" and str(latest["verdict"]) == "unproved":
                question = str(latest["reason"] or "Provide verified proof flow and negative control")
                res = request_needs_repro_bounce(orch, target_id, cid, question)
                if res.get("bounced"):
                    bounces[str(cid)] = int(res["bounces"])
        cands = store.list_candidates(target_id)

    tiebreaks = [c for c in cands if str(c["status"]) == "tiebreak"]
    queued = [c for c in cands if str(c["status"]) == "queued"]
    pending_verification = bool(queued) or any(str(c["status"]) in ("checking", "proving") for c in cands)

    from hackbot.surfaces.web.pipeline import (
        close_idle_final_gate_if_drained,
        close_idle_verifier_if_drained,
        dispatch_fresh_final_gate,
        dispatch_queued_verifier,
    )

    dispatch_fresh_final_gate(orch, target_id, tiebreaks, label="solo")

    analyst_live = store.live_run(target_id, "web_broad")
    deep_live = store.live_run(target_id, "web_deep")
    runs = store.list_runs(target_id=target_id)
    has_done_deep = any(r["role"] == "web_deep" and str(r["status"]) == "done" for r in runs)
    if analyst_live is None and deep_live is None and not has_done_deep:
        orch.new_run(target_id, "web_deep")
        deep_live = store.live_run(target_id, "web_deep")

    producers_done = analyst_live is None and deep_live is None and has_done_deep
    if producers_done and queued:
        dispatch_queued_verifier(orch, target_id, queued)
    elif producers_done:
        close_idle_verifier_if_drained(orch, target_id, pending_verification=pending_verification)

    verifier_live = store.live_run(target_id, "verifier")
    all_producers_done = producers_done and not pending_verification and verifier_live is None

    if close_idle_final_gate_if_drained(
        orch,
        target_id,
        producers_done=all_producers_done,
        tiebreaks=tiebreaks,
        queued=queued,
    ):
        if str(t["status"]) != "done":
            store.set_target_status(target_id, "done")
            store.append_event("target_done", {"target_id": target_id, "variant": "var-04-solo"})
