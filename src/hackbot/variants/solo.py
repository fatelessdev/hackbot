"""Variant 04: Single-Frontier Minimalist (`var-04-solo`, docs/specs/variants/04-single-frontier-minimalist.md).

Zero multi-agent hunting coordination tax:
1. Step 0 — 0-Token Deterministic Host Recon Engine + conditional 0-RPS `site-repo/` offline decompile.
2. Step 1 — ONE Unbroken Hunter (`web_deep`, CodeMode + `PreCompact` + transparent `WebScopeProxy` + `hb` CLI).
3. Step 2 — Independent Fresh `final_gate` per candidate.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.variants.common import (
    load_dossier_brief_parts,
    run_deterministic_step0 as _shared_step0,
    start_step0_and_optional_decompile,
)

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore


def reset_solo_state(cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> None:
    """Remove any stale legacy `<shared>/solo-bounces.json` on target preparation so each hunt epoch starts fresh."""
    del cfg
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    (shared / "solo-bounces.json").unlink(missing_ok=True)



def run_deterministic_step0(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    *,
    extra_signals: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return _shared_step0(store, cfg, target_id, variant_name="var-04-solo", extra_signals=extra_signals)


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
    t = store.get_target(target_id)
    if t is None:
        return
    cands = store.list_candidates(target_id)
    tiebreaks = [c for c in cands if str(c["status"]) == "tiebreak"]

    from hackbot.surfaces.web.pipeline import close_idle_final_gate_if_drained, dispatch_fresh_final_gate

    dispatch_fresh_final_gate(orch, target_id, tiebreaks, label="solo")

    analyst_live = store.live_run(target_id, "web_broad")
    deep_live = store.live_run(target_id, "web_deep")
    hunt_epoch = int(t["hunt_epoch"]) if t["hunt_epoch"] is not None else 1
    runs = store.list_runs(target_id=target_id, hunt_epoch=hunt_epoch)
    has_done_deep = any(r["role"] == "web_deep" and str(r["status"]) == "done" for r in runs)
    if analyst_live is None and deep_live is None and not has_done_deep:
        max_retries = int(getattr(orch.cfg, "max_role_error_retries", 3))
        errored_deep = sum(1 for r in runs if str(r["role"]) == "web_deep" and str(r["status"]) == "errored")
        if errored_deep >= max_retries:
            why = f"web_deep errored {errored_deep} times (limit {max_retries}); pausing target"
            if hasattr(orch, "_pause"):
                orch._pause(target_id, why)
            else:
                store.set_target_status(target_id, "paused")
                store.append_event("target_paused", {"target_id": target_id, "why": why})
            return
        orch.new_run(target_id, "web_deep")
        deep_live = store.live_run(target_id, "web_deep")

    if close_idle_final_gate_if_drained(
        orch,
        target_id,
        producers_done=(analyst_live is None and deep_live is None and has_done_deep),
        tiebreaks=tiebreaks,
    ):
        if str(t["status"]) != "done":
            store.set_target_status(target_id, "done")
            store.append_event("target_done", {"target_id": target_id, "variant": "var-04-solo"})
