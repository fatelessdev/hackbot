"""Shared zero-token Step 0 & surface-dossier brief helpers for unified web hunting variants."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from hackbot.core.paths import safe_mkdir, safe_read_text, safe_write_text
from hackbot.core.util import safe_json_loads, utc_now_iso
from hackbot.surfaces.web.driver import compile_surface_dossier

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore


def run_deterministic_step0(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    *,
    variant_name: str,
    extra_signals: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """0-token deterministic Step 0: writes `<= 200`-line `surface-dossier.md` + `auto-signals.json`."""
    del cfg
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)  # host-owned root; hunter-writable symlinks can only exist beneath it
    for sub in ("scratch", "js", "har", "artifacts"):
        safe_mkdir(shared, shared / sub)
    prim = shared / "primitives.md"
    if not prim.exists() and not prim.is_symlink():
        safe_write_text(shared, prim, "# Parked Primitives (VERIFIED(flow_id))\n\n", encoding="utf-8")

    p = store.get_program(str(t["program_id"]))
    scope = safe_json_loads(p["scope_json"], {}) if p else {}
    seed_hosts: list[str] = []
    for inc in scope.get("include") or []:
        raw = str(inc).strip()
        h = (urlparse(raw).hostname or "").lower() if "://" in raw else raw.split("/", 1)[0].split(":", 1)[0].lower()
        if h and "*" not in h and h not in seed_hosts:
            seed_hosts.append(h)
    if p is not None and seed_hosts:
        store.merge_twin_sidecar(str(p["program_id"]), "hosts", seed_hosts)

    signals: list[dict[str, Any]] = list(extra_signals or [])
    for obs in store.list_observations(target_id, limit=500):
        ent = safe_json_loads(obs["entities_json"], {})
        obs_sigs = ent.get("signals") if isinstance(ent, dict) else None
        if obs_sigs:
            signals.append(
                {
                    "flow_id": str(obs["flow_id"]),
                    "actor": str(obs["actor_profile"]),
                    "method": str(obs["method"]),
                    "host": str(obs["host"]),
                    "path_shape": str(obs["path_shape"]),
                    "status": int(obs["status"]),
                    "signals": list(obs_sigs),
                }
            )

    sig_path = shared / "auto-signals.json"
    sig_payload = {
        "generated_at": utc_now_iso(),
        "variant": variant_name,
        "llm_tokens_used": 0,
        "hosts": seed_hosts,
        "signal_count": len(signals),
        "signals": signals[:100],
    }
    safe_write_text(shared, sig_path, json.dumps(sig_payload, indent=2, ensure_ascii=True), encoding="utf-8")

    dossier_path = compile_surface_dossier(store, target_id, shared)
    lines = safe_read_text(shared, dossier_path, encoding="utf-8").splitlines()
    if len(lines) > 200:
        safe_write_text(shared, dossier_path, "\n".join(lines[:200]) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "llm_tokens_used": 0,
        "dossier_path": str(dossier_path),
        "auto_signals_path": str(sig_path),
        "signal_count": len(signals),
    }


def start_step0_and_optional_decompile(
    orch: Any,
    target_id: str,
    *,
    variant_name: str,
) -> bool:
    """Run live Stage 0 (if enabled), 0-token Step 0, and conditional offline `web_broad` decompile.

    Returns ``True`` if offline ``web_broad`` was spawned (caller should wait for it before launching ``web_deep``).
    """
    if getattr(orch.cfg, "stage0_live_collect", False):
        from hackbot.surfaces.web.stage0 import collect_live_stage0

        collect_live_stage0(
            orch.store,
            orch.cfg,
            target_id,
            allow_local_fixture_scope=bool(getattr(orch.cfg, "allow_local_fixture_scope", False)),
        )
    run_deterministic_step0(orch.store, orch.cfg, target_id, variant_name=variant_name)
    from hackbot.surfaces.web import site_repo

    repo_meta = site_repo.materialize_site_repo(orch.store, orch.cfg, target_id)
    if site_repo.should_run_offline_decompile(repo_meta):
        orch.new_run(target_id, "web_broad")
        return True
    return False


def load_dossier_brief_parts(shared: Path) -> tuple[str, str, str, Path]:
    """Load capped `surface-dossier.md`, `auto-signals.json` summary line, and optional `attack-targets.md`."""
    dossier = shared / "surface-dossier.md"
    auto_sig = shared / "auto-signals.json"
    attack_targets = shared / "attack-targets.md"
    full_dossier = dossier.read_text(encoding="utf-8", errors="replace") if dossier.is_file() else ""
    dossier_truncated = len(full_dossier) > 12_000
    snippet = full_dossier[:12_000]
    targets_snippet = (
        "\n\n### Offline White-Box Leads (`attack-targets.md`)\n"
        + attack_targets.read_text(encoding="utf-8", errors="replace")[:3500]
        if attack_targets.is_file()
        else ""
    )
    sig_meta = ""
    if auto_sig.is_file():
        data = safe_json_loads(auto_sig.read_text(encoding="utf-8", errors="replace"), {})
        if isinstance(data, dict):
            sig_meta = f"Auto-signals indexed: {data.get('signal_count', 0)} (hosts: {', '.join(data.get('hosts') or []) or 'none'})."
    dossier_line = (
        f"- Surface dossier inlined below (truncated at 12 KB — read `{dossier}` for the tail) and `{auto_sig}` ({sig_meta}).\n"
        if dossier_truncated
        else f"- Full surface dossier is already inlined below (no need to re-read `{dossier}`); see `{auto_sig}` for auto-signals ({sig_meta}).\n"
    )
    return dossier_line, snippet, targets_snippet, dossier


def offline_web_broad_role_options(
    cfg: "HackbotConfig",
    store: "HuntStore",
    *,
    run: Any,
    target: Any,
) -> dict[str, Any]:
    """Conditional offline `web_broad` decompiler runs strictly 0-RPS with zero live HTTP/browser tools."""
    del cfg, store, target
    if str(run["role"]) == "web_broad":
        return {"allow_live_web_tools": False}
    return {}
