"""Frozen v7.2 Code & Web3 SurfaceDriver (`surfaces/code/driver.py`, ADR-0014)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.paths import (
    BUILD_SLICE,
    build_targets_dir,
    ensure_program_cache,
    notes_path,
    program_of,
    role_cache_dir,
    run_sandbox,
    work_path,
)
from hackbot.surfaces.code import coverage, seeds, submodules, workcopy

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

CODE_AGENT_ROLES = ("prover", "checker", "tiebreaker")


class CodeSurfaceDriver:
    surface_types: tuple[str, ...] = ("code", "web3")

    def prepare(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> dict[str, Any]:
        t = store.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        source_path = str(t["source_path"])
        shared = Path(str(t["shared_folder"]))
        manifest_path = shared / workcopy.DELTA_MANIFEST_NAME
        shas = workcopy.head_shas(source_path)
        is_rerun = bool(t["scout_ended_at"])
        prior_shas: dict[str, str] = {}
        delta: dict[str, Any] | None = None

        if is_rerun:
            raw_prior = store.last_audited_shas(target_id)
            prior_shas = {workcopy._norm_repo(k): str(v).strip() for k, v in raw_prior.items() if str(v).strip()}
            if prior_shas and shas == prior_shas:
                return {
                    "skipped": True,
                    "reason": "unchanged",
                    "commit_shas": shas,
                    "prior_commit_shas": prior_shas,
                }
            delta = workcopy.diff_commits(source_path, prior_shas, shas)

        store.begin_scout(target_id, shas)
        coverage.state_path(cfg.var_dir, target_id).unlink(missing_ok=True)
        shared.mkdir(parents=True, exist_ok=True)
        (shared / "scratch").mkdir(exist_ok=True)
        if delta is not None:
            manifest_path.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
        else:
            manifest_path.unlink(missing_ok=True)
        for role in CODE_AGENT_ROLES:
            work_path(cfg, target_id, role).mkdir(parents=True, exist_ok=True)
            (notes_path(cfg, target_id, role) / "scratch").mkdir(parents=True, exist_ok=True)
        result: dict[str, Any] = {"skipped": False, "commit_shas": shas}
        if delta is not None:
            result["prior_commit_shas"] = prior_shas
            result["delta_manifest_path"] = str(manifest_path)
            result["delta"] = delta
        return result

    def role_sandbox(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str, role: str) -> dict[str, object]:
        tgt = store.get_target(target_id)
        if tgt is None:
            raise KeyError(f"target {target_id} not found")
        agent = role in CODE_AGENT_ROLES
        out = run_sandbox(cfg, store, target_id, hunter=agent)
        out["readOnlyRoots"] = [str(tgt["source_path"])] + ([str(tgt["shared_folder"])] if role == "prover" else [])
        out["writableRoots"] = (
            [str(work_path(cfg, target_id, role)), str(notes_path(cfg, target_id, role))] if agent else [str(tgt["shared_folder"])]
        )
        if agent:
            program_id = program_of(store, target_id)
            out["cgroupSlice"] = BUILD_SLICE
            out["cargoTargetDir"] = str(build_targets_dir(cfg.var_dir, program_id) / role)
            out["cacheDir"] = str(ensure_program_cache(role_cache_dir(cfg.var_dir, program_id, role), Path(cfg.hb_tools_root)))
        return out

    def sync_role_cache(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str, cache_dir: Path) -> str | None:
        return seeds.sync_role_cache(cfg.var_dir, program_of(store, target_id), cache_dir)

    def validate_proof(
        self,
        cfg: "HackbotConfig",
        store: "HuntStore",
        run: Any,
        cand: Any,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        # Code proof validation remains in gateway V7Ops._check_proof (git diff + hb build checks).
        return {"delegated": True}

    def coverage_check(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> dict[str, Any]:
        t = store.get_target(target_id)
        if t is None:
            return {"ok": False, "error": "target not found"}
        lead = store.live_run(target_id, "scout_lead")
        lead_sid = str(lead["session_id"] or "") if lead else ""
        return coverage.check_stop(
            cfg,
            target_id=target_id,
            source_path=Path(str(t["source_path"])),
            lead_session_id=lead_sid,
        )

    def refresh_workcopy(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str, role: str) -> Path:
        t = store.get_target(target_id)
        return workcopy.refresh(str(t["source_path"]), work_path(cfg, target_id, role), work_root=cfg.work_dir)

    def remove_workcopies(self, cfg: "HackbotConfig", target_id: str) -> None:
        for role in CODE_AGENT_ROLES:
            folder = work_path(cfg, target_id, role).parent
            workcopy.remove(folder, work_root=cfg.work_dir)

    def resume_target(self, orch: Any, target_id: str) -> None:
        t = orch.store.get_target(target_id)
        if t is None:
            return
        prior = t["paused_from_status"] if "paused_from_status" in t.keys() and t["paused_from_status"] else None
        if prior in ("queued", "scouting", "verifying", "chaining"):
            restored = str(prior)
        else:
            restored = "verifying" if t["scout_ended_at"] else "scouting"
        orch.store.resume_target_status(target_id, restored, cleared_by="operator")
        if restored != "queued":
            roles = ("prover", "checker", "tiebreaker") if t["scout_ended_at"] else ("scout_lead", "prover", "checker", "tiebreaker")
            for role in roles:
                run = orch.store.live_run(target_id, role)
                if run is None:
                    if role != "tiebreaker":  # agent 4 starts when a candidate needs it
                        orch.new_run(target_id, role)
                elif run["role"] == "scout_lead":
                    orch.post(run, "Hackbot is going on after a pause. Continue where you stopped.")
                elif run["current_cand_id"] is not None:
                    n = run["current_cand_id"]
                    orch.post(
                        run,
                        f"Hackbot is going on after a pause. Continue with candidate {n} and finish it with `hb verdict {n} ...`.",
                    )
        orch.store.append_event(
            "target_resumed",
            {"target_id": target_id, "surface_type": str(t["surface_type"]), "status": restored},
        )

    def submodule_status(self, source_path: Path) -> list[dict[str, Any]]:
        return submodules.status(source_path)

    def head_shas(self, source_path: str | Path) -> dict[str, str]:
        return workcopy.head_shas(str(source_path))
