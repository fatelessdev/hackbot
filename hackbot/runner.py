"""Hackbot v6 Final 4-Lane Runner, Pointer Envelope builder, and daemon-v2 Workstream driver."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from hackbot.cache import run_sandbox
from hackbot.config import HackbotConfig, get_config, restrict_tool_ids_for
from hackbot.ipc import (
    HACKBOT_HQ_SECTION_ID,
    HACKBOT_HQ_SECTION_NAME,
    DEFAULT_SANDBOX_LEVEL,
    assign_session_to_hackbot_hq,
    build_airgap_droid_session,
    build_workstream_launch_options,
    ensure_hackbot_hq_section,
)
from hackbot.models import PointerEnvelope, Run
from hackbot.slicer import TargetSlicer
from hackbot.store import TWIN_KINDS, HuntStore
from hackbot.util import generate_cap_token, new_ulid, safe_json_dumps, safe_json_loads, utc_now_iso


def infer_model_family(model_id: str) -> str:
    """Infer provider family from configured model identifier for Brake-2 checks."""
    low = model_id.strip().lower()
    if "claude" in low or "opus" in low or "sonnet" in low or "haiku" in low:
        return "anthropic"
    if "gemini" in low or "neon" in low:
        return "google"
    if "glm" in low or "zhipu" in low:
        return "zhipu"
    if "deepseek" in low:
        return "deepseek"
    if "muse" in low:
        return "muse"
    if "mimo" in low or "xiaomi" in low:
        return "xiaomi"
    return "unknown"


def next_model(config: HackbotConfig, tried: set[str]) -> tuple[str, str] | None:
    """The first rotation model of an untried family that Brake 2 can still judge with another family's reviewer."""
    for model in config.rotation_models:
        family = infer_model_family(model)
        if family not in tried and config.select_brake2_verifier(family)[1].lower() != family:
            return model, family
    return None


def slice_hardness(hyp: dict[str, Any]) -> int:
    """How far a slice reaches: its consumers in other crates first, then what it changes and the claims to disprove."""
    spec = safe_json_loads(hyp.get("slice_spec_json"), {})

    def n(key: str) -> int:
        return len(spec[key]) if isinstance(spec.get(key), list) else 0

    return 10 * n("cross_crate_consumers") + 3 * n("state_mutations") + n("comment_claims_to_falsify") + n("twin_matches")


def build_pointer_envelope(
    run_id: str,
    target: dict[str, Any],
    *,
    workspace_dir: Path | str,
    brief_lines: list[str],
    hypotheses: list[dict[str, Any]],
    slice_spec: dict[str, Any] | None = None,
    script_mode: str = "off",
    allow_subagents: bool = False,
    lane: str = "conveyor",
) -> PointerEnvelope:
    """Build exact §3.1 Pointer Envelope JSON payload (no full raw code/artifacts)."""
    hyp_ids = [str(h["hyp_id"]) for h in hypotheses]
    first_spec = slice_spec or (safe_json_loads(hypotheses[0].get("slice_spec_json"), {}) if hypotheses else {})
    slice_id = str(first_spec.get("slice_id") or (hyp_ids[0] if hyp_ids else target["target_id"]))
    first_hyp = hyp_ids[0] if hyp_ids else "hyp_..."
    return PointerEnvelope(
        run_id=run_id,
        target_id=str(target["target_id"]),
        surface_type=str(target["surface_type"]),
        workspace_dir=str(workspace_dir),
        script_mode=script_mode,
        allow_subagents=bool(allow_subagents),
        target_brief_lines=brief_lines[:50],
        assigned_hyp_ids=hyp_ids,
        slice_spec=first_spec,
        hb_cli_examples=[
            f"hb slice show {first_hyp}",
            f"hb attempt {first_hyp} <probe_description>",
            *([f"hb fast-pass-done {first_hyp}"] if lane == "fast_pass" else [f"hb dead-end {first_hyp} --reason <why>"]),
            f"hb claim submit --hyp {first_hyp} --bundle ./bundle",
        ],
    )


@dataclass(slots=True)
class PlannedRunDispatch:
    run: Run
    cap_token: str
    pointer_envelope: PointerEnvelope
    launch_options: dict[str, Any]
    skill_name: str
    role: str
    deep_swarm_context: dict[str, Any] = field(default_factory=dict)


def _copy_filled_submodules(src: Path, dest: Path) -> None:
    """`git clone --local` leaves submodules empty; the target's own were filled when it was added (submodules.py),
    so their files are copied into the clone as they are."""
    import re

    for gm in src.rglob(".gitmodules"):
        if any(part in ("node_modules", "target", ".git") for part in gm.relative_to(src).parts[:-1]):
            continue
        base = gm.parent
        for rel in re.findall(r"^\s*path\s*=\s*(.+?)\s*$", gm.read_text(encoding="utf-8", errors="replace"), re.MULTILINE):
            sub = base / rel
            if sub.is_dir() and any(sub.iterdir()):
                shutil.copytree(sub, dest / sub.relative_to(src), dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))


class LaneScheduler:
    """Orchestrates Stage 0 -> fast_pass / conveyor / deep_swarm IF/THEN routing."""

    def __init__(
        self,
        store: HuntStore,
        *,
        config: HackbotConfig | None = None,
        slicer: TargetSlicer | None = None,
    ) -> None:
        self.store = store
        self.config = config or store.config
        self.slicer = slicer or TargetSlicer(store, self.config)

    def stage0_prepare(
        self,
        target_id: str,
        *,
        repo_root: Path | None = None,
        max_slices: int = 12,
    ) -> list[dict[str, Any]]:
        """Run deterministic Stage 0 slicing (for source targets) and return queued slices."""
        tgt = self.store.get_target(target_id)
        if not tgt:
            raise KeyError(f"target {target_id} not found")
        if repo_root is not None and not self.store.list_hypotheses(target_id):
            self.slicer.slice_and_queue(target_id, repo_root, max_slices=max_slices)
        return [dict(h) for h in self.store.list_hypotheses(target_id, status="queued")]

    def _active_deep_swarm_count(self) -> int:
        rows = self.store.conn.execute(
            "SELECT COUNT(*) FROM runs WHERE resource_class='deep_swarm' AND status IN ('queued','running')"
        ).fetchone()
        return int(rows[0]) if rows else 0

    def _active_heavy_compute_count(self) -> int:
        rows = self.store.conn.execute(
            "SELECT COUNT(*) FROM runs WHERE resource_class='heavy_compute' AND status IN ('queued','running')"
        ).fetchone()
        return int(rows[0]) if rows else 0

    def _give_twins(self, tgt: dict[str, Any], run_ws: Path) -> None:
        """var/twins and var/patterns sit outside the sandbox: each run gets its program's copy at the paths the skills name."""
        prog = self.store.get_program(str(tgt["program_id"]))
        if not prog:
            return
        key = self.store.twin_key(str(prog["handle"]))
        src = self.config.twins_dir / key
        if src.is_dir():
            shutil.copytree(src, run_ws / "var" / "twins" / key, dirs_exist_ok=True)
        if self.config.patterns_dir.is_dir():
            shutil.copytree(self.config.patterns_dir, run_ws / "var" / "patterns", dirs_exist_ok=True)

    def build_deep_swarm_context(self, target_id: str, hyp_ids: list[str]) -> dict[str, Any]:
        """Compile inherited traces so deep_swarm NEVER starts from scratch."""
        tgt = self.store.get_target(target_id)
        prog = self.store.get_program(str(tgt["program_id"])) if tgt else None
        twins: dict[str, list[str]] = {}
        if prog:
            for kind in TWIN_KINDS:
                lines = self.store.read_twin_sidecar(str(prog["handle"]), kind)
                if lines:
                    twins[kind] = lines[:25]
        selected_hyps = [dict(self.store.get_hypothesis(hid)) for hid in hyp_ids if self.store.get_hypothesis(hid)]
        dead_ends = [dict(h) for h in self.store.list_hypotheses(target_id, status="dead_end")]
        claims = [dict(c) for c in self.store.list_claims(target_id=target_id)]
        obs = [dict(o) for o in self.store.list_observations(target_id, limit=20)]
        return {
            "inherited_traces": True,
            "target_brief_lines": self.store.compile_target_brief(target_id, max_lines=50),
            "prior_claims": [
                {
                    "claim_id": c["claim_id"],
                    "hyp_id": c["hyp_id"],
                    "dedup_fingerprint": c["dedup_fingerprint"],
                    "mech_gate_status": c["mech_gate_status"],
                    "falsifier_verdict": c["falsifier_verdict"],
                }
                for c in claims
            ],
            "dead_ends": [
                {
                    "hyp_id": h["hyp_id"],
                    "reason": h["blocker_reason"],
                    "attempt_hashes": safe_json_loads(h["attempt_hashes_json"], []),
                }
                for h in dead_ends
            ],
            "assigned_attempt_hashes": {
                h["hyp_id"]: safe_json_loads(h["attempt_hashes_json"], []) for h in selected_hyps
            },
            "recent_observation_flow_ids": [o["flow_id"] for o in obs],
            "twins": twins,
        }

    def _create_dispatch(
        self,
        tgt: dict[str, Any],
        *,
        task_kind: str,
        resource_class: str,
        role: str,
        skill_name: str,
        model_id: str,
        hyps: list[dict[str, Any]],
        allow_subagents: bool,
        script_mode: str | None = None,
        lock_hypotheses: bool = True,
        extra_context: dict[str, Any] | None = None,
    ) -> PlannedRunDispatch | None:
        tried = {f for h in hyps for f in self.store.families_rotated_off(str(h["hyp_id"]))}
        family = infer_model_family(model_id)
        if family in tried or self.config.select_brake2_verifier(family)[1].lower() == family:
            # It stalled here before, or Brake 2's reviewer is of its family and couldn't judge its claims.
            picked = next_model(self.config, tried | {family})
            if picked is None:
                # Every family that could hunt it stalled here: a quick pass hands the slice on, any other run leaves it
                # for the Operator (Hackbot HQ shows it stuck), rather than trying the same models again forever.
                for h in hyps:
                    if task_kind == "fast_pass":
                        self.store.mark_fast_pass_done(str(h["hyp_id"]))
                    else:
                        self.store.mark_hypothesis_status(str(h["hyp_id"]), "blocked", blocker_reason="every model family stalled on it")
                return None
            model_id = picked[0]
        run_id = new_ulid("run_")
        raw_token, token_hash = generate_cap_token()
        now = utc_now_iso()
        sm = script_mode or self.config.default_script_mode
        hyp_ids = [str(h["hyp_id"]) for h in hyps]
        run_ws = self.config.work_dir / run_id
        run_ws.mkdir(parents=True, exist_ok=True)
        if tgt["surface_type"] in ("code", "web3") and hyps and not any(run_ws.iterdir()):
            repo_root_str = safe_json_loads(hyps[0].get("slice_spec_json"), {}).get("repo_root")
            if repo_root_str:
                src = Path(str(repo_root_str))
                if src.is_dir():
                    cloned = False
                    if (src / ".git").exists():
                        try:
                            run_ws.rmdir()
                            subprocess.run(
                                ["git", "clone", "--local", "--no-hardlinks", str(src), str(run_ws)],
                                check=True,
                                capture_output=True,
                                text=True,
                            )
                            cloned = True
                            _copy_filled_submodules(src, run_ws)
                        except (OSError, subprocess.CalledProcessError):
                            run_ws.mkdir(parents=True, exist_ok=True)
                    if not cloned:
                        shutil.copytree(
                            src,
                            run_ws,
                            dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns(".git", "target", "node_modules", ".venv", "__pycache__"),
                        )

        self._give_twins(tgt, run_ws)
        run = Run(
            run_id=run_id,
            target_id=str(tgt["target_id"]),
            task_kind=task_kind,
            resource_class=resource_class,
            harness=self.config.default_harness,
            model_id=model_id,
            model_family=infer_model_family(model_id),
            script_mode=sm,
            cap_token_hash=token_hash,
            token_scope="hunter",
            allow_subagents=1 if allow_subagents else 0,
            assigned_hyp_ids_json=safe_json_dumps(hyp_ids),
            status="queued",
            last_progress_at=now,
            started_at=now,
        )
        self.store.insert_run(run)
        if lock_hypotheses and hyp_ids:
            self.store.assign_hypotheses(hyp_ids, run_id)

        brief_lines = self.store.compile_target_brief(str(tgt["target_id"]), max_lines=50)
        envelope = build_pointer_envelope(
            run_id,
            tgt,
            workspace_dir=run_ws,
            brief_lines=brief_lines,
            hypotheses=hyps,
            script_mode=sm,
            allow_subagents=allow_subagents,
            lane=task_kind,
        )
        launch_opts = build_workstream_launch_options(
            role=role,
            model_id=model_id,
            reasoning_effort="high",
            script_mode=sm,
            allow_subagents=allow_subagents,
            allow_subagents_in_scripts=self.config.allow_subagents_in_scripts and sm == "on",
            allowed_skills=[skill_name],
            hb_cap_token=raw_token,
            hb_sandbox=run_sandbox(self.config, self.store, str(tgt["target_id"]), hunter=True),
        )
        return PlannedRunDispatch(
            run=run,
            cap_token=raw_token,
            pointer_envelope=envelope,
            launch_options=launch_opts,
            skill_name=skill_name,
            role=role,
            deep_swarm_context=extra_context or {},
        )

    def plan_dispatches(
        self,
        target_id: str,
        *,
        script_mode: str | None = None,
        may_start: Callable[[str], bool] | None = None,
    ) -> list[PlannedRunDispatch]:
        """Decide which lanes to spawn right now according to frozen §2.1 IF/THEN rules.

        *may_start(resource_class)* says whether a run of that class can start now; a lane that can't
        is not planned, so no slice is locked for a run that waits."""
        allowed = may_start or (lambda _rc: True)
        tgt_row = self.store.get_target(target_id)
        if not tgt_row:
            raise KeyError(f"target {target_id} not found")
        tgt = dict(tgt_row)
        queued = [dict(h) for h in self.store.list_hypotheses(target_id, status="queued")]
        if not queued:
            return []

        surface_skill = (
            "bb-hunt-web3"
            if tgt["surface_type"] == "web3"
            else "bb-hunt-web"
            if tgt["surface_type"] == "web"
            else "bb-hunt-code"
        )
        dispatches: list[PlannedRunDispatch] = []
        used_hyp_ids: set[str] = set()

        is_fresh_drop = (
            tgt["freshness_tier"] == "fresh_0_48h"
            and tgt["campaign_mode"] == "bounty_ev"
            and len(queued) > 3
        )

        # Lane C (deep_swarm): only at T+0 on fresh 0-48h paid drops (> 3 slices) OR on POST_RUN_REVIEW promotion
        can_swarm_now = (
            self._active_deep_swarm_count() < self.config.deep_swarm_max
            and self._active_heavy_compute_count() == 0
            and allowed("deep_swarm")
        )
        if can_swarm_now and (is_fresh_drop or tgt["exec_mode"] == "deep_swarm"):
            hard_slices = sorted(queued, key=slice_hardness, reverse=True)[:2]
            h_ids = [str(h["hyp_id"]) for h in hard_slices]
            used_hyp_ids.update(h_ids)
            ctx = self.build_deep_swarm_context(target_id, h_ids)
            dispatches.append(
                self._create_dispatch(
                    tgt,
                    task_kind="deep_swarm",
                    resource_class="deep_swarm",
                    role="deep_swarm_lead",
                    skill_name="bb-deep-swarm",
                    model_id=self.config.default_deep_swarm_model,
                    hyps=hard_slices,
                    allow_subagents=True,
                    script_mode=script_mode,
                    lock_hypotheses=True,
                    extra_context=ctx,
                )
            )

        remaining = [h for h in queued if h["hyp_id"] not in used_hyp_ids]
        unfast = [h for h in remaining if int(h["fast_pass_done"]) == 0]

        # Lane A (fast_pass): quick pass on slices with fast_pass_done == 0; NEVER locks out conveyor permanently or calls dead_end
        fast_class = "light_io" if tgt["surface_type"] == "web" else "heavy_compute"
        if unfast and allowed(fast_class):
            fast_slice = [unfast[0]]
            used_hyp_ids.add(str(fast_slice[0]["hyp_id"]))
            dispatches.append(
                self._create_dispatch(
                    tgt,
                    task_kind="fast_pass",
                    resource_class="light_io" if tgt["surface_type"] == "web" else "heavy_compute",
                    role="fast_pass",
                    skill_name="bb-fast-pass",
                    model_id=self.config.default_fast_pass_model,
                    hyps=fast_slice,
                    allow_subagents=False,
                    script_mode=script_mode,
                    lock_hypotheses=False,  # fast_pass keeps slice 'queued' so conveyor ALWAYS re-inspects it
                )
            )

        # Lane B (conveyor):
        # - On fresh 0-48h drops (> 3 slices): launches IN PARALLEL on disjoint slices not taken by deep_swarm/fast_pass,
        #   and later sweeps slices as fast_pass_done flips to 1.
        # - On standard targets: runs thoroughly across slices with fast_pass_done == 1 (or any unclaimed slice).
        conveyor_pool = [
            h
            for h in queued
            if h["hyp_id"] not in used_hyp_ids
            and (is_fresh_drop or int(h["fast_pass_done"]) == 1)
        ]
        if conveyor_pool and allowed("browser" if tgt["surface_type"] == "web" else "heavy_compute"):
            pick = [conveyor_pool[0]]
            dispatches.append(
                self._create_dispatch(
                    tgt,
                    task_kind="conveyor",
                    resource_class="browser" if tgt["surface_type"] == "web" else "heavy_compute",
                    role="conveyor",
                    skill_name=surface_skill,
                    model_id=self.config.default_workhorse_model,
                    hyps=pick,
                    allow_subagents=False,
                    script_mode=script_mode,
                    lock_hypotheses=True,
                )
            )

        return [d for d in dispatches if d is not None]

    async def launch_via_ipc(
        self,
        ipc_client: Any,
        dispatch: PlannedRunDispatch,
        *,
        project_id: str | None = None,
        parent_chat_id: str | None = None,
    ) -> str:
        """Create a daemon-v2 chat session under 'Hackbot HQ' and send the Pointer Envelope."""
        await ensure_hackbot_hq_section(
            ipc_client,
            section_id=HACKBOT_HQ_SECTION_ID,
            name=HACKBOT_HQ_SECTION_NAME,
        )
        run = dispatch.run
        opts = dispatch.launch_options
        ds = build_airgap_droid_session(
            role=dispatch.role,
            allowed_skills=opts["droidSession"]["allowedSkills"],
            allow_subagents=bool(run.allow_subagents),
            allow_subagents_in_scripts=opts["allowSubagentsInScripts"],
            script_mode=run.script_mode,
            autonomy_level=opts["autonomyLevel"],
            hb_cap_token=dispatch.cap_token,
            hb_sandbox=opts["droidSession"].get("hbSandbox"),  # rebuilt here, so carried over (ADR-0011)
        )
        opts_with_tok = {**opts, "droidSession": ds}
        title = f"[Hackbot] {run.task_kind} {run.target_id} ({run.model_id})"
        prompt_payload = {
            "skill": dispatch.skill_name,
            "pointer_envelope": dispatch.pointer_envelope.to_dict(),
            **({"deep_swarm_context": dispatch.deep_swarm_context} if dispatch.deep_swarm_context else {}),
        }
        prompt_str = safe_json_dumps(prompt_payload)
        if run.task_kind == "deep_swarm" and hasattr(ipc_client, "launch_workstream"):
            chat_res = await ipc_client.launch_workstream(
                project_id=project_id,
                cwd=str(dispatch.pointer_envelope.workspace_dir),
                title=title,
                harness=run.harness,
                model=run.model_id,
                reasoning=opts.get("reasoningEffort", "high"),
                prompt=prompt_str,
                launch_options=opts_with_tok,
                sandbox=DEFAULT_SANDBOX_LEVEL,
            )
            ws_session_id = str(chat_res.get("sessionId") or "")
            if ws_session_id:
                self.store.conn.execute(
                    "UPDATE targets SET workstream_session_id=?, updated_at=? WHERE target_id=?",
                    (ws_session_id, utc_now_iso(), run.target_id),
                )
                self.store.conn.commit()
        else:
            # The prompt rides createChat's own QueueCommand so the run carries the
            # airgap droidSession even before the chat row reaches WatchChats.
            chat_res = await ipc_client.create_chat(
                project_id=project_id,
                cwd=str(dispatch.pointer_envelope.workspace_dir),
                harness=run.harness,
                model=run.model_id,
                reasoning=opts.get("reasoningEffort", "high"),
                prompt=prompt_str,
                droid_session=ds,
                kind="subagent",
                title=title,
                parent_chat_id=parent_chat_id,
                script_mode=run.script_mode,
                sandbox=DEFAULT_SANDBOX_LEVEL,
            )
        chat_id = str(chat_res.get("chatId") or chat_res.get("id") or "")
        if chat_id:
            self.store.update_run_status(run.run_id, "running")
            self.store.conn.execute("UPDATE runs SET chat_id=? WHERE run_id=?", (chat_id, run.run_id))
            self.store.conn.commit()
            await assign_session_to_hackbot_hq(ipc_client, chat_id, section_id=HACKBOT_HQ_SECTION_ID)
        return chat_id
