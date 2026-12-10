"""`SurfaceDriver` plugin protocol separating Hackbot's kernel from target surfaces (ADR-0014)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore


def mint_surface_target_id(store: "HuntStore", slug: str, surface: str) -> str:
    """Mint a unique surface-qualified target_id (e.g. `tgt_acme_code`, `tgt_acme_web`)."""
    base = f"tgt_{slug}_{surface}"
    if store.get_target(base) is None:
        return base
    idx = 2
    while store.get_target(f"{base}_{idx}") is not None:
        idx += 1
    return f"{base}_{idx}"


@runtime_checkable
class SurfaceDriver(Protocol):
    """Contract implemented by `surfaces/code/`, `surfaces/web/`, and Phase-2 `surfaces/mobile/`."""

    surface_types: tuple[str, ...]
    surface_labels: dict[str, str]
    uses_workcopy: bool
    non_candidate_roles: frozenset[str]

    def prepare(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> dict[str, Any]:
        """Prepare target folders, initial metadata, or Stage 0 artifacts before agents start."""
        ...

    def start_target(self, orch: Any, target_id: str) -> bool:
        """Start a queued target and spawn its initial run(s). Returns True if started, False if paused/skipped."""
        ...

    def dispatch_target(self, orch: Any, target_id: str) -> None:
        """Advance an active target's pipeline/variant dispatch for one orchestrator tick."""
        ...

    def resume_target(self, orch: Any, target_id: str) -> bool:
        """Resume a paused target on operator retry. Returns True if resumed."""
        ...

    def on_run_turn_end(self, orch: Any, run: Any, assistant_output: str) -> None:
        """Handle clean turn completion for a non-candidate run."""
        ...

    def build_launch_spec(
        self,
        cfg: "HackbotConfig",
        store: "HuntStore",
        run: Any,
        target: Any,
        base_text: str,
        work_path: Path | None,
        notes_path: Path,
        *,
        cap_token: str | None = None,
    ) -> dict[str, Any]:
        """Return launch specification (`text`, `sandbox`, `role_options`, `stop_hook`, `sync_cache_dir`)."""
        ...

    def prepare_candidate_assignment(
        self,
        store: "HuntStore",
        cfg: "HackbotConfig",
        target_id: str,
        cand: Any,
        run: Any,
    ) -> str | None:
        """Stage surface-specific candidate assignment material (e.g., final_gate evidence pack)."""
        ...

    async def check_runtime_health(self, orch: Any, target_id: str) -> bool:
        """Verify/start surface runtime infrastructure (e.g., scope proxy). Returns True if healthy."""
        ...

    async def cleanup_target(self, orch: Any, target_id: str) -> None:
        """Tear down surface runtime infrastructure (e.g., scope proxy) when a target finishes or pauses."""
        ...

    async def maybe_steer_run(self, orch: Any, run: Any, now: float) -> None:
        """Optional mid-turn watchdog steering for a busy non-candidate run."""
        ...

    def has_active_children(self, cfg: "HackbotConfig", run: Any, now: float) -> bool:
        """Return True if a lead run has recently active child subagent transcripts."""
        ...

    def prompt_doc(self, role: str) -> str:
        """Return repository-relative path to the prompt specification document for *role*."""
        ...

    def register_target(self, store: "HuntStore", cfg: "HackbotConfig", **kwargs: Any) -> dict[str, Any]:
        """Register a new target for this surface in SQLite and initialize any surface prerequisites."""
        ...

    def validate_target_update(
        self,
        cfg: "HackbotConfig",
        target: Any,
        program: Any,
        scope: dict[str, Any],
        *,
        policy_text: str | None = None,
    ) -> tuple[dict[str, Any], str, str]:
        """Validate updated target/program scope and policy; return `(validated_scope, new_policy_text, new_anti_ai_status)`."""
        ...

    def target_warning(self, target: Any, program: Any) -> str | None:
        """Return a persistent readiness warning string for HQ display, or None."""
        ...

    def make_submitter(self, cfg: "HackbotConfig") -> Any:
        """Return a platform report submitter instance if this surface provides one, else None."""
        ...

    def make_browser_broker(self, store: "HuntStore", cfg: "HackbotConfig") -> Any:
        """Return a human-handoff browser broker if this surface provides one, else None."""
        ...

    def compile_dossier(self, store: "HuntStore", target_id: str, shared: Path) -> Path | None:
        """Compile or refresh the surface dossier for *target_id* if this surface uses one, else None."""
        ...

    def describe_session_auth(self, session_row: Any) -> dict[str, Any]:
        """Return non-secret auth metadata (e.g. JWT alg/claims/expiry) for one stored session row."""
        ...

    def make_scope_checker(
        self,
        scope_obj: dict[str, Any],
        approved_scope_hash: str,
        *,
        anti_ai_status: str = "unknown",
        allow_local_fixture: bool = False,
    ) -> Any:
        """Return a surface scope checker if this surface enforces URL scope, else None."""
        ...

    def detect_captcha_or_auth_wall(self, text: str) -> str | None:
        """Return a matched CAPTCHA/auth-wall indicator in *text* if this surface detects them, else None."""
        ...

    def role_sandbox(
        self,
        cfg: "HackbotConfig",
        store: "HuntStore",
        target_id: str,
        role: str,
        run_id: str | None = None,
    ) -> dict[str, object]:
        """Return Droid `hbSandbox` dictionary for `(target_id, role)`."""
        ...

    def validate_proof(
        self,
        cfg: "HackbotConfig",
        store: "HuntStore",
        run: Any,
        cand: Any,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Surface-specific proof validation (git diff + hb build for code; flow_id/OOB/control for web)."""
        ...

    def coverage_check(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> dict[str, Any]:
        """Evaluate surface coverage on lead stop hook."""
        ...

    def refresh_workcopy(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str, role: str) -> Path:
        """Prepare/refresh per-candidate working directory if the surface uses one."""
        ...

    def remove_workcopies(self, cfg: "HackbotConfig", target_id: str) -> None:
        """Clean up transient per-candidate working directories when target finishes."""
        ...

    def proxy_control_paths(self, cfg: "HackbotConfig", target_id: str) -> tuple[Path, Path] | None:
        """Return host-only `(control_socket_path, control_token_path)` if this surface runs a scope proxy, else None."""
        ...
