"""`SurfaceDriver` plugin protocol separating Hackbot's kernel from target surfaces (ADR-0014)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore


@runtime_checkable
class SurfaceDriver(Protocol):
    """Contract implemented by `surfaces/code/`, `surfaces/web/`, and Phase-2 `surfaces/mobile/`."""

    surface_types: tuple[str, ...]

    def prepare(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> dict[str, Any]:
        """Prepare target folders, initial metadata, or Stage 0 artifacts before agents start."""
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

    def resume_target(self, orch: Any, target_id: str) -> None:
        """Restore a paused target's prior status, close its paused lockout, and resume surface execution."""
        ...
