"""Physical dead-target watchdog breaker for live web hunters (`surfaces/web/watchdog.py`).

Inspects run-scoped SQLite `observations` on orchestrator ticks and detects when a target
host is physically gone (`is_target_gone_410`: >=5 consecutive HTTP 410 Gone responses
across >=2 distinct paths within 180 seconds) so the driver can pause the target via the
persisted `gone_410_paused` latch without wasting turns.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from hackbot.core.store import HuntStore


def _iso_from_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_target_gone_410(
    store: "HuntStore",
    target_id: str,
    *,
    now: float,
    window_s: float = 180.0,
    min_consecutive: int = 5,
    min_distinct_paths: int = 2,
) -> dict[str, Any] | None:
    """General dead-target detector: triggers ONLY when the >=5 most recent requests within 3m are ALL
    HTTP 410 Gone across >=2 distinct paths (never fires on a single deprecated endpoint returning 410)."""
    since_iso = _iso_from_ts(max(0.0, now - window_s))
    now_iso = _iso_from_ts(now)
    recent = store.conn.execute(
        """
        SELECT status, path_shape, host, ts
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?
        ORDER BY ts DESC, rowid DESC
        LIMIT ?
        """,
        (target_id, since_iso, now_iso, min_consecutive),
    ).fetchall()
    if len(recent) < min_consecutive:
        return None
    if not all(int(r["status"] or 0) == 410 for r in recent):
        return None
    distinct_paths = sorted({str(r["path_shape"] or "/") for r in recent})
    if len(distinct_paths) < min_distinct_paths:
        return None
    return {
        "consecutive_410": len(recent),
        "distinct_paths": distinct_paths,
        "host": str(recent[0]["host"] or ""),
    }
