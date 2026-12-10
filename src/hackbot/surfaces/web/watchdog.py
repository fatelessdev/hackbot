"""Purely advisory mid-turn behavioral watchdog for live web hunters (`surfaces/web/watchdog.py`).

Inspects existing SQLite telemetry (`observations`, `candidates`, `facts`, `sessions`) on
orchestrator ticks and emits at most one concise, strictly generic Droid `steer` prompt per
cooldown window when a running web hunter enters a proven low-entropy spiral:
  1. `static_gate_fixation`: >= 25 identical `(host, method, path_shape, status in {401,403,405,422}, body_hash)`
     responses in 10 minutes with 0 new candidates/facts and < 2 newly discovered 2xx endpoints during that loop.
  2. `blind_404_spray`: >= 60 `404` responses in 3 minutes representing >= 85% of traffic with 0 new candidates/facts.
  3. `stalled_progress_checkpoint`: >= 15 minutes elapsed and >= 150 observations since start/last checkpoint with
     0 new candidates/facts in the last 15 minutes and < 2 newly discovered 2xx routes.

Design guarantee: NEVER blocks, drops, slows, or mutates any HTTP request, NEVER interrupts a
session, and stays completely inert on healthy/varied runs (strict compound progress checks +
10-minute global cooldown + 6-steer per-run cap).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from hackbot.core.util import parse_iso_ts
from hackbot.surfaces.web.coverage import inventory_web_surface

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

STEER_COOLDOWN_SECONDS = 600.0
GATE_DEDUP_SECONDS = 1800.0
MAX_WATCHDOG_STEERS_PER_RUN = 6

FIXATION_WINDOW_SECONDS = 600.0
FIXATION_MIN_REPEAT = 20
FIXATION_AGNOSTIC_MIN_REPEAT = 50
FIXATION_STATUSES = (401, 403, 405, 422)
FIXATION_STEER_TRIGGERS: frozenset[str] = frozenset({
    "static_gate_fixation",
    "gate_status_fixation",
    "blind_403_spray",
    "blind_404_spray",
    "stalled_progress_checkpoint",
})

SPRAY_WINDOW_SECONDS = 180.0
SPRAY_MIN_404S = 60
SPRAY_MIN_RATIO = 0.85

FORBIDDEN_SPRAY_WINDOW_SECONDS = 300.0
FORBIDDEN_SPRAY_MIN_403S = 40
FORBIDDEN_SPRAY_MIN_RATIO = 0.70

CHECKPOINT_MIN_ELAPSED_SECONDS = 900.0
CHECKPOINT_MIN_OBS = 150


def _iso_from_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(raw: Any) -> float:
    return parse_iso_ts(str(raw)).timestamp() if raw else 0.0


def _underexplored_2xx_endpoints(store: "HuntStore", target_id: str, *, until_iso: str, limit: int = 8) -> list[str]:
    # Exclude SPA catch-all HTML routes (same text/html body_hash returned across >= 3 distinct path_shapes).
    catchall_hashes = {
        str(r["body_hash"])
        for r in store.conn.execute(
            """
            SELECT body_hash
            FROM observations
            WHERE target_id = ? AND ts <= ? AND status BETWEEN 200 AND 299
              AND LOWER(COALESCE(content_type, '')) LIKE '%text/html%'
              AND body_hash IS NOT NULL AND body_hash != ''
            GROUP BY body_hash
            HAVING COUNT(DISTINCT path_shape) >= 3
            """,
            (target_id, until_iso),
        ).fetchall()
    }
    rows = store.conn.execute(
        """
        SELECT method, path_shape, body_hash, COUNT(*) AS c
        FROM observations
        WHERE target_id = ? AND ts <= ? AND status BETWEEN 200 AND 299
          AND UPPER(method) NOT IN ('OPTIONS', 'HEAD')
          AND path_shape NOT LIKE '%.css' AND path_shape NOT LIKE '%.png'
          AND path_shape NOT LIKE '%.ico' AND path_shape NOT LIKE '%.svg'
        GROUP BY method, path_shape
        ORDER BY c ASC, MAX(ts) DESC
        LIMIT ?
        """,
        (target_id, until_iso, limit * 3),
    ).fetchall()
    out: list[str] = []
    for r in rows:
        if str(r["body_hash"] or "") in catchall_hashes and str(r["path_shape"] or "") != "/":
            continue
        out.append(f"{r['method']} {r['path_shape']} ({int(r['c'])}x)")
        if len(out) >= limit:
            break
    return out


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


def _new_2xx_endpoints_between(store: "HuntStore", target_id: str, *, since_iso: str, until_iso: str) -> int:
    """Count genuinely new 2xx surface in `[since_iso, until_iso]` requiring BOTH path novelty
    (path_shape not seen 2xx before `since_iso`) AND body novelty (identical `(host, method, body_hash)`
    across repeated static/upload paths collapses to 1 and ignores hashes already seen before `since_iso`)."""
    rows = store.conn.execute(
        """
        SELECT COUNT(DISTINCT o.host || '|' || o.method || '|' || COALESCE(NULLIF(o.body_hash, ''), o.path_shape))
        FROM observations o
        WHERE o.target_id = ?
          AND o.status BETWEEN 200 AND 299
          AND o.method NOT IN ('OPTIONS', 'HEAD')
          AND o.ts >= ? AND o.ts <= ?
          AND NOT EXISTS (
              SELECT 1 FROM observations p
              WHERE p.target_id = o.target_id
                AND p.status BETWEEN 200 AND 299
                AND p.method NOT IN ('OPTIONS', 'HEAD')
                AND p.ts < ?
                AND p.host = o.host
                AND p.method = o.method
                AND (
                    p.path_shape = o.path_shape
                    OR (o.body_hash IS NOT NULL AND o.body_hash != '' AND p.body_hash = o.body_hash)
                )
          )
        """,
        (target_id, since_iso, until_iso, since_iso),
    ).fetchone()
    return int(rows[0]) if rows else 0


def _has_recent_candidates_or_facts(
    store: "HuntStore", target_id: str, program_id: str, *, since_iso: str, until_iso: str
) -> bool:
    c_row = store.conn.execute(
        "SELECT 1 FROM candidates WHERE target_id = ? AND created_at >= ? AND created_at <= ? LIMIT 1",
        (target_id, since_iso, until_iso),
    ).fetchone()
    if c_row is not None:
        return True
    f_row = store.conn.execute(
        "SELECT 1 FROM facts WHERE program_id = ? AND (target_id IS NULL OR target_id = ?) "
        "AND created_at >= ? AND created_at <= ? LIMIT 1",
        (program_id, target_id, since_iso, until_iso),
    ).fetchone()
    return f_row is not None


def _format_steer_prompt(
    *,
    headline: str,
    elapsed_min: float,
    budget_min: int,
    total_obs: int,
    cands_total: int,
    facts_total: int,
    ok_eps: list[str],
    untouched: list[str],
) -> str:
    lines = [
        f"[Progress & Pivot Advisory] {headline}",
        f"Status: elapsed={elapsed_min:.1f}m/{budget_min}m | observations={total_obs} | candidates_filed={cands_total} | facts_logged={facts_total}.",
    ]
    if ok_eps:
        lines.append("Under-explored 2xx endpoints already observed: " + ", ".join(ok_eps) + ".")
    if untouched:
        lines.append("Untouched discovered surface: " + ", ".join(untouched[:6]) + ".")
    if cands_total == 0:
        lines.append(
            "1) If you have already proved any security break, file it immediately (`hb candidate add` + `hb verdict`) before exploring further."
        )
    else:
        lines.append(
            "1) Ensure every distinct proved vulnerability is filed immediately (`hb candidate add` + `hb verdict`) and park partial primitives in `<shared>/primitives.md`."
        )
    lines.append(
        "2) Stop repeating unchanged 401/403/404 requests against a static gate; record what is ruled out via `hb fact add ruled_out \"...\"`."
    )
    lines.append(
        "3) Pivot to a different mechanism: read observed 2xx response bodies/docs, cross-product any unchecked/unbound field or parser anomaly across privileged classes/roles, or run `hb sweep` / `hb race` / `hb oob`."
    )
    return "\n".join(lines)


def evaluate_web_hunter_steer(
    store: "HuntStore",
    cfg: "HackbotConfig",
    run: Any,
    *,
    now: float,
    state: dict[str, Any],
) -> tuple[str, str] | None:
    """Return `(trigger_kind, steer_prompt)` if the live web hunter is clearly stuck, else `None`.

    Updates `state` in place only when a steer is returned.
    """
    tid = str(run["target_id"])
    t = store.get_target(tid)
    if t is None:
        return None
    program_id = str(t["program_id"])

    steer_count = int(state.get("steer_count") or 0)
    if steer_count >= MAX_WATCHDOG_STEERS_PER_RUN:
        return None
    last_steer_ts = float(state.get("last_steer_ts") or 0.0)
    if last_steer_ts and (now - last_steer_ts) < STEER_COOLDOWN_SECONDS:
        return None

    run_start_ts = _parse_ts(run["started_at"])
    if run_start_ts <= 0.0 or now < run_start_ts:
        return None
    run_start_iso = _iso_from_ts(run_start_ts)
    now_iso = _iso_from_ts(now)
    elapsed_s = now - run_start_ts
    from hackbot.core.util import resolve_hunt_budget_minutes

    budget_min = max(1, int(round(resolve_hunt_budget_minutes(cfg) or 240)))

    total_obs_row = store.conn.execute(
        "SELECT COUNT(*) FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ?",
        (tid, run_start_iso, now_iso),
    ).fetchone()
    total_obs = int(total_obs_row[0]) if total_obs_row else 0
    if total_obs < FIXATION_MIN_REPEAT:
        return None

    cands_total = int(
        store.conn.execute(
            "SELECT COUNT(*) FROM candidates WHERE target_id = ? AND created_at <= ?",
            (tid, now_iso),
        ).fetchone()[0]
    )
    facts_total = int(
        store.conn.execute(
            "SELECT COUNT(*) FROM facts WHERE program_id = ? AND (target_id IS NULL OR target_id = ?) AND created_at <= ?",
            (program_id, tid, now_iso),
        ).fetchone()[0]
    )

    steered_gates: dict[str, float] = state.setdefault("steered_gates", {})

    # ------------------------------------------------------------------ 1. Static-gate fixation
    fix_since_iso = _iso_from_ts(max(run_start_ts, now - FIXATION_WINDOW_SECONDS))
    fix_rows = store.conn.execute(
        """
        SELECT host, method, path_shape, status, body_hash, COUNT(*) AS c
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?
          AND status IN (401, 403, 405, 422)
        GROUP BY host, method, path_shape, status, body_hash
        HAVING c >= ?
        ORDER BY c DESC
        LIMIT 3
        """,
        (tid, fix_since_iso, now_iso, FIXATION_MIN_REPEAT),
    ).fetchall()
    for row in fix_rows:
        base_gate_key = f"{row['host']}|{row['method']}|{row['path_shape']}|{row['status']}"
        ep_gate_key = f"{row['host']}|{row['method']}|{row['path_shape']}|4xx"
        gate_key = f"{base_gate_key}|{row['body_hash']}"
        if (
            (gate_key in steered_gates and (now - steered_gates[gate_key]) < GATE_DEDUP_SECONDS)
            or (base_gate_key in steered_gates and (now - steered_gates[base_gate_key]) < GATE_DEDUP_SECONDS)
            or (ep_gate_key in steered_gates and (now - steered_gates[ep_gate_key]) < GATE_DEDUP_SECONDS)
        ):
            continue
        # Anchor progress check on the exact tail window spanning the 25 most recent identical errors
        tail_row = store.conn.execute(
            """
            SELECT ts FROM observations
            WHERE target_id = ? AND ts >= ? AND ts <= ?
              AND host = ? AND method = ? AND path_shape = ? AND status = ? AND body_hash = ?
            ORDER BY ts DESC
            LIMIT 1 OFFSET ?
            """,
            (
                tid,
                fix_since_iso,
                now_iso,
                row["host"],
                row["method"],
                row["path_shape"],
                int(row["status"]),
                row["body_hash"],
                FIXATION_MIN_REPEAT - 1,
            ),
        ).fetchone()
        loop_since_iso = str(tail_row[0]) if tail_row else fix_since_iso
        if _has_recent_candidates_or_facts(store, tid, program_id, since_iso=loop_since_iso, until_iso=now_iso):
            continue
        new_2xx = _new_2xx_endpoints_between(store, tid, since_iso=loop_since_iso, until_iso=now_iso)
        if new_2xx >= 2:
            continue
        ep_2xx = int(
            store.conn.execute(
                "SELECT COUNT(*) FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ? "
                "AND host = ? AND method = ? AND path_shape = ? AND status BETWEEN 200 AND 299",
                (tid, loop_since_iso, now_iso, row["host"], row["method"], row["path_shape"]),
            ).fetchone()[0]
        )
        if ep_2xx > 0:
            continue
        ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
        untouched = inventory_web_surface(store, tid).get("unread") or []
        tail_clause = (
            "with no new findings, facts, or 2xx endpoints."
            if new_2xx == 0
            else f"with no new findings or facts ({new_2xx} new 2xx endpoint)."
        )
        prompt = _format_steer_prompt(
            headline=(
                f"{row['method']} {row['path_shape']} returned identical HTTP {int(row['status'])} "
                f"({int(row['c'])}x in the last 10m) {tail_clause}"
            ),
            elapsed_min=elapsed_s / 60.0,
            budget_min=budget_min,
            total_obs=total_obs,
            cands_total=cands_total,
            facts_total=facts_total,
            ok_eps=ok_eps,
            untouched=list(untouched),
        )
        steered_gates[gate_key] = now
        steered_gates[base_gate_key] = now
        state["last_steer_ts"] = now
        state["steer_count"] = steer_count + 1
        state.setdefault("fixation_steer_timestamps", []).append(now)
        state["last_checkpoint_obs"] = total_obs
        state["last_checkpoint_ts"] = now
        return "static_gate_fixation", prompt

    # ------------------------------------------------------------------ 1b. Body-hash-agnostic & combined-4xx gate fixation
    # Catches repeated 401/403/405/422 loops on the same endpoint even across varying bodies or mixed 403/422 rejections.
    agnostic_rows = store.conn.execute(
        """
        SELECT host, method, path_shape, COUNT(*) AS c
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?
          AND status IN (401, 403, 405, 422)
        GROUP BY host, method, path_shape
        HAVING c >= ?
        ORDER BY c DESC
        LIMIT 3
        """,
        (tid, fix_since_iso, now_iso, FIXATION_AGNOSTIC_MIN_REPEAT),
    ).fetchall()
    for row in agnostic_rows:
        base_gate_key = f"{row['host']}|{row['method']}|{row['path_shape']}|4xx"
        gate_key = f"{base_gate_key}|*"
        if (
            (gate_key in steered_gates and (now - steered_gates[gate_key]) < GATE_DEDUP_SECONDS)
            or (base_gate_key in steered_gates and (now - steered_gates[base_gate_key]) < GATE_DEDUP_SECONDS)
        ):
            continue
        tail_row = store.conn.execute(
            """
            SELECT ts FROM observations
            WHERE target_id = ? AND ts >= ? AND ts <= ?
              AND host = ? AND method = ? AND path_shape = ? AND status IN (401, 403, 405, 422)
            ORDER BY ts DESC
            LIMIT 1 OFFSET ?
            """,
            (
                tid,
                fix_since_iso,
                now_iso,
                row["host"],
                row["method"],
                row["path_shape"],
                FIXATION_AGNOSTIC_MIN_REPEAT - 1,
            ),
        ).fetchone()
        loop_since_iso = str(tail_row[0]) if tail_row else fix_since_iso
        if _has_recent_candidates_or_facts(store, tid, program_id, since_iso=loop_since_iso, until_iso=now_iso):
            continue
        new_2xx = _new_2xx_endpoints_between(store, tid, since_iso=loop_since_iso, until_iso=now_iso)
        if new_2xx >= 2:
            continue
        ep_2xx = int(
            store.conn.execute(
                "SELECT COUNT(*) FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ? "
                "AND host = ? AND method = ? AND path_shape = ? AND status BETWEEN 200 AND 299",
                (tid, loop_since_iso, now_iso, row["host"], row["method"], row["path_shape"]),
            ).fetchone()[0]
        )
        if ep_2xx > 0:
            continue
        ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
        untouched = inventory_web_surface(store, tid).get("unread") or []
        tail_clause = (
            "with no new findings, facts, or 2xx endpoints."
            if new_2xx == 0
            else f"with no new findings or facts ({new_2xx} new 2xx endpoint)."
        )
        prompt = _format_steer_prompt(
            headline=(
                f"{row['method']} {row['path_shape']} returned HTTP 401/403/405/422 "
                f"({int(row['c'])}x in the last 10m) {tail_clause}"
            ),
            elapsed_min=elapsed_s / 60.0,
            budget_min=budget_min,
            total_obs=total_obs,
            cands_total=cands_total,
            facts_total=facts_total,
            ok_eps=ok_eps,
            untouched=list(untouched),
        )
        steered_gates[gate_key] = now
        steered_gates[base_gate_key] = now
        state["last_steer_ts"] = now
        state["steer_count"] = steer_count + 1
        state.setdefault("fixation_steer_timestamps", []).append(now)
        state["last_checkpoint_obs"] = total_obs
        state["last_checkpoint_ts"] = now
        return "gate_status_fixation", prompt

    # ------------------------------------------------------------------ 2a. Blind 403 path/object-guessing spray
    f403_since_iso = _iso_from_ts(max(run_start_ts, now - FORBIDDEN_SPRAY_WINDOW_SECONDS))
    f403_row = store.conn.execute(
        """
        SELECT host, COUNT(*) AS tot,
               SUM(CASE WHEN status = 403 THEN 1 ELSE 0 END) AS c403
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?
        GROUP BY host
        ORDER BY c403 DESC
        LIMIT 1
        """,
        (tid, f403_since_iso, now_iso),
    ).fetchone()
    if f403_row is not None:
        h_tot = int(f403_row["tot"] or 0)
        h_403 = int(f403_row["c403"] or 0)
        f403_key = f"{f403_row['host']}|*|403_spray"
        if (
            h_403 >= FORBIDDEN_SPRAY_MIN_403S
            and h_tot > 0
            and (h_403 / h_tot) >= FORBIDDEN_SPRAY_MIN_RATIO
            and not (f403_key in steered_gates and (now - steered_gates[f403_key]) < GATE_DEDUP_SECONDS)
            and not _has_recent_candidates_or_facts(store, tid, program_id, since_iso=f403_since_iso, until_iso=now_iso)
        ):
            ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
            untouched = inventory_web_surface(store, tid).get("unread") or []
            prompt = _format_steer_prompt(
                headline=(
                    f"{h_403}/{h_tot} requests ({int(round(100 * h_403 / h_tot))}%) to {f403_row['host']} in the last 5m "
                    f"returned HTTP 403 with no new findings or facts — stop guessing gated paths/IDs and pivot to an untested seam."
                ),
                elapsed_min=elapsed_s / 60.0,
                budget_min=budget_min,
                total_obs=total_obs,
                cands_total=cands_total,
                facts_total=facts_total,
                ok_eps=ok_eps,
                untouched=list(untouched),
            )
            steered_gates[f403_key] = now
            state["last_steer_ts"] = now
            state["steer_count"] = steer_count + 1
            state.setdefault("fixation_steer_timestamps", []).append(now)
            state["last_checkpoint_obs"] = total_obs
            state["last_checkpoint_ts"] = now
            return "blind_403_spray", prompt

    # ------------------------------------------------------------------ 2. Blind 404 route-spray spiral
    spray_since_iso = _iso_from_ts(max(run_start_ts, now - SPRAY_WINDOW_SECONDS))
    spray_row = store.conn.execute(
        """
        SELECT COUNT(*) AS tot,
               SUM(CASE WHEN status = 404 THEN 1 ELSE 0 END) AS c404
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?
          AND path_shape NOT LIKE '%hb-nonexistent%'
          AND path_shape NOT LIKE '%hb-not-here%'
        """,
        (tid, spray_since_iso, now_iso),
    ).fetchone()
    win_tot = int(spray_row["tot"] or 0) if spray_row else 0
    win_404 = int(spray_row["c404"] or 0) if spray_row else 0
    if (
        win_404 >= SPRAY_MIN_404S
        and win_tot > 0
        and (win_404 / win_tot) >= SPRAY_MIN_RATIO
        and not _has_recent_candidates_or_facts(store, tid, program_id, since_iso=spray_since_iso, until_iso=now_iso)
    ):
        ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
        untouched = inventory_web_surface(store, tid).get("unread") or []
        prompt = _format_steer_prompt(
            headline=(
                f"{win_404}/{win_tot} requests ({int(round(100 * win_404 / win_tot))}%) in the last 3m "
                f"returned 404 with no new findings or facts — avoid blind route spraying."
            ),
            elapsed_min=elapsed_s / 60.0,
            budget_min=budget_min,
            total_obs=total_obs,
            cands_total=cands_total,
            facts_total=facts_total,
            ok_eps=ok_eps,
            untouched=list(untouched),
        )
        state["last_steer_ts"] = now
        state["steer_count"] = steer_count + 1
        state.setdefault("fixation_steer_timestamps", []).append(now)
        state["last_checkpoint_obs"] = total_obs
        state["last_checkpoint_ts"] = now
        return "blind_404_spray", prompt

    # ------------------------------------------------------------------ 3. Stalled progress / unfiled-findings checkpoint
    last_cp_ts = float(state.get("last_checkpoint_ts") or run_start_ts)
    last_cp_obs = int(state.get("last_checkpoint_obs") or 0)
    if (
        elapsed_s >= CHECKPOINT_MIN_ELAPSED_SECONDS
        and (now - last_cp_ts) >= CHECKPOINT_MIN_ELAPSED_SECONDS
        and (total_obs - last_cp_obs) >= CHECKPOINT_MIN_OBS
    ):
        cp_since_ts = max(run_start_ts, now - CHECKPOINT_MIN_ELAPSED_SECONDS)
        cp_since_iso = _iso_from_ts(cp_since_ts)
        if not _has_recent_candidates_or_facts(store, tid, program_id, since_iso=cp_since_iso, until_iso=now_iso):
            new_2xx = _new_2xx_endpoints_between(store, tid, since_iso=cp_since_iso, until_iso=now_iso)
            if new_2xx < 2:
                win_obs = int(
                    store.conn.execute(
                        "SELECT COUNT(*) FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ?",
                        (tid, cp_since_iso, now_iso),
                    ).fetchone()[0]
                )
                win_min = max(1, int(round((now - cp_since_ts) / 60.0)))
                ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
                untouched = inventory_web_surface(store, tid).get("unread") or []
                prompt = _format_steer_prompt(
                    headline=(
                        f"{win_obs} requests in the last {win_min}m "
                        f"with 0 new candidates or facts recorded."
                    ),
                    elapsed_min=elapsed_s / 60.0,
                    budget_min=budget_min,
                    total_obs=total_obs,
                    cands_total=cands_total,
                    facts_total=facts_total,
                    ok_eps=ok_eps,
                    untouched=list(untouched),
                )
                state["last_steer_ts"] = now
                state["steer_count"] = steer_count + 1
                state.setdefault("fixation_steer_timestamps", []).append(now)
                state["last_checkpoint_obs"] = total_obs
                state["last_checkpoint_ts"] = now
                return "stalled_progress_checkpoint", prompt

    # ------------------------------------------------------------------ 4. Low-budget 0-candidate warning (once per run)
    remaining_s = (budget_min * 60.0) - elapsed_s
    if (
        budget_min >= 30
        and 0.0 < remaining_s <= 900.0
        and cands_total == 0
        and total_obs >= 20
        and not state.get("low_budget_steered")
    ):
        ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
        untouched = inventory_web_surface(store, tid).get("unread") or []
        prompt = _format_steer_prompt(
            headline=(
                f"Only ~{max(1, int(round(remaining_s / 60.0)))}m remaining of your {budget_min}m budget "
                f"with 0 candidates filed — avoid long sleeps, test your highest-leverage untested seam, "
                f"and file any proved finding immediately."
            ),
            elapsed_min=elapsed_s / 60.0,
            budget_min=budget_min,
            total_obs=total_obs,
            cands_total=cands_total,
            facts_total=facts_total,
            ok_eps=ok_eps,
            untouched=list(untouched),
        )
        state["low_budget_steered"] = True
        state["last_steer_ts"] = now
        state["steer_count"] = steer_count + 1
        state["last_checkpoint_obs"] = total_obs
        state["last_checkpoint_ts"] = now
        return "low_budget_checkpoint", prompt

    return None
