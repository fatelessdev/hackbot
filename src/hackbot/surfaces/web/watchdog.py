"""Persisted run-scoped behavioral watchdog state machine for live web hunters (`surfaces/web/watchdog.py`).

Inspects run-scoped SQLite telemetry (`observations`, `candidates`, `facts`) on orchestrator ticks
and emits concise, strictly generic pivot steers when a live web hunter enters a low-entropy loop:
  - Independent `low_budget_checkpoint` lane (evaluated before fixation caps and cooldowns).
  - Unified response-class fixation detector grouped across HTTP methods per `(host, path_shape, response_class)`
    with one canonical dedup key `(host, path_shape, trigger_class)` and no `LIMIT 3` shadowing:
      * `3xx_redirect` (`redirect_loop_fixation`): 301/302/303/307/308 redirect loops
      * `4xx_gate` (`static_gate_fixation` / `gate_status_fixation`): 400/401/403/405/415/422 loops
      * `5xx_error` (`server_error_fixation`): 500..599 server error loops
      * `graphql_200_error` (`graphql_error_fixation`): HTTP 200 JSON/GraphQL `{"errors": [...]}` loops
  - Spray detectors (`blind_403_spray`, `blind_404_spray`, `spa_soft_404_spray`).
  - `stalled_progress_checkpoint` (exact 15-minute window).
  - Bounded escalation (`should_escalate_unrecovered_fixation`) when a run exhausts fixation steers
    with zero run-scoped progress.

Design guarantee: NEVER blocks, drops, slows, or mutates any HTTP request, excludes `fact_kind = 'waf'`
and sibling-run traffic from progress suppression, and stays inert on healthy/varied runs.
"""

from __future__ import annotations

import gzip
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.util import parse_iso_ts
from hackbot.surfaces.web.coverage import inventory_web_surface
from hackbot.surfaces.web.discovery import query_spa_catchall_hashes

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

STEER_COOLDOWN_SECONDS = 600.0
GATE_DEDUP_SECONDS = 1800.0
MAX_WATCHDOG_STEERS_PER_RUN = 6

FIXATION_WINDOW_SECONDS = 600.0
FIXATION_MIN_REPEAT = 20
FIXATION_AGNOSTIC_MIN_REPEAT = 50
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
FIXATION_STATUSES = (400, 401, 403, 405, 415, 422)
FIXATION_STEER_TRIGGERS: frozenset[str] = frozenset({
    "static_gate_fixation",
    "gate_status_fixation",
    "redirect_loop_fixation",
    "server_error_fixation",
    "graphql_error_fixation",
    "blind_403_spray",
    "blind_404_spray",
    "spa_soft_404_spray",
    "mass_creation_spray",
    "stalled_progress_checkpoint",
})

SPRAY_WINDOW_SECONDS = 180.0
SPRAY_MIN_404S = 60
SPRAY_MIN_RATIO = 0.85

FORBIDDEN_SPRAY_WINDOW_SECONDS = 300.0
FORBIDDEN_SPRAY_MIN_403S = 40
FORBIDDEN_SPRAY_MIN_RATIO = 0.70

SOFT_404_SPRAY_WINDOW_SECONDS = 300.0
SOFT_404_SPRAY_MIN_COUNT = 40
SOFT_404_SPRAY_MIN_RATIO = 0.70

MASS_CREATE_WINDOW_SECONDS = 240.0
MASS_CREATE_MIN_201S = 25
MASS_CREATE_MIN_TOTAL = 35
MASS_CREATE_MIN_RATIO = 0.70

CHECKPOINT_MIN_ELAPSED_SECONDS = 900.0
CHECKPOINT_MIN_OBS = 150
LOW_BUDGET_REMAINING_SECONDS = 900.0


def _iso_from_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(raw: Any) -> float:
    return parse_iso_ts(str(raw)).timestamp() if raw else 0.0


def _run_id_from(run: Any) -> str | None:
    if run is None:
        return None
    try:
        val = run["run_id"]
    except (KeyError, IndexError, TypeError):
        val = getattr(run, "run_id", None)
    s = str(val).strip() if val else ""
    return s or None


def _obs_run_filter(run_id: str | None, alias: str = "") -> tuple[str, tuple[Any, ...]]:
    if not run_id:
        return "", ()
    prefix = f"{alias}." if alias else ""
    return f" AND ({prefix}run_id = ? OR {prefix}run_id IS NULL)", (run_id,)


def _is_graphql_error_payload(raw_body: str) -> bool:
    text = (raw_body or "").strip()
    if not text.startswith("{"):
        return False
    try:
        parsed = json.loads(text)
    except ValueError:
        return False
    if not isinstance(parsed, dict):
        return False
    errors = parsed.get("errors")
    if not isinstance(errors, list) or len(errors) == 0:
        return False
    data = parsed.get("data")
    if data is None:
        return True
    if isinstance(data, dict) and all(v is None for v in data.values()):
        return True
    return False


def _is_graphql_error_observation(entities_json: str | None, flow_file_ref: str | None) -> bool:
    if entities_json:
        low = str(entities_json).lower()
        if "graphql_error" in low:
            return True
    ref = str(flow_file_ref or "").strip()
    if not ref:
        return False
    path = Path(ref)
    if not path.is_file():
        return False
    try:
        if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                doc = json.loads(fh.read())
        else:
            doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return False
    if not isinstance(doc, dict):
        return False
    body = doc.get("response_body")
    if body is None:
        body = doc.get("body")
    return isinstance(body, str) and _is_graphql_error_payload(body)


def _underexplored_2xx_endpoints(store: "HuntStore", target_id: str, *, until_iso: str, limit: int = 8) -> list[str]:
    # Exclude SPA catch-all HTML routes (same text/html body_hash returned across >= 3 distinct path_shapes).
    catchall_hashes = query_spa_catchall_hashes(store, target_id, until_iso=until_iso)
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


def _new_2xx_endpoints_between(
    store: "HuntStore",
    target_id: str,
    *,
    since_iso: str,
    until_iso: str,
    run_id: str | None = None,
) -> int:
    """Count genuinely new 2xx surface in `[since_iso, until_iso]` for the active run requiring BOTH path novelty
    (path_shape not seen 2xx before `since_iso`) AND body novelty (identical `(host, method, body_hash)`
    across repeated static/upload paths collapses to 1 and ignores hashes already seen before `since_iso`)."""
    run_sql, run_args = _obs_run_filter(run_id, "o")
    rows = store.conn.execute(
        f"""
        SELECT COUNT(DISTINCT o.host || '|' || o.method || '|' || COALESCE(NULLIF(o.body_hash, ''), o.path_shape))
        FROM observations o
        WHERE o.target_id = ?
          AND o.status BETWEEN 200 AND 299
          AND o.method NOT IN ('OPTIONS', 'HEAD')
          AND o.ts >= ? AND o.ts <= ?
          {run_sql}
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
        (target_id, since_iso, until_iso, *run_args, since_iso),
    ).fetchone()
    return int(rows[0]) if rows else 0


def _has_recent_candidates_or_facts(
    store: "HuntStore",
    target_id: str,
    program_id: str,
    *,
    since_iso: str,
    until_iso: str,
    run_id: str | None = None,
) -> bool:
    """Return True if the active run filed a candidate or logged a non-WAF fact in `[since_iso, until_iso]`."""
    c_sql = "SELECT 1 FROM candidates WHERE target_id = ? AND created_at >= ? AND created_at <= ?"
    c_args: list[Any] = [target_id, since_iso, until_iso]
    if run_id:
        c_sql += " AND reporter_run_id = ?"
        c_args.append(run_id)
    c_row = store.conn.execute(c_sql + " LIMIT 1", c_args).fetchone()
    if c_row is not None:
        return True

    f_sql = (
        "SELECT 1 FROM facts WHERE program_id = ? AND (target_id IS NULL OR target_id = ?) "
        "AND LOWER(COALESCE(fact_kind, '')) != 'waf' "
        "AND created_at >= ? AND created_at <= ?"
    )
    f_args: list[Any] = [program_id, target_id, since_iso, until_iso]
    if run_id:
        f_sql += " AND (run_id = ? OR run_id IS NULL)"
        f_args.append(run_id)
    f_row = store.conn.execute(f_sql + " LIMIT 1", f_args).fetchone()
    return f_row is not None


def _latest_flow_id(
    store: "HuntStore",
    target_id: str,
    *,
    since_iso: str,
    until_iso: str,
    run_id: str | None = None,
    host: str | None = None,
    path_shape: str | None = None,
    status: int | None = None,
    body_hash: str | None = None,
) -> str | None:
    run_sql, run_args = _obs_run_filter(run_id)
    sql = f"SELECT flow_id FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}"
    args: list[Any] = [target_id, since_iso, until_iso, *run_args]
    if host is not None:
        sql += " AND host = ?"
        args.append(host)
    if path_shape is not None:
        sql += " AND path_shape = ?"
        args.append(path_shape)
    if status is not None:
        sql += " AND status = ?"
        args.append(status)
    if body_hash is not None:
        sql += " AND body_hash = ?"
        args.append(body_hash)
    row = store.conn.execute(sql + " ORDER BY ts DESC, rowid DESC LIMIT 1", args).fetchone()
    return str(row["flow_id"]) if row and row["flow_id"] else None


def _format_steer_prompt(
    *,
    headline: str,
    elapsed_min: float,
    budget_min: int | None,
    total_obs: int,
    cands_total: int,
    facts_total: int,
    ok_eps: list[str],
    untouched: list[str],
    sample_flow_id: str | None = None,
    reveal_time: bool = False,
) -> str:
    if reveal_time:
        budget_str = f"{budget_min}m" if budget_min is not None else "unlimited"
        status_line = (
            f"Status: elapsed={elapsed_min:.1f}m/{budget_str} | observations={total_obs} | "
            f"candidates_filed={cands_total} | facts_logged={facts_total}."
        )
    else:
        status_line = (
            f"Status: observations={total_obs} | candidates_filed={cands_total} | facts_logged={facts_total}. "
            "Hunt budget is not low — do not rush or wrap up early."
        )
    lines = [
        f"[Progress & Pivot Advisory] {headline}",
        status_line,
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
    flow_arg = f"--flow {sample_flow_id}" if sample_flow_id else "--flow <flow_id>"
    lines.append(
        f'2) Stop repeating unchanged failing requests against a static gate; record what is ruled out via `hb fact add ruled_out {flow_arg} "..."`.'
    )
    lines.append(
        "3) Pivot to a different mechanism: read observed 2xx response bodies/docs, cross-product any unchecked/unbound field or parser anomaly across privileged classes/roles, or run `hb sweep` / `hb race` / `hb oob`."
    )
    return "\n".join(lines)


def _record_fixation_steer_state(
    state: dict[str, Any],
    *,
    now: float,
    total_obs: int,
    dedup_key: str | None,
    trigger: str,
    host: str,
    path_shape: str,
    sample_flow_id: str | None,
) -> None:
    steered_gates: dict[str, float] = state.setdefault("steered_gates", {})
    if dedup_key:
        steered_gates[dedup_key] = now
    state["last_steer_ts"] = now
    state["steer_count"] = int(state.get("steer_count") or 0) + 1
    if trigger in FIXATION_STEER_TRIGGERS:
        state.setdefault("fixation_steer_timestamps", []).append(now)
    state["consecutive_unrecovered_steers"] = int(state.get("consecutive_unrecovered_steers") or 0) + 1
    state["last_checkpoint_obs"] = total_obs
    state["last_checkpoint_ts"] = now
    summary_list: list[dict[str, Any]] = state.setdefault("steered_summary", [])
    summary_list.append(
        {
            "ts": _iso_from_ts(now),
            "trigger": trigger,
            "host": host,
            "path_shape": path_shape,
            "flow_id": sample_flow_id,
        }
    )
    if len(summary_list) > 12:
        del summary_list[:-12]


def _maybe_reset_unrecovered_on_progress(
    store: "HuntStore",
    tid: str,
    program_id: str,
    rid: str | None,
    *,
    now_iso: str,
    state: dict[str, Any],
) -> bool:
    """Reset `consecutive_unrecovered_steers` to 0 if the run made progress after `last_steer_ts`."""
    last_steer_ts = float(state.get("last_steer_ts") or 0.0)
    if last_steer_ts <= 0.0 or int(state.get("consecutive_unrecovered_steers") or 0) <= 0:
        return False
    since_iso = _iso_from_ts(last_steer_ts)
    if (
        _has_recent_candidates_or_facts(store, tid, program_id, since_iso=since_iso, until_iso=now_iso, run_id=rid)
        or _new_2xx_endpoints_between(store, tid, since_iso=since_iso, until_iso=now_iso, run_id=rid) >= 2
    ):
        state["consecutive_unrecovered_steers"] = 0
        return True
    return False


def _collect_fixation_candidates(
    store: "HuntStore",
    tid: str,
    rid: str | None,
    *,
    fix_since_iso: str,
    now_iso: str,
) -> list[dict[str, Any]]:
    """Aggregate run-scoped fixation candidates across HTTP methods per `(host, path_shape, response_class)`
    with NO `LIMIT 3` shadowing."""
    run_sql, run_args = _obs_run_filter(rid)
    agg: dict[tuple[str, str, str], dict[str, Any]] = {}

    def _add_bucket(
        *,
        host: str,
        path_shape: str,
        response_class: str,
        body_hash: str,
        count: int,
        sample_flow_id: str | None,
        status: int,
        method: str,
    ) -> None:
        key = (host, path_shape, response_class)
        entry = agg.get(key)
        if entry is None:
            entry = {
                "host": host,
                "path_shape": path_shape,
                "response_class": response_class,
                "total_count": 0,
                "body_counts": {},
                "body_flows": {},
                "statuses": set(),
                "methods": set(),
                "latest_flow_id": sample_flow_id,
            }
            agg[key] = entry
        entry["total_count"] += count
        entry["body_counts"][body_hash] = entry["body_counts"].get(body_hash, 0) + count
        if sample_flow_id:
            entry["body_flows"][body_hash] = sample_flow_id
            entry["latest_flow_id"] = sample_flow_id
        entry["statuses"].add(status)
        entry["methods"].add(method)

    # 1. HTTP status-based response classes: 3xx redirects, 4xx gates, 5xx errors (grouped across methods, no LIMIT 3)
    status_rows = store.conn.execute(
        f"""
        SELECT host,
               path_shape,
               CASE
                   WHEN status IN (301, 302, 303, 307, 308) THEN '3xx_redirect'
                   WHEN status IN (400, 401, 403, 405, 415, 422) THEN '4xx_gate'
                   WHEN status BETWEEN 500 AND 599 THEN '5xx_error'
               END AS response_class,
               body_hash,
               status,
               method,
               COUNT(*) AS c,
               MAX(flow_id) AS sample_flow_id
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}
          AND (
              status IN (301, 302, 303, 307, 308)
              OR status IN (400, 401, 403, 405, 415, 422)
              OR status BETWEEN 500 AND 599
          )
        GROUP BY host, path_shape, response_class, body_hash, status, method
        """,
        (tid, fix_since_iso, now_iso, *run_args),
    ).fetchall()
    for r in status_rows:
        rc = str(r["response_class"] or "")
        if not rc:
            continue
        _add_bucket(
            host=str(r["host"] or ""),
            path_shape=str(r["path_shape"] or "/"),
            response_class=rc,
            body_hash=str(r["body_hash"] or ""),
            count=int(r["c"] or 0),
            sample_flow_id=str(r["sample_flow_id"]) if r["sample_flow_id"] else None,
            status=int(r["status"] or 0),
            method=str(r["method"] or "GET"),
        )

    # 2. HTTP 200 GraphQL error loops (check bounded sample flow per candidate 200 JSON/GraphQL endpoint)
    gql_ep_rows = store.conn.execute(
        f"""
        SELECT host, path_shape, COUNT(*) AS tot
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}
          AND status = 200
          AND (
              LOWER(COALESCE(content_type, '')) LIKE '%json%'
              OR LOWER(COALESCE(content_type, '')) LIKE '%graphql%'
              OR LOWER(COALESCE(entities_json, '')) LIKE '%graphql_error%'
          )
        GROUP BY host, path_shape
        HAVING tot >= ?
        """,
        (tid, fix_since_iso, now_iso, *run_args, FIXATION_MIN_REPEAT),
    ).fetchall()
    for ep in gql_ep_rows:
        host = str(ep["host"] or "")
        path_shape = str(ep["path_shape"] or "/")
        bh_rows = store.conn.execute(
            f"""
            SELECT body_hash, method, COUNT(*) AS c,
                   MAX(flow_id) AS sample_flow_id,
                   MAX(flow_file_ref) AS sample_ref,
                   MAX(entities_json) AS sample_entities
            FROM observations
            WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}
              AND host = ? AND path_shape = ? AND status = 200
            GROUP BY body_hash, method
            ORDER BY c DESC
            LIMIT 25
            """,
            (tid, fix_since_iso, now_iso, *run_args, host, path_shape),
        ).fetchall()
        error_hashes: set[str] = set()
        non_error_200 = False
        for br in bh_rows:
            bh = str(br["body_hash"] or "")
            is_err = _is_graphql_error_observation(br["sample_entities"], br["sample_ref"])
            if is_err:
                error_hashes.add(bh)
                _add_bucket(
                    host=host,
                    path_shape=path_shape,
                    response_class="graphql_200_error",
                    body_hash=bh,
                    count=int(br["c"] or 0),
                    sample_flow_id=str(br["sample_flow_id"]) if br["sample_flow_id"] else None,
                    status=200,
                    method=str(br["method"] or "POST"),
                )
            else:
                non_error_200 = True
        key = (host, path_shape, "graphql_200_error")
        if key in agg:
            agg[key]["error_hashes"] = error_hashes
            agg[key]["has_non_error_200"] = non_error_200

    candidates = list(agg.values())
    candidates.sort(key=lambda e: (-int(e["total_count"]), e["host"], e["path_shape"], e["response_class"]))
    return candidates


def evaluate_web_hunter_steer(
    store: "HuntStore",
    cfg: "HackbotConfig",
    run: Any,
    *,
    now: float,
    state: dict[str, Any],
) -> tuple[str, str] | None:
    """Return `(trigger_kind, steer_prompt)` if the live web hunter is clearly stuck, else `None`.

    Updates `state` in place on progress resets and whenever a steer is returned.
    """
    tid = str(run["target_id"])
    rid = _run_id_from(run)
    t = store.get_target(tid)
    if t is None:
        return None
    program_id = str(t["program_id"])

    run_start_ts = _parse_ts(run["started_at"])
    if run_start_ts <= 0.0 or now < run_start_ts:
        return None
    run_start_iso = _iso_from_ts(run_start_ts)
    now_iso = _iso_from_ts(now)
    locked_s = store.total_locked_seconds(tid, run_start_ts, now)
    elapsed_s = max(0.0, (now - run_start_ts) - locked_s)
    from hackbot.core.util import resolve_hunt_budget_minutes

    resolved_budget = resolve_hunt_budget_minutes(cfg)
    budget_min: int | None = max(1, int(round(resolved_budget))) if resolved_budget is not None else None

    run_sql, run_args = _obs_run_filter(rid)
    total_obs_row = store.conn.execute(
        f"SELECT COUNT(*) FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}",
        (tid, run_start_iso, now_iso, *run_args),
    ).fetchone()
    total_obs = int(total_obs_row[0]) if total_obs_row else 0
    if total_obs < FIXATION_MIN_REPEAT:
        return None

    c_sql = "SELECT COUNT(*) FROM candidates WHERE target_id = ? AND created_at <= ?"
    c_args: list[Any] = [tid, now_iso]
    if rid:
        c_sql += " AND reporter_run_id = ?"
        c_args.append(rid)
    cands_total = int(store.conn.execute(c_sql, c_args).fetchone()[0])

    f_sql = (
        "SELECT COUNT(*) FROM facts WHERE program_id = ? AND (target_id IS NULL OR target_id = ?) "
        "AND LOWER(COALESCE(fact_kind, '')) != 'waf' AND created_at <= ?"
    )
    f_args: list[Any] = [program_id, tid, now_iso]
    if rid:
        f_sql += " AND (run_id = ? OR run_id IS NULL)"
        f_args.append(rid)
    facts_total = int(store.conn.execute(f_sql, f_args).fetchone()[0])

    # Reset consecutive unrecovered steer counter if the run made progress after the last steer.
    _maybe_reset_unrecovered_on_progress(store, tid, program_id, rid, now_iso=now_iso, state=state)

    # ------------------------------------------------------------------ 0. Independent low-budget lane (once per run)
    # Evaluated BEFORE fixation steer caps and cooldowns so final wrap-up time is revealed cleanly once <= 15m remain.
    if budget_min is not None:
        remaining_s = (budget_min * 60.0) - elapsed_s
        # If a live SIGUSR1 / override budget extension pushed remaining time back above the reveal window
        # AFTER `low_budget_checkpoint` already fired, clear the flag and explicitly tell the hunter not to
        # wrap up on the stale countdown.
        if state.get("low_budget_steered") and remaining_s > (LOW_BUDGET_REMAINING_SECONDS + 120.0):
            state["low_budget_steered"] = False
            ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
            untouched = inventory_web_surface(store, tid).get("unread") or []
            sample_flow = _latest_flow_id(store, tid, since_iso=run_start_iso, until_iso=now_iso, run_id=rid)
            prompt = _format_steer_prompt(
                headline=(
                    "Hunt budget has been extended — disregard any earlier low-budget warning, "
                    "do NOT wrap up early, and continue testing your highest-leverage untested seams."
                ),
                elapsed_min=elapsed_s / 60.0,
                budget_min=budget_min,
                total_obs=total_obs,
                cands_total=cands_total,
                facts_total=facts_total,
                ok_eps=ok_eps,
                untouched=list(untouched),
                sample_flow_id=sample_flow,
                reveal_time=False,
            )
            return "budget_extended", prompt
        if (
            budget_min >= 30
            and 0.0 < remaining_s <= LOW_BUDGET_REMAINING_SECONDS
            and total_obs >= 20
            and not state.get("low_budget_steered")
        ):
            ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
            untouched = inventory_web_surface(store, tid).get("unread") or []
            sample_flow = _latest_flow_id(store, tid, since_iso=run_start_iso, until_iso=now_iso, run_id=rid)
            rem_min = max(1, int(round(remaining_s / 60.0)))
            if cands_total == 0:
                lb_headline = (
                    f"Only ~{rem_min}m remaining of your {budget_min}m budget "
                    f"with 0 candidates filed — avoid long sleeps, test your highest-leverage untested seam, "
                    f"and file any proved finding immediately."
                )
            else:
                lb_headline = (
                    f"Only ~{rem_min}m remaining of your {budget_min}m budget "
                    f"({cands_total} candidate(s) filed) — avoid long sleeps, file any unfiled proved finding immediately, "
                    f"and complete remaining verification controls."
                )
            prompt = _format_steer_prompt(
                headline=lb_headline,
                elapsed_min=elapsed_s / 60.0,
                budget_min=budget_min,
                total_obs=total_obs,
                cands_total=cands_total,
                facts_total=facts_total,
                ok_eps=ok_eps,
                untouched=list(untouched),
                sample_flow_id=sample_flow,
                reveal_time=True,
            )
            state["low_budget_steered"] = True
            return "low_budget_checkpoint", prompt

    # ------------------------------------------------------------------ Fixation lane guards
    steer_count = int(state.get("steer_count") or 0)
    max_steers = max(MAX_WATCHDOG_STEERS_PER_RUN, int(round(budget_min / 15.0))) if budget_min is not None else MAX_WATCHDOG_STEERS_PER_RUN
    if steer_count >= max_steers:
        return None
    last_steer_ts = float(state.get("last_steer_ts") or 0.0)
    if last_steer_ts and (now - last_steer_ts) < STEER_COOLDOWN_SECONDS:
        return None

    steered_gates: dict[str, float] = state.setdefault("steered_gates", {})

    # ------------------------------------------------------------------ 1. Unified response-class fixation detector
    fix_since_iso = _iso_from_ts(max(run_start_ts, now - FIXATION_WINDOW_SECONDS))
    fix_candidates = _collect_fixation_candidates(store, tid, rid, fix_since_iso=fix_since_iso, now_iso=now_iso)
    for cand in fix_candidates:
        host = str(cand["host"])
        path_shape = str(cand["path_shape"])
        response_class = str(cand["response_class"])
        dedup_key = f"{host}|{path_shape}|{response_class}"
        if dedup_key in steered_gates and (now - float(steered_gates[dedup_key])) < GATE_DEDUP_SECONDS:
            continue

        body_counts: dict[str, int] = cand["body_counts"]
        max_body_hash, max_body_count = max(body_counts.items(), key=lambda kv: kv[1])
        total_count = int(cand["total_count"])
        static_hit = max_body_count >= FIXATION_MIN_REPEAT
        agnostic_hit = total_count >= FIXATION_AGNOSTIC_MIN_REPEAT
        if not static_hit and not agnostic_hit:
            continue

        if response_class == "4xx_gate":
            trigger_kind = "static_gate_fixation" if static_hit else "gate_status_fixation"
        elif response_class == "3xx_redirect":
            trigger_kind = "redirect_loop_fixation"
        elif response_class == "5xx_error":
            trigger_kind = "server_error_fixation"
        else:
            trigger_kind = "graphql_error_fixation"

        threshold = FIXATION_MIN_REPEAT if static_hit else FIXATION_AGNOSTIC_MIN_REPEAT
        status_filter_sql = {
            "3xx_redirect": "status IN (301, 302, 303, 307, 308)",
            "4xx_gate": "status IN (400, 401, 403, 405, 415, 422)",
            "5xx_error": "status BETWEEN 500 AND 599",
            "graphql_200_error": "status = 200",
        }[response_class]

        tail_args: list[Any] = [tid, fix_since_iso, now_iso, *run_args, host, path_shape]
        body_clause = ""
        if static_hit:
            body_clause = " AND body_hash = ?"
            tail_args.append(max_body_hash)
        tail_args.append(threshold - 1)
        tail_row = store.conn.execute(
            f"""
            SELECT ts FROM observations
            WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}
              AND host = ? AND path_shape = ? AND {status_filter_sql}{body_clause}
            ORDER BY ts DESC, rowid DESC
            LIMIT 1 OFFSET ?
            """,
            tail_args,
        ).fetchone()
        loop_since_iso = str(tail_row[0]) if tail_row else fix_since_iso

        if _has_recent_candidates_or_facts(store, tid, program_id, since_iso=loop_since_iso, until_iso=now_iso, run_id=rid):
            continue
        new_2xx = _new_2xx_endpoints_between(store, tid, since_iso=loop_since_iso, until_iso=now_iso, run_id=rid)
        if new_2xx >= 2:
            continue

        if response_class == "graphql_200_error":
            if cand.get("has_non_error_200"):
                # Check specifically whether a non-error 200 happened inside the tail loop window
                err_hashes = cand.get("error_hashes") or set()
                placeholders = ",".join("?" for _ in err_hashes)
                if placeholders:
                    non_err_in_loop = int(
                        store.conn.execute(
                            f"SELECT COUNT(*) FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql} "
                            f"AND host = ? AND path_shape = ? AND status = 200 AND body_hash NOT IN ({placeholders})",
                            (tid, loop_since_iso, now_iso, *run_args, host, path_shape, *sorted(err_hashes)),
                        ).fetchone()[0]
                    )
                    if non_err_in_loop > 0:
                        continue
        else:
            ep_2xx = int(
                store.conn.execute(
                    f"SELECT COUNT(*) FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql} "
                    "AND host = ? AND path_shape = ? AND status BETWEEN 200 AND 299",
                    (tid, loop_since_iso, now_iso, *run_args, host, path_shape),
                ).fetchone()[0]
            )
            if ep_2xx > 0:
                continue

        sample_flow = (
            cand["body_flows"].get(max_body_hash) if static_hit else None
        ) or cand.get("latest_flow_id") or _latest_flow_id(
            store, tid, since_iso=loop_since_iso, until_iso=now_iso, run_id=rid, host=host, path_shape=path_shape
        )
        methods_str = "/".join(sorted(cand["methods"]))
        statuses_str = "/".join(str(s) for s in sorted(cand["statuses"]))
        hit_count = max_body_count if static_hit else total_count
        tail_clause = (
            "with no new findings, facts, or 2xx endpoints."
            if new_2xx == 0
            else f"with no new findings or facts ({new_2xx} new 2xx endpoint)."
        )
        if response_class == "graphql_200_error":
            headline = f"{methods_str} {path_shape} returned HTTP 200 GraphQL errors ({hit_count}x in the last 10m) {tail_clause}"
        elif response_class == "3xx_redirect":
            headline = f"{methods_str} {path_shape} looped on HTTP {statuses_str} redirects ({hit_count}x in the last 10m) {tail_clause}"
        elif response_class == "5xx_error":
            headline = f"{methods_str} {path_shape} returned HTTP {statuses_str} server errors ({hit_count}x in the last 10m) {tail_clause}"
        elif static_hit:
            headline = f"{methods_str} {path_shape} returned identical HTTP {statuses_str} ({hit_count}x in the last 10m) {tail_clause}"
        else:
            headline = f"{methods_str} {path_shape} returned HTTP {statuses_str} ({hit_count}x in the last 10m) {tail_clause}"

        ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
        untouched = inventory_web_surface(store, tid).get("unread") or []
        prompt = _format_steer_prompt(
            headline=headline,
            elapsed_min=elapsed_s / 60.0,
            budget_min=budget_min,
            total_obs=total_obs,
            cands_total=cands_total,
            facts_total=facts_total,
            ok_eps=ok_eps,
            untouched=list(untouched),
            sample_flow_id=sample_flow,
        )
        _record_fixation_steer_state(
            state,
            now=now,
            total_obs=total_obs,
            dedup_key=dedup_key,
            trigger=trigger_kind,
            host=host,
            path_shape=path_shape,
            sample_flow_id=sample_flow,
        )
        return trigger_kind, prompt

    # ------------------------------------------------------------------ 2a. Blind 403 path/object-guessing spray
    f403_since_iso = _iso_from_ts(max(run_start_ts, now - FORBIDDEN_SPRAY_WINDOW_SECONDS))
    f403_row = store.conn.execute(
        f"""
        SELECT host, COUNT(*) AS tot,
               SUM(CASE WHEN status = 403 THEN 1 ELSE 0 END) AS c403
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}
        GROUP BY host
        ORDER BY c403 DESC
        LIMIT 1
        """,
        (tid, f403_since_iso, now_iso, *run_args),
    ).fetchone()
    if f403_row is not None:
        h_tot = int(f403_row["tot"] or 0)
        h_403 = int(f403_row["c403"] or 0)
        f403_host = str(f403_row["host"] or "")
        f403_key = f"{f403_host}|*|blind_403_spray"
        if (
            h_403 >= FORBIDDEN_SPRAY_MIN_403S
            and h_tot > 0
            and (h_403 / h_tot) >= FORBIDDEN_SPRAY_MIN_RATIO
            and not (f403_key in steered_gates and (now - float(steered_gates[f403_key])) < GATE_DEDUP_SECONDS)
            and not _has_recent_candidates_or_facts(store, tid, program_id, since_iso=f403_since_iso, until_iso=now_iso, run_id=rid)
        ):
            ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
            untouched = inventory_web_surface(store, tid).get("unread") or []
            sample_flow = _latest_flow_id(
                store, tid, since_iso=f403_since_iso, until_iso=now_iso, run_id=rid, host=f403_host, status=403
            )
            prompt = _format_steer_prompt(
                headline=(
                    f"{h_403}/{h_tot} requests ({int(round(100 * h_403 / h_tot))}%) to {f403_host} in the last 5m "
                    f"returned HTTP 403 with no new findings or facts — stop guessing gated paths/IDs and pivot to an untested seam."
                ),
                elapsed_min=elapsed_s / 60.0,
                budget_min=budget_min,
                total_obs=total_obs,
                cands_total=cands_total,
                facts_total=facts_total,
                ok_eps=ok_eps,
                untouched=list(untouched),
                sample_flow_id=sample_flow,
            )
            _record_fixation_steer_state(
                state,
                now=now,
                total_obs=total_obs,
                dedup_key=f403_key,
                trigger="blind_403_spray",
                host=f403_host,
                path_shape="*",
                sample_flow_id=sample_flow,
            )
            return "blind_403_spray", prompt

    # ------------------------------------------------------------------ 2b. Blind 404 route-spray spiral
    spray_since_iso = _iso_from_ts(max(run_start_ts, now - SPRAY_WINDOW_SECONDS))
    spray_row = store.conn.execute(
        f"""
        SELECT COUNT(*) AS tot,
               SUM(CASE WHEN status = 404 THEN 1 ELSE 0 END) AS c404,
               MAX(host) AS sample_host
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}
          AND path_shape NOT LIKE '%hb-nonexistent%'
          AND path_shape NOT LIKE '%hb-not-here%'
        """,
        (tid, spray_since_iso, now_iso, *run_args),
    ).fetchone()
    win_tot = int(spray_row["tot"] or 0) if spray_row else 0
    win_404 = int(spray_row["c404"] or 0) if spray_row else 0
    spray_host = str(spray_row["sample_host"] or "") if spray_row else ""
    if (
        win_404 >= SPRAY_MIN_404S
        and win_tot > 0
        and (win_404 / win_tot) >= SPRAY_MIN_RATIO
        and not _has_recent_candidates_or_facts(store, tid, program_id, since_iso=spray_since_iso, until_iso=now_iso, run_id=rid)
    ):
        ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
        untouched = inventory_web_surface(store, tid).get("unread") or []
        sample_flow = _latest_flow_id(store, tid, since_iso=spray_since_iso, until_iso=now_iso, run_id=rid, status=404)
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
            sample_flow_id=sample_flow,
        )
        _record_fixation_steer_state(
            state,
            now=now,
            total_obs=total_obs,
            dedup_key=f"{spray_host}|*|blind_404_spray",
            trigger="blind_404_spray",
            host=spray_host,
            path_shape="*",
            sample_flow_id=sample_flow,
        )
        return "blind_404_spray", prompt

    # ------------------------------------------------------------------ 2c. SPA soft-404 catch-all spray
    s404_since_iso = _iso_from_ts(max(run_start_ts, now - SOFT_404_SPRAY_WINDOW_SECONDS))
    s404_tot_row = store.conn.execute(
        f"SELECT COUNT(*) FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}",
        (tid, s404_since_iso, now_iso, *run_args),
    ).fetchone()
    s404_win_tot = int(s404_tot_row[0]) if s404_tot_row else 0
    if s404_win_tot >= SOFT_404_SPRAY_MIN_COUNT:
        s404_rows = store.conn.execute(
            f"""
            SELECT host, body_hash, COUNT(*) AS c,
                   COUNT(DISTINCT path_shape) AS distinct_paths,
                   MAX(path_shape) AS sample_path,
                   MAX(flow_id) AS sample_flow_id
            FROM observations
            WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}
              AND status BETWEEN 200 AND 299
              AND LOWER(COALESCE(content_type, '')) LIKE '%text/html%'
              AND body_hash IS NOT NULL AND body_hash != ''
            GROUP BY host, body_hash
            HAVING c >= ?
            ORDER BY c DESC
            """,
            (tid, s404_since_iso, now_iso, *run_args, SOFT_404_SPRAY_MIN_COUNT),
        ).fetchall()
        for sr in s404_rows:
            c_soft = int(sr["c"] or 0)
            distinct_paths = int(sr["distinct_paths"] or 0)
            sample_path = str(sr["sample_path"] or "/")
            is_param_path = any(tok in sample_path for tok in ("/:slug", "/:id", "/:num", "/:uuid", "/:ulid", "/:token"))
            if distinct_paths < 3 and not is_param_path:
                continue
            if (c_soft / s404_win_tot) < SOFT_404_SPRAY_MIN_RATIO:
                continue
            s_host = str(sr["host"] or "")
            s_key = f"{s_host}|*|spa_soft_404_spray"
            if s_key in steered_gates and (now - float(steered_gates[s_key])) < GATE_DEDUP_SECONDS:
                continue
            if _has_recent_candidates_or_facts(store, tid, program_id, since_iso=s404_since_iso, until_iso=now_iso, run_id=rid):
                continue
            sample_flow = str(sr["sample_flow_id"]) if sr["sample_flow_id"] else _latest_flow_id(
                store, tid, since_iso=s404_since_iso, until_iso=now_iso, run_id=rid, host=s_host, body_hash=str(sr["body_hash"])
            )
            ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
            untouched = inventory_web_surface(store, tid).get("unread") or []
            prompt = _format_steer_prompt(
                headline=(
                    f"{c_soft}/{s404_win_tot} requests ({int(round(100 * c_soft / s404_win_tot))}%) to {s_host} in the last 5m "
                    f"returned identical SPA catch-all HTML (soft-404) with no new findings or facts — stop spraying routes and pivot to real API endpoints."
                ),
                elapsed_min=elapsed_s / 60.0,
                budget_min=budget_min,
                total_obs=total_obs,
                cands_total=cands_total,
                facts_total=facts_total,
                ok_eps=ok_eps,
                untouched=list(untouched),
                sample_flow_id=sample_flow,
            )
            _record_fixation_steer_state(
                state,
                now=now,
                total_obs=total_obs,
                dedup_key=s_key,
                trigger="spa_soft_404_spray",
                host=s_host,
                path_shape="*",
                sample_flow_id=sample_flow,
            )
            return "spa_soft_404_spray", prompt

    # ------------------------------------------------------------------ 2d. Bulk creation / signup-spray loop
    mc_since_iso = _iso_from_ts(max(run_start_ts, now - MASS_CREATE_WINDOW_SECONDS))
    mc_row = store.conn.execute(
        f"""
        SELECT host, method, path_shape, COUNT(*) AS tot,
               SUM(CASE WHEN status = 201 THEN 1 ELSE 0 END) AS c201,
               SUM(CASE WHEN status IN (201, 409) THEN 1 ELSE 0 END) AS c_create
        FROM observations
        WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}
          AND UPPER(method) IN ('POST', 'PUT')
        GROUP BY host, method, path_shape
        ORDER BY c_create DESC, tot DESC
        LIMIT 1
        """,
        (tid, mc_since_iso, now_iso, *run_args),
    ).fetchone()
    if mc_row is not None:
        mc_tot = int(mc_row["tot"] or 0)
        mc_201 = int(mc_row["c201"] or 0)
        mc_create = int(mc_row["c_create"] or 0)
        mc_host = str(mc_row["host"] or "")
        mc_method = str(mc_row["method"] or "POST")
        mc_path = str(mc_row["path_shape"] or "/")
        mc_key = f"{mc_host}|{mc_path}|mass_creation_spray"
        if (
            mc_201 >= MASS_CREATE_MIN_201S
            and mc_create >= MASS_CREATE_MIN_TOTAL
            and mc_tot > 0
            and (mc_create / mc_tot) >= MASS_CREATE_MIN_RATIO
            and not (mc_key in steered_gates and (now - float(steered_gates[mc_key])) < GATE_DEDUP_SECONDS)
            and not _has_recent_candidates_or_facts(store, tid, program_id, since_iso=mc_since_iso, until_iso=now_iso, run_id=rid)
        ):
            ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
            untouched = inventory_web_surface(store, tid).get("unread") or []
            sample_flow = _latest_flow_id(
                store, tid, since_iso=mc_since_iso, until_iso=now_iso, run_id=rid, host=mc_host, path_shape=mc_path
            )
            prompt = _format_steer_prompt(
                headline=(
                    f"{mc_method} {mc_path} returned {mc_create} creation/conflict responses ({mc_201}x 201) "
                    f"in the last 4m with no new findings — stop bulk account/resource creation and test existing seeded objects, "
                    f"cross-actor authz, input parsing differentials, or state transitions."
                ),
                elapsed_min=elapsed_s / 60.0,
                budget_min=budget_min,
                total_obs=total_obs,
                cands_total=cands_total,
                facts_total=facts_total,
                ok_eps=ok_eps,
                untouched=list(untouched),
                sample_flow_id=sample_flow,
            )
            _record_fixation_steer_state(
                state,
                now=now,
                total_obs=total_obs,
                dedup_key=mc_key,
                trigger="mass_creation_spray",
                host=mc_host,
                path_shape=mc_path,
                sample_flow_id=sample_flow,
            )
            return "mass_creation_spray", prompt

    # ------------------------------------------------------------------ 3. Stalled progress / unfiled-findings checkpoint
    last_cp_ts = float(state.get("last_checkpoint_ts") or run_start_ts)
    last_cp_obs = int(state.get("last_checkpoint_obs") or 0)
    cp_locked_s = store.total_locked_seconds(tid, last_cp_ts, now)
    cp_active_s = max(0.0, (now - last_cp_ts) - cp_locked_s)
    if (
        elapsed_s >= CHECKPOINT_MIN_ELAPSED_SECONDS
        and cp_active_s >= CHECKPOINT_MIN_ELAPSED_SECONDS
        and (total_obs - last_cp_obs) >= CHECKPOINT_MIN_OBS
    ):
        cp_since_ts = max(run_start_ts, now - CHECKPOINT_MIN_ELAPSED_SECONDS)
        cp_since_iso = _iso_from_ts(cp_since_ts)
        if not _has_recent_candidates_or_facts(store, tid, program_id, since_iso=cp_since_iso, until_iso=now_iso, run_id=rid):
            new_2xx = _new_2xx_endpoints_between(store, tid, since_iso=cp_since_iso, until_iso=now_iso, run_id=rid)
            if new_2xx < 2:
                win_obs = int(
                    store.conn.execute(
                        f"SELECT COUNT(*) FROM observations WHERE target_id = ? AND ts >= ? AND ts <= ?{run_sql}",
                        (tid, cp_since_iso, now_iso, *run_args),
                    ).fetchone()[0]
                )
                win_min = max(1, int(round((now - cp_since_ts) / 60.0)))
                ok_eps = _underexplored_2xx_endpoints(store, tid, until_iso=now_iso)
                untouched = inventory_web_surface(store, tid).get("unread") or []
                sample_flow = _latest_flow_id(store, tid, since_iso=cp_since_iso, until_iso=now_iso, run_id=rid)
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
                    sample_flow_id=sample_flow,
                )
                _record_fixation_steer_state(
                    state,
                    now=now,
                    total_obs=total_obs,
                    dedup_key=None,
                    trigger="stalled_progress_checkpoint",
                    host="*",
                    path_shape="*",
                    sample_flow_id=sample_flow,
                )
                return "stalled_progress_checkpoint", prompt

    return None


def should_escalate_unrecovered_fixation(
    store: "HuntStore",
    run: Any,
    *,
    now: float,
    state: dict[str, Any],
) -> str | None:
    """Return a structured ruled-out handoff note if the run exhausted its fixation steers with zero
    run-scoped progress and should be rotated via `Orchestrator.replace`, else `None`."""
    if state.get("escalated"):
        return None
    steer_count = int(state.get("steer_count") or 0)
    unrecovered = int(state.get("consecutive_unrecovered_steers") or 0)
    if steer_count < MAX_WATCHDOG_STEERS_PER_RUN or unrecovered < MAX_WATCHDOG_STEERS_PER_RUN:
        return None
    last_steer_ts = float(state.get("last_steer_ts") or 0.0)
    if last_steer_ts <= 0.0 or (now - last_steer_ts) < STEER_COOLDOWN_SECONDS:
        return None

    tid = str(run["target_id"])
    rid = _run_id_from(run)
    t = store.get_target(tid)
    if t is None:
        return None
    program_id = str(t["program_id"])
    now_iso = _iso_from_ts(now)
    if _maybe_reset_unrecovered_on_progress(store, tid, program_id, rid, now_iso=now_iso, state=state):
        return None

    lines = [
        f"# Watchdog Escalation Handoff (run `{rid}`)",
        f"- Rotated after {unrecovered} consecutive unrecovered fixation steers (steer_count={steer_count}/{MAX_WATCHDOG_STEERS_PER_RUN}) with zero run-scoped candidates, non-WAF facts, or >=2 new 2xx endpoints.",
        "- Ruled-out / fixated surfaces to avoid repeating:",
    ]
    for item in list(state.get("steered_summary") or [])[-8:]:
        flow_part = f" (flow `{item['flow_id']}`)" if item.get("flow_id") else ""
        lines.append(
            f"  - [{item.get('trigger', 'fixation')}] `{item.get('host', '*')}` `{item.get('path_shape', '*')}`{flow_part}"
        )
    return "\n".join(lines)
