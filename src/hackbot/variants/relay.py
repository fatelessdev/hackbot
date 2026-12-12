"""Variant 08: Cross-Model Unanchored Relay (`var-08-relay`, docs/specs/variants/08-cross-model-unanchored-relay.md).

Directly targets `var-04-solo`'s empirically observed Hard-lab failure modes:
  1. Single-thread cognitive lock-in & premature `ruled_out` closures
  2. Model-family blind-spot complementarity
  3. Unused wall-clock budget after early self-stops

Architecture (zero Workstream chatter, zero concurrent state clobbering, SQLite state machine):
  - Step 0: Shared 0-token deterministic Stage 0 + conditional 0-RPS `site-repo/` pre-pass.
  - Wave 1 (`web_deep`, Model A): Unbroken CodeMode hunter using `WebScopeProxy` + single-source `hb` CLI.
  - Smart Adaptive Handoff (natural finish, stall-only rotation, or watchdog-fixation early rotation;
    wave-local clocks + active-candidate-only timestamps; never interrupts productive streaks).
  - Explicit `draining` -> `archived` -> `running` SQLite state machine (`relay_state` table + `runs.wave`):
    interrupts busy waves during `draining` and delays archival + next-wave launch until shutdown confirms.
  - Strict Unanchored Handoff (`<shared>/relay-handoff-w<N>.md`): verified SQLite ground truth ONLY;
    mechanically excludes prior-wave `ruled_out`/`gate`/`unknown` facts (also enforced in SQLite queries),
    moves Wave N scratch files outside `notes/web_deep/` into `<shared>/wave-archives/wave-<N>/`,
    rewrites `<shared>/primitives.md` to keep only `VERIFIED(flow_...)` lines, and resets `coverage.py`.
  - Wave 2+ (`web_deep`, Model B != Model A): Fresh cross-model hunter attacking remaining rungs with fresh eyes.
  - Detached fresh `final_gate` per candidate (`dispatch_fresh_final_gate`).
"""

from __future__ import annotations

import os
import re
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.config import DEFAULT_DROID_HARNESS, infer_model_family
from hackbot.core.paths import notes_path, safe_mkdir, safe_read_text, safe_write_text
from hackbot.core.util import (
    canonical_path_shape,
    parse_iso_ts,
    resolve_hunt_budget_minutes,
    safe_json_loads,
    utc_now_iso,
)
from hackbot.surfaces.web import coverage
from hackbot.surfaces.web.watchdog import FIXATION_STEER_TRIGGERS
from hackbot.variants.common import (
    load_dossier_brief_parts,
    start_step0_and_optional_decompile,
)

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_VERIFIED_PRIM_RE = re.compile(r"VERIFIED\(flow_[A-Za-z0-9_-]+\)")
_PRESERVE_NOTE_RE = re.compile(r"^(?:report|verdict)-.+\.md$", re.I)
_STATIC_EXTS = (
    ".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot",
)
_INACTIVE_CAND_STATUSES: frozenset[str] = frozenset({"closed", "unproved"})
_ERRORED_RUN_STATUSES: frozenset[str] = frozenset({"errored", "safety_refusal"})


def _now_iso(now_ts: float | None = None) -> str:
    if now_ts is None:
        return utc_now_iso()
    return datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ensure_relay_state(
    store: "HuntStore",
    target_id: str,
    *,
    now_ts: float | None = None,
) -> dict[str, Any]:
    row = store.get_relay_state(target_id)
    if row is None:
        row = store.upsert_relay_state(target_id, started_at=_now_iso(now_ts))
    return dict(row)


def reset_relay_state(cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> None:
    """Remove stale wave handoff files on preparation and reset SQLite `relay_state` for the new epoch."""
    del cfg
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)
    for handoff in shared.glob("relay-handoff-w*.md"):
        handoff.unlink(missing_ok=True)
    store.upsert_relay_state(
        target_id,
        started_at=utc_now_iso(),
        current_wave=0,
        wave_state="idle",
        active_run_id=None,
        wave_started_at=None,
        wave_budget_m=0.0,
        wrapup_sent_for_run=None,
        wrapup_sent_at=None,
        wrapup_trigger=None,
        draining_run_id=None,
        draining_reason=None,
    )


def wave_archive_dir(shared: Path, prev_wave: int) -> Path:
    """External archive directory outside `notes/web_deep/` so Wave N+1 has a clean desk."""
    return shared / "wave-archives" / f"wave-{int(prev_wave)}"


def resolve_wave_model(
    cfg: "HackbotConfig",
    wave: int,
    *,
    prev_model: tuple[str, str] | None = None,
) -> tuple[str, str]:
    """Return `(harness, model_id)` for `wave` (`1` or `2+`), enforcing cross-family diversity on Wave 2+."""
    if wave <= 1:
        w1 = getattr(cfg, "relay_wave1_model", None)
        return tuple(w1) if w1 else tuple(cfg.web_deep)

    explicit_w2 = os.environ.get("HACKBOT_RELAY_WAVE2", "").strip()
    configured_w2 = tuple(getattr(cfg, "relay_wave2_model", None) or cfg.web_deep)
    if explicit_w2:
        return configured_w2

    prev_id = prev_model[1] if prev_model else cfg.web_deep[1]
    prev_fam = infer_model_family(prev_id, fallback_to_id=True)
    if infer_model_family(configured_w2[1], fallback_to_id=True) != prev_fam:
        return configured_w2

    for cand in cfg.relay_fallback_models:
        if infer_model_family(cand[1], fallback_to_id=True) != prev_fam:
            return cand
    return configured_w2


def _elapsed_and_remaining_minutes(
    cfg: "HackbotConfig",
    started_at_iso: str,
    *,
    now_ts: float | None = None,
) -> tuple[float, float, float]:
    """Return `(elapsed_m, budget_m, remaining_m)` honoring live `<var_dir>/max-hunt-minutes` overrides."""
    budget_m = float(resolve_hunt_budget_minutes(cfg))
    now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    start_dt = parse_iso_ts(started_at_iso)
    elapsed_m = max(0.0, (now - start_dt.timestamp()) / 60.0) if start_dt else 0.0
    if budget_m <= 0:
        return round(elapsed_m, 2), 0.0, float("inf")
    remaining_m = max(0.0, budget_m - elapsed_m)
    return round(elapsed_m, 2), budget_m, round(remaining_m, 2)


def _wave_elapsed_minutes(
    wave_started_at: str,
    *,
    now_ts: float | None = None,
) -> float:
    """Return wave-local elapsed minutes since *wave_started_at*."""
    now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    start_dt = parse_iso_ts(wave_started_at)
    if start_dt is None:
        return 0.0
    return round(max(0.0, (now - start_dt.timestamp()) / 60.0), 2)


def _active_candidate_clock(
    store: "HuntStore",
    target_id: str,
    wave_started_at: str,
    *,
    now_ts: float | None = None,
) -> tuple[float, float | None]:
    """Return `(minutes_since_last_active_candidate, latest_active_candidate_ts)` for the active wave.

    Only non-dropped / non-closed candidates (`status NOT IN ('closed', 'unproved')`) filed on or after
    `wave_started_at` reset the stall timer.
    """
    now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    wave_dt = parse_iso_ts(wave_started_at)
    wave_start_ts = wave_dt.timestamp() if wave_dt is not None else now
    latest_ts: float | None = None
    for c in store.list_candidates(target_id):
        if str(c["status"] or "") in _INACTIVE_CAND_STATUSES:
            continue
        dt = parse_iso_ts(str(c["created_at"] or ""))
        if dt is None:
            continue
        ts = dt.timestamp()
        if ts < wave_start_ts:
            continue
        if latest_ts is None or ts > latest_ts:
            latest_ts = ts
    ref_ts = latest_ts if latest_ts is not None else wave_start_ts
    return max(0.0, (now - ref_ts) / 60.0), latest_ts


def _count_fixation_steers_since(
    orch: Any,
    store: "HuntStore",
    run_id: str,
    *,
    since_ts: float,
) -> int:
    """Count watchdog fixation steers emitted for *run_id* since *since_ts*."""
    state_count = 0
    wd_map = getattr(orch, "_web_watchdog_state", None)
    if isinstance(wd_map, dict):
        rstate = wd_map.get(run_id)
        if isinstance(rstate, dict):
            ts_list = rstate.get("fixation_steer_timestamps") or []
            state_count = sum(1 for t in ts_list if isinstance(t, (int, float)) and float(t) >= since_ts)

    event_count = 0
    ev_path = store.config.events_log_path
    if ev_path.is_file():
        try:
            for raw in ev_path.read_text(encoding="utf-8", errors="replace").splitlines():
                ev = safe_json_loads(raw, None)
                if not isinstance(ev, dict):
                    continue
                if ev.get("kind") != "hunter_steered" or str(ev.get("run_id") or "") != run_id:
                    continue
                if str(ev.get("trigger") or "") not in FIXATION_STEER_TRIGGERS:
                    continue
                dt = parse_iso_ts(str(ev.get("ts") or ""))
                if dt is not None and dt.timestamp() >= since_ts:
                    event_count += 1
        except OSError:
            pass
    return max(state_count, event_count)


def _send_wrapup_steer(orch: Any, run: Any, text: str) -> None:
    """Deliver relay wrap-up mid-turn via `steer` outbox action rather than queued `post`."""
    if hasattr(orch, "steer"):
        orch.steer(run, text)
    else:
        orch.outbox.append(("steer", str(run["run_id"]), text))


def _is_run_busy(orch: Any, run: Any) -> bool:
    """Return True if *run* still has a pending `end` outbox item or an active busy session."""
    if run is None:
        return False
    rid = str(run["run_id"])
    if any(item[0] == "end" and item[1] == rid for item in getattr(orch, "outbox", ())):
        return True
    if str(run["status"] or "") != "running":
        return False
    sessions = getattr(orch, "sessions", None)
    chat_id = str(run["chat_id"] or "")
    if isinstance(sessions, dict) and chat_id and chat_id in sessions:
        sess = sessions.get(chat_id)
        return bool(sess) and str(sess.get("status") or "") in ("running", "working")
    return False


def archive_wave_notes(
    cfg: "HackbotConfig",
    target_id: str,
    prev_wave: int,
    *,
    shared: Path | None = None,
) -> list[str]:
    """Move loose Wave N scratch files out of `notes/web_deep/` into `<shared>/wave-archives/wave-<N>/`
    while preserving `report-*.md`, `verdict-*.md`, and dotfiles (`.tmp/`) so pending `final_gate`
    reads never break and Wave N+1 sees zero prior scratch files in its working directory."""
    notes_dir = notes_path(cfg, target_id, "web_deep")
    try:
        notes_st = os.lstat(notes_dir)
    except OSError:
        return []
    if stat.S_ISLNK(notes_st.st_mode) or not stat.S_ISDIR(notes_st.st_mode):
        return []

    try:
        notes_real = notes_dir.resolve(strict=True)
        work_real = cfg.work_dir.resolve()
    except OSError:
        return []
    if not notes_real.is_relative_to(work_real):
        return []

    shared_explicit = shared is not None
    if shared is None:
        shared = notes_dir.parent.parent / "shared"

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        notes_fd = os.open(notes_real, dir_flags)
    except OSError:
        return []

    def _open_or_replace_child_dir(parent_fd: int, child_name: str) -> int | None:
        try:
            child_st = os.lstat(child_name, dir_fd=parent_fd)
        except FileNotFoundError:
            child_st = None
        except OSError:
            return None

        if child_st is not None and (stat.S_ISLNK(child_st.st_mode) or not stat.S_ISDIR(child_st.st_mode)):
            try:
                os.unlink(child_name, dir_fd=parent_fd)
            except OSError:
                return None

        try:
            os.mkdir(child_name, dir_fd=parent_fd)
        except FileExistsError:
            pass
        except OSError:
            return None

        try:
            return os.open(child_name, dir_flags, dir_fd=parent_fd)
        except OSError:
            return None

    shared_fd: int | None = None
    archives_root_fd: int | None = None
    archive_fd: int | None = None
    archive_real: Path | None = None
    moved: list[str] = []

    try:
        for entry in sorted(notes_real.iterdir()):
            name = entry.name
            if name.startswith(".") or _PRESERVE_NOTE_RE.match(name):
                continue

            if archive_fd is None or archive_real is None:
                try:
                    shared_st = os.lstat(shared)
                except FileNotFoundError:
                    try:
                        shared.mkdir(parents=True, exist_ok=True)
                        shared_st = os.lstat(shared)
                    except OSError:
                        return moved
                except OSError:
                    return moved

                if stat.S_ISLNK(shared_st.st_mode) or not stat.S_ISDIR(shared_st.st_mode):
                    return moved

                try:
                    shared_real = shared.resolve(strict=True)
                except OSError:
                    return moved
                if not shared_explicit and not shared_real.is_relative_to(work_real):
                    return moved

                try:
                    shared_fd = os.open(shared_real, dir_flags)
                except OSError:
                    return moved

                archives_root_fd = _open_or_replace_child_dir(shared_fd, "wave-archives")
                if archives_root_fd is None:
                    return moved

                wave_dir_name = f"wave-{int(prev_wave)}"
                archive_fd = _open_or_replace_child_dir(archives_root_fd, wave_dir_name)
                if archive_fd is None:
                    return moved

                archive_dir = wave_archive_dir(shared_real, prev_wave)
                try:
                    archive_real = archive_dir.resolve(strict=True)
                except OSError:
                    return moved

                if (
                    archive_real == shared_real
                    or archive_real.parent != shared_real / "wave-archives"
                    or not archive_real.is_relative_to(shared_real)
                ):
                    return moved

            dest = archive_real / name
            try:
                if dest.parent.resolve(strict=True) != archive_real:
                    continue
            except OSError:
                continue

            try:
                dest_st = os.lstat(name, dir_fd=archive_fd)
            except FileNotFoundError:
                dest_st = None
            except OSError:
                continue

            if dest_st is not None:
                if stat.S_ISLNK(dest_st.st_mode) or not stat.S_ISDIR(dest_st.st_mode):
                    try:
                        os.unlink(name, dir_fd=archive_fd)
                    except OSError:
                        continue
                else:
                    # fd-anchored, symlink-safe recursive delete of a real directory already lstat'ed via archive_fd
                    shutil.rmtree(name, dir_fd=archive_fd)

            if not dest.resolve(strict=False).is_relative_to(archive_real):
                continue

            os.rename(name, name, src_dir_fd=notes_fd, dst_dir_fd=archive_fd)
            moved.append(name)
        return moved
    finally:
        if archive_fd is not None:
            os.close(archive_fd)
        if archives_root_fd is not None:
            os.close(archives_root_fd)
        if shared_fd is not None:
            os.close(shared_fd)
        os.close(notes_fd)


def sanitize_and_archive_primitives(shared: Path, prev_wave: int) -> list[str]:
    """Archive raw `<shared>/primitives.md` to `<shared>/wave-archives/wave-<N>/primitives.md`
    and rewrite `<shared>/primitives.md` on disk keeping ONLY lines matching `VERIFIED(flow_...)`."""
    prim_file = shared / "primitives.md"
    if not prim_file.is_symlink() and not prim_file.is_file():
        return []
    raw_text = safe_read_text(shared, prim_file, encoding="utf-8", errors="replace")
    archive_dir = wave_archive_dir(shared, prev_wave)
    safe_write_text(shared, archive_dir / "primitives.md", raw_text, encoding="utf-8")

    verified_lines: list[str] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if _VERIFIED_PRIM_RE.search(line):
            verified_lines.append(line if line.startswith("-") else f"- {line}")

    safe_write_text(
        shared,
        prim_file,
        ("\n".join(verified_lines) + "\n") if verified_lines else "",
        encoding="utf-8",
    )
    return verified_lines


def compile_unanchored_handoff(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    *,
    wave: int,
    remaining_m: float,
    budget_m: float,
    verified_primitives: list[str] | None = None,
) -> Path:
    """Build `<shared>/relay-handoff-w{wave}.md` containing ONLY verified SQLite ground truth.

    HARD INVARIANT: Never reads or emits `facts` rows (`ruled_out`, `gate`, `unknown`) or prior
    wave transcripts/prose so Wave 2+ cannot inherit prior wave false closures or tunnel vision.
    """
    del cfg
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)  # host-owned root; hunter-writable symlinks can only exist beneath it
    out_path = shared / f"relay-handoff-w{wave}.md"

    static_clauses = " AND ".join("LOWER(path_shape) NOT LIKE ?" for _ in _STATIC_EXTS)
    static_params = tuple(f"%{ext}" for ext in _STATIC_EXTS)
    endpoint_rows = store.conn.execute(
        f"""
        SELECT host, method, path_shape, status, MIN(flow_id) AS sample_flow, COUNT(*) AS hits
        FROM observations
        WHERE target_id = ? AND {static_clauses}
        GROUP BY host, method, path_shape, status
        ORDER BY
            CASE WHEN status BETWEEN 200 AND 299 THEN 0
                 WHEN status BETWEEN 300 AND 399 THEN 1
                 WHEN status >= 500 THEN 2
                 ELSE 3 END,
            hits DESC
        LIMIT 80
        """,
        (target_id, *static_params),
    ).fetchall()
    host_rows = store.conn.execute(
        "SELECT DISTINCT host FROM observations WHERE target_id = ? AND host != '' ORDER BY host",
        (target_id,),
    ).fetchall()
    hosts: list[str] = [str(r["host"]) for r in host_rows]
    endpoints: list[str] = [
        f"- `{r['method']} https://{r['host']}{r['path_shape']}` -> `{r['status']}` "
        f"(hits={r['hits']}, sample `{r['sample_flow']}`)"
        for r in endpoint_rows
    ]

    sess_rows = [
        r
        for r in store.list_sessions(target_id)
        if not str(r["actor_profile"]).lower().startswith("auth_")
    ]
    sessions_lines = [f"- `{r['actor_profile']}` (status={r['status']})" for r in sess_rows]

    program_id = str(store.get_target(target_id)["program_id"])  # actor_objects are program-scoped (PR #65)
    actor_cnt_row = store.conn.execute(
        "SELECT COUNT(DISTINCT actor) AS n FROM actor_objects WHERE program_id = ?",
        (program_id,),
    ).fetchone()
    actor_cnt = max(1, int(actor_cnt_row["n"] or 1)) if actor_cnt_row else 1
    per_actor_quota = max(2, 40 // actor_cnt)
    obj_rows = store.conn.execute(
        """
        SELECT actor, entity_type, field_name, value
        FROM (
            SELECT actor, entity_type, field_name, value,
                   ROW_NUMBER() OVER (PARTITION BY actor ORDER BY entity_type, field_name, value) AS rn
            FROM actor_objects
            WHERE program_id = ?
        )
        WHERE rn <= ?
        ORDER BY rn, actor, entity_type, field_name, value
        LIMIT 40
        """,
        (program_id, per_actor_quota),
    ).fetchall()
    obj_lines = [
        f"- `{r['actor']}` · `{r['entity_type']}`.`{r['field_name']}` = `{r['value']}`"
        for r in obj_rows
    ]

    cands = store.list_candidates(target_id)
    cand_lines: list[str] = []
    for c in cands:
        cid_num = int(c["cand_id"])
        locs = safe_json_loads(c["locations_json"], [])
        loc_str = ", ".join(str(x) for x in locs[:4]) if isinstance(locs, list) else ""
        verdicts = store.list_verdicts(cid_num)
        proof_flows: list[str] = []
        fg_feedback = ""
        for v in verdicts:
            pa = safe_json_loads(v["proof_artifacts_json"], {})
            if isinstance(pa, dict):
                for fid in pa.get("proof_flows") or []:
                    s = str(fid).strip()
                    if s and s not in proof_flows:
                        proof_flows.append(s)
            if str(c["status"]) in ("held", "unproved") and (
                str(v["role"] or "") == "final_gate" or not fg_feedback
            ):
                if v["reason"]:
                    fg_feedback = " ".join(str(v["reason"]).split())[:150]
        if str(c["status"]) == "held" and not fg_feedback:
            rep_row = store.conn.execute(
                "SELECT hold_reason FROM reports WHERE cand_id=? AND hold_reason IS NOT NULL ORDER BY report_id DESC LIMIT 1",
                (cid_num,),
            ).fetchone()
            if rep_row is not None and rep_row["hold_reason"]:
                fg_feedback = " ".join(str(rep_row["hold_reason"]).split())[:150]
        pf_str = f" | proof_flows: {', '.join(proof_flows[:3])}" if proof_flows else ""
        gap_str = f" | missing/gate note: {fg_feedback}" if (str(c["status"]) in ("held", "unproved") and fg_feedback) else ""
        cand_lines.append(
            f"- **Candidate #{cid_num}** [{c['status']}]: {c['title']}"
            + (f" ({loc_str})" if loc_str else "")
            + pf_str
            + gap_str
        )

    # Observed shapes, high-signal / new_links deltas, unprobed routes/forms, and OOB callbacks (zero facts/prose)
    observed_shapes: set[str] = {
        str(r["path_shape"] or "/")
        for r in store.conn.execute(
            "SELECT DISTINCT path_shape FROM observations WHERE target_id = ?",
            (target_id,),
        ).fetchall()
    }
    discovered_links: list[tuple[str, str]] = []
    seen_disc: set[str] = set()
    high_signal_lines: list[str] = []
    for obs in store.conn.execute(
        """
        SELECT flow_id, actor_profile, method, path_shape, entities_json
        FROM observations
        WHERE target_id = ?
          AND (entities_json LIKE '%"signals"%' OR entities_json LIKE '%"delta"%')
        ORDER BY ts DESC
        LIMIT 150
        """,
        (target_id,),
    ).fetchall():
        ent = safe_json_loads(obs["entities_json"], {})
        if not isinstance(ent, dict):
            continue
        sigs = [
            str(s)
            for s in (ent.get("signals") or [])
            if str(s) and not str(s).startswith(("SAME_BODY_AS_OWNER:", "COOKIE_MISSING_FLAGS:"))
        ]
        delta = ent.get("delta") if isinstance(ent.get("delta"), dict) else {}
        new_links = [str(lnk).strip() for lnk in (delta.get("new_links") or []) if str(lnk).strip()]
        for lnk in new_links:
            shp = canonical_path_shape(lnk)
            if shp and shp != "/" and not any(shp.lower().endswith(ext) for ext in _STATIC_EXTS):
                if shp not in observed_shapes and shp not in seen_disc:
                    seen_disc.add(shp)
                    discovered_links.append((shp, f"`GET {shp}` (unlocked via `{obs['flow_id']}`)"))
        if (sigs or new_links) and len(high_signal_lines) < 12:
            bits: list[str] = []
            if sigs:
                bits.append("signals=" + ",".join(sigs[:3]))
            if new_links:
                bits.append("new_links=" + ",".join(new_links[:3]))
            high_signal_lines.append(
                f"- `{obs['flow_id']}` `{obs['method']} {obs['path_shape']}` ({obs['actor_profile']}): {'; '.join(bits)}"
            )

    from hackbot.surfaces.web import html_forms

    unprobed_routes: list[str] = [item[1] for item in discovered_links[:10]]
    forms_list = html_forms.read_forms_artifact(shared) if shared.is_dir() else []
    for frm in forms_list:
        ap = canonical_path_shape(str(frm.get("action_path") or frm.get("action") or "/"))
        fm = str(frm.get("method") or "GET").upper()
        if not ap or ap == "/" or any(ap.lower().endswith(ext) for ext in _STATIC_EXTS):
            continue
        if ap not in observed_shapes and ap not in seen_disc:
            seen_disc.add(ap)
            fnames = [str(f.get("name") or "") for f in (frm.get("fields") or []) if isinstance(f, dict) and f.get("name")]
            fprev = f" fields={','.join(fnames[:4])}" if fnames else ""
            unprobed_routes.append(f"`{fm} {ap}` (form{fprev})")
    for rt in store.read_twin_sidecar(program_id, "routes"):
        shp = canonical_path_shape(str(rt))
        if not shp or shp == "/" or any(shp.lower().endswith(ext) for ext in _STATIC_EXTS):
            continue
        if shp not in observed_shapes and shp not in seen_disc:
            seen_disc.add(shp)
            unprobed_routes.append(f"`{shp}` (discovered route)")

    probes_by_id = {str(pr["probe_id"]): pr for pr in store.list_oob_probes(target_id)}
    oob_lines: list[str] = []
    for hit in store.list_oob_hits(target_id=target_id):
        if "source_status" in hit.keys() and str(hit["source_status"] or "") == "false_positive":
            continue
        pid = str(hit["probe_id"] or "")
        pr = probes_by_id.get(pid)
        lbl = str(pr["label"] or "") if (pr is not None and "label" in pr.keys()) else ""
        chost = str(pr["canary_host"] or "") if pr is not None else ""
        oob_lines.append(
            f"- `{hit['hit_id']}` ({hit['protocol']} from {hit['remote_ip']})"
            + (f" label=`{lbl}`" if lbl else "")
            + (f" canary=`{chost}`" if chost else "")
        )
        if len(oob_lines) >= 10:
            break

    if verified_primitives is not None:
        prim_lines = list(verified_primitives)
    else:
        prim_file = shared / "primitives.md"
        prim_lines = []
        if prim_file.is_symlink() or prim_file.is_file():
            for raw_line in safe_read_text(shared, prim_file, encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if _VERIFIED_PRIM_RE.search(line):
                    prim_lines.append(line if line.startswith("-") else f"- {line}")

    budget_str = (
        f"{remaining_m:.1f}m remaining of {budget_m:.0f}m total"
        if budget_m > 0 and remaining_m != float("inf")
        else "unlimited"
    )
    lines: list[str] = [
        f"# Variant 08 — Unanchored Relay Handoff (Wave {wave})",
        "",
        f"- **Budget:** {budget_str}",
        f"- **Observed In-Scope Hosts:** {', '.join(hosts) if hosts else 'see surface-dossier.md'}",
        "- **Fresh-Eyes Protocol:** Prior wave narrative, transcripts, and `ruled_out` guesses were **deliberately stripped**. "
        "Treat every endpoint, auth boundary, state transition, and previously unexploited seam as UNVERIFIED until you test it yourself directly on the wire.",
        "",
        "## 1. Already-Filed Candidates (Do NOT Duplicate; Build Next Rungs / Chains On Top)",
        *(cand_lines or ["- None filed yet."]),
        "",
        "## 2. Verified Primitives (`VERIFIED(flow_id)` Only)",
        *(prim_lines[:25] or ["- None recorded yet."]),
        "",
        "## 3. Registered Named Actor Sessions",
        *(sessions_lines or ["- None registered yet (`hb session list` to verify)."]),
        "",
        "## 4. Harvested `actor_objects` (Sample)",
        *(obj_lines or ["- None harvested yet (`hb obj list`)."]),
        "",
        "## 5. Observed Endpoints (Sample Wire Map)",
        *(endpoints[:40] or ["- None observed yet."]),
        "",
        "## 6. Unprobed Discovered Routes & HTML Forms (0 Observations)",
        *(unprobed_routes[:15] or ["- None detected in sidecars/forms/delta links."]),
        "",
        "## 7. High-Signal & Newly Unlocked Delta Flows",
        *(high_signal_lines[:12] or ["- None recorded yet."]),
        "",
        "## 8. Verified OOB Callbacks",
        *(oob_lines[:10] or ["- None recorded yet (`hb oob list`)."]),
        "",
    ]
    if len(lines) > 260:
        lines = lines[:259] + ["- *(truncated; query `hb obs list` / `hb evidence-index` for more)*"]
    return safe_write_text(shared, out_path, "\n".join(lines) + "\n", encoding="utf-8")


def _prepare_next_wave_handoff(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    shared: Path,
    *,
    prev_wave: int,
    next_wave: int,
    remaining_m: float,
    budget_m: float,
) -> Path:
    """Archive prior wave notes & raw primitives outside `notes/web_deep/`, rewrite `primitives.md`,
    refresh `evidence-index.json` + `surface-dossier.md`, compile the unanchored handoff markdown,
    and reset Stop #1 coverage state."""
    from hackbot.surfaces.web import html_forms
    from hackbot.surfaces.web.driver import compile_surface_dossier
    from hackbot.surfaces.web.evidence_index import merge_evidence_index

    verified_prims = sanitize_and_archive_primitives(shared, prev_wave)
    t = store.get_target(target_id)
    if t is not None:
        obs_routes = [
            str(r["path_shape"])
            for r in store.conn.execute(
                "SELECT DISTINCT path_shape FROM observations WHERE target_id=? AND status BETWEEN 200 AND 399 ORDER BY path_shape LIMIT 200",
                (target_id,),
            ).fetchall()
            if str(r["path_shape"] or "") and not any(str(r["path_shape"]).lower().endswith(ext) for ext in _STATIC_EXTS)
        ]
        if obs_routes:
            store.merge_twin_sidecar(str(t["program_id"]), "routes", obs_routes)
        forms_now = html_forms.read_forms_artifact(shared) if shared.is_dir() else []
        idx_path = shared / "evidence-index.json"
        if shared.is_dir():
            merge_evidence_index(
                idx_path,
                {
                    "target_id": target_id,
                    "routes": store.read_twin_sidecar(str(t["program_id"]), "routes")[:200],
                    "forms_count": len(forms_now),
                    "forms_preview": [
                        {
                            "action_path": str(f.get("action_path") or "/"),
                            "method": str(f.get("method") or "GET"),
                            "fields": [str(fld.get("name") or "") for fld in (f.get("fields") or []) if isinstance(fld, dict) and fld.get("name")][:12],
                            "csrf_fields": list(f.get("csrf_fields") or [])[:6],
                        }
                        for f in forms_now[:25]
                    ],
                    "wave_refreshed": next_wave,
                },
                root=shared,
            )
        compile_surface_dossier(store, target_id, shared)
    out = compile_unanchored_handoff(
        store,
        cfg,
        target_id,
        wave=next_wave,
        remaining_m=remaining_m,
        budget_m=budget_m,
        verified_primitives=verified_prims,
    )
    archive_wave_notes(cfg, target_id, prev_wave, shared=shared)
    return out


def _previous_wave_model(store: "HuntStore", target_id: str, prev_wave: int) -> tuple[str, str] | None:
    if prev_wave < 1:
        return None
    t = store.get_target(target_id)
    hunt_epoch = int(t["hunt_epoch"]) if (t is not None and t["hunt_epoch"] is not None) else 1
    row = store.conn.execute(
        "SELECT harness, model_id FROM runs WHERE target_id=? AND role='web_deep' AND wave=? AND hunt_epoch=? ORDER BY started_at DESC LIMIT 1",
        (target_id, int(prev_wave), hunt_epoch),
    ).fetchone()
    if row is None:
        return None
    return (str(row["harness"] or DEFAULT_DROID_HARNESS), str(row["model_id"] or ""))


def _latest_wave_run(store: "HuntStore", target_id: str, wave: int, active_run_id: str | None) -> Any:
    if active_run_id:
        r = store.get_run(active_run_id)
        if r is not None:
            return r
    t = store.get_target(target_id)
    hunt_epoch = int(t["hunt_epoch"]) if (t is not None and t["hunt_epoch"] is not None) else 1
    return store.conn.execute(
        "SELECT * FROM runs WHERE target_id=? AND role='web_deep' AND wave=? AND hunt_epoch=? ORDER BY started_at DESC LIMIT 1",
        (target_id, int(wave), hunt_epoch),
    ).fetchone()


def _launch_wave(
    orch: Any,
    target_id: str,
    shared: Path,
    wave: int,
    *,
    handoff_reason: str = "initial",
    remaining_m: float = 0.0,
    budget_m: float = 0.0,
    already_archived: bool = False,
    now_ts: float | None = None,
) -> Any:
    store: HuntStore = orch.store
    prev_model = _previous_wave_model(store, target_id, wave - 1)
    wave_model = resolve_wave_model(orch.cfg, wave, prev_model=prev_model)

    if wave >= 2 and not already_archived:
        _prepare_next_wave_handoff(
            store,
            orch.cfg,
            target_id,
            shared,
            prev_wave=wave - 1,
            next_wave=wave,
            remaining_m=remaining_m,
            budget_m=budget_m,
        )
        store.upsert_relay_state(
            target_id,
            wave_state="archived",
            draining_run_id=None,
            draining_reason=None,
            wrapup_sent_for_run=None,
            wrapup_sent_at=None,
            wrapup_trigger=None,
        )
        store.append_event(
            "relay_wave_archived",
            {"target_id": target_id, "wave": wave - 1, "next_wave": wave, "reason": handoff_reason},
        )

    wave_budget = remaining_m if (budget_m > 0 and remaining_m != float("inf")) else budget_m
    run = orch.new_run(target_id, "web_deep", model_override=wave_model, wave=wave)
    wave_started = _now_iso(now_ts) if now_ts is not None else str(run["started_at"] or utc_now_iso())
    if now_ts is not None:
        store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (wave_started, str(run["run_id"])))
        store.conn.commit()
    store.upsert_relay_state(
        target_id,
        current_wave=wave,
        wave_state="running",
        active_run_id=str(run["run_id"]),
        wave_started_at=wave_started,
        wave_budget_m=float(wave_budget or 0.0),
        wrapup_sent_for_run=None,
        wrapup_sent_at=None,
        wrapup_trigger=None,
        draining_run_id=None,
        draining_reason=None,
    )
    store.append_event(
        "relay_wave_started",
        {
            "target_id": target_id,
            "wave": wave,
            "run_id": str(run["run_id"]),
            "model_id": str(run["model_id"]),
            "reason": handoff_reason,
            "wave_budget_m": round(float(wave_budget or 0.0), 2),
        },
    )
    return run


def start_relay_target(orch: Any, target_id: str) -> None:
    """Variant 08 startup: 0-token Step 0 + conditional 0-RPS `site-repo/` -> Wave 1 `web_deep`."""
    t = orch.store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    launched_broad = start_step0_and_optional_decompile(orch, target_id, variant_name="var-08-relay")
    state = _ensure_relay_state(orch.store, target_id)
    if launched_broad:
        return
    _elapsed_m, budget_m, remaining_m = _elapsed_and_remaining_minutes(orch.cfg, str(state["started_at"] or ""))
    _launch_wave(
        orch,
        target_id,
        shared,
        wave=1,
        handoff_reason="initial",
        remaining_m=remaining_m,
        budget_m=budget_m,
    )


def build_relay_first_message(
    cfg: "HackbotConfig",
    store: "HuntStore",
    *,
    run: Any,
    target: Any,
    base_text: str,
) -> str | None:
    """Variant 08 opening brief: conditional offline `web_broad`, Wave 1 hunter, or Wave 2+ unanchored relay hunter."""
    role = str(run["role"])
    if role == "web_broad":
        from hackbot.surfaces.web.site_repo import build_decompile_first_message

        return build_decompile_first_message(cfg, store, run=run, target=target, base_text=base_text)
    if role != "web_deep":
        return None

    shared = Path(str(target["shared_folder"])) if target["shared_folder"] else (cfg.work_dir / str(target["target_id"]) / "shared")
    wave = int(run["wave"] or 0)
    if wave <= 0:
        state = store.get_relay_state(str(target["target_id"]))
        wave = int(state["current_wave"] or 1) if state is not None else 1

    dossier_line, snippet, targets_snippet, dossier = load_dossier_brief_parts(shared)

    if wave <= 1:
        extra = (
            "\n\n---\n"
            "## Variant 08 — Cross-Model Unanchored Relay (Wave 1 Brief)\n"
            f"{dossier_line}"
            "- Drive discovery, multi-actor verification, and negative-control proof directly with `curl`/`python3`/`agent-browser` "
            "(`HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE`/`HB_PROXY_URL` are auto-exported) and `hb` CLI tools (`hb status`, `hb req`, `hb crawl`, `hb probe`, `hb session import`, `hb evidence-index`, `hb sweep`, `hb race`, `hb oob`, `hb jwt`, `hb cvss`, `hb report lint`).\n"
            "- **File each proved bug immediately** via `hb candidate add` + `hb verdict <N> <notes>/verdict-<N>.md --report <notes>/report-<slug>.md` "
            "and record verified primitives (`VERIFIED(flow_id)`) in `primitives.md` before moving to the next seam.\n\n"
            f"{snippet}{targets_snippet}\n"
        )
        return base_text + extra

    handoff_file = shared / f"relay-handoff-w{wave}.md"
    handoff_snippet = (
        handoff_file.read_text(encoding="utf-8", errors="replace")[:6500]
        if handoff_file.is_file()
        else ""
    )
    extra = (
        "\n\n---\n"
        f"## Variant 08 — Cross-Model Unanchored Relay (Wave {wave} Fresh-Eyes Brief)\n"
        f"- You are **Wave {wave}**, a fresh cross-model hunter taking over with **zero anchoring** from earlier waves.\n"
        f"- Read `{handoff_file}` and `{dossier}` first. Prior wave prose, transcripts, and `ruled_out` guesses were **deliberately omitted** so you do not inherit wrong assumptions.\n"
        "- Do **NOT** re-file already-proved candidates listed in the handoff. Instead:\n"
        "  1. Re-examine any partially explored mechanism, before/after state read, multi-step business workflow, or cross-actor privilege seam with fresh eyes.\n"
        "  2. Never assume an endpoint or bug class is safe just because it returned `403`/`200` earlier — verify directly from wire evidence.\n"
        "  3. Build chains on top of verified primitives (`primitives.md`) and already-proved findings to unlock higher-impact vulnerabilities.\n"
        "- **File each new proved bug immediately** via `hb candidate add` + `hb verdict <N> <notes>/verdict-<N>.md --report <notes>/report-<slug>.md`.\n\n"
        f"{handoff_snippet}\n\n"
        f"### Surface Dossier Reference\n{snippet}{targets_snippet}\n"
    )
    return base_text + extra


def _pause_errored_wave(orch: Any, store: "HuntStore", target_id: str, wave: int, run: Any) -> None:
    rid = str(run["run_id"])
    status = str(run["status"])
    reason = f"relay wave {wave} ({rid}) ended with status={status}"
    store.upsert_relay_state(target_id, wave_state="paused")
    store.append_event(
        "relay_wave_errored",
        {"target_id": target_id, "wave": wave, "run_id": rid, "status": status},
    )
    if hasattr(orch, "_pause"):
        orch._pause(target_id, reason)
    else:
        store.set_target_status(target_id, "paused")
        store.append_event("target_paused", {"target_id": target_id, "why": reason})


def dispatch_relay_target(
    orch: Any,
    target_id: str,
    *,
    now_ts: float | None = None,
) -> None:
    """Variant 08 dispatch: conditional `web_broad` -> Wave 1 (`Model A`) -> draining -> archived -> Wave 2+ (`Model B`) -> fresh `final_gate`."""
    store: HuntStore = orch.store
    cfg = orch.cfg
    t = store.get_target(target_id)
    if t is None:
        return
    shared = Path(str(t["shared_folder"])) if t["shared_folder"] else (cfg.work_dir / target_id / "shared")
    state = _ensure_relay_state(store, target_id, now_ts=now_ts)

    from hackbot.surfaces.web.pipeline import advance_web_verification

    analyst_live = store.live_run(target_id, "web_broad")
    if analyst_live is not None:
        advance_web_verification(orch, target_id, producers_done=False, label="relay")
        return

    max_waves = max(1, int(getattr(cfg, "relay_max_waves", 2)))
    min_w2_m = float(getattr(cfg, "relay_min_wave2_minutes", 12.0))
    soft_share = float(getattr(cfg, "relay_wave1_soft_share", 0.60))
    hard_share = float(getattr(cfg, "relay_wave1_hard_share", 0.68))
    stall_window_m = float(getattr(cfg, "relay_stall_window_minutes", 20.0))
    fixation_thresh = max(1, int(getattr(cfg, "relay_fixation_steer_threshold", 2)))
    wrapup_grace_m = float(getattr(cfg, "relay_wrapup_grace_minutes", 5.0))

    now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    _target_elapsed_m, budget_m, remaining_m = _elapsed_and_remaining_minutes(
        cfg, str(state["started_at"] or ""), now_ts=now
    )

    deep_live = store.live_run(target_id, "web_deep")
    current_wave = int(state["current_wave"] or 0)
    wave_state = str(state["wave_state"] or "idle")

    # 1. Explicit draining state: wait for interrupted wave to stop being busy before archiving & launching next wave.
    if wave_state == "draining":
        drid = str(state.get("draining_run_id") or "")
        drun = store.get_run(drid) if drid else None
        if _is_run_busy(orch, drun):
            return
        if drun is not None and str(drun["status"]) == "running":
            store.update_run_status(drid, "done", ended=True)
        next_wave = current_wave + 1
        drain_reason = str(state.get("draining_reason") or "stall_rotation")
        _prepare_next_wave_handoff(
            store,
            cfg,
            target_id,
            shared,
            prev_wave=current_wave,
            next_wave=next_wave,
            remaining_m=remaining_m,
            budget_m=budget_m,
        )
        store.upsert_relay_state(
            target_id,
            wave_state="archived",
            draining_run_id=None,
            draining_reason=drain_reason,
            wrapup_sent_for_run=None,
            wrapup_sent_at=None,
            wrapup_trigger=None,
        )
        store.append_event(
            "relay_wave_archived",
            {"target_id": target_id, "wave": current_wave, "next_wave": next_wave, "reason": drain_reason},
        )
        _launch_wave(
            orch,
            target_id,
            shared,
            wave=next_wave,
            handoff_reason=drain_reason,
            remaining_m=remaining_m,
            budget_m=budget_m,
            already_archived=True,
            now_ts=now,
        )
        return

    # 2. Crash-recovery from archived state (archival finished right before restart, next wave not yet launched).
    if wave_state == "archived" and deep_live is None and current_wave < max_waves:
        _launch_wave(
            orch,
            target_id,
            shared,
            wave=current_wave + 1,
            handoff_reason=str(state.get("draining_reason") or "archived_resume"),
            remaining_m=remaining_m,
            budget_m=budget_m,
            already_archived=True,
            now_ts=now,
        )
        return

    # 3. Initial Wave 1 launch after web_broad completes.
    if deep_live is None and current_wave == 0:
        _launch_wave(
            orch,
            target_id,
            shared,
            wave=1,
            handoff_reason="post_web_broad",
            remaining_m=remaining_m,
            budget_m=budget_m,
            now_ts=now,
        )
        advance_web_verification(orch, target_id, producers_done=False, label="relay")
        return

    # 4. Active wave monitoring: wave-local clock, active-candidate-only stall tracking, watchdog fixation escalation.
    if deep_live is not None and current_wave < max_waves and (budget_m <= 0 or remaining_m >= min_w2_m):
        rid = str(deep_live["run_id"])
        if state.get("active_run_id") != rid:
            state = dict(store.upsert_relay_state(target_id, active_run_id=rid, wave_state="running"))

        wave_started_at = str(state.get("wave_started_at") or deep_live["started_at"] or "")
        wave_elapsed_m = _wave_elapsed_minutes(wave_started_at, now_ts=now)
        wave_budget_m = float(state.get("wave_budget_m") or 0.0)
        if wave_budget_m <= 0 and budget_m > 0:
            wave_budget_m = budget_m

        since_cand_m, latest_active_ts = _active_candidate_clock(
            store, target_id, wave_started_at, now_ts=now
        )

        # Reset wrapup_sent_for_run whenever the active wave files a new non-dropped candidate after wrap-up.
        wrapup_rid = state.get("wrapup_sent_for_run")
        wrapup_at_iso = str(state.get("wrapup_sent_at") or "")
        wrapup_dt = parse_iso_ts(wrapup_at_iso) if wrapup_at_iso else None
        if wrapup_rid == rid and latest_active_ts is not None:
            if wrapup_dt is None or latest_active_ts > wrapup_dt.timestamp():
                state = dict(
                    store.upsert_relay_state(
                        target_id,
                        wrapup_sent_for_run=None,
                        wrapup_sent_at=None,
                        wrapup_trigger=None,
                    )
                )
                wrapup_rid = None
                wrapup_dt = None

        is_stalled = since_cand_m >= stall_window_m
        wave_start_dt = parse_iso_ts(wave_started_at)
        steer_since_ts = latest_active_ts if latest_active_ts is not None else (wave_start_dt.timestamp() if wave_start_dt else 0.0)
        fixation_steers = _count_fixation_steers_since(orch, store, rid, since_ts=steer_since_ts)

        # Check hard rotation -> enter `draining` state (interrupt Wave N; archive & launch Wave N+1 on next tick once stopped).
        if wrapup_rid == rid:
            wrapup_trigger = str(state.get("wrapup_trigger") or "stall_timer")
            should_drain = False
            drain_reason = "stall_rotation"
            if wrapup_trigger == "watchdog_fixation":
                drain_reason = "watchdog_fixation_rotation"
                if wrapup_dt is not None and (now - wrapup_dt.timestamp()) / 60.0 >= wrapup_grace_m:
                    should_drain = True
            elif is_stalled and wave_budget_m > 0 and wave_elapsed_m >= wave_budget_m * hard_share:
                should_drain = True

            if should_drain:
                store.upsert_relay_state(
                    target_id,
                    wave_state="draining",
                    draining_run_id=rid,
                    draining_reason=drain_reason,
                )
                orch.outbox.append(("end", rid, ""))
                store.append_event(
                    "relay_wave_draining",
                    {
                        "target_id": target_id,
                        "wave": current_wave,
                        "run_id": rid,
                        "reason": drain_reason,
                        "wave_elapsed_m": wave_elapsed_m,
                    },
                )
                return

        # Check early wrap-up steer triggered by repeated watchdog fixation steers with 0 new active candidates.
        if wrapup_rid != rid and fixation_steers >= fixation_thresh:
            store.upsert_relay_state(
                target_id,
                wrapup_sent_for_run=rid,
                wrapup_sent_at=_now_iso(now),
                wrapup_trigger="watchdog_fixation",
            )
            _send_wrapup_steer(
                orch,
                deep_live,
                f"[Relay Checkpoint] Watchdog issued {fixation_steers} fixation steers with 0 new active candidates "
                f"(wave elapsed {wave_elapsed_m:.1f}m, {remaining_m:.0f}m remaining). File any verified finding or "
                f"primitive (`primitives.md`) now and wrap up cleanly so a fresh cross-model Wave {current_wave + 1} "
                f"hunter can take over.",
            )
            store.append_event(
                "relay_wrapup_nudge",
                {
                    "target_id": target_id,
                    "wave": current_wave,
                    "run_id": rid,
                    "wave_elapsed_m": wave_elapsed_m,
                    "trigger": "watchdog_fixation",
                    "fixation_steers": fixation_steers,
                },
            )
            advance_web_verification(orch, target_id, producers_done=False, label="relay")
            return

        # Check timer-based soft wrap-up steer (wave-local elapsed >= wave_budget_m * soft_share AND stalled).
        if (
            wrapup_rid != rid
            and is_stalled
            and wave_budget_m > 0
            and wave_elapsed_m >= wave_budget_m * soft_share
        ):
            store.upsert_relay_state(
                target_id,
                wrapup_sent_for_run=rid,
                wrapup_sent_at=_now_iso(now),
                wrapup_trigger="stall_timer",
            )
            _send_wrapup_steer(
                orch,
                deep_live,
                f"[Relay Checkpoint] Wave {current_wave} elapsed {wave_elapsed_m:.1f}m / {wave_budget_m:.0f}m "
                f"with no new active candidate in {since_cand_m:.0f}m. File any verified finding or primitive "
                f"(`primitives.md`) now and wrap up cleanly so a fresh cross-model Wave {current_wave + 1} hunter "
                f"can take over with the remaining {remaining_m:.0f}m.",
            )
            store.append_event(
                "relay_wrapup_nudge",
                {
                    "target_id": target_id,
                    "wave": current_wave,
                    "run_id": rid,
                    "wave_elapsed_m": wave_elapsed_m,
                    "trigger": "stall_timer",
                },
            )
            return

    # 5. Wave ended (no live web_deep run): handle errored waves explicitly, or advance cleanly on `done`.
    if deep_live is None and current_wave >= 1:
        last_wave_run = _latest_wave_run(store, target_id, current_wave, state.get("active_run_id"))
        if last_wave_run is not None and str(last_wave_run["status"] or "") in _ERRORED_RUN_STATUSES:
            if str(t["status"] or "") != "paused":
                _pause_errored_wave(orch, store, target_id, current_wave, last_wave_run)
            return

        can_start_next = (
            last_wave_run is not None
            and str(last_wave_run["status"] or "") == "done"
            and current_wave < max_waves
            and (budget_m <= 0 or remaining_m >= min_w2_m)
        )
        if can_start_next:
            _launch_wave(
                orch,
                target_id,
                shared,
                wave=current_wave + 1,
                handoff_reason="wave_completed",
                remaining_m=remaining_m,
                budget_m=budget_m,
                now_ts=now,
            )
            advance_web_verification(orch, target_id, producers_done=False, label="relay")
            return

    hunt_epoch = int(t["hunt_epoch"]) if t["hunt_epoch"] is not None else 1
    runs = store.list_runs(target_id=target_id, hunt_epoch=hunt_epoch)
    has_done_deep = any(r["role"] == "web_deep" and str(r["status"]) == "done" for r in runs)
    waves_exhausted = current_wave >= max_waves or (budget_m > 0 and remaining_m < min_w2_m)
    if analyst_live is None and deep_live is None and not has_done_deep and waves_exhausted:
        why = f"all {current_wave} relay web_deep wave(s) errored without finishing; pausing target"
        if hasattr(orch, "_pause"):
            orch._pause(target_id, why)
        else:
            store.set_target_status(target_id, "paused")
            store.append_event("target_paused", {"target_id": target_id, "why": why})
        return
    producers_done = (
        analyst_live is None
        and deep_live is None
        and wave_state not in ("draining", "archived", "paused")
        and has_done_deep
        and waves_exhausted
    )
    if advance_web_verification(
        orch,
        target_id,
        producers_done=producers_done,
        label="relay",
        meta={"variant": "var-08-relay", "waves_completed": current_wave},
    ):
        store.upsert_relay_state(target_id, wave_state="done")
