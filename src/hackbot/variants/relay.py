"""Variant 08: Cross-Model Unanchored Relay (`var-08-relay`, docs/specs/variants/08-cross-model-unanchored-relay.md).

Directly targets `var-04-solo`'s empirically observed Hard-lab failure modes:
  1. Single-thread cognitive lock-in & premature `ruled_out` closures
  2. Model-family blind-spot complementarity
  3. Unused wall-clock budget after early self-stops

Architecture (zero Workstream chatter, zero concurrent state clobbering):
  - Step 0: Shared 0-token deterministic Stage 0 + conditional 0-RPS `site-repo/` pre-pass.
  - Wave 1 (`web_deep`, Model A): Unbroken CodeMode hunter using `WebScopeProxy` + single-source `hb` CLI.
  - Smart Adaptive Handoff (natural finish or stall-only rotation; never interrupts productive streaks).
  - Strict Unanchored Handoff (`<shared>/relay-handoff-w<N>.md`): verified SQLite ground truth ONLY;
    mechanically strips all `facts` (`ruled_out`/`gate`/`unknown`) and Wave 1 prose/scratch files,
    and resets `coverage.py` Stop #1 state.
  - Wave 2 (`web_deep`, Model B != Model A): Fresh cross-model hunter attacking remaining rungs with fresh eyes.
  - Detached fresh `final_gate` per candidate (`dispatch_fresh_final_gate`).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.paths import notes_path, safe_write_text
from hackbot.core.util import (
    parse_iso_ts,
    resolve_hunt_budget_minutes,
    safe_json_loads,
    utc_now_iso,
)
from hackbot.surfaces.web import coverage
from hackbot.variants.common import (
    load_dossier_brief_parts,
    run_deterministic_step0 as _shared_step0,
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


def _state_path(shared: Path) -> Path:
    return shared / "relay-state.json"


def load_relay_state(shared: Path) -> dict[str, Any]:
    p = _state_path(shared)
    if p.is_file():
        data = safe_json_loads(p.read_text(encoding="utf-8", errors="replace"), {})
        if isinstance(data, dict):
            data.setdefault("variant", "var-08-relay")
            data.setdefault("current_wave", 0)
            data.setdefault("waves", [])
            data.setdefault("wrapup_sent_for_run", None)
            data.setdefault("started_at", utc_now_iso())
            return data
    return {
        "variant": "var-08-relay",
        "current_wave": 0,
        "waves": [],
        "wrapup_sent_for_run": None,
        "started_at": utc_now_iso(),
    }


def save_relay_state(shared: Path, state: dict[str, Any]) -> Path:
    p = _state_path(shared)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, ensure_ascii=True), encoding="utf-8")
    os.replace(tmp, p)
    return p


def reset_relay_state(cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> None:
    """Remove stale relay state and handoff files on preparation and write a fresh epoch-tagged state."""
    del cfg
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)
    _state_path(shared).unlink(missing_ok=True)
    for handoff in shared.glob("relay-handoff-w*.md"):
        handoff.unlink(missing_ok=True)
    hunt_epoch = int(t["hunt_epoch"]) if t["hunt_epoch"] is not None else 1
    fresh_state: dict[str, Any] = {
        "variant": "var-08-relay",
        "hunt_epoch": hunt_epoch,
        "current_wave": 0,
        "waves": [],
        "wrapup_sent_for_run": None,
        "started_at": utc_now_iso(),
    }
    save_relay_state(shared, fresh_state)


def model_family(model_id: str) -> str:
    low = model_id.strip().lower()
    for needle, family in (
        ("claude", "anthropic"), ("opus", "anthropic"), ("sonnet", "anthropic"), ("haiku", "anthropic"),
        ("gemini", "google"), ("neon", "google"), ("glm", "zhipu"), ("deepseek", "deepseek"),
        ("gpt", "openai"), ("o1", "openai"), ("o3", "openai"), ("muse", "muse"), ("mimo", "xiaomi"),
    ):
        if needle in low:
            return family
    return low or "unknown"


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
    prev_fam = model_family(prev_id)
    if model_family(configured_w2[1]) != prev_fam:
        return configured_w2

    use_prod = os.environ.get("HACKBOT_PROD_MODELS", "0").strip() == "1"
    pool: list[tuple[str, str]] = [
        ("acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash"),
        (
            "acp.daemon-droid",
            "custom:claude-plan-opus-4-8" if use_prod else "custom:claude-plan-haiku-5-5",
        ),
        ("acp.daemon-droid", "custom:opencode-go-glm-5.3"),
    ]
    for cand in pool:
        if model_family(cand[1]) != prev_fam:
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


def _minutes_since_last_candidate(
    store: "HuntStore",
    target_id: str,
    run_started_at: str,
    *,
    now_ts: float | None = None,
) -> float:
    """Return minutes since the most recent candidate creation (or run start if no candidates yet)."""
    now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    start_dt = parse_iso_ts(run_started_at)
    start_ts = start_dt.timestamp() if start_dt is not None else None
    latest_ts: float | None = None
    for c in store.list_candidates(target_id):
        dt = parse_iso_ts(str(c["created_at"] or ""))
        if dt is not None:
            ts = dt.timestamp()
            if start_ts is not None and ts < start_ts:
                continue
            if latest_ts is None or ts > latest_ts:
                latest_ts = ts
    if latest_ts is None:
        latest_ts = start_ts if start_ts is not None else now
    return max(0.0, (now - latest_ts) / 60.0)


def archive_wave_notes(cfg: "HackbotConfig", target_id: str, prev_wave: int) -> list[str]:
    """Move loose Wave N scratch files out of `notes/web_deep/` into `.wave{N}-archive/` while
    preserving `report-*.md`, `verdict-*.md`, and `.tmp/` so pending `final_gate` reads never break."""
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

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        notes_fd = os.open(notes_real, dir_flags)
    except OSError:
        return []

    archive_name = f".wave{prev_wave}-archive"
    archive_dir = notes_real / archive_name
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
                    arch_st = os.lstat(archive_name, dir_fd=notes_fd)
                except FileNotFoundError:
                    arch_st = None
                except OSError:
                    return moved

                if arch_st is not None and (stat.S_ISLNK(arch_st.st_mode) or not stat.S_ISDIR(arch_st.st_mode)):
                    try:
                        os.unlink(archive_name, dir_fd=notes_fd)
                    except OSError:
                        return moved

                try:
                    os.mkdir(archive_name, dir_fd=notes_fd)
                except FileExistsError:
                    pass
                except OSError:
                    return moved

                try:
                    archive_fd = os.open(archive_name, dir_flags, dir_fd=notes_fd)
                    archive_real = archive_dir.resolve(strict=True)
                except OSError:
                    return moved

                if (
                    archive_real == notes_real
                    or archive_real.parent != notes_real
                    or not archive_real.is_relative_to(notes_real)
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
        os.close(notes_fd)


def reset_coverage_for_next_wave(cfg: "HackbotConfig", target_id: str) -> None:
    """Give the incoming relay wave its own fresh Stop #1 coverage safety net."""
    sp = coverage.state_path(cfg.var_dir, target_id, role="web_deep")
    if sp.is_file():
        sp.unlink()


def compile_unanchored_handoff(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    *,
    wave: int,
    remaining_m: float,
    budget_m: float,
) -> Path:
    """Build `<shared>/relay-handoff-w{wave}.md` containing ONLY verified SQLite ground truth.

    HARD INVARIANT: Never reads or emits `facts` rows (`ruled_out`, `gate`, `unknown`) or prior
    wave transcripts/prose so Wave 2 cannot inherit Wave 1's false closures or tunnel vision.
    """
    del cfg
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    out_path = shared / f"relay-handoff-w{wave}.md"

    endpoint_rows = store.conn.execute(
        """
        SELECT host, method, path_shape, status, MIN(flow_id) AS sample_flow, COUNT(*) AS hits
        FROM observations
        WHERE target_id = ?
        GROUP BY host, method, path_shape, status
        ORDER BY
            CASE WHEN status BETWEEN 200 AND 299 THEN 0
                 WHEN status BETWEEN 300 AND 399 THEN 1
                 WHEN status >= 500 THEN 2
                 ELSE 3 END,
            hits DESC
        LIMIT 80
        """,
        (target_id,),
    ).fetchall()
    hosts: list[str] = []
    endpoints: list[str] = []
    for r in endpoint_rows:
        h = str(r["host"] or "")
        ps = str(r["path_shape"] or "")
        if h and h not in hosts:
            hosts.append(h)
        if any(ps.lower().endswith(ext) for ext in _STATIC_EXTS):
            continue
        endpoints.append(
            f"- `{r['method']} https://{h}{ps}` -> `{r['status']}` (hits={r['hits']}, sample `{r['sample_flow']}`)"
        )

    sess_rows = store.conn.execute(
        """
        SELECT actor_profile, status, updated_at
        FROM sessions
        WHERE target_id = ? AND LOWER(actor_profile) NOT LIKE 'auth_%'
        ORDER BY actor_profile
        """,
        (target_id,),
    ).fetchall()
    sessions_lines = [f"- `{r['actor_profile']}` (status={r['status']})" for r in sess_rows]

    obj_rows = store.conn.execute(
        """
        SELECT actor, entity_type, field_name, value
        FROM actor_objects
        WHERE target_id = ?
        ORDER BY actor, entity_type, value
        LIMIT 40
        """,
        (target_id,),
    ).fetchall()
    obj_lines = [
        f"- `{r['actor']}` · `{r['entity_type']}`.`{r['field_name']}` = `{r['value']}`"
        for r in obj_rows
    ]

    cands = store.list_candidates(target_id)
    cand_lines: list[str] = []
    for c in cands:
        locs = safe_json_loads(c["locations_json"], [])
        loc_str = ", ".join(str(x) for x in locs[:4]) if isinstance(locs, list) else ""
        verdicts = store.list_verdicts(int(c["cand_id"]))
        proof_flows: list[str] = []
        for v in verdicts:
            pa = safe_json_loads(v["proof_artifacts_json"], {})
            if isinstance(pa, dict):
                for fid in pa.get("proof_flows") or []:
                    s = str(fid).strip()
                    if s and s not in proof_flows:
                        proof_flows.append(s)
        pf_str = f" | proof_flows: {', '.join(proof_flows[:3])}" if proof_flows else ""
        cand_lines.append(
            f"- **Candidate #{c['cand_id']}** [{c['status']}]: {c['title']}"
            + (f" ({loc_str})" if loc_str else "")
            + pf_str
        )

    prim_file = shared / "primitives.md"
    prim_lines: list[str] = []
    if prim_file.is_file():
        for raw_line in prim_file.read_text(encoding="utf-8", errors="replace").splitlines():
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
        *(endpoints[:55] or ["- None observed yet."]),
        "",
    ]
    if len(lines) > 220:
        lines = lines[:219] + ["- *(truncated; query `hb obs list` / `hb evidence-index` for more)*"]
    return safe_write_text(shared, out_path, "\n".join(lines) + "\n", encoding="utf-8")


def run_deterministic_step0(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    *,
    extra_signals: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    res = _shared_step0(store, cfg, target_id, variant_name="var-08-relay", extra_signals=extra_signals)
    t = store.get_target(target_id)
    if t is not None:
        shared = Path(str(t["shared_folder"]))
        save_relay_state(shared, load_relay_state(shared))
    return res


def _launch_wave(
    orch: Any,
    target_id: str,
    shared: Path,
    state: dict[str, Any],
    wave: int,
    *,
    handoff_reason: str = "initial",
    remaining_m: float = 0.0,
    budget_m: float = 0.0,
) -> Any:
    prev_model: tuple[str, str] | None = None
    if state.get("waves"):
        last = state["waves"][-1]
        prev_model = (str(last.get("harness") or "acp.daemon-droid"), str(last.get("model_id") or ""))
    wave_model = resolve_wave_model(orch.cfg, wave, prev_model=prev_model)

    if wave >= 2:
        compile_unanchored_handoff(
            orch.store,
            orch.cfg,
            target_id,
            wave=wave,
            remaining_m=remaining_m,
            budget_m=budget_m,
        )
        archive_wave_notes(orch.cfg, target_id, wave - 1)
        reset_coverage_for_next_wave(orch.cfg, target_id)

    state["current_wave"] = wave
    state["wrapup_sent_for_run"] = None
    save_relay_state(shared, state)

    run = orch.new_run(target_id, "web_deep", model_override=wave_model)
    state["waves"].append(
        {
            "wave": wave,
            "run_id": str(run["run_id"]),
            "harness": str(run["harness"]),
            "model_id": str(run["model_id"]),
            "started_at": str(run["started_at"] or utc_now_iso()),
            "ended_at": None,
            "handoff_reason": handoff_reason,
        }
    )
    save_relay_state(shared, state)
    orch.store.append_event(
        "relay_wave_started",
        {
            "target_id": target_id,
            "wave": wave,
            "run_id": str(run["run_id"]),
            "model_id": str(run["model_id"]),
            "reason": handoff_reason,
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
    state = load_relay_state(shared)
    save_relay_state(shared, state)
    if launched_broad:
        return
    _launch_wave(orch, target_id, shared, state, wave=1, handoff_reason="initial")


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

    shared = Path(str(target["shared_folder"]))
    state = load_relay_state(shared)
    wave = int(state.get("current_wave") or 1)
    rid = str(run["run_id"])
    for entry in state.get("waves") or []:
        if str(entry.get("run_id")) == rid:
            wave = int(entry.get("wave") or wave)
            break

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


def dispatch_relay_target(
    orch: Any,
    target_id: str,
    *,
    now_ts: float | None = None,
) -> None:
    """Variant 08 dispatch: conditional `web_broad` -> Wave 1 (`Model A`) -> unanchored Wave 2 (`Model B`) -> fresh `final_gate`."""
    store: HuntStore = orch.store
    cfg = orch.cfg
    t = store.get_target(target_id)
    if t is None:
        return
    shared = Path(str(t["shared_folder"]))
    state = load_relay_state(shared)

    cands = store.list_candidates(target_id)
    tiebreaks = [c for c in cands if str(c["status"]) == "tiebreak"]

    from hackbot.surfaces.web.pipeline import close_idle_final_gate_if_drained, dispatch_fresh_final_gate

    dispatch_fresh_final_gate(orch, target_id, tiebreaks, label="relay")

    analyst_live = store.live_run(target_id, "web_broad")
    if analyst_live is not None:
        return

    max_waves = max(1, int(getattr(cfg, "relay_max_waves", 2)))
    min_w2_m = float(getattr(cfg, "relay_min_wave2_minutes", 12.0))
    soft_share = float(getattr(cfg, "relay_wave1_soft_share", 0.60))
    hard_share = float(getattr(cfg, "relay_wave1_hard_share", 0.68))
    stall_window_m = float(getattr(cfg, "relay_stall_window_minutes", 20.0))

    elapsed_m, budget_m, remaining_m = _elapsed_and_remaining_minutes(
        cfg, str(state.get("started_at") or ""), now_ts=now_ts
    )

    deep_live = store.live_run(target_id, "web_deep")
    current_wave = int(state.get("current_wave") or 0)

    if deep_live is None and current_wave == 0:
        _launch_wave(
            orch,
            target_id,
            shared,
            state,
            wave=1,
            handoff_reason="post_web_broad",
            remaining_m=remaining_m,
            budget_m=budget_m,
        )
        return

    if deep_live is not None and current_wave < max_waves and budget_m > 0 and remaining_m >= min_w2_m:
        rid = str(deep_live["run_id"])
        since_cand_m = _minutes_since_last_candidate(
            store, target_id, str(deep_live["started_at"] or ""), now_ts=now_ts
        )
        is_stalled = since_cand_m >= stall_window_m
        if is_stalled and elapsed_m >= budget_m * hard_share and state.get("wrapup_sent_for_run") == rid:
            orch.outbox.append(("end", rid, ""))
            store.update_run_status(rid, "done", ended=True)
            for w in state.get("waves") or []:
                if str(w.get("run_id")) == rid:
                    w["ended_at"] = utc_now_iso()
            save_relay_state(shared, state)
            _launch_wave(
                orch,
                target_id,
                shared,
                state,
                wave=current_wave + 1,
                handoff_reason="stall_rotation",
                remaining_m=remaining_m,
                budget_m=budget_m,
            )
            return
        if is_stalled and elapsed_m >= budget_m * soft_share and state.get("wrapup_sent_for_run") != rid:
            state["wrapup_sent_for_run"] = rid
            save_relay_state(shared, state)
            orch.post(
                deep_live,
                f"[Relay Checkpoint] Elapsed {elapsed_m:.1f}m / {budget_m:.0f}m with no new candidate in "
                f"{since_cand_m:.0f}m. File any verified finding or primitive (`primitives.md`) now and wrap up "
                f"cleanly so a fresh cross-model Wave {current_wave + 1} hunter can take over with the remaining "
                f"{remaining_m:.0f}m.",
            )
            store.append_event(
                "relay_wrapup_nudge",
                {"target_id": target_id, "wave": current_wave, "run_id": rid, "elapsed_m": elapsed_m},
            )
            return

    if deep_live is None and current_wave >= 1:
        if state.get("waves") and not state["waves"][-1].get("ended_at"):
            state["waves"][-1]["ended_at"] = utc_now_iso()
            save_relay_state(shared, state)

        can_start_next = current_wave < max_waves and (budget_m <= 0 or remaining_m >= min_w2_m)
        if can_start_next:
            _launch_wave(
                orch,
                target_id,
                shared,
                state,
                wave=current_wave + 1,
                handoff_reason="wave_completed",
                remaining_m=remaining_m,
                budget_m=budget_m,
            )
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
        and has_done_deep
        and waves_exhausted
    )
    if close_idle_final_gate_if_drained(orch, target_id, producers_done=producers_done, tiebreaks=tiebreaks):
        if str(t["status"]) != "done":
            store.set_target_status(target_id, "done")
            store.append_event(
                "target_done",
                {"target_id": target_id, "variant": "var-08-relay", "waves_completed": current_wave},
            )
