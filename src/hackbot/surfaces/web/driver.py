"""Live Web / SPA / API SurfaceDriver (`surfaces/web/driver.py`, Hackbot v8)."""

from __future__ import annotations

import contextlib
import json
import logging
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from hackbot.core import cvss, fs_safe
from hackbot.core.config import normalize_web_variant, resolve_target_web_variant, web_variant_label
from hackbot.core.models import Program, Target, is_anti_ai_eligible
from hackbot.core.paths import SafePathError, notes_path, run_sandbox, safe_mkdir, safe_read_text, safe_write_text
from hackbot.core.util import compute_scope_hash, parse_iso_ts, safe_json_dumps, safe_json_loads, utc_now_iso

log = logging.getLogger("hackbot.surfaces.web.driver")

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

WEB_ROLES = ("cartographer", "web_broad", "web_deep", "verifier", "chainer", "final_gate")
WEB_PROMPT_ROLES = frozenset({"", "cartographer", "web_broad", "web_deep", "verifier", "chainer", "ideation", "final_gate", "report"})
WEB_NON_CANDIDATE_ROLES = frozenset({"cartographer", "web_broad", "web_deep", "chainer"})
WEB_COVERAGE_HOOK_TIMEOUT_S = 30
POLICY_INLINE_MAX_CHARS = 4000
POLICY_INLINE_MAX_LINES = 60


def format_inline_policy(
    policy_text: str,
    *,
    policy_file: Path | None = None,
    max_chars: int = POLICY_INLINE_MAX_CHARS,
    max_lines: int = POLICY_INLINE_MAX_LINES,
) -> str:
    """Format program policy for inline prompt/dossier use without mid-word clipping.

    Always breaks cleanly on a line or whitespace boundary and appends an explicit
    truncation pointer to `<shared>/program-policy.md` whenever clipped.
    """
    text = (policy_text or "").strip()
    if not text:
        return ""
    truncated = False
    clipped = text
    if len(clipped) > max_chars:
        truncated = True
        cut = clipped[:max_chars]
        nl = cut.rfind("\n")
        sp = cut.rfind(" ")
        if nl >= max_chars // 2:
            clipped = cut[:nl].rstrip()
        elif sp >= max_chars // 2:
            clipped = cut[:sp].rstrip()
        else:
            clipped = cut.rstrip()
    lines = clipped.splitlines()
    if len(lines) > max_lines:
        truncated = True
        lines = lines[:max_lines]
    out = "\n".join(lines).rstrip()
    if truncated:
        hint = f"`{policy_file}`" if policy_file is not None else "`<shared>/program-policy.md`"
        out += f"\n\n*(Policy truncated at {len(out)}/{len(text)} chars — read full rules in {hint} before testing.)*"
    return out


def compile_surface_dossier(store: "HuntStore", target_id: str, shared: Path) -> Path:
    """Compile Tier-0 `<shared>/surface-dossier.md` (<= 200 lines) from SQLite scope, sessions,
    actor_objects, twin sidecars, workflows, and `evidence-index.json` (with explicit `unknowns[]`)."""
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    program_id = str(p["program_id"]) if p else str(t["program_id"])
    handle = str(p["handle"]) if p else target_id
    platform = str(p["platform"]) if p else "unknown"
    anti_ai = str(p["anti_ai_status"]) if (p and "anti_ai_status" in p.keys()) else "unknown"
    scope = safe_json_loads(p["scope_json"], {}) if p else {}
    req_headers = safe_json_loads(p["required_headers_json"], {}) if p else {}

    in_scope = [str(x) for x in (scope.get("include") or [])]
    out_scope = [str(x) for x in (scope.get("exclude") or [])]
    hosts = store.read_twin_sidecar(program_id, "hosts")
    routes = store.read_twin_sidecar(program_id, "routes")
    gql_ops = store.read_twin_sidecar(program_id, "graphql_ops")
    sinks = store.read_twin_sidecar(program_id, "sinks")
    all_sessions = store.list_sessions(target_id)
    named_sessions = [s for s in all_sessions if not str(s["actor_profile"]).startswith("auth_")]
    inferred_sessions = [s for s in all_sessions if str(s["actor_profile"]).startswith("auth_")]
    sessions = named_sessions if named_sessions else all_sessions
    auth_facts = [
        str(row["summary"]).strip()
        for row in store.conn.execute(
            "SELECT summary FROM facts WHERE program_id=? AND fact_kind='auth' AND superseded_by IS NULL ORDER BY created_at DESC LIMIT 10",
            (program_id,),
        ).fetchall()
        if str(row["summary"]).strip()
    ]
    from hackbot.surfaces.web.jwt_proto import describe_session_auth

    def _fmt_session(s: Any) -> str:
        st = s["status"] if "status" in s.keys() else "valid"
        auth = describe_session_auth(s)
        if auth.get("auth_kind") == "jwt":
            claims_str = json.dumps(auth.get("claims") or {}, sort_keys=True)
            return (
                f"- Session `{s['actor_profile']}`: status=`{st}` | auth=`JWT` "
                f"(alg=`{auth.get('alg')}`, claims=`{claims_str[:160]}`) — "
                f"inspect/tamper via `hb jwt tamper --actor {s['actor_profile']} --mode alg_none --claims-json '{{\"role\":\"admin\"}}'`"
            )
        return f"- Session `{s['actor_profile']}`: status=`{st}`"

    objs = store.list_actor_objects(target_id)
    workflows = store.list_workflow_graphs(target_id)

    unknowns: list[str] = []
    tech_stack: list[str] = []
    secrets_count = 0
    wasm_decompiled: list[str] = []
    parser_diff_hits: list[dict[str, Any]] = []
    idx_path = shared / "evidence-index.json"
    if shared.is_dir():
        try:
            idx = safe_json_loads(safe_read_text(shared, idx_path, encoding="utf-8", errors="replace"), {})
        except (SafePathError, OSError):
            idx = {}
        if isinstance(idx, dict):
            tech_stack = [str(x) for x in (idx.get("tech_stack") or []) if str(x).strip()][:25]
            for fw in idx.get("frameworks") or []:
                s_fw = str(fw).strip()
                if s_fw and s_fw not in tech_stack:
                    tech_stack.append(s_fw)
            secrets_count = int(idx.get("secrets_count") or 0)
            wasm_decompiled = [Path(str(w)).name for w in (idx.get("wasm_decompiled") or []) if str(w).strip()][:15]
            parser_diff_hits = [d for d in (idx.get("parser_diff_hits") or []) if isinstance(d, dict)][:10]
            for u in idx.get("unknowns") or []:
                s = str(u).strip()
                if s and s not in unknowns:
                    unknowns.append(s)
    from hackbot.surfaces.web import html_forms

    forms_list = html_forms.read_forms_artifact(shared)
    forms_preview = ", ".join(
        f"`{f.get('method', 'GET')} {f.get('action_path', '/')}`({len(f.get('fields') or [])} fields)"
        for f in forms_list[:10]
    ) or "*(none observed yet — run `hb crawl --actor user_a` after login)*"
    if not sessions:
        unknowns.append("No authenticated actor sessions stored yet (user_a/user_b) — use Browser A login/handoff before authz tests.")
    if not routes and not gql_ops:
        unknowns.append("No API routes or GraphQL operations extracted yet — run Stage 0 recon/Browser A/JS decompile.")

    # Include any target-level `unknown` facts
    for row in store.conn.execute(
        "SELECT summary FROM facts WHERE program_id=? AND (target_id IS NULL OR target_id=?) AND fact_kind='unknown' AND superseded_by IS NULL ORDER BY created_at DESC LIMIT 15",
        (t["program_id"], target_id),
    ).fetchall():
        s = str(row["summary"]).strip()
        if s and s not in unknowns:
            unknowns.append(s)

    wf_line = ", ".join(f"`{w['graph_id']}({w['name']})`" for w in workflows[:10]) or "*(none yet)*"
    policy_text = str(p["policy_text"] or "").strip() if p else ""
    policy_block: list[str] = []
    if policy_text:
        shared.mkdir(parents=True, exist_ok=True)
        policy_file = safe_write_text(
            shared,
            shared / "program-policy.md",
            policy_text + ("\n" if not policy_text.endswith("\n") else ""),
            encoding="utf-8",
        )
        inline_policy = format_inline_policy(policy_text, policy_file=policy_file)
        policy_block = [
            "",
            "## Program Rules & Engagement Policy",
            *inline_policy.splitlines(),
        ]
    try:
        pages_idx_raw = safe_read_text(shared, shared / "site-repo" / "pages" / "index.json", encoding="utf-8", errors="replace") if shared.is_dir() else "{}"
    except (SafePathError, OSError):
        pages_idx_raw = "{}"
    pages_idx = safe_json_loads(pages_idx_raw, {})
    captured_pages = pages_idx.get("pages") if isinstance(pages_idx, dict) and isinstance(pages_idx.get("pages"), list) else []
    pages_preview = (
        ", ".join(f"`{pg.get('path', '/')}` -> `{pg.get('file', '')}`" for pg in captured_pages[:10] if isinstance(pg, dict))
        or "*(none captured)*"
    )
    # High-precision deterministic micro-skill recommendations (only emitted when hard wire/artifact proof matches)
    from hackbot.surfaces.web import ops as web_ops

    rec_items = web_ops.recommend_micro_skills(store, target_id, shared=shared, forms=forms_list)
    rec_skill_line = (
        [
            "- **Recommended Micro-Skills (stack match):** load "
            + ", ".join(f"`{r['skill']}` ({r['reason']})" for r in rec_items)
            + "."
        ]
        if rec_items
        else []
    )
    dossier_max_lines = 200
    header_lines: list[str] = [
        f"# Surface Dossier — {handle} (`{target_id}`)",
        "",
        f"- **Generated:** {utc_now_iso()}",
        f"- **Platform:** `{platform}` | **Anti-AI Status:** `{anti_ai}` | **Max RPS/host:** `{p['max_rps'] if p else 2.0}`",
        f"- **Required Safe-Harbor Headers:** `{json.dumps(req_headers, sort_keys=True)}`",
    ]
    in_scope_lines = [f"- `{x}`" for x in in_scope[:40]] or ["- *(none recorded)*"]
    out_scope_lines = [f"- `{x}`" for x in out_scope[:30]] or ["- *(none)*"]
    from hackbot.surfaces.web import spa_analyzer

    capped_sinks, omitted_sinks = spa_analyzer.cap_sink_tags(sinks)
    sinks_preview = ", ".join(f"`{s}`" for s in capped_sinks) or "*(none observed)*"
    if omitted_sinks > 0:
        sinks_preview += f" *(+{omitted_sinks} omitted by per-file/per-category caps — see `evidence-index.json`)*"

    parser_diff_line = (
        [
            "- **Stage-0 Parser-Diff Hits ({n}):** ".format(n=len(parser_diff_hits))
            + "; ".join(
                f"`{d.get('method', 'POST')} {urlparse(str(d.get('url') or '')).path or '/'}` "
                f"[{d.get('classification')}: `{d.get('variant')}` -> status {d.get('status')}, "
                f"flow `{d.get('flow_id')}`]"
                for d in parser_diff_hits[:5]
            )
        ]
        if parser_diff_hits
        else []
    )
    sec2_3_lines: list[str] = [
        "",
        "## 2. Auth Sessions & Seeded Actor Objects",
        *(
            [_fmt_session(s) for s in sessions]
            + (
                [
                    f"- Inferred script credentials: {len(inferred_sessions)} ephemeral `auth_*` session(s) captured (`hb session list` for details)"
                ]
                if (named_sessions and inferred_sessions)
                else []
            )
            if (sessions or inferred_sessions)
            else ["- *(no sessions stored — register test accounts via `hb session import user_a --from-flow <flow_id>` or `hb session set user_a --cookies-stdin` inside your sandbox)*"]
        ),
        *(
            [
                f"- Object `{o['actor']}`: `{o['entity_type']}.{o['field_name']}={o['value']}`"
                + (f" (canary=`{o['canary_token']}`)" if o["canary_token"] else "")
                for o in objs[:25]
            ]
            if objs
            else []
        ),
        *([f"- Auth Flow: {af}" for af in auth_facts[:8]] if auth_facts else []),
        "",
        "## 3. Discovered Hosts, Tech Stack, Routes, Forms, GraphQL, Sinks & Workflows",
        f"- **Hosts ({len(hosts)}):** {', '.join(f'`{h}`' for h in hosts[:20]) or '*(pending)*'}",
        f"- **Tech Stack ({len(tech_stack)}):** {', '.join(f'`{x}`' for x in tech_stack[:20]) or '*(none fingerprinted)*'}",
        f"- **Routes ({len(routes)}):** {', '.join(f'`{r}`' for r in routes[:25]) or '*(pending)*'}",
        f"- **HTML Forms ({len(forms_list)}):** {forms_preview} *(full details in `<shared>/site-repo/api/forms.json` or `hb evidence-index forms`)*",
        f"- **Captured Pages ({len(captured_pages)}):** {pages_preview} *(read directly from `<shared>/site-repo/pages/` or `hb evidence-index pages`)*",
        f"- **GraphQL Ops ({len(gql_ops)}):** {', '.join(f'`{g}`' for g in gql_ops[:20]) or '*(none observed)*'}",
        f"- **JS Sinks ({len(sinks)}):** {sinks_preview}",
        f"- **Offline Secrets & WASM:** `secrets_count={secrets_count}` | **WASM Decompiled ({len(wasm_decompiled)}):** {', '.join(f'`{w}`' for w in wasm_decompiled) or '*(none)*'}",
        f"- **Stitched Workflows ({len(workflows)}):** {wf_line}",
        *parser_diff_line,
    ]
    sec4_5_lines: list[str] = [
        "",
        "## 4. Explicit `unknowns[]` (Unverified / Gated Coverage)",
        *([f"- {u}" for u in unknowns[:20]] or ["- *(none recorded)*"]),
        "",
        "## 5. Priority Seams to Attack Next",
        *rec_skill_line,
        "- After login, run `hb crawl --actor user_a` to map all authenticated pages, links, `<form>` inputs, and learned OpenAPI schemas in 1 call.",
        "- Multi-tenant AuthZ & Autorize diffing (`hb sweep --mode autorize --actor-owner user_a --actor-probe user_b`, `hb sweep --mode authz-matrix`, `fk-graft`, and `hb req --actor user_b`).",
        "- Parameter & parser-differential probing (`hb probe <url> --actor user_a --mine-params both` and `hb sweep [<url|flow_id>] --mode parser-diff --actor user_a` for Content-Type/bracket/HPP/JSON-type bypasses).",
        (
            "- Auth/OAuth/SSO/JWT token validation (`hb jwt inspect|tamper --actor user_a`), bounded TOCTOU races (`hb race`), and blind OOB callbacks (`hb oob new` + `hb oob poll --wait 10`)."
            if any(r["skill"] == "bb-web-jwt-proto" for r in rec_items)
            else "- State-machine / workflow bypasses, bounded TOCTOU races (`hb race`), and blind OOB callbacks (`hb oob new` + `hb oob poll --wait 10`)."
        ),
    ]
    # Reserve Sections 4 & 5 first so policy or large scope lists can never clip unknowns[] or Priority Seams.
    sec1_headers = ["", "## 1. Authorized Scope", "### In-Scope Assets", "### Out-of-Scope Exclusions"]
    fixed_len = len(header_lines) + len(sec1_headers) + len(sec2_3_lines) + len(sec4_5_lines)
    # Trim scope lists only if needed to fit within dossier_max_lines
    avail_for_scope_and_policy = max(2, dossier_max_lines - fixed_len)
    if len(in_scope_lines) + len(out_scope_lines) > avail_for_scope_and_policy:
        max_out = min(len(out_scope_lines), max(1, avail_for_scope_and_policy // 3))
        max_in = max(1, avail_for_scope_and_policy - max_out)
        if len(in_scope_lines) > max_in:
            in_scope_lines = in_scope_lines[: max(1, max_in - 1)] + [
                f"- *(+{len(in_scope) - max(1, max_in - 1)} more in-scope assets)*"
            ]
        if len(out_scope_lines) > max_out:
            out_scope_lines = out_scope_lines[: max(1, max_out - 1)] + [
                f"- *(+{len(out_scope) - max(1, max_out - 1)} more exclusions)*"
            ]
    rem_for_policy = max(0, dossier_max_lines - (fixed_len + len(in_scope_lines) + len(out_scope_lines)))
    if policy_block and len(policy_block) > rem_for_policy:
        if rem_for_policy >= 4:
            policy_block = [
                *policy_block[: rem_for_policy - 1],
                f"- *(policy truncated to fit 200-line dossier ceiling — read full policy in `{shared / 'program-policy.md'}`)*",
            ]
        elif rem_for_policy >= 3:
            policy_block = [
                "",
                "## Program Rules & Engagement Policy",
                f"- *(read full policy in `{shared / 'program-policy.md'}`)*",
            ]
        else:
            policy_block = []
    lines: list[str] = [
        *header_lines,
        "",
        "## 1. Authorized Scope",
        "### In-Scope Assets",
        *in_scope_lines,
        "### Out-of-Scope Exclusions",
        *out_scope_lines,
        *policy_block,
        *sec2_3_lines,
        *sec4_5_lines,
    ]
    shared.mkdir(parents=True, exist_ok=True)
    return safe_write_text(shared, shared / "surface-dossier.md", "\n".join(lines) + "\n", encoding="utf-8")


class WebSurfaceDriver:
    surface_types: tuple[str, ...] = ("web",)
    surface_labels: dict[str, str] = {"web": "live web"}
    uses_workcopy: bool = False
    non_candidate_roles: frozenset[str] = WEB_NON_CANDIDATE_ROLES

    def _shared_dir(self, cfg: "HackbotConfig", target: Any, target_id: str) -> Path:
        raw = str(target["shared_folder"] or "").strip() if target is not None else ""
        return Path(raw) if raw else (cfg.work_dir / target_id / "shared")

    def prepare(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> dict[str, Any]:
        """Prepare target workspace folders and compile initial Tier-0 `<shared>/surface-dossier.md` + `unknowns[]`."""
        t = store.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        shared = self._shared_dir(cfg, t, target_id)
        shared.mkdir(parents=True, exist_ok=True)
        for sub in ("scratch", "js", "har", "artifacts"):
            safe_mkdir(shared, shared / sub)
        prim = shared / "primitives.md"
        if prim.is_symlink():
            raise SafePathError(f"refusing to write through symlink: {prim}")
        if not prim.exists():
            safe_write_text(shared, prim, "# Parked Primitives (VERIFIED(flow_id))\n\n", encoding="utf-8")
        for role in WEB_ROLES:
            role_notes = notes_path(cfg, target_id, role)
            role_notes.mkdir(parents=True, exist_ok=True)
            safe_mkdir(role_notes, role_notes / "scratch")
        # Reset web coverage stop state (target-level + per-run) and inspected-flows tracker on fresh hunt/rerun
        from hackbot.surfaces.web import pipeline as web_pipe
        from hackbot.surfaces.web.coverage import state_path as cov_state_path
        from hackbot.surfaces.web.ops import inspected_flows_path

        cov_state_path(cfg.var_dir, target_id).unlink(missing_ok=True)
        for p_cov in Path(cfg.var_dir).glob(f"web-coverage-{target_id}-*.json"):
            p_cov.unlink(missing_ok=True)
        inspected_flows_path(cfg.var_dir, target_id).unlink(missing_ok=True)
        web_pipe.reset_web_variant_state(cfg, store, target_id)

        # Seed hosts sidecar from explicit scope URLs so Stage 0 starts warm immediately
        p = store.get_program(str(t["program_id"]))
        if p is not None:
            scope = safe_json_loads(p["scope_json"], {})
            seed_hosts: list[str] = []
            for inc in scope.get("include") or []:
                raw = str(inc).strip()
                h = (urlparse(raw).hostname or "").lower() if "://" in raw else raw.split("/", 1)[0].split(":", 1)[0].lower()
                if h and "*" not in h and h not in seed_hosts:
                    seed_hosts.append(h)
            if seed_hosts:
                store.merge_twin_sidecar(str(p["program_id"]), "hosts", seed_hosts)

        dossier = compile_surface_dossier(store, target_id, shared)
        store.update_target_status(target_id, "scouting")
        return {"shared_folder": str(shared), "dossier_path": str(dossier)}

    def _check_anti_ai_eligible(self, orch: Any, target_id: str, t: Any) -> bool:
        if getattr(orch.cfg, "allow_local_fixture_scope", False):
            return True
        prog = orch.store.get_program(str(t["program_id"]))
        anti_ai = str(prog["anti_ai_status"]).strip().lower() if prog is not None else "unknown"
        if is_anti_ai_eligible(anti_ai):
            return True
        orch.store.append_event(
            "anti_ai_denied",
            {
                "target_id": target_id,
                "program_id": str(t["program_id"]),
                "anti_ai_status": anti_ai,
                "via": "orchestrator",
            },
        )
        orch._pause(
            target_id,
            f"anti_ai_denied: program anti_ai_status={anti_ai!r}; "
            f"run `hb hq verify-policy {target_id} --status allowed|restricted`",
        )
        return False

    def start_target(self, orch: Any, target_id: str) -> bool:
        from hackbot.variants import resolve_web_variant

        t = orch.store.get_target(target_id)
        if t is None:
            return False
        if not self._check_anti_ai_eligible(orch, target_id, t):
            return False
        orch.launcher.prepare(target_id)
        orch.store.set_target_status(target_id, "scouting")
        resolve_web_variant(resolve_target_web_variant(t, orch.cfg)).start_target(orch, target_id)
        orch.store.append_event("target_started", {"target_id": target_id, "surface_type": str(t["surface_type"])})
        return True

    def dispatch_target(self, orch: Any, target_id: str) -> None:
        from hackbot.variants import resolve_web_variant

        t = orch.store.get_target(target_id)
        resolve_web_variant(resolve_target_web_variant(t, orch.cfg)).dispatch_target(orch, target_id)

    def resume_target(self, orch: Any, target_id: str) -> bool:
        t = orch.store.get_target(target_id)
        if t is None:
            return False
        wrapup = getattr(orch, "_proxy_wrapup_deadlines", None)
        if isinstance(wrapup, dict):
            wrapup.pop(target_id, None)
        runs = orch.store.list_runs(target_id=target_id)
        prior = t["paused_from_status"] if "paused_from_status" in t.keys() and t["paused_from_status"] else None
        if prior in ("queued", "scouting", "verifying", "chaining"):
            restored = str(prior)
        else:
            restored = "chaining" if any(str(r["role"]) == "chainer" for r in runs) else "scouting"
        orch.store.resume_target_status(target_id, restored, cleared_by="operator")

        # Clear transient 410 watchdog latch and reset prior errored/refused runs to `ended` so
        # solo (`dispatch_solo_target`) and template-1 (`_can_spawn_web_role`) get a fresh retry budget.
        watchdog_state = getattr(orch, "_web_watchdog_state", None)
        retry_after = getattr(orch, "retry_after", None)
        had_errored_deep = False
        for run in runs:
            rid = str(run["run_id"])
            rstatus = str(run["status"] or "")
            if rstatus in ("errored", "safety_refusal"):
                if str(run["role"]) == "web_deep":
                    had_errored_deep = True
                orch.store.update_run_status(rid, "ended", ended=True)
            if isinstance(watchdog_state, dict):
                st = watchdog_state.get(rid)
                if isinstance(st, dict) and st.pop("gone_410_paused", None) is not None:
                    orch.store.update_run_sync(rid, watchdog_state_json=json.dumps(st, sort_keys=True, default=str))
            if isinstance(retry_after, dict) and rid in retry_after:
                retry_after.pop(rid, None)
                orch.store.update_run_sync(rid, retry_count=0, clear_retry_after=True)

        # Relay variant (`var-08-relay`): restore `relay_state` cleanly so paused/errored waves
        # relaunch on the next tick instead of immediately re-pausing in `_pause_errored_wave()`.
        relay_state = orch.store.get_relay_state(target_id)
        if relay_state is not None:
            deep_live = orch.store.live_run(target_id, "web_deep")
            current_wave = int(relay_state["current_wave"] or 0)
            wave_state = str(relay_state["wave_state"] or "idle")
            if deep_live is not None:
                if wave_state == "paused":
                    orch.store.upsert_relay_state(
                        target_id,
                        wave_state="running",
                        active_run_id=str(deep_live["run_id"]),
                    )
            elif current_wave >= 1 and (wave_state == "paused" or had_errored_deep):
                if current_wave <= 1:
                    orch.store.upsert_relay_state(
                        target_id,
                        current_wave=0,
                        wave_state="idle",
                        active_run_id=None,
                        draining_run_id=None,
                        draining_reason=None,
                        wrapup_sent_for_run=None,
                        wrapup_sent_at=None,
                        wrapup_trigger=None,
                    )
                else:
                    orch.store.upsert_relay_state(
                        target_id,
                        current_wave=current_wave - 1,
                        wave_state="archived",
                        active_run_id=None,
                        draining_run_id=None,
                        draining_reason="wave_retry",
                        wrapup_sent_for_run=None,
                        wrapup_sent_at=None,
                        wrapup_trigger=None,
                    )
            elif current_wave == 0 and wave_state == "paused":
                orch.store.upsert_relay_state(target_id, wave_state="idle", active_run_id=None)

        if restored != "queued":
            for run in orch.store.list_runs(target_id=target_id, status="running"):
                if run["current_cand_id"] is not None:
                    n = run["current_cand_id"]
                    orch.post(
                        run,
                        f"Hackbot is going on after a pause. Continue with candidate {n} and finish it with `hb verdict {n} ...`.",
                    )
                else:
                    orch.post(run, "Hackbot is going on after a pause. Continue where you stopped.")
        orch.store.append_event(
            "target_resumed",
            {"target_id": target_id, "surface_type": str(t["surface_type"]), "status": restored},
        )
        return True

    def on_run_turn_end(self, orch: Any, run: Any, assistant_output: str) -> None:
        from hackbot.surfaces.web import pipeline as web_pipe

        web_pipe.on_web_run_turn_end(orch, run, assistant_output)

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
        from hackbot.surfaces.web import pipeline as web_pipe

        tid = str(run["target_id"])
        role = str(run["role"])
        text = base_text
        custom = web_pipe.variant_first_message(
            cfg, store, run=run, target=target, base_text=text, work_path=work_path, notes_path=notes_path
        )
        if custom:
            text = custom
        role_opts = dict(web_pipe.variant_role_options(cfg, store, run=run, target=target) or {})

        prog = store.get_program(str(target["program_id"]))
        pol = str(prog["policy_text"] or "").strip() if prog else ""
        if pol and "## Program Rules & Engagement Policy" not in text:
            if role == "final_gate":
                policy_root = notes_path
                policy_root.mkdir(parents=True, exist_ok=True)
                policy_file = notes_path / "program-policy.md"
            else:
                policy_root = self._shared_dir(cfg, target, tid)
                policy_root.mkdir(parents=True, exist_ok=True)
                policy_file = policy_root / "program-policy.md"
            policy_ok = False
            if policy_root.is_dir():
                try:
                    safe_write_text(policy_root, policy_file, pol + ("\n" if not pol.endswith("\n") else ""), encoding="utf-8")
                    policy_ok = True
                except SafePathError:
                    policy_ok = False
            text += "\n\n---\n## Program Rules & Engagement Policy\n" + format_inline_policy(
                pol, policy_file=policy_file if policy_ok else None
            )

        sandbox = self.role_sandbox(cfg, store, tid, role, run_id=str(run["run_id"]), cap_token=cap_token)
        if role_opts.get("allow_live_web_tools") is False:
            # Strict 0-RPS offline analyst (e.g., Var 06 web_broad): keep offline even in proxy mode.
            sandbox["allowNetwork"] = False
            sandbox.pop("proxySocketPath", None)
            sandbox.pop("proxyUrl", None)
            sandbox.pop("proxyCaFile", None)
            sandbox.pop("proxyNoProxy", None)
        elif sandbox.get("proxySocketPath"):
            eff_rps = cfg.effective_host_rps(float(prog["max_rps"]) if prog else cfg.max_rps_per_host)
            text += (
                "\n\n---\n"
                "## Native Web Network via Kernel-Enforced Local Scope Proxy\n"
                "- Your sandbox runs in an **unshared network namespace** (`--unshare-all`, no `--share-net`, `$HOME` secrets hidden) "
                "bridged strictly over a bind-mounted `AF_UNIX` socket to `WebScopeProxy`. "
                "`HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, and `HB_PROXY_URL` "
                "are **automatically exported** in every shell command pointing to the in-sandbox loopback bridge. "
                "Run native `curl`, `python3` (`httpx`/`requests`/`websockets`), or `agent-browser --proxy \"$HB_PROXY_URL\"` directly.\n"
                "- **Multi-actor sessions (works inside your sandbox):** Register as many distinct named test accounts as needed via "
                "`hb session import <actor> --from-flow <flow_id>` or `hb session set <actor> --cookies-stdin` (e.g. `user_a`, `user_b`, `user_c`, `staff`, `org_b`; keeping raw cookies off argv), verify via `hb session check`, "
                "then pass `-H 'X-HB-Actor: <actor>'` or `-H 'X-HB-Actor: unauth'`. "
                "The proxy keeps zero shared cookie jar and binds strictly the chosen actor's credentials.\n"
                f"- The proxy transparently enforces scope/redirects/SSRF, `<= {eff_rps:g} RPS/host` + WAF cooldowns, "
                "program safe-harbor headers, and stamps `X-HB-Flow-Id: flow_...` on every response (accepted directly as `proof_flows` by `hb verdict`).\n"
                "- **Direct egress is kernel-blocked** (`ENETUNREACH`/`ECONNREFUSED` for any socket bypassing the proxy, including raw TCP/UDP/DNS/TLS): "
                "if the proxy refuses connections, report the failure immediately and stop.\n"
            )

        attach_stop_hook = (
            role in ("web_deep", "web_broad")
            and role_opts.get("allow_live_web_tools", True) is not False
            and role_opts.get("enable_stop_hook", True) is not False
        )
        return {
            "text": text,
            "sandbox": sandbox,
            "role_options": role_opts,
            "stop_hook": {"role": role, "timeout": WEB_COVERAGE_HOOK_TIMEOUT_S} if attach_stop_hook else None,
            "sync_cache_dir": None,
        }

    def prepare_candidate_assignment(
        self,
        store: "HuntStore",
        cfg: "HackbotConfig",
        target_id: str,
        cand: Any,
        run: Any,
    ) -> str | None:
        if str(run["role"]) != "final_gate":
            return None
        from hackbot.surfaces.web import pipeline as web_pipe

        return web_pipe.prepare_final_gate_candidate(store, cfg, target_id, cand, run)

    async def _start_proxy(self, orch: Any, target_id: str) -> Any:
        from hackbot.surfaces.web import proxy as proxy_mod

        t = orch.store.get_target(target_id)
        shared = self._shared_dir(orch.cfg, t, target_id)
        shared.mkdir(parents=True, exist_ok=True)
        proxy = proxy_mod.WebScopeProxy(
            orch.store,
            orch.cfg,
            target_id,
            port=0,
            allow_local_fixture_scope=bool(getattr(orch.cfg, "allow_local_fixture_scope", False)),
            upstream_transport=orch.cfg.upstream_transport(),
            notifier=getattr(orch, "notifier", None),
        )
        await proxy.start()
        orch._web_proxies[target_id] = proxy
        return proxy

    @staticmethod
    def _probe_proxy_pid_diag(pjson: Path) -> dict[str, Any]:
        """Inspect persisted proxy state JSON to report whether the owning PID is alive or gone."""
        diag: dict[str, Any] = {"state_file_exists": pjson.is_file(), "orch_pid": os.getpid()}
        if not (pjson.is_file() and not pjson.is_symlink()):
            return diag
        try:
            pdata = json.loads(pjson.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            diag["state_parse_error"] = str(exc)[:200]
            return diag
        if not isinstance(pdata, dict):
            return diag
        raw_pid = pdata.get("pid")
        if isinstance(raw_pid, int) and raw_pid > 0:
            diag["state_pid"] = raw_pid
            diag["same_process"] = raw_pid == os.getpid()
            try:
                os.kill(raw_pid, 0)
                diag["state_pid_alive"] = True
            except ProcessLookupError:
                diag["state_pid_alive"] = False
            except PermissionError:
                diag["state_pid_alive"] = True
            except OSError as exc:
                diag["state_pid_alive"] = False
                diag["state_pid_probe_error"] = str(exc)[:120]
        if pdata.get("started_at"):
            diag["state_started_at"] = str(pdata["started_at"])
        return diag

    async def _hard_fail_dead_proxy(
        self,
        orch: Any,
        target_id: str,
        proxy_url: str,
        reason: str,
        *,
        diagnostics: dict[str, Any] | None = None,
    ) -> None:
        """Hard-fail every active run and halt the target when its local scope proxy dies.
        Never allow silent direct-egress fallback."""
        from hackbot.surfaces.web import proxy as proxy_mod

        pjson = proxy_mod.proxy_state_path(orch.cfg, target_id)
        diag: dict[str, Any] = self._probe_proxy_pid_diag(pjson)
        proxy_obj = orch._web_proxies.get(target_id)
        if proxy_obj is not None and hasattr(proxy_obj, "diagnostic_state"):
            with contextlib.suppress(Exception):
                diag["in_process_proxy"] = proxy_obj.diagnostic_state()
        if diagnostics:
            diag.update(diagnostics)
        logging.getLogger("hackbot.orchestrator").error(
            "web_proxy_dead target=%s proxy=%s reason=%s diag=%s — hard-failing active runs",
            target_id,
            proxy_url,
            reason,
            json.dumps(diag, sort_keys=True),
        )
        failed_runs: list[str] = []
        for run in orch.store.list_runs(target_id=target_id, status="running"):
            rid = str(run["run_id"])
            failed_runs.append(rid)
            orch.store.update_run_status(rid, "errored", ended=True)
            orch.store.set_current_cand(rid, None)
            if hasattr(orch, "_requeue_held_candidate"):
                orch._requeue_held_candidate(str(run["role"]), run["current_cand_id"])
            await orch._end(rid)
        proxy = orch._web_proxies.pop(target_id, None)
        if proxy is not None:
            with contextlib.suppress(Exception):
                await proxy.stop()

        with contextlib.suppress(OSError, ValueError):
            pjson.unlink(missing_ok=True)
        with contextlib.suppress(OSError, ValueError):
            proxy_mod.proxy_socket_path(orch.cfg, target_id).unlink(missing_ok=True)
        orch.store.append_event(
            "web_proxy_dead",
            {
                "target_id": target_id,
                "proxy_url": proxy_url,
                "reason": reason,
                "failed_runs": failed_runs,
                "diagnostics": diag,
            },
        )
        orch._pause(target_id, f"web_proxy_dead: scope proxy {proxy_url} died ({reason}); halted {len(failed_runs)} active run(s)")

    async def check_runtime_health(self, orch: Any, target_id: str) -> bool:
        """Verify/start the local transparent scope proxy for *target_id* when `web_proxy_enabled=True`."""
        t = orch.store.get_target(target_id)
        if t is None:
            return False
        if str(t["status"]) == "queued" and not self._check_anti_ai_eligible(orch, target_id, t):
            return False
        if not getattr(orch.cfg, "web_proxy_enabled", False):
            return True
        from hackbot.surfaces.web import proxy as proxy_mod

        proxy = orch._web_proxies.get(target_id)
        if proxy is not None:
            if not proxy.is_alive():
                await self._hard_fail_dead_proxy(orch, target_id, proxy.url, "server not serving")
                return False
            ok, reason = await proxy_mod.probe_proxy_socket(str(proxy.socket_path))
            if not ok:
                await self._hard_fail_dead_proxy(orch, target_id, proxy.url, reason)
                return False
            ok, reason = await proxy_mod.probe_proxy_url(proxy.url)
            if not ok:
                await self._hard_fail_dead_proxy(orch, target_id, proxy.url, reason)
                return False
            return True

        live_net_runs = [
            r
            for r in orch.store.list_runs(target_id=target_id, status="running")
            if str(r["role"]) in ("cartographer", "web_broad", "web_deep", "verifier", "chainer")
        ]
        pjson = proxy_mod.proxy_state_path(orch.cfg, target_id)
        stale_url = "(missing)"
        stale_sock = ""
        if pjson.is_file() and not pjson.is_symlink():
            try:
                pdata = json.loads(pjson.read_text(encoding="utf-8", errors="replace"))
                if isinstance(pdata, dict):
                    if pdata.get("proxy_url"):
                        stale_url = str(pdata["proxy_url"])
                    if pdata.get("proxy_socket"):
                        stale_sock = str(pdata["proxy_socket"])
            except Exception:
                stale_url = "(corrupt proxy state)"
        if live_net_runs:
            ok_url, reason_url = (await proxy_mod.probe_proxy_url(stale_url)) if stale_url.startswith("http") else (False, "missing proxy state")
            ok_sock, reason_sock = (await proxy_mod.probe_proxy_socket(stale_sock)) if stale_sock else (False, "missing proxy_socket")
            if not ok_url or not ok_sock:
                reason = reason_url if not ok_url else reason_sock
                await self._hard_fail_dead_proxy(
                    orch, target_id, stale_url, f"proxy dead while {len(live_net_runs)} live run(s) active: {reason}"
                )
                return False
            return True
        try:
            await self._start_proxy(orch, target_id)
            log.info("web_proxy_restored target=%s url=%s", target_id, orch._web_proxies[target_id].url)
            return True
        except Exception as exc:
            await self._hard_fail_dead_proxy(orch, target_id, stale_url, f"failed to start scope proxy: {exc}")
            return False

    async def cleanup_target(self, orch: Any, target_id: str) -> None:
        now = parse_iso_ts(utc_now_iso()).timestamp()
        wrapup_s = float(getattr(orch.cfg, "paused_proxy_wrapup_seconds", 300.0))
        t = orch.store.get_target(target_id)
        if t is None or t["status"] in ("done", "archived"):
            orch._proxy_wrapup_deadlines.pop(target_id, None)
            proxy = orch._web_proxies.pop(target_id, None)
            if proxy is not None:
                with contextlib.suppress(Exception):
                    await proxy.stop()
            return
        if t["status"] == "paused":
            live_runs = orch.store.list_runs(target_id=target_id, status="running")
            if live_runs:
                deadline = orch._proxy_wrapup_deadlines.setdefault(target_id, now + wrapup_s)
                if now < deadline:
                    return
            orch._proxy_wrapup_deadlines.pop(target_id, None)
            proxy = orch._web_proxies.pop(target_id, None)
            if proxy is not None:
                with contextlib.suppress(Exception):
                    await proxy.stop()
        else:
            orch._proxy_wrapup_deadlines.pop(target_id, None)

    async def maybe_steer_run(self, orch: Any, run: Any, now: float) -> None:
        """Behavioral mid-turn steer & multi-path 410 dead-target breaker for busy live web hunters."""
        rid = str(run["run_id"])
        tid = str(run["target_id"])
        role = str(run["role"])
        chat_id = str(run["chat_id"] or "")
        if not chat_id:
            return
        try:
            from hackbot.surfaces.web import watchdog

            state = orch._web_watchdog_state.setdefault(rid, {})
            before_json = safe_json_dumps(state)
            await orch._ensure_run_session_id(run)

            gone = watchdog.is_target_gone_410(orch.store, tid, now=now)
            if gone is not None and not state.get("gone_410_paused"):
                state["gone_410_paused"] = True
                orch.store.set_run_watchdog_state(rid, state)
                paths_str = ", ".join(gone["distinct_paths"][:4])
                orch._pause(tid, f"target_gone_410: {gone['consecutive_410']} consecutive HTTP 410 Gone across {paths_str}")
                orch.store.append_event("target_gone_410", {"run_id": rid, "target_id": tid, "role": role, **gone})
                log.warning("target_gone_410 target=%s run=%s paths=%s", tid, rid, gone["distinct_paths"])
                stop_prompt = (
                    f"[Target Unavailable — 410 Gone] {gone['consecutive_410']} consecutive requests across "
                    f"multiple paths ({paths_str}) returned HTTP 410 Gone. "
                    "Target has been paused so you do not waste turns against an unavailable host. "
                    "File any already-proved findings now and wrap up."
                )
                await orch.ipc.command(chat_id, {"kind": "steer", "prompt": stop_prompt})
                return

            decision = watchdog.evaluate_web_hunter_steer(orch.store, orch.cfg, run, now=now, state=state)
            if decision is not None:
                trigger, prompt = decision
                orch.store.set_run_watchdog_state(rid, state)
                await orch.ipc.command(chat_id, {"kind": "steer", "prompt": prompt})
                orch.store.update_run_sync(rid, nudge_count=int(run["nudge_count"] or 0) + 1)
                orch.store.append_event(
                    "hunter_steered",
                    {"run_id": rid, "target_id": tid, "role": role, "trigger": trigger},
                )
                log.info("hunter_steered target=%s run=%s role=%s trigger=%s", tid, rid, role, trigger)
                return

            handoff_note = watchdog.should_escalate_unrecovered_fixation(orch.store, run, now=now, state=state)
            if safe_json_dumps(state) != before_json:
                orch.store.set_run_watchdog_state(rid, state)
            if handoff_note is not None:
                state["escalated"] = True
                orch.store.set_run_watchdog_state(rid, state)
                t_row = orch.store.get_target(tid)
                if t_row is not None and t_row["shared_folder"]:
                    with contextlib.suppress(OSError):
                        sf = Path(str(t_row["shared_folder"]))
                        sf.mkdir(parents=True, exist_ok=True)
                        safe_write_text(sf, "watchdog-handoff.md", handoff_note + "\n")
                orch.store.append_event(
                    "watchdog_escalated",
                    {
                        "run_id": rid,
                        "target_id": tid,
                        "role": role,
                        "steer_count": int(state.get("steer_count") or 0),
                        "consecutive_unrecovered_steers": int(state.get("consecutive_unrecovered_steers") or 0),
                    },
                )
                log.warning("watchdog_escalated target=%s run=%s role=%s — rotating session", tid, rid, role)
                await orch.replace(
                    run,
                    f"exhausted {int(state.get('consecutive_unrecovered_steers') or 0)} unrecovered fixation steers; ruled-out handoff written to watchdog-handoff.md",
                )
                return
        except Exception as exc:
            log.warning("hunter_steer_failed run=%s error=%s", rid, exc)

    def target_warning(self, target: Any, program: Any) -> str | None:
        del target
        if program is not None:
            anti_ai = str(program["anti_ai_status"] or "unknown")
            if anti_ai in ("unknown", "restricted"):
                return f"anti_ai_status={anti_ai}: verify program AI policy manually before starting hunt"
        return None

    def has_active_children(self, cfg: "HackbotConfig", run: Any, now: float) -> bool:
        del cfg, run, now
        return False

    def prompt_doc(self, role: str) -> str:
        return "docs/specs/prompts-web.md" if role in WEB_PROMPT_ROLES else "docs/specs/prompts.md"

    def register_target(self, store: "HuntStore", cfg: "HackbotConfig", **kwargs: Any) -> dict[str, Any]:
        """Register a live web target (from catalog, scope import files, or manual scope)."""
        from hackbot.surfaces.base import mint_surface_target_id
        from hackbot.surfaces.web import intake, scope as scope_mod

        from_catalog: str | None = kwargs.get("from_catalog")
        platform: str = str(kwargs.get("platform") or "yeswehack")
        handle: str | None = kwargs.get("handle")
        urls: list[str] | None = kwargs.get("urls")
        excludes: list[str] | None = kwargs.get("excludes")
        import_files: list[str | Path] | None = kwargs.get("import_files")
        import_format: str = str(kwargs.get("import_format") or "auto")
        headers: dict[str, str] | None = kwargs.get("headers")
        name: str = str(kwargs.get("name") or "")
        policy_text: str = str(kwargs.get("policy_text") or "")
        policy_file: str | Path | None = kwargs.get("policy_file")
        campaign_mode: str = str(kwargs.get("campaign_mode") or "bounty")
        max_rps: float = float(kwargs.get("max_rps", 2.0))
        allow_self_lockout: bool = bool(kwargs.get("allow_self_lockout", False))
        ev_score: float | None = kwargs.get("ev_score")
        freshness_tier: str | None = kwargs.get("freshness_tier")
        operator_ev: float = float(kwargs.get("operator_ev", 5.0))
        program_id: str | None = kwargs.get("program_id")
        raw_variant: str | None = kwargs.get("variant")
        explicit_variant = normalize_web_variant(raw_variant) if raw_variant is not None and str(raw_variant).strip() else None

        in_scope = [u.strip() for u in (urls or []) if u.strip()]
        operator_excludes = [e.strip() for e in (excludes or []) if e.strip()]
        out_scope = list(dict.fromkeys(operator_excludes))
        operator_policy = (policy_text or "").strip()
        stale_warning: str | None = None
        entry: dict[str, Any] | None = None
        program_url = ""
        classifications: list[tuple[str, list[str]]] = []
        imported_meta: dict[str, Any] | None = None

        if policy_file is not None:
            if policy_text:
                raise ValueError("specify either --policy-text or --policy-file, not both")
            policy_path = Path(policy_file)
            if not policy_path.is_file():
                raise ValueError(f"policy file not found: {policy_file}")
            try:
                policy_text = policy_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise ValueError(f"failed to read policy file {policy_file}: {exc}") from exc
            operator_policy = policy_text.strip()

        if import_files:
            from hackbot.surfaces.web import scope_import

            imported = scope_import.import_scope_files(import_files, fmt=import_format)
            in_scope = list(dict.fromkeys([*in_scope, *imported.include]))
            out_scope = list(dict.fromkeys([*out_scope, *imported.exclude]))
            imported_meta = {
                "files": [str(p) for p in import_files],
                "format": imported.format,
                "formats": list(imported.formats),
                "include_count": len(imported.include),
                "exclude_count": len(imported.exclude),
                "warnings": list(imported.warnings),
            }

        linked_pid = (program_id or "").strip()
        existing_prog = None
        if linked_pid:
            existing_prog = store.get_program(linked_pid)
            if existing_prog is None:
                raise ValueError(f"program {linked_pid!r} not found")

        if from_catalog:
            stale, age_h = intake.catalog_staleness(cfg)
            if stale:
                stale_warning = f"catalog is stale ({age_h}h old; run `hb intake sync`)"
            entry = intake.find_catalog_program(cfg, from_catalog, platform=platform if platform != "other" else None)
            if entry is None:
                raise ValueError(f"program {from_catalog!r} not found in local catalog (run `hb intake sync`)")
            platform = str(entry["platform"])
            handle = str(entry["handle"])
            program_url = str(entry.get("url") or "")
            in_scope = in_scope or list(entry.get("in_scope") or [])
            catalog_out_scope = [str(e).strip() for e in (entry.get("out_of_scope") or []) if str(e).strip()]
            out_scope = list(dict.fromkeys([*catalog_out_scope, *out_scope]))
            catalog_policy = str(entry.get("policy_text") or "")
            policy_text = policy_text or catalog_policy
            classifications.append(
                (str(entry.get("anti_ai_status") or "unknown"), list(entry.get("anti_ai_hits") or []))
            )
            if catalog_policy:
                classifications.append(intake.classify_anti_ai(catalog_policy))

        if operator_policy:
            classifications.append(intake.classify_anti_ai(operator_policy))

        existing_scope: dict[str, Any] = safe_json_loads(existing_prog["scope_json"], {}) if existing_prog is not None else {}
        existing_in_scope = [str(u).strip() for u in (existing_scope.get("include") or []) if str(u).strip()]
        existing_out_scope = [str(e).strip() for e in (existing_scope.get("exclude") or []) if str(e).strip()]
        merged_in_scope = list(dict.fromkeys([*existing_in_scope, *in_scope])) if existing_prog is not None else in_scope
        merged_out_scope = list(dict.fromkeys([*existing_out_scope, *out_scope])) if existing_prog is not None else out_scope

        clean_handle = "-".join((name or handle or (str(existing_prog["handle"]) if existing_prog is not None else "")).split()).strip()
        if not clean_handle:
            raise ValueError("add-web requires --from-catalog <handle> or --handle <name>")
        if not merged_in_scope:
            raise ValueError("add-web requires at least one in-scope --url, --import-file, or catalog entry with in_scope assets")

        merged_in_scope = scope_mod.validate_scope_entries(merged_in_scope, kind="include")
        merged_out_scope = scope_mod.validate_scope_entries(merged_out_scope, kind="exclude")

        effective_policy = policy_text or (str(existing_prog["policy_text"] or "") if existing_prog is not None else "")
        if existing_prog is not None:
            existing_status = str(existing_prog["anti_ai_status"] or "unknown").strip().lower()
            classifications.append((existing_status, []))
            existing_policy = str(existing_prog["policy_text"] or "").strip()
            if existing_policy:
                classifications.append(intake.classify_anti_ai(existing_policy))
        anti_ai, anti_ai_hits = intake.merge_anti_ai_status(*classifications)
        if anti_ai == "prohibited":
            url_hint = f" ({program_url})" if program_url else ""
            raise ValueError(
                f"program {clean_handle!r}{url_hint} policy prohibits AI/automated testing ({'; '.join(anti_ai_hits)}); refused"
            )

        explicit_tier: str | None = None
        if freshness_tier is not None:
            explicit_tier = str(freshness_tier).strip().lower()
            if explicit_tier not in intake.FRESHNESS_TIERS:
                raise ValueError(
                    f"invalid freshness_tier {freshness_tier!r}; expected one of {', '.join(intake.FRESHNESS_TIERS)}"
                )

        if ev_score is not None or explicit_tier is not None:
            if explicit_tier is not None:
                target_freshness = explicit_tier
            else:
                target_freshness = str(entry.get("freshness_tier") or "normal") if entry is not None else "normal"
            if ev_score is not None:
                target_ev = round(max(0.0, min(10.0, float(ev_score))), 2)
            elif entry is not None:
                target_ev = intake.compute_ev_score(entry, freshness_tier=target_freshness)
            else:
                target_ev = operator_ev
            target_ev_pinned = 1
        elif entry is not None:
            target_freshness = str(entry.get("freshness_tier") or "normal")
            target_ev = round(max(0.0, min(10.0, float(entry.get("ev_score", operator_ev)))), 2)
            target_ev_pinned = 0
        else:
            target_freshness = "normal"
            target_ev = operator_ev
            target_ev_pinned = 1

        now = utc_now_iso()
        db_mode = "signal_bootstrap" if campaign_mode == "vdp" else "bounty_ev"
        db_plat = platform if platform in ("yeswehack", "intigriti", "hackerone", "bugcrowd", "oss", "local") else "oss"
        clean_rps = max(0.05, min(10.0, float(max_rps)))

        if existing_prog is not None:
            pid = str(existing_prog["program_id"])
            tid = mint_surface_target_id(store, clean_handle, "web")
            scope: dict[str, Any] = dict(existing_scope)
            scope["include"] = merged_in_scope
            scope["exclude"] = merged_out_scope
            scope.setdefault("blocked_paths", [])
            if allow_self_lockout:
                scope["allow_self_lockout_paths"] = True
            merged_headers = dict(safe_json_loads(existing_prog["required_headers_json"], {}) or {})
            merged_headers.update(headers or {})
            prog_plat = str(existing_prog["platform"]) if (platform == "yeswehack" and not from_catalog and str(existing_prog["platform"]) != "oss") else db_plat
            store.upsert_program(
                Program(
                    program_id=pid,
                    platform=prog_plat,  # type: ignore[arg-type]
                    handle=str(existing_prog["handle"]),
                    signal_gated=int(existing_prog["signal_gated"]),
                    auto_signup_allowed=int(existing_prog["auto_signup_allowed"]),
                    max_rps=clean_rps,
                    shared_code_family=existing_prog["shared_code_family"],
                    scope_json=json.dumps(scope, sort_keys=True),
                    approved_scope_hash=compute_scope_hash(scope),
                    approved_by=str(existing_prog["approved_by"] or "operator"),
                    required_headers_json=json.dumps(merged_headers, sort_keys=True),
                    anti_ai_status=anti_ai,
                    policy_text=effective_policy,
                    status=str(existing_prog["status"] or "active"),
                    updated_at=now,
                )
            )
            db_plat = prog_plat
        else:
            tid = f"tgt_{clean_handle}"
            pid = f"prg_{clean_handle}"
            if store.get_target(tid):
                raise ValueError(f"{clean_handle} is already a target")
            scope = {"include": merged_in_scope, "exclude": merged_out_scope, "blocked_paths": []}
            if allow_self_lockout:
                scope["allow_self_lockout_paths"] = True
            store.upsert_program(
                Program(
                    program_id=pid,
                    platform=db_plat,  # type: ignore[arg-type]
                    handle=clean_handle,
                    max_rps=clean_rps,
                    scope_json=json.dumps(scope, sort_keys=True),
                    approved_scope_hash=compute_scope_hash(scope),
                    approved_by="operator",
                    required_headers_json=json.dumps(headers or {}, sort_keys=True),
                    anti_ai_status=anti_ai,
                    policy_text=effective_policy,
                    updated_at=now,
                )
            )
        store.upsert_target(
            Target(
                target_id=tid,
                program_id=pid,
                campaign_mode=db_mode,
                surface_type="web",
                source_path="",
                shared_folder=str(cfg.work_dir / tid / "shared"),
                freshness_tier=target_freshness,
                ev_score=target_ev,
                ev_pinned=target_ev_pinned,
                web_variant=explicit_variant,
                updated_at=now,
            )
        )
        resolved_variant = explicit_variant or resolve_target_web_variant(None, cfg)
        store.append_event(
            "operator",
            {
                "title": "You added a web target",
                "target_id": tid,
                "program_id": pid,
                "platform": db_plat,
                "anti_ai_status": anti_ai,
                "web_variant": resolved_variant,
            },
        )
        out: dict[str, Any] = {
            "ok": True,
            "target": tid,
            "program": pid,
            "platform": db_plat,
            "url": program_url,
            "anti_ai_status": anti_ai,
            "anti_ai_hits": anti_ai_hits,
            "ev_score": target_ev,
            "freshness_tier": target_freshness,
            "ev_pinned": bool(target_ev_pinned),
            "in_scope_count": len(merged_in_scope),
            "out_of_scope_count": len(merged_out_scope),
            "web_variant": resolved_variant,
            "web_variant_label": web_variant_label(resolved_variant),
        }
        warnings: list[str] = []
        if imported_meta is not None:
            out["imported"] = imported_meta
            warnings.extend(imported_meta["warnings"])
        if stale_warning:
            warnings.append(stale_warning)
        if anti_ai in ("unknown", "restricted"):
            url_suffix = f" ({program_url})" if program_url else ""
            warnings.append(
                f"anti_ai_status={anti_ai}: verify program AI policy manually with `hb hq verify-policy {tid} --status allowed|restricted` before starting hunt{url_suffix}"
            )
        if warnings:
            out["warnings"] = warnings
        return out

    def validate_target_update(
        self,
        cfg: "HackbotConfig",
        target: Any,
        program: Any,
        scope: dict[str, Any],
        *,
        policy_text: str | None = None,
    ) -> tuple[dict[str, Any], str, str]:
        """Validate updated web scope via `ScopeChecker` and re-run `intake.classify_anti_ai` (fail-closed on `prohibited`)."""
        del target
        from hackbot.surfaces.web import intake, scope as scope_mod

        validated = dict(scope)
        in_scope = [str(u).strip() for u in (validated.get("include") or []) if str(u).strip()]
        if not in_scope:
            raise ValueError("web target requires at least one in-scope --url")
        validated["include"] = scope_mod.validate_scope_entries(in_scope, kind="include")
        validated["exclude"] = scope_mod.validate_scope_entries(
            [str(e).strip() for e in (validated.get("exclude") or []) if str(e).strip()],
            kind="exclude",
        )
        validated.setdefault("blocked_paths", [])

        if policy_text is not None:
            new_policy_text = policy_text
            new_anti_ai, anti_ai_hits = intake.classify_anti_ai(new_policy_text)
        else:
            new_policy_text = str(program["policy_text"] or "")
            classified_status, classified_hits = intake.classify_anti_ai(new_policy_text)
            new_anti_ai, anti_ai_hits = intake.merge_anti_ai_status(
                (str(program["anti_ai_status"] or "unknown").strip().lower(), []),
                (classified_status, classified_hits),
            )
        if new_anti_ai == "prohibited":
            raise ValueError(
                f"program {program['handle']!r} policy prohibits AI/automated testing ({'; '.join(anti_ai_hits)}); refused"
            )

        scope_json = json.dumps(validated, sort_keys=True)
        approved_scope_hash = compute_scope_hash(validated)
        # Validate full ScopeChecker construction before persisting any change.
        scope_mod.ScopeChecker(
            scope_json,
            approved_scope_hash,
            anti_ai_status=new_anti_ai,
            allow_local_fixture=bool(getattr(cfg, "allow_local_fixture_scope", False)),
        )
        return validated, new_policy_text, new_anti_ai

    def make_submitter(self, cfg: "HackbotConfig") -> Any:
        from hackbot.surfaces.web.browse import BountyChromeSubmitter

        return BountyChromeSubmitter(cfg)

    def make_browser_broker(self, store: "HuntStore", cfg: "HackbotConfig") -> Any:
        from hackbot.surfaces.web.browse import BrowserABroker

        return BrowserABroker(store, config=cfg)

    def compile_dossier(self, store: "HuntStore", target_id: str, shared: Path) -> Path | None:
        return compile_surface_dossier(store, target_id, shared)

    def describe_session_auth(self, session_row: Any) -> dict[str, Any]:
        from hackbot.surfaces.web.jwt_proto import describe_session_auth

        return describe_session_auth(session_row)

    def make_scope_checker(
        self,
        scope_obj: dict[str, Any],
        approved_scope_hash: str,
        *,
        anti_ai_status: str = "unknown",
        allow_local_fixture: bool = False,
    ) -> Any:
        from hackbot.surfaces.web.scope import ScopeChecker

        return ScopeChecker(
            scope_obj,
            approved_scope_hash,
            anti_ai_status=anti_ai_status,
            allow_local_fixture=allow_local_fixture,
        )

    def detect_captcha_or_auth_wall(self, text: str) -> str | None:
        from hackbot.surfaces.web.browse import detect_captcha_or_auth_wall

        return detect_captcha_or_auth_wall(text)

    def role_sandbox(
        self,
        cfg: "HackbotConfig",
        store: "HuntStore",
        target_id: str,
        role: str,
        run_id: str | None = None,
        *,
        cap_token: str | None = None,
    ) -> dict[str, object]:
        t = store.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        out = run_sandbox(cfg, store, target_id, hunter=False)
        # Kernel-enforced proxy-only networking: keep `--unshare-all` (allowNetwork=False) for all web roles
        # and route live web traffic exclusively through a bind-mounted host-owned AF_UNIX socket (`proxySocketPath`,
        # configured in host-owned `<var_dir>/proxies/<target_id>.json`) bridged to a local loopback listener
        # inside the unshared network namespace.
        out.pop("hostsFile", None)
        live_web_role = role in ("cartographer", "web_broad", "web_deep", "verifier", "chainer")
        if live_web_role:
            from hackbot.variants import resolve_web_variant

            opts = resolve_web_variant(resolve_target_web_variant(t, cfg)).role_options(
                cfg, store, run={"role": role, "target_id": target_id}, target=t
            ) or {}
            if opts.get("allow_live_web_tools") is False:
                live_web_role = False
        out["allowNetwork"] = False
        out["surface"] = "web"
        out["socketPath"] = str(cfg.gateway_socket_path)
        shared_dir = self._shared_dir(cfg, t, target_id)
        shared = str(shared_dir)
        proxy_invalid_reason = ""
        raw_proxy_url = ""
        if live_web_role:
            from hackbot.surfaces.web.proxy import (
                probe_proxy_socket_sync,
                probe_proxy_url_sync,
                proxy_state_path,
                validate_proxy_ca_bundle,
                validate_proxy_socket,
                validate_proxy_url,
            )

            pjson = proxy_state_path(cfg, target_id)
            if pjson.is_symlink():
                proxy_invalid_reason = f"proxy state file must not be a symlink: {pjson}"
            elif pjson.is_file():
                pdata = safe_json_loads(pjson.read_text(encoding="utf-8", errors="replace"), {})
                if isinstance(pdata, dict) and pdata.get("proxy_url"):
                    raw_url = str(pdata["proxy_url"]).strip()
                    try:
                        validate_proxy_url(raw_url)
                        validated_ca: Path | None = None
                        if pdata.get("ca_bundle"):
                            validated_ca = validate_proxy_ca_bundle(cfg, str(pdata["ca_bundle"]))
                        validated_sock: Path | None = None
                        if pdata.get("proxy_socket"):
                            validated_sock = validate_proxy_socket(cfg, target_id, str(pdata["proxy_socket"]))
                    except ValueError as exc:
                        proxy_invalid_reason = str(exc)
                    else:
                        if validated_sock is not None:
                            out["proxySocketPath"] = str(validated_sock)
                        raw_proxy_url = raw_url
                        if run_id and "://" in raw_url and "@" not in raw_url:
                            scheme, rest = raw_url.split("://", 1)
                            cred = f"{run_id}:{cap_token}" if cap_token else run_id
                            out["proxyUrl"] = f"{scheme}://{cred}@{rest}"
                        else:
                            out["proxyUrl"] = raw_url
                        if validated_ca is not None:
                            out["proxyCaFile"] = str(validated_ca)
                        if pdata.get("allow_local_fixture_scope"):
                            out["proxyNoProxy"] = ""
                else:
                    proxy_invalid_reason = f"corrupt or empty proxy state file: {pjson}"
        if live_web_role and getattr(cfg, "web_proxy_enabled", False):
            # Fail closed: never launch a live web sandbox without a live, reachable scope proxy
            # (NO silent direct-egress or TCP-only fallback).
            proxy_socket = str(out.get("proxySocketPath") or "").strip()
            if not raw_proxy_url or not proxy_socket:
                detail = f" ({proxy_invalid_reason})" if proxy_invalid_reason else ""
                raise RuntimeError(f"web_proxy_dead: missing or invalid live proxy state/socket for target {target_id}{detail} (refusing direct egress)")
            alive, reason = probe_proxy_socket_sync(proxy_socket)
            if not alive:
                raise RuntimeError(f"web_proxy_dead: scope proxy socket {proxy_socket} for target {target_id} is not reachable ({reason})")
            alive, reason = probe_proxy_url_sync(raw_proxy_url)
            if not alive:
                raise RuntimeError(f"web_proxy_dead: scope proxy {raw_proxy_url} for target {target_id} is not reachable ({reason})")
        notes = str(notes_path(cfg, target_id, role, run_id=run_id))
        if role in ("cartographer", "web_broad", "web_deep"):
            out["readOnlyRoots"] = []
            out["writableRoots"] = [shared, notes]
        elif role == "chainer":
            out["readOnlyRoots"] = [shared]
            out["writableRoots"] = [notes]
        elif role == "final_gate":
            # Stage 3 final_gate: strictly isolated per-run notes folder, zero access to hunter shared/.
            out["readOnlyRoots"] = []
            out["writableRoots"] = [notes]
        else:
            # Verifier: zero-trust isolation — NO shared/ mount.
            out["readOnlyRoots"] = []
            out["writableRoots"] = [notes]
        return out

    def validate_proof(
        self,
        cfg: "HackbotConfig",
        store: "HuntStore",
        run: Any,
        cand: Any,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Gateway-verified Web Proof Validation (implementation.md §3.4):
        1. At least one SQLite-verified `proof_flows`, `oob_hits`, or `artifacts` entry (no fabricated outputs).
        2. Verified `control_flows` or explicit `no_control_reason`.
        3. Observed-impact CVSS 3.1 vector + severity + CWE validated via `core/cvss.py`.
        """
        target_id = str(cand["target_id"])

        def _as_str_list(val: Any) -> list[str]:
            if val is None:
                return []
            if isinstance(val, str):
                return [x.strip() for x in val.split(",") if x.strip()]
            return [str(x).strip() for x in val if str(x).strip()]

        proof_flows = _as_str_list(payload.get("proof_flows"))
        oob_hits = _as_str_list(payload.get("oob_hits"))
        artifacts = _as_str_list(payload.get("artifacts"))
        control_flows = _as_str_list(payload.get("control_flows"))
        no_control_reason = str(payload.get("no_control_reason") or "").strip()

        if not (proof_flows or oob_hits or artifacts):
            raise ValueError(
                "proved web verdict requires verified proof_flows, oob_hits, or artifacts (prose-only proofs refused)"
            )
        if not control_flows and not no_control_reason:
            raise ValueError(
                "proved web verdict requires control_flows (negative control) or explicit no_control_reason"
            )
        overlap = sorted(set(proof_flows) & set(control_flows))
        if overlap:
            raise ValueError(
                f"proof_flows and control_flows must be disjoint; overlapping flow_id(s): {', '.join(overlap)}"
            )

        for fid in proof_flows + control_flows:
            obs = store.get_observation(fid)
            if obs is None or str(obs["target_id"]) != target_id:
                raise ValueError(f"flow_id {fid!r} not found in gateway observations for target {target_id}")
        for hid in oob_hits:
            hit = store.get_oob_hit(hid)
            if hit is None or str(hit["target_id"]) != target_id:
                raise ValueError(f"oob_hit_id {hid!r} not found in gateway oob_hits for target {target_id}")
            source_status = str(hit["source_status"] if "source_status" in hit.keys() else "valid").strip().lower()
            if source_status != "valid":
                source_reason = str(hit["source_reason"] if "source_reason" in hit.keys() else "").strip()
                reason_suffix = f" ({source_reason})" if source_reason else ""
                raise ValueError(
                    f"oob_hit_id {hid!r} has invalid source_status={source_status!r}{reason_suffix}; "
                    "cannot cite unverified or self-originated OOB callbacks as proof"
                )
            hit_ts = str(
                (hit["interaction_at"] if "interaction_at" in hit.keys() and hit["interaction_at"] else hit["received_at"])
                or ""
            ).strip()
            if not store.has_observation_at_or_before(target_id, hit_ts):
                raise ValueError(
                    f"oob_hit_id {hid!r} has no prior gateway observation for target {target_id} at or before {hit_ts!r}"
                )
        t = store.get_target(target_id)
        allowed_roots: list[Path] = [
            notes_path(cfg, target_id, str(run["role"]), run_id=str(run["run_id"])),
        ]
        if t and t["shared_folder"]:
            allowed_roots.append(Path(str(t["shared_folder"])))
        resolved_artifacts: list[str] = []
        for art in artifacts:
            try:
                p = fs_safe.resolve_confined_path(art, allowed_roots, require_file=True)
            except (ValueError, OSError) as exc:
                raise ValueError(f"artifact path rejected: {exc}") from exc
            resolved_artifacts.append(str(p))

        severity = str(payload.get("severity") or "").strip().lower()
        cvss_vec = str(payload.get("cvss") or payload.get("cvss_vector") or "").strip()
        cwe = str(payload.get("cwe") or "").strip()
        rubric = " ".join(str(payload.get("rubric") or "").split())
        if severity not in ("low", "medium", "high", "critical"):
            raise ValueError("proved verdict requires severity in low|medium|high|critical")
        if not cvss_vec:
            raise ValueError("proved verdict requires a CVSS 3.1 vector")
        if why := cvss.check(severity, cvss_vec, rubric=rubric):
            raise ValueError(why)
        if not cwe or not cwe.upper().startswith("CWE-"):
            raise ValueError("proved verdict requires a valid CWE (e.g. CWE-639)")

        out: dict[str, Any] = {
            "proof_artifacts_json": json.dumps(
                {
                    "proof_flows": proof_flows,
                    "control_flows": control_flows,
                    "no_control_reason": no_control_reason or None,
                    "oob_hits": oob_hits,
                    "artifacts": resolved_artifacts,
                }
            ),
            "severity": severity,
            "cvss_vector": cvss.normalize(cvss_vec),
            "cwe": cwe.upper(),
        }
        if payload.get("primitive_summary"):
            out["primitive_summary"] = str(payload["primitive_summary"]).strip()
        if payload.get("origin_tag"):
            out["origin_tag"] = str(payload["origin_tag"]).strip()
        return out

    def coverage_check(
        self,
        cfg: "HackbotConfig",
        store: "HuntStore",
        target_id: str,
        *,
        role: str | None = None,
        run_id: str | None = None,
        transcript_path: str | Path | None = None,
    ) -> dict[str, Any]:
        from hackbot.surfaces.web.coverage import evaluate_web_coverage

        return evaluate_web_coverage(
            cfg,
            store,
            target_id,
            role=role,
            run_id=run_id,
            transcript_path=transcript_path,
        )

    def refresh_workcopy(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str, role: str) -> Path:
        p = notes_path(cfg, target_id, role)
        p.mkdir(parents=True, exist_ok=True)
        return p

    def remove_workcopies(self, cfg: "HackbotConfig", target_id: str) -> None:
        return None

    def proxy_control_paths(self, cfg: "HackbotConfig", target_id: str) -> tuple[Path, Path] | None:
        from hackbot.surfaces.web.proxy import proxy_control_socket_path, proxy_control_token_path

        return (proxy_control_socket_path(cfg, target_id), proxy_control_token_path(cfg, target_id))
