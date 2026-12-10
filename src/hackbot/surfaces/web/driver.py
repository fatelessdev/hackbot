"""Live Web / SPA / API SurfaceDriver (`surfaces/web/driver.py`, Hackbot v8)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from hackbot.core import cvss, fs_safe
from hackbot.core.paths import SafePathError, notes_path, run_sandbox, safe_mkdir, safe_read_text, safe_write_text
from hackbot.core.util import safe_json_loads, utc_now_iso

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

WEB_ROLES = ("cartographer", "web_broad", "web_deep", "verifier", "jury", "chainer", "final_gate")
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
    sessions = store.list_sessions(target_id)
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
    idx_path = shared / "evidence-index.json"
    if shared.is_dir():
        try:
            idx = safe_json_loads(safe_read_text(shared, idx_path, encoding="utf-8", errors="replace"), {})
        except (SafePathError, OSError):
            idx = {}
        if isinstance(idx, dict):
            tech_stack = [str(x) for x in (idx.get("tech_stack") or []) if str(x).strip()][:25]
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
        f"- **Platform:** `{platform}` | **Anti-AI Status:** `{anti_ai}` | **Max RPS/host:** `{p['max_rps'] if p else 0.8}`",
        f"- **Required Safe-Harbor Headers:** `{json.dumps(req_headers, sort_keys=True)}`",
    ]
    in_scope_lines = [f"- `{x}`" for x in in_scope[:40]] or ["- *(none recorded)*"]
    out_scope_lines = [f"- `{x}`" for x in out_scope[:30]] or ["- *(none)*"]
    sec2_3_lines: list[str] = [
        "",
        "## 2. Auth Sessions & Seeded Actor Objects",
        *(
            [_fmt_session(s) for s in sessions]
            or ["- *(no sessions stored — register test accounts and run `hb session set user_a --cookies-json '{\"session\":\"...\"}'` inside your sandbox)*"]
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
        f"- **JS Sinks ({len(sinks)}):** {', '.join(f'`{s}`' for s in sinks[:15]) or '*(none observed)*'}",
        f"- **Stitched Workflows ({len(workflows)}):** {wf_line}",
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
        "- Parameter & route discovery (`hb probe <url> --actor user_a --mine-params both` / `--paths ...`).",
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

    def prepare(self, cfg: "HackbotConfig", store: "HuntStore", target_id: str) -> dict[str, Any]:
        """Prepare target workspace folders and compile initial Tier-0 `<shared>/surface-dossier.md` + `unknowns[]`."""
        t = store.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        shared = Path(str(t["shared_folder"]))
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
        from hackbot.surfaces.web.coverage import state_path as cov_state_path
        from hackbot.surfaces.web.ops import inspected_flows_path

        cov_state_path(cfg.var_dir, target_id).unlink(missing_ok=True)
        for p_cov in Path(cfg.var_dir).glob(f"web-coverage-{target_id}-*.json"):
            p_cov.unlink(missing_ok=True)
        inspected_flows_path(cfg.var_dir, target_id).unlink(missing_ok=True)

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

    def role_sandbox(
        self,
        cfg: "HackbotConfig",
        store: "HuntStore",
        target_id: str,
        role: str,
        run_id: str | None = None,
    ) -> dict[str, object]:
        t = store.get_target(target_id)
        if t is None:
            raise KeyError(f"target {target_id} not found")
        out = run_sandbox(cfg, store, target_id, hunter=False)
        # Web proxy architecture: retire `--unshare-net` airgap for live web roles so agents can run native
        # curl/python3/httpx/websockets/agent-browser while bwrap still hides operator $HOME secrets and routes
        # traffic through Hackbot's local transparent Scope/Rate/Header/Flow Proxy (host-owned `<var_dir>/proxies/<target_id>.json`).
        out.pop("hostsFile", None)
        live_web_role = role in ("cartographer", "web_broad", "web_deep", "verifier", "chainer")
        if live_web_role:
            from hackbot.surfaces.web import pipeline as web_pipe

            if hasattr(web_pipe, "variant_role_options"):
                opts = web_pipe.variant_role_options(cfg, store, run={"role": role, "target_id": target_id}, target=t) or {}
                if opts.get("allow_live_web_tools") is False:
                    live_web_role = False
        out["allowNetwork"] = bool(live_web_role)
        out["surface"] = "web"
        out["socketPath"] = str(cfg.gateway_socket_path)
        shared = str(t["shared_folder"])
        proxy_invalid_reason = ""
        if live_web_role:
            from hackbot.surfaces.web.proxy import (
                probe_proxy_url_sync,
                proxy_state_path,
                validate_proxy_ca_bundle,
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
                    except ValueError as exc:
                        proxy_invalid_reason = str(exc)
                    else:
                        out["proxyUrl"] = raw_url
                        if validated_ca is not None:
                            out["proxyCaFile"] = str(validated_ca)
                        if pdata.get("allow_local_fixture_scope"):
                            out["proxyNoProxy"] = ""
                else:
                    proxy_invalid_reason = f"corrupt or empty proxy state file: {pjson}"
        if live_web_role and getattr(cfg, "web_proxy_enabled", False):
            # Fail closed: never launch a live-network web sandbox without a live, reachable scope proxy
            # (NO silent direct-egress fallback).
            proxy_url = str(out.get("proxyUrl") or "").strip()
            if not proxy_url:
                detail = f" ({proxy_invalid_reason})" if proxy_invalid_reason else ""
                raise RuntimeError(f"web_proxy_dead: missing or invalid live proxy state for target {target_id}{detail} (refusing direct egress)")
            alive, reason = probe_proxy_url_sync(proxy_url)
            if not alive:
                raise RuntimeError(f"web_proxy_dead: scope proxy {proxy_url} for target {target_id} is not reachable ({reason})")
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
            # Verifier / Jury: isolated from mutable hunter shared folder.
            out["readOnlyRoots"] = [shared]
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

    def resume_target(self, orch: Any, target_id: str) -> None:
        t = orch.store.get_target(target_id)
        if t is None:
            return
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
