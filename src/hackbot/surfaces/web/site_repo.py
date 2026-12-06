"""Shared 0-RPS Decompile-First 'Web-as-a-Repo' module (`surfaces/web/site_repo.py`).

Materializes a clean browsable local virtual codebase at `work/<tid>/site-repo/`:
  - `site-repo/manifest.json` (hosts, roles, tech stack, `ssr_fallback`, explicit `unknowns[]`)
  - `site-repo/src/{sourcemap-recovered,unbundled,wasm}/`
  - `site-repo/api/{routes.json,graphql-schema.graphql,openapi-inferred.json,protobuf/,flows-by-endpoint/}`
  - `site-repo/ui/{react-tree.json,event-listeners.json,feature-flags.json,webmcp-tools.json}`
  - `site-repo/evidence-index.json` (summary-first retained index)

Used conditionally by Template 0 variants (`var-04-solo` and `var-07-graph`): when real JS/WASM
source files exist (`should_run_offline_decompile(meta) == True`), an offline 0-RPS `web_broad`
audit writes ranked `<shared>/attack-targets.md`; on SSR/API-only targets (`ssr_fallback == True`),
offline `web_broad` is skipped at 0 tokens / 0 seconds.
"""

from __future__ import annotations

import gzip
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.util import safe_json_loads, utc_now_iso
from hackbot.surfaces.web import js_intel

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_HIDDEN_ROUTE_RE = re.compile(r"""["'`](/api/(?:internal|admin|debug|v\d+|private|staff|beta)/[A-Za-z0-9_./{}:-]+)["'`]""")
_FLAG_RE = re.compile(r"""(?:__FEATURE_FLAGS__|__FLAGS__|featureFlags|isFeatureEnabled|useFlag)[^;\n]{0,120}""")
_CLIENT_ROLE_RE = re.compile(r"""(?:isAdmin|role\s*===?\s*["'](?:admin|staff|owner|superadmin)["']|hasRole\s*\()""")
_DOM_SINK_RE = re.compile(r"""(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(|postMessage\s*\(|eval\s*\()""")
_OBFUSCATED_RE = re.compile(r"""(?:_0x[0-9a-f]{4,}|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){8,})""", re.I)


def site_repo_path(cfg: "HackbotConfig", target_id: str) -> Path:
    return cfg.work_dir / target_id / "site-repo"


def should_run_offline_decompile(meta: dict[str, Any] | None) -> bool:
    """True ONLY when real JS/WASM client source files were recovered (skip on SSR/API-only targets)."""
    if not isinstance(meta, dict):
        return False
    return not bool(meta.get("ssr_fallback", True))


def materialize_site_repo(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    *,
    init_git_repo: bool = False,
    ui_artifacts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Phase 0 (0 LLM tokens): materialize `work/<tid>/site-repo/` from `<shared>/js/`, observations/HARs, and twins."""
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    handle = str(p["handle"]) if p else target_id
    shared = Path(str(t["shared_folder"]))
    (shared / "scratch").mkdir(parents=True, exist_ok=True)
    prim = shared / "primitives.md"
    if not prim.exists():
        prim.write_text("# Parked Primitives (VERIFIED(flow_id))\n\n", encoding="utf-8")
    js_dir = shared / "js"

    repo = site_repo_path(cfg, target_id)
    src_sm = repo / "src" / "sourcemap-recovered"
    src_unb = repo / "src" / "unbundled"
    src_wasm = repo / "src" / "wasm"
    api_dir = repo / "api"
    api_proto = api_dir / "protobuf"
    api_flows = api_dir / "flows-by-endpoint"
    ui_dir = repo / "ui"
    for d in (src_sm, src_unb, src_wasm, api_proto, api_flows, ui_dir):
        d.mkdir(parents=True, exist_ok=True)

    unknowns: list[str] = []
    recovered_files: list[str] = []
    unbundled_files: list[str] = []
    wasm_files: list[str] = []

    if js_dir.is_dir():
        # 1. Unpack `.js.map` source maps into `src/sourcemap-recovered/`
        for sm in sorted(js_dir.rglob("*.map")):
            try:
                written = js_intel.unpack_sourcemap(sm.read_text(encoding="utf-8", errors="replace"), src_sm / sm.stem)
                recovered_files.extend(written)
            except Exception as exc:
                unknowns.append(f"unparseable source map {sm.name}: {exc}")

        # 2. Copy decompiled/unbundled JS & detect obfuscated chunks -> explicit unknowns[]!
        decompiled = js_dir / "decompiled"
        search_roots = [decompiled] if decompiled.is_dir() else [js_dir]
        for root in search_roots:
            for f in sorted(root.rglob("*")):
                if not f.is_file():
                    continue
                if f.suffix.lower() in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".jsx"):
                    rel = f.relative_to(root)
                    dest = src_unb / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    text = f.read_text(encoding="utf-8", errors="replace")
                    dest.write_text(text, encoding="utf-8")
                    unbundled_files.append(str(dest))
                    if _OBFUSCATED_RE.search(text):
                        unknowns.append(f"obfuscated JS chunk detected in {rel} (static recovery partial)")
                elif f.name.endswith(".wasm.dcmp") or f.suffix.lower() == ".wasm":
                    dest = src_wasm / f.name
                    shutil.copy2(f, dest)
                    wasm_files.append(str(dest))

        # Also copy top-level JS files when `decompiled/` only had sourcemaps
        for f in sorted(js_dir.glob("*.js")):
            dest = src_unb / f.name
            if not dest.exists():
                text = f.read_text(encoding="utf-8", errors="replace")
                dest.write_text(text, encoding="utf-8")
                unbundled_files.append(str(dest))
                if _OBFUSCATED_RE.search(text):
                    unknowns.append(f"obfuscated JS chunk detected in {f.name} (static recovery partial)")

    # 3. Extract GraphQL schema, routes, and grouped observations into `site-repo/api/`
    gql_ops: list[dict[str, str]] = []
    seen_gql: set[tuple[str, str]] = set()
    all_src_files = sorted(p_file for p_file in (repo / "src").rglob("*") if p_file.is_file())
    for sf in all_src_files:
        text = sf.read_text(encoding="utf-8", errors="replace")
        for op in js_intel.reconstruct_graphql(text):
            k = (op["type"], op["name"])
            if k not in seen_gql:
                seen_gql.add(k)
                gql_ops.append(op)

    routes = sorted(set(store.read_twin_sidecar(handle, "routes")))
    hosts = sorted(set(store.read_twin_sidecar(handle, "hosts")))
    flows_by_ep: dict[str, list[dict[str, Any]]] = {}
    for obs in store.list_observations(target_id, limit=500):
        ep = f"{obs['method']} {obs['path_shape']}"
        routes_set = set(routes)
        if obs["path_shape"] and obs["path_shape"] not in routes_set:
            routes.append(str(obs["path_shape"]))
        flows_by_ep.setdefault(ep, []).append(
            {"flow_id": str(obs["flow_id"]), "actor": str(obs["actor_profile"]), "status": int(obs["status"]), "host": str(obs["host"])}
        )
    routes = sorted(set(routes))
    (api_dir / "routes.json").write_text(json.dumps({"routes": routes, "count": len(routes)}, indent=2), encoding="utf-8")
    (api_dir / "graphql-schema.graphql").write_text(
        "\n\n".join(f"# {o['type']} {o['name']}\n{o['snippet']}" for o in gql_ops) + ("\n" if gql_ops else ""),
        encoding="utf-8",
    )
    openapi_paths = {r: {"get": {"summary": "Inferred endpoint"}} for r in routes[:200]}
    (api_dir / "openapi-inferred.json").write_text(
        json.dumps({"openapi": "3.0.3", "info": {"title": handle, "version": "inferred"}, "paths": openapi_paths}, indent=2),
        encoding="utf-8",
    )
    for ep, entries in list(flows_by_ep.items())[:100]:
        slug = re.sub(r"[^A-Za-z0-9._-]", "_", ep)[:80]
        (api_flows / f"{slug}.json").write_text(json.dumps({"endpoint": ep, "flows": entries[:25]}, indent=2), encoding="utf-8")

    # 4. Write UI metadata files (`site-repo/ui/`)
    ui = ui_artifacts or {}
    (ui_dir / "react-tree.json").write_text(json.dumps(ui.get("react_tree", {}), indent=2), encoding="utf-8")
    (ui_dir / "event-listeners.json").write_text(json.dumps(ui.get("event_listeners", []), indent=2), encoding="utf-8")
    (ui_dir / "feature-flags.json").write_text(json.dumps(ui.get("feature_flags", {}), indent=2), encoding="utf-8")
    (ui_dir / "webmcp-tools.json").write_text(json.dumps(ui.get("webmcp_tools", []), indent=2), encoding="utf-8")

    # 5. Offline white-box scan for `<shared>/attack-targets.md` (0 RPS!)
    findings = scan_site_repo_targets(repo, gql_ops=gql_ops)
    ssr_fallback = len(all_src_files) == 0
    if ssr_fallback:
        unknowns.append("Minimal or zero frontend JS bundles recovered; switching to SSR/API-first mode (`site-repo/api/`).")

    sessions = store.conn.execute("SELECT actor_profile FROM sessions WHERE target_id=?", (target_id,)).fetchall()
    roles = sorted({str(r["actor_profile"]) for r in sessions})

    manifest = {
        "generated_at": utc_now_iso(),
        "variant": str(getattr(cfg, "web_variant", "template-0")),
        "target_id": target_id,
        "handle": handle,
        "hosts": hosts,
        "roles": roles,
        "ssr_fallback": ssr_fallback,
        "counts": {
            "sourcemap_files": len(recovered_files),
            "unbundled_files": len(unbundled_files),
            "wasm_files": len(wasm_files),
            "routes": len(routes),
            "graphql_ops": len(gql_ops),
            "whitebox_leads": len(findings),
        },
        "unknowns": unknowns,
    }
    (repo / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    evidence_index = {
        "generated_at": utc_now_iso(),
        "routes": routes[:100],
        "graphql_ops": [f"{o['type']} {o['name']}" for o in gql_ops][:100],
        "whitebox_leads": findings[:100],
        "unknowns": unknowns,
    }
    (repo / "evidence-index.json").write_text(json.dumps(evidence_index, indent=2), encoding="utf-8")
    (shared / "evidence-index.json").write_text(json.dumps(evidence_index, indent=2), encoding="utf-8")

    attack_targets_path = write_attack_targets_md(shared, findings, unknowns, ssr_fallback=ssr_fallback)

    if init_git_repo and not (repo / ".git").exists():
        subprocess.run(["git", "init", "-q"], cwd=repo, check=False)
        subprocess.run(["git", "config", "user.email", "hackbot@local"], cwd=repo, check=False)
        subprocess.run(["git", "config", "user.name", "Hackbot"], cwd=repo, check=False)
        subprocess.run(["git", "add", "."], cwd=repo, check=False)
        subprocess.run(["git", "commit", "-q", "-m", "site-repo snapshot"], cwd=repo, check=False)

    return {
        "ok": True,
        "site_repo": str(repo),
        "manifest_path": str(repo / "manifest.json"),
        "attack_targets_path": str(attack_targets_path),
        "ssr_fallback": ssr_fallback,
        "whitebox_leads": len(findings),
        "unknowns": unknowns,
        "llm_tokens_used": 0,
    }


def scan_site_repo_targets(repo: Path, *, gql_ops: list[dict[str, str]] | None = None) -> list[dict[str, Any]]:
    """Pure-offline 0-RPS white-box pattern scan across `site-repo/src/` citing exact `site-repo/src/<file>:<line>`."""
    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    src_root = repo / "src"
    if src_root.is_dir():
        for sf in sorted(src_root.rglob("*")):
            if not sf.is_file():
                continue
            rel = "site-repo/" + str(sf.relative_to(repo)).replace("\\", "/")
            for lineno, line in enumerate(sf.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                for kind, rx in (
                    ("hidden_route", _HIDDEN_ROUTE_RE),
                    ("feature_flag", _FLAG_RE),
                    ("client_only_role_check", _CLIENT_ROLE_RE),
                    ("dom_sink", _DOM_SINK_RE),
                ):
                    m = rx.search(line)
                    if m:
                        key = (kind, rel, lineno)
                        if key not in seen:
                            seen.add(key)
                            hits.append({"kind": kind, "location": f"{rel}:{lineno}", "snippet": m.group(0)[:140]})
    for op in gql_ops or []:
        if op["type"] == "mutation":
            hits.append({"kind": "graphql_mutation", "location": "site-repo/api/graphql-schema.graphql", "snippet": f"mutation {op['name']}"})
    return hits


def write_attack_targets_md(
    shared: Path,
    findings: list[dict[str, Any]],
    unknowns: list[str],
    *,
    ssr_fallback: bool = False,
) -> Path:
    lines = [
        "# White-Box Offline Attack Targets (`site-repo/`, 0 RPS)",
        "",
        f"- **Mode:** {'SSR / API-First Fallback (`site-repo/api/`)' if ssr_fallback else 'Decompiled SPA White-Box Audit (`site-repo/src/`)'}",
        f"- **Offline Leads Indexed:** {len(findings)}",
        "",
        "## Priority Code-Backed Leads (`site-repo/src/<file>:<line>`)",
        *([f"- **[{h['kind']}]** `{h['location']}` — `{h['snippet']}`" for h in findings[:60]] or ["- *(none found statically — inspect `site-repo/api/`)*"]),
        "",
        "## Explicit `unknowns[]`",
        *([f"- {u}" for u in unknowns[:20]] or ["- *(none)*"]),
    ]
    dest = shared / "attack-targets.md"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dest


def start_decompile_target(orch: Any, target_id: str) -> None:
    """Variant 06 startup: live 0-token Stage-0 (when enabled) -> Phase 0 `site-repo/` -> offline 0-RPS `web_broad`."""
    if getattr(orch.cfg, "stage0_live_collect", False):
        from hackbot.surfaces.web.stage0 import collect_live_stage0

        collect_live_stage0(
            orch.store,
            orch.cfg,
            target_id,
            allow_local_fixture_scope=bool(getattr(orch.cfg, "allow_local_fixture_scope", False)),
        )
    materialize_site_repo(orch.store, orch.cfg, target_id)
    orch.new_run(target_id, "web_broad")


def build_decompile_first_message(
    cfg: "HackbotConfig",
    store: "HuntStore",
    *,
    run: Any,
    target: Any,
    base_text: str,
) -> str | None:
    """Variant 06 role-specific white-box briefs for offline `web_broad` and 1-shot live `web_deep`."""
    del store
    role = str(run["role"])
    tid = str(target["target_id"])
    shared = Path(str(target["shared_folder"]))
    repo = site_repo_path(cfg, tid)
    targets_md = shared / "attack-targets.md"
    if role == "web_broad":
        preview = targets_md.read_text(encoding="utf-8", errors="replace")[:3500] if targets_md.is_file() else ""
        return (
            base_text
            + "\n\n---\n"
            + "## Variant 06 — Offline 0-RPS White-Box Audit (`site-repo/`)\n"
            + f"- You have **ZERO live HTTP/browser tools** (strict 0 RPS; do NOT run `curl`, `agent-browser`, or `hb oob`). "
            + f"Keep this offline audit concise (`<= 6` tool steps, target `< 45s`) so `web_deep` can start live proofs right away.\n"
            + f"- Audit `{repo}` (`manifest.json`, `src/sourcemap-recovered/`, `src/unbundled/`, `api/routes.json`, `api/graphql-schema.graphql`, `evidence-index.json`).\n"
            + f"- Update `{targets_md}` with ranked, code-backed leads citing exact `site-repo/src/<file>:<line>` hits, "
            + "authz seams, dark-launch feature flags, GraphQL mutations, and DOM sinks for `web_deep` to verify in 1 shot, then stop.\n\n"
            + preview
            + "\n"
        )
    if role == "web_deep":
        preview = targets_md.read_text(encoding="utf-8", errors="replace")[:4500] if targets_md.is_file() else ""
        return (
            base_text
            + "\n\n---\n"
            + "## Variant 06 — Surgical 1-Shot Live Verification\n"
            + f"- Execute high-precision live proofs from `{targets_md}` (backed by `{repo}`) directly via `curl`/`python3`/`agent-browser` (`HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE` are auto-exported) and `hb` CLI (`hb jwt`, `hb race`, `hb sweep`, `hb oob`).\n"
            + "- **File each proved finding immediately** (`hb candidate add` + `hb verdict <N> <notes>/verdict-<N>.md`) with verified `flow_id`s and negative controls before moving to the next seam.\n\n"
            + preview
            + "\n"
        )
    return None


def dispatch_decompile_target(orch: Any, target_id: str) -> None:
    """Variant 06 dispatch: offline `web_broad` analyst (0 RPS) -> surgical 1-shot `web_deep` -> Fresh `final_gate`."""
    store: HuntStore = orch.store
    t = store.get_target(target_id)
    if t is None:
        return
    shared = Path(str(t["shared_folder"]))
    targets_ready = (shared / "attack-targets.md").is_file()

    runs = store.list_runs(target_id=target_id)
    analyst_live = store.live_run(target_id, "web_broad")
    has_deep = any(r["role"] == "web_deep" and str(r["status"]) in ("running", "done") for r in runs)
    if targets_ready and analyst_live is None and not has_deep:
        orch.new_run(target_id, "web_deep")

    cands = store.list_candidates(target_id)
    tiebreaks = [c for c in cands if str(c["status"]) == "tiebreak"]
    if tiebreaks:
        from hackbot.surfaces.web.pipeline import prepare_final_gate_candidate

        fg_live = store.live_run(target_id, "final_gate")
        if fg_live is None:
            fg_run = orch.new_run(target_id, "final_gate") or store.live_run(target_id, "final_gate")
            if fg_run is not None:
                prepare_final_gate_candidate(store, orch.cfg, target_id, tiebreaks[0], fg_run)
        elif fg_live["current_cand_id"] is None and getattr(orch, "idle", None) and orch.idle(fg_live):
            msg = prepare_final_gate_candidate(store, orch.cfg, target_id, tiebreaks[0], fg_live)
            orch.post(fg_live, msg)

    deep_live = store.live_run(target_id, "web_deep")
    has_done_deep = any(r["role"] == "web_deep" and str(r["status"]) == "done" for r in store.list_runs(target_id=target_id))
    from hackbot.surfaces.web.pipeline import close_idle_final_gate_if_drained

    producers_done = analyst_live is None and deep_live is None and has_done_deep
    if close_idle_final_gate_if_drained(orch, target_id, producers_done=producers_done, tiebreaks=tiebreaks):
        if str(t["status"]) != "done":
            store.set_target_status(target_id, "done")
            store.append_event("target_done", {"target_id": target_id, "variant": "var-06-decompile"})
