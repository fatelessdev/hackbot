"""Shared 0-RPS Decompile-First 'Web-as-a-Repo' module (`surfaces/web/site_repo.py`).

Materializes a clean browsable local virtual codebase INSIDE `<shared>/site-repo/`
(automatically bind-mounted inside every role's `bwrap` sandbox):
  - `site-repo/manifest.json` (hosts, roles, tech stack, `ssr_fallback`, explicit `unknowns[]`)
  - `site-repo/src/{sourcemap-recovered,unbundled,wasm}/`
  - `site-repo/api/{routes.json,graphql-schema.graphql,openapi-inferred.json,protobuf/,flows-by-endpoint/}`
  - `site-repo/ui/{react-tree.json,event-listeners.json,feature-flags.json,webmcp-tools.json}`
  - `<shared>/evidence-index.json` (canonical summary-first retained index)

Used conditionally by Template 0 / unified Solo (`var-04-solo`): when genuinely large or
complex client code exists (`should_run_offline_decompile(meta) == True`: WASM,
GraphQL ops, or `>= 50 KB` of JS), an offline 0-RPS `web_broad` audit writes a strictly factual,
unranked surface map in `<shared>/attack-targets.md`; on SSR/API-only or small-script targets
(`< 50 KB`, even if sourcemaps are present), offline `web_broad` is skipped at 0 tokens / 0 seconds while `<shared>/site-repo/`
(including captured `pages/`) remains directly readable to `web_deep`.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.core.config import resolve_target_web_variant
from hackbot.core.paths import SafePathError, safe_copy_file, safe_mkdir, safe_read_text, safe_write_text
from hackbot.core.util import safe_json_loads, utc_now_iso
from hackbot.surfaces.web import html_forms, js_intel, schema, spa_analyzer
from hackbot.surfaces.web.evidence_index import merge_evidence_index

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_OBFUSCATED_RE = re.compile(r"""(?:_0x[0-9a-f]{4,}|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){8,})""", re.I)


MIN_OFFLINE_DECOMPILE_BYTES = 50_000


def site_repo_path(cfg: "HackbotConfig", target_id: str, *, shared: Path | None = None) -> Path:
    """Canonical sandbox-visible location for `site-repo/` (strictly inside `<shared>/`)."""
    base = Path(shared) if shared is not None else (cfg.work_dir / target_id / "shared")
    return base / "site-repo"


def should_run_offline_decompile(meta: dict[str, Any] | None) -> bool:
    """True ONLY when genuinely large/complex client code justifies a separate 0-RPS offline `web_broad` session.

    Skips pure SSR/API targets AND apps with small client scripts (`< 50 KB` even if sourcemaps are present,
    with 0 WASM and 0 GraphQL ops) so `web_deep` starts immediately with `<shared>/site-repo/` (including `pages/`)
    and avoids paying a multi-minute offline delay on tiny bundles.
    """
    if not isinstance(meta, dict) or bool(meta.get("ssr_fallback", True)):
        return False
    counts = meta.get("counts") if isinstance(meta.get("counts"), dict) else {}
    if int(counts.get("wasm_files") or 0) > 0:
        return True
    if int(counts.get("graphql_ops") or 0) > 0:
        return True
    total_bytes = int(meta.get("total_src_bytes") or counts.get("total_src_bytes") or 0)
    return total_bytes >= MIN_OFFLINE_DECOMPILE_BYTES


def materialize_site_repo(
    store: "HuntStore",
    cfg: "HackbotConfig",
    target_id: str,
    *,
    init_git_repo: bool = False,
    ui_artifacts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Phase 0 (0 LLM tokens): materialize `<shared>/site-repo/` from `<shared>/js/`, observations/HARs, and twins."""
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    program_id = str(p["program_id"]) if p else str(t["program_id"])
    handle = str(p["handle"]) if p else target_id
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)
    safe_mkdir(shared, shared / "scratch")
    prim = shared / "primitives.md"
    if prim.is_symlink():
        raise SafePathError(f"refusing to write through symlink: {prim}")
    if not prim.exists():
        safe_write_text(shared, prim, "# Parked Primitives (VERIFIED(flow_id))\n\n", encoding="utf-8")
    js_dir = shared / "js"

    repo = site_repo_path(cfg, target_id, shared=shared)
    src_sm = repo / "src" / "sourcemap-recovered"
    src_unb = repo / "src" / "unbundled"
    src_wasm = repo / "src" / "wasm"
    api_dir = repo / "api"
    api_proto = api_dir / "protobuf"
    api_flows = api_dir / "flows-by-endpoint"
    ui_dir = repo / "ui"
    for d in (src_sm, src_unb, src_wasm, api_proto, api_flows, ui_dir):
        safe_mkdir(shared, d)

    unknowns: list[str] = []
    recovered_files: list[str] = []
    recovered_bundles: set[str] = set()
    unbundled_files: list[str] = []
    wasm_files: list[str] = []

    def _walk_regular_files(base: Path) -> list[Path]:
        if base.is_symlink() or not base.is_dir():
            return []
        out_files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
            for fn in sorted(filenames):
                full = Path(dirpath) / fn
                if not full.is_symlink() and full.is_file():
                    out_files.append(full)
        return out_files

    if js_dir.is_dir() and not js_dir.is_symlink():
        # 1. Unpack `.js.map` source maps into `src/sourcemap-recovered/`
        for sm in _walk_regular_files(js_dir):
            if not sm.name.endswith(".map"):
                continue
            try:
                sm_text = safe_read_text(shared, sm, encoding="utf-8", errors="replace")
            except SafePathError:
                unknowns.append(f"skipped symlinked source map {sm.name}")
                continue
            try:
                written = js_intel.unpack_sourcemap(sm_text, src_sm / sm.stem, root=shared)
                if written:
                    recovered_files.extend(written)
                    recovered_bundles.add(sm.stem)
            except SafePathError:
                raise
            except Exception as exc:
                unknowns.append(f"unparseable source map {sm.name}: {exc}")

        # 2. Copy decompiled/unbundled JS & detect obfuscated chunks -> explicit unknowns[]!
        # Exclude Stage-0 / js_decompile `*-src/` unpacked sourcemap directories so sourcemap
        # sources are stored ONLY once under `src/sourcemap-recovered/` and never double-counted.
        decompiled = js_dir / "decompiled"
        if decompiled.is_dir() and not decompiled.is_symlink():
            for f in _walk_regular_files(decompiled):
                rel = f.relative_to(decompiled)
                if any(part.endswith("-src") for part in rel.parts[:-1]):
                    continue
                if f.suffix.lower() in spa_analyzer.SPA_SOURCE_SUFFIXES:
                    dest = src_unb / rel
                    try:
                        text = safe_read_text(shared, f, encoding="utf-8", errors="replace")
                    except SafePathError:
                        unknowns.append(f"skipped symlinked JS input {rel}")
                        continue
                    safe_write_text(shared, dest, text, encoding="utf-8")
                    unbundled_files.append(str(dest))
                    if _OBFUSCATED_RE.search(text):
                        unknowns.append(f"obfuscated JS chunk detected in {rel} (static recovery partial)")
                elif f.name.endswith(".wasm.dcmp") or f.suffix.lower() == ".wasm":
                    dest = src_wasm / f.name
                    safe_copy_file(shared, f, dest, src_root=shared)
                    wasm_files.append(str(dest))

        # Always copy top-level source and `.wasm` assets from `<shared>/js/`
        # (even when `<shared>/js/decompiled/` exists), skipping bundles already unpacked via sourcemaps.
        for f in sorted(js_dir.iterdir()):
            if f.is_symlink() or not f.is_file():
                continue
            if f.name in recovered_bundles:
                continue
            suf = f.suffix.lower()
            if suf in spa_analyzer.SPA_SOURCE_SUFFIXES:
                dest = src_unb / f.name
                if dest.is_symlink():
                    raise SafePathError(f"refusing to write through symlink: {dest}")
                if not dest.exists():
                    try:
                        text = safe_read_text(shared, f, encoding="utf-8", errors="replace")
                    except SafePathError:
                        unknowns.append(f"skipped symlinked JS input {f.name}")
                        continue
                    safe_write_text(shared, dest, text, encoding="utf-8")
                    unbundled_files.append(str(dest))
                    if _OBFUSCATED_RE.search(text):
                        unknowns.append(f"obfuscated JS chunk detected in {f.name} (static recovery partial)")
            elif f.name.endswith(".wasm.dcmp") or suf == ".wasm":
                dest = src_wasm / f.name
                if dest.is_symlink():
                    raise SafePathError(f"refusing to write through symlink: {dest}")
                if not dest.exists():
                    safe_copy_file(shared, f, dest, src_root=shared)
                    wasm_files.append(str(dest))

    # 3. Extract GraphQL schema, routes, and grouped observations into `site-repo/api/`
    gql_ops: list[dict[str, str]] = []
    seen_gql: set[tuple[str, str]] = set()
    all_src_files = _walk_regular_files(repo / "src")
    for sf in all_src_files:
        try:
            text = safe_read_text(shared, sf, encoding="utf-8", errors="replace")
        except (SafePathError, OSError):
            continue
        for op in js_intel.reconstruct_graphql(text):
            k = (op["type"], op["name"])
            if k not in seen_gql:
                seen_gql.add(k)
                gql_ops.append(op)

    for entry in store.read_twin_sidecar(program_id, "graphql_ops"):
        parts = str(entry).strip().split(None, 1)
        if len(parts) == 2:
            op_type, op_name = parts[0].strip(), parts[1].strip()
            k = (op_type, op_name)
            if op_type and op_name and k not in seen_gql:
                seen_gql.add(k)
                gql_ops.append({"type": op_type, "name": op_name, "snippet": f"{op_type} {op_name}"})

    manifest_info = spa_analyzer.parse_framework_manifests([repo / "pages", repo / "src", js_dir], root=shared)
    routes = sorted(set([*store.read_twin_sidecar(program_id, "routes"), *manifest_info["routes"]]))
    if manifest_info["routes"]:
        store.merge_twin_sidecar(program_id, "routes", manifest_info["routes"])
    hosts = sorted(set(store.read_twin_sidecar(program_id, "hosts")))
    flows_by_ep: dict[str, list[dict[str, Any]]] = {}
    obs_statuses_by_path: dict[str, set[int]] = {}
    for row in store.conn.execute(
        "SELECT DISTINCT path_shape, status FROM observations WHERE target_id = ? AND status > 0",
        (target_id,),
    ).fetchall():
        p_shape = str(row["path_shape"] or "")
        st = int(row["status"] or 0)
        if p_shape and st > 0:
            obs_statuses_by_path.setdefault(p_shape, set()).add(st)
    for obs in store.list_observations(target_id, limit=500):
        ep = f"{obs['method']} {obs['path_shape']}"
        st = int(obs["status"] or 0)
        p_shape = str(obs["path_shape"] or "")
        routes_set = set(routes)
        # Never promote confirmed-absent 404/0/5xx probe paths into discovered routes (prevents permanent
        # untouched-route churn in coverage gates and surface dossiers).
        if p_shape and p_shape not in routes_set and ((200 <= st < 400) or st in (401, 403, 405, 422)):
            routes.append(p_shape)
        flows_by_ep.setdefault(ep, []).append(
            {"flow_id": str(obs["flow_id"]), "actor": str(obs["actor_profile"]), "status": st, "host": str(obs["host"])}
        )
    # Prune stale twin/manifest routes whose EVERY recorded observation across full target history returned 404,
    # and write back the pruned set so `merge_twin_sidecar` cannot resurrect dead 404 paths in surface-dossier.md.
    dead_404_paths = {p for p, sts in obs_statuses_by_path.items() if sts == {404}}
    routes = sorted(r for r in set(routes) if r not in dead_404_paths)
    store.write_twin_sidecar(program_id, "routes", routes)
    if gql_ops:
        store.merge_twin_sidecar(program_id, "graphql_ops", [f"{o['type']} {o['name']}" for o in gql_ops])
    safe_write_text(shared, api_dir / "routes.json", json.dumps({"routes": routes, "count": len(routes)}, indent=2), encoding="utf-8")
    safe_write_text(
        shared,
        api_dir / "graphql-schema.graphql",
        "\n\n".join(f"# {o['type']} {o['name']}\n{o['snippet']}" for o in gql_ops) + ("\n" if gql_ops else ""),
        encoding="utf-8",
    )
    # Extract HTML forms from recorded HTML observations and merge with Stage-0 forms.json
    obs_forms: list[dict[str, Any]] = []
    for obs in store.list_observations(target_id, limit=250):
        ct = str(obs["content_type"] or "").lower()
        if "html" not in ct:
            continue
        fpath = Path(str(obs["flow_file_ref"] or ""))
        if not fpath.is_file():
            continue
        try:
            with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                raw = json.loads(gz.read())
            if isinstance(raw, dict):
                rb = raw.get("response_body") if "response_body" in raw else raw.get("body")
                if isinstance(rb, str) and "<form" in rb.lower():
                    p_url = str(raw.get("url") or f"https://{obs['host']}{obs['path_shape']}")
                    obs_forms.extend(html_forms.extract_forms_and_links(p_url, rb)["forms"])
        except (OSError, ValueError):
            continue
    html_forms.write_forms_artifact(shared, obs_forms)
    merged_forms = html_forms.read_forms_artifact(shared)
    learned_openapi = schema.learn_openapi_from_observations(
        store,
        target_id,
        handle=handle,
        extra_routes=routes,
        forms=merged_forms,
    )
    safe_write_text(shared, api_dir / "openapi-inferred.json", json.dumps(learned_openapi, indent=2) + "\n", encoding="utf-8")
    for ep, entries in list(flows_by_ep.items())[:100]:
        slug = re.sub(r"[^A-Za-z0-9._-]", "_", ep)[:80]
        safe_write_text(shared, api_flows / f"{slug}.json", json.dumps({"endpoint": ep, "flows": entries[:25]}, indent=2), encoding="utf-8")

    # 4. Write UI metadata files (`site-repo/ui/`), populating listeners & feature flags statically when `ui_artifacts` is empty
    static_src_scan = spa_analyzer.scan_sinks_and_ui_static(repo / "src", rel_prefix="site-repo/src", root=shared)
    static_listeners = list(static_src_scan["event_listeners"])
    static_flags = dict(static_src_scan["feature_flags"])
    for fk, fv in manifest_info["feature_flags"].items():
        static_flags.setdefault(fk, fv)
    pages_dir = repo / "pages"
    if pages_dir.is_dir() and not pages_dir.is_symlink():
        static_pages_scan = spa_analyzer.scan_sinks_and_ui_static(pages_dir, rel_prefix="site-repo/pages", include_html=True, root=shared)
        static_listeners.extend(static_pages_scan["event_listeners"])
        for fk, fv in static_pages_scan["feature_flags"].items():
            static_flags.setdefault(fk, fv)

    ui = ui_artifacts or {}
    event_listeners_out = ui.get("event_listeners") if ui.get("event_listeners") else static_listeners
    feature_flags_out = ui.get("feature_flags") if ui.get("feature_flags") else static_flags
    safe_write_text(shared, ui_dir / "react-tree.json", json.dumps(ui.get("react_tree", {}), indent=2), encoding="utf-8")
    safe_write_text(shared, ui_dir / "event-listeners.json", json.dumps(event_listeners_out, indent=2), encoding="utf-8")
    safe_write_text(shared, ui_dir / "feature-flags.json", json.dumps(feature_flags_out, indent=2), encoding="utf-8")
    safe_write_text(shared, ui_dir / "webmcp-tools.json", json.dumps(ui.get("webmcp_tools", []), indent=2), encoding="utf-8")

    # 5. Offline white-box scan for `<shared>/attack-targets.md` (0 RPS!)
    findings = scan_site_repo_targets(repo, gql_ops=gql_ops, static_scan=static_src_scan, manifest_info=manifest_info)
    total_src_bytes = sum(sf.stat().st_size for sf in all_src_files if sf.is_file())
    ssr_fallback = len(all_src_files) == 0
    if ssr_fallback:
        unknowns.append("Minimal or zero frontend JS bundles recovered; switching to SSR/API-first mode (`shared/site-repo/api/`).")

    sessions = store.list_sessions(target_id)
    roles = sorted({str(r["actor_profile"]) for r in sessions})

    counts = {
        "sourcemap_files": len(recovered_files),
        "unbundled_files": len(unbundled_files),
        "wasm_files": len(wasm_files),
        "total_src_bytes": total_src_bytes,
        "routes": len(routes),
        "graphql_ops": len(gql_ops),
        "whitebox_leads": len(findings),
    }
    manifest = {
        "generated_at": utc_now_iso(),
        "variant": resolve_target_web_variant(t, cfg),
        "target_id": target_id,
        "handle": handle,
        "hosts": hosts,
        "roles": roles,
        "ssr_fallback": ssr_fallback,
        "counts": counts,
        "unknowns": unknowns,
    }
    safe_write_text(shared, repo / "manifest.json", json.dumps(manifest, indent=2), encoding="utf-8")

    capped_evidence_leads, _omitted_ev = spa_analyzer.cap_whitebox_leads(findings, max_total=100)
    evidence_patch = {
        "target_id": target_id,
        "hosts": hosts,
        "routes": routes[:100],
        "manifest_routes": manifest_info["routes"][:100],
        "frameworks": manifest_info["frameworks"],
        "graphql_ops": [f"{o['type']} {o['name']}" for o in gql_ops][:100],
        "whitebox_leads": capped_evidence_leads,
        "event_listeners_count": len(event_listeners_out),
        "unknowns": unknowns,
    }
    merge_evidence_index(shared / "evidence-index.json", evidence_patch, root=shared)

    attack_targets_path = write_attack_targets_md(
        shared,
        findings,
        unknowns,
        ssr_fallback=ssr_fallback,
        decompiled=bool(recovered_files or total_src_bytes >= MIN_OFFLINE_DECOMPILE_BYTES or wasm_files or gql_ops),
        total_js_bytes=total_src_bytes,
    )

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
        "counts": counts,
        "total_src_bytes": total_src_bytes,
        "whitebox_leads": len(findings),
        "unknowns": unknowns,
        "llm_tokens_used": 0,
    }


def scan_site_repo_targets(
    repo: Path,
    *,
    gql_ops: list[dict[str, str]] | None = None,
    static_scan: dict[str, Any] | None = None,
    manifest_info: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Pure-offline 0-RPS white-box pattern scan across `site-repo/src/` citing exact `site-repo/src/<file>:<line>`."""
    scan = (
        static_scan
        if static_scan is not None
        else spa_analyzer.scan_sinks_and_ui_static(repo / "src", rel_prefix="site-repo/src", root=repo)
    )
    hits: list[dict[str, Any]] = list(scan["whitebox_leads"])
    wasm_dir = repo / "src" / "wasm"
    if wasm_dir.is_dir() and not wasm_dir.is_symlink():
        for wf in sorted(wasm_dir.iterdir()):
            if not wf.is_symlink() and wf.is_file() and (wf.suffix.lower() == ".wasm" or wf.name.endswith(".wasm.dcmp")):
                hits.append(
                    {
                        "kind": "wasm_module",
                        "location": f"site-repo/src/wasm/{wf.name}",
                        "snippet": wf.name,
                    }
                )
    if manifest_info:
        for mh in manifest_info.get("manifest_hits") or []:
            hits.append(
                {
                    "kind": "manifest_route",
                    "location": f"manifest:{mh['framework']}({mh['source']})",
                    "snippet": str(mh["route"])[:140],
                }
            )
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
    decompiled: bool = True,
    total_js_bytes: int | None = None,
) -> Path:
    capped_findings, omitted_findings = spa_analyzer.cap_whitebox_leads(findings)
    lead_lines = [
        f"- **[{h['kind']}]** `{h['location']}` — `{h['snippet']}`"
        for h in capped_findings
    ]
    if omitted_findings > 0:
        lead_lines.append(
            f"- *(+{omitted_findings} additional leads omitted by per-file/per-category caps — inspect `site-repo/src/` or `evidence-index.json`)*"
        )
    indexed_summary = (
        f"{len(capped_findings)} shown / {len(findings)} total"
        if omitted_findings > 0
        else str(len(findings))
    )
    if ssr_fallback:
        mode_label = "SSR / API-First Fallback (`site-repo/api/`)"
    elif decompiled:
        mode_label = "Decompiled SPA White-Box Audit (`site-repo/src/`)"
    else:
        kb_note = f"{total_js_bytes / 1024:.1f} KB" if total_js_bytes is not None else f"< {MIN_OFFLINE_DECOMPILE_BYTES // 1024} KB"
        mode_label = f"Small-Script SPA / API Audit (`site-repo/src/`, offline `web_broad` skipped; {kb_note} JS)"
    lines = [
        "# White-Box Offline Attack Targets (`site-repo/`, 0 RPS)",
        "",
        f"- **Mode:** {mode_label}",
        f"- **Offline Leads Indexed:** {indexed_summary}",
        "",
        "## Priority Code-Backed Leads (`site-repo/src/<file>:<line>`)",
        *(lead_lines or ["- *(none found statically — inspect `site-repo/api/`)*"]),
        "",
        "## Explicit `unknowns[]`",
        *([f"- {u}" for u in unknowns[:20]] or ["- *(none)*"]),
    ]
    shared.mkdir(parents=True, exist_ok=True)
    return safe_write_text(shared, shared / "attack-targets.md", "\n".join(lines) + "\n", encoding="utf-8")


def build_decompile_first_message(
    cfg: "HackbotConfig",
    store: "HuntStore",
    *,
    run: Any,
    target: Any,
    base_text: str,
) -> str | None:
    """Opening brief for the conditional 0-RPS offline `web_broad` white-box JS audit."""
    del store
    role = str(run["role"])
    if role != "web_broad":
        return None
    tid = str(target["target_id"])
    shared = Path(str(target["shared_folder"]))
    repo = site_repo_path(cfg, tid, shared=shared)
    targets_md = shared / "attack-targets.md"
    try:
        preview = safe_read_text(shared, targets_md, encoding="utf-8", errors="replace")[:3500]
    except (SafePathError, OSError):
        preview = ""
    return (
        base_text
        + "\n\n---\n"
        + "## Offline 0-RPS Factual Surface Map (`shared/site-repo/`)\n"
        + "- You have **ZERO live HTTP/browser tools** (strict 0 RPS; do NOT run `curl`, `agent-browser`, or `hb oob`). "
        + "Keep this offline index concise (`<= 6` tool steps, target `< 45s`) so live hunting starts right away.\n"
        + f"- Index `{repo}` (`manifest.json`, `pages/`, `src/sourcemap-recovered/`, `src/unbundled/`, `api/routes.json`, `api/forms.json`, `api/graphql-schema.graphql`) and `{shared / 'evidence-index.json'}`.\n"
        + f"- Update `{targets_md}` with a **strictly factual, unranked code & doc inventory**: endpoints, HTTP methods, request/response field names, auth headers, feature flags, GraphQL ops, DOM sinks, and verbatim doc quotes with exact `file:line` citations.\n"
        + "- **DO NOT speculate offline:** NEVER invent milestone/rung numbers (`Rung 1/2/3/4`), NEVER label any lead 'most likely' or 'intended privileged channel', and NEVER prescribe untested copy-paste JSON/header exploit payloads (leave all prioritization and payload construction to live `web_deep`).\n\n"
        + preview
        + "\n"
    )
