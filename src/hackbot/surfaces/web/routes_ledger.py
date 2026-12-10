"""On-demand live searchable route & parameter contract ledger (`hb routes [filter]`, backlog item D2).

Compiles a unified, read-only route and parameter contract view on demand from:
1. Stage-0 OpenAPI/Swagger specs, OIDC discovery, and sitemap artifacts under `<shared>/site-repo/api/`.
2. Extracted HTML forms under `<shared>/site-repo/api/forms.json`.
3. Twin `routes` sidecar (JS bundles, Katana, Stage 0, crawls).
4. Live SQLite `observations` (and flow query/body parameters), collapsing identical
   `(actor_profile, status, body_hash)` flat-oracle retries into counts and flagging
   untoggled documented parameters.

Zero SQLite writes occur during compilation.
"""

from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

from hackbot.core.paths import SafePathError, safe_read_text
from hackbot.core.util import canonical_path_shape, safe_json_loads
from hackbot.surfaces.web import html_forms

if TYPE_CHECKING:
    from hackbot.core.store import HuntStore

_HTTP_METHODS_LOWER = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


def _extract_body_keys(raw_body: Any, *, max_keys: int = 40) -> list[str]:
    if raw_body is None:
        return []
    if isinstance(raw_body, dict):
        return [str(k) for k in list(raw_body.keys())[:max_keys]]
    if not isinstance(raw_body, str):
        return []
    s = raw_body.strip()
    if not s:
        return []
    if s[:1] in ("{", "["):
        try:
            parsed = json.loads(s)
        except ValueError:
            return []
        if isinstance(parsed, dict):
            return [str(k) for k in list(parsed.keys())[:max_keys]]
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return [str(k) for k in list(parsed[0].keys())[:max_keys]]
        return []
    if "=" in s and "\n" not in s[:400]:
        qs = parse_qs(s, keep_blank_values=True)
        if qs:
            return [str(k) for k in list(qs.keys())[:max_keys]]
    return []


def compile_routes_ledger(
    store: "HuntStore",
    target_id: str,
    *,
    filter_str: str | None = None,
    offset: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    """Compile the live searchable route & parameter contract ledger on demand (read-only)."""
    t = store.get_target(target_id)
    if t is None:
        return {"ok": False, "error": f"target {target_id!r} not found"}
    p = store.get_program(str(t["program_id"]))
    program_id = str(p["program_id"]) if p else str(t["program_id"])
    shared = Path(str(t["shared_folder"]))
    api_dir = shared / "site-repo" / "api"

    # Keyed by (METHOD_UPPER, canonical_path_shape)
    entries: dict[tuple[str, str], dict[str, Any]] = {}

    def _ensure(method: str, path_str: str, source: str) -> dict[str, Any]:
        m = str(method or "GET").upper()
        ps = canonical_path_shape(str(path_str or "/"))
        acc = entries.get((m, ps))
        if acc is None:
            acc = {
                "method": m,
                "path": ps,
                "sources": set(),
                "doc_query_params": set(),
                "doc_body_params": set(),
                "obs_query_params": set(),
                "obs_body_params": set(),
                # actor -> {(status, body_hash): count}
                "actor_oracles": {},
                "signals": set(),
                "obs_count": 0,
                "sample_flows": [],
            }
            entries[(m, ps)] = acc
        if source:
            acc["sources"].add(source)
        return acc

    # 1. Stage-0 OpenAPI / Swagger / OIDC / Sitemap / inferred OpenAPI artifacts under <shared>/site-repo/api/
    def _safe_load_api_json(path: Path) -> Any:
        try:
            return safe_json_loads(safe_read_text(shared, path, encoding="utf-8", errors="replace"), {})
        except (SafePathError, OSError):
            return {}

    if shared.is_dir() and api_dir.is_dir() and not api_dir.is_symlink():
        stage0_oa = api_dir / "openapi-stage0.json"
        if stage0_oa.is_file() and not stage0_oa.is_symlink():
            doc = _safe_load_api_json(stage0_oa)
            if isinstance(doc, dict) and isinstance(doc.get("operations"), list):
                for op in doc["operations"]:
                    if not isinstance(op, dict):
                        continue
                    acc = _ensure(str(op.get("method") or "GET"), str(op.get("path_shape") or op.get("path") or "/"), "openapi")
                    for qp in op.get("query_params") or []:
                        acc["doc_query_params"].add(str(qp))
                    for bp in op.get("body_params") or []:
                        acc["doc_body_params"].add(str(bp))

        # Also inspect any raw OpenAPI/Swagger JSON files (e.g. stage0-*.json, openapi-inferred.json)
        for spec_file in sorted(api_dir.glob("*.json")):
            if spec_file.is_symlink() or spec_file.name in ("forms.json", "openapi-stage0.json", "oidc-discovery.json", "jwks.json", "sitemap-urls.json"):
                continue
            doc = _safe_load_api_json(spec_file)
            if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
                continue
            src_label = "openapi_inferred" if spec_file.name == "openapi-inferred.json" else "openapi"
            base_path = str(doc.get("basePath") or "").rstrip("/")
            for raw_path, path_item in doc["paths"].items():
                if not isinstance(path_item, dict):
                    continue
                full_p = f"{base_path}{raw_path}" if base_path and not str(raw_path).startswith(base_path) else str(raw_path)
                path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
                for m_key, op_def in path_item.items():
                    ml = str(m_key).lower()
                    if ml not in _HTTP_METHODS_LOWER or not isinstance(op_def, dict):
                        continue
                    acc = _ensure(ml.upper(), full_p, src_label)
                    all_params = [*path_params, *(op_def.get("parameters") if isinstance(op_def.get("parameters"), list) else [])]
                    for param in all_params:
                        if not isinstance(param, dict) or not param.get("name"):
                            continue
                        pname = str(param["name"])
                        loc = str(param.get("in") or "").lower()
                        if loc == "query":
                            acc["doc_query_params"].add(pname)
                        elif loc in ("formdata", "body"):
                            acc["doc_body_params"].add(pname)
                    rb = op_def.get("requestBody")
                    if isinstance(rb, dict) and isinstance(rb.get("content"), dict):
                        for media in rb["content"].values():
                            sch = media.get("schema") if isinstance(media, dict) else None
                            if isinstance(sch, dict) and isinstance(sch.get("properties"), dict):
                                for pk in sch["properties"].keys():
                                    acc["doc_body_params"].add(str(pk))

        oidc_file = api_dir / "oidc-discovery.json"
        if oidc_file.is_file() and not oidc_file.is_symlink():
            oidc = _safe_load_api_json(oidc_file)
            if isinstance(oidc, dict) and isinstance(oidc.get("endpoints"), dict):
                for ep_name, ep_url in oidc["endpoints"].items():
                    if isinstance(ep_url, str):
                        ep_path = urlparse(ep_url).path or "/"
                        meth = "POST" if any(k in str(ep_name) for k in ("token", "revocation", "introspection", "registration")) else "GET"
                        _ensure(meth, ep_path, "oidc")

        sitemap_file = api_dir / "sitemap-urls.json"
        if sitemap_file.is_file() and not sitemap_file.is_symlink():
            sm = _safe_load_api_json(sitemap_file)
            if isinstance(sm, dict) and isinstance(sm.get("urls"), list):
                for su in sm["urls"]:
                    if isinstance(su, str):
                        _ensure("GET", urlparse(su).path or "/", "sitemap")

    # 2. HTML forms (<shared>/site-repo/api/forms.json)
    for form in html_forms.read_forms_artifact(shared):
        ap = str(form.get("action_path") or "/")
        meth = str(form.get("method") or "GET").upper()
        acc = _ensure(meth, ap, "form")
        for fld in form.get("fields") or []:
            if isinstance(fld, dict) and fld.get("name"):
                fname = str(fld["name"])
                if meth == "GET":
                    acc["doc_query_params"].add(fname)
                else:
                    acc["doc_body_params"].add(fname)

    # 3. Twin `routes` sidecar (JS bundles, Katana, Stage 0, crawls)
    for raw_rt in store.read_twin_sidecar(program_id, "routes"):
        rt = str(raw_rt or "").strip()
        if not rt:
            continue
        ps = canonical_path_shape(rt)
        # Only add a GET placeholder from sidecar if no method already exists for this path,
        # otherwise just tag the existing entry's sources with `js_sidecar`.
        existing_for_path = [acc for (_, p_key), acc in entries.items() if p_key == ps]
        if existing_for_path:
            for acc in existing_for_path:
                acc["sources"].add("sidecar")
        else:
            _ensure("GET", ps, "sidecar")

    # 4. SQLite observations (full scan, zero writes)
    for obs in store.iter_observations(target_id):
        meth = str(obs["method"] or "GET").upper()
        ps = canonical_path_shape(str(obs["path_shape"] or "/"))
        actor = str(obs["actor_profile"] or "unknown")
        status = int(obs["status"] or 0)
        bhash = str(obs["body_hash"] or "")
        fid = str(obs["flow_id"] or "")

        acc = _ensure(meth, ps, "observed")
        acc["obs_count"] += 1
        if fid and len(acc["sample_flows"]) < 5:
            acc["sample_flows"].append(fid)

        actor_map = acc["actor_oracles"].setdefault(actor, {})
        okey = (status, bhash)
        actor_map[okey] = actor_map.get(okey, 0) + 1

        ent = safe_json_loads(obs["entities_json"], {})
        if isinstance(ent, dict):
            for sig in ent.get("signals") or []:
                if sig:
                    acc["signals"].add(str(sig))

        # Inspect flow file for observed query/body parameter names (bounded per route to stay fast)
        if acc["obs_count"] <= 40:
            fpath = Path(str(obs["flow_file_ref"] or ""))
            if fpath.is_file():
                try:
                    with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                        raw = json.loads(gz.read())
                except (OSError, ValueError):
                    raw = None
                if isinstance(raw, dict):
                    raw_url = str(raw.get("url") or "")
                    if "?" in raw_url:
                        for qk in parse_qs(urlparse(raw_url).query, keep_blank_values=True):
                            acc["obs_query_params"].add(str(qk))
                    for bk in _extract_body_keys(raw.get("request_body")):
                        acc["obs_body_params"].add(bk)

    # Compile final sorted rows with flat-oracle collapse and untoggled parameter flags
    compiled: list[dict[str, Any]] = []
    for (meth, ps) in sorted(entries.keys(), key=lambda k: (k[1], k[0])):
        acc = entries[(meth, ps)]
        all_query = sorted(acc["doc_query_params"] | acc["obs_query_params"])
        all_body = sorted(acc["doc_body_params"] | acc["obs_body_params"])
        untoggled_query = sorted(acc["doc_query_params"] - acc["obs_query_params"])
        untoggled_body = sorted(acc["doc_body_params"] - acc["obs_body_params"])
        untoggled = sorted(set(untoggled_query) | set(untoggled_body))

        statuses_by_actor: dict[str, list[dict[str, Any]]] = {}
        actor_summary_parts: list[str] = []
        flat_oracle_repeats = 0
        for actor in sorted(acc["actor_oracles"].keys()):
            buckets: list[dict[str, Any]] = []
            parts: list[str] = []
            for (st, bhash), cnt in sorted(acc["actor_oracles"][actor].items(), key=lambda kv: (-kv[1], kv[0][0])):
                entry_b: dict[str, Any] = {
                    "status": st,
                    "count": cnt,
                    "body_hash": bhash[:16] if bhash else "",
                }
                if cnt >= 2:
                    entry_b["flat_oracle"] = True
                    flat_oracle_repeats += cnt - 1
                    parts.append(f"{st}x{cnt}(same)")
                else:
                    parts.append(str(st))
                buckets.append(entry_b)
            statuses_by_actor[actor] = buckets
            actor_summary_parts.append(f"{actor}: {','.join(parts)}")

        row = {
            "method": meth,
            "path": ps,
            "sources": sorted(acc["sources"]),
            "query_params": all_query,
            "body_params": all_body,
            "untoggled_params": untoggled,
            "statuses_by_actor": statuses_by_actor,
            "actor_summary": " | ".join(actor_summary_parts) if actor_summary_parts else "-",
            "obs_count": acc["obs_count"],
            "flat_oracle_repeats": flat_oracle_repeats,
            **({"signals": sorted(acc["signals"])[:8]} if acc["signals"] else {}),
            **({"sample_flows": acc["sample_flows"]} if acc["sample_flows"] else {}),
        }
        compiled.append(row)

    # Apply optional regex / substring filter
    if filter_str:
        try:
            pat = re.compile(filter_str, re.I)
            def _matches(r: dict[str, Any]) -> bool:
                hay = " ".join(
                    [
                        r["method"],
                        r["path"],
                        " ".join(r["sources"]),
                        " ".join(r["query_params"]),
                        " ".join(r["body_params"]),
                        r["actor_summary"],
                        " ".join(r.get("signals") or []),
                    ]
                )
                return bool(pat.search(hay))
        except re.error:
            needle = filter_str.lower()
            def _matches(r: dict[str, Any]) -> bool:
                hay = " ".join(
                    [
                        r["method"],
                        r["path"],
                        " ".join(r["sources"]),
                        " ".join(r["query_params"]),
                        " ".join(r["body_params"]),
                        r["actor_summary"],
                        " ".join(r.get("signals") or []),
                    ]
                ).lower()
                return needle in hay
        compiled = [r for r in compiled if _matches(r)]

    total = len(compiled)
    off = max(0, int(offset))
    lim = max(1, min(int(limit), 500))
    page = compiled[off : off + lim]

    # Render compact tabular overview
    table_lines = ["METHOD | PATH | PARAMS | UNTOGGLED | STATUSES BY ACTOR"]
    for r in page:
        p_parts = []
        if r["query_params"]:
            p_parts.append("q:" + ",".join(r["query_params"][:8]))
        if r["body_params"]:
            p_parts.append("b:" + ",".join(r["body_params"][:8]))
        params_col = " ".join(p_parts) if p_parts else "-"
        untog_col = ",".join(r["untoggled_params"][:8]) if r["untoggled_params"] else "-"
        table_lines.append(f"{r['method']} | {r['path']} | {params_col} | {untog_col} | {r['actor_summary']}")

    return {
        "ok": True,
        "target_id": target_id,
        "total": total,
        "offset": off,
        "limit": lim,
        "has_more": off + lim < total,
        "routes": page,
        "table": "\n".join(table_lines),
    }
