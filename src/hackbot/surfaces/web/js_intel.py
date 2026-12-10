"""Offline website decompilation & JS/WASM/GraphQL intelligence (`hb js mirror|decompile|extract`).

Implements the Tier-0/offline decompile pipeline from implementation.md §3.3 and core-foundation.md §4A/§4C:
mirror in-scope JS through the scoped gateway, unpack `.js.map` into original sources (pure Python), unbundle
with `wakaru`, conditionally run `wasm-decompile`, then extract hidden URLs/routes/secrets with `jsluice` +
`ast-grep`, reconstruct GraphQL operations from the decompiled JS (pure Python, works even with introspection
disabled), and write a summary-first `evidence-index.json` + explicit `unknowns[]` (REA honesty contract).
External binaries degrade gracefully: a missing tool is recorded in `unknowns[]`, never a crash.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from hackbot.core.util import new_ulid, sha256_text
from hackbot.surfaces.web import spa_analyzer
from hackbot.surfaces.web.spa_analyzer import (
    SPA_SOURCE_SUFFIXES,
    reconstruct_graphql,
    unpack_sourcemap,
)
from hackbot.surfaces.web.sweep import receipt_body

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.gateway.server import GatewayHandler

_JS_SUFFIXES = SPA_SOURCE_SUFFIXES
_MAX_FILES = 400
_MAX_MIRROR = 50


def _slug(url: str) -> str:
    p = urlparse(url)
    tail = (p.path.rsplit("/", 1)[-1] or "index")[:48]
    tail = re.sub(r"[^A-Za-z0-9._-]", "_", tail)
    return f"{sha256_text(url)[:10]}_{tail}"


def _handler_offline_runner(handler: "GatewayHandler") -> spa_analyzer.OfflineRunner:
    from hackbot.gateway.server import run_coro_blocking

    def _run(wrapped: list[str], env: dict[str, str], timeout_s: float) -> Any:
        return run_coro_blocking(handler.subprocess_runner(wrapped, env=env, timeout_s=timeout_s))

    return _run


# --------------------------------------------------------------------------- op router
def handle_js_op(handler: "GatewayHandler", run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
    if op == "js_mirror":
        return _mirror(handler, run, payload)
    if op == "js_decompile":
        return _decompile(handler, run, payload)
    if op == "js_extract":
        return _extract(handler, run, payload)
    return {"ok": False, "error": f"unknown js op {op!r}"}


def _shared_js_dir(handler: "GatewayHandler", target_id: str) -> Path:
    t = handler.store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    d = Path(str(t["shared_folder"])) / "js"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _mirror(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    actor = str(payload.get("actor", "user_a"))
    jsdir = _shared_js_dir(handler, target_id)
    urls: list[str] = []
    if isinstance(payload.get("urls"), list) and payload["urls"]:
        urls.extend(str(u) for u in payload["urls"] if str(u).strip())
    if payload.get("url"):
        urls.append(str(payload["url"]))
    if not urls:
        for obs in handler.store.list_observations(target_id, limit=500):
            path = str(obs["path_shape"] or "")
            ct = str(obs["content_type"] or "")
            if path.endswith(".js") or path.endswith(".mjs") or "javascript" in ct:
                urls.append(f"https://{obs['host']}{obs['path_shape']}")
    seen: set[str] = set()
    mirrored: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for u in urls:
        if u in seen or len(mirrored) >= _MAX_MIRROR:
            continue
        seen.add(u)
        reply = handler._execute_scoped_http(run, target_id, actor, "GET", u)
        if reply.get("ok") is False and reply.get("flow_id") is None:
            errors.append({"url": u, "error": reply.get("error")})
            continue
        body = receipt_body(reply)
        name = _slug(u) + ".js"
        (jsdir / name).write_text(body, encoding="utf-8", errors="replace")
        entry: dict[str, Any] = {"url": u, "file": str(jsdir / name), "flow_id": reply.get("flow_id"), "bytes": len(body.encode("utf-8"))}
        map_reply = handler._execute_scoped_http(run, target_id, actor, "GET", u + ".map")
        if map_reply.get("ok") is not False and int(map_reply.get("status", 0)) == 200:
            map_body = receipt_body(map_reply)
            if map_body.strip().startswith("{"):
                (jsdir / (name + ".map")).write_text(map_body, encoding="utf-8", errors="replace")
                entry["source_map"] = True
        mirrored.append(entry)
    return {"ok": True, "mirrored": mirrored, "count": len(mirrored), "errors": errors, "js_dir": str(jsdir)}


def _decompile(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    jsdir = _shared_js_dir(handler, target_id)
    base = Path(str(payload.get("path"))) if payload.get("path") else jsdir
    if not base.exists():
        return {"ok": False, "error": f"path {base} does not exist"}
    out_dir = jsdir / "decompiled"
    res = spa_analyzer.decompile_offline_artifacts(
        handler.config,
        base,
        out_dir,
        runner=_handler_offline_runner(handler),
    )
    return {
        "ok": True,
        "sourcemaps_unpacked": res["sourcemaps_unpacked"],
        "unbundled": res["unbundled"],
        "wasm_decompiled": res["wasm_decompiled"],
        "out_dir": res["out_dir"],
        "unknowns": res["unknowns"],
    }


def _extract(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    t = handler.store.get_target(target_id)
    shared = Path(str(t["shared_folder"]))
    jsdir = shared / "js"
    base = Path(str(payload.get("path"))) if payload.get("path") else jsdir
    if not base.exists():
        return {"ok": False, "error": f"path {base} does not exist"}

    analysis = spa_analyzer.analyze_offline_spa(
        handler.config,
        base,
        pages_dir=shared / "site-repo" / "pages",
        out_dir=jsdir / "decompiled",
        run_decompile=False,
        runner=_handler_offline_runner(handler),
    )

    api_paths = list(analysis["routes"])
    graphql_ops = list(analysis["graphql_ops"])
    sinks = list(analysis["sinks"])
    secrets = list(analysis["secrets"])
    unknowns = list(analysis["unknowns"])

    prog = handler.store.get_program(str(t["program_id"]))
    if prog is not None:
        handle = str(prog["handle"])
        if api_paths:
            handler.store.merge_twin_sidecar(handle, "routes", sorted(api_paths))
        if graphql_ops:
            handler.store.merge_twin_sidecar(handle, "graphql_ops", [f"{o['type']} {o['name']}" for o in graphql_ops])
        if sinks:
            handler.store.merge_twin_sidecar(handle, "sinks", [f"{s['sink']}:{s['count']}" for s in sinks])

    index = {
        "generated_at": new_ulid("idx_"),
        "files_scanned": analysis["files_scanned"],
        "routes": sorted(api_paths)[:100],
        "manifest_routes": analysis["manifest_routes"][:100],
        "frameworks": analysis["frameworks"],
        "urls_count": len(analysis["urls"]),
        "graphql_ops": [f"{o['type']} {o['name']}" for o in graphql_ops][:100],
        "sinks": sinks,
        "sink_tags": analysis["sink_tags"][:100],
        "secrets_count": len(secrets),
        "secrets": secrets[:50],
        "wasm_files": analysis["wasm_files"][:50],
        "wasm_decompiled": analysis["wasm_decompiled"][:50],
        "event_listeners_count": len(analysis["event_listeners"]),
        "unknowns": unknowns,
    }
    idx_path = shared / "evidence-index.json"
    idx_path.write_text(json.dumps(index, indent=2, ensure_ascii=True), encoding="utf-8")

    return {
        "ok": True,
        "summary": {
            "files_scanned": analysis["files_scanned"],
            "routes": len(api_paths),
            "manifest_routes": len(analysis["manifest_routes"]),
            "urls": len(analysis["urls"]),
            "graphql_ops": len(graphql_ops),
            "sinks": sinks,
            "secrets": len(secrets),
            "wasm_decompiled": len(analysis["wasm_decompiled"]),
        },
        "graphql_ops": graphql_ops[:25],
        "evidence_index": str(idx_path),
        "unknowns": unknowns,
    }
