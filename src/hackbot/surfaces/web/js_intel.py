"""Offline website decompilation & JS/WASM/GraphQL intelligence (`hb js mirror|decompile|extract`).

Implements the Tier-0/offline decompile pipeline from implementation.md §3.3 and core-foundation.md §4A/§4C:
mirror in-scope JS through the scoped gateway, unpack `.js.map` into original sources (pure Python), unbundle
with `wakaru`, conditionally run `wasm-decompile`, then extract hidden URLs/routes/secrets with `jsluice` +
`ast-grep`, reconstruct GraphQL operations from the decompiled JS (pure Python, works even with introspection
disabled), and write a summary-first `evidence-index.json` + explicit `unknowns[]` (REA honesty contract).
External binaries degrade gracefully: a missing tool is recorded in `unknowns[]`, never a crash.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import gzip
import json
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import unquote, urljoin, urlparse, urlunparse

from hackbot.core import fs_safe
from hackbot.core.flows import load_raw_flow
from hackbot.core.paths import SafePathError, safe_check_existing_path, safe_mkdir, safe_write_text
from hackbot.core.util import PATH_PLACEHOLDERS, sha256_text
from hackbot.surfaces.web import spa_analyzer
from hackbot.surfaces.web.evidence_index import merge_evidence_index, read_evidence_index
from hackbot.surfaces.web.spa_analyzer import (
    SPA_SOURCE_SUFFIXES,
    reconstruct_graphql,
    unpack_sourcemap,
)
from hackbot.surfaces.web.sweep import receipt_body

if TYPE_CHECKING:  # pragma: no cover
    from hackbot.gateway.hostexec import ProcResult
    from hackbot.gateway.server import GatewayHandler
    from hackbot.surfaces.web.scope import ScopeChecker

_JS_SUFFIXES = SPA_SOURCE_SUFFIXES
_MAX_FILES = 400
_MAX_MIRROR = 50
_JSLUICE_BATCH_SIZE = spa_analyzer.JSLUICE_BATCH_SIZE
_JSLUICE_CONCURRENCY = spa_analyzer.JSLUICE_CONCURRENCY
_JSLUICE_INNER_CONCURRENCY = spa_analyzer.JSLUICE_INNER_CONCURRENCY
_secret_entry = spa_analyzer.secret_entry
_SOURCEMAP_LINE_RE = re.compile(r"^[ \t]*//[#@][ \t]*sourceMappingURL=([^\s'\"`]+)", re.M)
_SOURCEMAP_BLOCK_RE = re.compile(r"/\*[#@][ \t]*sourceMappingURL=([^\s*]+)\s*\*/")
_MAX_INLINE_SOURCEMAP_BYTES = 8 * 1024 * 1024
_PLACEHOLDER_SEGMENTS = frozenset(PATH_PLACEHOLDERS)


def _has_path_placeholder(path: str) -> bool:
    for seg in (path or "").split("?", 1)[0].split("/"):
        if seg in _PLACEHOLDER_SEGMENTS:
            return True
    return False


def _decode_inline_sourcemap(data_uri: str) -> str | None:
    """Decode an inline `data:` sourceMappingURL into JSON text (base64 or percent-encoded)."""
    if not data_uri.lower().startswith("data:"):
        return None
    comma = data_uri.find(",")
    if comma < 0:
        return None
    meta = data_uri[5:comma].lower()
    payload = data_uri[comma + 1 :]
    if len(payload) > _MAX_INLINE_SOURCEMAP_BYTES * 2:
        return None
    try:
        if ";base64" in meta:
            raw = base64.b64decode(payload, validate=False)
            text = raw.decode("utf-8", errors="replace")
        else:
            text = unquote(payload)
    except (binascii.Error, ValueError):
        return None
    return text if text.strip().startswith("{") else None


def resolve_sourcemap(
    js_url: str,
    js_body: str,
    response_headers: dict[str, Any] | None,
    *,
    checker: "ScopeChecker",
    verify_public: Callable[[str], None] | None = None,
) -> dict[str, Any] | None:
    """Resolve a sourcemap reference for a JS asset with fail-closed scope and public-host guards.

    Resolution order (Source Map v3):
    1. `SourceMap` / `X-SourceMap` HTTP response header.
    2. Last `//# sourceMappingURL=` or `/*# sourceMappingURL=... */` directive (including inline `data:` maps).
    3. Fallback `<path>.map` with query string and fragment stripped.

    Returns:
      - `{"kind": "inline", "map_body": <json_str>, "source": "data_uri"}` for inline data maps,
      - `{"kind": "url", "url": <resolved_url>, "source": "header"|"directive"|"fallback"}` for allowed remote URLs,
      - `None` if the resolved URL is invalid, out of scope, or rejected by `verify_public`.
    """
    ref = ""
    source = ""
    if isinstance(response_headers, dict):
        lowered = {str(k).lower(): str(v or "").strip() for k, v in response_headers.items()}
        for hdr_name in ("sourcemap", "x-sourcemap"):
            if lowered.get(hdr_name):
                ref = lowered[hdr_name]
                source = "header"
                break

    if not ref and js_body:
        matches: list[tuple[int, str]] = []
        for m in _SOURCEMAP_LINE_RE.finditer(js_body):
            matches.append((m.start(), m.group(1).strip()))
        for m in _SOURCEMAP_BLOCK_RE.finditer(js_body):
            matches.append((m.start(), m.group(1).strip()))
        if matches:
            matches.sort(key=lambda pair: pair[0])
            ref = matches[-1][1]
            source = "directive"

    if ref:
        if ref.lower().startswith("data:"):
            decoded = _decode_inline_sourcemap(ref)
            if decoded is not None:
                return {"kind": "inline", "map_body": decoded, "source": "data_uri"}
            return None
        candidate_url = urljoin(js_url, ref)
    else:
        parsed = urlparse(js_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return None
        candidate_url = urlunparse(parsed._replace(path=(parsed.path or "") + ".map", query="", fragment=""))
        source = "fallback"

    parsed_cand = urlparse(candidate_url)
    if parsed_cand.scheme not in ("http", "https") or not parsed_cand.netloc:
        return None
    if not checker.check_url(candidate_url).allowed:
        return None
    if verify_public is not None:
        try:
            verify_public(candidate_url)
        except Exception:
            return None
    return {"kind": "url", "url": candidate_url, "source": source}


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


def _handler_offline_runner_async(handler: "GatewayHandler") -> spa_analyzer.AsyncOfflineRunner:
    async def _run(wrapped: list[str], env: dict[str, str], timeout_s: float) -> "ProcResult":
        return await handler.subprocess_runner(wrapped, env=env, timeout_s=timeout_s)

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


def _shared_dir(handler: "GatewayHandler", target_id: str) -> Path:
    t = handler.store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)
    return shared


def _shared_js_dir(handler: "GatewayHandler", target_id: str) -> Path:
    shared = _shared_dir(handler, target_id)
    return safe_mkdir(shared, shared / "js")


def is_valid_js_response(status: int, content_type: str | None, body: str) -> tuple[bool, str | None]:
    """Return ``(True, None)`` only when an HTTP response is a real 2xx non-HTML JavaScript payload.

    Rejects 4xx/5xx error pages and SPA catch-all ``text/html`` shells so ``shared/js/`` never
    accumulates phantom ``.js`` files that block coverage gates.
    """
    if not (200 <= int(status) < 300):
        return False, f"non_2xx_status_{int(status)}"
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct in ("text/html", "application/xhtml+xml"):
        return False, f"html_content_type_{ct}"
    head = (body or "").lstrip()[:64].lower()
    if head.startswith(("<!doctype html", "<html", "<?xml")):
        return False, "html_body_prefix"
    if not (body or "").strip():
        return False, "empty_body"
    return True, None


def _flow_resp_content_type(headers: dict[str, Any]) -> str:
    for k, v in headers.items():
        if str(k).lower() == "content-type":
            return str(v or "")
    return ""


def _mirror(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    actor = str(payload.get("actor", "user_a"))
    try:
        shared = _shared_dir(handler, target_id)
        jsdir = safe_mkdir(shared, shared / "js")
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}
    _prog, _tgt, checker = handler._scope_checker_for_target(target_id)
    urls: list[str] = []
    if isinstance(payload.get("urls"), list) and payload["urls"]:
        urls.extend(str(u) for u in payload["urls"] if str(u).strip())
    if payload.get("url"):
        urls.append(str(payload["url"]))
    if not urls:
        for obs in handler.store.list_observations(target_id, limit=500):
            if not (200 <= int(obs["status"] or 0) < 300):
                continue
            path = str(obs["path_shape"] or "")
            ct = str(obs["content_type"] or "").lower()
            if path.lower().endswith((".js", ".mjs")) or "javascript" in ct:
                raw_url = str(load_raw_flow(obs["flow_file_ref"]).get("url") or "").strip()
                if raw_url:
                    urls.append(raw_url)
                elif not _has_path_placeholder(path) and obs["host"]:
                    urls.append(f"https://{obs['host']}{path}")
        program_id = str(_prog["program_id"]) if _prog is not None else str(_tgt["program_id"])
        urls.extend(handler.store.read_twin_sidecar(program_id, "js_urls"))
    verify_pub: Callable[[str], None] | None = None
    if not getattr(handler, "allow_local_fixture_scope", False):
        from hackbot.core.net import verify_resolved_host_public

        verify_pub = verify_resolved_host_public

    def _flow_resp_headers(reply_obj: dict[str, Any]) -> dict[str, Any]:
        hdrs: dict[str, Any] = dict(reply_obj.get("headers") or {})
        fid = reply_obj.get("flow_id")
        if fid:
            obs = handler.store.get_observation(str(fid))
            if obs is not None:
                fpath = Path(str(obs["flow_file_ref"] or ""))
                if fpath.is_file():
                    try:
                        with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                            raw_flow = json.loads(gz.read())
                        if isinstance(raw_flow, dict):
                            fh = raw_flow.get("response_headers") or raw_flow.get("headers") or {}
                            if isinstance(fh, dict):
                                hdrs.update(fh)
                    except (OSError, ValueError):
                        pass
        return hdrs

    seen: set[str] = set()
    mirrored: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    try:
        for u in urls:
            if u in seen or len(mirrored) >= _MAX_MIRROR:
                continue
            seen.add(u)
            reply = handler._execute_scoped_http(run, target_id, actor, "GET", u)
            if reply.get("ok") is False and reply.get("flow_id") is None:
                errors.append({"url": u, "error": reply.get("error")})
                continue
            body = receipt_body(reply)
            resp_hdrs = _flow_resp_headers(reply)
            status_code = int(reply.get("status") or 0)
            ct = str(reply.get("content_type") or _flow_resp_content_type(resp_hdrs) or "")
            valid_js, skip_reason = is_valid_js_response(status_code, ct, body)
            if not valid_js:
                errors.append({"url": u, "status": status_code, "error": skip_reason})
                continue
            name = _slug(u) + ".js"
            dest_js = safe_write_text(shared, jsdir / name, body, encoding="utf-8", errors="replace")
            entry: dict[str, Any] = {"url": u, "file": str(dest_js), "flow_id": reply.get("flow_id"), "bytes": len(body.encode("utf-8"))}
            resolved_map = resolve_sourcemap(
                str(reply.get("final_url") or u),
                body,
                resp_hdrs,
                checker=checker,
                verify_public=verify_pub,
            )
            if resolved_map is not None:
                if resolved_map["kind"] == "inline":
                    safe_write_text(shared, jsdir / (name + ".map"), resolved_map["map_body"], encoding="utf-8", errors="replace")
                    entry["source_map"] = True
                elif resolved_map["kind"] == "url":
                    map_reply = handler._execute_scoped_http(run, target_id, actor, "GET", resolved_map["url"])
                    if map_reply.get("ok") is not False and int(map_reply.get("status", 0)) == 200:
                        map_body = receipt_body(map_reply)
                        if map_body.strip().startswith("{"):
                            safe_write_text(shared, jsdir / (name + ".map"), map_body, encoding="utf-8", errors="replace")
                            entry["source_map"] = True
            mirrored.append(entry)
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "mirrored": mirrored, "count": len(mirrored), "errors": errors, "js_dir": str(jsdir)}


def _resolve_js_path(handler: "GatewayHandler", target_id: str, raw_path: Any, *, create_default: bool) -> tuple[Path, Path, Path]:
    """Return ``(base, shared_root, jsdir)`` with *raw_path* confined strictly inside the target's ``shared_folder``."""
    t = handler.store.get_target(target_id)
    if t is None or not t["shared_folder"]:
        raise fs_safe.PathConfinementError("target shared_folder is not configured")
    shared = Path(str(t["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)
    shared_root = shared.resolve(strict=True)
    jsdir = safe_mkdir(shared_root, shared_root / "js") if create_default else (shared_root / "js")
    if raw_path:
        base = fs_safe.resolve_confined_path(raw_path, (jsdir, shared_root), require_file=False)
        return base, shared_root, jsdir
    return safe_check_existing_path(shared_root, jsdir), shared_root, jsdir


def _decompile(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    try:
        base, shared, jsdir = _resolve_js_path(handler, target_id, payload.get("path"), create_default=True)
    except (ValueError, OSError) as exc:
        return {"ok": False, "error": f"path rejected: {exc}"}

    try:
        out_dir = safe_mkdir(shared, jsdir / "decompiled")
        res = spa_analyzer.decompile_offline_artifacts(
            handler.config,
            base,
            out_dir,
            root=shared,
            runner=_handler_offline_runner(handler),
        )
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "sourcemaps_unpacked": res["sourcemaps_unpacked"],
        "unbundled": res["unbundled"],
        "wasm_decompiled": res["wasm_decompiled"],
        "out_dir": res["out_dir"],
        "unknowns": res["unknowns"],
    }


def _persist_extract_outputs(
    handler: "GatewayHandler",
    program_id: str,
    api_paths: list[str],
    graphql_ops: list[dict[str, str]],
    sinks: list[dict[str, Any]],
    shared: Path,
    idx_path: Path,
    index_updates: dict[str, Any],
) -> None:
    prog = handler.store.get_program(program_id)
    if prog is not None:
        resolved_program_id = str(prog["program_id"])
        if api_paths:
            handler.store.merge_twin_sidecar(resolved_program_id, "routes", sorted(api_paths))
        if graphql_ops:
            handler.store.merge_twin_sidecar(resolved_program_id, "graphql_ops", [f"{o['type']} {o['name']}" for o in graphql_ops])
        if sinks:
            handler.store.merge_twin_sidecar(resolved_program_id, "sinks", [f"{s['sink']}:{s['count']}" for s in sinks])
    merge_evidence_index(idx_path, index_updates, root=shared)


def _secret_key(item: Any) -> str:
    if isinstance(item, str):
        return f"s:{item.strip()}"
    try:
        return "j:" + json.dumps(item, sort_keys=True, ensure_ascii=True)
    except TypeError:
        return f"r:{item!r}"


def _compute_extract_diff(
    prev_idx: dict[str, Any],
    *,
    api_paths: list[str],
    graphql_ops: list[dict[str, str]],
    sink_tags: list[str],
    secrets: list[Any],
) -> dict[str, list[Any]]:
    prev_routes = {str(r).strip() for r in (prev_idx.get("routes") or []) if str(r).strip()}
    cur_routes = {str(r).strip() for r in api_paths if str(r).strip()}

    prev_gql = {str(g).strip() for g in (prev_idx.get("graphql_ops") or []) if str(g).strip()}
    cur_gql = {
        f"{o['type']} {o['name']}".strip()
        for o in graphql_ops
        if isinstance(o, dict) and (o.get("type") or o.get("name"))
    }

    prev_sinks = {str(s).strip() for s in (prev_idx.get("sink_tags") or []) if str(s).strip()}
    cur_sinks = {str(s).strip() for s in sink_tags if str(s).strip()}

    prev_secret_keys = {_secret_key(s) for s in (prev_idx.get("secrets") or []) if s is not None}
    new_secrets: list[Any] = []
    seen_secret_keys: set[str] = set()
    for s in secrets:
        if s is None:
            continue
        sk = _secret_key(s)
        if sk not in prev_secret_keys and sk not in seen_secret_keys:
            seen_secret_keys.add(sk)
            new_secrets.append(s)

    return {
        "routes": sorted(cur_routes - prev_routes),
        "graphql_ops": sorted(cur_gql - prev_gql),
        "sink_tags": sorted(cur_sinks - prev_sinks),
        "secrets": new_secrets,
    }


async def extract_async(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    target_id = str(run["target_id"])
    t = handler.store.get_target(target_id)
    try:
        base, shared, _jsdir = _resolve_js_path(handler, target_id, payload.get("path"), create_default=False)
    except (ValueError, OSError) as exc:
        return {"ok": False, "error": f"path rejected: {exc}"}
    assert t is not None

    analysis = await spa_analyzer.analyze_offline_spa_async(
        handler.config,
        base,
        pages_dir=shared / "site-repo" / "pages",
        root=shared,
        runner=_handler_offline_runner_async(handler),
    )

    api_paths = list(analysis["routes"])
    graphql_ops = list(analysis["graphql_ops"])
    sinks = list(analysis["sinks"])
    secrets = list(analysis["secrets"])
    unknowns = list(analysis["unknowns"])

    idx_path = shared / "evidence-index.json"
    index_updates = {
        "target_id": target_id,
        "files_scanned": analysis["files_scanned"],
        "routes": sorted(api_paths)[:100],
        "manifest_routes": analysis["manifest_routes"][:100],
        "frameworks": analysis["frameworks"],
        "urls_count": len(analysis["urls"]),
        "graphql_ops": [f"{o['type']} {o['name']}" for o in graphql_ops][:100],
        "sinks": sinks,
        "sink_tags": analysis["sink_tags"][:100],
        "sink_categories": sinks[:50],
        "secrets_count": len(secrets),
        "secrets": secrets[:50],
        "wasm_files": analysis["wasm_files"][:50],
        "wasm_decompiled": analysis["wasm_decompiled"][:50],
        "event_listeners_count": len(analysis["event_listeners"]),
        "unknowns": unknowns,
    }
    diff_prev = bool(payload.get("diff_prev"))
    diff_payload: dict[str, list[Any]] | None = None
    try:
        if diff_prev:
            prev_idx = await asyncio.to_thread(read_evidence_index, idx_path, root=shared)
            diff_payload = _compute_extract_diff(
                prev_idx,
                api_paths=api_paths,
                graphql_ops=graphql_ops,
                sink_tags=list(analysis["sink_tags"]),
                secrets=secrets,
            )
        await asyncio.to_thread(
            _persist_extract_outputs,
            handler,
            str(t["program_id"]),
            api_paths,
            graphql_ops,
            sinks,
            shared,
            idx_path,
            index_updates,
        )
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}

    result: dict[str, Any] = {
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
    if diff_payload is not None:
        result["diff"] = diff_payload
    return result


def _extract(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    from hackbot.gateway.server import run_coro_blocking

    return run_coro_blocking(extract_async(handler, run, payload))
