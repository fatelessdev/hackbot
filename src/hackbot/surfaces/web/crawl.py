"""Authenticated scoped BFS HTML/form/link/schema crawler (`hb crawl --actor <actor>`)."""

from __future__ import annotations

import time
from collections import deque
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

from hackbot.core.util import PATH_PLACEHOLDERS, canonical_path_shape, safe_json_loads
from hackbot.surfaces.web import driver as web_driver
from hackbot.surfaces.web import html_forms, schema

if TYPE_CHECKING:
    from hackbot.gateway.server import GatewayHandler

_SKIP_EXT = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".gz", ".mp4", ".webm",
)
_PLACEHOLDER_SEGMENTS = frozenset(PATH_PLACEHOLDERS)
_MAX_QUERY_VARIANTS_PER_SHAPE = 2


def _has_canonical_placeholder(route: str) -> bool:
    for seg in (route or "").split("?", 1)[0].split("/"):
        if seg in _PLACEHOLDER_SEGMENTS or (seg.startswith("{") and seg.endswith("}")):
            return True
    return False


def _seed_url_for_target(store: Any, target_id: str) -> str | None:
    t = store.get_target(target_id)
    if not t:
        return None
    src = str(t["source_path"] or "").strip()
    if src.startswith(("http://", "https://")):
        return src
    p = store.get_program(str(t["program_id"]))
    if p:
        scope = safe_json_loads(p["scope_json"], {})
        for inc in scope.get("include") or []:
            s = str(inc).strip()
            if s.startswith(("http://", "https://")):
                return s
            if s and not s.startswith("*."):
                return f"https://{s.split('/', 1)[0]}"
    return None


def crawl_authenticated(handler: "GatewayHandler", run: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Run a bounded, scoped, rate-paced BFS HTML/form/link crawl as a registered actor.

    Every request goes through `GatewayHandler._execute_scoped_http` (enforcing `ScopeChecker`,
    `RateAndWafGuard`, DNS SSRF pinning, safe-harbor headers, actor credentials, and SQLite
    observation recording), then updates `<shared>/site-repo/api/{forms.json,openapi-inferred.json}`,
    twin `routes`/`js_urls` sidecars, and `<shared>/surface-dossier.md`.
    """
    tid = str(run["target_id"])
    t = handler.store.get_target(tid)
    if t is None:
        return {"ok": False, "error": f"target {tid!r} not found"}
    p = handler.store.get_program(str(t["program_id"]))
    program_id = str(p["program_id"]) if p else str(t["program_id"])
    handle = str(p["handle"]) if p else tid
    shared = Path(str(t["shared_folder"]))

    actor = str(payload.get("actor") or "user_a").strip()
    start_url = str(payload.get("url") or "").strip() or (_seed_url_for_target(handler.store, tid) or "")
    if not start_url:
        return {"ok": False, "error": "crawl requires a target start `url` (or in-scope target source_path)"}
    max_pages = max(1, min(int(payload.get("max_pages") or 25), 50))
    max_depth = max(0, min(int(payload.get("max_depth") if payload.get("max_depth") is not None else 2), 3))

    base_host = (urlparse(start_url).hostname or "").lower()
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])
    # Also seed any known unvisited concrete routes on the same origin (never literal placeholder shapes)
    for rt in handler.store.read_twin_sidecar(program_id, "routes")[:15]:
        if (
            rt.startswith("/")
            and not rt.lower().endswith(_SKIP_EXT)
            and not rt.startswith("/api/")
            and not _has_canonical_placeholder(rt)
        ):
            parsed_s = urlparse(start_url)
            cand = f"{parsed_s.scheme}://{parsed_s.netloc}{rt}"
            if cand != start_url:
                queue.append((cand, 1))

    visited: set[str] = set()
    visited_shape_counts: dict[tuple[str, tuple[str, ...]], int] = {}
    crawled_pages: list[dict[str, Any]] = []
    discovered_routes: list[str] = []
    discovered_js: list[str] = []
    discovered_forms: list[dict[str, Any]] = []
    discovered_meta_csrf: list[dict[str, str]] = []
    flow_ids: list[str] = []
    stopped_reason: str | None = None

    while queue and len(crawled_pages) < max_pages:
        cur_url, depth = queue.popleft()
        norm_url = cur_url.split("#", 1)[0]
        if norm_url in visited:
            continue
        pu = urlparse(norm_url)
        if pu.scheme not in ("http", "https") or (pu.hostname or "").lower() != base_host:
            continue
        if (pu.path or "/").lower().endswith(_SKIP_EXT):
            continue
        canon_path = canonical_path_shape(pu.path or "/")
        qkeys = tuple(sorted(parse_qs(pu.query, keep_blank_values=True).keys()))
        shape_key = (canon_path, qkeys)
        if qkeys and visited_shape_counts.get(shape_key, 0) >= _MAX_QUERY_VARIANTS_PER_SHAPE:
            continue
        visited.add(norm_url)
        if qkeys:
            visited_shape_counts[shape_key] = visited_shape_counts.get(shape_key, 0) + 1

        res = handler._execute_scoped_http(run, tid, actor, "GET", norm_url, None, follow_redirects=True)
        if res.get("ok") is False and res.get("error") == "host_rate_limit":
            wait_s = float(res.get("retry_after_s") or 0.0)
            if 0.0 < wait_s <= 3.0 and handler.guard.clock is time.monotonic:
                time.sleep(wait_s + 0.05)
                res = handler._execute_scoped_http(run, tid, actor, "GET", norm_url, None, follow_redirects=True)
        if res.get("ok") is False and res.get("flow_id") is None:
            err = str(res.get("error") or "")
            if any(k in err for k in ("waf_frozen", "rate_limit", "budget", "session_expired")):
                stopped_reason = err
                break
            continue

        fid = str(res.get("flow_id") or "")
        if fid:
            flow_ids.append(fid)
        status = int(res.get("status") or 0)
        final_u = str(res.get("final_url") or norm_url)
        visited.add(final_u.split("#", 1)[0])
        final_path = urlparse(final_u).path or "/"
        if 200 <= status < 400 and final_path not in discovered_routes:
            discovered_routes.append(final_path)

        ct = str(res.get("content_type") or "").lower()
        body = ""
        bf = res.get("body_file")
        if bf and Path(str(bf)).is_file():
            try:
                body = Path(str(bf)).read_text(encoding="utf-8", errors="replace")
            except OSError:
                body = str(res.get("preview") or "")
        else:
            body = str(res.get("body") or res.get("preview") or "")

        title = ""
        page_forms = 0
        if 200 <= status < 300 and ("html" in ct or "<html" in body[:500].lower() or "<form" in body.lower() or "<a " in body.lower()):
            parsed = html_forms.extract_forms_and_links(final_u, body)
            title = parsed["title"]
            if parsed["forms"]:
                discovered_forms = html_forms.merge_forms(discovered_forms, parsed["forms"])
                page_forms = len(parsed["forms"])
                for frm in parsed["forms"]:
                    ap = str(frm.get("action_path") or "")
                    if ap and ap not in discovered_routes:
                        discovered_routes.append(ap)
            if parsed.get("meta_csrf"):
                discovered_meta_csrf = html_forms.merge_meta_csrf(discovered_meta_csrf, parsed["meta_csrf"])
            for js_u in parsed["scripts"]:
                if js_u not in discovered_js:
                    discovered_js.append(js_u)
            if depth < max_depth:
                for lk in parsed["links"]:
                    clean_lk = lk.split("#", 1)[0]
                    if clean_lk not in visited:
                        queue.append((clean_lk, depth + 1))

        crawled_pages.append(
            {
                "url": final_u,
                "path": final_path,
                "status": status,
                "title": title,
                "forms": page_forms,
                "flow_id": fid,
            }
        )

    # Persist discovered forms, meta_csrf, routes, js_urls, refreshed OpenAPI schema, and surface dossier
    forms_path = html_forms.write_forms_artifact(shared, discovered_forms, meta_csrf=discovered_meta_csrf)
    all_forms = html_forms.read_forms_artifact(shared)
    all_meta_csrf = html_forms.read_meta_csrf_artifact(shared)
    if discovered_routes:
        handler.store.merge_twin_sidecar(program_id, "routes", discovered_routes)
    if discovered_js:
        handler.store.merge_twin_sidecar(program_id, "js_urls", discovered_js)
    openapi_doc = schema.learn_openapi_from_observations(
        handler.store,
        tid,
        handle=handle,
        extra_routes=handler.store.read_twin_sidecar(program_id, "routes"),
        forms=all_forms,
    )
    from hackbot.core.paths import SafePathError, safe_write_text

    shared.mkdir(parents=True, exist_ok=True)
    openapi_path = safe_write_text(
        shared,
        shared / "site-repo" / "api" / "openapi-inferred.json",
        __import__("json").dumps(openapi_doc, indent=2) + "\n",
        encoding="utf-8",
    )
    try:
        web_driver.compile_surface_dossier(handler.store, tid, shared)
    except SafePathError:
        raise
    except Exception:
        pass

    from hackbot.surfaces.web import ops as web_ops

    rec_skills = web_ops.recommend_micro_skills(handler.store, tid, shared=shared, forms=all_forms)
    forms_preview = [
        {
            "method": f.get("method"),
            "action_path": f.get("action_path"),
            "fields": [x.get("name") for x in (f.get("fields") or []) if isinstance(x, dict) and x.get("name")],
            "hidden_fields": f.get("hidden_fields") or [],
            "csrf_fields": f.get("csrf_fields") or [],
        }
        for f in all_forms[:25]
    ]
    return {
        "ok": True,
        "actor": actor,
        **({"recommended_skills": rec_skills} if rec_skills else {}),
        "pages_crawled": len(crawled_pages),
        "pages": crawled_pages,
        **({"meta_csrf": all_meta_csrf} if all_meta_csrf else {}),
        "routes_discovered": discovered_routes,
        "forms_found": len(all_forms),
        "forms_preview": forms_preview,
        "js_urls": discovered_js[:30],
        "forms_path": str(forms_path),
        "openapi_path": str(openapi_path),
        "flow_ids": flow_ids,
        **({"stopped_reason": stopped_reason} if stopped_reason else {}),
    }
