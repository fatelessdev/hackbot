"""Add-On A: Cross-Actor Dataflow Provenance DAG & Stateful Token-Binding Replayer (`surfaces/web/workflow.py`).

0 LLM tokens — pure host gateway logic:
1. Passive Cross-Actor DAG Stitching: filters state-changing observations (`POST`/`PUT`/`PATCH`/`DELETE`,
   `200 <= status < 400`) in SQL before windowing across all principals for a `target_id`, extracts structured
   field-level def-use artifacts (`dataflow_id`, `csrf_token`, `etag_version`, `cookie_state`), links producers
   to consumers with typed edges (plus `role_handoff` across actors), and persists normalized DAGs into
   `workflow_graphs`, `workflow_nodes`, and `workflow_edges`.
2. Stateful Token-Binding Replayer (`BindingContext`): dynamically captures live IDs, `ETag`, `X-CSRF-Token`,
   `X-XSRF-Token`, nonces, and cookies from live responses and re-binds them into downstream URLs, JSONPaths,
   headers, and cookies through the header-aware scoped gateway `caller`.
3. 6 Deterministic Multi-Actor Mutation Protocols (`hb sweep workflow <graph_id>`):
   - `step_skip`
   - `out_of_order_replay`
   - `replay_after_revoke`
   - `mid_flow_actor_swap`
   - `role_escalation_handoff`
   - `stale_token_reuse`
4. Volatile-Field-Masked Read-Back Oracle: reuses `ops.py` (`is_silent_noop`, `has_genuine_state_change`,
   `diff_flows`) and `body_signature`, requires both `readback_before` and `readback_after` to exist and
   differ (failing closed on unexpected 404 read-backs except `DELETE`), attaches `readback_diff`, and
   records verified breaks in `workflow_breaks` with valid `proof_flow_ids_json`.
"""

from __future__ import annotations

from collections import OrderedDict
import copy
import fnmatch
import gzip
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
import threading
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from weakref import WeakKeyDictionary

from hackbot.core.redact import CREDENTIAL_HEADERS
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, safe_json_loads
from hackbot.surfaces.web.ops import (
    diff_flows,
    extract_request_artifacts,
    extract_response_artifacts,
    has_genuine_state_change,
    is_privileged_actor as _is_privileged_actor,
    is_silent_noop,
    normalize_artifact_value,
)
from hackbot.surfaces.web.scope import DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS, _normal_path
from hackbot.surfaces.web.sweep import body_signature, receipt_body

CallerFn = Callable[[str, str, str, Any, dict[str, str] | None], dict[str, Any]]
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_KEEP_TEMPLATE_HEADERS = frozenset(
    {
        "content-type",
        "accept",
        "accept-language",
        "if-match",
        "if-none-match",
        "x-csrf-token",
        "x-xsrf-token",
        "x-idempotency-key",
        "x-requested-with",
    }
)
_JSON_PATH_TOKEN_RE = re.compile(r"([^.\[\]]+)|\[(\d+)\]")

_STEP_CACHE_MAX_BUCKETS = 128
_STEP_CACHE_MIN_ENTRIES = 64
_STEP_CACHE_LOCK = threading.Lock()
_STEP_CACHE: WeakKeyDictionary[
    HuntStore,
    OrderedDict[tuple[str, str], OrderedDict[str, dict[str, Any] | None]],
] = WeakKeyDictionary()


def _cache_get(store: HuntStore, target_id: str, actor: str, flow_id: str) -> tuple[bool, dict[str, Any] | None]:
    with _STEP_CACHE_LOCK:
        store_buckets = _STEP_CACHE.get(store)
        if store_buckets is None:
            return False, None
        key = (target_id, actor)
        bucket = store_buckets.get(key)
        if bucket is None or flow_id not in bucket:
            return False, None
        store_buckets.move_to_end(key)
        bucket.move_to_end(flow_id)
        return True, bucket[flow_id]


def _cache_put(
    store: HuntStore,
    target_id: str,
    actor: str,
    flow_id: str,
    entry: dict[str, Any] | None,
    *,
    max_entries: int = _STEP_CACHE_MIN_ENTRIES,
) -> None:
    cap = max(max_entries, _STEP_CACHE_MIN_ENTRIES)
    if entry is not None:  # actor Cookie/Authorization never reach the step cache or workflow_nodes
        entry = dict(entry)
        if "request_headers" in entry and isinstance(entry["request_headers"], dict):
            entry["request_headers"] = {
                k: v for k, v in entry["request_headers"].items() if str(k).lower() not in CREDENTIAL_HEADERS
            }
        if "request_template" in entry and isinstance(entry["request_template"], dict):
            tpl = dict(entry["request_template"])
            if isinstance(tpl.get("request_headers"), dict):
                tpl["request_headers"] = {
                    k: v for k, v in tpl["request_headers"].items() if str(k).lower() not in CREDENTIAL_HEADERS
                }
            entry["request_template"] = tpl
        entry.pop("response_body", None)
    with _STEP_CACHE_LOCK:
        store_buckets = _STEP_CACHE.get(store)
        if store_buckets is None:
            store_buckets = OrderedDict()
            _STEP_CACHE[store] = store_buckets
        key = (target_id, actor)
        bucket = store_buckets.get(key)
        if bucket is None:
            bucket = OrderedDict()
            store_buckets[key] = bucket
            while len(store_buckets) > _STEP_CACHE_MAX_BUCKETS:
                store_buckets.popitem(last=False)
        else:
            store_buckets.move_to_end(key)
        bucket[flow_id] = entry
        bucket.move_to_end(flow_id)
        while len(bucket) > cap:
            bucket.popitem(last=False)


def _is_self_lockout_url(url: str) -> bool:
    raw_path = urlparse(url).path if "://" in url else url.split("?", 1)[0].split("#", 1)[0]
    path = _normal_path(raw_path)
    return any(
        fnmatch.fnmatchcase(path, _normal_path(pat).rstrip("/") or "/")
        for pat in DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS
    )


def _load_flow_raw(flow_file_ref: str | None) -> dict[str, Any]:
    if not flow_file_ref:
        return {}
    p = Path(flow_file_ref)
    if not p.is_file():
        return {}
    try:
        with gzip.open(p, "rt", encoding="utf-8") as gz:
            data = json.loads(gz.read())
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _is_state_changing(method: str, body: str | None) -> bool:
    m = method.upper()
    if m in _STATE_CHANGING_METHODS:
        if m == "POST" and body and '"query"' in body and "mutation" not in body.lower():
            return False
        return True
    return False


def _header_get_ci(headers: dict[str, Any] | None, name: str) -> str | None:
    low = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == low:
            return str(v)
    return None


def _sanitize_template_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """Keep only non-identity content/workflow headers so recorded actor credentials never leak across actor swaps."""
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        ks = str(k)
        if ks.lower() not in _KEEP_TEMPLATE_HEADERS:
            continue
        out[ks] = str(v)
    return out


def _derive_readback_url(
    root_url: str,
    target_url: str,
    resource_id: str | None,
    *,
    location_hint: str | None = None,
) -> str | None:
    """Infer a safe GET read-back endpoint for `resource_id`."""
    if location_hint:
        loc = urljoin(root_url, location_hint)
        if not _is_self_lockout_url(loc):
            return loc
    if not resource_id:
        return None
    p_last = urlparse(target_url)
    segs = [s for s in p_last.path.split("/") if s]
    if resource_id in segs:
        idx = segs.index(resource_id)
        base_path = "/" + "/".join(segs[: idx + 1])
        return f"{p_last.scheme}://{p_last.netloc}{base_path}"
    p1 = urlparse(root_url)
    base = p1.path.rstrip("/")
    return f"{p1.scheme}://{p1.netloc}{base}/{resource_id}"


def _set_json_path(obj: Any, locator_path: str, value: str) -> Any:
    """Set a dotted JSONPath (e.g. `$.data.order.id` or `$.items[0].id`) on a parsed JSON object."""
    path = locator_path.strip()
    if path.startswith("$."):
        path = path[2:]
    elif path.startswith("$"):
        path = path[1:]
    tokens: list[str | int] = []
    for m in _JSON_PATH_TOKEN_RE.finditer(path):
        if m.group(1) is not None:
            tokens.append(m.group(1))
        elif m.group(2) is not None:
            tokens.append(int(m.group(2)))
    if not tokens:
        return obj
    cur = obj
    for tok in tokens[:-1]:
        if isinstance(tok, str) and isinstance(cur, dict) and tok in cur:
            cur = cur[tok]
        elif isinstance(tok, int) and isinstance(cur, list) and 0 <= tok < len(cur):
            cur = cur[tok]
        else:
            return obj
    last = tokens[-1]
    if isinstance(last, str) and isinstance(cur, dict) and last in cur:
        orig = cur[last]
        if isinstance(orig, int) and not isinstance(orig, bool) and value.isdigit():
            cur[last] = int(value)
        else:
            cur[last] = value
    elif isinstance(last, int) and isinstance(cur, list) and 0 <= last < len(cur):
        orig = cur[last]
        if isinstance(orig, int) and not isinstance(orig, bool) and value.isdigit():
            cur[last] = int(value)
        else:
            cur[last] = value
    return obj


def _replace_url_path_segment(url: str, seg_index: int, new_value: str) -> str:
    pu = urlparse(url)
    segs = [s for s in pu.path.split("/") if s]
    if 0 <= seg_index < len(segs):
        segs[seg_index] = new_value
        new_path = "/" + "/".join(segs)
        return urlunparse((pu.scheme, pu.netloc, new_path, pu.params, pu.query, pu.fragment))
    return url


def _replace_url_query_param(url: str, param_name: str, new_value: str) -> str:
    pu = urlparse(url)
    pairs = parse_qsl(pu.query, keep_blank_values=True)
    replaced = False
    new_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        if k == param_name and not replaced:
            new_pairs.append((k, new_value))
            replaced = True
        else:
            new_pairs.append((k, v))
    if not replaced:
        new_pairs.append((param_name, new_value))
    return urlunparse((pu.scheme, pu.netloc, pu.path, pu.params, urlencode(new_pairs), pu.fragment))


def _lookup_observed_get_readback_url(
    store: HuntStore,
    target_id: str,
    recorded_id: str | None,
    live_id: str | None,
) -> str | None:
    """Discover a real read-back GET URL from observed 2xx GET flows containing `recorded_id` and substitute `live_id`."""
    if not recorded_id or not live_id:
        return None
    rows = store.conn.execute(
        """
        SELECT host, path_shape, flow_file_ref
        FROM observations
        WHERE target_id=? AND UPPER(method)='GET' AND status BETWEEN 200 AND 299
        ORDER BY ts DESC, rowid DESC
        LIMIT 200
        """,
        (target_id,),
    ).fetchall()
    for r in rows:
        raw = _load_flow_raw(r["flow_file_ref"])
        url = str(raw.get("url") or f"https://{r['host']}{r['path_shape']}")
        if not url or _is_self_lockout_url(url):
            continue
        pu = urlparse(url)
        segs = [s for s in pu.path.split("/") if s]
        if recorded_id in segs:
            new_segs = [live_id if s == recorded_id else s for s in segs]
            new_path = "/" + "/".join(new_segs)
            candidate = urlunparse((pu.scheme, pu.netloc, new_path, pu.params, pu.query, pu.fragment))
            if not _is_self_lockout_url(candidate):
                return candidate
        if pu.query:
            pairs = parse_qsl(pu.query, keep_blank_values=True)
            if any(v == recorded_id for _, v in pairs):
                new_pairs = [(k, live_id if v == recorded_id else v) for k, v in pairs]
                candidate = urlunparse((pu.scheme, pu.netloc, pu.path, pu.params, urlencode(new_pairs), pu.fragment))
                if not _is_self_lockout_url(candidate):
                    return candidate
    return None


def _normalize_produced_artifacts(items: list[dict[str, Any]] | None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in items or []:
        if isinstance(item, dict) and item.get("value"):
            out.append(
                {
                    "artifact_class": str(item.get("artifact_class") or "dataflow_id"),
                    "location_kind": str(item.get("location_kind") or "json_body"),
                    "locator_path": str(item.get("locator_path") or f"$.{item.get('field', 'id')}"),
                    "field": str(item.get("field") or "id"),
                    "value": str(item["value"]),
                }
            )
    return out


def _build_cached_step_entry(
    *,
    method: str,
    path_shape: str | None,
    url: str,
    req_body: Any,
    req_headers: dict[str, Any] | None,
    produced: list[dict[str, str]] | None,
    resp_headers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    hdrs_dict = req_headers if isinstance(req_headers, dict) else {}
    consumed = extract_request_artifacts(
        url,
        hdrs_dict,
        req_body if isinstance(req_body, str) else None,
    )
    sanitized_tpl_hdrs = _sanitize_template_headers(hdrs_dict)
    loc_hdr = _header_get_ci(resp_headers if isinstance(resp_headers, dict) else {}, "location")
    primary_id = next((p for p in (produced or []) if p["artifact_class"] == "dataflow_id"), None)
    return {
        "method": method,
        "path_shape": path_shape,
        "url": url,
        "request_template": {
            "method": method,
            "url": url,
            "request_body": req_body,
            "request_headers": sanitized_tpl_hdrs,
            "produced_artifacts": list(produced) if produced is not None else [],
            "consumed_artifacts": consumed,
        },
        "readback_hint": {
            "location": loc_hdr,
            "primary_id_value": primary_id["value"] if primary_id else None,
            "primary_id_locator": primary_id["locator_path"] if primary_id else None,
        },
        "produced": list(produced) if produced is not None else None,
        "consumed": consumed,
    }


def stitch_from_observations(store: HuntStore, target_id: str, *, window: int = 100) -> list[str]:
    """Passively stitch cross-actor dataflow provenance DAGs from qualifying state-changing observations.

    Filters `method IN ('POST','PUT','PATCH','DELETE') AND status >= 200 AND status < 400` in SQL via partial
    index `idx_obs_mutation_2xx_3xx` before windowing across all principals for `target_id`, reusing the
    bounded per-store step metadata cache to avoid redundant gzip flow reads.
    """
    if window <= 0:
        return []
    rows = store.conn.execute(
        """
        SELECT flow_id, actor_profile, host, method, path_shape, status, content_type, flow_file_ref, entities_json
        FROM observations INDEXED BY idx_obs_mutation_2xx_3xx
        WHERE target_id=? AND method IN ('POST', 'PUT', 'PATCH', 'DELETE') AND status >= 200 AND status < 400
        ORDER BY ts DESC, rowid DESC
        LIMIT ?
        """,
        (target_id, max(2, int(window))),
    ).fetchall()
    rows = list(reversed(rows))
    cache_cap = max(int(window) * 2, _STEP_CACHE_MIN_ENTRIES)

    candidates: list[dict[str, Any]] = []
    for r in rows:
        flow_id = str(r["flow_id"])
        actor = str(r["actor_profile"])
        method = str(r["method"]).upper()
        status = int(r["status"])
        hit, cached = _cache_get(store, target_id, actor, flow_id)
        if not hit:
            raw = _load_flow_raw(r["flow_file_ref"])
            url = str(raw.get("url") or f"https://{r['host']}{r['path_shape']}")
            req_body = raw.get("request_body")
            req_headers = raw.get("request_headers") or {}
            resp_headers = raw.get("response_headers") or raw.get("headers") or {}
            resp_body = raw.get("response_body") if "response_body" in raw else raw.get("body")
            if _is_self_lockout_url(url) or not _is_state_changing(method, req_body if isinstance(req_body, str) else None):
                _cache_put(store, target_id, actor, flow_id, None, max_entries=cache_cap)
                continue
            ct = str(raw.get("content_type") or r["content_type"] or "")
            produced = extract_response_artifacts(
                status,
                resp_headers if isinstance(resp_headers, dict) else {},
                resp_body if isinstance(resp_body, str) else None,
                ct,
            )
            # Also include any pre-extracted entities_json auto_ids if flow file was unavailable
            if not produced:
                ent = safe_json_loads(r["entities_json"], {})
                produced = _normalize_produced_artifacts(ent.get("auto_ids") if isinstance(ent, dict) else [])
            cached = _build_cached_step_entry(
                method=method,
                path_shape=str(r["path_shape"]),
                url=url,
                req_body=req_body,
                req_headers=req_headers if isinstance(req_headers, dict) else {},
                produced=produced,
                resp_headers=resp_headers if isinstance(resp_headers, dict) else {},
            )
            _cache_put(store, target_id, actor, flow_id, cached, max_entries=cache_cap)
        if cached is None:
            continue
        produced_list = cached.get("produced")
        if produced_list is None:
            ent = safe_json_loads(r["entities_json"], {})
            produced_list = _normalize_produced_artifacts(ent.get("auto_ids") if isinstance(ent, dict) else [])
        req_tpl = dict(cached["request_template"])
        if not req_tpl.get("produced_artifacts") and produced_list:
            req_tpl["produced_artifacts"] = list(produced_list)
        rb_hint = dict(cached["readback_hint"])
        if rb_hint.get("primary_id_value") is None and produced_list:
            primary_id = next((p for p in produced_list if p["artifact_class"] == "dataflow_id"), None)
            if primary_id:
                rb_hint["primary_id_value"] = primary_id["value"]
                rb_hint["primary_id_locator"] = primary_id["locator_path"]
        candidates.append(
            {
                "flow_id": flow_id,
                "actor_profile": actor,
                "method": method,
                "path_shape": str(cached.get("path_shape") or r["path_shape"]),
                "url": str(cached["url"]),
                "status": status,
                "request_template": req_tpl,
                "readback_hint": rb_hint,
                "produced": list(produced_list),
                "consumed": list(cached["consumed"]),
            }
        )

    if len(candidates) < 2:
        return []

    # Build typed def-use edges strictly forward in time (guarantees a DAG)
    raw_edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[int, int, str, str, str]] = set()
    for dst_idx, dst in enumerate(candidates):
        linked_srcs: set[int] = set()
        for c in dst["consumed"]:
            c_cls = str(c["artifact_class"])
            c_norm = normalize_artifact_value(str(c["value"]), artifact_class=c_cls)
            if not c_norm:
                continue
            for src_idx in range(dst_idx - 1, -1, -1):
                src = candidates[src_idx]
                if src["flow_id"] == dst["flow_id"]:
                    continue
                matched_p: dict[str, str] | None = None
                for p in src["produced"]:
                    if str(p["artifact_class"]) != c_cls:
                        continue
                    p_norm = normalize_artifact_value(str(p["value"]), artifact_class=c_cls)
                    if p_norm == c_norm:
                        matched_p = p
                        break
                if matched_p is not None:
                    ek = c_cls
                    sig = (src_idx, dst_idx, ek, str(matched_p["locator_path"]), str(c["locator_path"]))
                    if sig not in seen_edges:
                        seen_edges.add(sig)
                        raw_edges.append(
                            {
                                "src_idx": src_idx,
                                "dst_idx": dst_idx,
                                "edge_kind": ek,
                                "artifact_class": c_cls,
                                "src_locator": str(matched_p["locator_path"]),
                                "dst_locator": str(c["locator_path"]),
                            }
                        )
                    linked_srcs.add(src_idx)
                    break
        for src_idx in sorted(linked_srcs):
            src = candidates[src_idx]
            if src["actor_profile"] != dst["actor_profile"]:
                sig = (src_idx, dst_idx, "role_handoff", f"actor:{src['actor_profile']}", f"actor:{dst['actor_profile']}")
                if sig not in seen_edges:
                    seen_edges.add(sig)
                    raw_edges.append(
                        {
                            "src_idx": src_idx,
                            "dst_idx": dst_idx,
                            "edge_kind": "role_handoff",
                            "artifact_class": "actor_transition",
                            "src_locator": f"actor:{src['actor_profile']}",
                            "dst_locator": f"actor:{dst['actor_profile']}",
                        }
                    )

    if not raw_edges:
        return []

    # Weakly connected components via Union-Find
    parent = list(range(len(candidates)))

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    for e in raw_edges:
        _union(e["src_idx"], e["dst_idx"])

    comp_nodes: dict[int, list[int]] = {}
    for idx in range(len(candidates)):
        comp_nodes.setdefault(_find(idx), []).append(idx)

    # Index existing graphs strictly by Step 1 root flow_id so distinct workflow runs never overwrite each other
    existing_by_root_flow: dict[str, str] = {}
    for g in store.list_workflow_graphs(target_id):
        gid_old = str(g["graph_id"])
        g_nodes = store.list_workflow_nodes(gid_old)
        if g_nodes:
            existing_by_root_flow[str(g_nodes[0]["flow_id"])] = gid_old

    saved_ids: list[str] = []
    for root, idxs in sorted(comp_nodes.items()):
        if len(idxs) < 2:
            continue
        idx_set = set(idxs)
        comp_edges = [e for e in raw_edges if e["src_idx"] in idx_set and e["dst_idx"] in idx_set]
        if not comp_edges:
            continue
        ordered_idxs = sorted(idxs)
        ordered_cands = [candidates[i] for i in ordered_idxs]
        actors = list(dict.fromkeys(c["actor_profile"] for c in ordered_cands))
        name = " -> ".join(f"{c['method']} {c['path_shape']}" for c in ordered_cands[:6])[:160]

        root_flow_id = ordered_cands[0]["flow_id"]
        matched_gid = existing_by_root_flow.get(root_flow_id)

        idx_to_node_id: dict[int, str] = {}
        nodes_payload: list[dict[str, Any]] = []
        for step_i, orig_idx in enumerate(ordered_idxs):
            c = candidates[orig_idx]
            nid = new_ulid("wfn_")
            idx_to_node_id[orig_idx] = nid
            nodes_payload.append(
                {
                    "node_id": nid,
                    "step_index": step_i,
                    "flow_id": c["flow_id"],
                    "actor_profile": c["actor_profile"],
                    "method": c["method"],
                    "path_shape": c["path_shape"],
                    "url": c["url"],
                    "request_template": c["request_template"],
                    "readback_hint": c["readback_hint"],
                }
            )

        edges_payload: list[dict[str, Any]] = []
        for e in comp_edges:
            edges_payload.append(
                {
                    "edge_id": new_ulid("wfe_"),
                    "src_node_id": idx_to_node_id[e["src_idx"]],
                    "dst_node_id": idx_to_node_id[e["dst_idx"]],
                    "edge_kind": e["edge_kind"],
                    "artifact_class": e["artifact_class"],
                    "src_locator": e["src_locator"],
                    "dst_locator": e["dst_locator"],
                }
            )

        gid = store.upsert_workflow_graph(
            target_id=target_id,
            name=name,
            actors=actors,
            nodes=nodes_payload,
            edges=edges_payload,
            status="detected",
            graph_id=matched_gid,
        )
        saved_ids.append(gid)
    return saved_ids


def record_step_and_stitch(
    store: HuntStore,
    *,
    target_id: str,
    method: str,
    status: int,
    url: str,
    request_body: str | None,
    actor: str = "",
    flow_id: str | None = None,
    path_shape: str | None = None,
    request_headers: dict[str, Any] | None = None,
    resp_headers: dict[str, Any] | None = None,
    auto_ids: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Passive hook invoked after a qualifying state-changing observation lands in SQLite."""
    if not (200 <= status < 400):
        return []
    if _is_self_lockout_url(url) or not _is_state_changing(method, request_body):
        if flow_id and actor:
            _cache_put(store, target_id, actor, flow_id, None)
        return []
    if flow_id and actor:
        produced = _normalize_produced_artifacts(auto_ids) if auto_ids is not None else None
        _cache_put(
            store,
            target_id,
            actor,
            flow_id,
            _build_cached_step_entry(
                method=method.upper(),
                path_shape=path_shape,
                url=url,
                req_body=request_body,
                req_headers=request_headers,
                produced=produced,
                resp_headers=resp_headers,
            ),
        )
    return stitch_from_observations(store, target_id)


def _is_genuine_transition(
    reply: dict[str, Any],
    method: str,
    *,
    readback_before: str | None = None,
    readback_after: str | None = None,
    readback_after_status: int | None = None,
    readback_content_type: str = "",
) -> tuple[bool, str, str]:
    """Confirm a real 2xx state transition using consolidated ops.py no-op and masked structural diff helpers.

    Requires BOTH `readback_before` and `readback_after` to exist and differ (failing closed on unexpected
    404 read-backs, except `DELETE` verbs where a 404 after prior 2xx read-back confirms deletion).
    """
    if reply.get("ok") is False and reply.get("flow_id") is None:
        return False, "", ""
    status = int(reply.get("status", 0))
    if not (200 <= status < 300):
        return False, "", ""
    signals = [str(s) for s in (reply.get("signals") or [])]
    if "EMPTY_200_NOOP" in signals:
        return False, "", ""
    body = receipt_body(reply)
    if is_silent_noop(method, status, body):
        return False, "", ""
    # Fail closed on unexpected 404 read-backs (except DELETE verbs, where 404 after prior 2xx confirms deletion).
    if readback_after_status == 404:
        if method.upper() == "DELETE" and readback_before is not None:
            return True, body_signature(readback_before), "http_404_deleted"
        return False, "", ""
    if readback_before is None or readback_after is None:
        return False, "", ""
    before_sig = body_signature(readback_before)
    after_sig = body_signature(readback_after)
    if before_sig == after_sig:
        return False, before_sig, after_sig
    if not has_genuine_state_change(readback_before, readback_after, content_type=readback_content_type):
        return False, before_sig, after_sig
    return True, before_sig, after_sig


@dataclass
class BindingContext:
    """Stateful token-binding context maintained across a topological DAG replay."""

    node_bindings: dict[str, dict[tuple[str, str], str]] = field(default_factory=dict)
    latest_by_class_locator: dict[tuple[str, str], str] = field(default_factory=dict)
    latest_by_class: dict[str, str] = field(default_factory=dict)
    stale_tokens: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    primary_resource_id: str | None = None
    location_hint: str | None = None

    def capture(
        self,
        node_id: str,
        *,
        status: int,
        resp_headers: dict[str, Any],
        resp_body: str,
        content_type: str | None = None,
    ) -> list[dict[str, str]]:
        artifacts = extract_response_artifacts(status, resp_headers, resp_body, content_type)
        per_node = self.node_bindings.setdefault(node_id, {})
        loc = _header_get_ci(resp_headers, "location")
        if loc and self.location_hint is None:
            self.location_hint = loc
        for item in artifacts:
            cls = str(item["artifact_class"])
            locator = str(item["locator_path"])
            val = str(item["value"])
            prev = self.latest_by_class.get(cls)
            if (
                cls in ("etag_version", "csrf_token")
                and prev is not None
                and normalize_artifact_value(prev, artifact_class=cls) != normalize_artifact_value(val, artifact_class=cls)
                and cls not in self.stale_tokens
            ):
                self.stale_tokens[cls] = prev
            per_node[(cls, locator)] = val
            self.latest_by_class_locator[(cls, locator)] = val
            self.latest_by_class[cls] = val
            if cls == "dataflow_id" and self.primary_resource_id is None:
                self.primary_resource_id = val
            if item.get("location_kind") == "cookie" and locator.startswith("cookie:"):
                ck_name = locator.split(":", 1)[1]
                self.cookies[ck_name] = val
        return artifacts

    def resolve_edge_value(
        self,
        edge: dict[str, Any],
        *,
        override_tokens: dict[str, str] | None = None,
    ) -> str | None:
        ek = str(edge["edge_kind"])
        cls = str(edge["artifact_class"])
        src_nid = str(edge["src_node_id"])
        src_loc = str(edge["src_locator"])
        if override_tokens:
            if ek in override_tokens:
                return override_tokens[ek]
            if cls in override_tokens:
                return override_tokens[cls]
        # Rotating tokens (ETag, CSRF) must always bind the freshest value from the most recent live response.
        if cls in ("etag_version", "csrf_token"):
            if (cls, src_loc) in self.latest_by_class_locator:
                return self.latest_by_class_locator[(cls, src_loc)]
            if cls in self.latest_by_class:
                return self.latest_by_class[cls]
        per_node = self.node_bindings.get(src_nid) or {}
        if (cls, src_loc) in per_node:
            return per_node[(cls, src_loc)]
        if (cls, src_loc) in self.latest_by_class_locator:
            return self.latest_by_class_locator[(cls, src_loc)]
        if cls in self.latest_by_class:
            return self.latest_by_class[cls]
        return None

    def bind_request(
        self,
        node: dict[str, Any],
        incoming_edges: list[dict[str, Any]],
        *,
        store: HuntStore,
        target_id: str,
        actor: str,
        override_tokens: dict[str, str] | None = None,
    ) -> tuple[str, Any, dict[str, str] | None]:
        tpl = safe_json_loads(node.get("request_template_json"), {})
        url = str(tpl.get("url") or node["url"])
        raw_body = tpl.get("request_body")
        body_obj: Any = None
        body_is_json = False
        if isinstance(raw_body, str) and raw_body.lstrip().startswith(("{", "[")):
            try:
                body_obj = copy.deepcopy(json.loads(raw_body))
                body_is_json = True
            except (ValueError, TypeError):
                body_obj = raw_body
        elif isinstance(raw_body, (dict, list)):
            body_obj = copy.deepcopy(raw_body)
            body_is_json = True
        else:
            body_obj = raw_body

        extra_headers: dict[str, str] = dict(tpl.get("request_headers") or {})
        cookie_updates: dict[str, str] = {}

        for edge in incoming_edges:
            if str(edge["edge_kind"]) == "role_handoff":
                continue
            live_val = self.resolve_edge_value(edge, override_tokens=override_tokens)
            if live_val is None:
                continue
            dst_loc = str(edge["dst_locator"])
            if dst_loc.startswith("url_path:"):
                try:
                    seg_idx = int(dst_loc.split(":", 1)[1])
                    url = _replace_url_path_segment(url, seg_idx, live_val)
                except ValueError:
                    pass
            elif dst_loc.startswith("url_query:"):
                qname = dst_loc.split(":", 1)[1]
                url = _replace_url_query_param(url, qname, live_val)
            elif dst_loc.startswith("$") and body_is_json:
                body_obj = _set_json_path(body_obj, dst_loc, live_val)
            elif dst_loc.startswith("header:"):
                hname = dst_loc.split(":", 1)[1]
                extra_headers = {k: v for k, v in extra_headers.items() if k.lower() != hname.lower()}
                extra_headers[hname] = live_val
            elif dst_loc.startswith("cookie:"):
                ck_name = dst_loc.split(":", 1)[1]
                cookie_updates[ck_name] = live_val

        if cookie_updates:
            merged_cookies: dict[str, str] = {}
            sess = store.get_session(target_id, actor)
            if sess is not None:
                sess_cookies = safe_json_loads(sess["cookies_json"], {})
                if isinstance(sess_cookies, dict):
                    merged_cookies.update({str(k): str(v) for k, v in sess_cookies.items()})
            merged_cookies.update(self.cookies)
            merged_cookies.update(cookie_updates)
            extra_headers = {k: v for k, v in extra_headers.items() if k.lower() != "cookie"}
            extra_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in merged_cookies.items())

        final_body = json.dumps(body_obj) if body_is_json else body_obj
        return url, final_body, (extra_headers or None)


def _extract_live_response(store: HuntStore, reply: dict[str, Any]) -> tuple[dict[str, Any], str, str | None]:
    """Read full response headers and body from the persisted flow file if available, else from receipt."""
    fid = reply.get("flow_id")
    if fid:
        obs = store.get_observation(str(fid))
        if obs is not None and obs["flow_file_ref"]:
            raw = _load_flow_raw(str(obs["flow_file_ref"]))
            if raw:
                hdrs = raw.get("response_headers") or raw.get("headers") or reply.get("headers") or {}
                body = raw.get("response_body") if "response_body" in raw else raw.get("body")
                if body is None:
                    body = receipt_body(reply)
                ct = raw.get("content_type") or reply.get("content_type")
                return (dict(hdrs) if isinstance(hdrs, dict) else {}), str(body), (str(ct) if ct else None)
    return dict(reply.get("headers") or {}), receipt_body(reply), (
        str(reply["content_type"]) if reply.get("content_type") else None
    )


def _is_waf_frozen(reply: dict[str, Any]) -> bool:
    return reply.get("ok") is False and str(reply.get("error") or "") == "waf_frozen"


def _compute_readback_diff(
    before_resp: dict[str, Any] | None,
    after_resp: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if before_resp is None or after_resp is None:
        return None
    return diff_flows(before_resp, after_resp)


def _readback(
    url: str | None,
    actor: str,
    caller: CallerFn,
    *,
    fallback_actor: str | None = None,
) -> tuple[str | None, str | None, bool, int | None, dict[str, Any] | None]:
    if not url or _is_self_lockout_url(url):
        return None, None, False, None, None
    resp = caller(actor, "GET", url, None, None)
    if _is_waf_frozen(resp):
        return None, resp.get("flow_id"), True, None, resp
    status = int(resp.get("status", 0))
    if 200 <= status < 300:
        body = receipt_body(resp)
        return body, resp.get("flow_id"), False, status, {**resp, "body": body}
    if fallback_actor and fallback_actor != actor:
        resp2 = caller(fallback_actor, "GET", url, None, None)
        if _is_waf_frozen(resp2):
            return None, resp2.get("flow_id"), True, None, resp2
        status2 = int(resp2.get("status", 0))
        if 200 <= status2 < 300:
            body2 = receipt_body(resp2)
            return body2, resp2.get("flow_id"), False, status2, {**resp2, "body": body2}
        return None, resp2.get("flow_id"), False, status2, resp2
    return None, resp.get("flow_id"), False, status, resp


def _dedupe_flow_ids(flow_ids: list[str | None]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for fid in flow_ids:
        if fid and str(fid) not in seen:
            seen.add(str(fid))
            out.append(str(fid))
    return out


class WorkflowBreaker:
    """Runs 6 deterministic multi-actor workflow state-machine mutations through the scoped gateway `caller`."""

    def __init__(self, store: HuntStore) -> None:
        self.store = store

    def _exec_node(
        self,
        node: dict[str, Any],
        incoming_edges: list[dict[str, Any]],
        ctx: BindingContext,
        *,
        target_id: str,
        actor: str,
        caller: CallerFn,
        override_tokens: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        url, body, extra_headers = ctx.bind_request(
            node,
            incoming_edges,
            store=self.store,
            target_id=target_id,
            actor=actor,
            override_tokens=override_tokens,
        )
        resp = caller(actor, str(node["method"]), url, body, extra_headers)
        if not _is_waf_frozen(resp) and 200 <= int(resp.get("status", 0)) < 400:
            hdrs, resp_body, ct = _extract_live_response(self.store, resp)
            ctx.capture(
                str(node["node_id"]),
                status=int(resp.get("status", 0)),
                resp_headers=hdrs,
                resp_body=resp_body,
                content_type=ct,
            )
        return resp

    def sweep_workflow(
        self,
        target_id: str,
        workflow_id: str,
        caller: CallerFn,
        *,
        owner_actor: str = "user_a",
        probe_actor: str = "user_b",
        revoked_actor: str = "unauth",
        readback_url_template: str | None = None,
    ) -> dict[str, Any]:
        graph = self.store.get_workflow_graph(workflow_id)
        if graph is None or str(graph["target_id"]) != target_id:
            return {"ok": False, "error": f"workflow graph {workflow_id!r} not found for target {target_id}"}
        nodes: list[dict[str, Any]] = graph["nodes"]
        edges: list[dict[str, Any]] = graph["edges"]
        if len(nodes) < 2:
            return {"ok": False, "error": f"workflow graph {workflow_id!r} has fewer than 2 nodes"}

        for n in nodes:
            if _is_self_lockout_url(str(n.get("url") or "")):
                return {"ok": False, "error": "workflow touches a protected self-lockout path; refused"}

        incoming_by_node: dict[str, list[dict[str, Any]]] = {str(n["node_id"]): [] for n in nodes}
        for e in edges:
            incoming_by_node.setdefault(str(e["dst_node_id"]), []).append(e)

        root_node = nodes[0]
        last_node = nodes[-1]
        root_actor = str(root_node["actor_profile"] or owner_actor)
        root_rb_hint = safe_json_loads(root_node.get("readback_hint_json"), {})
        recorded_root_id = str(root_rb_hint.get("primary_id_value") or "").strip() or None
        mutations: list[dict[str, Any]] = []
        broken_signals: list[str] = []
        break_ids: list[str] = []
        waf_aborted = False
        mint_failures = 0

        def _rb_url(ctx: BindingContext, target_node: dict[str, Any]) -> str | None:
            fid_val = ctx.primary_resource_id
            if readback_url_template and fid_val:
                return readback_url_template.replace("{id}", fid_val)
            observed_url = _lookup_observed_get_readback_url(self.store, target_id, recorded_root_id, fid_val)
            if observed_url:
                return observed_url
            bound_target_url, _, _ = ctx.bind_request(
                target_node,
                incoming_by_node.get(str(target_node["node_id"]), []),
                store=self.store,
                target_id=target_id,
                actor=root_actor,
            )
            return _derive_readback_url(
                str(root_node["url"]),
                bound_target_url,
                fid_val,
                location_hint=ctx.location_hint,
            )

        def _record_break(
            *,
            mutation_kind: str,
            violated_edge_id: str | None,
            actor_sequence: list[str],
            proof_flow_ids: list[str],
            before_sig: str,
            after_sig: str,
        ) -> str:
            bid = self.store.insert_workflow_break(
                graph_id=workflow_id,
                mutation_kind=mutation_kind,
                violated_edge_id=violated_edge_id,
                actor_sequence=actor_sequence,
                proof_flow_ids=proof_flow_ids,
                readback_before_sig=before_sig,
                readback_after_sig=after_sig,
            )
            break_ids.append(bid)
            broken_signals.append(f"WORKFLOW_BROKEN:{mutation_kind}")
            return bid

        def _run_prefix(end_exclusive: int) -> tuple[BindingContext, list[str], list[str], bool]:
            """Execute nodes `0 .. end_exclusive - 1` with their recorded actors."""
            nonlocal mint_failures
            ctx = BindingContext()
            flow_ids: list[str] = []
            actor_seq: list[str] = []
            for idx in range(end_exclusive):
                n = nodes[idx]
                act = str(n["actor_profile"] or owner_actor)
                r = self._exec_node(
                    n,
                    incoming_by_node.get(str(n["node_id"]), []),
                    ctx,
                    target_id=target_id,
                    actor=act,
                    caller=caller,
                )
                if r.get("flow_id"):
                    flow_ids.append(str(r["flow_id"]))
                actor_seq.append(act)
                if _is_waf_frozen(r):
                    return ctx, flow_ids, actor_seq, True
                if not (200 <= int(r.get("status", 0)) < 400):
                    if idx == 0 and ctx.primary_resource_id is None:
                        mint_failures += 1
                    return ctx, flow_ids, actor_seq, False
                if idx == 0 and ctx.primary_resource_id is None:
                    mint_failures += 1
            return ctx, flow_ids, actor_seq, False

        # 1. step_skip (requires >= 3 nodes): execute root -> skip intermediate -> execute final node directly
        if len(nodes) >= 3 and not waf_aborted:
            ctx, p_flows, p_actors, waf_aborted = _run_prefix(1)
            if not waf_aborted and ctx.primary_resource_id:
                rb_url = _rb_url(ctx, last_node)
                rb_before, rb_before_fid, waf_aborted, _, rb_before_resp = _readback(
                    rb_url, root_actor, caller, fallback_actor=str(last_node["actor_profile"])
                )
                if not waf_aborted:
                    final_actor = str(last_node["actor_profile"] or owner_actor)
                    s_final = self._exec_node(
                        last_node,
                        incoming_by_node.get(str(last_node["node_id"]), []),
                        ctx,
                        target_id=target_id,
                        actor=final_actor,
                        caller=caller,
                    )
                    waf_aborted = _is_waf_frozen(s_final)
                    rb_after, rb_after_fid, rb_after_status, rb_after_resp = None, None, None, None
                    if not waf_aborted:
                        rb_after, rb_after_fid, waf_aborted, rb_after_status, rb_after_resp = _readback(
                            rb_url, root_actor, caller, fallback_actor=final_actor
                        )
                    broken, before_sig, after_sig = _is_genuine_transition(
                        s_final,
                        str(last_node["method"]),
                        readback_before=rb_before,
                        readback_after=rb_after,
                        readback_after_status=rb_after_status,
                    )
                    skipped_ids = {str(n["node_id"]) for n in nodes[1:-1]}
                    violated_edge = next(
                        (
                            str(e["edge_id"])
                            for e in incoming_by_node.get(str(last_node["node_id"]), [])
                            if str(e["src_node_id"]) in skipped_ids
                        ),
                        None,
                    )
                    proof_flows = _dedupe_flow_ids([*p_flows, rb_before_fid, s_final.get("flow_id"), rb_after_fid])
                    sig = "WORKFLOW_BROKEN:step_skip" if broken else None
                    bid = None
                    if broken:
                        bid = _record_break(
                            mutation_kind="step_skip",
                            violated_edge_id=violated_edge,
                            actor_sequence=[*p_actors, final_actor],
                            proof_flow_ids=proof_flows,
                            before_sig=before_sig,
                            after_sig=after_sig,
                        )
                    mutations.append(
                        {
                            "mutation": "step_skip",
                            "broken": broken,
                            "signal": sig,
                            "break_id": bid,
                            "status": s_final.get("status"),
                            "proof_flow_ids": proof_flows,
                            "readback_diff": _compute_readback_diff(rb_before_resp, rb_after_resp),
                        }
                    )

        # 2. out_of_order_replay: execute root -> replay node 1 twice with freshly re-bound tokens
        if not waf_aborted:
            step2 = nodes[1]
            step2_actor = str(step2["actor_profile"] or owner_actor)
            ctx2, p_flows2, p_actors2, waf_aborted = _run_prefix(1)
            if not waf_aborted and ctx2.primary_resource_id:
                rb_url2 = _rb_url(ctx2, step2)
                r2_first = self._exec_node(
                    step2,
                    incoming_by_node.get(str(step2["node_id"]), []),
                    ctx2,
                    target_id=target_id,
                    actor=step2_actor,
                    caller=caller,
                )
                waf_aborted = _is_waf_frozen(r2_first)
                if not waf_aborted and 200 <= int(r2_first.get("status", 0)) < 300:
                    rb_mid, rb_mid_fid, waf_aborted, _, rb_mid_resp = _readback(
                        rb_url2, root_actor, caller, fallback_actor=step2_actor
                    )
                    if not waf_aborted:
                        r2_second = self._exec_node(
                            step2,
                            incoming_by_node.get(str(step2["node_id"]), []),
                            ctx2,
                            target_id=target_id,
                            actor=step2_actor,
                            caller=caller,
                        )
                        waf_aborted = _is_waf_frozen(r2_second)
                        rb_after2, rb_after2_fid, rb_after2_status, rb_after2_resp = None, None, None, None
                        if not waf_aborted:
                            rb_after2, rb_after2_fid, waf_aborted, rb_after2_status, rb_after2_resp = _readback(
                                rb_url2, root_actor, caller, fallback_actor=step2_actor
                            )
                        broken_ooo, before_sig2, after_sig2 = _is_genuine_transition(
                            r2_second,
                            str(step2["method"]),
                            readback_before=rb_mid,
                            readback_after=rb_after2,
                            readback_after_status=rb_after2_status,
                        )
                        proof_flows2 = _dedupe_flow_ids(
                            [*p_flows2, r2_first.get("flow_id"), rb_mid_fid, r2_second.get("flow_id"), rb_after2_fid]
                        )
                        violated_edge2 = next(
                            (str(e["edge_id"]) for e in incoming_by_node.get(str(step2["node_id"]), [])),
                            None,
                        )
                        sig = "WORKFLOW_BROKEN:out_of_order_replay" if broken_ooo else None
                        bid = None
                        if broken_ooo:
                            bid = _record_break(
                                mutation_kind="out_of_order_replay",
                                violated_edge_id=violated_edge2,
                                actor_sequence=[*p_actors2, step2_actor, step2_actor],
                                proof_flow_ids=proof_flows2,
                                before_sig=before_sig2,
                                after_sig=after_sig2,
                            )
                        mutations.append(
                            {
                                "mutation": "out_of_order_replay",
                                "broken": broken_ooo,
                                "signal": sig,
                                "break_id": bid,
                                "first_status": r2_first.get("status"),
                                "second_status": r2_second.get("status"),
                                "proof_flow_ids": proof_flows2,
                                "readback_diff": _compute_readback_diff(rb_mid_resp, rb_after2_resp),
                            }
                        )

        # 3. replay_after_revoke: run prefix -> replay final node as revoked/unauth actor
        if not waf_aborted:
            ctx3, p_flows3, p_actors3, waf_aborted = _run_prefix(len(nodes) - 1)
            if not waf_aborted and ctx3.primary_resource_id:
                rb_url3 = _rb_url(ctx3, last_node)
                rb_before3, rb_before3_fid, waf_aborted, _, rb_before3_resp = _readback(
                    rb_url3, root_actor, caller, fallback_actor=str(last_node["actor_profile"])
                )
                if not waf_aborted:
                    s_rev = self._exec_node(
                        last_node,
                        incoming_by_node.get(str(last_node["node_id"]), []),
                        ctx3,
                        target_id=target_id,
                        actor=revoked_actor,
                        caller=caller,
                    )
                    waf_aborted = _is_waf_frozen(s_rev)
                    rb_after3, rb_after3_fid, rb_after3_status, rb_after3_resp = None, None, None, None
                    if not waf_aborted:
                        rb_after3, rb_after3_fid, waf_aborted, rb_after3_status, rb_after3_resp = _readback(
                            rb_url3, root_actor, caller, fallback_actor=str(last_node["actor_profile"])
                        )
                    broken_rev, before_sig3, after_sig3 = _is_genuine_transition(
                        s_rev,
                        str(last_node["method"]),
                        readback_before=rb_before3,
                        readback_after=rb_after3,
                        readback_after_status=rb_after3_status,
                    )
                    proof_flows3 = _dedupe_flow_ids([*p_flows3, rb_before3_fid, s_rev.get("flow_id"), rb_after3_fid])
                    violated_edge3 = next(
                        (str(e["edge_id"]) for e in incoming_by_node.get(str(last_node["node_id"]), [])),
                        None,
                    )
                    sig = "WORKFLOW_BROKEN:replay_after_revoke" if broken_rev else None
                    bid = None
                    if broken_rev:
                        bid = _record_break(
                            mutation_kind="replay_after_revoke",
                            violated_edge_id=violated_edge3,
                            actor_sequence=[*p_actors3, revoked_actor],
                            proof_flow_ids=proof_flows3,
                            before_sig=before_sig3,
                            after_sig=after_sig3,
                        )
                    mutations.append(
                        {
                            "mutation": "replay_after_revoke",
                            "broken": broken_rev,
                            "signal": sig,
                            "break_id": bid,
                            "actor": revoked_actor,
                            "status": s_rev.get("status"),
                            "proof_flow_ids": proof_flows3,
                            "readback_diff": _compute_readback_diff(rb_before3_resp, rb_after3_resp),
                        }
                    )

        # 4. mid_flow_actor_swap: run prefix as recorded actors -> replay final node as probe_actor (user_b)
        if not waf_aborted:
            ctx4, p_flows4, p_actors4, waf_aborted = _run_prefix(len(nodes) - 1)
            if not waf_aborted and ctx4.primary_resource_id:
                rb_url4 = _rb_url(ctx4, last_node)
                rb_before4, rb_before4_fid, waf_aborted, _, rb_before4_resp = _readback(
                    rb_url4, root_actor, caller, fallback_actor=str(last_node["actor_profile"])
                )
                if not waf_aborted:
                    s_swap = self._exec_node(
                        last_node,
                        incoming_by_node.get(str(last_node["node_id"]), []),
                        ctx4,
                        target_id=target_id,
                        actor=probe_actor,
                        caller=caller,
                    )
                    waf_aborted = _is_waf_frozen(s_swap)
                    rb_after4, rb_after4_fid, rb_after4_status, rb_after4_resp = None, None, None, None
                    if not waf_aborted:
                        rb_after4, rb_after4_fid, waf_aborted, rb_after4_status, rb_after4_resp = _readback(
                            rb_url4, root_actor, caller, fallback_actor=str(last_node["actor_profile"])
                        )
                    broken_swap, before_sig4, after_sig4 = _is_genuine_transition(
                        s_swap,
                        str(last_node["method"]),
                        readback_before=rb_before4,
                        readback_after=rb_after4,
                        readback_after_status=rb_after4_status,
                    )
                    proof_flows4 = _dedupe_flow_ids([*p_flows4, rb_before4_fid, s_swap.get("flow_id"), rb_after4_fid])
                    violated_edge4 = next(
                        (str(e["edge_id"]) for e in incoming_by_node.get(str(last_node["node_id"]), [])),
                        None,
                    )
                    sig = "WORKFLOW_BROKEN:mid_flow_actor_swap" if broken_swap else None
                    bid = None
                    if broken_swap:
                        bid = _record_break(
                            mutation_kind="mid_flow_actor_swap",
                            violated_edge_id=violated_edge4,
                            actor_sequence=[*p_actors4, probe_actor],
                            proof_flow_ids=proof_flows4,
                            before_sig=before_sig4,
                            after_sig=after_sig4,
                        )
                    mutations.append(
                        {
                            "mutation": "mid_flow_actor_swap",
                            "broken": broken_swap,
                            "signal": sig,
                            "break_id": bid,
                            "owner": root_actor,
                            "probe": probe_actor,
                            "status": s_swap.get("status"),
                            "proof_flow_ids": proof_flows4,
                            "readback_diff": _compute_readback_diff(rb_before4_resp, rb_after4_resp),
                        }
                    )

        # 5. role_escalation_handoff: execute an admin/staff (or cross-actor handoff) node using a lower-privilege actor
        if not waf_aborted:
            priv_idx: int | None = None
            for idx in range(1, len(nodes)):
                if _is_privileged_actor(str(nodes[idx]["actor_profile"])):
                    priv_idx = idx
                    break
            if priv_idx is None:
                for idx in range(1, len(nodes)):
                    act_i = str(nodes[idx]["actor_profile"])
                    if act_i != root_actor and act_i != owner_actor:
                        priv_idx = idx
                        break
            if priv_idx is not None:
                priv_node = nodes[priv_idx]
                low_actor = owner_actor if not _is_privileged_actor(owner_actor) else probe_actor
                ctx5, p_flows5, p_actors5, waf_aborted = _run_prefix(priv_idx)
                if not waf_aborted and ctx5.primary_resource_id:
                    rb_url5 = _rb_url(ctx5, priv_node)
                    rb_before5, rb_before5_fid, waf_aborted, _, rb_before5_resp = _readback(
                        rb_url5, root_actor, caller, fallback_actor=str(priv_node["actor_profile"])
                    )
                    if not waf_aborted:
                        s_esc = self._exec_node(
                            priv_node,
                            incoming_by_node.get(str(priv_node["node_id"]), []),
                            ctx5,
                            target_id=target_id,
                            actor=low_actor,
                            caller=caller,
                        )
                        waf_aborted = _is_waf_frozen(s_esc)
                        rb_after5, rb_after5_fid, rb_after5_status, rb_after5_resp = None, None, None, None
                        if not waf_aborted:
                            rb_after5, rb_after5_fid, waf_aborted, rb_after5_status, rb_after5_resp = _readback(
                                rb_url5, root_actor, caller, fallback_actor=str(priv_node["actor_profile"])
                            )
                        broken_esc, before_sig5, after_sig5 = _is_genuine_transition(
                            s_esc,
                            str(priv_node["method"]),
                            readback_before=rb_before5,
                            readback_after=rb_after5,
                            readback_after_status=rb_after5_status,
                        )
                        violated_edge5 = next(
                            (
                                str(e["edge_id"])
                                for e in incoming_by_node.get(str(priv_node["node_id"]), [])
                                if str(e["edge_kind"]) == "role_handoff"
                            ),
                            next((str(e["edge_id"]) for e in incoming_by_node.get(str(priv_node["node_id"]), [])), None),
                        )
                        proof_flows5 = _dedupe_flow_ids(
                            [*p_flows5, rb_before5_fid, s_esc.get("flow_id"), rb_after5_fid]
                        )
                        sig = "WORKFLOW_BROKEN:role_escalation_handoff" if broken_esc else None
                        bid = None
                        if broken_esc:
                            bid = _record_break(
                                mutation_kind="role_escalation_handoff",
                                violated_edge_id=violated_edge5,
                                actor_sequence=[*p_actors5, low_actor],
                                proof_flow_ids=proof_flows5,
                                before_sig=before_sig5,
                                after_sig=after_sig5,
                            )
                        mutations.append(
                            {
                                "mutation": "role_escalation_handoff",
                                "broken": broken_esc,
                                "signal": sig,
                                "break_id": bid,
                                "expected_actor": str(priv_node["actor_profile"]),
                                "tested_actor": low_actor,
                                "status": s_esc.get("status"),
                                "proof_flow_ids": proof_flows5,
                                "readback_diff": _compute_readback_diff(rb_before5_resp, rb_after5_resp),
                            }
                        )

        # 6. stale_token_reuse: replay a token-guarded downstream node with an outdated ETag or CSRF token
        token_edges = [e for e in edges if str(e["edge_kind"]) in ("etag_version", "csrf_token")]
        if token_edges and not waf_aborted:
            target_idx = len(nodes) - 1 if len(nodes) >= 3 else 1
            target_node = nodes[target_idx]
            target_actor = str(target_node["actor_profile"] or owner_actor)
            prefix_len = target_idx if len(nodes) >= 3 else 2
            ctx6, p_flows6, p_actors6, waf_aborted = _run_prefix(prefix_len)
            if not waf_aborted and ctx6.primary_resource_id and ctx6.stale_tokens:
                rb_url6 = _rb_url(ctx6, target_node)
                rb_before6, rb_before6_fid, waf_aborted, _, rb_before6_resp = _readback(
                    rb_url6, root_actor, caller, fallback_actor=target_actor
                )
                if not waf_aborted:
                    s_stale = self._exec_node(
                        target_node,
                        incoming_by_node.get(str(target_node["node_id"]), []),
                        ctx6,
                        target_id=target_id,
                        actor=target_actor,
                        caller=caller,
                        override_tokens=dict(ctx6.stale_tokens),
                    )
                    waf_aborted = _is_waf_frozen(s_stale)
                    rb_after6, rb_after6_fid, rb_after6_status, rb_after6_resp = None, None, None, None
                    if not waf_aborted:
                        rb_after6, rb_after6_fid, waf_aborted, rb_after6_status, rb_after6_resp = _readback(
                            rb_url6, root_actor, caller, fallback_actor=target_actor
                        )
                    broken_stale, before_sig6, after_sig6 = _is_genuine_transition(
                        s_stale,
                        str(target_node["method"]),
                        readback_before=rb_before6,
                        readback_after=rb_after6,
                        readback_after_status=rb_after6_status,
                    )
                    violated_edge6 = next(
                        (
                            str(e["edge_id"])
                            for e in incoming_by_node.get(str(target_node["node_id"]), [])
                            if str(e["edge_kind"]) in ctx6.stale_tokens
                        ),
                        str(token_edges[0]["edge_id"]),
                    )
                    proof_flows6 = _dedupe_flow_ids(
                        [*p_flows6, rb_before6_fid, s_stale.get("flow_id"), rb_after6_fid]
                    )
                    sig = "WORKFLOW_BROKEN:stale_token_reuse" if broken_stale else None
                    bid = None
                    if broken_stale:
                        bid = _record_break(
                            mutation_kind="stale_token_reuse",
                            violated_edge_id=violated_edge6,
                            actor_sequence=[*p_actors6, target_actor],
                            proof_flow_ids=proof_flows6,
                            before_sig=before_sig6,
                            after_sig=after_sig6,
                        )
                    mutations.append(
                        {
                            "mutation": "stale_token_reuse",
                            "broken": broken_stale,
                            "signal": sig,
                            "break_id": bid,
                            "stale_classes": sorted(ctx6.stale_tokens.keys()),
                            "status": s_stale.get("status"),
                            "proof_flow_ids": proof_flows6,
                            "readback_diff": _compute_readback_diff(rb_before6_resp, rb_after6_resp),
                        }
                    )

        if not waf_aborted and not mutations and mint_failures > 0:
            self.store.update_workflow_graph_status(workflow_id, "mint_failed")
            return {
                "ok": False,
                "status": "mint_failed",
                "error": "Step 1 minting returned no primary resource ID; no mutations executed",
                "graph_id": workflow_id,
                "workflow_id": workflow_id,
                "name": str(graph["name"]),
                "actors": graph["actors"],
                "step_count": len(nodes),
                "edge_count": len(edges),
                "broken": False,
                "signals": [],
                "break_ids": [],
                "mutations": [],
                "waf_aborted": False,
            }

        new_status = "broken" if broken_signals else "checked"
        self.store.update_workflow_graph_status(workflow_id, new_status)
        if broken_signals:
            self.store.append_event(
                "workflow_broken",
                {
                    "target_id": target_id,
                    "graph_id": workflow_id,
                    "break_ids": break_ids,
                    "signals": broken_signals,
                },
            )

        return {
            "ok": True,
            "status": new_status,
            "graph_id": workflow_id,
            "workflow_id": workflow_id,
            "name": str(graph["name"]),
            "actors": graph["actors"],
            "step_count": len(nodes),
            "edge_count": len(edges),
            "broken": bool(broken_signals),
            "signals": broken_signals,
            "break_ids": break_ids,
            "mutations": mutations,
            "waf_aborted": waf_aborted,
        }


def run_workflow_sweep(
    store: HuntStore,
    target_id: str,
    payload: dict[str, Any],
    caller: CallerFn,
) -> dict[str, Any]:
    """Gateway RPC entry point for `hb sweep workflow <graph_id>`."""
    owner = str(payload.get("actor_owner", "user_a"))
    probe = str(payload.get("actor_probe", "user_b"))
    revoked = str(payload.get("actor_revoked", "unauth"))
    wf_id = str(payload.get("graph_id") or payload.get("workflow_id") or payload.get("url") or "").strip()
    if not wf_id or wf_id == "auto":
        stitched = stitch_from_observations(store, target_id)
        if not stitched:
            graphs = store.list_workflow_graphs(target_id)
            if not graphs:
                return {"ok": False, "error": "no multi-step workflow graphs stitched yet for this target"}
            wf_id = str(graphs[0]["graph_id"])
        else:
            wf_id = stitched[0]
    breaker = WorkflowBreaker(store)
    return breaker.sweep_workflow(
        target_id,
        wf_id,
        caller,
        owner_actor=owner,
        probe_actor=probe,
        revoked_actor=revoked,
        readback_url_template=payload.get("readback_url_template"),
    )
