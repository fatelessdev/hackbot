"""Passive API schema learner (`surfaces/web/schema.py`).

Learns real query parameter names, request JSON/form field keys & types, response status codes,
and response JSON keys directly from recorded SQLite observations, compressed flow captures,
and discovered HTML forms -> writes a genuine OpenAPI 3.0.3 document to
`<shared>/site-repo/api/openapi-inferred.json`.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

if TYPE_CHECKING:
    from hackbot.core.store import HuntStore


def _json_type(val: Any) -> str:
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return "string"


def _extract_object_props(raw_body: Any, *, max_props: int = 40) -> dict[str, str]:
    """Return `{key: json_type}` from a JSON object/list-of-objects or form-encoded string."""
    if raw_body is None:
        return {}
    if isinstance(raw_body, dict):
        return {str(k): _json_type(v) for k, v in list(raw_body.items())[:max_props]}
    if not isinstance(raw_body, str):
        return {}
    s = raw_body.strip()
    if not s:
        return {}
    if s[:1] in ("{", "["):
        try:
            parsed = json.loads(s)
        except ValueError:
            return {}
        if isinstance(parsed, dict):
            return {str(k): _json_type(v) for k, v in list(parsed.items())[:max_props]}
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return {str(k): _json_type(v) for k, v in list(parsed[0].items())[:max_props]}
        return {}
    if "=" in s and "\n" not in s[:400]:
        qs = parse_qs(s, keep_blank_values=True)
        if qs:
            return {str(k): "string" for k in list(qs.keys())[:max_props]}
    return {}


def learn_openapi_from_observations(
    store: "HuntStore",
    target_id: str,
    *,
    handle: str,
    extra_routes: list[str] | None = None,
    forms: list[dict[str, Any]] | None = None,
    openapi_specs: list[dict[str, Any]] | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """Build a learned OpenAPI 3.0.3 schema from real observed HTTP flows, extracted HTML forms, and OpenAPI specs."""
    from hackbot.core.util import canonical_path_shape

    ops: dict[str, dict[str, dict[str, Any]]] = {}

    def _ensure(path_shape: str, method: str) -> dict[str, Any]:
        p = canonical_path_shape(path_shape or "/")
        m = method.lower()
        return ops.setdefault(p, {}).setdefault(
            m,
            {
                "query_params": set(),
                "req_props": {},
                "req_content_types": set(),
                "responses": {},
                "actors": set(),
                "sample_flows": [],
            },
        )

    count = 0
    for obs in store.iter_observations(target_id):
        count += 1
        if limit is not None and count > limit:
            break
        ps = str(obs["path_shape"] or "/")
        meth = str(obs["method"] or "GET").upper()
        st = str(int(obs["status"] or 0))
        actor = str(obs["actor_profile"] or "")
        acc = _ensure(ps, meth)
        if actor:
            acc["actors"].add(actor)
        if len(acc["sample_flows"]) < 5:
            acc["sample_flows"].append(str(obs["flow_id"]))
        resp_entry = acc["responses"].setdefault(st, {"props": {}, "content_types": set()})
        if obs["content_type"]:
            resp_entry["content_types"].add(str(obs["content_type"]).split(";", 1)[0].strip().lower())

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
                        acc["query_params"].add(str(qk))
                req_hdrs = raw.get("request_headers") or {}
                if isinstance(req_hdrs, dict):
                    for hk, hv in req_hdrs.items():
                        if str(hk).lower() == "content-type" and hv:
                            acc["req_content_types"].add(str(hv).split(";", 1)[0].strip().lower())
                for k, tp in _extract_object_props(raw.get("request_body")).items():
                    acc["req_props"].setdefault(k, tp)
                rb = raw.get("response_body") if "response_body" in raw else raw.get("body")
                for k, tp in _extract_object_props(rb).items():
                    resp_entry["props"].setdefault(k, tp)

    # Fold extracted HTML forms into learned operations
    for form in forms or []:
        if not isinstance(form, dict):
            continue
        ap = str(form.get("action_path") or "/")
        meth = str(form.get("method") or "GET").upper()
        acc = _ensure(ap, meth)
        enctype = str(form.get("enctype") or "application/x-www-form-urlencoded")
        if meth == "GET":
            for fld in form.get("fields") or []:
                if isinstance(fld, dict) and fld.get("name"):
                    acc["query_params"].add(str(fld["name"]))
        else:
            acc["req_content_types"].add(enctype)
            for fld in form.get("fields") or []:
                if isinstance(fld, dict) and fld.get("name"):
                    acc["req_props"].setdefault(str(fld["name"]), "string")

    # Fold structured OpenAPI/Swagger specs into learned operations using canonical path shapes
    _HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
    for spec in openapi_specs or []:
        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            continue
        for raw_path, path_item in spec["paths"].items():
            if not isinstance(path_item, dict):
                continue
            path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
            for m_key, op_def in path_item.items():
                ml = str(m_key).lower()
                if ml not in _HTTP_METHODS or not isinstance(op_def, dict):
                    continue
                acc = _ensure(str(raw_path), ml.upper())
                all_params = [*path_params, *(op_def.get("parameters") if isinstance(op_def.get("parameters"), list) else [])]
                for param in all_params:
                    if isinstance(param, dict) and param.get("name"):
                        if str(param.get("in") or "").lower() == "query":
                            acc["query_params"].add(str(param["name"]))
                        elif str(param.get("in") or "").lower() in ("formdata", "body"):
                            acc["req_props"].setdefault(str(param["name"]), "string")
                rb_def = op_def.get("requestBody")
                if isinstance(rb_def, dict) and isinstance(rb_def.get("content"), dict):
                    for ct_k, media in rb_def["content"].items():
                        acc["req_content_types"].add(str(ct_k).split(";", 1)[0].strip().lower())
                        sch = media.get("schema") if isinstance(media, dict) else None
                        if isinstance(sch, dict) and isinstance(sch.get("properties"), dict):
                            for prop_k, prop_v in sch["properties"].items():
                                ptype = str(prop_v.get("type") or "string") if isinstance(prop_v, dict) else "string"
                                acc["req_props"].setdefault(str(prop_k), ptype)

    # Add unvisited discovered routes cleanly (canonicalized to avoid duplicate literal-ID paths)
    for r in extra_routes or []:
        rs = str(r).strip()
        if not rs:
            continue
        canon = canonical_path_shape(rs)
        if canon not in ops:
            _ensure(canon, "GET")

    paths_out: dict[str, dict[str, Any]] = {}
    for p in sorted(ops)[:250]:
        methods_out: dict[str, Any] = {}
        for m, acc in sorted(ops[p].items()):
            op_obj: dict[str, Any] = {
                "summary": f"Observed {m.upper()} {p}",
                "x-hb-actors": sorted(acc["actors"]),
                "x-hb-sample-flows": acc["sample_flows"],
            }
            if acc["query_params"]:
                op_obj["parameters"] = [
                    {"name": qk, "in": "query", "schema": {"type": "string"}}
                    for qk in sorted(acc["query_params"])[:40]
                ]
            if acc["req_props"]:
                ct = next(iter(sorted(acc["req_content_types"])), "application/json")
                op_obj["requestBody"] = {
                    "content": {
                        ct: {
                            "schema": {
                                "type": "object",
                                "properties": {k: {"type": tp} for k, tp in sorted(acc["req_props"].items())},
                            }
                        }
                    }
                }
            resps_out: dict[str, Any] = {}
            for st, rinfo in sorted(acc["responses"].items()):
                r_obj: dict[str, Any] = {"description": f"HTTP {st}"}
                if rinfo["props"]:
                    rct = next(iter(sorted(rinfo["content_types"])), "application/json")
                    r_obj["content"] = {
                        rct: {
                            "schema": {
                                "type": "object",
                                "properties": {k: {"type": tp} for k, tp in sorted(rinfo["props"].items())},
                            }
                        }
                    }
                resps_out[st] = r_obj
            op_obj["responses"] = resps_out or {"200": {"description": "Discovered route (unobserved)"}}
            methods_out[m] = op_obj
        paths_out[p] = methods_out

    return {
        "openapi": "3.0.3",
        "info": {"title": handle, "version": "learned-from-observations"},
        "paths": paths_out,
    }
