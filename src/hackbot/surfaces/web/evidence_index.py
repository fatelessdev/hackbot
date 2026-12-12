"""Canonical `<shared>/evidence-index.json` schema and atomic read-modify-write merge helper.

Single owner for `evidence-index.json` across `stage0.py`, `site_repo.py`, and `js_intel.py`
so sequential writers preserve `tech_stack`, `routes`, `graphql_ops`, `whitebox_leads`,
`sinks`, `unknowns[]`, and ISO-8601 `generated_at` without overwriting each other.
"""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from hackbot.core.paths import SafePathError, safe_mkdir, safe_read_text, safe_write_text
from hackbot.core.util import safe_json_loads, utc_now_iso

_STR_LIST_FIELDS: tuple[str, ...] = (
    "hosts",
    "tech_stack",
    "frameworks",
    "routes",
    "manifest_routes",
    "sink_tags",
    "wasm_files",
    "wasm_decompiled",
    "jsluice_urls",
    "unknowns",
)

_OBJ_LIST_FIELDS: tuple[str, ...] = (
    "live_hosts",
    "whitebox_leads",
    "sinks",
    "sink_categories",
    "secrets",
    "well_known_hits",
    "browser_pages",
    "mirrored_js",
    "meta_csrf",
    "parser_diff_hits",
    "parser_diff_crashes",
)

_SCALAR_FIELDS: tuple[str, ...] = (
    "target_id",
    "llm_tokens_used",
    "network_enabled",
    "forms_count",
    "forms_path",
    "openapi_specs_count",
    "sitemap_urls_count",
    "sourcemaps_unpacked",
    "files_scanned",
    "urls_count",
    "secrets_count",
    "event_listeners_count",
    "parser_diff_endpoints_checked",
    "wave_refreshed",
)

_OPTIONAL_DICT_FIELDS: tuple[str, ...] = (
    "oidc_discovery",
    "jwks",
)

_LIST_CAPS: dict[str, int] = {
    "hosts": 200,
    "live_hosts": 100,
    "tech_stack": 100,
    "frameworks": 50,
    "routes": 500,
    "manifest_routes": 200,
    "graphql_ops": 200,
    "whitebox_leads": 200,
    "sinks": 200,
    "sink_tags": 200,
    "sink_categories": 100,
    "secrets": 100,
    "wasm_files": 100,
    "wasm_decompiled": 100,
    "well_known_hits": 100,
    "browser_pages": 100,
    "mirrored_js": 200,
    "meta_csrf": 50,
    "parser_diff_hits": 40,
    "parser_diff_crashes": 25,
    "jsluice_urls": 200,
    "unknowns": 100,
}


def empty_evidence_index() -> dict[str, Any]:
    """Return an empty canonical `evidence-index.json` document."""
    return {
        "generated_at": utc_now_iso(),
        "target_id": None,
        "llm_tokens_used": 0,
        "network_enabled": None,
        "hosts": [],
        "live_hosts": [],
        "tech_stack": [],
        "frameworks": [],
        "routes": [],
        "manifest_routes": [],
        "forms_count": 0,
        "forms_path": None,
        "meta_csrf": [],
        "openapi_specs_count": 0,
        "sitemap_urls_count": 0,
        "graphql_ops": [],
        "whitebox_leads": [],
        "sinks": [],
        "sink_tags": [],
        "sink_categories": [],
        "secrets": [],
        "wasm_files": [],
        "wasm_decompiled": [],
        "well_known_hits": [],
        "browser_pages": [],
        "mirrored_js": [],
        "sourcemaps_unpacked": 0,
        "jsluice_urls": [],
        "parser_diff_endpoints_checked": 0,
        "parser_diff_hits": [],
        "parser_diff_crashes": [],
        "files_scanned": 0,
        "urls_count": 0,
        "secrets_count": 0,
        "event_listeners_count": 0,
        "wave_refreshed": None,
        "unknowns": [],
    }


def _dedupe_str_list(existing: list[Any], incoming: list[Any], *, cap: int) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in (*existing, *incoming):
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= cap:
                break
    return out


def _normalize_graphql_op(item: Any) -> str:
    if isinstance(item, dict):
        op_type = str(item.get("type") or "").strip()
        name = str(item.get("name") or "").strip()
        if op_type and name:
            return f"{op_type} {name}"
        return name or op_type
    return str(item or "").strip()


def _dedupe_obj_list(existing: list[Any], incoming: list[Any], *, cap: int) -> list[Any]:
    out: list[Any] = []
    seen: set[str] = set()
    for item in (*existing, *incoming):
        if item is None:
            continue
        if isinstance(item, str):
            norm = item.strip()
            if not norm:
                continue
            key = f"s:{norm}"
            val: Any = norm
        else:
            try:
                key = "j:" + json.dumps(item, sort_keys=True, ensure_ascii=True)
            except TypeError:
                key = f"r:{item!r}"
            val = item
        if key not in seen:
            seen.add(key)
            out.append(val)
            if len(out) >= cap:
                break
    return out


def read_evidence_index(path: Path, *, root: Path | None = None) -> dict[str, Any]:
    """Read an existing `evidence-index.json` or return an empty canonical structure."""
    base = empty_evidence_index()
    if root is not None:
        try:
            raw_text = safe_read_text(root, path, encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return base
    else:
        if path.is_symlink():
            raise SafePathError(f"refusing to read through symlink: {path}")
        if not path.is_file():
            return base
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    raw = safe_json_loads(raw_text, {})
    if not isinstance(raw, dict):
        return base
    return _merge_dicts(base, raw)


def _merge_dicts(existing: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    merged = empty_evidence_index()
    # Preserve existing scalar fields first, then apply non-None patch values.
    for key in _SCALAR_FIELDS:
        if key in existing and existing[key] is not None:
            merged[key] = existing[key]
        if key in patch and patch[key] is not None:
            merged[key] = patch[key]

    for key in _STR_LIST_FIELDS:
        cur = existing.get(key) if isinstance(existing.get(key), list) else []
        inc = patch.get(key) if isinstance(patch.get(key), list) else []
        merged[key] = _dedupe_str_list(cur, inc, cap=_LIST_CAPS[key])

    # Normalize GraphQL ops to canonical `"<type> <name>"` strings.
    cur_gql = [_normalize_graphql_op(x) for x in (existing.get("graphql_ops") if isinstance(existing.get("graphql_ops"), list) else [])]
    inc_gql = [_normalize_graphql_op(x) for x in (patch.get("graphql_ops") if isinstance(patch.get("graphql_ops"), list) else [])]
    merged["graphql_ops"] = _dedupe_str_list(cur_gql, inc_gql, cap=_LIST_CAPS["graphql_ops"])

    for key in _OBJ_LIST_FIELDS:
        cur = existing.get(key) if isinstance(existing.get(key), list) else []
        inc = patch.get(key) if isinstance(patch.get(key), list) else []
        merged[key] = _dedupe_obj_list(cur, inc, cap=_LIST_CAPS[key])

    for key in _OPTIONAL_DICT_FIELDS:
        val = patch.get(key) if isinstance(patch.get(key), dict) and patch.get(key) else existing.get(key)
        if isinstance(val, dict) and val:
            merged[key] = val

    merged["generated_at"] = utc_now_iso()
    return merged


def merge_evidence_index(path: Path, patch: dict[str, Any], *, root: Path | None = None) -> dict[str, Any]:
    """Atomically and symlink-safely read-modify-write `evidence-index.json` with the canonical schema."""
    if root is not None:
        safe_parent = safe_mkdir(root, path.parent)
        existing = read_evidence_index(path, root=root)
        eff_root = root
    else:
        if path.parent.is_symlink():
            raise SafePathError(f"refusing to write through symlinked parent: {path.parent}")
        path.parent.mkdir(parents=True, exist_ok=True)
        safe_parent = path.parent
        existing = read_evidence_index(path, root=None)
        eff_root = path.parent
    merged = _merge_dicts(existing, patch)
    payload = json.dumps(merged, indent=2, ensure_ascii=True) + "\n"
    tmp_path = safe_parent / f".evidence-index-{os.getpid()}-{secrets.token_hex(6)}.tmp"
    try:
        written_tmp = safe_write_text(eff_root, tmp_path, payload, encoding="utf-8")
        os.replace(written_tmp, safe_parent / path.name)
    except Exception:
        try:
            if tmp_path.exists() and not tmp_path.is_symlink():
                os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return merged
