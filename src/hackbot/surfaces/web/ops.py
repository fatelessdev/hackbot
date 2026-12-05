"""Web surface ACI helpers: YAML/Markdown submissions, compact 8-line cards, Auto-Signals, passive IDs & REA evidence_index."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import yaml

from hackbot.core.util import canonical_path_shape, safe_json_loads, sha256_text

if TYPE_CHECKING:
    from hackbot.core.store import HuntStore

SECURITY_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "content-type",
        "location",
        "set-cookie",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "content-security-policy",
        "x-frame-options",
        "strict-transport-security",
        "cache-control",
        "www-authenticate",
        "x-ratelimit-remaining",
        "retry-after",
        "server",
    }
)

_ID_KEY_RE = re.compile(
    r"^(?:id|uuid|slug|(?:[a-z]+_)?(?:id|uuid|slug)|(?:org|project|team|workspace|account|user|tenant|invoice|order|invite|document|file|member|role)Id)$"
)
_SESSION_COOKIE_RE = re.compile(r"(?:^|[\s;,])(session|sess|sid|token|auth|jwt|csrf|access_token)=", re.I)
_NOOP_ZERO_KEYS = ("affected", "updated", "deleted", "modified", "count", "rowsAffected", "changed")


def parse_markdown_submission(file_path: str | Path) -> dict[str, Any]:
    """Parse a Markdown file with optional YAML frontmatter (`---\\n...\\n---\\n<body>`) for zero-quoting ACI submission."""
    raw = Path(file_path).read_text(encoding="utf-8")
    meta: dict[str, Any] = {}
    body = raw
    m = re.match(r"\A---\s*\n(.*?)\n---\s*\n?(.*)\Z", raw, re.S)
    if m:
        loaded = yaml.safe_load(m.group(1)) or {}
        if isinstance(loaded, dict):
            meta = dict(loaded)
        body = m.group(2).strip()
    if body:
        meta.setdefault("story", body)
        meta.setdefault("body", body)
    return meta


def extract_auto_ids(status: int, body: str, content_type: str | None = None) -> list[dict[str, str]]:
    """Passively extract created/returned entity IDs from 200/201 JSON/GraphQL responses."""
    if status not in (200, 201) or not body:
        return []
    ct = (content_type or "").lower()
    stripped = body.lstrip()
    if ct and "json" not in ct and not stripped.startswith(("{", "[")):
        return []
    if not stripped.startswith(("{", "[")):
        return []
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return []

    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _walk(node: Any, prefix: str = "", depth: int = 0) -> None:
        if depth > 4 or len(found) >= 12:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                key = str(k)
                path = f"{prefix}.{key}" if prefix else key
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    val = str(v).strip()
                    if val and len(val) <= 128 and _ID_KEY_RE.match(key):
                        sig = (path, val)
                        if sig not in seen:
                            seen.add(sig)
                            found.append({"field": path, "value": val})
                elif isinstance(v, (dict, list)):
                    _walk(v, path, depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:5]):
                _walk(item, f"{prefix}[{idx}]", depth + 1)

    _walk(parsed)
    return found


def _hdr_lookup(headers: dict[str, Any], name: str) -> str | None:
    low = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == low:
            return str(v)
    return None


def _is_empty_200_noop(method: str, status: int, body: str) -> bool:
    if method.upper() not in ("POST", "PUT", "PATCH", "DELETE") or status != 200:
        return False
    s = body.strip()
    if s in ("", "{}", "[]", "null", "true"):
        return True
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except ValueError:
            return False
        if isinstance(obj, dict):
            if not obj:
                return True
            for k in _NOOP_ZERO_KEYS:
                if k in obj and obj[k] in (0, False, None, []):
                    return True
            data = obj.get("data")
            if isinstance(data, dict) and data and all(v in (None, False, 0, [], {}) for v in data.values()):
                return True
    return False


def compute_auto_signals(
    store: "HuntStore",
    *,
    target_id: str,
    actor: str,
    method: str,
    url: str,
    req_headers: dict[str, str],
    status: int,
    resp_headers: dict[str, Any],
    resp_body: str,
    body_hash: str,
) -> list[str]:
    """Deterministic Gateway Auto-Signals (implementation.md §3.4)."""
    signals: list[str] = []

    # 1. Cross-actor CANARY_LEAK detection
    if resp_body:
        for obj in store.list_actor_objects(target_id):
            canary = str(obj["canary_token"] or "").strip()
            owner = str(obj["actor"] or "")
            if canary and owner != actor and canary in resp_body:
                tag = f"CANARY_LEAK:{owner}:{canary}"
                if tag not in signals:
                    signals.append(tag)

    # 2. EMPTY_200_NOOP on state-changing verb
    if _is_empty_200_noop(method, status, resp_body):
        signals.append("EMPTY_200_NOOP")

    # 3. SAME_BODY_AS_OWNER (non-trivial 200 matching user_a on same endpoint)
    if status == 200 and actor != "user_a" and len(resp_body.encode("utf-8")) >= 32:
        host = urlparse(url).hostname or ""
        shape = canonical_path_shape(url)
        row = store.conn.execute(
            """
            SELECT flow_id FROM observations
            WHERE target_id=? AND actor_profile='user_a' AND host=? AND method=? AND path_shape=? AND status=200 AND body_hash=?
            ORDER BY ts DESC LIMIT 1
            """,
            (target_id, host, method.upper(), shape, body_hash),
        ).fetchone()
        if row is not None:
            signals.append(f"SAME_BODY_AS_OWNER:{row['flow_id']}")

    # 4. CORS_REFLECTS_ORIGIN_WITH_CREDS
    req_origin = _hdr_lookup(req_headers, "origin")
    acao = _hdr_lookup(resp_headers, "access-control-allow-origin")
    acac = (_hdr_lookup(resp_headers, "access-control-allow-credentials") or "").lower()
    if acao and acac == "true" and ((req_origin and acao == req_origin) or acao == "*"):
        signals.append("CORS_REFLECTS_ORIGIN_WITH_CREDS")

    # 5. COOKIE_MISSING_FLAGS
    set_cookie = _hdr_lookup(resp_headers, "set-cookie")
    if set_cookie and _SESSION_COOKIE_RE.search(set_cookie):
        low_c = set_cookie.lower()
        missing = [f for f in ("httponly", "secure") if f not in low_c]
        if missing:
            signals.append(f"COOKIE_MISSING_FLAGS:{','.join(missing)}")

    # 6. GRAPHQL_INTROSPECTION_OPEN
    if '"__schema"' in resp_body and '"types"' in resp_body:
        signals.append("GRAPHQL_INTROSPECTION_OPEN")

    # 7. OPEN_REDIRECT_EXTERNAL
    if status in (301, 302, 303, 307, 308):
        loc = _hdr_lookup(resp_headers, "location")
        if loc and loc.startswith(("http://", "https://", "//")):
            loc_host = (urlparse(loc if "://" in loc else f"https:{loc}").hostname or "").lower()
            req_host = (urlparse(url).hostname or "").lower()
            if loc_host and req_host and loc_host != req_host and not loc_host.endswith(f".{req_host}"):
                signals.append(f"OPEN_REDIRECT_EXTERNAL:{loc_host}")

    return signals


def filter_security_headers(headers: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if str(k).lower() in SECURITY_HEADER_NAMES:
            out[str(k)] = str(v)[:240]
    return out


def persist_body_file(scratch_dir: Path, flow_id: str, body: str) -> str:
    bodies = scratch_dir / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    path = bodies / f"{flow_id}.txt"
    path.write_text(body, encoding="utf-8", errors="replace")
    return str(path)


def build_compact_receipt(
    *,
    flow_id: str,
    status: int,
    elapsed_ms: int,
    content_type: str | None,
    resp_headers: dict[str, Any],
    resp_body: str,
    body_file: str,
    auto_ids: list[dict[str, str]],
    signals: list[str],
    final_url: str,
    redirect_chain: list[dict[str, Any]],
    is_waf: bool,
    deferred: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compact <= 1.5 KB response card with disk-backed body_file and elapsed_ms."""
    preview = " ".join(resp_body[:500].split()) if resp_body else ""
    return {
        "ok": not is_waf,
        "error": "waf_frozen" if is_waf else None,
        "flow_id": flow_id,
        "status": status,
        "elapsed_ms": elapsed_ms,
        "content_type": content_type,
        "size_bytes": len(resp_body.encode("utf-8")),
        "headers": filter_security_headers(resp_headers),
        "preview": preview,
        "body_file": body_file,
        "auto_ids": auto_ids,
        "signals": signals,
        "final_url": final_url,
        "redirect_chain": redirect_chain,
        **({"redirect_deferred": deferred} if deferred else {}),
    }


def page_evidence_index(
    store: "HuntStore",
    target_id: str,
    collection: str,
    *,
    filter_str: str | None = None,
    offset: int = 0,
    limit: int = 25,
) -> dict[str, Any]:
    """REA summary-first retained evidence index paging (`routes|graphql_ops|flags|sinks|unknowns`)."""
    t = store.get_target(target_id)
    if t is None:
        return {"ok": False, "error": f"target {target_id} not found"}
    p = store.get_program(str(t["program_id"]))
    items: list[str] = []
    if collection == "unknowns":
        rows = store.conn.execute(
            "SELECT summary FROM facts WHERE program_id=? AND (target_id IS NULL OR target_id=?) AND fact_kind='unknown' AND superseded_by IS NULL ORDER BY created_at DESC",
            (t["program_id"], target_id),
        ).fetchall()
        items = [str(r["summary"]) for r in rows]
        # Also include any unknowns recorded in site-repo or shared evidence-index.json
        idx_path = Path(str(t["shared_folder"])) / "evidence-index.json"
        if idx_path.is_file():
            data = safe_json_loads(idx_path.read_text(encoding="utf-8"), {})
            for u in data.get("unknowns") or []:
                s = str(u).strip()
                if s and s not in items:
                    items.append(s)
    elif collection in ("routes", "graphql_ops", "flags", "sinks") and p is not None:
        items = store.read_twin_sidecar(str(p["handle"]), collection)
    elif collection == "flows":
        obs = store.list_observations(target_id, limit=500)
        items = [f"{r['flow_id']} {r['actor_profile']} {r['method']} {r['host']}{r['path_shape']} -> {r['status']} ({r['body_len']}B)" for r in obs]
    elif collection == "objects":
        objs = store.list_actor_objects(target_id)
        items = [f"{r['actor']}:{r['entity_type']}.{r['field_name']}={r['value']}" for r in objs]
    elif collection == "hypotheses":
        has_ag = store.conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ag_hypotheses'").fetchone()
        if has_ag:
            hyps = store.conn.execute(
                "SELECT hypothesis_id, subsystem, claim, status FROM ag_hypotheses WHERE target_id=? ORDER BY updated_at DESC",
                (target_id,),
            ).fetchall()
            items = [f"{r['hypothesis_id']} [{r['status']}] ({r['subsystem']}) {r['claim']}" for r in hyps]
        else:
            items = []
    else:
        return {"ok": False, "error": f"invalid collection {collection!r}"}

    if filter_str:
        try:
            pat = re.compile(filter_str, re.I)
            items = [x for x in items if pat.search(x)]
        except re.error:
            needle = filter_str.lower()
            items = [x for x in items if needle in x.lower()]
    total = len(items)
    lim = max(1, min(int(limit), 100))
    off = max(0, int(offset))
    page = items[off : off + lim]
    return {
        "ok": True,
        "collection": collection,
        "total": total,
        "offset": off,
        "limit": lim,
        "has_more": off + lim < total,
        "items": page,
    }
