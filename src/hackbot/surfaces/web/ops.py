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


CDN_NOISE_HEADERS: frozenset[str] = frozenset(
    {
        "report-to",
        "nel",
        "cf-ray",
        "cf-cache-status",
        "alt-svc",
        "server-timing",
        "expect-ct",
        "priority",
        "x-amz-cf-id",
        "x-amz-cf-pop",
        "x-served-by",
        "x-cache",
        "x-cache-hits",
        "x-timer",
    }
)


def strip_cdn_noise_headers(headers: dict[str, Any]) -> dict[str, Any]:
    """Drop verbose CDN telemetry headers (Cloudflare report-to/nel/cf-ray, CloudFront/Fastly noise) for compact display."""
    return {k: v for k, v in (headers or {}).items() if str(k).lower() not in CDN_NOISE_HEADERS}


_LINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local_path", re.compile(r"(?:/home/[A-Za-z0-9_.-]+|/opt/hb-tools|/var/flows|/tmp/hb-)")),
    ("pseudo_header", re.compile(r"\bX-HB-(?:Actor|Flow-Id)\s*:", re.I)),
    ("raw_jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b")),
    ("raw_bearer", re.compile(r"\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{20,}", re.I)),
    ("raw_cookie", re.compile(r"\b(?:Cookie|Set-Cookie)\s*:\s*[^\n]*(?:session|sid|token|auth)=[A-Za-z0-9._~+/=-]{16,}", re.I)),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)


def lint_report_text(markdown: str) -> dict[str, Any]:
    """Check a draft/final vulnerability report for leaked local paths, pseudo-headers, raw tokens/cookies, and private keys."""
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate((markdown or "").splitlines(), 1):
        for kind, pat in _LINT_PATTERNS:
            m = pat.search(line)
            if m:
                findings.append({"line": lineno, "kind": kind, "match": m.group(0)[:80]})
    return {"ok": len(findings) == 0, "clean": len(findings) == 0, "issue_count": len(findings), "issues": findings}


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
    """REA summary-first retained evidence index paging (`routes|graphql_ops|feature_flags|sinks|flows|objects|unknowns|hypotheses`)."""
    t = store.get_target(target_id)
    if t is None:
        return {"ok": False, "error": f"target {target_id} not found"}
    p = store.get_program(str(t["program_id"]))
    lim = max(1, min(int(limit), 100))
    off = max(0, int(offset))

    if collection == "flows":
        # Full SQL-backed count & pagination (no silent 500-row cap!)
        all_rows = list(store.iter_observations(target_id))
        items = [
            f"{r['flow_id']} {r['actor_profile']} {r['method']} {r['host']}{r['path_shape']} -> {r['status']} ({r['body_len']}B)"
            for r in all_rows
        ]
    elif collection == "unknowns":
        rows = store.conn.execute(
            "SELECT summary FROM facts WHERE program_id=? AND (target_id IS NULL OR target_id=?) AND fact_kind='unknown' AND superseded_by IS NULL ORDER BY created_at DESC",
            (t["program_id"], target_id),
        ).fetchall()
        items = [str(r["summary"]) for r in rows]
        idx_path = Path(str(t["shared_folder"])) / "evidence-index.json"
        if idx_path.is_file():
            data = safe_json_loads(idx_path.read_text(encoding="utf-8"), {})
            for u in data.get("unknowns") or []:
                s = str(u).strip()
                if s and s not in items:
                    items.append(s)
    elif collection in ("routes", "graphql_ops", "feature_flags", "sinks") and p is not None:
        sidecar_key = "flags" if collection == "feature_flags" else collection
        items = store.read_twin_sidecar(str(p["handle"]), sidecar_key)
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
        return {
            "ok": False,
            "error": f"invalid collection {collection!r}; choose from routes, graphql_ops, feature_flags, sinks, flows, objects, unknowns, hypotheses",
        }

    if filter_str:
        try:
            pat = re.compile(filter_str, re.I)
            items = [x for x in items if pat.search(x)]
        except re.error:
            needle = filter_str.lower()
            items = [x for x in items if needle in x.lower()]
    total = len(items)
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


def _ag_tables_present(store: "HuntStore") -> bool:
    row = store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ag_hypotheses'"
    ).fetchone()
    return row is not None


def _ag_primitives_has_gives_json(store: "HuntStore") -> bool:
    cols = {
        str(r["name"])
        for r in store.conn.execute("PRAGMA table_info(ag_primitives)").fetchall()
    }
    return "gives_json" in cols


def sync_ag_on_session_set(store: "HuntStore", target_id: str) -> int:
    """Auto-resolve open `auth` unknowns in `ag_unknowns` the instant a valid session is stored."""
    if not _ag_tables_present(store):
        return 0
    cur = store.conn.execute(
        "UPDATE ag_unknowns SET resolved=1 WHERE target_id=? AND LOWER(area)='auth' AND resolved=0",
        (target_id,),
    )
    store.conn.commit()
    return int(cur.rowcount or 0)


def sync_ag_on_fact_add(
    store: "HuntStore",
    target_id: str,
    *,
    fact_kind: str,
    summary: str,
    flow_id: str | None = None,
) -> dict[str, Any]:
    """Project live `hb fact add` records into `ag_primitives` / `ag_evidence` / `ag_unknowns` in real time."""
    if not _ag_tables_present(store):
        return {"synced": False}
    clean = (summary or "").strip()
    if not clean:
        return {"synced": False}
    from hackbot.core.util import new_ulid, utc_now_iso

    now = utc_now_iso()
    created: dict[str, Any] = {"synced": True}
    if fact_kind == "primitive":
        pid = new_ulid("prm_")
        gives = [clean.lower()[:160]]
        if _ag_primitives_has_gives_json(store):
            store.conn.execute(
                "INSERT INTO ag_primitives(primitive_id, target_id, kind, gives_json, summary, flow_id, cand_id, created_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (pid, target_id, "primitive", json.dumps(gives, ensure_ascii=True), clean, flow_id, None, now),
            )
        else:
            store.conn.execute(
                "INSERT INTO ag_primitives(primitive_id, target_id, kind, summary, flow_id, cand_id, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (pid, target_id, json.dumps(gives, ensure_ascii=True), clean, flow_id, None, now),
            )
        store.conn.commit()
        created["primitive_id"] = pid
    elif fact_kind == "unknown":
        uid = new_ulid("unk_")
        store.conn.execute(
            "INSERT INTO ag_unknowns(unknown_id, target_id, area, reason, resolved, created_at) VALUES (?,?,?,?,0,?)",
            (uid, target_id, "discovery", clean, now),
        )
        store.conn.commit()
        created["unknown_id"] = uid
    else:
        eid = new_ulid("ev_")
        store.conn.execute(
            "INSERT INTO ag_evidence(evidence_id, target_id, flow_id, kind, summary, meta_json, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (eid, target_id, flow_id, fact_kind, clean, "{}", now),
        )
        store.conn.commit()
        created["evidence_id"] = eid

    # If `graph_runner` is available on this branch, immediately run mechanical chain matching + chain-synthesis check.
    try:
        import importlib

        gr = importlib.import_module("hackbot.surfaces.web.graph_runner")
        graph = gr.AttackGraphStore(store)
        created["chain_matches"] = gr.match_primitives_to_hypotheses(graph, target_id)
    except Exception:
        pass
    return created


def handle_live_graph_op(
    store: "HuntStore",
    cfg: Any,
    target_id: str,
    op: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Handle live `hb_state` / `hb graph` AttackGraph gateway operations (`graph_summary`,
    `hyp_add`, `hyp_update`, `prim_add`, `unknown_resolve`)."""
    if not _ag_tables_present(store):
        return {"ok": False, "error": "attack graph tables are not available in this database"}
    from hackbot.core.util import new_ulid, utc_now_iso

    # Sync live sessions & 2xx observations into ag_unknowns / ag_assets first
    valid_sess = store.conn.execute(
        "SELECT 1 FROM sessions WHERE target_id=? AND status!='expired' LIMIT 1", (target_id,)
    ).fetchone()
    if valid_sess is not None:
        sync_ag_on_session_set(store, target_id)
    for r in store.conn.execute(
        "SELECT DISTINCT path_shape FROM observations WHERE target_id=? AND status BETWEEN 200 AND 299 "
        "AND path_shape != '' LIMIT 80",
        (target_id,),
    ).fetchall():
        loc = str(r["path_shape"])
        if not store.conn.execute(
            "SELECT 1 FROM ag_assets WHERE target_id=? AND kind='route' AND locator=?", (target_id, loc)
        ).fetchone():
            store.conn.execute(
                "INSERT INTO ag_assets(asset_id, target_id, kind, locator, meta_json, created_at) VALUES (?,?,?,?,?,?)",
                (new_ulid("ast_"), target_id, "route", loc, "{}", utc_now_iso()),
            )
    store.conn.commit()

    # Prefer `graph_runner` when present so variant-specific summary/matching stay 100% consistent.
    gr = None
    try:
        import importlib

        gr = importlib.import_module("hackbot.surfaces.web.graph_runner")
    except Exception:
        gr = None

    if op == "graph_summary":
        hyp_id = str(payload.get("hypothesis_id") or "").strip() or None
        if gr is not None:
            summary = gr.render_graph_summary(store, target_id, hypothesis_id=hyp_id)
        else:
            assets = store.conn.execute("SELECT kind, locator FROM ag_assets WHERE target_id=? LIMIT 20", (target_id,)).fetchall()
            prims = store.conn.execute("SELECT primitive_id, kind, summary, flow_id FROM ag_primitives WHERE target_id=? ORDER BY created_at DESC LIMIT 12", (target_id,)).fetchall()
            hyps = store.conn.execute("SELECT hypothesis_id, subsystem, status, priority, claim FROM ag_hypotheses WHERE target_id=? ORDER BY priority DESC LIMIT 15", (target_id,)).fetchall()
            unks = store.conn.execute("SELECT unknown_id, area, reason FROM ag_unknowns WHERE target_id=? AND resolved=0 LIMIT 10", (target_id,)).fetchall()
            lines = [
                f"# AttackGraph Summary — `{target_id}`",
                "## Assets",
                *([f"- `{a['kind']}`: `{a['locator']}`" for a in assets] or ["- *(none)*"]),
                "## Primitives",
                *([f"- `{p['primitive_id']}` [{p['kind']}] flow=`{p['flow_id']}` — {p['summary']}" for p in prims] or ["- *(none)*"]),
                "## Hypotheses",
                *([f"- `{h['hypothesis_id']}` [{h['status']} p={h['priority']:.2f}] ({h['subsystem']}) {h['claim']}" for h in hyps] or ["- *(none)*"]),
                "## Open Unknowns",
                *([f"- `{u['unknown_id']}` [{u['area']}] {u['reason']}" for u in unks] or ["- *(none)*"]),
            ]
            summary = "\n".join(lines) + "\n"
        return {"ok": True, "target_id": target_id, "summary": summary}

    if op == "hyp_add":
        subsystem = str(payload.get("subsystem") or "general").strip()
        claim = str(payload.get("claim") or payload.get("hypothesis") or payload.get("text") or "").strip()
        if not claim:
            return {"ok": False, "error": "hyp_add requires non-empty `claim`"}
        prio = float(payload.get("priority") if payload.get("priority") is not None else 0.75)
        needs = [str(n).strip() for n in (payload.get("needs") or []) if str(n).strip()]
        status = str(payload.get("status") or ("blocked_needing" if needs else "open")).strip()
        tier = str(payload.get("model_tier") or "opus").strip()
        if gr is not None:
            graph = gr.AttackGraphStore(store)
            hid = graph.add_hypothesis(target_id, subsystem, claim, priority=prio, status=status, model_tier=tier, needs=needs)
            matches = gr.match_primitives_to_hypotheses(graph, target_id)
            return {"ok": True, "hypothesis_id": hid, "status": status, "chain_matches": matches}
        hid = new_ulid("hyp_")
        now = utc_now_iso()
        meta = json.dumps({"evidence_ids": [], "needs": [n.lower() for n in needs], "model_tier": tier, "attempts": 0, "ruled_out": []})
        store.conn.execute(
            "INSERT INTO ag_hypotheses(hypothesis_id, target_id, subsystem, claim, status, priority, evidence_ids_json, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (hid, target_id, subsystem, claim, status, prio, meta, now, now),
        )
        store.conn.commit()
        return {"ok": True, "hypothesis_id": hid, "status": status}

    if op == "hyp_update":
        hid = str(payload.get("hypothesis_id") or "").strip()
        if not hid:
            return {"ok": False, "error": "hyp_update requires `hypothesis_id`"}
        if gr is not None:
            graph = gr.AttackGraphStore(store)
            cur = graph.get_hypothesis(hid)
            if cur is None or str(cur["target_id"]) != target_id:
                return {"ok": False, "error": f"hypothesis {hid!r} not found on this target"}
            ruled = payload.get("ruled_out")
            ruled_list = [str(x).strip() for x in ruled if str(x).strip()] if isinstance(ruled, list) else None
            needs = payload.get("needs")
            needs_list = [str(x).strip() for x in needs if str(x).strip()] if isinstance(needs, list) else None
            graph.update_hypothesis(
                hid,
                status=str(payload["status"]).strip() if payload.get("status") else None,
                priority=float(payload["priority"]) if payload.get("priority") is not None else None,
                needs=needs_list,
                ruled_out=ruled_list,
            )
            closed = (
                gr.propagate_falsification(graph, target_id, source_hypothesis_id=hid, ruled_out=ruled_list)
                if ruled_list
                else []
            )
            return {"ok": True, "hypothesis_id": hid, "siblings_falsified": closed}
        cur_row = store.conn.execute(
            "SELECT * FROM ag_hypotheses WHERE hypothesis_id=? AND target_id=?", (hid, target_id)
        ).fetchone()
        if cur_row is None:
            return {"ok": False, "error": f"hypothesis {hid!r} not found on this target"}
        new_status = str(payload.get("status") or cur_row["status"])
        new_prio = float(payload["priority"]) if payload.get("priority") is not None else float(cur_row["priority"])
        store.conn.execute(
            "UPDATE ag_hypotheses SET status=?, priority=?, updated_at=? WHERE hypothesis_id=?",
            (new_status, new_prio, utc_now_iso(), hid),
        )
        store.conn.commit()
        return {"ok": True, "hypothesis_id": hid, "status": new_status}

    if op == "prim_add":
        summary = str(payload.get("summary") or payload.get("text") or "").strip()
        if not summary:
            return {"ok": False, "error": "prim_add requires non-empty `summary`"}
        kind = str(payload.get("kind") or "primitive").strip().lower()[:64]
        raw_gives = payload.get("gives") or [summary[:140]]
        gives = [str(g).strip() for g in (raw_gives if isinstance(raw_gives, list) else [raw_gives]) if str(g).strip()]
        flow_id = str(payload.get("flow_id") or "").strip() or None
        if gr is not None:
            graph = gr.AttackGraphStore(store)
            pid = graph.add_primitive(target_id, gives, summary, kind=kind, flow_id=flow_id)
            matches = gr.match_primitives_to_hypotheses(graph, target_id)
            runner = gr.GraphRunner(store, cfg)
            chain_hid = runner.maybe_enqueue_chain_synthesis(target_id)
            return {"ok": True, "primitive_id": pid, "chain_matches": matches, "chain_hypothesis_id": chain_hid}
        pid = new_ulid("prm_")
        now = utc_now_iso()
        if _ag_primitives_has_gives_json(store):
            store.conn.execute(
                "INSERT INTO ag_primitives(primitive_id, target_id, kind, gives_json, summary, flow_id, cand_id, created_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (pid, target_id, kind, json.dumps([g.lower() for g in gives], ensure_ascii=True), summary, flow_id, None, now),
            )
        else:
            store.conn.execute(
                "INSERT INTO ag_primitives(primitive_id, target_id, kind, summary, flow_id, cand_id, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (pid, target_id, json.dumps([g.lower() for g in gives], ensure_ascii=True), summary, flow_id, None, now),
            )
        store.conn.commit()
        return {"ok": True, "primitive_id": pid}

    if op == "unknown_resolve":
        uid = str(payload.get("unknown_id") or "").strip()
        area = str(payload.get("area") or "").strip().lower()
        if uid:
            cur = store.conn.execute(
                "UPDATE ag_unknowns SET resolved=1 WHERE unknown_id=? AND target_id=?", (uid, target_id)
            )
        elif area:
            cur = store.conn.execute(
                "UPDATE ag_unknowns SET resolved=1 WHERE LOWER(area)=? AND target_id=? AND resolved=0",
                (area, target_id),
            )
        else:
            return {"ok": False, "error": "unknown_resolve requires `unknown_id` or `area`"}
        store.conn.commit()
        return {"ok": True, "resolved_count": int(cur.rowcount or 0)}

    return {"ok": False, "error": f"unsupported graph op {op!r}"}
