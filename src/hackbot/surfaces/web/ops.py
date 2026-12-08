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
        "alt-svc",
        "server-timing",
        "expect-ct",
        "priority",
        "x-amz-cf-id",
        "x-amz-cf-pop",
        "x-served-by",
        "x-timer",
    }
)


def strip_cdn_noise_headers(headers: dict[str, Any]) -> dict[str, Any]:
    """Drop verbose CDN telemetry headers while preserving security-relevant cache headers (cf-cache-status, x-cache, x-cache-hits)."""
    return {k: v for k, v in (headers or {}).items() if str(k).lower() not in CDN_NOISE_HEADERS}


_LINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local_path", re.compile(r"(?:/home/[A-Za-z0-9_.-]+|/opt/hb-tools|/var/flows|/tmp/hb-)")),
    ("pseudo_header", re.compile(r"\bX-HB-(?:Actor|Flow-Id)\s*:", re.I)),
    ("raw_jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b")),
    ("raw_bearer", re.compile(r"\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{20,}", re.I)),
    ("raw_cookie", re.compile(r"\b(?:Cookie|Set-Cookie)\s*:\s*[^\n]*(?:session|sid|token|auth)=[A-Za-z0-9._~+/=-]{16,}", re.I)),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("truncated_hex", re.compile(r"\b[0-9a-f]{4,}\.\.\.[0-9a-f]{3,}\b", re.I)),
)
_CVSS_VEC_RE = re.compile(r"\bCVSS:3\.[01]/[A-Z:/]+\b")
_CVSS_LINE_SCORE_RE = re.compile(
    r"\b(CVSS:3\.[01]/[A-Z:/]+)`?\s*(?:[=:\-—]\s*(?:\*\*)?|\(\s*(?:\*\*)?)(\d{1,2}\.\d)(?:\*\*)?"
)
_DECLARED_SEV_RE = re.compile(r"(?im)^[\s>*-]*(?:\*\*)?severity(?:\*\*)?\s*[:\-—]\s*(?:\*\*)?(low|medium|high|critical)\b")

_HIGH_SIGNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_LEAK", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("API_SECRET_KEY", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35})\b")),
    ("SQL_ERROR_LEAK", re.compile(r"(?:SQLSTATE\[|sqlite3\.OperationalError|psycopg2\.|java\.sql\.SQLException|MySQLSyntaxErrorException)", re.I)),
    ("STACK_TRACE_LEAK", re.compile(r"Traceback \(most recent call last\):")),
    ("TOKEN_ENVELOPE", re.compile(r"\b[A-Z][A-Z0-9_]{1,11}\{[A-Za-z0-9_-]{12,64}\}")),
)


def extract_high_signal_markers(body_text: str) -> list[str]:
    """Extract generic high-signal response markers (secrets, private keys, stack/SQL leaks, token envelopes)."""
    if not body_text:
        return []
    out: list[str] = []
    seen: set[str] = set()
    sample = body_text[:65_536]
    for kind, pat in _HIGH_SIGNAL_PATTERNS:
        for m in pat.finditer(sample):
            val = m.group(0)
            tag = f"{kind}:{val[:48]}" if kind == "TOKEN_ENVELOPE" else kind
            if tag not in seen:
                seen.add(tag)
                out.append(tag)
                if len(out) >= 8:
                    return out
    return out


_HTML_SCRIPT_STYLE_RE = re.compile(r"(?is)<(?:script|style)[^>]*>.*?</(?:script|style)>")
_HTML_HIDDEN_INPUT_RE = re.compile(r"(?i)<input\b[^>]*type=[\"']hidden[\"'][^>]*>")
_HTML_BLOCK_BREAK_RE = re.compile(r"(?i)</?(?:p|div|li|tr|td|th|h[1-6]|br|section|article|main|header|footer|pre)\b[^>]*>")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_HREF_RE = re.compile(r"""(?i)\b(?:href|action)=["']([^"'#]{1,200})["']""")
_VOLATILE_JSON_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:ts|time|timestamp|datetime|date|created|createdat|updated|updatedat|modified|"
    r"expires?|exp|iat|nbf|nonce|csrf|xsrf|request_?id|req_?id|trace_?id|span_?id|etag|jti|seq|cursor)(?:$|_)"
)
_PURE_NOISE_LINE_RE = re.compile(r"^(?:[0-9a-f-]{16,}|[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.Z+-]+|\d+)$", re.I)


def extract_semantic_units(body_text: str, content_type: str = "") -> tuple[list[str], list[str]]:
    """Extract normalized semantic text blocks (or JSON leaf pairs) and links for baseline-vs-response delta detection.

    Catches *any* newly appearing banner, notice, admin link, leaked PII/secret field, or injected XSS text
    on an already-observed endpoint without relying on brittle format regexes.
    """
    sample = (body_text or "")[:65_536]
    if not sample.strip():
        return [], []
    ct = (content_type or "").lower()
    units: list[str] = []
    seen_u: set[str] = set()
    links: list[str] = []
    seen_l: set[str] = set()

    if "json" in ct or sample.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(sample)
        except ValueError:
            parsed = None
        if parsed is not None:
            def _walk(node: Any, prefix: str = "", depth: int = 0) -> None:
                if depth > 4 or len(units) >= 120:
                    return
                if isinstance(node, dict):
                    for k, v in node.items():
                        ks = str(k)
                        if _VOLATILE_JSON_KEY_RE.search(ks):
                            continue
                        p = f"{prefix}.{ks}" if prefix else ks
                        if isinstance(v, (dict, list)):
                            _walk(v, p, depth + 1)
                        elif v is not None:
                            s = f"{p}={str(v).strip()[:160]}"
                            if s not in seen_u:
                                seen_u.add(s)
                                units.append(s)
                elif isinstance(node, list):
                    for idx, item in enumerate(node[:20]):
                        _walk(item, f"{prefix}[{idx}]", depth + 1)

            _walk(parsed)
            return units, []

    for lm in _HTML_HREF_RE.finditer(sample):
        href = lm.group(1).strip()
        if href and not href.startswith(("javascript:", "mailto:", "data:")) and href not in seen_l:
            seen_l.add(href)
            links.append(href)
            if len(links) >= 60:
                break

    cleaned = _HTML_SCRIPT_STYLE_RE.sub("\n", sample)
    cleaned = _HTML_HIDDEN_INPUT_RE.sub("", cleaned)
    cleaned = _HTML_BLOCK_BREAK_RE.sub("\n", cleaned)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    for raw_ln in cleaned.splitlines():
        ln = " ".join(raw_ln.split()).strip()
        if len(ln) < 6 or _PURE_NOISE_LINE_RE.match(ln):
            continue
        clipped = ln[:180]
        if clipped not in seen_u:
            seen_u.add(clipped)
            units.append(clipped)
            if len(units) >= 120:
                break
    return units, links


def compute_response_delta(
    baseline_units: set[str],
    baseline_links: set[str],
    cur_units: list[str],
    cur_links: list[str],
) -> dict[str, list[str]] | None:
    """Return genuinely new semantic text blocks or links relative to the endpoint's baseline response.

    Requires >= 30% unit overlap with the baseline when the baseline is multi-line so a completely
    different template (e.g. login redirect vs dashboard) does not produce noisy diffs.
    """
    new_lines = [u for u in cur_units if u not in baseline_units]
    new_links = [l for l in cur_links if l not in baseline_links]
    if not new_lines and not new_links:
        return None
    if len(baseline_units) >= 4 and cur_units:
        overlap = sum(1 for u in cur_units if u in baseline_units) / max(1, min(len(baseline_units), len(cur_units)))
        if overlap < 0.30:
            return None
    if len(new_lines) > 12 and not new_links:
        new_lines = new_lines[:4]
    out: dict[str, list[str]] = {}
    if new_lines:
        out["new_lines"] = new_lines[:6]
    if new_links:
        out["new_links"] = new_links[:6]
    return out or None


def lint_report_text(markdown: str) -> dict[str, Any]:
    """Check a vulnerability report for leaked paths/tokens, truncated hex digests, CVSS score/severity mismatch, and §8 sections."""
    text = markdown or ""
    findings: list[dict[str, Any]] = []
    from hackbot.core import cvss as _cvss

    for lineno, line in enumerate(text.splitlines(), 1):
        for kind, pat in _LINT_PATTERNS:
            m = pat.search(line)
            if m:
                findings.append({"line": lineno, "kind": kind, "match": m.group(0)[:80]})
        for cm in _CVSS_LINE_SCORE_RE.finditer(line):
            vec_s, score_s = cm.group(1), cm.group(2)
            try:
                expected = _cvss.base_score(vec_s)
                written = float(score_s)
                if abs(written - expected) >= 0.05:
                    findings.append(
                        {
                            "line": lineno,
                            "kind": "cvss_score_mismatch",
                            "match": f"prose score {written:.1f} != authoritative {expected:.1f} for {vec_s}",
                        }
                    )
            except _cvss.CvssError:
                pass

    # Cross-check CVSS 3.1 vector vs declared Severity label when both appear in the report (parity with hb verdict)
    vec_m = _CVSS_VEC_RE.search(text)
    sev_m = _DECLARED_SEV_RE.search(text)
    if vec_m and sev_m:
        declared_sev = sev_m.group(1).lower()
        why = _cvss.check(declared_sev, vec_m.group(0))
        if why:
            findings.append({"line": 0, "kind": "cvss_severity_mismatch", "match": why[:160]})

    # Advisory §8 structure warnings (non-blocking for minimal snippets, surfaced clearly to hunters & final_gate)
    low = text.lower()
    warnings: list[str] = []
    if len(text.splitlines()) >= 6:
        for label, tokens in (
            ("Severity / CVSS / CWE", ("cvss:", "cwe-")),
            ("Steps to Reproduce", ("steps to reproduce", "reproduction")),
            ("Negative Control", ("negative control", "control:")),
            ("Impact", ("impact",)),
        ):
            if not any(tok in low for tok in tokens):
                warnings.append(f"missing recommended §8 section: {label}")

    return {
        "ok": len(findings) == 0,
        "clean": len(findings) == 0,
        "issue_count": len(findings),
        "issues": findings,
        **({"warnings": warnings} if warnings else {}),
    }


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
    """REA summary-first retained evidence index paging (`all|routes|graphql_ops|feature_flags|sinks|flows|objects|unknowns|forms|pages`)."""
    t = store.get_target(target_id)
    if t is None:
        return {"ok": False, "error": f"target {target_id} not found"}
    p = store.get_program(str(t["program_id"]))
    lim = max(1, min(int(limit), 100))
    off = max(0, int(offset))

    if collection == "all":
        summary: dict[str, int] = {}
        for col_name in ("routes", "forms", "pages", "graphql_ops", "feature_flags", "sinks", "flows", "objects", "unknowns"):
            sub = page_evidence_index(store, target_id, col_name, filter_str=filter_str, offset=0, limit=1)
            summary[col_name] = int(sub.get("total") or 0) if sub.get("ok") else 0
        return {
            "ok": True,
            "collection": "all",
            "counts": summary,
            "total": sum(summary.values()),
            "hint": "Pass a collection name (e.g. `hb evidence-index routes|forms|pages|flows|objects|unknowns`) to inspect items.",
        }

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
    elif collection == "forms":
        from hackbot.surfaces.web import html_forms

        forms = html_forms.read_forms_artifact(Path(str(t["shared_folder"])))
        items = [
            f"{f.get('method', 'GET')} {f.get('action_path', '/')} fields=["
            + ",".join(str(x.get("name") or "") for x in (f.get("fields") or []) if isinstance(x, dict) and x.get("name"))
            + "]"
            + (f" hidden={f.get('hidden_fields')}" if f.get("hidden_fields") else "")
            for f in forms
        ]
    elif collection == "pages":
        pages_idx = Path(str(t["shared_folder"])) / "site-repo" / "pages" / "index.json"
        data = safe_json_loads(pages_idx.read_text(encoding="utf-8", errors="replace"), {}) if pages_idx.is_file() else {}
        pages_list = data.get("pages") if isinstance(data, dict) and isinstance(data.get("pages"), list) else []
        items = [
            f"{pg.get('path', '/')} [{pg.get('status', 200)}, {pg.get('bytes', 0)}B] -> {pg.get('file', '')}"
            for pg in pages_list
            if isinstance(pg, dict)
        ]
    else:
        return {
            "ok": False,
            "error": f"invalid collection {collection!r}; choose from all, routes, graphql_ops, feature_flags, sinks, flows, objects, unknowns, forms, pages",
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

