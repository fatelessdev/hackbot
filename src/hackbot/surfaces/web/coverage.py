"""Budget-Aware Web Surface Coverage Hook (`surfaces/web/coverage.py`, implementation.md §3.6).

Replaces git-file line coverage for `surface_type == "web"`:
- Inventories discovered in-scope hosts, normalized API route groups (filtering static assets,
  analytics, healthchecks, and SPA HTML shells), per-group non-recon probe depth, GraphQL ops,
  JS bundles (`shared/js/`), and active auth roles.
- Uses run-scoped state (`web-coverage-{target_id}-{run_id}.json`) with progress-delta tracking
  (`observations`, `inspected_flows`, `candidates`, `facts`) and remaining run budget.
- Blocks exit while remaining budget exceeds `EXIT_BUDGET_FLOOR_MINUTES` (or is unlimited),
  actionable gaps exist, and consecutive zero-progress stops are below `MAX_ZERO_PROGRESS_STOPS`.
- Fails open without mutating stop state or `targets.scout_ended_at` when the gateway socket is
  unreachable, on provider-error stops, or when `targets.status` is `paused`/`captcha_paused`/`done`.
"""

from __future__ import annotations

from datetime import datetime, timezone
import gzip
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from hackbot.core.util import PATH_PLACEHOLDERS, canonical_path_shape, parse_iso_ts, safe_json_loads

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_STATIC_SUFFIXES = (
    ".js", ".mjs", ".cjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".ico", ".map", ".mp4", ".webm",
)
_NOISE_PATH_RE = re.compile(
    r"(?:^|/)(?:healthz?|readyz?|livez?|metrics|favicon\.ico|robots\.txt|sitemap\.xml|cdn-cgi|__webpack_hmr|sockjs-node)(?:/|$)",
    re.I,
)
_SPA_UI_SHELL_GROUP_RE = re.compile(
    r"^/(?:app|login|signin|sign-in|signup|sign-up|register|logout|signout|sign-out|home|index|about|privacy|terms|help|contact|faq|forgot-password|reset-password)$",
    re.I,
)
_AUXILIARY_WEB_ROLES = frozenset({"cartographer", "web_broad"})
_FAIL_OPEN_TARGET_STATUSES = frozenset({"paused", "captcha_paused", "done"})
EXIT_BUDGET_FLOOR_MINUTES = 10.0
LOW_BUDGET_REVEAL_MINUTES = 15.0
MAX_ZERO_PROGRESS_STOPS = 1
MIN_ROUTE_GROUP_PROBES = 2


def state_path(var_dir: Path, target_id: str, *, run_id: str | None = None) -> Path:
    if run_id:
        safe_run = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(run_id).strip())
        return Path(var_dir) / f"web-coverage-{target_id}-{safe_run}.json"
    return Path(var_dir) / f"web-coverage-{target_id}.json"


def _is_meaningful_route(path: str) -> bool:
    p = (path or "").strip().split("?", 1)[0]
    if not p or p == "/":
        return False
    low = p.lower()
    if any(low.endswith(ext) for ext in _STATIC_SUFFIXES):
        return False
    if _NOISE_PATH_RE.search(low):
        return False
    return True


_GQL_PATH_RE = re.compile(r"(?:^|/)(?:graphql|gql)(?:/|$)", re.I)
_GQL_OP_RE = re.compile(r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\b")


def _route_group(path: str) -> str:
    """Group `/api/partner/v1/orders/:num/items` -> `/api/partner/v1/orders` for coverage summaries.

    Preserves a leading placeholder segment plus the first static segment after it (e.g.
    `/:id/index.json` -> `/:id/index.json`) so bucket/tenant-prefixed routes never collapse into
    the un-clearable `/` root pseudo-group.
    """
    parts = [seg for seg in canonical_path_shape(path).strip("/").split("/") if seg]
    if not parts:
        return "/"
    keep: list[str] = []
    for seg in parts:
        if seg in PATH_PLACEHOLDERS:
            if not keep:
                keep.append(seg)
                continue
            break
        keep.append(seg)
    return "/" + "/".join(keep) if keep else "/"


def _extract_observed_graphql_ops(path: str, entities_json: str, flow_file_ref: str) -> set[str]:
    """Extract observed GraphQL operation names/signatures from observation metadata and GraphQL flow payloads."""
    found: set[str] = set()
    ent = safe_json_loads(entities_json, {})
    if isinstance(ent, dict):
        for key in ("graphql_op", "operationName", "operation_name"):
            val = str(ent.get(key) or "").strip()
            if val:
                found.add(val)
                found.add(val.split()[-1])
        ops_val = ent.get("graphql_ops")
        if isinstance(ops_val, list):
            for item in ops_val:
                val = str(item or "").strip()
                if val:
                    found.add(val)
                    found.add(val.split()[-1])

    if not _GQL_PATH_RE.search(path or ""):
        return found

    segs = [s for s in (path or "").split("?", 1)[0].strip("/").split("/") if s]
    for i, seg in enumerate(segs):
        if seg.lower() in ("graphql", "gql") and i + 1 < len(segs):
            op_seg = segs[i + 1]
            if op_seg and op_seg not in PATH_PLACEHOLDERS:
                found.add(op_seg)

    ref = (flow_file_ref or "").strip()
    if not ref:
        return found
    fpath = Path(ref)
    if not fpath.is_file():
        return found
    try:
        if fpath.suffix == ".gz":
            with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as fh:
                flow_obj = json.load(fh)
        else:
            flow_obj = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return found
    if not isinstance(flow_obj, dict):
        return found

    req_body = flow_obj.get("request_body")
    if req_body is None:
        req_body = flow_obj.get("req_body")
    if req_body is None and isinstance(flow_obj.get("request"), dict):
        req_body = flow_obj["request"].get("body")
    if isinstance(req_body, bytes):
        req_body = req_body.decode("utf-8", errors="replace")
    if not isinstance(req_body, str) or not req_body.strip():
        return found

    parsed = safe_json_loads(req_body, None)
    items = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
    for item in items:
        if not isinstance(item, dict):
            continue
        op_name = str(item.get("operationName") or "").strip()
        if op_name:
            found.add(op_name)
        q_text = str(item.get("query") or "")
        for m in _GQL_OP_RE.finditer(q_text):
            found.add(f"{m.group(1)} {m.group(2)}")
            found.add(m.group(2))
    if not items:
        for m in _GQL_OP_RE.finditer(req_body):
            found.add(f"{m.group(1)} {m.group(2)}")
            found.add(m.group(2))
    return found


def _load_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"stops": 0}
    data = safe_json_loads(path.read_text(encoding="utf-8"), {})
    return data if isinstance(data, dict) else {"stops": 0}


def _save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2), encoding="utf-8")


def extract_open_todos(transcript_path: str | Path | None) -> list[dict[str, str]]:
    """Return latest `in_progress` or `pending` todos from a Droid session JSONL transcript."""
    if not transcript_path:
        return []
    p = Path(transcript_path)
    if not p.is_file():
        return []
    latest_todos: list[Any] = []
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if '"todo_state"' not in line:
                continue
            rec = safe_json_loads(line, None)
            if not isinstance(rec, dict) or rec.get("type") != "todo_state":
                continue
            todos_obj = rec.get("todos")
            if isinstance(todos_obj, dict) and isinstance(todos_obj.get("todos"), list):
                latest_todos = todos_obj["todos"]
            elif isinstance(todos_obj, list):
                latest_todos = todos_obj
    except OSError:
        return []
    open_items: list[dict[str, str]] = []
    for item in latest_todos:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "").strip().lower()
        content = " ".join(str(item.get("content") or "").split()).strip()
        if status in ("in_progress", "pending") and content:
            open_items.append({"status": status, "content": content[:140]})
    return open_items


def _resolve_active_run(
    store: "HuntStore",
    target_id: str,
    *,
    role: str | None = None,
    run_id: str | None = None,
) -> Any | None:
    """Resolve the active run: explicit `run_id` first, then `live_run`, then newest run (`runs[0]`)."""
    if run_id:
        run = store.get_run(run_id)
        if run is not None:
            return run
    if role:
        run = store.live_run(target_id, role)
        if run is not None:
            return run
    runs = store.list_runs(target_id=target_id, role=role)
    return runs[0] if runs else None


def _remaining_hunt_minutes(
    cfg: "HackbotConfig",
    store: "HuntStore",
    target_id: str,
    *,
    role: str | None = None,
    run_id: str | None = None,
) -> float | None:
    """Return remaining hunt budget in minutes if a live budget is active, else None."""
    from hackbot.core.util import compute_run_budget, parse_iso_ts, utc_now_iso

    run = _resolve_active_run(store, target_id, role=role, run_id=run_id)
    if run is None or not run["started_at"]:
        return None
    lockout_s = 0.0
    try:
        lockout_s = store.total_locked_seconds(
            target_id, parse_iso_ts(str(run["started_at"])).timestamp(), parse_iso_ts(utc_now_iso()).timestamp()
        )
    except ValueError:
        lockout_s = 0.0
    budget = compute_run_budget(cfg, str(run["started_at"]), excluded_seconds=lockout_s)
    return float(budget["remaining_m"]) if budget is not None else None


def _should_stamp_scout_ended(store: "HuntStore", target_id: str, role: str | None) -> bool:
    """Auxiliary roles (`cartographer`, `web_broad`) must never stamp target-global `scout_ended_at`
    while primary hunting (`web_deep`) is pending or still running."""
    if not role or role not in _AUXILIARY_WEB_ROLES:
        return True
    deep_runs = store.list_runs(target_id=target_id, role="web_deep")
    if not deep_runs:
        return False
    if any(str(r["status"] or "") == "running" or not r["ended_at"] for r in deep_runs):
        return False
    return any(str(r["status"] or "") == "done" for r in deep_runs)


def _progress_snapshot(
    store: "HuntStore",
    target_id: str,
    *,
    program_id: str | None,
    inspected_flows_count: int,
    candidates_count: int,
) -> dict[str, int]:
    obs_row = store.conn.execute(
        "SELECT COUNT(*) FROM observations WHERE target_id = ?",
        (target_id,),
    ).fetchone()
    obs_count = int(obs_row[0]) if obs_row else 0
    facts_count = 0
    if program_id:
        fact_row = store.conn.execute(
            "SELECT COUNT(*) FROM facts WHERE program_id = ? AND (target_id IS NULL OR target_id = ?) "
            "AND superseded_by IS NULL",
            (program_id, target_id),
        ).fetchone()
        facts_count = int(fact_row[0]) if fact_row else 0
    return {
        "observations": obs_count,
        "inspected_flows": int(inspected_flows_count),
        "candidates": int(candidates_count),
        "facts": facts_count,
    }


def inventory_web_surface(store: "HuntStore", target_id: str) -> dict[str, Any]:
    """Build discovered vs. probed inventory of hosts, API route groups, GraphQL ops, JS bundles, and auth roles."""
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    program_id = str(p["program_id"]) if p else str(t["program_id"])
    scope = safe_json_loads(p["scope_json"], {}) if p else {}
    shared = Path(str(t["shared_folder"])) if t["shared_folder"] else None

    discovered_hosts: set[str] = set()
    for inc in scope.get("include") or []:
        raw = str(inc).strip()
        if "://" in raw:
            h = (urlparse(raw).hostname or "").lower()
        else:
            h = raw.split("/", 1)[0].split(":", 1)[0].lower()
        if h and "*" not in h:
            discovered_hosts.add(h)
    for h in store.read_twin_sidecar(program_id, "hosts"):
        h_clean = str(h).strip().lower()
        if h_clean and "*" not in h_clean:
            discovered_hosts.add(h_clean)

    discovered_groups: set[str] = set()
    for r in store.read_twin_sidecar(program_id, "routes"):
        if _is_meaningful_route(r):
            discovered_groups.add(_route_group(r))

    discovered_gql = sorted(set(store.read_twin_sidecar(program_id, "graphql_ops")))

    spa_catchall_hashes = {
        str(r["body_hash"])
        for r in store.conn.execute(
            """
            SELECT body_hash FROM observations
            WHERE target_id = ? AND unreliable = 0
              AND UPPER(method) NOT IN ('OPTIONS', 'HEAD')
              AND status BETWEEN 200 AND 299
              AND LOWER(COALESCE(content_type, '')) LIKE '%text/html%'
              AND body_hash IS NOT NULL AND body_hash != ''
              AND path_shape != '/'
            GROUP BY body_hash
            HAVING COUNT(DISTINCT path_shape) >= 2
            """,
            (target_id,),
        ).fetchall()
    }
    html_only_groups: set[str] = set()
    non_html_groups: set[str] = set()
    spa_catchall_groups: set[str] = set()

    js_bundles: list[str] = []
    if shared and (shared / "js").is_dir():
        js_bundles = sorted(f.name for f in (shared / "js").glob("*.js"))[:50]
    js_bundles_set = set(js_bundles)

    probed_hosts: set[str] = set()
    probed_groups: set[str] = set()
    probed_actors: set[str] = set()
    route_group_hits: dict[str, int] = {}
    probed_actors_by_group: dict[str, set[str]] = {}
    observed_gql_tokens: set[str] = set()
    inspected_js_bundles: set[str] = set()
    for obs in store.conn.execute(
        """
        SELECT host, actor_profile, path_shape, content_type, body_hash, entities_json, flow_file_ref, COUNT(*) AS hit_count
        FROM observations
        WHERE target_id = ?
          AND unreliable = 0
          AND UPPER(method) NOT IN ('OPTIONS', 'HEAD')
          AND ((status BETWEEN 200 AND 399) OR status = 403)
        GROUP BY host, actor_profile, path_shape, content_type, body_hash, entities_json, flow_file_ref
        """,
        (target_id,),
    ).fetchall():
        host = str(obs["host"] or "").lower()
        actor = str(obs["actor_profile"] or "").lower()
        path = str(obs["path_shape"] or "")
        ct = str(obs["content_type"] or "").lower()
        bhash = str(obs["body_hash"] or "")
        hit_count = int(obs["hit_count"] or 0)
        if host:
            discovered_hosts.add(host)
            if actor != "recon":
                probed_hosts.add(host)
        if _is_meaningful_route(path):
            grp = _route_group(path)
            if bhash and bhash in spa_catchall_hashes and "text/html" in ct:
                spa_catchall_groups.add(grp)
            elif "text/html" in ct:
                html_only_groups.add(grp)
            elif ct:
                non_html_groups.add(grp)
            discovered_groups.add(grp)
            if actor != "recon":
                probed_groups.add(grp)
                route_group_hits[grp] = route_group_hits.get(grp, 0) + hit_count
                if actor:
                    probed_actors_by_group.setdefault(grp, set()).add(actor)
        if actor and actor != "recon":
            probed_actors.add(actor)
            if discovered_gql:
                observed_gql_tokens.update(
                    _extract_observed_graphql_ops(
                        path,
                        str(obs["entities_json"] or "{}"),
                        str(obs["flow_file_ref"] or ""),
                    )
                )
            if js_bundles_set:
                base_name = Path(path.split("?", 1)[0]).name
                if base_name in js_bundles_set:
                    inspected_js_bundles.add(base_name)
        ent_raw = str(obs["entities_json"] or "")
        if '"new_links"' in ent_raw:
            ent_obj = safe_json_loads(ent_raw, None)
            delta_obj = ent_obj.get("delta") if isinstance(ent_obj, dict) else None
            if isinstance(delta_obj, dict):
                for lnk in delta_obj.get("new_links") or ():
                    s_lnk = str(lnk or "").strip()
                    if s_lnk and _is_meaningful_route(s_lnk):
                        discovered_groups.add(_route_group(s_lnk))

    # Also credit reliable non-OPTIONS/HEAD live actor probes that returned 401/404/405/422
    # (e.g., an actor legitimately lacking a seeded resource or hitting a role/validation gate)
    # against ALREADY-discovered `probed_groups`, counting both actor coverage and route-group
    # probe depth so Stop gates never loop forever on a 1x-200 + Nx-404/422 shallow route.
    expired_actors: set[str] = {
        str(r["actor_profile"] or "").strip().lower()
        for r in store.conn.execute(
            "SELECT actor_profile FROM sessions WHERE target_id = ? AND LOWER(COALESCE(status, '')) = 'expired'",
            (target_id,),
        ).fetchall()
        if str(r["actor_profile"] or "").strip()
    }
    for obs in store.conn.execute(
        """
        SELECT actor_profile, path_shape, status, COUNT(*) AS hit_count
        FROM observations
        WHERE target_id = ?
          AND unreliable = 0
          AND UPPER(method) NOT IN ('OPTIONS', 'HEAD')
          AND LOWER(COALESCE(actor_profile, '')) NOT IN ('', 'recon')
          AND status IN (401, 404, 405, 422)
        GROUP BY actor_profile, path_shape, status
        """,
        (target_id,),
    ).fetchall():
        actor = str(obs["actor_profile"] or "").lower()
        path = str(obs["path_shape"] or "")
        obs_status = int(obs["status"] or 0)
        hit_count = int(obs["hit_count"] or 0)
        if not actor or not _is_meaningful_route(path):
            continue
        # Never credit HTTP 401 from an expired/dead session as live route coverage.
        if obs_status == 401 and actor in expired_actors:
            continue
        grp = _route_group(path)
        if grp in probed_groups:
            route_group_hits[grp] = route_group_hits.get(grp, 0) + hit_count
            probed_actors_by_group.setdefault(grp, set()).add(actor)
            probed_actors.add(actor)

    # Exclude SPA catch-all HTML shells, standard frontend nav/auth shell routes (`/app`, `/login`, `/signup`),
    # and the bare `/` root pseudo-group so coverage never emits un-clearable `route_actor:/@...` gates.
    shell_groups = (spa_catchall_groups - non_html_groups) | {
        g for g in discovered_groups if _SPA_UI_SHELL_GROUP_RE.match(g) and g not in non_html_groups
    } | {"/"}
    discovered_groups -= shell_groups
    probed_groups -= shell_groups
    for sg in shell_groups:
        route_group_hits.pop(sg, None)
        probed_actors_by_group.pop(sg, None)
    shallow_groups = sorted(
        g for g in probed_groups if route_group_hits.get(g, 0) < MIN_ROUTE_GROUP_PROBES
    )

    if js_bundles_set:
        fact_rows = store.conn.execute(
            "SELECT summary FROM facts WHERE program_id=? AND (target_id IS NULL OR target_id=?) AND superseded_by IS NULL",
            (str(t["program_id"]), target_id),
        ).fetchall()
        fact_blob = "\n".join(str(r["summary"] or "") for r in fact_rows)
        targets_md = ""
        if shared and (shared / "attack-targets.md").is_file():
            try:
                targets_md = (shared / "attack-targets.md").read_text(encoding="utf-8", errors="replace")
            except OSError:
                targets_md = ""
        for b in js_bundles:
            if b in fact_blob or b in targets_md:
                inspected_js_bundles.add(b)

    configured_actors: set[str] = set()
    for row in store.list_sessions(target_id):
        ap = str(row["actor_profile"]).lower()
        if not ap.startswith("auth_"):
            configured_actors.add(ap)
    expected_actors = configured_actors | ({"unauth"} if probed_hosts else set())

    # Route groups already probed by a live hunter (actor != 'recon') where EVERY reliable
    # non-OPTIONS/HEAD probe returned 404 (no 2xx/3xx/401/403/405/422/429/5xx) are confirmed
    # absent — exclude them from untouched_groups so Stop gates never loop on dead 404 routes.
    non_recon_statuses_by_group: dict[str, set[int]] = {}
    for obs in store.conn.execute(
        """
        SELECT path_shape, status FROM observations
        WHERE target_id = ? AND unreliable = 0
          AND UPPER(method) NOT IN ('OPTIONS', 'HEAD')
          AND LOWER(COALESCE(actor_profile, '')) != 'recon'
        """,
        (target_id,),
    ).fetchall():
        path = str(obs["path_shape"] or "")
        if _is_meaningful_route(path):
            non_recon_statuses_by_group.setdefault(_route_group(path), set()).add(int(obs["status"] or 0))
    dead_404_groups = {
        grp for grp, statuses in non_recon_statuses_by_group.items() if statuses == {404}
    } - probed_groups

    # Honor recorded `gate` facts (matching Stop hook instructions to log blocked routes via `hb fact add gate`):
    # a gate fact naming a route group (optionally scoped to an actor) clears that group/pair from Stop gaps.
    gate_fact_summaries = [
        str(r["summary"] or "").lower()
        for r in store.conn.execute(
            "SELECT summary FROM facts WHERE program_id = ? AND (target_id IS NULL OR target_id = ?) "
            "AND fact_kind = 'gate' AND superseded_by IS NULL",
            (program_id, target_id),
        ).fetchall()
    ]

    _GATE_PATH_TOKEN_RE = re.compile(r"/[A-Za-z0-9_.:@%+-]+(?:/[A-Za-z0-9_.:@%+-]+)*")

    _GATE_ALL_ACTORS_RE = re.compile(
        r"\b(?:all actors|all roles|all accounts|unauth\s*\+\s*auth|every actor|global gate|public(?:ly)?|any actor)\b",
        re.I,
    )

    def _gate_fact_covers(grp: str, actor: str | None = None) -> bool:
        g_low = grp.lower()
        a_low = actor.lower() if actor else None
        g_pat = re.compile(rf"(?<![A-Za-z0-9_/:.-]){re.escape(g_low)}(?![A-Za-z0-9_/-])")
        a_pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(a_low)}(?![A-Za-z0-9_])") if a_low else None
        for summary in gate_fact_summaries:
            matched_grp = bool(g_pat.search(summary))
            if not matched_grp:
                for raw_tok in _GATE_PATH_TOKEN_RE.findall(summary):
                    cand_grp = _route_group(canonical_path_shape(raw_tok)).lower()
                    if cand_grp == g_low:
                        matched_grp = True
                        break
            if not matched_grp:
                continue
            if a_pat is None:
                return True
            if a_pat.search(summary) or _GATE_ALL_ACTORS_RE.search(summary):
                return True
        return False

    untouched_hosts = sorted(discovered_hosts - probed_hosts)
    untouched_groups = sorted(
        g for g in (discovered_groups - probed_groups - dead_404_groups) if not _gate_fact_covers(g)
    )
    untouched_actors = sorted(expected_actors - probed_actors)
    untouched_route_actors: list[str] = []
    for grp in sorted(probed_groups):
        seen_for_grp = probed_actors_by_group.get(grp, set())
        for actor in sorted(configured_actors - seen_for_grp):
            if not _gate_fact_covers(grp, actor):
                untouched_route_actors.append(f"{grp}@{actor}")

    observed_graphql_ops = [
        op for op in discovered_gql if op in observed_gql_tokens or op.split()[-1] in observed_gql_tokens
    ]
    untouched_graphql_ops = [
        op for op in discovered_gql if op not in observed_gql_tokens and op.split()[-1] not in observed_gql_tokens
    ]
    untouched_js_bundles = [b for b in js_bundles if b not in inspected_js_bundles]

    unread: list[str] = []
    unread.extend(f"host:{h}" for h in untouched_hosts)
    unread.extend(f"route:{g}" for g in untouched_groups[:25])
    unread.extend(f"route_actor:{ra}" for ra in untouched_route_actors[:25])
    unread.extend(f"graphql:{op}" for op in untouched_graphql_ops[:25])
    unread.extend(f"js:{b}" for b in untouched_js_bundles[:25])
    unread_total = (
        len(untouched_hosts)
        + len(untouched_groups)
        + len(untouched_route_actors)
        + len(untouched_graphql_ops)
        + len(untouched_js_bundles)
    )

    return {
        "discovered_hosts": sorted(discovered_hosts),
        "probed_hosts": sorted(probed_hosts),
        "untouched_hosts": untouched_hosts,
        "discovered_route_groups": sorted(discovered_groups),
        "probed_route_groups": sorted(probed_groups),
        "untouched_route_groups": untouched_groups,
        "shallow_route_groups": shallow_groups,
        "route_group_hits": dict(sorted(route_group_hits.items())),
        "graphql_ops": discovered_gql,
        "observed_graphql_ops": observed_graphql_ops,
        "untouched_graphql_ops": untouched_graphql_ops,
        "js_bundles": js_bundles,
        "inspected_js_bundles": sorted(inspected_js_bundles),
        "untouched_js_bundles": untouched_js_bundles,
        "configured_actors": sorted(configured_actors),
        "probed_actors": sorted(probed_actors),
        "probed_actors_by_group": {g: sorted(a) for g, a in sorted(probed_actors_by_group.items())},
        "untouched_actors": untouched_actors,
        "untouched_route_actors": untouched_route_actors,
        "unread": unread,
        "unread_total": unread_total,
    }


_PROVIDER_ERROR_MARKERS = (
    "unable to reach",
    "model_provider_unreachable",
    "eai_again",
    "api_error",
    "rate_limit",
    "rate limit",
    "overloaded",
    "bad gateway",
    "service unavailable",
    " 502",
    " 503",
    " 529",
    " 429",
)


def _is_provider_error_stop(transcript_path: str | Path | None) -> bool:
    """Return True when a Droid `Stop` hook fired on a provider outage / 0-assistant-turn failure,
    so we never burn Stop #1's single coverage advisory or prematurely stamp `scout_ended_at`."""
    if not transcript_path:
        return False
    p = Path(str(transcript_path))
    if not p.is_file():
        return False
    has_assistant = False
    last_msg_role = ""
    last_msg_text = ""
    try:
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("type") != "message":
                    continue
                msg = rec.get("message")
                if not isinstance(msg, dict):
                    continue
                role = str(msg.get("role") or "")
                content = msg.get("content")
                if role == "assistant":
                    has_assistant = True
                if role in ("user", "assistant"):
                    # Ignore synthetic empty user records emitted by Stop hooks themselves.
                    text_parts: list[str] = []
                    if isinstance(content, str):
                        text_parts.append(content)
                    elif isinstance(content, list):
                        for blk in content:
                            if isinstance(blk, dict) and blk.get("type") == "text":
                                text_parts.append(str(blk.get("text") or ""))
                    joined = " ".join(text_parts).strip()
                    if joined or role == "assistant":
                        last_msg_role = role
                        last_msg_text = joined
    except OSError:
        return False
    if not has_assistant:
        return True
    if last_msg_role == "user":
        low = last_msg_text.lower()
        if any(m in low for m in _PROVIDER_ERROR_MARKERS):
            return True
    return False


def is_gateway_socket_alive(socket_path: Path, *, timeout_s: float = 0.25) -> bool:
    """Return True iff the local Hackbot gateway Unix socket accepts a connection."""
    import socket

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    try:
        sock.connect(str(socket_path))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def evaluate_web_coverage(
    cfg: "HackbotConfig",
    store: "HuntStore",
    target_id: str,
    *,
    role: str | None = None,
    run_id: str | None = None,
    transcript_path: str | Path | None = None,
    socket_path: Path | None = None,
) -> dict[str, Any]:
    """Budget-aware, progress-gated coverage state machine for live web hunters."""
    if socket_path is not None and not is_gateway_socket_alive(socket_path):
        return {
            "ok": True,
            "block": False,
            "advisory": False,
            "skipped_gateway_down": True,
            "unread": [],
            "open_todos": [],
            "unreviewed_alerts": [],
        }
    if _is_provider_error_stop(transcript_path):
        return {
            "ok": True,
            "block": False,
            "advisory": False,
            "skipped_provider_error": True,
            "unread": [],
            "open_todos": [],
            "unreviewed_alerts": [],
        }

    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    target_status = str(t["status"] or "").strip().lower()
    if target_status in _FAIL_OPEN_TARGET_STATUSES:
        return {
            "ok": True,
            "block": False,
            "advisory": False,
            "skipped_target_status": target_status,
            "unread": [],
            "open_todos": [],
            "unreviewed_alerts": [],
        }

    active_run = _resolve_active_run(store, target_id, role=role, run_id=run_id)
    effective_run_id = run_id or (str(active_run["run_id"]) if active_run is not None else None)
    remaining_m = _remaining_hunt_minutes(cfg, store, target_id, role=role, run_id=effective_run_id)
    budget_allows_more_work = (remaining_m is None) or (remaining_m > EXIT_BUDGET_FLOOR_MINUTES)

    inv = inventory_web_surface(store, target_id)
    gaps_list = list(inv["unread"])
    shallow_groups = list(inv.get("shallow_route_groups") or []) if budget_allows_more_work else []
    open_todos = extract_open_todos(transcript_path)
    cands = store.list_candidates(target_id)
    cands_count = len(cands)
    approved_cands = sum(1 for c in cands if str(c["status"]) == "reported")
    has_probing = bool(inv["probed_route_groups"] or inv["probed_hosts"])
    shared = Path(str(t["shared_folder"])) if t["shared_folder"] else None
    has_parked_prims = bool(
        shared is not None
        and (shared / "primitives.md").is_file()
        and any(
            not ln.lstrip().startswith("#") and "VERIFIED(" in ln
            for ln in (shared / "primitives.md").read_text(encoding="utf-8", errors="replace").splitlines()
        )
    )
    if not has_parked_prims:
        prim_fact = store.conn.execute(
            "SELECT 1 FROM facts WHERE program_id = ? AND (target_id IS NULL OR target_id = ?) "
            "AND fact_kind = 'primitive' AND superseded_by IS NULL LIMIT 1",
            (str(t["program_id"]), target_id),
        ).fetchone()
        has_parked_prims = prim_fact is not None
    unfiled_advisory = cands_count == 0 and (has_probing or has_parked_prims)
    unchained_prim_advisory = has_parked_prims and approved_cands == 0 and cands_count > 0
    from hackbot.surfaces.web import ops as web_ops

    inspected = web_ops.load_inspected_flows(cfg.var_dir, target_id)
    unreviewed_alerts = web_ops.find_unreviewed_proxy_alerts(
        store, target_id, seen_flow_ids=inspected, require_strong_delta=True, limit=5
    )

    sp = state_path(cfg.var_dir, target_id, run_id=effective_run_id)
    st = _load_state(sp)
    stops = int(st.get("stops", 0)) + 1
    snapshot = _progress_snapshot(
        store,
        target_id,
        program_id=str(t["program_id"]),
        inspected_flows_count=len(inspected),
        candidates_count=cands_count,
    )
    prev_snapshot = st.get("last_snapshot")
    if isinstance(prev_snapshot, dict):
        progress_deltas = {
            k: snapshot[k] - int(prev_snapshot.get(k, 0))
            for k in ("observations", "inspected_flows", "candidates", "facts")
        }
        made_progress = any(delta > 0 for delta in progress_deltas.values())
        zero_progress_stops = 0 if made_progress else int(st.get("zero_progress_stops", 0)) + 1
    else:
        progress_deltas = {k: 0 for k in ("observations", "inspected_flows", "candidates", "facts")}
        made_progress = False
        zero_progress_stops = 0

    st["stops"] = stops
    st["run_id"] = effective_run_id
    st["zero_progress_stops"] = zero_progress_stops
    st["last_snapshot"] = snapshot
    st["last_deltas"] = progress_deltas
    _save_state(sp, st)

    has_actionable_gaps = bool(
        gaps_list
        or shallow_groups
        or unfiled_advisory
        or unchained_prim_advisory
        or open_todos
        or unreviewed_alerts
    )

    if not has_actionable_gaps:
        _record_role_coverage_gaps(
            store,
            target_id,
            role,
            {
                "unread": [],
                "shallow_route_groups": [],
                "open_todos": [],
                "unreviewed_alerts": [],
                "reasons": "",
            },
        )
        return {
            "ok": True,
            "block": False,
            "advisory": False,
            "stop_count": stops,
            "zero_progress_stops": zero_progress_stops,
            "remaining_minutes": remaining_m,
            "exit_reason": "gaps_cleared",
            "unread": [],
            "shallow_route_groups": [],
            "open_todos": [],
            "unreviewed_alerts": [],
            "inventory": inv,
        }

    if budget_allows_more_work and zero_progress_stops < MAX_ZERO_PROGRESS_STOPS:
        parts: list[str] = []
        if unreviewed_alerts:
            previews: list[str] = []
            for al in unreviewed_alerts[:3]:
                bits: list[str] = []
                if al.get("signals"):
                    bits.append("signals=" + ",".join(al["signals"][:2]))
                if al.get("new_links"):
                    bits.append("new_links=" + ",".join(al["new_links"][:3]))
                if al.get("new_lines"):
                    bits.append("new_lines=" + " | ".join(al["new_lines"][:2]))
                previews.append(f"{al['flow_id']} ({al['method']} {al['path']}: {'; '.join(bits)[:160]})")
            parts.append(
                f"{len(unreviewed_alerts)} unreviewed high-signal / response-delta flow(s) — "
                f"inspect via `hb obs get` before stopping: " + "; ".join(previews)
            )
        if inv["untouched_hosts"]:
            parts.append(f"untouched hosts ({len(inv['untouched_hosts'])}): {', '.join(inv['untouched_hosts'][:10])}")
        if inv["untouched_route_groups"]:
            parts.append(
                f"untouched API route groups ({len(inv['untouched_route_groups'])}): "
                f"{', '.join(inv['untouched_route_groups'][:12])}"
            )
        if shallow_groups:
            parts.append(
                f"lightly probed API route groups (<{MIN_ROUTE_GROUP_PROBES} hits, {len(shallow_groups)}): "
                f"{', '.join(shallow_groups[:12])}"
            )
        if inv["untouched_route_actors"]:
            parts.append(f"untested route/actor pairs ({len(inv['untouched_route_actors'])}): {', '.join(inv['untouched_route_actors'][:12])}")
        if inv["untouched_graphql_ops"]:
            parts.append(f"untested GraphQL ops ({len(inv['untouched_graphql_ops'])}): {', '.join(inv['untouched_graphql_ops'][:12])}")
        if inv["untouched_js_bundles"]:
            parts.append(f"uninspected JS bundles ({len(inv['untouched_js_bundles'])}): {', '.join(inv['untouched_js_bundles'][:12])}")
        if inv["untouched_actors"]:
            parts.append(f"untested actor profiles: {', '.join(inv['untouched_actors'])}")
        if unfiled_advisory:
            parts.append(
                "0 candidates filed despite active probing — if you proved any vulnerability, "
                "file it immediately via `hb candidate add` + `hb verdict` (or park verified sub-bar primitives in `<shared>/primitives.md`)"
            )
        elif unchained_prim_advisory:
            parts.append(
                "recorded primitive(s) remain unchained with 0 approved reports — revisit parked primitives "
                "and cross-tenant / secondary-actor seams before ending the hunt"
            )
        reveal_clock = remaining_m is not None and remaining_m <= LOW_BUDGET_REVEAL_MINUTES
        if open_todos:
            todo_preview = "; ".join(f"[{td['status']}] {td['content']}" for td in open_todos[:3])
            budget_note = f" (~{remaining_m:.0f}m remaining in hunt budget)" if (reveal_clock and remaining_m >= 2.0) else ""
            parts.append(
                f"{len(open_todos)} open todo(s){budget_note}: {todo_preview} — "
                "keep probing or explicitly complete/cancel open todos with the verified blocker"
            )
        budget_hdr = (
            f"stop #{stops}, ~{remaining_m:.0f}m remaining"
            if reveal_clock
            else f"stop #{stops}, budget not low — do not wrap up early"
        )
        reason = (
            f"Web coverage gate ({budget_hdr}): "
            + "; ".join(parts)
            + ". Probe the high-value untouched or lightly probed areas, inspect unreviewed flows, file any proved findings, or record proved gates via `hb fact add gate \"<gate>\" --flow <flow_id>` before stopping again."
        )
        return {
            "ok": True,
            "block": True,
            "advisory": True,
            "stop_count": stops,
            "zero_progress_stops": zero_progress_stops,
            "remaining_minutes": remaining_m,
            "progress_deltas": progress_deltas,
            "reason": reason,
            "unread": gaps_list,
            "shallow_route_groups": shallow_groups,
            "open_todos": open_todos,
            "unreviewed_alerts": unreviewed_alerts,
            "inventory": inv,
        }

    exit_reason = "budget_floor" if not budget_allows_more_work else "zero_progress_cap"
    exit_note = (
        f"Allowed exit at budget floor ({remaining_m:.1f}m <= {EXIT_BUDGET_FLOOR_MINUTES:.0f}m)"
        if exit_reason == "budget_floor" and remaining_m is not None
        else f"Allowed exit after {zero_progress_stops} consecutive zero-progress stop(s)"
    )
    _record_role_coverage_gaps(
        store,
        target_id,
        role,
        {
            "unread": gaps_list,
            "shallow_route_groups": shallow_groups,
            "open_todos": open_todos,
            "unreviewed_alerts": [a["flow_id"] for a in unreviewed_alerts],
            "reasons": exit_note,
        },
    )
    return {
        "ok": True,
        "block": False,
        "advisory": False,
        "stop_count": stops,
        "zero_progress_stops": zero_progress_stops,
        "remaining_minutes": remaining_m,
        "progress_deltas": progress_deltas,
        "exit_reason": exit_reason,
        "unread": gaps_list,
        "shallow_route_groups": shallow_groups,
        "open_todos": open_todos,
        "unreviewed_alerts": unreviewed_alerts,
        "inventory": inv,
    }


PRIMARY_WEB_COVERAGE_ROLES = frozenset({"web_deep", "default"})


def _record_role_coverage_gaps(
    store: HuntStore,
    target_id: str,
    role: str | None,
    entry: dict[str, Any],
) -> None:
    """Persist per-role web coverage gaps without clobbering sibling roles.

    Only stamps target-level ``scout_ended_at`` when the primary web role (``web_deep`` or
    unspecified ``default``) finishes; secondary roles store their stop record under
    ``by_role[<role>]`` while keeping top-level HQ fields readable.
    """
    role_key = (role or "").strip() or "default"
    t = store.get_target(target_id)
    existing = safe_json_loads(t["coverage_gaps_json"], {}) if (t is not None and t["coverage_gaps_json"]) else {}
    by_role: dict[str, Any] = {}
    if isinstance(existing, dict):
        prev_by_role = existing.get("by_role")
        if isinstance(prev_by_role, dict):
            by_role = dict(prev_by_role)
        elif any(k in existing for k in ("unread", "open_todos", "reasons")):
            by_role["default"] = {
                "unread": list(existing.get("unread") or []),
                "open_todos": list(existing.get("open_todos") or []),
                "unreviewed_alerts": list(existing.get("unreviewed_alerts") or []),
                "reasons": str(existing.get("reasons") or ""),
            }
    by_role[role_key] = dict(entry)

    # Top-level summary fields keep runtime/hq.py readable: prefer the primary role when present,
    # otherwise surface the recording role's summary.
    primary = by_role.get("web_deep") or by_role.get("default") or entry
    payload = {
        "by_role": by_role,
        "unread": list(primary.get("unread") or []),
        "shallow_route_groups": list(primary.get("shallow_route_groups") or []),
        "open_todos": list(primary.get("open_todos") or []),
        "unreviewed_alerts": list(primary.get("unreviewed_alerts") or []),
        "reasons": str(primary.get("reasons") or ""),
    }
    store.set_scout_ended(target_id, payload, mark_ended=_should_stamp_scout_ended(store, target_id, role))
