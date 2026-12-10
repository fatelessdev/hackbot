"""Soft Web Surface Coverage Hook (`surfaces/web/coverage.py`, implementation.md §3.6).

Replaces git-file line coverage for `surface_type == "web"`:
- Inventories discovered in-scope hosts, normalized API route groups (filtering static assets,
  analytics, and healthchecks), GraphQL ops, JS bundles (`shared/js/`), and active auth roles.
- On the Lead's first stop with untouched hosts/route groups/roles, returns a single soft advisory
  (`block=True, advisory=True`).
- On the second stop (or zero gaps), lets the run end (`block=False`) and records remaining gaps
  into `targets.coverage_gaps_json` for Hackbot HQ.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from hackbot.core.util import canonical_path_shape, parse_iso_ts, safe_json_loads

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_STATIC_SUFFIXES = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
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
_CORE_ACTORS = ("unauth", "user_a", "user_b")


def state_path(var_dir: Path, target_id: str, *, role: str | None = None) -> Path:
    if role:
        safe_role = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(role).strip())
        return Path(var_dir) / f"web-coverage-{target_id}-{safe_role}.json"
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


def _route_group(path: str) -> str:
    """Group `/api/v1/orders/{id}/items` -> `/api/v1/orders` for readable coverage summaries."""
    parts = [seg for seg in canonical_path_shape(path).strip("/").split("/") if seg]
    if not parts:
        return "/"
    keep: list[str] = []
    for seg in parts:
        if seg.startswith("{") and seg.endswith("}"):
            break
        keep.append(seg)
        if len(keep) >= 3:
            break
    return "/" + "/".join(keep) if keep else "/"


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


def _remaining_hunt_minutes(
    cfg: "HackbotConfig", store: "HuntStore", target_id: str, *, role: str | None = None
) -> float | None:
    """Return remaining hunt budget in minutes if a live budget is active, else None."""
    from hackbot.core.util import compute_run_budget

    run = store.live_run(target_id, role) if role else None
    if run is None:
        runs = store.list_runs(target_id=target_id)
        if role:
            runs = [r for r in runs if str(r["role"]) == role]
        run = runs[-1] if runs else None
    if run is None or not run["started_at"]:
        return None
    budget = compute_run_budget(cfg, str(run["started_at"]))
    return float(budget["remaining_m"]) if budget is not None else None


def inventory_web_surface(store: "HuntStore", target_id: str) -> dict[str, Any]:
    """Build discovered vs. probed inventory of hosts, API route groups, GraphQL ops, JS bundles, and auth roles."""
    t = store.get_target(target_id)
    if t is None:
        raise KeyError(f"target {target_id} not found")
    p = store.get_program(str(t["program_id"]))
    handle = str(p["handle"]) if p else target_id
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
    for h in store.read_twin_sidecar(handle, "hosts"):
        h_clean = str(h).strip().lower()
        if h_clean and "*" not in h_clean:
            discovered_hosts.add(h_clean)

    discovered_groups: set[str] = set()
    for r in store.read_twin_sidecar(handle, "routes"):
        if _is_meaningful_route(r):
            discovered_groups.add(_route_group(r))

    discovered_gql = sorted(set(store.read_twin_sidecar(handle, "graphql_ops")))

    spa_catchall_hashes = {
        str(r["body_hash"])
        for r in store.conn.execute(
            """
            SELECT body_hash FROM observations
            WHERE target_id = ? AND status BETWEEN 200 AND 299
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

    probed_hosts: set[str] = set()
    probed_groups: set[str] = set()
    probed_actors: set[str] = set()
    for obs in store.conn.execute(
        "SELECT DISTINCT host, actor_profile, path_shape, content_type, body_hash FROM observations WHERE target_id=?",
        (target_id,),
    ).fetchall():
        host = str(obs["host"] or "").lower()
        actor = str(obs["actor_profile"] or "").lower()
        path = str(obs["path_shape"] or "")
        ct = str(obs["content_type"] or "").lower()
        bhash = str(obs["body_hash"] or "")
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
        if actor and actor != "recon":
            probed_actors.add(actor)

    # Exclude SPA catch-all HTML shells and standard frontend nav/auth shell routes (`/app`, `/login`, `/signup`)
    # from untouched API route groups so Stop #1 never wastes a turn chasing HTML shells.
    shell_groups = (spa_catchall_groups - non_html_groups) | {
        g for g in discovered_groups if _SPA_UI_SHELL_GROUP_RE.match(g) and g not in non_html_groups
    }
    discovered_groups -= shell_groups
    probed_groups -= shell_groups

    configured_actors: set[str] = set()
    for row in store.conn.execute(
        "SELECT actor_profile FROM sessions WHERE target_id=? AND LOWER(actor_profile) NOT LIKE 'auth_%'",
        (target_id,),
    ).fetchall():
        configured_actors.add(str(row["actor_profile"]).lower())
    expected_actors = configured_actors | ({"unauth"} if probed_hosts else set())

    js_bundles: list[str] = []
    if shared and (shared / "js").is_dir():
        js_bundles = sorted(f.name for f in (shared / "js").glob("*.js"))[:50]

    untouched_hosts = sorted(discovered_hosts - probed_hosts)
    untouched_groups = sorted(discovered_groups - probed_groups)
    untouched_actors = sorted(expected_actors - probed_actors)

    unread: list[str] = []
    unread.extend(f"host:{h}" for h in untouched_hosts)
    unread.extend(f"route:{g}" for g in untouched_groups[:25])
    unread.extend(f"actor:{a}" for a in untouched_actors)

    return {
        "discovered_hosts": sorted(discovered_hosts),
        "probed_hosts": sorted(probed_hosts),
        "untouched_hosts": untouched_hosts,
        "discovered_route_groups": sorted(discovered_groups),
        "probed_route_groups": sorted(probed_groups),
        "untouched_route_groups": untouched_groups,
        "graphql_ops": discovered_gql,
        "js_bundles": js_bundles,
        "configured_actors": sorted(configured_actors),
        "probed_actors": sorted(probed_actors),
        "untouched_actors": untouched_actors,
        "unread": unread,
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
    transcript_path: str | Path | None = None,
    socket_path: Path | None = None,
) -> dict[str, Any]:
    """Soft coverage gate: at most one advisory stop when gaps, unfiled findings, or open todos exist; second stop lets hunting finish."""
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
    inv = inventory_web_surface(store, target_id)
    sp = state_path(cfg.var_dir, target_id, role=role)
    st = _load_state(sp)
    stops = int(st.get("stops", 0)) + 1
    st["stops"] = stops
    _save_state(sp, st)

    gaps_list = list(inv["unread"])
    open_todos = extract_open_todos(transcript_path)
    cands = store.list_candidates(target_id)
    cands_count = len(cands)
    approved_cands = sum(1 for c in cands if str(c["status"]) == "reported")
    has_probing = bool(inv["probed_route_groups"] or inv["probed_hosts"])
    t = store.get_target(target_id)
    shared = Path(str(t["shared_folder"])) if (t is not None and t["shared_folder"]) else None
    has_parked_prims = bool(
        shared is not None
        and (shared / "primitives.md").is_file()
        and any(
            not ln.lstrip().startswith("#") and "VERIFIED(" in ln
            for ln in (shared / "primitives.md").read_text(encoding="utf-8", errors="replace").splitlines()
        )
    )
    if not has_parked_prims and t is not None:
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

    if not gaps_list and not unfiled_advisory and not unchained_prim_advisory and not open_todos and not unreviewed_alerts:
        _record_role_coverage_gaps(
            store,
            target_id,
            role,
            {"unread": [], "open_todos": [], "unreviewed_alerts": [], "reasons": ""},
        )
        return {
            "ok": True,
            "block": False,
            "advisory": False,
            "unread": [],
            "open_todos": [],
            "unreviewed_alerts": [],
            "inventory": inv,
        }

    if stops == 1:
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
            parts.append(f"untouched API route groups ({len(inv['untouched_route_groups'])}): {', '.join(inv['untouched_route_groups'][:12])}")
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
        if open_todos:
            todo_preview = "; ".join(f"[{td['status']}] {td['content']}" for td in open_todos[:3])
            rem_m = _remaining_hunt_minutes(cfg, store, target_id, role=role)
            budget_note = f" (~{rem_m:.0f}m remaining in hunt budget)" if rem_m is not None and rem_m >= 2.0 else ""
            parts.append(
                f"{len(open_todos)} open todo(s){budget_note}: {todo_preview} — "
                "keep probing or explicitly complete/cancel open todos with the verified blocker"
            )
        reason = (
            "Soft web coverage advisory (first stop): "
            + "; ".join(parts)
            + ". Probe the high-value untouched areas, inspect unreviewed flows, file any proved findings, or record why areas are gated via `hb fact add unknown \"<gate>\"` before stopping again."
        )
        return {
            "ok": True,
            "block": True,
            "advisory": True,
            "stop_count": stops,
            "reason": reason,
            "unread": gaps_list,
            "open_todos": open_todos,
            "unreviewed_alerts": unreviewed_alerts,
            "inventory": inv,
        }

    # Second stop: allow ending and log remaining gaps + open todos for HQ visibility.
    _record_role_coverage_gaps(
        store,
        target_id,
        role,
        {
            "unread": gaps_list,
            "open_todos": open_todos,
            "unreviewed_alerts": [a["flow_id"] for a in unreviewed_alerts],
            "reasons": "Logged on second stop (soft web surface coverage)",
        },
    )
    return {
        "ok": True,
        "block": False,
        "advisory": False,
        "stop_count": stops,
        "unread": gaps_list,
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
        "open_todos": list(primary.get("open_todos") or []),
        "unreviewed_alerts": list(primary.get("unreviewed_alerts") or []),
        "reasons": str(primary.get("reasons") or ""),
    }
    store.set_scout_ended(target_id, payload, mark_ended=(role_key in PRIMARY_WEB_COVERAGE_ROLES))
