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

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from hackbot.core.util import canonical_path_shape, safe_json_loads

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

    probed_hosts: set[str] = set()
    probed_groups: set[str] = set()
    probed_actors: set[str] = set()
    for obs in store.list_observations(target_id, limit=2000):
        host = str(obs["host"] or "").lower()
        actor = str(obs["actor_profile"] or "").lower()
        path = str(obs["path_shape"] or "")
        if host:
            discovered_hosts.add(host)
            if actor != "recon":
                probed_hosts.add(host)
        if _is_meaningful_route(path):
            grp = _route_group(path)
            discovered_groups.add(grp)
            if actor != "recon":
                probed_groups.add(grp)
        if actor and actor != "recon":
            probed_actors.add(actor)

    configured_actors: set[str] = set()
    for row in store.conn.execute("SELECT actor_profile FROM sessions WHERE target_id=?", (target_id,)).fetchall():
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


def evaluate_web_coverage(
    cfg: "HackbotConfig", store: "HuntStore", target_id: str, *, role: str | None = None
) -> dict[str, Any]:
    """Soft coverage gate: at most one advisory stop when gaps or unfiled findings exist; second stop lets hunting finish."""
    inv = inventory_web_surface(store, target_id)
    sp = state_path(cfg.var_dir, target_id, role=role)
    st = _load_state(sp)
    stops = int(st.get("stops", 0)) + 1
    st["stops"] = stops
    _save_state(sp, st)

    gaps_list = list(inv["unread"])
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
    if not has_parked_prims:
        has_ag_prims = store.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ag_primitives'"
        ).fetchone()
        if has_ag_prims is not None:
            ag_prim = store.conn.execute(
                "SELECT 1 FROM ag_primitives WHERE target_id = ? LIMIT 1", (target_id,)
            ).fetchone()
            has_parked_prims = ag_prim is not None
    unfiled_advisory = cands_count == 0 and (has_probing or has_parked_prims)
    unchained_prim_advisory = has_parked_prims and approved_cands == 0 and cands_count > 0

    if not gaps_list and not unfiled_advisory and not unchained_prim_advisory:
        store.set_scout_ended(target_id, {"unread": [], "reasons": ""})
        return {"ok": True, "block": False, "advisory": False, "unread": [], "inventory": inv}

    if stops == 1:
        parts: list[str] = []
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
        reason = (
            "Soft web coverage advisory (first stop): "
            + "; ".join(parts)
            + ". Probe the high-value untouched areas, file any proved findings, or record why areas are gated in unknowns[] before stopping again."
        )
        return {
            "ok": True,
            "block": True,
            "advisory": True,
            "stop_count": stops,
            "reason": reason,
            "unread": gaps_list,
            "inventory": inv,
        }

    # Second stop: allow ending and log remaining gaps for HQ visibility.
    store.set_scout_ended(
        target_id,
        {"unread": gaps_list, "reasons": "Logged on second stop (soft web surface coverage)"},
    )
    return {
        "ok": True,
        "block": False,
        "advisory": False,
        "stop_count": stops,
        "unread": gaps_list,
        "inventory": inv,
    }
