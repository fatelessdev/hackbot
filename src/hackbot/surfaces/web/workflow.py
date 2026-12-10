"""Add-On A: Automatic Workflow State-Machine Breaker (`surfaces/web/workflow.py`, T4.3).

0 LLM tokens — pure host gateway logic:
1. Passive Workflow Stitching: detects `auto_id` chaining across sequential 2xx state-changing
   requests (`POST`/`PUT`/`PATCH`/`DELETE`/GraphQL mutations) for `(target_id, actor)` and
   persists multi-step workflows (`Step 1 -> Step 2 -> Step 3`) into SQLite `workflows`.
2. 4 Deterministic Mutations (`hb sweep workflow <wf_id>`):
   - `step_skip`: Step 1 -> omit Step 2 -> Step 3 directly + read-back verification.
   - `out_of_order`: Step 1 -> replay Step 2 twice (idempotency / double-credit check).
   - `replay_after_revoke`: Step 1 -> replay Step 2/3 under revoked/downgraded actor (`unauth` or supplied).
   - `mid_flow_actor_swap`: `user_a` runs Step 1 -> `user_b` submits Step 2/3 with Step 1's ID + read-back.
3. Filters `EMPTY_200_NOOP` and checks read-back state transition before emitting `WORKFLOW_BROKEN:<mutation_type>`.
"""

from __future__ import annotations

from collections import OrderedDict
import gzip
import json
from pathlib import Path
import threading
from typing import Any, Callable
from urllib.parse import urlparse
from weakref import WeakKeyDictionary

from hackbot.core.models import Fact
from hackbot.core.redact import CREDENTIAL_HEADERS
from hackbot.core.store import HuntStore
from hackbot.core.util import canonical_path_shape, new_ulid, safe_json_loads, utc_now_iso
from hackbot.surfaces.web.ops import diff_flows, has_genuine_state_change, is_silent_noop
from hackbot.surfaces.web.scope import DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS
from hackbot.surfaces.web.sweep import receipt_body

CallerFn = Callable[[str, str, str, Any], dict[str, Any]]
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_TRIVIAL_ID_VALUES = frozenset({"0", "1", "true", "false", "null", "none", "ok", "yes", "no"})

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
    if entry is not None:  # actor Cookie/Authorization never reach the step cache or workflows.steps_json
        hdrs = entry.get("request_headers") or {}
        entry = {**entry, "request_headers": {k: v for k, v in hdrs.items() if str(k).lower() not in CREDENTIAL_HEADERS}}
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
    path = (urlparse(url).path or "/").lower()
    for pat in DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS:
        prefix = pat.rstrip("*").lower()
        if path.startswith(prefix):
            return True
    return False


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
            # GraphQL read query over POST is not a state mutation
            return False
        return True
    return False


def _meaningful_ids(auto_ids: list[dict[str, Any]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in auto_ids or []:
        val = str(item.get("value") or "").strip()
        if len(val) < 2 or val.lower() in _TRIVIAL_ID_VALUES or val in seen:
            continue
        seen.add(val)
        out.append({"field": str(item.get("field") or "id"), "value": val})
    return out


def _references_id(id_val: str, url: str, body: str | None, headers: dict[str, Any]) -> bool:
    if not id_val:
        return False
    if id_val in url:
        return True
    if body and id_val in body:
        return True
    for v in (headers or {}).values():
        if id_val in str(v):
            return True
    return False


def _substitute_id(text: str | None, old_id: str, new_id: str) -> str | None:
    if text is None or not old_id or not new_id:
        return text
    return text.replace(old_id, new_id)


def _derive_readback_url(step1_url: str, step_last_url: str, resource_id: str) -> str | None:
    """Infer a safe GET read-back endpoint for `resource_id` from Step 1 / Step N URLs."""
    if not resource_id:
        return None
    p_last = urlparse(step_last_url)
    segs = [s for s in p_last.path.split("/") if s]
    if resource_id in segs:
        idx = segs.index(resource_id)
        base_path = "/" + "/".join(segs[: idx + 1])
        return f"{p_last.scheme}://{p_last.netloc}{base_path}"
    p1 = urlparse(step1_url)
    base = p1.path.rstrip("/")
    return f"{p1.scheme}://{p1.netloc}{base}/{resource_id}"


def stitch_from_observations(store: HuntStore, target_id: str, actor: str, *, window: int = 25) -> list[str]:
    """Passively inspect recent 2xx state-changing observations for `(target_id, actor)` and
    stitch any ID-chained multi-step sequence (`len >= 2`) into SQLite `workflows`."""
    if window <= 0:
        return []
    rows = store.conn.execute(
        """
        SELECT flow_id, host, method, path_shape, status, flow_file_ref, entities_json
        FROM observations INDEXED BY idx_obs_mutation_2xx
        WHERE target_id=? AND actor_profile=? AND status >= 200 AND status < 300
          AND method IN ('POST', 'PUT', 'PATCH', 'DELETE')
        ORDER BY ts DESC, rowid DESC
        LIMIT ?
        """,
        (target_id, actor, int(window)),
    ).fetchall()
    recent = list(reversed(rows))
    cache_cap = max(int(window) * 2, _STEP_CACHE_MIN_ENTRIES)
    candidates: list[dict[str, Any]] = []
    for r in recent:
        flow_id = str(r["flow_id"])
        method = str(r["method"]).upper()
        hit, cached = _cache_get(store, target_id, actor, flow_id)
        if not hit:
            raw = _load_flow_raw(r["flow_file_ref"])
            url = str(raw.get("url") or f"https://{r['host']}{r['path_shape']}")
            req_body = raw.get("request_body")
            req_headers = raw.get("request_headers") or {}
            if _is_self_lockout_url(url) or not _is_state_changing(method, req_body if isinstance(req_body, str) else None):
                _cache_put(store, target_id, actor, flow_id, None, max_entries=cache_cap)
                continue
            ent = safe_json_loads(r["entities_json"], {})
            auto_ids = _meaningful_ids(ent.get("auto_ids") if isinstance(ent, dict) else [])
            cached = {
                "url": url,
                "path_shape": str(r["path_shape"]),
                "request_body": req_body,
                "request_headers": dict(req_headers) if isinstance(req_headers, dict) else {},
                "produced_ids": auto_ids,
            }
            _cache_put(store, target_id, actor, flow_id, cached, max_entries=cache_cap)
        if cached is None:
            continue
        produced_ids = cached["produced_ids"]
        if produced_ids is None:
            ent = safe_json_loads(r["entities_json"], {})
            produced_ids = _meaningful_ids(ent.get("auto_ids") if isinstance(ent, dict) else [])
        candidates.append(
            {
                "flow_id": flow_id,
                "method": method,
                "url": cached["url"],
                "path_shape": cached.get("path_shape") or str(r["path_shape"]),
                "request_body": cached["request_body"],
                "request_headers": cached["request_headers"],
                "status": int(r["status"]),
                "produced_ids": produced_ids,
            }
        )

    # Group chained steps by shared seed ID produced by Step 1
    chains: dict[str, list[dict[str, Any]]] = {}
    for step in candidates:
        matched_seed: str | None = None
        for seed_id, chain in chains.items():
            # Match if this step consumes the chain's seed ID or any ID produced by an earlier step in the chain
            chain_ids = [seed_id] + [p["value"] for st in chain for p in st.get("produced_ids") or []]
            consumed = [cid for cid in chain_ids if _references_id(cid, step["url"], step["request_body"], step["request_headers"])]
            if consumed:
                # Avoid appending exact duplicate flow_id
                if any(st["flow_id"] == step["flow_id"] for st in chain):
                    matched_seed = seed_id
                    break
                step_copy = {**step, "consumed_ids": consumed}
                chain.append(step_copy)
                matched_seed = seed_id
                break
        if matched_seed is None and step["produced_ids"]:
            seed_val = step["produced_ids"][0]["value"]
            chains[seed_val] = [{**step, "consumed_ids": []}]

    saved_ids: list[str] = []
    existing_by_name: dict[str, str] = {}
    existing_by_seed: dict[str, str] = {}
    for w in store.list_workflows(target_id):
        wid_old = str(w["workflow_id"])
        existing_by_name[str(w["name"])] = wid_old
        old_steps = safe_json_loads(w["steps_json"], [])
        if isinstance(old_steps, list) and old_steps:
            old_seed = str(old_steps[0].get("seed_id") or "")
            old_f1 = str(old_steps[0].get("flow_id") or "")
            if old_seed:
                existing_by_seed[old_seed] = wid_old
            if old_f1:
                existing_by_seed[old_f1] = wid_old
    for seed_val, steps in chains.items():
        if len(steps) < 2:
            continue
        # Stable workflow name from ordered path shapes so reruns & growing chains update in place
        name = " -> ".join(f"{s['method']} {s['path_shape']}" for s in steps[:5])[:120]
        indexed = [
            {
                "step": i + 1,
                "flow_id": s["flow_id"],
                "method": s["method"],
                "url": s["url"],
                "path_shape": s["path_shape"],
                "request_body": s["request_body"],
                "request_headers": s["request_headers"],
                "produced_ids": s["produced_ids"],
                "consumed_ids": s["consumed_ids"],
                "seed_id": seed_val,
            }
            for i, s in enumerate(steps)
        ]
        matched_wid = existing_by_seed.get(seed_val) or existing_by_seed.get(str(steps[0]["flow_id"])) or existing_by_name.get(name)
        wid = store.upsert_workflow(
            target_id=target_id,
            name=name,
            actor=actor,
            steps=indexed,
            status="detected",
            workflow_id=matched_wid,
        )
        saved_ids.append(wid)
    return saved_ids


def record_step_and_stitch(
    store: HuntStore,
    *,
    target_id: str,
    actor: str,
    method: str,
    status: int,
    url: str,
    request_body: str | None,
    flow_id: str | None = None,
    path_shape: str | None = None,
    request_headers: dict[str, Any] | None = None,
    auto_ids: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Passive hook invoked after a 2xx state-changing request lands in SQLite observations."""
    if not (200 <= status < 300):
        return []
    if _is_self_lockout_url(url) or not _is_state_changing(method, request_body):
        if flow_id:
            _cache_put(store, target_id, actor, flow_id, None)
        return []
    if flow_id:
        _cache_put(
            store,
            target_id,
            actor,
            flow_id,
            {
                "url": url,
                "path_shape": path_shape,
                "request_body": request_body,
                "request_headers": dict(request_headers) if isinstance(request_headers, dict) else {},
                "produced_ids": _meaningful_ids(auto_ids) if auto_ids is not None else None,
            },
        )
    return stitch_from_observations(store, target_id, actor)


def _is_genuine_transition(
    reply: dict[str, Any],
    method: str,
    *,
    readback_before: str | None = None,
    readback_after: str | None = None,
    readback_after_status: int | None = None,
    readback_content_type: str = "",
) -> bool:
    """Confirm a real 2xx state transition, filtering HTTP-200 silent no-ops and failing closed on 404 read-backs."""
    if reply.get("ok") is False and reply.get("flow_id") is None:
        return False
    status = int(reply.get("status", 0))
    if not (200 <= status < 300):
        return False
    signals = [str(s) for s in (reply.get("signals") or [])]
    if "EMPTY_200_NOOP" in signals:
        return False
    body = receipt_body(reply)
    if is_silent_noop(method, status, body):
        return False
    # Fail closed on unexpected 404 read-backs (except DELETE verbs, where 404 after prior 2xx confirms deletion).
    if readback_after_status == 404:
        return method.upper() == "DELETE" and readback_before is not None
    # If read-back before and after were both captured, require structural masked state change!
    if readback_before is not None and readback_after is not None:
        return has_genuine_state_change(readback_before, readback_after, content_type=readback_content_type)
    return True


def _mint_fresh_step1(step1: dict[str, Any], actor: str, caller: CallerFn) -> tuple[str | None, dict[str, Any]]:
    resp = caller(actor, str(step1["method"]), str(step1["url"]), step1.get("request_body"))
    auto_ids = _meaningful_ids(resp.get("auto_ids") or [])
    fresh_id = auto_ids[0]["value"] if auto_ids else None
    return fresh_id, resp


def _readback(url: str | None, actor: str, caller: CallerFn) -> tuple[str | None, str | None, int | None, dict[str, Any] | None]:
    if not url:
        return None, None, None, None
    resp = caller(actor, "GET", url, None)
    if resp.get("ok") is False and resp.get("flow_id") is None:
        return None, None, None, resp
    status = int(resp.get("status", 0))
    if 200 <= status < 300:
        body = receipt_body(resp)
        return body, resp.get("flow_id"), status, {**resp, "body": body}
    return None, resp.get("flow_id"), status, resp


def _compute_readback_diff(
    before_resp: dict[str, Any] | None,
    after_resp: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if before_resp is None or after_resp is None:
        return None
    return diff_flows(before_resp, after_resp)


def _replay_intermediate_steps(
    intermediate_steps: list[dict[str, Any]],
    seed_id: str,
    fresh_id: str,
    actor: str,
    caller: CallerFn,
) -> list[str]:
    """Replay `steps[1:-1]` as `actor` with `seed_id -> fresh_id` substituted before invoking the final step."""
    flow_ids: list[str] = []
    for mid in intermediate_steps:
        u_mid = _substitute_id(str(mid["url"]), seed_id, fresh_id) or str(mid["url"])
        b_mid = _substitute_id(mid.get("request_body"), seed_id, fresh_id)
        r_mid = caller(actor, str(mid["method"]), u_mid, b_mid)
        if r_mid.get("flow_id"):
            flow_ids.append(str(r_mid["flow_id"]))
    return flow_ids


class WorkflowBreaker:
    """Runs the 4 deterministic workflow state-machine mutations through the scoped gateway `caller`."""

    def __init__(self, store: HuntStore) -> None:
        self.store = store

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
        wf = self.store.get_workflow(workflow_id)
        if wf is None or str(wf["target_id"]) != target_id:
            return {"ok": False, "error": f"workflow {workflow_id!r} not found for target {target_id}"}
        steps = safe_json_loads(wf["steps_json"], [])
        if not isinstance(steps, list) or len(steps) < 2:
            return {"ok": False, "error": f"workflow {workflow_id!r} has fewer than 2 steps"}

        for st in steps:
            if _is_self_lockout_url(str(st.get("url") or "")):
                return {"ok": False, "error": "workflow touches a protected self-lockout path; refused"}

        step1 = steps[0]
        step_last = steps[-1]
        seed_id = str(step1.get("seed_id") or ((step1.get("produced_ids") or [{}])[0].get("value") or ""))
        if not seed_id:
            return {"ok": False, "error": "workflow Step 1 produced no chainable resource ID"}

        mutations: list[dict[str, Any]] = []
        broken_signals: list[str] = []

        def _rb_url(fid_val: str) -> str | None:
            if readback_url_template:
                return readback_url_template.replace("{id}", fid_val)
            return _derive_readback_url(str(step1["url"]), str(step_last["url"]), fid_val)

        # 1. Step-Skip (requires >= 3 steps): Step 1 -> omit Step 2..N-1 -> Step N directly + read-back
        if len(steps) >= 3:
            fresh_id, s1_resp = _mint_fresh_step1(step1, owner_actor, caller)
            if fresh_id:
                rb_url = _rb_url(fresh_id)
                rb_before, _, _, rb_before_resp = _readback(rb_url, owner_actor, caller)
                u_final = _substitute_id(str(step_last["url"]), seed_id, fresh_id) or str(step_last["url"])
                b_final = _substitute_id(step_last.get("request_body"), seed_id, fresh_id)
                s_final = caller(owner_actor, str(step_last["method"]), u_final, b_final)
                rb_after, rb_flow, rb_after_status, rb_after_resp = _readback(rb_url, owner_actor, caller)
                broken = _is_genuine_transition(
                    s_final,
                    str(step_last["method"]),
                    readback_before=rb_before,
                    readback_after=rb_after,
                    readback_after_status=rb_after_status,
                )
                sig = "WORKFLOW_BROKEN:step_skip" if broken else None
                if sig:
                    broken_signals.append(sig)
                mutations.append(
                    {
                        "mutation": "step_skip",
                        "broken": broken,
                        "signal": sig,
                        "status": s_final.get("status"),
                        "step1_flow_id": s1_resp.get("flow_id"),
                        "final_flow_id": s_final.get("flow_id"),
                        "readback_flow_id": rb_flow,
                        "readback_diff": _compute_readback_diff(rb_before_resp, rb_after_resp),
                    }
                )

        # 2. Out-of-Order / Replay-Twice: Step 1 -> fire Step 2 twice (double-apply / idempotency check)
        step2 = steps[1]
        fresh_id2, s1_resp2 = _mint_fresh_step1(step1, owner_actor, caller)
        if fresh_id2:
            u2 = _substitute_id(str(step2["url"]), seed_id, fresh_id2) or str(step2["url"])
            b2 = _substitute_id(step2.get("request_body"), seed_id, fresh_id2)
            rb_url2 = _rb_url(fresh_id2)
            r2_first = caller(owner_actor, str(step2["method"]), u2, b2)
            rb_mid, _, _, rb_mid_resp = _readback(rb_url2, owner_actor, caller)
            r2_second = caller(owner_actor, str(step2["method"]), u2, b2)
            rb_after2, rb_flow2, rb_after2_status, rb_after2_resp = _readback(rb_url2, owner_actor, caller)
            # Only broken if the SECOND replay ALSO succeeds AND mutates state (not an idempotent 200 or 409!)
            broken_ooo = (
                200 <= int(r2_first.get("status", 0)) < 300
                and _is_genuine_transition(
                    r2_second,
                    str(step2["method"]),
                    readback_before=rb_mid,
                    readback_after=rb_after2,
                    readback_after_status=rb_after2_status,
                )
                and (rb_mid is not None and rb_after2 is not None and has_genuine_state_change(rb_mid, rb_after2))
            )
            sig = "WORKFLOW_BROKEN:out_of_order" if broken_ooo else None
            if sig:
                broken_signals.append(sig)
            mutations.append(
                {
                    "mutation": "out_of_order",
                    "broken": broken_ooo,
                    "signal": sig,
                    "first_status": r2_first.get("status"),
                    "second_status": r2_second.get("status"),
                    "step1_flow_id": s1_resp2.get("flow_id"),
                    "second_flow_id": r2_second.get("flow_id"),
                    "readback_flow_id": rb_flow2,
                    "readback_diff": _compute_readback_diff(rb_mid_resp, rb_after2_resp),
                }
            )

        intermediate_steps = steps[1:-1]

        # 3. Replay-After-Revoke: Step 1..N-1 (owner) -> Step N under revoked/unauth actor
        fresh_id3, s1_resp3 = _mint_fresh_step1(step1, owner_actor, caller)
        if fresh_id3:
            _replay_intermediate_steps(intermediate_steps, seed_id, fresh_id3, owner_actor, caller)
            rb_url3 = _rb_url(fresh_id3)
            rb_before3, _, _, rb_before3_resp = _readback(rb_url3, owner_actor, caller)
            u_rev = _substitute_id(str(step_last["url"]), seed_id, fresh_id3) or str(step_last["url"])
            b_rev = _substitute_id(step_last.get("request_body"), seed_id, fresh_id3)
            s_rev = caller(revoked_actor, str(step_last["method"]), u_rev, b_rev)
            rb_after3, rb_flow3, rb_after3_status, rb_after3_resp = _readback(rb_url3, owner_actor, caller)
            broken_rev = _is_genuine_transition(
                s_rev,
                str(step_last["method"]),
                readback_before=rb_before3,
                readback_after=rb_after3,
                readback_after_status=rb_after3_status,
            )
            sig = "WORKFLOW_BROKEN:replay_after_revoke" if broken_rev else None
            if sig:
                broken_signals.append(sig)
            mutations.append(
                {
                    "mutation": "replay_after_revoke",
                    "broken": broken_rev,
                    "signal": sig,
                    "actor": revoked_actor,
                    "status": s_rev.get("status"),
                    "step1_flow_id": s1_resp3.get("flow_id"),
                    "replay_flow_id": s_rev.get("flow_id"),
                    "readback_flow_id": rb_flow3,
                    "readback_diff": _compute_readback_diff(rb_before3_resp, rb_after3_resp),
                }
            )

        # 4. Mid-Flow Actor Swap: owner_actor runs Step 1..N-1 -> probe_actor (user_b) submits Step N with owner's fresh ID
        fresh_id4, s1_resp4 = _mint_fresh_step1(step1, owner_actor, caller)
        if fresh_id4:
            _replay_intermediate_steps(intermediate_steps, seed_id, fresh_id4, owner_actor, caller)
            rb_url4 = _rb_url(fresh_id4)
            rb_before4, _, _, rb_before4_resp = _readback(rb_url4, owner_actor, caller)
            u_swap = _substitute_id(str(step_last["url"]), seed_id, fresh_id4) or str(step_last["url"])
            b_swap = _substitute_id(step_last.get("request_body"), seed_id, fresh_id4)
            s_swap = caller(probe_actor, str(step_last["method"]), u_swap, b_swap)
            rb_after4, rb_flow4, rb_after4_status, rb_after4_resp = _readback(rb_url4, owner_actor, caller)
            broken_swap = _is_genuine_transition(
                s_swap,
                str(step_last["method"]),
                readback_before=rb_before4,
                readback_after=rb_after4,
                readback_after_status=rb_after4_status,
            )
            sig = "WORKFLOW_BROKEN:mid_flow_actor_swap" if broken_swap else None
            if sig:
                broken_signals.append(sig)
            mutations.append(
                {
                    "mutation": "mid_flow_actor_swap",
                    "broken": broken_swap,
                    "signal": sig,
                    "owner": owner_actor,
                    "probe": probe_actor,
                    "status": s_swap.get("status"),
                    "step1_flow_id": s1_resp4.get("flow_id"),
                    "swap_flow_id": s_swap.get("flow_id"),
                    "readback_flow_id": rb_flow4,
                    "readback_diff": _compute_readback_diff(rb_before4_resp, rb_after4_resp),
                }
            )

        new_status = "broken" if broken_signals else "checked"
        self.store.upsert_workflow(
            target_id=target_id,
            name=str(wf["name"]),
            actor=str(wf["actor"]),
            steps=steps,
            status=new_status,
            workflow_id=workflow_id,
        )
        if broken_signals:
            t = self.store.get_target(target_id)
            if t is not None:
                self.store.insert_fact(
                    Fact(
                        fact_id=new_ulid("fact_"),
                        program_id=str(t["program_id"]),
                        target_id=target_id,
                        fact_kind="architecture",
                        summary=f"Workflow {workflow_id} ({wf['name']}) broken: {', '.join(broken_signals)}",
                        created_at=utc_now_iso(),
                    )
                )
            self.store.append_event("workflow_broken", {"target_id": target_id, "workflow_id": workflow_id, "signals": broken_signals})

        return {
            "ok": True,
            "workflow_id": workflow_id,
            "name": str(wf["name"]),
            "step_count": len(steps),
            "broken": bool(broken_signals),
            "signals": broken_signals,
            "mutations": mutations,
        }


def run_workflow_sweep(
    store: HuntStore,
    target_id: str,
    payload: dict[str, Any],
    caller: CallerFn,
) -> dict[str, Any]:
    """Gateway RPC entry point for `hb sweep workflow <wf_id>`."""
    owner = str(payload.get("actor_owner", "user_a"))
    probe = str(payload.get("actor_probe", "user_b"))
    revoked = str(payload.get("actor_revoked", "unauth"))
    wf_id = str(payload.get("workflow_id") or payload.get("url") or "").strip()
    if not wf_id or wf_id == "auto":
        stitched = stitch_from_observations(store, target_id, owner)
        if not stitched:
            wfs = store.list_workflows(target_id)
            if not wfs:
                return {"ok": False, "error": "no multi-step workflows stitched yet for this target"}
            wf_id = str(wfs[0]["workflow_id"])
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
