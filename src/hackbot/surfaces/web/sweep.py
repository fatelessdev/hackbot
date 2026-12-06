"""Deterministic multi-actor hb sweep (id-swap, authz-matrix, fk-graft, soft404, error-precedence) and batch replay."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from hackbot.core.store import HuntStore
from hackbot.core.util import sha256_text

HttpCallFn = Callable[[str, str, str, dict[str, Any] | None], dict[str, Any]]

# Fields whose values churn per-request (never a signal of a real authorization difference between actors).
_VOLATILE_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:ts|time|timestamp|datetime|date|created|createdat|updated|updatedat|modified|"
    r"expires?|exp|iat|nbf|nonce|csrf|xsrf|request_?id|req_?id|trace_?id|span_?id|correlation_?id|"
    r"etag|last_?modified|session_?id|sid|jti|seq|cursor|version|revision)(?:$|_)|^(?:now|today|server_?time)$"
)
# Deterministic bogus path tokens so soft404 calibration is reproducible (no live randomness).
_SOFT404_TOKENS = ("hb-nonexistent-9c3f1a", "hb-not-here-71d20e")


def receipt_body(reply: dict[str, Any]) -> str:
    """Read a response body from either a raw-body caller or a compact `<=1.5 KB` receipt.

    Compact gateway cards carry `preview`/`body_file`/`size_bytes` (not `body`), so sweeps that need the
    full body read `body_file` from disk; raw-body test callers that still pass `body` work unchanged.
    """
    if reply.get("body") is not None:
        return str(reply["body"])
    bf = reply.get("body_file")
    if bf:
        try:
            return Path(str(bf)).read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    return str(reply.get("preview") or "")


def _mask_volatile(node: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "<deep>"
    if isinstance(node, dict):
        return {k: ("<masked>" if isinstance(k, str) and _VOLATILE_KEY_RE.search(k) else _mask_volatile(v, depth + 1)) for k, v in node.items()}
    if isinstance(node, list):
        return [_mask_volatile(x, depth + 1) for x in node[:50]]
    return node


def body_signature(body: str) -> str:
    """Stable signature of a response body: masked-JSON for structured replies, whitespace-normalized for text."""
    s = (body or "").strip()
    if s[:1] in ("{", "["):
        try:
            return sha256_text(json.dumps(_mask_volatile(json.loads(s)), sort_keys=True, ensure_ascii=True))
        except (ValueError, TypeError):
            pass
    return sha256_text(" ".join(s.split()))


_NOOP_ZERO_KEYS = ("affected", "updated", "deleted", "modified", "count", "rowsAffected", "changed")


def is_silent_noop(method: str, status: int, body: str) -> bool:
    """A state-changing verb that returns HTTP 200 but changed nothing (silent BFLA/BOLA tell)."""
    if method.upper() not in ("POST", "PUT", "PATCH", "DELETE") or status != 200:
        return False
    s = (body or "").strip()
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
    return False


def graft_ids_into_body(base_body: Any, owner_objects: list[Any]) -> tuple[Any, list[dict[str, str]]]:
    """Graft an owner actor's foreign-key IDs into a request body so a probe actor's request targets owner objects."""
    obj: Any
    if isinstance(base_body, str):
        try:
            obj = json.loads(base_body)
        except ValueError:
            return base_body, []
    elif isinstance(base_body, dict):
        obj = json.loads(json.dumps(base_body))  # deep copy
    else:
        return base_body, []
    by_field: dict[str, str] = {str(o["field_name"]): str(o["value"]) for o in owner_objects}
    grafted: list[dict[str, str]] = []

    def _walk(node: Any, depth: int = 0) -> None:
        if depth > 6:
            return
        if isinstance(node, dict):
            for k in list(node.keys()):
                v = node[k]
                if isinstance(v, (dict, list)):
                    _walk(v, depth + 1)
                elif k in by_field and str(v) != by_field[k]:
                    grafted.append({"field": str(k), "from": str(v), "to": by_field[k]})
                    node[k] = by_field[k]
        elif isinstance(node, list):
            for item in node:
                _walk(item, depth + 1)

    _walk(obj)
    return obj, grafted


@dataclass(slots=True)
class SweepFinding:
    target_id: str
    obj_id: str
    url: str
    actor_owner: str
    actor_probe: str
    status: int
    canary_hit: bool
    suspicious: bool = False
    flow_id: str | None = None
    error: str | None = None


class ParameterSweeper:
    """Runs deterministic cross-actor ID-swap checks and parameterized replays through Gateway."""

    def __init__(self, store: HuntStore) -> None:
        self.store = store

    def sweep_id_swap(
        self,
        target_id: str,
        endpoint_template: str,
        http_caller: HttpCallFn,
        *,
        method: str = "GET",
        actor_owner: str = "user_a",
        actor_probe: str = "user_b",
    ) -> list[SweepFinding]:
        """Hits are only reported: the scout decides whether one is worth `hb candidate add`."""
        objs = self.store.list_actor_objects(target_id, actor=actor_owner)
        results: list[SweepFinding] = []
        for row in objs:
            val = str(row["value"])
            field_name = str(row["field_name"])
            if f"{{{field_name}}}" not in endpoint_template and "{id}" not in endpoint_template:
                continue  # this object's field has no place in this URL
            url = endpoint_template.replace(f"{{{field_name}}}", val).replace("{id}", val)
            if re.search(r"\{[A-Za-z_]\w*\}", url):
                continue  # another placeholder is still unfilled: never send a literal {name}
            reply = http_caller(actor_probe, method, url, None)
            if reply.get("ok") is False:
                stop = str(reply.get("error", ""))
                results.append(SweepFinding(target_id=target_id, obj_id=str(row["obj_id"]), url=url, actor_owner=actor_owner, actor_probe=actor_probe, status=0, canary_hit=False, error=stop))
                if any(k in stop for k in ("waf_frozen", "rate_limit", "budget")):
                    break  # the gateway said stop: a sweep doesn't keep knocking
                continue
            status = int(reply.get("status", 0))
            body = receipt_body(reply)
            canary = str(row["canary_token"] or "")
            canary_hit = bool(canary and canary in body)
            suspicious = (200 <= status < 300) and (canary_hit or len(body.strip()) > 2)
            results.append(
                SweepFinding(
                    target_id=target_id,
                    obj_id=str(row["obj_id"]),
                    url=url,
                    actor_owner=actor_owner,
                    actor_probe=actor_probe,
                    status=status,
                    canary_hit=canary_hit,
                    suspicious=suspicious,
                    flow_id=reply.get("flow_id"),
                )
            )
        return results

    def replay_set(
        self,
        base_url: str,
        method: str,
        actor: str,
        mutations: list[dict[str, Any]],
        http_caller: HttpCallFn,
        *,
        base_body: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Replay a batch of parameterized field mutations deterministically."""
        outcomes: list[dict[str, Any]] = []
        for idx, mut in enumerate(mutations):
            payload = dict(base_body or {})
            payload.update(mut)
            res = http_caller(actor, method, base_url, payload)
            if res.get("ok") is False:
                outcomes.append({"index": idx, "actor": actor, "mutation": mut, "error": res.get("error")})
                if any(k in str(res.get("error", "")) for k in ("waf_frozen", "rate_limit", "budget")):
                    break
                continue
            rbody = receipt_body(res)
            outcomes.append(
                {
                    "index": idx,
                    "actor": actor,
                    "mutation": mut,
                    "status": int(res.get("status", 0)),
                    "body_len": len(rbody),
                    "flow_id": res.get("flow_id"),
                    "body_excerpt": rbody[:240],
                    "signals": res.get("signals", []),
                }
            )
        return outcomes

    def diff_status_matrix(
        self,
        url: str,
        method: str,
        actors: tuple[str, ...],
        http_caller: HttpCallFn,
    ) -> dict[str, Any]:
        """Compare response status/length across multiple actors (user_a vs user_b vs admin)."""
        matrix: dict[str, dict[str, Any]] = {}
        for act in actors:
            rep = http_caller(act, method, url, None)
            if rep.get("ok") is False and rep.get("flow_id") is None:
                matrix[act] = {"error": rep.get("error")}
                continue
            body = receipt_body(rep)
            matrix[act] = {
                "status": int(rep.get("status", 0)),
                "body_len": len(body),
                "flow_id": rep.get("flow_id"),
                "signals": rep.get("signals", []),
            }
        return {"url": url, "method": method, "matrix": matrix}

    # ----------------------------------------------------- v8 authz-matrix
    def authz_matrix(
        self,
        target_id: str,
        url: str,
        http_caller: HttpCallFn,
        *,
        method: str = "GET",
        body: Any = None,
        actors: tuple[str, ...] = ("unauth", "user_a", "user_b", "admin"),
    ) -> dict[str, Any]:
        """Multi-actor response diff with volatile-field masking + HTTP-200 silent-noop detection.

        The owner (`user_a`) sets the baseline signature; any lower-privilege actor returning a 2xx body whose
        masked signature matches the owner's is flagged `same_as_owner` (candidate BOLA/BFLA), and any
        state-changing 200 that changed nothing is flagged `silent_noop`.
        """
        rows: dict[str, dict[str, Any]] = {}
        sigs: dict[str, str] = {}
        for act in actors:
            reply = http_caller(act, method, url, body)
            if reply.get("ok") is False and reply.get("flow_id") is None:
                rows[act] = {"error": reply.get("error")}
                if any(k in str(reply.get("error", "")) for k in ("waf_frozen", "rate_limit", "budget", "session_expired")):
                    break
                continue
            status = int(reply.get("status", 0))
            rbody = receipt_body(reply)
            sig = body_signature(rbody)
            sigs[act] = sig
            rows[act] = {
                "status": status,
                "size_bytes": int(reply.get("size_bytes", len(rbody.encode("utf-8")))),
                "body_sig": sig,
                "silent_noop": is_silent_noop(method, status, rbody),
                "flow_id": reply.get("flow_id"),
                "signals": reply.get("signals", []),
            }
        owner_actor = "user_a" if "user_a" in sigs else next((a for a in actors if a != "unauth" and a in sigs), None)
        owner_sig = sigs.get(owner_actor) if owner_actor else None
        for act, row in rows.items():
            if act == owner_actor or "error" in row:
                continue
            if owner_sig and row.get("body_sig") == owner_sig and 200 <= int(row.get("status", 0)) < 300:
                row["same_as_owner"] = True
        return {"url": url, "method": method, "matrix": rows}

    # --------------------------------------------------------- v8 fk-graft
    def fk_graft(
        self,
        target_id: str,
        base_url: str,
        base_method: str,
        base_body: Any,
        http_caller: HttpCallFn,
        *,
        from_actor: str = "user_a",
        as_actor: str = "user_b",
        verify_canary: bool = True,
    ) -> dict[str, Any]:
        """Graft `from_actor`'s foreign-key IDs into the request body, send it as `as_actor`, and read back
        for `from_actor`'s canary (the gateway's `CANARY_LEAK` signal confirms cross-tenant reach)."""
        owner_objs = self.store.list_actor_objects(target_id, actor=from_actor)
        grafted_body, grafted_fields = graft_ids_into_body(base_body, owner_objs)
        reply = http_caller(as_actor, base_method, base_url, grafted_body)
        out: dict[str, Any] = {
            "from_actor": from_actor,
            "as_actor": as_actor,
            "grafted_fields": grafted_fields,
            "flow_id": reply.get("flow_id"),
            "error": reply.get("error"),
            "signals": reply.get("signals", []),
        }
        if reply.get("ok") is False and reply.get("flow_id") is None:
            out["status"] = None
            return out
        status = int(reply.get("status", 0))
        out["status"] = status
        canary_signals = [s for s in reply.get("signals", []) if str(s).startswith("CANARY_LEAK")]
        if verify_canary:
            out["canary_leak"] = bool(canary_signals)
            out["canary_signals"] = canary_signals
            out["cross_tenant_write"] = bool(canary_signals) or (
                base_method.upper() in ("POST", "PUT", "PATCH", "DELETE") and 200 <= status < 300 and bool(grafted_fields)
            )
        return out

    # --------------------------------------------------------- v8 soft404
    def calibrate_soft404(
        self,
        base_url: str,
        http_caller: HttpCallFn,
        *,
        actor: str = "user_a",
    ) -> dict[str, Any]:
        """Probe two deterministic bogus paths to learn whether the app soft-404s (returns 2xx for anything)."""
        base = base_url.rstrip("/")
        probes: list[dict[str, Any]] = []
        sigs: list[str] = []
        statuses: list[int] = []
        for tok in _SOFT404_TOKENS:
            reply = http_caller(actor, "GET", f"{base}/{tok}", None)
            if reply.get("ok") is False and reply.get("flow_id") is None:
                probes.append({"token": tok, "error": reply.get("error")})
                continue
            status = int(reply.get("status", 0))
            sig = body_signature(receipt_body(reply))
            statuses.append(status)
            sigs.append(sig)
            probes.append({"token": tok, "status": status, "body_sig": sig, "flow_id": reply.get("flow_id")})
        soft404 = len(statuses) >= 2 and all(200 <= s < 300 for s in statuses) and len(set(sigs)) == 1
        return {
            "base_url": base_url,
            "soft404": soft404,
            "baseline_status": statuses[0] if statuses else None,
            "baseline_sig": sigs[0] if (soft404 and sigs) else None,
            "probes": probes,
        }

    # ------------------------------------------------- v8 error-precedence
    def error_precedence(
        self,
        url: str,
        http_caller: HttpCallFn,
        *,
        method: str = "GET",
        body: Any = None,
        actor: str = "user_a",
    ) -> dict[str, Any]:
        """Diagnose which gate fires first (WAF vs. auth vs. object-lookup vs. schema validator) by sending
        an unauth probe, a malformed-schema probe, and a bogus-id probe to the same endpoint."""
        write_method = method if method.upper() != "GET" else "POST"
        probes = {
            "unauth": ("unauth", method, url, body),
            "bad_schema": (actor, write_method, url, '{"__hb_invalid_json": '),
            "bogus_id": (actor, method, re.sub(r"/[^/]+/?$", "/hb-nonexistent-9c3f1a", url), body),
        }
        observed: dict[str, dict[str, Any]] = {}
        for name, (a, m, u, b) in probes.items():
            reply = http_caller(a, m, u, b)
            observed[name] = {
                "status": int(reply.get("status", 0)) if reply.get("ok") is not False or reply.get("flow_id") else None,
                "flow_id": reply.get("flow_id"),
                "error": reply.get("error"),
            }
        order: list[str] = []
        if observed["unauth"]["status"] in (401, 403):
            order.append("auth")
        if observed["bad_schema"]["status"] in (400, 422):
            order.append("schema")
        if observed["bogus_id"]["status"] in (404, 400):
            order.append("object_lookup")
        return {"url": url, "probes": observed, "gate_order_hint": order}
