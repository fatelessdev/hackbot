"""Deterministic multi-actor hb sweep (id-swap, authz-matrix, fk-graft, soft404, error-precedence) and batch replay."""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from hackbot.core.store import HuntStore
from hackbot.core.util import sha256_text

HttpCallFn = Callable[[str, str, str, dict[str, Any] | str | None], dict[str, Any]]

# Fields whose values churn per-request (never a signal of a real authorization difference between actors).
_VOLATILE_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:ts|time|timestamp|datetime|date|created|createdat|updated|updatedat|modified|"
    r"expires?|exp|iat|nbf|nonce|csrf|xsrf|request_?id|req_?id|trace_?id|span_?id|correlation_?id|"
    r"etag|last_?modified|session_?id|sid|jti|seq|cursor|version|revision)(?:$|_)|^(?:now|today|server_?time)$"
)
# Deterministic bogus path tokens so soft404 calibration is reproducible (no live randomness).
_SOFT404_TOKENS = ("hb-nonexistent-9c3f1a", "hb-not-here-71d20e")
_CHECKPOINT_STOP_TOKENS = ("waf_frozen", "rate_limit", "budget", "session_expired")


def _is_checkpoint_stop(error: Any) -> bool:
    err = str(error or "")
    return any(tok in err for tok in _CHECKPOINT_STOP_TOKENS)


def compute_sweep_params_hash(op_kind: str, **params: Any) -> str:
    """Deterministic hash of sweep parameters to reject stale or mismatched `--resume` calls."""
    canonical = json.dumps({"op_kind": op_kind, **params}, sort_keys=True, ensure_ascii=True, default=str)
    return sha256_text(canonical)


def _load_resume_checkpoint(
    store: HuntStore,
    checkpoint_id: str,
    *,
    target_id: str,
    op_kind: str,
    params_hash: str,
) -> tuple[int, Any]:
    row = store.get_sweep_checkpoint(checkpoint_id)
    if row is None:
        raise ValueError(f"checkpoint {checkpoint_id!r} not found")
    if str(row["target_id"]) != target_id:
        raise ValueError(f"checkpoint {checkpoint_id!r} belongs to target {row['target_id']!r}, not {target_id!r}")
    if str(row["op_kind"]) != op_kind:
        raise ValueError(f"checkpoint {checkpoint_id!r} is for {row['op_kind']!r}, not {op_kind!r}")
    if str(row["params_hash"]) != params_hash:
        raise ValueError(
            f"checkpoint {checkpoint_id!r} params_hash mismatch: endpoint, method, or actor configuration changed"
        )
    try:
        completed = json.loads(str(row["completed_json"] or "[]"))
    except ValueError:
        completed = []
    return int(row["cursor_index"]), completed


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
        self.last_checkpoint: dict[str, Any] = {}

    def sweep_id_swap(
        self,
        target_id: str,
        endpoint_template: str,
        http_caller: HttpCallFn,
        *,
        method: str = "GET",
        actor_owner: str = "user_a",
        actor_probe: str = "user_b",
        resume_checkpoint_id: str | None = None,
        checkpoint_out: dict[str, Any] | None = None,
    ) -> list[SweepFinding]:
        """Hits are only reported: the scout decides whether one is worth `hb candidate add`."""
        op_kind = "sweep_id_swap"
        params_hash = compute_sweep_params_hash(
            op_kind,
            url=endpoint_template,
            method=method.upper(),
            actor_owner=actor_owner,
            actor_probe=actor_probe,
        )
        objs = self.store.list_actor_objects(target_id, actor=actor_owner)
        start_idx = 0
        results: list[SweepFinding] = []
        if resume_checkpoint_id:
            start_idx, saved = _load_resume_checkpoint(
                self.store,
                resume_checkpoint_id,
                target_id=target_id,
                op_kind=op_kind,
                params_hash=params_hash,
            )
            if isinstance(saved, list):
                results = [SweepFinding(**item) for item in saved if isinstance(item, dict)]

        ckpt_meta: dict[str, Any] = {}
        stopped = False
        for idx, row in enumerate(objs):
            if idx < start_idx:
                continue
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
                if _is_checkpoint_stop(stop):
                    ckpt_id = self.store.save_sweep_checkpoint(
                        target_id=target_id,
                        op_kind=op_kind,
                        params_hash=params_hash,
                        cursor_index=idx,
                        completed_json=json.dumps([asdict(f) for f in results], ensure_ascii=True),
                        stopped_reason=stop,
                        status="incomplete",
                        checkpoint_id=resume_checkpoint_id,
                    )
                    ckpt_meta = {
                        "incomplete": True,
                        "stopped_reason": stop,
                        "checkpoint_id": ckpt_id,
                        "cursor_index": idx,
                    }
                    results.append(SweepFinding(target_id=target_id, obj_id=str(row["obj_id"]), url=url, actor_owner=actor_owner, actor_probe=actor_probe, status=0, canary_hit=False, error=stop))
                    stopped = True
                    break  # the gateway said stop: persist checkpoint and stop knocking
                results.append(SweepFinding(target_id=target_id, obj_id=str(row["obj_id"]), url=url, actor_owner=actor_owner, actor_probe=actor_probe, status=0, canary_hit=False, error=stop))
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
        if not stopped and resume_checkpoint_id:
            self.store.complete_sweep_checkpoint(
                resume_checkpoint_id,
                cursor_index=len(objs),
                completed_json=json.dumps([asdict(f) for f in results], ensure_ascii=True),
            )
            ckpt_meta = {"resumed_from": resume_checkpoint_id, "checkpoint_completed": True}
        self.last_checkpoint = ckpt_meta
        if checkpoint_out is not None:
            checkpoint_out.update(ckpt_meta)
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
        target_id: str | None = None,
        resume_checkpoint_id: str | None = None,
        checkpoint_out: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Replay a batch of parameterized field mutations deterministically."""
        op_kind = "replay_set"
        params_hash = compute_sweep_params_hash(
            op_kind,
            url=base_url,
            method=method.upper(),
            actor=actor,
            base_body=base_body,
            mutations=mutations,
        )
        start_idx = 0
        outcomes: list[dict[str, Any]] = []
        if resume_checkpoint_id:
            if not target_id:
                raise ValueError("target_id is required to resume a replay_set checkpoint")
            start_idx, saved = _load_resume_checkpoint(
                self.store,
                resume_checkpoint_id,
                target_id=target_id,
                op_kind=op_kind,
                params_hash=params_hash,
            )
            if isinstance(saved, list):
                outcomes = list(saved)

        ckpt_meta: dict[str, Any] = {}
        stopped = False
        for idx, mut in enumerate(mutations):
            if idx < start_idx:
                continue
            payload = dict(base_body or {})
            payload.update(mut)
            res = http_caller(actor, method, base_url, payload)
            if res.get("ok") is False:
                err = str(res.get("error", ""))
                if _is_checkpoint_stop(err):
                    if target_id:
                        ckpt_id = self.store.save_sweep_checkpoint(
                            target_id=target_id,
                            op_kind=op_kind,
                            params_hash=params_hash,
                            cursor_index=idx,
                            completed_json=json.dumps(outcomes, ensure_ascii=True),
                            stopped_reason=err,
                            status="incomplete",
                            checkpoint_id=resume_checkpoint_id,
                        )
                        ckpt_meta = {
                            "incomplete": True,
                            "stopped_reason": err,
                            "checkpoint_id": ckpt_id,
                            "cursor_index": idx,
                        }
                    else:
                        ckpt_meta = {
                            "incomplete": True,
                            "stopped_reason": err,
                            "cursor_index": idx,
                        }
                    outcomes.append({"index": idx, "actor": actor, "mutation": mut, "error": res.get("error")})
                    stopped = True
                    break
                outcomes.append({"index": idx, "actor": actor, "mutation": mut, "error": res.get("error")})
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
        if not stopped and resume_checkpoint_id and target_id:
            self.store.complete_sweep_checkpoint(
                resume_checkpoint_id,
                cursor_index=len(mutations),
                completed_json=json.dumps(outcomes, ensure_ascii=True),
            )
            ckpt_meta = {"resumed_from": resume_checkpoint_id, "checkpoint_completed": True}
        self.last_checkpoint = ckpt_meta
        if checkpoint_out is not None:
            checkpoint_out.update(ckpt_meta)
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
        resume_checkpoint_id: str | None = None,
    ) -> dict[str, Any]:
        """Multi-actor response diff with volatile-field masking + HTTP-200 silent-noop detection.

        The owner (`user_a`) sets the baseline signature; any lower-privilege actor returning a 2xx body whose
        masked signature matches the owner's is flagged `same_as_owner` (candidate BOLA/BFLA), and any
        state-changing 200 that changed nothing is flagged `silent_noop`.
        """
        op_kind = "authz_matrix"
        params_hash = compute_sweep_params_hash(
            op_kind,
            url=url,
            method=method.upper(),
            body=body,
            actors=list(actors),
        )
        start_idx = 0
        rows: dict[str, dict[str, Any]] = {}
        sigs: dict[str, str] = {}
        if resume_checkpoint_id:
            start_idx, saved = _load_resume_checkpoint(
                self.store,
                resume_checkpoint_id,
                target_id=target_id,
                op_kind=op_kind,
                params_hash=params_hash,
            )
            if isinstance(saved, dict):
                rows = dict(saved.get("rows") or {})
                sigs = dict(saved.get("sigs") or {})

        stopped_reason: str | None = None
        stopped_idx: int | None = None
        checkpoint_id: str | None = None
        for idx, act in enumerate(actors):
            if idx < start_idx:
                continue
            reply = http_caller(act, method, url, body)
            if reply.get("ok") is False and reply.get("flow_id") is None:
                err = str(reply.get("error", ""))
                if _is_checkpoint_stop(err):
                    checkpoint_id = self.store.save_sweep_checkpoint(
                        target_id=target_id,
                        op_kind=op_kind,
                        params_hash=params_hash,
                        cursor_index=idx,
                        completed_json=json.dumps({"rows": rows, "sigs": sigs}, ensure_ascii=True),
                        stopped_reason=err,
                        status="incomplete",
                        checkpoint_id=resume_checkpoint_id,
                    )
                    rows[act] = {"error": reply.get("error")}
                    stopped_reason = err
                    stopped_idx = idx
                    break
                rows[act] = {"error": reply.get("error")}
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
        out: dict[str, Any] = {"url": url, "method": method, "matrix": rows}
        if stopped_reason:
            out["incomplete"] = True
            out["stopped_reason"] = stopped_reason
            out["checkpoint_id"] = checkpoint_id
            out["cursor_index"] = stopped_idx
            self.last_checkpoint = {
                "incomplete": True,
                "stopped_reason": stopped_reason,
                "checkpoint_id": checkpoint_id,
                "cursor_index": stopped_idx,
            }
        elif resume_checkpoint_id:
            self.store.complete_sweep_checkpoint(
                resume_checkpoint_id,
                cursor_index=len(actors),
                completed_json=json.dumps({"rows": rows, "sigs": sigs}, ensure_ascii=True),
            )
            out["resumed_from"] = resume_checkpoint_id
            out["checkpoint_completed"] = True
            self.last_checkpoint = {"resumed_from": resume_checkpoint_id, "checkpoint_completed": True}
        else:
            self.last_checkpoint = {}
        return out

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
        # Preserve dict JSON payloads so http_caller infers Content-Type: application/json cleanly
        parsed_base = base_body
        if isinstance(base_body, str) and base_body.lstrip().startswith(("{", "[")):
            try:
                parsed_base = json.loads(base_body)
            except ValueError:
                parsed_base = base_body
        grafted_body, grafted_fields = graft_ids_into_body(parsed_base, owner_objs)
        if not grafted_fields:
            return {
                "from_actor": from_actor,
                "as_actor": as_actor,
                "grafted_fields": [],
                "flow_id": None,
                "status": None,
                "error": None,
                "signals": [],
                "skipped": True,
                "cross_tenant_write": None,
            }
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

    # ------------------------------------------------- v8 autorize replay
    def autorize_replay(
        self,
        target_id: str,
        http_caller: HttpCallFn,
        *,
        owner_actor: str = "user_a",
        probe_actors: tuple[str, ...] = ("unauth", "user_b"),
        limit: int = 25,
        path_filter: str | None = None,
    ) -> dict[str, Any]:
        """Autorize-style automatic cross-actor replay of `owner_actor`'s observed 2xx GET endpoints.

        Skips static assets and identical-body SPA catch-all HTML routes, replays each distinct
        observed 2xx endpoint as `probe_actors` (default: `unauth`, `user_b`), diffs masked
        `body_signature` against `owner_actor`'s baseline, and returns suspicious authz findings.
        """
        import gzip

        skip_ext = (".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2")
        lim = max(1, min(int(limit), 50))
        flt_rx = re.compile(path_filter, re.I) if path_filter else None

        # Identify SPA catch-all HTML hashes so we never flag catch-all shells
        catchall_hashes = {
            str(r["body_hash"])
            for r in self.store.conn.execute(
                """
                SELECT body_hash FROM observations
                WHERE target_id = ? AND status BETWEEN 200 AND 299
                  AND LOWER(COALESCE(content_type, '')) LIKE '%text/html%'
                  AND body_hash IS NOT NULL AND body_hash != ''
                GROUP BY body_hash
                HAVING COUNT(DISTINCT path_shape) >= 3
                """,
                (target_id,),
            ).fetchall()
        }

        rows = self.store.conn.execute(
            """
            SELECT flow_id, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref
            FROM observations
            WHERE target_id = ? AND LOWER(actor_profile) = LOWER(?)
              AND status BETWEEN 200 AND 299 AND UPPER(method) = 'GET'
            ORDER BY ts DESC
            LIMIT 400
            """,
            (target_id, owner_actor),
        ).fetchall()

        # Collapse prefixed resource IDs (e.g. Stripe `cus_9f8a7b6c`, `inv_01`, `client_5a61469b`, `quote_00`)
        # strictly for endpoint deduplication so Autorize replays 1 concrete URL per unique route shape
        # instead of burning `limit` on 20 instances of the same resource path.
        prefixed_id_re = re.compile(r"(?<=/)[a-z][a-z0-9]*_(?:[0-9a-f]{6,}|\d+)(?=/|$)", re.I)

        seen_eps: set[tuple[str, str]] = set()
        candidates: list[dict[str, Any]] = []
        for r in rows:
            ps = str(r["path_shape"] or "/")
            if ps.lower().endswith(skip_ext):
                continue
            if str(r["body_hash"] or "") in catchall_hashes and ps != "/":
                continue
            if flt_rx and not flt_rx.search(ps):
                continue
            dedup_ps = prefixed_id_re.sub("{id}", ps)
            ekey = (str(r["host"]), dedup_ps)
            if ekey in seen_eps:
                continue
            seen_eps.add(ekey)
            raw_url = f"https://{r['host']}{ps}"
            owner_sig = ""
            fpath = Path(str(r["flow_file_ref"] or ""))
            if fpath.is_file():
                try:
                    with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                        raw = json.loads(gz.read())
                    if isinstance(raw, dict):
                        raw_url = str(raw.get("url") or raw_url)
                        rb = raw.get("response_body") if "response_body" in raw else raw.get("body")
                        if isinstance(rb, str):
                            owner_sig = body_signature(rb)
                except (OSError, ValueError):
                    pass
            candidates.append(
                {
                    "url": raw_url,
                    "path_shape": ps,
                    "dedup_path_shape": dedup_ps,
                    "content_type": str(r["content_type"] or ""),
                    "owner_flow_id": str(r["flow_id"]),
                    "owner_status": int(r["status"]),
                    "owner_body_len": int(r["body_len"] or 0),
                    "owner_sig": owner_sig,
                }
            )
            if len(candidates) >= lim:
                break

        suspicious: list[dict[str, Any]] = []
        public_count = 0
        checked = 0
        stopped_reason: str | None = None
        for ep in candidates:
            checked += 1
            ep_results: dict[str, Any] = {}
            ep_bodies: dict[str, str] = {}
            ep_cts: dict[str, str] = {}
            for act in probe_actors:
                if act.lower() == owner_actor.lower():
                    continue
                rep = http_caller(act, "GET", ep["url"], None)
                if rep.get("ok") is False and rep.get("flow_id") is None:
                    err = str(rep.get("error") or "")
                    ep_results[act] = {"error": err}
                    if any(k in err for k in ("waf_frozen", "rate_limit", "budget", "session_expired")):
                        stopped_reason = err
                        break
                    continue
                st = int(rep.get("status") or 0)
                rbody = receipt_body(rep)
                sig = body_signature(rbody)
                same = bool(ep["owner_sig"] and sig == ep["owner_sig"] and 200 <= st < 300)
                ep_bodies[act] = rbody
                ep_cts[act] = str(rep.get("content_type") or ep.get("content_type") or "").lower()
                ep_results[act] = {
                    "status": st,
                    "body_len": len(rbody),
                    "flow_id": rep.get("flow_id"),
                    "same_as_owner": same,
                    "signals": rep.get("signals", []),
                }
            if stopped_reason:
                break

            has_id_segment = bool(
                re.search(r"(?:\{(?:id|int|uuid)\}|:(?:num|uuid|hex|id)\b)", str(ep.get("dedup_path_shape") or ep["path_shape"]))
            )
            unauth_res = ep_results.get("unauth")
            unauth_2xx = bool(unauth_res and 200 <= int(unauth_res.get("status") or 0) < 300)
            unauth_body = ep_bodies.get("unauth", "")
            unauth_ct = ep_cts.get("unauth", str(ep.get("content_type") or "").lower())
            is_html = "text/html" in unauth_ct or unauth_body.lstrip().lower().startswith(("<!doctype html", "<html"))

            unauth_same_as_owner = bool(unauth_res and unauth_res.get("same_as_owner"))
            if unauth_2xx and not has_id_segment and (is_html or unauth_same_as_owner):
                public_count += 1
                continue

            flagged = False
            for act, info in ep_results.items():
                if "error" in info:
                    continue
                st = int(info.get("status") or 0)
                if not (200 <= st < 300):
                    continue
                if act.lower() == "unauth":
                    if len(ep_bodies.get(act, "").strip()) > 2:
                        flagged = True
                elif info.get("same_as_owner"):
                    flagged = True

            if flagged:
                suspicious.append(
                    {
                        "url": ep["url"],
                        "path_shape": ep["path_shape"],
                        "owner_flow_id": ep["owner_flow_id"],
                        "owner_status": ep["owner_status"],
                        "results": ep_results,
                    }
                )
        return {
            "owner_actor": owner_actor,
            "probe_actors": list(probe_actors),
            "endpoints_checked": checked,
            "public_count": public_count,
            "suspicious_count": len(suspicious),
            "clean_count": max(0, checked - len(suspicious) - public_count),
            "suspicious": suspicious,
            **({"stopped_reason": stopped_reason, "incomplete": True} if stopped_reason else {}),
        }

    # ---------------------------------------- v8 zero-arg auto-surface sweeps
    def authz_matrix_auto_surface(
        self,
        target_id: str,
        http_caller: HttpCallFn,
        *,
        owner_actor: str = "user_a",
        actors: tuple[str, ...] = ("unauth", "user_a", "user_b", "admin"),
        limit: int = 15,
        path_filter: str | None = None,
    ) -> dict[str, Any]:
        """Auto-target top observed authenticated 2xx endpoints from SQLite when `--url`/`--flow` is omitted."""
        import gzip

        skip_ext = (".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2")
        lim = max(1, min(int(limit), 25))
        flt_rx = re.compile(path_filter, re.I) if path_filter else None
        prefixed_id_re = re.compile(r"(?<=/)[a-z][a-z0-9]*_(?:[0-9a-f]{6,}|\d+)(?=/|$)", re.I)

        catchall_hashes = {
            str(r["body_hash"])
            for r in self.store.conn.execute(
                """
                SELECT body_hash FROM observations
                WHERE target_id = ? AND status BETWEEN 200 AND 299
                  AND LOWER(COALESCE(content_type, '')) LIKE '%text/html%'
                  AND body_hash IS NOT NULL AND body_hash != ''
                GROUP BY body_hash
                HAVING COUNT(DISTINCT path_shape) >= 3
                """,
                (target_id,),
            ).fetchall()
        }

        rows = self.store.conn.execute(
            """
            SELECT flow_id, host, method, path_shape, status, content_type, body_hash, flow_file_ref
            FROM observations
            WHERE target_id = ? AND LOWER(actor_profile) = LOWER(?)
              AND status BETWEEN 200 AND 299 AND UPPER(method) = 'GET'
            ORDER BY ts DESC
            LIMIT 400
            """,
            (target_id, owner_actor),
        ).fetchall()
        if not rows:
            # Fallback to any non-unauth authenticated 2xx GETs if owner_actor hasn't recorded flows yet
            rows = self.store.conn.execute(
                """
                SELECT flow_id, host, method, path_shape, status, content_type, body_hash, flow_file_ref
                FROM observations
                WHERE target_id = ? AND LOWER(actor_profile) != 'unauth'
                  AND status BETWEEN 200 AND 299 AND UPPER(method) = 'GET'
                ORDER BY ts DESC
                LIMIT 400
                """,
                (target_id,),
            ).fetchall()

        seen_eps: set[tuple[str, str]] = set()
        urls: list[str] = []
        for r in rows:
            ps = str(r["path_shape"] or "/")
            if ps.lower().endswith(skip_ext):
                continue
            if str(r["body_hash"] or "") in catchall_hashes and ps != "/":
                continue
            if flt_rx and not flt_rx.search(ps):
                continue
            ekey = (str(r["host"]), prefixed_id_re.sub("{id}", ps))
            if ekey in seen_eps:
                continue
            seen_eps.add(ekey)
            raw_url = f"https://{r['host']}{ps}"
            fpath = Path(str(r["flow_file_ref"] or ""))
            if fpath.is_file():
                try:
                    with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                        raw = json.loads(gz.read())
                    if isinstance(raw, dict) and raw.get("url"):
                        raw_url = str(raw["url"])
                except (OSError, ValueError):
                    pass
            urls.append(raw_url)
            if len(urls) >= lim:
                break

        if not urls:
            return {
                "ok": False,
                "auto_surface": True,
                "error": f"no observed authenticated 2xx GET endpoints found for {owner_actor!r} (run `hb crawl --actor {owner_actor}` or pass an explicit URL/flow_id)",
            }

        results: list[dict[str, Any]] = []
        suspicious: list[dict[str, Any]] = []
        stopped_reason: str | None = None
        for u in urls:
            res = self.authz_matrix(target_id, u, http_caller, method="GET", actors=actors)
            results.append(res)
            mat = res.get("matrix") or {}
            if any(
                isinstance(v, dict) and v.get("same_as_owner")
                for act, v in mat.items()
                if act != owner_actor
            ):
                suspicious.append(res)
            for v in mat.values():
                if isinstance(v, dict) and v.get("error"):
                    err = str(v["error"])
                    if any(k in err for k in ("waf_frozen", "rate_limit", "budget", "session_expired")):
                        stopped_reason = err
                        break
            if stopped_reason:
                break

        return {
            "ok": True,
            "auto_surface": True,
            "actors": list(actors),
            "endpoints_discovered": len(urls),
            "endpoints_checked": len(results),
            "suspicious_count": len(suspicious),
            "suspicious": suspicious,
            "results": results,
            **(
                {
                    "stopped_reason": stopped_reason,
                    "incomplete": True,
                    "warning": f"INCOMPLETE: auto authz-matrix stopped early ({stopped_reason}) after {len(results)}/{len(urls)} endpoints",
                }
                if stopped_reason
                else {}
            ),
        }

    def fk_graft_auto_surface(
        self,
        target_id: str,
        http_caller: HttpCallFn,
        *,
        from_actor: str = "user_a",
        as_actor: str = "user_b",
        limit: int = 15,
        path_filter: str | None = None,
    ) -> dict[str, Any]:
        """Auto-target observed state-changing JSON flows whose bodies match `from_actor`'s registered `actor_objects`."""
        import gzip

        owner_objs = self.store.list_actor_objects(target_id, actor=from_actor)
        if not owner_objs:
            return {
                "ok": False,
                "auto_surface": True,
                "error": f"no registered actor_objects for {from_actor!r} (seed disposable objects with `hb obj add` first)",
            }
        lim = max(1, min(int(limit), 25))
        flt_rx = re.compile(path_filter, re.I) if path_filter else None
        rows = self.store.conn.execute(
            """
            SELECT flow_id, host, method, path_shape, status, flow_file_ref
            FROM observations
            WHERE target_id = ? AND status BETWEEN 200 AND 299
              AND UPPER(method) IN ('POST', 'PUT', 'PATCH', 'DELETE')
            ORDER BY ts DESC
            LIMIT 300
            """,
            (target_id,),
        ).fetchall()

        seen_eps: set[tuple[str, str, str]] = set()
        candidates: list[tuple[str, str, str, Any]] = []
        for r in rows:
            ps = str(r["path_shape"] or "/")
            if flt_rx and not flt_rx.search(ps):
                continue
            ekey = (str(r["host"]), str(r["method"]).upper(), ps)
            if ekey in seen_eps:
                continue
            fpath = Path(str(r["flow_file_ref"] or ""))
            if not fpath.is_file():
                continue
            try:
                with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                    raw = json.loads(gz.read())
            except (OSError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            req_body = raw.get("request_body")
            if not req_body:
                continue
            parsed_body = req_body
            if isinstance(req_body, str) and req_body.lstrip().startswith(("{", "[")):
                try:
                    parsed_body = json.loads(req_body)
                except ValueError:
                    continue
            if not isinstance(parsed_body, dict):
                continue
            _grafted_obj, grafted_fields = graft_ids_into_body(parsed_body, owner_objs)
            if not grafted_fields:
                continue
            seen_eps.add(ekey)
            candidates.append(
                (str(r["flow_id"]), str(raw.get("url") or f"https://{r['host']}{ps}"), str(r["method"]).upper(), parsed_body)
            )
            if len(candidates) >= lim:
                break

        if not candidates:
            return {
                "ok": False,
                "auto_surface": True,
                "error": (
                    f"no observed 2xx JSON write flows contain fields matching {from_actor!r}'s actor_objects "
                    "(pass an explicit `<flow_id>` or add matching fields via `hb obj add`)"
                ),
            }

        results: list[dict[str, Any]] = []
        suspicious: list[dict[str, Any]] = []
        stopped_reason: str | None = None
        for src_fid, url, meth, body in candidates:
            res = self.fk_graft(target_id, url, meth, body, http_caller, from_actor=from_actor, as_actor=as_actor)
            res["source_flow_id"] = src_fid
            res["url"] = url
            res["method"] = meth
            results.append(res)
            if res.get("cross_tenant_write") or res.get("canary_leak"):
                suspicious.append(res)
            err = str(res.get("error") or "")
            if err and any(k in err for k in ("waf_frozen", "rate_limit", "budget", "session_expired")):
                stopped_reason = err
                break

        return {
            "ok": True,
            "auto_surface": True,
            "from_actor": from_actor,
            "as_actor": as_actor,
            "endpoints_discovered": len(candidates),
            "endpoints_checked": len(results),
            "suspicious_count": len(suspicious),
            "suspicious": suspicious,
            "results": results,
            **(
                {
                    "stopped_reason": stopped_reason,
                    "incomplete": True,
                    "warning": f"INCOMPLETE: auto fk-graft stopped early ({stopped_reason}) after {len(results)}/{len(candidates)} write flows",
                }
                if stopped_reason
                else {}
            ),
        }


# Curated high-signal general web parameter wordlist for Arjun-style batched parameter mining.
CURATED_PARAM_NAMES: tuple[str, ...] = (
    "role", "admin", "is_admin", "isAdmin", "debug", "org_id", "tenant_id", "user_id",
    "account_id", "owner_id", "team_id", "workspace_id", "client_id", "project_id", "parent_id",
    "status", "state", "price", "amount", "discount", "credit", "quota", "plan", "tier",
    "verified", "approved", "active", "enabled", "permissions", "scopes", "group",
    "redirect", "next", "return_to", "callback", "url", "webhook", "target", "dest",
    "email", "username", "password", "token", "api_key", "secret", "code", "invite_code",
    "referral_code", "partner_code", "coupon", "promo_code", "currency", "quantity", "qty",
    "fields", "include", "expand", "filter", "sort", "limit", "offset", "format", "export",
    "dry_run", "internal", "test", "beta", "version", "id", "uuid", "slug", "file", "path",
    "template", "lang", "locale",
)

_HARVEST_PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{1,48}$")
_HARVEST_IGNORE_NAMES = frozenset(
    {
        "_csrf", "csrf", "csrf_token", "xsrf_token", "authenticity_token",
        "__requestverificationtoken", "error", "errors", "message", "msg",
        "status", "ok", "notice", "timestamp", "created_at", "updated_at",
        "request_id", "trace_id", "detail", "details", "data", "result",
        "results", "items", "records", "meta", "pagination", "links",
    }
)
_CSRF_ERR_MARKERS = ("antiforgery", "csrf", "xsrf")


def _collect_json_keys(obj: Any, out: list[str], *, depth: int = 0) -> None:
    if depth > 2 or len(out) >= 200:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k).strip()
            if ks:
                out.append(ks)
            if isinstance(v, (dict, list)):
                _collect_json_keys(v, out, depth=depth + 1)
    elif isinstance(obj, list):
        for item in obj[:5]:
            if isinstance(item, dict):
                _collect_json_keys(item, out, depth=depth + 1)


def harvest_target_param_names(
    store: "HuntStore",
    target_id: str,
    *,
    shared: Path | None = None,
    max_names: int = 60,
) -> list[str]:
    """Harvest observed target-specific parameter/field names from actor objects,
    crawled HTML forms, inferred OpenAPI specs, and recent captured JSON flows.

    Strictly general across real web/API targets (zero hardcoded domain names).
    """
    raw_candidates: list[str] = []

    # 1. Observed entity field names in SQLite actor_objects
    try:
        rows = store.conn.execute(
            "SELECT DISTINCT field_name FROM actor_objects WHERE target_id=? ORDER BY created_at DESC LIMIT 80",
            (target_id,),
        ).fetchall()
        for r in rows:
            raw_candidates.append(str(r["field_name"] or "").strip())
    except Exception:
        pass

    # 2. Crawled HTML form inputs & inferred OpenAPI fields in <shared>/site-repo/api/
    if shared is None:
        t = store.get_target(target_id)
        if t is not None and t["shared_folder"]:
            shared = Path(str(t["shared_folder"]))
    if shared is not None:
        api_dir = shared / "site-repo" / "api"
        forms_path = api_dir / "forms.json"
        if forms_path.is_file():
            try:
                fdata = json.loads(forms_path.read_text(encoding="utf-8", errors="replace"))
                forms_list = fdata.get("forms") if isinstance(fdata, dict) else fdata
                if isinstance(forms_list, list):
                    for fm in forms_list[:100]:
                        if not isinstance(fm, dict):
                            continue
                        for fld in (fm.get("fields") or []):
                            if isinstance(fld, dict) and fld.get("name"):
                                raw_candidates.append(str(fld["name"]).strip())
                            elif isinstance(fld, str):
                                raw_candidates.append(fld.strip())
            except Exception:
                pass
        oa_path = api_dir / "openapi-inferred.json"
        if oa_path.is_file():
            try:
                oa = json.loads(oa_path.read_text(encoding="utf-8", errors="replace"))
                paths_map = oa.get("paths") if isinstance(oa, dict) else None
                if isinstance(paths_map, dict):
                    for _p, methods in list(paths_map.items())[:120]:
                        if not isinstance(methods, dict):
                            continue
                        for _m, spec in methods.items():
                            if not isinstance(spec, dict):
                                continue
                            for p_item in (spec.get("parameters") or []):
                                if isinstance(p_item, dict) and p_item.get("name"):
                                    raw_candidates.append(str(p_item["name"]).strip())
                            rb = spec.get("requestBody")
                            if isinstance(rb, dict):
                                content = rb.get("content") or {}
                                for _ct, cspec in (content.items() if isinstance(content, dict) else []):
                                    props = (((cspec or {}).get("schema") or {}).get("properties") or {})
                                    if isinstance(props, dict):
                                        raw_candidates.extend(str(k).strip() for k in props.keys())
            except Exception:
                pass

    # 3. Recent captured JSON request/response keys from SQLite observations
    try:
        obs_rows = store.conn.execute(
            "SELECT flow_file_ref FROM observations WHERE target_id=? AND status BETWEEN 200 AND 499 "
            "AND content_type LIKE '%json%' ORDER BY ts DESC LIMIT 30",
            (target_id,),
        ).fetchall()
        for r in obs_rows:
            ref = Path(str(r["flow_file_ref"] or ""))
            if not ref.is_file():
                continue
            try:
                raw_txt = (
                    gzip.open(ref, "rt", encoding="utf-8", errors="replace").read()
                    if ref.suffix == ".gz"
                    else ref.read_text(encoding="utf-8", errors="replace")
                )
                fobj = json.loads(raw_txt)
            except Exception:
                continue
            for key in ("request_body", "response_body", "body"):
                val = fobj.get(key)
                if isinstance(val, str) and val.lstrip().startswith(("{", "[")):
                    try:
                        val = json.loads(val)
                    except ValueError:
                        val = None
                if isinstance(val, (dict, list)):
                    _collect_json_keys(val, raw_candidates)
    except Exception:
        pass

    seen: set[str] = set()
    cleaned: list[str] = []
    for name in raw_candidates:
        if not name or name in seen or name.lower() in _HARVEST_IGNORE_NAMES:
            continue
        if not _HARVEST_PARAM_RE.match(name):
            continue
        seen.add(name)
        cleaned.append(name)
        if len(cleaned) >= max_names:
            break
    return cleaned


def _find_volatile_json_keys(a: Any, b: Any, out: set[str], *, depth: int = 0) -> None:
    if depth > 4:
        return
    if isinstance(a, dict) and isinstance(b, dict):
        for k in set(a.keys()) | set(b.keys()):
            if k not in a or k not in b:
                out.add(str(k))
            elif isinstance(a[k], dict) and isinstance(b[k], dict):
                _find_volatile_json_keys(a[k], b[k], out, depth=depth + 1)
            elif a[k] != b[k]:
                out.add(str(k))


def _strip_json_keys(obj: Any, drop: set[str], *, depth: int = 0) -> Any:
    if depth > 6 or not drop:
        return obj
    if isinstance(obj, dict):
        return {k: _strip_json_keys(v, drop, depth=depth + 1) for k, v in obj.items() if str(k) not in drop}
    if isinstance(obj, list):
        return [_strip_json_keys(v, drop, depth=depth + 1) for v in obj]
    return obj


def mine_parameters(
    url: str,
    http_caller: HttpCallFn,
    *,
    method: str = "GET",
    actor: str = "user_a",
    location: str = "query",
    param_names: list[str] | None = None,
    vocab_names: list[str] | None = None,
    base_body: dict[str, Any] | None = None,
    chunk_size: int = 15,
    store: HuntStore | None = None,
    target_id: str | None = None,
    resume_checkpoint_id: str | None = None,
) -> dict[str, Any]:
    """Arjun-style binary-search batched parameter discovery (O(k log N) requests).

    Performs a 2-request baseline stability/idempotency check before chunking:
    - Aborts immediately on non-idempotent endpoints (`base_1.status != base_2.status`) so state-creating
      POST endpoints (e.g. signup/order creation) are never spammed with O(2N) requests.
    - Aborts immediately on middleware rejections (`401`/`403`/`405` or `400` CSRF errors).
    - Masks volatile JSON fields (e.g. `request_id`/`timestamp`/`nonce`) that differ between identical
      baselines, or switches to status+reflection diffing on dynamic non-JSON pages.
    - Supports `query`, `json`, and `form` (`application/x-www-form-urlencoded`) locations and tests
      target-harvested vocabulary keys ahead of generic `CURATED_PARAM_NAMES`.
    """
    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

    vocab_used = 0
    if param_names is not None:
        names = [str(n).strip() for n in param_names if str(n).strip()][:120]
    else:
        seen_p: set[str] = set()
        merged_names: list[str] = []
        for src_idx, src in enumerate((vocab_names or [], list(CURATED_PARAM_NAMES))):
            for raw_n in src:
                n = str(raw_n).strip()
                if not n or n in seen_p:
                    continue
                seen_p.add(n)
                merged_names.append(n)
                if src_idx == 0:
                    vocab_used += 1
                if len(merged_names) >= 120:
                    break
            if len(merged_names) >= 120:
                break
        names = merged_names

    eff_method = method.upper()
    if location in ("json", "form") and eff_method == "GET":
        eff_method = "POST"

    step = max(4, min(int(chunk_size), 20))
    op_kind = "mine_parameters"
    params_hash = compute_sweep_params_hash(
        op_kind,
        url=url,
        method=eff_method,
        actor=actor,
        location=location,
        base_body=base_body,
        names=names,
        step=step,
    )
    start_idx = 0
    saved_discovered: list[dict[str, Any]] = []
    if resume_checkpoint_id:
        if store is None or not target_id:
            raise ValueError("store and target_id are required to resume a parameter mining checkpoint")
        start_idx, saved = _load_resume_checkpoint(
            store,
            resume_checkpoint_id,
            target_id=target_id,
            op_kind=op_kind,
            params_hash=params_hash,
        )
        if isinstance(saved, dict):
            saved_discovered = [d for d in (saved.get("discovered") or []) if isinstance(d, dict)]
        elif isinstance(saved, list):
            saved_discovered = [d for d in saved if isinstance(d, dict)]

    def _call_with(batch: dict[str, str]) -> dict[str, Any]:
        if location == "query":
            pu = urlparse(url)
            q_pairs = parse_qsl(pu.query, keep_blank_values=True)
            q_pairs.extend(batch.items())
            u2 = urlunparse(pu._replace(query=urlencode(q_pairs)))
            return http_caller(actor, eff_method, u2, base_body)
        payload = dict(base_body or {})
        payload.update(batch)
        if location == "form":
            return http_caller(actor, eff_method, url, urlencode(payload))
        return http_caller(actor, eff_method, url, payload)

    def _early_abort(
        stopped_reason: str,
        warning: str,
        *,
        base_status: int,
        base_flow_id: Any,
        requests_sent: int,
    ) -> dict[str, Any]:
        return {
            "ok": True,
            "location": location,
            "method": eff_method,
            "url": url,
            "actor": actor,
            "params_total": len(names),
            "params_tested": 0,
            "vocab_count": vocab_used,
            "requests_sent": requests_sent,
            "baseline": {"status": base_status, "flow_id": base_flow_id},
            "discovered": [],
            "incomplete": True,
            "stopped_reason": stopped_reason,
            "warning": warning,
        }

    base_res = _call_with({})
    if base_res.get("ok") is False and base_res.get("flow_id") is None:
        return {"ok": False, "error": str(base_res.get("error") or "baseline request failed")}
    base_status = int(base_res.get("status") or 0)
    base_body_text = receipt_body(base_res)
    base_sig = body_signature(base_body_text)
    requests_sent = 1

    # Immediate pre-flight guard for middleware rejections before even sending a second baseline
    if base_status in (401, 403, 405):
        return _early_abort(
            f"baseline_rejected_{base_status}",
            f"INCOMPLETE: baseline {eff_method} {url} returned HTTP {base_status} before handler logic — "
            "verify HTTP method (`-X POST`) or actor credentials before mining parameters.",
            base_status=base_status,
            base_flow_id=base_res.get("flow_id"),
            requests_sent=requests_sent,
        )
    if base_status == 400 and any(tok in base_body_text.lower() for tok in _CSRF_ERR_MARKERS):
        return _early_abort(
            "baseline_csrf_rejected",
            f"INCOMPLETE: baseline {eff_method} {url} returned HTTP 400 CSRF/antiforgery rejection — "
            "pass a valid CSRF token via `--base-body-json` or test `--mine-params json` before treating empty results as negative.",
            base_status=base_status,
            base_flow_id=base_res.get("flow_id"),
            requests_sent=requests_sent,
        )

    # Second identical baseline to prove stability & idempotency (prevents O(2N) spam on state-creating POSTs)
    base_res_2 = _call_with({})
    requests_sent += 1
    if base_res_2.get("ok") is False and base_res_2.get("flow_id") is None:
        err2 = str(base_res_2.get("error") or "baseline_2_failed")
        return _early_abort(
            err2,
            f"INCOMPLETE: second stability baseline stopped due to {err2} after 0/{len(names)} {location} params.",
            base_status=base_status,
            base_flow_id=base_res.get("flow_id"),
            requests_sent=requests_sent,
        )
    base_status_2 = int(base_res_2.get("status") or 0)
    base_body_text_2 = receipt_body(base_res_2)
    base_sig_2 = body_signature(base_body_text_2)

    if base_status_2 != base_status:
        return _early_abort(
            f"non_idempotent_baseline_{base_status}_to_{base_status_2}",
            f"INCOMPLETE: identical baseline requests changed status ({base_status} -> {base_status_2}) on {eff_method} {url} — "
            "aborted parameter mining to prevent non-idempotent state spam and false positives.",
            base_status=base_status,
            base_flow_id=base_res.get("flow_id"),
            requests_sent=requests_sent,
        )

    volatile_json_keys: set[str] = set()
    status_reflection_only = False
    if base_sig_2 != base_sig:
        try:
            j1 = json.loads(base_body_text)
            j2 = json.loads(base_body_text_2)
        except ValueError:
            j1 = j2 = None
        if isinstance(j1, dict) and isinstance(j2, dict):
            _find_volatile_json_keys(j1, j2, volatile_json_keys)
            s1 = body_signature(json.dumps(_strip_json_keys(j1, volatile_json_keys), sort_keys=True))
            s2 = body_signature(json.dumps(_strip_json_keys(j2, volatile_json_keys), sort_keys=True))
            if s1 == s2:
                base_sig = s1
            else:
                status_reflection_only = True
        else:
            status_reflection_only = True

    def _effective_sig(raw_body: str) -> str:
        if volatile_json_keys:
            try:
                parsed = json.loads(raw_body)
                if isinstance(parsed, dict):
                    return body_signature(json.dumps(_strip_json_keys(parsed, volatile_json_keys), sort_keys=True))
            except ValueError:
                pass
        return body_signature(raw_body)

    discovered: list[dict[str, Any]] = list(saved_discovered)
    seen_discovered: set[tuple[str, str]] = {
        (str(d.get("param") or ""), str(d.get("location") or location)) for d in discovered
    }
    stopped_reason: str | None = None
    params_attempted = start_idx

    def _probe_chunk(chunk: list[str], depth: int = 0) -> None:
        nonlocal requests_sent, stopped_reason
        if not chunk or stopped_reason or depth > 8:
            return
        batch = {k: f"hbpm{idx}x9" for idx, k in enumerate(chunk)}
        res = _call_with(batch)
        requests_sent += 1
        if res.get("ok") is False and res.get("flow_id") is None:
            err = str(res.get("error") or "")
            if _is_checkpoint_stop(err):
                stopped_reason = err
            return
        st = int(res.get("status") or 0)
        rbody = receipt_body(res)
        reflected = [k for k, v in batch.items() if v in rbody and v not in base_body_text]
        if status_reflection_only:
            changed = (st != base_status) or bool(reflected)
        else:
            sig = _effective_sig(rbody)
            changed = (st != base_status) or (sig != base_sig) or bool(reflected)
        if not changed:
            return
        if len(chunk) == 1:
            key = (chunk[0], location)
            if key not in seen_discovered:
                seen_discovered.add(key)
                discovered.append(
                    {
                        "param": chunk[0],
                        "location": location,
                        "status": st,
                        "baseline_status": base_status,
                        "reflected": bool(reflected),
                        "body_len": len(rbody),
                        "flow_id": res.get("flow_id"),
                        "preview": " ".join(rbody[:200].split()),
                    }
                )
            return
        mid = len(chunk) // 2
        _probe_chunk(chunk[:mid], depth + 1)
        _probe_chunk(chunk[mid:], depth + 1)

    stopped_at_idx: int | None = None
    for i in range(start_idx, len(names), step):
        if stopped_reason:
            break
        chunk = names[i : i + step]
        _probe_chunk(chunk)
        if stopped_reason:
            stopped_at_idx = i
            break
        params_attempted += len(chunk)

    incomplete = bool(stopped_reason)
    out: dict[str, Any] = {
        "ok": True,
        "location": location,
        "method": eff_method,
        "url": url,
        "actor": actor,
        "params_total": len(names),
        "params_tested": params_attempted if incomplete else len(names),
        "vocab_count": vocab_used,
        "requests_sent": requests_sent,
        "baseline": {
            "status": base_status,
            "flow_id": base_res.get("flow_id"),
            **({"volatile_keys_masked": sorted(volatile_json_keys)} if volatile_json_keys else {}),
            **({"mode": "status_reflection_only"} if status_reflection_only else {}),
        },
        "discovered": discovered,
    }
    if incomplete:
        out["incomplete"] = True
        out["stopped_reason"] = stopped_reason
        out["warning"] = (
            f"INCOMPLETE: parameter mining stopped early due to {stopped_reason} "
            f"after {params_attempted}/{len(names)} {location} params — do NOT treat empty discovered[] as negative proof"
        )
        if store is not None and target_id and _is_checkpoint_stop(stopped_reason):
            cursor_idx = stopped_at_idx if stopped_at_idx is not None else params_attempted
            ckpt_id = store.save_sweep_checkpoint(
                target_id=target_id,
                op_kind=op_kind,
                params_hash=params_hash,
                cursor_index=cursor_idx,
                completed_json=json.dumps({"discovered": discovered}, ensure_ascii=True),
                stopped_reason=stopped_reason,
                status="incomplete",
                checkpoint_id=resume_checkpoint_id,
            )
            out["checkpoint_id"] = ckpt_id
            out["cursor_index"] = cursor_idx
    elif resume_checkpoint_id and store is not None:
        store.complete_sweep_checkpoint(
            resume_checkpoint_id,
            cursor_index=len(names),
            completed_json=json.dumps({"discovered": discovered}, ensure_ascii=True),
        )
        out["resumed_from"] = resume_checkpoint_id
        out["checkpoint_completed"] = True
    return out
