"""Deterministic multi-actor hb sweep (id-swap, authz-matrix, fk-graft, soft404, error-precedence) and batch replay."""

from __future__ import annotations

import gzip
import json
import re
import secrets
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from hackbot.core.redact import CREDENTIAL_HEADERS
from hackbot.core.store import HuntStore
from hackbot.core.util import canonical_path_shape, sha256_text
from hackbot.surfaces.web.discovery import discover_2xx_get_endpoints
from hackbot.surfaces.web.ops import (
    diff_flows,
    extract_semantic_units,
    has_genuine_state_change,
    is_privileged_actor,
    is_silent_noop,
    mask_volatile,
)

HttpCallFn = Callable[..., dict[str, Any]]
_STRIP_SWEEP_HEADERS: frozenset[str] = CREDENTIAL_HEADERS | frozenset({"host", "content-length", "transfer-encoding"})


def _strip_credential_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    if not headers:
        return None
    cleaned = {str(k): str(v) for k, v in headers.items() if str(k).lower() not in _STRIP_SWEEP_HEADERS}
    return cleaned or None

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


def body_signature(body: str) -> str:
    """Stable signature of a response body: masked-JSON for structured replies, whitespace-normalized for text."""
    s = (body or "").strip()
    if s[:1] in ("{", "["):
        try:
            return sha256_text(json.dumps(mask_volatile(json.loads(s)), sort_keys=True, ensure_ascii=True))
        except (ValueError, TypeError):
            pass
    return sha256_text(" ".join(s.split()))


def graft_ids_into_body(
    base_body: Any, owner_objects: list[Any]
) -> tuple[Any, list[dict[str, str]], list[dict[str, str]]]:
    """Graft an owner actor's foreign-key IDs into a request body so a probe actor's request targets owner objects.

    Supports duplicate `field_name` entries across `owner_objects` (preserving all unique values in order)
    and returns `(grafted_body, grafted_fields, matched_owner_fields)` where `matched_owner_fields` records
    fields that already held one of the owner's object IDs (e.g. when replaying an owner's captured flow).
    """
    obj: Any
    if isinstance(base_body, str):
        try:
            obj = json.loads(base_body)
        except ValueError:
            return base_body, [], []
    elif isinstance(base_body, (dict, list)):
        obj = json.loads(json.dumps(base_body))  # deep copy
    else:
        return base_body, [], []
    by_field: dict[str, list[str]] = {}
    for o in owner_objects:
        fn = str(o["field_name"])
        val = str(o["value"])
        vals = by_field.setdefault(fn, [])
        if val not in vals:
            vals.append(val)
    cursors: dict[str, int] = {}
    grafted: list[dict[str, str]] = []
    matched_owner_fields: list[dict[str, str]] = []

    def _walk(node: Any, depth: int = 0) -> None:
        if depth > 6:
            return
        if isinstance(node, dict):
            for k in list(node.keys()):
                v = node[k]
                if isinstance(v, (dict, list)):
                    _walk(v, depth + 1)
                elif k in by_field:
                    candidates = by_field[k]
                    cur_str = str(v)
                    if cur_str in candidates:
                        matched_owner_fields.append({"field": str(k), "value": cur_str})
                    else:
                        idx = cursors.get(k, 0)
                        target_val = candidates[idx % len(candidates)]
                        cursors[k] = idx + 1
                        new_val: Any = target_val
                        if isinstance(v, int) and not isinstance(v, bool):
                            try:
                                new_val = int(target_val)
                            except (ValueError, TypeError):
                                new_val = target_val
                        grafted.append({"field": str(k), "from": cur_str, "to": target_val})
                        node[k] = new_val
        elif isinstance(node, list):
            for item in node:
                _walk(item, depth + 1)

    _walk(obj)
    return obj, grafted, matched_owner_fields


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


_STOP_ERROR_TOKENS: tuple[str, ...] = ("waf_frozen", "rate_limit", "budget", "session_expired")
_CACHE_DECEPTION_VARIANTS: tuple[tuple[str, str], ...] = (
    ("/hb.css", "slash_css"),
    (";hb.css", "semicolon_css"),
    ("%2fhb.css", "encoded_slash_css"),
    ("/%2e%2e/static/hb.css", "encoded_dotdot_static_css"),
)


def _with_cache_buster(url: str, token: str) -> str:
    """Attach a unique `hbcb=<token>` query parameter without clobbering existing query params."""
    parts = urlsplit(url)
    params = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != "hbcb"]
    params.append(("hbcb", token))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(params), parts.fragment))


def _append_deception_suffix(url: str, suffix: str) -> str:
    """Append a static/delimiter suffix to the URL path while preserving query/fragment."""
    parts = urlsplit(url)
    path = parts.path or "/"
    if suffix.startswith("/"):
        new_path = path.rstrip("/") + suffix
    else:
        new_path = path + suffix
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


def _is_hard_stop_error(reply: dict[str, Any]) -> str | None:
    if reply.get("ok") is False:
        err = str(reply.get("error") or "")
        if any(tok in err for tok in _STOP_ERROR_TOKENS):
            return err
    return None


def _resp_header(reply: dict[str, Any], name: str) -> str:
    hdrs = reply.get("headers")
    if not isinstance(hdrs, dict):
        return ""
    low = name.lower()
    for k, v in hdrs.items():
        if str(k).lower() == low:
            return str(v)
    return ""


def _resp_cache_headers(reply: dict[str, Any]) -> dict[str, str]:
    from hackbot.surfaces.web import ops as web_ops

    hdrs = reply.get("headers")
    return web_ops.extract_cache_headers(hdrs) if isinstance(hdrs, dict) else {}


def _resp_is_cache_hit(reply: dict[str, Any]) -> bool:
    from hackbot.surfaces.web import ops as web_ops

    hdrs = reply.get("headers")
    return web_ops.is_cache_hit(hdrs) if isinstance(hdrs, dict) else False


def _is_2xx(status: int) -> bool:
    return 200 <= status < 300


def _call_with_headers(
    http_caller: Callable[..., dict[str, Any]],
    actor: str,
    method: str,
    url: str,
    body: Any,
    headers: dict[str, str] | None,
) -> dict[str, Any]:
    clean = _strip_credential_headers(headers)
    if clean is None:
        return http_caller(actor, method, url, body)
    return http_caller(actor, method, url, body, clean)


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
        body: Any = None,
        headers: dict[str, str] | None = None,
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
            reply = _call_with_headers(http_caller, actor_probe, method, url, body, headers)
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
            rbody = receipt_body(reply)
            canary = str(row["canary_token"] or "")
            canary_hit = bool(canary and canary in rbody)
            suspicious = (200 <= status < 300) and (canary_hit or len(rbody.strip()) > 2)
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
        *,
        body: Any = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Compare response status/length across multiple actors (user_a vs user_b vs admin)."""
        matrix: dict[str, dict[str, Any]] = {}
        for act in actors:
            rep = _call_with_headers(http_caller, act, method, url, body, headers)
            if rep.get("ok") is False and rep.get("flow_id") is None:
                matrix[act] = {"error": rep.get("error")}
                continue
            rbody = receipt_body(rep)
            matrix[act] = {
                "status": int(rep.get("status", 0)),
                "body_len": len(rbody),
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
        headers: dict[str, str] | None = None,
        actors: tuple[str, ...] = ("unauth", "user_a", "user_b", "admin"),
        resume_checkpoint_id: str | None = None,
    ) -> dict[str, Any]:
        """Multi-actor response diff with volatile-field masking + HTTP-200 silent-noop detection.

        The owner (`user_a`) sets the baseline signature; any lower-privilege or peer actor returning a non-noop
        2xx body whose masked signature matches the owner's is flagged `same_as_owner` (candidate BOLA/BFLA).
        Admin/higher-privilege actors and `silent_noop` rows are excluded from `same_as_owner`.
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
            reply = _call_with_headers(http_caller, act, method, url, body, headers)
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
        owner_is_priv = is_privileged_actor(owner_actor or "")
        owner_is_noop = bool(owner_actor and rows.get(owner_actor, {}).get("silent_noop"))
        for act, row in rows.items():
            if act == owner_actor or "error" in row:
                continue
            if is_privileged_actor(act) and (not owner_is_priv or act.lower() in ("superadmin", "superuser")):
                continue
            if row.get("silent_noop") or owner_is_noop:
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

    def _resolve_readback_url_from_objects(
        self,
        target_id: str,
        owner_objs: list[Any],
        matched_pairs: list[tuple[str, str]],
    ) -> str | None:
        """Resolve a GET read-back URL from `actor_objects.read_verify_flow_id` for matched owner objects."""
        pair_set = set(matched_pairs)
        for o in owner_objs:
            if (str(o["field_name"]), str(o["value"])) not in pair_set:
                continue
            rv_fid = o["read_verify_flow_id"] if "read_verify_flow_id" in o.keys() else None
            if not rv_fid:
                continue
            obs = self.store.get_observation(str(rv_fid))
            if not obs or str(obs["target_id"]) != target_id or str(obs["method"]).upper() != "GET":
                continue
            fpath = Path(str(obs["flow_file_ref"] or ""))
            if fpath.is_file():
                try:
                    with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                        raw = json.loads(gz.read())
                    if isinstance(raw, dict) and raw.get("url"):
                        return str(raw["url"])
                except (OSError, ValueError):
                    pass
            return f"https://{obs['host']}{obs['path_shape']}"
        return None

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
        readback_url: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Graft `from_actor`'s foreign-key IDs into the request body, send it as `as_actor`, filter
        silent no-ops via `ops.is_silent_noop()`, and perform fail-closed read-back GET verification
        using explicit `readback_url` or `actor_objects.read_verify_flow_id`."""
        owner_objs = self.store.list_actor_objects(target_id, actor=from_actor)
        # Preserve dict/list JSON payloads so http_caller infers Content-Type: application/json cleanly
        parsed_base = base_body
        if isinstance(base_body, str) and base_body.lstrip().startswith(("{", "[")):
            try:
                parsed_base = json.loads(base_body)
            except ValueError:
                parsed_base = base_body
        grafted_body, grafted_fields, matched_owner_fields = graft_ids_into_body(parsed_base, owner_objs)
        if not grafted_fields and not matched_owner_fields:
            return {
                "from_actor": from_actor,
                "as_actor": as_actor,
                "grafted_fields": [],
                "matched_owner_fields": [],
                "flow_id": None,
                "status": None,
                "error": None,
                "signals": [],
                "skipped": True,
                "silent_noop": False,
                "cross_tenant_write": None,
            }
        matched_pairs = [(g["field"], g["to"]) for g in grafted_fields] + [
            (m["field"], m["value"]) for m in matched_owner_fields
        ]
        effective_readback_url = readback_url or self._resolve_readback_url_from_objects(
            target_id, owner_objs, matched_pairs
        )
        rb_before_reply: dict[str, Any] | None = None
        rb_before_body: str | None = None
        if effective_readback_url:
            rb_before_reply = _call_with_headers(http_caller, from_actor, "GET", effective_readback_url, None, None)
            if 200 <= int(rb_before_reply.get("status", 0)) < 300:
                rb_before_body = receipt_body(rb_before_reply)

        reply = _call_with_headers(http_caller, as_actor, base_method, base_url, grafted_body, headers)
        out: dict[str, Any] = {
            "from_actor": from_actor,
            "as_actor": as_actor,
            "grafted_fields": grafted_fields,
            "matched_owner_fields": matched_owner_fields,
            "flow_id": reply.get("flow_id"),
            "error": reply.get("error"),
            "signals": reply.get("signals", []),
        }
        if reply.get("ok") is False and reply.get("flow_id") is None:
            out["status"] = None
            out["silent_noop"] = False
            return out
        status = int(reply.get("status", 0))
        rbody = receipt_body(reply)
        signals = [str(s) for s in (reply.get("signals") or [])]
        silent_noop = ("EMPTY_200_NOOP" in signals) or is_silent_noop(base_method, status, rbody)
        out["status"] = status
        out["silent_noop"] = silent_noop

        readback_changed: bool | None = None
        if effective_readback_url and 200 <= status < 300 and not silent_noop:
            rb_after_reply = _call_with_headers(http_caller, from_actor, "GET", effective_readback_url, None, None)
            rb_after_status = int(rb_after_reply.get("status", 0))
            rb_after_body = receipt_body(rb_after_reply) if 200 <= rb_after_status < 300 else None
            if rb_after_status == 404:
                readback_changed = base_method.upper() == "DELETE" and rb_before_body is not None
            else:
                readback_changed = has_genuine_state_change(rb_before_body, rb_after_body)
            out["readback_url"] = effective_readback_url
            out["readback_flow_id"] = rb_after_reply.get("flow_id")
            out["readback_changed"] = readback_changed
            if rb_before_reply is not None and rb_before_body is not None and rb_after_body is not None:
                out["readback_diff"] = diff_flows(
                    {**rb_before_reply, "body": rb_before_body},
                    {**rb_after_reply, "body": rb_after_body},
                )

        canary_signals = [s for s in signals if s.startswith("CANARY_LEAK")]
        if verify_canary:
            out["canary_leak"] = bool(canary_signals)
            out["canary_signals"] = canary_signals
            is_write_2xx = (
                base_method.upper() in ("POST", "PUT", "PATCH", "DELETE")
                and 200 <= status < 300
                and bool(grafted_fields or matched_owner_fields)
            )
            if silent_noop:
                out["cross_tenant_write"] = False
            else:
                # Fail closed: require either a verified cross-actor canary leak or a confirmed read-back diff.
                out["cross_tenant_write"] = bool(canary_signals) or (is_write_2xx and bool(readback_changed))
            if is_write_2xx and not silent_noop and not out["cross_tenant_write"]:
                out["self_mutated_warning"] = (
                    f"HTTP {status} {base_method.upper()} sent as {as_actor!r} succeeded with no cross-tenant "
                    f"impact on {from_actor!r} — the server may have modified {as_actor!r}'s own record."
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
        headers: dict[str, str] | None = None,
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
            reply = _call_with_headers(http_caller, a, m, u, b, headers)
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
        candidates = discover_2xx_get_endpoints(
            self.store,
            target_id,
            owner_actor=owner_actor,
            limit=limit,
            max_limit=50,
            path_filter=path_filter,
            fallback_non_unauth=False,
            body_sig_fn=body_signature,
        )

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
        candidates = discover_2xx_get_endpoints(
            self.store,
            target_id,
            owner_actor=owner_actor,
            limit=limit,
            max_limit=25,
            path_filter=path_filter,
            fallback_non_unauth=True,
            body_sig_fn=None,
        )
        urls = [ep["url"] for ep in candidates]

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
            if not isinstance(parsed_body, (dict, list)):
                continue
            _grafted_obj, grafted_fields, matched_owner_fields = graft_ids_into_body(parsed_body, owner_objs)
            if not grafted_fields and not matched_owner_fields:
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

    # ----------------------------------------------------- v8 cache probes
    def cache_poison_probe(
        self,
        url: str,
        http_caller: Callable[..., dict[str, Any]],
        *,
        actor: str = "unauth",
        method: str = "GET",
        max_requests: int = 20,
    ) -> dict[str, Any]:
        """Bounded, cache-buster-isolated unkeyed-header cache probe (<= 20 requests)."""
        eff_method = method.upper()
        cap = max(4, min(int(max_requests), 20))
        requests_sent = 0
        stopped_reason: str | None = None

        def _abort(
            reason: str,
            warning: str,
            *,
            baseline: dict[str, Any] | None = None,
            candidates: list[dict[str, Any]] | None = None,
        ) -> dict[str, Any]:
            cands = candidates or []
            return {
                "ok": True,
                "mode": "cache-poison",
                "url": url,
                "method": eff_method,
                "actor": actor,
                "requests_sent": requests_sent,
                "baseline": baseline or {},
                "headers_tested": len(cands),
                "candidates": cands,
                "confirmed": [c for c in cands if c.get("persisted")],
                "incomplete": True,
                "stopped_reason": reason,
                "warning": warning,
            }

        # 1. Two-request baseline stability check on a unique cache-buster URL
        base_tok = secrets.token_hex(4)
        base_url = _with_cache_buster(url, base_tok)
        b1 = _call_with_headers(http_caller, actor, eff_method, base_url, None, {})
        requests_sent += 1
        stop = _is_hard_stop_error(b1)
        if stop:
            return _abort(stop, f"INCOMPLETE: cache-poison stopped early during baseline 1 due to {stop}")
        if b1.get("ok") is False and b1.get("flow_id") is None:
            err = str(b1.get("error") or "baseline_1_failed")
            return _abort(err, f"INCOMPLETE: cache-poison baseline 1 failed ({err})")

        b2 = _call_with_headers(http_caller, actor, eff_method, base_url, None, {})
        requests_sent += 1
        stop = _is_hard_stop_error(b2)
        if stop:
            return _abort(stop, f"INCOMPLETE: cache-poison stopped early during baseline 2 due to {stop}")
        if b2.get("ok") is False and b2.get("flow_id") is None:
            err = str(b2.get("error") or "baseline_2_failed")
            return _abort(err, f"INCOMPLETE: cache-poison baseline 2 failed ({err})")

        base_status_1 = int(b1.get("status") or 0)
        base_status_2 = int(b2.get("status") or 0)
        base_body_1 = receipt_body(b1)
        base_body_2 = receipt_body(b2)
        base_loc_1 = _resp_header(b1, "location")
        base_sig_1 = body_signature(base_body_1)
        base_sig_2 = body_signature(base_body_2)
        baseline_info: dict[str, Any] = {
            "url": base_url,
            "cache_buster": base_tok,
            "status": base_status_1,
            "flow_id_1": b1.get("flow_id"),
            "flow_id_2": b2.get("flow_id"),
            "stable_body": base_sig_1 == base_sig_2,
            "cache_headers": _resp_cache_headers(b2),
        }
        if base_status_1 != base_status_2:
            reason = f"non_idempotent_baseline_{base_status_1}_to_{base_status_2}"
            return _abort(
                reason,
                f"INCOMPLETE: identical baseline requests changed status ({base_status_1} -> {base_status_2}) on {base_url}",
                baseline=baseline_info,
            )

        req_scheme = (urlsplit(url).scheme or "https").lower()
        alt_scheme = "http" if req_scheme == "https" else "https"
        header_specs: tuple[tuple[str, Callable[[str], tuple[str, str]]], ...] = (
            ("X-Forwarded-Host", lambda t: (f"hb-{t}.invalid", f"hb-{t}.invalid")),
            ("X-Forwarded-Scheme", lambda _t: (alt_scheme, f"{alt_scheme}://")),
            ("X-Original-URL", lambda t: (f"/hb-orig-{t}", f"/hb-orig-{t}")),
            ("X-Rewrite-URL", lambda t: (f"/hb-rewrite-{t}", f"/hb-rewrite-{t}")),
            ("X-Host", lambda t: (f"hb-{t}.invalid", f"hb-{t}.invalid")),
            ("Forwarded", lambda t: (f"host=hb-{t}.invalid;proto={alt_scheme}", f"hb-{t}.invalid")),
            ("X-Forwarded-Port", lambda _t: ("13379", "13379")),
        )

        candidates: list[dict[str, Any]] = []
        headers_tested = 0
        for hdr_name, builder in header_specs:
            if requests_sent >= cap:
                stopped_reason = "request_cap_reached"
                break
            tok = secrets.token_hex(4)
            hdr_val, canary = builder(tok)
            probe_url = _with_cache_buster(url, tok)
            pres = _call_with_headers(http_caller, actor, eff_method, probe_url, None, {hdr_name: hdr_val})
            requests_sent += 1
            stop = _is_hard_stop_error(pres)
            if stop:
                stopped_reason = stop
                break
            headers_tested += 1
            if pres.get("ok") is False and pres.get("flow_id") is None:
                continue

            p_status = int(pres.get("status") or 0)
            p_body = receipt_body(pres)
            p_loc = _resp_header(pres, "location")
            vary_raw = _resp_header(pres, "vary")
            vary_tokens = {v.strip().lower() for v in vary_raw.split(",") if v.strip()}
            is_keyed = "*" in vary_tokens or hdr_name.lower() in vary_tokens

            if hdr_name == "X-Forwarded-Scheme":
                reflected_body = False
                reflected_loc = p_loc.lower().startswith(canary) and not base_loc_1.lower().startswith(canary)
            else:
                reflected_body = bool(canary and canary in p_body and canary not in base_body_1)
                reflected_loc = bool(canary and canary in p_loc and canary not in base_loc_1)
            status_changed = p_status != base_status_1

            if not (reflected_body or reflected_loc or status_changed):
                continue

            entry: dict[str, Any] = {
                "header": hdr_name,
                "payload": hdr_val,
                "probe_url": probe_url,
                "cache_buster": tok,
                "status": p_status,
                "keyed_in_vary": is_keyed,
                "vary": vary_raw,
                "reflected_in_body": reflected_body,
                "reflected_in_location": reflected_loc,
                "status_changed": status_changed,
                "poison_flow_id": pres.get("flow_id"),
                "verify_flow_id": None,
                "persisted": False,
                "cache_headers": _resp_cache_headers(pres),
            }

            # 3. Clean-header follow-up on the exact same busted URL to confirm cache storage
            if not is_keyed and requests_sent < cap:
                vres = _call_with_headers(http_caller, actor, eff_method, probe_url, None, {})
                requests_sent += 1
                stop = _is_hard_stop_error(vres)
                if stop:
                    candidates.append(entry)
                    stopped_reason = stop
                    break
                if not (vres.get("ok") is False and vres.get("flow_id") is None):
                    v_status = int(vres.get("status") or 0)
                    v_body = receipt_body(vres)
                    v_loc = _resp_header(vres, "location")
                    # Storage proof on the CLEAN follow-up: the canary itself comes back (only a cache can replay it),
                    # or the poisoned status repeats on a response the cache marks as a HIT. A bare status repeat
                    # without a HIT is origin behaviour, not a stored reflection.
                    v_hit = _resp_is_cache_hit(vres)
                    status_stored = status_changed and v_status == p_status and v_hit
                    if hdr_name == "X-Forwarded-Scheme":
                        v_ref_loc = v_loc.lower().startswith(canary) and not base_loc_1.lower().startswith(canary)
                        persisted = v_ref_loc or status_stored
                    else:
                        persisted = (reflected_body and canary in v_body) or (reflected_loc and canary in v_loc) or status_stored
                    entry["verify_flow_id"] = vres.get("flow_id")
                    entry["verify_status"] = v_status
                    entry["persisted"] = bool(persisted)
                    entry["verify_cache_headers"] = _resp_cache_headers(vres)

            candidates.append(entry)

        confirmed = [c for c in candidates if c.get("persisted")]
        out: dict[str, Any] = {
            "ok": True,
            "mode": "cache-poison",
            "url": url,
            "method": eff_method,
            "actor": actor,
            "requests_sent": requests_sent,
            "baseline": baseline_info,
            "headers_tested": headers_tested,
            "candidates": candidates,
            "confirmed": confirmed,
        }
        if stopped_reason:
            out["incomplete"] = True
            out["stopped_reason"] = stopped_reason
            out["warning"] = (
                f"INCOMPLETE: cache-poison probe stopped early due to {stopped_reason} "
                f"after {headers_tested}/{len(header_specs)} headers"
            )
        return out

    def cache_deception_probe(
        self,
        target_id: str,
        url: str,
        http_caller: Callable[..., dict[str, Any]],
        *,
        actor_owner: str = "user_a",
        actor_unauth: str = "unauth",
        method: str = "GET",
        max_requests: int = 20,
    ) -> dict[str, Any]:
        """Bounded, cache-buster-isolated path-normalization cache deception probe (<= 20 requests)."""
        eff_method = method.upper()
        cap = max(4, min(int(max_requests), 20))
        requests_sent = 0
        stopped_reason: str | None = None

        owner_canaries = [
            str(o["canary_token"]).strip()
            for o in self.store.list_actor_objects(target_id, actor=actor_owner)
            if str(o["canary_token"] or "").strip()
        ]

        def _abort(
            reason: str,
            warning: str,
            *,
            baseline: dict[str, Any] | None = None,
            variants: list[dict[str, Any]] | None = None,
        ) -> dict[str, Any]:
            vlist = variants or []
            return {
                "ok": True,
                "mode": "cache-deception",
                "url": url,
                "method": eff_method,
                "actor_owner": actor_owner,
                "actor_unauth": actor_unauth,
                "requests_sent": requests_sent,
                "baseline": baseline or {},
                "variants": vlist,
                "confirmed": [v for v in vlist if v.get("confirmed")],
                "incomplete": True,
                "stopped_reason": reason,
                "warning": warning,
            }

        # 1. Baseline authenticated vs unauthenticated on unique cache-buster URLs
        base_tok = secrets.token_hex(4)
        base_url = _with_cache_buster(url, base_tok)
        owner_base = http_caller(actor_owner, eff_method, base_url, None)
        requests_sent += 1
        stop = _is_hard_stop_error(owner_base)
        if stop:
            return _abort(stop, f"INCOMPLETE: cache-deception stopped early during owner baseline due to {stop}")

        unauth_tok = secrets.token_hex(4)
        unauth_base_url = _with_cache_buster(url, unauth_tok)
        unauth_base = http_caller(actor_unauth, eff_method, unauth_base_url, None)
        requests_sent += 1
        stop = _is_hard_stop_error(unauth_base)
        if stop:
            return _abort(stop, f"INCOMPLETE: cache-deception stopped early during unauth baseline due to {stop}")

        unauth_base_body = receipt_body(unauth_base)
        unauth_base_sig = body_signature(unauth_base_body)
        baseline_info: dict[str, Any] = {
            "owner_url": base_url,
            "owner_status": int(owner_base.get("status") or 0),
            "owner_flow_id": owner_base.get("flow_id"),
            "unauth_url": unauth_base_url,
            "unauth_status": int(unauth_base.get("status") or 0),
            "unauth_flow_id": unauth_base.get("flow_id"),
        }

        variants_out: list[dict[str, Any]] = []
        for suffix, label in _CACHE_DECEPTION_VARIANTS:
            if requests_sent >= cap:
                stopped_reason = "request_cap_reached"
                break
            tok = secrets.token_hex(4)
            variant_url = _with_cache_buster(_append_deception_suffix(url, suffix), tok)

            ores = http_caller(actor_owner, eff_method, variant_url, None)
            requests_sent += 1
            stop = _is_hard_stop_error(ores)
            if stop:
                stopped_reason = stop
                break
            if ores.get("ok") is False and ores.get("flow_id") is None:
                continue

            o_status = int(ores.get("status") or 0)
            o_body = receipt_body(ores)
            o_sig = body_signature(o_body)
            entry: dict[str, Any] = {
                "variant": suffix,
                "label": label,
                "url": variant_url,
                "cache_buster": tok,
                "owner_status": o_status,
                "owner_flow_id": ores.get("flow_id"),
                "unauth_status": None,
                "unauth_flow_id": None,
                "canary_leaked": [],
                "body_matched_owner": False,
                "confirmed": False,
                "owner_cache_headers": _resp_cache_headers(ores),
            }

            if _is_2xx(o_status) and o_body.strip() and requests_sent < cap:
                ures = http_caller(actor_unauth, eff_method, variant_url, None)
                requests_sent += 1
                stop = _is_hard_stop_error(ures)
                if stop:
                    variants_out.append(entry)
                    stopped_reason = stop
                    break
                if not (ures.get("ok") is False and ures.get("flow_id") is None):
                    u_status = int(ures.get("status") or 0)
                    u_body = receipt_body(ures)
                    u_sig = body_signature(u_body)
                    leaked_canaries = [c for c in owner_canaries if c in u_body and c not in unauth_base_body]
                    body_matched = (
                        _is_2xx(u_status)
                        and len(u_body.strip()) >= 32
                        and u_sig == o_sig
                        and u_sig != unauth_base_sig
                    )
                    entry["unauth_status"] = u_status
                    entry["unauth_flow_id"] = ures.get("flow_id")
                    entry["canary_leaked"] = leaked_canaries
                    entry["body_matched_owner"] = bool(body_matched)
                    entry["unauth_cache_headers"] = _resp_cache_headers(ures)
                    entry["confirmed"] = bool(_is_2xx(u_status) and (leaked_canaries or body_matched))

            variants_out.append(entry)

        confirmed = [v for v in variants_out if v.get("confirmed")]
        out: dict[str, Any] = {
            "ok": True,
            "mode": "cache-deception",
            "url": url,
            "method": eff_method,
            "actor_owner": actor_owner,
            "actor_unauth": actor_unauth,
            "requests_sent": requests_sent,
            "baseline": baseline_info,
            "variants": variants_out,
            "confirmed": confirmed,
        }
        if stopped_reason:
            out["incomplete"] = True
            out["stopped_reason"] = stopped_reason
            out["warning"] = (
                f"INCOMPLETE: cache-deception probe stopped early due to {stopped_reason} "
                f"after {len(variants_out)}/{len(_CACHE_DECEPTION_VARIANTS)} variants"
            )
        return out

    # ----------------------------------------------------- v8 parser differential sweep
    def parser_diff(
        self,
        target_id: str,
        url: str,
        http_caller: HttpCallFn,
        *,
        method: str = "POST",
        actor: str = "user_a",
        body: Any = None,
        headers: dict[str, str] | None = None,
        max_probes: int = 16,
        resume_checkpoint_id: str | None = None,
        checkpoint_out: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Deterministic bounded parser-differential sweep for real-world Web/API validation bypasses:
        - Content-Type switching (`application/json` <-> `application/x-www-form-urlencoded` / `multipart/form-data`)
        - Express/PHP/Rails bracket & array coercion (`field[]=v`, `field[0]=v`)
        - JSON type confusion (`[v]`, `{}`, `null`)
        - HTTP Parameter Pollution (`field=hb-hpp-probe&field=v`)
        Enforces 2-baseline idempotency/stability checks, volatile-key masking, and checkpoint resume.
        """
        eff_method = method.upper()
        spec = _extract_parser_diff_inputs(url, eff_method, body, headers)
        base_kind = str(spec["kind"])
        base_url = str(spec["base_url"])
        base_body = spec["base_body"]
        base_headers = dict(spec["base_headers"])
        mutable_keys: list[str] = list(spec["mutable_keys"])
        probe_cap = max(4, min(int(max_probes), 20))

        mutations = _build_parser_diff_mutations(spec, max_mutations=probe_cap)
        op_kind = "parser_diff"
        params_hash = compute_sweep_params_hash(
            op_kind,
            url=url,
            method=eff_method,
            actor=actor,
            kind=base_kind,
            keys=mutable_keys,
            count=len(mutations),
        )
        start_idx = 0
        saved_probes: list[dict[str, Any]] = []
        saved_diffs: list[dict[str, Any]] = []
        saved_crashes: list[dict[str, Any]] = []
        base_meta: dict[str, Any] = {}
        if resume_checkpoint_id:
            start_idx, saved = _load_resume_checkpoint(
                self.store,
                resume_checkpoint_id,
                target_id=target_id,
                op_kind=op_kind,
                params_hash=params_hash,
            )
            if isinstance(saved, dict):
                saved_probes = [p for p in (saved.get("probes") or []) if isinstance(p, dict)]
                saved_diffs = [d for d in (saved.get("differentials") or []) if isinstance(d, dict)]
                saved_crashes = [c for c in (saved.get("crash_anomalies") or []) if isinstance(c, dict)]
                base_meta = dict(saved.get("baseline") or {})

        requests_sent = 0
        # Always establish/refresh 2-request baseline stability before executing mutations.
        b1 = _call_with_headers(http_caller, actor, eff_method, url, base_body, base_headers or None)
        requests_sent += 1
        stop1 = _is_hard_stop_error(b1)
        if stop1 or (b1.get("ok") is False and b1.get("flow_id") is None):
            err1 = stop1 or str(b1.get("error") or "baseline_failed")
            return {
                "ok": False if stop1 is None else True,
                "mode": "parser-diff",
                "url": url,
                "method": eff_method,
                "actor": actor,
                "requests_sent": requests_sent,
                "differentials": saved_diffs,
                "crash_anomalies": saved_crashes,
                "probes": saved_probes,
                "incomplete": True,
                "stopped_reason": err1,
                **({"error": err1} if stop1 is None else {}),
            }

        b1_status = int(b1.get("status") or 0)
        b1_body = receipt_body(b1)
        b1_sig = body_signature(b1_body)

        b2 = _call_with_headers(http_caller, actor, eff_method, url, base_body, base_headers or None)
        requests_sent += 1
        stop2 = _is_hard_stop_error(b2)
        if stop2 or (b2.get("ok") is False and b2.get("flow_id") is None):
            err2 = stop2 or str(b2.get("error") or "baseline_2_failed")
            return {
                "ok": True,
                "mode": "parser-diff",
                "url": url,
                "method": eff_method,
                "actor": actor,
                "requests_sent": requests_sent,
                "baseline": {"status": b1_status, "flow_id": b1.get("flow_id"), "encoding": base_kind},
                "differentials": saved_diffs,
                "crash_anomalies": saved_crashes,
                "probes": saved_probes,
                "incomplete": True,
                "stopped_reason": err2,
            }

        b2_status = int(b2.get("status") or 0)
        b2_body = receipt_body(b2)
        if b2_status != b1_status:
            return {
                "ok": True,
                "mode": "parser-diff",
                "url": url,
                "method": eff_method,
                "actor": actor,
                "requests_sent": requests_sent,
                "stable": False,
                "aborted_reason": f"non_idempotent_baseline_{b1_status}_to_{b2_status}",
                "baseline": {
                    "status": b1_status,
                    "status_2": b2_status,
                    "flow_id": b1.get("flow_id"),
                    "flow_id_2": b2.get("flow_id"),
                    "encoding": base_kind,
                },
                "differentials": saved_diffs,
                "crash_anomalies": saved_crashes,
                "probes": saved_probes,
            }

        volatile_keys, eff_b1_sig, unstable_body = _stabilize_two_baselines(b1_body, b2_body, b1_sig)
        units_b1 = extract_semantic_units(b1_body, _resp_header(b1, "content-type"))
        units_b2 = extract_semantic_units(b2_body, _resp_header(b2, "content-type"))
        b1_json_keys = _top_json_keys(b1_body)
        baseline_info = base_meta or {
            "status": b1_status,
            "flow_id": b1.get("flow_id"),
            "flow_id_2": b2.get("flow_id"),
            "encoding": base_kind,
            "mutable_params": mutable_keys,
            "unstable_body": unstable_body,
        }

        probes_out: list[dict[str, Any]] = list(saved_probes)
        diffs_out: list[dict[str, Any]] = list(saved_diffs)
        crashes_out: list[dict[str, Any]] = list(saved_crashes)
        seen_diff_keys = {(str(d.get("variant")), str(d.get("param")), str(d.get("classification"))) for d in diffs_out}
        stopped_reason: str | None = None
        stopped_idx: int | None = None
        checkpoint_id: str | None = None

        for idx, mut in enumerate(mutations):
            if idx < start_idx:
                continue
            reply = _call_with_headers(
                http_caller,
                actor,
                mut["method"],
                mut["url"],
                mut["body"],
                mut["headers"] or None,
            )
            requests_sent += 1
            stop = _is_hard_stop_error(reply)
            if stop:
                checkpoint_id = self.store.save_sweep_checkpoint(
                    target_id=target_id,
                    op_kind=op_kind,
                    params_hash=params_hash,
                    cursor_index=idx,
                    completed_json=json.dumps(
                        {
                            "probes": probes_out,
                            "differentials": diffs_out,
                            "crash_anomalies": crashes_out,
                            "baseline": baseline_info,
                        },
                        ensure_ascii=True,
                    ),
                    stopped_reason=stop,
                    status="incomplete",
                    checkpoint_id=resume_checkpoint_id,
                )
                stopped_reason = stop
                stopped_idx = idx
                break
            if reply.get("ok") is False and reply.get("flow_id") is None:
                probes_out.append(
                    {
                        "variant": mut["variant"],
                        "kind": mut["kind"],
                        "param": mut.get("param"),
                        "error": reply.get("error"),
                    }
                )
                continue

            m_status = int(reply.get("status") or 0)
            m_body = receipt_body(reply)
            m_ct = _resp_header(reply, "content-type")
            m_sig = _effective_body_sig(m_body, volatile_keys)
            m_noop = is_silent_noop(mut["method"], m_status, m_body)
            m_json_err = _looks_like_json_error(m_body)
            m_units = extract_semantic_units(m_body, m_ct)

            classification: str | None = None
            is_expected_json_415_recovery = b1_status == 415 and mut.get("encoding") == "json"
            if (
                b1_status in (400, 401, 403, 404, 415, 422)
                and not is_expected_json_415_recovery
                and 200 <= m_status < 300
                and not m_noop
                and not m_json_err
            ):
                classification = "status_bypass"
            elif (
                b1_status in (400, 401, 403, 404, 415, 422)
                and not is_expected_json_415_recovery
                and m_status in (301, 302, 303, 307, 308)
            ):
                loc = _resp_header(reply, "location").lower()
                if loc and not any(tok in loc for tok in ("/login", "/signin", "/auth")):
                    classification = "redirect_bypass"
            elif (
                200 <= b1_status < 300
                and 200 <= m_status < 300
                and mut["kind"] == "csrf_bypass"
                and not m_noop
                and not m_json_err
            ):
                classification = "csrf_accepted_without_valid_token"
            elif (
                200 <= b1_status < 300
                and 200 <= m_status < 300
                and mut["kind"] == "ct_switch"
                and mut.get("encoding") != base_kind
                and not m_noop
                and not m_json_err
            ):
                if base_kind == "json" and mut.get("encoding") in ("form", "multipart"):
                    classification = "ct_switch_csrf_surface"
                elif base_kind == "form" and mut.get("encoding") == "json":
                    classification = "ct_switch_json_accepted"
            elif (
                200 <= b1_status < 300
                and 200 <= m_status < 300
                and mut["kind"] not in ("ct_switch", "csrf_bypass")
                and not m_noop
                and not m_json_err
                and m_sig != eff_b1_sig
                and not unstable_body
                and (m_units != units_b1 and m_units != units_b2 or _top_json_keys(m_body) > b1_json_keys)
            ):
                classification = "semantic_body_diff"
            elif b1_status < 500 and 500 <= m_status < 600:
                crashes_out.append(
                    {
                        "variant": mut["variant"],
                        "kind": mut["kind"],
                        "param": mut.get("param"),
                        "encoding": mut.get("encoding"),
                        "status": m_status,
                        "flow_id": reply.get("flow_id"),
                    }
                )

            probe_rec: dict[str, Any] = {
                "variant": mut["variant"],
                "kind": mut["kind"],
                "param": mut.get("param"),
                "encoding": mut.get("encoding"),
                "status": m_status,
                "flow_id": reply.get("flow_id"),
                "classification": classification,
            }
            probes_out.append(probe_rec)
            if classification:
                dkey = (str(mut["variant"]), str(mut.get("param")), classification)
                if dkey not in seen_diff_keys:
                    seen_diff_keys.add(dkey)
                    diffs_out.append(
                        {
                            **probe_rec,
                            "url": mut["url"],
                            "method": mut["method"],
                            "baseline_status": b1_status,
                            "baseline_flow_id": b1.get("flow_id"),
                        }
                    )

        out: dict[str, Any] = {
            "ok": True,
            "mode": "parser-diff",
            "url": url,
            "method": eff_method,
            "actor": actor,
            "stable": True,
            "requests_sent": requests_sent,
            "baseline": baseline_info,
            "differentials": diffs_out,
            "findings": diffs_out,
            "crash_anomalies": crashes_out,
            "probes": probes_out,
        }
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
                cursor_index=len(mutations),
                completed_json=json.dumps(
                    {
                        "probes": probes_out,
                        "differentials": diffs_out,
                        "crash_anomalies": crashes_out,
                        "baseline": baseline_info,
                    },
                    ensure_ascii=True,
                ),
            )
            out["resumed_from"] = resume_checkpoint_id
            out["checkpoint_completed"] = True
            self.last_checkpoint = {"resumed_from": resume_checkpoint_id, "checkpoint_completed": True}
        else:
            self.last_checkpoint = {}
        if checkpoint_out is not None:
            checkpoint_out.update(self.last_checkpoint)
        return out

    def parser_diff_auto_surface(
        self,
        target_id: str,
        http_caller: HttpCallFn,
        *,
        actor: str = "user_a",
        limit: int = 8,
        max_total_requests: int = 96,
        path_filter: str | None = None,
        discovered_forms: list[dict[str, Any]] | None = None,
        openapi_specs: list[dict[str, Any]] | None = None,
        skip_account_creation: bool | None = None,
    ) -> dict[str, Any]:
        """Auto-discover safe input-accepting endpoints from forms, OpenAPI ops, and observed flows, then run `parser_diff`."""
        lim = max(1, min(int(limit), 20))
        req_cap = max(8, min(int(max_total_requests), 180))
        flt_rx = re.compile(path_filter, re.I) if path_filter else None
        eff_skip_signup = (str(actor or "").strip().lower() == "unauth") if skip_account_creation is None else bool(skip_account_creation)

        t = self.store.get_target(target_id)
        shared = Path(str(t["shared_folder"])) if (t is not None and t["shared_folder"]) else None
        candidates = _collect_parser_diff_targets(
            self.store,
            target_id,
            shared=shared,
            limit=lim,
            path_filter_re=flt_rx,
            discovered_forms=discovered_forms,
            openapi_specs=openapi_specs,
            skip_account_creation=eff_skip_signup,
        )
        if not candidates:
            return {
                "ok": True,
                "auto_surface": True,
                "mode": "parser-diff",
                "actor": actor,
                "endpoints_discovered": 0,
                "endpoints_checked": 0,
                "requests_sent": 0,
                "differentials": [],
                "findings": [],
                "crash_anomalies": [],
                "results": [],
            }

        results: list[dict[str, Any]] = []
        all_diffs: list[dict[str, Any]] = []
        all_crashes: list[dict[str, Any]] = []
        stopped_reason: str | None = None
        total_reqs = 0
        for cand in candidates:
            remaining_reqs = req_cap - total_reqs
            if remaining_reqs < 4:
                break
            res = self.parser_diff(
                target_id,
                str(cand["url"]),
                http_caller,
                method=str(cand["method"]),
                actor=actor,
                body=cand.get("body"),
                headers=cand.get("headers"),
                max_probes=min(14, max(4, remaining_reqs - 2)),
            )
            total_reqs += int(res.get("requests_sent") or 0)
            results.append(res)
            all_diffs.extend(res.get("differentials") or [])
            all_crashes.extend(res.get("crash_anomalies") or [])
            if res.get("stopped_reason"):
                stopped_reason = str(res["stopped_reason"])
                break

        return {
            "ok": True,
            "auto_surface": True,
            "mode": "parser-diff",
            "actor": actor,
            "endpoints_discovered": len(candidates),
            "endpoints_checked": len(results),
            "requests_sent": total_reqs,
            "differential_count": len(all_diffs),
            "differentials": all_diffs,
            "findings": all_diffs,
            "crash_anomalies": all_crashes,
            "results": results,
            **(
                {
                    "stopped_reason": stopped_reason,
                    "incomplete": True,
                    "warning": (
                        f"INCOMPLETE: auto parser-diff stopped early ({stopped_reason}) "
                        f"after {len(results)}/{len(candidates)} endpoints"
                    ),
                }
                if stopped_reason
                else {}
            ),
        }


def _stabilize_two_baselines(body1: str, body2: str, sig1: str) -> tuple[set[str], str, bool]:
    """Compare two baseline responses, returning `(volatile_json_keys, effective_sig1, unstable_non_json_body)`."""
    volatile_keys: set[str] = set()
    sig2 = body_signature(body2)
    if sig2 == sig1:
        return volatile_keys, sig1, False
    try:
        j1 = json.loads(body1)
        j2 = json.loads(body2)
    except ValueError:
        j1 = j2 = None
    if isinstance(j1, dict) and isinstance(j2, dict):
        _find_volatile_json_keys(j1, j2, volatile_keys)
        s1 = body_signature(json.dumps(_strip_json_keys(j1, volatile_keys), sort_keys=True))
        s2 = body_signature(json.dumps(_strip_json_keys(j2, volatile_keys), sort_keys=True))
        if s1 == s2:
            return volatile_keys, s1, False
    return volatile_keys, sig1, True


def _effective_body_sig(raw_body: str, volatile_keys: set[str]) -> str:
    if volatile_keys:
        try:
            parsed = json.loads(raw_body)
            if isinstance(parsed, dict):
                return body_signature(json.dumps(_strip_json_keys(parsed, volatile_keys), sort_keys=True))
        except ValueError:
            pass
    return body_signature(raw_body)


def _top_json_keys(raw_body: str) -> set[str]:
    s = (raw_body or "").strip()
    if not s.startswith("{"):
        return set()
    try:
        parsed = json.loads(s)
    except ValueError:
        return set()
    return {str(k) for k in parsed.keys()} if isinstance(parsed, dict) else set()


_PARSER_DIFF_PRIORITY_RE = re.compile(
    r"(?:code|token|key|id|role|tier|plan|org|tenant|team|user|owner|email|invite|partner|coupon|status|state|type|mode)",
    re.I,
)
_PARSER_DIFF_SKIP_PATH_RE = re.compile(
    r"(?:^|/)(?:logout|signout|sign[-_]?out|log[-_]?out|delete|destroy|remove|deactivate|cancel)(?:/|$)",
    re.I,
)
_PARSER_DIFF_UNAUTH_CREATE_SKIP_RE = re.compile(
    r"(?:^|/)(?:accounts|account|signup|sign[-_]?up|register|registration|users)(?:/|$)",
    re.I,
)
_PARSER_DIFF_SIGNUP_GATE_FIELD_RE = re.compile(
    r"(?:invite|introducer|referral|code|token|key|role|tier|plan|org|tenant|partner|coupon|access|secret)",
    re.I,
)
_PARSER_DIFF_CSRF_FIELDS = frozenset(
    {"_csrf", "csrf", "csrf_token", "xsrf_token", "_xsrf", "authenticity_token", "__requestverificationtoken"}
)


def _looks_like_json_error(body: str) -> bool:
    s = (body or "").strip()
    if not s.startswith("{"):
        return False
    try:
        obj = json.loads(s)
    except ValueError:
        return False
    if not isinstance(obj, dict):
        return False
    if obj.get("ok") is False or str(obj.get("status") or "").lower() == "error":
        return True
    err_keys = {"error", "errors", "error_description"}
    return bool(err_keys & {str(k).lower() for k in obj.keys()}) and not any(
        k in obj for k in ("token", "data", "user", "id", "account", "created", "updated")
    )


def _multipart_encode(pairs: list[tuple[str, str]], boundary: str = "----hbParserDiffBoundary7f3a") -> tuple[str, str]:
    chunks: list[str] = []
    for k, v in pairs:
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
            f"{v}\r\n"
        )
    chunks.append(f"--{boundary}--\r\n")
    return f"multipart/form-data; boundary={boundary}", "".join(chunks)


def _extract_parser_diff_inputs(
    url: str,
    method: str,
    body: Any,
    headers: dict[str, str] | None,
) -> dict[str, Any]:
    base_headers = dict(_strip_credential_headers(headers) or {})
    ct_val = ""
    for k, v in base_headers.items():
        if k.lower() == "content-type":
            ct_val = v.lower()
            break

    kind = "empty"
    pairs: list[tuple[str, str]] = []
    json_obj: dict[str, Any] | None = None
    eff_method = method.upper()
    parsed_u = urlsplit(url)
    q_pairs = [(k, v) for k, v in parse_qsl(parsed_u.query, keep_blank_values=True)]

    if isinstance(body, dict):
        kind = "json"
        json_obj = dict(body)
        if "content-type" not in {k.lower() for k in base_headers}:
            base_headers["Content-Type"] = "application/json"
        base_body: Any = json_obj
    elif isinstance(body, str) and body.strip():
        s = body.strip()
        parsed_j: Any = None
        if "application/json" in ct_val or s.startswith("{"):
            try:
                parsed_j = json.loads(s)
            except ValueError:
                parsed_j = None
        if isinstance(parsed_j, dict):
            kind = "json"
            json_obj = parsed_j
            if "content-type" not in {k.lower() for k in base_headers}:
                base_headers["Content-Type"] = "application/json"
            base_body = json_obj
        elif "application/x-www-form-urlencoded" in ct_val or ("=" in s and "\n" not in s and not s.startswith("<")):
            kind = "form"
            pairs = [(k, v) for k, v in parse_qsl(s, keep_blank_values=True)]
            if "content-type" not in {k.lower() for k in base_headers}:
                base_headers["Content-Type"] = "application/x-www-form-urlencoded"
            base_body = s
        else:
            base_body = body
    elif eff_method in ("GET", "HEAD") or q_pairs:
        kind = "query" if q_pairs else "empty"
        pairs = list(q_pairs)
        base_body = None
    else:
        base_body = body

    if kind == "json" and json_obj is not None:
        for k, v in json_obj.items():
            if isinstance(v, (str, int, float, bool)):
                s_val = ("true" if v else "false") if isinstance(v, bool) else str(v)
                pairs.append((str(k), s_val))

    indexed_candidates: list[tuple[int, int, str]] = []
    seen_k: set[str] = set()
    for idx, (k, _v) in enumerate(pairs):
        low = k.lower()
        if not k or low in _PARSER_DIFF_CSRF_FIELDS or k in seen_k:
            continue
        seen_k.add(k)
        prio = 0 if _PARSER_DIFF_PRIORITY_RE.search(k) else 1
        indexed_candidates.append((prio, idx, k))
    indexed_candidates.sort(key=lambda item: (item[0], item[1]))
    mutable_keys = [item[2] for item in indexed_candidates[:3]]

    return {
        "kind": kind,
        "base_url": url,
        "method": eff_method,
        "base_body": base_body,
        "base_headers": base_headers,
        "pairs": pairs,
        "json_obj": json_obj,
        "query_pairs": q_pairs,
        "mutable_keys": mutable_keys,
    }


def _build_parser_diff_mutations(spec: dict[str, Any], *, max_mutations: int = 16) -> list[dict[str, Any]]:
    kind = str(spec["kind"])
    url = str(spec["base_url"])
    eff_method = str(spec["method"])
    base_hdrs = {k: v for k, v in dict(spec["base_headers"]).items() if k.lower() != "content-type"}
    pairs: list[tuple[str, str]] = list(spec["pairs"])
    json_obj: dict[str, Any] | None = spec["json_obj"]
    mutable_keys: list[str] = list(spec["mutable_keys"])

    muts: list[dict[str, Any]] = []
    seen_sig: set[tuple[str, str, str, str]] = set()

    def _add(variant: str, m_kind: str, encoding: str, param: str | None, m_url: str, m_body: Any, m_ct: str | None) -> None:
        if len(muts) >= max_mutations:
            return
        hdrs = dict(base_hdrs)
        if m_ct:
            hdrs["Content-Type"] = m_ct
        body_key = json.dumps(m_body, sort_keys=True, ensure_ascii=True) if isinstance(m_body, (dict, list)) else str(m_body or "")
        sig = (eff_method, m_url, m_ct or "", body_key)
        if sig in seen_sig:
            return
        seen_sig.add(sig)
        muts.append(
            {
                "variant": variant,
                "kind": m_kind,
                "encoding": encoding,
                "param": param,
                "method": eff_method,
                "url": m_url,
                "body": m_body,
                "headers": hdrs,
            }
        )

    # Universal CSRF validation differential: when a state-changing request carries a CSRF field,
    # test exact-body submission with the CSRF token omitted and corrupted (2 bounded requests).
    if eff_method in ("POST", "PUT", "PATCH", "DELETE"):
        if kind == "json" and json_obj is not None:
            csrf_json_keys = [k for k in json_obj.keys() if str(k).lower() in _PARSER_DIFF_CSRF_FIELDS]
            for ck in csrf_json_keys[:1]:
                absent_obj = {k: v for k, v in json_obj.items() if k != ck}
                _add(f"csrf_absent:{ck}", "csrf_bypass", "json", ck, url, absent_obj, "application/json")
                bad_obj = dict(json_obj)
                bad_obj[ck] = "hb_invalid_csrf_0000"
                _add(f"csrf_invalid:{ck}", "csrf_bypass", "json", ck, url, bad_obj, "application/json")
        elif kind == "form" and pairs:
            csrf_form_keys = [k for k, _v in pairs if str(k).lower() in _PARSER_DIFF_CSRF_FIELDS]
            for ck in csrf_form_keys[:1]:
                absent_pairs = [(k, v) for k, v in pairs if k != ck]
                _add(
                    f"csrf_absent:{ck}",
                    "csrf_bypass",
                    "form",
                    ck,
                    url,
                    urlencode(absent_pairs),
                    "application/x-www-form-urlencoded",
                )
                bad_pairs = [(k, "hb_invalid_csrf_0000" if k == ck else v) for k, v in pairs]
                _add(
                    f"csrf_invalid:{ck}",
                    "csrf_bypass",
                    "form",
                    ck,
                    url,
                    urlencode(bad_pairs),
                    "application/x-www-form-urlencoded",
                )

    if kind == "json" and json_obj is not None:
        if pairs:
            _add("ct_switch_form", "ct_switch", "form", None, url, urlencode(pairs), "application/x-www-form-urlencoded")
            if eff_method in ("POST", "PUT", "PATCH"):
                mp_ct, mp_body = _multipart_encode(pairs)
                _add("ct_switch_multipart", "ct_switch", "multipart", None, url, mp_body, mp_ct)
        for p_idx, mk in enumerate(mutable_keys):
            cur_val = next((v for k, v in pairs if k == mk), "hb_probe")
            b_pairs = [(f"{k}[]" if k == mk else k, v) for k, v in pairs]
            _add(f"form_bracket:{mk}", "bracket_array", "form", mk, url, urlencode(b_pairs), "application/x-www-form-urlencoded")
            arr_obj = dict(json_obj)
            arr_obj[mk] = [json_obj.get(mk, cur_val)]
            _add(f"json_array:{mk}", "json_type", "json", mk, url, arr_obj, "application/json")
            if p_idx == 0:
                idx_pairs = [(f"{k}[0]" if k == mk else k, v) for k, v in pairs]
                _add(f"form_indexed_bracket:{mk}", "bracket_array", "form", mk, url, urlencode(idx_pairs), "application/x-www-form-urlencoded")
            if p_idx < 2:
                obj_mut = dict(json_obj)
                obj_mut[mk] = {}
                _add(f"json_object:{mk}", "json_type", "json", mk, url, obj_mut, "application/json")
                null_mut = dict(json_obj)
                null_mut[mk] = None
                _add(f"json_null:{mk}", "json_type", "json", mk, url, null_mut, "application/json")
                hpp_pairs: list[tuple[str, str]] = []
                for k, v in pairs:
                    if k == mk:
                        hpp_pairs.append((k, "hb-hpp-probe"))
                        hpp_pairs.append((k, v))
                    else:
                        hpp_pairs.append((k, v))
                _add(f"hpp_duplicate:{mk}", "hpp", "form", mk, url, urlencode(hpp_pairs), "application/x-www-form-urlencoded")
    elif kind == "form" and pairs:
        flat_dict = {k: v for k, v in pairs}
        _add("ct_switch_json", "ct_switch", "json", None, url, flat_dict, "application/json")
        if eff_method in ("POST", "PUT", "PATCH"):
            mp_ct, mp_body = _multipart_encode(pairs)
            _add("ct_switch_multipart", "ct_switch", "multipart", None, url, mp_body, mp_ct)
        for p_idx, mk in enumerate(mutable_keys):
            cur_val = next((v for k, v in pairs if k == mk), "hb_probe")
            b_pairs = [(f"{k}[]" if k == mk else k, v) for k, v in pairs]
            _add(f"form_bracket:{mk}", "bracket_array", "form", mk, url, urlencode(b_pairs), "application/x-www-form-urlencoded")
            arr_obj: dict[str, Any] = dict(flat_dict)
            arr_obj[mk] = [cur_val]
            _add(f"json_array:{mk}", "json_type", "json", mk, url, arr_obj, "application/json")
            if p_idx == 0:
                idx_pairs = [(f"{k}[0]" if k == mk else k, v) for k, v in pairs]
                _add(f"form_indexed_bracket:{mk}", "bracket_array", "form", mk, url, urlencode(idx_pairs), "application/x-www-form-urlencoded")
            if p_idx < 2:
                hpp_pairs = []
                for k, v in pairs:
                    if k == mk:
                        hpp_pairs.append((k, "hb-hpp-probe"))
                        hpp_pairs.append((k, v))
                    else:
                        hpp_pairs.append((k, v))
                _add(f"hpp_duplicate:{mk}", "hpp", "form", mk, url, urlencode(hpp_pairs), "application/x-www-form-urlencoded")
                obj_mut = dict(flat_dict)
                obj_mut[mk] = {}
                _add(f"json_object:{mk}", "json_type", "json", mk, url, obj_mut, "application/json")
    elif kind == "query" and pairs:
        u_parts = urlsplit(url)
        for p_idx, mk in enumerate(mutable_keys):
            b_pairs = [(f"{k}[]" if k == mk else k, v) for k, v in pairs]
            b_url = urlunsplit((u_parts.scheme, u_parts.netloc, u_parts.path, urlencode(b_pairs), u_parts.fragment))
            _add(f"query_bracket:{mk}", "bracket_array", "query", mk, b_url, None, None)
            if p_idx < 2:
                hpp_pairs = []
                for k, v in pairs:
                    if k == mk:
                        hpp_pairs.append((k, "hb-hpp-probe"))
                        hpp_pairs.append((k, v))
                    else:
                        hpp_pairs.append((k, v))
                h_url = urlunsplit((u_parts.scheme, u_parts.netloc, u_parts.path, urlencode(hpp_pairs), u_parts.fragment))
                _add(f"hpp_duplicate:{mk}", "hpp", "query", mk, h_url, None, None)
    elif eff_method in ("POST", "PUT", "PATCH"):
        _add("ct_switch_empty_json", "ct_switch", "json", None, url, {}, "application/json")
        _add("ct_switch_empty_form", "ct_switch", "form", None, url, "", "application/x-www-form-urlencoded")

    return muts[:max_mutations]


def _synth_field_value(name: str, ftype: str = "text", options: list[str] | None = None, value_preview: str = "") -> str:
    if ftype == "hidden" and value_preview:
        return value_preview
    if options:
        return str(options[0])
    low_n = name.lower()
    low_t = ftype.lower()
    if low_t == "email" or "email" in low_n:
        return "hb-probe@example.invalid"
    if low_t in ("number", "range") or low_n in ("id", "count", "qty", "quantity", "amount", "limit"):
        return "1"
    if low_t == "url" or low_n.endswith("_url"):
        return "https://example.invalid/"
    if low_t == "password" or "password" in low_n:
        return "HbProbePass!9a"
    if low_t == "checkbox":
        return "on"
    return "hb_probe_val"


def _collect_parser_diff_targets(
    store: HuntStore,
    target_id: str,
    *,
    shared: Path | None,
    limit: int,
    path_filter_re: re.Pattern[str] | None = None,
    discovered_forms: list[dict[str, Any]] | None = None,
    openapi_specs: list[dict[str, Any]] | None = None,
    skip_account_creation: bool = False,
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen_eps: set[tuple[str, str]] = set()

    def _extract_body_field_names(raw_body: Any) -> list[str]:
        if isinstance(raw_body, dict):
            return [str(k) for k in raw_body.keys()]
        if isinstance(raw_body, str) and raw_body.strip():
            s = raw_body.strip()
            if s.startswith("{"):
                try:
                    parsed = json.loads(s)
                    if isinstance(parsed, dict):
                        return [str(k) for k in parsed.keys()]
                except ValueError:
                    pass
            return [k for k, _ in parse_qsl(s, keep_blank_values=True)]
        return []

    def _maybe_add(url: str, method: str, body: Any, headers: dict[str, str] | None = None) -> None:
        if len(candidates) >= limit:
            return
        pu = urlsplit(url)
        ps = canonical_path_shape(pu.path or "/")
        if _PARSER_DIFF_SKIP_PATH_RE.search(ps):
            return
        if skip_account_creation and method.upper() in ("POST", "PUT", "PATCH") and _PARSER_DIFF_UNAUTH_CREATE_SKIP_RE.search(ps):
            fnames = _extract_body_field_names(body)
            if not any(_PARSER_DIFF_SIGNUP_GATE_FIELD_RE.search(fn) for fn in fnames):
                return
        if path_filter_re and not path_filter_re.search(ps):
            return
        ekey = (method.upper(), ps)
        if ekey in seen_eps:
            return
        seen_eps.add(ekey)
        candidates.append({"url": url, "method": method.upper(), "body": body, "headers": headers})

    # 1. Observed target flows with JSON/form request bodies (400/403/404/415/422 gates first, then 2xx mutators) or query params
    for row in store.conn.execute(
        """
        SELECT flow_id, host, method, path_shape, status, flow_file_ref
        FROM observations
        WHERE target_id = ?
          AND unreliable = 0
          AND UPPER(method) IN ('POST', 'PUT', 'PATCH', 'GET')
        ORDER BY CASE WHEN status IN (400, 403, 404, 415, 422) THEN 0 ELSE 1 END, ts DESC
        LIMIT 250
        """,
        (target_id,),
    ).fetchall():
        if len(candidates) >= limit:
            break
        ref = str(row["flow_file_ref"] or "").strip()
        if not ref:
            continue
        fp = Path(ref)
        if not fp.is_file():
            continue
        try:
            with gzip.open(fp, "rt", encoding="utf-8", errors="replace") as gz:
                raw = json.loads(gz.read())
        except (OSError, ValueError):
            continue
        if not isinstance(raw, dict):
            continue
        u = str(raw.get("url") or "")
        m = str(raw.get("method") or row["method"] or "GET").upper()
        rb = raw.get("request_body")
        rh = _strip_credential_headers(raw.get("request_headers") if isinstance(raw.get("request_headers"), dict) else None)
        if m == "GET" and "?" not in u:
            continue
        if m in ("POST", "PUT", "PATCH") and not rb and "?" not in u:
            continue
        _maybe_add(u, m, rb, rh)

    # 2. Discovered HTML forms (mutating forms first, then parameterized GET forms)
    forms_src: list[dict[str, Any]] = list(discovered_forms or [])
    if not forms_src and shared is not None:
        from hackbot.surfaces.web import html_forms

        forms_src = html_forms.read_forms_artifact(shared)
    forms_sorted = sorted(
        forms_src,
        key=lambda f: (0 if str(f.get("method") or "GET").upper() in ("POST", "PUT", "PATCH") else 1),
    )
    for frm in forms_sorted:
        if len(candidates) >= limit:
            break
        action_u = str(frm.get("action") or "").strip()
        fm = str(frm.get("method") or "GET").upper()
        fields = [fld for fld in (frm.get("fields") or []) if isinstance(fld, dict) and fld.get("name")]
        if not action_u or not fields:
            continue
        pairs: list[tuple[str, str]] = []
        has_non_csrf = False
        for fld in fields:
            fn = str(fld["name"])
            if fn.lower() not in _PARSER_DIFF_CSRF_FIELDS and str(fld.get("type") or "") != "hidden":
                has_non_csrf = True
            pairs.append(
                (
                    fn,
                    _synth_field_value(
                        fn,
                        str(fld.get("type") or "text"),
                        [str(o) for o in (fld.get("options") or []) if o] or None,
                        str(fld.get("value_preview") or ""),
                    ),
                )
            )
        if not has_non_csrf or not pairs:
            continue
        if fm == "GET":
            pu = urlsplit(action_u)
            _maybe_add(
                urlunsplit((pu.scheme, pu.netloc, pu.path, urlencode(pairs), "")),
                "GET",
                None,
                None,
            )
        else:
            enctype = str(frm.get("enctype") or "application/x-www-form-urlencoded")
            if "json" in enctype.lower():
                _maybe_add(action_u, fm, {k: v for k, v in pairs}, {"Content-Type": "application/json"})
            else:
                _maybe_add(action_u, fm, urlencode(pairs), {"Content-Type": "application/x-www-form-urlencoded"})

    # 3. OpenAPI specifications (`site-repo/api/openapi*.json`) with mutating JSON/form endpoints
    base_target_u = str(store.get_target(target_id)["source_path"] or "") if store.get_target(target_id) else ""
    if "://" in base_target_u:
        specs_list: list[dict[str, Any]] = list(openapi_specs or [])
        if shared is not None:
            for spec_fn in ("openapi-stage0.json", "openapi.json", "openapi-inferred.json"):
                sp = shared / "site-repo" / "api" / spec_fn
                if sp.is_file():
                    try:
                        loaded = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(loaded, dict):
                            specs_list.append(loaded)
                    except ValueError:
                        pass
        base_root = f"{urlsplit(base_target_u).scheme}://{urlsplit(base_target_u).netloc}"
        for sp_obj in specs_list:
            for op in sp_obj.get("operations") or []:
                if len(candidates) >= limit:
                    break
                if not isinstance(op, dict):
                    continue
                om = str(op.get("method") or "GET").upper()
                op_path = str(op.get("path") or "").strip()
                if om not in ("POST", "PUT", "PATCH") or not op_path or "{" in op_path:
                    continue
                params = [str(p) for p in (op.get("params") or []) if str(p).strip()]
                if not params:
                    continue
                syn = {pn: _synth_field_value(pn) for pn in params[:5]}
                _maybe_add(base_root + op_path, om, syn, {"Content-Type": "application/json"})

    return candidates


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
        rows = list(reversed(store.list_actor_objects(target_id)))
        seen_fields: set[str] = set()
        for r in rows:
            fn = str(r["field_name"] or "").strip()
            if fn and fn not in seen_fields:
                seen_fields.add(fn)
                raw_candidates.append(fn)
                if len(seen_fields) >= 80:
                    break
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

    volatile_json_keys, base_sig, status_reflection_only = _stabilize_two_baselines(base_body_text, base_body_text_2, base_sig)

    def _effective_sig(raw_body: str) -> str:
        return _effective_body_sig(raw_body, volatile_json_keys)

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
