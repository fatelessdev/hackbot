"""Host-executed deterministic `OracleVerifier` for bounded live negative controls and `ruled_out` closure checks.

All replay traffic is anchored strictly to an existing `flow_id` in SQLite `observations` and routed
exclusively through `WebScopeProxy` (preserving `ScopeChecker`, SSRF defenses, program safe-harbor
headers, shared host RPS/WAF cooldowns, and immutable `X-HB-Flow-Id` recording).
"""

from __future__ import annotations

import difflib
import fnmatch
import gzip
import json
import re
import ssl
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from hackbot.core.config import MAX_REPLAYS_PER_DOCKET
from hackbot.core.redact import redact_body_text
from hackbot.core.store import validate_actor_profile
from hackbot.core.util import PATH_PLACEHOLDERS, new_ulid, safe_json_dumps, safe_json_loads, sha256_text, utc_now_iso
from hackbot.surfaces.web.proxy import proxy_state_path, validate_proxy_ca_bundle, validate_proxy_url
from hackbot.surfaces.web.scope import DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS, ScopeChecker, _normal_path

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

_AUTH_CLAIM_RE = re.compile(
    r"\b(?:auth(?:enticat(?:ed|ion)|oriz(?:ed|ation))?|unauth(?:enticated|orized)?|"
    r"login|logged[- ]?in|session|cookie|token|bearer|jwt|"
    r"401|403|forbidden|denied|require[sd]?\s+(?:auth|login|session|token|role|permission)|"
    r"permission|protected|private|staff[- ]?only|admin[- ]?only|role[- ]?gate)\b",
    re.IGNORECASE,
)
_FORBIDDEN_OVERRIDE_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "proxy-authorization", "x-hb-run-id"})
_SAFE_AUTO_REPLAY_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
_ORACLE_LOCKOUT_PATTERNS: tuple[str, ...] = (
    *DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS,
    "*/sessions/current*",
    "*/session/current*",
)
_OBJECT_QUERY_KEY_RE = re.compile(
    r"(?:^|_)(?:id|uuid|ulid|ref|account|org|user|tenant|owner|record|cert|certificate|endpoint|order|doc|document|file|item|key|token|code|target)$",
    re.IGNORECASE,
)
_OBJECT_VALUE_RE = re.compile(
    r"^(?:\d{2,}|[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-z]{2,10}_[a-z0-9_-]{4,})$",
    re.IGNORECASE,
)


def _is_auto_replay_lockout_url(url: str) -> bool:
    norm = _normal_path(urlparse(url).path or "/")
    return any(fnmatch.fnmatch(norm, pat) for pat in _ORACLE_LOCKOUT_PATTERNS)


def _url_targets_specific_object(url: str, path_shape: str) -> bool:
    """Return True when the path template or query explicitly identifies a target object/resource."""
    segs = [s for s in (path_shape or "").split("/") if s]
    if any(seg in PATH_PLACEHOLDERS or (seg.startswith("{") and seg.endswith("}")) for seg in segs):
        return True
    parsed = urlparse(url)
    for k, v in parse_qsl(parsed.query, keep_blank_values=False):
        kl = (k or "").strip().lower()
        vl = (v or "").strip()
        if _OBJECT_QUERY_KEY_RE.search(kl) or _OBJECT_VALUE_RE.match(vl):
            return True
    return False


def _candidate_has_verified_controls(store: "HuntStore", target_id: str, cand_id: int) -> bool:
    """Return True when the candidate's latest proved verdict already cites at least one verified
    SQLite `control_flows` observation distinct from its `proof_flows`."""
    verdicts = store.list_verdicts_with_models(cand_id)
    latest_proved = next((v for v in reversed(verdicts) if str(v["verdict"]) == "proved"), None)
    if latest_proved is None:
        return False
    pa = safe_json_loads(latest_proved["proof_artifacts_json"], {})
    if not isinstance(pa, dict):
        return False
    proof_ids = {str(f).strip() for f in (pa.get("proof_flows") or []) if str(f).strip()}
    control_ids = [str(f).strip() for f in (pa.get("control_flows") or []) if str(f).strip()]
    if not control_ids:
        return False
    for fid in control_ids:
        if fid in proof_ids:
            continue
        obs = store.get_observation(fid)
        if obs is not None and str(obs["target_id"]) == target_id:
            return True
    return False


def _load_parent_flow(store: "HuntStore", target_id: str, flow_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    obs = store.get_observation(flow_id)
    if obs is None or str(obs["target_id"]) != target_id:
        raise ValueError(f"oracle_replay_denied: parent flow_id {flow_id!r} not found for target {target_id}")
    fpath = Path(str(obs["flow_file_ref"] or ""))
    if not fpath.is_file():
        raise ValueError(f"oracle_replay_denied: flow archive missing for {flow_id!r}")
    with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
        flow_data = json.loads(gz.read())
    if not isinstance(flow_data, dict):
        raise ValueError(f"oracle_replay_denied: corrupted flow archive for {flow_id!r}")
    return dict(obs), flow_data


def _resolve_proxy_config(
    cfg: "HackbotConfig",
    target_id: str,
    *,
    proxy_url: str | None = None,
    ca_bundle: str | None = None,
) -> tuple[str, ssl.SSLContext | bool]:
    if proxy_url:
        verify: ssl.SSLContext | bool = (
            ssl.create_default_context(cafile=ca_bundle) if (ca_bundle and Path(ca_bundle).is_file()) else False
        )
        return proxy_url, verify
    pfile = proxy_state_path(cfg, target_id)
    if pfile.is_symlink() or not pfile.is_file():
        raise RuntimeError(f"oracle_proxy_unavailable: no live proxy state for target {target_id}")
    try:
        raw_proxy_json = pfile.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise RuntimeError(f"oracle_proxy_unavailable: no live proxy state for target {target_id}") from exc
    pdata = safe_json_loads(raw_proxy_json, {})
    if not isinstance(pdata, dict) or not pdata.get("proxy_url"):
        raise RuntimeError(f"oracle_proxy_unavailable: invalid proxy state for target {target_id}")
    raw_url = str(pdata["proxy_url"]).strip()
    try:
        validate_proxy_url(raw_url)
        validated_ca: Path | None = None
        if pdata.get("ca_bundle"):
            validated_ca = validate_proxy_ca_bundle(cfg, str(pdata["ca_bundle"]))
    except ValueError as exc:
        raise RuntimeError(f"oracle_proxy_unavailable: invalid proxy state for target {target_id} ({exc})") from exc
    verify = ssl.create_default_context(cafile=str(validated_ca)) if validated_ca is not None else False
    return raw_url, verify


def _apply_param_override(
    url: str,
    body: str | None,
    headers: dict[str, str],
    key: str,
    value: str,
) -> tuple[str, str | None]:
    """Mutate a single query, JSON body, or form-encoded parameter cleanly."""
    pu = urlparse(url)
    q_items = parse_qsl(pu.query, keep_blank_values=True)
    if any(k == key for k, _ in q_items):
        new_q = [(k, value if k == key else v) for k, v in q_items]
        return urlunparse(pu._replace(query=urlencode(new_q))), body

    ct = next((v.lower() for k, v in headers.items() if k.lower() == "content-type"), "")
    if body:
        if "json" in ct or body.lstrip().startswith("{"):
            parsed = safe_json_loads(body, None)
            if isinstance(parsed, dict) and key in parsed:
                parsed[key] = value
                return url, json.dumps(parsed, ensure_ascii=True)
        if "x-www-form-urlencoded" in ct:
            f_items = parse_qsl(body, keep_blank_values=True)
            if any(k == key for k, _ in f_items):
                new_f = [(k, value if k == key else v) for k, v in f_items]
                return url, urlencode(new_f)

    # Otherwise append/set as a query parameter on the exact parent endpoint.
    q_items.append((key, value))
    return urlunparse(pu._replace(query=urlencode(q_items))), body


def _compute_body_diff(parent_body: str, replay_body: str) -> dict[str, Any]:
    p_hash = sha256_text(parent_body)[:16]
    r_hash = sha256_text(replay_body)[:16]
    same = p_hash == r_hash
    added: list[str] = []
    removed: list[str] = []
    if not same:
        p_lines = redact_body_text(parent_body).splitlines()[:200]
        r_lines = redact_body_text(replay_body).splitlines()[:200]
        for ln in difflib.unified_diff(p_lines, r_lines, lineterm="", n=0):
            if ln.startswith(("+++", "---", "@@")):
                continue
            if ln.startswith("+") and len(added) < 12:
                added.append(ln[1:][:200])
            elif ln.startswith("-") and len(removed) < 12:
                removed.append(ln[1:][:200])
    return {
        "parent_body_len": len(parent_body),
        "replay_body_len": len(replay_body),
        "parent_body_hash": p_hash,
        "replay_body_hash": r_hash,
        "same_body": same,
        "added_lines": added,
        "removed_lines": removed,
    }


class OracleVerifier:
    """Host-executed deterministic replay verifier routed strictly through `WebScopeProxy`."""

    def __init__(
        self,
        store: "HuntStore",
        cfg: "HackbotConfig",
        *,
        proxy_url: str | None = None,
        ca_bundle: str | None = None,
        allow_local_fixture_scope: bool = False,
        max_replays: int = MAX_REPLAYS_PER_DOCKET,
    ) -> None:
        self.store = store
        self.cfg = cfg
        self.proxy_url = proxy_url
        self.ca_bundle = ca_bundle
        self.allow_local_fixture_scope = allow_local_fixture_scope
        self.max_replays = max(1, int(max_replays))

    def _validate_spec(
        self,
        target_id: str,
        spec: dict[str, Any],
        required_headers: dict[str, str],
    ) -> dict[str, Any]:
        # Strictly reject arbitrary URLs: every replay must be anchored to an existing flow_id.
        if spec.get("url") or spec.get("target_url"):
            raise ValueError("oracle_replay_denied: arbitrary url is forbidden; specify an existing flow_id")

        flow_id = str(spec.get("flow_id") or "").strip()
        if not flow_id:
            raise ValueError("oracle_replay_denied: flow_id is required")

        actor_raw = spec.get("actor")
        actor: str | None = None
        if actor_raw is not None and str(actor_raw).strip():
            a = str(actor_raw).strip().lower()
            actor = "unauth" if a == "unauth" else validate_actor_profile(a)

        header_override_raw = spec.get("header_override")
        header_override: dict[str, str] = {}
        if header_override_raw:
            if not isinstance(header_override_raw, dict) or len(header_override_raw) > 1:
                raise ValueError("oracle_replay_denied: header_override must be a single {header: value} pair")
            req_lower = {k.lower() for k in required_headers}
            for hk, hv in header_override_raw.items():
                hkl = str(hk).strip().lower()
                if not hkl or hkl in _FORBIDDEN_OVERRIDE_HEADERS or hkl in req_lower:
                    raise ValueError(f"oracle_replay_denied: header {hk!r} cannot be overridden")
                header_override[str(hk).strip()] = str(hv)

        param_override_raw = spec.get("param_override")
        param_override: dict[str, str] = {}
        if param_override_raw:
            if not isinstance(param_override_raw, dict) or len(param_override_raw) > 1:
                raise ValueError("oracle_replay_denied: param_override must be a single {param: value} pair")
            for pk, pv in param_override_raw.items():
                pks = str(pk).strip()
                if not pks:
                    raise ValueError("oracle_replay_denied: param_override key must be non-empty")
                param_override[pks] = str(pv)

        idempotency = bool(spec.get("idempotency", False))
        if not actor and not header_override and not param_override and not idempotency:
            idempotency = True

        return {
            "flow_id": flow_id,
            "actor": actor,
            "header_override": header_override,
            "param_override": param_override,
            "idempotency": idempotency,
        }

    def replay(
        self,
        target_id: str,
        spec: dict[str, Any],
        *,
        run_id: str | None = None,
        cand_id: int | None = None,
        fact_id: str | None = None,
        closure_check: bool = False,
        fact_summary: str = "",
    ) -> dict[str, Any]:
        """Execute one deterministic replay through `WebScopeProxy` and persist its `oracle_replays` record."""
        t = self.store.get_target(target_id)
        if t is None:
            return {"ok": False, "error": f"target {target_id} not found"}
        p = self.store.get_program(str(t["program_id"]))
        if p is None:
            return {"ok": False, "error": f"program for {target_id} not found"}

        required_headers = dict(safe_json_loads(p["required_headers_json"], {}) or {})
        try:
            clean_spec = self._validate_spec(target_id, spec, required_headers)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

        if cand_id is not None and not closure_check and _candidate_has_verified_controls(self.store, target_id, cand_id):
            return {
                "ok": False,
                "error": (
                    f"oracle_replay_denied: candidate {cand_id} already has verified control_flows; "
                    f"oracle_replay is strictly gated to <= {self.max_replays} declarative replays for missing controls"
                ),
            }

        used = self.store.count_oracle_replays(target_id, cand_id=cand_id, fact_id=fact_id, run_id=run_id if (cand_id is None and fact_id is None) else None)
        if used >= self.max_replays:
            return {
                "ok": False,
                "error": f"oracle_replay_cap_exceeded: maximum {self.max_replays} replays per candidate/closure reached",
                "used": used,
                "cap": self.max_replays,
            }

        try:
            parent_obs, parent_flow = _load_parent_flow(self.store, target_id, clean_spec["flow_id"])
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

        method = str(parent_flow.get("method") or parent_obs["method"] or "GET").upper()
        url = str(parent_flow.get("url") or f"https://{parent_obs['host']}{parent_obs['path_shape']}")
        if closure_check:
            if method not in _SAFE_AUTO_REPLAY_METHODS:
                return {
                    "ok": True,
                    "skipped": True,
                    "refuted": False,
                    "reason": "mutating_method_not_auto_replayed",
                    "method": method,
                    "flow_id": clean_spec["flow_id"],
                }
            if _is_auto_replay_lockout_url(url):
                return {
                    "ok": True,
                    "skipped": True,
                    "refuted": False,
                    "reason": "self_lockout_path_not_auto_replayed",
                    "url": url,
                    "flow_id": clean_spec["flow_id"],
                }
        checker = ScopeChecker(
            str(p["scope_json"]),
            str(p["approved_scope_hash"]),
            anti_ai_status=str(p["anti_ai_status"] or "unknown"),
            allow_local_fixture=self.allow_local_fixture_scope,
        )
        dec = checker.check_url(url)
        if not dec.allowed:
            self.store.append_event("oracle_scope_denied", {"target_id": target_id, "url": url, "reason": dec.reason})
            return {"ok": False, "error": f"scope_denied: {dec.reason}"}

        req_headers = {
            str(k): str(v)
            for k, v in (parent_flow.get("request_headers") or {}).items()
            if str(k).lower() not in ("host", "content-length", "transfer-encoding", "connection", "proxy-connection", "x-hb-actor", "x-hb-run-id")
        }
        req_body = parent_flow.get("request_body")
        if req_body is not None and not isinstance(req_body, str):
            req_body = json.dumps(req_body, ensure_ascii=True)

        # Apply actor swap (stripping parent auth headers so WebScopeProxy injects the chosen actor cleanly)
        replay_actor = clean_spec["actor"] or str(parent_flow.get("actor") or parent_obs["actor_profile"] or "direct")
        if clean_spec["actor"] is not None:
            for hk in [k for k in req_headers if k.lower() in ("cookie", "authorization")]:
                req_headers.pop(hk, None)
            req_headers["X-HB-Actor"] = clean_spec["actor"]
        elif replay_actor and replay_actor not in ("direct",):
            req_headers["X-HB-Actor"] = replay_actor

        for hk, hv in clean_spec["header_override"].items():
            for existing in [k for k in req_headers if k.lower() == hk.lower()]:
                req_headers.pop(existing, None)
            req_headers[hk] = hv

        for pk, pv in clean_spec["param_override"].items():
            url, req_body = _apply_param_override(url, req_body, req_headers, pk, pv)

        if run_id:
            req_headers["X-HB-Run-Id"] = run_id

        try:
            proxy_url, verify = _resolve_proxy_config(
                self.cfg, target_id, proxy_url=self.proxy_url, ca_bundle=self.ca_bundle
            )
        except RuntimeError as exc:
            return {"ok": False, "error": str(exc)}

        try:
            with httpx.Client(
                proxy=proxy_url,
                verify=verify,
                follow_redirects=False,
                timeout=httpx.Timeout(self.cfg.http_timeout_seconds),
                trust_env=False,
            ) as client:
                resp = client.request(
                    method,
                    url,
                    headers=req_headers,
                    content=req_body.encode("utf-8") if req_body is not None else None,
                )
        except Exception as exc:
            return {"ok": False, "error": f"oracle_replay_transport_error: {type(exc).__name__}: {exc}"}

        replay_flow_id = str(resp.headers.get("x-hb-flow-id") or "").strip()
        if not replay_flow_id:
            proxy_err = str(resp.headers.get("x-hb-proxy-error") or "").strip()
            return {
                "ok": False,
                "error": proxy_err or f"oracle_replay_no_flow_id: proxy returned HTTP {resp.status_code} without X-HB-Flow-Id",
                "status": int(resp.status_code),
            }

        parent_status = int(parent_flow.get("status") or parent_obs["status"] or 0)
        replay_status = int(resp.status_code)
        parent_body = str(parent_flow.get("response_body") or "")
        replay_body = resp.text or ""
        body_diff = _compute_body_diff(parent_body, replay_body)

        # Closure refutation: a `ruled_out` claim (or 401/403 negative control) is refuted when
        # the oracle replay returns an unexpected 2xx response with non-empty data. For an already-2xx
        # parent flow:
        # - `unauth` replay refutes only when the claim asserted auth/access-control enforcement;
        # - sibling-actor replay refutes only when the URL/query addresses a specific object ID
        #   (never falsely refute self-scoped collection/profile routes like GET /certificates or /me
        #   where two actors legitimately see their own different lists).
        auth_claimed = bool(_AUTH_CLAIM_RE.search(fact_summary or ""))
        targets_specific_object = _url_targets_specific_object(url, str(parent_obs["path_shape"] or ""))
        replay_actor_is_owner = False
        if parent_status in (401, 403) and clean_spec["actor"] and clean_spec["actor"] not in ("unauth", "direct"):
            replay_act = str(clean_spec["actor"]).strip()
            for aobj in self.store.list_actor_objects(target_id):
                oid = str(aobj["value"] or "").strip()
                if oid and len(oid) >= 3 and oid in url and str(aobj["actor"] or "").strip() == replay_act:
                    replay_actor_is_owner = True
                    break
        if parent_status >= 400:
            body_or_auth_refutes = not replay_actor_is_owner
        elif clean_spec["actor"] == "unauth":
            body_or_auth_refutes = auth_claimed
        elif clean_spec["actor"] is not None:
            body_or_auth_refutes = targets_specific_object and body_diff["same_body"]
        else:
            body_or_auth_refutes = not body_diff["same_body"]
        refuted = bool(
            closure_check
            and 200 <= replay_status < 300
            and len(replay_body.strip()) > 0
            and body_or_auth_refutes
        )

        replay_id = new_ulid("orep_")
        self.store.insert_oracle_replay(
            replay_id=replay_id,
            target_id=target_id,
            run_id=run_id,
            cand_id=cand_id,
            fact_id=fact_id,
            parent_flow_id=clean_spec["flow_id"],
            replay_flow_id=replay_flow_id,
            spec_json=safe_json_dumps(clean_spec),
            parent_status=parent_status,
            replay_status=replay_status,
            body_diff_json=safe_json_dumps(body_diff),
            refuted=refuted,
            created_at=utc_now_iso(),
        )
        self.store.append_event(
            "oracle_closure_refuted" if refuted else "oracle_replay",
            {
                "replay_id": replay_id,
                "target_id": target_id,
                "run_id": run_id,
                "cand_id": cand_id,
                "fact_id": fact_id,
                "parent_flow_id": clean_spec["flow_id"],
                "replay_flow_id": replay_flow_id,
                "parent_status": parent_status,
                "replay_status": replay_status,
                "refuted": refuted,
            },
        )
        return {
            "ok": True,
            "replay_id": replay_id,
            "parent_flow_id": clean_spec["flow_id"],
            "replay_flow_id": replay_flow_id,
            "actor": replay_actor,
            "parent_status": parent_status,
            "replay_status": replay_status,
            "status_changed": parent_status != replay_status,
            "body_diff": body_diff,
            "refuted": refuted,
            "remaining_budget": max(0, self.max_replays - (used + 1)),
        }
