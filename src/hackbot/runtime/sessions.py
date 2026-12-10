"""Shared session lifecycle service powering host CLI, gateway RPC, proxy expiry guard, and Hackbot HQ.

All session reads, credential merges, flow imports, live probes, deletions, and runtime auto-pause
expiry handling flow through this single module so CLI, gateway, and HQ stay strictly 1:1.
Raw credential values (cookies, headers, JWTs) are NEVER returned in any response payload.
"""

from __future__ import annotations

import gzip
import json
import logging
import re
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from hackbot.core.config import HackbotConfig
from hackbot.core.paths import SafePathError
from hackbot.core.store import HuntStore, validate_actor_profile
from hackbot.core.util import safe_json_loads
from hackbot.surfaces.registry import load_surface_module

log = logging.getLogger("hackbot.sessions")

_LOGIN_REDIRECT_RE = re.compile(r"(?i)(?:^|/)(?:login|signin|sign-in|auth/login|sso/login)(?:$|[/?#])")


def normalize_session_credentials(
    cookies_raw: Any = None,
    headers_raw: Any = None,
    jwt_raw: str | None = None,
) -> tuple[dict[str, str], dict[str, str], str | None]:
    """Normalize actor session cookies/headers and auto-extract bearer JWT + `Cookie` header pairs."""
    cookies: dict[str, str] = {}
    if isinstance(cookies_raw, str) and cookies_raw.strip():
        parsed = json.loads(cookies_raw)
        if not isinstance(parsed, dict):
            raise ValueError("cookies must be a JSON object")
        cookies = {str(k).strip(): str(v).strip() for k, v in parsed.items() if str(k).strip()}
    elif isinstance(cookies_raw, dict):
        cookies = {str(k).strip(): str(v).strip() for k, v in cookies_raw.items() if str(k).strip()}
    elif cookies_raw is not None:
        raise ValueError("cookies must be a mapping or JSON object string")

    headers: dict[str, str] = {}
    if isinstance(headers_raw, dict):
        for hk, hv in headers_raw.items():
            k = str(hk).strip()
            v = str(hv).strip()
            if not k:
                continue
            if k.lower() == "cookie":
                for part in v.split(";"):
                    ck, sep, cv = part.partition("=")
                    ck = ck.strip()
                    if sep and ck and ck not in cookies:
                        cookies[ck] = cv.strip()
                continue
            headers[k] = v
    elif headers_raw is not None:
        raise ValueError("headers must be a mapping")

    jwt_tok = str(jwt_raw).strip() if jwt_raw else None
    if not jwt_tok:
        for hk, hv in headers.items():
            if hk.lower() == "authorization" and hv.lower().startswith("bearer "):
                cand = hv[7:].strip()
                if cand.count(".") >= 2:
                    jwt_tok = cand
                    break
    return cookies, headers, jwt_tok


def _recompile_dossier(store: HuntStore, target_id: str) -> None:
    t_row = store.get_target(target_id)
    if t_row is not None and t_row["shared_folder"]:
        try:
            web_drv = load_surface_module("web", "driver")
            web_drv.compile_surface_dossier(store, target_id, Path(str(t_row["shared_folder"])))
        except SafePathError:
            raise
        except Exception:
            pass


def describe_session_row(row: Any) -> dict[str, Any]:
    """Return safe, non-secret metadata for one `sessions` SQLite row."""
    jp_mod = load_surface_module("web", "jwt_proto")
    auth = jp_mod.describe_session_auth(row)
    keys = set(row.keys()) if hasattr(row, "keys") else set()
    ck = safe_json_loads(row["cookies_json"], {}) if "cookies_json" in keys else {}
    hd = safe_json_loads(row["headers_json"], {}) if "headers_json" in keys else {}
    stored_status = str(row["status"]) if "status" in keys and row["status"] else "valid"
    jwt_expired = bool(auth.get("expired")) if auth.get("auth_kind") == "jwt" else False
    expires_at = row["expires_at"] if "expires_at" in keys else None
    if not expires_at and auth.get("expires_at"):
        expires_at = auth["expires_at"]
    out: dict[str, Any] = {
        "session_id": row["session_id"],
        "target_id": row["target_id"] if "target_id" in keys else None,
        "actor": row["actor_profile"],
        "actor_profile": row["actor_profile"],
        "status": stored_status,
        "cookie_names": sorted(str(k) for k in ck.keys()) if isinstance(ck, dict) else [],
        "header_names": sorted(str(k) for k in hd.keys()) if isinstance(hd, dict) else [],
        "has_jwt": bool(row["jwt_raw"]) if "jwt_raw" in keys else False,
        "expires_at": expires_at,
        "updated_at": row["updated_at"],
        "auth": auth,
        "jwt_expired": jwt_expired,
    }
    if "expires_in_s" in auth:
        out["expires_in_s"] = auth["expires_in_s"]
    return out


def list_sessions(store: HuntStore, target_id: str | None = None) -> dict[str, Any]:
    rows = store.list_sessions(target_id)
    sessions = [describe_session_row(r) for r in rows]
    out: dict[str, Any] = {"ok": True, "sessions": sessions}
    if target_id is not None:
        out["target_id"] = target_id
    return out


def set_session(
    store: HuntStore,
    target_id: str,
    raw_actor: str,
    *,
    cookies_raw: Any = None,
    headers_raw: Any = None,
    jwt_raw: str | None = None,
    expires_at: str | None = None,
    merge: bool = False,
    run_id: str | None = None,
    clear_streak_cb: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    try:
        actor = validate_actor_profile(raw_actor)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    try:
        cookies, headers, jwt_tok = normalize_session_credentials(cookies_raw, headers_raw, jwt_raw)
    except (ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"invalid session credentials: {exc}"}
    if not cookies and not headers and not jwt_tok:
        return {"ok": False, "error": "session_set requires at least one cookie (--cookies-json), header (-H), or jwt_raw"}

    store.save_session(
        target_id,
        actor,
        cookies=cookies,
        headers=headers,
        jwt_raw=jwt_tok,
        expires_at=str(expires_at) if expires_at else None,
        status="valid",
        merge=merge,
    )
    if clear_streak_cb is not None:
        clear_streak_cb(target_id, actor)
    try:
        _recompile_dossier(store, target_id)
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}

    saved_row = store.get_session(target_id, actor)
    meta = describe_session_row(saved_row) if saved_row is not None else {
        "cookie_names": sorted(cookies.keys()),
        "header_names": sorted(headers.keys()),
        "has_jwt": bool(jwt_tok),
        "auth": {"auth_kind": "opaque"},
        "jwt_expired": False,
    }
    event_payload: dict[str, Any] = {
        "target_id": target_id,
        "actor": actor,
        "merge": bool(merge),
        "cookie_names": meta["cookie_names"],
        "header_names": meta["header_names"],
        "has_jwt": meta["has_jwt"],
    }
    if run_id:
        event_payload["run_id"] = run_id
    store.append_event("session_set", event_payload)

    auth_meta = meta.get("auth") or {}
    log.info(
        "session_set target=%s actor=%s merge=%s cookies=%s headers=%s jwt=%s",
        target_id,
        actor,
        merge,
        meta["cookie_names"],
        meta["header_names"],
        meta["has_jwt"],
    )
    res: dict[str, Any] = {
        "ok": True,
        "target_id": target_id,
        "actor": actor,
        "status": "valid",
        "merged": bool(merge),
        "cookie_names": meta["cookie_names"],
        "header_names": meta["header_names"],
        "has_jwt": meta["has_jwt"],
        "auth": auth_meta,
        "jwt_expired": bool(meta.get("jwt_expired")),
    }
    if meta.get("expires_at"):
        res["expires_at"] = meta["expires_at"]
    if "expires_in_s" in meta:
        res["expires_in_s"] = meta["expires_in_s"]
    if auth_meta.get("auth_kind") == "jwt":
        res["recommended_skill"] = "bb-web-jwt-proto"
        res["jwt_alg"] = auth_meta.get("alg")
    return res


def import_session(
    store: HuntStore,
    target_id: str,
    raw_actor: str,
    flow_id: str,
    *,
    merge: bool = False,
    run_id: str | None = None,
    clear_streak_cb: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Import actor session credentials directly from a captured flow_id (Set-Cookie / JSON bearer token / request auth)."""
    try:
        actor = validate_actor_profile(raw_actor)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    fid = str(flow_id or "").strip()
    if not fid:
        return {"ok": False, "error": "session_import requires `flow_id`"}
    obs = store.get_observation(fid)
    if not obs or str(obs["target_id"]) != target_id:
        return {"ok": False, "error": f"flow {fid!r} not found for this target"}
    fpath = Path(str(obs["flow_file_ref"] or ""))
    if not fpath.is_file():
        return {"ok": False, "error": f"flow file for {fid!r} is missing"}
    try:
        with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
            raw = json.loads(gz.read())
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"failed reading flow {fid!r}: {exc}"}

    cookies: dict[str, str] = {}
    headers: dict[str, str] = {}
    jwt_raw: str | None = None
    extracted_from: list[str] = []

    resp_hdrs = raw.get("response_headers") or raw.get("headers") or {}
    req_hdrs = raw.get("request_headers") or {}
    if isinstance(resp_hdrs, dict):
        for hk, hv in resp_hdrs.items():
            if str(hk).lower() != "set-cookie":
                continue
            vals = hv if isinstance(hv, list) else [str(hv)]
            for sc in vals:
                for part in re.split(r",\s*(?=[A-Za-z0-9!#$%&'*+.^_`|~-]+=)", str(sc)):
                    pair = part.split(";", 1)[0].strip()
                    ck, sep, cv = pair.partition("=")
                    ck = ck.strip()
                    if sep and ck and cv.strip():
                        cookies[ck] = cv.strip()
            if cookies:
                extracted_from.append("response.set-cookie")

    resp_body = raw.get("response_body") if "response_body" in raw else raw.get("body")
    if isinstance(resp_body, str) and resp_body.lstrip().startswith("{"):
        try:
            parsed = json.loads(resp_body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            candidates = [parsed]
            for subk in ("data", "auth", "session", "result", "user"):
                if isinstance(parsed.get(subk), dict):
                    candidates.append(parsed[subk])
            for obj in candidates:
                for tk in ("access_token", "accessToken", "token", "jwt", "id_token", "idToken", "session_token"):
                    tv = obj.get(tk)
                    if isinstance(tv, str) and len(tv.strip()) >= 12:
                        tok = tv.strip()
                        headers["Authorization"] = f"Bearer {tok}"
                        if tok.count(".") >= 2:
                            jwt_raw = tok
                        extracted_from.append(f"response.json.{tk}")
                        break
                if "Authorization" in headers:
                    break

    if not cookies and not headers and isinstance(req_hdrs, dict):
        for hk, hv in req_hdrs.items():
            low = str(hk).lower()
            if low == "cookie":
                for part in str(hv).split(";"):
                    ck, sep, cv = part.partition("=")
                    ck = ck.strip()
                    if sep and ck and cv.strip():
                        cookies[ck] = cv.strip()
                if cookies:
                    extracted_from.append("request.cookie")
            elif low == "authorization" and str(hv).strip():
                headers["Authorization"] = str(hv).strip()
                if str(hv).lower().startswith("bearer "):
                    cand = str(hv)[7:].strip()
                    if cand.count(".") >= 2:
                        jwt_raw = cand
                extracted_from.append("request.authorization")

    if not cookies and not headers and not jwt_raw:
        return {
            "ok": False,
            "error": f"no Set-Cookie, JSON bearer token, or request auth found in {fid!r}",
        }
    res = set_session(
        store,
        target_id,
        actor,
        cookies_raw=cookies,
        headers_raw=headers,
        jwt_raw=jwt_raw,
        merge=merge,
        run_id=run_id,
        clear_streak_cb=clear_streak_cb,
    )
    if res.get("ok"):
        res["flow_id"] = fid
        res["extracted_from"] = extracted_from
    return res


def _is_auth_failure_response(status: int, location: str = "") -> bool:
    if status == 401:
        return True
    if status in (301, 302, 303, 307, 308) and location:
        return bool(_LOGIN_REDIRECT_RE.search(urlparse(location).path or ""))
    return False


def resolve_probe_url(store: HuntStore, target_id: str, actor: str, explicit_url: str | None = None) -> str | None:
    if explicit_url and str(explicit_url).strip():
        return str(explicit_url).strip()
    # Prefer the most recent 2xx observation URL for this actor (excluding manual auth overrides).
    row = store.conn.execute(
        "SELECT host, path_shape, flow_file_ref FROM observations "
        "WHERE target_id = ? AND LOWER(actor_profile) = LOWER(?) "
        "AND status BETWEEN 200 AND 299 "
        "AND entities_json NOT LIKE '%\"auth_override\": true%' "
        "ORDER BY ts DESC LIMIT 1",
        (target_id, actor),
    ).fetchone()
    if row is not None:
        fpath = Path(str(row["flow_file_ref"] or ""))
        if fpath.is_file():
            try:
                with gzip.open(fpath, "rt", encoding="utf-8", errors="replace") as gz:
                    raw = json.loads(gz.read())
                if isinstance(raw, dict) and raw.get("url"):
                    return str(raw["url"])
            except (OSError, ValueError):
                pass
    # Fallback to first concrete URL in target's program scope.
    t = store.get_target(target_id)
    prog = store.get_program(str(t["program_id"])) if t is not None else None
    if prog is not None:
        scope = safe_json_loads(prog["scope_json"], {})
        if isinstance(scope, dict):
            for entry in scope.get("include") or []:
                s = str(entry).strip()
                if s.startswith(("http://", "https://")) and "*" not in s:
                    return s
                if s and "*" not in s and "/" not in s:
                    return f"https://{s}/"
    return None


def host_probe_session(
    store: HuntStore,
    cfg: HackbotConfig | None,
    target_id: str,
    actor: str,
    url: str,
) -> dict[str, Any]:
    """Execute a live host-side GET probe for one stored actor session without leaking credentials."""
    sess = store.get_session(target_id, actor)
    if sess is None:
        return {"ok": False, "status": None, "url": url, "error": f"session {actor!r} not found"}
    t = store.get_target(target_id)
    prog = store.get_program(str(t["program_id"])) if t is not None else None
    req_headers: dict[str, str] = {}
    if prog is not None:
        scope_obj = safe_json_loads(prog["scope_json"], {})
        if isinstance(scope_obj, dict) and (scope_obj.get("include") or scope_obj.get("exclude")):
            scope_mod = load_surface_module("web", "scope")
            checker = scope_mod.ScopeChecker(
                scope_obj,
                str(prog["approved_scope_hash"] or ""),
                anti_ai_status=str(prog["anti_ai_status"]),
                allow_local_fixture=bool(cfg.allow_local_fixture_scope) if cfg is not None else False,
            )
            dec = checker.check_url(url)
            if not dec.allowed:
                return {"ok": False, "status": None, "url": url, "error": f"probe url out of scope: {dec.reason}"}
        prog_hdrs = safe_json_loads(prog["required_headers_json"], {})
        if isinstance(prog_hdrs, dict):
            req_headers.update({str(k): str(v) for k, v in prog_hdrs.items()})

    stored_hdrs = safe_json_loads(sess["headers_json"], {})
    if isinstance(stored_hdrs, dict):
        req_headers.update({str(k): str(v) for k, v in stored_hdrs.items()})
    stored_cookies = safe_json_loads(sess["cookies_json"], {})
    cookie_map = {str(k): str(v) for k, v in stored_cookies.items()} if isinstance(stored_cookies, dict) else {}

    try:
        with httpx.Client(cookies=cookie_map, follow_redirects=False, timeout=15.0, verify=True) as client:
            resp = client.get(url, headers=req_headers)
        status = int(resp.status_code)
        loc = str(resp.headers.get("location") or "")
        return {"ok": not _is_auth_failure_response(status, loc) and status < 500, "status": status, "location": loc, "url": url}
    except Exception as exc:
        return {"ok": False, "status": None, "url": url, "error": f"{type(exc).__name__}: {exc}"}


def check_sessions(
    store: HuntStore,
    target_id: str,
    *,
    actor: str | None = None,
    probe: bool = False,
    probe_url: str | None = None,
    probe_fn: Callable[[str, str, str], dict[str, Any]] | None = None,
    cfg: HackbotConfig | None = None,
    clear_streak_cb: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    res = list_sessions(store, target_id)
    sessions = res["sessions"]
    actor_filter = str(actor or "").strip().lower()
    if actor_filter:
        sessions = [s for s in sessions if str(s["actor_profile"]).lower() == actor_filter]
    if probe:
        for item in sessions:
            act = str(item["actor_profile"])
            url = resolve_probe_url(store, target_id, act, explicit_url=probe_url)
            if not url:
                item["probe"] = {"ok": False, "status": None, "url": None, "error": "no probe URL available (pass --url)"}
                continue
            if probe_fn is not None:
                p_res = probe_fn(target_id, act, url)
            else:
                p_res = host_probe_session(store, cfg, target_id, act, url)
            status_code = p_res.get("status")
            loc = str(p_res.get("location") or "")
            probe_entry: dict[str, Any] = {
                "ok": bool(p_res.get("ok")),
                "status": status_code,
                "url": p_res.get("url") or url,
            }
            if p_res.get("error"):
                probe_entry["error"] = str(p_res["error"])
            if isinstance(status_code, int):
                if _is_auth_failure_response(status_code, loc):
                    probe_entry["ok"] = False
                    store.set_session_status(target_id, act, "expired")
                    item["status"] = "expired"
                elif 200 <= status_code < 400:
                    probe_entry["ok"] = True
                    if item["status"] != "valid":
                        store.set_session_status(target_id, act, "valid")
                        item["status"] = "valid"
                    if clear_streak_cb is not None:
                        clear_streak_cb(target_id, act)
            item["probe"] = probe_entry
    return {"ok": True, "target_id": target_id, "sessions": sessions}


def delete_session(
    store: HuntStore,
    target_id: str,
    raw_actor: str,
    *,
    run_id: str | None = None,
    clear_streak_cb: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    try:
        actor = validate_actor_profile(raw_actor)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    deleted = store.delete_session(target_id, actor)
    if not deleted:
        return {"ok": False, "error": f"session {actor!r} not found for target {target_id!r}"}
    if clear_streak_cb is not None:
        clear_streak_cb(target_id, actor)
    try:
        _recompile_dossier(store, target_id)
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}
    ev: dict[str, Any] = {"target_id": target_id, "actor": actor}
    if run_id:
        ev["run_id"] = run_id
    store.append_event("session_deleted", ev)
    log.info("session_deleted target=%s actor=%s", target_id, actor)
    return {"ok": True, "target_id": target_id, "actor": actor, "deleted": True}


def handle_session_expired(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    actor: str,
    *,
    streak: int = 3,
    via: str = "proxy",
) -> str:
    """Runtime expiry handler: mark actor expired, emit `session_expired`, pause active target, and record pause reason for HQ."""
    reason = f"{actor} session expired after {streak} auth failures"
    store.set_session_status(target_id, actor, "expired")
    store.append_event(
        "session_expired",
        {
            "target_id": target_id,
            "actor": actor,
            "streak": streak,
            "via": via,
            "why": reason,
        },
    )
    t = store.get_target(target_id)
    if t is not None and str(t["status"]) not in ("paused", "done"):
        store.set_target_status(target_id, "paused")
        store.append_event(
            "target_paused",
            {
                "target_id": target_id,
                "why": reason,
                "actor": actor,
                "reason_kind": "session_expired",
                "via": via,
            },
        )
    from hackbot.runtime import hq

    hq.record_target_pause(cfg, target_id, reason)
    log.warning("session_expired_auto_pause target=%s actor=%s streak=%d via=%s", target_id, actor, streak, via)
    return reason
