"""Shared session lifecycle service powering host CLI, gateway RPC, proxy expiry guard, and Hackbot HQ.

All session reads, credential merges, flow imports, live probes, deletions, and runtime auto-pause
expiry handling flow through this single module so CLI, gateway, and HQ stay strictly 1:1.
Raw credential values (cookies, headers, JWTs) are NEVER returned in any response payload.
"""

from __future__ import annotations

import datetime
import email.utils
import gzip
import json
import logging
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from hackbot.core.config import HackbotConfig
from hackbot.core.paths import SafePathError
from hackbot.core.store import HuntStore, validate_actor_profile
from hackbot.core.util import safe_json_loads
from hackbot.surfaces.registry import driver_for, has_driver

log = logging.getLogger("hackbot.sessions")

_LOGIN_REDIRECT_RE = re.compile(r"(?i)(?:^|/)(?:login|signin|sign-in|auth/login|sso/login)(?:$|[/?#])")
_MFA_OR_CAPTCHA_RE = re.compile(
    r"(?i)(?:\b(?:captcha|recaptcha|hcaptcha|turnstile|cf-challenge|cloudflare\s+challenge|"
    r"mfa|2fa|two[- ]factor|multi[- ]factor|totp|authenticator\s+(?:app|code)|"
    r"one[- ]time[- ](?:code|password)|verification\s+code|enter\s+(?:the\s+)?otp)\b)"
)
_CAPTCHA_MFA_BOOL_KEYS = frozenset({"captcha", "mfa", "mfa_required", "two_factor", "2fa", "totp", "otp", "challenge"})
_CAPTCHA_MFA_STATUSES = frozenset({"captcha_paused", "mfa_required", "captcha_required", "2fa_required"})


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
        surface = str(t_row["surface_type"]) if "surface_type" in t_row.keys() and t_row["surface_type"] else "web"
        if not has_driver(surface):
            return
        try:
            driver_for(surface).compile_dossier(store, target_id, Path(str(t_row["shared_folder"])))
        except SafePathError:
            raise
        except Exception:
            pass


def describe_session_row(row: Any) -> dict[str, Any]:
    """Return safe, non-secret metadata for one `sessions` SQLite row."""
    auth = driver_for("web").describe_session_auth(row)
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
        "has_jwt": auth.get("auth_kind") == "jwt",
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
        return {"ok": False, "error": "session_set requires at least one cookie (--cookies-stdin), header (-H), or jwt_raw"}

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
    flow_loader: Callable[[Any], dict[str, Any] | None] | None = None,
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
        if flow_loader is not None:
            raw = flow_loader(fpath)
            if not isinstance(raw, dict):
                raise ValueError("flow payload is not a JSON object")
        else:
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
            surface = str(t["surface_type"]) if t is not None and t["surface_type"] else "web"
            checker = (
                driver_for(surface).make_scope_checker(
                    scope_obj,
                    str(prog["approved_scope_hash"] or ""),
                    anti_ai_status=str(prog["anti_ai_status"]),
                    allow_local_fixture=bool(cfg.allow_local_fixture_scope) if cfg is not None else False,
                )
                if has_driver(surface)
                else None
            )
            if checker is not None:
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


def apply_set_cookie_rotation(
    existing_cookies: dict[str, str],
    set_cookie_headers: list[str],
    *,
    request_host: str = "",
    now_utc: datetime.datetime | None = None,
) -> tuple[dict[str, str], list[str], list[str]]:
    """Apply HTTP `Set-Cookie` headers to one actor's cookie jar, handling sliding rotation and `Max-Age=0`/expired deletion.

    Returns `(updated_cookies, updated_names, deleted_names)`.
    """
    updated = {str(k): str(v) for k, v in (existing_cookies or {}).items()}
    updated_names: list[str] = []
    deleted_names: list[str] = []
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    req_host = (request_host or "").strip().lower().rstrip(".")

    for raw_header in set_cookie_headers or ():
        sc = str(raw_header or "").strip()
        if not sc:
            continue
        parts = [p.strip() for p in sc.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        cname, _, cval = parts[0].partition("=")
        cname = cname.strip()
        cval = cval.strip()
        if not cname:
            continue

        should_delete = False
        domain_ok = True
        for attr in parts[1:]:
            ak, sep, av = attr.partition("=")
            ak_low = ak.strip().lower()
            av_str = av.strip()
            if ak_low == "max-age" and sep:
                try:
                    if int(av_str) <= 0:
                        should_delete = True
                except ValueError:
                    pass
            elif ak_low == "expires" and sep:
                try:
                    dt = email.utils.parsedate_to_datetime(av_str)
                    if dt is not None:
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=datetime.timezone.utc)
                        if dt <= now:
                            should_delete = True
                except (TypeError, ValueError, OverflowError):
                    pass
            elif ak_low == "domain" and sep and req_host:
                dom = av_str.lstrip(".").lower().rstrip(".")
                if dom and req_host != dom and not req_host.endswith("." + dom):
                    domain_ok = False

        if not domain_ok:
            continue
        if should_delete:
            if cname in updated:
                updated.pop(cname, None)
                if cname not in deleted_names:
                    deleted_names.append(cname)
                if cname in updated_names:
                    updated_names.remove(cname)
        else:
            if updated.get(cname) != cval:
                updated[cname] = cval
                if cname not in updated_names:
                    updated_names.append(cname)
                if cname in deleted_names:
                    deleted_names.remove(cname)

    return updated, sorted(updated_names), sorted(deleted_names)


def detect_reauth_captcha_or_mfa(payload: Any, extra_text: str = "") -> str | None:
    """Detect CAPTCHA or MFA/2FA/TOTP/OTP signals in a reauth hook response or output text."""
    if isinstance(payload, dict):
        status_val = str(payload.get("status") or payload.get("status_label") or "").strip().lower()
        if status_val in _CAPTCHA_MFA_STATUSES:
            return status_val
        for key in _CAPTCHA_MFA_BOOL_KEYS:
            val = payload.get(key)
            if val is True or (isinstance(val, str) and val.strip() and val.strip().lower() not in ("0", "false", "no", "none")):
                return key
        for text_key in ("error", "reason", "message", "dom_text", "detail"):
            tv = payload.get(text_key)
            if isinstance(tv, str) and tv.strip():
                extra_text = f"{extra_text}\n{tv}" if extra_text else tv

    if extra_text:
        m = _MFA_OR_CAPTCHA_RE.search(extra_text)
        if m:
            return m.group(0).strip().lower()
        try:
            wall = driver_for("web").detect_captcha_or_auth_wall(extra_text)
            if wall:
                return str(wall)
        except Exception:
            pass
    return None


class SessionReauthCoordinator:
    """Optional, opt-in, cooldown-bounded single-flight reauth hook runner.

    Disabled by default unless a hook is explicitly configured via `HackbotConfig.session_reauth_hooks_json`
    (env `HACKBOT_SESSION_REAUTH_HOOKS`) or registered programmatically. Aborts immediately and locks out
    further automatic attempts on any CAPTCHA/MFA signal until manually cleared.
    """

    def __init__(
        self,
        cfg: HackbotConfig | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.cfg = cfg
        self._clock: Callable[[], float] = clock or time.monotonic
        self._cond = threading.Condition()
        self._in_flight: set[tuple[str, str]] = set()
        self._last_result: dict[tuple[str, str], dict[str, Any]] = {}
        self._last_attempt_ts: dict[tuple[str, str], float] = {}
        self._captcha_mfa_blocked: dict[tuple[str, str], str] = {}
        self._programmatic_hooks: dict[tuple[str, str], tuple[Callable[[str, str], dict[str, Any]], float]] = {}

    def register_hook(
        self,
        target_id: str,
        actor: str,
        fn: Callable[[str, str], dict[str, Any]],
        *,
        cooldown_s: float | None = None,
    ) -> None:
        cd = float(cooldown_s) if cooldown_s is not None else float(self.cfg.session_reauth_cooldown_s if self.cfg else 300.0)
        key = (str(target_id), str(actor).strip().lower())
        with self._cond:
            self._programmatic_hooks[key] = (fn, max(1.0, cd))

    def clear_actor_state(self, target_id: str, actor: str) -> None:
        """Clear CAPTCHA/MFA lockout and cooldown state after a manual credential refresh."""
        key = (str(target_id), str(actor).strip().lower())
        with self._cond:
            self._captcha_mfa_blocked.pop(key, None)
            self._last_attempt_ts.pop(key, None)

    def _resolve_hook(self, target_id: str, actor: str) -> tuple[Callable[[str, str], dict[str, Any]] | None, float]:
        norm_actor = str(actor).strip().lower()
        key = (str(target_id), norm_actor)
        default_cd = float(self.cfg.session_reauth_cooldown_s if self.cfg else 300.0)
        with self._cond:
            if key in self._programmatic_hooks:
                return self._programmatic_hooks[key]
        raw_json = str(self.cfg.session_reauth_hooks_json or "").strip() if self.cfg else ""
        if not raw_json:
            return None, default_cd
        parsed = safe_json_loads(raw_json, {})
        if not isinstance(parsed, dict):
            return None, default_cd
        spec = parsed.get(f"{target_id}:{norm_actor}") or parsed.get(norm_actor)
        if not isinstance(spec, dict):
            return None, default_cd
        cmd = spec.get("cmd")
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) and x for x in cmd):
            return None, default_cd
        timeout_s = max(1.0, float(spec.get("timeout_s") or 30.0))
        cooldown_s = max(1.0, float(spec.get("cooldown_s") or default_cd))

        def _run_cmd_hook(tid: str, act: str) -> dict[str, Any]:
            env_vars = {
                **{k: v for k, v in __import__("os").environ.items()},
                "HACKBOT_REAUTH_TARGET_ID": tid,
                "HACKBOT_REAUTH_ACTOR": act,
            }
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
                env=env_vars,
            )
            stdout = (proc.stdout or "").strip()
            stderr = (proc.stderr or "").strip()
            parsed_out = safe_json_loads(stdout, None) if stdout else None
            signal = detect_reauth_captcha_or_mfa(parsed_out, f"{stdout}\n{stderr}")
            if signal:
                return {"ok": False, "aborted": True, "reason": "captcha_or_mfa", "signal": signal}
            if proc.returncode != 0:
                return {"ok": False, "error": stderr or f"reauth hook exited {proc.returncode}"}
            if not isinstance(parsed_out, dict):
                return {"ok": False, "error": "reauth hook did not emit a JSON object"}
            return parsed_out

        return _run_cmd_hook, cooldown_s

    def attempt_reauth(
        self,
        store: HuntStore,
        target_id: str,
        actor: str,
        *,
        clear_streak_cb: Callable[[str, str], None] | None = None,
    ) -> dict[str, Any]:
        norm_actor = str(actor).strip().lower()
        if norm_actor in ("direct", "unauth") or norm_actor.startswith("auth_"):
            return {"ok": False, "skipped": True, "reason": "non_authenticated_actor"}

        hook_fn, cooldown_s = self._resolve_hook(target_id, norm_actor)
        if hook_fn is None:
            return {"ok": False, "skipped": True, "reason": "no_hook_configured"}

        key = (str(target_id), norm_actor)
        with self._cond:
            if key in self._captcha_mfa_blocked:
                return {
                    "ok": False,
                    "aborted": True,
                    "reason": "captcha_or_mfa_blocked",
                    "signal": self._captcha_mfa_blocked[key],
                }
            # Single-flight: if another caller is already running reauth for this (target_id, actor),
            # wait for its result instead of invoking the hook concurrently.
            if key in self._in_flight:
                while key in self._in_flight:
                    self._cond.wait(timeout=30.0)
                return dict(self._last_result.get(key) or {"ok": False, "reason": "single_flight_unknown"})
            now = self._clock()
            last_ts = self._last_attempt_ts.get(key)
            if last_ts is not None and (now - last_ts) < cooldown_s:
                return {
                    "ok": False,
                    "skipped": True,
                    "reason": "cooldown_active",
                    "retry_after_s": round(cooldown_s - (now - last_ts), 2),
                }
            self._in_flight.add(key)
            self._last_attempt_ts[key] = now

        result: dict[str, Any] = {"ok": False, "reason": "reauth_failed"}
        try:
            raw = hook_fn(target_id, norm_actor)
            if not isinstance(raw, dict):
                raw = {"ok": False, "error": "reauth hook returned non-dict"}
            signal = detect_reauth_captcha_or_mfa(raw)
            if signal or raw.get("aborted"):
                sig = signal or str(raw.get("signal") or "captcha_or_mfa")
                with self._cond:
                    self._captcha_mfa_blocked[key] = sig
                store.append_event(
                    "session_reauth_aborted",
                    {"target_id": target_id, "actor": norm_actor, "reason": "captcha_or_mfa", "signal": sig},
                )
                log.warning("session_reauth_aborted target=%s actor=%s signal=%s", target_id, norm_actor, sig)
                result = {"ok": False, "aborted": True, "reason": "captcha_or_mfa", "signal": sig}
            elif raw.get("ok", True) and (raw.get("cookies") or raw.get("headers") or raw.get("jwt_raw")):
                saved = set_session(
                    store,
                    target_id,
                    norm_actor,
                    cookies_raw=raw.get("cookies"),
                    headers_raw=raw.get("headers"),
                    jwt_raw=raw.get("jwt_raw"),
                    expires_at=raw.get("expires_at"),
                    merge=bool(raw.get("merge", True)),
                    clear_streak_cb=clear_streak_cb,
                )
                if saved.get("ok"):
                    store.append_event(
                        "session_reauth_succeeded",
                        {
                            "target_id": target_id,
                            "actor": norm_actor,
                            "cookie_names": saved.get("cookie_names", []),
                            "header_names": saved.get("header_names", []),
                            "has_jwt": bool(saved.get("has_jwt")),
                        },
                    )
                    log.info("session_reauth_succeeded target=%s actor=%s", target_id, norm_actor)
                    result = {"ok": True, "refreshed": True, "target_id": target_id, "actor": norm_actor}
                else:
                    result = {"ok": False, "reason": "save_failed", "error": saved.get("error")}
            else:
                result = {"ok": False, "reason": "reauth_failed", "error": str(raw.get("error") or "no credentials returned")}
        except Exception as exc:
            sig = detect_reauth_captcha_or_mfa(None, str(exc))
            if sig:
                with self._cond:
                    self._captcha_mfa_blocked[key] = sig
                store.append_event(
                    "session_reauth_aborted",
                    {"target_id": target_id, "actor": norm_actor, "reason": "captcha_or_mfa", "signal": sig},
                )
                result = {"ok": False, "aborted": True, "reason": "captcha_or_mfa", "signal": sig}
            else:
                result = {"ok": False, "reason": "hook_exception", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            with self._cond:
                self._last_result[key] = result
                self._in_flight.discard(key)
                self._cond.notify_all()
        return result


def login_session(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    raw_actor: str,
    *,
    url: str | None = None,
    no_wait: bool = False,
    wait_fn: Callable[[str, str], None] | None = None,
    probe: bool = False,
    probe_url: str | None = None,
    broker: Any = None,
    clear_streak_cb: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Host-only interactive Browser A login for an actor via `BrowserABroker` (`handoff` + `complete_handoff`)."""
    try:
        actor = validate_actor_profile(raw_actor)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    t = store.get_target(target_id)
    if t is None:
        return {"ok": False, "error": f"target {target_id!r} not found"}
    prog = store.get_program(str(t["program_id"]))
    if prog is None:
        return {"ok": False, "error": f"program for target {target_id!r} not found"}

    login_url = resolve_probe_url(store, target_id, actor, explicit_url=url)
    if not login_url:
        return {"ok": False, "error": "no login URL available for target (pass --url)"}

    surface = str(t["surface_type"]) if t["surface_type"] else "web"
    if not has_driver(surface):
        return {"ok": False, "error": f"no surface driver registered for {surface!r}"}
    drv = driver_for(surface)
    scope_obj = safe_json_loads(prog["scope_json"], {})
    scope_checker = drv.make_scope_checker(
        scope_obj,
        str(prog["approved_scope_hash"] or ""),
        anti_ai_status=str(prog["anti_ai_status"]),
        allow_local_fixture=bool(cfg.allow_local_fixture_scope),
    )
    prog_hdrs = safe_json_loads(prog["required_headers_json"], {})
    req_headers = {str(k): str(v) for k, v in prog_hdrs.items()} if isinstance(prog_hdrs, dict) else {}

    active_broker = broker if broker is not None else drv.make_browser_broker(store, cfg)
    if active_broker is None:
        return {"ok": False, "error": f"surface {surface!r} does not support interactive browser login"}
    start_res = active_broker.run_action(
        target_id,
        actor,
        "handoff",
        {"url": login_url, "message": f"Log in as {actor} for {target_id}"},
        scope_checker,
        required_headers=req_headers,
        allow_local_fixture_scope=bool(cfg.allow_local_fixture_scope),
    )
    if not start_res.get("ok"):
        return {
            "ok": False,
            "target_id": target_id,
            "actor": actor,
            "url": login_url,
            "error": str(start_res.get("error") or "Browser A login handoff failed"),
        }
    handoff_id = str(start_res.get("handoff_id") or "")
    if no_wait:
        return {
            "ok": True,
            "status": "handoff_waiting",
            "target_id": target_id,
            "actor": actor,
            "handoff_id": handoff_id,
            "url": login_url,
            "next": f"hb handoff complete {handoff_id}",
        }

    if wait_fn is not None:
        wait_fn(handoff_id, login_url)
    else:
        print(
            f"Browser A opened {login_url} for {actor} (handoff {handoff_id}). "
            "Complete login/MFA in the browser window, then press Enter to sync cookies...",
            file=sys.stderr,
            flush=True,
        )
        input()

    done = active_broker.complete_handoff(handoff_id)
    if not done.get("ok"):
        return {
            "ok": False,
            "target_id": target_id,
            "actor": actor,
            "handoff_id": handoff_id,
            "error": str(done.get("error") or "failed to complete Browser A login handoff"),
        }
    if clear_streak_cb is not None:
        clear_streak_cb(target_id, actor)
    try:
        _recompile_dossier(store, target_id)
    except SafePathError as exc:
        return {"ok": False, "error": str(exc)}

    saved_row = store.get_session(target_id, actor)
    out: dict[str, Any] = {
        "ok": True,
        "status": "valid",
        "target_id": target_id,
        "actor": actor,
        "handoff_id": handoff_id,
        "url": login_url,
        "synced_cookie_names": list(done.get("synced_cookie_names") or []),
    }
    if saved_row is not None:
        out["session"] = describe_session_row(saved_row)
    if probe:
        chk = check_sessions(
            store,
            target_id,
            actor=actor,
            probe=True,
            probe_url=probe_url or login_url,
            cfg=cfg,
            clear_streak_cb=clear_streak_cb,
        )
        sess_list = chk.get("sessions") or []
        if sess_list:
            out["probe"] = sess_list[0].get("probe")
            out["status"] = sess_list[0].get("status", out["status"])
    return out


def handle_session_expired(
    store: HuntStore,
    cfg: HackbotConfig,
    target_id: str,
    actor: str,
    *,
    streak: int = 3,
    via: str = "proxy",
    status: int | None = None,
    path_shape: str = "",
    reauth_coordinator: SessionReauthCoordinator | None = None,
    clear_streak_cb: Callable[[str, str], None] | None = None,
    notifier: Callable[[str, dict[str, Any]], None] | None = None,
) -> str:
    """Runtime expiry handler: run opt-in reauth hook if configured, else mark actor expired, open a `session_expired` lockout, and auto-pause ONLY when all configured authenticated actors are expired."""
    norm_actor = str(actor or "").strip().lower()
    if norm_actor in ("direct", "unauth") or norm_actor.startswith("auth_"):
        return ""

    # Optional opt-in cooldown-bounded single-flight reauth hook (aborts immediately on CAPTCHA/MFA).
    if reauth_coordinator is not None:
        reauth_res = reauth_coordinator.attempt_reauth(
            store,
            target_id,
            norm_actor,
            clear_streak_cb=clear_streak_cb,
        )
        if reauth_res.get("ok"):
            return f"{norm_actor} session refreshed via reauth hook"

    if status is not None and path_shape:
        reason = f"{norm_actor} session expired after {streak} auth failures (HTTP {status} on {path_shape})"
    else:
        reason = f"{norm_actor} session expired after {streak} auth failures"
    store.set_session_status(target_id, norm_actor, "expired")
    store.open_lockout(
        target_id,
        "session_expired",
        scope_key=norm_actor,
        reason=reason,
    )

    # Only auto-pause when ALL configured authenticated actors for this target are expired.
    # Never pause while a healthy secondary actor can still test.
    configured = [
        r
        for r in store.list_sessions(target_id)
        if str(r["actor_profile"] or "").strip().lower() not in ("direct", "unauth")
        and not str(r["actor_profile"] or "").strip().lower().startswith("auth_")
    ]
    healthy_remaining = [
        str(r["actor_profile"])
        for r in configured
        if str(r["status"] or "valid").strip().lower() != "expired"
    ]
    should_pause = bool(configured) and len(healthy_remaining) == 0

    store.append_event(
        "session_expired",
        {
            "target_id": target_id,
            "actor": norm_actor,
            "streak": streak,
            "via": via,
            "why": reason,
            "paused": should_pause,
            "healthy_actors": healthy_remaining,
        },
    )
    if notifier is not None:
        try:
            notifier(
                "Hackbot Session Expired",
                {
                    "target_id": target_id,
                    "actor": norm_actor,
                    "status": status,
                    "path": path_shape,
                    "streak": streak,
                    "source": via,
                    "paused": should_pause,
                },
            )
        except Exception as exc:
            log.warning("session_expired_notify_failed target=%s actor=%s error=%s", target_id, norm_actor, exc)

    if should_pause:
        t = store.get_target(target_id)
        if t is not None and str(t["status"]) != "done":
            was_paused = str(t["status"]) == "paused"
            store.pause_target(target_id, reason, scope_key=norm_actor)
            if not was_paused:
                store.append_event(
                    "target_paused",
                    {
                        "target_id": target_id,
                        "why": reason,
                        "actor": norm_actor,
                        "reason_kind": "session_expired",
                        "via": via,
                    },
                )
        log.warning("session_expired_auto_pause target=%s actor=%s streak=%d via=%s", target_id, norm_actor, streak, via)
    else:
        log.warning(
            "session_expired_no_pause target=%s actor=%s streak=%d via=%s healthy_remaining=%s",
            target_id,
            norm_actor,
            streak,
            via,
            healthy_remaining,
        )
    return reason
