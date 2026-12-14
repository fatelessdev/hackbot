"""Hackbot's ``hb`` CLI (pure JSON, except ``hb build``, which streams its command's output).

Agents inside ``bwrap`` hold only ``HB_SOCKET`` (``/run/hackbot/hb.sock``), ``HB_CAP_TOKEN`` and Daemon's
``HB_SESSION_ID``/``HB_SESSION_TITLE``, and talk newline-delimited JSON to the host gateway. An agent on the host
(agent 4 on Antigravity) reads its token from ``.hb-token``; the gateway runs every ``hb build`` in the role's sandbox
itself (spec §3.7). The host runs
``hb daemon``, ``hb orchestrator``, ``hb hq`` and the scout lead's stop hook ``hb coverage-hook``.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import importlib.util
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Sequence

from hackbot.core.config import SEMGREP_RULESETS, HackbotConfig, get_config, resolve_gateway_socket_path
from hackbot.core.models import ANTI_AI_STATUSES, FACT_KINDS, normalize_fact_kind
from hackbot.core.util import safe_json_dumps


OP_TIMEOUT_S: dict[str, float] = {"race": 120.0, "desync": 120.0, "oob_poll": 90.0, "probe": 120.0, "crawl": 120.0}
# Commands agents run through the gateway; on the host they find their token in `.hb-token`.
AGENT_COMMANDS = frozenset({
    "candidate", "verdict", "prior", "scope", "fact", "static", "build", "env-report",
    "req", "probe", "crawl", "report", "cvss", "sweep", "obs", "obj",
    "race", "desync", "oob", "js", "jwt", "proto", "compact-brief", "evidence-index", "session", "oracle",
})
CODE_ONLY_COMMANDS = frozenset({"build", "static"})
WEB_ONLY_COMMANDS = frozenset({
    "req", "probe", "crawl", "report", "sweep", "obs", "obj", "race", "desync", "oob",
    "js", "jwt", "proto", "evidence-index", "session", "oracle",
})
HOST_ONLY_COMMANDS = frozenset({"daemon", "orchestrator", "hq", "intake", "stage0", "proxy", "coverage-hook", "doctor"})
_OPERATOR_ENV_PREFIXES = ("HACKBOT_", "HB_", "ZERON_")
_DOCTOR_PYTHON_IMPORTS = ("curl_cffi", "httpx", "yaml", "websockets", "jwt", "cryptography", "blackboxprotobuf")
BUILD_POLL_S = 0.5


class HbError(Exception):
    def __init__(self, message: str, *, payload: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.payload = payload or {}


class HbClient:
    """Synchronous client communicating with the Gateway over AF_UNIX ``hb.sock``."""

    def __init__(
        self,
        socket_path: str | Path | None = None,
        *,
        cap_token: str | None = None,
        timeout_s: float = 300.0,
        config: HackbotConfig | None = None,
    ) -> None:
        self.config = config or get_config()
        self.socket_path = resolve_gateway_socket_path(socket_path, default=self.config.gateway_socket_path)
        self.cap_token = cap_token if cap_token is not None else os.environ.get("HB_CAP_TOKEN")
        self.timeout_s = timeout_s
        # A gateway restart unlinks and recreates the socket (systemd RestartSec, a variant bounce). Ride out a
        # brief outage at connect time rather than failing a whole in-flight hunt: retry only before any bytes are
        # sent, so a non-idempotent op (candidate add, verdict) is never silently replayed.
        # Host callers without a capability token fast-fail in 2s by default; sandboxed agents retain 30s.
        default_retry_s = 30.0 if self.cap_token else 2.0
        raw_retry = os.environ.get("HB_CONNECT_RETRY_S")
        if raw_retry is None or not raw_retry.strip():
            self.connect_retry_s = default_retry_s
        else:
            try:
                self.connect_retry_s = float(raw_retry)
            except ValueError:
                self.connect_retry_s = default_retry_s

    def _timeout_for(self, op: str) -> float:
        """Static jobs may queue behind another job and then run up to their own limit."""
        if op in OP_TIMEOUT_S:
            return max(self.timeout_s, OP_TIMEOUT_S[op])
        if op == "static":
            return max(self.timeout_s, self.config.static_queue_timeout_seconds + self.config.static_timeout_seconds + 60.0)
        return self.timeout_s

    def _request(self, op: str, params: dict[str, Any]) -> bytes:
        req: dict[str, Any] = {"op": op}
        if self.cap_token:
            req["token"] = self.cap_token
            # Daemon sets these per session; the gateway tells a scout subagent from its lead by them (spec §3.2).
            for key, env in (("session_id", "HB_SESSION_ID"), ("session_title", "HB_SESSION_TITLE")):
                if os.environ.get(env):
                    req[key] = os.environ[env]
        for k, v in params.items():
            if v is not None:
                req[k] = v
        return (json.dumps(req, ensure_ascii=True) + "\n").encode("utf-8")

    def connect(self) -> "HbConnection":
        """One socket for several calls (`hb build` follows its build with many polls).

        Retries a missing or refused socket (a gateway restart/bounce) with capped backoff up to
        ``connect_retry_s``; only the connect is retried, before any request bytes leave, so this never
        re-runs a non-idempotent op."""
        if not hasattr(socket, "AF_UNIX"):
            raise HbError("AF_UNIX sockets require Linux/POSIX runtime")
        deadline = time.monotonic() + max(self.connect_retry_s, 0.0)
        delay = 0.25
        warned = False
        last: str = f"gateway socket not found at {self.socket_path}"
        hint = (
            "Run 'hb doctor' or start the gateway with "
            "'systemctl --user start hackbot-gateway.service' (or 'hb daemon'), or set HB_SOCKET."
        )
        while True:
            if self.socket_path.exists():
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    sock.settimeout(30.0)
                    sock.connect(str(self.socket_path))
                    return HbConnection(self, sock)
                except (ConnectionRefusedError, FileNotFoundError) as exc:
                    sock.close()
                    last = f"gateway socket error: {exc}"  # listener gone mid-bounce; retry
                except OSError as exc:
                    sock.close()
                    raise HbError(f"gateway socket error: {exc}. {hint}", payload={"socket": str(self.socket_path), "hint": hint}) from exc
            if time.monotonic() >= deadline:
                raise HbError(f"{last}. {hint}", payload={"socket": str(self.socket_path), "hint": hint})
            if not warned:
                sys.stderr.write(
                    f"[hb] waiting for gateway socket at {self.socket_path} "
                    f"(retrying up to {self.connect_retry_s:g}s)...\n"
                )
                warned = True
            time.sleep(min(delay, max(deadline - time.monotonic(), 0.0)))
            delay = min(delay * 2, 2.0)

    def call(self, op: str, **params: Any) -> dict[str, Any]:
        with self.connect() as conn:
            return conn.call(op, **params)


class HbConnection:
    def __init__(self, client: HbClient, sock: socket.socket) -> None:
        self.client = client
        self.sock = sock
        self._buf = bytearray()

    def __enter__(self) -> "HbConnection":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.sock.close()

    def call(self, op: str, **params: Any) -> dict[str, Any]:
        try:
            self.sock.settimeout(self.client._timeout_for(op))
            self.sock.sendall(self.client._request(op, params))
            while b"\n" not in self._buf:
                chunk = self.sock.recv(65536)
                if not chunk:
                    break
                self._buf.extend(chunk)
        except OSError as exc:
            raise HbError(f"gateway socket error: {exc}") from exc
        line, _, rest = bytes(self._buf).partition(b"\n")
        self._buf = bytearray(rest)
        if not line:
            raise HbError("empty response from gateway")
        try:
            resp = json.loads(line.decode("utf-8", errors="replace"))
        except ValueError as exc:
            raise HbError(f"malformed gateway JSON: {exc}") from exc
        if not resp.get("ok"):
            raise HbError(str(resp.get("error") or "gateway call failed"), payload=resp)
        return resp


# ---------------------------------------------------------------------------- host helpers
def _gateway_counters(client: HbClient) -> dict[str, Any]:
    """The running gateway's counters, or nothing when it isn't up."""
    if not hasattr(socket, "AF_UNIX") or not client.socket_path.exists():
        return {}
    try:
        return client.call("status")
    except HbError:
        return {}


def _host_status(cfg: HackbotConfig, client: HbClient) -> dict[str, Any]:
    """The gateway's counters and, on the host, the hunt database's targets, runs, candidates and reports."""
    if client.cap_token:  # a worker: what the gateway tells it, nothing more
        return client.call("status")
    from hackbot.core.export import resolve_report_verdict
    from hackbot.core.store import HuntStore

    counters = _gateway_counters(client)
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        report_rows: list[dict[str, Any]] = []
        for r in store.list_reports():
            verdict = resolve_report_verdict(store, r)
            report_rows.append(
                {
                    "report_id": r["report_id"],
                    "cand_id": r["cand_id"],
                    "title": r["title"],
                    "neon_verdict": r["neon_verdict"],
                    "operator_status": r["operator_status"],
                    "severity": str(verdict["severity"]) if verdict is not None and verdict["severity"] else None,
                    "cvss_vector": str(verdict["cvss_vector"]) if verdict is not None and verdict["cvss_vector"] else None,
                    "cwe": str(verdict["cwe"]) if verdict is not None and verdict["cwe"] else None,
                }
            )
        return {
            "ok": True,
            "vpn_mode": cfg.vpn_mode,
            "frozen_hosts": counters.get("frozen_hosts", {}),
            "targets": [dict(r) for r in store.list_targets()],
            "active_runs": [
                {k: r[k] for k in r.keys() if k != "cap_token_hash"} for r in store.list_runs() if r["status"] in ("queued", "running")
            ],
            "candidates": [
                {k: c[k] for k in ("cand_id", "target_id", "title", "status", "reporter_title")}
                for t in store.list_targets()
                for c in store.list_candidates(str(t["target_id"]))
            ],
            "reports": report_rows,
            "bootstrap_vdps_cleared": store.count_triaged_bootstrap_vdps(),
        }
    finally:
        store.close()


def _host_hq(args: argparse.Namespace, cfg: HackbotConfig, client: HbClient) -> dict[str, Any]:
    """Hackbot HQ's readings and the person's actions. Host only: refused to anything holding a worker token."""
    if client.cap_token:
        raise HbError("hb hq is the operator's: not available to agents")
    from hackbot.runtime import hq
    from hackbot.core.store import HuntStore

    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        what = args.sub
        if what == "show":
            counters = _gateway_counters(client)
            frozen = dict(store.list_active_waf_freezes())
            for host, secs in (counters.get("frozen_hosts") or {}).items():
                frozen[host] = max(float(frozen.get(host, 0.0)), float(secs))
            return hq.snapshot(
                store,
                cfg,
                frozen=frozen,
                gateway=bool(counters),
                include_archived=bool(getattr(args, "include_archived", False)),
            )
        if what == "target":
            return hq.target_detail(store, args.id, cfg)
        if what == "variants":
            return hq.list_variants(cfg)
        if what == "variant":
            return hq.set_target_variant(store, cfg, args.id, args.variant)
        if what == "default-variant":
            return hq.set_default_variant(store, cfg, args.variant)
        if what == "finding":
            return hq.finding_detail(store, args.id, cfg)
        if what == "evidence":
            return hq.evidence_detail(store, cfg, args.id, args.kind, args.ref)
        if what == "log":
            return {"ok": True, "events": hq.activity(store, cfg, limit=200), "file": str(cfg.events_log_path)}
        if what == "retry":
            return hq.retry(cfg, target_id=args.target, store=store)
        if what == "unfreeze":
            return hq.unfreeze(store, cfg, args.id, host=args.host)
        if what == "retry-filing":
            return hq.retry_filing(store, cfg, args.id)
        if what in ("pause", "resume"):
            return hq.set_paused(cfg, what == "pause")
        if what in ("hunt", "rest"):
            return hq.set_hunting(store, cfg, args.id, what == "hunt", force=bool(getattr(args, "force", False)))
        if what == "stop":
            return hq.stop_target(store, cfg, args.id)
        if what == "abort":
            return hq.abort_run(store, cfg, args.id)
        if what == "limit":
            return hq.set_limit(cfg, args.n)
        if what == "autosubmit":
            return hq.set_auto_submit(store, cfg, args.to == "on")
        if what == "note":
            return hq.add_note(store, args.id, args.text)
        if what == "forget":
            return hq.forget(store, args.id)
        if what == "scrub":
            return hq.scrub_report(store, cfg, args.id)
        if what in ("approve", "hold", "dismiss", "submitted", "reopen"):
            return hq.decide(store, cfg, args.id, what, getattr(args, "reason", None), getattr(args, "url", None))
        if what == "bulk":
            return hq.bulk_decide(store, cfg, list(args.ids), args.action, getattr(args, "reason", None))
        if what == "edit-report":
            md = sys.stdin.read() if getattr(args, "markdown_stdin", False) else getattr(args, "markdown", None)
            return hq.edit_report(store, args.id, title=getattr(args, "title", None), markdown=md)
        if what == "resume-captcha":
            return hq.resume_captcha(store, cfg, args.id, retry_filing=bool(getattr(args, "retry", False)))
        if what == "complete-handoff":
            return hq.complete_handoff(store, cfg, str(args.id), url=getattr(args, "url", None))
        if what == "open":
            return hq.open_path(store, cfg, args.id)
        if what == "start":
            return hq.start_loop()
        if what == "export":
            raw_cids = args.cand_id or []
            return hq.export_reports(
                store,
                cfg,
                fmt=args.format,
                output=args.output,
                save=bool(getattr(args, "save", False)),
                target_id=args.target,
                cand_id=raw_cids[0] if len(raw_cids) == 1 else None,
                cand_ids=raw_cids if len(raw_cids) > 1 else None,
                operator_status=args.status,
                neon_verdict=args.verdict,
                min_severity=args.min_severity,
            )
        if what == "add":
            return hq.add_target(store, cfg, Path(args.repo), args.name or "", program_id=args.program)
        if what == "add-web":
            return hq.add_web_target(
                store,
                cfg,
                from_catalog=args.from_catalog,
                platform=args.platform,
                handle=args.handle,
                urls=list(args.url or []),
                excludes=list(args.exclude or []),
                import_files=list(args.import_file or []) or None,
                import_format=args.import_format,
                headers=_parse_headers(args.header) or None,
                name=args.name or "",
                policy_text=args.policy_text or "",
                policy_file=args.policy_file,
                campaign_mode=args.campaign_mode,
                max_rps=args.max_rps,
                allow_self_lockout=bool(args.allow_self_lockout),
                variant=getattr(args, "variant", None),
                ev_score=args.ev_score,
                freshness_tier=args.freshness_tier,
                program_id=args.program,
            )
        if what == "session-set":
            cookies_val: Any = args.cookies_json
            headers_val: dict[str, str] = _parse_headers(args.header)
            jwt_val: str | None = None
            merge_val = bool(args.merge)
            probe_val = bool(args.probe)
            probe_url_val: str | None = args.url
            if getattr(args, "stdin", False):
                raw_in = sys.stdin.read().strip()
                if raw_in:
                    try:
                        payload = json.loads(raw_in)
                    except ValueError as exc:
                        raise HbError(f"invalid --stdin JSON payload: {exc}") from exc
                    if not isinstance(payload, dict):
                        raise HbError("--stdin payload must be a JSON object")
                    if payload.get("cookies") is not None:
                        cookies_val = payload["cookies"]
                    elif payload.get("cookies_json") is not None and str(payload["cookies_json"]).strip():
                        cookies_val = str(payload["cookies_json"]).strip()
                    if isinstance(payload.get("headers"), dict):
                        headers_val.update({str(k): str(v) for k, v in payload["headers"].items()})
                    raw_hdr = payload.get("header")
                    if isinstance(raw_hdr, str) and raw_hdr.strip():
                        headers_val.update(_parse_headers([ln for ln in raw_hdr.splitlines() if ln.strip()]))
                    elif isinstance(raw_hdr, list):
                        headers_val.update(_parse_headers([str(x) for x in raw_hdr if str(x).strip()]))
                    if payload.get("jwt_raw"):
                        jwt_val = str(payload["jwt_raw"]).strip()
                    if "merge" in payload:
                        merge_val = bool(payload["merge"])
                    if "probe" in payload:
                        probe_val = bool(payload["probe"])
                    if payload.get("url"):
                        probe_url_val = str(payload["url"]).strip()
            return hq.session_set(
                store,
                cfg,
                args.id,
                args.actor,
                cookies=cookies_val,
                headers=headers_val or None,
                jwt_raw=jwt_val,
                merge=merge_val,
                probe=probe_val,
                probe_url=probe_url_val,
            )
        if what == "session-check":
            actor_name = getattr(args, "actor_opt", None) or getattr(args, "actor", None)
            return hq.session_check(
                store,
                cfg,
                args.id,
                actor=actor_name,
                probe=bool(args.probe),
                probe_url=args.url,
            )
        if what == "session-delete":
            return hq.session_delete(store, cfg, args.id, args.actor)
        if what == "verify-policy":
            return hq.verify_web_policy(
                store,
                cfg,
                args.id,
                status=args.status,
                policy_text=args.policy_text,
                policy_file=Path(args.policy_file) if args.policy_file else None,
            )
        if what == "edit":
            return hq.update_target(
                store,
                cfg,
                args.id,
                urls=list(args.url) if args.url is not None else None,
                excludes=list(args.exclude) if args.exclude is not None else None,
                clear_excludes=bool(args.clear_excludes),
                headers=_parse_headers(args.header) if args.header is not None else None,
                clear_headers=bool(args.clear_headers),
                max_rps=args.max_rps,
                policy_text=args.policy_text,
                allow_self_lockout=args.allow_self_lockout,
                campaign_mode=args.campaign_mode,
            )
        if what == "archive":
            return hq.archive_target(store, cfg, args.id)
        if what == "unarchive":
            return hq.unarchive_target(store, cfg, args.id)
        if what == "delete":
            return hq.delete_target(
                store,
                cfg,
                args.id,
                force=bool(args.force),
                purge_files=bool(args.purge_files),
            )
        raise HbError(f"unknown: {what}")
    except (KeyError, ValueError) as exc:
        raise HbError(str(exc.args[0]) if exc.args else str(exc)) from exc
    finally:
        store.close()


def _host_scope_test(args: argparse.Namespace, cfg: HackbotConfig, client: HbClient) -> dict[str, Any]:
    """Host-side dry-run URL scope tester against a registered target or local scope file(s)."""
    if client.cap_token:
        raise HbError("hb scope test is host-only: not available inside agent sandboxes")
    target_id = getattr(args, "target", None)
    scope_files = list(getattr(args, "scope_file", None) or [])
    if bool(target_id) == bool(scope_files):
        raise HbError("hb scope test requires exactly one of --target <target_id> or --scope-file <path>")

    from hackbot.core.util import compute_scope_hash
    from hackbot.surfaces.web.scope import ScopeChecker, validate_scope_entries
    from hackbot.surfaces.web.scope_import import import_scope_files

    out: dict[str, Any] = {"ok": True}
    allow_local = bool(getattr(args, "allow_local_scope", False))

    if target_id:
        from hackbot.core.store import HuntStore

        cfg.ensure_dirs()
        store = HuntStore(cfg.db_path, config=cfg)
        try:
            tgt = store.get_target(str(target_id))
            if tgt is None:
                raise HbError(f"target {target_id!r} not found")
            prog = store.get_program(str(tgt["program_id"]))
            if prog is None:
                raise HbError(f"program {tgt['program_id']!r} not found for target {target_id!r}")
            anti_ai_status = str(prog["anti_ai_status"] or "unknown")
            checker = ScopeChecker(
                str(prog["scope_json"]),
                str(prog["approved_scope_hash"]),
                anti_ai_status=anti_ai_status,
                allow_local_fixture=allow_local,
            )
            out["target"] = str(target_id)
            out["program"] = str(prog["program_id"])
            out["anti_ai_status"] = anti_ai_status
        except ValueError as exc:
            raise HbError(str(exc)) from exc
        finally:
            store.close()
    else:
        try:
            imported = import_scope_files(scope_files, fmt=str(getattr(args, "import_format", "auto") or "auto"))
            in_scope = validate_scope_entries(imported.include, kind="include")
            out_scope = validate_scope_entries(imported.exclude, kind="exclude")
            scope_obj: dict[str, Any] = {"include": in_scope, "exclude": out_scope, "blocked_paths": []}
            checker = ScopeChecker(
                scope_obj,
                compute_scope_hash(scope_obj),
                anti_ai_status="allowed",
                allow_local_fixture=allow_local,
            )
        except ValueError as exc:
            raise HbError(str(exc)) from exc
        out["scope_files"] = [str(p) for p in scope_files]
        out["format"] = imported.format
        out["formats"] = list(imported.formats)
        if imported.warnings:
            out["warnings"] = list(imported.warnings)

    results: list[dict[str, Any]] = []
    for raw_url in args.urls:
        dec = checker.check_url(str(raw_url))
        results.append(
            {
                "url": str(raw_url),
                "allowed": dec.allowed,
                "reason": dec.reason,
                "matched_rule": dec.matched_rule,
            }
        )
    out["results"] = results
    out["allowed_count"] = sum(1 for r in results if r["allowed"])
    out["denied_count"] = sum(1 for r in results if not r["allowed"])
    return out


def _coverage_hook(args: argparse.Namespace, cfg: HackbotConfig, client: HbClient) -> dict[str, Any] | None:
    """Surface-aware Droid `Stop` hook, run by Daemon on the host (spec §3.5 / implementation.md §3.6).
    Reads the hook's JSON on stdin; returns `{"decision": "block", "reason": ...}` or None to let the turn end.
    Never raises: a broken check must not keep a hunter from stopping."""
    if client.cap_token:
        raise HbError("hb coverage-hook runs on the host, not in a sandbox")
    from hackbot.core.store import HuntStore
    from hackbot.core.util import parse_iso_ts, utc_now_iso
    from hackbot.surfaces.registry import driver_for

    try:
        hook = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        hook = {}
    lead_sid = str(hook.get("session_id") or "")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        t = store.get_target(args.target)
        if t is None:
            return None
        surface = str(t["surface_type"])
        if surface in ("web", "mobile"):
            role = str(getattr(args, "role", None) or "").strip() or None
            run_id = str(getattr(args, "run_id", None) or "").strip() or None
            sock_to_check: Path = resolve_gateway_socket_path(
                getattr(args, "socket", None),
                default=cfg.gateway_socket_path,
            )
            from hackbot.surfaces.web import coverage as web_cov

            if not web_cov.is_gateway_socket_alive(sock_to_check):
                store.append_event(
                    "web_coverage_gateway_down",
                    {
                        "target_id": args.target,
                        "surface": surface,
                        "role": role,
                        "run_id": run_id,
                        "socket": str(sock_to_check),
                    },
                )
                return None
            result = driver_for(surface).coverage_check(
                cfg,
                store,
                args.target,
                role=role,
                run_id=run_id,
                transcript_path=hook.get("transcript_path"),
            )
            inv_obj = result.get("inventory") if isinstance(result.get("inventory"), dict) else {}
            unread_total = int(inv_obj.get("unread_total", len(result.get("unread") or [])))
            if result.get("block"):
                store.append_event(
                    "coverage_block",
                    {
                        "target_id": args.target,
                        "surface": surface,
                        "role": role,
                        "run_id": run_id,
                        "unread": len(result.get("unread") or []),
                        "unread_total": unread_total,
                        "open_todos": len(result.get("open_todos") or []),
                    },
                )
                return {
                    "decision": "block",
                    "reason": str(result.get("reason") or "Soft web coverage advisory"),
                }
            store.append_event(
                "web_coverage_done",
                {
                    "target_id": args.target,
                    "surface": surface,
                    "role": role,
                    "run_id": run_id,
                    "unread": len(result.get("unread") or []),
                    "unread_total": unread_total,
                    "open_todos": len(result.get("open_todos") or []),
                },
            )
            return None
        if not lead_sid:
            return None
        from hackbot.surfaces.code import coverage
        state_path = coverage.state_path(cfg.var_dir, args.target)
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            state = {}
        lead_run = store.live_run(args.target, "scout_lead")
        started = parse_iso_ts(lead_run["started_at"]).timestamp() if lead_run is not None else None
        family = coverage.child_transcripts(cfg.droid_sessions_dir, lead_sid, modified_after=started)
        now = time.time()
        # Droid's Stop hook input doesn't say whether background subagents still run; a child transcript written
        # in the last few minutes means one does.
        working = any(
            p.stem != lead_sid and now - p.stat().st_mtime < cfg.subagent_quiet_seconds for p in family if p.exists()
        )
        source = Path(str(t["source_path"]))
        shas = store.commit_shas(args.target)
        delta_manifest = coverage.load_delta_manifest(Path(str(t["shared_folder"])), expected_commit_shas=shas)
        decision, new = coverage.decide(
            {
                **state,
                "subagent_working": working,
                "unread": lambda: coverage.unread_list(
                    coverage.files_that_exist(source, shas, delta_manifest=delta_manifest),
                    coverage.read_ranges(family),
                    source,
                ),
                "last_message": coverage.last_assistant_text(hook["transcript_path"]) if hook.get("transcript_path") else "",
            }
        )
        new["last_stop_at"] = utc_now_iso()
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(new), encoding="utf-8")
        if new["scout_ended"] and not state.get("scout_ended"):
            store.set_scout_ended(args.target, new["coverage_gaps"])
            store.append_event("scout_ended", {"target_id": args.target, "unread": len(new["coverage_gaps"]["unread"])})
        elif decision is not None:
            store.append_event("coverage_block", {"target_id": args.target, "unread": len(new["blocked_with"] or [])})
        return decision
    except Exception as exc:
        store.append_event("coverage_hook_error", {"target_id": args.target, "error": str(exc)})
        return None
    finally:
        store.close()


def _build(args: argparse.Namespace, cl: HbClient, cfg: HackbotConfig) -> int:
    """`hb build -- <command>` (spec §3.7): the gateway runs the command in this role's sandbox, and this follows its
    output. When this command is killed (an agent's command timeout), the build goes on; the same `hb build` again
    follows it, or returns its result once it has ended. Returns the command's exit code."""
    import base64

    from hackbot.surfaces.code import buildrunner

    argv = list(args.command)
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv:
        raise HbError("hb build -- <command>")
    cwd = os.getcwd()
    warning = buildrunner.looks_split(argv)
    if warning:
        sys.stderr.write(f"hb build: {warning}\n")
    if not cl.cap_token:
        raise HbError("hb build runs in a Hackbot work folder (no HB_CAP_TOKEN, and no .hb-token above this folder)")
    # Inside the sandbox the environment is the sandbox's plus what the agent set (`RUST_LOG=x hb build -- ...`); a
    # host agent's own environment never goes into the build.
    env = {k: v for k, v in os.environ.items() if not k.startswith("HB_") and k not in buildrunner.GATEWAY_ENV} if os.environ.get("HB_CAP_TOKEN") else {}
    with cl.connect() as conn:
        got = conn.call("build_start", argv=argv, cwd=cwd, env=env)
        if got.get("notice"):
            sys.stderr.write(f"hb build: {got['notice']}\n")
        offsets = {"out_off": int(got.get("out_off") or 0), "err_off": int(got.get("err_off") or 0), "note_off": 0}
        while True:
            res = conn.call("build_poll", job_id=got["job_id"], **offsets)
            for note in res.get("notes") or []:
                sys.stderr.write(f"hb build: {note}\n")
            sys.stderr.flush()
            out, err = base64.b64decode(res.get("out") or ""), base64.b64decode(res.get("err") or "")
            for data, sink in ((out, sys.stdout.buffer), (err, sys.stderr.buffer)):
                if data:
                    sink.write(data)
                    sink.flush()
            offsets = {"out_off": res["out_off"], "err_off": res["err_off"], "note_off": res["note_off"]}
            if res.get("complete"):
                break
            if not out and not err:
                time.sleep(BUILD_POLL_S)
    code = res.get("exit_code")
    sys.stderr.write(f"hb build: exit {code if code is not None else 'none'}; {res.get('message', '')}\n")
    return int(code) if code is not None else 1

def _abs(path: str | None) -> str | None:
    """Paths go to the gateway absolute: it doesn't share the caller's working folder."""
    return str(Path(path).absolute()) if path else None


def _cap_builds_slice(store: Any) -> None:
    """The safety net (spec §3.7): a command run without `hb build` still can't take the machine's last memory."""
    from hackbot.surfaces.code import buildrunner

    net = buildrunner.slice_safety_net()
    try:
        proc = subprocess.run(net.systemctl_argv, capture_output=True, text=True, timeout=15, check=False)
        error = proc.stderr.strip() if proc.returncode else ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        error = str(exc)
    store.append_event("builds_slice_capped" if not error else "builds_slice_cap_failed",
                       {"slice": net.slice_name, "memory_max": net.memory_max_bytes, **({"error": error[-500:]} if error else {})})


def _configure_service_logging(service_name: str) -> None:
    """Configure real timestamped INFO/WARNING/ERROR diagnostics to stderr for daemon/orchestrator/proxy
    while suppressing benign stdlib asyncio SSL `eof_received()` noise as defense-in-depth."""
    class _DropBenignSslEofFilter(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            return "returning true from eof_received() has no effect when using ssl" not in record.getMessage()

    logging.basicConfig(
        level=logging.INFO,
        format=f"%(asctime)s %(levelname)s [{service_name}] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
        stream=sys.stderr,
        force=True,
    )
    logging.Formatter.converter = time.gmtime
    asyncio_logger = logging.getLogger("asyncio")
    asyncio_logger.addFilter(_DropBenignSslEofFilter())
    # Quiet noisy per-request httpx/httpcore info chatter while preserving WARNING/ERROR
    for noisy in ("httpx", "httpcore", "websockets"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _run_daemon(socket_path: str | None, allow_local_scope: bool, cfg: HackbotConfig) -> dict[str, Any]:
    from hackbot.gateway.server import GatewayHandler, GatewayServer
    from hackbot.core.store import HuntStore

    if os.name != "posix":
        raise HbError("hb daemon requires Arch/Linux POSIX runtime for AF_UNIX socket")
    _configure_service_logging("daemon")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    _cap_builds_slice(store)
    handler = GatewayHandler(
        store,
        config=cfg,
        allow_local_fixture_scope=allow_local_scope,
    )
    server = GatewayServer(handler, socket_path=Path(socket_path) if socket_path else None)
    try:
        asyncio.run(server.serve_forever())
    except KeyboardInterrupt:
        pass
    finally:
        store.close()
    return {"ok": True, "stopped": True}


def _run_orchestrator(args: argparse.Namespace, cfg: HackbotConfig) -> dict[str, Any]:
    from hackbot.runtime.ipc import DaemonIpcClient
    from hackbot.runtime.orchestrator import Orchestrator
    from hackbot.core.store import HuntStore

    _configure_service_logging("orchestrator")
    if getattr(args, "variant", None):
        from hackbot.core.config import normalize_web_variant

        try:
            cfg.web_variant = normalize_web_variant(args.variant)
        except ValueError as exc:
            raise HbError(str(exc)) from exc
        os.environ["HACKBOT_WEB_VARIANT"] = cfg.web_variant
    cfg.ensure_dirs()
    # Live orchestrator enables 0-token Stage-0 live collection & local transparent web proxy unless disabled via env.
    cfg.stage0_live_collect = os.environ.get("HACKBOT_STAGE0_LIVE", "1").strip() != "0"
    cfg.web_proxy_enabled = os.environ.get("HACKBOT_WEB_PROXY", "1").strip() != "0"
    store = HuntStore(cfg.db_path, config=cfg)
    targets = [t for t in args.target if store.get_target(t)]
    if unknown := sorted(set(args.target) - set(targets)):
        store.close()
        raise HbError(f"unknown target(s): {unknown}")
    if getattr(args, "variant", None):
        for tid in targets:
            t_row = store.get_target(tid)
            if t_row is not None and str(t_row["surface_type"]) == "web" and not t_row["web_variant"]:
                store.set_target_variant(tid, cfg.web_variant)

    async def go() -> None:
        async with DaemonIpcClient(cfg) as ipc:
            orch = Orchestrator(store, ipc, config=cfg, target_ids=targets, max_parallel=args.max_parallel, follow_hq=args.hq)
            if args.once:
                await orch.tick()
            else:
                await orch.run_forever(args.interval)

    try:
        asyncio.run(go())
    except KeyboardInterrupt:
        pass
    finally:
        store.close()
    return {"ok": True, "targets": targets}


# ---------------------------------------------------------------------------- parser
def _parse_headers(items: Sequence[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or ():
        if ":" not in item:
            raise HbError(f"invalid header {item!r}; expected Key:Value")
        k, v = item.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def _read_body_arg(body: str | None, body_file: str | None, json_stdin: bool) -> str | None:
    if json_stdin:
        return sys.stdin.read()
    if body_file:
        return Path(body_file).read_text(encoding="utf-8", errors="replace")
    return body


def _compact_brief(args: argparse.Namespace, cfg: HackbotConfig, cl: HbClient) -> str:
    """Return compact post-compaction target state (`PreCompact` hook on host via `--target`, or via gateway)."""
    if not cl.cap_token and getattr(args, "target", None):
        from hackbot.core.store import HuntStore

        try:  # Droid's PreCompact hook passes its input (incl. this session's `transcript_path`) on stdin
            hook = json.loads(sys.stdin.read() or "{}") if not sys.stdin.isatty() else {}
        except (ValueError, OSError):
            hook = {}
        cfg.ensure_dirs()
        store = HuntStore(cfg.db_path, config=cfg)
        try:
            return store.compact_brief(
                str(args.target),
                role=getattr(args, "role", None),
                wave_epoch=getattr(args, "wave_epoch", None),
                run_id=getattr(args, "run_id", None) or getattr(args, "run", None),
                transcript_path=str(hook.get("transcript_path") or "") if isinstance(hook, dict) else "",
            )
        finally:
            store.close()
    res = cl.call("compact_brief")
    return str(res.get("brief") or "")


def _host_intake(args: argparse.Namespace, cfg: HackbotConfig, cl: HbClient) -> dict[str, Any]:
    if cl.cap_token:
        raise HbError("hb intake runs on the host, not in an agent sandbox")
    from hackbot.core.store import HuntStore
    from hackbot.surfaces.web import intake
    if args.sub == "sync":
        cfg.ensure_dirs()
        store = HuntStore(cfg.db_path, config=cfg)
        try:
            return intake.sync_catalog(cfg, store=store)
        finally:
            store.close()
    if args.sub == "search":
        try:
            return intake.search_catalog(
                cfg,
                platform=args.platform,
                bounty_only=args.bounty_only,
                query=args.query,
                min_bounty=args.min_bounty,
                min_ev=args.min_ev,
                freshness=args.freshness,
                anti_ai=args.anti_ai,
                limit=args.limit,
            )
        except ValueError as exc:
            raise HbError(str(exc)) from exc
    if args.sub == "rescore":
        cfg.ensure_dirs()
        store = HuntStore(cfg.db_path, config=cfg)
        try:
            return intake.rescore_queued_targets(store, cfg)
        finally:
            store.close()
    if args.sub == "show":
        try:
            return intake.show_catalog_program(cfg, args.handle, platform=args.platform)
        except ValueError as exc:
            raise HbError(str(exc)) from exc
    raise HbError(f"unknown intake subcommand {args.sub!r}")


def _resolve_host_target(store: Any, explicit_target: str | None) -> str:
    """Resolve `--target` on host, defaulting to the single active or most recently updated target."""
    if explicit_target:
        if store.get_target(explicit_target) is None:
            raise HbError(f"target {explicit_target!r} not found")
        return str(explicit_target)
    targets = store.list_targets()
    if not targets:
        raise HbError("no targets found in HuntStore; pass --target <target_id>")
    active = [t for t in targets if str(t["status"]) in ("scouting", "verifying", "chaining", "queued")]
    if len(active) == 1:
        return str(active[0]["target_id"])
    # Default to most recently updated target (active first if multiple active)
    pool = active if active else targets
    best = max(pool, key=lambda t: str(t["updated_at"] or ""))
    return str(best["target_id"])


def _load_flow_for_replay(
    flow_id: str,
    cfg: HackbotConfig,
    cl: HbClient,
    *,
    target_id: str | None = None,
) -> dict[str, Any]:
    """Load a stored flow for `hb req --from-flow` via Gateway (agent) or HuntStore (host)."""
    if cl.cap_token:
        res = cl.call("obs", action="get", flow_id=flow_id, full=True, raw_headers=True)
        if not res.get("ok"):
            raise HbError(str(res.get("error") or f"flow {flow_id} not found"))
        flow = res.get("flow") or {}
        obs = res.get("observation") or {}
        return {
            "url": flow.get("url") or f"https://{obs.get('host', '')}{obs.get('path_shape', '')}",
            "method": flow.get("method") or obs.get("method") or "GET",
            "actor": flow.get("actor") or obs.get("actor_profile"),
            "request_headers": dict(flow.get("request_headers") or {}),
            "request_body": flow.get("request_body"),
        }

    from hackbot.core.flows import load_raw_flow
    from hackbot.core.store import HuntStore

    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        row = store.get_observation(flow_id)
        if not row or (target_id is not None and str(row["target_id"]) != target_id):
            raise HbError(f"flow {flow_id} not found")
        raw = load_raw_flow(row["flow_file_ref"])
        return {
            "url": raw.get("url") or f"https://{row['host']}{row['path_shape']}",
            "method": raw.get("method") or row["method"] or "GET",
            "actor": raw.get("actor") or row["actor_profile"],
            "request_headers": dict(raw.get("request_headers") or {}),
            "request_body": raw.get("request_body"),
        }
    finally:
        store.close()


def _obs_cmd(args: argparse.Namespace, cfg: HackbotConfig, cl: HbClient) -> dict[str, Any]:
    """Handle `hb obs` (list/get/export/jwt/diff) via Gateway when tokenized or directly via HuntStore on host."""
    sub = args.sub
    if not isinstance(cl, HbClient) or cl.cap_token:
        if sub == "diff":
            return cl.call(
                "obs",
                action="diff",
                flow_a=args.flow_a,
                flow_b=args.flow_b,
                raw_headers=bool(args.raw_headers),
            )
        if sub == "jwt":
            return cl.call(
                "obs",
                action="jwt",
                flow_id=args.flow_id,
                pubkey_flow_id=args.pubkey_flow,
            )
        if sub == "export":
            res = cl.call(
                "obs",
                action="export",
                flow_ids=list(args.flow_ids),
                format=args.format,
                redact=bool(args.redact),
            )
            return _finalize_obs_export(res, out_path=args.out)
        if sub == "get":
            fids = list(args.flow_ids)
            return cl.call(
                "obs",
                action="get",
                flow_id=fids[0],
                flow_ids=fids if len(fids) > 1 else None,
                brief=bool(args.brief),
                body_only=bool(args.body),
                raw_headers=bool(args.raw_headers),
                max_body=getattr(args, "max_body", None),
                full=bool(getattr(args, "full", False)),
            )
        return cl.call(
            "obs",
            action="list",
            limit=args.limit,
            offset=args.offset,
            filter=getattr(args, "filter", None),
            path=getattr(args, "path", None),
            status=getattr(args, "status", None),
            method=getattr(args, "method", None),
            actor=getattr(args, "actor", None),
            since=getattr(args, "since", None),
            header_grep=getattr(args, "header_grep", None),
            body_grep=getattr(args, "body_grep", None),
            summary=bool(getattr(args, "summary", False)),
        )

    # Host-side execution directly against HuntStore (no HB_CAP_TOKEN or .hb-token required)
    from hackbot.core.store import HuntStore
    from hackbot.gateway.server import export_obs_flows, list_obs_flows, read_obs_flow

    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        explicit_target = getattr(args, "target", None)
        if sub == "diff":
            from hackbot.surfaces.web import ops as web_ops

            flow_a = str(args.flow_a or "").strip()
            flow_b = str(args.flow_b or "").strip()
            raw_headers = bool(getattr(args, "raw_headers", False))
            row_a = store.get_observation(flow_a)
            if not row_a or (explicit_target and str(row_a["target_id"]) != explicit_target):
                return {"ok": False, "error": f"flow {flow_a} not found"}
            row_b = store.get_observation(flow_b)
            if not row_b or (explicit_target and str(row_b["target_id"]) != explicit_target):
                return {"ok": False, "error": f"flow {flow_b} not found"}
            fa = read_obs_flow(store, str(row_a["target_id"]), flow_a, raw_headers=raw_headers)
            if fa is None:
                return {"ok": False, "error": f"flow {flow_a} not found"}
            fb = read_obs_flow(store, str(row_b["target_id"]), flow_b, raw_headers=raw_headers)
            if fb is None:
                return {"ok": False, "error": f"flow {flow_b} not found"}
            diff = web_ops.diff_flows(fa, fb)
            return {"ok": True, "flow_a": flow_a, "flow_b": flow_b, **diff}
        if sub == "jwt":
            from hackbot.surfaces.web import jwt_proto as jwt_mod

            fid = str(args.flow_id or "").strip()
            row = store.get_observation(fid)
            tid = str(explicit_target or (row["target_id"] if row else _resolve_host_target(store, None)))
            t_row = store.get_target(tid)
            shared = Path(str(t_row["shared_folder"])) if (t_row and t_row["shared_folder"]) else None
            return jwt_mod.inspect_flow_jwts(
                store,
                tid,
                fid,
                pubkey_flow_id=args.pubkey_flow,
                shared_folder=shared,
            )
        if sub == "export":
            res = export_obs_flows(
                store,
                explicit_target,
                list(args.flow_ids),
                fmt=str(args.format or "har").strip().lower(),
                redact=bool(args.redact),
            )
            return _finalize_obs_export(res, out_path=args.out)
        if sub == "get":
            fids = list(args.flow_ids)
            brief = bool(args.brief)
            body_only = bool(args.body)
            raw_headers = bool(args.raw_headers)
            max_body = getattr(args, "max_body", None)
            full = bool(getattr(args, "full", False))
            if len(fids) > 1:
                items: list[dict[str, Any]] = []
                missing: list[str] = []
                for fid in fids[:25]:
                    row = store.get_observation(fid)
                    if not row or (explicit_target and str(row["target_id"]) != explicit_target):
                        missing.append(fid)
                        continue
                    got = read_obs_flow(
                        store,
                        str(row["target_id"]),
                        fid,
                        brief=brief,
                        body_only=body_only,
                        raw_headers=raw_headers,
                        max_body=max_body,
                        full=full,
                    )
                    if got is None:
                        missing.append(fid)
                    else:
                        items.append(got)
                return {
                    "ok": len(items) > 0,
                    "flows": items,
                    "missing": missing,
                    **({"error": f"flows not found: {missing}"} if not items else {}),
                }
            fid = fids[0]
            row = store.get_observation(fid)
            if not row or (explicit_target and str(row["target_id"]) != explicit_target):
                return {"ok": False, "error": f"flow {fid} not found"}
            got = read_obs_flow(
                store,
                str(row["target_id"]),
                fid,
                brief=brief,
                body_only=body_only,
                raw_headers=raw_headers,
                max_body=max_body,
                full=full,
            )
            return got if got is not None else {"ok": False, "error": f"flow {fid} not found"}

        tid = _resolve_host_target(store, explicit_target)
        return list_obs_flows(
            store,
            tid,
            {
                "limit": args.limit,
                "offset": args.offset,
                "filter": getattr(args, "filter", None),
                "path": getattr(args, "path", None),
                "status": getattr(args, "status", None),
                "method": getattr(args, "method", None),
                "actor": getattr(args, "actor", None),
                "since": getattr(args, "since", None),
                "header_grep": getattr(args, "header_grep", None),
                "body_grep": getattr(args, "body_grep", None),
                "summary": bool(getattr(args, "summary", False)),
            },
        )
    finally:
        store.close()


def _finalize_obs_export(res: dict[str, Any], *, out_path: str | None) -> dict[str, Any]:
    """Write HAR/cURL export to `--out` if given, or return raw HAR dict / raw cURL stdout marker."""
    if res.get("ok") is False:
        return res
    fmt = str(res.get("format") or "har")
    if out_path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "har":
            dest.write_text(json.dumps(res["har"], indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        else:
            dest.write_text(str(res.get("curl") or "") + "\n", encoding="utf-8")
        return {
            "ok": True,
            "format": fmt,
            "count": res.get("count", 0),
            "flow_ids": res.get("flow_ids", []),
            "missing": res.get("missing", []),
            "redacted": bool(res.get("redacted", False)),
            "out": str(dest),
        }
    if fmt == "har":
        return dict(res["har"])
    return {"_raw_stdout": str(res.get("curl") or "")}


def _req_cmd(args: argparse.Namespace, cfg: HackbotConfig | None = None, cl: HbClient | None = None) -> dict[str, Any]:
    """First-class scoped HTTP request helper through `HTTP_PROXY`/`HTTPS_PROXY` + `SSL_CERT_FILE`.

    Strips HTTP CONNECT preambles and CDN noise headers, parses `X-HB-Flow-Id`, auto-sets `Content-Type`
    for `--json`/`--form`, optionally fetches a CSRF token (`--csrf-from`), supports `--from-flow <flow_id>`
    replay with CLI overrides, and returns compact JSON.
    """
    import re
    from urllib.parse import urljoin

    import httpx
    from hackbot.core.flows import strip_hop_by_hop_headers
    from hackbot.surfaces.web.ops import strip_cdn_noise_headers

    from_flow_id = getattr(args, "from_flow", None)
    pos_method = getattr(args, "method", None)
    pos_url = getattr(args, "url", None)
    opt_method = getattr(args, "method_opt", None)

    loaded_headers: dict[str, str] = {}
    loaded_body: str | None = None
    loaded_actor: str | None = None

    if from_flow_id:
        eff_cfg = cfg or (cl.config if cl is not None else get_config())
        eff_cl = cl or HbClient(config=eff_cfg)
        loaded = _load_flow_for_replay(
            str(from_flow_id).strip(),
            eff_cfg,
            eff_cl,
            target_id=getattr(args, "target", None),
        )
        # Allow `hb req --from-flow flow_1 https://override.example/path`
        if pos_method and pos_url is None and str(pos_method).lower().startswith(("http://", "https://")):
            pos_url = pos_method
            pos_method = None
        method = str(opt_method or pos_method or loaded.get("method") or "GET").upper()
        url = str(pos_url or loaded.get("url") or "").strip()
        loaded_headers = strip_hop_by_hop_headers(loaded.get("request_headers"))
        loaded_body = loaded.get("request_body")
        loaded_actor = str(loaded.get("actor") or "").strip() or None
    else:
        if pos_method and pos_url is None and opt_method and str(pos_method).lower().startswith(("http://", "https://")):
            pos_url = pos_method
            pos_method = None
        method_raw = opt_method or pos_method
        if not method_raw or not pos_url:
            raise HbError("usage: hb req <METHOD> <URL> ... OR hb req --from-flow <flow_id> [overrides]")
        method = str(method_raw).upper()
        url = str(pos_url).strip()

    cli_headers = _parse_headers(args.header)
    headers = dict(loaded_headers)
    for k, v in cli_headers.items():
        headers = {ek: ev for ek, ev in headers.items() if ek.lower() != k.lower()}
        headers[k] = v

    effective_actor = str(args.actor).strip() if args.actor else loaded_actor
    if effective_actor and effective_actor.lower() != "direct":
        headers = {k: v for k, v in headers.items() if k.lower() != "x-hb-actor"}
        headers["X-HB-Actor"] = effective_actor
    elif args.actor and str(args.actor).strip().lower() == "direct":
        headers = {k: v for k, v in headers.items() if k.lower() != "x-hb-actor"}
    env_run_id = os.environ.get("HB_RUN_ID", "").strip()
    if env_run_id and not any(k.lower() == "x-hb-run-id" for k in headers):
        headers["X-HB-Run-Id"] = env_run_id

    body_sources = sum(
        bool(x)
        for x in (
            args.json is not None,
            args.form is not None,
            args.body is not None,
            args.body_file is not None,
            bool(args.json_stdin),
        )
    )
    if body_sources > 1:
        raise HbError("conflicting body flags: pass only one of --json, --form, --body, --body-file, or --stdin")

    cli_has_ct = any(k.lower() == "content-type" for k in cli_headers)
    body: str | None = loaded_body
    if args.json is not None:
        raw_json = str(args.json)
        try:
            json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise HbError(f"invalid --json payload: {exc.msg} (use --body for raw non-JSON strings)") from exc
        body = raw_json
        if not cli_has_ct:
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            headers["Content-Type"] = "application/json"
    elif args.form is not None:
        body = str(args.form)
        if not cli_has_ct:
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body_sources == 1:
        body = _read_body_arg(args.body, args.body_file, bool(args.json_stdin))
        if body is not None and not any(k.lower() == "content-type" for k in headers):
            if body.lstrip().startswith(("{", "[")):
                headers["Content-Type"] = "application/json"

    ssl_cert = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
    verify: bool | str = ssl_cert if (ssl_cert and Path(ssl_cert).is_file()) else True
    timeout_s = max(1.0, min(float(args.timeout), 120.0))
    max_body = max(256, min(int(args.max_body), 131_072))
    proxy_url = getattr(args, "proxy", None)

    client_kwargs: dict[str, Any] = {
        "verify": verify,
        "follow_redirects": bool(args.follow),
        "timeout": timeout_s,
        "trust_env": True,
    }
    if proxy_url:
        client_kwargs["proxy"] = str(proxy_url).strip()

    try:
        with httpx.Client(**client_kwargs) as client:
            if args.csrf_from:
                from urllib.parse import parse_qsl, quote_plus

                csrf_url = urljoin(url, str(args.csrf_from))
                csrf_hdrs = {k: v for k, v in headers.items() if k.lower() != "content-type"}
                c_resp = client.get(csrf_url, headers=csrf_hdrs)
                csrf_tok: str | None = None
                csrf_field_name: str | None = None
                c_text = c_resp.text or ""
                if c_text.lstrip().startswith("{"):
                    try:
                        cj = json.loads(c_text)
                        if isinstance(cj, dict):
                            for k in ("csrfToken", "csrf_token", "_csrf", "csrf", "token"):
                                if isinstance(cj.get(k), str) and cj[k].strip():
                                    csrf_tok = cj[k].strip()
                                    csrf_field_name = k
                                    break
                    except ValueError:
                        pass
                if not csrf_tok:
                    m_meta = re.search(
                        r'<meta[^>]+name=["\']([^"\']*csrf[^"\']*)["\'][^>]+content=["\']([^"\']+)["\']',
                        c_text,
                        re.I,
                    )
                    m_inp1 = re.search(
                        r'<input[^>]+name=["\']([^"\']*(?:csrf|xsrf|authenticity_token|_token)[^"\']*)["\'][^>]+value=["\']([^"\']+)["\']',
                        c_text,
                        re.I,
                    )
                    m_inp2 = re.search(
                        r'<input[^>]+value=["\']([^"\']+)["\'][^>]+name=["\']([^"\']*(?:csrf|xsrf|authenticity_token|_token)[^"\']*)["\']',
                        c_text,
                        re.I,
                    )
                    if m_inp1:
                        csrf_field_name, csrf_tok = m_inp1.group(1).strip(), m_inp1.group(2).strip()
                    elif m_inp2:
                        csrf_tok, csrf_field_name = m_inp2.group(1).strip(), m_inp2.group(2).strip()
                    elif m_meta:
                        csrf_field_name, csrf_tok = m_meta.group(1).strip(), m_meta.group(2).strip()
                if not csrf_tok:
                    for ck_name, ck_val in c_resp.cookies.items():
                        if any(tok in ck_name.lower() for tok in ("csrf", "xsrf")) and ck_val:
                            csrf_tok = str(ck_val)
                            break
                if csrf_tok:
                    csrf_header = str(args.csrf_header or "X-CSRF-Token")
                    headers = {k: v for k, v in headers.items() if k.lower() != csrf_header.lower()}
                    headers[csrf_header] = csrf_tok
                    ct_val = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
                    if args.form is not None or "application/x-www-form-urlencoded" in ct_val.lower():
                        field = csrf_field_name or "_csrf"
                        existing_keys = {k for k, _ in parse_qsl(body or "", keep_blank_values=True)}
                        if field not in existing_keys:
                            pair = f"{quote_plus(field)}={quote_plus(csrf_tok)}"
                            body = f"{body}&{pair}" if body else pair
                if c_resp.cookies:
                    extra_cookie = "; ".join(f"{k}={v}" for k, v in c_resp.cookies.items())
                    existing_cookie = next((v for k, v in headers.items() if k.lower() == "cookie"), "")
                    headers = {k: v for k, v in headers.items() if k.lower() != "cookie"}
                    headers["Cookie"] = f"{existing_cookie}; {extra_cookie}" if existing_cookie else extra_cookie

            resp = client.request(
                method,
                url,
                headers=headers,
                content=body.encode("utf-8") if body is not None else None,
            )
    except httpx.HTTPError as exc:
        msg = str(exc)
        if isinstance(exc, httpx.ProxyError) or "429 Too Many Requests" in msg:
            m_code = re.search(r"\b(403|407|429|502|503)\b", msg)
            err_status = int(m_code.group(1)) if m_code else None
            return {
                "ok": False,
                "proxy_blocked": True,
                **({"status": err_status} if err_status is not None else {}),
                **({"retry_after_s": 15} if err_status == 429 else {}),
                "error": f"proxy_blocked: {msg}",
            }
        return {"ok": False, "error": f"request failed: {msg}"}

    raw_hdrs: dict[str, str] = {}
    for k, v in resp.headers.items():
        raw_hdrs[str(k)] = str(v)
    set_cookies = resp.headers.get_list("set-cookie")
    flow_id = resp.headers.get("x-hb-flow-id")
    proxy_err = resp.headers.get("x-hb-proxy-error")
    hb_signals_raw = resp.headers.get("x-hb-signals") or ""
    hb_signals = [s.strip() for s in hb_signals_raw.split(",") if s.strip()]
    hb_delta = (resp.headers.get("x-hb-delta") or "").strip()
    disp_hdrs = raw_hdrs if args.raw_headers else strip_cdn_noise_headers(raw_hdrs)
    text_body = resp.text
    if not proxy_err and flow_id is None and text_body.lstrip().startswith("{"):
        try:
            parsed_err = json.loads(text_body)
            if isinstance(parsed_err, dict) and parsed_err.get("ok") is False and isinstance(parsed_err.get("error"), str):
                proxy_err = parsed_err["error"]
        except ValueError:
            pass
    truncated = len(text_body) > max_body
    out: dict[str, Any] = {
        "ok": not bool(proxy_err),
        **({"error": proxy_err, "proxy_blocked": True} if proxy_err else {}),
        "flow_id": flow_id,
        **({"replayed_from": str(from_flow_id)} if from_flow_id else {}),
        **({"signals": hb_signals} if hb_signals else {}),
        **({"delta": hb_delta} if hb_delta else {}),
        "actor": effective_actor,
        "method": method,
        "url": url,
        "final_url": str(resp.url),
        "status": int(resp.status_code),
        "content_type": resp.headers.get("content-type"),
        "location": resp.headers.get("location"),
        "allow": resp.headers.get("allow"),
        "set_cookies": set_cookies,
        "headers": disp_hdrs,
        "body_len": len(resp.content),
        "body_truncated": truncated,
        "body": text_body[:max_body],
    }
    return out


def _report_cmd(args: argparse.Namespace, cl: HbClient | None = None, cfg: HackbotConfig | None = None) -> dict[str, Any]:
    if args.sub == "export":
        if cl is not None and cl.cap_token:
            raise HbError("hb report export is host-only: not available to agents")
        from hackbot.core.export import export_reports
        from hackbot.core.store import HuntStore

        config = cfg or (cl.config if cl is not None else get_config())
        config.ensure_dirs()
        store = HuntStore(config.db_path, config=config)
        try:
            title = f"Hackbot Security Report — {args.target}" if args.target else "Hackbot Security Report"
            return export_reports(
                store,
                fmt=args.format,
                output=args.output,
                target_id=args.target,
                cand_id=args.cand_id,
                operator_status=args.status,
                neon_verdict=args.verdict,
                min_severity=args.min_severity,
                title=title,
            )
        except ValueError as exc:
            raise HbError(str(exc)) from exc
        finally:
            store.close()

    from hackbot.core.report_lint import FLOW_ID_REF_RE, lint_report_text

    if args.sub == "lint":
        path = Path(str(args.file))
        if not path.is_file():
            return {"ok": False, "error": f"report file not found: {path}"}
        md = path.read_text(encoding="utf-8", errors="replace")
        existing_flow_ids: set[str] | None = None
        cited = list(dict.fromkeys(FLOW_ID_REF_RE.findall(md)))
        if cited and cl is not None and cl.cap_token:
            found_ids: set[str] = set()
            for off in range(0, len(cited), 25):
                batch = cited[off : off + 25]
                try:
                    resp = cl.call("obs", action="get", flow_ids=batch, brief=True)
                    if isinstance(resp, dict):
                        if resp.get("flow_id"):
                            found_ids.add(str(resp["flow_id"]))
                        for fl in resp.get("flows") or []:
                            if isinstance(fl, dict) and fl.get("flow_id"):
                                found_ids.add(str(fl["flow_id"]))
                except HbError:
                    # Batch obs get returns ok=False if all (or any under strict mocks) IDs are missing;
                    # verify individually when len(batch) > 1 so one missing ID never flags valid siblings.
                    if len(batch) > 1:
                        for single_id in batch:
                            try:
                                sresp = cl.call("obs", action="get", flow_ids=[single_id], brief=True)
                                if isinstance(sresp, dict) and sresp.get("flow_id"):
                                    found_ids.add(str(sresp["flow_id"]))
                            except HbError:
                                continue
                            except Exception as exc:
                                return {"ok": False, "file": str(path), "error": f"flow-ID lookup failed: {exc}"}
                except Exception as exc:
                    return {"ok": False, "file": str(path), "error": f"flow-ID lookup failed: {exc}"}
            existing_flow_ids = found_ids
        res = lint_report_text(md, existing_flow_ids=existing_flow_ids)
        res["file"] = str(path)
        return res
    raise HbError(f"unknown report subcommand {args.sub!r}")


def _session_cmd(args: argparse.Namespace, cfg: HackbotConfig, cl: HbClient) -> dict[str, Any]:
    if cl.cap_token:
        if args.sub == "list":
            return cl.call("session_list")
        if args.sub == "import":
            if args.actor is not None:
                target_hint: str | None = args.target_or_actor
                actor = args.actor
            else:
                target_hint = None
                actor = args.target_or_actor
            return cl.call(
                "session_import",
                target_id=target_hint,
                actor=actor,
                flow_id=args.from_flow,
                merge=bool(getattr(args, "merge", False)),
            )
        if args.sub == "set":
            if args.actor is not None:
                target_hint = args.target_or_actor
                actor = args.actor
            else:
                target_hint = None
                actor = args.target_or_actor
            raw_cookies = sys.stdin.read().strip() if getattr(args, "cookies_stdin", False) else args.cookies_json
            try:
                cookies = json.loads(raw_cookies) if raw_cookies else {}
            except ValueError as exc:
                raise HbError(f"invalid --cookies-json/--cookies-stdin: {exc}") from exc
            if not isinstance(cookies, dict):
                raise HbError("--cookies-json/--cookies-stdin must be a JSON object")
            headers = _parse_headers(args.header)
            return cl.call(
                "session_set",
                target_id=target_hint,
                actor=actor,
                cookies=cookies,
                headers=headers,
                merge=bool(getattr(args, "merge", False)),
            )
        if args.sub == "check":
            target_hint = args.target
            actor = args.actor
            if target_hint and not str(target_hint).startswith("tgt_") and not actor:
                actor = str(target_hint)
                target_hint = None
            return cl.call(
                "session_check",
                target_id=target_hint,
                actor=actor,
                probe=bool(getattr(args, "probe", False)),
                url=getattr(args, "url", None),
            )
        if args.sub == "delete":
            if args.actor is not None:
                target_hint = args.target_or_actor
                actor = args.actor
            else:
                target_hint = None
                actor = args.target_or_actor
            return cl.call(
                "session_delete",
                target_id=target_hint,
                actor=actor,
            )
        if args.sub == "login":
            raise HbError("hb session login is host-only (requires headed Browser A on host)")
        raise HbError(f"unknown session subcommand {args.sub!r}")

    from hackbot.core.store import HuntStore
    from hackbot.runtime import sessions as session_svc

    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        if args.sub == "list":
            return session_svc.list_sessions(store, args.target)
        if args.sub == "set":
            if not args.actor:
                raise HbError("usage on host: hb session set <target> <actor> [--cookies-json ...] [-H Key:Value] [--merge]")
            raw_cookies = sys.stdin.read().strip() if getattr(args, "cookies_stdin", False) else args.cookies_json
            res = session_svc.set_session(
                store,
                args.target_or_actor,
                args.actor,
                cookies_raw=raw_cookies,
                headers_raw=_parse_headers(args.header),
                merge=bool(getattr(args, "merge", False)),
            )
            if not res.get("ok"):
                raise HbError(str(res.get("error") or "session set failed"))
            return res
        if args.sub == "import":
            if not args.actor:
                raise HbError("usage on host: hb session import <target> <actor> --from-flow <flow_id> [--merge]")
            res = session_svc.import_session(
                store,
                args.target_or_actor,
                args.actor,
                args.from_flow,
                merge=bool(getattr(args, "merge", False)),
            )
            if not res.get("ok"):
                raise HbError(str(res.get("error") or "session import failed"))
            return res
        if args.sub == "check":
            if not args.target:
                raise HbError("usage on host: hb session check <target> [--actor ...] [--probe] [--url ...]")
            return session_svc.check_sessions(
                store,
                args.target,
                actor=args.actor,
                probe=bool(getattr(args, "probe", False)),
                probe_url=getattr(args, "url", None),
                cfg=cfg,
            )
        if args.sub == "delete":
            if not args.actor:
                raise HbError("usage on host: hb session delete <target> <actor>")
            res = session_svc.delete_session(store, args.target_or_actor, args.actor)
            if not res.get("ok"):
                raise HbError(str(res.get("error") or "session delete failed"))
            return res
        if args.sub == "login":
            res = session_svc.login_session(
                store,
                cfg,
                args.target,
                args.actor,
                url=getattr(args, "url", None),
                no_wait=bool(getattr(args, "no_wait", False)),
                probe=bool(getattr(args, "probe", False)),
                probe_url=getattr(args, "probe_url", None),
            )
            if not res.get("ok"):
                raise HbError(str(res.get("error") or "session login failed"))
            return res
        raise HbError(f"unknown session subcommand {args.sub!r}")
    finally:
        store.close()


def build_parser(*, surface: str | None = None, sandboxed: bool | None = None) -> argparse.ArgumentParser:
    surf = (surface if surface is not None else os.environ.get("HB_SURFACE", "")).strip().lower()
    in_sandbox = (
        sandboxed
        if sandboxed is not None
        else (
            surf in ("web", "code")
            or bool(os.environ.get("HB_CAP_TOKEN") or os.environ.get("HB_SESSION_ID") or (Path.cwd() / ".hb-token").is_file())
        )
    )
    p = argparse.ArgumentParser(prog="hb", description="Hackbot gateway CLI (pure JSON)")
    p.add_argument("--socket", default=None, help="Override HB_SOCKET Unix path")
    sub = p.add_subparsers(dest="cmd", required=True)
    visible_cmds: list[str] = []

    def _add(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        hidden = (
            (surf == "web" and name in CODE_ONLY_COMMANDS)
            or (surf == "code" and name in WEB_ONLY_COMMANDS)
            or (in_sandbox and name in HOST_ONLY_COMMANDS)
        )
        if hidden:
            # Omit hidden commands from the subparser completely so sandboxed agents never see host-only choices in errors.
            return argparse.ArgumentParser(prog=f"hb {name}", add_help=False)
        visible_cmds.append(name)
        return sub.add_parser(name, **kwargs)

    # daemon & status
    dm = _add("daemon", help="Start host Capability Gateway daemon")
    dm.add_argument("--allow-local-scope", action="store_true")

    orc = _add("orchestrator", help="Run hunts on named targets")
    orc.add_argument("--target", action="append", default=[], help="Target id to hunt (repeatable); none only verifies and reviews")
    orc.add_argument("--hq", action="store_true", help="Follow Hackbot HQ: its targets, its limit, its Pause")
    orc.add_argument("--max-parallel", type=int, default=1)
    orc.add_argument("--interval", type=float, default=10.0)
    orc.add_argument("--once", action="store_true", help="One pass, then exit")
    orc.add_argument("--variant", default="", help="Web hunting variant (var-04-solo|solo, var-08-relay|relay, template-1; default HACKBOT_WEB_VARIANT or var-04-solo)")

    hqp = _add("hq", help="Hackbot HQ: what it shows, and the operator's actions (host only)")
    hq_sub = hqp.add_subparsers(dest="sub", required=True)
    shw = hq_sub.add_parser("show")
    shw.add_argument("--include-archived", action="store_true", help="Include archived targets in the snapshot")
    for name in ("log", "pause", "resume", "start", "variants"):
        hq_sub.add_parser(name)
    rt = hq_sub.add_parser("retry", help="Resume paused target(s) without pausing everything first")
    rt.add_argument("target", nargs="?", default=None, help="Optional target_id to resume (default: all paused targets)")
    for name in ("target", "rest", "stop", "abort", "forget", "open", "archive", "unarchive"):
        hq_sub.add_parser(name).add_argument("id")
    vr = hq_sub.add_parser("variant", help="Set the web hunting variant for a web target (refused mid-run unless resting/paused)")
    vr.add_argument("id")
    vr.add_argument("variant")
    dv = hq_sub.add_parser("default-variant", help="Set the default web hunting variant in var/hq.json")
    dv.add_argument("variant")
    uf = hq_sub.add_parser("unfreeze", help="Immediately clear WAF cooldown freeze(s) on a target's live proxy")
    uf.add_argument("id", help="Target ID (e.g. tgt_acme)")
    uf.add_argument("--host", default=None, help="Specific hostname to unfreeze (default: all frozen hosts)")
    hunt_p = hq_sub.add_parser("hunt", help="Start hunting a target (a finished one reruns on new commits only)")
    hunt_p.add_argument("id")
    hunt_p.add_argument("--force", action="store_true", help="Code/web3: re-audit fully even if no commit changed since the last audit")
    hq_sub.add_parser("finding", help="A candidate: its verdicts and report").add_argument("id", type=int)
    ev_hq = hq_sub.add_parser("evidence", help="Load full HTTP flow, OOB hit, or bounded artifact preview for a candidate")
    ev_hq.add_argument("id", type=int)
    ev_hq.add_argument("--kind", required=True, choices=("flow", "oob", "artifact"))
    ev_hq.add_argument("--ref", required=True)
    for name in ("approve", "hold", "reopen", "scrub"):
        hq_sub.add_parser(name, help=f"{name.title()} a candidate's report").add_argument("id", type=int)
    blk_hq = hq_sub.add_parser("bulk", help="Bulk hold, dismiss, or reopen multiple candidates")
    blk_hq.add_argument("action", choices=("hold", "dismiss", "reopen"))
    blk_hq.add_argument("ids", nargs="+", type=int)
    blk_hq.add_argument("--reason", default=None)
    ed_hq = hq_sub.add_parser("edit-report", help="Edit a candidate report's title and/or markdown")
    ed_hq.add_argument("id", type=int)
    ed_hq.add_argument("--title", default=None)
    ed_hq.add_argument("--markdown", default=None)
    ed_hq.add_argument("--markdown-stdin", action="store_true", help="Read markdown body from stdin")
    rc_hq = hq_sub.add_parser("resume-captcha", help="Focus/open bounty browser for a CAPTCHA-paused report or retry filing")
    rc_hq.add_argument("id", type=int)
    rc_hq.add_argument("--retry", action="store_true", help="Retry automated filing after solving CAPTCHA")
    hq_sub.add_parser("retry-filing", help="Clear a stopped auto-submit and retry filing").add_argument("id", type=int)
    q = hq_sub.add_parser("note")
    q.add_argument("id")
    q.add_argument("text")
    dm_hq = hq_sub.add_parser("dismiss", help="Not a bug")
    dm_hq.add_argument("id", type=int)
    dm_hq.add_argument("--reason", default=None)
    sb_hq = hq_sub.add_parser("submitted", help="You filed the report yourself")
    sb_hq.add_argument("id", type=int)
    sb_hq.add_argument("--url", required=True)
    ch_hq = hq_sub.add_parser("complete-handoff", help="Confirm completion of a Browser A or Browser B human handoff")
    ch_hq.add_argument("id", help="Handoff ID (e.g. hoff_...)")
    ch_hq.add_argument("--url", default=None, help="Optional submitted report URL when completing a Browser B filing handoff")
    hq_sub.add_parser("limit").add_argument("n", type=int)
    hq_sub.add_parser("autosubmit", help="File what the final gate approves after ten minutes without a word from you").add_argument("to", choices=("on", "off"))
    ex_hq = hq_sub.add_parser("export", help="Export redacted reports (SARIF, JSONL, HTML, or Markdown) without changing status")
    ex_hq.add_argument("-f", "--format", default="markdown", choices=("sarif", "jsonl", "html", "markdown"))
    ex_hq.add_argument("-o", "--output", default=None, help="Output file or directory path (omit for JSON content payload)")
    ex_hq.add_argument("--save", action="store_true", help="Write export to default path under ~/.local/share/hackbot/exports/")
    ex_hq.add_argument("--target", default=None, help="Filter by target_id")
    ex_hq.add_argument("--cand-id", type=int, action="append", default=None, help="Filter by candidate id (repeatable)")
    ex_hq.add_argument("--status", default=None, help="Filter by operator_status (pending, approved, submitted, held, dismissed, auto_submitted_neon)")
    ex_hq.add_argument("--verdict", default=None, help="Filter by neon_verdict (SUBMIT_APPROVED, HOLD, REJECT)")
    ex_hq.add_argument("--min-severity", default=None, choices=("low", "medium", "high", "critical"))
    ad = hq_sub.add_parser("add")
    ad.add_argument("repo")
    ad.add_argument("--name", default=None)
    ad.add_argument("--program", default=None, help="Existing program_id to attach this target to (e.g. prg_acme)")
    adw = hq_sub.add_parser("add-web", help="Add a live web target (manual or from catalog)")
    adw.add_argument("--from-catalog", default=None, help="Program handle from synced bounty-targets-data catalog")
    adw.add_argument("--platform", default="yeswehack", choices=("yeswehack", "intigriti", "hackerone", "bugcrowd", "other"))
    adw.add_argument("--handle", default=None)
    adw.add_argument("--program", default=None, help="Existing program_id to attach this web target to (e.g. prg_acme)")
    adw.add_argument("--url", action="append", default=[], help="In-scope base URL or domain (repeatable)")
    adw.add_argument("--exclude", action="append", default=[], help="Out-of-scope host/path pattern (repeatable)")
    from hackbot.surfaces.web.scope_import import SUPPORTED_IMPORT_FORMATS

    adw.add_argument(
        "--import-file",
        action="append",
        default=[],
        help="Scope file to import: Burp JSON, OpenAPI, Postman, HAR, GraphQL, or URL list (repeatable)",
    )
    adw.add_argument(
        "--import-format",
        default="auto",
        choices=SUPPORTED_IMPORT_FORMATS,
        help="Format of --import-file inputs (default: auto)",
    )
    adw.add_argument("-H", "--header", action="append", default=[], help="Required safe-harbor header 'Key: Value' (repeatable)")
    adw.add_argument("--name", default=None)
    adw.add_argument("--policy-text", default="")
    adw.add_argument("--policy-file", default=None, help="Path to local file containing full live program policy text")
    adw.add_argument("--campaign-mode", default="bounty", choices=("vdp", "bounty"))
    adw.add_argument("--max-rps", type=float, default=2.0, help="Per-host RPS ceiling (0.05..10.0; >2.0 requires HACKBOT_VPN_MODE=1)")
    adw.add_argument("--allow-self-lockout", action="store_true", help="Permit /logout* and account-switch paths in ScopeChecker")
    adw.add_argument("--variant", default=None, help="Web hunting variant (var-04-solo|solo, var-08-relay|relay, template-1)")
    adw.add_argument("--ev-score", type=float, default=None, help="Explicit EV score override (0.0..10.0); pins target against catalog rescoring")
    adw.add_argument(
        "--freshness-tier",
        default=None,
        choices=("hot", "fresh", "normal", "stale"),
        help="Explicit freshness tier override (hot|fresh|normal|stale); pins target against catalog rescoring",
    )

    hq_ss = hq_sub.add_parser("session-set", help="Set or refresh actor credentials for a target (supports --stdin JSON so secrets never appear in argv)")
    hq_ss.add_argument("id", help="Target id")
    hq_ss.add_argument("actor", help="Actor profile name (e.g. user_a)")
    hq_ss.add_argument("--stdin", action="store_true", help="Read JSON payload ({cookies_json, header, headers, jwt_raw, merge, probe, url}) from stdin")
    hq_ss.add_argument("--cookies-json", default=None)
    hq_ss.add_argument("-H", "--header", action="append", default=[])
    hq_ss.add_argument("--merge", action="store_true", help="Merge with existing stored cookies/headers instead of replacing")
    hq_ss.add_argument("--probe", action="store_true", help="Run a live verification probe after saving")
    hq_ss.add_argument("--url", default=None, help="Explicit URL to probe when --probe is set")
    hq_sc = hq_sub.add_parser("session-check", help="Inspect or live-probe actor sessions for a target")
    hq_sc.add_argument("id", help="Target id")
    hq_sc.add_argument("actor", nargs="?", default=None, help="Optional actor profile name")
    hq_sc.add_argument("--actor", dest="actor_opt", default=None)
    hq_sc.add_argument("--probe", action="store_true", help="Send a live GET probe with stored credentials")
    hq_sc.add_argument("--url", default=None, help="Explicit URL to probe when --probe is set")
    hq_sd = hq_sub.add_parser("session-delete", help="Delete an actor session from a target")
    hq_sd.add_argument("id", help="Target id")
    hq_sd.add_argument("actor", help="Actor profile name")
    vp = hq_sub.add_parser("verify-policy", help="Record operator-verified Anti-AI policy status for a web target")
    vp.add_argument("id", help="Registered web target id (e.g. tgt_acme)")
    vp.add_argument("--status", required=True, choices=ANTI_AI_STATUSES)
    vp.add_argument("--policy-file", default=None, help="Path to full program policy text file")
    vp.add_argument("--policy-text", default=None, help="Inline program policy text")

    edw = hq_sub.add_parser("edit", help="Live-edit target scope, rate limit, required headers, or policy")
    edw.add_argument("id", help="Target id (e.g. tgt_acme)")
    edw.add_argument("--url", action="append", default=None, help="Replace in-scope base URLs/domains (repeatable)")
    edw.add_argument("--exclude", action="append", default=None, help="Replace out-of-scope host/path patterns (repeatable)")
    edw.add_argument("--clear-excludes", action="store_true", help="Clear all out-of-scope exclusions")
    edw.add_argument("-H", "--header", action="append", default=None, help="Replace required safe-harbor headers 'Key: Value' (repeatable)")
    edw.add_argument("--clear-headers", action="store_true", help="Clear all required safe-harbor headers")
    edw.add_argument("--max-rps", type=float, default=None, help="Per-host RPS ceiling (0.05..10.0)")
    edw.add_argument("--policy-text", default=None, help="Updated program policy text (re-runs anti-AI check)")
    edw.add_argument("--allow-self-lockout", action=argparse.BooleanOptionalAction, default=None, help="Permit or block /logout* and account-switch paths in ScopeChecker")
    edw.add_argument("--campaign-mode", default=None, choices=("vdp", "bounty"), help="Campaign mode")

    dl = hq_sub.add_parser("delete", help="Permanently delete a target and all dependent rows")
    dl.add_argument("id", help="Target id (e.g. tgt_acme)")
    dl.add_argument("--force", action="store_true", help="End any running agents before deleting")
    dl.add_argument("--purge-files", action="store_true", help="Also delete the target's work_dir artifacts")

    s0 = _add("stage0", help="Run 0-token deterministic Stage-0 recon/browser/JS collector (host only)")
    s0.add_argument("target_id", help="Registered web target id (e.g. tgt_acme)")
    s0.add_argument("--allow-local-scope", action="store_true", help="Allow loopback/local fixture targets")
    s0.add_argument("--offline", action="store_true", help="Compile from local artifacts only (no network)")

    px = _add("proxy", help="Run local transparent HTTP/HTTPS Scope/Rate/Header/Flow Proxy (host only)")
    px.add_argument("--target", required=True, help="Registered web target id (e.g. tgt_acme)")
    px.add_argument("--host", default="127.0.0.1")
    px.add_argument("--port", type=int, default=18080, help="Bind port (default 18080; 0 for ephemeral)")
    px.add_argument("--allow-local-scope", action="store_true", help="Allow loopback/local fixture targets")
    px.add_argument("--upstream-proxy", default=None, help="Upstream proxy URL (http://, https://, socks5://, socks5h://)")
    px.add_argument("--upstream-ca-bundle", default=None, help="Custom PEM CA bundle path for upstream TLS verification")
    px.add_argument("--client-cert", default=None, help="Client PEM certificate path for upstream mTLS")
    px.add_argument("--client-key", default=None, help="Client PEM private key path for upstream mTLS")
    px.add_argument("--upstream-insecure-tls", action="store_true", help="Disable upstream TLS certificate verification (staging only)")

    st = _add("status", help="Query gateway/hunt status JSON")
    st.add_argument("--json", action="store_true", help="Explicit JSON flag for Zeron plugin callers")

    _add("doctor", help="Run host preflight diagnostics for socket, env, Python packages, tools, and Zeron IPC token")

    # req (first-class scoped HTTP helper via WebScopeProxy)
    rq = _add("req", help="Send one scoped HTTP request (or replay --from-flow) via WebScopeProxy and return clean JSON")
    rq.add_argument("method", nargs="?", default=None, help="HTTP verb (GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD)")
    rq.add_argument("url", nargs="?", default=None, help="In-scope target URL")
    rq.add_argument("--from-flow", default=None, help="Replay a captured flow_id (loads method, URL, headers, actor, and body)")
    rq.add_argument("-X", "--method", dest="method_opt", default=None, help="Override HTTP verb (especially with --from-flow)")
    rq.add_argument("--target", default=None, help="Optional target_id when resolving --from-flow on host")
    rq.add_argument("--proxy", default=None, help="Optional WebScopeProxy URL override (defaults to HTTP_PROXY/HTTPS_PROXY)")
    rq.add_argument("--actor", default=None, help="Named actor profile (sends X-HB-Actor)")
    rq.add_argument("--json", default=None, help="JSON request body (auto-sets Content-Type: application/json)")
    rq.add_argument("--form", default=None, help="Form-encoded request body (auto-sets Content-Type: application/x-www-form-urlencoded)")
    rq.add_argument("--body", default=None, help="Raw request body string")
    rq.add_argument("--body-file", default=None, help="Read request body from file")
    rq.add_argument("--json-stdin", "--stdin", dest="json_stdin", action="store_true", help="Read request body verbatim from stdin (zero shell quoting)")
    rq.add_argument("-H", "--header", action="append", default=[], help="Extra header 'Key: Value' (repeatable)")
    rq.add_argument("--csrf-from", default=None, help="Pre-GET relative path or URL to extract CSRF token + cookie")
    rq.add_argument("--csrf-header", default="X-CSRF-Token", help="Header name for --csrf-from token")
    rq.add_argument("--follow", action="store_true", help="Follow HTTP redirects")
    rq.add_argument("--timeout", type=float, default=20.0)
    rq.add_argument("--max-body", type=int, default=16384)
    rq.add_argument("--raw-headers", action="store_true", help="Include noisy CDN telemetry headers")

    # probe (scoped RPS-paced path/mutation/header prober + Arjun-style param miner)
    pb = _add("probe", help="Scoped RPS-paced batch prober (paths with soft-404 collapse, --mine-params, JSON mutations, or header values)")
    pb.add_argument("url", help="Target URL or base URL")
    pb.add_argument("-X", "--method", default="GET")
    pb.add_argument("--actor", default=None, help="Named actor profile (defaults to user_a unless a custom Authorization header is given)")
    pb.add_argument("--paths", default=None, help="Comma-separated paths/segments to probe (auto-collapses soft-404/wildcard baselines)")
    pb.add_argument("--paths-file", default=None, help="Newline-separated file of paths to probe")
    pb.add_argument("--mine-params", default=None, choices=("query", "json", "form", "both", "all"), help="Arjun-style binary-search parameter name miner (target-vocab-first + 2-baseline stability gated)")
    pb.add_argument("--params", default=None, help="Optional comma-separated custom parameter names for --mine-params")
    pb.add_argument("--mutations-json", default=None, help="JSON list of mutation objects to replay against url")
    pb.add_argument("--base-body-json", default=None, help="Base JSON object merged with each mutation")
    pb.add_argument("--header-name", default=None, help="Header name to fuzz with --values")
    pb.add_argument("--values", default=None, help="Comma-separated header values for --header-name")
    pb.add_argument("-H", "--header", action="append", default=[], help="Extra header 'Key: Value' (repeatable)")
    pb.add_argument("--resume", default=None, help="Resume an interrupted mutation replay or parameter-mining run from a saved checkpoint_id")

    # crawl (authenticated scoped BFS HTML/form/link/schema crawler)
    cr = _add("crawl", help="Authenticated scoped BFS crawler mapping logged-in pages, HTML forms/inputs, and learned OpenAPI schemas")
    cr.add_argument("url", nargs="?", default=None, help="Optional start URL (defaults to target base URL)")
    cr.add_argument("--actor", default="user_a", help="Registered actor session to crawl as (default: user_a)")
    cr.add_argument("--max-pages", type=int, default=25, help="Max pages to crawl (1..50; default: 25)")
    cr.add_argument("--max-depth", type=int, default=2, help="Max BFS link depth (0..3; default: 2)")

    # report lint & export
    rp = _add("report", help="Lint a draft/final vulnerability report or export host reports")
    rp_sub = rp.add_subparsers(dest="sub", required=True)
    rp_l = rp_sub.add_parser("lint", help="Check report for local paths, pseudo-headers, raw tokens/cookies, or private keys")
    rp_l.add_argument("file", help="Path to markdown report file")
    rp_e = rp_sub.add_parser("export", help="Export redacted reports as SARIF 2.1.0, JSONL, HTML, or Markdown (host only)")
    rp_e.add_argument("-f", "--format", default="sarif", choices=("sarif", "jsonl", "html", "markdown"))
    rp_e.add_argument("-o", "--output", default=None, help="Output file path, directory path (for markdown), or '-' for stdout")
    rp_e.add_argument("--target", default=None, help="Filter by target_id")
    rp_e.add_argument("--cand-id", type=int, default=None, help="Filter by candidate id")
    rp_e.add_argument("--status", default=None, help="Filter by operator_status (pending, approved, submitted, held, dismissed, auto_submitted_neon)")
    rp_e.add_argument("--verdict", default=None, help="Filter by neon_verdict (SUBMIT_APPROVED, HOLD, REJECT)")
    rp_e.add_argument("--min-severity", default=None, choices=("low", "medium", "high", "critical"))

    cv = _add("cvss", help="Compute exact CVSS 3.1 base score and severity band from a vector")
    cv.add_argument("vector", help="CVSS 3.1 vector string (e.g. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)")

    # sweep
    sw = _add("sweep", help="Multi-actor authorization, Autorize replay, FK-graft, parser-diff, soft404, cache, or workflow sweep")
    sw.add_argument(
        "target",
        nargs="?",
        default="",
        help="URL or flow_id (required for id_swap, matrix, soft404, error-precedence, cache-poison, cache-deception; omit URL for auto-surface autorize/authz-matrix/fk-graft/parser-diff/workflow)",
    )
    sw.add_argument(
        "--mode",
        default="id_swap",
        choices=("id_swap", "matrix", "authz-matrix", "autorize", "fk-graft", "parser-diff", "soft404", "error-precedence", "workflow", "cache-poison", "cache-deception"),
    )
    sw.add_argument("-X", "--method", default="GET")
    sw.add_argument("--actor-owner", "--actor", dest="actor_owner", default="user_a")
    sw.add_argument("--actor-probe", default="user_b")
    sw.add_argument("--actors", default=None, help="Comma-separated actors for matrix/authz-matrix/autorize (e.g. unauth,user_b)")
    sw.add_argument("--limit", type=int, default=25, help="Max observed endpoints for auto-surface autorize/authz-matrix/fk-graft/parser-diff")
    sw.add_argument("--path-filter", default=None, help="Optional regex path filter for auto-surface sweeps")
    sw.add_argument("-H", "--header", action="append", default=[], help="Optional header override (Key: Value) for targeted sweeps")
    sw.add_argument("--body", default=None, help="Optional raw JSON or form request body for targeted sweeps (e.g. parser-diff)")
    sw.add_argument("--flow-id", default=None)
    sw.add_argument("--field", default=None)
    sw.add_argument("--canary", default=None)
    sw.add_argument("--resume", default=None, help="Resume an interrupted sweep from a saved checkpoint_id")

    # race
    rc_race = _add("race", help="Single-packet HTTP/2 or last-byte race burst (<=10 concurrent requests)")
    rc_race.add_argument("url", nargs="?", default=None)
    rc_race.add_argument("-X", "--method", default="POST")
    rc_race.add_argument("--actor", default="user_a")
    rc_race.add_argument("-H", "--header", action="append", default=[])
    rc_race.add_argument("--body", default=None)
    rc_race.add_argument("--body-file", default=None)
    rc_race.add_argument("--json-stdin", action="store_true")
    rc_race.add_argument("--count", type=int, default=8)
    rc_race.add_argument(
        "--sync",
        dest="sync_mode",
        choices=("auto", "h2_single_packet", "last_byte", "gather"),
        default="auto",
        help="Wire synchronization mode (default: auto -> h2_single_packet with http/1.1 last_byte fallback)",
    )
    rc_race.add_argument(
        "--req",
        dest="reqs",
        action="append",
        default=[],
        help="Repeatable JSON request object for multi-endpoint bursts (e.g. '{\"url\":\"...\",\"method\":\"POST\",\"body\":{...}}')",
    )
    rc_race.add_argument(
        "--plan-file",
        default=None,
        help="Path to JSON file containing a list of request objects or {\"requests\":[...], \"sync_mode\":\"...\"}",
    )

    # desync
    ds = _add("desync", help="Bounded HTTP/1.1 & HTTP/2 protocol framing timing diagnostic (<=2 probes)")
    ds.add_argument("url")
    ds.add_argument("--mode", choices=("cl-te", "te-cl", "h2-cl", "h2-te"), default="cl-te")
    ds.add_argument("-X", "--method", default="POST")
    ds.add_argument("--actor", default="user_a")
    ds.add_argument("-H", "--header", action="append", default=[])
    ds.add_argument("--timeout", type=float, default=None, help="Bounded socket timeout in seconds (0.2..15.0)")
    ds.add_argument("--probes", type=int, default=1, choices=(1, 2), help="Number of diagnostic probes (1 or 2)")

    # oob
    oob = _add("oob", help="Host-managed Interactsh OOB canary allocator, lister & poller")
    oob_sub = oob.add_subparsers(dest="sub", required=True)
    oob_n = oob_sub.add_parser("new", help="Allocate a new Interactsh OOB canary domain/URL")
    oob_n.add_argument("--label", default="")
    oob_sub.add_parser("list", help="List allocated OOB probes, hit counts, and last poll time")
    oob_p = oob_sub.add_parser("poll", help="Poll for DNS/HTTP OOB callback hits (optional probe_id and --wait)")
    oob_p.add_argument("probe_id", nargs="?", default=None)
    oob_p.add_argument("--wait", type=float, default=0.0, help="Wait up to N seconds (0..60) polling every 2s until a hit arrives")

    # js
    js = _add("js", help="Offline JS mirror, source-map/wakaru decompile, and AST extraction")
    js_sub = js.add_subparsers(dest="sub", required=True)
    js_m = js_sub.add_parser("mirror")
    js_m.add_argument("url")
    js_m.add_argument("--actor", default="user_a")
    js_d = js_sub.add_parser("decompile")
    js_d.add_argument("path", nargs="?", default=None)
    js_e = js_sub.add_parser("extract")
    js_e.add_argument("path", nargs="?", default=None)
    js_e.add_argument("--diff-prev", action="store_true")

    # jwt & proto
    jwt_p = _add("jwt", help="Offline JWT inspection and mutation generator")
    jwt_sub = jwt_p.add_subparsers(dest="sub", required=True)
    jwt_i = jwt_sub.add_parser("inspect")
    jwt_i.add_argument("token", nargs="?", default=None)
    jwt_i.add_argument("--token", dest="token_opt", default=None, help="JWT string to inspect")
    jwt_i.add_argument("--actor", default=None, help="Inspect JWT from a stored actor session (e.g. user_a)")
    jwt_t = jwt_sub.add_parser("tamper")
    jwt_t.add_argument("token", nargs="?", default=None)
    jwt_t.add_argument("--actor", default=None, help="Tamper JWT from a stored actor session (e.g. user_a)")
    jwt_t.add_argument("--mode", default="all", choices=("all", "alg_none", "hs256", "kid", "jku", "x5u", "jwk", "claim"))
    jwt_t.add_argument("--claims-json", default=None)
    jwt_t.add_argument("--pubkey-file", default=None)
    jwt_t.add_argument("--jku-url", default=None, help="Registered OOB JWKS URL for --mode jku/x5u (defaults to latest hb oob probe)")

    pr_p = _add("proto", help="Offline Protobuf/gRPC-Web wire decoder and encoder")
    pr_sub = pr_p.add_subparsers(dest="sub", required=True)
    pr_d = pr_sub.add_parser("decode")
    pr_d.add_argument("data", help="Base64/hex payload, file path, or flow_id")
    pr_d.add_argument("--part", default="auto", choices=("auto", "request", "response"), help="Flow body part to decode (default: auto)")
    pr_d.add_argument("--grpc-web-text", action="store_true", help="Force gRPC-Web-Text base64 chunk decoding")
    pr_e = pr_sub.add_parser("encode")
    pr_e.add_argument("--message-json", required=True, help="JSON object of Protobuf field values (hex strings for bytes fields)")
    pr_e.add_argument("--typedef-json", required=True, help="JSON object of blackboxprotobuf field typedefs")
    pr_e.add_argument("--grpc-web", action="store_true", help="Wrap encoded message in a 5-byte gRPC-Web frame")
    pr_e.add_argument("--gzip", action="store_true", help="Gzip-compress payload inside a gRPC-Web frame (flag 0x01)")
    pr_e.add_argument("--grpc-web-text", action="store_true", help="Base64-encode gRPC-Web frame as grpc-web-text")

    # obs & evidence-index
    ob = _add("obs", help="List, inspect, or export captured observations (works in sandbox via gateway and on host)")
    ob_sub = ob.add_subparsers(dest="sub", required=True)
    ob_l = ob_sub.add_parser("list")
    ob_l.add_argument("--target", default=None, help="Target id when running on host (defaults to active/most recent target)")
    ob_l.add_argument("--limit", type=int, default=50)
    ob_l.add_argument("--offset", type=int, default=0)
    ob_l.add_argument("--filter", default=None, help="Case-insensitive substring filter; `a|b` matches any term (no regex)")
    ob_l.add_argument("--path", default=None, help="Case-insensitive path substring; `a|b` matches any term (no regex)")
    ob_l.add_argument("--status", default=None, help="HTTP status filter (e.g. 200, 2xx, 403,500)")
    ob_l.add_argument("--method", default=None, help="HTTP verb filter (GET, POST, ...)")
    ob_l.add_argument("--actor", default=None, help="Actor profile filter")
    ob_l.add_argument("--since", default=None, help="ISO timestamp prefix filter (ts >= since)")
    ob_l.add_argument("--header-grep", default=None, help="Case-insensitive substring inside stored headers; `a|b` matches any term (no regex, FTS5-backed)")
    ob_l.add_argument("--body-grep", default=None, help="Case-insensitive substring inside stored bodies; `a|b` matches any term (no regex, FTS5-backed)")
    ob_l.add_argument("--summary", action="store_true", help="Group counts by (method, path_shape, actor, status)")
    ob_g = ob_sub.add_parser("get")
    ob_g.add_argument("flow_ids", nargs="+", help="One or more flow_ids to inspect")
    ob_g.add_argument("--target", default=None, help="Optional target id filter when running on host")
    ob_g.add_argument("--brief", action="store_true", help="Compact summary without verbose headers")
    ob_g.add_argument("--body", action="store_true", help="Return response body only")
    ob_g.add_argument("--raw-headers", action="store_true", help="Include noisy CDN telemetry headers")
    ob_g.add_argument("--max-body", type=int, default=None, help="Max body chars/bytes to return (default 32768)")
    ob_g.add_argument("--full", action="store_true", help="Return full un-truncated request and response bodies")
    ob_e = ob_sub.add_parser("export", help="Export one or more flows with full bodies as HAR 1.2 JSON or POSIX cURL")
    ob_e.add_argument("flow_ids", nargs="+", help="One or more flow_ids to export")
    ob_e.add_argument("--format", default="har", choices=("har", "curl"), help="Export format: har (HAR 1.2 JSON) or curl")
    ob_e.add_argument("--out", default=None, help="Write export output to file path instead of stdout")
    ob_e.add_argument("--redact", action="store_true", help="Scrub cookies, Authorization headers, JWTs, and sensitive secrets")
    ob_e.add_argument("--target", default=None, help="Optional target id filter when running on host")
    ob_j = ob_sub.add_parser(
        "jwt",
        help="Sealed-token JWT inspection on a captured flow (decodes header/claims & verifies signatures on host without exposing raw tokens)",
    )
    ob_j.add_argument("flow_id", help="Captured flow_id to inspect for JWTs")
    ob_j.add_argument("--pubkey-flow", default=None, help="Optional flow_id carrying the server PEM/JWKS public key")
    ob_j.add_argument("--target", default=None, help="Optional target id when running on host")
    ob_d = ob_sub.add_parser(
        "diff",
        help="Structurally diff two captured flows (JSON keys/values across arrays, HTML blocks/links, and headers)",
    )
    ob_d.add_argument("flow_a", help="Baseline flow_id")
    ob_d.add_argument("flow_b", help="Comparison flow_id")
    ob_d.add_argument("--raw-headers", action="store_true", help="Include noisy CDN telemetry headers")
    ob_d.add_argument("--target", default=None, help="Optional target id when running on host")

    _EI_COLLECTIONS = ("all", "routes", "graphql_ops", "feature_flags", "sinks", "flows", "objects", "unknowns", "forms", "pages")
    ei = _add(
        "evidence-index",
        help="Paginated structured query over all, routes, forms, pages, graphql_ops, feature_flags, sinks, flows, objects, unknowns",
    )
    ei.add_argument("collection", nargs="?", default=None, choices=_EI_COLLECTIONS)
    ei.add_argument("--collection", dest="collection_opt", default=None, choices=_EI_COLLECTIONS)
    ei.add_argument("--filter", default=None)
    ei.add_argument("--offset", type=int, default=0)
    ei.add_argument("--limit", type=int, default=25)

    # compact-brief
    cb = _add("compact-brief", help="Compact post-compaction target summary (also Droid PreCompact hook)")
    cb.add_argument("--target", default=None, help="Target id when invoked on host by PreCompact hook")
    cb.add_argument(
        "--run-id",
        "--run",
        dest="run_id",
        default=None,
        help="Run id for wave-scoped fact filtering and PreCompact hook steering",
    )
    cb.add_argument("--role", default=None, help="Agent role for zero-trust projection filtering")
    cb.add_argument("--wave-epoch", dest="wave_epoch", type=int, default=None, help="Wave epoch for cross-wave fact isolation")

    # oracle (bounded host-executed deterministic replay for verifiers/final_gate)
    orc = _add("oracle", help="Deterministic host-executed replay of captured flows through WebScopeProxy")
    orc_sub = orc.add_subparsers(dest="sub", required=True)
    orc_r = orc_sub.add_parser("replay", help="Replay a captured flow_id with bounded actor/header/param/idempotency mutations")
    orc_r.add_argument("flow_id", help="Captured parent flow_id to replay")
    orc_r.add_argument("--actor", default=None, help="Actor profile override (e.g. unauth, user_b)")
    orc_r.add_argument("-H", "--header", action="append", default=[], help="Header override (Key: Value)")
    orc_r.add_argument("-p", "--param", action="append", default=[], help="Query parameter override (key=value)")
    orc_r.add_argument("--idempotency", action="store_true", help="Replay twice to check idempotency/replay protection")
    orc_r.add_argument("--cand-id", dest="cand_id", type=int, default=None, help="Optional candidate id to bind replay docket")

    # intake & session
    itk = _add("intake", help="Sync, search, and rescore public bounty-targets-data catalog (host only)")
    itk_sub = itk.add_subparsers(dest="sub", required=True)
    itk_sub.add_parser("sync", help="Download public catalog snapshots, update local diff ledger, and rescore queued targets")
    itk_s = itk_sub.add_parser("search", help="Search local catalog with EV/freshness/bounty filters")
    itk_s.add_argument("--platform", default=None)
    itk_s.add_argument("--bounty-only", action="store_true")
    itk_s.add_argument("--min-bounty", type=float, default=None, help="Minimum max_bounty threshold")
    itk_s.add_argument("--min-ev", type=float, default=None, help="Minimum EV score threshold (0.0..10.0)")
    itk_s.add_argument("--freshness", default=None, choices=("hot", "fresh", "normal", "stale"), help="Filter by local diff freshness tier")
    itk_s.add_argument("--query", default=None)
    itk_s.add_argument("--anti-ai", default=None, choices=("allowed", "restricted", "unknown", "prohibited"), help="Filter by Anti-AI policy status")
    itk_s.add_argument("--limit", type=int, default=25)
    itk_sub.add_parser("rescore", help="Refresh ev_score and freshness_tier for queued unpinned catalog targets")
    itk_show = itk_sub.add_parser("show", help="Show full catalog entry and untruncated policy text for a program")
    itk_show.add_argument("handle", help="Program handle or name from synced catalog")
    itk_show.add_argument("--platform", default=None, choices=("yeswehack", "intigriti", "hackerone", "bugcrowd"))

    ses = _add("session", help="Manage actor sessions (list/set/import/check/delete/login; works in sandbox via gateway and on host)")
    ses_sub = ses.add_subparsers(dest="sub", required=True)
    ses_l = ses_sub.add_parser("list")
    ses_l.add_argument("--target", default=None)
    ses_s = ses_sub.add_parser("set", help="Register/update actor session (sandbox: hb session set <actor> ...; host: hb session set <target> <actor> ...)")
    ses_s.add_argument("target_or_actor", help="Actor name in sandbox (e.g. user_a), or target_id when 2 positional args are given")
    ses_s.add_argument("actor", nargs="?", default=None, help="Actor name when target_id is also passed")
    ses_s.add_argument("--cookies-json", default=None)
    ses_s.add_argument("--cookies-stdin", action="store_true", help="Read cookies JSON object from stdin (zero shell quoting)")
    ses_s.add_argument("-H", "--header", action="append", default=[])
    ses_s.add_argument("--merge", action="store_true", help="Merge incoming cookies/headers with existing stored credentials")
    ses_i = ses_sub.add_parser("import", help="Import actor cookies/bearer token directly from a captured flow_id (sandbox: <actor>; host: <target> <actor>)")
    ses_i.add_argument("target_or_actor", help="Actor name in sandbox, or target_id when 2 positional args are given")
    ses_i.add_argument("actor", nargs="?", default=None, help="Actor name when target_id is also passed")
    ses_i.add_argument("--from-flow", required=True, help="Captured login/auth flow_id from hb req / hb obs")
    ses_i.add_argument("--merge", action="store_true", help="Merge imported credentials with existing stored session")
    ses_c = ses_sub.add_parser("check", help="Inspect or live-probe stored actor session health (sandbox: hb session check [actor]; host: hb session check <target> [--actor ...])")
    ses_c.add_argument("target", nargs="?", default=None, help="Actor name in sandbox (optional), or target_id on host")
    ses_c.add_argument("--actor", default=None)
    ses_c.add_argument("--probe", action="store_true", help="Send a live GET probe with stored credentials")
    ses_c.add_argument("--url", default=None, help="Explicit URL to probe when --probe is set")
    ses_d = ses_sub.add_parser("delete", help="Delete a stored actor session (sandbox: hb session delete <actor>; host: hb session delete <target> <actor>)")
    ses_d.add_argument("target_or_actor", help="Actor name in sandbox, or target_id when 2 positional args are given")
    ses_d.add_argument("actor", nargs="?", default=None, help="Actor name when target_id is also passed")
    ses_lg = ses_sub.add_parser("login", help="Interactive Browser A login for an actor via BrowserABroker (host only)")
    ses_lg.add_argument("target", help="Target id (e.g. tgt_...)")
    ses_lg.add_argument("actor", help="Actor profile name (e.g. user_a)")
    ses_lg.add_argument("--url", default=None, help="Optional login URL (defaults to last 2xx or first in-scope URL)")
    ses_lg.add_argument("--no-wait", action="store_true", help="Return handoff_id immediately without blocking for Enter")
    ses_lg.add_argument("--probe", action="store_true", help="Run a live --probe verification after syncing cookies")
    ses_lg.add_argument("--probe-url", default=None, help="Optional URL to probe when --probe is set")

    # fact
    fc = _add("fact", help="Read Target Brief, search, or record durable facts (incl. ruled_out / gate dead-ends)")
    fc_sub = fc.add_subparsers(dest="sub", required=True)
    fc_sub.add_parser("brief")
    fc_a = fc_sub.add_parser("add")
    fc_a.add_argument("fact_kind", nargs="?", default=None, help="lowercase slug (recommended: " + ", ".join(FACT_KINDS) + ")")
    fc_a.add_argument("summary", nargs="?", default=None)
    fc_a.add_argument("--kind", dest="kind_opt", default=None, help="lowercase fact_kind slug")
    fc_a.add_argument("--summary", "--text", dest="summary_opt", default=None)
    fc_a.add_argument("--commit", default=None)
    fc_a.add_argument("--flow", default=None)
    fc_l = fc_sub.add_parser("list")
    fc_l.add_argument("query", nargs="?", default="*")
    fc_s = fc_sub.add_parser("search", help="Search recorded facts")
    fc_s.add_argument("query", nargs="?", default="*")

    # obj
    oj = _add("obj", help="Actor-owned object registry")
    oj_sub = oj.add_subparsers(dest="sub", required=True)
    oj_l = oj_sub.add_parser("list")
    oj_l.add_argument("--actor", default=None)
    oj_a = oj_sub.add_parser("add")
    oj_a.add_argument("entity_type")
    oj_a.add_argument("field_name")
    oj_a.add_argument("value")
    oj_a.add_argument("--actor", default="user_a")
    oj_a.add_argument("--org", default=None)
    oj_a.add_argument("--signup-email", default=None)
    oj_a.add_argument("--canary", default=None, help="A unique marker this actor planted in the object")
    oj_a.add_argument("--flow", default=None, help="The flow_id where this actor read the object back")

    # candidates (hunters add/amend; everyone reads)
    ca = _add("candidate", help="Add, amend, list or show candidates")
    ca_sub = ca.add_subparsers(dest="sub", required=True)
    ca_a = ca_sub.add_parser("add")
    ca_a.add_argument("file", nargs="?", default=None, help="Markdown/YAML candidate file (preferred zero-quoting mode)")
    ca_a.add_argument("--title", default=None)
    ca_a.add_argument("--at", action="append", default=None, help="endpoint or repo/path:line[-line] (repeatable)")
    ca_a.add_argument("--version", default=None, help="commit, tag or 'live'")
    ca_a.add_argument("--story", default=None, help="who the attacker is, what they control, what breaks")
    ca_a.add_argument("--checked", default=None, help="what you already checked")
    ca_a.add_argument("--chain-of", default=None, help="candidate numbers this chains, e.g. 3,5")
    ca_a.add_argument("--new-evidence", default=None, help="what is new since an earlier verdict on this target")
    ca_am = ca_sub.add_parser("amend")
    ca_am.add_argument("cand_id", type=int)
    ca_am.add_argument("file", nargs="?", default=None)
    ca_am.add_argument("--title", default=None)
    ca_am.add_argument("--at", action="append", default=None)
    ca_am.add_argument("--story", default=None)
    ca_am.add_argument("--checked", default=None)
    ca_am.add_argument("--chain-of", default=None)
    ca_l = ca_sub.add_parser("list")
    ca_l.add_argument("--mine", action="store_true")
    ca_l.add_argument("--status", default=None)
    ca_sub.add_parser("show").add_argument("cand_id", type=int)

    # verdicts (prover/checker/tiebreaker or web_deep/verifier/chainer/final_gate)
    vd = _add("verdict", help="Record your verdict on a candidate")
    vd.add_argument("cand_id", type=int)
    vd.add_argument("verdict_or_file", help="drop|proved|unproved, OR path to a verdict.md file")
    vd.add_argument("--reason", default=None)
    vd.add_argument("--rule", default=None)
    vd.add_argument("--duplicate-of", type=int, default=None)
    vd.add_argument("--exploit", default=None)
    vd.add_argument("--control", default=None)
    vd.add_argument("--exploit-cwd", default=None)
    vd.add_argument("--control-cwd", default=None)
    vd.add_argument("--proof-flow", action="append", default=[])
    vd.add_argument("--control-flow", action="append", default=[])
    vd.add_argument("--no-control-reason", default=None)
    vd.add_argument("--oob-hit", action="append", default=[])
    vd.add_argument("--artifact", action="append", default=[])
    vd.add_argument("--primitive-summary", default=None)
    vd.add_argument("--origin-tag", default=None)
    vd.add_argument("--severity", default=None, choices=("low", "medium", "high", "critical"))
    vd.add_argument("--cvss", default=None)
    vd.add_argument("--cwe", default=None)
    vd.add_argument("--report", default=None, help="<notes folder>/report-<N>.md")
    vd.add_argument("--proof-author", default=None, choices=("prover", "checker", "tiebreaker"))
    vd.add_argument("--same-reason", default=None, choices=("yes", "no"))
    vd.add_argument("--file", default=None, choices=("approve", "hold"))
    vd.add_argument("--hold-reason", default=None)
    vd.add_argument("--rubric", default=None)

    # code agents 3 and 4: their own reading first
    pr = _add("prior", help="Record your own reading of the candidate you hold, then see earlier agents' work")
    pr.add_argument("cand_id", type=int)
    pr.add_argument("--stance", required=True, choices=("real", "drop", "unsure"))
    pr.add_argument("--severity", required=True, choices=("none", "low", "medium", "high", "critical"))
    pr.add_argument("--view", required=True)

    sc = _add("scope", help="The program's scope, policy and reporting bar (host: `hb scope test ...`)")
    sc_sub = sc.add_subparsers(dest="scope_sub", required=False)
    sc_t = sc_sub.add_parser("test", help="Dry-run URLs against a registered target or local scope file (host only)")
    sc_t.add_argument("urls", nargs="+", help="One or more URLs to test against scope rules")
    sc_t.add_argument("--target", default=None, help="Registered target id (e.g. tgt_acme)")
    sc_t.add_argument("--scope-file", action="append", default=[], help="Local scope file to evaluate against (repeatable)")
    sc_t.add_argument(
        "--import-format",
        default="auto",
        choices=SUPPORTED_IMPORT_FORMATS,
        help="Format of --scope-file inputs (default: auto)",
    )
    sc_t.add_argument("--allow-local-scope", action="store_true", help="Allow loopback/private fixture IPs during dry-run")

    bd = _add("build", help="Run a build or test command with memory admission: hb build -- <command>")
    bd.add_argument("command", nargs=argparse.REMAINDER)

    ch = _add("coverage-hook", help="Surface-aware coverage stop hook (host only; reads Droid's hook JSON on stdin)")
    ch.add_argument("--target", required=True)
    ch.add_argument("--role", default=None, help="Optional web hunter role (e.g. web_deep, web_broad)")
    ch.add_argument("--run-id", dest="run_id", default=None, help="Active run ID for run-scoped stop state and budget lookup")

    # static (host-run, sandboxed, serialized)
    sa = _add("static", help="Run a host-sandboxed static analyzer over a workspace subpath")
    sa_sub = sa.add_subparsers(dest="sub", required=True)
    sa_sg = sa_sub.add_parser("semgrep", help="semgrep with an offline, allowlisted rule pack")
    sa_sg.add_argument("subpath", help="Path relative to the run workspace")
    sa_sg.add_argument("--ruleset", default="default", choices=sorted(SEMGREP_RULESETS))
    sa_sl = sa_sub.add_parser("slither", help="slither (foundry framework, FFI disabled, offline)")
    sa_sl.add_argument("subpath", help="Foundry project path relative to the run workspace")

    er = _add("env-report", help="Report an environment, auth, tool, or proxy failure to operators")
    er.add_argument(
        "--kind",
        required=True,
        choices=("auth_broken", "tool_missing", "proxy_error", "target_down", "other"),
        help="Failure category",
    )
    er.add_argument("--summary", required=True, help="Concise description of the environment failure")
    er.add_argument("--evidence-flow", dest="evidence_flow", default=None, help="Optional flow_id showing the failure")
    er.add_argument("--blocking", action="store_true", help="Mark the failure as blocking the hunt")
    if not in_sandbox:
        er.add_argument("--target", default=None, help="Target id (host only)")

    if in_sandbox or surf in ("web", "code"):
        sub.metavar = "{" + ",".join(visible_cmds) + "}"
    return p


def _env_report_cmd(args: argparse.Namespace, cfg: HackbotConfig, cl: HbClient) -> dict[str, Any]:
    if cl.cap_token:
        return cl.call(
            "env_report",
            kind=str(args.kind),
            summary=str(args.summary),
            evidence_flow_id=getattr(args, "evidence_flow", None),
            blocking=bool(getattr(args, "blocking", False)),
        )
    from hackbot.core.store import HuntStore

    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        record = store.create_env_report(
            kind=str(args.kind),
            summary=str(args.summary),
            target_id=getattr(args, "target", None),
            role="host",
            evidence_flow_id=getattr(args, "evidence_flow", None),
            blocking=bool(getattr(args, "blocking", False)),
        )
    except (ValueError, KeyError) as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        store.close()
    return {"ok": True, **record}


def dispatch(args: argparse.Namespace, cl: HbClient, cfg: HackbotConfig | None = None) -> dict[str, Any]:
    config = cfg or get_config()
    cmd = args.cmd
    if cmd == "daemon":
        return _run_daemon(args.socket, args.allow_local_scope, config)
    if cmd == "doctor":
        return _host_doctor(config, cl)
    if cmd == "hq":
        return _host_hq(args, config, cl)
    if cmd == "intake":
        return _host_intake(args, config, cl)
    if cmd == "stage0":
        if cl.cap_token:
            raise HbError("hb stage0 runs on the host, not in an agent sandbox")
        from hackbot.core.store import HuntStore
        from hackbot.surfaces.web import stage0 as st0

        config.ensure_dirs()
        store = HuntStore(config.db_path, config=config)
        try:
            return st0.collect_live_stage0(
                store,
                config,
                str(args.target_id),
                allow_local_fixture_scope=bool(args.allow_local_scope or config.allow_local_fixture_scope),
                enable_network=not bool(args.offline),
            )
        finally:
            store.close()
    if cmd == "proxy":
        if cl.cap_token:
            raise HbError("hb proxy runs on the host, not in an agent sandbox")
        from hackbot.core.store import HuntStore
        from hackbot.surfaces.web import proxy as proxy_mod

        _configure_service_logging("proxy")
        config.ensure_dirs()
        store = HuntStore(config.db_path, config=config)

        async def _serve_proxy() -> dict[str, Any]:
            from hackbot.core.notify import dispatch_webhooks
            from hackbot.core.transport import UpstreamTransportConfig

            transport = UpstreamTransportConfig(
                upstream_proxy=args.upstream_proxy if args.upstream_proxy is not None else config.upstream_proxy,
                upstream_ca_bundle=args.upstream_ca_bundle if args.upstream_ca_bundle is not None else config.upstream_ca_bundle,
                client_cert=args.client_cert if args.client_cert is not None else config.client_cert,
                client_key=args.client_key if args.client_key is not None else config.client_key,
                client_key_password=config.client_key_password,
                upstream_verify_tls=not bool(args.upstream_insecure_tls or config.upstream_insecure_tls),
                upstream_proxy_dns=config.upstream_proxy_dns,
            )
            proxy = proxy_mod.WebScopeProxy(
                store,
                config,
                str(args.target),
                host=str(args.host),
                port=int(args.port),
                allow_local_fixture_scope=bool(args.allow_local_scope or config.allow_local_fixture_scope),
                upstream_transport=transport,
                notifier=lambda title, detail: dispatch_webhooks(config, title, detail, store=store),
            )
            from hackbot.core.transport import scrub_proxy_credentials_in_data

            info = await proxy.start()
            print(json.dumps(scrub_proxy_credentials_in_data({**info, "env": proxy.env()}), sort_keys=True), flush=True)
            try:
                await asyncio.Event().wait()
            except (KeyboardInterrupt, asyncio.CancelledError):
                pass
            finally:
                await proxy.stop()
            return {"ok": True, "stopped": True, "target_id": str(args.target)}

        try:
            return asyncio.run(_serve_proxy())
        finally:
            store.close()
    if cmd == "session":
        return _session_cmd(args, config, cl)
    if cmd == "orchestrator":
        return _run_orchestrator(args, config)
    if cmd == "status":
        return _host_status(config, cl)
    if cmd == "env-report":
        return _env_report_cmd(args, config, cl)
    if cmd == "req":
        return _req_cmd(args, config, cl)
    if cmd == "report":
        return _report_cmd(args, cl, config)
    if cmd == "cvss":
        from hackbot.core import cvss as cvss_mod

        try:
            norm = cvss_mod.normalize(args.vector)
            score = cvss_mod.base_score(norm)
            sev = cvss_mod.band(score)
        except cvss_mod.CvssError as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "vector": norm, "score": score, "severity": sev}
    if cmd == "probe":
        paths_list: list[str] | None = None
        combined_paths: list[str] = []
        if args.paths_file:
            combined_paths.extend(
                ln.strip()
                for ln in Path(args.paths_file).read_text(encoding="utf-8").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            )
        if args.paths:
            combined_paths.extend(p.strip() for p in str(args.paths).split(",") if p.strip())
        if combined_paths:
            paths_list = list(dict.fromkeys(combined_paths))
        mutations_val = json.loads(args.mutations_json) if args.mutations_json else None
        base_body_val = json.loads(args.base_body_json) if args.base_body_json else None
        values_list = [v.strip() for v in str(args.values).split(",") if v.strip()] if args.values else None
        param_names_list = [x.strip() for x in str(args.params).split(",") if x.strip()] if getattr(args, "params", None) else None
        return cl.call(
            "probe",
            url=args.url,
            method=args.method,
            actor=args.actor,
            paths=paths_list,
            mine_params=getattr(args, "mine_params", None),
            param_names=param_names_list,
            mutations=mutations_val,
            base_body=base_body_val,
            header_name=args.header_name,
            values=values_list,
            headers=_parse_headers(args.header) or None,
            resume=getattr(args, "resume", None),
        )
    if cmd == "crawl":
        return cl.call(
            "crawl",
            url=args.url,
            actor=args.actor,
            max_pages=args.max_pages,
            max_depth=args.max_depth,
        )
    if cmd == "sweep":
        is_flow = str(args.target or "").startswith("flow_")
        actors_list = [a.strip() for a in str(args.actors).split(",") if a.strip()] if getattr(args, "actors", None) else None
        sw_headers = _parse_headers(getattr(args, "header", None)) or None
        return cl.call(
            "sweep",
            url="" if is_flow else args.target,
            workflow_id=args.target if args.mode == "workflow" else None,
            flow_id=args.flow_id or (args.target if is_flow else None),
            mode=args.mode,
            method=args.method,
            body=getattr(args, "body", None),
            headers=sw_headers,
            actor_owner=args.actor_owner,
            actor_probe=args.actor_probe,
            actors=actors_list,
            limit=getattr(args, "limit", 25),
            path_filter=getattr(args, "path_filter", None),
            field=args.field,
            canary=args.canary,
            resume=getattr(args, "resume", None),
        )
    if cmd == "race":
        sync_mode = getattr(args, "sync_mode", "auto") or "auto"
        batch_reqs: list[dict[str, Any]] = []
        plan_file = getattr(args, "plan_file", None)
        if plan_file:
            try:
                plan_data = json.loads(Path(plan_file).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise HbError(f"invalid --plan-file {plan_file!r}: {exc}") from exc
            if isinstance(plan_data, list):
                batch_reqs.extend(plan_data)
            elif isinstance(plan_data, dict) and isinstance(plan_data.get("requests"), list):
                batch_reqs.extend(plan_data["requests"])
                if sync_mode == "auto" and plan_data.get("sync_mode"):
                    sync_mode = str(plan_data["sync_mode"])
            else:
                raise HbError("--plan-file must contain a JSON array or {\"requests\": [...]}")
        for raw_req in getattr(args, "reqs", None) or []:
            try:
                parsed_req = json.loads(raw_req)
            except ValueError as exc:
                raise HbError(f"invalid --req JSON: {exc}") from exc
            if not isinstance(parsed_req, dict):
                raise HbError("--req must be a JSON object")
            batch_reqs.append(parsed_req)
        if not batch_reqs and not args.url and args.json_stdin:
            raw_stdin = sys.stdin.read()
            try:
                stdin_data = json.loads(raw_stdin)
            except ValueError as exc:
                raise HbError(f"invalid --json-stdin race batch: {exc}") from exc
            if isinstance(stdin_data, list):
                batch_reqs.extend(stdin_data)
            elif isinstance(stdin_data, dict) and isinstance(stdin_data.get("requests"), list):
                batch_reqs.extend(stdin_data["requests"])
                if sync_mode == "auto" and stdin_data.get("sync_mode"):
                    sync_mode = str(stdin_data["sync_mode"])
            else:
                raise HbError("--json-stdin without url must be a JSON array or {\"requests\": [...]}")
        if batch_reqs:
            return cl.call(
                "race",
                requests=batch_reqs,
                actor=args.actor,
                sync_mode=sync_mode,
            )
        if not args.url:
            raise HbError("race requires a url, --req, or --plan-file")
        body = _read_body_arg(args.body, args.body_file, args.json_stdin)
        return cl.call(
            "race",
            url=args.url,
            method=args.method,
            actor=args.actor,
            headers=_parse_headers(args.header) or None,
            body=body,
            count=args.count,
            sync_mode=sync_mode,
        )
    if cmd == "desync":
        return cl.call(
            "desync",
            url=args.url,
            mode=args.mode,
            method=args.method,
            actor=args.actor,
            headers=_parse_headers(args.header) or None,
            timeout=args.timeout,
            probes=args.probes,
        )
    if cmd == "oob":
        if args.sub == "new":
            return cl.call("oob_new", label=args.label)
        if args.sub == "list":
            return cl.call("oob_list")
        return cl.call("oob_poll", probe_id=args.probe_id, wait_seconds=float(getattr(args, "wait", 0.0) or 0.0))
    if cmd == "js":
        if args.sub == "mirror":
            return cl.call("js_mirror", url=args.url, actor=args.actor)
        if args.sub == "decompile":
            return cl.call("js_decompile", path=_abs(args.path))
        return cl.call("js_extract", path=_abs(args.path), diff_prev=bool(args.diff_prev))
    if cmd == "jwt":
        if args.sub == "inspect":
            tok = getattr(args, "token_opt", None) or args.token
            return cl.call("jwt", action="inspect", jwt=tok, actor=args.actor)
        claims = json.loads(args.claims_json) if args.claims_json else None
        return cl.call(
            "jwt",
            action="tamper",
            jwt=args.token,
            actor=args.actor,
            mode=args.mode,
            claims=claims,
            pubkey_file=_abs(args.pubkey_file),
            jku_url=args.jku_url,
        )
    if cmd == "proto":
        if args.sub == "decode":
            data_val = str(args.data or "").strip()
            if data_val and not data_val.startswith("flow_") and len(data_val) < 4096:
                p = Path(data_val)
                if p.is_file():
                    raw_bytes = p.read_bytes()
                    if args.grpc_web_text:
                        try:
                            data_val = raw_bytes.decode("ascii")
                        except UnicodeDecodeError as exc:
                            raise HbError(f"grpc-web-text file {p} is not valid ASCII: {exc}") from exc
                    else:
                        data_val = base64.b64encode(raw_bytes).decode("ascii")
            return cl.call(
                "proto",
                action="decode",
                data=data_val,
                part=args.part,
                grpc_web_text=bool(args.grpc_web_text),
            )
        return cl.call(
            "proto",
            action="encode",
            message=args.message_json,
            typedef=args.typedef_json,
            grpc_web=bool(args.grpc_web),
            gzip=bool(args.gzip),
            grpc_web_text=bool(args.grpc_web_text),
        )
    if cmd == "oracle":
        if args.sub == "replay":
            param_overrides: dict[str, str] = {}
            for raw in getattr(args, "param", None) or []:
                k, eq, v = str(raw).partition("=")
                if not eq or not k.strip():
                    raise HbError(f"invalid --param {raw!r}; expected key=value")
                param_overrides[k.strip()] = v
            return cl.call(
                "oracle_replay",
                flow_id=args.flow_id,
                actor=args.actor,
                header_override=_parse_headers(args.header) or None,
                param_override=param_overrides or None,
                idempotency=bool(args.idempotency),
                cand_id=args.cand_id,
            )
        raise HbError(f"unknown oracle subcommand {args.sub!r}")
    if cmd == "obs":
        return _obs_cmd(args, config, cl)
    if cmd == "evidence-index":
        col = args.collection_opt or args.collection or "all"
        return cl.call("evidence_index", collection=col, filter=args.filter, offset=args.offset, limit=args.limit)
    if cmd == "fact":
        if args.sub == "brief":
            return cl.call("fact", action="brief")
        if args.sub == "add":
            raw_kind = args.kind_opt or args.fact_kind
            summary = args.summary_opt or args.summary
            if not raw_kind or not summary:
                raise HbError("usage: hb fact add <kind> <summary>  OR  hb fact add --kind <kind> --summary <summary>")
            try:
                kind = normalize_fact_kind(raw_kind)
            except ValueError as exc:
                raise HbError(str(exc)) from exc
            return cl.call(
                "fact", action="add", fact_kind=kind, summary=summary, commit_sha=args.commit, proof_flow_id=args.flow
            )
        return cl.call("fact", action="list", query=args.query)
    if cmd == "obj":
        if args.sub == "add":
            return cl.call(
                "obj",
                action="add",
                entity_type=args.entity_type,
                field_name=args.field_name,
                value=args.value,
                actor=args.actor,
                parent_org_id=args.org,
                signup_email=args.signup_email,
                canary_token=args.canary,
                read_verify_flow_id=args.flow,
            )
        return cl.call("obj", action="list", actor=args.actor)
    if cmd == "candidate":
        if args.sub == "add":
            chain = [int(x) for x in args.chain_of.split(",") if x.strip()] if args.chain_of else None
            return cl.call(
                "candidate",
                action="add",
                file=_abs(args.file),
                title=args.title,
                locations=args.at,
                version=args.version,
                story=args.story,
                checked=args.checked,
                chain_of=chain,
                new_evidence=args.new_evidence,
            )
        if args.sub == "amend":
            chain = [int(x) for x in args.chain_of.split(",") if x.strip()] if args.chain_of else None
            return cl.call(
                "candidate",
                action="amend",
                cand_id=args.cand_id,
                file=_abs(args.file),
                title=args.title,
                locations=args.at,
                story=args.story,
                checked=args.checked,
                chain_of=chain,
            )
        if args.sub == "show":
            return cl.call("candidate", action="show", cand_id=args.cand_id)
        return cl.call("candidate", action="list", mine=args.mine or None, status=args.status)
    if cmd == "verdict":
        v_arg = str(args.verdict_or_file)
        verdict_val = v_arg if v_arg in ("drop", "proved", "unproved") else None
        verdict_file = _abs(v_arg) if verdict_val is None else None
        return cl.call(
            "verdict",
            cand_id=args.cand_id,
            verdict=verdict_val,
            verdict_file=verdict_file,
            reason=args.reason,
            rule=args.rule,
            duplicate_of=args.duplicate_of,
            exploit=args.exploit,
            control=args.control,
            exploit_cwd=_abs(args.exploit_cwd),
            control_cwd=_abs(args.control_cwd),
            proof_flows=args.proof_flow or None,
            control_flows=args.control_flow or None,
            no_control_reason=args.no_control_reason,
            oob_hits=args.oob_hit or None,
            artifacts=[_abs(a) for a in args.artifact] if args.artifact else None,
            primitive_summary=args.primitive_summary,
            origin_tag=args.origin_tag,
            severity=args.severity,
            cvss=args.cvss,
            cwe=args.cwe,
            report=_abs(args.report),
            proof_author=args.proof_author,
            same_reason=args.same_reason,
            file=args.file,
            hold_reason=args.hold_reason,
            rubric=args.rubric,
        )
    if cmd == "prior":
        return cl.call("prior", cand_id=args.cand_id, stance=args.stance, severity=args.severity, view=args.view)
    if cmd == "scope":
        if getattr(args, "scope_sub", None) == "test":
            return _host_scope_test(args, config, cl)
        return cl.call("scope")
    if cmd == "static":
        if args.sub == "semgrep":
            return cl.call("static", tool="semgrep", subpath=args.subpath, ruleset=args.ruleset)
        return cl.call("static", tool="slither", subpath=args.subpath)
    raise HbError(f"unsupported command {cmd!r}")


def _check_executable(bin_spec: str) -> bool:
    if not bin_spec:
        return False
    if os.path.sep in bin_spec or (os.path.altsep and os.path.altsep in bin_spec):
        p = Path(bin_spec)
        return p.is_file() and os.access(p, os.X_OK)
    return shutil.which(bin_spec) is not None


def _host_doctor(config: HackbotConfig, cl: HbClient) -> dict[str, Any]:
    """Host-only preflight check: socket, operator env, Python deps, external tools, and Zeron IPC token."""
    if cl.cap_token:
        raise HbError("hb doctor runs on the host, not in an agent sandbox")

    checks: dict[str, dict[str, Any]] = {}

    # 1. Gateway socket reachability (single quick probe, no retry loop)
    sock_path = cl.socket_path
    sock_hint = (
        f"Start the gateway with 'systemctl --user start hackbot-gateway.service' "
        f"or 'hb daemon', or set HB_SOCKET (checked {sock_path})."
    )
    if not hasattr(socket, "AF_UNIX"):
        checks["gateway_socket"] = {
            "ok": False,
            "path": str(sock_path),
            "detail": "AF_UNIX sockets require Linux/POSIX runtime",
            "hint": sock_hint,
        }
    elif not sock_path.exists():
        checks["gateway_socket"] = {
            "ok": False,
            "path": str(sock_path),
            "detail": f"socket not found at {sock_path}",
            "hint": sock_hint,
        }
    else:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(1.0)
            probe.connect(str(sock_path))
            checks["gateway_socket"] = {
                "ok": True,
                "path": str(sock_path),
                "detail": f"reachable at {sock_path}",
                "hint": None,
            }
        except OSError as exc:
            checks["gateway_socket"] = {
                "ok": False,
                "path": str(sock_path),
                "detail": f"socket connect failed: {exc}",
                "hint": sock_hint,
            }
        finally:
            probe.close()

    # 2. ~/.config/hackbot/env keys
    env_path = Path.home() / ".config" / "hackbot" / "env"
    if not env_path.is_file():
        checks["operator_env"] = {
            "ok": False,
            "path": str(env_path),
            "keys": [],
            "ignored_keys": [],
            "detail": f"env file not found at {env_path}",
            "hint": f"Create {env_path} with HACKBOT_*, HB_*, or ZERON_* settings (e.g. HB_SOCKET=/run/hackbot/hb.sock).",
        }
    else:
        loaded_keys: list[str] = []
        ignored_keys: list[str] = []
        for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            key, eq, _val = line.partition("=")
            key = key.strip()
            if eq and key.startswith(_OPERATOR_ENV_PREFIXES):
                loaded_keys.append(key)
            else:
                ignored_keys.append(key or line)
        if ignored_keys:
            checks["operator_env"] = {
                "ok": False,
                "path": str(env_path),
                "keys": loaded_keys,
                "ignored_keys": ignored_keys,
                "detail": f"unrecognized entries in {env_path}: {', '.join(ignored_keys)}",
                "hint": f"Only HACKBOT_*, HB_*, and ZERON_* KEY=VALUE lines are loaded from {env_path}.",
            }
        else:
            checks["operator_env"] = {
                "ok": True,
                "path": str(env_path),
                "keys": loaded_keys,
                "ignored_keys": [],
                "detail": f"loaded {len(loaded_keys)} key(s) from {env_path}",
                "hint": None,
            }

    # 3. Required Python runtime imports
    installed_mods: list[str] = []
    missing_mods: list[str] = []
    for mod in _DOCTOR_PYTHON_IMPORTS:
        if importlib.util.find_spec(mod) is not None:
            installed_mods.append(mod)
        else:
            missing_mods.append(mod)
    checks["python_imports"] = {
        "ok": not missing_mods,
        "installed": installed_mods,
        "missing": missing_mods,
        "detail": (
            f"all {len(installed_mods)} required Python packages importable"
            if not missing_mods
            else f"missing Python packages: {', '.join(missing_mods)}"
        ),
        "hint": (
            None
            if not missing_mods
            else "Install missing runtime dependencies with 'pip install -e .' (or 'uv pip install -e .') in the hackbot virtualenv."
        ),
    }

    # 4. External host tools
    tool_specs = {
        "bwrap": config.bwrap_bin,
        "prlimit": config.prlimit_bin,
        "agent-browser": config.agent_browser_bin,
        "subfinder": config.subfinder_bin,
        "pd-httpx": config.pd_httpx_bin,
        "katana": config.katana_bin,
        "gau": config.gau_bin,
        "interactsh": config.interactsh_bin,
        "jsluice": config.jsluice_bin,
        "wakaru": config.wakaru_bin,
        "ast-grep": config.ast_grep_bin,
        "semgrep": config.semgrep_bin,
        "slither": config.slither_bin,
    }
    found_tools: list[str] = []
    missing_tools: list[str] = []
    for name, bin_spec in tool_specs.items():
        if _check_executable(bin_spec):
            found_tools.append(name)
        else:
            missing_tools.append(name)
    checks["external_tools"] = {
        "ok": not missing_tools,
        "found": found_tools,
        "missing": missing_tools,
        "detail": (
            f"all {len(found_tools)} external tools available"
            if not missing_tools
            else f"missing external tools: {', '.join(missing_tools)}"
        ),
        "hint": (
            None
            if not missing_tools
            else "Run deploy/arch/install-arch.sh (or set HACKBOT_*_BIN / AGENT_BROWSER_BIN) to install missing host tools."
        ),
    }

    # 5. Zeron IPC token path
    token_path = config.ipc_token_path
    token_ok = False
    token_detail = f"IPC token not found at {token_path}"
    if token_path.is_file():
        try:
            token_text = token_path.read_text(encoding="utf-8", errors="replace").strip()
            if token_text:
                token_ok = True
                token_detail = f"IPC token present at {token_path}"
            else:
                token_detail = f"IPC token file is empty at {token_path}"
        except OSError as exc:
            token_detail = f"IPC token unreadable at {token_path}: {exc}"
    checks["zeron_ipc_token"] = {
        "ok": token_ok,
        "path": str(token_path),
        "detail": token_detail,
        "hint": (
            None
            if token_ok
            else f"Start Zeron daemon-v2 or set ZERON_IPC_TOKEN_PATH / ZERON_DATA_DIR (expected token at {token_path})."
        ),
    }

    # 6. Registered Droid web skill symlinks (`~/.factory/skills/<name>/SKILL.md`)
    from hackbot.runtime.prompts import WEB_SKILLS

    skills_dir = Path.home() / ".factory" / "skills"
    expected_skills = sorted({s for skills in WEB_SKILLS.values() for s in skills})
    present_skills = [s for s in expected_skills if (skills_dir / s / "SKILL.md").is_file()]
    missing_skills = [s for s in expected_skills if s not in present_skills]
    checks["web_skills"] = {
        "ok": not missing_skills,
        "path": str(skills_dir),
        "present": present_skills,
        "missing": missing_skills,
        "detail": (
            f"all {len(present_skills)} registered web skills installed in {skills_dir}"
            if not missing_skills
            else f"missing registered web skills in {skills_dir}: {', '.join(missing_skills)}"
        ),
        "hint": (
            None
            if not missing_skills
            else (
                "Symlink missing skills: "
                + " && ".join(
                    f"ln -sfn {config.repo_root / 'skills' / s} {skills_dir / s}" for s in missing_skills
                )
            )
        ),
    }

    hints: list[str] = []
    for name, check in checks.items():
        if not check["ok"]:
            hint_text = str(check.get("hint") or check.get("detail") or "")
            if hint_text:
                hints.append(hint_text)
            sys.stderr.write(f"[hb doctor] {name}: {check['detail']} — {hint_text}\n")

    return {
        "ok": all(c["ok"] for c in checks.values()),
        "checks": checks,
        "hints": hints,
    }


def _load_operator_env() -> None:
    """``~/.config/hackbot/env`` for the operator's own hb, as the services read it. Never in an agent's sandbox."""
    path = Path.home() / ".config" / "hackbot" / "env"
    if os.environ.get("HB_CAP_TOKEN") or not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, eq, value = line.partition("=")
        key = key.strip()
        if eq and key.startswith(_OPERATOR_ENV_PREFIXES):
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]  # as systemd's EnvironmentFile reads it
            os.environ.setdefault(key, value)


def main(argv: Sequence[str] | None = None) -> int:
    _load_operator_env()
    parser = build_parser()
    args = parser.parse_args(argv)
    cl = HbClient(socket_path=args.socket)
    if not cl.cap_token and args.cmd in AGENT_COMMANDS and not (args.cmd == "scope" and getattr(args, "scope_sub", None) == "test"):
        # An agent on the host (agent 4 by default) has no HB_CAP_TOKEN: its token is in `.hb-token` above its work folder.
        from hackbot.gateway import airgap

        found = airgap.find_token_file(Path.cwd())
        if found is not None:
            cl.cap_token = found.read_text(encoding="utf-8").strip()
            if cl.cap_token and not os.environ.get("HB_CONNECT_RETRY_S", "").strip():
                cl.connect_retry_s = 30.0
    try:
        if args.cmd == "build":
            return _build(args, cl, cl.config)
        if args.cmd == "compact-brief":
            brief = _compact_brief(args, cl.config, cl)
            if brief:
                sys.stdout.write(brief + ("\n" if not brief.endswith("\n") else ""))
            return 0
        if args.cmd == "coverage-hook":
            decision = _coverage_hook(args, cl.config, cl)
            if decision is not None:
                from hackbot.core.transport import scrub_proxy_credentials_in_data

                sys.stdout.write(json.dumps(scrub_proxy_credentials_in_data(decision)) + "\n")
            return 0
        from hackbot.core.transport import scrub_proxy_credentials_in_data

        res = scrub_proxy_credentials_in_data(dispatch(args, cl))
        if isinstance(res, dict) and set(res.keys()) == {"_raw_stdout"}:
            raw_text = str(res["_raw_stdout"])
            sys.stdout.write(raw_text + ("\n" if raw_text and not raw_text.endswith("\n") else ""))
            return 0
        if args.cmd == "report" and getattr(args, "sub", None) == "export" and (not getattr(args, "output", None) or args.output == "-"):
            content = str(res.get("content", "")) if isinstance(res, dict) else ""
            sys.stdout.write(content)
            return 0 if (not isinstance(res, dict) or res.get("ok", True) is not False) else 1
        out_json = json.dumps(res, ensure_ascii=True) if args.cmd == "crawl" else safe_json_dumps(res)
        sys.stdout.write(out_json + "\n")
        return 0 if (not isinstance(res, dict) or res.get("ok", True) is not False) else 1
    except HbError as exc:
        from hackbot.core.transport import scrub_proxy_credentials_in_data, scrub_proxy_credentials_in_text

        if isinstance(exc.payload, dict) and exc.payload.get("hint"):
            sys.stderr.write(f"[hb] hint: {scrub_proxy_credentials_in_text(str(exc.payload['hint']))}\n")
        err_obj = scrub_proxy_credentials_in_data(
            {"ok": False, "error": exc.message, **({"details": exc.payload} if exc.payload else {})}
        )
        sys.stdout.write(safe_json_dumps(err_obj) + "\n")
        return 1
    except Exception as exc:  # pragma: no cover - defensive CLI JSON guarantee
        from hackbot.core.transport import scrub_proxy_credentials_in_text

        sys.stdout.write(safe_json_dumps({"ok": False, "error": scrub_proxy_credentials_in_text(str(exc))}) + "\n")
        return 1


def entrypoint(argv: Sequence[str] | None = None) -> None:
    """Zipapp/console entrypoint that propagates `main()`'s integer exit code via `SystemExit`."""
    raise SystemExit(main(argv))


if __name__ == "__main__":
    entrypoint()
