"""Hackbot's ``hb`` CLI (pure JSON, except ``hb build``, which streams its command's output).

Agents inside ``bwrap`` hold only ``HB_SOCKET`` (``/run/hackbot/hb.sock``), ``HB_CAP_TOKEN`` and Daemon's
``HB_SESSION_ID``/``HB_SESSION_TITLE``, and talk newline-delimited JSON to the host gateway. Agent 3 runs outside a
sandbox: its ``hb build`` reads ``.hb-token`` and wraps itself in the role's sandbox (spec §3.7). The host runs
``hb daemon``, ``hb orchestrator``, ``hb hq`` and the scout lead's stop hook ``hb coverage-hook``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Sequence

from hackbot.config import SEMGREP_RULESETS, HackbotConfig, get_config
from hackbot.models import FACT_KINDS
from hackbot.util import safe_json_dumps


# `hb ask` waits up to 10 minutes for the scout; `hb build` may wait 30 for memory (spec §3.7, §3.8).
OP_TIMEOUT_S = {"ask": 660.0, "build_acquire": 1800.0 + 300.0, "build_release": 120.0}
# What agents 2, 3 and 4 run through the gateway (`hb build` finds `.hb-token` itself, to wrap itself first).
AGENT_COMMANDS = frozenset({"candidate", "verdict", "prior", "ask", "scope", "fact", "static"})
BUILD_OUTPUT_CAP = 256 * 1024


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
        sock_env = os.environ.get("HB_SOCKET") or os.environ.get("HACKBOT_SOCK")
        self.socket_path = Path(socket_path) if socket_path else Path(sock_env or self.config.gateway_socket_path)
        self.cap_token = cap_token if cap_token is not None else os.environ.get("HB_CAP_TOKEN")
        self.timeout_s = timeout_s

    def _timeout_for(self, op: str) -> float:
        """Static/recon jobs may queue behind another job and then run up to their own limit."""
        if op in OP_TIMEOUT_S:
            return max(self.timeout_s, OP_TIMEOUT_S[op])
        if op == "static":
            return max(self.timeout_s, self.config.static_queue_timeout_seconds + self.config.static_timeout_seconds + 60.0)
        if op == "recon":
            return max(self.timeout_s, 2 * self.config.recon_timeout_seconds + 60.0)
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
        """One socket for several calls: `hb build`'s acquire and release must share it (the gateway records a build
        whose connection closes first as killed)."""
        if not hasattr(socket, "AF_UNIX"):
            raise HbError("AF_UNIX sockets require Linux/POSIX runtime")
        if not self.socket_path.exists():
            raise HbError(f"gateway socket not found at {self.socket_path}")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(30.0)
            sock.connect(str(self.socket_path))
        except OSError as exc:
            sock.close()
            raise HbError(f"gateway socket error: {exc}") from exc
        return HbConnection(self, sock)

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


# ---------------------------------------------------------------------------- import helpers
def _default_client() -> HbClient:
    return HbClient()


def status() -> dict[str, Any]:
    return _default_client().call("status")


def fetch(
    url: str,
    *,
    method: str = "GET",
    actor: str = "user_a",
    headers: dict[str, str] | None = None,
    body: str | None = None,
) -> dict[str, Any]:
    return _default_client().call("fetch", url=url, method=method, actor=actor, headers=headers, body=body)


def replay(
    flow_id: str,
    *,
    url: str | None = None,
    method: str | None = None,
    actor: str | None = None,
    body: str | None = None,
    mutations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return _default_client().call(
        "replay", flow_id=flow_id, url=url, method=method, actor=actor, body=body, mutations=mutations
    )


def sweep(
    url: str,
    *,
    mode: str = "id_swap",
    method: str = "GET",
    actor_owner: str = "user_a",
    actor_probe: str = "user_b",
) -> dict[str, Any]:
    return _default_client().call(
        "sweep", url=url, mode=mode, method=method, actor_owner=actor_owner, actor_probe=actor_probe
    )


def browse(
    action: str,
    *,
    actor: str = "user_a",
    args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return _default_client().call("browse", action=action, actor=actor, args=args or {})


def obs_list(*, limit: int = 50) -> dict[str, Any]:
    return _default_client().call("obs", action="list", limit=limit)


def obs_get(flow_id: str) -> dict[str, Any]:
    return _default_client().call("obs", action="get", flow_id=flow_id)


def fact_brief() -> dict[str, Any]:
    return _default_client().call("fact", action="brief")


def fact_add(
    fact_kind: str,
    summary: str,
    *,
    commit_sha: str | None = None,
    proof_flow_id: str | None = None,
) -> dict[str, Any]:
    return _default_client().call(
        "fact", action="add", fact_kind=fact_kind, summary=summary, commit_sha=commit_sha, proof_flow_id=proof_flow_id
    )


def fact_list(query: str = "*") -> dict[str, Any]:
    return _default_client().call("fact", action="list", query=query)


def obj_list(*, actor: str | None = None) -> dict[str, Any]:
    return _default_client().call("obj", action="list", actor=actor)


def obj_add(
    entity_type: str,
    field_name: str,
    value: str,
    *,
    actor: str = "user_a",
    parent_org_id: str | None = None,
    signup_email: str | None = None,
    researcher_handle: str | None = None,
) -> dict[str, Any]:
    return _default_client().call(
        "obj",
        action="add",
        entity_type=entity_type,
        field_name=field_name,
        value=value,
        actor=actor,
        parent_org_id=parent_org_id,
        signup_email=signup_email,
        researcher_handle=researcher_handle,
    )


def static_semgrep(subpath: str, *, ruleset: str = "default") -> dict[str, Any]:
    return _default_client().call("static", tool="semgrep", subpath=subpath, ruleset=ruleset)


def static_slither(subpath: str) -> dict[str, Any]:
    return _default_client().call("static", tool="slither", subpath=subpath)


def recon_subdomains(domain: str) -> dict[str, Any]:
    return _default_client().call("recon", action="subdomains", domain=domain)


def recon_probe(targets: list[str]) -> dict[str, Any]:
    return _default_client().call("recon", action="probe", targets=list(targets))


def recon_crawl(url: str, *, depth: int = 2) -> dict[str, Any]:
    return _default_client().call("recon", action="crawl", url=url, depth=depth)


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
    from hackbot.store import HuntStore

    counters = _gateway_counters(client)
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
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
            "reports": [{k: r[k] for k in ("report_id", "cand_id", "title", "neon_verdict", "operator_status")} for r in store.list_reports()],
            "bootstrap_vdps_cleared": store.count_triaged_bootstrap_vdps(),
        }
    finally:
        store.close()


def _host_hq(args: argparse.Namespace, cfg: HackbotConfig, client: HbClient) -> dict[str, Any]:
    """Hackbot HQ's readings and the person's actions. Host only: refused to anything holding a worker token."""
    if client.cap_token:
        raise HbError("hb hq is the operator's: not available to agents")
    from hackbot import hq
    from hackbot.store import HuntStore

    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        what = args.sub
        if what == "show":
            counters = _gateway_counters(client)
            return hq.snapshot(store, cfg, frozen=counters.get("frozen_hosts"), gateway=bool(counters))
        if what == "target":
            return hq.target_detail(store, args.id)
        if what == "finding":
            return hq.finding_detail(store, args.id, cfg)
        if what == "log":
            return {"ok": True, "events": hq.activity(store, cfg, limit=200), "file": str(cfg.events_log_path)}
        if what == "retry":
            return hq.retry(cfg)
        if what in ("pause", "resume"):
            return hq.set_paused(cfg, what == "pause")
        if what in ("hunt", "rest"):
            return hq.set_hunting(store, cfg, args.id, what == "hunt")
        if what == "limit":
            return hq.set_limit(cfg, args.n)
        if what == "autosubmit":
            return hq.set_auto_submit(store, cfg, args.to == "on")
        if what == "note":
            return hq.add_note(store, args.id, args.text)
        if what == "forget":
            return hq.forget(store, args.id)
        if what in ("approve", "hold", "dismiss", "submitted"):
            return hq.decide(store, cfg, args.id, what, getattr(args, "reason", None), getattr(args, "url", None))
        if what == "open":
            return hq.open_path(store, cfg, args.id)
        if what == "start":
            return hq.start_loop()
        if what == "add":
            return hq.add_target(store, cfg, Path(args.repo), args.name or "")
        raise HbError(f"unknown: {what}")
    except (KeyError, ValueError) as exc:
        raise HbError(str(exc.args[0]) if exc.args else str(exc)) from exc
    finally:
        store.close()


def _coverage_hook(args: argparse.Namespace, cfg: HackbotConfig, client: HbClient) -> dict[str, Any] | None:
    """The scout lead's Droid `Stop` hook, run by Daemon on the host (spec §3.5). Reads the hook's JSON on stdin;
    returns `{"decision": "block", "reason": ...}` or None to let the turn end. Never raises: a broken check must
    not keep the lead from stopping."""
    if client.cap_token:
        raise HbError("hb coverage-hook runs on the host, not in a sandbox")
    from hackbot import coverage
    from hackbot.store import HuntStore
    from hackbot.util import parse_iso_ts, utc_now_iso

    try:
        hook = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        hook = {}
    lead_sid = str(hook.get("session_id") or "")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        t = store.get_target(args.target)
        if t is None or not lead_sid:
            return None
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
        decision, new = coverage.decide(
            {
                **state,
                "subagent_working": working,
                "answering_ask": store.answered_since(args.target, state.get("last_stop_at")),
                "unread": lambda: coverage.unread_list(
                    coverage.files_that_exist(source, shas), coverage.read_ranges(family), source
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
    """`hb build -- <command>` (spec §3.7). Returns the command's exit code; the command's output streams through."""
    from hackbot import airgap, buildrunner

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
        # An agent on the host: put this command in the role's sandbox and run hb build again inside it.
        token_file = airgap.find_token_file(Path(cwd))
        if token_file is None or os.environ.get("HB_BUILD_WRAPPED"):
            raise HbError("hb build runs in a Hackbot work folder (no HB_CAP_TOKEN, and no .hb-token above this folder)")
        token = token_file.read_text(encoding="utf-8").strip()
        outer = HbClient(socket_path=cfg.gateway_socket_path, cap_token=token, config=cfg)
        spec = outer.call("sandbox_spec")["hbSandbox"]
        inner = airgap.bwrap_argv(spec, cwd, ["hb", "build", "--", *argv], token)
        return subprocess.call(inner, env={**os.environ, "HB_BUILD_WRAPPED": "1"})
    with cl.connect() as conn:
        got = conn.call("build_acquire", argv=argv, cwd=cwd)
        if got.get("waited_s"):
            sys.stderr.write(f"hb build: waited {got['waited_s']} s for memory\n")
        res = buildrunner.run_guest_command(argv, cwd, BUILD_OUTPUT_CAP)
        done = conn.call(
            "build_release", exit_code=res.exit_code, stdout=res.stdout, stderr=res.stderr, truncated=res.truncated
        )
    sys.stderr.write(f"hb build: exit {res.exit_code}; {done.get('message', '')}\n")
    return res.exit_code


def _abs(path: str | None) -> str | None:
    """Paths go to the gateway absolute: it doesn't share the caller's working folder."""
    return str(Path(path).absolute()) if path else None


def _cap_builds_slice(store: Any) -> None:
    """The safety net (spec §3.7): a command run without `hb build` still can't take the machine's last memory."""
    from hackbot import buildrunner

    net = buildrunner.slice_safety_net()
    try:
        proc = subprocess.run(net.systemctl_argv, capture_output=True, text=True, timeout=15, check=False)
        error = proc.stderr.strip() if proc.returncode else ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        error = str(exc)
    store.append_event("builds_slice_capped" if not error else "builds_slice_cap_failed",
                       {"slice": net.slice_name, "memory_max": net.memory_max_bytes, **({"error": error[-500:]} if error else {})})


def _run_daemon(socket_path: str | None, allow_local_scope: bool, cfg: HackbotConfig) -> dict[str, Any]:
    from hackbot.gateway import GatewayHandler, GatewayServer
    from hackbot.store import HuntStore

    if os.name != "posix":
        raise HbError("hb daemon requires Arch/Linux POSIX runtime for AF_UNIX socket")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    _cap_builds_slice(store)
    handler = GatewayHandler(store, config=cfg, allow_local_fixture_scope=allow_local_scope)
    server = GatewayServer(handler, socket_path=Path(socket_path) if socket_path else None)
    try:
        asyncio.run(server.serve_forever())
    except KeyboardInterrupt:
        pass
    finally:
        store.close()
    return {"ok": True, "stopped": True}


def _run_orchestrator(args: argparse.Namespace, cfg: HackbotConfig) -> dict[str, Any]:
    from hackbot.ipc import DaemonIpcClient
    from hackbot.orchestrator import Orchestrator
    from hackbot.store import HuntStore

    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    targets = [t for t in args.target if store.get_target(t)]
    if unknown := sorted(set(args.target) - set(targets)):
        store.close()
        raise HbError(f"unknown target(s): {unknown}")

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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hb", description="Hackbot gateway CLI (pure JSON)")
    p.add_argument("--socket", default=None, help="Override HB_SOCKET Unix path")
    sub = p.add_subparsers(dest="cmd", required=True)

    # daemon & status
    dm = sub.add_parser("daemon", help="Start host Capability Gateway daemon")
    dm.add_argument("--allow-local-scope", action="store_true")

    orc = sub.add_parser("orchestrator", help="Run hunts on named source targets")
    orc.add_argument("--target", action="append", default=[], help="Target id to hunt (repeatable); none only verifies and reviews")
    orc.add_argument("--hq", action="store_true", help="Follow Hackbot HQ: its targets, its limit, its Pause")
    orc.add_argument("--max-parallel", type=int, default=1)
    orc.add_argument("--interval", type=float, default=10.0)
    orc.add_argument("--once", action="store_true", help="One pass, then exit")

    hqp = sub.add_parser("hq", help="Hackbot HQ: what it shows, and the operator's actions (host only)")
    hq_sub = hqp.add_subparsers(dest="sub", required=True)
    for name in ("show", "log", "pause", "resume", "start", "retry"):
        hq_sub.add_parser(name)
    for name in ("target", "hunt", "rest", "forget", "open"):
        hq_sub.add_parser(name).add_argument("id")
    hq_sub.add_parser("finding", help="A candidate: its verdicts and report").add_argument("id", type=int)
    for name in ("approve", "hold"):
        hq_sub.add_parser(name, help=f"{name.title()} a candidate's report").add_argument("id", type=int)
    q = hq_sub.add_parser("note")
    q.add_argument("id")
    q.add_argument("text")
    dm_hq = hq_sub.add_parser("dismiss", help="Not a bug")
    dm_hq.add_argument("id", type=int)
    dm_hq.add_argument("--reason", default=None)
    sb_hq = hq_sub.add_parser("submitted", help="You filed the report yourself")
    sb_hq.add_argument("id", type=int)
    sb_hq.add_argument("--url", required=True)
    hq_sub.add_parser("limit").add_argument("n", type=int)
    hq_sub.add_parser("autosubmit", help="File what agent 4 approves after ten minutes without a word from you").add_argument("to", choices=("on", "off"))
    ad = hq_sub.add_parser("add")
    ad.add_argument("repo")
    ad.add_argument("--name", default=None)

    st = sub.add_parser("status", help="Query gateway/hunt status JSON")
    st.add_argument("--json", action="store_true", help="Explicit JSON flag for Zeron plugin callers")

    # fetch
    ft = sub.add_parser("fetch", help="Scoped HTTP fetch through gateway")
    ft.add_argument("url")
    ft.add_argument("-X", "--method", default="GET")
    ft.add_argument("--actor", default="user_a")
    ft.add_argument("-H", "--header", action="append", default=[])
    ft.add_argument("--body", default=None)
    ft.add_argument("--no-follow", action="store_true", help="Return 3xx responses instead of following in-scope redirects")

    # replay
    rp = sub.add_parser("replay", help="Replay observation or run mutation batch")
    rp.add_argument("flow_id")
    rp.add_argument("--url", default=None)
    rp.add_argument("-X", "--method", default=None)
    rp.add_argument("--actor", default=None)
    rp.add_argument("--body", default=None)
    rp.add_argument("--mutations-json", default=None)
    rp.add_argument("--set", action="append", default=[], help="Mutation key=value override")

    # sweep
    sw = sub.add_parser("sweep", help="Multi-actor parameter sweep")
    sw.add_argument("url")
    sw.add_argument("--mode", default="id_swap", choices=["id_swap", "matrix"])
    sw.add_argument("-X", "--method", default="GET")
    sw.add_argument("--actor-owner", default="user_a")
    sw.add_argument("--actor-probe", default="user_b")

    # browse
    br = sub.add_parser("browse", help="Host Browser A CDP broker command")
    br.add_argument("first", help="action, or actor when action follows")
    br.add_argument("second", nargs="?", default=None, help="optional action when actor is positional")
    br.add_argument("--actor", default=None)
    br.add_argument("--url", default=None)
    br.add_argument("--selector", default=None)
    br.add_argument("--args-json", default=None)

    # obs
    ob = sub.add_parser("obs", help="List or inspect captured observations")
    ob_sub = ob.add_subparsers(dest="sub", required=True)
    ob_l = ob_sub.add_parser("list")
    ob_l.add_argument("--limit", type=int, default=50)
    ob_g = ob_sub.add_parser("get")
    ob_g.add_argument("flow_id")

    # fact
    fc = sub.add_parser("fact", help="Read Target Brief, search, or record durable facts")
    fc_sub = fc.add_subparsers(dest="sub", required=True)
    fc_sub.add_parser("brief")
    fc_a = fc_sub.add_parser("add")
    fc_a.add_argument("fact_kind", choices=FACT_KINDS, help="one of: " + ", ".join(FACT_KINDS))
    fc_a.add_argument("summary")
    fc_a.add_argument("--commit", default=None)
    fc_a.add_argument("--flow", default=None)
    fc_l = fc_sub.add_parser("list")
    fc_l.add_argument("query", nargs="?", default="*")

    # obj
    oj = sub.add_parser("obj", help="Actor-owned object registry")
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

    # candidates (scouts add; everyone reads)
    ca = sub.add_parser("candidate", help="Add, list or show candidates")
    ca_sub = ca.add_subparsers(dest="sub", required=True)
    ca_a = ca_sub.add_parser("add")
    ca_a.add_argument("--title", required=True)
    ca_a.add_argument("--at", action="append", required=True, help="repo/path:line[-line] (repeatable)")
    ca_a.add_argument("--version", required=True, help="commit, tag or pinned version")
    ca_a.add_argument("--story", required=True, help="who the attacker is, what they control, what breaks")
    ca_a.add_argument("--checked", default=None, help="what you already checked")
    ca_a.add_argument("--chain-of", default=None, help="candidate numbers this chains, e.g. 3,5")
    ca_a.add_argument("--new-evidence", default=None, help="what is new since an earlier verdict on this code")
    ca_l = ca_sub.add_parser("list")
    ca_l.add_argument("--mine", action="store_true")
    ca_l.add_argument("--status", default=None)
    ca_sub.add_parser("show").add_argument("cand_id", type=int)

    # verdicts (agents 2, 3 and 4 on the candidate they hold)
    vd = sub.add_parser("verdict", help="Record your verdict on the candidate you hold")
    vd.add_argument("cand_id", type=int)
    vd.add_argument("verdict", choices=("drop", "proved", "unproved"))
    vd.add_argument("--reason", required=True)
    vd.add_argument("--rule", default=None)
    vd.add_argument("--duplicate-of", type=int, default=None)
    vd.add_argument("--exploit", default=None)
    vd.add_argument("--control", default=None)
    vd.add_argument("--exploit-cwd", default=None)
    vd.add_argument("--control-cwd", default=None)
    vd.add_argument("--severity", default=None, choices=("low", "medium", "high", "critical"))
    vd.add_argument("--cvss", default=None)
    vd.add_argument("--cwe", default=None)
    vd.add_argument("--report", default=None, help="<shared folder>/report-<N>.md")
    vd.add_argument("--proof-author", default=None, choices=("prover", "checker", "tiebreaker"))
    vd.add_argument("--same-reason", default=None, choices=("yes", "no"), help="agent 3 dropping what agent 2 dropped: is your reason agent 2's?")
    vd.add_argument("--file", default=None, choices=("approve", "hold"), help="agent 4 proving it: may the report be filed?")
    vd.add_argument("--hold-reason", default=None, help="with --file hold: what the Operator should look at")
    vd.add_argument("--rubric", default=None, help="the program's own severity rule, when it doesn't rate by CVSS")

    # agents 3 and 4: their own reading first, then the earlier agents' work
    pr = sub.add_parser("prior", help="Record your own reading of the candidate you hold, then see the earlier agents' work")
    pr.add_argument("cand_id", type=int)
    pr.add_argument("--stance", required=True, choices=("real", "drop", "unsure"))
    pr.add_argument("--severity", required=True, choices=("none", "low", "medium", "high", "critical"))
    pr.add_argument("--view", required=True, help="what you found in the code: reachability, the shipped version, the impact")

    ak = sub.add_parser("ask", help="Ask the scout about a candidate (waits up to 10 minutes)")
    ak.add_argument("cand_id", type=int)
    ak.add_argument("question")
    an = sub.add_parser("answer", help="Answer an agent's question (scout lead)")
    an.add_argument("ask_id")
    an.add_argument("text")
    sub.add_parser("scope", help="The program's scope, policy and reporting bar")

    bd = sub.add_parser("build", help="Run a build or test command with memory admission: hb build -- <command>")
    bd.add_argument("command", nargs=argparse.REMAINDER)

    ch = sub.add_parser("coverage-hook", help="The scout lead's stop hook (host only; reads Droid's hook JSON on stdin)")
    ch.add_argument("--target", required=True)

    # static (host-run, sandboxed, serialized)
    sa = sub.add_parser("static", help="Run a host-sandboxed static analyzer over a workspace subpath")
    sa_sub = sa.add_subparsers(dest="sub", required=True)
    sa_sg = sa_sub.add_parser("semgrep", help="semgrep with an offline, allowlisted rule pack")
    sa_sg.add_argument("subpath", help="Path relative to the run workspace")
    sa_sg.add_argument("--ruleset", default="default", choices=sorted(SEMGREP_RULESETS))
    sa_sl = sa_sub.add_parser("slither", help="slither (foundry framework, FFI disabled, offline)")
    sa_sl.add_argument("subpath", help="Foundry project path relative to the run workspace")

    # recon (host-run, scope-checked, rate-capped)
    rc = sub.add_parser("recon", help="Scope-checked, rate-capped recon through the gateway")
    rc_sub = rc.add_subparsers(dest="sub", required=True)
    rc_sd = rc_sub.add_parser("subdomains", help="Passive subdomain discovery (subfinder)")
    rc_sd.add_argument("domain")
    rc_pr = rc_sub.add_parser("probe", help="HTTP liveness probe (pd-httpx)")
    rc_pr.add_argument("targets", nargs="+", help="Hosts or http(s) URLs")
    rc_cr = rc_sub.add_parser("crawl", help="Standard-mode crawl of one URL (katana)")
    rc_cr.add_argument("url")
    rc_cr.add_argument("--depth", type=int, default=2, choices=range(1, 4), metavar="{1,2,3}")

    return p


def dispatch(args: argparse.Namespace, cl: HbClient, cfg: HackbotConfig | None = None) -> dict[str, Any]:
    config = cfg or get_config()
    cmd = args.cmd
    if cmd == "daemon":
        return _run_daemon(args.socket, args.allow_local_scope, config)
    if cmd == "hq":
        return _host_hq(args, config, cl)
    if cmd == "orchestrator":
        return _run_orchestrator(args, config)
    if cmd == "status":
        return _host_status(config, cl)
    if cmd == "fetch":
        return cl.call(
            "fetch",
            url=args.url,
            method=args.method,
            actor=args.actor,
            headers=_parse_headers(args.header) or None,
            body=args.body,
            follow_redirects=False if args.no_follow else None,
        )
    if cmd == "replay":
        muts = json.loads(args.mutations_json) if args.mutations_json else None
        if args.set:
            set_dict: dict[str, Any] = {}
            for item in args.set:
                if "=" not in item:
                    raise HbError(f"invalid --set {item!r}; expected key=value")
                k, v = item.split("=", 1)
                set_dict[k.strip()] = v
            if muts is None:
                muts = [set_dict]
            elif isinstance(muts, list):
                muts = [*muts, set_dict]
        return cl.call(
            "replay", flow_id=args.flow_id, url=args.url, method=args.method, actor=args.actor, body=args.body, mutations=muts
        )
    if cmd == "sweep":
        return cl.call(
            "sweep", url=args.url, mode=args.mode, method=args.method, actor_owner=args.actor_owner, actor_probe=args.actor_probe
        )
    if cmd == "browse":
        if args.second is not None:
            actor_val = args.actor or args.first
            action_val = args.second
        else:
            actor_val = args.actor or "user_a"
            action_val = args.first
        bargs = json.loads(args.args_json) if args.args_json else {}
        if args.url:
            bargs["url"] = args.url
        if args.selector:
            bargs["selector"] = args.selector
        return cl.call("browse", action=action_val, actor=actor_val, args=bargs)
    if cmd == "obs":
        if args.sub == "get":
            return cl.call("obs", action="get", flow_id=args.flow_id)
        return cl.call("obs", action="list", limit=args.limit)
    if cmd == "fact":
        if args.sub == "brief":
            return cl.call("fact", action="brief")
        if args.sub == "add":
            return cl.call(
                "fact", action="add", fact_kind=args.fact_kind, summary=args.summary, commit_sha=args.commit, proof_flow_id=args.flow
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
                title=args.title,
                locations=args.at,
                version=args.version,
                story=args.story,
                checked=args.checked,
                chain_of=chain,
                new_evidence=args.new_evidence,
            )
        if args.sub == "show":
            return cl.call("candidate", action="show", cand_id=args.cand_id)
        return cl.call("candidate", action="list", mine=args.mine or None, status=args.status)
    if cmd == "verdict":
        return cl.call(
            "verdict",
            cand_id=args.cand_id,
            verdict=args.verdict,
            reason=args.reason,
            rule=args.rule,
            duplicate_of=args.duplicate_of,
            exploit=args.exploit,
            control=args.control,
            exploit_cwd=_abs(args.exploit_cwd),
            control_cwd=_abs(args.control_cwd),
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
    if cmd == "ask":
        return cl.call("ask", cand_id=args.cand_id, question=args.question)
    if cmd == "answer":
        return cl.call("answer", ask_id=args.ask_id, answer=args.text)
    if cmd == "scope":
        return cl.call("scope")
    if cmd == "static":
        if args.sub == "semgrep":
            return cl.call("static", tool="semgrep", subpath=args.subpath, ruleset=args.ruleset)
        return cl.call("static", tool="slither", subpath=args.subpath)
    if cmd == "recon":
        if args.sub == "subdomains":
            return cl.call("recon", action="subdomains", domain=args.domain)
        if args.sub == "probe":
            if len(args.targets) > config.recon_max_probe_targets:
                raise HbError(f"at most {config.recon_max_probe_targets} probe targets per call")
            return cl.call("recon", action="probe", targets=list(args.targets))
        return cl.call("recon", action="crawl", url=args.url, depth=args.depth)
    raise HbError(f"unsupported command {cmd!r}")


def _load_operator_env() -> None:
    """``~/.config/hackbot/env`` for the operator's own hb, as the services read it. Never in an agent's sandbox."""
    path = Path.home() / ".config" / "hackbot" / "env"
    if os.environ.get("HB_CAP_TOKEN") or not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        key, eq, value = line.strip().partition("=")
        if eq and key.startswith("HACKBOT_"):
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]  # as systemd's EnvironmentFile reads it
            os.environ.setdefault(key, value)


def main(argv: Sequence[str] | None = None) -> int:
    _load_operator_env()
    parser = build_parser()
    args = parser.parse_args(argv)
    cl = HbClient(socket_path=args.socket)
    if not cl.cap_token and args.cmd in AGENT_COMMANDS:
        # An agent on the host (agent 4 by default) has no HB_CAP_TOKEN: its token is in `.hb-token` above its work folder.
        from hackbot import airgap

        found = airgap.find_token_file(Path.cwd())
        if found is not None:
            cl.cap_token = found.read_text(encoding="utf-8").strip()
    try:
        if args.cmd == "build":
            return _build(args, cl, cl.config)
        if args.cmd == "coverage-hook":
            decision = _coverage_hook(args, cl.config, cl)
            if decision is not None:
                sys.stdout.write(json.dumps(decision) + "\n")
            return 0
        res = dispatch(args, cl)
        sys.stdout.write(safe_json_dumps(res) + "\n")
        return 0
    except HbError as exc:
        sys.stdout.write(safe_json_dumps({"ok": False, "error": exc.message, **({"details": exc.payload} if exc.payload else {})}) + "\n")
        return 1
    except Exception as exc:  # pragma: no cover - defensive CLI JSON guarantee
        sys.stdout.write(safe_json_dumps({"ok": False, "error": str(exc)}) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
