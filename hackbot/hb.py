"""Unprivileged Hackbot v6 client & pure-JSON ``hb`` CLI.

Workers inside ``bwrap`` hold ONLY ``HB_SOCKET`` (``/run/hackbot/hb.sock``) and
``HB_CAP_TOKEN`` and talk exclusively via newline-delimited JSON to the host
Capability Gateway. Host callers (such as the Zeron ``hackbot-hq`` plugin or
offline dry-run checks) also invoke ``hb status`` / ``hb slice run`` /
``hb claim approve|hold|dismiss``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import sys
from pathlib import Path
from typing import Any, Sequence

from hackbot.config import SEMGREP_RULESETS, HackbotConfig, get_config
from hackbot.models import FACT_KINDS
from hackbot.util import safe_json_dumps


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
        if op == "static":
            return max(self.timeout_s, self.config.static_queue_timeout_seconds + self.config.static_timeout_seconds + 60.0)
        if op == "recon":
            return max(self.timeout_s, 2 * self.config.recon_timeout_seconds + 60.0)
        return self.timeout_s

    def call(self, op: str, **params: Any) -> dict[str, Any]:
        req: dict[str, Any] = {"op": op}
        if self.cap_token:
            req["token"] = self.cap_token
        for k, v in params.items():
            if v is not None:
                req[k] = v

        if not hasattr(socket, "AF_UNIX"):
            raise HbError("AF_UNIX sockets require Linux/POSIX runtime")
        if not self.socket_path.exists():
            raise HbError(f"gateway socket not found at {self.socket_path}")

        raw_line = (json.dumps(req, ensure_ascii=True) + "\n").encode("utf-8")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self._timeout_for(op))
                sock.connect(str(self.socket_path))
                sock.sendall(raw_line)
                buf = bytearray()
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if b"\n" in chunk:
                        break
        except OSError as exc:
            raise HbError(f"gateway socket error: {exc}") from exc

        line = bytes(buf).decode("utf-8", errors="replace").splitlines()[0] if buf else ""
        if not line:
            raise HbError("empty response from gateway")
        try:
            resp = json.loads(line)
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


def slice_list() -> dict[str, Any]:
    return _default_client().call("slice", action="list")


def slice_show(hyp_id: str) -> dict[str, Any]:
    return _default_client().call("slice", action="show", hyp_id=hyp_id)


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


def attempt(hyp_id: str, probe: str) -> dict[str, Any]:
    return _default_client().call("attempt", hyp_id=hyp_id, probe=probe)


def fast_pass_done(hyp_id: str) -> dict[str, Any]:
    return _default_client().call("fast_pass_done", hyp_id=hyp_id)


def claim_submit(
    *,
    hyp_id: str,
    raw_bundle_dir: str,
    severity_est: str,
    cvss_vector: str,
    cwe: str,
    root_cause_hash: str,
    repro_cmd: str,
    neg_control_cmd: str,
    endpoint_or_symbol: str | None = None,
    precommitted_bar: str | None = None,
) -> dict[str, Any]:
    return _default_client().call(
        "claim",
        action="submit",
        hyp_id=hyp_id,
        raw_bundle_dir=raw_bundle_dir,
        severity_est=severity_est,
        cvss_vector=cvss_vector,
        cwe=cwe,
        root_cause_hash=root_cause_hash,
        repro_cmd=repro_cmd,
        neg_control_cmd=neg_control_cmd,
        endpoint_or_symbol=endpoint_or_symbol,
        precommitted_bar=precommitted_bar,
    )


def claim_get(claim_id: str) -> dict[str, Any]:
    return _default_client().call("claim", action="get", claim_id=claim_id)


def dead_end(hyp_id: str, *, reason: str = "exhausted") -> dict[str, Any]:
    return _default_client().call("dead_end", hyp_id=hyp_id, reason=reason)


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
    """The gateway's counters and, on the host, the hunt database's targets, runs and claims."""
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
            "deep_swarm_max": cfg.deep_swarm_max,
            "frozen_hosts": counters.get("frozen_hosts", {}),
            "targets": [dict(r) for r in store.list_targets()],
            "active_runs": [
                {k: r[k] for k in r.keys() if k != "cap_token_hash"} for r in store.list_runs() if r["status"] in ("queued", "running")
            ],
            "claims": [dict(r) for r in store.list_claims()],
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
            return hq.finding_detail(store, args.id)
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
        if what == "answer":
            return hq.answer(store, cfg, args.id, args.text)
        if what in ("approve", "hold", "dismiss"):
            return hq.decide(store, cfg, args.id, what, getattr(args, "reason", None))
        if what in ("restart", "skip"):
            return hq.stop_run(store, args.id, skip=what == "skip")
        if what == "open":
            return hq.open_path(store, cfg, args.id)
        if what == "start":
            return hq.start_loop()
        if what == "ask":
            return asyncio.run(hq.ask(store, cfg, args.id))
        if what == "add":
            return hq.add_target(store, cfg, Path(args.repo), args.name or "", whole=bool(getattr(args, "whole", False)))
        raise HbError(f"unknown: {what}")
    except (KeyError, ValueError) as exc:
        raise HbError(str(exc.args[0]) if exc.args else str(exc)) from exc
    finally:
        store.close()


def _host_slice_run(
    repo_root: Path,
    *,
    program_handle: str,
    target_id: str | None,
    surface_type: str,
    max_slices: int,
    dry_run: bool,
    cfg: HackbotConfig,
) -> dict[str, Any]:
    from hackbot.slicer import TargetSlicer
    from hackbot.store import HuntStore

    if not repo_root.exists():
        raise HbError(f"repo_root does not exist: {repo_root}")

    if dry_run or not target_id:
        mem_store = HuntStore(":memory:", config=cfg)
        try:
            slicer = TargetSlicer(mem_store, cfg)
            brief, slices = slicer.slice_repo(
                program_handle,
                repo_root.resolve(),
                surface_type=surface_type,
                max_slices=max_slices,
            )
            return {
                "ok": True,
                "dry_run": dry_run,
                "program_handle": brief.program_handle,
                "source_files_count": brief.source_files_count,
                "total_loc": brief.total_loc,
                "twin_sinks_count": brief.twin_sinks_count,
                "manifests": brief.manifests,
                "upstream_pins": brief.upstream_pins,
                "excluded_config_count": len(brief.excluded_config_files),
                "summary_lines": brief.summary_lines,
                "slice_count": len(slices),
                "slices": [s.to_dict() for s in slices],
            }
        finally:
            mem_store.close()

    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        slicer = TargetSlicer(store, cfg)
        brief, hyps = slicer.slice_and_queue(target_id, repo_root.resolve(), max_slices=max_slices)
        return {
            "ok": True,
            "dry_run": False,
            "target_id": target_id,
            "program_handle": brief.program_handle,
            "summary_lines": brief.summary_lines,
            "queued_hyp_ids": [h.hyp_id for h in hyps],
            "slice_count": len(hyps),
        }
    finally:
        store.close()


def _host_claim_decision(claim_id: str, action: str, reason: str | None, cfg: HackbotConfig) -> dict[str, Any]:
    from hackbot.gate import VerificationPipeline
    from hackbot.store import HuntStore

    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        pipe = VerificationPipeline(store, config=cfg)
        res = pipe.apply_human_decision(claim_id, action, reason=reason)
        return {"ok": True, **res}
    finally:
        store.close()


def _run_daemon(socket_path: str | None, allow_local_scope: bool, cfg: HackbotConfig) -> dict[str, Any]:
    from hackbot.gateway import GatewayHandler, GatewayServer
    from hackbot.store import HuntStore

    if os.name != "posix":
        raise HbError("hb daemon requires Arch/Linux POSIX runtime for AF_UNIX socket")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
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
    p = argparse.ArgumentParser(prog="hb", description="Hackbot v6 Final Gateway CLI (pure JSON)")
    p.add_argument("--socket", default=None, help="Override HB_SOCKET Unix path")
    sub = p.add_subparsers(dest="cmd", required=True)

    # daemon & status
    dm = sub.add_parser("daemon", help="Start host Capability Gateway daemon")
    dm.add_argument("--allow-local-scope", action="store_true")

    orc = sub.add_parser("orchestrator", help="Run hunts on named source targets; verify and review claims")
    orc.add_argument("--target", action="append", default=[], help="Target id to hunt (repeatable); none only verifies and reviews")
    orc.add_argument("--hq", action="store_true", help="Follow Hackbot HQ: its targets, its limit, its Pause")
    orc.add_argument("--max-parallel", type=int, default=1)
    orc.add_argument("--interval", type=float, default=10.0)
    orc.add_argument("--once", action="store_true", help="One pass, then exit")

    hqp = sub.add_parser("hq", help="Hackbot HQ: what it shows, and the operator's actions (host only)")
    hq_sub = hqp.add_subparsers(dest="sub", required=True)
    for name in ("show", "log", "pause", "resume", "start", "retry"):
        hq_sub.add_parser(name)
    for name in ("target", "finding", "hunt", "rest", "forget", "approve", "hold", "restart", "skip", "open", "ask"):
        hq_sub.add_parser(name).add_argument("id")
    for name in ("note", "answer"):
        q = hq_sub.add_parser(name)
        q.add_argument("id")
        q.add_argument("text")
    dm_hq = hq_sub.add_parser("dismiss")
    dm_hq.add_argument("id")
    dm_hq.add_argument("--reason", default=None)
    hq_sub.add_parser("limit").add_argument("n", type=int)
    hq_sub.add_parser("autosubmit", help="File what Neon approves after ten minutes without a word from you").add_argument("to", choices=("on", "off"))
    ad = hq_sub.add_parser("add")
    ad.add_argument("repo")
    ad.add_argument("--name", default=None)
    ad.add_argument("--whole", action="store_true", help="No slices: one hunter over the whole folder")

    st = sub.add_parser("status", help="Query gateway/hunt status JSON")
    st.add_argument("--json", action="store_true", help="Explicit JSON flag for Zeron plugin callers")

    # slice
    sl = sub.add_parser("slice", help="Inspect or run hb slice v2")
    sl_sub = sl.add_subparsers(dest="sub", required=True)
    sl_sub.add_parser("list")
    sl_show = sl_sub.add_parser("show")
    sl_show.add_argument("hyp_id")
    sl_run = sl_sub.add_parser("run")
    sl_run.add_argument("repo_root")
    sl_run.add_argument("--program", default="oss-target")
    sl_run.add_argument("--target-id", default=None)
    sl_run.add_argument("--surface", default="code", choices=["code", "web", "web3"])
    sl_run.add_argument("--max-slices", type=int, default=12)
    sl_run.add_argument("--dry-run", action="store_true")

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

    # attempt & fast-pass-done
    at = sub.add_parser("attempt", help="Record deduplication probe hash")
    at.add_argument("hyp_id")
    at.add_argument("probe", nargs="?", default=None)
    at.add_argument("--probe", dest="probe_opt", default=None)

    fp = sub.add_parser("fast-pass-done", help="Mark fast_pass complete without closing slice")
    fp.add_argument("hyp_id")

    # claim
    cl = sub.add_parser("claim", help="Submit or review claims")
    cl_sub = cl.add_subparsers(dest="sub", required=True)
    cl_s = cl_sub.add_parser("submit")
    cl_s.add_argument("--hyp", required=True)
    cl_s.add_argument("--bundle", required=True)
    cl_s.add_argument("--severity", required=True, choices=["low", "medium", "high", "critical"])
    cl_s.add_argument("--cvss", required=True)
    cl_s.add_argument("--cwe", required=True)
    cl_s.add_argument("--root-cause-hash", required=True)
    cl_s.add_argument("--repro", required=True)
    cl_s.add_argument("--neg-control", required=True)
    cl_s.add_argument("--endpoint", default=None)
    cl_s.add_argument("--bar", default=None)
    cl_s.add_argument("--title", default=None, help="What the bug does, as a short plain statement")
    cl_s.add_argument("--summary", default=None, help="One or two plain sentences: who can do what, and the harm")

    cl_g = cl_sub.add_parser("get")
    cl_g.add_argument("claim_id")

    for act in ("approve", "stage-draft", "hold", "dismiss"):
        ca = cl_sub.add_parser(act)
        ca.add_argument("claim_id")
        ca.add_argument("--reason", default=None)

    # dead-end
    de = sub.add_parser("dead-end", help="Mark slice dead_end (forbidden on fast_pass)")
    de.add_argument("hyp_id")
    de.add_argument("--reason", default="exhausted")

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
    if cmd == "slice":
        if args.sub == "run":
            return _host_slice_run(
                Path(args.repo_root),
                program_handle=args.program,
                target_id=args.target_id,
                surface_type=args.surface,
                max_slices=args.max_slices,
                dry_run=args.dry_run,
                cfg=config,
            )
        if args.sub == "show":
            return cl.call("slice", action="show", hyp_id=args.hyp_id)
        return cl.call("slice", action="list")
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
    if cmd == "attempt":
        probe_val = args.probe_opt if args.probe_opt is not None else args.probe
        if not probe_val:
            raise HbError("probe description is required (positional or --probe)")
        return cl.call("attempt", hyp_id=args.hyp_id, probe=probe_val)
    if cmd == "fast-pass-done":
        return cl.call("fast_pass_done", hyp_id=args.hyp_id)
    if cmd == "claim":
        if args.sub == "submit":
            return cl.call(
                "claim",
                action="submit",
                hyp_id=args.hyp,
                raw_bundle_dir=args.bundle,
                severity_est=args.severity,
                cvss_vector=args.cvss,
                cwe=args.cwe,
                root_cause_hash=args.root_cause_hash,
                repro_cmd=args.repro,
                neg_control_cmd=args.neg_control,
                endpoint_or_symbol=args.endpoint,
                precommitted_bar=args.bar,
                title=args.title,
                summary=args.summary,
            )
        if args.sub == "get":
            return cl.call("claim", action="get", claim_id=args.claim_id)
        if args.sub in ("approve", "stage-draft", "hold", "dismiss"):
            return _host_claim_decision(args.claim_id, args.sub.replace("-", "_"), args.reason, config)
    if cmd == "dead-end":
        return cl.call("dead_end", hyp_id=args.hyp_id, reason=args.reason)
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
    try:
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
