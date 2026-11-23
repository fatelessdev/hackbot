"""Importable Hackbot client + pure-JSON ``hb`` CLI.

Agent scripts::

    import hackbot.hb as hb
    r = hb.fetch("https://api.example.com/v1/me", target="tgt_...", actor="user_a")
    hb.fact_add("tgt_...", "authz", "orders API ignores org_id", flow=r["flow_id"])

Identity is taken from the environment:
    HACKBOT_SOCK            socket path (default /run/hackbot/hb.sock)
    HACKBOT_RUN_ID          worker run id (binds caller to that run's target)
    HACKBOT_OPERATOR_TOKEN  operator token (else read from <data_dir>/operator-token if readable)

CLI contract: every command writes exactly one JSON document to stdout and
never prompts. Errors -> ``{"ok": false, "error": {...}}`` with exit code 1.

Domain-module CLI hooks (lazy, optional):
    hackbot.intake.cli(argv, client)        -> JSON-serialisable
    hackbot.browse.cli(argv, client)        (+ optional otp_cli(argv, client))
    hackbot.gate.cli(argv, client)          (+ optional ask_neon_cli(argv, client))
"""

from __future__ import annotations

import argparse
import asyncio
import inspect
import itertools
import json
import os
import socket
import sys
from pathlib import Path
from typing import Any, NoReturn, Sequence

from .config import HackbotConfig, get_config

_ids = itertools.count(1)


class HbError(Exception):
    def __init__(self, message: str, code: int | None = None, kind: str = "error", data: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.kind = kind
        self.data = data or {}

    def to_dict(self) -> dict[str, Any]:
        return {"message": self.message, "code": self.code, "kind": self.kind, **({"data": self.data} if self.data else {})}


def _read_operator_token(config: HackbotConfig) -> str | None:
    env = os.environ.get("HACKBOT_OPERATOR_TOKEN")
    if env:
        return env.strip()
    p = Path(config.data_dir) / "operator-token"
    try:
        return p.read_text(encoding="utf-8").strip() or None
    except OSError:
        return None  # expected inside the Droid sandbox (denyRead)


class HbClient:
    """Synchronous newline-JSON-RPC client over the gateway Unix socket."""

    def __init__(
        self,
        socket_path: str | None = None,
        *,
        run_id: str | None = None,
        operator_token: str | None = None,
        timeout_s: float = 300.0,
        config: HackbotConfig | None = None,
    ) -> None:
        self.config = config or get_config()
        self.socket_path = socket_path or os.environ.get("HACKBOT_SOCK") or self.config.socket_path
        self.run_id = run_id if run_id is not None else os.environ.get("HACKBOT_RUN_ID")
        self.operator_token = operator_token if operator_token is not None else _read_operator_token(self.config)
        self.timeout_s = timeout_s

    # ------------------------------------------------------------------ transport
    def _auth(self) -> dict[str, Any]:
        auth: dict[str, Any] = {}
        if self.operator_token:
            auth["operator_token"] = self.operator_token
        if self.run_id:
            auth["run_id"] = self.run_id
        return auth

    def _envelope(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        clean = {k: v for k, v in params.items() if v is not None}
        return {"jsonrpc": "2.0", "id": next(_ids), "method": method, "params": clean, "auth": self._auth()}

    @staticmethod
    def _unwrap(resp: dict[str, Any]) -> Any:
        if "error" in resp and resp["error"]:
            e = resp["error"]
            data = dict(e.get("data") or {})
            kind = data.pop("kind", "error")
            raise HbError(e.get("message", "error"), e.get("code"), kind, data)
        return resp.get("result")

    def call(self, method: str, **params: Any) -> Any:
        if not hasattr(socket, "AF_UNIX"):
            raise HbError("Unix domain sockets unavailable on this platform; run hb on the Arch host", None, "not_supported")
        msg = self._envelope(method, params)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:  # type: ignore[attr-defined]
            s.settimeout(self.timeout_s)
            try:
                s.connect(self.socket_path)
            except (FileNotFoundError, ConnectionRefusedError, PermissionError) as exc:
                raise HbError(f"cannot connect to gateway at {self.socket_path}: {exc}", None, "gateway_unavailable") from exc
            s.sendall((json.dumps(msg, separators=(",", ":")) + "\n").encode())
            buf = bytearray()
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
        if not buf:
            raise HbError("gateway closed connection without a response", None, "gateway_unavailable")
        return self._unwrap(json.loads(buf.decode()))

    async def acall(self, method: str, **params: Any) -> Any:
        if not hasattr(asyncio, "open_unix_connection"):
            raise HbError("Unix domain sockets unavailable on this platform", None, "not_supported")
        reader, writer = await asyncio.open_unix_connection(self.socket_path, limit=16 * 1024 * 1024)  # type: ignore[attr-defined]
        try:
            writer.write((json.dumps(self._envelope(method, params), separators=(",", ":")) + "\n").encode())
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=self.timeout_s)
        finally:
            writer.close()
        return self._unwrap(json.loads(line.decode()))

    # ------------------------------------------------------------------ typed helpers
    def ping(self) -> Any:
        return self.call("ping")

    def status(self) -> Any:
        return self.call("status")

    def panic(self, reason: str | None = None) -> Any:
        return self.call("panic", reason=reason)

    def unpanic(self) -> Any:
        return self.call("unpanic")

    def fetch(
        self,
        url: str,
        target: str | None = None,
        *,
        method: str = "GET",
        actor: str | None = None,
        headers: dict[str, str] | None = None,
        data: str | None = None,
        json_body: Any = None,
        timeout_s: float | None = None,
        impersonate: str | None = None,
        preview: bool = True,
    ) -> Any:
        return self.call(
            "fetch", url=url, target_id=target, method=method, actor_profile=actor, headers=headers or {},
            data=data, json_body=json_body, timeout_s=timeout_s, impersonate=impersonate, preview=preview,
        )

    def scope_check(self, url: str, target: str | None = None, *, method: str = "GET", resolve: bool = True,
                    program: str | None = None, host_header: str | None = None) -> Any:
        return self.call("scope.check", url=url, target_id=target, program_id=program, method=method,
                         resolve=resolve, host_header=host_header)

    def scope_load(self, scope: dict[str, Any], program: str, *, platform: str | None = None, handle: str | None = None) -> Any:
        return self.call("scope.load", program_id=program, scope=scope, platform=platform, handle=handle)

    def scope_approve(self, program: str, *, scope_hash: str | None = None, approved_by: str | None = None) -> Any:
        return self.call("scope.approve", program_id=program, scope_hash=scope_hash, approved_by=approved_by)

    def session_list(self, target: str | None = None, reveal: bool = False) -> Any:
        return self.call("session.list", target_id=target, reveal=reveal)

    def session_get(self, actor: str, target: str | None = None, reveal: bool = False) -> Any:
        return self.call("session.get", target_id=target, actor_profile=actor, reveal=reveal)

    def session_set(self, actor: str, target: str | None = None, *, cookies: dict[str, str] | None = None,
                    headers: dict[str, str] | None = None, jwt_raw: str | None = None, expires_at: str | None = None,
                    merge: bool = True) -> Any:
        return self.call("session.set", target_id=target, actor_profile=actor, cookies=cookies, headers=headers,
                         jwt_raw=jwt_raw, expires_at=expires_at, merge=merge)

    def session_delete(self, actor: str, target: str | None = None) -> Any:
        return self.call("session.delete", target_id=target, actor_profile=actor)

    def fact_add(self, target: str | None, kind: str, summary: str, *, commit: str | None = None,
                 flow: str | None = None, supersedes: str | None = None) -> Any:
        return self.call("fact.add", target_id=target, fact_kind=kind, summary=summary, commit_sha=commit,
                         proof_flow_id=flow, supersedes=supersedes)

    def fact_brief(self, target: str | None = None, max_lines: int = 50) -> Any:
        return self.call("fact.brief", target_id=target, max_lines=max_lines)

    def fact_search(self, query: str, target: str | None = None, *, include_superseded: bool = False, limit: int = 50) -> Any:
        return self.call("fact.search", query=query, target_id=target, all=include_superseded, limit=limit)

    def hyp_list(self, target: str | None = None, status: str = "open") -> Any:
        return self.call("hyp.list", target_id=target, status=status)

    def hyp_add(self, title: str, target: str | None = None, **fields: Any) -> Any:
        return self.call("hyp.add", target_id=target, title=title, **fields)

    def hyp_close(self, hyp_id: str, status: str = "closed", **fields: Any) -> Any:
        return self.call("hyp.close", hyp_id=hyp_id, status=status, **fields)

    def obs_get(self, flow_id: str, body: bool = False, max_bytes: int = 65536) -> Any:
        return self.call("obs.get", flow_id=flow_id, body=body, max_bytes=max_bytes)

    def obs_list(self, target: str | None = None, **filters: Any) -> Any:
        return self.call("obs.list", target_id=target, **filters)

    def obj_add(self, actor: str, entity_type: str, field_name: str, value: str, target: str | None = None, **extra: Any) -> Any:
        return self.call("actor_object.add", target_id=target, actor=actor, entity_type=entity_type,
                         field_name=field_name, value=value, **extra)

    def obj_list(self, target: str | None = None, actor: str | None = None, entity_type: str | None = None) -> Any:
        return self.call("actor_object.list", target_id=target, actor=actor, entity_type=entity_type)

    def claim_submit(self, target: str | None = None, **fields: Any) -> Any:
        return self.call("claim.submit", target_id=target, **fields)

    def claim_get(self, claim_id: str) -> Any:
        return self.call("claim.get", claim_id=claim_id)

    def claim_list(self, target: str | None = None, human_status: str | None = None) -> Any:
        return self.call("claim.list", target_id=target, human_status=human_status)

    def decision_record(self, kind: str, action: str, **fields: Any) -> Any:
        return self.call("decision.record", kind=kind, action=action, **fields)

    def pack(self, claim_id: str, out: str | None = None) -> Any:
        return self.call("pack", claim_id=claim_id, out=out)


# ---------------------------------------------------------------------------- module-level API
_DEFAULT: HbClient | None = None


def client() -> HbClient:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = HbClient()
    return _DEFAULT


def call(method: str, **params: Any) -> Any:
    return client().call(method, **params)


def fetch(url: str, target: str | None = None, **kw: Any) -> Any:
    return client().fetch(url, target, **kw)


def scope_check(url: str, target: str | None = None, **kw: Any) -> Any:
    return client().scope_check(url, target, **kw)


def status() -> Any:
    return client().status()


def panic(reason: str | None = None) -> Any:
    return client().panic(reason)


def brief(target: str | None = None, max_lines: int = 50) -> Any:
    return client().fact_brief(target, max_lines)


def fact_add(target: str | None, kind: str, summary: str, **kw: Any) -> Any:
    return client().fact_add(target, kind, summary, **kw)


def fact_search(query: str, target: str | None = None, **kw: Any) -> Any:
    return client().fact_search(query, target, **kw)


def obs_get(flow_id: str, **kw: Any) -> Any:
    return client().obs_get(flow_id, **kw)


def obs_list(target: str | None = None, **kw: Any) -> Any:
    return client().obs_list(target, **kw)


def hyp_add(title: str, target: str | None = None, **kw: Any) -> Any:
    return client().hyp_add(title, target, **kw)


def hyp_close(hyp_id: str, status: str = "closed", **kw: Any) -> Any:
    return client().hyp_close(hyp_id, status, **kw)


def claim_submit(target: str | None = None, **kw: Any) -> Any:
    return client().claim_submit(target, **kw)


# ---------------------------------------------------------------------------- CLI
class _JsonArgParser(argparse.ArgumentParser):
    """ArgumentParser whose errors are emitted as JSON on stdout (never prompts)."""

    def error(self, message: str) -> NoReturn:  # type: ignore[override]
        _emit({"ok": False, "error": {"kind": "usage", "message": message, "usage": self.format_usage().strip()}})
        raise SystemExit(2)


_PRETTY = False


def _emit(obj: Any) -> None:
    text = json.dumps(obj, indent=2 if _PRETTY else None, sort_keys=False, default=str, ensure_ascii=False)
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _kv_list(items: Sequence[str] | None, sep: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for it in items or []:
        if sep not in it:
            raise HbError(f"expected key{sep}value, got {it!r}", None, "usage")
        k, v = it.split(sep, 1)
        out[k.strip()] = v.strip() if sep == ":" else v
    return out


def _load_struct(path: str) -> Any:
    p = Path(path).expanduser()
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        import yaml  # type: ignore

        return yaml.safe_load(text)
    return json.loads(text)


def _delegate(modname: str, func_names: Sequence[str], argv: list[str], cl: HbClient, prefix: Sequence[str] = ()) -> Any:
    from .gateway import load_domain_module

    try:
        mod = load_domain_module(modname)
    except Exception as exc:
        raise HbError(f"hackbot.{modname} failed to import: {type(exc).__name__}: {exc}", None, "module_error") from exc
    if mod is None:
        raise HbError(f"hackbot.{modname} is not installed/configured", None, "not_configured", {"module": f"hackbot.{modname}"})
    for i, name in enumerate(func_names):
        fn = getattr(mod, name, None)
        if callable(fn):
            args = list(argv) if i == 0 else [*prefix, *argv]
            res = fn(args, cl)
            if inspect.isawaitable(res):
                res = asyncio.run(res)  # type: ignore[arg-type]
            return res
    raise HbError(f"hackbot.{modname} exposes no CLI entry ({', '.join(func_names)})", None, "not_configured")


def build_parser() -> argparse.ArgumentParser:
    p = _JsonArgParser(prog="hb", description="Hackbot capability client (pure-JSON output).")
    p.add_argument("--json", action="store_true", help="JSON output (always on; accepted for compatibility)")
    p.add_argument("--pretty", action="store_true", help="indent JSON output")
    p.add_argument("--sock", default=None, help="gateway socket path (default $HACKBOT_SOCK or /run/hackbot/hb.sock)")
    p.add_argument("--run", dest="run_id", default=None, help="run id (default $HACKBOT_RUN_ID)")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_JsonArgParser)

    d = sub.add_parser("daemon", help="run gateway UDS + Browser A proxy")
    d.add_argument("--no-proxy", action="store_true")
    d.add_argument("--no-uds", action="store_true")
    d.add_argument("--log-level", default=os.environ.get("HACKBOT_LOG_LEVEL", "INFO"))

    sub.add_parser("status")
    sub.add_parser("ping")
    pp = sub.add_parser("panic")
    pp.add_argument("--reason", default=None)
    sub.add_parser("unpanic")

    sc = sub.add_parser("scope").add_subparsers(dest="sub", required=True, parser_class=_JsonArgParser)
    x = sc.add_parser("check")
    x.add_argument("url")
    x.add_argument("--target", default=None)
    x.add_argument("--program", default=None)
    x.add_argument("--method", default="GET")
    x.add_argument("--host-header", default=None)
    x.add_argument("--no-resolve", action="store_true")
    x = sc.add_parser("load")
    x.add_argument("file")
    x.add_argument("--program", required=True)
    x.add_argument("--platform", default=None)
    x.add_argument("--handle", default=None)
    x = sc.add_parser("approve")
    x.add_argument("--program", required=True)
    x.add_argument("--hash", dest="scope_hash", default=None)
    x.add_argument("--by", dest="approved_by", default=None)

    f = sub.add_parser("fetch")
    f.add_argument("url")
    f.add_argument("--target", default=None)
    f.add_argument("--method", "-X", default="GET")
    f.add_argument("--actor", default=None)
    f.add_argument("-H", "--header", action="append", default=[], help="k:v (repeatable)")
    f.add_argument("--data", "-d", default=None)
    f.add_argument("--json-body", default=None, help="JSON string body")
    f.add_argument("--timeout", type=float, default=None)
    f.add_argument("--impersonate", default=None)
    f.add_argument("--no-preview", action="store_true")

    se = sub.add_parser("session").add_subparsers(dest="sub", required=True, parser_class=_JsonArgParser)
    x = se.add_parser("list")
    x.add_argument("--target", default=None)
    x.add_argument("--reveal", action="store_true")
    x = se.add_parser("get")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", required=True)
    x.add_argument("--reveal", action="store_true")
    x = se.add_parser("set")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", required=True)
    x.add_argument("--cookie", action="append", default=[], help="name=value (repeatable)")
    x.add_argument("-H", "--header", action="append", default=[], help="k:v (repeatable)")
    x.add_argument("--jwt", default=None)
    x.add_argument("--expires", default=None)
    x.add_argument("--replace", action="store_true", help="replace instead of merge")
    x = se.add_parser("delete")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", required=True)

    fa = sub.add_parser("fact").add_subparsers(dest="sub", required=True, parser_class=_JsonArgParser)
    x = fa.add_parser("add")
    x.add_argument("--target", default=None)
    x.add_argument("--kind", default="note")
    x.add_argument("--summary", required=True)
    x.add_argument("--commit", default=None)
    x.add_argument("--flow", default=None)
    x.add_argument("--supersedes", default=None)
    x = fa.add_parser("brief")
    x.add_argument("--target", default=None)
    x.add_argument("--max-lines", type=int, default=50)
    x = fa.add_parser("search")
    x.add_argument("query")
    x.add_argument("--target", default=None)
    x.add_argument("--all", action="store_true")
    x.add_argument("--limit", type=int, default=50)

    hy = sub.add_parser("hyp").add_subparsers(dest="sub", required=True, parser_class=_JsonArgParser)
    x = hy.add_parser("list")
    x.add_argument("--target", default=None)
    x.add_argument("--status", default="open")
    x = hy.add_parser("add")
    x.add_argument("--target", default=None)
    x.add_argument("--title", required=True)
    x.add_argument("--source", default="worker")
    x.add_argument("--hyp-id", default=None)
    x.add_argument("--skill", dest="domain_skill", default=None)
    x.add_argument("--endpoint", dest="endpoint_or_commit", default=None)
    x.add_argument("--boundary", default=None)
    x.add_argument("--bar", dest="precommitted_bar", default=None)
    x.add_argument("--code-ref", default=None)
    x.add_argument("--model", dest="created_by_model", default=None)
    x = hy.add_parser("close")
    x.add_argument("hyp_id")
    x.add_argument("--status", default="closed")
    x.add_argument("--flow", default=None)
    x.add_argument("--code-ref", default=None)
    x.add_argument("--dead-end-sig", default=None, help="record a dead end with this signature hash")
    x.add_argument("--surface", default=None)
    x.add_argument("--conditions", default=None)

    ob = sub.add_parser("obs").add_subparsers(dest="sub", required=True, parser_class=_JsonArgParser)
    x = ob.add_parser("list")
    x.add_argument("--target", default=None)
    x.add_argument("--host", default=None)
    x.add_argument("--method", default=None)
    x.add_argument("--status", type=int, default=None)
    x.add_argument("--actor", default=None)
    x.add_argument("--since", default=None)
    x.add_argument("--limit", type=int, default=200)
    x = ob.add_parser("get")
    x.add_argument("flow_id")
    x.add_argument("--body", action="store_true")
    x.add_argument("--max-bytes", type=int, default=65536)

    oj = sub.add_parser("obj").add_subparsers(dest="sub", required=True, parser_class=_JsonArgParser)
    x = oj.add_parser("add")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", required=True)
    x.add_argument("--type", dest="entity_type", required=True)
    x.add_argument("--field", dest="field_name", required=True)
    x.add_argument("--value", required=True)
    x.add_argument("--org", dest="parent_org_id", default=None)
    x.add_argument("--verify-flow", dest="read_verify_flow_id", default=None)
    x.add_argument("--canary", dest="canary_token", default=None)
    x = oj.add_parser("list")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default=None)
    x.add_argument("--type", dest="entity_type", default=None)

    cl = sub.add_parser("claim").add_subparsers(dest="sub", required=True, parser_class=_JsonArgParser)
    x = cl.add_parser("submit")
    x.add_argument("--target", default=None)
    x.add_argument("--title", default=None)
    x.add_argument("--hyp", dest="hyp_id", default=None)
    x.add_argument("--severity", dest="severity_est", default=None)
    x.add_argument("--cvss", dest="cvss_vector", default=None)
    x.add_argument("--cwe", default=None)
    x.add_argument("--root-cause-hash", default=None)
    x.add_argument("--bar", dest="precommitted_bar", default=None)
    x.add_argument("--repro", dest="repro_cmd", default=None)
    x.add_argument("--flow", dest="flow_ids", action="append", default=[])
    x.add_argument("--negative", dest="negative_control_flow_ids", action="append", default=[])
    x.add_argument("--code-ref", dest="code_refs", action="append", default=[])
    x.add_argument("--notes", default=None)
    x = cl.add_parser("list")
    x.add_argument("--target", default=None)
    x.add_argument("--human-status", default=None)
    x = cl.add_parser("get")
    x.add_argument("claim_id")

    pk = sub.add_parser("pack")
    pk.add_argument("claim_id")
    pk.add_argument("--out", default=None)
    pk.add_argument("--local", action="store_true", help="pack in-process against the local store (operator, host only)")

    r = sub.add_parser("rpc", help="raw RPC call")
    r.add_argument("method")
    r.add_argument("--params", default="{}", help="JSON object")

    for name in ("intake", "browse", "gate", "ask-neon"):
        x = sub.add_parser(name)
        x.add_argument("args", nargs=argparse.REMAINDER)
    otp = sub.add_parser("otp").add_subparsers(dest="sub", required=True, parser_class=_JsonArgParser)
    x = otp.add_parser("read")
    x.add_argument("args", nargs=argparse.REMAINDER)
    return p


def _run_daemon(args: argparse.Namespace) -> Any:
    import logging

    from .gateway import run_daemon

    logging.basicConfig(level=getattr(logging, str(args.log_level).upper(), logging.INFO), stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = get_config()
    _emit({"ok": True, "event": "daemon_starting", "socket_path": cfg.socket_path,
           "proxy": None if args.no_proxy else f"{cfg.browser_proxy_host}:{cfg.browser_proxy_port}"})
    asyncio.run(run_daemon(cfg, uds=not args.no_uds, proxy=not args.no_proxy))
    return {"event": "daemon_stopped"}


def dispatch(args: argparse.Namespace, cl: HbClient) -> Any:
    cmd = args.cmd
    sub = getattr(args, "sub", None)
    if cmd == "daemon":
        return _run_daemon(args)
    if cmd == "status":
        return cl.status()
    if cmd == "ping":
        return cl.ping()
    if cmd == "panic":
        return cl.panic(args.reason)
    if cmd == "unpanic":
        return cl.unpanic()
    if cmd == "rpc":
        params = json.loads(args.params)
        if not isinstance(params, dict):
            raise HbError("--params must be a JSON object", None, "usage")
        return cl.call(args.method, **params)
    if cmd == "scope":
        if sub == "check":
            return cl.scope_check(args.url, args.target, method=args.method, resolve=not args.no_resolve,
                                  program=args.program, host_header=args.host_header)
        if sub == "load":
            return cl.scope_load(_load_struct(args.file), args.program, platform=args.platform, handle=args.handle)
        if sub == "approve":
            return cl.scope_approve(args.program, scope_hash=args.scope_hash, approved_by=args.approved_by)
    if cmd == "fetch":
        json_body = json.loads(args.json_body) if args.json_body else None
        return cl.fetch(args.url, args.target, method=args.method, actor=args.actor, headers=_kv_list(args.header, ":"),
                        data=args.data, json_body=json_body, timeout_s=args.timeout, impersonate=args.impersonate,
                        preview=not args.no_preview)
    if cmd == "session":
        if sub == "list":
            return cl.session_list(args.target, args.reveal)
        if sub == "get":
            return cl.session_get(args.actor, args.target, args.reveal)
        if sub == "set":
            return cl.session_set(args.actor, args.target, cookies=_kv_list(args.cookie, "=") or None,
                                  headers=_kv_list(args.header, ":") or None, jwt_raw=args.jwt, expires_at=args.expires,
                                  merge=not args.replace)
        if sub == "delete":
            return cl.session_delete(args.actor, args.target)
    if cmd == "fact":
        if sub == "add":
            return cl.fact_add(args.target, args.kind, args.summary, commit=args.commit, flow=args.flow, supersedes=args.supersedes)
        if sub == "brief":
            return cl.fact_brief(args.target, args.max_lines)
        if sub == "search":
            return cl.fact_search(args.query, args.target, include_superseded=args.all, limit=args.limit)
    if cmd == "hyp":
        if sub == "list":
            return cl.hyp_list(args.target, args.status)
        if sub == "add":
            return cl.hyp_add(args.title, args.target, source=args.source, hyp_id=args.hyp_id, domain_skill=args.domain_skill,
                              endpoint_or_commit=args.endpoint_or_commit, boundary=args.boundary,
                              precommitted_bar=args.precommitted_bar, code_ref=args.code_ref, created_by_model=args.created_by_model)
        if sub == "close":
            dead = None
            if args.dead_end_sig:
                dead = {"signature_hash": args.dead_end_sig, "surface_class": args.surface, "conditions_tested": args.conditions}
            return cl.hyp_close(args.hyp_id, args.status, proof_flow_id=args.flow, code_ref=args.code_ref, dead_end=dead)
    if cmd == "obs":
        if sub == "list":
            return cl.obs_list(args.target, host=args.host, method=args.method, status=args.status,
                               actor_profile=args.actor, since=args.since, limit=args.limit)
        if sub == "get":
            return cl.obs_get(args.flow_id, body=args.body, max_bytes=args.max_bytes)
    if cmd == "obj":
        if sub == "add":
            return cl.obj_add(args.actor, args.entity_type, args.field_name, args.value, args.target,
                              parent_org_id=args.parent_org_id, read_verify_flow_id=args.read_verify_flow_id,
                              canary_token=args.canary_token)
        if sub == "list":
            return cl.obj_list(args.target, args.actor, args.entity_type)
    if cmd == "claim":
        if sub == "submit":
            return cl.claim_submit(args.target, title=args.title, hyp_id=args.hyp_id, severity_est=args.severity_est,
                                   cvss_vector=args.cvss_vector, cwe=args.cwe, root_cause_hash=args.root_cause_hash,
                                   precommitted_bar=args.precommitted_bar, repro_cmd=args.repro_cmd,
                                   flow_ids=args.flow_ids or None, negative_control_flow_ids=args.negative_control_flow_ids or None,
                                   code_refs=args.code_refs or None, notes=args.notes)
        if sub == "list":
            return cl.claim_list(args.target, args.human_status)
        if sub == "get":
            return cl.claim_get(args.claim_id)
    if cmd == "pack":
        if args.local:
            from .pack import pack_claim
            from .store import HuntStore

            cfg = get_config()
            with HuntStore(cfg.db_path) as store:  # type: ignore[arg-type]
                return pack_claim(store, cfg, args.claim_id, args.out).to_dict()
        return cl.pack(args.claim_id, args.out)
    if cmd == "intake":
        return _delegate("intake", ("cli",), args.args, cl)
    if cmd == "browse":
        return _delegate("browse", ("cli",), args.args, cl)
    if cmd == "otp":
        return _delegate("browse", ("otp_cli", "cli"), args.args, cl, prefix=("otp", "read"))
    if cmd == "gate":
        return _delegate("gate", ("cli",), args.args, cl)
    if cmd == "ask-neon":
        return _delegate("gate", ("ask_neon_cli", "cli"), args.args, cl, prefix=("ask-neon",))
    raise HbError(f"unhandled command {cmd} {sub or ''}".strip(), None, "usage")


def main(argv: Sequence[str] | None = None) -> int:
    global _PRETTY
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    _PRETTY = bool(args.pretty)
    try:
        cl = HbClient(socket_path=args.sock, run_id=args.run_id)
        result = dispatch(args, cl)
    except HbError as exc:
        _emit({"ok": False, "error": exc.to_dict()})
        return 1
    except KeyboardInterrupt:
        _emit({"ok": False, "error": {"kind": "interrupted", "message": "interrupted"}})
        return 130
    except (OSError, ValueError) as exc:
        _emit({"ok": False, "error": {"kind": type(exc).__name__, "message": str(exc)}})
        return 1
    _emit({"ok": True, "result": result})
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
