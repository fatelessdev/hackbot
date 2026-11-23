"""Host capability-socket gateway + Browser A local forward proxy.

Wire protocol (Unix socket, newline-delimited JSON-RPC 2.0)::

    -> {"jsonrpc":"2.0","id":1,"method":"fetch","params":{...},
        "auth":{"operator_token":"...","run_id":"run_..."}}
    <- {"jsonrpc":"2.0","id":1,"result":{...}}
    <- {"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"...","data":{"kind":"scope_violation"}}}

Caller identity:
    * operator: presents the token from ``<data_dir>/operator-token`` (0600;
      unreadable from the Droid sandbox).
    * worker: presents a live ``run_id``; bound to that run's target.

Domain-module hooks (lazy, optional): ``hackbot.intake``, ``hackbot.browse``,
``hackbot.gate``. A module may expose ``register(gateway)`` (preferred: call
``gateway.register_method(...)``) and/or ``async handle_rpc(gateway, method,
params, caller)``. Missing modules yield an RPC error with
``data.kind == "not_configured"``.
"""

from __future__ import annotations

import asyncio
import base64
import importlib
import inspect
import json
import logging
import os
import secrets
import signal
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from .config import HackbotConfig, ensure_private_dir, get_config
from .models import FetchRequest, FetchResponse, PointerEnvelope, ScopeDecision
from .scope import BreakerOpen, Panicked, ScopeEngine, ip_is_blocked, normalize_host
from .store import CallerContext, HuntStore, NotFound, ScopeViolation, StoreError
from .util import new_id, now_iso, path_shape, sha256_bytes, url_hash

log = logging.getLogger("hackbot.gateway")

IS_POSIX = os.name == "posix"
HAS_UNIX_SERVER = IS_POSIX and hasattr(asyncio, "start_unix_server")
MAX_LINE = 8 * 1024 * 1024
PROXY_MAX_HEADER = 64 * 1024
BODY_PREVIEW_BYTES = 4096

Handler = Callable[[dict[str, Any], CallerContext], Any]

# JSON-RPC error codes
E_PARSE = -32700
E_INVALID = -32600
E_METHOD = -32601
E_PARAMS = -32602
E_INTERNAL = -32603
E_SCOPE = -32001
E_DENIED = -32002
E_NOT_CONFIGURED = -32003
E_NOT_FOUND = -32004
E_PANIC = -32005
E_AUTH = -32006


class RpcError(Exception):
    def __init__(self, code: int, message: str, kind: str = "error", **data: Any) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.kind = kind
        self.data = data

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "data": {"kind": self.kind, **self.data}}


def not_configured(module: str, method: str) -> RpcError:
    return RpcError(
        E_NOT_CONFIGURED,
        f"{method}: module hackbot.{module} is not installed/configured",
        "not_configured",
        module=f"hackbot.{module}",
        method=method,
    )


@dataclass
class _MethodSpec:
    handler: Handler
    operator_only: bool = False


# Which optional domain module serves which method namespace.
DOMAIN_ROUTES: tuple[tuple[str, str], ...] = (
    ("browse.", "browse"),
    ("otp.", "browse"),
    ("gate.", "gate"),
    ("ask_neon", "gate"),
    ("intake.", "intake"),
)


def load_domain_module(name: str) -> Any | None:
    """Import ``hackbot.<name>`` if present; None if the module file is absent.

    Import errors *inside* an existing module are re-raised (they are bugs).
    """
    full = f"hackbot.{name}"
    try:
        return importlib.import_module(full)
    except ModuleNotFoundError as exc:
        if exc.name == full:
            return None
        raise


def operator_token_path(config: HackbotConfig) -> Path:
    return Path(config.data_dir) / "operator-token"


def ensure_operator_token(config: HackbotConfig) -> str:
    p = operator_token_path(config)
    if p.is_file():
        tok = p.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    ensure_private_dir(p.parent)
    tok = secrets.token_urlsafe(32)
    if IS_POSIX:
        fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(tok)
    else:
        p.write_text(tok, encoding="utf-8")
    return tok


def _int(v: Any, default: int) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


class Gateway:
    """Single process owning: UDS JSON-RPC server, Browser A proxy, store, scope engine."""

    def __init__(
        self,
        config: HackbotConfig | None = None,
        store: HuntStore | None = None,
        scope: ScopeEngine | None = None,
    ) -> None:
        self.config = config or get_config()
        self.config.ensure_dirs()
        self.store = store or HuntStore(self.config.db_path)  # type: ignore[arg-type]
        self.scope = scope or ScopeEngine.from_config(self.config, self.store)
        self.scope.load_persisted()
        self.operator_token = ensure_operator_token(self.config)
        self.started_at = now_iso()
        self.methods: dict[str, _MethodSpec] = {}
        self.domain_modules: dict[str, Any] = {}
        self.event_listeners: list[Callable[[PointerEnvelope], Any]] = []
        self.proxy_default_target: str | None = None
        self._uds_server: asyncio.AbstractServer | None = None
        self._proxy_server: asyncio.AbstractServer | None = None
        self._inflight: set[asyncio.Task[Any]] = set()
        self._tunnels: set[asyncio.StreamWriter] = set()
        self._stop = asyncio.Event()
        self.counters: dict[str, int] = {"rpc": 0, "fetch": 0, "denials": 0, "proxy_conns": 0}
        self.scope.panic.on_panic(self._on_panic)
        self._register_core_methods()
        self._load_domain_modules()

    # ================================================================== registry
    def register_method(self, name: str, handler: Handler, *, operator_only: bool = False) -> None:
        self.methods[name] = _MethodSpec(handler, operator_only)

    def add_event_listener(self, cb: Callable[[PointerEnvelope], Any]) -> None:
        self.event_listeners.append(cb)

    async def emit(self, env: PointerEnvelope) -> None:
        for cb in list(self.event_listeners):
            try:
                r = cb(env)
                if inspect.isawaitable(r):
                    await r
            except Exception:  # pragma: no cover
                log.exception("event listener failed")

    def _load_domain_modules(self) -> None:
        for name in ("intake", "browse", "gate"):
            try:
                mod = load_domain_module(name)
            except Exception as exc:
                log.error("failed importing hackbot.%s: %s", name, exc)
                continue
            if mod is None:
                continue
            self.domain_modules[name] = mod
            reg = getattr(mod, "register", None)
            if callable(reg):
                try:
                    reg(self)
                except Exception:
                    log.exception("hackbot.%s.register failed", name)

    def _register_core_methods(self) -> None:
        r = self.register_method
        r("ping", self._m_ping)
        r("status", self._m_status)
        r("panic", self._m_panic)
        r("unpanic", self._m_unpanic, operator_only=True)
        r("fetch", self._m_fetch)
        r("scope.check", self._m_scope_check)
        r("scope.load", self._m_scope_load, operator_only=True)
        r("scope.approve", self._m_scope_approve, operator_only=True)
        r("proxy.bind", self._m_proxy_bind, operator_only=True)
        r("session.list", self._m_session_list)
        r("session.get", self._m_session_get)
        r("session.set", self._m_session_set)
        r("session.delete", self._m_session_delete)
        r("fact.add", self._m_fact_add)
        r("fact.brief", self._m_fact_brief)
        r("fact.search", self._m_fact_search)
        r("hyp.list", self._m_hyp_list)
        r("hyp.add", self._m_hyp_add)
        r("hyp.close", self._m_hyp_close)
        r("obs.get", self._m_obs_get)
        r("obs.list", self._m_obs_list)
        r("actor_object.add", self._m_obj_add)
        r("actor_object.list", self._m_obj_list)
        r("claim.submit", self._m_claim_submit)
        r("claim.get", self._m_claim_get)
        r("claim.list", self._m_claim_list)
        r("decision.record", self._m_decision_record, operator_only=True)
        r("target.stats", self._m_target_stats)
        r("pack", self._m_pack, operator_only=True)

    # ================================================================== dispatch
    def _caller_from_auth(self, auth: dict[str, Any] | None) -> CallerContext:
        auth = auth or {}
        token = auth.get("operator_token")
        operator = bool(token) and secrets.compare_digest(str(token), self.operator_token)
        if token and not operator:
            raise RpcError(E_AUTH, "invalid operator token", "auth")
        try:
            return self.store.resolve_caller(operator=operator, run_id=auth.get("run_id"))
        except ScopeViolation as exc:
            raise RpcError(E_AUTH, str(exc), "auth") from exc

    async def dispatch(self, method: str, params: dict[str, Any], caller: CallerContext) -> Any:
        spec = self.methods.get(method)
        if spec is None:
            for prefix, modname in DOMAIN_ROUTES:
                if method.startswith(prefix) or method == prefix.rstrip("."):
                    mod = self.domain_modules.get(modname)
                    handle = getattr(mod, "handle_rpc", None) if mod else None
                    if handle is None:
                        raise not_configured(modname, method)
                    res = handle(self, method, params, caller)
                    return await res if inspect.isawaitable(res) else res
            raise RpcError(E_METHOD, f"unknown method {method}", "method_not_found")
        if spec.operator_only and not caller.operator:
            raise RpcError(E_AUTH, f"{method} requires operator token", "auth")
        if self.scope.panic.active and method not in ("ping", "status", "panic", "unpanic"):
            raise RpcError(E_PANIC, f"panic active: {self.scope.panic.reason}", "panic")
        res = spec.handler(params, caller)
        return await res if inspect.isawaitable(res) else res

    async def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        mid = msg.get("id")
        try:
            if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
                raise RpcError(E_INVALID, "invalid request", "invalid_request")
            params = msg.get("params") or {}
            if not isinstance(params, dict):
                raise RpcError(E_PARAMS, "params must be an object", "invalid_params")
            caller = self._caller_from_auth(msg.get("auth"))
            self.counters["rpc"] += 1
            result = await self.dispatch(msg["method"], params, caller)
            return {"jsonrpc": "2.0", "id": mid, "result": result}
        except RpcError as exc:
            return {"jsonrpc": "2.0", "id": mid, "error": exc.to_dict()}
        except ScopeViolation as exc:
            return {"jsonrpc": "2.0", "id": mid, "error": RpcError(E_SCOPE, str(exc), "scope_violation").to_dict()}
        except NotFound as exc:
            return {"jsonrpc": "2.0", "id": mid, "error": RpcError(E_NOT_FOUND, str(exc), "not_found").to_dict()}
        except (KeyError, TypeError, ValueError, StoreError) as exc:
            return {"jsonrpc": "2.0", "id": mid, "error": RpcError(E_PARAMS, f"{type(exc).__name__}: {exc}", "invalid_params").to_dict()}
        except asyncio.CancelledError:
            return {"jsonrpc": "2.0", "id": mid, "error": RpcError(E_PANIC, "request cancelled (panic/shutdown)", "cancelled").to_dict()}
        except Exception as exc:  # pragma: no cover
            log.exception("rpc failure")
            return {"jsonrpc": "2.0", "id": mid, "error": RpcError(E_INTERNAL, f"{type(exc).__name__}: {exc}", "internal").to_dict()}

    async def _handle_uds_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while not reader.at_eof():
                try:
                    line = await reader.readline()
                except (asyncio.LimitOverrunError, ValueError):
                    await self._write_json(writer, {"jsonrpc": "2.0", "id": None, "error": RpcError(E_INVALID, "line too long", "invalid_request").to_dict()})
                    break
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    await self._write_json(writer, {"jsonrpc": "2.0", "id": None, "error": RpcError(E_PARSE, "parse error", "parse_error").to_dict()})
                    continue
                task = asyncio.ensure_future(self.handle_message(msg))
                self._inflight.add(task)
                try:
                    resp = await task
                except asyncio.CancelledError:
                    resp = {"jsonrpc": "2.0", "id": msg.get("id"), "error": RpcError(E_PANIC, "request torn down", "cancelled").to_dict()}
                finally:
                    self._inflight.discard(task)
                if resp is not None:
                    await self._write_json(writer, resp)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    @staticmethod
    async def _write_json(writer: asyncio.StreamWriter, obj: dict[str, Any]) -> None:
        writer.write((json.dumps(obj, default=str, separators=(",", ":")) + "\n").encode())
        await writer.drain()

    # ================================================================== lifecycle
    async def start(self, *, uds: bool = True, proxy: bool = True) -> None:
        if uds:
            await self._start_uds()
        if proxy:
            self._proxy_server = await asyncio.start_server(
                self._handle_proxy_client, self.config.browser_proxy_host, self.config.browser_proxy_port, limit=PROXY_MAX_HEADER * 2
            )
            log.info("browser proxy on %s:%s", self.config.browser_proxy_host, self.config.browser_proxy_port)

    async def _start_uds(self) -> None:
        if not HAS_UNIX_SERVER:
            raise RuntimeError("hb gateway requires a POSIX host with Unix domain sockets (run on Arch Linux)")
        sock_path = Path(self.config.socket_path)
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        if sock_path.exists() or sock_path.is_symlink():
            if stat.S_ISSOCK(sock_path.lstat().st_mode):
                sock_path.unlink()
            else:
                raise RuntimeError(f"{sock_path} exists and is not a socket")
        old_umask = os.umask(0o117)
        try:
            self._uds_server = await asyncio.start_unix_server(  # type: ignore[attr-defined]
                self._handle_uds_client, path=str(sock_path), limit=MAX_LINE
            )
        finally:
            os.umask(old_umask)
        os.chmod(sock_path, 0o660)
        log.info("gateway listening on %s", sock_path)

    async def serve_forever(self) -> None:
        await self.start()
        loop = asyncio.get_running_loop()
        for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
            if sig is None:
                continue
            try:
                loop.add_signal_handler(sig, self._stop.set)
            except (NotImplementedError, RuntimeError):
                pass
        await self._stop.wait()
        await self.stop()

    async def stop(self) -> None:
        for srv in (self._uds_server, self._proxy_server):
            if srv is not None:
                srv.close()
                try:
                    await srv.wait_closed()
                except Exception:
                    pass
        self._kill_inflight()
        if HAS_UNIX_SERVER:
            try:
                p = Path(self.config.socket_path)
                if p.exists() and stat.S_ISSOCK(p.lstat().st_mode):
                    p.unlink()
            except OSError:
                pass
        self.store.close()

    def _kill_inflight(self) -> int:
        n = 0
        try:
            current = asyncio.current_task()
        except RuntimeError:
            current = None
        for t in list(self._inflight):
            if t is current:
                continue  # never cancel the panic request itself
            if not t.done():
                t.cancel()
                n += 1
        for w in list(self._tunnels):
            try:
                w.transport.abort()  # type: ignore[union-attr]
            except Exception:
                pass
            n += 1
        self._tunnels.clear()
        return n

    def _on_panic(self, reason: str) -> None:
        killed = self._kill_inflight()
        log.warning("PANIC (%s): tore down %d requests/tunnels", reason, killed)

    # ================================================================== helpers
    def _target_of(self, params: dict[str, Any], caller: CallerContext, *, required: bool = True, table: str | None = None, write: bool = False) -> str | None:
        tid = self.store.authorize(caller, target_id=params.get("target_id") or params.get("target"), table=table, write=write)
        if required and not tid:
            raise RpcError(E_PARAMS, "target_id required", "invalid_params")
        return tid

    def _require_target(self, target_id: str) -> dict[str, Any]:
        t = self.store.get_target(target_id)
        if t is None:
            raise NotFound(f"target {target_id}")
        return t

    def _deny(self, decision: ScopeDecision, *, target_id: str | None, host: str | None, port: int | None, detail: str | None = None) -> dict[str, Any]:
        self.counters["denials"] += 1
        return self.store.record_denial(
            hook=decision.hook,
            reason=decision.reason,
            target_id=target_id,
            host=host,
            port=port,
            detail=detail or decision.matched_rule,
        )

    def _artifact_path(self, target_id: str | None, flow_id: str, suffix: str) -> tuple[Path, str]:
        rel = f"{target_id or '_none'}/{flow_id}{suffix}"
        p = Path(self.config.artifacts_dir) / rel  # type: ignore[arg-type]
        ensure_private_dir(p.parent)
        return p, rel

    def _write_private(self, path: Path, data: bytes) -> None:
        if IS_POSIX:
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        else:
            path.write_bytes(data)

    # ================================================================== fetch
    async def fetch(self, req: FetchRequest, caller: CallerContext) -> FetchResponse:
        """Scope-checked, budgeted, rate-limited upstream fetch via curl_cffi."""
        self.counters["fetch"] += 1
        target_id = self.store.authorize(caller, target_id=req.target_id)
        if not target_id:
            raise RpcError(E_PARAMS, "target_id required", "invalid_params")
        target = self._require_target(target_id)
        program_id = target["program_id"]
        flow_id = new_id("flow")
        parts = urlsplit(req.url)
        host = normalize_host(parts.hostname or "")
        port = parts.port or (443 if (parts.scheme or "").lower() == "https" else 80)
        method = req.method.upper()

        def denied(decision: ScopeDecision) -> FetchResponse:
            self._deny(decision, target_id=target_id, host=host, port=port, detail=f"{method} {path_shape(req.url)}")
            return FetchResponse(
                flow_id=flow_id,
                status=decision.status_code,
                scope_status="denied",
                error=f"[{decision.hook}] {decision.reason}",
            )

        # budget
        remaining = max(0, int(target.get("budget_reqs") or 0) - int(target.get("spent_reqs") or 0))
        if remaining <= 0:
            return denied(ScopeDecision.deny(f"request budget exhausted ({target.get('spent_reqs')}/{target.get('budget_reqs')})", "budget", status_code=429))
        if target.get("kill_at") and str(target["kill_at"]) <= now_iso():
            return denied(ScopeDecision.deny(f"target kill_at {target['kill_at']} passed", "budget"))

        # headers: program-required < session < explicit request
        headers: dict[str, str] = {}
        headers.update(self.store.get_required_headers(program_id))
        cookies: dict[str, str] = {}
        if req.actor_profile:
            sess = self.store.get_session(target_id, req.actor_profile)
            if sess is None:
                raise RpcError(E_NOT_FOUND, f"no session for actor {req.actor_profile} on {target_id}", "not_found")
            cookies.update(sess.get("cookies_json") or {})
            headers.update(sess.get("headers_json") or {})
            if sess.get("jwt_raw") and not any(k.lower() == "authorization" for k in headers):
                headers["Authorization"] = f"Bearer {sess['jwt_raw']}"
        headers.update(req.headers or {})
        host_header = next((v for k, v in headers.items() if k.lower() == "host"), None)

        # policy + Host/SNI + breaker + DNS/SSRF
        decision = await self.scope.preflight(req.url, target_id=target_id, program_id=program_id, method=method, host_header=host_header)
        if not decision.allowed:
            return denied(decision)

        # rate limiter
        scope_obj, _ = self.scope.scope_for(program_id=program_id)
        rps = scope_obj.rate_limit_rps if scope_obj else None
        try:
            await self.scope.limiter.acquire(target_id, rps, self.scope.panic)
        except BreakerOpen as exc:
            return denied(ScopeDecision.deny(str(exc), "breaker", status_code=429))
        except Panicked as exc:
            return denied(ScopeDecision.deny(f"panic: {exc}", "panic", status_code=503))

        self.store.increment_target_reqs(target_id, 1)
        resp = await self._dial(req, headers, cookies, decision.resolved_ips, host, port, flow_id, target_id)
        self.scope.limiter.record_status(target_id, resp.status)

        self.store.record_observation(
            flow_id=flow_id,
            program_id=program_id,
            target_id=target_id,
            actor_profile=req.actor_profile,
            host=host,
            url_hash=url_hash(req.url),
            method=method,
            path_shape=path_shape(req.url),
            status=resp.status,
            content_type=resp.content_type,
            body_hash=resp.body_hash,
            body_len=resp.body_len,
            body_ref=resp.body_ref,
            scope_status="in_scope",
            unreliable=resp.unreliable,
        )
        return resp

    async def _dial(
        self,
        req: FetchRequest,
        headers: dict[str, str],
        cookies: dict[str, str],
        resolved_ips: list[str],
        host: str,
        port: int,
        flow_id: str,
        target_id: str,
    ) -> FetchResponse:
        try:
            from curl_cffi.requests import AsyncSession  # type: ignore
        except ImportError as exc:
            raise RpcError(E_NOT_CONFIGURED, f"curl_cffi not installed: {exc}", "not_configured") from exc

        impersonate = req.impersonate or self.config.default_impersonate
        session_kwargs: dict[str, Any] = {"impersonate": impersonate}
        dns_pinned = False
        if resolved_ips:
            # Pin DNS to the IPs the SSRF guard approved (defeats DNS rebinding).
            try:
                from curl_cffi import CurlOpt  # type: ignore

                session_kwargs["curl_options"] = {CurlOpt.RESOLVE: [f"{host}:{port}:{','.join(resolved_ips)}"]}
                dns_pinned = True
            except ImportError:
                pass
        t0 = time.monotonic()
        error: str | None = None
        status: int | None = None
        resp_headers: dict[str, str] = {}
        body = b""
        primary_ip: str | None = None
        try:
            try:
                sess_cm = AsyncSession(**session_kwargs)
            except TypeError:
                session_kwargs.pop("curl_options", None)
                dns_pinned = False
                sess_cm = AsyncSession(**session_kwargs)
            async with sess_cm as s:
                kw: dict[str, Any] = {
                    "headers": headers,
                    "cookies": cookies or None,
                    "timeout": req.timeout_s,
                    "allow_redirects": False,  # redirects must be re-checked by the caller
                }
                if req.json_body is not None:
                    kw["json"] = req.json_body
                elif req.data is not None:
                    kw["data"] = req.data
                r = await s.request(req.method.upper(), req.url, **kw)
                status = int(r.status_code)
                body = bytes(r.content or b"")
                primary_ip = getattr(r, "primary_ip", None)
                try:
                    items = list(r.headers.multi_items())  # type: ignore[attr-defined]
                except AttributeError:
                    items = list(dict(r.headers).items())
                for k, v in items:
                    resp_headers[k] = f"{resp_headers[k]}, {v}" if k in resp_headers else str(v)
                if req.actor_profile:
                    try:
                        jar = {c.name: c.value for c in r.cookies.jar}  # type: ignore[attr-defined]
                    except AttributeError:
                        try:
                            jar = dict(r.cookies)
                        except Exception:
                            jar = {}
                    if jar:
                        self.store.upsert_session(target_id, req.actor_profile, cookies=jar)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)

        if primary_ip and not self.scope.allow_private and ip_is_blocked(primary_ip):
            error = (error or "") + f" post-connect SSRF alarm: dialed {primary_ip}"
            self.scope.panic.trigger(f"post-connect SSRF alarm {host}->{primary_ip}")

        body_ref = body_hash = None
        if status is not None:
            body_hash = sha256_bytes(body)
            bpath, body_ref = self._artifact_path(target_id, flow_id, ".body")
            self._write_private(bpath, body)
            meta = {
                "flow_id": flow_id,
                "ts": now_iso(),
                "request": {"method": req.method.upper(), "url": req.url, "headers": headers, "cookies": cookies,
                            "data": req.data, "json": req.json_body, "actor_profile": req.actor_profile, "impersonate": impersonate},
                "response": {"status": status, "headers": resp_headers, "body_sha256": body_hash, "body_len": len(body)},
                "dns_pinned": dns_pinned,
                "primary_ip": primary_ip,
            }
            mpath, _ = self._artifact_path(target_id, flow_id, ".meta.json")
            self._write_private(mpath, json.dumps(meta, indent=2, default=str).encode())

        ctype = next((v for k, v in resp_headers.items() if k.lower() == "content-type"), None)
        unreliable = error is not None or _looks_unreliable(status, resp_headers, body)
        preview = body[:BODY_PREVIEW_BYTES].decode("utf-8", errors="replace") if body else None
        return FetchResponse(
            flow_id=flow_id,
            status=status,
            headers=resp_headers,
            body_ref=body_ref,
            body_len=len(body),
            body_hash=body_hash,
            content_type=ctype,
            elapsed_ms=elapsed_ms,
            scope_status="in_scope",
            unreliable=unreliable,
            error=error,
            body_preview=preview,
        )

    # ================================================================== core methods
    async def _m_ping(self, p: dict[str, Any], c: CallerContext) -> Any:
        return {"pong": True, "ts": now_iso(), "caller": c.to_dict()}

    async def _m_status(self, p: dict[str, Any], c: CallerContext) -> Any:
        out = {
            "started_at": self.started_at,
            "socket_path": self.config.socket_path,
            "proxy": f"{self.config.browser_proxy_host}:{self.config.browser_proxy_port}",
            "proxy_default_target": self.proxy_default_target,
            "inflight": len(self._inflight),
            "tunnels": len(self._tunnels),
            "counters": dict(self.counters),
            "scope": self.scope.status(),
            "domain_modules": {n: (n in self.domain_modules) for n in ("intake", "browse", "gate")},
            "methods": sorted(self.methods),
            "caller": c.to_dict(),
        }
        if c.target_id:
            try:
                out["target"] = self.store.get_target_stats(c.target_id)
            except NotFound:
                pass
        return out

    async def _m_panic(self, p: dict[str, Any], c: CallerContext) -> Any:
        reason = str(p.get("reason") or f"panic via socket ({'operator' if c.operator else c.run_id})")
        self.scope.panic.trigger(reason)
        if self._proxy_server is not None:
            self._proxy_server.close()
            self._proxy_server = None
        self.store.record_decision("PANIC", "operator" if c.operator else (c.run_id or "worker"), "panic", target_id=c.target_id, run_id=c.run_id, reason=reason)
        return {"panic": True, "reason": reason}

    async def _m_unpanic(self, p: dict[str, Any], c: CallerContext) -> Any:
        self.scope.panic.clear()
        if self._proxy_server is None:
            self._proxy_server = await asyncio.start_server(
                self._handle_proxy_client, self.config.browser_proxy_host, self.config.browser_proxy_port, limit=PROXY_MAX_HEADER * 2
            )
        return {"panic": False}

    async def _m_fetch(self, p: dict[str, Any], c: CallerContext) -> Any:
        req = FetchRequest.from_dict(p)
        if not req.target_id:
            req.target_id = c.target_id or ""
        if not req.run_id:
            req.run_id = c.run_id
        resp = await self.fetch(req, c)
        out = resp.to_dict()
        if not p.get("preview", True):
            out.pop("body_preview", None)
        return out

    async def _m_scope_check(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, required=False)
        program_id = p.get("program_id")
        if tid and not program_id:
            program_id = self._require_target(tid)["program_id"]
        d = await self.scope.preflight(
            p["url"], target_id=tid, program_id=program_id, method=p.get("method", "GET"),
            host_header=p.get("host_header"), resolve=bool(p.get("resolve", True)),
        )
        return d.to_dict()

    async def _m_scope_load(self, p: dict[str, Any], c: CallerContext) -> Any:
        program_id = p["program_id"]
        source = p.get("scope") or p.get("path")
        if source is None:
            raise RpcError(E_PARAMS, "scope (object) or path required", "invalid_params")
        scope = self.scope.load_scope(source, program_id)
        prog = self.store.get_program(program_id)
        platform = (prog or {}).get("platform") or p.get("platform", "unknown")
        handle = (prog or {}).get("handle") or p.get("handle", program_id)
        extra: dict[str, Any] = {}
        if scope.required_headers:
            extra["required_headers_json"] = scope.required_headers
        self.store.upsert_program(program_id, platform=platform, handle=handle, **extra)
        prog = self.store.get_program(program_id) or {}
        return {"program_id": program_id, "scope_hash": scope.scope_hash,
                "approved": prog.get("approved_scope_hash") == scope.scope_hash,
                "note": "call scope.approve (SCOPE_SIGNOFF) to bind this hash"}

    async def _m_scope_approve(self, p: dict[str, Any], c: CallerContext) -> Any:
        program_id = p["program_id"]
        scope, _ = self.scope.scope_for(program_id=program_id)
        if scope is None:
            raise NotFound(f"no loaded scope for {program_id}")
        expected = p.get("scope_hash")
        if expected and expected != scope.scope_hash:
            raise RpcError(E_DENIED, "scope_hash does not match loaded scope", "hash_mismatch", loaded=scope.scope_hash)
        approved_by = p.get("approved_by", "operator")
        self.store.set_program_scope(program_id, scope_hash=scope.scope_hash or "", approved_by=approved_by,
                                     required_headers=scope.required_headers or None, status="approved")
        dec = self.store.record_decision("SCOPE_SIGNOFF", approved_by, "approve", reason=f"scope_hash={scope.scope_hash}")
        return {"program_id": program_id, "scope_hash": scope.scope_hash, "decision_id": dec["decision_id"]}

    async def _m_proxy_bind(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = p.get("target_id")
        if tid:
            self._require_target(tid)
        self.proxy_default_target = tid
        return {"proxy_default_target": tid, "proxy_url": self.proxy_url()}

    # sessions -----------------------------------------------------------
    async def _m_session_list(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c)
        rows = self.store.list_sessions(tid)  # type: ignore[arg-type]
        if not p.get("reveal"):
            rows = [_mask_session(r) for r in rows]
        return rows

    async def _m_session_get(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c)
        row = self.store.get_session(tid, p["actor_profile"])  # type: ignore[arg-type]
        if row is None:
            raise NotFound(f"session {tid}/{p['actor_profile']}")
        return row if p.get("reveal") else _mask_session(row)

    async def _m_session_set(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, table="sessions", write=True)
        self._require_target(tid)  # type: ignore[arg-type]
        row = self.store.upsert_session(
            tid, p["actor_profile"], cookies=p.get("cookies"), headers=p.get("headers"),  # type: ignore[arg-type]
            jwt_raw=p.get("jwt_raw"), expires_at=p.get("expires_at"), merge=bool(p.get("merge", True)),
        )
        return _mask_session(row)

    async def _m_session_delete(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, table="sessions", write=True)
        return {"deleted": self.store.delete_session(tid, p["actor_profile"])}  # type: ignore[arg-type]

    # facts ---------------------------------------------------------------
    async def _m_fact_add(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, table="target_facts", write=True)
        self._require_target(tid)  # type: ignore[arg-type]
        return self.store.add_fact(
            tid, p.get("fact_kind", "note"), p["summary"], commit_sha=p.get("commit_sha"),  # type: ignore[arg-type]
            proof_flow_id=p.get("proof_flow_id"), supersedes=p.get("supersedes"),
        )

    async def _m_fact_brief(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c)
        return {"target_id": tid, "brief": self.store.render_target_brief(tid, _int(p.get("max_lines"), 50))}  # type: ignore[arg-type]

    async def _m_fact_search(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, required=not c.operator)
        return self.store.search_facts_fts(p["query"], target_id=tid, include_superseded=bool(p.get("all")), limit=_int(p.get("limit"), 50))

    # hypotheses ------------------------------------------------------------
    async def _m_hyp_list(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c)
        status = p.get("status", "open")
        return self.store.list_hypotheses(tid, None if status == "all" else status, limit=_int(p.get("limit"), 500))  # type: ignore[arg-type]

    async def _m_hyp_add(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, table="hypotheses", write=True)
        self._require_target(tid)  # type: ignore[arg-type]
        extra = {k: p[k] for k in ("domain_skill", "endpoint_or_commit", "boundary", "precommitted_bar",
                                   "assigned_run_id", "status", "code_ref", "created_by_model") if p.get(k) is not None}
        if p.get("hyp_id"):
            existing = self.store.get_hypothesis(p["hyp_id"])
            self.store.authorize_row(c, existing)
        return self.store.upsert_hypothesis(tid, p["title"], p.get("source", "worker"), hyp_id=p.get("hyp_id"), **extra)  # type: ignore[arg-type]

    async def _m_hyp_close(self, p: dict[str, Any], c: CallerContext) -> Any:
        hyp = self.store.get_hypothesis(p["hyp_id"])
        if hyp is None:
            raise NotFound(f"hypothesis {p['hyp_id']}")
        self.store.authorize_row(c, hyp)
        return self.store.close_hypothesis(
            p["hyp_id"], p.get("status", "closed"), proof_flow_id=p.get("proof_flow_id"),
            code_ref=p.get("code_ref"), dead_end=p.get("dead_end"),
        )

    # observations ----------------------------------------------------------
    async def _m_obs_get(self, p: dict[str, Any], c: CallerContext) -> Any:
        row = self.store.get_observation(p["flow_id"])
        if row is None:
            raise NotFound(f"flow {p['flow_id']}")
        self.store.authorize_row(c, row)
        if p.get("body"):
            row = dict(row)
            if row.get("body_ref"):
                bp = Path(self.config.artifacts_dir) / row["body_ref"]  # type: ignore[arg-type]
                if bp.is_file():
                    max_b = _int(p.get("max_bytes"), 65536)
                    row["body"] = bp.read_bytes()[:max_b].decode("utf-8", errors="replace")
            mp = Path(self.config.artifacts_dir) / f"{row.get('target_id') or '_none'}/{row['flow_id']}.meta.json"  # type: ignore[arg-type]
            if mp.is_file():
                meta = json.loads(mp.read_text(encoding="utf-8"))
                row["response_headers"] = meta.get("response", {}).get("headers", {})
        return row

    async def _m_obs_list(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, required=not c.operator)
        return self.store.list_observations(
            tid, host=p.get("host"), method=p.get("method"), status=p.get("status"), actor_profile=p.get("actor_profile"),
            path_shape=p.get("path_shape"), since=p.get("since"), limit=_int(p.get("limit"), 200), offset=_int(p.get("offset"), 0),
        )

    # actor objects ---------------------------------------------------------
    async def _m_obj_add(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, table="actor_objects", write=True)
        self._require_target(tid)  # type: ignore[arg-type]
        return self.store.add_actor_object(
            tid, p["actor"], p["entity_type"], p["field_name"], p["value"],  # type: ignore[arg-type]
            parent_org_id=p.get("parent_org_id"), read_verify_flow_id=p.get("read_verify_flow_id"), canary_token=p.get("canary_token"),
        )

    async def _m_obj_list(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c)
        return self.store.list_actor_objects(tid, p.get("actor"), p.get("entity_type"), limit=_int(p.get("limit"), 500))  # type: ignore[arg-type]

    # claims ----------------------------------------------------------------
    async def _m_claim_submit(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, table="claims", write=True)
        self._require_target(tid)  # type: ignore[arg-type]
        fields_ = {k: p[k] for k in ("hyp_id", "builder_family", "severity_est", "cvss_vector", "cwe", "root_cause_hash",
                                     "precommitted_bar", "repro_cmd") if p.get(k) is not None}
        fields_["builder_run_id"] = p.get("builder_run_id") or c.run_id
        if c.run_id and not fields_.get("builder_family"):
            run = self.store.get_run(c.run_id) or {}
            if run.get("model_family"):
                fields_["builder_family"] = run["model_family"]
        flow_refs = list(p.get("flow_ids") or [])
        for fid in flow_refs:
            obs = self.store.get_observation(fid)
            if obs is None or obs.get("target_id") != tid:
                raise RpcError(E_PARAMS, f"flow {fid} not an observation of {tid}", "invalid_params")
        if flow_refs or p.get("negative_control_flow_ids") or p.get("code_refs") or p.get("notes"):
            fields_["mech_gate_json"] = {
                "flow_ids": flow_refs,
                "negative_controls": list(p.get("negative_control_flow_ids") or []),
                "code_refs": list(p.get("code_refs") or []),
                "notes": p.get("notes"),
            }
        claim = self.store.insert_claim(tid, **fields_)  # type: ignore[arg-type]
        env = PointerEnvelope(event="CLAIM_SUBMITTED", target_id=tid, run_id=c.run_id,  # type: ignore[arg-type]
                              artifact_refs=[claim["claim_id"], *flow_refs], summary=str(p.get("title") or p.get("summary") or "")[:280],
                              metrics={"severity_est": claim.get("severity_est")})
        await self.emit(env)
        return {"claim": claim, "pointer": env.to_dict()}

    async def _m_claim_get(self, p: dict[str, Any], c: CallerContext) -> Any:
        row = self.store.get_claim(p["claim_id"])
        if row is None:
            raise NotFound(f"claim {p['claim_id']}")
        return self.store.authorize_row(c, row)

    async def _m_claim_list(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c, required=not c.operator)
        return self.store.list_claims(tid, p.get("human_status"), limit=_int(p.get("limit"), 200))

    async def _m_decision_record(self, p: dict[str, Any], c: CallerContext) -> Any:
        return self.store.record_decision(
            p["kind"], p.get("decided_by", "operator"), p["action"], target_id=p.get("target_id"),
            run_id=p.get("run_id"), reason=p.get("reason"), flow_refs=p.get("flow_refs") or [],
        )

    async def _m_target_stats(self, p: dict[str, Any], c: CallerContext) -> Any:
        tid = self._target_of(p, c)
        return self.store.get_target_stats(tid)  # type: ignore[arg-type]

    async def _m_pack(self, p: dict[str, Any], c: CallerContext) -> Any:
        from .pack import pack_claim

        res = await asyncio.to_thread(pack_claim, self.store, self.config, p["claim_id"], p.get("out"))
        return res.to_dict()

    # ================================================================== browser proxy
    def proxy_url(self) -> str:
        return f"http://{self.config.browser_proxy_host}:{self.config.browser_proxy_port}"

    def proxy_settings_for(self, target_id: str, run_id: str | None = None) -> dict[str, str]:
        """Playwright ``proxy=`` settings binding a browser context to *target_id*."""
        return {"server": self.proxy_url(), "username": target_id, "password": run_id or self.operator_token}

    def _proxy_identity(self, headers: dict[str, str]) -> tuple[str | None, CallerContext | None]:
        """Resolve (target_id, caller) from Proxy-Authorization.

        username = target_id; password = run_id | operator token | "-".
        Without credentials the operator-bound ``proxy_default_target`` is used.
        """
        auth = headers.get("proxy-authorization", "")
        if auth.lower().startswith("basic "):
            try:
                user, _, pw = base64.b64decode(auth[6:].strip()).decode().partition(":")
            except (ValueError, UnicodeDecodeError):
                return None, None
            if not user:
                return None, None
            try:
                if pw and secrets.compare_digest(pw, self.operator_token):
                    return user, self.store.resolve_caller(operator=True, run_id=None)
                if pw.startswith("run_"):
                    return user, self.store.resolve_caller(operator=False, run_id=pw)
            except ScopeViolation:
                return user, None
            if user == self.proxy_default_target:
                return user, self.store.resolve_caller(operator=True, run_id=None)
            return user, None
        if self.proxy_default_target:
            return self.proxy_default_target, self.store.resolve_caller(operator=True, run_id=None)
        return None, None

    async def _handle_proxy_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.counters["proxy_conns"] += 1
        self._tunnels.add(writer)
        try:
            if self.scope.panic.active:
                await _proxy_reply(writer, 503, "Panic Active")
                return
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=30)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
                return
            if len(head) > PROXY_MAX_HEADER:
                await _proxy_reply(writer, 431, "Request Header Fields Too Large")
                return
            lines = head.decode("latin-1").split("\r\n")
            try:
                method, target, version = lines[0].split(" ", 2)
            except ValueError:
                await _proxy_reply(writer, 400, "Bad Request")
                return
            raw_headers: list[tuple[str, str]] = []
            for ln in lines[1:]:
                if not ln:
                    continue
                k, _, v = ln.partition(":")
                raw_headers.append((k.strip(), v.strip()))
            lower = {k.lower(): v for k, v in raw_headers}
            target_id, caller = self._proxy_identity(lower)
            if not target_id or caller is None:
                await _proxy_reply(writer, 407, "Proxy Authentication Required",
                                   extra={"Proxy-Authenticate": 'Basic realm="hackbot"'})
                return
            try:
                self.store.authorize(caller, target_id=target_id)
                tgt = self._require_target(target_id)
            except (ScopeViolation, NotFound) as exc:
                await _proxy_reply(writer, 407, f"Proxy identity rejected: {exc}",
                                   extra={"Proxy-Authenticate": 'Basic realm="hackbot"'})
                return
            program_id = tgt["program_id"]
            if method.upper() == "CONNECT":
                await self._proxy_connect(reader, writer, target, target_id, program_id)
            else:
                await self._proxy_http(reader, writer, method, target, version, raw_headers, target_id, program_id)
        except (ConnectionError, asyncio.CancelledError):
            pass
        except Exception:  # pragma: no cover
            log.exception("proxy failure")
        finally:
            self._tunnels.discard(writer)
            try:
                writer.close()
            except Exception:
                pass

    async def _proxy_gate(self, url: str, method: str, host: str, port: int, target_id: str, program_id: str,
                          host_header: str | None = None) -> ScopeDecision:
        tgt = self.store.get_target(target_id) or {}
        if int(tgt.get("spent_reqs") or 0) >= int(tgt.get("budget_reqs") or 0):
            d = ScopeDecision.deny("request budget exhausted", "budget", status_code=429)
        elif method == "CONNECT":
            d = await self.scope.preflight_connect(host, port, target_id=target_id, program_id=program_id)
        else:
            d = await self.scope.preflight(url, target_id=target_id, program_id=program_id, method=method, host_header=host_header)
        if d.allowed:
            try:
                await self.scope.limiter.acquire(target_id, None, self.scope.panic)
            except BreakerOpen as exc:
                d = ScopeDecision.deny(str(exc), "breaker", status_code=429)
            except Panicked as exc:
                d = ScopeDecision.deny(f"panic: {exc}", "panic", status_code=503)
        if not d.allowed:
            self._deny(d, target_id=target_id, host=host, port=port, detail=f"proxy {method} {path_shape(url)}")
        return d

    async def _proxy_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, authority: str,
                             target_id: str, program_id: str) -> None:
        host, _, port_s = authority.rpartition(":")
        host = normalize_host(host)
        port = _int(port_s, 443)
        url = f"https://{host}:{port}/"
        d = await self._proxy_gate(url, "CONNECT", host, port, target_id, program_id)
        if not d.allowed:
            await _proxy_reply(writer, d.status_code or 403, f"Blocked by hackbot scope [{d.hook}]: {d.reason}")
            return
        ip = d.resolved_ips[0]
        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=15)
        except (OSError, asyncio.TimeoutError) as exc:
            await _proxy_reply(writer, 502, f"Upstream connect failed: {exc}")
            return
        self._tunnels.add(up_writer)
        self.store.increment_target_reqs(target_id, 1)
        self.store.record_observation(
            program_id=program_id, target_id=target_id, actor_profile="browser_a", host=host,
            url_hash=url_hash(f"connect://{host}:{port}"), method="CONNECT", path_shape=f"{host}:{port}",
            status=200, scope_status="in_scope",
        )
        writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: hackbot\r\n\r\n")
        await writer.drain()
        try:
            await _pipe_both(reader, writer, up_reader, up_writer)
        finally:
            self._tunnels.discard(up_writer)

    async def _proxy_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, method: str, url: str,
                          version: str, raw_headers: list[tuple[str, str]], target_id: str, program_id: str) -> None:
        parts = urlsplit(url)
        if (parts.scheme or "").lower() != "http" or not parts.hostname:
            await _proxy_reply(writer, 400, "Absolute http:// URI required (use CONNECT for https)")
            return
        host = normalize_host(parts.hostname)
        port = parts.port or 80
        host_header = next((v for k, v in raw_headers if k.lower() == "host"), None)
        method = method.upper()
        d = await self._proxy_gate(url, method, host, port, target_id, program_id, host_header=host_header)
        if not d.allowed:
            await _proxy_reply(writer, d.status_code or 403, f"Blocked by hackbot scope [{d.hook}]: {d.reason}")
            return
        lower = {k.lower(): v for k, v in raw_headers}
        if "chunked" in lower.get("transfer-encoding", "").lower():
            await _proxy_reply(writer, 501, "Chunked request bodies not supported by hackbot proxy")
            return
        body_len = _int(lower.get("content-length"), 0)
        body = await reader.readexactly(body_len) if body_len > 0 else b""
        hop = {"proxy-authorization", "proxy-connection", "connection", "keep-alive", "te", "trailer", "upgrade"}
        out_headers = [(k, v) for k, v in raw_headers if k.lower() not in hop]
        present = {k.lower() for k, _ in out_headers}
        for k, v in self.store.get_required_headers(program_id).items():
            if k.lower() not in present:
                out_headers.append((k, v))
        out_headers.append(("Connection", "close"))
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        req_bytes = f"{method} {path} HTTP/1.1\r\n".encode("latin-1")
        req_bytes += "".join(f"{k}: {v}\r\n" for k, v in out_headers).encode("latin-1") + b"\r\n" + body
        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(d.resolved_ips[0], port), timeout=15)
        except (OSError, asyncio.TimeoutError) as exc:
            await _proxy_reply(writer, 502, f"Upstream connect failed: {exc}")
            return
        self._tunnels.add(up_writer)
        self.store.increment_target_reqs(target_id, 1)
        status: int | None = None
        ctype: str | None = None
        try:
            up_writer.write(req_bytes)
            await up_writer.drain()
            try:
                resp_head = await asyncio.wait_for(up_reader.readuntil(b"\r\n\r\n"), timeout=60)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
                await _proxy_reply(writer, 502, "Bad upstream response")
                return
            first, *rest = resp_head.decode("latin-1").split("\r\n")
            try:
                status = int(first.split(" ", 2)[1])
            except (IndexError, ValueError):
                status = None
            for ln in rest:
                if ln.lower().startswith("content-type:"):
                    ctype = ln.split(":", 1)[1].strip()
            writer.write(resp_head)
            await writer.drain()
            await _pipe(up_reader, writer)
        finally:
            self._tunnels.discard(up_writer)
            try:
                up_writer.close()
            except Exception:
                pass
            self.scope.limiter.record_status(target_id, status)
            self.store.record_observation(
                program_id=program_id, target_id=target_id, actor_profile="browser_a", host=host,
                url_hash=url_hash(url), method=method, path_shape=path_shape(url), status=status,
                content_type=ctype, scope_status="in_scope", unreliable=_looks_unreliable(status, {}, b""),
            )


# --------------------------------------------------------------------------- module helpers
def _mask(v: Any) -> str:
    s = str(v or "")
    return "" if not s else (s[:4] + "…" + f"({len(s)})")


def _mask_session(row: dict[str, Any]) -> dict[str, Any]:
    r = dict(row)
    r["cookies_json"] = {k: _mask(v) for k, v in (row.get("cookies_json") or {}).items()}
    r["headers_json"] = {
        k: (_mask(v) if k.lower() in ("authorization", "cookie", "x-api-key", "x-auth-token") else v)
        for k, v in (row.get("headers_json") or {}).items()
    }
    r["jwt_raw"] = _mask(row.get("jwt_raw")) if row.get("jwt_raw") else None
    r["masked"] = True
    return r


_WAF_MARKERS = (b"attention required", b"captcha", b"cf-chl", b"access denied", b"request blocked", b"akamai", b"perimeterx", b"px-captcha")


def _looks_unreliable(status: int | None, headers: dict[str, str], body: bytes) -> bool:
    if status is None:
        return True
    if status in (429, 503, 520, 521, 522, 523, 524):
        return True
    if status in (403, 406, 999):
        low = body[:4096].lower()
        if any(m in low for m in _WAF_MARKERS):
            return True
        if any(k.lower() in ("cf-mitigated", "x-px-block") for k in headers):
            return True
    return False


async def _proxy_reply(writer: asyncio.StreamWriter, code: int, message: str, extra: dict[str, str] | None = None) -> None:
    body = (message + "\n").encode()
    hdrs = {"Content-Type": "text/plain; charset=utf-8", "Content-Length": str(len(body)), "Connection": "close",
            "X-Hackbot-Denied": "1" if code >= 400 else "0", **(extra or {})}
    reason = {403: "Forbidden", 407: "Proxy Authentication Required", 421: "Misdirected Request", 429: "Too Many Requests",
              400: "Bad Request", 431: "Request Header Fields Too Large", 501: "Not Implemented", 502: "Bad Gateway",
              503: "Service Unavailable"}.get(code, "Error")
    head = f"HTTP/1.1 {code} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    try:
        writer.write(head.encode("latin-1") + body)
        await writer.drain()
    except ConnectionError:
        pass


async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await src.read(65536)
            if not chunk:
                break
            dst.write(chunk)
            await dst.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            if dst.can_write_eof():
                dst.write_eof()
        except (OSError, RuntimeError):
            pass


async def _pipe_both(cr: asyncio.StreamReader, cw: asyncio.StreamWriter, ur: asyncio.StreamReader, uw: asyncio.StreamWriter) -> None:
    t1 = asyncio.ensure_future(_pipe(cr, uw))
    t2 = asyncio.ensure_future(_pipe(ur, cw))
    try:
        await asyncio.wait({t1, t2}, return_when=asyncio.ALL_COMPLETED)
    finally:
        for t in (t1, t2):
            t.cancel()
        try:
            uw.close()
        except Exception:
            pass


async def run_daemon(config: HackbotConfig | None = None, *, uds: bool = True, proxy: bool = True) -> None:
    gw = Gateway(config)
    await gw.start(uds=uds, proxy=proxy)
    loop = asyncio.get_running_loop()
    for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if sig is None:
            continue
        try:
            loop.add_signal_handler(sig, gw._stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    await gw._stop.wait()
    await gw.stop()


__all__ = [
    "Gateway",
    "RpcError",
    "not_configured",
    "load_domain_module",
    "run_daemon",
    "ensure_operator_token",
    "operator_token_path",
    "E_PARSE", "E_INVALID", "E_METHOD", "E_PARAMS", "E_INTERNAL", "E_SCOPE", "E_DENIED",
    "E_NOT_CONFIGURED", "E_NOT_FOUND", "E_PANIC", "E_AUTH",
]
