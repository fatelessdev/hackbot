"""Daemon Engine WebSocket IPC client (exact daemon-v2 wire contract) + ResourcePool.

Transport: ``ws://<ipc_host>:<port>`` (default 27690, fallback 27654) with
``Authorization: Bearer <token>`` read from ``~/.daemon/ipc-token``
(Windows: ``%LOCALAPPDATA%\\Daemon\\ipc-token``; env ``ZERON_IPC_TOKEN`` overrides).

Framing (matches ``daemon-v2/crates/rpc/src/lib.rs`` — ``id`` is a ``u64``)::

    client -> server: {"id": 1, "method": "<Method>", "params": {...}}
                      {"id": 1, "cancel": true}                    (stop stream)
    server -> client: {"id": 1, "ok": <value>}                     (unary ok)
                      {"id": 1, "err": <error>}                    (unary/stream err)
                      {"id": 1, "item": <value>}                   (stream item)
                      {"id": 1, "done": true}                      (stream end)

Key daemon-v2 RPC methods used by Hackbot:
    * ``LocalDevice`` -> ``{"deviceId": "..."}``
    * ``WatchChats`` / ``WatchSessions`` -> first-item snapshot + cancel
    * ``Mutate`` (``op: "createChat"``) -> creates chat with ``config.modelOptions``
      (``scriptMode`` + ``droidSession``), followed by ``op: "renameChat"`` for title
    * ``QueueCommand`` (``command.type: "SendMessage"``) -> durable turn send
    * ``QueueMessage`` (``holdForTurnEnd: true``) -> queued send when chat has ``pendingInput``
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Callable

from .config import HackbotConfig, get_config

log = logging.getLogger("hackbot.ipc")

# ---- wire constants (exact daemon-v2 crates/rpc/src/lib.rs names) ---------------
M_LOCAL_DEVICE = "LocalDevice"
M_ENGINE_INFO = "EngineInfo"
M_WATCH_CHATS = "WatchChats"
M_WATCH_SESSIONS = "WatchSessions"
M_MUTATE = "Mutate"
M_QUEUE_COMMAND = "QueueCommand"
M_QUEUE_MESSAGE = "QueueMessage"

CMD_TYPE_SEND = "SendMessage"
OP_CREATE_CHAT = "createChat"
OP_RENAME_CHAT = "renameChat"

DEFAULT_DROID_HARNESS = "acp.daemon-droid"
FALSIFIER_SKILL = "bb-falsify"
TOOL_EXECUTION_MODES = ("direct_only", "script_only")
SCRIPT_MODES = ("on", "off")


class IpcError(Exception):
    def __init__(self, message: str, code: Any = None, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.data = data


# ---------------------------------------------------------------------------- droid session
def _normalize_script_mode(value: str | bool | None) -> str | None:
    """Normalize script mode to daemon-v2's ``modelOptions.scriptMode`` (``"on"`` | ``"off"``)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "on" if value else "off"
    low = str(value).strip().lower()
    if low in ("on", "script_only", "true"):
        return "on"
    if low in ("off", "direct_only", "false"):
        return "off"
    raise ValueError(f"scriptMode must be one of {SCRIPT_MODES} or {TOOL_EXECUTION_MODES}, got {value!r}")


def build_droid_session(
    *,
    allowed_skills: list[str] | None = None,
    droid_shield_enabled: bool | None = None,
    restrict_tool_ids: list[str] | None = None,
    tool_execution_mode: str | None = None,
) -> dict[str, Any]:
    """Canonical camelCase droidSession object (omits unset keys)."""
    out: dict[str, Any] = {}
    if allowed_skills is not None:
        out["allowedSkills"] = list(allowed_skills)
    if droid_shield_enabled is not None:
        out["droidShieldEnabled"] = bool(droid_shield_enabled)
    if restrict_tool_ids is not None:
        out["restrictToolIds"] = list(restrict_tool_ids)
    if tool_execution_mode is not None:
        if tool_execution_mode not in TOOL_EXECUTION_MODES:
            raise ValueError(f"toolExecutionMode must be one of {TOOL_EXECUTION_MODES}")
        out["toolExecutionMode"] = tool_execution_mode
    return out


def _normalize_droid_session(ds: dict[str, Any] | None) -> dict[str, Any] | None:
    if ds is None:
        return None
    snake = {
        "allowed_skills": "allowedSkills",
        "droid_shield_enabled": "droidShieldEnabled",
        "restrict_tool_ids": "restrictToolIds",
        "tool_execution_mode": "toolExecutionMode",
    }
    norm = {snake.get(k, k): v for k, v in ds.items()}
    mode = norm.get("toolExecutionMode")
    if mode is not None and mode not in TOOL_EXECUTION_MODES:
        raise ValueError(f"toolExecutionMode must be one of {TOOL_EXECUTION_MODES}")
    return norm


def build_mcp_droid_session(
    *,
    allowed_skills: list[str] | None = None,
    droid_shield_enabled: bool | None = None,
    restrict_tool_ids: list[str] | None = None,
    tool_execution_mode: str | None = None,
) -> dict[str, Any]:
    """Payload fragment for the Zeron MCP ``create_chat`` tool: ``{"droid_session": {...}}``.

    Same object that IPC places at ``config.modelOptions.droidSession``.
    """
    return {
        "droid_session": build_droid_session(
            allowed_skills=allowed_skills,
            droid_shield_enabled=droid_shield_enabled,
            restrict_tool_ids=restrict_tool_ids,
            tool_execution_mode=tool_execution_mode,
        )
    }


def build_create_chat_params(
    project_id: str | None,
    cwd: str,
    harness: str,
    model: str,
    reasoning: str | None,
    prompt: str = "",
    droid_session: dict[str, Any] | None = None,
    kind: str = "subagent",
    title: str | None = None,
    *,
    chat_id: str | None = None,
    device_id: str | None = None,
    parent_chat_id: str | None = None,
    script_mode: str | bool | None = None,
    sandbox: str | None = None,
    access: str | None = None,
) -> dict[str, Any]:
    """Build a daemon-v2 ``Mutate`` (``op: "createChat"``) payload.

    ``prompt`` and ``title`` are accepted for API compatibility (used by
    :meth:`DaemonIpcClient.create_chat` to dispatch ``renameChat`` and the
    initial ``SendMessage`` via ``QueueCommand``), while ``createChat`` itself
    carries ``config`` (including ``modelOptions.scriptMode`` and
    ``modelOptions.droidSession``).
    """
    del prompt, title  # title uses renameChat; prompt uses QueueCommand(SendMessage)
    config: dict[str, Any] = {
        "harness": harness,
        "model": model,
    }
    if reasoning:
        config["reasoning"] = reasoning
    if sandbox:
        config["sandbox"] = sandbox
    if access:
        config["access"] = access

    model_options: dict[str, Any] = {}
    ds = _normalize_droid_session(droid_session)
    if ds:
        model_options["droidSession"] = ds
        if script_mode is None and ds.get("toolExecutionMode"):
            model_options["scriptMode"] = _normalize_script_mode(ds["toolExecutionMode"])
    sm = _normalize_script_mode(script_mode)
    if sm is not None:
        model_options["scriptMode"] = sm
    if model_options:
        config["modelOptions"] = model_options

    params: dict[str, Any] = {
        "op": OP_CREATE_CHAT,
        "chatId": chat_id or str(uuid.uuid4()),
        "config": config,
    }
    if device_id:
        params["deviceId"] = device_id
    if project_id:
        params["spaceId"] = project_id
    if cwd:
        params["cwd"] = cwd
    if parent_chat_id:
        params["parentChatId"] = parent_chat_id
        params["childKind"] = "side" if kind == "side" else "subagent"
    return params


def is_awaiting_input(chat_state: dict[str, Any] | None) -> bool:
    """True when the chat/session has a pending input request (``pendingInput``)."""
    if not chat_state:
        return False
    if isinstance(chat_state, dict):
        session = chat_state.get("session")
        if isinstance(session, dict) and session.get("pendingInput"):
            return True
        chat = chat_state.get("chat", chat_state)
        if isinstance(chat, dict):
            if chat.get("pendingInput"):
                return True
            status = str(chat.get("status") or chat.get("state") or "")
            if status in ("awaitingInput", "awaiting_input", "waiting_for_input"):
                return True
    return False


def read_ipc_token(config: HackbotConfig | None = None) -> str:
    env = os.environ.get("ZERON_IPC_TOKEN")
    if env:
        return env.strip()
    cfg = config or get_config()
    p = Path(cfg.ipc_token_path)
    try:
        return p.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise IpcError(f"cannot read daemon IPC token at {p}: {exc}") from exc


# ---------------------------------------------------------------------------- client
class DaemonIpcClient:
    """Async WebSocket client speaking the daemon-v2 RPC wire contract."""

    def __init__(
        self,
        config: HackbotConfig | None = None,
        *,
        host: str | None = None,
        ports: tuple[int, ...] | None = None,
        token: str | None = None,
        request_timeout_s: float = 30.0,
    ) -> None:
        self.config = config or get_config()
        self.host = host or self.config.ipc_host
        self.ports = ports or (self.config.ipc_port, self.config.ipc_fallback_port)
        self._token = token
        self.request_timeout_s = request_timeout_s
        self.connected_url: str | None = None
        self._device_id: str | None = None
        self._ws: Any = None
        self._reader: asyncio.Task[None] | None = None
        self._next_id: int = 0
        self._pending: dict[int, asyncio.Future[Any]] = {}
        self._stream_first: set[int] = set()
        self._event_handlers: list[Callable[[dict[str, Any]], Any]] = []
        self.events: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1024)

    def _alloc_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def on_event(self, cb: Callable[[dict[str, Any]], Any]) -> None:
        self._event_handlers.append(cb)

    async def connect(self) -> str:
        try:
            import websockets  # type: ignore
        except ImportError as exc:
            raise IpcError(f"websockets package not installed: {exc}") from exc

        token = self._token if self._token is not None else read_ipc_token(self.config)
        headers = {"Authorization": f"Bearer {token}"}
        last_err: Exception | None = None
        for port in dict.fromkeys(self.ports):
            url = f"ws://{self.host}:{port}"
            try:
                # websockets >=14 uses additional_headers; <=13 uses extra_headers
                try:
                    ws = await websockets.connect(url, additional_headers=headers, open_timeout=5)
                except TypeError:
                    ws = await websockets.connect(url, extra_headers=headers, open_timeout=5)
                self._ws = ws
                self.connected_url = url
                self._reader = asyncio.create_task(self._read_loop())
                return url
            except Exception as exc:
                last_err = exc
        raise IpcError(f"could not connect to daemon IPC on {self.host}:{self.ports}: {last_err}")

    async def close(self) -> None:
        if self._reader is not None:
            self._reader.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._reader
            self._reader = None
        if self._ws is not None:
            with contextlib.suppress(Exception):
                await self._ws.close()
            self._ws = None
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(IpcError("IPC client closed"))
        self._pending.clear()
        self._stream_first.clear()

    async def __aenter__(self) -> "DaemonIpcClient":
        await self.connect()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    @staticmethod
    def _error_from_frame(err: Any) -> IpcError:
        if isinstance(err, dict):
            return IpcError(str(err.get("message", err)), err.get("code"), err.get("data"))
        return IpcError(str(err))

    async def _read_loop(self) -> None:
        assert self._ws is not None
        try:
            async for raw in self._ws:
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                raw_mid = msg.get("id")
                key: int | None = None
                if isinstance(raw_mid, int) and not isinstance(raw_mid, bool):
                    key = raw_mid
                elif isinstance(raw_mid, str) and raw_mid.isdigit():
                    key = int(raw_mid)
                if key is not None and key in self._pending:
                    fut = self._pending.get(key)
                    if fut is None or fut.done():
                        continue
                    if "err" in msg and msg["err"] is not None:
                        self._pending.pop(key, None)
                        self._stream_first.discard(key)
                        fut.set_exception(self._error_from_frame(msg["err"]))
                    elif "error" in msg and msg["error"] is not None:
                        self._pending.pop(key, None)
                        self._stream_first.discard(key)
                        fut.set_exception(self._error_from_frame(msg["error"]))
                    elif key in self._stream_first and "item" in msg:
                        self._pending.pop(key, None)
                        self._stream_first.discard(key)
                        fut.set_result(msg["item"])
                    elif "ok" in msg:
                        self._pending.pop(key, None)
                        self._stream_first.discard(key)
                        fut.set_result(msg["ok"])
                    elif "result" in msg:
                        self._pending.pop(key, None)
                        self._stream_first.discard(key)
                        fut.set_result(msg["result"])
                    elif msg.get("done") is True:
                        self._pending.pop(key, None)
                        self._stream_first.discard(key)
                        fut.set_result(None)
                    continue
                for cb in list(self._event_handlers):
                    try:
                        r = cb(msg)
                        if asyncio.iscoroutine(r):
                            await r
                    except Exception:  # pragma: no cover
                        log.exception("IPC event handler failed")
                if self.events.full():
                    with contextlib.suppress(asyncio.QueueEmpty):
                        self.events.get_nowait()
                self.events.put_nowait(msg)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(IpcError(f"IPC connection lost: {exc}"))
            self._pending.clear()
            self._stream_first.clear()

    async def request(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> Any:
        """Unary daemon-v2 RPC call: ``{id: u64, method, params}`` -> ``{id, ok | err}``."""
        if self._ws is None:
            await self.connect()
        mid = self._alloc_id()
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[mid] = fut
        await self._ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        try:
            return await asyncio.wait_for(fut, timeout=timeout_s or self.request_timeout_s)
        finally:
            self._pending.pop(mid, None)

    async def snapshot(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> Any:
        """Subscribe to a daemon-v2 ``Watch*`` stream, take the initial snapshot item, then cancel."""
        if self._ws is None:
            await self.connect()
        mid = self._alloc_id()
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[mid] = fut
        self._stream_first.add(mid)
        await self._ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        try:
            return await asyncio.wait_for(fut, timeout=timeout_s or self.request_timeout_s)
        finally:
            self._pending.pop(mid, None)
            self._stream_first.discard(mid)
            with contextlib.suppress(Exception):
                await self._ws.send(json.dumps({"id": mid, "cancel": True}))

    # ------------------------------------------------------------------ typed helpers
    async def local_device_id(self) -> str:
        if self._device_id:
            return self._device_id
        res = await self.request(M_LOCAL_DEVICE, {})
        if isinstance(res, dict) and res.get("deviceId"):
            self._device_id = str(res["deviceId"])
            return self._device_id
        raise IpcError(f"unexpected LocalDevice reply: {res!r}")

    async def list_chats(self) -> list[dict[str, Any]]:
        snap = await self.snapshot(M_WATCH_CHATS, {})
        if isinstance(snap, list):
            return [c for c in snap if isinstance(c, dict)]
        if isinstance(snap, dict) and isinstance(snap.get("chats"), list):
            return [c for c in snap["chats"] if isinstance(c, dict)]
        return []

    async def list_sessions(self) -> list[dict[str, Any]]:
        snap = await self.snapshot(M_WATCH_SESSIONS, {})
        if isinstance(snap, list):
            return [s for s in snap if isinstance(s, dict)]
        if isinstance(snap, dict) and isinstance(snap.get("sessions"), list):
            return [s for s in snap["sessions"] if isinstance(s, dict)]
        return []

    async def get_chat(self, chat_id: str) -> dict[str, Any]:
        """Return ``{"chat": ..., "session": ...}`` for *chat_id* via WatchChats + WatchSessions."""
        chats = await self.list_chats()
        chat = next((c for c in chats if c.get("id") == chat_id or c.get("chatId") == chat_id), None)
        if chat is None:
            raise IpcError(f"chat {chat_id} not found", code="not_found")
        sessions = await self.list_sessions()
        sess = next((s for s in sessions if s.get("chatId") == chat_id), None)
        return {"chat": chat, "session": sess}

    async def create_chat(
        self,
        project_id: str | None,
        cwd: str,
        harness: str,
        model: str,
        reasoning: str | None,
        prompt: str,
        droid_session: dict[str, Any] | None = None,
        kind: str = "subagent",
        title: str | None = None,
        *,
        device_id: str | None = None,
        parent_chat_id: str | None = None,
        script_mode: str | bool | None = None,
        sandbox: str | None = None,
        access: str | None = None,
    ) -> dict[str, Any]:
        """Create a chat via ``Mutate(op="createChat")``, optionally rename it,
        and dispatch *prompt* via ``QueueCommand``.
        """
        dev_id = device_id or await self.local_device_id()
        chat_id = str(uuid.uuid4())
        params = build_create_chat_params(
            project_id,
            cwd,
            harness,
            model,
            reasoning,
            prompt,
            droid_session,
            kind,
            title,
            chat_id=chat_id,
            device_id=dev_id,
            parent_chat_id=parent_chat_id,
            script_mode=script_mode,
            sandbox=sandbox,
            access=access,
        )
        created = await self.request(M_MUTATE, params)
        if title and title.strip():
            await self.request(
                M_MUTATE,
                {"op": OP_RENAME_CHAT, "chatId": chat_id, "title": title.strip()},
            )
        cmd_reply: Any = None
        if prompt:
            cmd_reply = await self.request(
                M_QUEUE_COMMAND,
                {"chatId": chat_id, "command": {"type": CMD_TYPE_SEND, "text": prompt}},
            )
        return {"chatId": chat_id, "mutate": created, "initialCommand": cmd_reply}

    async def send_message(self, chat_id: str, text: str, hold_for_turn_end: bool = False) -> dict[str, Any]:
        """Send *text*. If the chat is awaiting input (``pendingInput``) or
        ``hold_for_turn_end`` is requested, route through ``QueueMessage`` so the
        pending question is never implicitly answered."""
        state: dict[str, Any] | None = None
        with contextlib.suppress(IpcError, asyncio.TimeoutError):
            state = await self.get_chat(chat_id)
        if hold_for_turn_end or is_awaiting_input(state):
            res = await self.request(
                M_QUEUE_MESSAGE,
                {"chatId": chat_id, "text": text, "holdForTurnEnd": True},
            )
            return {"method": M_QUEUE_MESSAGE, "result": res}
        res = await self.request(
            M_QUEUE_COMMAND,
            {"chatId": chat_id, "command": {"type": CMD_TYPE_SEND, "text": text}},
        )
        return {"method": M_QUEUE_COMMAND, "result": res}

    async def spawn_detached_falsifier(
        self,
        claim_id: str,
        target_id: str,
        cwd: str,
        model: str,
        reasoning: str | None,
        prompt: str,
        *,
        project_id: str | None = None,
        harness: str = DEFAULT_DROID_HARNESS,
        restrict_tool_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Detached falsifier chat: skills locked to bb-falsify, shield off, direct tools only."""
        ds = build_droid_session(
            allowed_skills=[FALSIFIER_SKILL],
            droid_shield_enabled=False,
            restrict_tool_ids=restrict_tool_ids,
            tool_execution_mode="direct_only",
        )
        header = f"[FALSIFY claim={claim_id} target={target_id}]\n"
        return await self.create_chat(
            project_id,
            cwd,
            harness,
            model,
            reasoning,
            header + prompt,
            droid_session=ds,
            kind="detached",
            title=f"falsify {claim_id}",
            script_mode="off",
        )


# ---------------------------------------------------------------------------- resource pool
RESOURCE_CLASSES = ("light_io", "browser", "heavy_compute")


@dataclass
class ResourcePool:
    """Async semaphore coordinator for run resource classes."""

    light_io: int = 4
    browser: int = 2
    heavy_compute: int = 1
    _sems: dict[str, asyncio.Semaphore] = field(default_factory=dict, init=False, repr=False)
    _in_use: dict[str, int] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        for name in RESOURCE_CLASSES:
            self._sems[name] = asyncio.Semaphore(int(getattr(self, name)))
            self._in_use[name] = 0

    @classmethod
    def from_config(cls, config: HackbotConfig | None = None) -> "ResourcePool":
        c = config or get_config()
        return cls(light_io=c.max_light_io, browser=c.max_browser, heavy_compute=c.max_heavy_compute)

    @contextlib.asynccontextmanager
    async def slot(self, resource_class: str = "light_io", timeout_s: float | None = None) -> AsyncIterator[None]:
        if resource_class not in self._sems:
            raise ValueError(f"unknown resource class {resource_class!r}; expected {RESOURCE_CLASSES}")
        sem = self._sems[resource_class]
        if timeout_s is None:
            await sem.acquire()
        else:
            await asyncio.wait_for(sem.acquire(), timeout=timeout_s)
        self._in_use[resource_class] += 1
        try:
            yield
        finally:
            self._in_use[resource_class] -= 1
            sem.release()

    def available(self, resource_class: str) -> int:
        return int(getattr(self, resource_class)) - self._in_use[resource_class]

    def snapshot(self) -> dict[str, dict[str, int]]:
        return {n: {"limit": int(getattr(self, n)), "in_use": self._in_use[n]} for n in RESOURCE_CLASSES}


__all__ = [
    "DaemonIpcClient",
    "IpcError",
    "ResourcePool",
    "build_droid_session",
    "build_mcp_droid_session",
    "build_create_chat_params",
    "is_awaiting_input",
    "read_ipc_token",
    "DEFAULT_DROID_HARNESS",
    "FALSIFIER_SKILL",
    "SCRIPT_MODES",
    "TOOL_EXECUTION_MODES",
]
