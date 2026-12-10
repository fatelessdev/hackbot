"""Daemon Engine WebSocket IPC client (exact daemon-v2 wire contract) + ResourcePool.

Transport: ``ws://<ipc_host>:<port>`` (``ZERON_IPC_PORT``, default 27690 = Daemon's
``daemon_identity::ENGINE_PORT``; then ``config.ipc_fallback_port``) with
``Authorization: Bearer <token>`` read from ``{ZERON_DATA_DIR}/ipc-token`` (default
``~/.daemon/ipc-token``; Windows ``%LOCALAPPDATA%\\Daemon\\ipc-token``; env
``ZERON_IPC_TOKEN`` overrides).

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
    * ``QueueCommand`` (``command: {"kind": "run", "messageId", "request": RunRequest}``)
      -> durable turn send (``SessionCommandPayload`` in ``crates/proto/src/rpc.rs``)
    * ``QueueMessage`` (``holdForTurnEnd: true``) -> queued send when chat has ``pendingInput``
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from hackbot.core.config import (
    DEFAULT_DROID_HARNESS as _CFG_DROID_HARNESS,
    HACKBOT_HQ_SECTION,
    HACKBOT_SANDBOX_PROFILE,
    HACKBOT_WORKSTREAM_PROFILE,
    HackbotConfig,
    daemon_route,
    get_config,
    restrict_tool_ids_for,
)

log = logging.getLogger("hackbot.ipc")

# ---- wire constants (exact daemon-v2 crates/rpc/src/lib.rs names) ---------------
M_LOCAL_DEVICE = "LocalDevice"
M_ENGINE_INFO = "EngineInfo"
M_WATCH_CHATS = "WatchChats"
M_WATCH_SESSIONS = "WatchSessions"
M_MUTATE = "Mutate"
M_QUEUE_COMMAND = "QueueCommand"
M_QUEUE_MESSAGE = "QueueMessage"
M_LAUNCH_DROID_WORKSTREAM = "LaunchDroidWorkstream"
M_BIND_DROID_SESSION = "BindDroidSession"

CMD_KIND_RUN = "run"
DEFAULT_SANDBOX_LEVEL = "workspace-write"
SANDBOX_LEVELS = ("read-only", "workspace-write", "danger-full-access")
OP_CREATE_CHAT = "createChat"
OP_RENAME_CHAT = "renameChat"
OP_CHANGE_SIDEBAR_PIN = "changeSidebarPin"

DEFAULT_DROID_HARNESS = _CFG_DROID_HARNESS
TOOL_EXECUTION_MODES = ("direct_only", "script_only")
SCRIPT_MODES = ("on", "off")
SANDBOX_PROFILE_AIRGAP = HACKBOT_SANDBOX_PROFILE
WORKSTREAM_PROFILE_HQ = HACKBOT_WORKSTREAM_PROFILE
MISSION_MODE_V2 = "v2"
CAP_TOKEN_KEY = "hbCapToken"
HACKBOT_HQ_SECTION_ID = "sec_hackbot_hq"
HACKBOT_HQ_SECTION_NAME = HACKBOT_HQ_SECTION
# websockets defaults to 1 MiB (1,048,576 bytes), which drops large WatchDocMessages snapshots with 1009.
DEFAULT_IPC_MAX_SIZE_BYTES = 32 * 1024 * 1024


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
    sandbox_profile: str | None = None,
    allow_subagents_in_scripts: bool | None = None,
    mcp_servers: list[dict[str, Any]] | None = None,
    autonomy_level: str | None = None,
    script_mode: str | bool | None = None,
    hb_cap_token: str | None = None,
    workstream_profile: str | None = None,
    disable_builtin_skills: bool | None = None,
    hb_sandbox: dict[str, Any] | None = None,
    hb_stop_hook: dict[str, Any] | None = None,
    hb_pre_compact_hook: dict[str, Any] | None = None,
    orchestrator_compaction_token_limit: int | None = None,
) -> dict[str, Any]:
    """Canonical camelCase droidSession object (omits unset keys)."""
    out: dict[str, Any] = {}
    if workstream_profile is not None:
        out["workstreamProfile"] = str(workstream_profile)
    if disable_builtin_skills is not None:
        out["disableBuiltinSkills"] = bool(disable_builtin_skills)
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
    if sandbox_profile is not None:
        out["sandboxProfile"] = str(sandbox_profile)
    if allow_subagents_in_scripts is not None:
        out["allowSubagentsInScripts"] = bool(allow_subagents_in_scripts)
    if mcp_servers is not None:
        # Droid's session/new takes an array (droid-sdk McpServerConfigSchema.array()).
        out["mcpServers"] = list(mcp_servers)
    if autonomy_level is not None:
        out["autonomyLevel"] = str(autonomy_level)
    if script_mode is not None:
        out["scriptMode"] = _normalize_script_mode(script_mode)
    if hb_cap_token:
        out["hbCapToken"] = str(hb_cap_token)
    if hb_sandbox:
        out["hbSandbox"] = dict(hb_sandbox)  # ADR-0011: network, program cache, tools, hosts file, surface
    if hb_stop_hook:
        out["hbStopHook"] = dict(hb_stop_hook)
    if hb_pre_compact_hook:
        out["hbPreCompactHook"] = dict(hb_pre_compact_hook)
    if orchestrator_compaction_token_limit is not None:
        out["orchestratorCompactionTokenLimit"] = int(orchestrator_compaction_token_limit)
    return out


def _normalize_droid_session(ds: dict[str, Any] | None) -> dict[str, Any] | None:
    if ds is None:
        return None
    snake = {
        "allowed_skills": "allowedSkills",
        "droid_shield_enabled": "droidShieldEnabled",
        "restrict_tool_ids": "restrictToolIds",
        "tool_execution_mode": "toolExecutionMode",
        "sandbox_profile": "sandboxProfile",
        "allow_subagents_in_scripts": "allowSubagentsInScripts",
        "mcp_servers": "mcpServers",
        "autonomy_level": "autonomyLevel",
        "script_mode": "scriptMode",
        "hb_cap_token": CAP_TOKEN_KEY,
        "workstream_profile": "workstreamProfile",
        "disable_builtin_skills": "disableBuiltinSkills",
        "hb_sandbox": "hbSandbox",
        "hb_stop_hook": "hbStopHook",
        "hb_pre_compact_hook": "hbPreCompactHook",
    }
    norm = {snake.get(k, k): v for k, v in ds.items()}
    mode = norm.get("toolExecutionMode")
    if mode is not None and mode not in TOOL_EXECUTION_MODES:
        raise ValueError(f"toolExecutionMode must be one of {TOOL_EXECUTION_MODES}")
    return norm


def split_cap_token(ds: dict[str, Any] | None) -> tuple[dict[str, Any] | None, str | None]:
    """Return ``(droidSession without hbCapToken, token)``.

    ``createChat`` config is a Loro-synced ``ChatConfig`` replicated to every
    paired device, so the capability token may only travel in per-run payloads.
    """
    norm = _normalize_droid_session(ds)
    if norm is None:
        return None, None
    token = norm.pop(CAP_TOKEN_KEY, None)
    return norm, (str(token) if token else None)


def with_run_cap_token(config: dict[str, Any] | None, token: str | None) -> dict[str, Any]:
    """Copy of *config* whose ``modelOptions.droidSession`` carries *token* (for a single run)."""
    cfg = dict(config or {})
    if not token:
        return cfg
    model_options = dict(cfg.get("modelOptions") or {})
    model_options["droidSession"] = {**dict(model_options.get("droidSession") or {}), CAP_TOKEN_KEY: token}
    cfg["modelOptions"] = model_options
    return cfg


def build_airgap_droid_session(
    *,
    role: str = "agent",
    allowed_skills: list[str] | None = None,
    allow_subagents: bool = False,
    allow_subagents_in_scripts: bool = False,
    script_mode: str | bool = "off",
    autonomy_level: str = "high",
    droid_shield_enabled: bool = False,
    hb_cap_token: str | None = None,
    hb_sandbox: dict[str, Any] | None = None,
    hb_stop_hook: dict[str, Any] | None = None,
    hb_pre_compact_hook: dict[str, Any] | None = None,
    allow_live_web_tools: bool = True,
) -> dict[str, Any]:
    """Build hardened ``hackbot-airgap`` droidSession forcing default-deny tools, zero MCP, and Droid Shield off (§3.7 #1)."""
    sm = _normalize_script_mode(script_mode) or "off"
    tools = restrict_tool_ids_for(
        role,
        allow_subagents=allow_subagents,
        allow_live_web_tools=allow_live_web_tools,
    )
    return build_droid_session(
        allowed_skills=allowed_skills,
        droid_shield_enabled=droid_shield_enabled,
        restrict_tool_ids=tools,
        sandbox_profile=SANDBOX_PROFILE_AIRGAP,
        allow_subagents_in_scripts=bool(allow_subagents_in_scripts and sm == "on"),
        mcp_servers=[],
        autonomy_level=autonomy_level,
        script_mode=sm,
        hb_cap_token=hb_cap_token,
        hb_sandbox=hb_sandbox,
        hb_stop_hook=hb_stop_hook,
        hb_pre_compact_hook=hb_pre_compact_hook,
        workstream_profile=WORKSTREAM_PROFILE_HQ,
        disable_builtin_skills=True,
    )


def build_workstream_launch_options(
    *,
    role: str = "agent",
    model_id: str,
    reasoning_effort: str = "high",
    script_mode: str | bool = "off",
    allow_subagents: bool = False,
    allow_subagents_in_scripts: bool = False,
    autonomy_level: str = "high",
    droid_shield_enabled: bool = False,
    allowed_skills: list[str] | None = None,
    hb_cap_token: str | None = None,
    hb_sandbox: dict[str, Any] | None = None,
    hb_stop_hook: dict[str, Any] | None = None,
    hb_pre_compact_hook: dict[str, Any] | None = None,
    orchestrator_compaction_token_limit: int | None = None,
) -> dict[str, Any]:
    """Build explicit per-run parameters matching daemon-v2 ``workstream_launch.rs`` overrides."""
    sm = _normalize_script_mode(script_mode) or "off"
    tools = restrict_tool_ids_for(role, allow_subagents=allow_subagents)
    ds = build_airgap_droid_session(
        role=role,
        allowed_skills=allowed_skills,
        allow_subagents=allow_subagents,
        allow_subagents_in_scripts=allow_subagents_in_scripts,
        script_mode=sm,
        autonomy_level=autonomy_level,
        droid_shield_enabled=droid_shield_enabled,
        hb_cap_token=hb_cap_token,
        hb_sandbox=hb_sandbox,
        hb_pre_compact_hook=hb_pre_compact_hook,
    )
    if orchestrator_compaction_token_limit is not None:
        ds["orchestratorCompactionTokenLimit"] = int(orchestrator_compaction_token_limit)
    return {
        "autonomyLevel": autonomy_level,
        "sandboxProfile": SANDBOX_PROFILE_AIRGAP,
        "modelId": model_id,
        "reasoningEffort": reasoning_effort,
        "scriptMode": sm,
        "allowSubagentsInScripts": bool(allow_subagents_in_scripts and sm == "on"),
        "mcpServers": [],
        "restrictToolIds": tools,
        "workstreamProfile": WORKSTREAM_PROFILE_HQ,
        "disableBuiltinSkills": True,
        "droidSession": ds,
    }


def build_sidebar_section_create_params(
    *,
    section_id: str = HACKBOT_HQ_SECTION_ID,
    name: str = HACKBOT_HQ_SECTION_NAME,
) -> dict[str, Any]:
    """Wire payload matching daemon-v2 ``SidebarPinChange::Section { change: Create { id, name } }``."""
    return {
        "op": OP_CHANGE_SIDEBAR_PIN,
        "change": {
            "action": "section",
            "change": {"action": "create", "id": section_id, "name": name},
        },
    }


def build_sidebar_section_assign_params(
    session_id: str,
    *,
    section_id: str | None = HACKBOT_HQ_SECTION_ID,
    after: str | None = None,
    before: str | None = None,
) -> dict[str, Any]:
    """Wire payload matching daemon-v2 ``SidebarPinChange::Section { change: Assign { ... } }``."""
    assign: dict[str, Any] = {
        "action": "assign",
        "sessionId": session_id,
        "sectionId": section_id,
    }
    if after is not None:
        assign["after"] = after
    if before is not None:
        assign["before"] = before
    return {
        "op": OP_CHANGE_SIDEBAR_PIN,
        "change": {
            "action": "section",
            "change": assign,
        },
    }


async def ensure_hackbot_hq_section(
    ipc_client: Any,
    *,
    section_id: str = HACKBOT_HQ_SECTION_ID,
    name: str = HACKBOT_HQ_SECTION_NAME,
) -> Any:
    """Create (idempotently) the native ``Hackbot HQ`` sidebar section on daemon-v2."""
    params = build_sidebar_section_create_params(section_id=section_id, name=name)
    return await ipc_client.request(M_MUTATE, params)


async def assign_session_to_hackbot_hq(
    ipc_client: Any,
    session_id: str,
    *,
    section_id: str = HACKBOT_HQ_SECTION_ID,
) -> Any:
    """Place a Hackbot chat/workstream session under the native ``Hackbot HQ`` sidebar section."""
    params = build_sidebar_section_assign_params(session_id, section_id=section_id)
    return await ipc_client.request(M_MUTATE, params)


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
    mission_mode: str | None = None,
    extra_model_options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a daemon-v2 ``Mutate`` (``op: "createChat"``) payload.

    ``prompt`` and ``title`` are accepted for API compatibility (used by
    :meth:`DaemonIpcClient.create_chat` to dispatch ``renameChat`` and the
    initial run via ``QueueCommand``), while ``createChat`` itself carries
    ``config`` (daemon-v2 ``ChatConfig``: ``sandbox`` is a required
    ``SandboxLevel``; ``modelOptions.scriptMode`` / ``modelOptions.droidSession``).
    The ``hackbot-airgap`` profile belongs in ``droidSession.sandboxProfile``.
    ``hbCapToken`` is always stripped: this config is synced chat state.
    """
    del prompt, title  # title uses renameChat; prompt uses QueueCommand(kind=run)
    level = sandbox or DEFAULT_SANDBOX_LEVEL
    if level not in SANDBOX_LEVELS:
        raise ValueError(f"sandbox must be one of {SANDBOX_LEVELS} (SandboxLevel), got {level!r}")
    config: dict[str, Any] = {
        "harness": harness,
        "model": model,
        "sandbox": level,
    }
    if reasoning:
        config["reasoning"] = reasoning
    if access:
        config["access"] = access

    model_options: dict[str, Any] = {}
    ds, _token = split_cap_token(droid_session)
    if ds:
        model_options["droidSession"] = ds
        if script_mode is None and ds.get("toolExecutionMode"):
            model_options["scriptMode"] = _normalize_script_mode(ds["toolExecutionMode"])
    sm = _normalize_script_mode(script_mode)
    if sm is not None:
        model_options["scriptMode"] = sm
    if mission_mode:
        model_options["missionMode"] = str(mission_mode)
    for key, value in (extra_model_options or {}).items():
        if key != "droidSession":
            model_options[key] = value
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


def build_run_command_params(
    chat_id: str,
    prompt: str,
    *,
    config: dict[str, Any] | None = None,
    cwd: str | None = None,
    message_id: str | None = None,
) -> dict[str, Any]:
    """``QueueCommand`` params carrying ``SessionCommandPayload::Run`` (``kind: "run"``).

    The ``RunRequest`` repeats the chat's ``ChatConfig`` (harness, model,
    modelOptions incl. droidSession, sandbox, access) as zgx's ``run_request``
    does, so a run that lands before the chat row still uses Hackbot's session.
    """
    cfg = config or {}
    request: dict[str, Any] = {
        "prompt": prompt,
        "model": cfg.get("model"),
        "reasoning": cfg.get("reasoning"),
        "modelOptions": dict(cfg.get("modelOptions") or {}),
        "cwd": cwd or "~",
        "sandbox": cfg.get("sandbox") or DEFAULT_SANDBOX_LEVEL,
        "autoApprove": False,
        "resume": None,
    }
    if cfg.get("harness"):
        request["harness"] = cfg["harness"]
    if cfg.get("access"):
        request["access"] = cfg["access"]
    return {
        "chatId": chat_id,
        "command": {
            "kind": CMD_KIND_RUN,
            "messageId": message_id or str(uuid.uuid4()),
            "request": request,
        },
    }


def build_launch_workstream_params(
    cwd: str,
    title: str,
    config: dict[str, Any],
    launch_options: dict[str, Any],
    *,
    symbol: str | None = None,
) -> dict[str, Any]:
    """Build exact ``LaunchDroidWorkstream`` RPC params matching ``crates/engine/src/droid_session.rs``."""
    params: dict[str, Any] = {
        "cwd": cwd,
        "title": title,
        "config": dict(config),
    }
    if symbol:
        params["symbol"] = symbol
    for key in (
        "autonomyLevel",
        "modelId",
        "reasoningEffort",
        "scriptMode",
        "allowSubagentsInScripts",
        "sandboxProfile",
        "restrictToolIds",
        "mcpServers",
        "workstreamProfile",
        "disableBuiltinSkills",
        "droidSession",
    ):
        if key in launch_options and launch_options[key] is not None:
            params[key] = launch_options[key]
    return params


def is_awaiting_input(chat_state: dict[str, Any] | None) -> bool:
    """True when the chat/session has a pending input request (``pendingInput``)."""
    if not chat_state:
        return False
    if isinstance(chat_state, dict):
        session = chat_state.get("session")
        if isinstance(session, dict) and (
            session.get("pendingInput") or session.get("status") == "awaitingInput"
        ):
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
        max_size: int | None = DEFAULT_IPC_MAX_SIZE_BYTES,
    ) -> None:
        self.config = config or get_config()
        self.host = host or self.config.ipc_host
        self.ports = ports or (self.config.ipc_port, self.config.ipc_fallback_port)
        self._token = token
        self.request_timeout_s = request_timeout_s
        self.max_size = max_size
        self.connected_url: str | None = None
        self._device_id: str | None = None
        self._ws: Any = None
        self._reader: asyncio.Task[None] | None = None
        self._connect_lock: asyncio.Lock = asyncio.Lock()
        self._next_id: int = 0
        self._pending: dict[int, asyncio.Future[Any]] = {}
        self._stream_first: set[int] = set()
        self.events: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1024)

    def _alloc_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def _fail_pending(self, exc: Exception) -> None:
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(exc)
        self._pending.clear()
        self._stream_first.clear()

    async def connect(self) -> str:
        try:
            import websockets  # type: ignore
        except ImportError as exc:
            raise IpcError(f"websockets package not installed: {exc}") from exc

        async with self._connect_lock:
            if self._ws is not None and self._reader is not None and not self._reader.done():
                return self.connected_url or ""

            stale_reader = self._reader
            stale_ws = self._ws
            self._reader = None
            self._ws = None
            if stale_reader is not None:
                if not stale_reader.done():
                    stale_reader.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await stale_reader
            if stale_ws is not None:
                with contextlib.suppress(Exception):
                    await stale_ws.close()

            token = self._token if self._token is not None else read_ipc_token(self.config)
            headers = {"Authorization": f"Bearer {token}"}
            last_err: Exception | None = None
            for port in dict.fromkeys(self.ports):
                url = f"ws://{self.host}:{port}"
                try:
                    # websockets >=14 uses additional_headers; <=13 uses extra_headers
                    try:
                        ws = await websockets.connect(url, additional_headers=headers, open_timeout=5, max_size=self.max_size)
                    except TypeError:
                        ws = await websockets.connect(url, extra_headers=headers, open_timeout=5, max_size=self.max_size)
                    self._ws = ws
                    self.connected_url = url
                    self._reader = asyncio.create_task(self._read_loop(ws))
                    return url
                except Exception as exc:
                    last_err = exc
            raise IpcError(f"could not connect to daemon IPC on {self.host}:{self.ports}: {last_err}")

    async def close(self) -> None:
        async with self._connect_lock:
            reader = self._reader
            ws = self._ws
            self._reader = None
            self._ws = None
            if reader is not None:
                reader.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await reader
            if ws is not None:
                with contextlib.suppress(Exception):
                    await ws.close()
            self._fail_pending(IpcError("IPC client closed"))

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

    async def _read_loop(self, ws: Any) -> None:
        disconnect_exc: IpcError | None = None
        try:
            async for raw in ws:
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
                if self.events.full():
                    with contextlib.suppress(asyncio.QueueEmpty):
                        self.events.get_nowait()
                self.events.put_nowait(msg)
            disconnect_exc = IpcError("IPC connection closed")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            disconnect_exc = IpcError(f"IPC connection lost: {exc}")
        finally:
            if self._ws is ws:
                self._ws = None  # the next request connects again
                self._reader = None
                if disconnect_exc is not None:
                    self._fail_pending(disconnect_exc)

    async def request(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> Any:
        """Unary daemon-v2 RPC call: ``{id: u64, method, params}`` -> ``{id, ok | err}``."""
        if self._ws is None or (self._reader is not None and self._reader.done()):
            await self.connect()
        ws = self._ws
        if ws is None:
            raise IpcError("IPC client is not connected")
        mid = self._alloc_id()
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[mid] = fut
        try:
            try:
                await ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
            except IpcError:
                raise
            except Exception as exc:
                raise IpcError(f"IPC send failed: {exc}") from exc
            return await asyncio.wait_for(fut, timeout=timeout_s or self.request_timeout_s)
        finally:
            self._pending.pop(mid, None)

    async def snapshot(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> Any:
        """Subscribe to a daemon-v2 ``Watch*`` stream, take the initial snapshot item, then cancel."""
        if self._ws is None or (self._reader is not None and self._reader.done()):
            await self.connect()
        ws = self._ws
        if ws is None:
            raise IpcError("IPC client is not connected")
        mid = self._alloc_id()
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[mid] = fut
        self._stream_first.add(mid)
        sent = False
        try:
            try:
                await ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
            except IpcError:
                raise
            except Exception as exc:
                raise IpcError(f"IPC send failed: {exc}") from exc
            sent = True
            return await asyncio.wait_for(fut, timeout=timeout_s or self.request_timeout_s)
        finally:
            self._pending.pop(mid, None)
            self._stream_first.discard(mid)
            if sent:
                with contextlib.suppress(Exception):
                    await ws.send(json.dumps({"id": mid, "cancel": True}))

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
        extra_model_options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a chat via ``Mutate(op="createChat")``, optionally rename it,
        and dispatch *prompt* via ``QueueCommand``.

        A ``hbCapToken`` inside *droid_session* rides only the per-run
        ``QueueCommand``; the synced ``createChat`` config never carries it.
        """
        harness, model, reasoning = daemon_route(harness, model, reasoning)
        dev_id = device_id or await self.local_device_id()
        chat_id = str(uuid.uuid4())
        _, cap_token = split_cap_token(droid_session)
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
            extra_model_options=extra_model_options,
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
                build_run_command_params(
                    chat_id, prompt, config=with_run_cap_token(params["config"], cap_token), cwd=cwd
                ),
            )
        return {"chatId": chat_id, "mutate": created, "initialCommand": cmd_reply}

    async def launch_workstream(
        self,
        *,
        project_id: str | None,
        cwd: str,
        title: str,
        harness: str,
        model: str,
        reasoning: str | None,
        prompt: str,
        launch_options: dict[str, Any],
        device_id: str | None = None,
        sandbox: str | None = DEFAULT_SANDBOX_LEVEL,
        access: str | None = None,
        symbol: str | None = None,
        extra_model_options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Launch a bounded ``mission-v2`` Workstream Lead via ``LaunchDroidWorkstream`` + ``BindDroidSession``.

        The lead chat's synced config gets ``modelOptions.missionMode = "v2"`` (so
        chat-based lead detection recognizes it) and never ``hbCapToken``; the
        token is sent only in the per-run ``LaunchDroidWorkstream`` and
        ``QueueCommand`` payloads.
        """
        dev_id = device_id or await self.local_device_id()
        chat_id = str(uuid.uuid4())
        ds, cap_token = split_cap_token(launch_options.get("droidSession"))
        sm = launch_options.get("scriptMode")
        create_params = build_create_chat_params(
            project_id,
            cwd,
            harness,
            model,
            reasoning,
            prompt,
            ds,
            kind="subagent",
            title=title,
            chat_id=chat_id,
            device_id=dev_id,
            script_mode=sm,
            sandbox=sandbox,
            access=access,
            mission_mode=MISSION_MODE_V2,
            extra_model_options=extra_model_options,
        )
        await self.request(M_MUTATE, create_params)
        if title and title.strip():
            await self.request(
                M_MUTATE,
                {"op": OP_RENAME_CHAT, "chatId": chat_id, "title": title.strip()},
            )

        run_droid_session = {**(ds or {}), **({CAP_TOKEN_KEY: cap_token} if cap_token else {})}
        ws_params = build_launch_workstream_params(
            cwd,
            title,
            create_params["config"],
            {**launch_options, "droidSession": run_droid_session or None},
            symbol=symbol,
        )
        lead = await self.request(M_LAUNCH_DROID_WORKSTREAM, ws_params)
        session_id = str(lead.get("sessionId") or "")
        lead_cwd = str(lead.get("cwd") or cwd)
        if session_id:
            await self.request(
                M_BIND_DROID_SESSION,
                {"chatId": chat_id, "sessionId": session_id, "cwd": lead_cwd},
            )
        cmd_reply: Any = None
        if prompt:
            cmd_reply = await self.request(
                M_QUEUE_COMMAND,
                build_run_command_params(
                    chat_id, prompt, config=with_run_cap_token(create_params["config"], cap_token), cwd=lead_cwd
                ),
            )
        return {
            "chatId": chat_id,
            "sessionId": session_id,
            "cwd": lead_cwd,
            "lead": lead,
            "initialCommand": cmd_reply,
        }

    async def send_message(
        self,
        chat_id: str,
        text: str,
        hold_for_turn_end: bool = False,
        *,
        hb_cap_token: str | None = None,
    ) -> dict[str, Any]:
        """Send *text*. If the chat is awaiting input (``pendingInput``) or
        ``hold_for_turn_end`` is requested, route through ``QueueMessage`` so the
        pending question is never implicitly answered.

        The synced chat config never holds ``hbCapToken``; pass *hb_cap_token*
        to attach it to this run's ``RunRequest``. Fails closed with ``IpcError``
        if chat lookup fails or the chat lacks ``config`` or ``cwd``."""
        if hold_for_turn_end:
            res = await self.request(
                M_QUEUE_MESSAGE,
                {"chatId": chat_id, "text": text, "holdForTurnEnd": True},
            )
            return {"method": M_QUEUE_MESSAGE, "result": res}
        state = await self.get_chat(chat_id)
        if is_awaiting_input(state):
            res = await self.request(
                M_QUEUE_MESSAGE,
                {"chatId": chat_id, "text": text, "holdForTurnEnd": True},
            )
            return {"method": M_QUEUE_MESSAGE, "result": res}
        chat = (state or {}).get("chat")
        if not isinstance(chat, dict):
            raise IpcError(f"chat {chat_id} missing chat metadata for QueueCommand")
        config = chat.get("config")
        cwd = chat.get("cwd")
        if not isinstance(config, dict) or not config:
            raise IpcError(f"chat {chat_id} missing non-empty config for QueueCommand")
        if not isinstance(cwd, str) or not cwd.strip():
            raise IpcError(f"chat {chat_id} missing non-empty cwd for QueueCommand")
        res = await self.request(
            M_QUEUE_COMMAND,
            build_run_command_params(
                chat_id, text, config=with_run_cap_token(config, hb_cap_token), cwd=cwd
            ),
        )
        return {"method": M_QUEUE_COMMAND, "result": res}

    async def queue_message(self, chat_id: str, text: str) -> Any:
        """A message for the chat's queue: it starts a turn on an idle chat and waits for the end of a running one
        (daemon-v2 ``queue_message_with_config``), so it never cuts into what the agent is doing."""
        return await self.request(M_QUEUE_MESSAGE, {"chatId": chat_id, "text": text, "holdForTurnEnd": True})

    async def command(self, chat_id: str, command: dict[str, Any]) -> Any:
        """``QueueCommand`` with a bare command (``{"kind": "interrupt"}``, ``{"kind": "steer", "prompt": ...}``)."""
        return await self.request(M_QUEUE_COMMAND, {"chatId": chat_id, "command": command})


# ---------------------------------------------------------------------------- resource pool
__all__ = [
    "DaemonIpcClient",
    "IpcError",
    "build_droid_session",
    "build_create_chat_params",
    "build_run_command_params",
    "is_awaiting_input",
    "read_ipc_token",
    "DEFAULT_DROID_HARNESS",
    "SCRIPT_MODES",
    "TOOL_EXECUTION_MODES",
]
