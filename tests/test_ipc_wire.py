from __future__ import annotations

import asyncio
from typing import Any

from hackbot.config import BASE_CLI_TOOLS, HackbotConfig
from hackbot.ipc import (
    M_BIND_DROID_SESSION,
    M_LAUNCH_DROID_WORKSTREAM,
    M_LOCAL_DEVICE,
    M_MUTATE,
    M_QUEUE_COMMAND,
    M_QUEUE_MESSAGE,
    M_WATCH_CHATS,
    OP_CHANGE_SIDEBAR_PIN,
    SANDBOX_LEVELS,
    DaemonIpcClient,
    build_airgap_droid_session,
    build_workstream_launch_options,
)


class RecordingIpc(DaemonIpcClient):
    """The real client with its WebSocket swapped for a recorder; snapshots answer as WatchChats/WatchSessions would."""

    def __init__(self, cfg: HackbotConfig, *, chats: list[dict[str, Any]], sessions: list[dict[str, Any]]) -> None:
        super().__init__(cfg, token="test-token")
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self._chats = chats
        self._sessions = sessions

    async def request(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> Any:
        self.sent.append((method, params or {}))
        return {"deviceId": "dev_1"} if method == M_LOCAL_DEVICE else {}

    async def snapshot(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> Any:
        return self._chats if method == M_WATCH_CHATS else self._sessions


def test_ipc_sends_daemon_v2_chat_and_run_shapes(tmp_cfg: HackbotConfig) -> None:
    """createChat/QueueCommand match daemon-v2 ChatConfig, SessionCommandPayload::Run and RunRequest."""
    ds = build_airgap_droid_session(role="conveyor", script_mode="off")
    ipc = RecordingIpc(tmp_cfg, chats=[], sessions=[])
    res = asyncio.run(
        ipc.create_chat(None, "/work/t1", "acp.daemon-droid", "custom:glm-5-3", "high", "hunt", droid_session=ds, title="t1")
    )

    (create,) = [p for m, p in ipc.sent if m == M_MUTATE and p.get("op") == "createChat"]
    assert create["config"]["sandbox"] in SANDBOX_LEVELS
    assert create["config"]["modelOptions"]["droidSession"]["mcpServers"] == []
    (run,) = [p for m, p in ipc.sent if m == M_QUEUE_COMMAND]
    assert run["chatId"] == res["chatId"] == create["chatId"]
    assert run["command"]["kind"] == "run" and run["command"]["messageId"]
    req = run["command"]["request"]
    assert (req["prompt"], req["cwd"], req["harness"]) == ("hunt", "/work/t1", "acp.daemon-droid")
    assert req["sandbox"] in SANDBOX_LEVELS
    # The run carries the airgap droidSession itself, so it holds even before the chat row lands.
    assert req["modelOptions"] == create["config"]["modelOptions"]

    chat = {"id": "c1", "cwd": "/work/t1", "config": create["config"]}
    idle = RecordingIpc(tmp_cfg, chats=[chat], sessions=[{"chatId": "c1", "status": "idle"}])
    asyncio.run(idle.send_message("c1", "next"))
    ((method, params),) = idle.sent
    assert method == M_QUEUE_COMMAND and params["command"]["kind"] == "run"
    assert params["command"]["request"]["modelOptions"] == create["config"]["modelOptions"]

    # A chat waiting on a question is never answered by a new run: the text is queued instead.
    asking = RecordingIpc(tmp_cfg, chats=[chat], sessions=[{"chatId": "c1", "status": "awaitingInput"}])
    asyncio.run(asking.send_message("c1", "later"))
    assert [m for m, _ in asking.sent] == [M_QUEUE_MESSAGE]


def test_ipc_endpoint_follows_daemon_environment(monkeypatch: Any, tmp_path: Any) -> None:
    """Port and token path resolve as Daemon's daemon_identity.rs sets them, read when the config is made."""
    monkeypatch.delenv("ZERON_IPC_TOKEN_PATH", raising=False)
    monkeypatch.setenv("ZERON_IPC_PORT", "27700")
    monkeypatch.setenv("ZERON_DATA_DIR", str(tmp_path))
    cfg = HackbotConfig()
    assert cfg.ipc_port == 27700
    assert cfg.ipc_token_path == tmp_path / "ipc-token"


def test_ipc_launch_workstream_calls_launch_bind_and_run(tmp_cfg: HackbotConfig) -> None:
    """deep_swarm launch sends createChat -> renameChat -> LaunchDroidWorkstream -> BindDroidSession -> QueueCommand(run)."""

    class WorkstreamRecordingIpc(RecordingIpc):
        async def request(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> Any:
            self.sent.append((method, params or {}))
            if method == M_LOCAL_DEVICE:
                return {"deviceId": "dev_1"}
            if method == M_LAUNCH_DROID_WORKSTREAM:
                return {
                    "sessionId": "ds_lead_1",
                    "cwd": (params or {}).get("cwd", "/work/ws1"),
                    "branch": None,
                    "autonomyLevel": "high",
                }
            return {}

    opts = build_workstream_launch_options(
        role="deep_swarm_lead",
        model_id="custom:mimo-v2-6-flash",
        script_mode="off",
        allow_subagents=True,
        allowed_skills=["bb-deep-swarm"],
        hb_cap_token="hb_ws_secret_tok",
    )
    ipc = WorkstreamRecordingIpc(tmp_cfg, chats=[], sessions=[])
    res = asyncio.run(
        ipc.launch_workstream(
            project_id=None,
            cwd="/work/ws1",
            title="[Hackbot] deep_swarm tgt_drop",
            harness="acp.daemon-droid",
            model="custom:mimo-v2-6-flash",
            reasoning="high",
            prompt="hunt_ws",
            launch_options=opts,
        )
    )

    methods = [(m, p.get("op") if m == M_MUTATE else None) for m, p in ipc.sent]
    assert methods == [
        (M_LOCAL_DEVICE, None),
        (M_MUTATE, "createChat"),
        (M_MUTATE, "renameChat"),
        (M_LAUNCH_DROID_WORKSTREAM, None),
        (M_BIND_DROID_SESSION, None),
        (M_QUEUE_COMMAND, None),
    ]
    ws_params = next(p for m, p in ipc.sent if m == M_LAUNCH_DROID_WORKSTREAM)
    assert ws_params["sandboxProfile"] == "hackbot-airgap"
    assert ws_params["mcpServers"] == []
    assert ws_params["autonomyLevel"] == "high"
    assert ws_params["droidSession"]["hbCapToken"] == "hb_ws_secret_tok"
    assert "spawn-agent" in ws_params["restrictToolIds"]
    bind_params = next(p for m, p in ipc.sent if m == M_BIND_DROID_SESSION)
    assert bind_params == {"chatId": res["chatId"], "sessionId": "ds_lead_1", "cwd": "/work/ws1"}
    run_params = next(p for m, p in ipc.sent if m == M_QUEUE_COMMAND)
    assert run_params["command"]["kind"] == "run" and run_params["chatId"] == res["chatId"]


def test_ipc_spawn_detached_falsifier_is_airgapped_with_token_and_hq_section(tmp_cfg: HackbotConfig) -> None:
    """Detached falsifier uses hackbot-airgap, mcpServers=[], per-run hbCapToken, non-empty allowlist, and Hackbot HQ."""
    ipc = RecordingIpc(tmp_cfg, chats=[], sessions=[])
    res = asyncio.run(
        ipc.spawn_detached_falsifier(
            "clm_99",
            "tgt_99",
            "/work/falsify",
            "custom:claude-plan-opus-4-8",
            "high",
            "verify packet",
            hb_cap_token="hb_fal_secret",
        )
    )
    (create,) = [p for m, p in ipc.sent if m == M_MUTATE and p.get("op") == "createChat"]
    assert create["config"]["sandbox"] in SANDBOX_LEVELS
    ds = create["config"]["modelOptions"]["droidSession"]
    assert ds["sandboxProfile"] == "hackbot-airgap"
    assert ds["mcpServers"] == []
    assert "hbCapToken" not in ds
    (run,) = [p for m, p in ipc.sent if m == M_QUEUE_COMMAND]
    assert run["command"]["request"]["modelOptions"]["droidSession"]["hbCapToken"] == "hb_fal_secret"
    assert set(BASE_CLI_TOOLS).issubset(ds["restrictToolIds"])
    assert "spawn-agent" not in ds["restrictToolIds"]
    pin_calls = [p for m, p in ipc.sent if m == M_MUTATE and p.get("op") == OP_CHANGE_SIDEBAR_PIN]
    assert len(pin_calls) == 2 and pin_calls[1]["change"]["change"]["sessionId"] == res["chatId"]
