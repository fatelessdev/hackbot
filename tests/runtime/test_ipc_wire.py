from __future__ import annotations

import asyncio
from typing import Any

from hackbot.core.config import BASE_CLI_TOOLS, HackbotConfig
from hackbot.runtime.ipc import (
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
    """The scout lead's launch sends createChat -> renameChat -> LaunchDroidWorkstream -> BindDroidSession -> QueueCommand(run)."""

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
        role="workstream_lead",
        model_id="custom:mimo-v2-6-flash",
        script_mode="off",
        allow_subagents=True,
        allowed_skills=["bb-scout"],
        hb_cap_token="hb_ws_secret_tok",
    )
    ipc = WorkstreamRecordingIpc(tmp_cfg, chats=[], sessions=[])
    res = asyncio.run(
        ipc.launch_workstream(
            project_id=None,
            cwd="/work/ws1",
            title="[Hackbot] Scout tgt_drop",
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


def test_daemon_ipc_client_handles_frames_over_1mib(tmp_cfg: HackbotConfig) -> None:
    """DaemonIpcClient must accept Watch* snapshots larger than websockets' 1 MiB (1048576-byte) default limit."""
    import json
    import websockets

    big_text = "A" * (1_350_000)  # > 1,048,576 bytes (real WatchDocMessages overflow seen in var-06)

    async def _run() -> dict[str, Any]:
        async def _handler(ws: Any) -> None:
            async for raw in ws:
                req = json.loads(raw)
                if req.get("cancel"):
                    continue
                reply = {"id": req["id"], "item": {"messages": [{"text": big_text}]}}
                await ws.send(json.dumps(reply))

        async with websockets.serve(_handler, "127.0.0.1", 0, max_size=32 * 1024 * 1024) as srv:
            port = srv.sockets[0].getsockname()[1]
            async with DaemonIpcClient(tmp_cfg, host="127.0.0.1", ports=(port,), token="test-tok", request_timeout_s=5.0) as ipc:
                return await ipc.snapshot("WatchDocMessages", {"chatId": "c1"})

    snap = asyncio.run(_run())
    assert len(snap["messages"][0]["text"]) == 1_350_000


def test_daemon_ipc_client_fails_pending_immediately_on_clean_eof(tmp_cfg: HackbotConfig) -> None:
    """A clean WebSocket close (code 1000) must fail pending request/snapshot futures immediately with IpcError."""
    import time
    import pytest
    import websockets
    from hackbot.runtime.ipc import IpcError

    async def _run() -> tuple[float, float]:
        async def _handler(ws: Any) -> None:
            async for _raw in ws:
                await ws.close(code=1000, reason="normal shutdown")
                return

        async with websockets.serve(_handler, "127.0.0.1", 0) as srv:
            port = srv.sockets[0].getsockname()[1]
            ipc = DaemonIpcClient(tmp_cfg, host="127.0.0.1", ports=(port,), token="test-tok", request_timeout_s=5.0)
            try:
                t0 = time.monotonic()
                with pytest.raises(IpcError, match="closed|lost"):
                    await ipc.request("LocalDevice", {})
                req_elapsed = time.monotonic() - t0
                assert ipc._pending == {}
                assert ipc._ws is None
                assert ipc._reader is None

                t1 = time.monotonic()
                with pytest.raises(IpcError, match="closed|lost"):
                    await ipc.snapshot("WatchChats", {})
                snap_elapsed = time.monotonic() - t1
                assert ipc._pending == {}
                assert ipc._stream_first == set()
                return req_elapsed, snap_elapsed
            finally:
                await ipc.close()

    req_elapsed, snap_elapsed = asyncio.run(_run())
    assert req_elapsed < 1.5
    assert snap_elapsed < 1.5


def test_daemon_ipc_client_serializes_concurrent_connects(tmp_cfg: HackbotConfig) -> None:
    """Concurrent connect() calls serialize under _connect_lock and open only a single WebSocket connection."""
    import json
    import websockets

    connections = 0

    async def _run() -> None:
        nonlocal connections

        async def _handler(ws: Any) -> None:
            nonlocal connections
            connections += 1
            async for raw in ws:
                req = json.loads(raw)
                await ws.send(json.dumps({"id": req["id"], "ok": {"deviceId": "dev_single"}}))

        async with websockets.serve(_handler, "127.0.0.1", 0) as srv:
            port = srv.sockets[0].getsockname()[1]
            ipc = DaemonIpcClient(tmp_cfg, host="127.0.0.1", ports=(port,), token="test-tok", request_timeout_s=5.0)
            try:
                urls = await asyncio.gather(*(ipc.connect() for _ in range(5)))
                assert len(set(urls)) == 1
                assert connections == 1
                res = await ipc.request(M_LOCAL_DEVICE, {})
                assert res == {"deviceId": "dev_single"}
            finally:
                await ipc.close()

    asyncio.run(_run())


def test_daemon_ipc_client_read_loop_guards_socket_identity(tmp_cfg: HackbotConfig) -> None:
    """An exiting _read_loop for an older socket must not clear or fail a live replacement socket."""
    import json
    import websockets

    release_first = asyncio.Event()

    async def _run() -> None:
        conn_index = 0

        async def _handler(ws: Any) -> None:
            nonlocal conn_index
            conn_index += 1
            idx = conn_index
            if idx == 1:
                await release_first.wait()
                await ws.close(code=1000)
                return
            async for raw in ws:
                req = json.loads(raw)
                await ws.send(json.dumps({"id": req["id"], "ok": {"conn": idx}}))

        async with websockets.serve(_handler, "127.0.0.1", 0) as srv:
            port = srv.sockets[0].getsockname()[1]
            ipc = DaemonIpcClient(tmp_cfg, host="127.0.0.1", ports=(port,), token="test-tok", request_timeout_s=5.0)
            try:
                await ipc.connect()
                ws1 = ipc._ws
                reader1 = ipc._reader
                assert ws1 is not None and reader1 is not None

                # Simulate a live replacement socket installed while reader1 is still unwinding.
                ws2 = await websockets.connect(f"ws://127.0.0.1:{port}")
                ipc._ws = ws2
                ipc._reader = asyncio.create_task(ipc._read_loop(ws2))

                release_first.set()
                await reader1

                assert ipc._ws is ws2
                assert ipc._reader is not None and not ipc._reader.done()
                assert await ipc.request("Ping", {}) == {"conn": 2}
            finally:
                await ipc.close()

    asyncio.run(_run())


def test_daemon_ipc_client_cleans_maps_on_send_failure(tmp_cfg: HackbotConfig) -> None:
    """When ws.send() fails, request() and snapshot() pop mid from _pending/_stream_first and skip cancel."""
    import pytest
    from hackbot.runtime.ipc import IpcError

    class FailingWs:
        def __init__(self) -> None:
            self.send_calls: list[str] = []

        async def send(self, payload: str) -> None:
            self.send_calls.append(payload)
            raise RuntimeError("socket write failed")

        async def close(self) -> None:
            pass

    async def _run() -> None:
        ipc = DaemonIpcClient(tmp_cfg, host="127.0.0.1", ports=(1,), token="test-tok", request_timeout_s=1.0)
        ws = FailingWs()
        ipc._ws = ws

        with pytest.raises(IpcError, match="IPC send failed"):
            await ipc.request("LocalDevice", {})
        assert ipc._pending == {}
        assert ipc._stream_first == set()

        with pytest.raises(IpcError, match="IPC send failed"):
            await ipc.snapshot("WatchChats", {})
        assert ipc._pending == {}
        assert ipc._stream_first == set()
        # Only the two failed initial sends occurred; snapshot did not send a bogus cancel frame.
        assert len(ws.send_calls) == 2

    asyncio.run(_run())


def test_daemon_ipc_client_close_fails_inflight_requests_cleanly(tmp_cfg: HackbotConfig) -> None:
    """close() captures/clears _ws and _reader under _connect_lock and fails pending futures with 'IPC client closed'."""
    import pytest
    import websockets
    from hackbot.runtime.ipc import IpcError

    async def _run() -> None:
        received = asyncio.Event()

        async def _handler(ws: Any) -> None:
            async for _raw in ws:
                received.set()
                await ws.wait_closed()
                return

        async with websockets.serve(_handler, "127.0.0.1", 0) as srv:
            port = srv.sockets[0].getsockname()[1]
            ipc = DaemonIpcClient(tmp_cfg, host="127.0.0.1", ports=(port,), token="test-tok", request_timeout_s=5.0)
            await ipc.connect()
            req_task = asyncio.create_task(ipc.request("SlowMethod", {}))
            await asyncio.wait_for(received.wait(), timeout=2.0)
            await ipc.close()
            with pytest.raises(IpcError, match="IPC client closed"):
                await req_task
            assert ipc._ws is None
            assert ipc._reader is None
            assert ipc._pending == {}
            assert ipc._stream_first == set()

    asyncio.run(_run())

