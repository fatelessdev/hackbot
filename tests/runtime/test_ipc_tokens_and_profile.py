from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from tests.runtime.test_ipc_wire import RecordingIpc

from hackbot.core.config import (
    BASE_CLI_TOOLS,
    SUBAGENT_TOOLS,
    WORKSTREAM_CHILD_TOOLS,
    WORKSTREAM_LEAD_TOOLS,
    HackbotConfig,
    restrict_tool_ids_for,
)
from hackbot.runtime.ipc import (
    M_LAUNCH_DROID_WORKSTREAM,
    M_LOCAL_DEVICE,
    M_MUTATE,
    M_QUEUE_COMMAND,
    build_airgap_droid_session,
    build_create_chat_params,
    build_workstream_launch_options,
)

LANES = ("scout_lead", "scout_sub", "prover", "checker", "tiebreaker")


class WorkstreamIpc(RecordingIpc):
    async def request(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> Any:
        self.sent.append((method, params or {}))
        if method == M_LOCAL_DEVICE:
            return {"deviceId": "dev_1"}
        if method == M_LAUNCH_DROID_WORKSTREAM:
            return {"sessionId": "ds_lead_1", "cwd": (params or {}).get("cwd")}
        return {}


def _create_chat_payloads(ipc: RecordingIpc) -> list[dict[str, Any]]:
    return [p for m, p in ipc.sent if m == M_MUTATE and p.get("op") == "createChat"]


@pytest.mark.parametrize("role", LANES)
def test_create_chat_never_syncs_cap_token_but_run_carries_it(tmp_cfg: HackbotConfig, role: str) -> None:
    token = f"hb_tok_{role}"
    ds = build_airgap_droid_session(role=role, allowed_skills=["bb-scout"], hb_cap_token=token)
    assert ds["hbCapToken"] == token  # the builder still produces it for per-run use
    ipc = RecordingIpc(tmp_cfg, chats=[], sessions=[])
    asyncio.run(ipc.create_chat(None, "/work/r1", "acp.daemon-droid", "custom:glm-5-3", "high", "hunt", droid_session=ds, title="t"))

    (create,) = _create_chat_payloads(ipc)
    assert token not in json.dumps(create)
    assert "hbCapToken" not in create["config"]["modelOptions"]["droidSession"]
    (run,) = [p for m, p in ipc.sent if m == M_QUEUE_COMMAND]
    assert run["command"]["request"]["modelOptions"]["droidSession"]["hbCapToken"] == token
    # The caller's droid_session dict is not mutated.
    assert ds["hbCapToken"] == token


def test_create_chat_params_strip_token_even_with_snake_case_key() -> None:
    params = build_create_chat_params(
        None, "/w", "acp.daemon-droid", "m", None, droid_session={"hb_cap_token": "hb_x", "sandbox_profile": "hackbot-airgap"}
    )
    assert "hb_x" not in json.dumps(params)
    assert params["config"]["modelOptions"]["droidSession"] == {"sandboxProfile": "hackbot-airgap"}


def test_launch_workstream_token_only_in_per_run_payloads_and_mission_mode_v2(tmp_cfg: HackbotConfig) -> None:
    opts = build_workstream_launch_options(
        role="deep_swarm_lead",
        model_id="custom:mimo-v2-6-flash",
        allow_subagents=True,
        allowed_skills=["bb-scout"],
        hb_cap_token="hb_ws_tok",
    )
    ipc = WorkstreamIpc(tmp_cfg, chats=[], sessions=[])
    asyncio.run(
        ipc.launch_workstream(
            project_id=None,
            cwd="/work/ws",
            title="[Hackbot] deep_swarm t",
            harness="acp.daemon-droid",
            model="custom:mimo-v2-6-flash",
            reasoning="high",
            prompt="go",
            launch_options=opts,
        )
    )
    (create,) = _create_chat_payloads(ipc)
    assert "hb_ws_tok" not in json.dumps(create)
    assert create["config"]["modelOptions"]["missionMode"] == "v2"
    synced_ds = create["config"]["modelOptions"]["droidSession"]
    assert synced_ds["workstreamProfile"] == "hackbot-hq" and synced_ds["disableBuiltinSkills"] is True

    ws = next(p for m, p in ipc.sent if m == M_LAUNCH_DROID_WORKSTREAM)
    assert ws["droidSession"]["hbCapToken"] == "hb_ws_tok"
    assert "hb_ws_tok" not in json.dumps(ws["config"])
    assert ws["workstreamProfile"] == "hackbot-hq" and ws["disableBuiltinSkills"] is True
    assert ws["config"]["modelOptions"]["missionMode"] == "v2"

    run = next(p for m, p in ipc.sent if m == M_QUEUE_COMMAND)
    assert run["command"]["request"]["modelOptions"]["droidSession"]["hbCapToken"] == "hb_ws_tok"
    assert opts["droidSession"]["hbCapToken"] == "hb_ws_tok"


def test_create_chat_does_not_set_mission_mode_for_non_workstream_lanes(tmp_cfg: HackbotConfig) -> None:
    ipc = RecordingIpc(tmp_cfg, chats=[], sessions=[])
    ds = build_airgap_droid_session(role="conveyor")
    asyncio.run(ipc.create_chat(None, "/w", "acp.daemon-droid", "m", None, "p", droid_session=ds))
    (create,) = _create_chat_payloads(ipc)
    assert "missionMode" not in create["config"]["modelOptions"]


def test_send_message_attaches_token_to_run_only(tmp_cfg: HackbotConfig) -> None:
    config = {"harness": "acp.daemon-droid", "model": "m", "sandbox": "workspace-write", "modelOptions": {"droidSession": {"sandboxProfile": "hackbot-airgap"}}}
    chat = {"id": "c1", "cwd": "/w", "config": config}
    ipc = RecordingIpc(tmp_cfg, chats=[chat], sessions=[{"chatId": "c1", "status": "idle"}])
    asyncio.run(ipc.send_message("c1", "next", hb_cap_token="hb_follow"))
    ((_, params),) = ipc.sent
    assert params["command"]["request"]["modelOptions"]["droidSession"]["hbCapToken"] == "hb_follow"
    assert "hbCapToken" not in config["modelOptions"]["droidSession"]


def test_send_message_fails_closed_on_lookup_errors_and_incomplete_chat(tmp_cfg: HackbotConfig) -> None:
    from hackbot.runtime.ipc import IpcError, M_QUEUE_MESSAGE

    class ErrorGetChatIpc(RecordingIpc):
        def __init__(self, cfg: HackbotConfig, exc: Exception) -> None:
            super().__init__(cfg, chats=[], sessions=[])
            self._exc = exc
            self.get_chat_calls = 0

        async def get_chat(self, chat_id: str) -> dict[str, Any]:
            self.get_chat_calls += 1
            raise self._exc

    # 1. IpcError from get_chat must propagate without dispatching QueueCommand.
    ipc_err = ErrorGetChatIpc(tmp_cfg, IpcError("chat missing", code="not_found"))
    with pytest.raises(IpcError, match="chat missing"):
        asyncio.run(ipc_err.send_message("c1", "next", hb_cap_token="hb_secret"))
    assert ipc_err.sent == []

    # 2. TimeoutError from get_chat must propagate without dispatching QueueCommand.
    ipc_timeout = ErrorGetChatIpc(tmp_cfg, asyncio.TimeoutError())
    with pytest.raises(asyncio.TimeoutError):
        asyncio.run(ipc_timeout.send_message("c1", "next", hb_cap_token="hb_secret"))
    assert ipc_timeout.sent == []

    # 3. hold_for_turn_end=True routes directly to QueueMessage without calling get_chat.
    ipc_hold = ErrorGetChatIpc(tmp_cfg, IpcError("should not be called"))
    res_hold = asyncio.run(ipc_hold.send_message("c1", "queued", hold_for_turn_end=True))
    assert ipc_hold.get_chat_calls == 0
    assert res_hold["method"] == M_QUEUE_MESSAGE
    assert ipc_hold.sent == [(M_QUEUE_MESSAGE, {"chatId": "c1", "text": "queued", "holdForTurnEnd": True})]

    # 4. awaitingInput routes to QueueMessage even when chat metadata is minimal.
    ipc_await = RecordingIpc(
        tmp_cfg,
        chats=[{"id": "c1", "cwd": "/w", "config": {"harness": "acp.daemon-droid"}}],
        sessions=[{"chatId": "c1", "status": "awaitingInput"}],
    )
    res_await = asyncio.run(ipc_await.send_message("c1", "later"))
    assert res_await["method"] == M_QUEUE_MESSAGE
    assert [m for m, _ in ipc_await.sent] == [M_QUEUE_MESSAGE]

    # 5. Missing/empty config or missing/empty cwd must fail closed with IpcError.
    bad_chats = [
        {"id": "c1", "cwd": "/w"},
        {"id": "c1", "cwd": "/w", "config": {}},
        {"id": "c1", "cwd": "/w", "config": None},
        {"id": "c1", "config": {"harness": "acp.daemon-droid"}},
        {"id": "c1", "cwd": "", "config": {"harness": "acp.daemon-droid"}},
        {"id": "c1", "cwd": "   ", "config": {"harness": "acp.daemon-droid"}},
    ]
    for bad_chat in bad_chats:
        ipc_bad = RecordingIpc(tmp_cfg, chats=[bad_chat], sessions=[{"chatId": "c1", "status": "idle"}])
        with pytest.raises(IpcError):
            asyncio.run(ipc_bad.send_message("c1", "next", hb_cap_token="hb_secret"))
        assert ipc_bad.sent == []


def test_airgap_profile_fields_and_tool_allowlists() -> None:
    ds = build_airgap_droid_session(role="conveyor")
    assert ds["workstreamProfile"] == "hackbot-hq"
    assert ds["disableBuiltinSkills"] is True
    opts = build_workstream_launch_options(role="conveyor", model_id="m")
    assert opts["workstreamProfile"] == "hackbot-hq" and opts["disableBuiltinSkills"] is True
    assert opts["droidSession"]["workstreamProfile"] == "hackbot-hq"

    assert ds["droidShieldEnabled"] is False
    assert "web_search" in BASE_CLI_TOOLS
    assert "web-search" not in BASE_CLI_TOOLS
    assert "create-listener" not in WORKSTREAM_LEAD_TOOLS
    every_tool = set(BASE_CLI_TOOLS) | set(SUBAGENT_TOOLS) | set(WORKSTREAM_LEAD_TOOLS) | set(WORKSTREAM_CHILD_TOOLS)
    assert "fetch-url" not in every_tool
    for role in LANES:
        tools = restrict_tool_ids_for(role, allow_subagents=True)
        if role in ("scout_lead", "scout_sub"):
            assert "web_search" not in tools
        else:
            assert "web_search" in tools
        assert "fetch-url" not in tools
        assert "create-listener" not in tools
