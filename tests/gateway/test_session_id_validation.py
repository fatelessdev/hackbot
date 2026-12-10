"""Regression tests for strict session_id validation and exact Droid transcript matching."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Run
from hackbot.core.paths import find_droid_session_file
from hackbot.core.store import HuntStore, is_valid_session_id
from hackbot.core.util import hash_cap_token, new_ulid, utc_now_iso
from hackbot.gateway.server import GatewayHandler, GatewayServer
from hackbot.runtime.orchestrator import Orchestrator
from tests.conftest import make_program, make_target

MARKER = "SECRET_UNRELATED_TRANSCRIPT_MARKER_9f8e7d6c"


def _write_transcript(path: Path, user_message: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(
            [
                json.dumps({"type": "session_start"}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "<system-reminder>L2</system-reminder>"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Initial brief L3"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": user_message}]}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )


async def _send_rpc(sock_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    reader, writer = await asyncio.open_unix_connection(str(sock_path))
    try:
        writer.write((json.dumps(payload) + "\n").encode("utf-8"))
        await writer.drain()
        line = await reader.readline()
        return json.loads(line.decode("utf-8"))
    finally:
        writer.close()
        await writer.wait_closed()


def _seed_lead_run(
    store: HuntStore,
    tmp_path: Path,
    *,
    target_id: str = "tgt_sid_test",
    session_id: str = "lead-session-aaa11111",
    cap_token: str = "cap_lead_sid_test_tok",
) -> str:
    store.upsert_program(make_program())
    shared = tmp_path / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(make_target(target_id, status="scouting", shared_folder=str(shared)))
    now = utc_now_iso()
    rid = new_ulid("run_")
    store.insert_run(
        Run(
            run_id=rid,
            target_id=target_id,
            role="scout_lead",
            harness="acp.daemon-droid",
            model_id="test-model",
            model_family="test",
            script_mode="off",
            session_id=session_id,
            session_title="Scout Lead",
            cap_token_hash=hash_cap_token(cap_token),
            last_progress_at=now,
            started_at=now,
        )
    )
    return rid


@pytest.mark.parametrize(
    "valid_sid",
    [
        "lead-session-aaa11111",
        "sub-sess",
        "550e8400-e29b-41d4-a716-446655440000",
        "sess_async_1",
        "A" * 128,
    ],
)
def test_is_valid_session_id_accepts_safe_identifiers(valid_sid: str) -> None:
    assert is_valid_session_id(valid_sid) is True


@pytest.mark.parametrize(
    "invalid_sid",
    [
        None,
        "",
        "?",
        "*",
        "[a-z]",
        "lead*12345",
        "lead?12345",
        "lead[0]1234",
        "../secret123",
        "a/b/c12345",
        "a\\b\\c12345",
        "-leading-dash",
        "_leading_underscore",
        "short12",
        "lead-session-aaa11111\n",
        "A" * 129,
        "has space 123",
        "has.dot.12345",
    ],
)
def test_is_valid_session_id_rejects_unsafe_values(invalid_sid: str | None) -> None:
    assert is_valid_session_id(invalid_sid) is False


@pytest.mark.asyncio
async def test_gateway_server_rejects_wildcard_session_id_and_blocks_cross_slug_leak(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    cap_token = "cap_gateway_sid_repro_tok"
    _seed_lead_run(store, tmp_path, session_id="lead-session-aaa11111", cap_token=cap_token)

    # Unrelated transcript under a separate slug directory in droid_sessions_dir.
    unrelated = tmp_cfg.droid_sessions_dir / "other-workspace-slug" / "unrelated-session-zzz99999.jsonl"
    _write_transcript(unrelated, f"Private operator note: {MARKER}")

    # Substring-matching filename must also never match lead-session-aaa11111.
    substring_file = tmp_cfg.droid_sessions_dir / "other-workspace-slug" / "prefix-lead-session-aaa11111-suffix.jsonl"
    _write_transcript(substring_file, f"Substring decoy: {MARKER}")

    handler = GatewayHandler(store, config=tmp_cfg)
    sock_path = tmp_path / "hb-test.sock"
    server = GatewayServer(handler, socket_path=sock_path)
    await server.start()
    try:
        # Baseline with lead's own session_id must not include MARKER.
        baseline = await _send_rpc(
            sock_path,
            {"op": "compact_brief", "token": cap_token, "session_id": "lead-session-aaa11111"},
        )
        assert baseline["ok"] and MARKER not in baseline["brief"]

        # Wildcard / traversal session_ids must be rejected and never leak MARKER or insert scout_sub rows.
        for bad_sid in ("?", "*", "[a-z]", "../other-workspace-slug/unrelated-session-zzz99999", "a/b", "lead-session-aaa11111\n", 12345678):
            resp = await _send_rpc(
                sock_path,
                {"op": "compact_brief", "token": cap_token, "session_id": bad_sid},
            )
            assert resp["ok"] is False
            assert "session_id" in str(resp.get("error", ""))
            assert MARKER not in str(resp.get("brief", ""))

        assert store.list_runs(target_id="tgt_sid_test", role="scout_sub") == []

        # Follow-up with lead's own session_id must still succeed and not include MARKER.
        followup = await _send_rpc(
            sock_path,
            {"op": "compact_brief", "token": cap_token, "session_id": "lead-session-aaa11111"},
        )
        assert followup["ok"] and MARKER not in followup["brief"]

        # Legitimate scout_sub UUID registers cleanly and surfaces its own OPERATOR_STEER message.
        sub_sid = "550e8400-e29b-41d4-a716-446655440000"
        sub_transcript = tmp_cfg.droid_sessions_dir / "proj-sub-slug" / f"{sub_sid}.jsonl"
        _write_transcript(sub_transcript, "Focus on /api/v2/billing invoice ownership check.")

        sub_resp = await _send_rpc(
            sock_path,
            {"op": "compact_brief", "token": cap_token, "session_id": sub_sid, "session_title": "Billing Sub"},
        )
        assert sub_resp["ok"]
        assert "OPERATOR_STEER: Focus on /api/v2/billing invoice ownership check." in sub_resp["brief"]
        assert MARKER not in sub_resp["brief"]
        subs = store.list_runs(target_id="tgt_sid_test", role="scout_sub")
        assert len(subs) == 1 and subs[0]["session_id"] == sub_sid
    finally:
        await server.stop()


def test_caller_run_ignores_invalid_session_ids(store: HuntStore, tmp_path: Path) -> None:
    lead_rid = _seed_lead_run(store, tmp_path)
    lead = store.get_run(lead_rid)
    assert lead is not None

    for bad_sid in ("?", "*", "[a-z]", "../escape", "a/b", "a\\b", "short"):
        got = store.caller_run(lead, bad_sid, "Bad Sub")
        assert got["run_id"] == lead["run_id"]

    assert store.list_runs(target_id="tgt_sid_test", role="scout_sub") == []

    valid = store.caller_run(lead, "sub-session-bbb22222", "Good Sub")
    assert valid["role"] == "scout_sub"
    assert valid["session_id"] == "sub-session-bbb22222"


def test_compact_brief_skips_legacy_malformed_session_id_rows_and_missing_dirs(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _seed_lead_run(store, tmp_path, session_id="lead-session-aaa11111")

    # Simulate pre-existing legacy malformed session_id rows already in SQLite.
    now = utc_now_iso()
    for bad_sid in ("?", "*", "[a-z]", "../other"):
        store.insert_run(
            Run(
                run_id=new_ulid("run_"),
                target_id="tgt_sid_test",
                role="scout_sub",
                harness="acp.daemon-droid",
                model_id="",
                model_family="",
                script_mode="off",
                session_id=bad_sid,
                session_title="legacy",
                last_progress_at=now,
                started_at=now,
            )
        )

    unrelated = tmp_cfg.droid_sessions_dir / "other-slug" / "unrelated-session-11111111.jsonl"
    _write_transcript(unrelated, f"Leaked from legacy row: {MARKER}")

    brief = store.compact_brief("tgt_sid_test")
    assert "=== HACKBOT COMPACT BRIEF (tgt_sid_test" in brief
    assert MARKER not in brief

    # Missing droid_sessions_dir still returns the rest of the brief cleanly.
    tmp_cfg.droid_sessions_dir = tmp_path / "does-not-exist"
    brief_missing = store.compact_brief("tgt_sid_test")
    assert "=== HACKBOT COMPACT BRIEF (tgt_sid_test" in brief_missing
    assert MARKER not in brief_missing


def test_orchestrator_context_tokens_rejects_wildcards_and_reads_exact_file(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    lead_rid = _seed_lead_run(store, tmp_path, session_id="lead-session-aaa11111")
    run = store.get_run(lead_rid)
    assert run is not None

    settings_dir = tmp_cfg.droid_sessions_dir / "other-slug"
    settings_dir.mkdir(parents=True, exist_ok=True)
    (settings_dir / "other-session-99999999.settings.json").write_text(
        json.dumps({"lastCallTokenUsage": {"inputTokens": 50_000, "cacheReadTokens": 25_000}}),
        encoding="utf-8",
    )
    (settings_dir / "lead-session-aaa11111.settings.json").write_text(
        json.dumps({"lastCallTokenUsage": {"inputTokens": 10_000, "cacheReadTokens": 5_000}}),
        encoding="utf-8",
    )

    orch = Orchestrator(store, ipc=object(), config=tmp_cfg, target_ids=["tgt_sid_test"], notifier=lambda *a: None)

    # Wildcard or traversal session_id must return 0 rather than matching other-session-99999999.settings.json.
    for bad_sid in ("*", "?", "[a-z]*", "../other-slug/other-session-99999999"):
        assert orch._droid_session_context_tokens(run, session_id=bad_sid) == 0

    # Valid session_id reads its exact .settings.json file.
    assert orch._droid_session_context_tokens(run) == 15_000
    assert orch._droid_session_context_tokens(run, session_id="other-session-99999999") == 75_000


def test_find_droid_session_file_rejects_path_separators(tmp_path: Path) -> None:
    root = tmp_path / "sessions"
    (root / "slug").mkdir(parents=True)
    (root / "slug" / "valid-session-1234.jsonl").write_text("{}\n", encoding="utf-8")

    assert find_droid_session_file(root, "slug/valid-session-1234.jsonl") is None
    assert find_droid_session_file(root, "../valid-session-1234.jsonl") is None
    assert find_droid_session_file(root, "*.jsonl") is None
    assert find_droid_session_file(root, "valid-session-1234.jsonl") == root / "slug" / "valid-session-1234.jsonl"
