"""Unit tests for `hb env-report` CLI parsing, gateway `env_report` RPC routing, role projections, and host fallback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Run
from hackbot.core.store import HuntStore
from hackbot.core.util import hash_cap_token, new_ulid, utc_now_iso
from hackbot.gateway import ops as gw_ops
from hackbot.gateway.server import GatewayHandler
from tests.conftest import make_program, make_target


def _seed_target_and_run(
    store: HuntStore,
    *,
    target_id: str = "tgt_env_1",
    surface_type: str = "web",
    role: str = "web_deep",
    token: str = "tok_env_report_test",
) -> tuple[str, str]:
    store.upsert_program(make_program())
    store.upsert_target(make_target(target_id=target_id, surface_type=surface_type))
    now = utc_now_iso()
    rid = new_ulid("run_")
    store.insert_run(
        Run(
            run_id=rid,
            target_id=target_id,
            role=role,
            harness="acp.daemon-droid",
            model_id="test-model",
            model_family="test",
            script_mode="off",
            last_progress_at=now,
            started_at=now,
            session_id=f"sess-{role}",
            session_title=role,
            cap_token_hash=hash_cap_token(token),
        )
    )
    return target_id, rid


class _InProcessClient(cli.HbClient):
    """Minimal HbClient test double forwarding RPCs directly into a real GatewayHandler."""

    def __init__(self, handler: GatewayHandler, *, cap_token: str | None) -> None:
        super().__init__(socket_path=handler.config.gateway_socket_path, cap_token=cap_token)
        self._handler = handler
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(self, op: str, **params: Any) -> dict[str, Any]:
        self.calls.append((op, dict(params)))
        payload: dict[str, Any] = {"op": op, **params}
        if self.cap_token:
            payload["token"] = self.cap_token
        return self._handler.handle_rpc(payload)


def test_env_report_cli_parser_visible_across_host_code_and_web_sandboxes() -> None:
    assert "env-report" in cli.AGENT_COMMANDS
    assert "env-report" not in cli.CODE_ONLY_COMMANDS
    assert "env-report" not in cli.WEB_ONLY_COMMANDS
    assert "env-report" not in cli.HOST_ONLY_COMMANDS

    for surface in ("code", "web"):
        p = cli.build_parser(surface=surface, sandboxed=True)
        ns = p.parse_args(
            [
                "env-report",
                "--kind",
                "auth_broken",
                "--summary",
                "401 on /api/me",
                "--evidence-flow",
                "flow_123",
                "--blocking",
            ]
        )
        assert ns.cmd == "env-report"
        assert ns.kind == "auth_broken"
        assert ns.summary == "401 on /api/me"
        assert ns.evidence_flow == "flow_123"
        assert ns.blocking is True
        assert not hasattr(ns, "target")

    host_p = cli.build_parser(surface="", sandboxed=False)
    host_ns = host_p.parse_args(
        ["env-report", "--kind", "tool_missing", "--summary", "curl missing", "--target", "tgt_acme_1"]
    )
    assert host_ns.cmd == "env-report"
    assert host_ns.target == "tgt_acme_1"
    assert host_ns.blocking is False

    with pytest.raises(SystemExit):
        host_p.parse_args(["env-report", "--kind", "not_a_kind", "--summary", "bad"])


def test_env_report_allowed_in_all_role_projections_and_not_live_network_op() -> None:
    assert "env_report" in gw_ops.V7Ops.V7_SYNC_OPS
    assert "env_report" not in gw_ops.LIVE_NETWORK_OPS
    assert "env_report" not in gw_ops._NETWORK_SYNC_OPS
    for role, proj in gw_ops.ROLE_PROJECTIONS.items():
        assert "env_report" in proj.allowed_ops, f"role {role} missing env_report"


def test_gateway_env_report_routing_identity_derivation_and_offline_role(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tid, rid = _seed_target_and_run(store, target_id="tgt_web_env", surface_type="web", role="final_gate", token="tok_fg")
    handler = GatewayHandler(store, config=tmp_cfg)
    client = _InProcessClient(handler, cap_token="tok_fg")

    # Offline role (`final_gate`) submitting via CLI dispatch -> gateway RPC
    parser = cli.build_parser(surface="web", sandboxed=True)
    args = parser.parse_args(
        [
            "env-report",
            "--kind",
            "tool_missing",
            "--summary",
            "curl missing in sandbox",
            "--evidence-flow",
            "flow_999",
            "--blocking",
        ]
    )
    res = cli.dispatch(args, client, tmp_cfg)
    assert res["ok"] is True
    assert res["report_id"].startswith("env_")
    assert res["target_id"] == tid
    assert res["run_id"] == rid
    assert res["role"] == "final_gate"
    assert res["kind"] == "tool_missing"
    assert res["evidence_flow_id"] == "flow_999"
    assert res["blocking"] is True
    assert client.calls and client.calls[0][0] == "env_report"

    # Gateway derives target_id/run_id/role strictly from authenticated run (ignores forged payload fields)
    forged_res = handler.handle_rpc(
        {
            "op": "env_report",
            "token": "tok_fg",
            "target_id": "tgt_forged",
            "role": "host",
            "run_id": "run_forged",
            "kind": "proxy_error",
            "summary": "Loopback proxy refused connection",
        }
    )
    assert forged_res["ok"] is True
    assert forged_res["target_id"] == tid
    assert forged_res["run_id"] == rid
    assert forged_res["role"] == "final_gate"

    rows = store.list_env_reports(target_id=tid)
    assert len(rows) == 2
    events = [
        json.loads(ln)
        for ln in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len([e for e in events if e["kind"] == "env_report_created"]) == 2


def test_gateway_env_report_rejects_residual_secret_without_writing_db_or_events(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_target_and_run(store, target_id="tgt_code_env", surface_type="code", role="scout_lead", token="tok_code")
    handler = GatewayHandler(store, config=tmp_cfg)
    raw_csrf_val = "supersecretcsrfvalue987654321"
    res = handler.handle_rpc(
        {
            "op": "env_report",
            "token": "tok_code",
            "kind": "other",
            "summary": f'Leaked form <input name="_csrf" value="{raw_csrf_val}"> in crash trace',
        }
    )
    assert res["ok"] is False
    assert "residual secret/PII detected" in res["error"]
    assert raw_csrf_val not in res["error"]
    assert store.list_env_reports() == []
    assert not tmp_cfg.events_log_path.exists() or tmp_cfg.events_log_path.read_text(encoding="utf-8").strip() == ""


def test_cli_env_report_host_fallback_without_cap_token(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    store.upsert_program(make_program())
    store.upsert_target(make_target(target_id="tgt_host_env", surface_type="web"))

    parser = cli.build_parser(surface="", sandboxed=False)
    args = parser.parse_args(
        [
            "env-report",
            "--kind",
            "target_down",
            "--summary",
            "Target returning 503 with Cookie: sid=secretcookie1234567890",
            "--target",
            "tgt_host_env",
            "--blocking",
        ]
    )
    cl = cli.HbClient(socket_path=tmp_cfg.gateway_socket_path, cap_token="")
    res = cli.dispatch(args, cl, tmp_cfg)
    assert res["ok"] is True
    assert res["report_id"].startswith("env_")
    assert res["target_id"] == "tgt_host_env"
    assert res["role"] == "host"
    assert res["blocking"] is True
    assert "secretcookie1234567890" not in res["summary"]

    rows = store.list_env_reports(target_id="tgt_host_env")
    assert len(rows) == 1
    assert rows[0]["report_id"] == res["report_id"]
    events = [
        json.loads(ln)
        for ln in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len(events) == 1
    assert events[0]["kind"] == "env_report_created"
    assert "secretcookie1234567890" not in json.dumps(events[0])

    # Host fallback also rejects residual secret leaks cleanly
    bad_args = parser.parse_args(
        ["env-report", "--kind", "other", "--summary", 'Form <input name="_csrf" value="supersecretcsrf99999">']
    )
    bad_res = cli.dispatch(bad_args, cl, tmp_cfg)
    assert bad_res["ok"] is False
    assert "supersecretcsrf99999" not in bad_res["error"]
    assert len(store.list_env_reports()) == 1
