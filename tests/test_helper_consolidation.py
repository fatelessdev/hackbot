"""Regression and contract tests for in-place helper consolidation and legacy shim removal."""

from __future__ import annotations

import gzip
import io
import json
import re
import socket
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli
from hackbot.core.config import DEFAULT_GATEWAY_SOCKET_PATH, HackbotConfig, resolve_gateway_socket_path
from hackbot.core.models import Observation, Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import gate, hq
from hackbot.runtime.ipc import DaemonIpcClient, build_workstream_launch_options
from hackbot.runtime.runner import coverage_hook_command
from hackbot.surfaces.web.browse import BountyChromeSubmitter, OpencodeBrowseDriver
from hackbot.surfaces.web.coverage import evaluate_web_coverage
from tests.seed import seed_run, seed_web_target


SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "hackbot"


def _write_gz_flow(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps(payload))
    return path


def test_zero_legacy_shims_aliases_env_vars_or_migrations_in_src() -> None:
    forbidden = (
        r"\bcandidate_add\b",
        r"\bcandidate_amend\b",
        r"\bcandidate_list\b",
        r"\bcandidate_show\b",
        r"\bobs_get\b",
        r"\bobs_list\b",
        r"\bobs_jwt\b",
        r"\bfact_add\b",
        r"\bfact_list\b",
        r"\bfact_brief\b",
        r"\bobj_add\b",
        r"\bobj_list\b",
        r"\bstatic_semgrep\b",
        r"\bstatic_slither\b",
        r"\bHACKBOT_SOCK\b",
        r"\bHACKBOT_SOCKET\b",
        r"\bZERON_ENGINE_PORT\b",
        r"\bipc_fallback_port\b",
        r"\bBWRAP_DENY_READ_PATHS\b",
        r"\bNEUTRAL_CACHE_MOUNTS\b",
        r"\b_add_columns\b",
        r"\b_upgrade_facts_constraint\b",
        r"\b_upgrade_candidates_status_constraint\b",
        r"\b_upgrade_drafts_pk\b",
        r"\b_upgrade_sessions_constraint\b",
    )
    pattern = re.compile("|".join(forbidden))
    hits: list[str] = []
    for py in sorted(SRC_ROOT.rglob("*.py")):
        text = py.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = pattern.search(line)
            if m:
                hits.append(f"{py.relative_to(SRC_ROOT)}:{lineno}: {m.group(0)}")
    assert not hits, "Forbidden legacy symbols remain in src/hackbot:\n" + "\n".join(hits)
    # Also confirm the 11 module-level CLI wrappers are absent from hackbot.cli
    for name in (
        "status", "sweep", "obs_list", "obs_get", "fact_brief", "fact_add",
        "fact_list", "obj_list", "obj_add", "static_semgrep", "static_slither",
    ):
        assert not hasattr(cli, name), f"Dead CLI wrapper hackbot.cli.{name} still exists"


def test_gateway_shared_helpers_headers_pacing_and_all_four_flow_readers(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pid, tid = seed_web_target(store)
    tok = seed_run(store, target_id=tid, run_id="run_consol_1", role="web_deep")
    store.save_session(tid, "user_a", cookies={"sid": "a1"}, headers={"X-Actor": "a"})

    flow_path = _write_gz_flow(
        tmp_path / "flow_consol.json.gz",
        {
            "url": "https://api.example.com/v1/items/1",
            "method": "GET",
            "request_headers": {"Cookie": "sid=imported_cookie"},
            "response_headers": {"Set-Cookie": "sid=from_resp; Path=/; HttpOnly"},
            "response_body": '{"needle":"found_here"}',
        },
    )
    store.insert_observation(
        Observation(
            flow_id="flow_consol_1",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            host="api.example.com",
            method="GET",
            path_shape="/v1/items/{id}",
            status=200,
            content_type="application/json",
            body_hash="h_consol",
            body_len=23,
            flow_file_ref=str(flow_path),
            entities_json="{}",
            scope_status="in_scope",
        )
    )

    sent_headers: list[dict[str, str]] = []
    clock_now = [100.0]

    def _advancing_clock() -> float:
        clock_now[0] += 5.0
        return clock_now[0]

    def _fake_http(m: str, u: str, h: dict[str, str], b: str | None) -> dict[str, Any]:
        sent_headers.append(dict(h))
        return {"status": 200, "headers": {"Content-Type": "application/json"}, "body": '{"ok":true}'}

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=_fake_http,
        clock=_advancing_clock,
        dns_resolver=lambda host, port=443, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port or 443)))],
    )

    # 1. _execute_scoped_http calls assemble_session_headers directly
    hdr_calls: list[tuple[str, str]] = []
    orig_assemble = gw.assemble_session_headers

    def spy_assemble(prog: dict[str, Any], target_id: str, actor: str, extra_headers: dict[str, str] | None = None):
        hdr_calls.append((target_id, actor))
        return orig_assemble(prog, target_id, actor, extra_headers)

    monkeypatch.setattr(gw, "assemble_session_headers", spy_assemble)
    run = dict(store.get_run("run_consol_1"))
    res_http = gw._execute_scoped_http(run, tid, "user_a", "GET", "https://api.example.com/v1/items/1")
    assert res_http["ok"] is True
    assert hdr_calls == [(tid, "user_a")]

    # Turn 65 has_auth_override guard preserved via assemble_session_headers:
    # expired session blocks normal requests, but explicit Authorization override still proceeds.
    store.set_session_status(tid, "user_a", "expired")
    res_expired = gw._execute_scoped_http(run, tid, "user_a", "GET", "https://api.example.com/v1/items/1")
    assert res_expired["ok"] is False and "session_expired" in str(res_expired["error"])
    res_override = gw._execute_scoped_http(
        run,
        tid,
        "user_a",
        "GET",
        "https://api.example.com/v1/items/1",
        extra_headers={"Authorization": "Bearer custom-override-token"},
    )
    assert res_override["ok"] is True
    assert sent_headers[-1].get("Authorization") == "Bearer custom-override-token"
    store.set_session_status(tid, "user_a", "valid")

    # 2. _op_sweep and _op_probe share _execute_paced_http
    paced_calls: list[tuple[str, bool]] = []
    orig_paced = gw._execute_paced_http

    def spy_paced(run_arg: dict[str, Any], target_id: str, actor: str, method: str, url: str, body: str | None = None, *, extra_headers=None, follow_redirects: bool = True):
        paced_calls.append((url, follow_redirects))
        return orig_paced(run_arg, target_id, actor, method, url, body, extra_headers=extra_headers, follow_redirects=follow_redirects)

    monkeypatch.setattr(gw, "_execute_paced_http", spy_paced)
    sw = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "matrix", "url": "https://api.example.com/v1/items/1", "actors": ["user_a"]})
    assert sw["ok"] is True
    pr = gw.handle_rpc({"token": tok, "op": "probe", "url": "https://api.example.com/v1/items/1", "header_name": "X-Test", "values": ["1"]})
    assert pr["ok"] is True
    assert any(fr is True for _, fr in paced_calls), "Expected _op_sweep to call _execute_paced_http"
    assert any(fr is False for _, fr in paced_calls), "Expected _op_probe to call _execute_paced_http"

    # 3. All 4 gzipped flow reading sites use _read_flow_json
    read_calls: list[str] = []
    orig_read = gw._read_flow_json

    def spy_read(ref: Any, *, raise_on_error: bool = False):
        read_calls.append(str(ref))
        return orig_read(ref, raise_on_error=raise_on_error)

    monkeypatch.setattr(gw, "_read_flow_json", spy_read)
    # Site 1: _op_sweep with flow_id
    r1 = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "matrix", "url": "flow_consol_1", "actors": ["user_a"]})
    assert r1["ok"] is True
    c1 = len(read_calls)
    assert c1 >= 1
    # Site 2: _read_obs_flow via obs get
    r2 = gw.handle_rpc({"token": tok, "op": "obs", "action": "get", "flow_id": "flow_consol_1"})
    assert r2["ok"] is True
    c2 = len(read_calls)
    assert c2 > c1
    # Site 3: _op_obs body search
    r3 = gw.handle_rpc({"token": tok, "op": "obs", "action": "list", "body_grep": "found_here"})
    assert r3["ok"] is True and len(r3["observations"]) == 1
    c3 = len(read_calls)
    assert c3 > c2
    # Site 4: _op_session_import
    r4 = gw.handle_rpc({"token": tok, "op": "session_import", "actor": "user_b", "flow_id": "flow_consol_1"})
    assert r4["ok"] is True
    assert len(read_calls) > c3


def test_host_and_gateway_session_list_check_import_schemas_match(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pid, tid = seed_web_target(store)
    tok = seed_run(store, target_id=tid, run_id="run_sess_parity", role="web_deep")
    jwt_sample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSJ9.sig1234567890"
    flow_path = _write_gz_flow(
        tmp_path / "login_flow.json.gz",
        {
            "url": "https://api.example.com/auth/login",
            "method": "POST",
            "response_headers": {"Set-Cookie": "sid=tok_abc; Path=/; HttpOnly"},
            "response_body": json.dumps({"access_token": jwt_sample}),
        },
    )
    store.insert_observation(
        Observation(
            flow_id="flow_login_1",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="unauth",
            host="api.example.com",
            method="POST",
            path_shape="/auth/login",
            status=200,
            content_type="application/json",
            body_hash="h_login",
            body_len=64,
            flow_file_ref=str(flow_path),
            entities_json="{}",
            scope_status="in_scope",
        )
    )

    gw = GatewayHandler(store, config=tmp_cfg)
    gw_import = gw.handle_rpc({"token": tok, "op": "session_import", "actor": "user_a", "flow_id": "flow_login_1"})
    assert gw_import["ok"] is True

    # Host mode: hb session import / list / check
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    host_client = cli.HbClient(config=tmp_cfg, cap_token="")
    host_import = cli.dispatch(
        cli.build_parser(sandboxed=False).parse_args(["session", "import", tid, "user_b", "--from-flow", "flow_login_1"]),
        host_client,
        tmp_cfg,
    )
    assert host_import["ok"] is True
    assert set(host_import.keys()) == set(gw_import.keys())
    assert host_import["cookie_names"] == gw_import["cookie_names"] == ["sid"]
    assert host_import["header_names"] == gw_import["header_names"] == ["Authorization"]
    assert host_import["has_jwt"] is True and gw_import["has_jwt"] is True
    assert host_import["target_id"] == tid

    gw_list = gw.handle_rpc({"token": tok, "op": "session_list"})
    host_list = cli.dispatch(
        cli.build_parser(sandboxed=False).parse_args(["session", "list", "--target", tid]),
        host_client,
        tmp_cfg,
    )
    assert gw_list["ok"] is True and host_list["ok"] is True
    assert set(gw_list.keys()) == set(host_list.keys())
    assert len(gw_list["sessions"]) == len(host_list["sessions"]) == 2
    expected_item_keys = {
        "session_id", "target_id", "actor", "actor_profile", "status",
        "cookie_names", "header_names", "has_jwt", "expires_at", "updated_at", "auth", "jwt_expired",
    }
    assert set(gw_list["sessions"][0].keys()) == expected_item_keys
    assert set(host_list["sessions"][0].keys()) == expected_item_keys
    assert gw_list["sessions"] == host_list["sessions"]

    gw_check = gw.handle_rpc({"token": tok, "op": "session_check", "actor": "user_b"})
    host_check = cli.dispatch(
        cli.build_parser(sandboxed=False).parse_args(["session", "check", tid, "--actor", "user_b"]),
        host_client,
        tmp_cfg,
    )
    assert gw_check == host_check


def test_hb_socket_zeron_ipc_port_and_workstream_stop_hook_forwarding(
    tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_sock = tmp_path / "isolated.sock"
    monkeypatch.delenv("HB_SOCKET", raising=False)
    assert resolve_gateway_socket_path() == Path(DEFAULT_GATEWAY_SOCKET_PATH)
    assert resolve_gateway_socket_path(default=tmp_path / "fallback.sock") == tmp_path / "fallback.sock"
    monkeypatch.setenv("HB_SOCKET", str(custom_sock))
    assert resolve_gateway_socket_path() == custom_sock
    assert resolve_gateway_socket_path(tmp_path / "explicit.sock") == tmp_path / "explicit.sock"
    monkeypatch.setenv("ZERON_IPC_PORT", "28888")
    cfg = HackbotConfig(data_dir=tmp_path / "d", var_dir=tmp_path / "v", work_dir=tmp_path / "w")
    assert cfg.gateway_socket_path == custom_sock
    assert cfg.ipc_port == 28888
    assert not hasattr(cfg, "ipc_fallback_port")
    assert cli.HbClient(config=cfg).socket_path == custom_sock
    assert DaemonIpcClient(config=cfg).ports == (28888,)

    cmd = coverage_hook_command(cfg, "tgt_sock_1", role="web_deep")
    assert f"HB_SOCKET={custom_sock}" in cmd
    assert "HACKBOT_SOCKET" not in cmd

    stop_hook = {"command": cmd, "timeout": 30}
    opts = build_workstream_launch_options(
        role="workstream_lead",
        model_id="custom:test-model",
        hb_stop_hook=stop_hook,
    )
    assert opts["droidSession"]["hbStopHook"] == stop_hook


def test_web_coverage_isolates_roles_and_preserves_sibling_gaps(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _pid, tid = seed_web_target(store)
    store.save_session(tid, "user_a", cookies={"sid": "a"}, headers={})
    store.save_session(tid, "user_b", cookies={"sid": "b"}, headers={})
    store.insert_observation(
        Observation(
            flow_id="flow_role_1",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            host="api.example.com",
            method="GET",
            path_shape="/api/v1/orders/{id}",
            status=200,
            content_type="application/json",
            body_hash="h_r1",
            body_len=10,
            flow_file_ref="/tmp/none.json.gz",
            entities_json="{}",
            scope_status="in_scope",
        )
    )

    # Secondary role (web_broad): Stop #1 blocks, Stop #2 records under by_role["web_broad"] without stamping scout_ended_at
    b1 = evaluate_web_coverage(tmp_cfg, store, tid, role="web_broad")
    assert b1["block"] is True
    b2 = evaluate_web_coverage(tmp_cfg, store, tid, role="web_broad")
    assert b2["block"] is False
    t_after_broad = store.get_target(tid)
    assert t_after_broad["scout_ended_at"] is None
    gaps_after_broad = json.loads(t_after_broad["coverage_gaps_json"])
    assert "web_broad" in gaps_after_broad["by_role"]
    assert "route_actor:/api/v1/orders/{id}@user_b" in gaps_after_broad["by_role"]["web_broad"]["unread"]

    # Now user_b is probed before web_deep stops, so web_deep has different gaps
    store.insert_observation(
        Observation(
            flow_id="flow_role_2",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_b",
            host="api.example.com",
            method="GET",
            path_shape="/api/v1/orders/{id}",
            status=200,
            content_type="application/json",
            body_hash="h_r2",
            body_len=10,
            flow_file_ref="/tmp/none.json.gz",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    d1 = evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep")
    assert d1["block"] is True
    d2 = evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep")
    assert d2["block"] is False

    t_after_deep = store.get_target(tid)
    assert t_after_deep["scout_ended_at"] is not None
    gaps_after_deep = json.loads(t_after_deep["coverage_gaps_json"])
    assert set(gaps_after_deep["by_role"].keys()) == {"web_broad", "web_deep"}
    # web_broad's earlier gap record is preserved intact!
    assert "route_actor:/api/v1/orders/{id}@user_b" in gaps_after_deep["by_role"]["web_broad"]["unread"]
    assert "route_actor:/api/v1/orders/{id}@user_b" not in gaps_after_deep["by_role"]["web_deep"]["unread"]

    # HQ remains readable with top-level unread/reasons
    detail = hq.target_detail(store, tid)
    assert detail["ok"] is True
    assert isinstance(detail["scout"]["unread"], list)


def test_opencode_browse_driver_fails_closed_and_filer_leaves_report_pending(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    def fake_browse(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if "navigate" in argv:
            return subprocess.CompletedProcess(argv, 0, '{"tab":"tab-1"}', "")
        if "snapshot" in argv:
            return subprocess.CompletedProcess(argv, 0, "Submit Vulnerability Report", "")
        if "execute" in argv:
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    {
                        "platform": "hackerone",
                        "url": "https://hackerone.com/acme/reports/new",
                        "staged": False,
                        "verified_fields": {},
                        "missing_fields": ["title"],
                        "mismatched_fields": [],
                        "submit_button_found": False,
                        "clicked_submit": False,
                    }
                ),
                "",
            )
        raise AssertionError(f"Unexpected browse call: {argv}")

    drv = OpencodeBrowseDriver(browse_bin="/usr/bin/browse", cmd_runner=fake_browse)
    res = drv.inspect_and_fill_report(
        tmp_cfg.bounty_chrome_dir,
        "https://hackerone.com/acme/reports/new",
        {"title": "IDOR", "description": "PoC"},
        click_submit=True,
    )
    assert res["submitted"] is False
    assert "missing required fields" in str(res["reason"])

    # End-to-end through BountyChromeSubmitter + Filer._file: report stays pending, never auto_submitted_neon
    now = utc_now_iso()
    scope = {"include": ["https://api.example.com"], "exclude": []}
    store.upsert_program(
        Program(
            program_id="prg_fc",
            platform="hackerone",
            handle="acme",
            scope_json=json.dumps(scope),
            approved_scope_hash=compute_scope_hash(scope),
            approved_by="operator",
            updated_at=now,
        )
    )
    store.upsert_target(
        Target(
            target_id="tgt_fc",
            program_id="prg_fc",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="https://api.example.com",
            shared_folder=str(tmp_path / "sh"),
            status="verifying",
            updated_at=now,
        )
    )
    seed_run(store, target_id="tgt_fc", run_id="run_fc", role="web_deep")
    cid = store.add_candidate(
        target_id="tgt_fc",
        reporter=store.get_run("run_fc"),
        title="IDOR",
        locations=["GET /api/v1/item"],
        shipped_version="live",
        attacker_story="cross-user read",
    )
    rid = store.add_report(
        cand_id=cid,
        written_by="final_gate",
        title="IDOR",
        markdown="# IDOR\n\nPoC",
        self_proved=False,
        auto_submit_after=utc_now_iso(-1),
    )
    store.conn.execute(
        "UPDATE reports SET neon_verdict='SUBMIT_APPROVED', polished_title='IDOR', polished_markdown='# IDOR\n\nPoC' WHERE report_id=?",
        (rid,),
    )
    store.conn.commit()
    submitter = BountyChromeSubmitter(tmp_cfg, driver=drv)
    filer = gate.Filer(store, tmp_cfg, submitter=submitter, notifier=lambda *a: None)
    outcome = filer._file(store.get_report(rid), store.get_program("prg_fc"), None)
    assert outcome["operator_status"] == "pending"
    assert store.get_report(rid)["operator_status"] == "pending"
    assert "missing required fields" in str(store.get_report(rid)["submit_note"])


def test_hunt_store_fails_fast_on_incompatible_user_version(tmp_path: Path, tmp_cfg: HackbotConfig) -> None:
    db_path = tmp_path / "bad_ver.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA user_version=7;")
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version 7"):
        HuntStore(db_path, config=tmp_cfg)
