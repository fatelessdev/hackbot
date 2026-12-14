"""Turn-84 structural & real-world regression tests (Tarnblisset + Thornquist 9ad9a491 forensic audits)."""

from __future__ import annotations

import asyncio
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.flows import load_raw_flow, write_flow_gz
from hackbot.core.models import ActorObject, Fact, Program, Run, SessionRecord, Target
from hackbot.core.store import HuntStore
from hackbot.core.transport import UpstreamTransportConfig, build_agent_browser_env, build_agent_browser_flags
from hackbot.core.util import utc_now_iso
from hackbot.gateway.ops import ROLE_PROJECTIONS
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import orchestrator
from hackbot.surfaces.web import coverage as web_cov
from hackbot.surfaces.web import js_intel
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web import oracle as web_oracle
from hackbot.surfaces.web import race as web_race
from hackbot.surfaces.web import sweep as web_sweep
from hackbot.surfaces.web.browse import AgentBrowserDriver
from hackbot.surfaces.web.proxy import WebScopeProxy
from hackbot.surfaces.web.scope import ScopeChecker, compute_scope_hash


def _seed_web(store: HuntStore, cfg: HackbotConfig, tid: str = "tgt_t84") -> tuple[str, Path]:
    now = utc_now_iso()
    pid = f"prog_{tid}"
    scope_obj = {"include": ["app.example.test"], "exclude": []}
    store.upsert_program(
        Program(
            program_id=pid,
            handle=f"h_{tid}",
            platform="oss",
            scope_json=json.dumps(scope_obj),
            approved_scope_hash=compute_scope_hash(scope_obj),
            approved_by="operator",
            updated_at=now,
            max_rps=10.0,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id=tid,
            program_id=pid,
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="https://app.example.test/",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    return pid, shared


def _seed_run(store: HuntStore, tid: str, role: str, run_id: str) -> dict[str, Any]:
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=tid,
            role=role,
            harness="acp.daemon-droid",
            model_id="deepseek-v4.1-flash",
            model_family="deepseek",
            script_mode="on",
            cap_token_hash=f"hash_{run_id}",
            status="running",
            started_at=now,
            last_progress_at=now,
        )
    )
    return dict(store.get_run(run_id))


def test_t84_1_browser_a_no_ca_cert_ignore_https_errors_collision(tmp_path: Path) -> None:
    from hackbot.surfaces.web.proxy import ProxyCA

    ca_file = ProxyCA(tmp_path / "ca").bundle_path

    # 1. AgentBrowserDriver with loopback proxy + CA bundle must omit --ignore-https-errors
    drv = AgentBrowserDriver(
        binary="/opt/hb-tools/bin/agent-browser",
        proxy_url="http://127.0.0.1:18080",
        ca_bundle=ca_file,
    )
    argv = drv._base_argv("hb-t84-s1", ["app.example.test"])
    env = drv._env()
    assert "--ignore-https-errors" not in argv
    assert env.get("AGENT_BROWSER_CA_CERT") == str(ca_file)

    # 2. UpstreamTransportConfig with verify_tls=False + ca_bundle must NOT export AGENT_BROWSER_CA_CERT
    ut = UpstreamTransportConfig(upstream_verify_tls=False, upstream_ca_bundle=ca_file)
    flags = build_agent_browser_flags(ut)
    ut_env = build_agent_browser_env(ut)
    assert "--ignore-https-errors" in flags
    assert "AGENT_BROWSER_CA_CERT" not in ut_env


def test_t84_2_js_intel_rejects_404_and_html_shells(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    assert js_intel.is_valid_js_response(404, "application/json", '{"error":"not_found"}')[0] is False
    assert js_intel.is_valid_js_response(200, "text/html; charset=utf-8", "<!DOCTYPE html><html></html>")[0] is False
    assert js_intel.is_valid_js_response(200, "application/javascript", "<html>404</html>")[0] is False
    assert js_intel.is_valid_js_response(200, "application/javascript", "   ")[0] is False
    assert js_intel.is_valid_js_response(200, "application/javascript", "export const x = 1;") == (True, None)

    _seed_web(store, tmp_cfg, "tgt_js404")
    run = _seed_run(store, "tgt_js404", "web_deep", "run_js404")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    responses = {
        "https://app.example.test/missing.js": {
            "ok": True,
            "status": 404,
            "content_type": "text/html",
            "body": "<!doctype html><html>Not Found</html>",
            "flow_id": "flow_404",
        },
        "https://app.example.test/spa-catchall.js": {
            "ok": True,
            "status": 200,
            "content_type": "text/html; charset=utf-8",
            "body": "<!DOCTYPE html><div id='root'></div>",
            "flow_id": "flow_html",
        },
        "https://app.example.test/real.js": {
            "ok": True,
            "status": 200,
            "content_type": "application/javascript",
            "body": "console.log('real bundle');",
            "flow_id": "flow_real",
        },
    }
    gw._execute_scoped_http = lambda _r, _t, _a, _m, url, **_kw: responses.get(
        url, {"ok": True, "status": 404, "content_type": "text/plain", "body": "missing", "flow_id": "flow_miss"}
    )  # type: ignore[method-assign]

    res = js_intel._mirror(gw, run, {"urls": list(responses.keys())})
    assert res["ok"] is True
    assert res["count"] == 1
    assert res["mirrored"][0]["url"] == "https://app.example.test/real.js"
    assert len(res["errors"]) == 2
    js_files = list((tmp_cfg.work_dir / "tgt_js404" / "shared" / "js").glob("*.js"))
    assert len(js_files) == 1
    assert "real" in js_files[0].name


def test_t84_3_transient_provider_network_issues_recognized() -> None:
    msg = "Your request to the LLM failed due to network issues. Please try again later."
    low = msg.lower()
    assert any(pat in low for pat in orchestrator.TRANSIENT_PROVIDER_ERRORS)


def test_t84_4_oracle_replay_never_swaps_non_owner_403_to_owner(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pid, _ = _seed_web(store, tmp_cfg, "tgt_ora_own")
    run = _seed_run(store, "tgt_ora_own", "web_deep", "run_ora_own")
    now = utc_now_iso()
    # Register sessions for owner user_a and attacker user_b
    store.upsert_session(
        SessionRecord(
            session_id="sess_a", target_id="tgt_ora_own", actor_profile="user_a",
            cookies_json='{"sid":"owner_cookie"}', headers_json="{}", jwt_raw=None, updated_at=now,
        )
    )
    store.upsert_session(
        SessionRecord(
            session_id="sess_b", target_id="tgt_ora_own", actor_profile="user_b",
            cookies_json='{"sid":"attacker_cookie"}', headers_json="{}", jwt_raw=None, updated_at=now,
        )
    )
    store.insert_actor_object(
        ActorObject(
            obj_id="obj_case_9991", target_id="tgt_ora_own", actor="user_a",
            entity_type="case", field_name="id", value="case_9991", created_at=now,
        )
    )
    persisted = web_ops.persist_observation(
        store,
        tmp_cfg.flows_dir,
        target_id="tgt_ora_own",
        actor="user_b",
        method="GET",
        url="https://app.example.test/api/cases/case_9991",
        req_headers={"Cookie": "sid=attacker_cookie"},
        req_body=None,
        status=403,
        resp_headers={"Content-Type": "application/json"},
        resp_body='{"error":"forbidden"}',
        run_id="run_ora_own",
    )
    fid = persisted["flow_id"]

    seen_specs: list[dict[str, Any]] = []

    class _FakeVerifier:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def replay(self, _tid: str, spec: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            seen_specs.append(dict(spec))
            return {"ok": True, "refuted": False, "replay_status": 401}

    from hackbot.surfaces.web import proxy as web_proxy

    pstate = web_proxy.proxy_state_path(tmp_cfg, "tgt_ora_own")
    pstate.parent.mkdir(parents=True, exist_ok=True)
    pstate.write_text('{"url":"http://127.0.0.1:18080"}\n', encoding="utf-8")
    monkeypatch.setattr(web_oracle, "OracleVerifier", _FakeVerifier)
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    res = gw._op_fact(
        run,
        {
            "action": "add",
            "fact_kind": "ruled_out",
            "summary": "user_b cannot read user_a's case_9991 cross-tenant (403 forbidden)",
            "proof_flow_id": fid,
        },
    )
    assert res["ok"] is True
    assert seen_specs, "expected automatic oracle replay on read-only GET 403"
    # MUST swap to unauth (or a 3rd non-owner), NEVER to owner user_a!
    assert seen_specs[0]["actor"] != "user_a"
    assert seen_specs[0]["actor"] == "unauth"


def test_t84_6_flows_written_0600_and_zero_raw_gzip_writers_in_surfaces(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web(store, tmp_cfg, "tgt_perm")
    persisted = web_ops.persist_observation(
        store,
        tmp_cfg.flows_dir,
        target_id="tgt_perm",
        actor="user_a",
        method="GET",
        url="https://app.example.test/api/me",
        req_headers={"Authorization": "Bearer secret_tok_123"},
        req_body=None,
        status=200,
        resp_headers={"Content-Type": "application/json", "Set-Cookie": "sid=secret_cookie"},
        resp_body='{"ok":true}',
    )
    fid = persisted["flow_id"]
    fp = tmp_cfg.flows_dir / f"{fid}.json.gz"
    mode = stat.S_IMODE(os.stat(fp).st_mode)
    assert mode == 0o600, f"expected 0o600 flow file, got {oct(mode)}"

    # Static invariant: ZERO raw gzip.open(..., "w") writers remain under src/hackbot/surfaces/
    surfaces_root = Path(__file__).resolve().parents[2] / "src" / "hackbot" / "surfaces"
    offenders: list[str] = []
    for pyf in surfaces_root.rglob("*.py"):
        txt = pyf.read_text(encoding="utf-8", errors="replace")
        if 'gzip.open(' in txt and ('"wt"' in txt or "'wt'" in txt or '"wb"' in txt or "'wb'" in txt):
            offenders.append(str(pyf.relative_to(surfaces_root)))
    assert offenders == [], f"raw gzip.open writers must use core.flows.write_flow_gz: {offenders}"


def test_t84_8_store_releases_leases_on_ended_status(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _seed_web(store, tmp_cfg, "tgt_lease")
    _seed_run(store, "tgt_lease", "web_deep", "run_lease_1")
    acq = store.acquire_actor_lease("tgt_lease", "user_a", "run_lease_1")
    assert acq["ok"] is True
    assert store.conn.execute("SELECT COUNT(*) FROM actor_leases WHERE target_id='tgt_lease'").fetchone()[0] == 1

    store.update_run_status("run_lease_1", "ended")
    assert store.conn.execute("SELECT COUNT(*) FROM actor_leases WHERE target_id='tgt_lease'").fetchone()[0] == 0


def test_t84_10_stage0_unauth_parser_diff_skips_open_signup_but_keeps_gated_signup(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web(store, tmp_cfg, "tgt_pdiff")
    forms = [
        # Plain open signup (no invite/code/role/tier gate field) -> skipped under unauth Stage 0
        {"action": "https://app.example.test/api/v1/accounts", "method": "POST", "fields": [{"name": "email", "type": "text"}, {"name": "password", "type": "password"}]},
        # Invite-code-gated signup -> retained for parser-diff check
        {"action": "https://app.example.test/api/v1/register", "method": "POST", "fields": [{"name": "email", "type": "text"}, {"name": "invite_code", "type": "text"}]},
        {"action": "https://app.example.test/api/v1/search", "method": "POST", "fields": [{"name": "q", "type": "text"}]},
    ]
    called_urls: list[str] = []

    def _fake_http(_actor: str, _method: str, url: str, _hdrs: dict[str, str], _body: Any) -> dict[str, Any]:
        called_urls.append(url)
        return {"ok": True, "status": 404, "body": '{"error":"not_found"}', "headers": {"Content-Type": "application/json"}}

    res = web_sweep.ParameterSweeper(store).parser_diff_auto_surface(
        "tgt_pdiff",
        _fake_http,
        actor="unauth",
        discovered_forms=forms,
    )
    assert res["ok"] is True
    assert all("/accounts" not in u for u in called_urls)
    assert any("/register" in u for u in called_urls)
    assert any("/search" in u for u in called_urls)


def test_t84_11_race_all_422_returns_ok_false(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _seed_web(store, tmp_cfg, "tgt_race422")
    run = _seed_run(store, "tgt_race422", "web_deep", "run_race422")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    async def _mock_422(_m: str, _u: str, _h: dict[str, str], _b: Any) -> dict[str, Any]:
        return {"status": 422, "headers": {"Content-Type": "application/json"}, "body": '{"error":"missing bundle"}', "elapsed_ms": 5}

    gw.async_http_transport = _mock_422
    out = asyncio.run(
        web_race.execute_race_burst(
            gw,
            run,
            {
                "url": "https://app.example.test/api/transfer",
                "method": "POST",
                "actor": "user_a",
                "count": 4,
                "headers": {"Content-Type": "application/json"},
                "body": "{}",
            },
        )
    )
    assert out["ok"] is False
    assert "race_invalid_request" in str(out.get("error") or "")


def test_t84_13_coverage_counts_4xx_depth_and_normalized_gate_facts(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    pid, _ = _seed_web(store, tmp_cfg, "tgt_cov84")
    # 1x 200 + 2x 422 on /api/custody/deposits/:id must NOT stay permanently in shallow_groups
    for idx, st in enumerate((200, 422, 422)):
        web_ops.persist_observation(
            store,
            tmp_cfg.flows_dir,
            target_id="tgt_cov84",
            actor="user_a",
            method="POST",
            url=f"https://app.example.test/api/custody/deposits/dep_{idx}",
            req_headers={},
            req_body="{}",
            status=st,
            resp_headers={"Content-Type": "application/json"},
            resp_body="{}",
        )
    # Also add an untouched route group /api/admin/roles/:id and clear it via concrete-ID gate fact
    web_ops.persist_observation(
        store,
        tmp_cfg.flows_dir,
        target_id="tgt_cov84",
        actor="recon",
        method="GET",
        url="https://app.example.test/api/admin/roles/12345",
        req_headers={},
        req_body=None,
        status=403,
        resp_headers={"Content-Type": "application/json"},
        resp_body="{}",
    )
    store.insert_fact(
        Fact(
            fact_id="fct_gate_concrete",
            program_id=pid,
            target_id="tgt_cov84",
            fact_kind="gate",
            summary="GET /api/admin/roles/98765 returns 403 admin_only for all roles",
            created_at=utc_now_iso(),
        )
    )
    cov = web_cov.evaluate_web_coverage(tmp_cfg, store, "tgt_cov84")
    assert "/api/custody" not in cov["shallow_route_groups"]
    assert "/api/admin" not in cov["inventory"]["untouched_route_groups"]


def test_t84_dead_oracle_replay_allowed_removed_from_role_projection() -> None:
    for proj in ROLE_PROJECTIONS.values():
        assert not hasattr(proj, "oracle_replay_allowed")


def test_t84_archive_flow_scrub_and_events_path(tmp_path: Path) -> None:
    import importlib.util

    run_ctf_path = Path(__file__).resolve().parents[2] / "evals" / "bbarena-ctf" / "run_ctf.py"
    if not run_ctf_path.is_file():
        pytest.skip("gitignored evals/bbarena-ctf/run_ctf.py not present")
    spec = importlib.util.spec_from_file_location("run_ctf_t84", run_ctf_path)
    assert spec is not None and spec.loader is not None
    run_ctf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(run_ctf)

    assert run_ctf.DEFAULT_GENERATION == "gen8-v8-turn85"

    src_flow = tmp_path / "flow_raw.json.gz"
    dst_flow = tmp_path / "flow_archived.json.gz"
    write_flow_gz(
        src_flow,
        {
            "url": "https://app.example.test/api/me",
            "method": "GET",
            "status": 200,
            "request_headers": {"Authorization": "Bearer super_secret_jwt_value", "Cookie": "sid=super_secret_cookie"},
            "response_headers": {"Set-Cookie": "sid=rotated_secret_cookie", "Content-Type": "application/json"},
            "response_body": '{"token":"abc123"}',
        },
    )
    run_ctf._copy_and_scrub_archived_flow(src_flow, dst_flow)
    assert stat.S_IMODE(os.stat(dst_flow).st_mode) == 0o600
    scrubbed = load_raw_flow(dst_flow)
    serialized = json.dumps(scrubbed)
    assert "super_secret_jwt_value" not in serialized
    assert "super_secret_cookie" not in serialized
    assert "rotated_secret_cookie" not in serialized


def test_t84_12_proxy_records_upstream_transport_error_as_unreliable_502_obs(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    import httpx

    now = utc_now_iso()
    # Pick a guaranteed closed loopback port so httpx immediately fails with ConnectError
    scope = {"include": ["127.0.0.1"], "exclude": []}
    store.upsert_program(
        Program(
            program_id="prg_p502",
            handle="p502",
            platform="oss",
            scope_json=json.dumps(scope),
            approved_scope_hash=compute_scope_hash(scope),
            approved_by="operator",
            updated_at=now,
            max_rps=10.0,
            anti_ai_status="allowed",
        )
    )
    shared = tmp_cfg.work_dir / "tgt_p502" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id="tgt_p502",
            program_id="prg_p502",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="http://127.0.0.1:1/",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    checker = ScopeChecker(scope, compute_scope_hash(scope), anti_ai_status="allowed")

    async def _run() -> None:
        proxy = WebScopeProxy(
            store,
            tmp_cfg,
            "tgt_p502",
            allow_local_fixture_scope=True,
        )
        await proxy.start()
        try:
            async with httpx.AsyncClient(proxy=proxy.url, timeout=5.0) as client:
                r = await client.get("http://127.0.0.1:1/slow-or-down")
            assert r.status_code == 502
            fid = r.headers.get("x-hb-flow-id")
            assert fid, "502 upstream transport error should persist a flow and return X-HB-Flow-Id"
            obs = store.get_observation(fid)
            assert obs is not None
            assert int(obs["status"]) == 502
            assert int(obs["unreliable"]) == 1
        finally:
            await proxy.stop()

    asyncio.run(_run())
