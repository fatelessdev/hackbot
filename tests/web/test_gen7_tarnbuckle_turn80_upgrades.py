"""Turn 80 forensic hardening, deterministic parser-diff sweep, and var-08-relay handoff tests."""

from __future__ import annotations

import asyncio
import gzip
import http.server
import importlib.util
import json
import socketserver
import sqlite3
import threading
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

from hackbot.cli import build_parser, dispatch
from hackbot.core.config import HackbotConfig
from hackbot.core.flows import extract_fts_fields
from hackbot.core.models import ActorObject, Fact, Observation, Program, Run, SessionRecord, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import (
    PATH_PLACEHOLDERS,
    canonical_path_shape,
    compute_scope_hash,
    hash_cap_token,
    utc_now_iso,
)
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web import coverage as web_cov
from hackbot.surfaces.web import driver as web_driver
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web import pipeline as web_pipe
from hackbot.surfaces.web import proxy as web_proxy
from hackbot.surfaces.web import race as web_race
from hackbot.surfaces.web import stage0 as web_stage0
from hackbot.surfaces.web import sweep as web_sweep
from hackbot.surfaces.web import watchdog as web_watchdog
from hackbot.variants import relay as web_relay
from tests.seed import seed_run, seed_web_target


def _seed_flow(
    store: HuntStore,
    cfg: HackbotConfig,
    tid: str,
    fid: str,
    *,
    url: str = "https://api.example.com/v1/items",
    method: str = "GET",
    actor: str = "user_a",
    status: int = 200,
    req_headers: dict[str, str] | None = None,
    resp_headers: dict[str, str] | None = None,
    req_body: str = "",
    resp_body: str = '{"ok":true}',
    entities_json: str = "{}",
    ts: str | None = None,
    run_id: str | None = None,
) -> None:
    fp = cfg.flows_dir / f"{fid}.json.gz"
    fp.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(fp, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": url,
                "method": method,
                "actor": actor,
                "status": status,
                "request_headers": req_headers or {},
                "response_headers": resp_headers or {"Content-Type": "application/json"},
                "request_body": req_body,
                "response_body": resp_body,
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id=fid,
            ts=ts or utc_now_iso(),
            target_id=tid,
            actor_profile=actor,
            host=urlparse(url).hostname or "api.example.com",
            method=method,
            path_shape=canonical_path_shape(url),
            status=status,
            content_type="application/json",
            body_hash=f"h_{fid}"[:64].ljust(64, "0"),
            body_len=len(resp_body),
            flow_file_ref=str(fp),
            entities_json=entities_json,
            scope_status="in_scope",
            run_id=run_id,
        )
    )


def test_fts5_header_redaction_and_archive_scrub_plus_steer_and_leases(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Live FTS5 ingestion redacts Authorization / Cookie / Set-Cookie while preserving safe headers
    req_h, resp_h, _, _ = extract_fts_fields(
        {
            "request_headers": {
                "Authorization": "Bearer secret_live_bearer_token_999",
                "Cookie": "sid=secret_live_cookie_777",
                "X-Safe-Trace": "trace-visible-123",
            },
            "response_headers": {"Set-Cookie": "sid=secret_setcookie_888; HttpOnly"},
            "request_body": "name=alice",
            "response_body": '{"ok":true}',
        }
    )
    assert "secret_live_bearer_token_999" not in req_h
    assert "secret_live_cookie_777" not in req_h
    assert "trace-visible-123" in req_h
    assert "secret_setcookie_888" not in resp_h

    # 2. compact_brief excludes synthetic Web coverage gate & Script Output user messages, keeping genuine operator steer
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    tmp_cfg.droid_sessions_dir = tmp_path
    tp = tmp_path / "sess-run_cb_t80.jsonl"
    tp.write_text(
        "\n".join(
            [
                json.dumps({"type": "message", "message": {"role": "user", "content": "Turn 1 initial prompt"}}),
                json.dumps({"type": "message", "message": {"role": "user", "content": "Web coverage gate (20.0m left): unread routes"}}),
                json.dumps({"type": "message", "message": {"role": "user", "content": "Script Output from call_xyz\nok"}}),
                json.dumps({"type": "message", "message": {"role": "user", "content": "Focus on multi-tenant export roles"}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    seed_run(store, run_id="run_cb_t80", target_id=tid, role="web_deep")
    brief = store.compact_brief(tid, transcript_path=str(tp))
    assert "OPERATOR_STEER: Focus on multi-tenant export roles" in brief
    assert "Web coverage gate" not in brief
    assert "Script Output" not in brief

    # 3. Terminal update_run_status clears actor_leases
    store.acquire_actor_lease(tid, "user_a", "run_cb_t80", ttl_seconds=600)
    assert store.conn.execute("SELECT COUNT(*) FROM actor_leases WHERE target_id=?", (tid,)).fetchone()[0] == 1
    store.update_run_status("run_cb_t80", "done", ended=True)
    assert store.conn.execute("SELECT COUNT(*) FROM actor_leases WHERE target_id=?", (tid,)).fetchone()[0] == 0


def test_run_ctf_scrub_archived_sqlite_redacts_observations_fts(tmp_path: Path) -> None:
    # run_ctf._scrub_archived_sqlite scrubs raw JSON & header-line credentials inside observations_fts
    run_ctf_path = Path(__file__).resolve().parents[2] / "evals" / "bbarena-ctf" / "run_ctf.py"
    if not run_ctf_path.is_file():
        pytest.skip("gitignored evals/bbarena-ctf/run_ctf.py not present")
    spec = importlib.util.spec_from_file_location("run_ctf_mod", run_ctf_path)
    assert spec is not None and spec.loader is not None
    run_ctf_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(run_ctf_mod)

    arch_db = tmp_path / "arch.sqlite"
    conn = sqlite3.connect(str(arch_db))
    conn.execute(
        "CREATE VIRTUAL TABLE observations_fts USING fts5(flow_id UNINDEXED, target_id UNINDEXED, req_headers, resp_headers, req_body, resp_body, tokenize='trigram')"
    )
    conn.execute(
        "INSERT INTO observations_fts(flow_id, target_id, req_headers, resp_headers, req_body, resp_body) VALUES(?,?,?,?,?,?)",
        (
            "flow_a",
            "tgt_1",
            'Authorization: Bearer old_leak_bearer_555\nCookie: sid=old_leak_cookie_444\nX-Ok: safe_val',
            'Set-Cookie: sid=old_setcookie_333; Path=/',
            "password=ArchiveBodySecret99&page=2",
            "ok",
        ),
    )
    conn.commit()
    conn.close()

    run_ctf_mod._scrub_archived_sqlite(arch_db)
    conn2 = sqlite3.connect(str(arch_db))
    row = conn2.execute("SELECT req_headers, resp_headers, req_body FROM observations_fts").fetchone()
    conn2.close()
    assert row is not None
    for secret in ("old_leak_bearer_555", "old_leak_cookie_444", "old_setcookie_333", "ArchiveBodySecret99"):
        assert secret not in "\n".join(str(c) for c in row)
    assert "safe_val" in row[0]


def test_stage0_pd_httpx_diagnostics_and_auto_parser_diff_bypass(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. _AppHandler with POST /api/register form (scalar -> 404, bracket array code[] -> 200 bypass!)
    class _FormParserHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            pu = urlparse(self.path)
            if pu.path == "/":
                body = (
                    '<html><head><title>Portal</title></head><body>'
                    '<form method="POST" action="/api/register">'
                    '<input type="email" name="email" required>'
                    '<input type="text" name="invite_code" required>'
                    "</form></body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(ln).decode("utf-8", errors="replace")
            if self.path == "/api/register":
                ct = (self.headers.get("Content-Type") or "").lower()
                qs = parse_qs(raw, keep_blank_values=True) if "form-urlencoded" in ct else {}
                if "invite_code[]" in qs:
                    out = b'{"registered":true,"tier":"partner"}'
                    self.send_response(200)
                else:
                    out = b'{"error":"invite_unknown"}'
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return
            self.send_response(404)
            self.end_headers()

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _FormParserHandler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Force pd-httpx subprocess failure to verify non-zero returncode + stderr surface in unknowns & events
        fake_pd = tmp_path / "pd-httpx"
        fake_pd.write_text("#!/bin/sh\necho 'dial timeout' >&2\nexit 2\n", encoding="utf-8")
        fake_pd.chmod(0o755)
        tmp_cfg.pd_httpx_bin = str(fake_pd)
        tmp_cfg.agent_browser_bin = str(tmp_path / "no-browser")
        tmp_cfg.katana_bin = str(tmp_path / "no-katana")

        now = utc_now_iso()
        scope = {"include": [base_url], "exclude": []}
        store.upsert_program(
            Program(
                program_id="prg_s0pd",
                handle="s0pd",
                platform="oss",
                scope_json=json.dumps(scope),
                approved_scope_hash=compute_scope_hash(scope),
                approved_by="operator",
                updated_at=now,
                max_rps=10.0,
                anti_ai_status="allowed",
            )
        )
        shared = tmp_cfg.work_dir / "tgt_s0pd" / "shared"
        shared.mkdir(parents=True, exist_ok=True)
        store.upsert_target(
            Target(
                target_id="tgt_s0pd",
                program_id="prg_s0pd",
                surface_type="web",
                campaign_mode="bounty_ev",
                source_path=base_url,
                shared_folder=str(shared),
                status="scouting",
                updated_at=now,
            )
        )
        res = web_stage0.collect_live_stage0(store, tmp_cfg, "tgt_s0pd", allow_local_fixture_scope=True, enable_network=True)
        assert res["ok"] is True

        idx = json.loads((shared / "evidence-index.json").read_text(encoding="utf-8"))
        assert any("rc=2" in u and "dial timeout" in u for u in idx["unknowns"]), idx["unknowns"]
        assert idx["parser_diff_hits"], "Stage 0 deterministic parser-diff should catch bracket coercion bypass"
        assert idx["parser_diff_hits"][0]["classification"] == "status_bypass"
        assert "invite_code" in str(idx["parser_diff_hits"][0]["variant"])

        dossier = (shared / "surface-dossier.md").read_text(encoding="utf-8")
        turn1 = (shared / "surface-dossier.turn1.md").read_text(encoding="utf-8")
        assert "Stage-0 Parser-Diff Hits" in dossier and "status_bypass" in dossier
        assert dossier == turn1
    finally:
        srv.shutdown()
        srv.server_close()


def test_race_form_content_type_and_all_415_error_and_proxy_redacted_session_isolation(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    run_id = "run_race_t80"
    seed_run(store, run_id=run_id, target_id=tid, role="web_deep")

    # 1. _resolve_single_spec infers form-urlencoded when Content-Type omitted
    gw_spec = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    spec_form, spec_err = web_race._resolve_single_spec(
        gw_spec,
        tid,
        {"url": "https://api.example.com/redeem", "method": "POST", "body": "code=BONUS&qty=1"},
        default_actor="user_a",
    )
    assert spec_err is None and spec_form is not None
    assert spec_form.extra_headers.get("Content-Type") == "application/x-www-form-urlencoded"

    # 2. All-415 burst sets ok=False with race_invalid_media_type
    class _Handler415(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or "0")
            if ln:
                _ = self.rfile.read(ln)
            body = b'{"error":"unsupported_media_type"}'
            self.send_response(415)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class _TCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _Handler415)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        scope = {"include": [f"http://127.0.0.1:{port}"], "exclude": []}
        store.upsert_program(
            Program(
                program_id="prg_r415",
                handle="r415",
                platform="oss",
                scope_json=json.dumps(scope),
                approved_scope_hash=compute_scope_hash(scope),
                approved_by="operator",
                updated_at=utc_now_iso(),
                max_rps=10.0,
                anti_ai_status="allowed",
            )
        )
        shared = tmp_cfg.work_dir / "tgt_r415" / "shared"
        shared.mkdir(parents=True, exist_ok=True)
        store.upsert_target(
            Target(
                target_id="tgt_r415",
                program_id="prg_r415",
                surface_type="web",
                campaign_mode="bounty_ev",
                source_path=f"http://127.0.0.1:{port}",
                status="scouting",
                shared_folder=str(shared),
                updated_at=utc_now_iso(),
            )
        )
        seed_run(store, run_id="run_r415", target_id="tgt_r415", role="web_deep")
        gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
        res = asyncio.run(
            web_race.execute_race_burst(
                gw,
                dict(store.get_run("run_r415")),
                {"url": f"http://127.0.0.1:{port}/credit", "method": "POST", "body": '{"x":1}', "count": 4, "sync_mode": "gather"},
            )
        )
        assert res["ok"] is False
        assert "race_invalid_media_type" in str(res.get("error") or "")
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. _auto_register_inferred_actor rejects [REDACTED] placeholders; dossier rolls up auth_* when named sessions exist
    prx = web_proxy.WebScopeProxy(store, tmp_cfg, tid, port=0, allow_local_fixture_scope=True)
    prx._auto_register_inferred_actor("auth_11223344", {"Authorization": "Bearer [REDACTED]", "Cookie": "sid=[REDACTED]"})
    assert store.get_session(tid, "auth_11223344") is None

    store.save_session(tid, "user_a", cookies={"sid": "alice"}, headers={})
    store.save_session(tid, "auth_dead0001", cookies={"sid": "t1"}, headers={})
    store.save_session(tid, "auth_dead0002", cookies={"sid": "t2"}, headers={})
    dossier_p = web_driver.compile_surface_dossier(store, tid, tmp_cfg.work_dir / tid / "shared")
    dtext = dossier_p.read_text(encoding="utf-8")
    assert "`user_a`" in dtext
    assert "2 ephemeral `auth_*` session(s)" in dtext
    assert "`auth_dead0001`" not in dtext


def test_coverage_watchdog_oracle_and_pipeline_verdict_guards(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    tok_h = seed_run(store, run_id="run_cov_t80", target_id=tid, role="web_deep")
    tok_fg = seed_run(store, run_id="run_fg_t80", target_id=tid, role="final_gate")
    now_iso = utc_now_iso()

    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={})
    store.save_session(tid, "user_b", cookies={"s": "b"}, headers={})
    store.merge_twin_sidecar("prg_gw", "routes", ["/api/v1/user", "/api/v1/users", "/static/bundle.js"])

    _seed_flow(store, tmp_cfg, tid, "flow_js_ign", url="https://api.example.com/static/bundle.js", actor="user_a")
    _seed_flow(
        store,
        tmp_cfg,
        tid,
        "flow_usr_a",
        url="https://api.example.com/api/v1/user",
        actor="user_a",
        entities_json=json.dumps({"delta": {"new_links": ["/api/v2/export/pack"]}}),
    )
    _seed_flow(
        store,
        tmp_cfg,
        tid,
        "flow_cookie_only",
        url="https://api.example.com/login",
        actor="unauth",
        entities_json=json.dumps({"signals": ["COOKIE_MISSING_FLAGS:httponly,secure"]}),
    )
    _seed_flow(
        store,
        tmp_cfg,
        tid,
        "flow_canary_real",
        url="https://api.example.com/api/v1/user",
        actor="user_b",
        entities_json=json.dumps({"signals": ["CANARY_LEAK:user_a:CAN_XYZ"]}),
    )

    # Gate fact on /api/v1/user must NOT falsely cover /api/v1/users!
    store.insert_fact(
        Fact(
            fact_id="fact_gate_user",
            program_id="prg_gw",
            target_id=tid,
            fact_kind="gate",
            summary="GET /api/v1/user gated for user_b",
            created_at=now_iso,
            run_id="run_cov_t80",
        )
    )
    inv = web_cov.inventory_web_surface(store, tid)
    assert "/static/bundle.js" not in inv["probed_route_groups"]
    assert "/api/v1/users" in inv["untouched_route_groups"]
    assert "/api/v2/export/pack" in inv["untouched_route_groups"]
    assert ":slug" in PATH_PLACEHOLDERS

    alerts = web_ops.find_unreviewed_proxy_alerts(store, tid)
    alert_ids = [a["flow_id"] for a in alerts]
    assert "flow_cookie_only" not in alert_ids
    assert "flow_canary_real" in alert_ids

    # Watchdog mass_creation_spray fires after >=35 creation/conflict POSTs in 4m
    t_base = 1_800_000_000.0
    _prog_m = store.get_program("prg_gw")
    tid_mc = "tgt_mc_t80"
    store.upsert_target(
        Target(
            target_id=tid_mc,
            program_id="prg_gw",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="https://api.example.com",
            status="scouting",
            shared_folder=str(tmp_cfg.work_dir / tid_mc / "shared"),
            updated_at=web_watchdog._iso_from_ts(t_base),
        )
    )
    seed_run(store, run_id="run_mc_t80", target_id=tid_mc, role="web_deep")
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (web_watchdog._iso_from_ts(t_base), "run_mc_t80"))
    store.conn.commit()
    for i in range(36):
        store.insert_observation(
            Observation(
                flow_id=f"flow_mc_{i}",
                ts=web_watchdog._iso_from_ts(t_base + 10 + i),
                target_id=tid_mc,
                actor_profile="unauth",
                host="api.example.com",
                method="POST",
                path_shape="/api/v1/accounts",
                status=201 if i < 28 else 409,
                body_hash=f"hmc{i}".ljust(64, "0"),
                body_len=24,
                flow_file_ref=str(tmp_cfg.flows_dir / f"flow_mc_{i}.json.gz"),
                scope_status="in_scope",
                run_id="run_mc_t80",
            )
        )
    w_res = web_watchdog.evaluate_web_hunter_steer(store, tmp_cfg, dict(store.get_run("run_mc_t80")), now=t_base + 60, state={})
    assert w_res is not None and w_res[0] == "mass_creation_spray"

    # GatewayHandler runtime checks: transport elapsed_ms, oracle actor swap, verdict hold guidance, cited_extra_flows, report sync, duplicate flow guard
    calls_seen: list[tuple[str, str]] = []

    def _mock_transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        calls_seen.append((str(headers.get("Cookie") or ""), url))
        if "timeout" in url:
            raise TimeoutError("timed out")
        return {"status": 403, "headers": {"content-type": "application/json"}, "body": '{"error":"denied"}'}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=_mock_transport, allow_local_fixture_scope=True)
    # Seed flow from user_a (200) and claim cross-org role isolation in ruled_out fact -> oracle swaps to user_b (not unauth!)
    (tmp_cfg.var_dir / "proxies").mkdir(parents=True, exist_ok=True)
    web_proxy.proxy_state_path(tmp_cfg, tid).write_text(json.dumps({"proxy_url": "http://127.0.0.1:9"}), encoding="utf-8")
    res_to = gw._execute_paced_http(dict(store.get_run("run_cov_t80")), tid, "user_a", "GET", "https://api.example.com/timeout")
    assert res_to["ok"] is False and isinstance(res_to.get("elapsed_ms"), int)

    from hackbot.surfaces.web import oracle as web_oracle

    oracle_specs_seen: list[dict[str, Any]] = []

    def _spy_oracle_replay(self_o: Any, target_id: str, spec: dict[str, Any], **kw: Any) -> dict[str, Any]:
        oracle_specs_seen.append(dict(spec))
        return {"ok": True, "refuted": False, "replay_actor": spec.get("actor"), "replay_flow_id": "flow_orc_1"}

    monkeypatch.setattr(web_oracle.OracleVerifier, "replay", _spy_oracle_replay)

    res_fact = gw.handle_rpc(
        {
            "token": tok_h,
            "op": "fact",
            "action": "add",
            "fact_kind": "ruled_out",
            "summary": "Cross-org access to /api/v1/user is restricted to the user_a tenant role",
            "proof_flow_id": "flow_usr_a",
        }
    )
    assert res_fact["ok"] is True
    assert oracle_specs_seen and oracle_specs_seen[0].get("actor") == "user_b"
    assert res_fact.get("oracle_check", {}).get("replay_actor") == "user_b"

    # Duplicate exact-subset candidate guard & cited_extra_flows + verdict: hold guidance + disk report sync
    _seed_flow(
        store,
        tmp_cfg,
        tid,
        "flow_ctrl_403",
        url="https://api.example.com/api/v1/user",
        actor="unauth",
        status=403,
        resp_body='{"error":"forbidden"}',
    )
    notes_h = tmp_cfg.work_dir / tid / "notes" / "web_deep"
    notes_h.mkdir(parents=True, exist_ok=True)
    draft_md = (
        "# Title\n\n## 2. Severity, CVSS 3.1 & CWE\n**Severity:** medium (4.3)\nCVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N\n\n"
        f"Referenced helper flow: flow_cookie_only\n"
    )
    rep_h = notes_h / "report-extra.md"
    rep_h.write_text(draft_md, encoding="utf-8")
    c_add = gw.handle_rpc(
        {
            "token": tok_h,
            "op": "candidate",
            "action": "add",
            "title": "Tenant export flow issue",
            "at": ["GET /api/v1/user"],
            "story": "Proved via flow_canary_real control flow_ctrl_403 and context flow_cookie_only",
        }
    )
    assert c_add["ok"] is True
    cid = int(c_add["cand_id"])
    vh = gw.handle_rpc(
        {
            "token": tok_h,
            "op": "verdict",
            "cand_id": cid,
            "verdict": "proved",
            "proof_flows": ["flow_canary_real"],
            "control_flows": ["flow_ctrl_403"],
            "severity": "medium",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            "cwe": "CWE-639",
            "reason": "Proved",
            "report": str(rep_h),
        }
    )
    assert vh["ok"] is True, vh

    # final_gate: verdict='hold' error points to --file hold; cited_extra_flows packed; final report synced to disk
    store.set_current_cand("run_fg_t80", cid)
    web_pipe.prepare_final_gate_candidate(store, tmp_cfg, tid, store.get_candidate(cid), store.get_run("run_fg_t80"))
    fg_notes = tmp_cfg.work_dir / tid / "notes" / "final_gate" / "run_fg_t80"
    pack = json.loads((fg_notes / f"evidence-{cid}.json").read_text(encoding="utf-8"))
    assert any(f.get("flow_id") == "flow_cookie_only" for f in (pack.get("cited_extra_flows") or []))

    # final_gate obs get allows cited_extra_flows
    obs_res = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "get", "flow_ids": ["flow_cookie_only"]})
    assert obs_res["ok"] is True

    gw.handle_rpc({"token": tok_fg, "op": "prior", "cand_id": cid, "stance": "real", "severity": "medium", "view": "Verified"})
    bad_hold = gw.handle_rpc(
        {
            "token": tok_fg,
            "op": "verdict",
            "cand_id": cid,
            "verdict": "hold",
            "reason": "Need review",
        }
    )
    assert bad_hold["ok"] is False and "--file hold" in bad_hold["error"]

    fg_rep = fg_notes / f"report-{cid}.md"
    # Strip CVSS vector from report-<N>.md on disk so _sync_report_cvss_metadata appends `## Final Gate Scoring`, then confirm disk sync!
    fg_rep.write_text("# Report without vector block\n\nBody\n", encoding="utf-8")
    ok_fg = gw.handle_rpc(
        {
            "token": tok_fg,
            "op": "verdict",
            "cand_id": cid,
            "verdict": "proved",
            "proof_flows": ["flow_canary_real"],
            "control_flows": ["flow_ctrl_403"],
            "severity": "medium",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-639",
            "reason": "Confirmed",
            "report": str(fg_rep),
            "file": "approve",
        }
    )
    assert ok_fg["ok"] is True, ok_fg
    assert "## Final Gate Scoring" in fg_rep.read_text(encoding="utf-8")

    # Re-filing exact subset of finalized unproved candidate flows fails; adding a new flow succeeds!
    _seed_flow(store, tmp_cfg, tid, "flow_unp_proof001", url="https://api.example.com/api/v1/review", actor="user_b")
    _seed_flow(store, tmp_cfg, tid, "flow_unp_ctrl0001", url="https://api.example.com/api/v1/review", actor="unauth", status=403)
    _seed_flow(store, tmp_cfg, tid, "flow_unp_new00001", url="https://api.example.com/api/v1/review", actor="user_a", status=200)
    c2_add = gw.handle_rpc(
        {
            "token": tok_h,
            "op": "candidate",
            "action": "add",
            "title": "Review seam candidate",
            "at": ["POST /api/v1/review"],
            "story": "Observed flow_unp_proof001 vs control flow_unp_ctrl0001",
        }
    )
    assert c2_add["ok"] is True
    cid2 = int(c2_add["cand_id"])
    assert gw.handle_rpc({"token": tok_h, "op": "verdict", "cand_id": cid2, "verdict": "proved", "proof_flows": ["flow_unp_proof001"], "control_flows": ["flow_unp_ctrl0001"], "severity": "medium", "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "cwe": "CWE-639", "reason": "Ok"})["ok"] is True
    tok_fg2 = seed_run(store, run_id="run_fg_t80_2b", target_id=tid, role="final_gate")
    store.set_current_cand("run_fg_t80_2b", cid2)
    gw.handle_rpc({"token": tok_fg2, "op": "prior", "cand_id": cid2, "stance": "unsure", "severity": "medium", "view": "Missing write"})
    assert gw.handle_rpc({"token": tok_fg2, "op": "verdict", "cand_id": cid2, "verdict": "unproved", "reason": "Missing write flow"})["ok"] is True

    dup_refuse = gw.handle_rpc(
        {
            "token": tok_h,
            "op": "candidate",
            "action": "add",
            "title": "Duplicate re-file",
            "at": ["POST /api/v1/review"],
            "story": "Repeats flow_unp_proof001 and flow_unp_ctrl0001 only",
        }
    )
    assert dup_refuse["ok"] is False and "repeats flow set" in dup_refuse["error"]

    new_ok = gw.handle_rpc(
        {
            "token": tok_h,
            "op": "candidate",
            "action": "add",
            "title": "Updated with new write proof",
            "at": ["POST /api/v1/review"],
            "story": "Adds new state readback flow_unp_new00001 alongside flow_unp_proof001",
        }
    )
    assert new_ok["ok"] is True, new_ok


def test_parser_diff_sweep_catches_all_vectors_and_ignores_volatile_noise(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    volatile_counter = 0

    class _DiffServer(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            pu = urlparse(self.path)
            qs = parse_qs(pu.query, keep_blank_values=True)
            if pu.path == "/api/items":
                tags = qs.get("tag") or []
                if len(tags) > 1:
                    body = json.dumps({"items": ["private_b", "public_a"]}).encode("utf-8")
                else:
                    body = json.dumps({"items": ["public_a"]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            nonlocal volatile_counter
            ln = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(ln).decode("utf-8", errors="replace")
            ct = (self.headers.get("Content-Type") or "").lower()

            if self.path == "/api/invite":
                # Scalar code returns 404; form bracket code[]= returns 200 status_bypass
                qs = parse_qs(raw, keep_blank_values=True) if "form-urlencoded" in ct else {}
                if "code[]" in qs:
                    self._send_json(200, {"ok": True, "bypass": "qs_array"})
                else:
                    self._send_json(404, {"error": "unknown_code"})
                return

            if self.path == "/api/profile":
                # JSON API that quietly also accepts form-urlencoded -> CSRF surface
                self._send_json(200, {"updated": True})
                return

            if self.path == "/api/noisy":
                volatile_counter += 1
                self._send_json(200, {"ok": True, "request_id": f"req_{volatile_counter}"})
                return

            if self.path == "/api/strict":
                self._send_json(422, {"error": "strict_validation_failed"})
                return

            self._send_json(404, {"error": "not_found"})

        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _DiffServer)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        scope = {"include": [base_url], "exclude": []}
        store.upsert_program(
            Program(
                program_id="prg_pd",
                handle="pd",
                platform="oss",
                scope_json=json.dumps(scope),
                approved_scope_hash=compute_scope_hash(scope),
                approved_by="operator",
                updated_at=utc_now_iso(),
                max_rps=10.0,
                anti_ai_status="allowed",
            )
        )
        shared = tmp_cfg.work_dir / "tgt_pd" / "shared"
        shared.mkdir(parents=True, exist_ok=True)
        store.upsert_target(
            Target(
                target_id="tgt_pd",
                program_id="prg_pd",
                surface_type="web",
                campaign_mode="bounty_ev",
                source_path=base_url,
                shared_folder=str(shared),
                status="scouting",
                updated_at=utc_now_iso(),
            )
        )
        tok = seed_run(store, run_id="run_pd", target_id="tgt_pd", role="web_deep")
        gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
        cl = type("_Dummy", (), {})()
        # Use CLI dispatch via real GatewayHandler socketless? Call _op_sweep directly + verify CLI parser args cleanly:
        args = build_parser().parse_args(
            ["sweep", f"{base_url}/api/invite", "--mode", "parser-diff", "-X", "POST", "--body", '{"code":"bad"}', "-H", "X-Custom: 1"]
        )
        assert args.mode == "parser-diff" and args.body == '{"code":"bad"}'

        run = dict(store.get_run("run_pd"))
        r_inv = gw._op_sweep(run, {"mode": "parser-diff", "url": f"{base_url}/api/invite", "method": "POST", "body": '{"code":"bad"}'})
        assert r_inv["ok"] is True
        assert any(d["classification"] == "status_bypass" and d["param"] == "code" for d in r_inv["differentials"])

        r_prof = gw._op_sweep(run, {"mode": "parser-diff", "url": f"{base_url}/api/profile", "method": "POST", "body": '{"bio":"hi"}'})
        assert any(d["classification"] == "ct_switch_csrf_surface" for d in r_prof["differentials"])

        r_hpp = gw._op_sweep(run, {"mode": "parser-diff", "url": f"{base_url}/api/items?tag=pub", "method": "GET"})
        assert any(d["classification"] == "semantic_body_diff" and d["kind"] == "hpp" for d in r_hpp["differentials"])

        r_noisy = gw._op_sweep(run, {"mode": "parser-diff", "url": f"{base_url}/api/noisy", "method": "POST", "body": '{"bio":"hi"}'})
        assert [d for d in r_noisy["differentials"] if d["classification"] == "semantic_body_diff"] == []

        r_strict = gw._op_sweep(run, {"mode": "parser-diff", "url": f"{base_url}/api/strict", "method": "POST", "body": '{"bio":"hi"}'})
        assert r_strict["differentials"] == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_var08_relay_five_handoff_upgrades_and_zero_fact_leak(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    shared = tmp_cfg.work_dir / tid / "shared"
    driver_for("web").prepare(tmp_cfg, store, tid)
    run_w1 = "run_w1_relay80"
    seed_run(store, run_id=run_w1, target_id=tid, role="web_deep")
    seed_run(store, run_id="run_fg_relay80", target_id=tid, role="final_gate")
    store.conn.execute("UPDATE runs SET wave=1 WHERE target_id=?", (tid,))
    store.conn.commit()

    # 1. Poison Wave-1 ruled_out fact (MUST NOT leak into relay-handoff-w2.md!)
    store.insert_fact(
        Fact(
            fact_id="f_ro_poison",
            program_id="prg_gw",
            target_id=tid,
            fact_kind="ruled_out",
            summary="POISON_RULED_OUT_NEVER_APPEAR",
            created_at=utc_now_iso(),
            run_id=run_w1,
            wave=1,
        )
    )
    # 2. Discovered unprobed HTML form & unprobed sidecar route & delta.new_links flow
    (shared / "site-repo" / "api").mkdir(parents=True, exist_ok=True)
    (shared / "site-repo" / "api" / "forms.json").write_text(
        json.dumps({"forms": [{"action": "https://api.example.com/api/v2/export", "action_path": "/api/v2/export", "method": "POST", "fields": [{"name": "fmt"}]}]}),
        encoding="utf-8",
    )
    store.merge_twin_sidecar("prg_gw", "routes", ["/api/v2/admin/audit"])
    _seed_flow(
        store,
        tmp_cfg,
        tid,
        "flow_w1_sig",
        url="https://api.example.com/api/v1/items",
        entities_json=json.dumps({"signals": ["CANARY_LEAK:user_a:CAN123"], "delta": {"new_links": ["/api/v2/hidden-seam"]}}),
        run_id=run_w1,
    )
    # 3. Held candidate with actionable final_gate missing evidence note
    cid_held = store.add_candidate(
        target_id=tid,
        reporter=store.get_run(run_w1),
        title="Held CSRF candidate",
        locations=["POST /api/v1/review"],
        shipped_version="live",
        attacker_story="Story",
    )
    store.set_candidate_status(cid_held, "held")
    store.add_verdict(
        cand_id=cid_held,
        run=store.get_run("run_fg_relay80"),
        verdict="proved",
        reason="Missing post-escalation state readback flow_id",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_w1_sig"], "control_flows": []}),
    )
    # 4. Verified OOB hit
    store.add_oob_probe(probe_id="oob_p1", target_id=tid, run_id=run_w1, label="ssrf-hook", canary_host="p1.oast.test")
    store.add_oob_hit(hit_id="oob_h1", probe_id="oob_p1", target_id=tid, protocol="http", remote_ip="192.0.2.10", raw_request="GET / HTTP/1.1")

    # Preserve Turn-1 snapshot untouched while refreshing live surface-dossier.md & evidence-index.json
    (shared / "surface-dossier.turn1.md").write_text("# TURN1 FROZEN SNAPSHOT\n", encoding="utf-8")

    handoff_p = web_relay._prepare_next_wave_handoff(
        store,
        tmp_cfg,
        tid,
        shared,
        prev_wave=1,
        next_wave=2,
        remaining_m=45.0,
        budget_m=90.0,
    )
    text = handoff_p.read_text(encoding="utf-8")
    assert "POISON_RULED_OUT_NEVER_APPEAR" not in text
    assert "/api/v2/export" in text
    assert "/api/v2/hidden-seam" in text
    assert "/api/v2/admin/audit" in text
    assert "CANARY_LEAK:user_a:CAN123" in text
    assert "Missing post-escalation state readback flow_id" in text
    assert "oob_h1" in text and "ssrf-hook" in text

    idx = json.loads((shared / "evidence-index.json").read_text(encoding="utf-8"))
    assert idx["wave_refreshed"] == 2
    assert "/api/v1/items" in idx["routes"]
    assert "TURN1 FROZEN SNAPSHOT" in (shared / "surface-dossier.turn1.md").read_text(encoding="utf-8")
    assert "/api/v2/export" in (shared / "surface-dossier.md").read_text(encoding="utf-8")


def test_gateway_sd_notify_on_start_and_stop(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket as pysock
    from hackbot.gateway.server import GatewayServer

    notify_sock_path = tmp_path / "sd-notify.sock"
    srv_sock_path = tmp_path / "gw.sock"
    rx = pysock.socket(pysock.AF_UNIX, pysock.SOCK_DGRAM)
    rx.settimeout(2.0)
    rx.bind(str(notify_sock_path))
    monkeypatch.setenv("NOTIFY_SOCKET", str(notify_sock_path))

    gw_handler = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    gw_server = GatewayServer(gw_handler, socket_path=srv_sock_path)

    async def _exercise() -> tuple[str, bool, str]:
        await gw_server.start()
        ready_msg = rx.recv(256).decode("utf-8")
        sock_ready_when_notified = srv_sock_path.exists()
        await gw_server.stop()
        stop_msg = rx.recv(256).decode("utf-8")
        return ready_msg, sock_ready_when_notified, stop_msg

    try:
        ready_msg, sock_existed, stop_msg = asyncio.run(_exercise())
    finally:
        rx.close()

    assert ready_msg == "READY=1"
    assert sock_existed is True
    assert stop_msg == "STOPPING=1"


def test_turn81_no_vpn_rps_defaults_burst_static_bucket_and_aimd(
    tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hackbot.cli import build_parser
    from hackbot.core.models import Program
    from hackbot.gateway.server import RateAndWafGuard, is_static_asset_request

    monkeypatch.delenv("HACKBOT_VPN_MODE", raising=False)
    cfg = HackbotConfig(data_dir=tmp_cfg.data_dir, var_dir=tmp_cfg.var_dir, work_dir=tmp_cfg.work_dir)

    # 1. Defaults: 2.0 RPS host / 5.0 global / 8.0 static asset ceiling; CLI & Program default 2.0
    assert cfg.max_rps_per_host == pytest.approx(2.0)
    assert cfg.max_rps_global == pytest.approx(5.0)
    assert cfg.max_rps_static_per_host == pytest.approx(8.0)
    assert cfg.effective_host_rps(2.0) == pytest.approx(2.0)
    assert cfg.effective_host_rps(5.0) == pytest.approx(2.0)  # clamped without VPN
    assert cfg.effective_global_rps() == pytest.approx(5.0)
    parsed = build_parser().parse_args(["hq", "add-web", "--handle", "demo", "--url", "https://demo.test"])
    assert parsed.max_rps == pytest.approx(2.0)
    prog = Program("p", "yeswehack", "demo", "{}", "h", "op", "2026-01-01T00:00:00Z")
    assert prog.max_rps == pytest.approx(2.0)

    # 2. Proportional burst scaling: 2.0 RPS -> burst 5; strict 0.5 RPS -> burst 1
    t_now = [1000.0]
    guard = RateAndWafGuard(cfg, clock=lambda: t_now[0])
    for i in range(5):
        ok, reason, _ = guard.check_and_consume("api.example.com", 2.0, path_shape=f"/api/r{i}")
        assert ok is True and reason == "ok"
    ok6, reason6, _ = guard.check_and_consume("api.example.com", 2.0, path_shape="/api/r6")
    assert ok6 is False and reason6 == "host_rate_limit"

    strict_guard = RateAndWafGuard(cfg, clock=lambda: t_now[0])
    ok_s1, _, _ = strict_guard.check_and_consume("strict.example.com", 0.5, path_shape="/api/a")
    ok_s2, reason_s2, _ = strict_guard.check_and_consume("strict.example.com", 0.5, path_shape="/api/b")
    assert ok_s1 is True
    assert ok_s2 is False and reason_s2 == "host_rate_limit"

    # 3. Static asset bucket isolation: 20 GET .js/.css pass immediately without draining active bucket,
    #    POST .js is NOT static, and waf_frozen/endpoint_rate_limited still block static fail-closed.
    assert is_static_asset_request("GET", "/_next/static/chunks/app.js?v=1") is True
    assert is_static_asset_request("HEAD", "/assets/main.css") is True
    assert is_static_asset_request("POST", "/assets/main.js") is False
    assert is_static_asset_request("GET", "/api/v1/users") is False

    s_guard = RateAndWafGuard(cfg, clock=lambda: t_now[0])
    for i in range(20):
        ok, reason, _ = s_guard.check_and_consume(
            "spa.example.com", 2.0, path_shape=f"/chunks/c{i}.js", is_static_asset=True
        )
        assert ok is True and reason == "ok"
    ok21, reason21, _ = s_guard.check_and_consume(
        "spa.example.com", 2.0, path_shape="/chunks/c21.js", is_static_asset=True
    )
    assert ok21 is False and reason21 == "host_rate_limit"
    # Active bucket is still untouched (all 5 burst tokens available)
    for i in range(5):
        ok_act, _, _ = s_guard.check_and_consume("spa.example.com", 2.0, path_shape=f"/api/x{i}")
        assert ok_act is True

    # WAF freeze blocks static assets fail-closed
    s_guard.trigger_waf_freeze("spa.example.com")
    ok_wf, reason_wf, _ = s_guard.check_and_consume(
        "spa.example.com", 2.0, path_shape="/chunks/app.js", is_static_asset=True
    )
    assert ok_wf is False and reason_wf == "waf_frozen"

    # 4. AIMD 429 step-down, gradual clean recovery, and 4-path escalation to 900s freeze
    a_guard = RateAndWafGuard(cfg, clock=lambda: t_now[0])
    out1, _ = a_guard.trigger_endpoint_429("app.example.com", "/login")
    assert out1 == "endpoint_429"
    assert a_guard.aimd_multiplier("app.example.com") == pytest.approx(0.5)
    assert a_guard.effective_host_rps("app.example.com", 2.0) == pytest.approx(1.0)

    out2, _ = a_guard.trigger_endpoint_429("app.example.com", "/otp")
    assert out2 == "endpoint_429"  # 2 endpoints must NOT trigger 15-min host freeze
    assert a_guard.aimd_multiplier("app.example.com") == pytest.approx(0.25)
    assert a_guard.effective_host_rps("app.example.com", 2.0) == pytest.approx(0.5)
    assert a_guard.frozen_remaining("app.example.com") == 0.0

    # Endpoint cooldown blocks /login but allows unrelated /profile at reduced AIMD rate
    ok_ep, reason_ep, _ = a_guard.check_and_consume("app.example.com", 2.0, path_shape="/login")
    assert ok_ep is False and reason_ep == "endpoint_rate_limited"
    ok_other, reason_other, _ = a_guard.check_and_consume("app.example.com", 2.0, path_shape="/profile")
    assert ok_other is True and reason_other == "ok"

    # Clean responses before 60s do not recover; after 60s step up by +0.1
    t_now[0] += 30.0
    assert a_guard.record_clean_response("app.example.com") == pytest.approx(0.25)
    t_now[0] += 35.0
    assert a_guard.record_clean_response("app.example.com") == pytest.approx(0.35)

    # Fresh 4-distinct-path burst within 60s escalates to full-host waf_freeze
    e_guard = RateAndWafGuard(cfg, clock=lambda: t_now[0])
    assert e_guard.trigger_endpoint_429("burst.example.com", "/p1")[0] == "endpoint_429"
    assert e_guard.trigger_endpoint_429("burst.example.com", "/p2")[0] == "endpoint_429"
    assert e_guard.trigger_endpoint_429("burst.example.com", "/p3")[0] == "endpoint_429"
    assert e_guard.trigger_endpoint_429("burst.example.com", "/p4")[0] == "waf_freeze"
    assert e_guard.frozen_remaining("burst.example.com") > 0.0
    e_guard.unfreeze("burst.example.com")
    assert e_guard.aimd_multiplier("burst.example.com") == pytest.approx(1.0)


def test_turn82_oracle_readonly_guard_collection_refutation_parser_415_cache_dynamic_and_watchdog_budget(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hackbot.core.util import sha256_text
    from hackbot.runtime import hq
    from hackbot.surfaces.web import oracle as web_oracle

    # 1. P0: Automatic ruled_out oracle_replay MUST skip mutating methods (DELETE/POST/PUT/PATCH) and self-lockout paths
    tid = hq.add_web_target(store, tmp_cfg, handle="t82-app", urls=["https://app.example.com/"])["target"]
    store.save_session(tid, "user_a", cookies={"sid": "a"}, headers={}, status="valid")
    store.save_session(tid, "user_b", cookies={"sid": "b"}, headers={}, status="valid")

    def _seed_local_flow(flow_id: str, method: str, url: str, path_shape: str, actor: str, status: int, body: str) -> None:
        fpath = tmp_path / f"{flow_id}.json.gz"
        with gzip.open(fpath, "wt", encoding="utf-8") as gz:
            json.dump(
                {
                    "flow_id": flow_id,
                    "method": method,
                    "url": url,
                    "actor": actor,
                    "request_headers": {"Cookie": "sid=b"},
                    "request_body": "",
                    "status": status,
                    "response_headers": {"Content-Type": "application/json"},
                    "response_body": body,
                },
                gz,
            )
        store.insert_observation(
            Observation(
                flow_id=flow_id,
                target_id=tid,
                ts="2026-12-12T10:00:00Z",
                actor_profile=actor,
                method=method,
                host="app.example.com",
                path_shape=path_shape,
                status=status,
                content_type="application/json",
                body_len=len(body),
                body_hash=sha256_text(body),
                scope_status="in_scope",
                flow_file_ref=str(fpath),
            )
        )

    _seed_local_flow("flow_del_sess", "DELETE", "https://app.example.com/api/v1/sessions/current", "/api/v1/sessions/current", "user_b", 204, "")
    _seed_local_flow("flow_get_logout", "GET", "https://app.example.com/logout", "/logout", "user_b", 200, '{"ok":true}')

    verifier = web_oracle.OracleVerifier(store, tmp_cfg, allow_local_fixture_scope=True)
    res_del = verifier.replay(tid, {"flow_id": "flow_del_sess", "actor": "user_a"}, closure_check=True)
    assert res_del["ok"] is True and res_del["skipped"] is True and res_del["reason"] == "mutating_method_not_auto_replayed"
    assert res_del["refuted"] is False

    res_logout = verifier.replay(tid, {"flow_id": "flow_get_logout", "actor": "user_a"}, closure_check=True)
    assert res_logout["ok"] is True and res_logout["skipped"] is True and res_logout["reason"] == "self_lockout_path_not_auto_replayed"

    # GatewayHandler._op_fact skips mutating parent flows without invoking OracleVerifier
    pstate = web_proxy.proxy_state_path(tmp_cfg, tid)
    pstate.parent.mkdir(parents=True, exist_ok=True)
    pstate.write_text('{"proxy_url":"http://127.0.0.1:9"}', encoding="utf-8")
    tok = seed_run(store, run_id="run_t82_del", target_id=tid, role="web_deep")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    called_oracle: list[int] = []
    monkeypatch.setattr(web_oracle.OracleVerifier, "replay", lambda *a, **k: called_oracle.append(1) or {"ok": True})
    fres = gw.handle_rpc(
        {
            "token": tok,
            "op": "fact",
            "action": "add",
            "fact_kind": "ruled_out",
            "summary": "Cross-user session revocation ruled out on DELETE /api/v1/sessions/current",
            "proof_flow_id": "flow_del_sess",
        }
    )
    assert fres["ok"] is True
    assert fres["oracle_check"]["skipped"] is True
    assert fres["oracle_check"]["reason"] == "mutating_method_not_auto_replayed"
    assert called_oracle == []

    # 2. P2: _url_targets_specific_object distinguishes self-scoped collections vs specific object IDs
    assert web_oracle._url_targets_specific_object("https://app.example.com/api/v1/certificates", "/api/v1/certificates") is False
    assert web_oracle._url_targets_specific_object("https://app.example.com/api/v1/me", "/api/v1/me") is False
    assert web_oracle._url_targets_specific_object("https://app.example.com/api/v1/certificates/crt_abc12345", "/api/v1/certificates/:id") is True
    assert web_oracle._url_targets_specific_object("https://app.example.com/api/v1/items?account_id=acct_999", "/api/v1/items") is True

    # 3. P2: parser-diff MUST NOT label 415 form baseline -> 201 JSON retry as status_bypass
    def _json_only_api(actor: str, method: str, url: str, body: Any, headers: dict[str, str] | None = None) -> dict[str, Any]:
        ct = next((str(v).lower() for k, v in (headers or {}).items() if str(k).lower() == "content-type"), "")
        if "application/json" in ct:
            return {"ok": True, "status": 201, "flow_id": "flow_json_201", "headers": {"Content-Type": "application/json"}, "body": '{"id":"acct_1"}'}
        return {"ok": True, "status": 415, "flow_id": "flow_form_415", "headers": {"Content-Type": "application/json"}, "body": '{"error":"unsupported_media_type"}'}

    pdiff = web_sweep.ParameterSweeper(store).parser_diff(
        tid,
        "https://app.example.com/api/v1/accounts",
        _json_only_api,
        method="POST",
        actor="unauth",
        body="email=a@example.com&password=secret",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert pdiff["ok"] is True
    assert not any(f.get("classification") == "status_bypass" for f in pdiff.get("findings") or [])

    # 4. P2: cf-cache-status: DYNAMIC is NOT cacheable, and 4-char substring inside peer_not_enrolled does NOT emit UNKEYED
    sigs_dyn = web_ops.compute_cache_signals(
        actor="unauth",
        method="GET",
        url="https://estate.example.com/configuration",
        req_headers={"X-Estate-Peer": "peer"},
        status=403,
        resp_headers={"CF-Cache-Status": "DYNAMIC", "Content-Type": "application/json"},
        resp_body='{"error":"peer_not_enrolled"}',
    )
    assert sigs_dyn == []

    sigs_short = web_ops.compute_cache_signals(
        actor="unauth",
        method="GET",
        url="https://estate.example.com/configuration",
        req_headers={"X-Estate-Peer": "peer"},
        status=200,
        resp_headers={"CF-Cache-Status": "MISS", "Content-Type": "application/json"},
        resp_body='{"error":"peer_not_enrolled"}',
    )
    assert sigs_short == []

    sigs_real = web_ops.compute_cache_signals(
        actor="unauth",
        method="GET",
        url="https://app.example.com/page",
        req_headers={"X-Forwarded-Host": "evil-canary.invalid"},
        status=200,
        resp_headers={"CF-Cache-Status": "MISS", "Content-Type": "text/html"},
        resp_body='<a href="https://evil-canary.invalid/x">hi</a>',
    )
    assert "UNKEYED_HEADER_REFLECTED:x-forwarded-host" in sigs_real

    # 5. P2: Surface dossier prefers --from-flow / --cookies-stdin over argv --cookies-json
    tid_empty = hq.add_web_target(store, tmp_cfg, handle="t82-empty", urls=["https://empty.example.com/"])["target"]
    shared_dir = Path(str(store.get_target(tid_empty)["shared_folder"]))
    dossier_txt = web_driver.compile_surface_dossier(store, tid_empty, shared_dir).read_text(encoding="utf-8")
    assert "--from-flow" in dossier_txt and "--cookies-stdin" in dossier_txt
    assert "--cookies-json" not in dossier_txt

    # 6. P1/P2: Watchdog scales steer budget for 240-min real-world hunts (fires at steer_count=6, blocked at budget_min=60)
    tid_wd = hq.add_web_target(store, tmp_cfg, handle="t82-wd", urls=["https://wd.example.com/"])["target"]
    seed_run(store, run_id="run_t82_wd", target_id=tid_wd, role="web_deep")
    for i in range(45):
        store.insert_observation(
            Observation(
                flow_id=f"flow_wd403_{i}",
                target_id=tid_wd,
                ts=f"2026-12-12T10:00:{i % 60:02d}Z",
                actor_profile="user_a",
                method="GET",
                host="wd.example.com",
                path_shape="/gated",
                status=403,
                content_type="application/json",
                body_len=18,
                body_hash=sha256_text('{"error":"denied"}'),
                scope_status="in_scope",
                flow_file_ref=str(tmp_path / "dummy.json.gz"),
                run_id="run_t82_wd",
            )
        )
    run_row = dict(store.get_run("run_t82_wd") or {})
    run_row["started_at"] = "2026-12-12T09:50:00Z"
    from hackbot.core.util import parse_iso_ts
    now_ts = parse_iso_ts("2026-12-12T10:01:00Z").timestamp()
    cfg_60 = HackbotConfig(data_dir=tmp_cfg.data_dir, var_dir=tmp_cfg.var_dir, work_dir=tmp_cfg.work_dir, max_hunt_minutes=60)
    res_60 = web_watchdog.evaluate_web_hunter_steer(
        store, cfg_60, run_row, now=now_ts, state={"steer_count": 6, "last_steer_ts": 0.0}
    )
    assert res_60 is None
    cfg_240 = HackbotConfig(data_dir=tmp_cfg.data_dir, var_dir=tmp_cfg.var_dir, work_dir=tmp_cfg.work_dir, max_hunt_minutes=240)
    res_240 = web_watchdog.evaluate_web_hunter_steer(
        store, cfg_240, run_row, now=now_ts, state={"steer_count": 6, "last_steer_ts": 0.0}
    )
    assert res_240 is not None and res_240[0] in ("static_gate_fixation", "blind_403_spray")


def test_turn83_hide_midrun_clock_and_reveal_only_at_final_15m(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    from datetime import datetime, timedelta, timezone
    from hackbot.core.util import parse_iso_ts, sha256_text
    from hackbot.runtime import hq

    tid = hq.add_web_target(store, tmp_cfg, handle="t83-clock", urls=["https://clock.example.com/"])["target"]
    store.save_session(tid, "user_a", cookies={"sid": "a"}, headers={}, status="valid")
    seed_run(store, run_id="run_t83", target_id=tid, role="web_deep")
    store.merge_twin_sidecar(str(store.get_target(tid)["program_id"]), "routes", ["/api/v1/a", "/api/v1/b", "/api/v1/c"])

    for i in range(45):
        store.insert_observation(
            Observation(
                flow_id=f"flow_t83_{i}",
                target_id=tid,
                ts=f"2026-12-12T10:00:{i % 60:02d}Z",
                actor_profile="user_a",
                method="GET",
                host="clock.example.com",
                path_shape="/gated",
                status=403,
                content_type="application/json",
                body_len=18,
                body_hash=sha256_text('{"error":"denied"}'),
                scope_status="in_scope",
                flow_file_ref=str(tmp_path / "dummy.json.gz"),
                run_id="run_t83",
            )
        )

    # 1. Mid-run watchdog steer (> 15m remaining) MUST hide exact elapsed/budget numbers
    run_row = dict(store.get_run("run_t83") or {})
    run_row["started_at"] = "2026-12-12T09:50:00Z"
    cfg_90 = HackbotConfig(data_dir=tmp_cfg.data_dir, var_dir=tmp_cfg.var_dir, work_dir=tmp_cfg.work_dir, max_hunt_minutes=90)
    now_mid = parse_iso_ts("2026-12-12T10:01:00Z").timestamp()  # 11m elapsed, 79m remaining
    mid_steer = web_watchdog.evaluate_web_hunter_steer(
        store, cfg_90, run_row, now=now_mid, state={"steer_count": 0, "last_steer_ts": 0.0}
    )
    assert mid_steer is not None and mid_steer[0] != "low_budget_checkpoint"
    assert "elapsed=" not in mid_steer[1]
    assert "Hunt budget is not low" in mid_steer[1]

    # 2. Final <= 15m checkpoint reveals exact time EVEN WHEN candidates are already filed (cands_total > 0)
    cand_id = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_t83"),
        title="Already filed bug",
        locations=["/api/v1/a"],
        shipped_version="live",
        attacker_story="Proved cross-tenant read on /api/v1/a.",
    )
    store.conn.execute("UPDATE candidates SET created_at='2026-12-12T10:05:00Z' WHERE cand_id=?", (cand_id,))
    store.conn.commit()
    now_low = parse_iso_ts("2026-12-12T11:10:00Z").timestamp()  # 80m elapsed, 10m remaining
    lb_steer = web_watchdog.evaluate_web_hunter_steer(
        store, cfg_90, run_row, now=now_low, state={"steer_count": 6, "last_steer_ts": now_low - 5.0}
    )
    assert lb_steer is not None and lb_steer[0] == "low_budget_checkpoint"
    assert "Only ~10m remaining of your 90m budget" in lb_steer[1]
    assert "elapsed=80.0m/90m" in lb_steer[1]

    # 3. Coverage stop & compact_brief hide exact clock when remaining > 15m and reveal when <= 15m
    tmp_cfg.max_hunt_minutes = 90
    iso_mid = (datetime.now(timezone.utc) - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id='run_t83'", (iso_mid,))
    store.conn.commit()
    cov_mid = web_cov.evaluate_web_coverage(cfg_90, store, tid, role="web_deep", run_id="run_t83")
    assert cov_mid["block"] is True
    assert "m remaining" not in cov_mid["reason"]
    assert "budget not low" in cov_mid["reason"]

    brief_mid = store.compact_brief(tid)
    assert "BUDGET: active (not low" in brief_mid
    assert "remaining=" not in brief_mid

    # Record 1 new observation so stop #2 is progress-bearing (not zero-progress exit) with ~12m remaining (>10m floor, <=15m reveal)
    store.insert_observation(
        Observation(
            flow_id="flow_t83_prog",
            target_id=tid,
            ts="2026-12-12T10:02:00Z",
            actor_profile="user_a",
            method="GET",
            host="clock.example.com",
            path_shape="/api/v1/a",
            status=200,
            content_type="application/json",
            body_len=11,
            body_hash=sha256_text('{"ok":true}'),
            scope_status="in_scope",
            flow_file_ref=str(tmp_path / "dummy.json.gz"),
            run_id="run_t83",
        )
    )
    iso_low = (datetime.now(timezone.utc) - timedelta(minutes=78)).strftime("%Y-%m-%dT%H:%M:%SZ")
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id='run_t83'", (iso_low,))
    store.conn.commit()
    cov_low = web_cov.evaluate_web_coverage(cfg_90, store, tid, role="web_deep", run_id="run_t83")
    assert cov_low["block"] is True
    assert "m remaining" in cov_low["reason"]

    brief_low = store.compact_brief(tid)
    assert "BUDGET: elapsed=" in brief_low and "remaining=" in brief_low
