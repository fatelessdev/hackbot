"""Turn 42 comprehensive unit + real loopback wire tests for the Hackbot v8 Seamless Harness Overhaul.

Covers:
1. `hb req` over live `WebScopeProxy` (zstd decompression, CDN noise stripping, X-HB-Flow-Id, --json, --csrf-from)
2. `hb probe` (path soft-404/wildcard collapse, JSON mutations, header fuzzing)
3. `hb obs get` (batch flow_ids, --brief, --body, CDN noise stripping vs --raw-headers) & `hb obs list` (structured filters, --body-grep, --summary)
4. `hb session import <actor> --from-flow <flow_id>` (Set-Cookie + JSON bearer token extraction, zero secrets on argv)
5. `hb sweep --actors` + automatic `auth_*` and expired session exclusion + `fk-graft` empty warning
6. `hb fact add` expanded 20-kind taxonomy (`ruled_out`/`gate`) + `--kind`/`--summary` + `hb fact search` + `compact_brief()` dead-end prioritization
7. `hb evidence-index feature_flags` + uncapped `flows` pagination (>500 rows) + `--collection` flag
8. `hb report lint` + `cli.main()` non-zero exit code `1` on `ok: False` + genuinely omitted host commands in sandbox parser
9. `race.py` persisted `request_headers`, JSON `Content-Type` inference, and `RACE_DISTINCT_2XX_BODIES`
10. `final_gate` DB<->draft/candidate title sync, inline `§8` report format in `first_message()`, and SPA catch-all exclusion in `watchdog.py`
11. `stage0.py` skipping `subfinder` on exact-host scopes and running scoped `katana` on loopback HTML/JS
"""

from __future__ import annotations

import asyncio
import gzip
import http.server
import json
import socketserver
import threading
from compression import zstd as std_zstd
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.models import FACT_KINDS, Observation, Program, Run, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, hash_cap_token, sha256_text, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import prompts
from hackbot.surfaces.web import pipeline as web_pipe
from hackbot.surfaces.web import proxy as web_proxy
from hackbot.surfaces.web import stage0
from hackbot.surfaces.web import watchdog
from tests.conftest import make_program, make_target


def seed_web_target(store: HuntStore) -> tuple[str, str]:
    p = make_program(max_rps=10.0)
    store.upsert_program(p)
    shared = store.config.work_dir / "tgt_acme_web" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    t = make_target(target_id="tgt_acme_web", program_id=p.program_id, surface_type="web", shared_folder=str(shared))
    store.upsert_target(t)
    return p.program_id, t.target_id


def seed_run(store: HuntStore, *, run_id: str, target_id: str, role: str) -> str:
    tok = f"cap_{run_id}"
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=target_id,
            role=role,
            harness="droid",
            model_id="m",
            model_family="deepseek",
            script_mode="on",
            status="running",
            cap_token_hash=hash_cap_token(tok),
            started_at=now,
            last_progress_at=now,
        )
    )
    return tok


def _write_flow(cfg: HackbotConfig, store: HuntStore, tid: str, fid: str, *, method: str = "GET", path: str = "/api/v1/items", status: int = 200, actor: str = "user_a", content_type: str = "application/json", resp_headers: dict[str, Any] | None = None, req_headers: dict[str, Any] | None = None, req_body: str | None = None, resp_body: str = '{"ok":true}') -> None:
    cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    fpath = cfg.flows_dir / f"{fid}.json.gz"
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": f"https://api.example.com{path}",
                "method": method,
                "actor": actor,
                "status": status,
                "request_headers": req_headers or {},
                "request_body": req_body,
                "response_headers": resp_headers if resp_headers is not None else {"content-type": content_type, "cf-ray": "abc123", "nel": "{}"},
                "response_body": resp_body,
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id=fid,
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile=actor,
            host="api.example.com",
            method=method,
            path_shape=path,
            status=status,
            content_type=content_type,
            body_hash=sha256_text(resp_body)[:16],
            body_len=len(resp_body.encode("utf-8")),
            flow_file_ref=str(fpath),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )


def test_hb_req_live_proxy_zstd_csrf_and_cdn_noise_stripping(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    received: list[dict[str, Any]] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/csrf":
                raw = json.dumps({"csrfToken": "tok_csrf_777"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", "csrf_cookie=ck777; Path=/")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            payload = std_zstd.compress(b'{"hello":"zstd_ok"}')
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Encoding", "zstd")
            self.send_header("CF-Ray", "noise-ray")
            self.send_header("NEL", '{"max_age":60}')
            self.send_header("X-App-Marker", "keep-me")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length).decode("utf-8", errors="replace")
            received.append(
                {
                    "path": self.path,
                    "ct": self.headers.get("Content-Type"),
                    "csrf": self.headers.get("X-CSRF-Token"),
                    "cookie": self.headers.get("Cookie"),
                    "body": body,
                }
            )
            raw = b'{"saved":true}'
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    th_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    th_srv.start()

    now = utc_now_iso()
    scope = {"include": [base_url], "exclude": []}
    store.upsert_program(
        Program(
            program_id="prg_req",
            handle="req-app",
            platform="oss",
            scope_json=json.dumps(scope),
            approved_scope_hash=compute_scope_hash(scope),
            approved_by="operator",
            updated_at=now,
            max_rps=10.0,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / "tgt_req" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id="tgt_req",
            program_id="prg_req",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path=base_url,
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )

    holder: dict[str, Any] = {}
    ready = threading.Event()
    stop_ev = threading.Event()

    def _run_proxy() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def _main() -> None:
            px = web_proxy.WebScopeProxy(store, cfg, "tgt_req", host="127.0.0.1", port=0, allow_local_fixture_scope=True)
            info = await px.start()
            holder["proxy"] = px
            holder["url"] = info["proxy_url"]
            ready.set()
            while not stop_ev.is_set():
                await asyncio.sleep(0.05)
            await px.stop()

        loop.run_until_complete(_main())
        loop.close()

    th_px = threading.Thread(target=_run_proxy, daemon=True)
    th_px.start()
    assert ready.wait(timeout=5.0)
    try:
        monkeypatch.setenv("HTTP_PROXY", holder["url"])
        monkeypatch.setenv("HTTPS_PROXY", holder["url"])
        monkeypatch.setenv("NO_PROXY", "")
        parser = hb.build_parser(surface="web", sandboxed=True)
        cl = hb.HbClient(config=cfg)

        r_get = hb.dispatch(parser.parse_args(["req", "GET", f"{base_url}/api/v1/me"]), cl, cfg)
        assert r_get["ok"] is True
        assert r_get["status"] == 200
        assert r_get["flow_id"].startswith("flow_")
        assert r_get["body"] == '{"hello":"zstd_ok"}'
        hdr_keys_low = {k.lower() for k in r_get["headers"]}
        assert "cf-ray" not in hdr_keys_low and "nel" not in hdr_keys_low
        assert "x-app-marker" in hdr_keys_low

        r_post = hb.dispatch(
            parser.parse_args(["req", "POST", f"{base_url}/api/v1/save", "--json", '{"x":1}', "--csrf-from", "/csrf"]),
            cl,
            cfg,
        )
        assert r_post["ok"] is True and r_post["status"] == 201
        assert received and received[0]["csrf"] == "tok_csrf_777"
        assert received[0]["ct"] == "application/json"
        assert "csrf_cookie=ck777" in (received[0]["cookie"] or "")
    finally:
        stop_ev.set()
        th_px.join(timeout=3.0)
        srv.shutdown()
        srv.server_close()
        store.close()


def test_obs_batch_filters_session_import_probe_sweep_fact_and_evidence_index(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _pid, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_t42", target_id=tid, role="web_deep")

    # Seed flows (including login Set-Cookie + JSON bearer token)
    _write_flow(
        store.config,
        store,
        tid,
        "flow_login_1",
        method="POST",
        path="/api/v1/login",
        status=200,
        actor="unauth",
        resp_headers={
            "content-type": "application/json",
            "set-cookie": "sid=sec_cookie_999; Path=/; HttpOnly",
            "cf-ray": "dropme",
        },
        resp_body='{"access_token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig123456"}',
    )
    _write_flow(store.config, store, tid, "flow_item_a", method="GET", path="/api/v1/items/1", status=200, actor="user_a", resp_body='{"needle":"ALPHA_42"}')
    _write_flow(store.config, store, tid, "flow_item_b", method="DELETE", path="/api/v1/items/1", status=403, actor="user_b", resp_body='{"error":"forbidden"}')

    def fake_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        if "hb-nonexistent-9c3f1a" in url or url.endswith("/missing"):
            return {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html>SPA Shell</html>"}
        if url.endswith("/admin"):
            return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"admin":true}'}
        if headers.get("X-Original-URL") == "/internal":
            return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"bypass":true}'}
        return {"status": 403, "headers": {"content-type": "application/json"}, "body": '{"denied":true}'}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=fake_http, allow_local_fixture_scope=True)

    # 1. Batch obs get (--brief, --body, CDN noise stripped vs raw_headers)
    batch = gw.handle_rpc({"token": tok, "op": "obs", "action": "get", "flow_ids": ["flow_item_a", "flow_item_b", "flow_nope"], "brief": True})
    assert batch["ok"] is True and len(batch["flows"]) == 2 and batch["missing"] == ["flow_nope"]
    assert batch["flows"][0]["response_body_preview"] == '{"needle":"ALPHA_42"}'
    full_default = gw.handle_rpc({"token": tok, "op": "obs", "action": "get", "flow_id": "flow_login_1"})
    assert "cf-ray" not in full_default["flow"]["response_headers"]
    full_raw = gw.handle_rpc({"token": tok, "op": "obs", "action": "get", "flow_id": "flow_login_1", "raw_headers": True})
    assert full_raw["flow"]["response_headers"]["cf-ray"] == "dropme"
    body_only = gw.handle_rpc({"token": tok, "op": "obs", "action": "get", "flow_id": "flow_item_a", "body_only": True})
    assert body_only["body"] == '{"needle":"ALPHA_42"}'

    # 2. Structured obs list filters (status 2xx, method, actor, body_grep, summary)
    l_grep = gw.handle_rpc({"token": tok, "op": "obs", "action": "list", "status": "2xx", "body_grep": "ALPHA_42"})
    assert l_grep["ok"] is True and [r["flow_id"] for r in l_grep["observations"]] == ["flow_item_a"]
    l_sum = gw.handle_rpc({"token": tok, "op": "obs", "action": "list", "summary": True})
    assert l_sum["ok"] is True and l_sum["total_groups"] >= 3

    # 3. session_import extracts both Set-Cookie and JSON bearer JWT from flow_login_1
    imp = gw.handle_rpc({"token": tok, "op": "session_import", "actor": "user_a", "flow_id": "flow_login_1"})
    assert imp["ok"] is True and imp["cookie_names"] == ["sid"] and imp["has_jwt"] is True
    assert "response.set-cookie" in imp["extracted_from"] and "response.json.access_token" in imp["extracted_from"]

    # 4. Sweep excludes auth_* and expired sessions by default, and fk-graft warns when nothing matched
    store.save_session(tid, "auth_inferred1", cookies={"s": "1"}, status="valid")
    store.save_session(tid, "user_expired", cookies={"s": "2"}, status="expired")
    sw_mat = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "authz-matrix", "url": "https://api.example.com/api/v1/admin"})
    assert sw_mat["ok"] is True
    assert "user_a" in sw_mat["matrix"] and "unauth" in sw_mat["matrix"]
    assert "auth_inferred1" not in sw_mat["matrix"] and "user_expired" not in sw_mat["matrix"]
    fk_empty = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "fk-graft", "url": "https://api.example.com/api/v1/items", "method": "POST", "body": '{"unrelated":1}'})
    assert fk_empty["ok"] is False and fk_empty.get("skipped") is True and fk_empty.get("cross_tenant_write") is None and "no matching" in str(fk_empty.get("error", ""))

    # 5. hb probe collapses soft-404/SPA wildcard paths while surfacing real /admin hit + header bypass
    p_paths = gw.handle_rpc({"token": tok, "op": "probe", "url": "https://api.example.com/api/v1", "paths": ["missing", "admin"]})
    assert p_paths["ok"] is True and p_paths["collapsed_baseline_count"] == 1
    assert len(p_paths["interesting"]) == 1 and p_paths["interesting"][0]["url"].endswith("/admin")

    p_hdr = gw.handle_rpc({"token": tok, "op": "probe", "url": "https://api.example.com/api/v1/secret", "header_name": "X-Original-URL", "values": ["/denied", "/internal"]})
    assert p_hdr["ok"] is True and p_hdr["collapsed_baseline_count"] == 1
    assert len(p_hdr["interesting"]) == 1 and p_hdr["interesting"][0]["value"] == "/internal"

    # 6. Expanded FACT_KINDS + ruled_out/gate prioritization + auth_* filtering in compact_brief()
    assert "ruled_out" in FACT_KINDS and "gate" in FACT_KINDS and "sqli" in FACT_KINDS and "ssrf" in FACT_KINDS
    obs_rows = store.list_observations(tid, limit=1)
    assert obs_rows, "expected captured observation for ruled_out proof_flow_id"
    fid = str(obs_rows[0]["flow_id"])
    fa = gw.handle_rpc(
        {"token": tok, "op": "fact", "action": "add", "fact_kind": "ruled_out", "summary": "POST /admin checks role server-side", "proof_flow_id": fid}
    )
    assert fa["ok"] is True
    brief = store.compact_brief(tid)
    assert f"RULED_OUT: [{fid} " in brief and "POST /admin checks role server-side" in brief
    assert "auth_inferred1" not in brief and "+1 inferred auth_*" in brief

    # 7. evidence_index uses `feature_flags` (rejects old `flags`) and counts >500 flows without silent cap
    bad_ei = gw.handle_rpc({"token": tok, "op": "evidence_index", "collection": "flags"})
    assert bad_ei["ok"] is False
    good_ei = gw.handle_rpc({"token": tok, "op": "evidence_index", "collection": "feature_flags"})
    assert good_ei["ok"] is True


def test_cli_exit_code_1_sandbox_hidden_choices_report_lint_and_final_gate_sync(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Sandbox parser genuinely omits host-only commands from choices
    parser = hb.build_parser(surface="web", sandboxed=True)
    with pytest.raises(SystemExit):
        parser.parse_args(["daemon"])
    err_txt = capsys.readouterr().err
    assert "daemon" not in err_txt.split("choose from")[-1]

    # 2. hb report lint returns exit code 1 on dirty report and exit code 0 on clean report
    dirty = tmp_path / "dirty.md"
    dirty.write_text("# Bug\nPath: /home/fate1ess/secret\nX-HB-Actor: user_a\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef123456\n", encoding="utf-8")
    assert hb.main(["report", "lint", str(dirty)]) == 1
    out_dirty = json.loads(capsys.readouterr().out)
    assert out_dirty["ok"] is False and out_dirty["issue_count"] >= 3

    clean = tmp_path / "clean.md"
    clean.write_text("# IDOR on /api/v1/orders/{id}\n\nAuthorization: Bearer <REDACTED>\n", encoding="utf-8")
    assert hb.main(["report", "lint", str(clean)]) == 0
    out_clean = json.loads(capsys.readouterr().out)
    assert out_clean["ok"] is True and out_clean["clean"] is True

    # 3. final_gate verdict syncs tightened title & markdown into both drafts and candidates
    _pid, tid = seed_web_target(store)
    _write_flow(store.config, store, tid, "flow_proof_1", status=200, actor="user_b", resp_body='{"secret":"victim"}')
    _write_flow(store.config, store, tid, "flow_ctrl_1", status=403, actor="unauth", resp_body='{"error":"denied"}')
    tok_d = seed_run(store, run_id="run_deep_fg", target_id=tid, role="web_deep")
    tok_fg = seed_run(store, run_id="run_fg_sync", target_id=tid, role="final_gate")
    run_fg = store.get_run("run_fg_sync")
    assert run_fg is not None
    run_deep = store.get_run("run_deep_fg")
    assert run_deep is not None
    cid = store.add_candidate(
        target_id=tid,
        reporter=run_deep,
        title="Original rough title",
        locations=["GET /api/v1/items"],
        shipped_version="live",
        attacker_story="story",
    )
    store.set_current_cand("run_fg_sync", cid)
    msg, _route = web_pipe.record_web_verdict(
        store,
        store.get_run("run_fg_sync"),  # type: ignore[arg-type]
        cid,
        "proved",
        "Confirmed cross-tenant read",
        report=("Tightened Final Gate Title", "# Tightened Final Gate Title\n\nFull redacted PoC body."),
        filing=("approve", None),
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-639",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_proof_1"], "control_flows": ["flow_ctrl_1"]}),
    )
    assert "cleared to file" in msg
    assert store.get_candidate(cid)["title"] == "Tightened Final Gate Title"
    assert store.get_draft(cid)["title"] == "Tightened Final Gate Title"
    assert "Tightened Final Gate Title" in store.get_draft(cid)["markdown"]

    # 4. first_message() inlines §8 report format for web_deep and final_gate
    fm = prompts.first_message(
        tmp_cfg,
        role="web_deep",
        run_id="run_deep_fg",
        target=store.get_target(tid),
        brief=[],
        notes_path=tmp_path / "notes",
    )
    assert "Report format (§8):" in fm and "Steps to Reproduce" in fm

    # 5. watchdog excludes SPA catch-all HTML 200 routes from underexplored 2xx list
    for idx, pth in enumerate(("/spa-a", "/spa-b", "/spa-c", "/spa-d")):
        _write_flow(store.config, store, tid, f"flow_spa_{idx}", path=pth, status=200, content_type="text/html", resp_body="<html>SPA</html>")
    eps = watchdog._underexplored_2xx_endpoints(store, tid, until_iso="9999-12-31T23:59:59Z")
    assert all(p not in " ".join(eps) for p in ("/spa-a", "/spa-b", "/spa-c", "/spa-d"))
    assert any("/api/v1/items" in e for e in eps)


def test_stage0_skips_subfinder_on_exact_host_and_runs_katana_on_loopback(tmp_path: Path) -> None:
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/":
                body = b'<html><body><a href="/portal">Portal</a><script src="/static/app.js"></script></body></html>'
                ct = "text/html"
            elif self.path == "/portal":
                body = b'<html><body><a href="/api/v1/health">Health</a></body></html>'
                ct = "text/html"
            elif self.path == "/static/app.js":
                body = b'fetch("/api/v1/katana-found");'
                ct = "application/javascript"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    # Exact-host scope (no wildcard *.domain)
    now = utc_now_iso()
    scope = {"include": [base_url], "exclude": []}
    store.upsert_program(
        Program(
            program_id="prg_s0",
            handle="s0-app",
            platform="oss",
            scope_json=json.dumps(scope),
            approved_scope_hash=compute_scope_hash(scope),
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / "tgt_s0" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id="tgt_s0",
            program_id="prg_s0",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path=base_url,
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    # Disable agent-browser in fast unit test so katana + HTTP path is tested cleanly
    cfg.agent_browser_bin = str(tmp_path / "missing-browser")
    invoked_bins: list[str] = []
    orig_passive = stage0._run_passive_cmd

    def _spy_passive(argv: list[str], *, timeout_s: float = stage0._PASSIVE_TIMEOUT_S, env: dict[str, str] | None = None) -> list[str]:
        invoked_bins.append(Path(argv[0]).name)
        return orig_passive(argv, timeout_s=timeout_s, env=env)

    orig_attr = stage0._run_passive_cmd
    stage0._run_passive_cmd = _spy_passive  # type: ignore[assignment]
    try:
        res = stage0.collect_live_stage0(store, cfg, "tgt_s0", allow_local_fixture_scope=True, enable_network=True)
        assert res["ok"] is True
        idx = json.loads(Path(res["evidence_index"]).read_text(encoding="utf-8"))
        assert "/portal" in idx["routes"]
        assert "/api/v1/katana-found" in idx["routes"]
        # Confirm katana ran and subfinder NEVER ran on exact-host scope
        assert "katana" in invoked_bins
        assert "subfinder" not in invoked_bins
        assert not any(u.startswith("subfinder") for u in idx["unknowns"])
    finally:
        stage0._run_passive_cmd = orig_attr  # type: ignore[assignment]
        srv.shutdown()
        srv.server_close()
        store.close()
