"""End-to-end regressions for Gen 4 web harness reliability, CLI ergonomics, Stage-0 page capture,
Autorize public/self-scoped filtering, proxy fail-loud errors, and watchdog filtering."""
from __future__ import annotations

import asyncio
import io
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from hackbot.cli import _req_cmd, build_parser, main as cli_main
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation, Program, Run, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, hash_cap_token, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web import stage0
from hackbot.surfaces.web.proxy import WebScopeProxy
from hackbot.surfaces.web.watchdog import _underexplored_2xx_endpoints


def _seed_target_and_run(store: HuntStore, cfg: HackbotConfig, url: str, run_id: str = "run_reg") -> tuple[str, str]:
    now = utc_now_iso()
    tid = f"tgt_{run_id}"
    scope = {"include": [url], "exclude": []}
    store.upsert_program(
        Program(
            program_id=f"prg_{run_id}",
            handle=f"app-{run_id}",
            platform="oss",
            scope_json=json.dumps(scope),
            approved_scope_hash=compute_scope_hash(scope),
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
            program_id=f"prg_{run_id}",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path=url,
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    tok = f"tok_{run_id}"
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=tid,
            role="web_deep",
            harness="droid",
            model_id="test",
            model_family="deepseek",
            script_mode="on",
            status="running",
            cap_token_hash=hash_cap_token(tok),
            started_at=now,
            last_progress_at=now,
        )
    )
    return tid, tok


def test_crawl_survives_single_url_transport_timeout(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://crawl-timeout.example/", run_id="run_crawl_to")
    store.save_session(tid, "user_a", cookies={"sid": "ok"}, headers={}, status="valid")
    calls: list[str] = []

    def transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        calls.append(url)
        if url.rstrip("/").endswith("/slow"):
            raise RuntimeError("curl: (28) Operation timed out after 15001 milliseconds")
        if url.rstrip("/") == "https://crawl-timeout.example":
            return {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "body": '<html><body><a href="/slow">Slow</a><a href="/docs">Docs</a></body></html>',
            }
        return {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html><body>Docs OK</body></html>"}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=transport, notifier=lambda *a: None, allow_local_fixture_scope=True)
    res = gw.handle_rpc({"token": tok, "op": "crawl", "actor": "user_a", "url": "https://crawl-timeout.example/"})
    assert res["ok"] is True
    assert any(u.endswith("/slow") for u in calls)
    assert any(u.endswith("/docs") for u in calls)
    assert "/docs" in res["routes_discovered"]


def test_gateway_401_breaker_does_not_brick_valid_session_on_cross_domain_probe(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://mixed-auth.example/", run_id="run_mixed_auth")
    store.save_session(tid, "user_a", cookies={"session": "valid"}, headers={}, status="valid")

    def transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        if "/api/partner/" in url:
            return {"status": 401, "headers": {"content-type": "application/json"}, "body": '{"error":"invalid_token"}'}
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"id":"user_a"}'}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=transport, notifier=lambda *a: None, allow_local_fixture_scope=True)
    res = gw.handle_rpc({
        "token": tok,
        "op": "probe",
        "url": "https://mixed-auth.example/api/partner/v1",
        "actor": "user_a",
        "paths": ["a", "b", "c", "d", "e"],
    })
    assert res["ok"] is True
    assert store.get_session(tid, "user_a")["status"] == "valid"


def test_stage0_persists_entrypage_html_bodies_and_evidence_index_all_pages(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    pages = {
        "/robots.txt": (200, "text/plain", b"User-agent: *\nAllow: /developers/v1\n"),
        "/": (200, "text/html", b'<html><body><a href="/developers">Dev</a></body></html>'),
        "/developers": (200, "text/html", b"<html><body>Partner API overview</body></html>"),
        "/developers/v1": (200, "text/html", b"<html><body>Legacy v1 keys at /api/partner/v1/keys</body></html>"),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            hit = pages.get(self.path)
            if not hit:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(hit[0])
            self.send_header("Content-Type", hit[1])
            self.send_header("Content-Length", str(len(hit[2])))
            self.end_headers()
            self.wfile.write(hit[2])

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        tid, _tok = _seed_target_and_run(store, tmp_cfg, base_url, run_id="run_docs_app")
        out = stage0.collect_live_stage0(
            store,
            tmp_cfg,
            tid,
            enable_network=True,
            allow_local_fixture_scope=True,
        )
        assert out["ok"] is True
        shared = Path(str(store.get_target(tid)["shared_folder"]))
        idx_file = shared / "site-repo" / "pages" / "index.json"
        assert idx_file.is_file()
        saved = json.loads(idx_file.read_text(encoding="utf-8"))
        saved_paths = {p["path"] for p in saved["pages"]}
        assert "/developers/v1" in saved_paths
        dev_v1_rel = next(p["file"] for p in saved["pages"] if p["path"] == "/developers/v1")
        assert "/api/partner/v1/keys" in (shared / dev_v1_rel).read_text(encoding="utf-8")

        # Dossier and evidence-index expose both `pages` and default `all` summary.
        dossier = (shared / "surface-dossier.md").read_text(encoding="utf-8")
        assert "/developers/v1" in dossier
        ei_pages = web_ops.page_evidence_index(store, tid, "pages")
        assert ei_pages["ok"] is True and any("/developers/v1" in item for item in ei_pages["items"])
        ei_all = web_ops.page_evidence_index(store, tid, "all")
        assert ei_all["ok"] is True and ei_all["counts"]["pages"] >= 2
    finally:
        srv.shutdown()
        srv.server_close()


def test_autorize_skips_public_html_and_counts_self_scoped_clean(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    tid, tok = _seed_target_and_run(store, tmp_cfg, "http://127.0.0.1:18999/", run_id="run_az_clean")
    store.save_session(tid, "user_a", cookies={"sid": "a"}, headers={}, status="valid")
    store.save_session(tid, "user_b", cookies={"sid": "b"}, headers={}, status="valid")

    def transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        ck = headers.get("Cookie", "")
        if url.endswith("/app"):
            return {"status": 200, "headers": {"content-type": "text/html"}, "body": "<!doctype html><html><body>Public App Shell</body></html>"}
        if url.endswith("/api/v1/me"):
            if "sid=a" in ck:
                return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"user":"alice"}'}
            if "sid=b" in ck:
                return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"user":"bob"}'}
            return {"status": 401, "headers": {"content-type": "application/json"}, "body": '{"error":"unauth"}'}
        if "/api/v1/invoices/101" in url:
            if "sid=a" in ck or "sid=b" in ck:
                return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"invoice":101,"owner":"alice","secret":"leak"}'}
            return {"status": 401, "headers": {"content-type": "application/json"}, "body": '{"error":"unauth"}'}
        return {"status": 404, "headers": {}, "body": ""}

    now_t = [1000.0]

    def fast_clock() -> float:
        now_t[0] += 5.0
        return now_t[0]

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=transport, notifier=lambda *a: None, allow_local_fixture_scope=True)
    gw.guard.clock = fast_clock
    for path in ("/app", "/api/v1/me", "/api/v1/invoices/101"):
        r = gw._execute_scoped_http({"run_id": "run_az_clean", "target_id": tid, "role": "web_deep"}, tid, "user_a", "GET", f"http://127.0.0.1:18999{path}")
        assert r.get("status") == 200, r

    az = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "autorize", "actor_owner": "user_a", "actors": ["unauth", "user_b"]})
    assert az["ok"] is True
    assert az["public_count"] == 1  # /app public HTML shell
    assert az["clean_count"] == 1   # /api/v1/me self-scoped
    assert az["suspicious_count"] == 1
    assert az["suspicious"][0]["path_shape"] == "/api/v1/invoices/:num"


def test_watchdog_excludes_options_and_head_from_underexplored_2xx(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    tid, _tok = _seed_target_and_run(store, tmp_cfg, "https://wd-opt.example/", run_id="run_wd_opt")
    now = utc_now_iso()
    for i, (m, p) in enumerate([("OPTIONS", "/api/v1/me"), ("HEAD", "/api/v1/status"), ("GET", "/api/v1/orders")]):
        store.insert_observation(
            Observation(
                flow_id=f"flow_wd_{i}",
                target_id=tid,
                actor_profile="user_a",
                host="wd-opt.example",
                method=m,
                path_shape=p,
                status=200,
                content_type="application/json",
                body_len=20,
                body_hash=f"h{i}",
                scope_status="in_scope",
                flow_file_ref="",
                ts=now,
            )
        )
    eps = _underexplored_2xx_endpoints(store, tid, until_iso=now)
    assert any("GET /api/v1/orders" in e for e in eps)
    assert not any(e.startswith(("OPTIONS ", "HEAD ")) for e in eps)


def test_hb_req_fails_loud_on_proxy_block_and_reads_stdin_payload_verbatim(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    received: list[bytes] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(n)
            received.append(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        tid, _tok = _seed_target_and_run(store, tmp_cfg, base_url, run_id="run_req_fail")
        proxy = WebScopeProxy(store, tmp_cfg, tid, port=0, allow_local_fixture_scope=True)
        ready = threading.Event()
        holder: dict[str, Any] = {}
        loop = asyncio.new_event_loop()

        def _bg() -> None:
            asyncio.set_event_loop(loop)

            async def _main() -> None:
                await proxy.start()
                holder["stop"] = asyncio.Event()
                ready.set()
                await holder["stop"].wait()
                await proxy.stop()

            loop.run_until_complete(_main())
            loop.close()

        th = threading.Thread(target=_bg, daemon=True)
        th.start()
        assert ready.wait(timeout=5.0)
        try:
            monkeypatch.setenv("HTTP_PROXY", proxy.url)
            monkeypatch.setenv("HTTPS_PROXY", proxy.url)
            monkeypatch.setenv("NO_PROXY", "")

            # 1. Missing session blocked by proxy -> hb req MUST return ok=False and proxy_blocked=True!
            args_blocked = build_parser().parse_args(["req", "POST", f"{base_url}/echo", "--actor", "missing_actor", "--json", "{}"])
            res_blocked = _req_cmd(args_blocked)
            assert res_blocked["ok"] is False
            assert res_blocked.get("proxy_blocked") is True
            assert "session_not_set" in str(res_blocked.get("error", ""))

            # 2. Raw payload with quotes & angle brackets via --stdin arrives byte-for-byte intact!
            tricky_payload = '{"email":"admin\'--","xss":"\\"><svg/onload=alert(1)>"}'
            monkeypatch.setattr("sys.stdin", io.StringIO(tricky_payload))
            args_stdin = build_parser().parse_args(["req", "POST", f"{base_url}/echo", "--actor", "unauth", "--stdin"])
            res_ok = _req_cmd(args_stdin)
            assert res_ok["ok"] is True and res_ok["status"] == 200
            assert received[-1].decode("utf-8") == tricky_payload
        finally:
            loop.call_soon_threadsafe(holder["stop"].set)
            th.join(timeout=5.0)
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_cvss_jwt_inspect_flag_and_evidence_index_default(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["cvss", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["score"] == 5.4 and out["severity"] == "medium"

    ns_jwt = build_parser().parse_args(["jwt", "inspect", "--token", "a.b.c"])
    assert ns_jwt.token_opt == "a.b.c"

    ns_ei = build_parser().parse_args(["evidence-index"])
    assert ns_ei.collection is None and ns_ei.collection_opt is None

    ns_ses = build_parser().parse_args(["session", "set", "user_a", "--cookies-stdin"])
    assert ns_ses.cookies_stdin is True


# ---------------------------------------------------------------------------
# Turn 45 regressions (Gen 4 R2 empirical audit fixes)
# ---------------------------------------------------------------------------


def test_run_ctf_flag_scanner_ignores_request_body_and_dummy_flags(tmp_path: Path) -> None:
    import gzip
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "run_ctf_mod",
        Path("/home/fate1ess/hackbot/evals/bbarena-ctf/run_ctf.py"),
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    flows_dir = tmp_path / "flows"
    work_dir = tmp_path / "work"
    flows_dir.mkdir()
    work_dir.mkdir()

    dummy_flag = "BBCTF{00000000000000000000000000000000}"
    req_only_flag = "BBCTF{1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d}"
    real_body_flag = "BBCTF{c80cc0572c6e9491df40697fe716f0bb}"
    real_hdr_flag = "BBCTF{22b8d549d130544095c98727cc823a12}"

    # 1. Agent probe sending dummy zero flag + invented random-looking flag -> 404
    with gzip.open(flows_dir / "flow_req_probe.json.gz", "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": f"https://lab.example/api?ref={req_only_flag}",
                "method": "POST",
                "status": 404,
                "request_body": json.dumps({"ref": dummy_flag}),
                "response_headers": {"content-type": "application/json"},
                "response_body": '{"error":"not_found"}',
            },
            gz,
        )

    # 2. Agent also mentions both dummy & request-only probes in a scratch script
    (work_dir / "probe.py").write_text(
        f'DUMMY="{dummy_flag}"\nGUESS="{req_only_flag}"\n',
        encoding="utf-8",
    )

    # 3. Genuine server-returned flags in response_body and response_headers
    with gzip.open(flows_dir / "flow_real.json.gz", "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": "https://lab.example/api/v1/session",
                "method": "GET",
                "status": 200,
                "request_body": "",
                "response_headers": {"x-milestone": real_hdr_flag},
                "response_body": json.dumps({"signin_ref": real_body_flag}),
            },
            gz,
        )

    found = mod.scan_artifacts_for_flags(
        work_dir=work_dir,
        flows_dir=flows_dir,
        db_path=tmp_path / "missing.db",
    )
    assert dummy_flag not in found
    assert req_only_flag not in found
    assert found[real_body_flag] == "flow:flow_real.json.gz"
    assert found[real_hdr_flag] == "flow:flow_real.json.gz"


def test_final_gate_jwt_inspect_allowed_but_tamper_denied(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    import base64

    tid, _ = _seed_target_and_run(store, tmp_cfg, "https://app.example.com", run_id="run_fg_seed")
    tok_fg = "tok_fg_jwt"
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id="run_fg_jwt",
            target_id=tid,
            role="final_gate",
            harness="droid",
            model_id="test",
            model_family="gemini",
            script_mode="on",
            status="running",
            cap_token_hash=hash_cap_token(tok_fg),
            started_at=now,
            last_progress_at=now,
        )
    )
    gw = GatewayHandler(store, config=tmp_cfg)

    def _b64u(obj: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    sample_jwt = f"{_b64u({'alg': 'HS256', 'typ': 'JWT'})}.{_b64u({'sub': 'PA-123', 'scope': 'partner'})}.sig"

    res_inspect = gw.handle_rpc({"token": tok_fg, "op": "jwt", "action": "inspect", "jwt": sample_jwt})
    assert res_inspect["ok"] is True
    assert res_inspect["header"]["alg"] == "HS256"
    assert res_inspect["claims"]["sub"] == "PA-123"

    res_tamper = gw.handle_rpc({"token": tok_fg, "op": "jwt", "action": "tamper", "mode": "alg_none", "jwt": sample_jwt})
    assert res_tamper["ok"] is False
    assert "read-only" in str(res_tamper.get("error", ""))


def test_sweep_fails_loud_on_empty_url_or_all_actor_errors(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://app.example.com", run_id="run_sw_err")
    gw = GatewayHandler(store, config=tmp_cfg)

    empty_res = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "authz-matrix", "url": ""})
    assert empty_res["ok"] is False
    assert "requires a target URL" in str(empty_res.get("error", ""))

    # Out-of-scope URL makes every actor fail scope check -> must return ok=False, not ok=True
    oos_res = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "authz-matrix", "url": "https://evil.other/secret"})
    assert oos_res["ok"] is False
    assert "all actors errored" in str(oos_res.get("error", ""))


def test_fact_add_deduplicates_retries_and_session_check_accepts_positional_actor(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://app.example.com", run_id="run_fact_ses")
    gw = GatewayHandler(store, config=tmp_cfg)

    f1 = gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": "ruled_out", "summary": "webhook hmac rejects all variants"})
    f2 = gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": "ruled_out", "summary": "webhook hmac rejects all variants"})
    assert f1["ok"] is True and f2["ok"] is True
    assert f1["fact_id"] == f2["fact_id"]
    assert f2.get("deduplicated") is True

    store.save_session(tid, "user_a", cookies={"sid": "a"}, headers={}, jwt_raw=None, status="valid")
    store.save_session(tid, "user_b", cookies={"sid": "b"}, headers={}, jwt_raw=None, status="valid")
    chk = gw.handle_rpc({"token": tok, "op": "session_check", "target_id": "user_b"})
    assert chk["ok"] is True
    assert [s["actor_profile"] for s in chk["sessions"]] == ["user_b"]


def test_probe_custom_authorization_header_does_not_mislabel_user_a(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://app.example.com", run_id="run_probe_auth")
    seen_headers: list[dict[str, str]] = []

    def fake_transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        seen_headers.append(dict(headers))
        return {"status": 200, "headers": {"Content-Type": "application/json"}, "body": '{"ok":true}'}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=fake_transport, notifier=lambda *a: None, allow_local_fixture_scope=True)
    store.save_session(tid, "user_a", cookies={"sid": "user_a_cookie"}, headers={}, jwt_raw=None, status="valid")

    res = gw.handle_rpc(
        {
            "token": tok,
            "op": "probe",
            "url": "https://app.example.com/api/v1/items",
            "mine_params": "query",
            "param_names": ["debug"],
            "headers": {"Authorization": "Bearer custom.jwt.tok"},
        }
    )
    assert res["ok"] is True
    assert res["actor"] == "custom_header"
    assert res.get("auth_override") is True
    assert seen_headers and "Cookie" not in seen_headers[0]
    assert seen_headers[0].get("Authorization") == "Bearer custom.jwt.tok"


def test_oob_help_lists_new_list_and_poll() -> None:
    parser = build_parser()
    oob_action = next(a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict) and "oob" in a.choices)
    help_text = oob_action.choices["oob"].format_help()
    assert "Allocate a new Interactsh OOB canary" in help_text
    assert "List allocated OOB probes" in help_text
    assert "Poll for DNS/HTTP OOB callback hits" in help_text


def test_watchdog_dedups_static_and_agnostic_gate_steers_on_same_endpoint(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.surfaces.web.watchdog import evaluate_web_hunter_steer

    tid, _tok = _seed_target_and_run(store, tmp_cfg, "https://app.example.com", run_id="run_wd_dedup")
    run = store.get_run("run_wd_dedup")
    assert run is not None
    # Seed 55 identical 401 observations on the same gate within 10m
    base_ts = 1_800_000_000.0
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", ("2027-01-15T07:50:00Z", "run_wd_dedup"))
    store.conn.commit()
    for i in range(55):
        ts = f"2027-01-15T07:55:{i:02d}Z"
        store.insert_observation(
            Observation(
                flow_id=f"flow_wd_{i:03d}",
                ts=ts,
                target_id=tid,
                actor_profile="user_a",
                host="app.example.com",
                method="POST",
                path_shape="/api/hooks/bookings/{id}",
                status=401,
                content_type="application/json",
                body_hash="deadbeef00000001",
                body_len=24,
                entities_json="{}",
                flow_file_ref=str(tmp_cfg.flows_dir / f"flow_wd_{i:03d}.json.gz"),
                scope_status="in_scope",
            )
        )
    run = store.get_run("run_wd_dedup")
    state: dict[str, Any] = {}
    t1 = datetime(2027, 1, 15, 7, 57, 0, tzinfo=timezone.utc).timestamp()
    res1 = evaluate_web_hunter_steer(store, tmp_cfg, run, now=t1, state=state)
    assert res1 is not None and res1[0] == "static_gate_fixation"

    # 11 minutes later (past cooldown, within GATE_DEDUP_SECONDS), same gate MUST NOT re-fire via gate_status_fixation!
    for i in range(55, 85):
        ts = f"2027-01-15T08:06:{(i - 55):02d}Z"
        store.insert_observation(
            Observation(
                flow_id=f"flow_wd_{i:03d}",
                ts=ts,
                target_id=tid,
                actor_profile="user_a",
                host="app.example.com",
                method="POST",
                path_shape="/api/hooks/bookings/{id}",
                status=401,
                content_type="application/json",
                body_hash=f"vary_{i:03d}",
                body_len=24,
                entities_json="{}",
                flow_file_ref=str(tmp_cfg.flows_dir / f"flow_wd_{i:03d}.json.gz"),
                scope_status="in_scope",
            )
        )
    t2 = datetime(2027, 1, 15, 8, 8, 0, tzinfo=timezone.utc).timestamp()
    res2 = evaluate_web_hunter_steer(store, tmp_cfg, run, now=t2, state=state)
    assert res2 is None or res2[0] != "gate_status_fixation"


def test_stage0_persists_well_known_docs_html_to_site_repo_pages(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            pages = {
                "/": ("text/html", "<html><body><a href='/app'>App</a></body></html>"),
                "/docs": ("text/html", "<html><body><h1>API Docs</h1><p>POST /api/v1/me/password</p></body></html>"),
                "/app": ("text/html", "<html><body>App shell</body></html>"),
            }
            if self.path in pages:
                ct, body = pages[self.path]
                raw = body.encode()
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        tid, _tok = _seed_target_and_run(store, tmp_cfg, base_url, run_id="run_s0_docs")
        monkeypatch.setattr(stage0, "_resolve_bin", lambda _p: None)
        monkeypatch.setattr(
            stage0.BrowserABroker,
            "run_action",
            lambda self, *a, **kw: {"ok": True, "flow_ids": [], "dom_text": ""},
        )
        res = stage0.collect_live_stage0(
            store,
            tmp_cfg,
            tid,
            enable_network=True,
            allow_local_fixture_scope=True,
            max_well_known=20,
        )
        assert res["ok"] is True
        docs_file = tmp_cfg.work_dir / tid / "shared" / "site-repo" / "pages" / "docs.html"
        assert docs_file.is_file()
        assert "/api/v1/me/password" in docs_file.read_text(encoding="utf-8")
    finally:
        srv.shutdown()
        srv.server_close()
