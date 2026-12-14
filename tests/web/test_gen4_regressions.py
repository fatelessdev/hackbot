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
from hackbot.core.report_lint import lint_report_text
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

    run_ctf_path = Path(__file__).resolve().parents[2] / "evals" / "bbarena-ctf" / "run_ctf.py"
    if not run_ctf_path.is_file():
        pytest.skip("gitignored evals/bbarena-ctf/run_ctf.py not present")
    spec = importlib.util.spec_from_file_location(
        "run_ctf_mod",
        run_ctf_path,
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

    # authz-matrix without URL auto-sweeps observed 2xx endpoints (fails loud when none exist yet)
    empty_res = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "authz-matrix", "url": ""})
    assert empty_res["ok"] is False
    assert "no observed authenticated 2xx GET endpoints found" in str(empty_res.get("error", ""))

    # Explicit-URL-only modes (e.g. id_swap) still require a target URL or flow_id
    id_swap_empty = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "id_swap", "url": ""})
    assert id_swap_empty["ok"] is False
    assert "requires a target URL" in str(id_swap_empty.get("error", ""))

    # Out-of-scope URL makes every actor fail scope check -> must return ok=False, not ok=True
    oos_res = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "authz-matrix", "url": "https://evil.other/secret"})
    assert oos_res["ok"] is False
    assert "all actors errored" in str(oos_res.get("error", ""))


def test_fact_add_deduplicates_retries_and_session_check_accepts_positional_actor(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://app.example.com", run_id="run_fact_ses")
    gw = GatewayHandler(store, config=tmp_cfg)
    store.insert_observation(
        Observation(
            flow_id="flow_01FACTDEDUP00000000001",
            ts="2026-12-09T00:00:00Z",
            target_id=tid,
            actor_profile="user_a",
            host="app.example.com",
            method="POST",
            path_shape="/webhook",
            status=401,
            content_type="application/json",
            body_hash="h_wh",
            body_len=20,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )

    f1 = gw.handle_rpc(
        {"token": tok, "op": "fact", "action": "add", "fact_kind": "ruled_out", "summary": "webhook hmac rejects all variants", "proof_flow_id": "flow_01FACTDEDUP00000000001"}
    )
    f2 = gw.handle_rpc(
        {"token": tok, "op": "fact", "action": "add", "fact_kind": "ruled_out", "summary": "webhook hmac rejects all variants", "proof_flow_id": "flow_01FACTDEDUP00000000001"}
    )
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


def test_turn47_web_broad_50kb_gate_and_factual_prompt(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.surfaces.web import site_repo

    tid, _tok = _seed_target_and_run(store, tmp_cfg, "https://small-js.example/", run_id="run_t47_broad")
    js_dir = tmp_cfg.work_dir / tid / "shared" / "js"
    js_dir.mkdir(parents=True, exist_ok=True)
    # 6 KB script mentioning /api/v1/* (similar to Tarnblisset/Gablewrick/Ferrymoor) must NOT trigger web_broad
    (js_dir / "app.js").write_text(
        "async function load(){ return fetch('/api/v1/cases'); }\n" + ("// pad\n" * 600),
        encoding="utf-8",
    )
    meta = site_repo.materialize_site_repo(store, tmp_cfg, tid)
    assert meta["total_src_bytes"] < site_repo.MIN_OFFLINE_DECOMPILE_BYTES
    assert site_repo.MIN_OFFLINE_DECOMPILE_BYTES == 50_000
    assert site_repo.should_run_offline_decompile(meta) is False

    # Factual prompt explicitly forbids Rung guesses / exploit rankings
    t_row = store.get_target(tid)
    brief = site_repo.build_decompile_first_message(
        tmp_cfg, store, run={"role": "web_broad"}, target=t_row, base_text="BASE"
    )
    assert brief is not None
    assert "DO NOT speculate offline" in brief and "Rung 1/2/3/4" in brief
    assert "factual" in brief.lower()

    # >= 50 KB SPA bundle triggers web_broad
    (js_dir / "vendor.js").write_text("const BIG = '" + ("x" * 52_000) + "';\n", encoding="utf-8")
    meta_big = site_repo.materialize_site_repo(store, tmp_cfg, tid)
    assert site_repo.should_run_offline_decompile(meta_big) is True


def test_turn47_proxy_passively_harvests_actor_objects(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    class ApiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            body = json.dumps({"case_id": "case_9a8b7c6d", "document_id": "doc_11223344"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), ApiHandler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        tid, _tok = _seed_target_and_run(store, tmp_cfg, base_url, run_id="run_t47_obj")
        store.save_session(tid, "user_a", cookies={"sid": "alice"}, headers={}, status="valid")
        proxy = WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)

        async def _run() -> None:
            await proxy.start()
            try:
                import httpx

                async with httpx.AsyncClient(proxy=proxy.url, trust_env=False) as client:
                    r1 = await client.get(f"{base_url}/api/v1/cases", headers={"X-HB-Actor": "user_a"})
                    assert r1.status_code == 200
                    # Unauth traffic must NOT harvest into actor_objects
                    r2 = await client.get(f"{base_url}/api/v1/public", headers={"X-HB-Actor": "unauth"})
                    assert r2.status_code == 200
            finally:
                await proxy.stop()

        asyncio.run(_run())
        objs = store.list_actor_objects(tid)
        by_actor = {(r["actor"], r["value"]) for r in objs}
        assert ("user_a", "case_9a8b7c6d") in by_actor
        assert ("user_a", "doc_11223344") in by_actor
        assert not any(a == "unauth" for a, _ in by_actor)
    finally:
        srv.shutdown()
        srv.server_close()


def test_turn47_final_gate_evidence_pack_lint_overlap_and_verdict_errors(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    import gzip
    from hackbot.surfaces.web.driver import WebSurfaceDriver
    from hackbot.surfaces.web.pipeline import prepare_final_gate_candidate

    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://fg-t47.example/", run_id="run_t47_fg")
    tmp_cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    for fid, actor, status, req_b, resp_b in (
        ("flow_proof_1", "user_b", 200, '{"id":"case_1"}', '{"secret":"leaked_value_123"}'),
        ("flow_ctrl_1", "user_b", 403, '{"id":"case_1"}', '{"error":"forbidden"}'),
    ):
        fpath = tmp_cfg.flows_dir / f"{fid}.json.gz"
        with gzip.open(fpath, "wt", encoding="utf-8") as gz:
            gz.write(
                json.dumps(
                    {
                        "url": "https://fg-t47.example/api/v1/cases/case_1",
                        "method": "POST",
                        "actor": actor,
                        "status": status,
                        "request_body": req_b,
                        "response_body": resp_b,
                    }
                )
            )
        store.insert_observation(
            Observation(
                flow_id=fid,
                ts="2026-12-08T08:00:00Z",
                target_id=tid,
                actor_profile=actor,
                host="fg-t47.example",
                method="POST",
                path_shape="/api/v1/cases/{id}",
                status=status,
                content_type="application/json",
                body_hash=f"h_{fid}",
                body_len=6,  # intentionally stale vs actual response_body len
                flow_file_ref=str(fpath),
                entities_json='{"signals":["CROSS_ACTOR"]}',
                scope_status="in_scope",
            )
        )

    # Create two overlapping candidates sharing flow_proof_1
    run_row = store.get_run("run_t47_fg")
    assert run_row is not None
    cid1 = store.add_candidate(
        target_id=tid,
        reporter=run_row,
        title="Primary IDOR",
        locations=["POST /api/v1/cases/{id}"],
        shipped_version="live",
        attacker_story="Cross-tenant read",
    )
    cid2 = store.add_candidate(
        target_id=tid,
        reporter=run_row,
        title="Duplicate IDOR",
        locations=["POST /api/v1/cases/{id}"],
        shipped_version="live",
        attacker_story="Cross-tenant read",
    )
    for cid in (cid1, cid2):
        store.add_verdict(
            cand_id=cid,
            run=run_row,
            verdict="proved",
            reason="Proved",
            proof_artifacts_json=json.dumps({"proof_flows": ["flow_proof_1"], "control_flows": ["flow_ctrl_1"]}),
            severity="medium",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            cwe="CWE-639",
        )

    draft_md = "# Duplicate IDOR\n\nDigest 9307...e10c leaked.\n"
    store.set_draft(cand_id=cid2, run_id="run_t47_fg", title="Duplicate IDOR", markdown=draft_md)

    fg_run = Run(
        run_id="run_t47_fg_gate",
        target_id=tid,
        role="final_gate",
        harness="droid",
        model_id="test",
        model_family="gemini",
        script_mode="on",
        status="running",
        cap_token_hash=hash_cap_token("tok_t47_fg_gate"),
        started_at=utc_now_iso(),
        last_progress_at=utc_now_iso(),
    )
    store.insert_run(fg_run)
    cand2_row = store.get_candidate(cid2)
    fg_run_row = store.get_run("run_t47_fg_gate")
    assert cand2_row is not None and fg_run_row is not None

    msg = prepare_final_gate_candidate(store, tmp_cfg, tid, cand2_row, fg_run_row)
    ev_path = tmp_cfg.work_dir / tid / "notes" / "final_gate" / "run_t47_fg_gate" / f"evidence-{cid2}.json"
    assert ev_path.is_file()
    ev = json.loads(ev_path.read_text(encoding="utf-8"))
    assert len(ev["proof_flows"]) == 1
    assert ev["proof_flows"][0]["body_len"] == len('{"secret":"leaked_value_123"}')
    assert ev["proof_flows"][0]["ts"] == "2026-12-08T08:00:00Z"
    assert len(ev["control_flows"]) == 1
    assert any(o["cand_id"] == cid1 for o in ev["overlapping_candidates"])
    assert ev["draft_lint"]["ok"] is False
    assert any(i["kind"] == "truncated_hex" for i in ev["draft_lint"]["issues"])
    assert f"evidence-{cid2}.json" in msg and "do NOT anchor on hunter `shared/attack-targets.md`" in msg

    # lint_report_text catches CVSS/Severity mismatch and warns on missing §8 sections
    mismatch = lint_report_text(
        "# Finding\n\nSeverity: Low\nCVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N\n\nSummary line.\nDetail line.\n"
    )
    assert mismatch["ok"] is False
    assert any(i["kind"] == "cvss_severity_mismatch" for i in mismatch["issues"])
    assert any("missing recommended §8 section" in w for w in mismatch.get("warnings", []))

    # validate_proof rejects overlap between proof_flows and control_flows
    drv = WebSurfaceDriver()
    with pytest.raises(ValueError, match="proof_flows and control_flows must be disjoint"):
        drv.validate_proof(
            tmp_cfg,
            store,
            run_row,
            cand2_row,
            {"proof_flows": ["flow_proof_1"], "control_flows": ["flow_proof_1"]},
        )

    # _op_verdict gives clear error when YAML frontmatter fences are missing
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a, **k: {"status": 200, "headers": {}, "body": ""})
    bad_v = tmp_cfg.work_dir / tid / "notes" / "web_deep" / "verdict-bad.md"
    bad_v.parent.mkdir(parents=True, exist_ok=True)
    bad_v.write_text("# Verdict\nNo YAML frontmatter here.\n", encoding="utf-8")
    vres = gw.handle_rpc({"token": tok, "op": "verdict", "cand_id": cid1, "verdict_file": str(bad_v)})
    assert vres["ok"] is False and "missing YAML frontmatter" in vres["error"]


def test_turn47_stage0_robots_race_noop_autorize_public_json_and_fk_graft(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hackbot.surfaces.web import race as web_race
    from hackbot.surfaces.web.sweep import ParameterSweeper

    # 1. Stage-0 saves /robots.txt as robots.txt (never robots.txt.txt)
    class RobotsHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/robots.txt":
                raw = b"User-agent: *\nDisallow: /internal\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            raw = b"<html><body>home</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), RobotsHandler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        tid_r, _ = _seed_target_and_run(store, tmp_cfg, base_url, run_id="run_t47_rob")
        monkeypatch.setattr(stage0, "_resolve_bin", lambda _p: None)
        monkeypatch.setattr(stage0.BrowserABroker, "run_action", lambda self, *a, **kw: {"ok": True, "flow_ids": [], "dom_text": ""})
        stage0.collect_live_stage0(store, tmp_cfg, tid_r, enable_network=True, allow_local_fixture_scope=True, max_well_known=5)
        pages_dir = tmp_cfg.work_dir / tid_r / "shared" / "site-repo" / "pages"
        assert (pages_dir / "robots.txt").is_file()
        assert not (pages_dir / "robots.txt.txt").exists()
    finally:
        srv.shutdown()
        srv.server_close()

    # 2. race.py suppresses RACE_MULTI_SUCCESS on negative noop 2xx JSON, but keeps it on genuine 2xx
    tid_rc, tok_rc = _seed_target_and_run(store, tmp_cfg, "https://race-t47.example/", run_id="run_t47_rc")
    store.save_session(tid_rc, "user_a", cookies={"s": "a"}, headers={}, status="valid")

    async def noop_async_http(method: str, url: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"replacement_available": false}'}

    gw_noop = GatewayHandler(
        store,
        config=tmp_cfg,
        async_http_transport=noop_async_http,
        dns_resolver=lambda host, port=443, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    rc_noop = gw_noop.handle_rpc(
        {"token": tok_rc, "op": "race", "url": "https://race-t47.example/api/v1/replace", "method": "POST", "actor": "user_a", "count": 4}
    )
    assert rc_noop["ok"] is True and rc_noop["success_count"] == 4
    assert not any(s.startswith("RACE_MULTI_SUCCESS") for s in rc_noop["signals"])

    async def real_async_http(method: str, url: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"redeemed": true, "id": 42}'}

    gw_real = GatewayHandler(
        store,
        config=tmp_cfg,
        async_http_transport=real_async_http,
        dns_resolver=lambda host, port=443, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    rc_real = gw_real.handle_rpc(
        {"token": tok_rc, "op": "race", "url": "https://race-t47.example/api/v1/redeem", "method": "POST", "actor": "user_a", "count": 3}
    )
    assert rc_real["ok"] is True and any(s == "RACE_MULTI_SUCCESS:3" for s in rc_real["signals"])

    # 3. autorize_replay classifies public unauth 200 JSON /api/v1/health under public_count
    import gzip

    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://sweeper-t47.example/", run_id="run_t47_sw")
    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={}, status="valid")
    store.save_session(tid, "user_b", cookies={"s": "b"}, headers={}, status="valid")
    tmp_cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    hfpath = tmp_cfg.flows_dir / "flow_health_1.json.gz"
    with gzip.open(hfpath, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps({"url": "https://sweeper-t47.example/api/v1/health", "method": "GET", "status": 200, "response_body": '{"status":"ok"}'}))
    store.insert_observation(
        Observation(
            flow_id="flow_health_1",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            host="sweeper-t47.example",
            method="GET",
            path_shape="/api/v1/health",
            status=200,
            content_type="application/json",
            body_hash="hb1",
            body_len=15,
            flow_file_ref=str(hfpath),
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    sweeper = ParameterSweeper(store)

    def health_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        return {"ok": True, "status": 200, "body": '{"status":"ok"}', "flow_id": f"f_{actor}"}

    ares = sweeper.autorize_replay(tid, health_caller, owner_actor="user_a", probe_actors=("unauth", "user_b"))
    assert ares["public_count"] == 1 and ares["suspicious_count"] == 0

    # 4. fk-graft auto-sets Content-Type: application/json and fails loud on 415
    from hackbot.core.models import ActorObject

    store.insert_actor_object(
        ActorObject(
            obj_id="obj_t47_1",
            target_id=tid,
            actor="user_a",
            entity_type="case",
            field_name="case_id",
            value="case_owner_1",
            created_at=utc_now_iso(),
        )
    )
    seen_headers: list[dict[str, str]] = []

    def fk_transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        seen_headers.append(dict(headers))
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok":true}'}

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=fk_transport,
        dns_resolver=lambda host, port=443, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    fk_ok = gw.handle_rpc(
        {
            "token": tok,
            "op": "sweep",
            "mode": "fk-graft",
            "url": "https://sweeper-t47.example/api/v1/transfers",
            "method": "POST",
            "body": '{"case_id": "case_mine"}',
        }
    )
    assert fk_ok["ok"] is True and fk_ok["grafted_fields"][0]["field"] == "case_id"
    assert fk_ok["grafted_fields"][0]["to"] == "case_owner_1"
    assert any(h.get("Content-Type") == "application/json" for h in seen_headers)

    gw_415 = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=lambda *a, **k: {"status": 415, "headers": {"content-type": "application/json"}, "body": '{"error":"unsupported"}'},
        dns_resolver=lambda host, port=443, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    fk_415 = gw_415.handle_rpc(
        {
            "token": tok,
            "op": "sweep",
            "mode": "fk-graft",
            "url": "https://sweeper-t47.example/api/v1/transfers",
            "method": "POST",
            "body": '{"case_id": "case_mine"}',
        }
    )
    assert fk_415["ok"] is False and "415" in str(fk_415.get("error", ""))


def test_turn47_req_validation_probe_truncation_early_stop_and_obs_fidelity(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    import gzip
    from hackbot.cli import HbError

    parser = build_parser()
    # 1. --max-body default bumped to 16384
    parsed_ok = parser.parse_args(["req", "GET", "https://example.com/"])
    assert parsed_ok.max_body == 16384

    # 2. Invalid --json rejected before sending
    parsed_bad_json = parser.parse_args(["req", "POST", "https://example.com/", "--json", "undefined"])
    with pytest.raises(HbError, match="invalid --json payload"):
        _req_cmd(parsed_bad_json)

    # 3. Conflicting body flags rejected
    parsed_conflict = parser.parse_args(["req", "POST", "https://example.com/", "--json", '{"a":1}', "--body", "raw"])
    with pytest.raises(HbError, match="conflicting body flags"):
        _req_cmd(parsed_conflict)

    # 4. hb probe reports supplied/truncated and early-stops on 3 identical 401 header collapses
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://probe-t47.example/", run_id="run_t47_prb")
    store.save_session(tid, "user_a", cookies={"s": "1"}, headers={}, status="valid")
    calls = {"n": 0}

    def auth_gated_transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        calls["n"] += 1
        return {"status": 401, "headers": {"content-type": "application/json"}, "body": '{"error":"unauthorized"}'}

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=auth_gated_transport,
        dns_resolver=lambda host, port=443, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    fake_clock = {"t": 1000.0}
    def _tick() -> float:
        fake_clock["t"] += 2.0
        return fake_clock["t"]
    gw.guard.clock = _tick
    pr_hdr = gw.handle_rpc(
        {
            "token": tok,
            "op": "probe",
            "url": "https://probe-t47.example/api/v1/admin",
            "header_name": "X-Role",
            "values": [f"v{i}" for i in range(30)],
        }
    )
    assert pr_hdr["ok"] is True
    assert pr_hdr["supplied"] == 30 and pr_hdr["truncated"] is True
    assert pr_hdr["total_sent"] == 3 and pr_hdr["stopped_reason"] == "auth_gated_early_stop"

    pr_paths = gw.handle_rpc(
        {
            "token": tok,
            "op": "probe",
            "url": "https://probe-t47.example/api",
            "paths": [f"p{i}" for i in range(45)],
        }
    )
    assert pr_paths["ok"] is True and pr_paths["supplied"] == 45 and pr_paths["truncated"] is True

    # 5. obs get returns ts + accurate body_len on flow, and obs list --body-grep matches request_body
    tmp_cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    fpath = tmp_cfg.flows_dir / "flow_reqgrep_1.json.gz"
    resp_body = '{"status":"accepted","detail":"ok"}'
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        gz.write(
            json.dumps(
                {
                    "url": "https://probe-t47.example/api/v1/import",
                    "method": "POST",
                    "actor": "user_a",
                    "status": 200,
                    "request_body": '{"marker":"unique_req_needle_987"}',
                    "response_body": resp_body,
                }
            )
        )
    store.insert_observation(
        Observation(
            flow_id="flow_reqgrep_1",
            ts="2026-12-08T09:00:00Z",
            target_id=tid,
            actor_profile="user_a",
            host="probe-t47.example",
            method="POST",
            path_shape="/api/v1/import",
            status=200,
            content_type="application/json",
            body_hash="h_reqgrep",
            body_len=6,
            flow_file_ref=str(fpath),
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    og = gw.handle_rpc({"token": tok, "op": "obs", "action": "get", "flow_id": "flow_reqgrep_1"})
    assert og["ok"] is True
    assert og["flow"]["ts"] == "2026-12-08T09:00:00Z"
    assert og["flow"]["body_len"] == len(resp_body.encode("utf-8"))

    ol = gw.handle_rpc({"token": tok, "op": "obs", "action": "list", "body_grep": "unique_req_needle_987"})
    assert ol["ok"] is True and len(ol["observations"]) == 1 and ol["observations"][0]["flow_id"] == "flow_reqgrep_1"


def test_turn48_verdict_report_handoff_warning_budget_and_held_status(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    import gzip
    import sqlite3
    from hackbot.surfaces.web.pipeline import prepare_final_gate_candidate

    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://t48-handoff.example/", run_id="run_t48_deep")
    tmp_cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    for fid in ("flow_t48_p", "flow_t48_c"):
        fpath = tmp_cfg.flows_dir / f"{fid}.json.gz"
        with gzip.open(fpath, "wt", encoding="utf-8") as gz:
            gz.write(json.dumps({"url": "https://t48-handoff.example/api/x", "method": "POST", "status": 200, "response_body": "{}"}))
        store.insert_observation(
            Observation(
                flow_id=fid, ts=utc_now_iso(), target_id=tid, actor_profile="user_a",
                host="t48-handoff.example", method="POST", path_shape="/api/x", status=200,
                content_type="application/json", body_hash=f"h_{fid}", body_len=2,
                flow_file_ref=str(fpath), entities_json="{}", scope_status="in_scope",
            )
        )

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a, **k: {"status": 200, "headers": {}, "body": ""})
    # 1. candidate add hides budget clock for hunters while >15m remain (Turn-83/85 clock hiding)
    c1 = gw.handle_rpc({
        "token": tok, "op": "candidate", "action": "add", "title": "Full Draft Bug",
        "at": ["POST /api/x"], "version": "live", "story": "Short story",
    })
    assert c1["ok"] is True and "budget" not in c1

    notes = tmp_cfg.work_dir / tid / "notes" / "web_deep"
    notes.mkdir(parents=True, exist_ok=True)
    rep1 = notes / "report-1-full.md"
    rep1.write_text(
        "# Full Draft Bug\n\n## Severity\nSeverity: Medium\nCVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N = 5.0\nCWE-639\n\n"
        "## Steps to Reproduce\n1. Send POST /api/x\n\n## Negative Control\n403 denied\n\n## Impact\nCross-tenant read.\n",
        encoding="utf-8",
    )
    # Passing --report stores the full draft for final_gate (no warning)
    v1 = gw.handle_rpc({
        "token": tok, "op": "verdict", "cand_id": c1["cand_id"], "verdict": "proved",
        "reason": "Proved", "proof_flows": ["flow_t48_p"], "control_flows": ["flow_t48_c"],
        "severity": "medium", "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N", "cwe": "CWE-639",
        "report": str(rep1),
    })
    assert v1["ok"] is True and "warning" not in v1 and "budget" not in v1

    # Omitting --report warns the hunter clearly
    c2 = gw.handle_rpc({
        "token": tok, "op": "candidate", "action": "add", "title": "No Report Bug",
        "at": ["POST /api/y"], "version": "live", "story": "Short story 2",
    })
    v2 = gw.handle_rpc({
        "token": tok, "op": "verdict", "cand_id": c2["cand_id"], "verdict": "proved",
        "reason": "Proved", "proof_flows": ["flow_t48_p"], "control_flows": ["flow_t48_c"],
        "severity": "medium", "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N", "cwe": "CWE-639",
    })
    assert v2["ok"] is True and "no --report attached" in str(v2.get("warning", ""))

    # final_gate receives full 8-section draft for c1 and sets status='held' on --file hold
    fg_tok = "tok_t48_fg"
    store.insert_run(
        Run(
            run_id="run_t48_fg", target_id=tid, role="final_gate", harness="droid",
            model_id="test", model_family="gemini", script_mode="on", status="running",
            cap_token_hash=hash_cap_token(fg_tok), started_at=utc_now_iso(), last_progress_at=utc_now_iso(),
        )
    )
    prepare_final_gate_candidate(store, tmp_cfg, tid, store.get_candidate(c1["cand_id"]), store.get_run("run_t48_fg"))
    fg_rep = tmp_cfg.work_dir / tid / "notes" / "final_gate" / "run_t48_fg" / f"report-{c1['cand_id']}.md"
    assert not fg_rep.exists(), "draft report must stay withheld before hb prior"
    pr = gw.handle_rpc({
        "token": fg_tok, "op": "prior", "cand_id": c1["cand_id"], "stance": "unsure", "severity": "medium",
        "view": "Independent check of proof flow and negative control before reading the draft report.",
    })
    assert pr["ok"] is True
    assert "## Steps to Reproduce" in fg_rep.read_text(encoding="utf-8")

    fg_v = gw.handle_rpc({
        "token": fg_tok, "op": "verdict", "cand_id": c1["cand_id"], "verdict": "proved",
        "reason": "Needs stronger pre/post read", "proof_flows": ["flow_t48_p"], "control_flows": ["flow_t48_c"],
        "severity": "medium", "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N", "cwe": "CWE-639",
        "report": str(fg_rep), "file": "hold", "hold_reason": "Missing pre-escalation read",
    })
    assert fg_v["ok"] is True and "-> held" in fg_v["message"]
    assert store.get_candidate(c1["cand_id"])["status"] == "held"
    assert store.report_for(c1["cand_id"])["neon_verdict"] == "HOLD"

    # Legacy pre-v8 DB without user_version=8 fails fast on HuntStore init (no table-rebuild migrations)
    leg_db = tmp_path / "legacy_held.sqlite"
    c_leg = sqlite3.connect(leg_db)
    c_leg.execute(
        """
        CREATE TABLE candidates (
            cand_id INTEGER PRIMARY KEY, target_id TEXT NOT NULL, reporter_run_id TEXT NOT NULL,
            reporter_session_id TEXT NOT NULL, reporter_title TEXT NOT NULL, title TEXT NOT NULL,
            locations_json TEXT NOT NULL, shipped_version TEXT NOT NULL,
            repo_commits_json TEXT NOT NULL DEFAULT '{}', attacker_story TEXT NOT NULL,
            already_checked TEXT NOT NULL DEFAULT '', new_evidence TEXT NOT NULL DEFAULT '',
            chain_of_json TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN (
                'queued','proving','checking','tiebreak','verifying','final_gate','closed','reported','unproved')),
            final_by TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        """
    )
    c_leg.commit()
    c_leg.close()
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version"):
        HuntStore(leg_db, config=tmp_cfg)
    ddl = store.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='candidates'").fetchone()[0]
    assert "'held'" in ddl


def test_turn48_cvss_score_mismatch_lint_and_evidence_pack_flow_overlap_cookie_redact(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    import gzip
    from hackbot.surfaces.web.pipeline import prepare_final_gate_candidate

    # 1. lint_report_text catches wrong prose CVSS scores (4.6 vs 5.0 and 5.9 vs 6.4)
    bad_c3 = lint_report_text(
        "# Finding\n\n- **Severity:** Medium\n- **CVSS 3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N` = 4.6\n"
    )
    assert bad_c3["ok"] is False
    assert any(i["kind"] == "cvss_score_mismatch" and "4.6" in i["match"] and "5.0" in i["match"] for i in bad_c3["issues"])

    bad_c4 = lint_report_text(
        "# Finding\n\n- **Severity:** Medium\n- **CVSS 3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N` (5.9)\n"
    )
    assert bad_c4["ok"] is False
    assert any(i["kind"] == "cvss_score_mismatch" and "5.9" in i["match"] and "6.4" in i["match"] for i in bad_c4["issues"])

    good_c3 = lint_report_text(
        "# Finding\n\n- **Severity:** Medium\n- **CVSS 3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N` = 5.0\n"
    )
    assert good_c3["ok"] is True

    # 2. evidence-<N>.json detects shared_flows across disjoint locations AND redacts Cookie/Set-Cookie values
    tid, _tok = _seed_target_and_run(store, tmp_cfg, "https://t48-pack.example/", run_id="run_t48_pk")
    tmp_cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    fpath = tmp_cfg.flows_dir / "flow_shared_1.json.gz"
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        gz.write(
            json.dumps(
                {
                    "url": "https://t48-pack.example/api/pack",
                    "method": "GET",
                    "actor": "user_c",
                    "status": 200,
                    "request_headers": {"Cookie": "session=supersecretcookie123456; theme=dark"},
                    "response_headers": {"Set-Cookie": "session=newsecret987654; Path=/; HttpOnly; Secure"},
                    "response_body": '{"ok":true}',
                }
            )
        )
    store.insert_observation(
        Observation(
            flow_id="flow_shared_1", ts=utc_now_iso(), target_id=tid, actor_profile="user_c",
            host="t48-pack.example", method="GET", path_shape="/api/pack", status=200,
            content_type="application/json", body_hash="hs1", body_len=11,
            flow_file_ref=str(fpath), entities_json="{}", scope_status="in_scope",
        )
    )
    run_row = store.get_run("run_t48_pk")
    cid1 = store.add_candidate(
        target_id=tid, reporter=run_row, title="Endpoint A", locations=["POST /api/a"],
        shipped_version="live", attacker_story="Story A",
    )
    cid2 = store.add_candidate(
        target_id=tid, reporter=run_row, title="Endpoint B", locations=["POST /api/b"],
        shipped_version="live", attacker_story="Story B",
    )
    for cid in (cid1, cid2):
        store.add_verdict(
            cand_id=cid, run=run_row, verdict="proved", reason="Proved",
            proof_artifacts_json=json.dumps({"proof_flows": ["flow_shared_1"], "control_flows": []}),
            severity="medium", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N", cwe="CWE-639",
        )
    store.insert_run(
        Run(
            run_id="run_t48_pk_fg", target_id=tid, role="final_gate", harness="droid",
            model_id="test", model_family="gemini", script_mode="on", status="running",
            cap_token_hash=hash_cap_token("tok_t48_pk_fg"), started_at=utc_now_iso(), last_progress_at=utc_now_iso(),
        )
    )
    prepare_final_gate_candidate(store, tmp_cfg, tid, store.get_candidate(cid2), store.get_run("run_t48_pk_fg"))
    ev = json.loads((tmp_cfg.work_dir / tid / "notes" / "final_gate" / "run_t48_pk_fg" / f"evidence-{cid2}.json").read_text(encoding="utf-8"))
    assert any(o["cand_id"] == cid1 and "flow_shared_1" in o.get("shared_flows", []) for o in ev["overlapping_candidates"])
    pf = ev["proof_flows"][0]
    assert "supersecretcookie123456" not in json.dumps(pf)
    assert "newsecret987654" not in json.dumps(pf)
    assert pf["request_headers"]["Cookie"] == "session=[REDACTED]; theme=[REDACTED]"
    assert pf["response_headers"]["Set-Cookie"] == "session=[REDACTED]; Path=/; HttpOnly; Secure"


def test_turn48_proxy_excludes_direct_objects_surfaces_high_signals_and_csrf_form_inject(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_forms: list[str] = []

    class AppHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/form":
                body = b'<html><form><input value="tok_abc_999" type="hidden" name="_csrf"></form></html>'
                ct = "text/html"
            elif self.path == "/account":
                body = b'<html><p>Debug config leaked: AKIAIOSFODNN7EXAMPLE</p></html>'
                ct = "text/html"
            else:
                body = json.dumps({"account_id": "acct_direct_999"}).encode()
                ct = "application/json"
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(n).decode("utf-8", errors="replace")
            seen_forms.append(raw)
            if "_csrf=tok_abc_999" in raw:
                body = b'{"ok":true}'
                self.send_response(200)
            else:
                body = b'{"error":"csrf_missing"}'
                self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), AppHandler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        tid, _tok = _seed_target_and_run(store, tmp_cfg, base_url, run_id="run_t48_px")
        store.save_session(tid, "user_a", cookies={"sid": "alice"}, headers={}, status="valid")
        proxy = WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)

        async def _run() -> dict[str, str]:
            await proxy.start()
            try:
                import httpx

                async with httpx.AsyncClient(proxy=proxy.url, trust_env=False) as client:
                    # Unattributed direct JSON must NOT harvest into actor_objects
                    r_dir = await client.get(f"{base_url}/api/signup")
                    assert r_dir.status_code == 200
                    # High-signal marker in HTML body stamps X-HB-Signals & X-HB-New-Signal
                    r_acc = await client.get(f"{base_url}/account", headers={"X-HB-Actor": "user_a"})
                    assert r_acc.status_code == 200
                    hdrs = {k.lower(): v for k, v in r_acc.headers.items()}
                    # Second fetch of same marker keeps X-HB-Signals but does NOT re-emit X-HB-New-Signal
                    r_acc2 = await client.get(f"{base_url}/account", headers={"X-HB-Actor": "user_a"})
                    assert "x-hb-signals" in {k.lower() for k in r_acc2.headers}
                    assert "x-hb-new-signal" not in {k.lower() for k in r_acc2.headers}
                    return hdrs
            finally:
                await proxy.stop()

        acc_hdrs = asyncio.run(_run())
        assert "AWS_ACCESS_KEY" in acc_hdrs.get("x-hb-signals", "")
        assert "AWS_ACCESS_KEY" in acc_hdrs.get("x-hb-new-signal", "")

        # direct signup ID was excluded from actor_objects
        objs = store.list_actor_objects(tid)
        assert not any(r["actor"] == "direct" for r in objs)

        # compact_brief surfaces HIGH_SIGNALS even if a script discarded the HTML body
        brief = store.compact_brief(tid)
        assert "HIGH_SIGNALS:" in brief and "AWS_ACCESS_KEY" in brief

        # hb req --csrf-from injects matched HTML input field (_csrf=tok_abc_999) into --form body!
        monkeypatch.delenv("HTTP_PROXY", raising=False)
        monkeypatch.delenv("HTTPS_PROXY", raising=False)
        parser = build_parser()
        parsed = parser.parse_args(["req", "POST", f"{base_url}/submit", "--form", "pref=paper", "--csrf-from", "/form"])
        res = _req_cmd(parsed)
        assert res["ok"] is True and res["status"] == 200
        assert any("_csrf=tok_abc_999" in f and "pref=paper" in f for f in seen_forms)
    finally:
        srv.shutdown()
        srv.server_close()


def test_turn49_cdn_cache_headers_preserved_semantic_delta_tap_and_stage0_microskill_hint(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.surfaces.web.driver import compile_surface_dossier

    # 1. strip_cdn_noise_headers preserves Web Cache Deception/Poisoning oracle headers while stripping CDN telemetry
    hdrs = {
        "CF-Cache-Status": "HIT",
        "X-Cache": "Hit from cloudfront",
        "X-Cache-Hits": "3",
        "CF-Ray": "abc123",
        "Report-To": '{"group":"cf-nel"}',
        "NEL": '{"success_fraction":0}',
        "X-Timer": "S12345",
        "Content-Type": "text/html",
    }
    clean = web_ops.strip_cdn_noise_headers(hdrs)
    assert clean.get("CF-Cache-Status") == "HIT"
    assert clean.get("X-Cache") == "Hit from cloudfront"
    assert clean.get("X-Cache-Hits") == "3"
    assert "CF-Ray" not in clean and "Report-To" not in clean and "NEL" not in clean and "X-Timer" not in clean

    # 2. Stateful semantic response-delta tap catches UNKNOWN-format leaks & new links with zero regexes,
    #    ignores rotating hidden _csrf tokens, and ignores unrelated templates (<30% overlap).
    call_idx = {"n": 0}

    class DeltaHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            call_idx["n"] += 1
            n = call_idx["n"]
            if n == 1:
                body = (
                    b'<html><body><nav><a href="/home">Home</a><a href="/account">Account</a></nav>'
                    b'<h1>My Account</h1><p>Member since 2024</p><p>Plan: Standard</p>'
                    b'<form><input type="hidden" name="_csrf" value="aaaa1111bbbb2222"></form></body></html>'
                )
            elif n == 2:
                # Only hidden _csrf changed -> must NOT emit delta
                body = (
                    b'<html><body><nav><a href="/home">Home</a><a href="/account">Account</a></nav>'
                    b'<h1>My Account</h1><p>Member since 2024</p><p>Plan: Standard</p>'
                    b'<form><input type="hidden" name="_csrf" value="cccc3333dddd4444"></form></body></html>'
                )
            elif n == 3:
                # Unknown-format leak + newly unlocked admin link (NO regex covers "ZULU-99-OMEGA"!)
                body = (
                    b'<html><body><nav><a href="/home">Home</a><a href="/account">Account</a></nav>'
                    b'<h1>My Account</h1><p>Member since 2024</p><p>Plan: Standard</p>'
                    b'<p>Elevated operator panel: <a href="/admin/console">Console</a></p>'
                    b'<p>Internal clearance code: ZULU-99-OMEGA</p>'
                    b'<form><input type="hidden" name="_csrf" value="eeee5555ffff6666"></form></body></html>'
                )
            else:
                # Completely different error template (<30% overlap) -> must NOT spam delta
                body = b'<html><body><h1>Maintenance</h1><p>Service temporarily unavailable</p><p>Retry later</p><p>Status 503 page</p></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), DeltaHandler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        tid, _tok = _seed_target_and_run(store, tmp_cfg, base_url, run_id="run_t49_delta")
        store.save_session(tid, "user_a", cookies={"sid": "alice"}, headers={}, status="valid")
        proxy = WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)

        async def _run() -> list[dict[str, str]]:
            await proxy.start()
            try:
                import httpx

                out_hdrs: list[dict[str, str]] = []
                async with httpx.AsyncClient(proxy=proxy.url, trust_env=False) as client:
                    for _ in range(4):
                        r = await client.get(f"{base_url}/account", headers={"X-HB-Actor": "user_a"})
                        assert r.status_code == 200
                        out_hdrs.append({k.lower(): v for k, v in r.headers.items()})
                return out_hdrs
            finally:
                await proxy.stop()

        hdrs_list = asyncio.run(_run())
        assert "x-hb-delta" not in hdrs_list[0]  # baseline capture
        assert "x-hb-delta" not in hdrs_list[1]  # rotating _csrf only -> silent
        assert "x-hb-delta" in hdrs_list[2]
        assert "/admin/console" in hdrs_list[2]["x-hb-delta"]
        assert "ZULU-99-OMEGA" in hdrs_list[2]["x-hb-delta"]
        assert "x-hb-delta" not in hdrs_list[3]  # unrelated template (<30% overlap) -> silent

        brief = store.compact_brief(tid)
        assert "RESPONSE_DELTAS:" in brief
        assert "/admin/console" in brief and "ZULU-99-OMEGA" in brief
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. Stage-0 dossier emits 1-line Recommended Micro-Skills ONLY when matching stack signals exist
    tid_m, _ = _seed_target_and_run(store, tmp_cfg, "https://jwt-app.example/", run_id="run_t49_ms")
    store.save_session(
        tid_m, "user_a", cookies={}, headers={},
        jwt_raw="eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig123456", status="valid",
    )
    dpath = compile_surface_dossier(store, tid_m, tmp_cfg.work_dir / tid_m / "shared")
    dtext = dpath.read_text(encoding="utf-8")
    assert "Recommended Micro-Skills" in dtext and "`bb-web-jwt-proto`" in dtext

    # Plain app with no specialist stack emits 0 micro-skill lines
    tid_p, _ = _seed_target_and_run(store, tmp_cfg, "https://plain-ssr.example/", run_id="run_t49_plain")
    dplain = compile_surface_dossier(store, tid_p, tmp_cfg.work_dir / tid_p / "shared").read_text(encoding="utf-8")
    assert "Recommended Micro-Skills" not in dplain

    # 4. bb-web-graphql skill has zero forbidden var/twins/ references
    gql_skill = (Path(__file__).resolve().parents[2] / "skills" / "bb-web-graphql" / "SKILL.md").read_text(encoding="utf-8")
    assert "var/twins/" not in gql_skill


def test_turn50_monotonic_delta_active_alert_delivery_and_high_precision_microskills(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.surfaces.web.coverage import evaluate_web_coverage
    from hackbot.surfaces.web.driver import compile_surface_dossier

    # 1. Monotonic ID-normalized structural delta ignores per-user IDs & JSON value churn, fires once per structural change
    u1, l1 = web_ops.extract_semantic_units(
        '<html><body><h1>Account</h1><p>ID: acct_1111aaaa2222</p><a href="/clients/client_1111aaaa2222">Client</a>'
        '<p>Member since 2024</p><p>Plan: Standard</p><p>Region: EU</p></body></html>',
        "text/html",
    )
    base_u = {t for t, _ in u1}
    base_l = {t for t, _ in l1}
    # Different user's acct_* & client_* IDs must NOT emit delta
    u2, l2 = web_ops.extract_semantic_units(
        '<html><body><h1>Account</h1><p>ID: acct_9999ffff8888</p><a href="/clients/client_9999ffff8888">Client</a>'
        '<p>Member since 2024</p><p>Plan: Standard</p><p>Region: EU</p></body></html>',
        "text/html",
    )
    assert web_ops.compute_response_delta(base_u, base_l, u2, l2, mutate_baseline=True) is None
    # Newly unlocked admin link + role banner fires ONCE, then monotonic baseline silences repeat fetches
    u3, l3 = web_ops.extract_semantic_units(
        '<html><body><h1>Account</h1><p>ID: acct_9999ffff8888</p><a href="/clients/client_9999ffff8888">Client</a>'
        '<a href="/admin/console">Console</a><p>Member since 2024</p><p>Plan: Standard</p><p>Region: EU</p>'
        '<p>Operator notice: ZULU-99-OMEGA</p></body></html>',
        "text/html",
    )
    d_first = web_ops.compute_response_delta(base_u, base_l, u3, l3, mutate_baseline=True)
    assert d_first is not None and "/admin/console" in d_first.get("new_links", [])
    assert any("ZULU-99-OMEGA" in x for x in d_first.get("new_lines", []))
    assert web_ops.compute_response_delta(base_u, base_l, u3, l3, mutate_baseline=True) is None

    # JSON structural delta: empty -> set fires once; subsequent arbitrary text edits do NOT churn; role enum change DOES fire
    ju1, _ = web_ops.extract_semantic_units('{"role":"member","note":"","code":null,"items":[]}', "application/json")
    jbase = {t for t, _ in ju1}
    ju2, _ = web_ops.extract_semantic_units('{"role":"member","note":"first edit","code":null,"items":[]}', "application/json")
    assert web_ops.compute_response_delta(jbase, set(), ju2, [], mutate_baseline=True) is not None
    ju3, _ = web_ops.extract_semantic_units('{"role":"member","note":"second edit","code":null,"items":[]}', "application/json")
    assert web_ops.compute_response_delta(jbase, set(), ju3, [], mutate_baseline=True) is None
    ju4, _ = web_ops.extract_semantic_units('{"role":"officer","note":"second edit","code":null,"items":[]}', "application/json")
    d_role = web_ops.compute_response_delta(jbase, set(), ju4, [], mutate_baseline=True)
    assert d_role is not None and any("role=officer" in x for x in d_role.get("new_lines", []))

    # 2. Zero mid-hunt steering on candidate_add; Stop #1 safety net catches unreviewed alerts cleanly until hb obs get inspects them
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://alerts-t50.example/", run_id="run_t50_alerts")
    store.save_session(tid, "user_a", cookies={"sid": "a"}, headers={}, status="valid")
    tmp_cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    import gzip

    fpath = tmp_cfg.flows_dir / "flow_01T50ALERT000000000000001.json.gz"
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps({"url": "https://alerts-t50.example/account", "method": "GET", "status": 200, "response_body": "<p>Key: AKIAIOSFODNN7EXAMPLE</p>"}))
    store.insert_observation(
        Observation(
            flow_id="flow_01T50ALERT000000000000001",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            host="alerts-t50.example",
            method="GET",
            path_shape="/account",
            status=200,
            content_type="text/html",
            body_hash="h_alert_1",
            body_len=30,
            flow_file_ref=str(fpath),
            entities_json=json.dumps(
                {
                    "signals": ["AWS_ACCESS_KEY"],
                    "delta": {"new_links": ["/admin/console", "/admin/users"], "new_lines": ["Elevated admin panel"]},
                }
            ),
            scope_status="in_scope",
        )
    )
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a, **k: {"status": 200, "headers": {}, "body": ""})
    c1 = gw.handle_rpc(
        {
            "token": tok,
            "op": "candidate",
            "action": "add",
            "title": "Finding 1",
            "at": ["POST /api/prefs"],
            "story": "Unrelated finding 1.",
        }
    )
    assert c1["ok"] is True
    # Must NOT inject unreviewed_proxy_alerts mid-hunt (prevents steering the hunter mid-chain!)
    assert "unreviewed_proxy_alerts" not in c1

    # Stop #1 coverage hook catches the unreviewed flow right before quitting!
    cov_before = evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep")
    assert cov_before["block"] is True
    assert "flow_01T50ALERT000000000000001" in cov_before["reason"]
    assert len(cov_before.get("unreviewed_alerts") or []) == 1

    # Inspecting the flow via `hb obs get` records it durably so unreviewed_alerts clears to 0!
    obs_res = gw.handle_rpc({"token": tok, "op": "obs", "action": "get", "flow_id": "flow_01T50ALERT000000000000001"})
    assert obs_res["ok"] is True
    assert web_ops.find_unreviewed_proxy_alerts(
        store, tid, seen_flow_ids=web_ops.load_inspected_flows(tmp_cfg.var_dir, tid), require_strong_delta=True
    ) == []

    # 3. High-precision micro-skills: opaque Bearer token & /api/csrf-token do NOT trigger bb-web-jwt-proto;
    #    real 3-part JWT on `hb session set` DOES return recommended_skill="bb-web-jwt-proto";
    #    HTML form with `website` input DOES trigger bb-web-races-ssrf.
    tid_ms, tok_ms = _seed_target_and_run(store, tmp_cfg, "https://ms-t50.example/", run_id="run_t50_ms")
    gw_ms = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a, **k: {"status": 200, "headers": {}, "body": ""})
    s_opaque = gw_ms.handle_rpc(
        {"token": tok_ms, "op": "session_set", "actor": "user_a", "jwt_raw": "opaque_random_token_not_jwt_12345"}
    )
    assert s_opaque["ok"] is True and "recommended_skill" not in s_opaque
    store.merge_twin_sidecar(str(store.get_target(tid_ms)["program_id"]), "routes", ["/api/csrf-token"])
    assert web_ops.recommend_micro_skills(store, tid_ms) == []

    s_jwt = gw_ms.handle_rpc(
        {
            "token": tok_ms,
            "op": "session_set",
            "actor": "user_b",
            "jwt_raw": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MiJ9.sig123456",
        }
    )
    assert s_jwt["ok"] is True and s_jwt.get("recommended_skill") == "bb-web-jwt-proto"
    recs_with_form = web_ops.recommend_micro_skills(
        store,
        tid_ms,
        forms=[{"method": "POST", "action_path": "/profile", "fields": [{"name": "website", "type": "url"}]}],
    )
    rec_names = [r["skill"] for r in recs_with_form]
    assert "bb-web-jwt-proto" in rec_names and "bb-web-races-ssrf" in rec_names
    dtext = compile_surface_dossier(store, tid_ms, tmp_cfg.work_dir / tid_ms / "shared").read_text(encoding="utf-8")
    assert "`bb-web-jwt-proto`" in dtext


def test_turn52_prefixed_path_watchdog_evidence_redaction_fresh_gate_and_draft_history(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    import gzip
    from hackbot.core.redact import redact_text
    from hackbot.core.util import canonical_path_shape
    from hackbot.surfaces.web import pipeline as web_pipe
    from hackbot.surfaces.web import watchdog
    from hackbot.surfaces.web.driver import compile_surface_dossier

    # 1. canonical_path_shape normalizes prefixed hex IDs (box-*, br_*, conn_*) without breaking short slugs
    assert canonical_path_shape("/box-39c82b9ffbfebb6c4e6f/index.json") == "/:id/index.json"
    assert canonical_path_shape("/branches/br_64a66b360fabdecc/releases") == "/branches/:id/releases"
    assert canonical_path_shape("/api/v1/status") == "/api/v1/status"
    assert canonical_path_shape("/v1-beta/items") == "/v1-beta/items"

    # 2. Unicode ellipsis `…` caught by lint_report_text & cleanly redacted by redact_text (no mangled `[REDACTED]…6c95`)
    u_lint = lint_report_text("# T\nDigest: 7a4b\u20266c95\n")
    assert u_lint["ok"] is False and any(i["kind"] == "truncated_hex" for i in u_lint["issues"])
    red = redact_text("Authorization: Bearer 7a4b\u20266c95\n")
    assert "Authorization: Bearer [REDACTED]" in red and "\u20266c95" not in red

    # 3. surface-dossier.md §5 omits `hb jwt inspect|tamper` when no JWT/JWKS exists
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://t52-app.example/", run_id="run_t52_main")
    dtext = compile_surface_dossier(store, tid, tmp_cfg.work_dir / tid / "shared").read_text(encoding="utf-8")
    assert "hb jwt inspect|tamper" not in dtext

    # 4. evidence-<N>.json redacts Authorization, X-API-Key, Cookie, and JSON container_credential,
    #    and detects shared_objects overlap across candidates even when endpoints & flows differ!
    tmp_cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    f1 = tmp_cfg.flows_dir / "flow_01T52EV10000000000000001.json.gz"
    f2 = tmp_cfg.flows_dir / "flow_01T52EV20000000000000002.json.gz"
    with gzip.open(f1, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps({
            "url": "https://t52-app.example/connections/conn_496378a1cb77d3c2/reauthorise",
            "method": "POST",
            "status": 200,
            "request_headers": {"Authorization": "Bearer supersecretbearer123456", "X-API-Key": "k_live_999", "Cookie": "sid=abc123"},
            "request_body": json.dumps({"container_credential": "cred_secret_999", "binding_digest": "abc"}),
            "response_headers": {},
            "response_body": json.dumps({"job": {"id": "job_62551a15fc7979ba", "connection_id": "conn_496378a1cb77d3c2"}}),
        }))
    with gzip.open(f2, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps({
            "url": "https://t52-app.example/connections/jobs",
            "method": "GET",
            "status": 200,
            "request_headers": {"Authorization": "Bearer othersecret789012"},
            "request_body": None,
            "response_headers": {},
            "response_body": json.dumps({"jobs": [{"id": "job_62551a15fc7979ba", "connection_id": "conn_496378a1cb77d3c2"}]}),
        }))
    for fid, path_s, fpath in [
        ("flow_01T52EV10000000000000001", "/connections/:id/reauthorise", f1),
        ("flow_01T52EV20000000000000002", "/connections/jobs", f2),
    ]:
        store.insert_observation(
            Observation(
                flow_id=fid,
                ts=utc_now_iso(),
                target_id=tid,
                actor_profile="user_a",
                host="t52-app.example",
                method="GET",
                path_shape=path_s,
                status=200,
                content_type="application/json",
                body_hash=fid[-8:],
                body_len=120,
                flow_file_ref=str(fpath),
                entities_json="{}",
                scope_status="in_scope",
            )
        )
    run_row = store.get_run("run_t52_main")
    assert run_row is not None
    cid1 = store.add_candidate(
        target_id=tid, reporter=run_row, title="Cand 1", locations=["POST /connections/:id/reauthorise"],
        shipped_version="live", attacker_story="Takeover.", already_checked="", new_evidence="", chain_of=[],
    )
    store.add_verdict(
        cand_id=cid1, run=run_row, verdict="proved", reason="Proved.",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_01T52EV10000000000000001"], "control_flows": []}),
    )
    cid2 = store.add_candidate(
        target_id=tid, reporter=run_row, title="Cand 2", locations=["GET /connections/jobs"],
        shipped_version="live", attacker_story="Global jobs.", already_checked="", new_evidence="", chain_of=[],
    )
    store.add_verdict(
        cand_id=cid2, run=run_row, verdict="proved", reason="Proved.",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_01T52EV20000000000000002"], "control_flows": []}),
    )
    fg_notes = tmp_cfg.work_dir / tid / "notes" / "final_gate"
    fg_notes.mkdir(parents=True, exist_ok=True)
    rep1 = fg_notes / f"report-{cid1}.md"
    rep1.write_text("# Report 1\n", encoding="utf-8")
    p1, _ = web_pipe._build_final_gate_evidence_pack(
        store, tid, store.get_candidate(cid1), rep1, ["flow_01T52EV10000000000000001"], [], fg_notes
    )
    ev1 = json.loads(p1.read_text(encoding="utf-8"))
    pf1 = ev1["proof_flows"][0]
    assert pf1["request_headers"]["Authorization"] == "Bearer [REDACTED]"
    assert pf1["request_headers"]["X-API-Key"] == "[REDACTED]"
    assert pf1["request_headers"]["Cookie"] == "sid=[REDACTED]"
    assert "cred_secret_999" not in (pf1["request_body"] or "") and "[REDACTED]" in (pf1["request_body"] or "")
    assert any(o["cand_id"] == cid2 and "conn_496378a1cb77d3c2" in (o.get("shared_objects") or []) for o in ev1["overlapping_candidates"])

    # 5. drafts table preserves BOTH web_deep and final_gate drafts (PRIMARY KEY (cand_id, run_id))
    fg_run = Run(
        run_id="run_t52_fg",
        target_id=tid,
        role="final_gate",
        harness="droid",
        model_id="test",
        model_family="gemini",
        script_mode="on",
        status="running",
        cap_token_hash=hash_cap_token("tok_t52_fg"),
        started_at=utc_now_iso(),
        last_progress_at=utc_now_iso(),
    )
    store.insert_run(fg_run)
    store.set_draft(cand_id=cid1, run_id="run_t52_main", title="Hunter Draft", markdown="# Hunter\nbody")
    store.set_draft(cand_id=cid1, run_id="run_t52_fg", title="Final Gate Draft", markdown="# Gate\nbody")
    assert store.get_draft(cid1)["title"] == "Final Gate Draft"
    assert store.conn.execute("SELECT COUNT(*) FROM drafts WHERE cand_id=?", (cid1,)).fetchone()[0] == 2

    # 6. dispatch_fresh_final_gate closes completed idle final_gate and spawns a brand-new run for cand 2
    store.set_candidate_status(cid2, "tiebreak")
    spawned: list[str] = []

    class _FakeOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.outbox: list[tuple[str, str, str]] = []

        def idle(self, _run: Any) -> bool:
            return True

        def new_run(self, target_id: str, role: str) -> Any:
            rid = f"run_t52_fg_fresh_{len(spawned) + 1}"
            spawned.append(rid)
            store.insert_run(
                Run(
                    run_id=rid, target_id=target_id, role=role, harness="droid", model_id="test",
                    model_family="gemini", script_mode="on", status="running",
                    cap_token_hash=hash_cap_token(f"tok_{rid}"), started_at=utc_now_iso(), last_progress_at=utc_now_iso(),
                )
            )
            return store.get_run(rid)

    orch = _FakeOrch()
    web_pipe.dispatch_fresh_final_gate(orch, tid, [store.get_candidate(cid2)])
    assert store.get_run("run_t52_fg")["status"] == "done"
    assert len(spawned) == 1 and store.get_run(spawned[0])["current_cand_id"] == cid2

    # 7. GatewayHandler._execute_scoped_http omits empty `"signals": []` from entities_json
    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=lambda *a, **k: {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok":true}'},
        dns_resolver=lambda host, port=443, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    r_clean = gw._execute_scoped_http(dict(run_row), tid, "unauth", "GET", "https://t52-app.example/ping", None)
    assert r_clean["ok"] is True
    obs_ping = store.get_observation(r_clean["flow_id"])
    assert '"signals"' not in str(obs_ping["entities_json"])

    # 8. Watchdog blind_403_spray catches host-level 403 path guessing
    tid_w, _ = _seed_target_and_run(store, tmp_cfg, "https://store-t52.example/", run_id="run_t52_wd")
    now_ts = 1_800_000_000.0
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id='run_t52_wd'", (watchdog._iso_from_ts(now_ts - 600),))
    for idx in range(42):
        store.insert_observation(
            Observation(
                flow_id=f"flow_01T52WD{idx:018d}",
                ts=watchdog._iso_from_ts(now_ts - 120 + idx),
                target_id=tid_w,
                actor_profile="user_a",
                host="store-t52.example",
                method="GET",
                path_shape=f"/guess-{idx}/index.json",
                status=403,
                content_type="application/json",
                body_hash="h403",
                body_len=32,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )
    wd_res = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run("run_t52_wd"), now=now_ts, state={})
    assert wd_res is not None and wd_res[0] == "blind_403_spray"


def test_turn53_coverage_full_distinct_no_auth_ephemeral_redact_placeholder_crawl_order_and_prose_flow_lint(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.core.redact import redact_text
    from hackbot.surfaces.web.coverage import inventory_web_surface

    # 1. redact_text preserves placeholder `<container_credential>` and `[REDACTED]` while scrubbing real tokens
    assert redact_text("Authorization: Bearer <container_credential>") == "Authorization: Bearer <container_credential>"
    assert redact_text("Authorization: Bearer [REDACTED]") == "Authorization: Bearer [REDACTED]"
    assert redact_text("Authorization: Bearer supersecret123456") == "Authorization: Bearer [REDACTED]"
    assert redact_text("Authorization: rawsecret123456789") == "Authorization: [REDACTED]"

    # 2. inventory_web_surface queries ALL observations (no 2000-row cap) and excludes ephemeral `auth_*` sessions
    tid, _tok = _seed_target_and_run(store, tmp_cfg, "https://cov-t53.example/", run_id="run_t53_cov")
    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={}, status="valid")
    store.save_session(tid, "auth_deadbeef", cookies={"s": "ephem"}, headers={}, status="valid")
    store.insert_observation(
        Observation(
            flow_id="flow_01T53EARLY0000000000001",
            ts="2026-12-08T10:00:00Z",
            target_id=tid,
            actor_profile="user_a",
            host="cov-t53.example",
            method="GET",
            path_shape="/docs",
            status=200,
            content_type="text/html",
            body_hash="h_docs",
            body_len=20,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    inv = inventory_web_surface(store, tid)
    assert "auth_deadbeef" not in inv["configured_actors"]
    assert "auth_deadbeef" not in inv["untouched_actors"]
    assert "/docs" in inv["probed_route_groups"]

    # 3. lint_report_text catches nonexistent prose flow_id when existing_flow_ids is provided
    bad_md = "# Finding\n\nProof: flow_01T53EARLY0000000000001\nControl: flow_01NONEXISTENT000000000\n"
    lres = lint_report_text(bad_md, existing_flow_ids={"flow_01T53EARLY0000000000001"})
    assert lres["ok"] is False
    assert any(i["kind"] == "nonexistent_flow_id" and i["match"] == "flow_01NONEXISTENT000000000" for i in lres["issues"])
    assert not any(i["match"] == "flow_01T53EARLY0000000000001" for i in lres["issues"])

    # 4. hb crawl preserves insertion order with recommended_skills before pages/routes (not alphabetically buried)
    sample_crawl = {
        "ok": True,
        "actor": "user_a",
        "recommended_skills": [{"skill": "bb-web-races-ssrf", "reason": "transfer route"}],
        "pages_crawled": 1,
        "pages": [{"path": "/x" * 200}],
    }
    raw_out = json.dumps(sample_crawl, ensure_ascii=True)
    assert raw_out.index('"recommended_skills"') < raw_out.index('"pages"')


def test_turn54_unified_budget_helper_exposed_on_authenticated_status_and_candidate_list(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from datetime import datetime, timedelta, timezone
    from hackbot.core.util import compute_run_budget, resolve_hunt_budget_minutes
    from hackbot.surfaces.web.coverage import _remaining_hunt_minutes

    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://budget-t54.example/", run_id="run_t54_budget")
    # Pin started_at to exactly 20 minutes ago and write dynamic var/max-hunt-minutes override = 85
    started_20m_ago = (datetime.now(timezone.utc) - timedelta(minutes=20)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (started_20m_ago, "run_t54_budget"))
    store.conn.commit()
    tmp_cfg.var_dir.mkdir(parents=True, exist_ok=True)
    (tmp_cfg.var_dir / "max-hunt-minutes").write_text("85\n", encoding="utf-8")

    # 1. Single-source helper respects var/max-hunt-minutes over default config
    assert resolve_hunt_budget_minutes(tmp_cfg) == 85.0
    snap = compute_run_budget(tmp_cfg, started_20m_ago)
    assert snap is not None
    assert snap["budget_m"] == 85.0
    assert 19.8 <= snap["elapsed_m"] <= 20.5
    assert 64.5 <= snap["remaining_m"] <= 65.2

    # 2. Gateway RPC: unauthenticated host status omits budget; authenticated status & candidate_list include it
    gw = GatewayHandler(store)
    host_status = gw.handle_rpc({"op": "status"})
    assert host_status["ok"] is True
    assert "budget" not in host_status

    auth_status = gw.handle_rpc({"op": "status", "token": tok})
    assert auth_status["ok"] is True
    assert auth_status["budget"]["budget_m"] == 85.0
    assert 19.8 <= auth_status["budget"]["elapsed_m"] <= 20.5
    assert 64.5 <= auth_status["budget"]["remaining_m"] <= 65.2

    # Turn 85: hunter `candidate list` hides exact budget while remaining > 15m (status remains exact)
    cand_list = gw.handle_rpc({"op": "candidate", "action": "list", "token": tok})
    assert cand_list["ok"] is True
    assert "budget" not in cand_list

    # 3. compact_brief() hides exact clock while remaining > 15m (preventing mid-run countdown panic)
    #    and coverage._remaining_hunt_minutes() still reports the exact live 85m override
    brief = store.compact_brief(tid)
    assert "BUDGET: active (not low" in brief
    assert "remaining=" not in brief
    rem = _remaining_hunt_minutes(tmp_cfg, store, tid, role="web_deep")
    assert rem is not None and 64.5 <= rem <= 65.2


def test_turn55_verdict_guard_gate_isolation_coverage_outage_turn_errors_body_harvest_redaction_and_lint(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    import argparse
    import gzip
    import pytest
    from hackbot.cli import HbError, _report_cmd
    from hackbot.core.redact import redact_data
    from hackbot.runtime import pipeline as rt_pipe
    from hackbot.runtime.orchestrator import turn_errors
    from hackbot.surfaces.web import coverage as web_cov
    from hackbot.surfaces.web import pipeline as web_pipe

    # 1. record_web_verdict refuses hunter re-verdict on finalized candidate & add_report upserts cleanly
    tid, tok = _seed_target_and_run(store, tmp_cfg, "https://t55.example/", run_id="run_t55_hunter")
    hunter_run = store.get_run("run_t55_hunter")
    cid1 = store.add_candidate(
        target_id=tid, reporter=hunter_run, title="Cand 1", locations=["/staff-join"],
        shipped_version="live", attacker_story="story 1",
    )
    cid2 = store.add_candidate(
        target_id=tid, reporter=hunter_run, title="Cand 2", locations=["/reauth"],
        shipped_version="live", attacker_story="story 2",
    )
    fg_tok = "tok_run_t55_fg"
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id="run_t55_fg",
            target_id=tid,
            role="final_gate",
            harness="droid",
            model_id="claude-haiku-5-5",
            model_family="anthropic",
            script_mode="off",
            status="running",
            cap_token_hash=hash_cap_token(fg_tok),
            started_at=now,
            last_progress_at=now,
            current_cand_id=cid1,
        )
    )
    fg_run = store.get_run("run_t55_fg")
    msg, route = web_pipe.record_web_verdict(
        store, fg_run, cid1, "proved", "verified proof",
        report=("Cand 1", "# Cand 1\n\nBody text long enough to pass report_body check.\n"),
        filing=("approve", None),
        severity="medium", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", cwe="CWE-200",
    )
    assert route.status == "reported" and "reported" in msg
    assert store.get_candidate(cid1)["status"] == "reported"

    # Hunter attempting to re-verdict finalized Cand 1 must be refused without changing status!
    with pytest.raises(rt_pipe.VerdictRefused, match="already finalized"):
        web_pipe.record_web_verdict(store, hunter_run, cid1, "proved", "align score")
    assert store.get_candidate(cid1)["status"] == "reported"

    # Upserting report via add_report on an already-reported cand_id must NOT raise UNIQUE IntegrityError
    rid_again = store.add_report(
        cand_id=cid1, written_by="final_gate", title="Cand 1 Updated",
        markdown="# Cand 1 Updated\n", self_proved=False, auto_submit_after=None,
    )
    assert store.report_for(cid1)["report_id"] == rid_again
    assert store.report_for(cid1)["title"] == "Cand 1 Updated"

    # 2. final_gate candidate isolation: can inspect assigned cid1, cannot inspect cid2
    store.set_current_cand("run_t55_fg", cid1)
    gw = GatewayHandler(store)
    assert gw.handle_rpc({"op": "candidate", "action": "show", "token": fg_tok, "cand_id": cid1})["ok"] is True
    denied = gw.handle_rpc({"op": "candidate", "action": "show", "token": fg_tok, "cand_id": cid2})
    assert denied["ok"] is False and "isolation" in denied["error"]
    listed = gw.handle_rpc({"op": "candidate", "action": "list", "token": fg_tok})
    assert listed["ok"] is True and [c["cand_id"] for c in listed["candidates"]] == [cid1]

    # 3. coverage.py skips 0-assistant / provider-outage Stop hooks without burning stops or setting scout_ended_at
    outage_tp = tmp_path / "outage.jsonl"
    outage_tp.write_text(
        json.dumps({"type": "message", "message": {"role": "user", "content": [{"type": "text", "text": "Start hunt"}]}})
        + "\n"
        + json.dumps({"type": "message", "message": {"role": "user", "content": [{"type": "text", "text": "Unable to reach https://api.anthropic.com: EAI_AGAIN"}]}})
        + "\n",
        encoding="utf-8",
    )
    cov_res = web_cov.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep", run_id="run_t55_hunter", transcript_path=outage_tp)
    assert cov_res["block"] is False and cov_res.get("skipped_provider_error") is True
    assert not web_cov.state_path(tmp_cfg.var_dir, tid, run_id="run_t55_hunter").exists()
    assert store.get_target(tid)["scout_ended_at"] is None

    # 4. turn_errors scopes strictly to assistant entries AFTER the last user message
    stale_frame = {
        "reset": [
            {"role": "user", "parts": [{"kind": "text", "text": "prompt"}]},
            {"role": "assistant", "parts": [{"kind": "error", "message": "502 EAI_AGAIN"}]},
            {"role": "user", "parts": [{"kind": "text", "text": "Retry your last step"}]},
            {"role": "assistant", "parts": [{"kind": "text", "text": "Recovered cleanly"}]},
        ]
    }
    assert turn_errors(stale_frame) == []
    live_err_frame = {
        "reset": [
            {"role": "user", "parts": [{"kind": "text", "text": "Retry"}]},
            {"role": "assistant", "parts": [{"kind": "error", "message": "502 Bad Gateway"}]},
        ]
    }
    assert turn_errors(live_err_frame) == ["502 Bad Gateway"]

    # 5. body-schema flow object-ID harvesting + join_code/set_cookie redaction + verifier obs get --brief redaction
    flow_file = tmp_path / "flow_01T55BODY00000000000001.json.gz"
    flow_payload = {
        "url": "https://t55.example/connections/conn_11223344aabb",
        "method": "GET",
        "status": 200,
        "request_body": json.dumps({"password": "SuperSecretPassword123", "join_code": "JOIN-99887766"}),
        "response_headers": {"set-cookie": "session=rawsecretcookievalue123456; HttpOnly"},
        "body": json.dumps({
            "connection": {"id": "conn_11223344aabb", "branch_id": "br_99887766ccdd"},
            "container_credential": "a" * 64,
            "join_code": "JOIN-99887766",
        }),
    }
    with gzip.open(flow_file, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps(flow_payload))
    store.insert_observation(
        Observation(
            flow_id="flow_01T55BODY00000000000001",
            ts="2026-12-09T05:00:00Z",
            target_id=tid,
            actor_profile="user_a",
            host="t55.example",
            method="GET",
            path_shape="/connections/:id",
            status=200,
            content_type="application/json",
            body_hash="h_t55",
            body_len=120,
            flow_file_ref=str(flow_file),
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    redacted_obj = redact_data({"set_cookie": "s=1", "join_code": "JOIN-1234", "safe": "ok"})
    assert redacted_obj == {"set_cookie": "[REDACTED]", "join_code": "[REDACTED]", "safe": "ok"}

    # Cite proof flow on candidates before final_gate obs get (zero-trust assigned-candidate obs isolation)
    pa_json = json.dumps({"proof_flows": ["flow_01T55BODY00000000000001"]})
    store.add_verdict(cand_id=cid2, run=hunter_run, verdict="proved", reason="reauth", proof_artifacts_json=pa_json)
    store.add_verdict(cand_id=cid1, run=hunter_run, verdict="proved", reason="join", proof_artifacts_json=pa_json)

    # Verifier obs get --brief redacts secrets while hunter keeps raw values
    fg_brief = gw.handle_rpc({"op": "obs", "action": "get", "token": fg_tok, "flow_id": "flow_01T55BODY00000000000001", "brief": True})
    assert fg_brief["ok"] is True
    assert fg_brief["set_cookie"] == "[REDACTED]"
    assert "SuperSecretPassword123" not in (fg_brief["request_body_preview"] or "")
    assert "JOIN-99887766" not in (fg_brief["request_body_preview"] or "")
    assert ("a" * 64) not in (fg_brief["response_body_preview"] or "")
    hunter_brief = gw.handle_rpc({"op": "obs", "action": "get", "token": tok, "flow_id": "flow_01T55BODY00000000000001", "brief": True})
    assert "rawsecretcookievalue123456" in (hunter_brief["set_cookie"] or "")

    # Evidence pack harvests object IDs from `body`-schema flows and redacts join_code
    rep_file = tmp_path / "rep2.md"
    rep_file.write_text("# Cand 2\n\nProof: flow_01T55BODY00000000000001\n", encoding="utf-8")
    ev_path, overlaps = web_pipe._build_final_gate_evidence_pack(
        store, tid, store.get_candidate(cid2), rep_file, ["flow_01T55BODY00000000000001"], [], tmp_path
    )
    ev_raw = ev_path.read_text(encoding="utf-8")
    assert "JOIN-99887766" not in ev_raw
    assert ("a" * 64) not in ev_raw
    assert overlaps and "br_99887766ccdd" in overlaps[0]["shared_objects"]

    # 6. lint_report_text catches prefix-only truncated hex (`84a7a26...`) without false-positiving English (`decade...`)
    l_trunc = lint_report_text("Digest moved `84a7a26...` -> `5e15d9d…` over a decade... cleanly.")
    trunc_matches = [i["match"] for i in l_trunc["issues"] if i["kind"] == "truncated_hex"]
    assert "84a7a26..." in trunc_matches and "5e15d9d…" in trunc_matches
    assert not any("decade" in m for m in trunc_matches)

    # 7. _report_cmd lint checks >50 flow IDs without false positives and fails loud on unexpected lookup error
    fids60 = [f"flow_01T55MANY{i:015d}" for i in range(60)]
    rep60 = tmp_path / "rep60.md"
    rep60.write_text("# Report\n" + "\n".join(fids60) + "\n", encoding="utf-8")

    class _FakeClientAllFound:
        cap_token = "tok"

        def call(self, op: str, **kw: Any) -> dict[str, Any]:
            assert op == "obs"
            return {"ok": True, "flows": [{"flow_id": f} for f in kw["flow_ids"]]}

    class _FakeClientBoom:
        cap_token = "tok"

        def call(self, op: str, **kw: Any) -> dict[str, Any]:
            raise RuntimeError("socket closed")

    ns = argparse.Namespace(sub="lint", file=str(rep60))
    res60 = _report_cmd(ns, _FakeClientAllFound())
    assert res60["ok"] is True and res60["clean"] is True
    res_boom = _report_cmd(ns, _FakeClientBoom())
    assert res_boom["ok"] is False and "lookup failed" in res_boom["error"]


def test_turn56_unified_redaction_post_verdict_isolation_alerts_lint_bodygrep_and_watchdog(
    tmp_cfg: HackbotConfig, store: HuntStore, tmp_path: Path
) -> None:
    """Turn 56 regressions from Tarnbuckle Haiku 5.5 audit (0613e8d):
    1) Unified redaction (token/_csrf/HTML hidden _csrf/partner_code/introducer_code) in evidence packs & all final_gate obs get modes (raw kept for hunters).
    2) final_gate candidate list/show stays locked to its assigned/verdicted candidate even after current_cand_id is cleared.
    3) SAME_BODY_AS_OWNER excluded from Stop-hook find_unreviewed_proxy_alerts & compact_brief HIGH_SIGNALS (real signals still fire).
    4) Suffix-only truncated hex (...a1b2c3d4 / …9f8e7d6c) caught by lint_report_text without English false positives.
    5) obs list --body-grep exposes bodies_scanned & scanned_truncated accurately at the 1500-flow cap.
    6) watchdog gate_status_fixation (1b) fires without NameError, ignores OPTIONS/HEAD 2xx preflights, and excludes hb-nonexistent/hb-not-here 404 sentinels.
    """
    import gzip
    import time

    from hackbot.core import redact
    from hackbot.runtime.prompts import HB_EXAMPLES
    from hackbot.surfaces.web import ops as web_ops
    from hackbot.surfaces.web import pipeline as web_pipe
    from hackbot.surfaces.web import watchdog as web_wd

    tid, hunter_tok = _seed_target_and_run(store, tmp_cfg, "https://tarn.test/", run_id="run_t56_hunter")
    hunter_run = store.get_run("run_t56_hunter")
    gw = GatewayHandler(store)

    # 1. Unified redaction: no duplicate _SECRET_BODY_KEYS in pipeline, scrubs JSON + HTML hidden _csrf
    assert not hasattr(web_pipe, "_SECRET_BODY_KEYS")
    assert redact.is_sensitive_key("token") and redact.is_sensitive_key("_csrf")
    assert redact.is_sensitive_key("invite_code") and redact.is_sensitive_key("accessToken")

    flow_json = tmp_path / "f_json.json.gz"
    with gzip.open(flow_json, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "flow_id": "flow_01T56JSON00000000000001",
                "method": "POST",
                "url": "https://tarn.test/api/signup",
                "status": 200,
                "request_headers": {"Authorization": "Bearer secret_tok_aaaaaaaaaaaaaaaaaaaa", "Cookie": "sid=rawcookie1234567890"},
                "response_headers": {"Set-Cookie": "sid=resp_cookie_9999999999; HttpOnly"},
                "response_body": json.dumps(
                    {
                        "ok": True,
                        "token": "tok_live_secret_1234567890",
                        "_csrf": "csrf_json_secret_987654",
                        "invite_code": "INVITE-SECRET-77",
                        "accessToken": "ACCESS-SECRET-88",
                        "public_name": "Acme Corp",
                    }
                ),
            },
            gz,
        )
    flow_html = tmp_path / "f_html.json.gz"
    with gzip.open(flow_html, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "flow_id": "flow_01T56HTML00000000000002",
                "method": "GET",
                "url": "https://tarn.test/login",
                "status": 200,
                "response_headers": {"Content-Type": "text/html"},
                "response_body": '<form><input type="hidden" name="_csrf" value="html_csrf_secret_55443322"><input name="user" value="alice"></form>',
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id="flow_01T56JSON00000000000001",
            ts="2026-12-09T06:00:00Z",
            target_id=tid,
            actor_profile="user_a",
            host="tarn.test",
            method="POST",
            path_shape="/api/signup",
            status=200,
            content_type="application/json",
            body_hash="h_json",
            body_len=200,
            flow_file_ref=str(flow_json),
            entities_json=json.dumps({"signals": ["SAME_BODY_AS_OWNER:flow_01T56PREV00000000000000"]}),
            scope_status="in_scope",
        )
    )
    store.insert_observation(
        Observation(
            flow_id="flow_01T56HTML00000000000002",
            ts="2026-12-09T06:00:01Z",
            target_id=tid,
            actor_profile="user_a",
            host="tarn.test",
            method="GET",
            path_shape="/login",
            status=200,
            content_type="text/html",
            body_hash="h_html",
            body_len=120,
            flow_file_ref=str(flow_html),
            entities_json=json.dumps({"signals": ["CANARY_LEAK:user_b:canary_99"]}),
            scope_status="in_scope",
        )
    )

    cid1 = store.add_candidate(
        target_id=tid,
        reporter=hunter_run,
        title="Cand 1",
        locations=["/api/signup"],
        shipped_version="live",
        attacker_story="body 1 (proofs: flow_01T56JSON00000000000001 flow_01T56HTML00000000000002)",
    )
    cid2 = store.add_candidate(
        target_id=tid, reporter=hunter_run, title="Cand 2", locations=["/login"], shipped_version="live", attacker_story="body 2"
    )

    rep_file = tmp_path / "rep1.md"
    rep_file.write_text("# Cand 1\n\nProof: flow_01T56JSON00000000000001 flow_01T56HTML00000000000002\n", encoding="utf-8")
    ev_path, _ = web_pipe._build_final_gate_evidence_pack(
        store,
        tid,
        store.get_candidate(cid1),
        rep_file,
        ["flow_01T56JSON00000000000001", "flow_01T56HTML00000000000002"],
        [],
        tmp_path,
    )
    ev_raw = ev_path.read_text(encoding="utf-8")
    for secret in (
        "secret_tok_aaaaaaaaaaaaaaaaaaaa",
        "rawcookie1234567890",
        "resp_cookie_9999999999",
        "tok_live_secret_1234567890",
        "csrf_json_secret_987654",
        "INVITE-SECRET-77",
        "ACCESS-SECRET-88",
        "html_csrf_secret_55443322",
    ):
        assert secret not in ev_raw, f"secret leaked into evidence pack: {secret}"
    assert "Acme Corp" in ev_raw

    # final_gate obs get redacts full, body_only, and brief; hunter obs get stays raw
    fg_tok = "tok_run_t56_fg"
    now_iso = utc_now_iso()
    store.insert_run(
        Run(
            run_id="run_t56_fg",
            target_id=tid,
            role="final_gate",
            harness="droid",
            model_id="claude-haiku-5-5",
            model_family="anthropic",
            script_mode="off",
            status="running",
            cap_token_hash=hash_cap_token(fg_tok),
            started_at=now_iso,
            last_progress_at=now_iso,
            current_cand_id=cid1,
        )
    )
    fg_run = store.get_run("run_t56_fg")
    for extra in ({}, {"body_only": True}, {"brief": True}):
        res_fg = gw.handle_rpc(
            {"op": "obs", "action": "get", "token": fg_tok, "flow_ids": ["flow_01T56JSON00000000000001", "flow_01T56HTML00000000000002"], **extra}
        )
        blob_fg = json.dumps(res_fg)
        assert res_fg["ok"] is True
        for secret in (
            "tok_live_secret_1234567890",
            "csrf_json_secret_987654",
            "INVITE-SECRET-77",
            "ACCESS-SECRET-88",
            "html_csrf_secret_55443322",
            "resp_cookie_9999999999",
        ):
            assert secret not in blob_fg, f"final_gate obs get ({extra}) leaked: {secret}"
    res_hunter = gw.handle_rpc(
        {"op": "obs", "action": "get", "token": hunter_tok, "flow_ids": ["flow_01T56JSON00000000000001", "flow_01T56HTML00000000000002"]}
    )
    blob_hunter = json.dumps(res_hunter)
    assert "tok_live_secret_1234567890" in blob_hunter
    assert "html_csrf_secret_55443322" in blob_hunter

    # 2. Post-verdict final_gate isolation: clearing current_cand_id NEVER opens other candidates
    store.add_verdict(cand_id=cid1, run=fg_run, verdict="proved", reason="ok", severity="high")
    store.set_current_cand("run_t56_fg", None)
    fg_list = gw.handle_rpc({"op": "candidate", "action": "list", "token": fg_tok})
    assert fg_list["ok"] is True and [c["cand_id"] for c in fg_list["candidates"]] == [cid1]
    assert gw.handle_rpc({"op": "candidate", "action": "show", "token": fg_tok, "cand_id": cid1})["ok"] is True
    assert gw.handle_rpc({"op": "candidate", "action": "show", "token": fg_tok, "cand_id": cid2})["ok"] is False

    fg_empty_tok = "tok_run_t56_fg_empty"
    store.insert_run(
        Run(
            run_id="run_t56_fg_empty",
            target_id=tid,
            role="final_gate",
            harness="droid",
            model_id="claude-haiku-5-5",
            model_family="anthropic",
            script_mode="off",
            status="running",
            cap_token_hash=hash_cap_token(fg_empty_tok),
            started_at=now_iso,
            last_progress_at=now_iso,
            current_cand_id=None,
        )
    )
    assert gw.handle_rpc({"op": "candidate", "action": "list", "token": fg_empty_tok})["candidates"] == []
    assert gw.handle_rpc({"op": "candidate", "action": "show", "token": fg_empty_tok, "cand_id": cid1})["ok"] is False

    # 3. SAME_BODY_AS_OWNER excluded from find_unreviewed_proxy_alerts & compact_brief HIGH_SIGNALS
    alerts = web_ops.find_unreviewed_proxy_alerts(store, tid)
    alert_fids = [a["flow_id"] for a in alerts]
    assert "flow_01T56JSON00000000000001" not in alert_fids
    assert "flow_01T56HTML00000000000002" in alert_fids
    brief = store.compact_brief(tid)
    assert "SAME_BODY_AS_OWNER" not in brief
    assert "CANARY_LEAK:user_b:canary_99" in brief

    # 4. Suffix-only truncated hex caught by lint_report_text without English false positives
    l_suffix = lint_report_text("Token ends with `...a1b2c3d4` and `…9f8e7d6c`, unlike ...decade or ...facade or ...foo1234.")
    s_matches = [i["match"] for i in l_suffix["issues"] if i["kind"] == "truncated_hex"]
    assert "...a1b2c3d4" in s_matches and "…9f8e7d6c" in s_matches
    assert not any(w in m for m in s_matches for w in ("decade", "facade", "foo1234"))

    # 5. obs list --body-grep uses FTS5 trigram prefiltering and caps non-FTS5 fallback scans at 1500
    res_grep_small = gw.handle_rpc({"op": "obs", "action": "list", "token": hunter_tok, "body_grep": "Acme"})
    assert res_grep_small["ok"] is True
    assert len(res_grep_small["observations"]) == 1
    assert res_grep_small["bodies_scanned"] == 1
    assert res_grep_small["scanned_truncated"] is False

    tid_big, big_tok = _seed_target_and_run(store, tmp_cfg, "https://big.test/", run_id="run_t56_big")
    with store.conn:
        for i in range(1505):
            store.conn.execute(
                "INSERT INTO observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status) "
                "VALUES(?, '2026-12-09T00:00:00Z', ?, 'user_a', 'big.test', 'GET', '/p', 200, 'text/plain', 'h', 10, '', '{}', 'in_scope')",
                (f"flow_01T56BIG{i:016d}", tid_big),
            )
    res_grep_fts_miss = gw.handle_rpc({"op": "obs", "action": "list", "token": big_tok, "body_grep": "nomatch"})
    assert res_grep_fts_miss["bodies_scanned"] == 0
    assert res_grep_fts_miss["scanned_truncated"] is False
    # Short (<3 char) query bypasses trigram FTS5 and enforces the 1500-body scan cap + scanned_truncated flag
    res_grep_trunc = gw.handle_rpc({"op": "obs", "action": "list", "token": big_tok, "body_grep": "xy"})
    assert res_grep_trunc["bodies_scanned"] == 1500
    assert res_grep_trunc["scanned_truncated"] is True
    res_grep_sum = gw.handle_rpc({"op": "obs", "action": "list", "token": big_tok, "body_grep": "xy", "summary": True})
    assert res_grep_sum["bodies_scanned"] == 1500
    assert res_grep_sum["scanned_truncated"] is True

    # 6. watchdog: 1b gate_status_fixation fires without NameError, OPTIONS/HEAD 2xx ignored, hb-nonexistent/hb-not-here ignored in 404 spray
    tid_wd, _ = _seed_target_and_run(store, tmp_cfg, "https://wd.test/", run_id="run_t56_wd")
    now = time.time()
    run_start_ts = now - 600.0
    # 1b: 55 mixed 403/422 with distinct body_hashes -> 1a (min 20 identical) does NOT match, 1b (min 50) MUST fire cleanly without NameError!
    with store.conn:
        for i in range(55):
            ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 120 + i))
            store.conn.execute(
                "INSERT INTO observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status) "
                "VALUES(?, ?, ?, 'user_a', 'wd.test', 'POST', '/api/gate', ?, 'application/json', ?, 50, '', '{}', 'in_scope')",
                (f"flow_01T56WD1B{i:015d}", ts_iso, tid_wd, 403 if i % 2 == 0 else 422, f"uniq_hash_{i}"),
            )
        # Add 3 OPTIONS/HEAD 200 preflights inside the window — must NOT count as new 2xx surface!
        for j, (meth, path) in enumerate((("OPTIONS", "/api/a"), ("OPTIONS", "/api/b"), ("HEAD", "/api/c"))):
            ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 30 + j))
            store.conn.execute(
                "INSERT INTO observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status) "
                "VALUES(?, ?, ?, 'user_a', 'wd.test', ?, ?, 200, '', 'opt', 0, '', '{}', 'in_scope')",
                (f"flow_01T56WDOPT{j:014d}", ts_iso, tid_wd, meth, path),
            )
    assert (
        web_wd._new_2xx_endpoints_between(
            store,
            tid_wd,
            since_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 200)),
            until_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        )
        == 0
    )
    wd_state: dict[str, Any] = {}
    run_start_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(run_start_ts))
    decision = web_wd.evaluate_web_hunter_steer(
        store,
        tmp_cfg,
        {"run_id": "run_t56_wd", "target_id": tid_wd, "role": "web_deep", "started_at": run_start_iso},
        now=now,
        state=wd_state,
    )
    assert decision is not None and decision[0] == "gate_status_fixation"

    # 404 spray: 70 harness sentinels (hb-nonexistent / hb-not-here) excluded, while 70 real 404s DO fire
    tid_s404, _ = _seed_target_and_run(store, tmp_cfg, "https://s404.test/", run_id="run_t56_s404")
    with store.conn:
        for i in range(70):
            ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 100 + i))
            path = f"/api/hb-nonexistent-9c3f1a/{i}" if i % 2 == 0 else f"/api/hb-not-here-71d20e/{i}"
            store.conn.execute(
                "INSERT INTO observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status) "
                "VALUES(?, ?, ?, 'user_a', 's404.test', 'GET', ?, 404, 'text/plain', 'nf', 10, '', '{}', 'in_scope')",
                (f"flow_01T56S404{i:015d}", ts_iso, tid_s404, path),
            )
    assert (
        web_wd.evaluate_web_hunter_steer(
            store,
            tmp_cfg,
            {"run_id": "run_t56_s404", "target_id": tid_s404, "role": "web_deep", "started_at": run_start_iso},
            now=now,
            state={},
        )
        is None
    )
    with store.conn:
        for i in range(70):
            ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 90 + i))
            store.conn.execute(
                "INSERT INTO observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status) "
                "VALUES(?, ?, ?, 'user_a', 's404.test', 'GET', ?, 404, 'text/plain', 'nf', 10, '', '{}', 'in_scope')",
                (f"flow_01T56R404{i:015d}", ts_iso, tid_s404, f"/api/guess-{i}"),
            )
    real_404_decision = web_wd.evaluate_web_hunter_steer(
        store,
        tmp_cfg,
        {"run_id": "run_t56_s404", "target_id": tid_s404, "role": "web_deep", "started_at": run_start_iso},
        now=now,
        state={},
    )
    assert real_404_decision is not None and real_404_decision[0] == "blind_404_spray"

    # 7. Spec <-> Code parity checks for updated prompt & skill text
    assert "unredacted" not in " ".join(HB_EXAMPLES["final_gate"]).lower()
    verify_md = (Path(__file__).resolve().parents[2] / "skills/bb-web-verify/SKILL.md").read_text(encoding="utf-8")
    hunt_md = (Path(__file__).resolve().parents[2] / "skills/bb-web-hunt/SKILL.md").read_text(encoding="utf-8")
    assert "unredacted" not in verify_md.lower()
    assert "URLSearchParams" in hunt_md


def test_turn58_duplicate_json_key_redaction_chain_overlap_clean_hold_report_table_cvss_lint_and_skill(
    tmp_cfg: HackbotConfig, store: HuntStore, tmp_path: Path
) -> None:
    """Turn 58 regressions from Ferrymoor Haiku 5.5 audit (7f169c8):
    1) redact_body_text preserves duplicate JSON keys (parser-differential PoCs) and empty {} vs [] while still redacting secrets in BOTH evidence packs and final_gate obs get.
    2) _build_final_gate_evidence_pack includes bidirectional chain_of_json candidates in overlapping_candidates.
    3) _sync_report_cvss_metadata keeps HOLD rationale out of outbound reports.markdown (stored in reports.neon_note).
    4) lint_report_text parses score-before-vector (**CVSS 3.1:** 9.8, `CVSS:3.1/...`) and markdown-table Severity/CVSS rows without false-positiving on `CVSS 3.1`.
    5) bb-web-hunt/SKILL.md accurately states `Script` lacks `atob` (no false Web-global claim).
    """
    import gzip

    from hackbot.core.redact import redact_body_text
    from hackbot.surfaces.web import ops as web_ops
    from hackbot.surfaces.web import pipeline as web_pipe

    # 1. Pair-preserving JSON redaction: duplicate keys + empty {} vs [] + secret scrubbing
    dup_json = '{"format":"csv","action":"mark_review","action":"statement_export","token":"tok_super_secret_12345","empty_obj":{},"empty_arr":[]}'
    red = redact_body_text(dup_json)
    assert red is not None
    assert red.count('"action"') == 2
    assert '"mark_review"' in red and '"statement_export"' in red
    assert "tok_super_secret_12345" not in red and '"[REDACTED]"' in red
    assert '"empty_obj": {}' in red and '"empty_arr": []' in red

    tid, hunter_tok = _seed_target_and_run(store, tmp_cfg, "https://ferry.test/", run_id="run_t58_hunter")
    hunter_run = store.get_run("run_t58_hunter")
    gw = GatewayHandler(store)

    dup_flow = tmp_path / "f_dup.json.gz"
    with gzip.open(dup_flow, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "flow_id": "flow_01T58DUP000000000000001",
                "method": "POST",
                "url": "https://ferry.test/api/partner/v1/export",
                "status": 200,
                "request_headers": {"Authorization": "Bearer live_jwt_secret_aaaaaaaaaaaaaaaa"},
                "request_body": dup_json,
                "response_headers": {"Content-Type": "application/json"},
                "response_body": '{"status":"queued","token":"resp_tok_secret_999"}',
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id="flow_01T58DUP000000000000001",
            ts="2026-12-09T09:00:00Z",
            target_id=tid,
            actor_profile="partner_a",
            host="ferry.test",
            method="POST",
            path_shape="/api/partner/v1/export",
            status=200,
            content_type="application/json",
            body_hash="h_dup",
            body_len=48,
            flow_file_ref=str(dup_flow),
            entities_json="{}",
            scope_status="in_scope",
        )
    )

    cid1 = store.add_candidate(
        target_id=tid, reporter=hunter_run, title="Root JWT alg confusion", locations=["/api/partner/v1/session"], shipped_version="live", attacker_story="s1"
    )
    cid2 = store.add_candidate(
        target_id=tid, reporter=hunter_run, title="Chained payout read", locations=["/api/partner/v1/export"], shipped_version="live", attacker_story="s2", chain_of=[cid1]
    )

    # Evidence pack preserves BOTH action keys, scrubs secrets, AND surfaces chain_of overlap!
    rep2 = tmp_path / "rep2.md"
    rep2.write_text("# Chained payout read\n\nProof: flow_01T58DUP000000000000001\n", encoding="utf-8")
    ev_path, overlaps = web_pipe._build_final_gate_evidence_pack(
        store, tid, store.get_candidate(cid2), rep2, ["flow_01T58DUP000000000000001"], [], tmp_path
    )
    ev_data = json.loads(ev_path.read_text(encoding="utf-8"))
    req_in_pack = ev_data["proof_flows"][0]["request_body"]
    assert req_in_pack.count('"action"') == 2
    assert '"mark_review"' in req_in_pack and '"statement_export"' in req_in_pack
    assert "tok_super_secret_12345" not in req_in_pack
    assert "resp_tok_secret_999" not in ev_data["proof_flows"][0]["response_body"]
    assert any(o["cand_id"] == cid1 and o.get("chain_relation") == "chains_on" for o in overlaps)

    # Reverse chain_of direction also surfaces on cid1's evidence pack
    _, rev_overlaps = web_pipe._build_final_gate_evidence_pack(
        store, tid, store.get_candidate(cid1), rep2, [], [], tmp_path
    )
    assert any(o["cand_id"] == cid2 and o.get("chain_relation") == "chained_by" for o in rev_overlaps)

    # final_gate obs get ALSO preserves duplicate JSON keys while scrubbing secrets
    fg_tok = "tok_run_t58_fg"
    now_iso = utc_now_iso()
    store.insert_run(
        Run(
            run_id="run_t58_fg",
            target_id=tid,
            role="final_gate",
            harness="droid",
            model_id="claude-haiku-5-5",
            model_family="anthropic",
            script_mode="off",
            status="running",
            cap_token_hash=hash_cap_token(fg_tok),
            started_at=now_iso,
            last_progress_at=now_iso,
            current_cand_id=cid2,
        )
    )
    store.add_verdict(
        cand_id=cid2,
        run=hunter_run,
        verdict="proved",
        reason="t58 cited dup json proof flow",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_01T58DUP000000000000001"]}),
    )
    fg_obs = gw.handle_rpc({"op": "obs", "action": "get", "token": fg_tok, "flow_id": "flow_01T58DUP000000000000001"})
    assert fg_obs["ok"] is True
    fg_req = fg_obs["flow"]["request_body"]
    assert fg_req.count('"action"') == 2
    assert '"mark_review"' in fg_req and '"statement_export"' in fg_req
    assert "tok_super_secret_12345" not in fg_req
    assert "resp_tok_secret_999" not in fg_obs["flow"]["response_body"]

    # 3. HOLD decision keeps hold_reason in reports.neon_note, NOT inside outbound reports.markdown
    fg_run = store.get_run("run_t58_fg")
    clean_rep = "# Chained payout read\n\n**Severity:** High\n**CVSS 3.1:** 7.5 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`)\n\nDetailed reproduction steps.\n"
    _, route = web_pipe.record_web_verdict(
        store,
        fg_run,
        cid2,
        "proved",
        "real chain but duplicate root cause of cand 1",
        report=("Chained payout read", clean_rep),
        filing=("hold", "Root cause overlaps candidate 1; merge before submitting"),
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-347",
    )
    assert route.status == "held"
    stored_rep = store.report_for(cid2)
    assert stored_rep is not None
    assert "Final Gate Decision" not in stored_rep["markdown"]
    assert "Root cause overlaps candidate 1" not in stored_rep["markdown"]
    assert "Root cause overlaps candidate 1" in str(stored_rep["neon_note"] or "")

    # 4. lint_report_text catches score-before-vector AND markdown-table Severity/CVSS mismatches (no false positive on `CVSS 3.1`)
    bad_before = lint_report_text("**Severity:** High\n**CVSS 3.1:** 9.8, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`\n")
    assert any(i["kind"] == "cvss_score_mismatch" for i in bad_before["issues"])
    good_before = lint_report_text("**Severity:** High\n**CVSS 3.1:** 7.5, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`\n")
    assert not any(i["kind"] in ("cvss_score_mismatch", "cvss_severity_mismatch") for i in good_before["issues"])
    no_fp_ver = lint_report_text("**Severity:** High\n**CVSS 3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`\n")
    assert not any(i["kind"] == "cvss_score_mismatch" for i in no_fp_ver["issues"])
    bad_table = lint_report_text("| Field | Value |\n|---|---|\n| **Severity** | Critical |\n| **CVSS 3.1** | 9.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`) |\n")
    table_kinds = {i["kind"] for i in bad_table["issues"]}
    assert "cvss_score_mismatch" in table_kinds and "cvss_severity_mismatch" in table_kinds

    # 5. bb-web-hunt skill accurately documents Script globals (atob/btoa/TextEncoder/URLSearchParams added in Turn 62; still no Buffer)
    hunt_md = (Path(__file__).resolve().parents[2] / "skills/bb-web-hunt/SKILL.md").read_text(encoding="utf-8")
    assert "`atob`, `btoa`, `TextEncoder`, `TextDecoder`, `URLSearchParams`" in hunt_md
    assert "no `Buffer`" in hunt_md


def test_turn59_per_role_reasoning_structural_redaction_hs256_stripped_header_cvss_lint_and_anti_overfit(
    tmp_cfg: HackbotConfig, store: HuntStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    r"""Turn 59 regressions from Ferrymoor Opus 4.8 audit (b8bf90c) + anti-overfitting audit:
    1) HackbotConfig.reasoning_for(role) resolves per-role effort (`HACKBOT_<ROLE>_REASONING` > role default > `role_reasoning`) so `web_deep` Opus runs at `high` while `final_gate` runs at `max`.
    2) Droid `final_gate` inlines `bb-web-verify` into its first message (verified via runner.py source & prompts.first_message).
    3) core/redact.py `is_sensitive_key()` handles camelCase/snake_case/kebab-case generically without lab-specific names and without redacting benign `*_code` fields (`status_code`, `country_code`).
    4) `tamper_jwt(..., mode="hs256")` emits both raw PEM (`hs256`) and trailing-newline-stripped PEM (`hs256_stripped`) variants.
    5) `lint_report_text()` parses `**High — CVSS 8.2** \`CVSS:3.1/...\`` headers and catches both score mismatch and severity mismatch without false-positiving `CVSS 3.1`.
    6) Zero CTF/lab-specific strings in `src/` or `skills/`.
    """
    import base64
    import hashlib
    import hmac
    import re

    from hackbot.core import redact
    from hackbot.runtime import prompts as rt_prompts
    from hackbot.surfaces.web import jwt_proto
    from hackbot.surfaces.web import ops as web_ops

    # 1. Per-role reasoning resolution
    monkeypatch.delenv("HACKBOT_ROLE_REASONING", raising=False)
    monkeypatch.delenv("HACKBOT_WEB_DEEP_REASONING", raising=False)
    monkeypatch.delenv("HACKBOT_FINAL_GATE_REASONING", raising=False)
    cfg_default = HackbotConfig()
    assert cfg_default.reasoning_for("web_deep") == "high"
    assert cfg_default.reasoning_for("final_gate") == "max"
    assert cfg_default.reasoning_for("tiebreaker") == "max"

    monkeypatch.setenv("HACKBOT_ROLE_REASONING", "high")
    monkeypatch.setenv("HACKBOT_FINAL_GATE_REASONING", "max")
    monkeypatch.setenv("HACKBOT_WEB_DEEP_REASONING", "high")
    cfg_split = HackbotConfig()
    assert cfg_split.reasoning_for("web_deep") == "high"
    assert cfg_split.reasoning_for("final_gate") == "max"
    assert cfg_split.reasoning_for("scout_sub") == "high"

    # 2. final_gate first_message with inline_skills=True embeds bb-web-verify directly
    tid, _ = _seed_target_and_run(store, tmp_cfg, "https://app.test/", run_id="run_t59_fg")
    tgt = store.get_target(tid)
    fg_msg = rt_prompts.first_message(
        tmp_cfg, role="final_gate", run_id="run_t59_fg", target=tgt, brief=[], notes_path=tmp_path, inline_skills=True
    )
    assert '<skill name="bb-web-verify">' in fg_msg and "Triager Kill Checklist" in fg_msg

    # 3. Structural key classifier: camelCase/snake_case/kebab-case scrubbed; benign *_code & IDs preserved
    for sec_key in (
        "accessToken",
        "refreshToken",
        "sessionToken",
        "csrfToken",
        "apiKey",
        "x-api-key",
        "clientSecret",
        "privateKey",
        "setCookie",
        "containerCredential",
        "joinCode",
        "inviteCode",
        "verificationCode",
        "otpCode",
        "appPassword",
    ):
        assert redact.is_sensitive_key(sec_key), f"expected sensitive: {sec_key}"
    for benign_key in ("status_code", "error_code", "country_code", "currency_code", "partner_id", "public_name", "action", "format"):
        assert not redact.is_sensitive_key(benign_key), f"false positive redaction on benign key: {benign_key}"
    red_obj = redact.redact_data({"accessToken": "tok_123", "status_code": 200, "countryCode": "GB", "containerCredential": "cred_xyz"})
    assert red_obj == {"accessToken": "[REDACTED]", "status_code": 200, "countryCode": "GB", "containerCredential": "[REDACTED]"}

    # 4. tamper_jwt hs256 emits both raw PEM and trailing-newline-stripped PEM variants
    def _b64u(obj: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()

    sample_jwt = f"{_b64u({'alg': 'RS256', 'typ': 'JWT'})}.{_b64u({'sub': 'u1'})}.sig"
    pem_file = tmp_path / "pub.pem"
    pem_raw = b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----\n"
    pem_file.write_bytes(pem_raw)
    t_res = jwt_proto.jwt_tamper(sample_jwt, mode="hs256", pubkey_file=str(pem_file))
    assert t_res["ok"] is True
    assert "hs256" in t_res["variants"] and "hs256_stripped" in t_res["variants"]
    tok_raw = t_res["variants"]["hs256"]["token"]
    tok_strip = t_res["variants"]["hs256_stripped"]["token"]
    assert tok_raw != tok_strip
    si, sig_strip = tok_strip.rsplit(".", 1)
    expected_strip = base64.urlsafe_b64encode(hmac.new(pem_raw.rstrip(b"\r\n"), si.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    assert sig_strip == expected_strip

    # 5. lint_report_text catches `**High — CVSS X**` header score & severity mismatches cleanly
    bad_hdr = lint_report_text("- **High — CVSS 9.8** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`\n")
    assert any(i["kind"] == "cvss_score_mismatch" for i in bad_hdr["issues"])
    bad_sev_hdr = lint_report_text("- **Low — CVSS 7.5** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`\n")
    assert any(i["kind"] == "cvss_severity_mismatch" for i in bad_sev_hdr["issues"])
    good_hdr = lint_report_text("- **High — CVSS 7.5** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`\n")
    assert not any(i["kind"] in ("cvss_score_mismatch", "cvss_severity_mismatch") for i in good_hdr["issues"])

    # 6. Anti-overfitting invariant: zero lab-specific strings anywhere in src/ or skills/
    repo_root = Path(__file__).resolve().parents[2]
    banned = re.compile(
        r"\b(?:bbctf|ctfbox|thornquist|tarnbuckle|ferrymoor|dunstickle|tarrowmead|mellowgarth|nettlewharf|introducer_code|mark_review|statement_export|signin_ref|list_ref)\b",
        re.I,
    )
    for base in (repo_root / "src", repo_root / "skills"):
        for p in base.rglob("*"):
            if p.is_file() and p.suffix in (".py", ".md"):
                txt = p.read_text(encoding="utf-8", errors="replace")
                m = banned.search(txt)
                assert m is None, f"lab/CTF-specific string {m.group(0)!r} found in {p}"


def test_turn60_proxy_unauth_strip_note_ruled_out_flow_gate_watchdog_bodyhash_dedup_and_low_budget(
    tmp_cfg: HackbotConfig, store: HuntStore, tmp_path: Path
) -> None:
    """Turn 60 regressions from Tarnbuckle Opus 4.8 audit (4f6b32b):
    1) WebScopeProxy stamps `X-HB-Note: stripped_manual_auth_for_unauth_actor` whenever `X-HB-Actor: unauth` strips a manual Cookie/Authorization header (omitted when clean unauth).
    2) `hb fact add ruled_out` on web targets refuses missing `proof_flow_id` (requires `--flow <flow_id>`), while valid `--flow` succeeds and non-`ruled_out` facts still allow omitted `--flow`.
    3) watchdog `_new_2xx_endpoints_between` collapses identical `(host, method, body_hash)` across repeated paths so static/upload 2xx floods never suppress `stalled_progress_checkpoint`.
    4) watchdog `low_budget_checkpoint` fires once when <=15m remain with 0 candidates so agents get an ambient budget warning.
    """
    import asyncio
    import http.server
    import threading
    import time

    import httpx

    from hackbot.surfaces.web import watchdog as web_wd
    from hackbot.surfaces.web.proxy import WebScopeProxy

    # Host-only scope (any port): the echo server's ephemeral port is bound later in this test.
    tid, tok = _seed_target_and_run(store, tmp_cfg, "127.0.0.1", run_id="run_t60")
    gw = GatewayHandler(store, config=tmp_cfg)

    # 1. Live loopback WebScopeProxy X-HB-Note check when X-HB-Actor: unauth strips manual Cookie
    received_cookies: list[str | None] = []

    class _EchoHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            received_cookies.append(self.headers.get("Cookie"))
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    port = srv.server_address[1]
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()
    tmp_cfg.allow_local_fixture_scope = True

    async def _run_proxy_checks() -> str:
        proxy = WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)
        proxy_info = await proxy.start()
        proxy_url = str(proxy_info["proxy_url"])
        try:
            async with httpx.AsyncClient(proxy=proxy_url, timeout=5.0) as client:
                # Request A: X-HB-Actor: unauth WITH manual Cookie -> stripped AND X-HB-Note stamped!
                resp_a = await client.get(
                    f"http://127.0.0.1:{port}/check",
                    headers={"X-HB-Actor": "unauth", "Cookie": "sid=leaked123"},
                )
                assert resp_a.status_code == 200
                assert resp_a.headers.get("X-HB-Note") == "stripped_manual_auth_for_unauth_actor"
                fid_a_local = resp_a.headers.get("X-HB-Flow-Id")
                assert fid_a_local
                assert received_cookies[-1] is None

                # Request B: clean X-HB-Actor: unauth WITHOUT manual Cookie -> NO X-HB-Note!
                resp_b = await client.get(
                    f"http://127.0.0.1:{port}/check",
                    headers={"X-HB-Actor": "unauth"},
                )
                assert resp_b.status_code == 200
                assert resp_b.headers.get("X-HB-Note") is None
                return fid_a_local
        finally:
            await proxy.stop()

    try:
        fid_a = asyncio.run(_run_proxy_checks())
    finally:
        srv.shutdown()
        srv.server_close()

    # 2. ruled_out facts require proof_flow_id on web targets; non-ruled_out facts do not
    denied_ro = gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": "ruled_out", "summary": "ungrounded guess"})
    assert denied_ro["ok"] is False and "--flow" in denied_ro["error"]
    ok_ro = gw.handle_rpc(
        {"token": tok, "op": "fact", "action": "add", "fact_kind": "ruled_out", "summary": "grounded dead end", "proof_flow_id": fid_a}
    )
    assert ok_ro["ok"] is True
    ok_unk = gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": "unknown", "summary": "open seam without flow"})
    assert ok_unk["ok"] is True

    # 3. watchdog _new_2xx_endpoints_between collapses identical (host, method, body_hash) across distinct paths
    tid_wd, _ = _seed_target_and_run(store, tmp_cfg, "https://wd60.test/", run_id="run_t60_wd")
    now = time.time()
    run_start_ts = now - 1800.0  # 30m elapsed
    run_start_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(run_start_ts))
    with store.conn:
        # Prior 2xx upload before the 15m checkpoint window
        store.conn.execute(
            "INSERT INTO observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status) "
            "VALUES('flow_01T60PRIOR0000000001', ?, ?, 'user_a', 'wd60.test', 'PUT', '/pages/init', 200, 'application/json', 'same_upload_hash', 20, '', '{}', 'in_scope')",
            (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 1200)), tid_wd),
        )
        # 160 requests inside the 15m window including 10 PUTs on different paths with the EXACT same body_hash!
        for i in range(160):
            ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 600 + i * 3))
            if i < 10:
                meth, path, st, bh = "PUT", f"/pages/slug_{i}", 200, "same_upload_hash"
            else:
                meth, path, st, bh = "GET", f"/api/item/{i}", 200, "same_get_hash"
            store.conn.execute(
                "INSERT INTO observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status) "
                "VALUES(?, ?, ?, 'user_a', 'wd60.test', ?, ?, ?, 'application/json', ?, 20, '', '{}', 'in_scope')",
                (f"flow_01T60WIN{i:015d}", ts_iso, tid_wd, meth, path, st, bh),
            )
    # 10 repeated PUTs (seen before window) -> 0 new; 150 GETs with 1 shared body_hash -> 1 new (< 2!)
    assert (
        web_wd._new_2xx_endpoints_between(
            store,
            tid_wd,
            since_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 900)),
            until_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        )
        == 1
    )
    dec_cp = web_wd.evaluate_web_hunter_steer(
        store,
        tmp_cfg,
        {"run_id": "run_t60_wd", "target_id": tid_wd, "role": "web_deep", "started_at": run_start_iso},
        now=now,
        state={},
    )
    assert dec_cp is not None and dec_cp[0] == "stalled_progress_checkpoint"

    # 4. watchdog low_budget_checkpoint fires ONCE when <=15m remain with 0 candidates
    tmp_cfg.max_hunt_minutes = 60
    tid_lb, _ = _seed_target_and_run(store, tmp_cfg, "https://lb60.test/", run_id="run_t60_lb")
    lb_start_ts = now - (50 * 60.0)  # 50m elapsed -> 10m remaining!
    lb_start_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(lb_start_ts))
    with store.conn:
        for i in range(25):
            ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 300 + i * 10))
            store.conn.execute(
                "INSERT INTO observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status) "
                "VALUES(?, ?, ?, 'user_a', 'lb60.test', 'GET', ?, 200, 'application/json', ?, 20, '', '{}', 'in_scope')",
                (f"flow_01T60LB{i:016d}", ts_iso, tid_lb, f"/api/ep/{i}", f"uniq_{i}"),
            )
    lb_state: dict[str, Any] = {}
    dec_lb = web_wd.evaluate_web_hunter_steer(
        store,
        tmp_cfg,
        {"run_id": "run_t60_lb", "target_id": tid_lb, "role": "web_deep", "started_at": lb_start_iso},
        now=now,
        state=lb_state,
    )
    assert dec_lb is not None and dec_lb[0] == "low_budget_checkpoint" and "10m remaining" in dec_lb[1]
    assert lb_state.get("low_budget_steered") is True
    # Must NOT fire a second time even after cooldown
    assert (
        web_wd.evaluate_web_hunter_steer(
            store,
            tmp_cfg,
            {"run_id": "run_t60_lb", "target_id": tid_lb, "role": "web_deep", "started_at": lb_start_iso},
            now=now + 700.0,
            state=lb_state,
        )
        is None
    )
