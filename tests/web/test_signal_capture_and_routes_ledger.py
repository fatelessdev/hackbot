"""Tests for unified signal capture, multi-valued headers, HAR text capture,
Stage-0 spec parsing, unified schema shapes, unclosed forms/meta_csrf,
crawler placeholder/pagination guards, and the on-demand `hb routes` ledger."""

from __future__ import annotations

import asyncio
import gzip
import http.server
import json
import socketserver
import subprocess
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest

from hackbot import cli
from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Observation
from hackbot.core.store import HuntStore
from hackbot.core.util import canonical_path_shape, new_ulid, sha256_text, utc_now_iso
from hackbot.gateway.ops import LIVE_NETWORK_OPS, ROLE_OPS
from hackbot.gateway.server import GatewayHandler, RateAndWafGuard
from hackbot.surfaces.web import crawl, html_forms, routes_ledger, schema, stage0
from hackbot.surfaces.web.browse import AgentBrowserDriver, BrowserABroker, parse_har_entries
from hackbot.surfaces.web.proxy import WebScopeProxy
from hackbot.surfaces.web.scope import ScopeChecker
from tests.conftest import make_program, make_target
from tests.seed import seed_run


def _seed_loopback_target(
    store: HuntStore,
    cfg: HackbotConfig,
    base_url: str,
    *,
    handle: str = "acme",
    target_id: str = "tgt_unified",
) -> tuple[str, Path, ScopeChecker]:
    parsed = urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    scope = {"include": [base_url, host], "exclude": []}
    prog = make_program(program_id="prog_unified", handle=handle, scope_obj=scope, max_rps=10.0)
    store.upsert_program(prog)
    shared = cfg.work_dir / target_id / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    tgt = make_target(
        target_id=target_id,
        program_id="prog_unified",
        surface_type="web",
        source_path=base_url,
        shared_folder=str(shared),
    )
    store.upsert_target(tgt)
    tok = seed_run(store, target_id=target_id, role="web_deep")
    checker = ScopeChecker(
        prog.scope_json,
        prog.approved_scope_hash,
        allow_local_fixture=True,
        anti_ai_status=prog.anti_ai_status,
    )
    return tok, shared, checker


def test_proxy_and_browser_persist_flow_emit_all_seven_auto_signals_and_64char_hashes(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    cfg = tmp_cfg
    """WebScopeProxy._persist_flow() and BrowserABroker._persist_flow() must emit all 7 signals,
    inspect every Set-Cookie value, store full 64-char body_hash, and match SAME_BODY_AS_OWNER
    across proxy, browser, and gateway observations."""
    base_url = "https://app.example.test"
    _, _, checker = _seed_loopback_target(store, cfg, base_url, target_id="tgt_sig7")
    proxy = WebScopeProxy(
        store,
        cfg,
        "tgt_sig7",
        allow_local_fixture_scope=True,
    )
    broker = BrowserABroker(store, config=cfg)

    # Plant a user_a canary object for CANARY_LEAK
    store.insert_actor_object(
        ActorObject(
            obj_id=new_ulid("obj_"),
            target_id="tgt_sig7",
            actor="user_a",
            entity_type="invoice",
            field_name="id",
            value="inv_1001",
            parent_org_id=None,
            read_verify_flow_id=None,
            canary_token="CANARY_ALICE_9911",
            created_at=utc_now_iso(),
        )
    )

    # 1. Seed user_a 200 observation via proxy (full 64-char hash)
    owner_body = b'{"invoice_id":"inv_1001","secret":"CANARY_ALICE_9911","total":5000}'
    fid_owner, _, _ = proxy._persist_flow(
        actor="user_a",
        method="GET",
        url=f"{base_url}/api/invoices/1001",
        req_headers={},
        req_body=b"",
        status=200,
        resp_headers={"Content-Type": "application/json"},
        resp_body=owner_body,
    )
    obs_owner = store.get_observation(fid_owner)
    assert obs_owner is not None
    assert len(str(obs_owner["body_hash"])) == 64
    assert str(obs_owner["body_hash"]) == sha256_text(owner_body.decode("utf-8"))

    # 2. user_b hits same endpoint via proxy -> CANARY_LEAK + SAME_BODY_AS_OWNER + CORS + COOKIE_MISSING_FLAGS (on 2nd Set-Cookie)
    fid_b, sigs_b, _ = proxy._persist_flow(
        actor="user_b",
        method="GET",
        url=f"{base_url}/api/invoices/1001",
        req_headers={"Origin": "https://evil.attacker"},
        req_body=b"",
        status=200,
        resp_headers={
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "https://evil.attacker",
            "Access-Control-Allow-Credentials": "true",
            "Set-Cookie": [
                "theme=dark; Path=/; Secure; HttpOnly",
                "session=abc123; Path=/",
            ],
        },
        resp_body=owner_body,
    )
    assert f"CANARY_LEAK:user_a:CANARY_ALICE_9911" in sigs_b
    assert f"SAME_BODY_AS_OWNER:{fid_owner}" in sigs_b
    assert "CORS_REFLECTS_ORIGIN_WITH_CREDS" in sigs_b
    assert "COOKIE_MISSING_FLAGS:httponly,secure" in sigs_b
    obs_b = store.get_observation(fid_b)
    assert obs_b is not None
    assert set(sigs_b) <= set(json.loads(obs_b["entities_json"])["signals"])

    # 3. Remaining 3 signals via proxy: EMPTY_200_NOOP, GRAPHQL_INTROSPECTION_OPEN, OPEN_REDIRECT_EXTERNAL
    _, sigs_noop, _ = proxy._persist_flow(
        actor="user_b",
        method="POST",
        url=f"{base_url}/api/update",
        req_headers={},
        req_body=b'{"x":1}',
        status=200,
        resp_headers={"Content-Type": "application/json"},
        resp_body=b'{"updated": 0}',
    )
    assert "EMPTY_200_NOOP" in sigs_noop

    _, sigs_gql, _ = proxy._persist_flow(
        actor="user_b",
        method="POST",
        url=f"{base_url}/graphql",
        req_headers={},
        req_body=b"{}",
        status=200,
        resp_headers={"Content-Type": "application/json"},
        resp_body=b'{"data":{"__schema":{"types":[{"name":"Query"}]}}}',
    )
    assert "GRAPHQL_INTROSPECTION_OPEN" in sigs_gql

    _, sigs_redir, _ = proxy._persist_flow(
        actor="user_b",
        method="GET",
        url=f"{base_url}/redir?next=https://evil.example/pwn",
        req_headers={},
        req_body=b"",
        status=302,
        resp_headers={"Location": "https://evil.example/pwn"},
        resp_body=b"",
    )
    assert "OPEN_REDIRECT_EXTERNAL:evil.example" in sigs_redir

    # 4. BrowserABroker._persist_flow() emits SAME_BODY_AS_OWNER matching proxy user_a flow + CANARY_LEAK + COOKIE_MISSING_FLAGS
    fid_browser = broker._persist_flow(
        "tgt_sig7",
        "user_b",
        {
            "url": f"{base_url}/api/invoices/1001",
            "method": "GET",
            "status": 200,
            "content_type": "application/json",
            "request_headers": {"Origin": "https://evil.attacker"},
            "response_headers": {
                "Access-Control-Allow-Origin": "https://evil.attacker",
                "Access-Control-Allow-Credentials": "true",
                "Set-Cookie": [
                    "lang=en; Secure; HttpOnly",
                    "token=tok99; Secure",
                ],
            },
            "response_body": owner_body.decode("utf-8"),
        },
        checker,
    )
    assert fid_browser is not None
    obs_br = store.get_observation(fid_browser)
    assert obs_br is not None
    assert len(str(obs_br["body_hash"])) == 64
    br_sigs = json.loads(obs_br["entities_json"]).get("signals") or []
    assert f"SAME_BODY_AS_OWNER:{fid_owner}" in br_sigs
    assert "CANARY_LEAK:user_a:CANARY_ALICE_9911" in br_sigs
    assert "CORS_REFLECTS_ORIGIN_WITH_CREDS" in br_sigs
    assert "COOKIE_MISSING_FLAGS:httponly" in br_sigs

    # 5. Gateway observation matches SAME_BODY_AS_OWNER against proxy's 64-char user_a observation
    import socket

    handler = GatewayHandler(
        store,
        config=cfg,
        allow_local_fixture_scope=True,
        dns_resolver=lambda h, p, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
        http_transport=lambda m, u, h, b: {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": owner_body.decode("utf-8"),
            "content_type": "application/json",
        },
    )
    tok = seed_run(store, run_id="run_sig7_gw", target_id="tgt_sig7", role="web_deep")
    run = dict(store.get_run_by_token_hash(sha256_text(tok)) or {})
    receipt = handler._execute_scoped_http(run, "tgt_sig7", "user_b", "GET", f"{base_url}/api/invoices/1001")
    assert f"SAME_BODY_AS_OWNER:{fid_owner}" in (receipt.get("signals") or [])


def test_live_proxy_preserves_multi_set_cookie_and_emits_auto_signal_headers(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    cfg = tmp_cfg
    """Live loopback WebScopeProxy wire test: multiple Set-Cookie headers are preserved as a list
    in the flow file, and X-HB-Signals / X-HB-New-Signal emit compute_auto_signals()."""

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            body = b'{"data":{"__schema":{"types":[{"name":"User"}]}}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "prefs=compact; Path=/; Secure; HttpOnly")
            self.send_header("Set-Cookie", "session=s12345; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    _, _, checker = _seed_loopback_target(store, cfg, base_url, target_id="tgt_live_proxy")
    proxy = WebScopeProxy(
        store,
        cfg,
        "tgt_live_proxy",
        allow_local_fixture_scope=True,
    )

    async def _run_req() -> httpx.Response:
        info = await proxy.start()
        proxy_url = str(info["proxy_url"])
        try:
            async with httpx.AsyncClient(proxy=proxy_url, timeout=5.0) as client:
                return await client.get(f"{base_url}/graphql")
        finally:
            await proxy.stop()

    try:
        resp = asyncio.run(_run_req())
        assert resp.status_code == 200
        fid = resp.headers.get("X-HB-Flow-Id")
        assert fid
        xhb_sig = resp.headers.get("X-HB-Signals") or ""
        xhb_new = resp.headers.get("X-HB-New-Signal") or ""
        assert "COOKIE_MISSING_FLAGS:httponly,secure" in xhb_sig
        assert "GRAPHQL_INTROSPECTION_OPEN" in xhb_sig
        assert "COOKIE_MISSING_FLAGS:httponly,secure" in xhb_new

        obs = store.get_observation(fid)
        assert obs is not None
        assert len(str(obs["body_hash"])) == 64
        with gzip.open(Path(str(obs["flow_file_ref"])), "rt", encoding="utf-8") as gz:
            flow_doc = json.loads(gz.read())
        sc_hdr = next((v for k, v in flow_doc["response_headers"].items() if k.lower() == "set-cookie"), None)
        assert isinstance(sc_hdr, list) and len(sc_hdr) == 2
    finally:
        srv.shutdown()
        srv.server_close()


def test_agent_browser_driver_passes_content_text_on_har_start(tmp_path: Path) -> None:
    """AgentBrowserDriver must pass `['network', 'har', 'start', '--content', 'text']` on open/goto."""
    recorded_cmds: list[list[str]] = []

    def _fake_run(argv: list[str], *, env: dict[str, str] | None = None, timeout: float = 45.0) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout='{"success": true, "data": {}}', stderr="")

    drv = AgentBrowserDriver(binary="/usr/bin/true", cmd_runner=_fake_run)
    for act in ("open", "goto"):
        recorded_cmds.clear()
        res = drv.execute_action(
            "user_a",
            act,
            {
                "url": "https://app.example.test/",
                "_target_id": "tgt_har",
                "_allowed_domains": ["app.example.test"],
                "_artifacts_dir": str(tmp_path),
            },
            cookies={},
            headers={},
        )
        assert res["ok"] is True
        har_starts = [cmd for cmd in recorded_cmds if "har" in cmd and "start" in cmd]
        assert len(har_starts) == 1
        assert har_starts[0][-5:] == ["network", "har", "start", "--content", "text"]


def test_stage0_parses_large_openapi_oidc_jwks_sitemap_and_meta_csrf(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    cfg = tmp_cfg
    """stage0.py must parse OpenAPI > 131,072 bytes without truncation, OIDC, JWKS,
    sitemap.xml, and meta_csrf into discovered routes and site-repo/api/ artifacts."""
    # Build a > 150 KB OpenAPI spec
    large_paths: dict[str, Any] = {
        "/api/v1/orders/{order_id}": {
            "get": {
                "summary": "Get order",
                "parameters": [{"name": "expand", "in": "query", "schema": {"type": "string"}}],
            },
            "post": {
                "summary": "Update order",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"status": {"type": "string"}, "note": {"type": "string"}},
                            }
                        }
                    }
                },
            },
        },
        "/api/v1/tail-endpoint": {
            "get": {
                "summary": "Tail endpoint beyond 131KB",
                "description": "X" * 150_000,
                "parameters": [{"name": "tail_flag", "in": "query"}],
            }
        },
    }
    openapi_body = json.dumps({"openapi": "3.0.3", "info": {"title": "Big"}, "paths": large_paths})
    assert len(openapi_body) > 131_072

    class _SpecHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            host_hdr = self.headers.get("Host") or "127.0.0.1"
            base = f"http://{host_hdr}"
            p = urlparse(self.path).path
            if p == "/openapi.json":
                self._send(200, "application/json", openapi_body)
            elif p == "/.well-known/openid-configuration":
                oidc = {
                    "issuer": base,
                    "authorization_endpoint": f"{base}/oauth/authorize",
                    "token_endpoint": f"{base}/oauth/token",
                    "userinfo_endpoint": f"{base}/oauth/userinfo",
                    "jwks_uri": f"{base}/.well-known/jwks.json",
                }
                self._send(200, "application/json", json.dumps(oidc))
            elif p == "/.well-known/jwks.json":
                jwks = {"keys": [{"kid": "k1", "kty": "RSA", "alg": "RS256", "use": "sig"}]}
                self._send(200, "application/json", json.dumps(jwks))
            elif p == "/sitemap.xml":
                sm = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    f"<url><loc>{base}/portal/reports</loc></url>"
                    f"<url><loc>{base}/portal/billing</loc></url>"
                    "</urlset>"
                )
                self._send(200, "application/xml", sm)
            elif p == "/":
                html = (
                    '<html><head><meta name="csrf-token" content="tok_meta_777"></head>'
                    '<body><form method="POST" action="/portal/save"><input name="title">'
                    "</body></html>"
                )
                self._send(200, "text/html", html)
            else:
                self._send(404, "text/plain", "not found")

        def _send(self, code: int, ct: str, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _SpecHandler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    _, shared, _ = _seed_loopback_target(store, cfg, base_url, target_id="tgt_stage0_specs")
    cfg.agent_browser_bin = str(tmp_path / "no-browser")
    cfg.katana_bin = str(tmp_path / "no-katana")
    cfg.pd_httpx_bin = str(tmp_path / "no-httpx")
    try:
        res = stage0.collect_live_stage0(store, cfg, "tgt_stage0_specs", allow_local_fixture_scope=True, enable_network=True)
        assert res["ok"] is True
        assert res["openapi_specs"] >= 1
        assert res["sitemap_urls"] == 2
        assert res["oidc_discovery"]["issuer"] == base_url
        assert res["jwks"]["count"] == 1
        assert any(m["content"] == "tok_meta_777" for m in res["meta_csrf"])

        # Verify >131 KB OpenAPI spec was NOT truncated in pages/ or api/
        saved_page = shared / "site-repo" / "pages" / "openapi.json"
        assert saved_page.is_file()
        assert len(saved_page.read_text(encoding="utf-8")) == len(openapi_body)

        oa_stage0 = json.loads((shared / "site-repo" / "api" / "openapi-stage0.json").read_text(encoding="utf-8"))
        assert "/api/v1/tail-endpoint" in oa_stage0["routes"]
        assert "/api/v1/orders/{order_id}" in oa_stage0["routes"]

        routes_sidecar = store.read_twin_sidecar("prog_unified", "routes")
        assert "/api/v1/tail-endpoint" in routes_sidecar
        assert "/oauth/token" in routes_sidecar
        assert "/portal/reports" in routes_sidecar

        # Verify unclosed form and meta_csrf persisted in forms.json
        forms_doc = json.loads((shared / "site-repo" / "api" / "forms.json").read_text(encoding="utf-8"))
        assert any(f["action_path"] == "/portal/save" for f in forms_doc["forms"])
        assert any(m["content"] == "tok_meta_777" for m in forms_doc["meta_csrf"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_schema_unifies_canonical_path_shapes_and_has_no_1000_obs_cutoff(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    cfg = tmp_cfg
    """schema.py must emit unified :id/:num/:uuid shapes with zero {id} duplicates
    and learn endpoints beyond observation 1,000."""
    base_url = "https://api.example.test"
    _seed_loopback_target(store, cfg, base_url, target_id="tgt_schema_big")

    # Insert 1,050 observations; the 1,050th hits a unique endpoint `/api/beyond-1000`
    ts = utc_now_iso()
    for i in range(1049):
        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=ts,
                target_id="tgt_schema_big",
                actor_profile="user_a",
                host="api.example.test",
                method="GET",
                path_shape=canonical_path_shape(f"/api/orders/ord_deadbeef01/items/{i + 1}"),
                status=200,
                content_type="application/json",
                body_hash=sha256_text(f"ok-{i}"),
                body_len=10,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )
    store.insert_observation(
        Observation(
            flow_id=new_ulid("flow_"),
            ts=ts,
            target_id="tgt_schema_big",
            actor_profile="user_a",
            host="api.example.test",
            method="POST",
            path_shape="/api/beyond-limit",
            status=201,
            content_type="application/json",
            body_hash=sha256_text("beyond"),
            body_len=6,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )

    doc = schema.learn_openapi_from_observations(
        store,
        "tgt_schema_big",
        handle="acme",
        extra_routes=["/api/orders/ord_deadbeef01/items/999"],
        forms=[{"action_path": "/api/orders/ord_deadbeef01/items/42", "method": "POST", "fields": [{"name": "qty"}]}],
    )
    paths = doc["paths"]
    assert "/api/beyond-limit" in paths
    assert "/api/orders/:id/items/:num" in paths
    assert not any("{id}" in p for p in paths)


def test_html_forms_keeps_unclosed_form_and_persists_meta_csrf(tmp_path: Path) -> None:
    """html_forms.py must flush unclosed <form> elements on close() and persist meta_csrf."""
    html = (
        '<html><head><meta name="csrf-token" content="abc_csrf_123"></head><body>'
        '<form method="POST" action="/account/email">'
        '<input type="email" name="email" required>'
        '<input type="hidden" name="_csrf" value="h1">'
    )
    parsed = html_forms.extract_forms_and_links("https://app.example.test/settings", html)
    assert len(parsed["forms"]) == 1
    assert parsed["forms"][0]["action_path"] == "/account/email"
    assert [f["name"] for f in parsed["forms"][0]["fields"]] == ["email", "_csrf"]
    assert parsed["meta_csrf"] == [{"name": "csrf-token", "content": "abc_csrf_123"}]

    dest = html_forms.write_forms_artifact(tmp_path, parsed["forms"], meta_csrf=parsed["meta_csrf"])
    data = json.loads(dest.read_text(encoding="utf-8"))
    assert data["count"] == 1
    assert data["meta_csrf"] == [{"name": "csrf-token", "content": "abc_csrf_123"}]
    assert html_forms.read_meta_csrf_artifact(tmp_path) == [{"name": "csrf-token", "content": "abc_csrf_123"}]


def test_crawl_skips_placeholders_and_deduplicates_paginated_query_links(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    cfg = tmp_cfg
    """crawl.py must ignore :num/:uuid/:hex/:id seed routes and not exhaust its 25-page budget
    on paginated query links."""
    hit_paths: list[str] = []

    class _PaginatedHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            hit_paths.append(self.path)
            pu = urlparse(self.path)
            if pu.path == "/":
                links = "".join(f'<a href="/items?page={i}">P{i}</a>' for i in range(1, 35))
                html = (
                    '<html><head><meta name="xsrf-token" content="crawl_csrf_9"></head>'
                    f'<body>{links}<a href="/admin-panel">Admin</a></body></html>'
                )
                self._send(200, "text/html", html)
            elif pu.path == "/items":
                self._send(200, "text/html", "<html><body>Items page</body></html>")
            elif pu.path == "/admin-panel":
                self._send(200, "text/html", "<html><body>Admin panel</body></html>")
            else:
                self._send(404, "text/plain", "not found")

        def _send(self, code: int, ct: str, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _PaginatedHandler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    tok, shared, _ = _seed_loopback_target(store, cfg, base_url, target_id="tgt_crawl_pag")
    # Seed literal canonical placeholder routes that MUST be skipped
    store.merge_twin_sidecar("prog_unified", "routes", ["/orders/:num", "/users/:uuid", "/tokens/:hex", "/inv/:id", "/items"])
    handler = GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)
    run = dict(store.get_run_by_token_hash(sha256_text(tok)) or {})
    try:
        res = crawl.crawl_authenticated(handler, run, {"actor": "user_a", "url": base_url, "max_pages": 25, "max_depth": 2})
        assert res["ok"] is True
        # Literal placeholders must never be requested
        assert not any(any(tok_p in p for tok_p in (":num", ":uuid", ":hex", ":id")) for p in hit_paths)
        # Paginated links must be capped well below 25, allowing /admin-panel to be crawled!
        paginated_hits = [p for p in hit_paths if p.startswith("/items?page=")]
        assert len(paginated_hits) <= 2
        assert "/admin-panel" in hit_paths
        assert res["pages_crawled"] < 10
        assert any(m["content"] == "crawl_csrf_9" for m in (res.get("meta_csrf") or []))
    finally:
        srv.shutdown()
        srv.server_close()


def test_hb_routes_ledger_merges_sources_collapses_oracles_and_works_offline(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    cfg = tmp_cfg
    """hb routes [filter] must merge Stage-0 specs, forms, sidecars, and SQLite observations,
    collapse repeated (actor, status, body_hash) retries, flag untoggled params, and work for offline roles."""
    base_url = "https://shop.example.test"
    tok_hunter, shared, _ = _seed_loopback_target(store, cfg, base_url, target_id="tgt_routes_d2")

    # 1. Stage-0 OpenAPI artifact with 2 params (one observed, one untoggled)
    api_dir = shared / "site-repo" / "api"
    api_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "openapi-stage0.json").write_text(
        json.dumps(
            {
                "source_url": f"{base_url}/openapi.json",
                "routes": ["/api/invoices"],
                "operations": [
                    {
                        "method": "GET",
                        "path": "/api/invoices",
                        "path_shape": "/api/invoices",
                        "query_params": ["period", "list_ref"],
                        "body_params": [],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    # 2. HTML form artifact
    html_forms.write_forms_artifact(
        shared,
        [
            {
                "method": "POST",
                "action_path": "/api/profile",
                "fields": [{"name": "display_name"}, {"name": "role_hint"}],
            }
        ],
    )

    # 3. Twin JS sidecar route
    store.merge_twin_sidecar("prog_unified", "routes", ["/api/js-secret-route"])

    # 4. SQLite observations: 1x GET /api/invoices?period=2026 (user_a 200) + 5x identical 403s (user_b)
    from hackbot.surfaces.web import ops as web_ops

    web_ops.persist_observation(
        store,
        cfg.flows_dir,
        target_id="tgt_routes_d2",
        actor="user_a",
        method="GET",
        url=f"{base_url}/api/invoices?period=2026",
        req_headers={},
        req_body=None,
        status=200,
        resp_headers={"Content-Type": "application/json"},
        resp_body='{"items":[]}',
    )
    for _ in range(5):
        web_ops.persist_observation(
            store,
            cfg.flows_dir,
            target_id="tgt_routes_d2",
            actor="user_b",
            method="GET",
            url=f"{base_url}/api/invoices?period=2026",
            req_headers={},
            req_body=None,
            status=403,
            resp_headers={"Content-Type": "application/json"},
            resp_body='{"error":"forbidden"}',
        )

    # Verify routes is in _COMMON / ROLE_OPS and OUTSIDE LIVE_NETWORK_OPS
    assert "routes" not in LIVE_NETWORK_OPS
    assert "routes" in ROLE_OPS["final_gate"]
    assert "routes" in ROLE_OPS["jury"]
    assert "routes" in ROLE_OPS["web_deep"]

    handler = GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)

    # Offline role (`final_gate`) can query `routes` via gateway RPC!
    tok_fg = seed_run(store, run_id="run_fg_routes", target_id="tgt_routes_d2", role="final_gate")
    res_all = handler.handle_rpc({"op": "routes", "token": tok_fg})
    assert res_all["ok"] is True
    by_key = {(r["method"], r["path"]): r for r in res_all["routes"]}

    assert ("GET", "/api/invoices") in by_key
    assert ("POST", "/api/profile") in by_key
    assert ("GET", "/api/js-secret-route") in by_key

    inv = by_key[("GET", "/api/invoices")]
    assert set(inv["sources"]) >= {"openapi", "observed"}
    assert "list_ref" in inv["untoggled_params"]
    assert "period" not in inv["untoggled_params"]
    assert inv["flat_oracle_repeats"] == 4
    assert "403x5(same)" in inv["actor_summary"]
    assert "METHOD | PATH | PARAMS | UNTOGGLED | STATUSES BY ACTOR" in res_all["table"]

    # Filter support
    res_filt = handler.handle_rpc({"op": "routes", "token": tok_hunter, "filter": "profile"})
    assert res_filt["ok"] is True
    assert res_filt["total"] == 1
    assert res_filt["routes"][0]["path"] == "/api/profile"
    assert set(res_filt["routes"][0]["untoggled_params"]) == {"display_name", "role_hint"}

    # CLI parser & dispatch smoke test
    parser = cli.build_parser()
    args = parser.parse_args(["routes", "invoices", "--limit", "10"])
    called: dict[str, Any] = {}

    class _FakeClient:
        def call(self, op: str, **kwargs: Any) -> dict[str, Any]:
            called["op"] = op
            called["kwargs"] = kwargs
            return {"ok": True}

    cli.dispatch(args, _FakeClient())  # type: ignore[arg-type]
    assert called == {"op": "routes", "kwargs": {"filter": "invoices", "offset": 0, "limit": 10}}
