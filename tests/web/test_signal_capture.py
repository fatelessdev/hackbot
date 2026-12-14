"""Tests for unified signal capture, multi-valued headers, Stage-0 spec parsing,
unified schema shapes, unclosed forms/meta_csrf, crawler placeholder/pagination guards,
and proxy/race WAF telemetry parity."""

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
from hackbot.core.models import ActorObject, Observation, SessionRecord
from hackbot.core.store import HuntStore
from hackbot.core.util import canonical_path_shape, new_ulid, sha256_text, utc_now_iso
from hackbot.gateway.ops import ROLE_OPS
from hackbot.gateway.server import GatewayHandler, RateAndWafGuard
from hackbot.surfaces.web import crawl, html_forms, schema, stage0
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


def test_agent_browser_driver_starts_har_without_false_content_flag(tmp_path: Path) -> None:
    """AgentBrowserDriver must invoke `['network', 'har', 'start']` without unsupported `--content text`."""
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
        assert har_starts[0][-3:] == ["network", "har", "start"]
        assert "--content" not in har_starts[0]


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


def test_stage0_persist_http_obs_uses_full_64char_hash_and_canonical_path_shape(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """stage0._persist_http_obs() must persist full 64-char body_hash and canonical_path_shape(url)."""
    base_url = "https://stage0-obs.example.test"
    _seed_loopback_target(store, tmp_cfg, base_url, target_id="tgt_stage0_obs")
    body = '{"id":42,"invoice":"inv-42","secret_note":"canonical-hash-check-body"}'
    url = f"{base_url}/api/v1/users/12345/invoices/550e8400-e29b-41d4-a716-446655440000"
    fid = stage0._persist_http_obs(
        store,
        tmp_cfg,
        "tgt_stage0_obs",
        url,
        "GET",
        {"Accept": "application/json"},
        {"status": 200, "headers": {"Content-Type": "application/json"}, "body": body, "content_type": "application/json"},
    )
    obs = store.get_observation(fid)
    assert obs is not None
    assert obs["body_hash"] == sha256_text(body)
    assert len(str(obs["body_hash"])) == 64
    assert obs["path_shape"] == canonical_path_shape(url)
    assert obs["path_shape"] == "/api/v1/users/:num/invoices/:uuid"


def test_live_proxy_suppresses_same_body_as_owner_on_xhb_new_signal(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Turn 56 noise guard: SAME_BODY_AS_OWNER must appear in X-HB-Signals/entities_json but NOT spam X-HB-New-Signal."""
    shared_body = b'{"page":"public-status","message":"identical-body-longer-than-32-bytes-for-hash"}'

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(shared_body)))
            self.end_headers()
            self.wfile.write(shared_body)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    _seed_loopback_target(store, tmp_cfg, base_url, target_id="tgt_sbao_guard")
    now_iso = utc_now_iso()
    for actor in ("user_a", "user_b"):
        store.upsert_session(
            SessionRecord(
                session_id=new_ulid("sess_"),
                target_id="tgt_sbao_guard",
                actor_profile=actor,
                cookies_json=json.dumps({"sid": f"{actor}_tok"}),
                headers_json="{}",
                jwt_raw=None,
                expires_at=None,
                status="active",
                updated_at=now_iso,
            )
        )
    proxy = WebScopeProxy(store, tmp_cfg, "tgt_sbao_guard", allow_local_fixture_scope=True)

    async def _run_two() -> tuple[httpx.Response, httpx.Response]:
        info = await proxy.start()
        proxy_url = str(info["proxy_url"])
        try:
            async with httpx.AsyncClient(proxy=proxy_url, timeout=5.0) as client:
                r_owner = await client.get(f"{base_url}/status", headers={"X-HB-Actor": "user_a"})
                r_other = await client.get(f"{base_url}/status", headers={"X-HB-Actor": "user_b"})
                return r_owner, r_other
        finally:
            await proxy.stop()

    try:
        r_owner, r_other = asyncio.run(_run_two())
        assert r_owner.status_code == 200 and r_other.status_code == 200
        owner_fid = r_owner.headers.get("X-HB-Flow-Id")
        assert owner_fid
        assert f"SAME_BODY_AS_OWNER:{owner_fid}" in (r_other.headers.get("X-HB-Signals") or "")
        assert "SAME_BODY_AS_OWNER:" not in (r_other.headers.get("X-HB-New-Signal") or "")
    finally:
        srv.shutdown()
        srv.server_close()


def test_live_proxy_records_waf_fact_unreliable_and_endpoint_429_cooldown(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """WebScopeProxy must mark WAF-blocked flows unreliable=1, insert fact_kind='waf', and log endpoint_429_cooldown."""

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/rate-a":
                body = b'{"error":"slow down"}'
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", "30")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/waf-block":
                body = b"<html>Just a moment... /cdn-cgi/challenge</html>"
                self.send_response(403)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    _seed_loopback_target(store, tmp_cfg, base_url, target_id="tgt_proxy_waf")
    proxy = WebScopeProxy(store, tmp_cfg, "tgt_proxy_waf", allow_local_fixture_scope=True)

    async def _run() -> tuple[httpx.Response, httpx.Response]:
        info = await proxy.start()
        proxy_url = str(info["proxy_url"])
        try:
            async with httpx.AsyncClient(proxy=proxy_url, timeout=5.0) as client:
                r_429 = await client.get(f"{base_url}/rate-a")
                r_waf = await client.get(f"{base_url}/waf-block")
                return r_429, r_waf
        finally:
            await proxy.stop()

    try:
        r_429, r_waf = asyncio.run(_run())
        assert r_429.status_code == 429
        assert r_waf.status_code == 403

        obs_429 = store.get_observation(str(r_429.headers.get("X-HB-Flow-Id") or ""))
        assert obs_429 is not None and int(obs_429["unreliable"]) == 1
        events = [
            json.loads(line)
            for line in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        ep_events = [e for e in events if e.get("kind") == "endpoint_429_cooldown"]
        assert len(ep_events) == 1
        assert ep_events[0]["path_shape"] == "/rate-a"

        obs_waf = store.get_observation(str(r_waf.headers.get("X-HB-Flow-Id") or ""))
        assert obs_waf is not None and int(obs_waf["unreliable"]) == 1
        waf_facts = store.conn.execute(
            "SELECT * FROM facts WHERE target_id = ? AND fact_kind = 'waf'",
            ("tgt_proxy_waf",),
        ).fetchall()
        assert len(waf_facts) == 1
        assert "proxy" in str(waf_facts[0]["summary"]).lower()
    finally:
        srv.shutdown()
        srv.server_close()


def test_race_burst_waf_telemetry_single_freeze_unreliable_and_cooldown_after_session_check(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """surfaces/web/race.py must check/set _race_cooldown after assemble_session_headers,
    classify burst responses with classify_rate_or_waf, record at most one _record_waf_freeze,
    and mark WAF-blocked burst observations unreliable=1."""
    base_url = "https://race-waf.example.test"
    tok, _, _ = _seed_loopback_target(store, tmp_cfg, base_url, target_id="tgt_race_waf")

    # Mark user_a session expired first: expired session must NOT poison _race_cooldown
    store.upsert_session(
        SessionRecord(
            session_id=new_ulid("sess_"),
            target_id="tgt_race_waf",
            actor_profile="user_a",
            cookies_json=json.dumps({"session": "old"}),
            headers_json="{}",
            jwt_raw=None,
            expires_at=None,
            status="expired",
            updated_at=utc_now_iso(),
        )
    )

    async def _waf_burst(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        return {
            "status": 403,
            "headers": {"content-type": "text/html"},
            "body": "<html>Just a moment... /cdn-cgi/challenge</html>",
            "content_type": "text/html",
        }

    gw = GatewayHandler(store, config=tmp_cfg, async_http_transport=_waf_burst, allow_local_fixture_scope=True)
    res_exp = gw.handle_rpc(
        {"token": tok, "op": "race", "url": f"{base_url}/redeem", "method": "POST", "actor": "user_a", "count": 4}
    )
    assert res_exp["ok"] is False
    assert "expired" in str(res_exp.get("error", "")).lower()
    assert "race-waf.example.test" not in gw._race_cooldown

    # Refresh session and fire immediately (must NOT hit race_cooldown)
    store.set_session_status("tgt_race_waf", "user_a", "active")
    res_waf = gw.handle_rpc(
        {"token": tok, "op": "race", "url": f"{base_url}/redeem", "method": "POST", "actor": "user_a", "count": 4}
    )
    assert res_waf["ok"] is True
    assert res_waf["count"] == 4
    assert gw.guard.frozen_remaining("race-waf.example.test") > 0

    # At most ONE waf fact / waf_freeze event recorded for the 4-request WAF burst
    waf_facts = store.conn.execute(
        "SELECT * FROM facts WHERE target_id = ? AND fact_kind = 'waf'",
        ("tgt_race_waf",),
    ).fetchall()
    assert len(waf_facts) == 1
    assert "(race)" in str(waf_facts[0]["summary"])

    # Every WAF-blocked burst observation is marked unreliable=1
    obs_rows = store.conn.execute(
        "SELECT unreliable FROM observations WHERE target_id = ?",
        ("tgt_race_waf",),
    ).fetchall()
    assert len(obs_rows) == 4
    assert all(int(r["unreliable"]) == 1 for r in obs_rows)

    # Confirm deferred D2 (`routes`) is kept out of ROLE_OPS and CLI
    assert "routes" not in ROLE_OPS["web_deep"]
    assert "routes" not in ROLE_OPS["final_gate"]
    assert "routes" not in cli.AGENT_COMMANDS
