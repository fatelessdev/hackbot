"""Turn 43 unit + live loopback wire tests for Server-Side Discovery, Passive Schema Learning,
Autorize Replay, Arjun Parameter Mining, and AttackGraph Retirement.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Program, Run, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, hash_cap_token, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import html_forms, schema, site_repo, stage0


def _seed_loopback_target(store: HuntStore, cfg: HackbotConfig, base_url: str, tid: str = "tgt_ssr") -> tuple[str, Path]:
    now = utc_now_iso()
    scope = {"include": [base_url], "exclude": []}
    store.upsert_program(
        Program(
            program_id=f"prg_{tid}",
            handle=f"app-{tid}",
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
            program_id=f"prg_{tid}",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path=base_url,
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    tok = f"cap_{tid}"
    store.insert_run(
        Run(
            run_id=f"run_{tid}",
            target_id=tid,
            role="web_deep",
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
    return tok, shared


def test_stage0_pd_httpx_forms_crawl_schema_autorize_and_param_miner(tmp_path: Path) -> None:
    """End-to-end live loopback verification of all 5 SSR/real-world discovery upgrades."""
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)

    class _AppHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _actor(self) -> str:
            ck = self.headers.get("Cookie") or ""
            if "sid=alice" in ck:
                return "user_a"
            if "sid=bob" in ck:
                return "user_b"
            return "unauth"

        def do_GET(self) -> None:
            pu = urlparse(self.path)
            qs = parse_qs(pu.query)
            actor = self._actor()

            if pu.path == "/":
                html = (
                    '<html><head><title>Acme Portal</title></head><body>'
                    '<a href="/login">Login</a><a href="/docs">Docs</a>'
                    + ('<a href="/dashboard">Dashboard</a>' if actor == "user_a" else "")
                    + "</body></html>"
                )
                self._send(200, "text/html", html, {"X-Powered-By": "Express", "Server": "nginx/1.24.0"})
                return
            if pu.path == "/login":
                html = (
                    '<html><body><form method="POST" action="/auth/login">'
                    '<input type="hidden" name="_csrf" value="c123">'
                    '<input type="email" name="email" required>'
                    '<input type="password" name="password" required>'
                    "</form></body></html>"
                )
                self._send(200, "text/html", html)
                return
            if pu.path == "/docs":
                html = '<html><body><h1>API Docs</h1><a href="/api/v1/public">Public</a></body></html>'
                self._send(200, "text/html", html)
                return
            if pu.path == "/dashboard":
                if actor == "unauth":
                    self._send(401, "application/json", '{"error":"login required"}')
                    return
                html = (
                    '<html><head><title>Member Dashboard</title></head><body>'
                    '<a href="/settings">Settings</a><a href="/api/v1/invoices/101">Invoice 101</a>'
                    '<form method="POST" action="/api/v1/profile/update">'
                    '<input type="hidden" name="csrf_token" value="t99">'
                    '<input type="text" name="display_name">'
                    '<select name="tier"><option value="free">Free</option><option value="pro">Pro</option></select>'
                    "</form></body></html>"
                )
                self._send(200, "text/html", html)
                return
            if pu.path == "/settings":
                if actor != "user_a":
                    self._send(403, "application/json", '{"error":"forbidden"}')
                    return
                self._send(200, "text/html", "<html><title>Alice Settings</title><body>Only Alice</body></html>")
                return
            if pu.path == "/api/v1/invoices/101":
                # Deliberate BOLA: user_b can read user_a's invoice; unauth gets 401
                if actor == "unauth":
                    self._send(401, "application/json", '{"error":"unauth"}')
                    return
                self._send(200, "application/json", '{"invoice_id":101,"owner":"alice","amount":4500}')
                return
            if pu.path == "/api/v1/search":
                # Accepts hidden query parameter `debug`
                if "debug" in qs:
                    self._send(200, "application/json", json.dumps({"results": [], "debug_echo": qs["debug"][0]}))
                else:
                    self._send(200, "application/json", '{"results":[]}')
                return
            if pu.path == "/api/v1/public":
                self._send(200, "application/json", '{"status":"ok"}')
                return
            self._send(404, "application/json", '{"error":"not found"}')

        def do_POST(self) -> None:
            pu = urlparse(self.path)
            ln = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(ln).decode("utf-8", errors="replace")
            if pu.path == "/api/v1/profile/update":
                try:
                    data = json.loads(raw) if raw.strip().startswith("{") else {}
                except ValueError:
                    data = {}
                # Accepts hidden mass-assignment JSON parameter `role`
                if "role" in data:
                    self._send(200, "application/json", json.dumps({"updated": True, "assigned_role": data["role"]}))
                else:
                    self._send(200, "application/json", '{"updated":true}')
                return
            self._send(404, "application/json", '{"error":"not found"}')

        def _send(self, code: int, ct: str, body: str, extra: dict[str, str] | None = None) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ct)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _AppHandler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    tok, shared = _seed_loopback_target(store, cfg, base_url)
    cfg.agent_browser_bin = str(tmp_path / "no-browser")
    try:
        # 1. Stage 0 runs live pd-httpx tech detection + extracts pre-login HTML forms & /docs
        s0 = stage0.collect_live_stage0(store, cfg, "tgt_ssr", allow_local_fixture_scope=True, enable_network=True)
        assert s0["ok"] is True
        assert s0["live_hosts"] >= 1
        assert any("Express" in t or "Nginx" in t for t in s0["tech_stack"]), s0["tech_stack"]
        assert s0["forms"] >= 1
        forms_pre = html_forms.read_forms_artifact(shared)
        assert any(f["action_path"] == "/auth/login" and "_csrf" in f["csrf_fields"] for f in forms_pre)

        # 2. Register user_a & user_b and run authenticated `hb crawl --actor user_a`
        store.save_session("tgt_ssr", "user_a", cookies={"sid": "alice"}, status="valid")
        store.save_session("tgt_ssr", "user_b", cookies={"sid": "bob"}, status="valid")
        gw = GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)

        cr = gw.handle_rpc({"token": tok, "op": "crawl", "actor": "user_a", "max_pages": 20, "max_depth": 2})
        assert cr["ok"] is True
        assert "/dashboard" in cr["routes_discovered"]
        assert "/settings" in cr["routes_discovered"]
        assert "/api/v1/invoices/101" in cr["routes_discovered"]
        assert cr["forms_found"] >= 2
        assert any(f["action_path"] == "/api/v1/profile/update" and "tier" in f["fields"] for f in cr["forms_preview"])

        # 3. `evidence_index forms` surfaces extracted forms cleanly (and retired `hypotheses` is rejected)
        ei_f = gw.handle_rpc({"token": tok, "op": "evidence_index", "collection": "forms"})
        assert ei_f["ok"] is True and ei_f["total"] >= 2
        assert any("/api/v1/profile/update" in it for it in ei_f["items"])
        assert gw.handle_rpc({"token": tok, "op": "evidence_index", "collection": "hypotheses"})["ok"] is False

        # 4. Passive OpenAPI schema learner populated real request/response schemas (not empty placeholders!)
        openapi_data = json.loads((shared / "site-repo" / "api" / "openapi-inferred.json").read_text())
        inv_key = next(k for k in openapi_data["paths"] if k.startswith("/api/v1/invoices/"))
        inv_op = openapi_data["paths"][inv_key]["get"]
        resp_props = inv_op["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        assert "invoice_id" in resp_props and "amount" in resp_props
        prof_op = openapi_data["paths"]["/api/v1/profile/update"]["post"]
        assert "display_name" in prof_op["requestBody"]["content"]["application/x-www-form-urlencoded"]["schema"]["properties"]

        # 5. Autorize-style cross-actor sweep automatically catches user_b reading user_a's /api/v1/invoices/101
        az = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "autorize", "actor_owner": "user_a", "actor_probe": "user_b"})
        assert az["ok"] is True and az["endpoints_checked"] >= 2
        bola = [s for s in az["suspicious"] if "/invoices/" in s["path_shape"]]
        assert bola and bola[0]["results"]["user_b"]["same_as_owner"] is True
        assert bola[0]["results"]["unauth"]["status"] == 401

        # 6. Arjun-style binary-search parameter miner finds hidden `debug` (query) & `role` (JSON) in O(k log N) requests!
        mq = gw.handle_rpc({"token": tok, "op": "probe", "url": f"{base_url}/api/v1/search", "actor": "user_a", "mine_params": "query"})
        assert mq["ok"] is True
        assert [d["param"] for d in mq["discovered"]] == ["debug"]
        assert mq["requests_sent"] < 20  # vs 70 linear requests!

        mj = gw.handle_rpc({"token": tok, "op": "probe", "url": f"{base_url}/api/v1/profile/update", "method": "POST", "actor": "user_a", "mine_params": "json"})
        assert mj["ok"] is True
        assert [d["param"] for d in mj["discovered"]] == ["role"]
        assert mj["requests_sent"] < 20
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()
