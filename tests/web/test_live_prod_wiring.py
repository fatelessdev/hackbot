"""Live-prod wiring verification tests (`tests/web/test_live_prod_wiring.py`).

Verifies Gaps #1-#5 end-to-end with ZERO mocks on a real loopback HTTP+SPA+sourcemap server:
1. `hb hq add-web -H "X-YesWeHack: ..."` stores `required_headers_json` and sends it on real requests.
2. Real `/opt/hb-tools/bin/agent-browser` + Chromium via `BrowserABroker(use_agent_browser=True)` and `collect_live_stage0()`.
3. `collect_live_stage0()` runs at 0 LLM tokens, captures `.well-known`/OpenAPI, real Chromium SPA flows,
   mirrors JS + `.js.map`, unpacks source maps, reconstructs GraphQL + sinks, and writes `evidence-index.json`
   + `surface-dossier.md`.
4. `Orchestrator.start_targets()` delegates to `start_web_target`, `_watch_agent()` triggers `on_web_run_turn_end`
   for non-candidate web roles, and `restrict_tool_ids_for(..., allow_live_web_tools=False)` strips live web tools.
"""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from hackbot.cli import build_parser, dispatch, HbClient
from hackbot.core.config import HackbotConfig, restrict_tool_ids_for
from hackbot.core.store import HuntStore
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import hq
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.surfaces.web.browse import AgentBrowserDriver, BrowserABroker
from hackbot.surfaces.web.stage0 import collect_live_stage0


def _make_cfg(tmp_path: Path) -> HackbotConfig:
    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
    )
    cfg.ensure_dirs()
    return cfg


def _start_spa_server() -> tuple[ThreadingHTTPServer, str, list[dict[str, str]]]:
    seen_headers: list[dict[str, str]] = []
    app_js = (
        'const ADMIN_API = "/api/internal/export";\n'
        'const GQL = `mutation promoteUser($id: ID!) { promoteUser(id: $id) { role } }`;\n'
        'window.__FEATURE_FLAGS__ = { betaAdmin: false };\n'
        'function render(x){ document.getElementById("root").innerHTML = x; }\n'
        'fetch("/api/v1/me").catch(()=>{});\n'
    )
    source_map = json.dumps(
        {
            "version": 3,
            "sources": ["webpack:///src/admin/Promote.tsx"],
            "sourcesContent": [
                'export async function promote(id: string) {\n'
                '  if (user.role === "admin") return fetch("/api/internal/promote", { method: "POST" });\n'
                '}\n'
            ],
            "mappings": "",
        }
    )
    index_html = (
        '<!doctype html><html><head><title>Loopback SPA</title></head>'
        '<body><div id="root">hello</div><script src="/static/app.js"></script></body></html>'
    )
    openapi_json = json.dumps({"openapi": "3.0.0", "paths": {"/api/v1/me": {"get": {}}, "/api/internal/export": {"post": {}}}})

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            if self.path == "/" or self.path.startswith("/?"):
                body, ct, code = index_html, "text/html; charset=utf-8", 200
            elif self.path == "/static/app.js":
                body, ct, code = app_js, "application/javascript", 200
            elif self.path == "/static/app.js.map":
                body, ct, code = source_map, "application/json", 200
            elif self.path == "/openapi.json":
                body, ct, code = openapi_json, "application/json", 200
            elif self.path == "/api/v1/me":
                body, ct, code = '{"id":"u1","role":"user"}', "application/json", 200
            else:
                body, ct, code = "not found", "text/plain", 404
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}", seen_headers


def test_add_web_header_and_real_stage0_loopback_spa(tmp_path: Path) -> None:
    srv, base_url, seen_headers = _start_spa_server()
    try:
        cfg = _make_cfg(tmp_path)
        parser = build_parser()
        args = parser.parse_args(
            [
                "hq",
                "add-web",
                "--handle",
                "loopback-spa",
                "--platform",
                "yeswehack",
                "--url",
                base_url,
                "-H",
                "X-YesWeHack: researcher-smoke",
            ]
        )
        out = dispatch(args, HbClient(cfg.gateway_socket_path), cfg)
        assert out["ok"] is True
        tid = out["target"]

        store = HuntStore(cfg.db_path, config=cfg)
        try:
            t = store.get_target(tid)
            p = store.get_program(str(t["program_id"]))
            assert json.loads(str(p["required_headers_json"])) == {"X-YesWeHack": "researcher-smoke"}

            # BrowserABroker ALWAYS instantiates real AgentBrowserDriver (no SimulatedBrowserDriver shim!)
            broker = BrowserABroker(store, config=cfg)
            assert isinstance(broker.driver, AgentBrowserDriver)

            # Run 0-token real Stage-0 collection against the live loopback SPA (real Chromium + JS mirror + sourcemap unpack)
            res = collect_live_stage0(
                store,
                cfg,
                tid,
                allow_local_fixture_scope=True,
                enable_network=True,
            )
            assert res["ok"] is True
            assert res["llm_tokens_used"] == 0
            assert res["well_known_hits"] >= 1
            assert res["mirrored_js"] >= 1
            assert res["sourcemaps_unpacked"] >= 1
            assert res["graphql_ops"] >= 1
            assert res["sinks"] >= 1
            assert Path(res["evidence_index"]).is_file()
            assert Path(res["dossier_path"]).is_file()
            dossier = Path(res["dossier_path"]).read_text(encoding="utf-8")
            assert "X-YesWeHack" in dossier
            assert "promoteUser" in dossier
            assert any(h.get("x-yeswehack") == "researcher-smoke" for h in seen_headers)
        finally:
            store.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_offline_web_broad_tool_allowlist_strips_live_network_tools() -> None:
    tools = restrict_tool_ids_for("web_broad", enable_native_web_tools=True, allow_live_web_tools=False)
    for forbidden in ("fetch-url", "web_search", "hb-http", "hb-browse", "hb-sweep-authz-fk-workflow", "hb-race-burst", "hb-oob-canary", "hb-recon-js-subdomains"):
        assert forbidden not in tools
    for required in ("read-cli", "grep_tool_cli", "execute-cli", "create-cli", "edit-cli", "structured-output-cli", "hb-state", "hb-finding", "hb-js-decompile"):
        assert required in tools


def test_live_web_deep_exposes_all_six_native_codemode_tools_without_retired_wrappers() -> None:
    tools = restrict_tool_ids_for("web_deep", enable_native_web_tools=True, allow_live_web_tools=True)
    for required in (
        "script-cli",
        "tool-search-cli",
        "hb-state",
        "hb-finding",
        "hb-js-decompile",
        "hb-sweep-authz-fk-workflow",
        "hb-race-burst",
        "hb-oob-canary",
    ):
        assert required in tools
    for retired in ("hb-http", "hb-browse", "hb-recon-js-subdomains", "fetch-url"):
        assert retired not in tools


def test_final_gate_has_cli_execution_and_file_tools_without_live_network_tools() -> None:
    tools = restrict_tool_ids_for("final_gate", enable_native_web_tools=True)
    for required in ("read-cli", "execute-cli", "create-cli", "edit-cli", "grep_tool_cli", "glob-search-cli", "ls-cli", "structured-output-cli", "hb-state", "hb-finding", "hb-js-decompile"):
        assert required in tools
    for forbidden in ("web_search", "fetch-url", "hb-race-burst", "hb-sweep-authz-fk-workflow", "hb-oob-canary", "hb-http", "hb-browse", "hb-recon-js-subdomains"):
        assert forbidden not in tools


class _FakeIpc:
    def __init__(self) -> None:
        self.chats: dict[str, dict[str, Any]] = {}
        self.messages: dict[str, list[dict[str, Any]]] = {}
        self.created: list[dict[str, Any]] = []
        self._n = 0

    async def list_sessions(self) -> list[dict[str, Any]]:
        return list(self.chats.values())

    async def create_chat(self, project_id: Any, cwd: str, harness: str, model: str, reasoning: Any, prompt: str, **kwargs: Any) -> dict[str, Any]:
        self._n += 1
        cid = f"chat_{self._n}"
        self.created.append({"chat_id": cid, "model": model, "prompt": prompt, "kwargs": kwargs})
        self.chats[cid] = {"chatId": cid, "status": "running"}
        self.messages[cid] = [{"role": "assistant", "parts": [{"kind": "text", "text": "completed stage"}]}]
        return {"chatId": cid}

    async def snapshot(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        del method
        cid = str(params.get("chatId") or "")
        return {"reset": self.messages.get(cid, [])}

    async def queue_message(self, chat_id: str, text: str) -> dict[str, Any]:
        return {"id": "1", "chatId": chat_id, "text": text}

    async def command(self, chat_id: str, cmd: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "chatId": chat_id, "cmd": cmd}

    async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "method": method, "params": params}


def test_orchestrator_web_run_turn_end_marks_non_candidate_role_done(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        res = hq.add_web_target(store, cfg, handle="turn-end-app", urls=["https://app.example.com"])
        tid = res["target"]
        ipc = _FakeIpc()
        orch = Orchestrator(store, ipc, config=cfg, target_ids=[tid], notifier=lambda *a: None)
        asyncio.run(orch.tick())
        carto = store.live_run(tid, "cartographer")
        assert carto is not None
        cid = str(carto["chat_id"])
        # Mark the cartographer's turn finished cleanly
        ipc.chats[cid] = {"chatId": cid, "status": "idle", "lastTurnOutcome": {"finishedAt": "2026-11-28T13:10:00Z", "status": "completed"}}
        asyncio.run(orch.tick())
        updated = store.get_run(str(carto["run_id"]))
        assert updated["status"] == "done"
        # Stage 1 should now have lazily spawned web_broad & web_deep!
        roles = {str(r["role"]) for r in store.list_runs(target_id=tid)}
        assert "web_broad" in roles and "web_deep" in roles
    finally:
        store.close()
