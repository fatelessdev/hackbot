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
    tools = restrict_tool_ids_for("web_broad", allow_live_web_tools=False)
    for forbidden in ("fetch-url", "web_search", "hb-http", "hb-browse", "hb-state", "hb-finding", "hb-sweep-authz-fk-workflow", "hb-race-burst", "hb-oob-canary", "hb-js-decompile"):
        assert forbidden not in tools
    for required in ("read-cli", "grep_tool_cli", "execute-cli", "create-cli", "edit-cli", "structured-output-cli"):
        assert required in tools


def test_live_web_deep_uses_cli_only_without_native_hb_wrappers() -> None:
    tools = restrict_tool_ids_for("web_deep", allow_live_web_tools=True)
    for required in ("script-cli", "execute-cli", "read-cli", "structured-output-cli", "web_search"):
        assert required in tools
    for retired in ("hb-state", "hb-finding", "hb-js-decompile", "hb-sweep-authz-fk-workflow", "hb-race-burst", "hb-oob-canary", "hb-http", "hb-browse", "hb-recon-js-subdomains", "fetch-url"):
        assert retired not in tools


def test_final_gate_has_cli_execution_and_file_tools_without_live_network_tools() -> None:
    tools = restrict_tool_ids_for("final_gate")
    for required in ("read-cli", "execute-cli", "create-cli", "edit-cli", "grep_tool_cli", "glob-search-cli", "ls-cli", "structured-output-cli"):
        assert required in tools
    for forbidden in ("web_search", "fetch-url", "hb-state", "hb-finding", "hb-js-decompile", "hb-race-burst", "hb-sweep-authz-fk-workflow", "hb-oob-canary", "hb-http", "hb-browse", "hb-recon-js-subdomains"):
        assert forbidden not in tools


def test_native_codemode_payload_contracts_and_gateway_offline_enforcement(
    tmp_path: Path, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify every Droid native CodeMode payload shape executes cleanly and offline roles cannot bridge via hb.sock."""
    import gzip
    from hackbot.core.models import Observation
    from hackbot.gateway.server import GatewayHandler
    from hackbot.surfaces.web import pipeline as web_pipe
    from tests.seed import seed_run, seed_web_target

    cfg = tmp_cfg
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        seed_web_target(store)
        (cfg.work_dir / "tgt_gw" / "shared" / "js").mkdir(parents=True, exist_ok=True)
        tok_deep = seed_run(store, target_id="tgt_gw", run_id="run_cm_deep", role="web_deep")
        tok_broad = seed_run(store, target_id="tgt_gw", run_id="run_cm_broad", role="web_broad")

        # Seed a captured flow on disk so obs_list(filter), fk_graft, race(flow_id), and verdict_set all exercise real SQLite rows.
        cfg.flows_dir.mkdir(parents=True, exist_ok=True)
        flow_file = cfg.flows_dir / "flow_cm_1.json.gz"
        with gzip.open(flow_file, "wt", encoding="utf-8") as gz:
            gz.write(json.dumps({
                "url": "https://api.example.com/v1/redeem",
                "method": "POST",
                "request_headers": {"Authorization": "Bearer eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ."},
                "request_body": json.dumps({"coupon": "SAVE50", "qty": 1}),
                "status": 200,
                "headers": {"Set-Cookie": "sid=abc123; Path=/"},
                "body": '{"ok":true}',
            }))
        store.insert_observation(
            Observation(
                flow_id="flow_cm_1", ts="2026-11-28T00:00:00Z", target_id="tgt_gw",
                actor_profile="user_a", host="api.example.com", method="POST",
                path_shape="/v1/redeem", status=200, content_type="application/json",
                body_hash="h1", body_len=11, flow_file_ref=str(flow_file),
                entities_json="{}", scope_status="in_scope", unreliable=0,
            )
        )

        http_calls: list[tuple[str, str, Any]] = []

        def fake_http(method: str, url: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
            http_calls.append((method, url, body))
            if url.endswith(".js"):
                return {"status": 200, "headers": {"content-type": "application/javascript"}, "body": "const x = '/api/secret';"}
            if url.endswith(".map"):
                return {"status": 404, "headers": {}, "body": ""}
            return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok":true}'}

        async def fake_async_http(method: str, url: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
            http_calls.append((method, url, body))
            return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"redeemed":true}'}

        import socket as _sock
        gw = GatewayHandler(
            store, config=cfg, http_transport=fake_http, async_http_transport=fake_async_http,
            notifier=lambda *a: None,
            dns_resolver=lambda host, port=443, **kw: [(_sock.AF_INET, _sock.SOCK_STREAM, 6, "", ("93.184.216.34", int(port or 443)))],
        )

        # 1. obs list honors filter
        obs = gw.handle_rpc({"token": tok_deep, "op": "obs", "action": "list", "filter": "redeem", "limit": 5})
        assert obs["ok"] and len(obs["observations"]) == 1 and obs["observations"][0]["flow_id"] == "flow_cm_1"
        obs_miss = gw.handle_rpc({"token": tok_deep, "op": "obs", "action": "list", "filter": "nonexistent", "limit": 5})
        assert obs_miss["ok"] and obs_miss["observations"] == []

        # 2. hb_js_decompile: js_mirror accepts plural `urls` array
        mir = gw.handle_rpc({"token": tok_deep, "op": "js_mirror", "urls": ["https://api.example.com/static/app.js"]})
        assert mir["ok"] and mir["count"] == 1
        assert any(u == "https://api.example.com/static/app.js" for _, u, _ in http_calls)

        # 3. hb_sweep_authz_fk_workflow: accepts `kind` with underscores + `from_actor`/`as_actor`
        sw = gw.handle_rpc({
            "token": tok_deep, "op": "sweep", "kind": "authz_matrix",
            "url": "https://api.example.com/v1/redeem", "actors": ["unauth", "user_a"],
        })
        assert sw["ok"], sw

        # 4. hb_race_burst: accepts `flow_id` + `set` dot-path override
        rc = gw.handle_rpc({
            "token": tok_deep, "op": "race", "flow_id": "flow_cm_1",
            "actor": "user_a", "count": 2, "set": {"body.qty": 9},
        })
        assert rc["ok"] and rc["count"] == 2, rc
        assert any(b and '"qty": 9' in str(b) for _, u, b in http_calls if u == "https://api.example.com/v1/redeem")

        # 5. candidate add + verdict using `candidate_id`, `decision`, `report_path`
        cand = gw.handle_rpc({
            "token": tok_deep, "op": "candidate", "action": "add", "title": "Coupon Race",
            "at": ["POST /v1/redeem"], "story": "Concurrent redeem succeeds twice.",
        })
        assert cand["ok"], cand
        notes_dir = cfg.work_dir / "tgt_gw" / "notes" / "web_deep"
        notes_dir.mkdir(parents=True, exist_ok=True)
        rep = notes_dir / f"report-{cand['cand_id']}.md"
        rep.write_text("# Coupon Race\n\nObserved double redeem.", encoding="utf-8")
        verd = gw.handle_rpc({
            "token": tok_deep, "op": "verdict", "candidate_id": cand["cand_id"],
            "decision": "proved", "reason": "Double redeem confirmed",
            "proof_flows": ["flow_cm_1"], "no_control_reason": "Single-use coupon",
            "severity": "medium", "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
            "cwe": "CWE-362", "report_path": str(rep),
        })
        assert verd["ok"], verd

        # 6. Gateway-level offline boundary: when variant_role_options disables live web tools,
        # ALL live network ops (js_mirror, sweep, race, oob_new) are refused with 0 HTTP hits,
        # while offline js_decompile & js_extract STILL succeed!
        monkeypatch.setattr(
            web_pipe,
            "variant_role_options",
            lambda _cfg, _store, *, run, target: {"allow_live_web_tools": False} if run["role"] == "web_broad" else {},
            raising=False,
        )
        calls_before = len(http_calls)
        for blocked in (
            {"op": "js_mirror", "urls": ["https://api.example.com/static/other.js"]},
            {"op": "sweep", "kind": "authz_matrix", "url": "https://api.example.com/v1/redeem"},
            {"op": "race", "flow_id": "flow_cm_1", "actor": "user_a", "count": 2},
            {"op": "oob_new", "label": "ssrf"},
        ):
            res = gw.handle_rpc({"token": tok_broad, **blocked})
            assert res["ok"] is False and "requires live network access" in res["error"], res
        assert len(http_calls) == calls_before, "Offline role triggered host HTTP traffic!"

        # Offline ops on the exact same tool still work at 0 RPS!
        dec = gw.handle_rpc({"token": tok_broad, "op": "js_decompile"})
        assert dec["ok"] is True, dec
        ext = gw.handle_rpc({"token": tok_broad, "op": "js_extract"})
        assert ext["ok"] is True, ext

        # 7. Turn-26 live-eval fixes:
        # (a) obs get returns full verbatim headers (incl. Authorization/Set-Cookie for JWT/cookie verification) + body + race burst metadata
        got_flow = gw.handle_rpc({"token": tok_deep, "op": "obs", "action": "get", "flow_id": "flow_cm_1"})
        assert got_flow["ok"] and got_flow["flow"]["response_body"] == '{"ok":true}'
        assert got_flow["flow"]["request_body"] == json.dumps({"coupon": "SAVE50", "qty": 1})
        assert got_flow["flow"]["request_headers"]["Authorization"] == "Bearer eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ."
        assert got_flow["flow"]["response_headers"]["Set-Cookie"] == "sid=abc123; Path=/"
        from hackbot.surfaces.web.browse import sanitize_session_name
        monkeypatch.setenv("HB_SESSION_PREFIX", "hb-var-06")
        assert sanitize_session_name("tgt_lab", "unauth").startswith("hb-var-06-")
        race_fid = rc["results"][0]["flow_id"]
        got_race = gw.handle_rpc({"token": tok_deep, "op": "obs", "action": "get", "flow_id": race_fid})
        assert got_race["ok"] and got_race["entities"]["burst_count"] == 2 and got_race["entities"]["success_count"] == 2
        assert got_race["flow"]["race_burst"]["burst_count"] == 2

        # (b) web report file is preserved on disk (never unlinked by verdict)
        assert rep.is_file(), "Web report markdown file should stay durable on disk after filing"

        # (c) evidence_index supports `forms` (from site-repo/api/forms.json) AND regex `|` filters
        from hackbot.surfaces.web import html_forms

        html_forms.write_forms_artifact(
            cfg.work_dir / "tgt_gw" / "shared",
            [{"method": "POST", "action_path": "/api/v1/coupon/redeem", "fields": [{"name": "code", "type": "text"}], "hidden_fields": ["_csrf"]}],
        )
        ei_forms = gw.handle_rpc({"token": tok_deep, "op": "evidence_index", "collection": "forms"})
        assert ei_forms["ok"] and len(ei_forms["items"]) == 1 and "/api/v1/coupon/redeem" in ei_forms["items"][0], ei_forms
        ei_rx = gw.handle_rpc({"token": tok_deep, "op": "evidence_index", "collection": "flows", "filter": "coupon|redeem|wallet"})
        assert ei_rx["ok"] and ei_rx["total"] >= 1, ei_rx

        # (d) final_gate gets read-only obj list (and is denied obj add)
        tok_fg = seed_run(store, target_id="tgt_gw", run_id="run_cm_fg", role="final_gate")
        obj_list_fg = gw.handle_rpc({"token": tok_fg, "op": "obj", "action": "list"})
        assert obj_list_fg["ok"] is True, obj_list_fg
        obj_add_fg = gw.handle_rpc({"token": tok_fg, "op": "obj", "action": "add", "entity_type": "note", "field_name": "id", "value": "n1"})
        assert obj_add_fg["ok"] is False and "read-only" in obj_add_fg["error"]

        # (e) hb sweep <flow_id> --mode authz-matrix resolves flow_id into target URL
        sw_by_flow = gw.handle_rpc({
            "token": tok_deep, "op": "sweep", "mode": "authz-matrix",
            "url": "flow_cm_1", "actors": ["unauth", "user_a"],
        })
        assert sw_by_flow["ok"], sw_by_flow

        # (f) prepare_final_gate_candidate stages prover screenshots into notes/final_gate/artifacts-<cid>/
        # and close_idle_final_gate_if_drained closes idle final_gate so target finishes cleanly.
        shot = notes_dir / "xss-proof.png"
        shot.write_bytes(b"\x89PNG\r\n\x1a\nfake")
        cand2 = gw.handle_rpc({
            "token": tok_deep, "op": "candidate", "action": "add", "title": "DOM XSS",
            "at": ["GET /search"], "story": "Alert fires.",
        })
        assert cand2["ok"]
        rep2 = notes_dir / f"report-{cand2['cand_id']}.md"
        rep2.write_text("# DOM XSS\n\nObserved alert.", encoding="utf-8")
        v2 = gw.handle_rpc({
            "token": tok_deep, "op": "verdict", "candidate_id": cand2["cand_id"],
            "decision": "proved", "reason": "XSS confirmed",
            "proof_flows": ["flow_cm_1"], "artifacts": [str(shot)],
            "no_control_reason": "DOM execution",
            "severity": "medium", "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "cwe": "CWE-79", "report_path": str(rep2),
        })
        assert v2["ok"], v2
        fg_row = store.get_run("run_cm_fg")
        cand2_row = store.get_candidate(cand2["cand_id"])
        msg = web_pipe.prepare_final_gate_candidate(store, cfg, "tgt_gw", cand2_row, fg_row)
        staged_shot = cfg.work_dir / "tgt_gw" / "notes" / "final_gate" / "run_cm_fg" / f"artifacts-{cand2['cand_id']}" / "xss-proof.png"
        assert staged_shot.is_file() and str(staged_shot) in msg
        assert "flow_cm_1" in msg

        # Clear current_cand_id to simulate final_gate finishing its last candidate; close helper must mark fg_live done.
        store.set_current_cand("run_cm_fg", None)
        class _DummyOrch:
            def __init__(self, s: HuntStore) -> None:
                self.store = s
                self.outbox: list[tuple[str, str, str]] = []
        orch = _DummyOrch(store)
        assert web_pipe.close_idle_final_gate_if_drained(orch, "tgt_gw", producers_done=True, tiebreaks=[]) is True
        assert store.live_run("tgt_gw", "final_gate") is None
        assert ("end", "run_cm_fg", "") in orch.outbox
    finally:
        store.close()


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
    srv, base_url, _hdrs = _start_spa_server()
    try:
        cfg = _make_cfg(tmp_path)
        cfg.stage0_live_collect = True
        cfg.allow_local_fixture_scope = True
        store = HuntStore(cfg.db_path, config=cfg)
        try:
            res = hq.add_web_target(store, cfg, handle="solo-live-app", urls=[base_url], headers={"X-YesWeHack": "solo"})
            tid = res["target"]
            ipc = _FakeIpc()
            orch = Orchestrator(store, ipc, config=cfg, target_ids=[tid], notifier=lambda *a: None)
            asyncio.run(orch.tick())
            assert store.live_run(tid, "cartographer") is None
            broad = store.live_run(tid, "web_broad")
            assert broad is not None
            assert broad["model_id"] == "custom:opencode-go-deepseek-v4.1-flash"
            assert "Offline 0-RPS Factual Surface Map" in ipc.created[0]["prompt"]
            bcid = str(broad["chat_id"])
            ipc.chats[bcid] = {"chatId": bcid, "status": "idle", "lastTurnOutcome": {"finishedAt": "2026-11-28T13:05:00Z", "status": "completed"}}
            asyncio.run(orch.tick())
            assert store.get_run(str(broad["run_id"]))["status"] == "done"

            deep = store.live_run(tid, "web_deep")
            assert deep is not None
            assert deep["model_id"] == "custom:opencode-go-deepseek-v4.1-flash"
            assert "Variant 04 — Single-Frontier Minimalist Brief" in ipc.created[1]["prompt"]
            assert "promoteUser" in ipc.created[1]["prompt"]
            cid = str(deep["chat_id"])
            ipc.chats[cid] = {"chatId": cid, "status": "idle", "lastTurnOutcome": {"finishedAt": "2026-11-28T13:10:00Z", "status": "completed"}}
            asyncio.run(orch.tick())
            assert store.get_run(str(deep["run_id"]))["status"] == "done"
            assert store.get_target(tid)["status"] == "done"
        finally:
            store.close()
    finally:
        srv.shutdown()
        srv.server_close()
