"""Turn 65 regression tests (surfaced live on Turn-64 Sonnet 5.0 Ferrymoor):
1. Multi-auth `SESSION_EXPIRED` isolation (`proxy.py` + `server.py`): manual `Authorization` override `200`s on a
   foreign auth realm never poison `prior_ok` or `actor_objects`, and manual-override `401`s never trip `session_expired`
   on a valid stored session (while genuine stored-session expiry still trips cleanly).
2. `hb sweep --actor` alias (no argparse ambiguity with `--actor-owner`/`--actors`) and `error-precedence`/`soft404`
   honoring `--actors <actor>` instead of defaulting to `user_a`.
3. `hb probe --mine-params all|both` on GET-only routes marks auto-promoted `json`/`form` 405s as
   `skipped_reason="get_only_endpoint_405"` without marking a clean `query` mine `incomplete: True`, while preserving
   genuine `403` vs `200` parameter discoveries (e.g. `?partner=...`).
4. `hb jwt inspect --actor <cookie_actor>` names other JWT-bearing stored actors instead of saying `"skip hb jwt"`.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import socketserver
import threading
from typing import Any

import httpx
import pytest

from hackbot import cli
from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import jwt_proto
from hackbot.surfaces.web.proxy import WebScopeProxy
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target


def test_turn65_multi_auth_override_never_bricks_valid_actor_session(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Live loopback WebScopeProxy test:
    - Customer cookie actor `user_a` accesses `/api/partner/v1/session` with a manual Bearer JWT override -> 200.
    - Subsequent sweep requests to `/api/partner/v1/session` as `user_a` WITHOUT that Bearer return 401 ×4.
    - `user_a` MUST remain `status='valid'` (manual override 200 never poisons `prior_ok` or `actor_objects`!).
    - Meanwhile genuine expiry on `/api/v1/me` (where `user_a`'s own stored cookie got 200) still trips `expired`.
    """
    state = {"me_expired": False}

    class MultiAuthHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            if self.path == "/api/partner/v1/session":
                if auth == "Bearer partner-jwt-valid":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"partner_id":"PA-VICTIM01"}')
                else:
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"missing_partner_jwt"}')
                return
            if self.path == "/api/v1/me":
                if "sid=cust_a" in cookie and not state["me_expired"]:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"account_id":"acct_self_1"}')
                else:
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"session_invalid"}')
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    srv = socketserver.TCPServer(("127.0.0.1", 0), MultiAuthHandler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()
    try:
        prog = make_program("prg_ma", platform="hackerone", handle="multiauth", scope_obj={"include": ["127.0.0.1"], "exclude": []}, max_rps=10.0)
        store.upsert_program(prog)
        shared = tmp_cfg.work_dir / "tgt_ma" / "shared"
        shared.mkdir(parents=True, exist_ok=True)
        store.upsert_target(make_target("tgt_ma", "prg_ma", surface_type="web", shared_folder=str(shared)))
        store.save_session("tgt_ma", "user_a", cookies={"sid": "cust_a"}, headers={})

        proxy = WebScopeProxy(store, tmp_cfg, "tgt_ma", port=0, allow_local_fixture_scope=True)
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
            with httpx.Client(proxy=proxy.url, timeout=10.0) as client:
                # 1. Manual Authorization override gets 200 on partner realm -> tagged auth_override, NOT harvested as user_a object
                r_ovr = client.get(
                    f"{base_url}/api/partner/v1/session",
                    headers={"X-HB-Actor": "user_a", "Authorization": "Bearer partner-jwt-valid"},
                )
                assert r_ovr.status_code == 200
                objs = store.list_actor_objects("tgt_ma", actor="user_a")
                assert not any(o["value"] == "PA-VICTIM01" for o in objs)

                # 2. Manual bad-JWT override getting 401 x4 never expires user_a
                for _ in range(4):
                    r_bad = client.get(
                        f"{base_url}/api/partner/v1/session",
                        headers={"X-HB-Actor": "user_a", "Authorization": "Bearer forged-bad"},
                    )
                    assert r_bad.status_code == 401
                assert store.get_session("tgt_ma", "user_a")["status"] == "valid"

                # 3. Sweep hitting /api/partner/v1/session as user_a (cookie-only, no override) 401 x4 NEVER bricks user_a!
                for _ in range(4):
                    r_sw = client.get(f"{base_url}/api/partner/v1/session", headers={"X-HB-Actor": "user_a"})
                    assert r_sw.status_code == 401
                assert store.get_session("tgt_ma", "user_a")["status"] == "valid"
                assert client.get(f"{base_url}/api/v1/me", headers={"X-HB-Actor": "user_a"}).status_code == 200

                # 4. Genuine expiry on /api/v1/me (where user_a's own cookie previously got 200) STILL trips expired
                state["me_expired"] = True
                for _ in range(3):
                    assert client.get(f"{base_url}/api/v1/me", headers={"X-HB-Actor": "user_a"}).status_code == 401
                assert store.get_session("tgt_ma", "user_a")["status"] == "expired"
        finally:
            loop.call_soon_threadsafe(holder["stop"].set)
            th.join(timeout=5.0)
    finally:
        srv.shutdown()
        srv.server_close()


def test_turn65_sweep_actor_flag_and_error_precedence_honors_actors(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. CLI `--actor` parses cleanly without argparse prefix ambiguity against `--actor-owner` / `--actors`
    parser = cli.build_parser()
    parsed = parser.parse_args(["sweep", "https://api.example.com/item/1", "--mode", "error-precedence", "--actor", "partner_fg"])
    assert parsed.actor_owner == "partner_fg"

    # 2. Gateway `_op_sweep` error-precedence & soft404 honor `--actors partner_fg` even when owner defaults to user_a
    _pid, tid = seed_web_target(store)
    seed_run(store, run_id="run_t65_sw", target_id=tid, role="web_deep")
    run = dict(store.get_run("run_t65_sw"))
    gw = GatewayHandler(store, config=tmp_cfg)
    seen_actors: list[str] = []

    def fake_exec(_run: Any, _tid: str, actor: str, method: str, url: str, body: Any, **kwargs: Any) -> dict[str, Any]:
        seen_actors.append(actor)
        return {"ok": True, "status": 404, "body": '{"error":"not_found"}', "flow_id": "flow_ep1"}

    monkeypatch.setattr(gw, "_execute_scoped_http", fake_exec)
    res = gw._op_sweep(
        run,
        {
            "url": "https://api.example.com/item/1",
            "mode": "error-precedence",
            "actors": ["partner_fg"],
        },
    )
    assert res["ok"] is True
    assert "partner_fg" in seen_actors
    assert "user_a" not in seen_actors


def test_turn65_mine_params_all_on_get_only_route_skips_405_cleanly_and_keeps_403_hits(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pid, tid = seed_web_target(store)
    seed_run(store, run_id="run_t65_mp", target_id=tid, role="web_deep")
    run = dict(store.get_run("run_t65_mp"))
    gw = GatewayHandler(store, config=tmp_cfg)

    def get_only_endpoint(_run: Any, _tid: str, actor: str, method: str, url: str, body: Any, **kwargs: Any) -> dict[str, Any]:
        if method.upper() != "GET":
            return {"ok": True, "status": 405, "body": '{"error":"method_not_allowed"}', "flow_id": "flow_405"}
        if "partner=" in url:
            return {"ok": True, "status": 403, "body": '{"error":"forbidden"}', "flow_id": "flow_403"}
        return {"ok": True, "status": 200, "body": '{"items":[]}', "flow_id": "flow_200"}

    monkeypatch.setattr(gw, "_execute_scoped_http", get_only_endpoint)
    res = gw._op_probe(
        run,
        {
            "url": "https://api.example.com/api/v1/commissions",
            "method": "GET",
            "actor": "user_a",
            "mine_params": "all",
            "param_names": ["partner", "noise_a", "noise_b"],
        },
    )
    assert res["ok"] is True
    assert res.get("incomplete") is not True
    assert res["per_location"]["json"]["skipped_reason"] == "get_only_endpoint_405"
    assert res["per_location"]["form"]["skipped_reason"] == "get_only_endpoint_405"
    # Real 403-vs-200 IDOR param discovery (`partner`) is preserved!
    assert any(d["param"] == "partner" and d["status"] == 403 for d in res["discovered"])


def test_turn65_jwt_inspect_multi_auth_hint_lists_jwt_actors(store: HuntStore) -> None:
    _pid, tid = seed_web_target(store)
    store.save_session(tid, "user_a", cookies={"session": "opaque_cookie_123"}, headers={})
    fake_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwYXJ0bmVyXzEifQ.c2ln"
    store.save_session(tid, "partner_a", cookies={}, headers={"Authorization": f"Bearer {fake_jwt}"}, jwt_raw=fake_jwt)

    res = jwt_proto.handle_jwt_op({"action": "inspect", "actor": "user_a"}, store=store, run={"target_id": tid})
    assert res["ok"] is False
    assert "skip hb jwt" not in res["error"].lower()
    assert "partner_a" in res["error"]
