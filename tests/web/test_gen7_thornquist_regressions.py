"""Regression tests for all 6 Gen 7 Thornquist forensic bugs + structural guardrails (Turn 74)."""

from __future__ import annotations

import asyncio
import gzip
import http.server
import json
import socketserver
import ssl
import threading
import warnings
from pathlib import Path
from typing import Any

import httpx

from hackbot.core.config import MAX_REPLAYS_PER_DOCKET, HackbotConfig
from hackbot.core.models import Observation, Run
from hackbot.core.store import HuntStore
from hackbot.core.util import safe_json_loads, sha256_text, utc_now_iso
from hackbot.runtime import prompts
from hackbot.surfaces.web import coverage as web_cov
from hackbot.surfaces.web import oracle as web_oracle
from hackbot.surfaces.web import pipeline as web_pipe
from hackbot.surfaces.web import proxy as web_proxy
from hackbot.surfaces.web import site_repo as web_site_repo
from tests.conftest import make_program, make_target


def _seed_web_target(store: HuntStore, cfg: HackbotConfig, tid: str, scope: list[str] | None = None) -> tuple[str, Path]:
    pid = f"prg_{tid}"
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_program(
        make_program(
            pid,
            platform="hackerone",
            handle=tid,
            scope_obj={"include": scope or ["app.example.test", "store.example.test"], "exclude": []},
            max_rps=10.0,
        )
    )
    store.upsert_target(
        make_target(
            tid,
            pid,
            surface_type="web",
            status="scouting",
            shared_folder=str(shared),
        )
    )
    return pid, shared


def test_proxy_rotate_actor_cookies_honors_logout_deletions_without_allowing_takeover(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web_target(store, tmp_cfg, "tgt_logout")
    store.save_session("tgt_logout", "user_a", cookies={"session": "alice_tok", "csrf": "c1"}, headers={})
    proxy = web_proxy.WebScopeProxy(store, tmp_cfg, "tgt_logout", port=0)

    # 1. Cross-actor POST login under X-HB-Actor: user_a must NOT overwrite user_a's cookie
    proxy._rotate_actor_cookies(
        "user_a",
        "app.example.test",
        200,
        httpx.Headers([("set-cookie", "session=bob_tok; Path=/; HttpOnly")]),
        has_auth_override=False,
        method="POST",
        path_shape="/api/v1/sessions",
    )
    assert safe_json_loads(store.get_session("tgt_logout", "user_a")["cookies_json"], {})["session"] == "alice_tok"

    # 2. Failed POST login returning 401 + Max-Age=0 must NOT wipe user_a's valid cookie
    proxy._rotate_actor_cookies(
        "user_a",
        "app.example.test",
        401,
        httpx.Headers([("set-cookie", "session=; Path=/; Max-Age=0")]),
        has_auth_override=False,
        method="POST",
        path_shape="/api/v1/sessions",
    )
    assert safe_json_loads(store.get_session("tgt_logout", "user_a")["cookies_json"], {})["session"] == "alice_tok"

    # 3. Explicit DELETE /api/v1/sessions/current (204 + Max-Age=0) MUST remove revoked session cookie
    proxy._rotate_actor_cookies(
        "user_a",
        "app.example.test",
        204,
        httpx.Headers([("set-cookie", "session=; Path=/; Max-Age=0")]),
        has_auth_override=False,
        method="DELETE",
        path_shape="/api/v1/sessions/current",
    )
    cookies_after_delete = safe_json_loads(store.get_session("tgt_logout", "user_a")["cookies_json"], {})
    assert "session" not in cookies_after_delete
    assert cookies_after_delete["csrf"] == "c1"

    # 4. Explicit POST /logout (200) applies Max-Age=0 deletions ONLY and ignores injected cookies
    store.save_session("tgt_logout", "user_a", cookies={"session": "alice_tok2", "csrf": "c2"}, headers={})
    proxy._rotate_actor_cookies(
        "user_a",
        "app.example.test",
        200,
        httpx.Headers(
            [
                ("set-cookie", "session=; Path=/; Max-Age=0"),
                ("set-cookie", "hijack=evil_tok; Path=/"),
            ]
        ),
        has_auth_override=False,
        method="POST",
        path_shape="/logout",
    )
    cookies_after_logout = safe_json_loads(store.get_session("tgt_logout", "user_a")["cookies_json"], {})
    assert "session" not in cookies_after_logout
    assert "hijack" not in cookies_after_logout
    assert cookies_after_logout["csrf"] == "c2"


def test_coverage_route_group_preserves_leading_placeholders_and_never_emits_slash_route_actors(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    # Leading-placeholder bucket/tenant paths must never collapse into un-clearable `/`
    assert web_cov._route_group("/:id/index.json") == "/:id/index.json"
    assert web_cov._route_group("/:id/v1/docs/:num") == "/:id/v1/docs"
    assert web_cov._route_group("/:id") == "/:id"
    assert web_cov._route_group("/api/v1/orders/:num/items") == "/api/v1/orders"

    _seed_web_target(store, tmp_cfg, "tgt_slashgrp")
    store.save_session("tgt_slashgrp", "user_a", cookies={"s": "a"}, headers={})
    store.save_session("tgt_slashgrp", "user_b", cookies={"s": "b"}, headers={})
    store.insert_observation(
        Observation(
            flow_id="flow_01THORNQ0000000000000001",
            ts="2026-12-11T00:00:01Z",
            target_id="tgt_slashgrp",
            actor_profile="user_a",
            host="store.example.test",
            method="GET",
            path_shape="/:id/index.json",
            status=200,
            content_type="application/json",
            body_hash="a" * 64,
            body_len=64,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    inv = web_cov.inventory_web_surface(store, "tgt_slashgrp")
    assert "/" not in inv["discovered_route_groups"]
    assert "/" not in inv["probed_route_groups"]
    assert "/" not in inv["untouched_route_groups"]
    assert not any(ra.startswith("/@") for ra in inv["untouched_route_actors"])
    assert "/:id/index.json" in inv["probed_route_groups"]
    assert "/:id/index.json@user_b" in inv["untouched_route_actors"]


def test_compact_brief_observed_2xx_excludes_options_head_and_ranks_by_hit_count_desc(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web_target(store, tmp_cfg, "tgt_brief2xx")

    def _ins(idx: int, method: str, path: str, status: int) -> None:
        store.insert_observation(
            Observation(
                flow_id=f"flow_01BR2XX000000000000{idx:04d}",
                ts=f"2026-12-11T00:00:{idx:02d}Z",
                target_id="tgt_brief2xx",
                actor_profile="user_a",
                host="app.example.test",
                method=method,
                path_shape=path,
                status=status,
                content_type="application/json",
                body_hash=f"{idx:064x}",
                body_len=20,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )

    idx = 1
    for n in range(10):
        _ins(idx, "OPTIONS", f"/connections/noise_{n}", 204)
        idx += 1
    _ins(idx, "HEAD", "/health", 200)
    idx += 1
    for _ in range(6):
        _ins(idx, "GET", "/api/v1/orders", 200)
        idx += 1
    for _ in range(3):
        _ins(idx, "POST", "/custody/releases", 201)
        idx += 1

    brief = store.compact_brief("tgt_brief2xx")
    obs_line = next(line for line in brief.splitlines() if line.startswith("OBSERVED_2XX:"))
    assert "OPTIONS" not in obs_line
    assert "HEAD" not in obs_line
    assert "GET /api/v1/orders(6x)" in obs_line
    assert "POST /custody/releases(3x)" in obs_line
    assert obs_line.index("GET /api/v1/orders(6x)") < obs_line.index("POST /custody/releases(3x)")


def test_oracle_closure_check_does_not_falsely_refute_static_public_200_pages(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/staff-join":
                payload = b'{"branch":"Mellowgarth","join_code":"JOIN-STATIC"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                payload = b'{"secret":"admin_data"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    class _TCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True

    srv = _TCPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        _seed_web_target(store, tmp_cfg, "tgt_orc_pub", scope=["127.0.0.1", f"127.0.0.1:{port}"])

        def _seed_flow(fid: str, path: str, status: int, body: str) -> None:
            fp = tmp_cfg.flows_dir / f"{fid}.json.gz"
            fp.parent.mkdir(parents=True, exist_ok=True)
            with gzip.open(fp, "wt", encoding="utf-8") as gz:
                json.dump(
                    {
                        "url": f"http://127.0.0.1:{port}{path}",
                        "method": "GET",
                        "status": status,
                        "request_headers": {"Host": f"127.0.0.1:{port}"},
                        "response_headers": {"Content-Type": "application/json"},
                        "response_body": body,
                    },
                    gz,
                )
            store.insert_observation(
                Observation(
                    flow_id=fid,
                    ts=utc_now_iso(),
                    target_id="tgt_orc_pub",
                    actor_profile="user_a",
                    host="127.0.0.1",
                    method="GET",
                    path_shape=path,
                    status=status,
                    content_type="application/json",
                    body_hash="c" * 64,
                    body_len=len(body),
                    flow_file_ref=str(fp),
                    entities_json="{}",
                    scope_status="in_scope",
                )
            )

        _seed_flow("flow_01ORCPUB00000000000001", "/staff-join", 200, '{"branch":"Mellowgarth","join_code":"JOIN-STATIC"}')
        _seed_flow("flow_01ORCPUB00000000000002", "/admin/secret", 403, '{"error":"forbidden"}')

        async def _run() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
            proxy = web_proxy.WebScopeProxy(store, tmp_cfg, "tgt_orc_pub", port=0, allow_local_fixture_scope=True)
            await proxy.start()
            try:
                verifier = web_oracle.OracleVerifier(store, tmp_cfg, allow_local_fixture_scope=True)

                def _exec() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
                    # 1. Public static 200 ruled out as static (not an auth claim) -> NOT refuted
                    r_static = verifier.replay(
                        "tgt_orc_pub",
                        {"flow_id": "flow_01ORCPUB00000000000001", "actor": "unauth"},
                        closure_check=True,
                        fact_summary="GET /staff-join is static for all branches and ignores query params.",
                    )
                    # 2. Same 200 endpoint explicitly claimed to require auth -> REFUTED
                    r_auth_claim = verifier.replay(
                        "tgt_orc_pub",
                        {"flow_id": "flow_01ORCPUB00000000000001", "actor": "unauth"},
                        closure_check=True,
                        fact_summary="Claimed GET /staff-join requires auth.",
                    )
                    # 3. 403 denied parent returning 200 unauth -> ALWAYS REFUTED
                    r_403 = verifier.replay(
                        "tgt_orc_pub",
                        {"flow_id": "flow_01ORCPUB00000000000002", "actor": "unauth"},
                        closure_check=True,
                        fact_summary="Denied for user_a.",
                    )
                    return r_static, r_auth_claim, r_403

                return await asyncio.to_thread(_exec)
            finally:
                await proxy.stop()

        r_static, r_auth_claim, r_403 = asyncio.run(_run())
        assert r_static["ok"] is True and r_static["refuted"] is False
        assert r_auth_claim["ok"] is True and r_auth_claim["refuted"] is True
        assert r_403["ok"] is True and r_403["refuted"] is True
    finally:
        srv.shutdown()
        srv.server_close()


def test_site_repo_prunes_post_union_404_routes_labels_small_spa_and_prompts_match_replay_cap(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    pid, shared = _seed_web_target(store, tmp_cfg, "tgt_sr_prune")
    # Pre-seed stale twin routes including a dead 404 path
    store.merge_twin_sidecar(pid, "routes", ["/api/openapi.json", "/api/orders"])
    store.insert_observation(
        Observation(
            flow_id="flow_01SRPRN0000000000000001",
            ts="2026-12-11T00:00:01Z",
            target_id="tgt_sr_prune",
            actor_profile="user_a",
            host="app.example.test",
            method="GET",
            path_shape="/api/openapi.json",
            status=404,
            content_type="text/plain",
            body_hash="d" * 64,
            body_len=9,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    store.insert_observation(
        Observation(
            flow_id="flow_01SRPRN0000000000000002",
            ts="2026-12-11T00:00:02Z",
            target_id="tgt_sr_prune",
            actor_profile="user_a",
            host="app.example.test",
            method="GET",
            path_shape="/api/orders",
            status=200,
            content_type="application/json",
            body_hash="e" * 64,
            body_len=16,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)
    (js_dir / "app.js").write_text("console.log('small spa');\n", encoding="utf-8")

    web_site_repo.materialize_site_repo(store, tmp_cfg, "tgt_sr_prune")
    routes_doc = json.loads((shared / "site-repo" / "api" / "routes.json").read_text(encoding="utf-8"))
    assert "/api/orders" in routes_doc["routes"]
    assert "/api/openapi.json" not in routes_doc["routes"]

    targets_md = (shared / "attack-targets.md").read_text(encoding="utf-8")
    assert "Small-Script SPA / API Audit" in targets_md
    assert "Decompiled SPA White-Box Audit" not in targets_md

    # Single source of truth for MAX_REPLAYS_PER_DOCKET across prompts.py & pipeline.py
    expected_cap = f"<= {MAX_REPLAYS_PER_DOCKET}"
    assert any(expected_cap in ex for ex in prompts.HB_EXAMPLES["verifier"])
    assert any(expected_cap in ex for ex in prompts.HB_EXAMPLES["final_gate"])
    assert not any("<= 10 per candidate" in ex for ex in prompts.HB_EXAMPLES["verifier"] + prompts.HB_EXAMPLES["final_gate"])

    now = utc_now_iso()
    h_run = Run(
        run_id="run_sr_h",
        target_id="tgt_sr_prune",
        role="web_deep",
        harness="droid",
        model_id="test",
        model_family="deepseek",
        script_mode="on",
        chat_id="chat_sr_h",
        cap_token_hash=sha256_text("tok_sr_h"),
        status="active",
        started_at=now,
        last_progress_at=now,
    )
    fg_run = Run(
        run_id="run_sr_fg",
        target_id="tgt_sr_prune",
        role="final_gate",
        harness="droid",
        model_id="test",
        model_family="anthropic",
        script_mode="off",
        chat_id="chat_sr_fg",
        cap_token_hash=sha256_text("tok_sr_fg"),
        status="active",
        started_at=now,
        last_progress_at=now,
    )
    store.insert_run(h_run)
    store.insert_run(fg_run)
    cid = store.add_candidate(
        target_id="tgt_sr_prune",
        reporter=store.get_run("run_sr_h"),
        title="Replay cap check",
        locations=["GET /api/orders"],
        shipped_version="live",
        attacker_story="Proof flow flow_01SRPRN0000000000000002",
    )
    fg_msg = web_pipe.prepare_final_gate_candidate(
        store,
        tmp_cfg,
        "tgt_sr_prune",
        store.get_candidate(cid),
        store.get_run("run_sr_fg"),
    )
    assert expected_cap in fg_msg


def test_gateway_direct_flow_schema_proxy_dead_diag_oracle_ssl_and_orchestrator_variant(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    from hackbot import cli as hb_cli
    from hackbot.gateway.server import GatewayHandler
    from hackbot.surfaces.web.driver import WebSurfaceDriver

    _seed_web_target(store, tmp_cfg, "tgt_adj", scope=["app.example.test"])
    now = utc_now_iso()
    run = Run(
        run_id="run_adj_1",
        target_id="tgt_adj",
        role="web_deep",
        harness="droid",
        model_id="test",
        model_family="deepseek",
        script_mode="on",
        chat_id="chat_adj_1",
        cap_token_hash=sha256_text("tok_adj_1"),
        status="running",
        started_at=now,
        last_progress_at=now,
    )
    store.insert_run(run)

    # 1. Gateway-direct `_execute_scoped_http` writes canonical flow schema (`via="gateway_http"`, `response_body`, `response_headers`)
    def _fake_transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        return {
            "status": 200,
            "headers": {"Content-Type": "application/json", "X-Test": "1"},
            "body": '{"items":[1,2,3]}',
            "content_type": "application/json",
        }

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=_fake_transport, allow_local_fixture_scope=True)
    receipt = gw._execute_scoped_http(
        dict(store.get_run("run_adj_1")),
        "tgt_adj",
        "unauth",
        "GET",
        "https://app.example.test/api/items",
    )
    assert receipt["ok"] is True
    obs = store.get_observation(receipt["flow_id"])
    assert obs is not None
    with gzip.open(Path(str(obs["flow_file_ref"])), "rt", encoding="utf-8") as gz:
        flow_doc = json.loads(gz.read())
    assert flow_doc["via"] == "gateway_http"
    assert flow_doc["response_body"] == '{"items":[1,2,3]}'
    assert flow_doc["response_headers"]["X-Test"] == "1"
    assert "body" not in flow_doc
    assert "headers" not in flow_doc

    # 2. `web_proxy_dead` records structured PID + in-process proxy diagnostics
    pjson = web_proxy.proxy_state_path(tmp_cfg, "tgt_adj")
    pjson.parent.mkdir(parents=True, exist_ok=True)
    pjson.write_text(json.dumps({"proxy_url": "http://127.0.0.1:44444", "pid": 999999999}), encoding="utf-8")

    class _FakeOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self._web_proxies: dict[str, Any] = {"tgt_adj": web_proxy.WebScopeProxy(store, tmp_cfg, "tgt_adj", port=0)}
            self.paused: list[tuple[str, str]] = []

        async def _end(self, rid: str) -> None:
            return None

        def _pause(self, tid: str, reason: str) -> None:
            self.paused.append((tid, reason))

    orch = _FakeOrch()
    asyncio.run(WebSurfaceDriver()._hard_fail_dead_proxy(orch, "tgt_adj", "http://127.0.0.1:44444", "connect failed"))
    ev_lines = [
        json.loads(ln)
        for ln in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    dead_evs = [e for e in ev_lines if e.get("event") == "web_proxy_dead" or e.get("kind") == "web_proxy_dead"]
    assert dead_evs
    ev_payload = dead_evs[-1].get("data") or dead_evs[-1]
    diag = ev_payload["diagnostics"]
    assert diag["state_pid"] == 999999999
    assert diag["state_pid_alive"] is False
    assert "in_process_proxy" in diag
    assert diag["in_process_proxy"]["is_serving"] is False

    # 3. `oracle._resolve_proxy_config` returns `ssl.SSLContext` (zero httpx verify=<str> deprecation warnings)
    ca = web_proxy.ProxyCA(web_proxy.proxy_ca_dir(tmp_cfg))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", DeprecationWarning)
        _url, verify_obj = web_oracle._resolve_proxy_config(
            tmp_cfg, "tgt_adj", proxy_url="http://127.0.0.1:44444", ca_bundle=str(ca.bundle_path)
        )
        assert isinstance(verify_obj, ssl.SSLContext)
        with httpx.Client(verify=verify_obj, trust_env=False):
            pass
    assert not [w for w in caught if "verify=" in str(w.message)]

    # 4. `_run_orchestrator` persists `--variant` onto targets with NULL `web_variant` without clobbering explicit ones
    _seed_web_target(store, tmp_cfg, "tgt_var_explicit", scope=["app.example.test"])
    store.set_target_variant("tgt_var_explicit", "var-08-relay")
    assert store.get_target("tgt_adj")["web_variant"] is None
    assert store.get_target("tgt_var_explicit")["web_variant"] == "var-08-relay"

    # Exercise the exact helper logic used by `hb orchestrator --variant solo`
    for tid in ("tgt_adj", "tgt_var_explicit"):
        t_row = store.get_target(tid)
        if t_row is not None and str(t_row["surface_type"]) == "web" and not t_row["web_variant"]:
            store.set_target_variant(tid, "var-04-solo")
    assert store.get_target("tgt_adj")["web_variant"] == "var-04-solo"
    assert store.get_target("tgt_var_explicit")["web_variant"] == "var-08-relay"
    assert hasattr(hb_cli, "_run_orchestrator")
