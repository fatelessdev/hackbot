"""Mandatory WebScopeProxy enforcement tests for Stage 0 and host Browser A (`tests/web/test_stage0_browser_proxy_enforcement.py`).

Verifies all acceptance criteria:
1. Wildcard include (`*.example.test`), excluded subdomain (`admin.example.test`), and `/logout` link:
   `katana` and `BrowserABroker` receive HTTP 403 from `WebScopeProxy` and send zero upstream packets
   to excluded or self-lockout targets.
2. `Orchestrator.start_targets` with `stage0_live_collect=True` and `web_proxy_enabled=True` completes
   Stage 0 off the event loop without deadlocking asyncio (for both `var-04-solo` and `template-1`).
3. Standalone `hb stage0 <target_id>` starts and stops an ephemeral `WebScopeProxy` and routes
   `katana`, `pd-httpx`, `_safe_http_get`, and `BrowserABroker` through it.
4. Dead or missing `proxy.json` causes `collect_live_stage0` and `BrowserABroker.run_action` to fail
   closed with `web_proxy_dead` and zero direct requests.
5. `AgentBrowserDriver` adds `--ignore-https-errors` ONLY for local loopback `WebScopeProxy` URLs,
   passes `--proxy`, `--proxy-bypass`, and `proxy_env_vars`, and registers pre-proxy
   `network route <pattern> --abort` rules for exclusions, blocked paths, and self-lockout paths.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest

from hackbot.cli import HbClient, build_parser, dispatch
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, utc_now_iso
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.surfaces.web.browse import AgentBrowserDriver, BrowserABroker, scope_abort_patterns
from hackbot.surfaces.web.proxy import WebScopeProxy, probe_proxy_url_sync, proxy_state_path
from hackbot.surfaces.web.scope import DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS, ScopeChecker
from hackbot.surfaces.web.stage0 import collect_live_stage0


def _make_cfg(tmp_path: Path, **overrides: Any) -> HackbotConfig:
    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        **overrides,
    )
    cfg.ensure_dirs()
    return cfg


def _seed_target(
    store: HuntStore,
    cfg: HackbotConfig,
    *,
    target_id: str,
    scope_obj: dict[str, Any],
    required_headers: dict[str, str] | None = None,
    status: str = "queued",
) -> Path:
    now = utc_now_iso()
    store.upsert_program(
        Program(
            program_id=f"prg_{target_id}",
            handle=f"hdl-{target_id}",
            platform="yeswehack",
            scope_json=json.dumps(scope_obj),
            approved_scope_hash=compute_scope_hash(scope_obj),
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
            required_headers_json=json.dumps(required_headers or {}),
            max_rps=10.0,
        )
    )
    shared = cfg.work_dir / target_id / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id=target_id,
            program_id=f"prg_{target_id}",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path=str((scope_obj.get("include") or [""])[0]),
            shared_folder=str(shared),
            status=status,
            updated_at=now,
        )
    )
    return shared


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start_recording_server() -> tuple[ThreadingHTTPServer, int, list[tuple[str, str, dict[str, str]]]]:
    hits: list[tuple[str, str, dict[str, str]]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            host = str(self.headers.get("Host") or "")
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            hits.append((host, self.path, hdrs))
            if self.path == "/openapi.json":
                body = '{"openapi":"3.0.0","paths":{"/api/me":{"get":{}}}}'
                ct, code = "application/json", 200
            elif self.path == "/static/app.js":
                body = 'const API = "/api/v1/profile"; document.body.innerHTML = API;'
                ct, code = "application/javascript", 200
            elif self.path == "/" or self.path.startswith("/?"):
                body = (
                    '<!doctype html><html><body>'
                    '<a href="/logout">Logout</a>'
                    '<script src="/static/app.js"></script>'
                    '</body></html>'
                )
                ct, code = "text/html", 200
            else:
                body, ct, code = "ok", "text/plain", 200
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, hits


def _write_exe(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


# --------------------------------------------------------------------------- 1. Wildcard + exclusion + /logout 403
def test_wildcard_scope_exclusion_and_logout_blocked_with_403_for_katana_and_browser_a(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        srv, upstream_port, upstream_hits = _start_recording_server()
        cfg = _make_cfg(tmp_path)
        store = HuntStore(cfg.db_path, config=cfg)

        def _local_dns(host: str, port: int = 80, *args: Any, **kwargs: Any) -> list[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", int(port or 80)))]

        try:
            scope_obj = {
                "include": ["*.example.test", f"http://app.example.test:{upstream_port}"],
                "exclude": ["admin.example.test"],
                "blocked_paths": ["/danger/wipe*"],
            }
            shared = _seed_target(
                store,
                cfg,
                target_id="tgt_wild",
                scope_obj=scope_obj,
                required_headers={"X-YesWeHack": "researcher-wild"},
                status="scouting",
            )
            proxy = WebScopeProxy(
                store,
                cfg,
                "tgt_wild",
                port=0,
                allow_local_fixture_scope=True,
                dns_resolver=_local_dns,
            )
            # Monkeypatch proxy's httpx client transport so *.example.test resolves to 127.0.0.1 in tests
            await proxy.start()

            class _LocalResolveTransport(httpx.AsyncHTTPTransport):
                async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                    rewritten = request.url.copy_with(host="127.0.0.1")
                    new_headers = dict(request.headers)
                    new_headers["host"] = f"{request.url.host}:{request.url.port}" if request.url.port else str(request.url.host)
                    req2 = httpx.Request(
                        request.method,
                        rewritten,
                        headers=new_headers,
                        content=request.content,
                    )
                    return await super().handle_async_request(req2)

            assert proxy._client is not None
            await proxy._client.aclose()
            proxy._client = httpx.AsyncClient(
                transport=_LocalResolveTransport(),
                follow_redirects=False,
                trust_env=False,
            )

            # Fake katana binary that parses -proxy and actually sends HTTP requests through WebScopeProxy
            katana_report = tmp_path / "katana_report.json"
            fake_katana = _write_exe(
                tmp_path / "fake-katana",
                f"""#!{sys.executable}
import json, os, sys, httpx
argv = sys.argv[1:]
proxy = argv[argv.index("-proxy") + 1] if "-proxy" in argv else None
results = {{}}
client = httpx.Client(proxy=proxy, trust_env=False, follow_redirects=False)
try:
    for label, url in [
        ("in_scope", "http://app.example.test:{upstream_port}/"),
        ("excluded_sub", "http://admin.example.test:{upstream_port}/secret"),
        ("self_lockout", "http://app.example.test:{upstream_port}/logout"),
        ("blocked_path", "http://app.example.test:{upstream_port}/danger/wipe-all"),
    ]:
        r = client.get(url)
        results[label] = r.status_code
finally:
    client.close()
with open({json.dumps(str(katana_report))}, "w", encoding="utf-8") as f:
    json.dump({{"proxy": proxy, "http_proxy_env": os.environ.get("HTTP_PROXY"), "results": results}}, f)
print("http://app.example.test:{upstream_port}/static/app.js")
print("http://admin.example.test:{upstream_port}/secret")
print("http://app.example.test:{upstream_port}/logout")
""",
            )

            # Run Stage 0 off the event loop (just like Orchestrator.start_targets) using the live proxy
            cfg.katana_bin = str(fake_katana)
            cfg.pd_httpx_bin = ""
            cfg.subfinder_bin = ""
            cfg.gau_bin = ""

            # Verify katana routed through WebScopeProxy and received 403 on excluded & /logout
            res = await asyncio.to_thread(
                collect_live_stage0,
                store,
                cfg,
                "tgt_wild",
                allow_local_fixture_scope=True,
                enable_network=True,
                require_existing_proxy=True,
                max_well_known=2,
                max_js_mirror=2,
            )
            assert res["ok"] is True
            kdata = json.loads(katana_report.read_text(encoding="utf-8"))
            assert kdata["proxy"] == proxy.url
            assert kdata["http_proxy_env"] == proxy.url
            assert kdata["results"]["in_scope"] == 200
            assert kdata["results"]["excluded_sub"] == 403
            assert kdata["results"]["self_lockout"] == 403
            assert kdata["results"]["blocked_path"] == 403

            # Verify BrowserABroker + AgentBrowserDriver route through WebScopeProxy and register abort rules
            checker = ScopeChecker(scope_obj, compute_scope_hash(scope_obj), anti_ai_status="allowed", allow_local_fixture=True)
            browser_calls: list[tuple[list[str], dict[str, str]]] = []
            browser_proxy_statuses: dict[str, int] = {}

            def fake_browser_runner(
                argv: list[str],
                *,
                env: dict[str, str] | None = None,
                timeout: float = 45.0,
            ) -> subprocess.CompletedProcess[str]:
                browser_calls.append((list(argv), dict(env or {})))
                if "open" in argv:
                    p_arg = argv[argv.index("--proxy") + 1]
                    with httpx.Client(proxy=p_arg, trust_env=False, follow_redirects=False) as c:
                        browser_proxy_statuses["in_scope"] = c.get(f"http://app.example.test:{upstream_port}/").status_code
                        browser_proxy_statuses["excluded_sub"] = c.get(f"http://admin.example.test:{upstream_port}/panel").status_code
                        browser_proxy_statuses["self_lockout"] = c.get(f"http://app.example.test:{upstream_port}/logout").status_code
                return subprocess.CompletedProcess(argv, 0, '{"success":true,"data":{}}', "")

            drv = AgentBrowserDriver(
                binary="/opt/hb-tools/bin/agent-browser",
                executable_path="/usr/bin/chromium",
                cmd_runner=fake_browser_runner,
            )
            broker = BrowserABroker(store, config=cfg, driver=drv)
            b_res = await asyncio.to_thread(
                broker.run_action,
                "tgt_wild",
                "user_a",
                "goto",
                {"url": f"http://app.example.test:{upstream_port}/"},
                checker,
                allow_local_fixture_scope=True,
            )
            assert b_res["ok"] is True
            assert browser_proxy_statuses == {"in_scope": 200, "excluded_sub": 403, "self_lockout": 403}

            # Check CLI flags & env vars passed to agent-browser
            open_cmds = [(a, e) for a, e in browser_calls if "open" in a]
            assert open_cmds
            open_argv, open_env = open_cmds[0]
            assert "--proxy" in open_argv and open_argv[open_argv.index("--proxy") + 1] == proxy.url
            assert "--proxy-bypass" in open_argv and open_argv[open_argv.index("--proxy-bypass") + 1] == "<-loopback>"
            # When AGENT_BROWSER_CA_CERT / ca_bundle is set, --ignore-https-errors MUST be omitted
            # (agent-browser refuses combining --ca-cert with --ignore-https-errors).
            assert "--ignore-https-errors" not in open_argv
            assert open_env["AGENT_BROWSER_CA_CERT"] == str(cfg.data_dir / "proxy-ca" / "ca-bundle.pem")
            assert open_env["HTTP_PROXY"] == proxy.url
            assert open_env["HTTPS_PROXY"] == proxy.url
            assert open_env["AGENT_BROWSER_PROXY"] == proxy.url
            assert open_env["AGENT_BROWSER_PROXY_BYPASS"] == "<-loopback>"
            assert open_env["SSL_CERT_FILE"] == str(cfg.data_dir / "proxy-ca" / "ca-bundle.pem")

            # Check pre-proxy network route --abort rules registered in _bootstrap_session
            flat_cmds = [" ".join(a) for a, _ in browser_calls]
            assert any("network route *admin.example.test* --abort" in s for s in flat_cmds)
            assert any("network route */danger/wipe* --abort" in s for s in flat_cmds)
            for lock_path in DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS:
                assert any(f"network route *{lock_path} --abort" in s for s in flat_cmds), f"missing abort route for {lock_path}"

            # ZERO upstream packets reached excluded subdomain or /logout or /danger/wipe!
            assert not any("admin.example.test" in host.lower() for host, _, _ in upstream_hits)
            assert not any(path.startswith("/logout") for _, path, _ in upstream_hits)
            assert not any(path.startswith("/danger/wipe") for _, path, _ in upstream_hits)
            assert any(host.lower().startswith("app.example.test") and path == "/" for host, path, _ in upstream_hits)

            await proxy.stop()
        finally:
            store.close()
            srv.shutdown()
            srv.server_close()

    asyncio.run(_run())


# --------------------------------------------------------------------------- 2. Non-loopback proxy must NOT set --ignore-https-errors
def test_agent_browser_driver_ignore_https_errors_only_for_local_loopback_proxy() -> None:
    drv_local = AgentBrowserDriver(
        binary="/opt/hb-tools/bin/agent-browser",
        executable_path="/usr/bin/chromium",
        proxy_url="http://127.0.0.1:18080",
        proxy_bypass="127.0.0.1,localhost,::1",
    )
    argv_local = drv_local._base_argv("hb-t1-user_a", ["app.example.com"])
    assert "--proxy" in argv_local
    assert "--proxy-bypass" in argv_local
    assert "--ignore-https-errors" in argv_local

    # With a CA bundle configured, --ignore-https-errors must NOT be appended (collides with AGENT_BROWSER_CA_CERT).
    argv_local_ca = drv_local._base_argv("hb-t1-user_a", ["app.example.com"], ca_bundle="/tmp/ca-bundle.pem")
    assert "--proxy" in argv_local_ca
    assert "--ignore-https-errors" not in argv_local_ca

    drv_remote = AgentBrowserDriver(
        binary="/opt/hb-tools/bin/agent-browser",
        executable_path="/usr/bin/chromium",
        proxy_url="http://proxy.corp.example:8080",
        proxy_bypass="localhost",
    )
    argv_remote = drv_remote._base_argv("hb-t1-user_a", ["app.example.com"])
    assert "--proxy" in argv_remote
    assert "--proxy-bypass" in argv_remote
    assert "--ignore-https-errors" not in argv_remote

    # Verify scope_abort_patterns helper directly
    sc_obj = {"include": ["*.example.test"], "exclude": ["https://billing.example.test/pay"], "blocked_paths": ["/internal/reset"]}
    sc = ScopeChecker(sc_obj, compute_scope_hash(sc_obj), anti_ai_status="allowed")
    pats = scope_abort_patterns(sc)
    assert "*billing.example.test/pay*" in pats
    assert "*/internal/reset*" in pats
    assert "*/logout*" in pats


# --------------------------------------------------------------------------- 3. Orchestrator.start_targets off event loop (no deadlock)
@pytest.mark.parametrize("variant", ["var-04-solo", "template-1"])
def test_orchestrator_start_targets_stage0_through_proxy_without_deadlock(
    tmp_path: Path,
    variant: str,
) -> None:
    async def _run() -> None:
        srv, port, upstream_hits = _start_recording_server()
        base_url = f"http://127.0.0.1:{port}"
        cfg = _make_cfg(
            tmp_path,
            stage0_live_collect=True,
            web_proxy_enabled=True,
            allow_local_fixture_scope=True,
            web_variant=variant,
            katana_bin="",
            pd_httpx_bin="",
            subfinder_bin="",
            gau_bin="",
        )
        store = HuntStore(cfg.db_path, config=cfg)

        class _DummyIPC:
            async def queue_message(self, *a: Any, **kw: Any) -> dict[str, Any]:
                return {"id": "1"}

            async def command(self, *a: Any, **kw: Any) -> dict[str, Any]:
                return {"ok": True}

        try:
            tid = f"tgt_orch_{variant.replace('-', '_')}"
            shared = _seed_target(
                store,
                cfg,
                target_id=tid,
                scope_obj={"include": [base_url], "exclude": []},
                required_headers={"X-YesWeHack": "orch-test"},
                status="queued",
            )
            launched_roles: list[str] = []

            async def _fake_launch(run: Any, token: str) -> None:
                launched_roles.append(str(run["role"]))

            orch = Orchestrator(
                store,
                _DummyIPC(),
                config=cfg,
                target_ids=[tid],
                follow_hq=False,
            )
            orch.launcher.launch = _fake_launch  # type: ignore[method-assign]
            try:
                # Must complete well within timeout without deadlocking the event loop!
                await asyncio.wait_for(orch.start_targets(), timeout=15.0)
                assert tid in orch._web_proxies
                assert proxy_state_path(cfg, tid).is_file()
                assert not (shared / "proxy.json").exists()
                assert (shared / "evidence-index.json").is_file()
                assert (shared / "surface-dossier.md").is_file()
                # Upstream saw safe-harbor header injected via WebScopeProxy
                assert any(h.get("x-yeswehack") == "orch-test" for _, _, h in upstream_hits)

                # Verify zero duplicate flow writes for /openapi.json (persisted once by WebScopeProxy)
                openapi_obs = [
                    o for o in store.list_observations(tid, limit=200) if str(o["path_shape"]) == "/openapi.json"
                ]
                assert len(openapi_obs) == 1
            finally:
                for p in list(orch._web_proxies.values()):
                    await p.stop()
        finally:
            store.close()
            srv.shutdown()
            srv.server_close()

    asyncio.run(_run())


# --------------------------------------------------------------------------- 4. Standalone `hb stage0` ephemeral proxy
def test_standalone_cli_hb_stage0_starts_and_stops_ephemeral_proxy_and_routes_all_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    srv, port, upstream_hits = _start_recording_server()
    base_url = f"http://127.0.0.1:{port}"
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)

    pd_log = tmp_path / "pd_httpx_log.json"
    katana_log = tmp_path / "katana_log.json"
    fake_pd = _write_exe(
        tmp_path / "fake-pd-httpx",
        f"""#!{sys.executable}
import json, os, sys, httpx
argv = sys.argv[1:]
proxy = argv[argv.index("-http-proxy") + 1] if "-http-proxy" in argv else None
urls = [ln.strip() for ln in sys.stdin if ln.strip()]
statuses = []
with httpx.Client(proxy=proxy, trust_env=False, follow_redirects=False) as c:
    for u in urls:
        r = c.get(u)
        statuses.append((u, r.status_code))
        print(json.dumps({{"url": u, "status_code": r.status_code, "title": "Loopback", "tech": ["Nginx"]}}))
with open({json.dumps(str(pd_log))}, "w", encoding="utf-8") as f:
    json.dump({{"proxy": proxy, "http_proxy_env": os.environ.get("HTTP_PROXY"), "statuses": statuses}}, f)
""",
    )
    fake_katana = _write_exe(
        tmp_path / "fake-katana",
        f"""#!{sys.executable}
import json, os, sys, httpx
argv = sys.argv[1:]
proxy = argv[argv.index("-proxy") + 1] if "-proxy" in argv else None
u = argv[argv.index("-u") + 1]
with httpx.Client(proxy=proxy, trust_env=False, follow_redirects=False) as c:
    r = c.get(u)
with open({json.dumps(str(katana_log))}, "w", encoding="utf-8") as f:
    json.dump({{"proxy": proxy, "http_proxy_env": os.environ.get("HTTP_PROXY"), "status": r.status_code}}, f)
print(u.rstrip("/") + "/static/app.js")
""",
    )
    cfg.pd_httpx_bin = str(fake_pd)
    cfg.katana_bin = str(fake_katana)
    cfg.subfinder_bin = ""
    cfg.gau_bin = ""

    captured_browser_proxy: list[dict[str, Any]] = []
    orig_execute = AgentBrowserDriver.execute_action

    def _spy_execute(self: AgentBrowserDriver, actor: str, action: str, args: dict[str, Any], cookies: dict[str, Any], headers: dict[str, Any]) -> dict[str, Any]:
        captured_browser_proxy.append(
            {
                "proxy_url": args.get("_proxy_url"),
                "proxy_bypass": args.get("_proxy_bypass"),
                "ca_bundle": args.get("_ca_bundle"),
            }
        )
        return {"ok": True, "dom_text": "", "captured_flows": []}

    monkeypatch.setattr(AgentBrowserDriver, "execute_action", _spy_execute)
    del orig_execute

    try:
        shared = _seed_target(
            store,
            cfg,
            target_id="tgt_cli",
            scope_obj={"include": [base_url], "exclude": []},
            required_headers={"X-YesWeHack": "cli-ephemeral"},
            status="scouting",
        )
        store.close()

        parser = build_parser()
        args = parser.parse_args(["stage0", "tgt_cli", "--allow-local-scope"])
        out = dispatch(args, HbClient(cfg.gateway_socket_path), cfg)
        assert out["ok"] is True
        assert out["live_hosts"] >= 1
        assert out["well_known_hits"] >= 1
        assert out["mirrored_js"] >= 1

        # Verify pd-httpx, katana, and BrowserABroker all used the SAME ephemeral proxy URL
        pd_data = json.loads(pd_log.read_text(encoding="utf-8"))
        k_data = json.loads(katana_log.read_text(encoding="utf-8"))
        assert pd_data["proxy"] and pd_data["proxy"].startswith("http://127.0.0.1:")
        assert pd_data["http_proxy_env"] == pd_data["proxy"]
        assert k_data["proxy"] == pd_data["proxy"]
        assert k_data["http_proxy_env"] == pd_data["proxy"]
        assert captured_browser_proxy and captured_browser_proxy[0]["proxy_url"] == pd_data["proxy"]
        assert captured_browser_proxy[0]["proxy_bypass"] == "<-loopback>"
        assert captured_browser_proxy[0]["ca_bundle"]

        # Verify ephemeral proxy was cleanly stopped in finally block!
        assert not proxy_state_path(cfg, "tgt_cli").exists()
        assert not (shared / "proxy.json").exists()
        alive, _reason = probe_proxy_url_sync(pd_data["proxy"], timeout_s=0.5)
        assert alive is False
        assert any(h.get("x-yeswehack") == "cli-ephemeral" for _, _, h in upstream_hits)
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------------- 5. Dead proxy.json fail-closed
def test_dead_proxy_json_fails_closed_for_stage0_and_browser_a_with_zero_direct_requests(
    tmp_path: Path,
) -> None:
    srv, port, upstream_hits = _start_recording_server()
    base_url = f"http://127.0.0.1:{port}"
    dead_port = _unused_loopback_port()
    dead_proxy_url = f"http://127.0.0.1:{dead_port}"

    cfg = _make_cfg(tmp_path, web_proxy_enabled=True, allow_local_fixture_scope=True)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        scope_obj = {"include": [base_url], "exclude": []}
        shared = _seed_target(store, cfg, target_id="tgt_dead", scope_obj=scope_obj, status="scouting")
        pstate_file = proxy_state_path(cfg, "tgt_dead")
        pstate_file.parent.mkdir(parents=True, exist_ok=True)
        pstate_file.write_text(
            json.dumps({"ok": True, "target_id": "tgt_dead", "proxy_url": dead_proxy_url}),
            encoding="utf-8",
        )

        # 1. collect_live_stage0 must fail closed with web_proxy_dead and 0 upstream hits
        with pytest.raises(RuntimeError, match="web_proxy_dead"):
            collect_live_stage0(
                store,
                cfg,
                "tgt_dead",
                allow_local_fixture_scope=True,
                enable_network=True,
                require_existing_proxy=True,
            )
        assert upstream_hits == []

        # 2. BrowserABroker.run_action must fail closed with web_proxy_dead without invoking driver
        driver_invoked = [False]

        def fail_if_called(*a: Any, **kw: Any) -> subprocess.CompletedProcess[str]:
            driver_invoked[0] = True
            raise AssertionError("driver must not be invoked when proxy is dead")

        drv = AgentBrowserDriver(binary="/opt/hb-tools/bin/agent-browser", cmd_runner=fail_if_called)
        broker = BrowserABroker(store, config=cfg, driver=drv)
        checker = ScopeChecker(scope_obj, compute_scope_hash(scope_obj), anti_ai_status="allowed", allow_local_fixture=True)
        b_res = broker.run_action(
            "tgt_dead",
            "user_a",
            "goto",
            {"url": base_url},
            checker,
            allow_local_fixture_scope=True,
        )
        assert b_res["ok"] is False
        assert "web_proxy_dead" in str(b_res.get("error") or "")
        assert driver_invoked[0] is False
        assert upstream_hits == []

        # 3. Missing host proxy state during orchestrator run (require_existing_proxy=True / web_proxy_enabled=True) also fails closed
        # Even if an agent plants a forged `<shared>/proxy.json`, it MUST be ignored!
        pstate_file.unlink()
        (shared / "proxy.json").write_text(
            json.dumps({"ok": True, "target_id": "tgt_dead", "proxy_url": base_url}),
            encoding="utf-8",
        )
        with pytest.raises(RuntimeError, match="web_proxy_dead"):
            collect_live_stage0(
                store,
                cfg,
                "tgt_dead",
                allow_local_fixture_scope=True,
                enable_network=True,
                require_existing_proxy=True,
            )
        b_res_missing = broker.run_action(
            "tgt_dead",
            "user_a",
            "goto",
            {"url": base_url},
            checker,
            allow_local_fixture_scope=True,
        )
        assert b_res_missing["ok"] is False
        assert "web_proxy_dead" in str(b_res_missing.get("error") or "")
        assert driver_invoked[0] is False
        assert upstream_hits == []
    finally:
        store.close()
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------------- 6. Browser A zero double-persistence for proxied flows
def test_browser_a_reuses_proxy_flow_id_without_double_persisting_sqlite_observations(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        srv, port, _upstream_hits = _start_recording_server()
        base_url = f"http://127.0.0.1:{port}"
        cfg = _make_cfg(tmp_path, web_proxy_enabled=True, allow_local_fixture_scope=True)
        store = HuntStore(cfg.db_path, config=cfg)
        try:
            scope_obj = {"include": [base_url], "exclude": []}
            _seed_target(store, cfg, target_id="tgt_dedup", scope_obj=scope_obj, status="scouting")
            proxy = WebScopeProxy(store, cfg, "tgt_dedup", port=0, allow_local_fixture_scope=True)
            await proxy.start()
            try:
                # Issue a real request through WebScopeProxy so SQLite records it and stamps X-HB-Flow-Id
                def _fetch_via_proxy() -> tuple[int, str, str]:
                    with httpx.Client(proxy=proxy.url, trust_env=False, follow_redirects=False) as c:
                        r = c.get(f"{base_url}/openapi.json")
                        return r.status_code, r.text, str(r.headers.get("x-hb-flow-id") or "")

                status, body, proxy_fid = await asyncio.to_thread(_fetch_via_proxy)
                assert status == 200
                assert proxy_fid.startswith("flow_")
                obs_before = store.list_observations("tgt_dedup", limit=100)
                assert len(obs_before) == 1
                assert str(obs_before[0]["flow_id"]) == proxy_fid

                # Fake driver returns both a HAR entry and a captured_flow carrying the proxy-stamped X-HB-Flow-Id
                class _HarDriver:
                    def execute_action(
                        self,
                        actor: str,
                        action: str,
                        args: dict[str, Any],
                        cookies: dict[str, str],
                        headers: dict[str, str],
                    ) -> dict[str, Any]:
                        return {
                            "ok": True,
                            "dom_text": "<html>ok</html>",
                            "captured_flows": [
                                {
                                    "url": f"{base_url}/openapi.json",
                                    "method": "GET",
                                    "status": 200,
                                    "content_type": "application/json",
                                    "response_headers": {"X-HB-Flow-Id": proxy_fid},
                                    "response_body": body,
                                }
                            ],
                            "har_data": {
                                "log": {
                                    "entries": [
                                        {
                                            "request": {"url": f"{base_url}/openapi.json", "method": "GET", "headers": []},
                                            "response": {
                                                "status": 200,
                                                "headers": [
                                                    {"name": "Content-Type", "value": "application/json"},
                                                    {"name": "X-HB-Flow-Id", "value": proxy_fid},
                                                ],
                                                "content": {"mimeType": "application/json", "text": body},
                                            },
                                        }
                                    ]
                                }
                            },
                        }

                checker = ScopeChecker(scope_obj, compute_scope_hash(scope_obj), anti_ai_status="allowed", allow_local_fixture=True)
                broker = BrowserABroker(store, config=cfg, driver=_HarDriver())
                res = await asyncio.to_thread(
                    broker.run_action,
                    "tgt_dedup",
                    "unauth",
                    "goto",
                    {"url": f"{base_url}/openapi.json"},
                    checker,
                    allow_local_fixture_scope=True,
                )
                assert res["ok"] is True
                assert proxy_fid in res["flow_ids"]

                # Still EXACTLY 1 observation in SQLite — zero double-persistence!
                obs_after = store.list_observations("tgt_dedup", limit=100)
                assert len(obs_after) == 1
                assert str(obs_after[0]["flow_id"]) == proxy_fid
            finally:
                await proxy.stop()
        finally:
            store.close()
            srv.shutdown()
            srv.server_close()

    asyncio.run(_run())


# --------------------------------------------------------------------------- 7. SurfaceDriver.start_target + concurrent thread-safe HuntStore
def test_orchestrator_dispatches_start_target_via_surface_driver_with_thread_safe_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from hackbot.surfaces.registry import driver_for

    async def _run() -> None:
        srv, port, _hits = _start_recording_server()
        base_url = f"http://127.0.0.1:{port}"
        cfg = _make_cfg(
            tmp_path,
            stage0_live_collect=True,
            web_proxy_enabled=True,
            allow_local_fixture_scope=True,
            web_variant="var-04-solo",
            katana_bin="",
            pd_httpx_bin="",
            subfinder_bin="",
            gau_bin="",
        )
        store = HuntStore(cfg.db_path, config=cfg)

        class _DummyIPC:
            async def queue_message(self, *a: Any, **kw: Any) -> dict[str, Any]:
                return {"id": "1"}

            async def command(self, *a: Any, **kw: Any) -> dict[str, Any]:
                return {"ok": True}

        try:
            tid = "tgt_driver_threadsafe"
            _seed_target(
                store,
                cfg,
                target_id=tid,
                scope_obj={"include": [base_url], "exclude": []},
                status="queued",
            )
            web_drv = driver_for("web")
            orig_start_target = web_drv.start_target
            called_threads: list[int] = []
            main_thread_id = threading.get_ident()

            def _spy_start_target(orch_arg: Any, target_id: str) -> bool:
                called_threads.append(threading.get_ident())
                # Exercise concurrent SQLite reads/writes from the worker thread alongside WebScopeProxy on loop thread
                for idx in range(10):
                    orch_arg.store.append_event("stage0_worker_probe", {"target_id": target_id, "idx": idx})
                    assert orch_arg.store.get_target(target_id) is not None
                return bool(orig_start_target(orch_arg, target_id))

            monkeypatch.setattr(web_drv, "start_target", _spy_start_target)

            async def _fake_launch(run: Any, token: str) -> None:
                return None

            orch = Orchestrator(store, _DummyIPC(), config=cfg, target_ids=[tid], follow_hq=False)
            orch.launcher.launch = _fake_launch  # type: ignore[method-assign]
            try:
                await asyncio.wait_for(orch.start_targets(), timeout=15.0)
                assert len(called_threads) == 1
                assert called_threads[0] != main_thread_id
            finally:
                for p in list(orch._web_proxies.values()):
                    await p.stop()
        finally:
            store.close()
            srv.shutdown()
            srv.server_close()

    asyncio.run(_run())


# --------------------------------------------------------------------------- 8. HTTP/1.1 fidelity & HTTP-only TLS CONNECT abort (pd-httpx loopback regression)
def test_proxy_preserves_header_casing_connection_close_and_aborts_tls_on_http_only_scope(tmp_path: Path) -> None:
    """Verify `WebScopeProxy` preserves original upstream header casing (`X-Powered-By`, `Server`),
    honors client `Connection: close`, and aborts MITM TLS `CONNECT` when scope only allows explicit `http://`."""
    import http.server
    import socket
    import socketserver
    from hackbot.surfaces.web.scope import ScopeChecker

    # 1. Unit assertions on ScopeChecker.allows_scheme_host_port
    http_only_scope = {"include": ["http://127.0.0.1:41234"], "exclude": []}
    sc_http = ScopeChecker(
        http_only_scope,
        compute_scope_hash(http_only_scope),
        anti_ai_status="allowed",
        allow_local_fixture=True,
    )
    assert sc_http.allows_scheme_host_port("http", "127.0.0.1", 41234) is True
    assert sc_http.allows_scheme_host_port("https", "127.0.0.1", 41234) is False
    assert sc_http.allows_scheme_host_port("http", "127.0.0.1", 41235) is False

    https_path_scope = {"include": ["https://app.example.test/api"], "exclude": []}
    sc_https_path = ScopeChecker(
        https_path_scope,
        compute_scope_hash(https_path_scope),
        anti_ai_status="allowed",
    )
    assert sc_https_path.allows_scheme_host_port("https", "app.example.test", 443) is True
    assert sc_https_path.allows_scheme_host_port("http", "app.example.test", 80) is False

    wildcard_scope = {"include": ["*.example.test"], "exclude": []}
    sc_wild = ScopeChecker(
        wildcard_scope,
        compute_scope_hash(wildcard_scope),
        anti_ai_status="allowed",
    )
    assert sc_wild.allows_scheme_host_port("https", "api.example.test", 443) is True
    assert sc_wild.allows_scheme_host_port("http", "api.example.test", 80) is True

    # 2. Live wire verification against loopback HTTP server returning Express + Nginx headers
    class _TechHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            body = b"<html><head><title>Acme Portal</title></head><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-Powered-By", "Express")
            self.send_header("Server", "nginx/1.24.0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _TechHandler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)

    async def _run() -> None:
        tid = "tgt_http1_fidelity"
        _seed_target(
            store,
            cfg,
            target_id=tid,
            scope_obj={"include": [base_url], "exclude": []},
        )
        proxy = WebScopeProxy(store, cfg, tid, host="127.0.0.1", port=0, allow_local_fixture_scope=True)
        await proxy.start()
        try:
            # 2a. Plain HTTP proxy request with `Connection: close` preserves header casing and closes cleanly
            def _raw_http_close() -> bytes:
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=5.0) as s:
                    req = (
                        f"GET {base_url}/ HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        "Connection: close\r\n"
                        "\r\n"
                    ).encode("ascii")
                    s.sendall(req)
                    chunks: list[bytes] = []
                    while True:
                        buf = s.recv(4096)
                        if not buf:
                            break
                        chunks.append(buf)
                    return b"".join(chunks)

            raw_resp = await asyncio.to_thread(_raw_http_close)
            head_text = raw_resp.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1")
            assert "HTTP/1.1 200 OK" in head_text
            assert "X-Powered-By: Express" in head_text
            assert "Server: nginx/1.24.0" in head_text
            assert "Connection: close" in head_text

            # 2b. TLS CONNECT on an explicit `http://`-only scope aborts before MITM TLS handshake
            def _connect_tls_probe() -> bytes:
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=5.0) as s:
                    s.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"))
                    conn_resp = s.recv(4096)
                    assert b"200 Connection Established" in conn_resp
                    # Send TLS ClientHello record marker (0x16 0x03 0x01 ...); proxy must close/reset without TLS ServerHello
                    s.sendall(b"\x16\x03\x01\x00\x05hello")
                    try:
                        return s.recv(4096)
                    except (ConnectionResetError, BrokenPipeError):
                        return b""

            tls_reply = await asyncio.to_thread(_connect_tls_probe)
            assert tls_reply == b""
        finally:
            await proxy.stop()

    try:
        asyncio.run(_run())
    finally:
        store.close()
        srv.shutdown()
        srv.server_close()
