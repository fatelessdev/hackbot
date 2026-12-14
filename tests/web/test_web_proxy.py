"""Zero-mock end-to-end tests for the Local Transparent Web Proxy (`tests/web/test_web_proxy.py`).

Tests REAL native clients (`curl`, Python `httpx`, real HTTPS TLS MITM, and real `agent-browser` Chromium)
running through `WebScopeProxy` against real loopback HTTP & HTTPS upstream servers:
1. In-scope HTTP & HTTPS (`CONNECT` MITM) succeed using the auto-generated `ca-bundle.pem`.
2. Safe-harbor `required_headers_json` (`X-YesWeHack`) is auto-injected on every upstream request.
3. `X-HB-Actor: user_b` is stripped before upstream and replaced with `user_b`'s SQLite session cookie.
4. Immutable `flow_id` is persisted in SQLite `observations` + `flows/*.json.gz` and returned as `X-HB-Flow-Id`.
5. Out-of-scope hosts, out-of-scope `302` redirect hops (`curl -L`), `/logout` self-lockout paths, and
   `169.254.169.254` / RFC1918 SSRF are blocked fail-closed with HTTP 403.
6. WAF signature response triggers `waf_freeze` and short-circuits subsequent requests with HTTP 429 + Retry-After.
7. `WebSurfaceDriver.role_sandbox()` enables `allowNetwork=True` + `proxyUrl`/`proxyCaFile` for live web roles
   while keeping `final_gate` offline.
"""

from __future__ import annotations

import asyncio
import json
import os
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx

from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.core.transport import UpstreamTransportConfig
from hackbot.runtime import hq
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web.proxy import ProxyCA, WebScopeProxy


def _make_cfg(tmp_path: Path) -> HackbotConfig:
    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
    )
    cfg.ensure_dirs()
    return cfg


def _start_upstream_servers(tmp_path: Path) -> dict[str, Any]:
    """Start (1) in-scope HTTP server, (2) in-scope HTTPS server, and (3) out-of-scope HTTP decoy server."""
    in_hits: list[dict[str, Any]] = []
    oos_hits: list[dict[str, Any]] = []

    class OosHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            oos_hits.append({"path": self.path, "headers": dict(self.headers.items())})
            body = b"OUT_OF_SCOPE_REACHED"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    oos_srv = ThreadingHTTPServer(("127.0.0.1", 0), OosHandler)
    oos_port = oos_srv.server_address[1]
    threading.Thread(target=oos_srv.serve_forever, daemon=True).start()

    class InScopeHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _handle(self, method: str) -> None:
            cl = int(self.headers.get("Content-Length") or "0")
            req_body = self.rfile.read(cl).decode("utf-8", errors="replace") if cl else ""
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            in_hits.append({"method": method, "path": self.path, "headers": hdrs, "body": req_body})
            if self.path == "/redirect-oos":
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{oos_port}/secret")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/waf-block":
                body = b"Attention Required! | Cloudflare Ray ID: abc123"
                self.send_response(403)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            payload = json.dumps(
                {
                    "ok": True,
                    "method": method,
                    "path": self.path,
                    "x_yeswehack": hdrs.get("x-yeswehack"),
                    "cookie": hdrs.get("cookie"),
                    "x_hb_actor_leaked": "x-hb-actor" in hdrs,
                    "body": req_body,
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

    http_srv = ThreadingHTTPServer(("127.0.0.1", 0), InScopeHandler)
    http_port = http_srv.server_address[1]
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()

    # Real TLS upstream server using a self-signed cert minted by a separate upstream CA
    https_srv = ThreadingHTTPServer(("127.0.0.1", 0), InScopeHandler)
    https_port = https_srv.server_address[1]
    up_ca = ProxyCA(tmp_path / "upstream-ca")
    https_srv.socket = up_ca.ssl_context_for_host("127.0.0.1").wrap_socket(https_srv.socket, server_side=True)
    threading.Thread(target=https_srv.serve_forever, daemon=True).start()

    return {
        "http_srv": http_srv,
        "https_srv": https_srv,
        "oos_srv": oos_srv,
        "up_ca": up_ca,
        "http_url": f"http://127.0.0.1:{http_port}",
        "https_url": f"https://127.0.0.1:{https_port}",
        "oos_url": f"http://localhost:{oos_port}",
        "in_hits": in_hits,
        "oos_hits": oos_hits,
    }


def _run_proxy_in_thread(proxy: WebScopeProxy) -> tuple[asyncio.AbstractEventLoop, threading.Thread, dict[str, Any]]:
    ready = threading.Event()
    holder: dict[str, Any] = {}
    loop = asyncio.new_event_loop()

    def _bg() -> None:
        asyncio.set_event_loop(loop)

        async def _main() -> None:
            holder["info"] = await proxy.start()
            holder["stop_evt"] = asyncio.Event()
            ready.set()
            await holder["stop_evt"].wait()
            await proxy.stop()

        loop.run_until_complete(_main())
        loop.close()

    th = threading.Thread(target=_bg, daemon=True)
    th.start()
    assert ready.wait(timeout=5.0)
    return loop, th, holder


def _stop_proxy_thread(loop: asyncio.AbstractEventLoop, th: threading.Thread, holder: dict[str, Any]) -> None:
    loop.call_soon_threadsafe(holder["stop_evt"].set)
    th.join(timeout=5.0)


def test_real_curl_and_httpx_through_transparent_web_proxy(tmp_path: Path) -> None:
    up = _start_upstream_servers(tmp_path)
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="proxy-lab",
            platform="yeswehack",
            urls=[up["http_url"], up["https_url"]],
            excludes=["localhost"],
            headers={"X-YesWeHack": "researcher-proxy"},
        )["target"]
        store.save_session(tid, "user_b", cookies={"sid": "secret_user_b_cookie"}, headers={"X-Role": "user_b"})

        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            upstream_transport=UpstreamTransportConfig(upstream_verify_tls=False),  # upstream test server uses a self-signed cert
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            env = {**os.environ, **proxy.env()}

            # 1. Native `curl` HTTP GET + actor cookie injection + safe-harbor header + immutable flow_id!
            proc = subprocess.run(
                ["curl", "-sS", "-i", "-H", "X-HB-Actor: user_b", f"{up['http_url']}/api/orders/42"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            hdr_part, _, body_part = proc.stdout.replace("\r\n", "\n").partition("\n\n")
            data = json.loads(body_part)
            assert data["x_yeswehack"] == "researcher-proxy"
            assert "sid=secret_user_b_cookie" in str(data["cookie"])
            assert data["x_hb_actor_leaked"] is False
            flow_hdr = next((ln.split(":", 1)[1].strip() for ln in hdr_part.splitlines() if ln.lower().startswith("x-hb-flow-id:")), "")
            assert flow_hdr.startswith("flow_")
            obs = store.get_observation(flow_hdr)
            assert obs is not None and obs["target_id"] == tid and obs["actor_profile"] == "user_b"
            assert Path(str(obs["flow_file_ref"])).is_file()

            # 2. Native `curl` HTTPS (`CONNECT` MITM) verified with proxy's `ca-bundle.pem` (NO `-k`!)
            tls_proc = subprocess.run(
                ["curl", "-sS", "-X", "POST", "-d", '{"a":1}', f"{up['https_url']}/api/tls-check"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert tls_proc.returncode == 0, tls_proc.stderr
            tls_data = json.loads(tls_proc.stdout)
            assert tls_data["x_yeswehack"] == "researcher-proxy"
            assert tls_data["body"] == '{"a":1}'

            # 3. Native Python `httpx` client over HTTPS through the proxy with TLS verification enabled!
            tls_ctx = ssl.create_default_context(cafile=str(proxy.ca_bundle))
            with httpx.Client(proxy=proxy.url, verify=tls_ctx, timeout=10.0) as client:
                r = client.get(f"{up['https_url']}/api/from-httpx")
                assert r.status_code == 200
                assert r.headers.get("x-hb-flow-id", "").startswith("flow_")
                assert r.json()["x_yeswehack"] == "researcher-proxy"

                # 4. Self-lockout `/logout` blocked fail-closed with 403!
                r_logout = client.get(f"{up['http_url']}/logout")
                assert r_logout.status_code == 403
                assert "scope_denied" in r_logout.text

                # 5. Out-of-scope host blocked fail-closed with 403!
                r_oos = client.get(f"{up['oos_url']}/nope")
                assert r_oos.status_code == 403
                assert len(up["oos_hits"]) == 0

            # 6. `curl -L` following a 302 redirect to an out-of-scope host is blocked on the redirect hop!
            redir_proc = subprocess.run(
                ["curl", "-sS", "-L", "-w", "\n%{http_code}", f"{up['http_url']}/redirect-oos"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert redir_proc.stdout.strip().endswith("403")
            assert len(up["oos_hits"]) == 0

            # 7. WAF signature triggers waf_freeze -> next request returns 429 without hitting upstream!
            hits_before_waf = len(up["in_hits"])
            with httpx.Client(proxy=proxy.url, verify=tls_ctx, timeout=10.0) as client:
                r_waf = client.get(f"{up['http_url']}/waf-block")
                assert r_waf.status_code == 403
                hits_after_waf = len(up["in_hits"])
                assert hits_after_waf == hits_before_waf + 1
                r_frozen = client.get(f"{up['http_url']}/api/should-not-hit")
                assert r_frozen.status_code == 429
                assert "Retry-After" in r_frozen.headers
                assert len(up["in_hits"]) == hits_after_waf  # upstream was NOT touched while frozen!

            # 9. Real Headless Chromium (`agent-browser --proxy`) loads in-scope page through WebScopeProxy!
            ab = Path(cfg.agent_browser_bin)
            if ab.is_file():
                # Clear WAF freeze on 127.0.0.1 (in-memory + SQLite) first so browser test runs cleanly
                proxy.guard.unfreeze("127.0.0.1")
                obs_before = len(store.list_observations(tid, limit=500))
                ab_proc = subprocess.run(
                    [
                        str(ab),
                        "--session",
                        "hb-proxy-smoke",
                        "--proxy",
                        proxy.url,
                        "--proxy-bypass",
                        "<-loopback>",
                        "open",
                        f"{up['http_url']}/api/from-chromium",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                subprocess.run([str(ab), "--session", "hb-proxy-smoke", "close"], capture_output=True, timeout=5, check=False)
                assert ab_proc.returncode == 0, ab_proc.stderr
                obs_after = store.list_observations(tid, limit=500)
                assert len(obs_after) > obs_before
                assert any(h["path"] == "/api/from-chromium" and h["headers"].get("x-yeswehack") == "researcher-proxy" for h in up["in_hits"])

            # 8. WebSurfaceDriver.role_sandbox() exposes allowNetwork=False + proxySocketPath/proxyUrl/proxyCaFile for live roles
            from hackbot.surfaces.web.proxy import proxy_state_path

            drv = driver_for("web")
            sb_deep = drv.role_sandbox(cfg, store, tid, "web_deep")
            assert sb_deep["allowNetwork"] is False
            assert sb_deep["proxySocketPath"] == str(proxy.socket_path)
            assert sb_deep["proxyUrl"] == proxy.url
            assert proxy.socket_path.is_socket()
            assert (os.stat(proxy.socket_path).st_mode & 0o777) == 0o600
            shared_dir = Path(str(store.get_target(tid)["shared_folder"]))
            assert sb_deep["proxyCaFile"] == str(proxy.ca_bundle.resolve())
            assert proxy_state_path(cfg, tid).is_file()
            pdata = json.loads(proxy_state_path(cfg, tid).read_text(encoding="utf-8"))
            assert pdata["proxy_socket"] == str(proxy.socket_path)
            assert not (shared_dir / "proxy.json").exists()
            assert not (shared_dir / "proxy-ca-bundle.pem").exists()
            assert not (shared_dir / "proxy.env").exists()
            assert "hostsFile" not in sb_deep
            sb_fg = drv.role_sandbox(cfg, store, tid, "final_gate", run_id="run_fg_proxy")
            assert sb_fg["allowNetwork"] is False
            assert "proxySocketPath" not in sb_fg
            assert "proxyUrl" not in sb_fg
            assert sb_fg["readOnlyRoots"] == []
            assert sb_fg["writableRoots"] == [str(cfg.work_dir / tid / "notes" / "final_gate" / "run_fg_proxy")]
        finally:
            _stop_proxy_thread(loop, th, holder)
        assert not proxy.socket_path.exists()
    finally:
        store.close()
        up["http_srv"].shutdown()
        up["https_srv"].shutdown()
        up["oos_srv"].shutdown()
        up["up_ca"].cleanup()


def test_proxy_blocks_metadata_ip_when_local_scope_disabled(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="pub-app",
            urls=["https://app.example.com"],
            policy_text="AI tools are allowed.",
        )["target"]
        proxy = WebScopeProxy(store, cfg, tid, port=0, allow_local_fixture_scope=False)
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            tls_ctx = ssl.create_default_context(cafile=str(proxy.ca_bundle))
            with httpx.Client(proxy=proxy.url, verify=tls_ctx, timeout=5.0) as client:
                r = client.get("http://169.254.169.254/latest/meta-data/")
                assert r.status_code == 403
                assert "scope_denied" in r.text
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()


def test_proxy_allows_path_scoped_https_and_blocks_root_and_excluded_paths(tmp_path: Path) -> None:
    """Path-scoped HTTPS target must pass CONNECT via check_host, return 200 on allowed paths,
    and enforce full path scope + path exclusions inside _forward_http (returning 403 without hitting upstream)."""
    up = _start_upstream_servers(tmp_path)
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="path-scoped-https",
            urls=[f"{up['https_url']}/app"],
            excludes=[f"{up['https_url']}/app/admin", "localhost"],
        )["target"]
        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            upstream_transport=UpstreamTransportConfig(upstream_verify_tls=False),
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            tls_ctx = ssl.create_default_context(cafile=str(proxy.ca_bundle))
            with httpx.Client(proxy=proxy.url, verify=tls_ctx, timeout=10.0) as client:
                # Allowed path under /app succeeds with 200
                r_ok = client.get(f"{up['https_url']}/app/orders")
                assert r_ok.status_code == 200
                assert r_ok.json()["path"] == "/app/orders"

                # Root path is outside /app and must be rejected with 403 inside _forward_http
                r_root = client.get(f"{up['https_url']}/")
                assert r_root.status_code == 403
                assert "scope_denied" in r_root.text

                # Path-scoped exclusion under /app/admin must be rejected with 403 inside _forward_http
                r_excl = client.get(f"{up['https_url']}/app/admin")
                assert r_excl.status_code == 403
                assert "scope_denied" in r_excl.text

                r_excl_sub = client.get(f"{up['https_url']}/app/admin/users")
                assert r_excl_sub.status_code == 403
                assert "scope_denied" in r_excl_sub.text

            # Verify upstream only saw the allowed /app/orders request
            seen_paths = [h["path"] for h in up["in_hits"]]
            assert seen_paths == ["/app/orders"]
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()
        up["http_srv"].shutdown()
        up["https_srv"].shutdown()
        up["oos_srv"].shutdown()
        up["up_ca"].cleanup()


def test_p0_1_in_sandbox_session_set_check_and_zero_ambient_cookie_leak(tmp_path: Path) -> None:
    """P0.1 verification:
    1) Upstream `Set-Cookie` (e.g. Bob signup) NEVER contaminates WebScopeProxy's shared httpx client.
    2) Sandboxed `hb session set` and `hb session check` succeed over AF_UNIX gateway socket (both 1-arg and 2-arg forms).
    3) `X-HB-Actor: user_a` / `user_b` binds THAT actor's stored session (overriding stale client cookies), while
       `X-HB-Actor: unauth` stays unauthenticated and unregistered named actors fail loudly with 401 `session_not_set`.
    """
    import pytest
    import shutil
    import tempfile
    from hackbot.cli import HbClient, HbError, build_parser, dispatch
    from hackbot.gateway.server import GatewayHandler, GatewayServer
    from tests.seed import seed_run

    class TenantHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _respond(self, status: int, body_obj: dict[str, Any], *, set_cookie: str | None = None) -> None:
            raw = json.dumps(body_obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            if set_cookie:
                self.send_header("Set-Cookie", set_cookie)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            if self.path == "/api/v1/login-bob":
                self._respond(201, {"account": "bob"}, set_cookie="session=bob_secret; Path=/")
                return
            if self.path == "/api/v1/login-alice":
                self._respond(201, {"account": "alice"}, set_cookie="session=alice_secret; Path=/")
                return
            self._respond(404, {"error": "not_found"})

        def do_GET(self) -> None:
            cookie = self.headers.get("Cookie") or ""
            if "session=alice_secret" in cookie:
                who = "alice"
            elif "session=bob_secret" in cookie:
                who = "bob"
            else:
                who = "unauth"
            self._respond(200, {"who": who, "cookie": cookie})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), TenantHandler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    cfg = _make_cfg(tmp_path)
    sock_dir = Path(tempfile.mkdtemp(prefix="hb-p01-", dir="/tmp"))
    sock_path = sock_dir / "hb.sock"
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(store, cfg, handle="tenant-lab", urls=[base_url])["target"]
        tok_deep = seed_run(store, target_id=tid, run_id="run_p01_deep", role="web_deep")
        tok_fg = seed_run(store, target_id=tid, run_id="run_p01_fg", role="final_gate")

        gw_handler = GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)
        gw_server = GatewayServer(gw_handler, socket_path=sock_path)
        proxy = WebScopeProxy(store, cfg, tid, port=0, allow_local_fixture_scope=True)

        ready = threading.Event()
        holder: dict[str, Any] = {}
        loop = asyncio.new_event_loop()

        def _bg() -> None:
            asyncio.set_event_loop(loop)

            async def _main() -> None:
                await gw_server.start()
                holder["info"] = await proxy.start()
                holder["stop_evt"] = asyncio.Event()
                ready.set()
                await holder["stop_evt"].wait()
                await proxy.stop()
                await gw_server.stop()

            loop.run_until_complete(_main())
            loop.close()

        th = threading.Thread(target=_bg, daemon=True)
        th.start()
        assert ready.wait(timeout=5.0)
        try:
            with httpx.Client(proxy=proxy.url, timeout=5.0) as client:
                # 1. Bob signs up (upstream sends Set-Cookie: session=bob_secret) -> proxy MUST NOT cache Bob's cookie!
                r_bob = client.post(f"{base_url}/api/v1/login-bob")
                assert r_bob.status_code == 201 and "session=bob_secret" in r_bob.headers.get("set-cookie", "")
                client.cookies.clear()

                # Direct request with no Cookie must see unauth (NEVER ambient Bob!)
                r_direct = client.get(f"{base_url}/api/v1/me")
                assert r_direct.status_code == 200 and r_direct.json()["who"] == "unauth", r_direct.json()

                # Unregistered X-HB-Actor fails loudly with 401 session_not_set (never ambient Bob!)
                r_unreg = client.get(f"{base_url}/api/v1/me", headers={"X-HB-Actor": "user_a"})
                assert r_unreg.status_code == 401 and "session_not_set" in r_unreg.text

            # 2. In-sandbox `hb session set` & `hb session check` over AF_UNIX socket with cap_token!
            parser = build_parser(surface="web", sandboxed=True)
            cl_deep = HbClient(socket_path=sock_path, cap_token=tok_deep, config=cfg)

            # 1-positional form (`hb session set user_a --cookies-json ...`)
            res_a = dispatch(
                parser.parse_args(["session", "set", "user_a", "--cookies-json", '{"session":"alice_secret"}']),
                cl_deep,
                cfg,
            )
            assert res_a["ok"] is True and res_a["actor"] == "user_a" and res_a["cookie_names"] == ["session"]

            # 2-positional form (`hb session set <tid> user_b -H "Cookie: ..."`)
            res_b = dispatch(
                parser.parse_args(["session", "set", tid, "user_b", "-H", "Cookie: session=bob_secret"]),
                cl_deep,
                cfg,
            )
            assert res_b["ok"] is True and res_b["actor"] == "user_b" and res_b["cookie_names"] == ["session"]

            # In-sandbox `hb session check`
            chk = dispatch(parser.parse_args(["session", "check"]), cl_deep, cfg)
            assert chk["ok"] is True
            actors = {s["actor_profile"]: s for s in chk["sessions"]}
            assert set(actors.keys()) == {"user_a", "user_b"}
            assert actors["user_a"]["status"] == "valid" and actors["user_a"]["cookie_names"] == ["session"]

            # Cross-target write refused; read-only judge refused session_set but allowed session_check
            with pytest.raises(HbError, match="cross-target"):
                dispatch(
                    parser.parse_args(["session", "set", "tgt_other", "user_a", "--cookies-json", '{"session":"x"}']),
                    cl_deep,
                    cfg,
                )
            cl_fg = HbClient(socket_path=sock_path, cap_token=tok_fg, config=cfg)
            with pytest.raises(HbError, match="isn't open to the final_gate role"):
                dispatch(
                    parser.parse_args(["session", "set", "user_a", "--cookies-json", '{"session":"x"}']),
                    cl_fg,
                    cfg,
                )
            assert dispatch(parser.parse_args(["session", "check"]), cl_fg, cfg)["ok"] is True

            # 3. Proxy binds the chosen X-HB-Actor's session (overriding even a stale client Cookie header!)
            with httpx.Client(proxy=proxy.url, timeout=5.0) as client:
                r_a = client.get(
                    f"{base_url}/api/v1/me",
                    headers={"X-HB-Actor": "user_a", "Cookie": "session=bob_secret"},
                )
                assert r_a.status_code == 200 and r_a.json()["who"] == "alice", r_a.json()
                assert r_a.headers.get("x-hb-flow-id", "").startswith("flow_")
                obs_a = store.get_observation(r_a.headers["x-hb-flow-id"])
                assert obs_a is not None and obs_a["actor_profile"] == "user_a"

                r_b = client.get(f"{base_url}/api/v1/me", headers={"X-HB-Actor": "user_b"})
                assert r_b.status_code == 200 and r_b.json()["who"] == "bob", r_b.json()

                r_unauth = client.get(
                    f"{base_url}/api/v1/me",
                    headers={"X-HB-Actor": "unauth", "Cookie": "session=bob_secret"},
                )
                assert r_unauth.status_code == 200 and r_unauth.json()["who"] == "unauth", r_unauth.json()
        finally:
            loop.call_soon_threadsafe(holder["stop_evt"].set)
            th.join(timeout=5.0)
    finally:
        store.close()
        srv.shutdown()
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_p0_2_killed_proxy_hard_fails_run_logs_error_and_zero_eof_received_spam(
    tmp_path: Path, caplog: Any
) -> None:
    """P0.2 verification:
    1) HTTPS MITM connections through WebScopeProxy emit ZERO `eof_received` SSL warnings.
    2) Killing WebScopeProxy mid-run causes Orchestrator to hard-fail active runs, halt target,
       emit `web_proxy_dead` event + ERROR log line, and refuse direct-egress sandbox launches.
    3) On clean orchestrator restart (`--resume` with no live runs), Orchestrator restores a live proxy.
    """
    import logging
    import pytest
    from hackbot.runtime.orchestrator import Orchestrator
    from tests.web.test_live_prod_wiring import _FakeIpc

    # Part 1: Real HTTPS MITM connections emit ZERO asyncio `eof_received` warnings!
    up = _start_upstream_servers(tmp_path)
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    asyncio_records: list[str] = []

    class _CapHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            asyncio_records.append(record.getMessage())

    cap_handler = _CapHandler()
    asyncio_log = logging.getLogger("asyncio")
    asyncio_log.addHandler(cap_handler)
    try:
        tid_tls = hq.add_web_target(store, cfg, handle="tls-eof-lab", urls=[up["https_url"]])["target"]
        proxy = WebScopeProxy(
            store,
            cfg,
            tid_tls,
            port=0,
            allow_local_fixture_scope=True,
            upstream_transport=UpstreamTransportConfig(upstream_verify_tls=False),
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            tls_ctx = ssl.create_default_context(cafile=str(proxy.ca_bundle))
            for i in range(5):
                with httpx.Client(proxy=proxy.url, verify=tls_ctx, timeout=5.0) as client:
                    r = client.get(f"{up['https_url']}/api/eof-check/{i}")
                    assert r.status_code == 200
        finally:
            _stop_proxy_thread(loop, th, holder)
        eof_spam = [m for m in asyncio_records if "eof_received" in m]
        assert eof_spam == [], f"Unexpected asyncio eof_received warnings: {eof_spam}"

        # Part 2: Orchestrator starts live proxy -> proxy dies mid-run -> hard-fail + ERROR log + refuse direct egress!
        cfg.web_proxy_enabled = True
        cfg.allow_local_fixture_scope = True
        tid = hq.add_web_target(store, cfg, handle="proxy-death-lab", urls=[up["http_url"]])["target"]
        ipc = _FakeIpc()
        interrupted: list[str] = []
        orig_cmd = ipc.command

        async def _rec_cmd(cid: str, cmd: dict[str, Any]) -> dict[str, Any]:
            if cmd.get("kind") == "interrupt":
                interrupted.append(cid)
            return await orig_cmd(cid, cmd)

        ipc.command = _rec_cmd  # type: ignore[method-assign]
        orch = Orchestrator(store, ipc, config=cfg, target_ids=[tid], notifier=lambda *a: None)

        async def _exercise_proxy_death() -> None:
            await orch.tick()
            assert tid in orch._web_proxies and orch._web_proxies[tid].is_alive()
            live_run = next((r for r in store.list_runs(target_id=tid, status="running")), None)
            assert live_run is not None and live_run["chat_id"]

            # Kill the proxy server mid-run (leaving stale entry in orch._web_proxies)
            dead_proxy = orch._web_proxies[tid]
            assert dead_proxy._server is not None
            dead_proxy._server.close()
            await dead_proxy._server.wait_closed()
            assert not dead_proxy.is_alive()

            with caplog.at_level(logging.ERROR, logger="hackbot.orchestrator"):
                await orch.tick()

            # Active run was hard-failed & interrupted; target halted; web_proxy_dead logged!
            after_run = store.get_run(str(live_run["run_id"]))
            assert after_run["status"] == "errored" and after_run["ended_at"] is not None
            assert str(live_run["chat_id"]) in interrupted
            assert store.get_target(tid)["status"] == "paused"
            assert "web_proxy_dead" in orch.paused_why[tid]
            assert any("web_proxy_dead" in rec.getMessage() for rec in caplog.records), (
                f"Expected ERROR log with web_proxy_dead, got {[r.getMessage() for r in caplog.records]}"
            )
            events = [json.loads(ln) for ln in cfg.events_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            assert any(e.get("kind") == "web_proxy_dead" and e.get("target_id") == tid for e in events)

            # WebSurfaceDriver.role_sandbox refuses direct egress when proxy is dead/missing!
            drv = driver_for("web")
            with pytest.raises(RuntimeError, match="web_proxy_dead"):
                drv.role_sandbox(cfg, store, tid, "web_deep")

            # Part 3: Clean restart/resume (status='scouting', 0 running runs, empty _web_proxies) restores fresh proxy!
            store.set_target_status(tid, "scouting")
            orch2 = Orchestrator(store, ipc, config=cfg, target_ids=[tid], notifier=lambda *a: None)
            await orch2._check_runtime_health()
            try:
                assert tid in orch2._web_proxies and orch2._web_proxies[tid].is_alive()
                sb = drv.role_sandbox(cfg, store, tid, "web_deep")
                assert sb["proxyUrl"] == orch2._web_proxies[tid].url
            finally:
                for p in list(orch2._web_proxies.values()):
                    await p.stop()

        asyncio.run(_exercise_proxy_death())

        # Part 4: Live `hb daemon` subprocess writes real timestamped diagnostics to daemon.log (never 0 bytes)
        import shutil
        import sys
        import tempfile
        import time

        dlog_path = tmp_path / "daemon.log"
        dsock_dir = Path(tempfile.mkdtemp(prefix="hb-p02-", dir="/tmp"))
        dsock = dsock_dir / "hb.sock"
        denv = {
            **os.environ,
            "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src"),
            "PYTHONUNBUFFERED": "1",
            "HACKBOT_DATA_DIR": str(cfg.data_dir),
            "HACKBOT_VAR_DIR": str(cfg.var_dir),
            "HACKBOT_WORK_DIR": str(cfg.work_dir),
        }
        try:
            with open(dlog_path, "w", encoding="utf-8") as dlog_f:
                dproc = subprocess.Popen(
                    [sys.executable, "-m", "hackbot.cli", "--socket", str(dsock), "daemon"],
                    env=denv,
                    stdout=dlog_f,
                    stderr=subprocess.STDOUT,
                )
                try:
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline and not dsock.exists():
                        time.sleep(0.1)
                    assert dsock.exists(), f"daemon socket did not appear; log={dlog_path.read_text(errors='replace')!r}"
                finally:
                    dproc.terminate()
                    dproc.wait(timeout=5)
            dlog_text = dlog_path.read_text(encoding="utf-8", errors="replace")
            assert len(dlog_text) > 0 and "gateway daemon listening on" in dlog_text, f"daemon.log empty/missing startup line: {dlog_text!r}"
        finally:
            shutil.rmtree(dsock_dir, ignore_errors=True)
    finally:
        asyncio_log.removeHandler(cap_handler)
        store.close()
        up["http_srv"].shutdown()
        up["https_srv"].shutdown()
        up["oos_srv"].shutdown()
        up["up_ca"].cleanup()


def test_proxy_decodes_zstd_gzip_and_strips_unsupported_accept_encoding(tmp_path: Path) -> None:
    """Real loopback wire test: WebScopeProxy MUST decode zstd + gzip responses transparently,
    drop unsupported `br` from outgoing Accept-Encoding, and normalize persisted flow headers
    so clients and `hb obs get` never see undecoded binary or stale `Content-Encoding`."""
    from compression import zstd as stdlib_zstd
    import gzip

    seen_accept_encodings: list[str] = []

    class CompressedHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            ae = self.headers.get("Accept-Encoding") or ""
            seen_accept_encodings.append(ae)
            if self.path == "/zstd":
                raw = stdlib_zstd.compress(b'{"endpoint":"zstd","ok":true,"secret_field":"visible"}')
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "zstd")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path == "/gzip":
                raw = gzip.compress(b'{"endpoint":"gzip","ok":true}')
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), CompressedHandler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(store, cfg, handle="comp-lab", urls=[base_url])["target"]
        proxy = WebScopeProxy(store, cfg, tid, port=0, allow_local_fixture_scope=True)
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            with httpx.Client(proxy=proxy.url, timeout=5.0) as client:
                r_z = client.get(f"{base_url}/zstd", headers={"Accept-Encoding": "gzip, deflate, br, zstd"})
                assert r_z.status_code == 200
                assert r_z.json() == {"endpoint": "zstd", "ok": True, "secret_field": "visible"}
                assert "content-encoding" not in {k.lower() for k in r_z.headers}
                fid_z = r_z.headers["X-HB-Flow-Id"]

                r_g = client.get(f"{base_url}/gzip", headers={"Accept-Encoding": "gzip, deflate, br, zstd"})
                assert r_g.status_code == 200
                assert r_g.json() == {"endpoint": "gzip", "ok": True}
                fid_g = r_g.headers["X-HB-Flow-Id"]

            # Outgoing Accept-Encoding must never advertise unsupported brotli when brotli is absent
            assert all("br" not in ae.lower().split(", ") for ae in seen_accept_encodings)
            assert all("zstd" in ae.lower() for ae in seen_accept_encodings)

            # Persisted flows carry decoded UTF-8 JSON and normalized headers (no stale content-encoding!)
            for fid, expected_ep, expected_ce in ((fid_z, "zstd", "zstd"), (fid_g, "gzip", "gzip")):
                obs = store.get_observation(fid)
                assert obs is not None
                with gzip.open(str(obs["flow_file_ref"]), "rt", encoding="utf-8") as gz:
                    flow = json.loads(gz.read())
                assert json.loads(flow["response_body"])["endpoint"] == expected_ep
                rh_low = {k.lower(): v for k, v in flow["response_headers"].items()}
                assert "content-encoding" not in rh_low
                assert rh_low.get("x-hb-upstream-content-encoding") == expected_ce
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()
        srv.shutdown()


def test_path_scoped_https_connect_precheck_and_post_mitm_enforcement(tmp_path: Path) -> None:
    """Path-scoped HTTPS targets pass CONNECT host pre-check and enforce exact paths post-MITM,
    while whole-host exclusions and blocklisted hosts reject CONNECT with HTTP 403 before TLS MITM."""
    import socket as _socket

    up = _start_upstream_servers(tmp_path)
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        https_base = up["https_url"]
        tid = hq.add_web_target(
            store,
            cfg,
            handle="path-scoped-https",
            platform="yeswehack",
            urls=[f"{https_base}/api/v1"],
            excludes=[f"{https_base}/api/v1/admin"],
            headers={"X-YesWeHack": "path-scoped"},
        )["target"]

        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            upstream_transport=UpstreamTransportConfig(upstream_verify_tls=False),
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            tls_ctx = ssl.create_default_context(cafile=str(proxy.ca_bundle))
            with httpx.Client(proxy=proxy.url, verify=tls_ctx, timeout=10.0) as client:
                # 1. In-scope path passes CONNECT + TLS MITM and hits upstream with X-HB-Flow-Id
                r_ok = client.get(f"{https_base}/api/v1/users")
                assert r_ok.status_code == 200
                assert r_ok.headers.get("x-hb-flow-id", "").startswith("flow_")
                assert r_ok.json()["path"] == "/api/v1/users"

                # 2. Root path, sibling path, excluded subpath, and self-lockout path return 403 without hitting upstream
                hits_before = len(up["in_hits"])
                for blocked_path in ("/", "/other", "/api/v1/admin", "/logout"):
                    r_blk = client.get(f"{https_base}{blocked_path}")
                    assert r_blk.status_code == 403, f"expected 403 for {blocked_path}, got {r_blk.status_code}"
                    assert "scope_denied" in r_blk.text
                assert len(up["in_hits"]) == hits_before

            # 3. Raw CONNECT to third-party blocklisted host is rejected with 403 before TLS MITM
            with _socket.create_connection(("127.0.0.1", proxy.port), timeout=5.0) as s:
                s.sendall(b"CONNECT accounts.google.com:443 HTTP/1.1\r\nHost: accounts.google.com:443\r\n\r\n")
                resp_raw = s.recv(4096).decode("iso-8859-1", errors="replace")
            assert resp_raw.startswith("HTTP/1.1 403 Forbidden")
            assert "hardcoded CDN/cloud/SSO blocklist hit" in resp_raw
        finally:
            _stop_proxy_thread(loop, th, holder)

        # 4. Whole-host exclusion rejects CONNECT with HTTP 403 before TLS MITM
        added_ex = hq.add_web_target(
            store,
            cfg,
            handle="whole-host-exclude",
            platform="yeswehack",
            urls=["https://example.com/api/v1"],
            excludes=["example.com"],
        )
        tid_ex = added_ex["target"]
        store.conn.execute("UPDATE programs SET anti_ai_status='allowed' WHERE program_id=?", (added_ex["program"],))
        store.conn.commit()
        proxy_ex = WebScopeProxy(store, cfg, tid_ex, port=0, allow_local_fixture_scope=False)
        loop2, th2, holder2 = _run_proxy_in_thread(proxy_ex)
        try:
            with _socket.create_connection(("127.0.0.1", proxy_ex.port), timeout=5.0) as s:
                s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                resp_raw = s.recv(4096).decode("iso-8859-1", errors="replace")
            assert resp_raw.startswith("HTTP/1.1 403 Forbidden")
            assert "explicit program exclusion matched" in resp_raw
        finally:
            _stop_proxy_thread(loop2, th2, holder2)
    finally:
        store.close()
        up["http_srv"].shutdown()
        up["https_srv"].shutdown()
        up["oos_srv"].shutdown()
        up["up_ca"].cleanup()


def test_unshared_netns_af_unix_proxy_bridge_blocks_direct_egress_and_proxies_native_clients(tmp_path: Path) -> None:
    """Real Linux unshared network namespace (`unshare -Urn`) running the loopback TCP-to-UNIX bridge:
    1. Direct TCP to host loopback, metadata IP `169.254.169.254`, external IP, and UDP DNS fail in the kernel
       with `ECONNREFUSED` or `ENETUNREACH` when `HTTP_PROXY` is unset.
    2. Native `curl` (HTTP & HTTPS MITM without `-k`) and `python3` (`httpx`) succeed through the in-sandbox
       loopback bridge to `WebScopeProxy.socket_path` and persist `X-HB-Flow-Id` in SQLite `observations`.
    """
    import shutil
    import sys
    import pytest
    from hackbot.gateway.proxy_bridge import BRIDGE_INLINE_SCRIPT

    unshare_bin = shutil.which("unshare")
    if not unshare_bin:
        pytest.skip("unshare binary unavailable")
    probe = subprocess.run([unshare_bin, "-Urn", "true"], capture_output=True, text=True, timeout=5, check=False)
    if probe.returncode != 0:
        pytest.skip(f"unprivileged user+net namespace unavailable: {probe.stderr.strip()}")

    up = _start_upstream_servers(tmp_path)
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="netns-bridge-lab",
            platform="yeswehack",
            urls=[up["http_url"], f"{up['https_url']}/api/v1"],
            excludes=[f"{up['https_url']}/api/v1/admin"],
            headers={"X-YesWeHack": "netns-bridge"},
        )["target"]

        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            upstream_transport=UpstreamTransportConfig(upstream_verify_tls=False),
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            http_port = int(up["http_url"].rsplit(":", 1)[1])
            inner_script = (
                "import errno, json, os, socket, ssl, subprocess, sys, httpx\n"
                f"http_port = {http_port}\n"
                f"http_url = {up['http_url']!r}\n"
                f"https_url = {up['https_url']!r}\n"
                f"ca_file = {str(proxy.ca_bundle)!r}\n"
                "# 1. Direct TCP to host loopback port fails with ECONNREFUSED\n"
                "try:\n"
                "    socket.create_connection(('127.0.0.1', http_port), timeout=2)\n"
                "    raise AssertionError('host loopback unexpectedly reachable')\n"
                "except OSError as e:\n"
                "    assert e.errno in (errno.ECONNREFUSED, errno.ENETUNREACH), e\n"
                "# 2. Direct TCP to metadata IP and external IP fails with ENETUNREACH\n"
                "for ip, p in (('169.254.169.254', 80), ('1.1.1.1', 443)):\n"
                "    try:\n"
                "        socket.create_connection((ip, p), timeout=2)\n"
                "        raise AssertionError(f'{ip}:{p} unexpectedly reachable')\n"
                "    except OSError as e:\n"
                "        assert e.errno in (errno.ENETUNREACH, errno.ECONNREFUSED), e\n"
                "# 3. Direct UDP DNS fails with ENETUNREACH\n"
                "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                "try:\n"
                "    u.sendto(b'dns', ('8.8.8.8', 53))\n"
                "    raise AssertionError('UDP 8.8.8.8 unexpectedly succeeded')\n"
                "except OSError as e:\n"
                "    assert e.errno in (errno.ENETUNREACH, errno.ECONNREFUSED), e\n"
                "finally:\n"
                "    u.close()\n"
                "# 4. Native curl HTTP & HTTPS MITM succeed via exported HTTP_PROXY/HTTPS_PROXY/HB_PROXY_URL\n"
                "assert os.environ['HTTP_PROXY'].startswith('http://127.0.0.1:')\n"
                "assert os.environ['HTTPS_PROXY'] == os.environ['HTTP_PROXY']\n"
                "assert os.environ['HB_PROXY_URL'] == os.environ['HTTP_PROXY']\n"
                "curl_env = {**os.environ, 'NO_PROXY': '', 'no_proxy': '', 'CURL_CA_BUNDLE': ca_file, 'SSL_CERT_FILE': ca_file}\n"
                "c_http = subprocess.run(['curl', '-sS', '-i', f'{http_url}/via-netns-curl'], env=curl_env, capture_output=True, text=True, timeout=10)\n"
                "assert c_http.returncode == 0, c_http.stderr\n"
                "assert 'x-hb-flow-id:' in c_http.stdout.lower()\n"
                "c_https = subprocess.run(['curl', '-sS', '-i', f'{https_url}/api/v1/from-netns-curl'], env=curl_env, capture_output=True, text=True, timeout=10)\n"
                "assert c_https.returncode == 0, c_https.stderr\n"
                "assert 'x-hb-flow-id:' in c_https.stdout.lower()\n"
                "assert 'netns-bridge' in c_https.stdout\n"
                "# 5. Native python3 httpx over HTTPS MITM allows in-scope path and blocks out-of-scope path\n"
                "tls_ctx = ssl.create_default_context(cafile=ca_file)\n"
                "with httpx.Client(proxy=os.environ['HB_PROXY_URL'], verify=tls_ctx, timeout=10.0) as client:\n"
                "    r1 = client.get(f'{https_url}/api/v1/from-netns-httpx')\n"
                "    assert r1.status_code == 200\n"
                "    fid = r1.headers.get('x-hb-flow-id', '')\n"
                "    assert fid.startswith('flow_')\n"
                "    r2 = client.get(f'{https_url}/api/v1/admin')\n"
                "    assert r2.status_code == 403\n"
                "print(json.dumps({'ok': True, 'flow_id': fid}))\n"
            )
            proc = subprocess.run(
                [
                    unshare_bin,
                    "-Urn",
                    sys.executable,
                    "-c",
                    BRIDGE_INLINE_SCRIPT,
                    str(proxy.socket_path),
                    "--",
                    sys.executable,
                    "-c",
                    inner_script,
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
            res = json.loads(proc.stdout.strip().splitlines()[-1])
            assert res["ok"] is True
            obs = store.get_observation(res["flow_id"])
            assert obs is not None and obs["target_id"] == tid
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()
        up["http_srv"].shutdown()
        up["https_srv"].shutdown()
        up["oos_srv"].shutdown()
        if "up_ca" in up:
            up["up_ca"].cleanup()


def test_proxy_waf_freeze_persists_to_sqlite_inserts_fact_notifies_discord_and_blocks_gateway(tmp_path: Path) -> None:
    from hackbot.gateway.server import GatewayHandler

    up = _start_upstream_servers(tmp_path)
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    alerts: list[tuple[str, dict[str, Any]]] = []
    try:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="waf-share-lab",
            platform="yeswehack",
            urls=[up["http_url"]],
        )["target"]
        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            notifier=lambda title, data: alerts.append((title, data)),
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            with httpx.Client(proxy=proxy.url, timeout=5.0) as client:
                r1 = client.get(f"{up['http_url']}/waf-block")
                assert r1.status_code == 403
                # Subsequent request is short-circuited with 429 by the proxy guard
                r2 = client.get(f"{up['http_url']}/api/ping")
                assert r2.status_code == 429

            # Shared SQLite waf_freezes table, waf fact, and Discord alert are all recorded
            active = store.list_active_waf_freezes()
            assert "127.0.0.1" in active and active["127.0.0.1"] > 0
            prog_id = str(store.get_target(tid)["program_id"])
            waf_facts = [f for f in store.search_facts("*", program_id=prog_id, limit=50) if f["fact_kind"] == "waf"]
            assert len(waf_facts) == 1 and "127.0.0.1" in str(waf_facts[0]["summary"])
            assert len(alerts) == 1
            assert alerts[0][0] == "Hackbot WAF Cooldown Triggered"
            assert alerts[0][1]["host"] == "127.0.0.1" and alerts[0][1]["source"] == "proxy"

            # Separate GatewayHandler reading the same SQLite store immediately enforces the proxy's freeze
            gw = GatewayHandler(store, config=cfg, notifier=lambda *a: None)
            assert "127.0.0.1" in gw.guard.frozen_hosts()
            ok, reason, wait_s = gw.guard.check_and_consume("127.0.0.1", 0.8)
            assert ok is False and reason == "waf_frozen" and wait_s > 0
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()
        up["http_srv"].shutdown()
        up["https_srv"].shutdown()
        up["oos_srv"].shutdown()
        if "up_ca" in up:
            up["up_ca"].cleanup()


def test_websocket_ws_and_wss_relay_actor_injection_frames_and_signals(tmp_path: Path) -> None:
    """Real loopback `ws://` and `wss://` WebSocket clients through `WebScopeProxy`:
    1) Enforces safe-harbor headers, `X-HB-Actor` session injection (and strips `X-HB-Actor`), and preserves `Origin`.
    2) Returns `101 Switching Protocols` with `X-HB-Flow-Id`.
    3) Relays text and binary RFC 6455 frames bidirectionally and persists them into `flows/<flow_id>.json.gz` + SQLite `observations`.
    4) Emits passive `CSWSH_ORIGIN_ACCEPTED`, `CANARY_LEAK`, and `auto_ids` with zero extra traffic.
    """
    import base64
    import gzip
    import time
    import websockets
    from hackbot.core.models import ActorObject
    from hackbot.core.util import new_ulid, utc_now_iso

    seen_handshakes: list[dict[str, Any]] = []
    ws_ready = threading.Event()
    ws_holder: dict[str, Any] = {}
    ws_loop = asyncio.new_event_loop()
    up_ca = ProxyCA(tmp_path / "ws-upstream-ca")

    async def _ws_handler(websocket: Any) -> None:
        hdrs = {k.lower(): v for k, v in websocket.request.headers.items()}
        seen_handshakes.append({"path": websocket.request.path, "headers": hdrs})
        async for msg in websocket:
            if isinstance(msg, str):
                await websocket.send(json.dumps({"echo": msg, "orderId": "ord_ws_77", "leak": "CANARY_SECRET_WS_999"}))
            else:
                await websocket.send(b"BIN:" + msg)

    def _run_ws_servers() -> None:
        asyncio.set_event_loop(ws_loop)

        async def _main() -> None:
            ws_srv = await websockets.serve(_ws_handler, "127.0.0.1", 0)
            wss_ctx = up_ca.ssl_context_for_host("127.0.0.1")
            wss_srv = await websockets.serve(_ws_handler, "127.0.0.1", 0, ssl=wss_ctx)
            ws_holder["ws_port"] = ws_srv.sockets[0].getsockname()[1]
            ws_holder["wss_port"] = wss_srv.sockets[0].getsockname()[1]
            ws_holder["stop"] = asyncio.Event()
            ws_ready.set()
            await ws_holder["stop"].wait()
            ws_srv.close()
            wss_srv.close()
            await ws_srv.wait_closed()
            await wss_srv.wait_closed()

        ws_loop.run_until_complete(_main())
        ws_loop.close()

    ws_th = threading.Thread(target=_run_ws_servers, daemon=True)
    ws_th.start()
    assert ws_ready.wait(timeout=5.0)

    ws_url = f"ws://127.0.0.1:{ws_holder['ws_port']}/ws/chat"
    wss_url = f"wss://127.0.0.1:{ws_holder['wss_port']}/ws/secure"
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="ws-lab",
            platform="yeswehack",
            urls=[f"http://127.0.0.1:{ws_holder['ws_port']}", f"https://127.0.0.1:{ws_holder['wss_port']}"],
            headers={"X-YesWeHack": "researcher-ws"},
        )["target"]
        store.save_session(tid, "user_b", cookies={"sid": "ws_user_b_secret"}, headers={"X-Role": "user_b"})
        store.insert_actor_object(
            ActorObject(
                obj_id=new_ulid("obj_"),
                target_id=tid,
                actor="user_a",
                entity_type="order",
                field_name="orderId",
                value="ord_ws_77",
                parent_org_id=None,
                read_verify_flow_id=None,
                canary_token="CANARY_SECRET_WS_999",
                created_at=utc_now_iso(),
            )
        )

        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            upstream_transport=UpstreamTransportConfig(upstream_verify_tls=False),
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            tls_ctx = ssl.create_default_context(cafile=str(proxy.ca_bundle))

            async def _exercise(target_ws: str, *, use_ssl: bool) -> str:
                kw: dict[str, Any] = {
                    "proxy": proxy.url,
                    "origin": "https://evil.example",
                    "additional_headers": {"X-HB-Actor": "user_b"},
                }
                if use_ssl:
                    kw["ssl"] = tls_ctx
                async with websockets.connect(target_ws, **kw) as client:
                    assert client.response.status_code == 101
                    flow_id = client.response.headers.get("X-HB-Flow-Id", "")
                    assert flow_id.startswith("flow_")
                    await client.send("hello-ws")
                    txt_reply = await client.recv()
                    assert isinstance(txt_reply, str) and "CANARY_SECRET_WS_999" in txt_reply
                    await client.send(b"\x00\x01\x02bin-payload")
                    bin_reply = await client.recv()
                    assert bin_reply == b"BIN:\x00\x01\x02bin-payload"
                return flow_id

            fid_ws = asyncio.run(_exercise(ws_url, use_ssl=False))
            fid_wss = asyncio.run(_exercise(wss_url, use_ssl=True))

            # Wait briefly for proxy's post-close flow persistence
            for fid in (fid_ws, fid_wss):
                deadline = time.monotonic() + 3.0
                while store.get_observation(fid) is None and time.monotonic() < deadline:
                    time.sleep(0.05)

            assert len(seen_handshakes) == 2
            for hs in seen_handshakes:
                assert hs["headers"].get("x-yeswehack") == "researcher-ws"
                assert "sid=ws_user_b_secret" in str(hs["headers"].get("cookie") or "")
                assert hs["headers"].get("origin") == "https://evil.example"
                assert "x-hb-actor" not in hs["headers"]

            for fid, expected_scheme in ((fid_ws, "ws://"), (fid_wss, "wss://")):
                obs = store.get_observation(fid)
                assert obs is not None
                assert obs["status"] == 101
                assert obs["actor_profile"] == "user_b"
                ent = json.loads(str(obs["entities_json"]))
                sigs = ent.get("signals") or []
                assert "CSWSH_ORIGIN_ACCEPTED" in sigs
                assert "CANARY_LEAK:user_a:CANARY_SECRET_WS_999" in sigs
                assert any(a.get("value") == "ord_ws_77" for a in (ent.get("auto_ids") or []))

                with gzip.open(str(obs["flow_file_ref"]), "rt", encoding="utf-8") as gz:
                    flow = json.loads(gz.read())
                assert flow["url"].startswith(expected_scheme)
                ws_frames = flow.get("ws_frames") or []
                assert any(f.get("direction") == "c2s" and f.get("opcode") == "text" and f.get("data") == "hello-ws" for f in ws_frames)
                assert any(
                    f.get("direction") == "s2c"
                    and f.get("opcode") == "binary"
                    and base64.b64decode(f.get("data_b64", "")) == b"BIN:\x00\x01\x02bin-payload"
                    for f in ws_frames
                )
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()
        ws_loop.call_soon_threadsafe(ws_holder["stop"].set)
        ws_th.join(timeout=5.0)
        up_ca.cleanup()


def test_websocket_out_of_scope_and_rfc1918_blocked_fail_closed(tmp_path: Path) -> None:
    """Out-of-scope and RFC1918 WebSocket upgrade requests MUST receive HTTP 403 without contacting upstream."""
    import socket as std_socket

    up = _start_upstream_servers(tmp_path)
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        # 1. Out-of-scope WS upgrade (direct HTTP GET + Upgrade: websocket and CONNECT)
        tid = hq.add_web_target(
            store,
            cfg,
            handle="ws-scope-lab",
            urls=[up["http_url"]],
            excludes=["localhost"],
        )["target"]
        proxy = WebScopeProxy(store, cfg, tid, port=0, allow_local_fixture_scope=True)
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            # Direct HTTP proxy Upgrade: websocket to out-of-scope host -> 403
            with std_socket.create_connection(("127.0.0.1", proxy.port), timeout=5.0) as s:
                req = (
                    f"GET {up['oos_url']}/ws HTTP/1.1\r\n"
                    f"Host: localhost\r\n"
                    f"Connection: Upgrade\r\n"
                    f"Upgrade: websocket\r\n"
                    f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    f"Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
                s.sendall(req)
                resp_raw = s.recv(4096).decode("iso-8859-1", errors="replace")
            assert resp_raw.startswith("HTTP/1.1 403 ")
            assert "scope_denied" in resp_raw
            assert len(up["oos_hits"]) == 0
        finally:
            _stop_proxy_thread(loop, th, holder)

        # 2. RFC1918 WebSocket upgrade with allow_local_fixture_scope=False -> 403
        tid_prod = hq.add_web_target(store, cfg, handle="ws-ssrf-lab", urls=["https://app.example.com"])["target"]
        proxy_prod = WebScopeProxy(store, cfg, tid_prod, port=0, allow_local_fixture_scope=False)
        loop2, th2, holder2 = _run_proxy_in_thread(proxy_prod)
        try:
            with std_socket.create_connection(("127.0.0.1", proxy_prod.port), timeout=5.0) as s:
                req = (
                    "GET http://10.0.0.5:8080/ws HTTP/1.1\r\n"
                    "Host: 10.0.0.5:8080\r\n"
                    "Connection: Upgrade\r\n"
                    "Upgrade: websocket\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
                s.sendall(req)
                resp_raw = s.recv(4096).decode("iso-8859-1", errors="replace")
            assert resp_raw.startswith("HTTP/1.1 403 ")
        finally:
            _stop_proxy_thread(loop2, th2, holder2)
    finally:
        store.close()
        up["http_srv"].shutdown()
        up["https_srv"].shutdown()
        up["oos_srv"].shutdown()
        up["up_ca"].cleanup()


def test_sse_streaming_curl_and_httpx_incremental_delivery_persistence_and_idle_timeout(tmp_path: Path) -> None:
    """Real loopback `text/event-stream` SSE tests with `httpx` and `curl -N`:
    1) Delivers Event 1 BEFORE the server emits Event 2 or closes the stream (zero response buffering).
    2) Stamps `X-HB-Flow-Id` and `Transfer-Encoding: chunked` immediately on headers.
    3) Persists closed stream transcript into `flows/<flow_id>.json.gz` with `CANARY_LEAK` and `auto_ids`.
    4) Enforces configurable `stream_idle_timeout_s` on stalled streams and persists partial transcript.
    """
    import gzip
    import time
    from hackbot.core.models import ActorObject
    from hackbot.core.util import new_ulid, utc_now_iso

    release_second_event = threading.Event()

    class SseHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/sse":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                ev1 = b'event: msg\ndata: {"orderId": "ev_101", "text": "first"}\n\n'
                self.wfile.write(ev1)
                self.wfile.flush()
                release_second_event.wait(timeout=3.0)
                ev2 = b'event: msg\ndata: {"orderId": "ev_202", "secret": "CANARY_SSE_ALPHA"}\n\n'
                self.wfile.write(ev2)
                self.wfile.flush()
                return
            if self.path == "/sse-hang":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b'data: {"orderId": "ev_hang_1"}\n\n')
                self.wfile.flush()
                time.sleep(3.0)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    sse_srv = ThreadingHTTPServer(("127.0.0.1", 0), SseHandler)
    sse_url = f"http://127.0.0.1:{sse_srv.server_address[1]}"
    threading.Thread(target=sse_srv.serve_forever, daemon=True).start()

    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(store, cfg, handle="sse-lab", urls=[sse_url])["target"]
        store.save_session(tid, "user_b", cookies={"sid": "sse_user_b"})
        store.insert_actor_object(
            ActorObject(
                obj_id=new_ulid("obj_"),
                target_id=tid,
                actor="user_a",
                entity_type="event",
                field_name="eventId",
                value="ev_202",
                parent_org_id=None,
                read_verify_flow_id=None,
                canary_token="CANARY_SSE_ALPHA",
                created_at=utc_now_iso(),
            )
        )

        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            stream_idle_timeout_s=0.45,
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            # 1. `httpx.stream` receives Event 1 BEFORE `release_second_event` is set!
            with httpx.Client(proxy=proxy.url, timeout=5.0) as client:
                with client.stream("GET", f"{sse_url}/sse", headers={"X-HB-Actor": "user_b"}) as resp:
                    assert resp.status_code == 200
                    fid_httpx = resp.headers.get("x-hb-flow-id", "")
                    assert fid_httpx.startswith("flow_")
                    assert "chunked" in resp.headers.get("transfer-encoding", "").lower()
                    lines_iter = resp.iter_lines()
                    got_first = False
                    collected: list[str] = []
                    for ln in lines_iter:
                        collected.append(ln)
                        if "ev_101" in ln and not got_first:
                            got_first = True
                            # Event 1 arrived while Event 2 is still blocked on the server!
                            assert not release_second_event.is_set()
                            release_second_event.set()
                    assert got_first
                    assert any("CANARY_SSE_ALPHA" in ln for ln in collected)

            deadline = time.monotonic() + 3.0
            while store.get_observation(fid_httpx) is None and time.monotonic() < deadline:
                time.sleep(0.05)
            obs = store.get_observation(fid_httpx)
            assert obs is not None and obs["actor_profile"] == "user_b"
            assert "text/event-stream" in str(obs["content_type"]).lower()
            ent = json.loads(str(obs["entities_json"]))
            assert "CANARY_LEAK:user_a:CANARY_SSE_ALPHA" in (ent.get("signals") or [])
            auto_vals = {a.get("value") for a in (ent.get("auto_ids") or [])}
            assert {"ev_101", "ev_202"}.issubset(auto_vals)
            with gzip.open(str(obs["flow_file_ref"]), "rt", encoding="utf-8") as gz:
                flow = json.loads(gz.read())
            assert "ev_101" in flow["response_body"] and "CANARY_SSE_ALPHA" in flow["response_body"]

            # 2. Native `curl -N` receives SSE events and X-HB-Flow-Id through proxy
            env = {**os.environ, **proxy.env()}
            proc = subprocess.run(
                ["curl", "-N", "-sS", "-i", "-H", "Accept: text/event-stream", f"{sse_url}/sse"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            hdr_part, _, body_part = proc.stdout.replace("\r\n", "\n").partition("\n\n")
            fid_curl = next(
                (ln.split(":", 1)[1].strip() for ln in hdr_part.splitlines() if ln.lower().startswith("x-hb-flow-id:")),
                "",
            )
            assert fid_curl.startswith("flow_")
            assert "ev_101" in body_part and "ev_202" in body_part

            # 3. Stalled SSE stream closes cleanly on `stream_idle_timeout_s` and persists partial transcript
            t0 = time.monotonic()
            with httpx.Client(proxy=proxy.url, timeout=5.0) as client:
                r_hang = client.get(f"{sse_url}/sse-hang")
            elapsed = time.monotonic() - t0
            assert r_hang.status_code == 200
            assert elapsed < 2.0
            fid_hang = r_hang.headers.get("x-hb-flow-id", "")
            assert fid_hang.startswith("flow_")
            assert "ev_hang_1" in r_hang.text
            deadline = time.monotonic() + 3.0
            while store.get_observation(fid_hang) is None and time.monotonic() < deadline:
                time.sleep(0.05)
            assert store.get_observation(fid_hang) is not None
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()
        sse_srv.shutdown()


def test_realtime_signals_har_parsing_and_micro_skill_recommendation(tmp_path: Path) -> None:
    """Verify `compute_auto_signals` (`CSWSH_ORIGIN_ACCEPTED` + `CANARY_LEAK`), `parse_har_entries` (`_webSocketMessages`),
    `recommend_micro_skills` (`bb-web-realtime`), and `skills/bb-web-realtime/SKILL.md` budget + registration."""
    from hackbot.core.models import ActorObject, Observation
    from hackbot.core.util import compute_scope_hash, new_ulid, utc_now_iso
    from hackbot.runtime.prompts import WEB_SKILLS
    from hackbot.surfaces.web import ops as web_ops
    from hackbot.surfaces.web.browse import parse_har_entries
    from hackbot.surfaces.web.scope import ScopeChecker

    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(store, cfg, handle="rt-signals-lab", urls=["https://app.example.com"])["target"]
        store.insert_actor_object(
            ActorObject(
                obj_id=new_ulid("obj_"),
                target_id=tid,
                actor="user_a",
                entity_type="note",
                field_name="id",
                value="note_1",
                parent_org_id=None,
                read_verify_flow_id=None,
                canary_token="CANARY_RT_777",
                created_at=utc_now_iso(),
            )
        )

        # 1. Cross-origin authenticated 101 -> CSWSH_ORIGIN_ACCEPTED + CANARY_LEAK
        sigs_cswsh = web_ops.compute_auto_signals(
            store,
            target_id=tid,
            actor="user_b",
            method="GET",
            url="wss://app.example.com/ws",
            req_headers={"Origin": "https://attacker.test", "Cookie": "sid=abc"},
            status=101,
            resp_headers={"Upgrade": "websocket"},
            resp_body='{"msg":"CANARY_RT_777"}',
            body_hash="0" * 16,
        )
        assert "CSWSH_ORIGIN_ACCEPTED" in sigs_cswsh
        assert "CANARY_LEAK:user_a:CANARY_RT_777" in sigs_cswsh

        # Same-origin 101 must NOT emit CSWSH_ORIGIN_ACCEPTED
        sigs_same = web_ops.compute_auto_signals(
            store,
            target_id=tid,
            actor="user_b",
            method="GET",
            url="wss://app.example.com/ws",
            req_headers={"Origin": "https://app.example.com", "Cookie": "sid=abc"},
            status=101,
            resp_headers={"Upgrade": "websocket"},
            resp_body="",
            body_hash="0" * 16,
        )
        assert "CSWSH_ORIGIN_ACCEPTED" not in sigs_same

        # Unauthenticated cross-origin 101 must NOT emit CSWSH_ORIGIN_ACCEPTED
        sigs_unauth = web_ops.compute_auto_signals(
            store,
            target_id=tid,
            actor="unauth",
            method="GET",
            url="wss://app.example.com/ws",
            req_headers={"Origin": "https://attacker.test"},
            status=101,
            resp_headers={"Upgrade": "websocket"},
            resp_body="",
            body_hash="0" * 16,
        )
        assert "CSWSH_ORIGIN_ACCEPTED" not in sigs_unauth

        # 2. `parse_har_entries` preserves `_webSocketMessages` for in-scope entries and drops out-of-scope entries
        scope_obj = {"include": ["https://app.example.com"], "exclude": [], "blocked_paths": []}
        checker = ScopeChecker(scope_obj, compute_scope_hash(scope_obj), anti_ai_status="allowed")
        har = {
            "log": {
                "entries": [
                    {
                        "time": 120,
                        "request": {"method": "GET", "url": "wss://app.example.com/graphql", "headers": [{"name": "Upgrade", "value": "websocket"}]},
                        "response": {"status": 101, "headers": [], "content": {"mimeType": "", "text": ""}},
                        "_webSocketMessages": [
                            {"type": "send", "time": 1.0, "opcode": 1, "data": '{"type":"connection_init"}'},
                            {"type": "receive", "time": 1.1, "opcode": 1, "data": '{"type":"next","payload":{"data":"ok"}}'},
                        ],
                    },
                    {
                        "time": 10,
                        "request": {"method": "GET", "url": "wss://evil-oos.test/ws", "headers": []},
                        "response": {"status": 101, "headers": [], "content": {}},
                        "_webSocketMessages": [{"type": "receive", "time": 1.0, "opcode": 1, "data": "secret"}],
                    },
                ]
            }
        }
        parsed = parse_har_entries(har, checker)
        assert len(parsed) == 1
        assert parsed[0]["url"] == "wss://app.example.com/graphql"
        assert parsed[0]["status"] == 101
        assert len(parsed[0]["ws_messages"]) == 2
        assert "connection_init" in parsed[0]["response_body"]

        # 3. `recommend_micro_skills` omits `bb-web-realtime` without evidence, recommends on 101 or SSE
        assert all(r["skill"] != "bb-web-realtime" for r in web_ops.recommend_micro_skills(store, tid))

        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=utc_now_iso(),
                target_id=tid,
                actor_profile="user_a",
                host="app.example.com",
                method="GET",
                path_shape="/ws",
                status=101,
                content_type="application/websocket",
                body_hash="a" * 16,
                body_len=10,
                entities_json="{}",
                flow_file_ref="",
                scope_status="in_scope",
            )
        )
        assert any(r["skill"] == "bb-web-realtime" for r in web_ops.recommend_micro_skills(store, tid))

        # Fresh target with only text/event-stream observation also triggers `bb-web-realtime`
        tid_sse = hq.add_web_target(store, cfg, handle="rt-sse-rec-lab", urls=["https://sse.example.com"])["target"]
        assert all(r["skill"] != "bb-web-realtime" for r in web_ops.recommend_micro_skills(store, tid_sse))
        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=utc_now_iso(),
                target_id=tid_sse,
                actor_profile="user_a",
                host="sse.example.com",
                method="GET",
                path_shape="/events",
                status=200,
                content_type="text/event-stream; charset=utf-8",
                body_hash="b" * 16,
                body_len=24,
                entities_json="{}",
                flow_file_ref="",
                scope_status="in_scope",
            )
        )
        assert any(r["skill"] == "bb-web-realtime" for r in web_ops.recommend_micro_skills(store, tid_sse))

        # 4. `bb-web-realtime` registered in `WEB_SKILLS["web_deep"]` and <= 16 lines
        assert "bb-web-realtime" in WEB_SKILLS["web_deep"]
        skill_path = Path(__file__).resolve().parents[2] / "skills" / "bb-web-realtime" / "SKILL.md"
        assert skill_path.is_file()
        assert len(skill_path.read_text(encoding="utf-8").splitlines()) <= 16
    finally:
        store.close()


def test_proxy_state_host_owned_and_validates_url_and_ca_bundle(tmp_path: Path) -> None:
    """Proxy state, AF_UNIX socket, and CA bundle live in host-owned dirs outside hunter writableRoots,
    forged `<shared>/proxy.json` is ignored, and non-loopback URLs / outside or symlinked CA paths are rejected."""
    import stat

    import pytest

    from hackbot.surfaces.web.driver import WebSurfaceDriver
    from hackbot.surfaces.web.proxy import (
        probe_proxy_url,
        probe_proxy_url_sync,
        proxy_ca_dir,
        proxy_state_dir,
        proxy_state_path,
        validate_proxy_ca_bundle,
        validate_proxy_url,
    )

    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(store, cfg, handle="proxy-iso-lab", urls=["https://app.example.test"])["target"]
        shared_dir = Path(str(store.get_target(tid)["shared_folder"]))
        outside_canary = tmp_path / "host-secret.txt"
        outside_canary.write_text("TOP_SECRET_CANARY", encoding="utf-8")

        async def _run() -> None:
            proxy = WebScopeProxy(store, cfg, tid, host="127.0.0.1", port=0, allow_local_fixture_scope=True)
            info = await proxy.start()
            try:
                state_dir = proxy_state_dir(cfg)
                state_file = proxy_state_path(cfg, tid)
                assert state_file.is_file()
                assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
                assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
                assert stat.S_IMODE(proxy.ca_bundle.stat().st_mode) == 0o644
                assert info["ca_bundle"] == str(proxy.ca_bundle)
                assert info["proxy_socket"] == str(proxy.socket_path)
                assert not (shared_dir / "proxy.json").exists()
                assert not (shared_dir / "proxy.sock").exists()
                assert not (shared_dir / "proxy-ca-bundle.pem").exists()

                drv = WebSurfaceDriver()
                # Confirm proxy state file, AF_UNIX socket, and CA bundle are outside all hunter writableRoots
                for hunter_role in ("cartographer", "web_broad", "web_deep"):
                    hunter_sb = drv.role_sandbox(cfg, store, tid, hunter_role)
                    wroots = [Path(str(r)).resolve() for r in hunter_sb["writableRoots"]]
                    assert not any(state_file.resolve().is_relative_to(wr) for wr in wroots)
                    assert not any(proxy.socket_path.resolve().is_relative_to(wr) for wr in wroots)
                    assert not any(proxy.ca_bundle.resolve().is_relative_to(wr) for wr in wroots)

                # Overwrite <shared>/proxy.json with decoy loopback URL and outside host file path
                (shared_dir / "proxy.json").write_text(
                    json.dumps(
                        {
                            "proxy_url": "http://127.0.0.1:19999",
                            "ca_bundle": str(outside_canary),
                            "allow_local_fixture_scope": True,
                        }
                    ),
                    encoding="utf-8",
                )
                for role in ("verifier", "chainer", "web_deep"):
                    sb = drv.role_sandbox(cfg, store, tid, role)
                    assert sb["proxyUrl"] == info["proxy_url"]
                    assert sb["proxySocketPath"] == info["proxy_socket"]
                    assert sb["proxyCaFile"] == str(proxy.ca_bundle.resolve())
                    assert sb["proxyCaFile"] != str(outside_canary)

                # URL validation rejects non-loopback, non-http, invalid port, creds, paths
                assert validate_proxy_url("http://127.0.0.1:18080") == ("127.0.0.1", 18080)
                assert validate_proxy_url("http://[::1]:18080") == ("::1", 18080)
                for bad_url in (
                    "http://192.0.2.1:8080",
                    "http://169.254.169.254:80",
                    "http://localhost:18080",
                    "https://127.0.0.1:18080",
                    "http://127.0.0.1:0",
                    "http://127.0.0.1",
                    "http://user:pass@127.0.0.1:18080",
                    "http://127.0.0.1:18080/evil",
                ):
                    with pytest.raises(ValueError):
                        validate_proxy_url(bad_url)
                    ok_sync, _ = probe_proxy_url_sync(bad_url)
                    assert ok_sync is False
                    ok_async, _ = await probe_proxy_url(bad_url)
                    assert ok_async is False

                # CA bundle validation rejects outside paths, symlinks, and ca.key
                assert validate_proxy_ca_bundle(cfg, proxy.ca_bundle) == proxy.ca_bundle.resolve()
                with pytest.raises(ValueError):
                    validate_proxy_ca_bundle(cfg, outside_canary)
                with pytest.raises(ValueError):
                    validate_proxy_ca_bundle(cfg, proxy.ca.key_path)
                sym_out = proxy_ca_dir(cfg) / "sym-out.pem"
                sym_out.symlink_to(outside_canary)
                with pytest.raises(ValueError):
                    validate_proxy_ca_bundle(cfg, sym_out)
                sym_in = proxy_ca_dir(cfg) / "sym-in.pem"
                sym_in.symlink_to(proxy.ca_bundle)
                with pytest.raises(ValueError):
                    validate_proxy_ca_bundle(cfg, sym_in)

                # Tampered host state with non-loopback URL, outside/symlinked CA, or missing proxy_socket is rejected
                for bad_payload in (
                    {"proxy_url": "http://192.0.2.1:8080", "proxy_socket": info["proxy_socket"], "ca_bundle": str(proxy.ca_bundle)},
                    {"proxy_url": info["proxy_url"], "proxy_socket": info["proxy_socket"], "ca_bundle": str(outside_canary)},
                    {"proxy_url": info["proxy_url"], "proxy_socket": info["proxy_socket"], "ca_bundle": str(sym_out)},
                    {"proxy_url": info["proxy_url"], "proxy_socket": str(shared_dir / "proxy.sock"), "ca_bundle": str(proxy.ca_bundle)},
                ):
                    state_file.write_text(json.dumps(bad_payload), encoding="utf-8")
                    cfg.web_proxy_enabled = False
                    sb_soft = drv.role_sandbox(cfg, store, tid, "verifier")
                    assert "proxyUrl" not in sb_soft
                    assert "proxySocketPath" not in sb_soft
                    assert "proxyCaFile" not in sb_soft
                    cfg.web_proxy_enabled = True
                    with pytest.raises(RuntimeError, match="web_proxy_dead"):
                        drv.role_sandbox(cfg, store, tid, "verifier")
                # Missing proxy_socket must fail closed when web_proxy_enabled=True (zero fallback)
                state_file.write_text(
                    json.dumps({"proxy_url": info["proxy_url"], "ca_bundle": str(proxy.ca_bundle)}),
                    encoding="utf-8",
                )
                cfg.web_proxy_enabled = True
                with pytest.raises(RuntimeError, match="web_proxy_dead"):
                    drv.role_sandbox(cfg, store, tid, "verifier")
            finally:
                await proxy.stop()
            assert not proxy_state_path(cfg, tid).exists()
            assert not proxy.socket_path.exists()

        asyncio.run(_run())
    finally:
        store.close()


def test_proxy_blocks_dot_segment_and_encoded_scope_bypasses(tmp_path: Path) -> None:
    """Raw HTTP wire test: WebScopeProxy MUST reject dot-segment and percent-encoded
    exclusions and self-lockout paths with HTTP 403 `scope_denied` and zero upstream hits."""
    import http.client

    up = _start_upstream_servers(tmp_path)
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="proxy-canonical-lab",
            platform="yeswehack",
            urls=[up["http_url"]],
            excludes=[f"{up['http_url']}/admin"],
        )["target"]
        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            upstream_transport=UpstreamTransportConfig(upstream_verify_tls=False),
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            proxy_host, proxy_port = "127.0.0.1", proxy.port
            target_host_port = up["http_url"].removeprefix("http://")

            def _send_raw(raw_path: str) -> tuple[int, str]:
                conn = http.client.HTTPConnection(proxy_host, proxy_port, timeout=5.0)
                try:
                    conn.request("GET", f"{up['http_url']}{raw_path}", headers={"Host": target_host_port})
                    resp = conn.getresponse()
                    body = resp.read().decode("utf-8", errors="replace")
                    return resp.status, body
                finally:
                    conn.close()

            bypass_paths = [
                "/./admin",
                "/public/../admin",
                "/%2e/admin",
                "/public/%2e%2e/admin",
                "/%2e/logout",
                "/public/%2e%2e/logout",
                "/%252e/logout",
                "/public/../logout",
            ]
            for raw_path in bypass_paths:
                status, resp = _send_raw(raw_path)
                assert status == 403, f"expected 403 for {raw_path}, got {status}: {resp!r}"
                assert "scope_denied" in resp, f"expected scope_denied for {raw_path}, got {resp!r}"

            assert len(up["in_hits"]) == 0, f"upstream should receive zero requests for blocked paths: {up['in_hits']}"

            # Valid in-scope path still succeeds
            ok_status, _ = _send_raw("/public/ok")
            assert ok_status == 200
            assert len(up["in_hits"]) == 1
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()
        up["http_srv"].shutdown()
        up["https_srv"].shutdown()
        up["oos_srv"].shutdown()
        up["up_ca"].cleanup()


def test_proxy_dns_rebinding_pinned_single_lookup(tmp_path: Path, monkeypatch: Any) -> None:
    """Regression test for DNS rebinding SSRF (CWE-918): a stateful resolver returning a public IP on
    lookup 1 and 127.0.0.1 on lookup 2 MUST NOT reach the loopback canary server and MUST only
    perform one DNS lookup."""
    import socket

    canary_hits: list[str] = []

    class CanaryHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            canary_hits.append(self.path)
            body = b"HB_REBIND_CANARY"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    canary_srv = ThreadingHTTPServer(("127.0.0.1", 0), CanaryHandler)
    canary_port = canary_srv.server_address[1]
    threading.Thread(target=canary_srv.serve_forever, daemon=True).start()

    orig_getaddrinfo = socket.getaddrinfo
    lookups = 0

    def rebinding_getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        nonlocal lookups
        if str(host).lower().rstrip(".") == "rebind.allowed.example":
            lookups += 1
            ip = "93.184.216.34" if lookups == 1 else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, int(port or 80)))]
        return orig_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", rebinding_getaddrinfo)

    cfg = _make_cfg(tmp_path)
    cfg.http_timeout_seconds = 1.0
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="rebind-lab",
            urls=[f"http://rebind.allowed.example:{canary_port}"],
        )["target"]
        hq.verify_web_policy(store, cfg, tid, status="allowed")
        proxy = WebScopeProxy(store, cfg, tid, port=0, allow_local_fixture_scope=False)
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            with httpx.Client(proxy=proxy.url, trust_env=False, timeout=5.0) as client:
                resp = client.get(f"http://rebind.allowed.example:{canary_port}/canary")
            assert not canary_hits, f"DNS rebinding reached loopback canary: {canary_hits}"
            assert "HB_REBIND_CANARY" not in resp.text
            assert lookups == 1, f"Expected exactly 1 DNS lookup, got {lookups}"
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()
        canary_srv.shutdown()


def test_verify_host_public_and_proxy_reject_multicast_mapped_and_mixed_ips(tmp_path: Path) -> None:
    """_verify_host_public returns validated IPs and rejects multicast, IPv4-mapped private, and mixed answers."""
    import socket
    import pytest
    from hackbot.core.net import is_private_or_metadata_ip, verify_resolved_host_public

    def _mk_resolver(ips: list[str]) -> Any:
        def _res(host: Any, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
            out = []
            for ip in ips:
                fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
                addr = (ip, int(port or 80), 0, 0) if fam == socket.AF_INET6 else (ip, int(port or 80))
                out.append((fam, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", addr))
            return out
        return _res

    assert verify_resolved_host_public("https://ok.example/path", resolver=_mk_resolver(["93.184.216.34"])) == ["93.184.216.34"]
    for bad in (
        ["224.0.0.1"],
        ["ff02::1"],
        ["::ffff:127.0.0.1"],
        ["::ffff:10.0.0.1"],
        ["100.64.0.1"],
        ["93.184.216.34", "127.0.0.1"],
        ["93.184.216.34", "::ffff:192.168.1.1"],
    ):
        with pytest.raises(OSError, match="non-public IP"):
            verify_resolved_host_public("https://bad.example/path", resolver=_mk_resolver(bad))

    # Proxy must reject mixed public + private answer with 403 ssrf_denied before dialing
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(store, cfg, handle="mixed-ip", urls=["http://mixed.allowed.example:8080"])["target"]
        hq.verify_web_policy(store, cfg, tid, status="allowed")
        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=False,
            dns_resolver=_mk_resolver(["93.184.216.34", "127.0.0.1"]),
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            with httpx.Client(proxy=proxy.url, trust_env=False, timeout=5.0) as client:
                r = client.get("http://mixed.allowed.example:8080/secret")
            assert r.status_code == 403
            assert "ssrf_denied" in r.text
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()


def test_proxy_pinned_https_preserves_sni_cert_verify_and_host_header(tmp_path: Path) -> None:
    """Dialing a pinned IP over HTTPS MUST preserve TLS SNI, certificate verification, and Host header."""
    import socket

    seen_hosts: list[str] = []

    class SniHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            seen_hosts.append(str(self.headers.get("Host") or ""))
            payload = json.dumps({"ok": True, "host": self.headers.get("Host")}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    https_srv = ThreadingHTTPServer(("127.0.0.1", 0), SniHandler)
    https_port = https_srv.server_address[1]
    up_ca = ProxyCA(tmp_path / "sni-upstream-ca")
    # Mint upstream cert ONLY for hostname `sni.pinned.example` (not 127.0.0.1)
    https_srv.socket = up_ca.ssl_context_for_host("sni.pinned.example").wrap_socket(https_srv.socket, server_side=True)
    threading.Thread(target=https_srv.serve_forever, daemon=True).start()

    def _resolve_to_loopback(host: Any, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        if str(host).lower().rstrip(".") == "sni.pinned.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", int(port or 443)))]
        return socket.getaddrinfo(host, port, *args, **kwargs)

    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="sni-lab",
            urls=[f"https://sni.pinned.example:{https_port}"],
        )["target"]
        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            dns_resolver=_resolve_to_loopback,
            upstream_transport=UpstreamTransportConfig(upstream_ca_bundle=up_ca.cert_path),
        )
        loop, th, holder = _run_proxy_in_thread(proxy)
        try:
            tls_ctx = ssl.create_default_context(cafile=str(proxy.ca_bundle))
            with httpx.Client(proxy=proxy.url, verify=tls_ctx, trust_env=False, timeout=5.0) as client:
                r = client.get(f"https://sni.pinned.example:{https_port}/tls-sni")
            assert r.status_code == 200, r.text
            assert r.json()["host"] == f"sni.pinned.example:{https_port}"
            assert seen_hosts == [f"sni.pinned.example:{https_port}"]
        finally:
            _stop_proxy_thread(loop, th, holder)
    finally:
        store.close()
        https_srv.shutdown()
        up_ca.cleanup()


def test_stage0_pd_httpx_guards_private_cidrs_and_uses_live_proxy(monkeypatch: Any) -> None:
    """_probe_hosts_pd_httpx MUST pass private-CIDR -deny in production and -http-proxy when proxy is active."""
    from hackbot.surfaces.web import stage0

    captured_argvs: list[list[str]] = []

    def _fake_run(argv: list[str], **kwargs: Any) -> Any:
        captured_argvs.append(list(argv))
        return type("P", (), {"stdout": "", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(stage0.subprocess, "run", _fake_run)

    stage0._probe_hosts_pd_httpx(
        "/opt/hb-tools/bin/pd-httpx",
        ["https://app.example.com"],
        req_headers={"X-Test": "1"},
        rate_limit=2,
        allow_local_fixture_scope=False,
        upstream_transport=UpstreamTransportConfig(upstream_proxy="http://127.0.0.1:45678"),
    )
    assert len(captured_argvs) == 1
    argv_prod = captured_argvs[0]
    assert "-deny" in argv_prod
    deny_val = argv_prod[argv_prod.index("-deny") + 1]
    for cidr in ("127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "::1/128", "::ffff:127.0.0.0/104"):
        assert cidr in deny_val
    assert "-http-proxy" in argv_prod
    assert argv_prod[argv_prod.index("-http-proxy") + 1] == "http://127.0.0.1:45678"

    stage0._probe_hosts_pd_httpx(
        "/opt/hb-tools/bin/pd-httpx",
        ["http://127.0.0.1:8080"],
        req_headers={},
        rate_limit=15,
        allow_local_fixture_scope=True,
        upstream_transport=None,
    )
    assert len(captured_argvs) == 2
    argv_local = captured_argvs[1]
    assert "-deny" not in argv_local
    assert "-http-proxy" not in argv_local


def test_core_net_rejects_empty_dns_zone_ids_and_unparseable_ips() -> None:
    import pytest
    import socket
    from hackbot.core.net import is_private_or_metadata_ip, verify_resolved_host_public

    assert is_private_or_metadata_ip("fe80::1%eth0") is True
    assert is_private_or_metadata_ip("224.0.0.1") is True
    assert is_private_or_metadata_ip("93.184.216.34") is False
    with pytest.raises(PermissionError):
        verify_resolved_host_public("https://empty.example/", resolver=lambda *a, **kw: [])
    with pytest.raises(PermissionError):
        verify_resolved_host_public("https://zone.example/", resolver=lambda *a, **kw: [(socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("fe80::1%eth0", 443))])
    with pytest.raises(PermissionError):
        verify_resolved_host_public("https://garbage.example/", resolver=lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("not-an-ip", 443))])


def test_proxy_waf_freeze_uses_redacted_core_notify_and_records_target_lockout(tmp_path: Path, monkeypatch: Any) -> None:
    import time
    import httpx
    from hackbot.core import notify as core_notify

    cfg = _make_cfg(tmp_path)
    cfg.discord_webhook_url = "https://discord.invalid/hook"
    store = HuntStore(cfg.db_path, config=cfg)
    sent: list[dict[str, Any]] = []

    def _fake_post(url: str, *, json: dict[str, Any], timeout: float) -> Any:
        sent.append({"url": url, "json": json})
        return type("Resp", (), {"is_success": True, "status_code": 204, "text": ""})()

    monkeypatch.setattr(httpx, "post", _fake_post)
    try:
        tid = hq.add_web_target(store, cfg, handle="waf-notify-lab", urls=["https://api.example.com"])["target"]
        proxy = WebScopeProxy(store, cfg, tid, port=0, allow_local_fixture_scope=True)
        proxy.guard.trigger_waf_freeze("api.example.com", target_id=tid, status=429, source="proxy")
        proxy._record_waf_freeze("api.example.com", 429, reason="HTTP 429 WAF block on api.example.com (/api)")

        assert len(sent) == 1
        assert "api.example.com" in sent[0]["json"]["content"]
        assert proxy._record_waf_freeze is not None
        assert hasattr(core_notify, "dispatch_webhooks")
        # Verify target_lockouts recorded the WAF freeze interval for this target
        locked_s = store.total_locked_seconds(tid, 0.0, time.time() + cfg.waf_freeze_seconds + 60.0)
        assert locked_s >= float(cfg.waf_freeze_seconds) - 2.0
    finally:
        store.close()


def test_agent_browser_airgap_bwrap_https_mitm_and_actor_injection(tmp_path: Path) -> None:
    """Real bwrap + /opt/hb-tools/bin/agent-browser + WebScopeProxy HTTPS MITM end-to-end check.

    Proves:
    1. `proxy_env_vars()` exports `AGENT_BROWSER_CA_CERT` alongside `AGENT_BROWSER_PROXY` / `AGENT_BROWSER_PROXY_BYPASS`.
    2. Inside a `hackbot-airgap`-equivalent `bwrap` sandbox, `agent-browser` opens an HTTPS MITM page through
       `WebScopeProxy`, injects `X-HB-Actor` session cookies, evaluates JS, writes a valid PNG screenshot, and
       records `observations` under `actor_profile='user_a'`.
    3. Negative control: omitting `AGENT_BROWSER_CA_CERT` fails closed with `ERR_CERT_AUTHORITY_INVALID`.
    """
    import http.server
    import shutil
    import threading
    import pytest
    from hackbot.core.models import SessionRecord
    from hackbot.core.transport import UpstreamTransportConfig
    from hackbot.core.util import utc_now_iso
    from hackbot.surfaces.web.proxy import ProxyCA, proxy_env_vars
    from tests.seed import seed_run

    cfg = _make_cfg(tmp_path)
    p_env = proxy_env_vars("http://127.0.0.1:18080", tmp_path / "ca-bundle.pem", allow_local_fixture_scope=True)
    assert p_env["AGENT_BROWSER_PROXY"] == "http://127.0.0.1:18080"
    assert p_env["AGENT_BROWSER_PROXY_BYPASS"] == "<-loopback>"
    assert p_env["AGENT_BROWSER_CA_CERT"] == str(tmp_path / "ca-bundle.pem")

    bwrap_bin = shutil.which("bwrap")
    ab_bin = Path(cfg.agent_browser_bin)
    if not bwrap_bin or not ab_bin.is_file():
        pytest.skip("bwrap or /opt/hb-tools/bin/agent-browser not installed")

    class _HttpsHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            cookie = self.headers.get("Cookie", "")
            body = (
                "<!doctype html><html><head><title>AirgapHttps</title></head>"
                f"<body><h1>AirgapHttpsOK</h1><script>window.__CK={json.dumps(cookie)};</script></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    upstream_ca = ProxyCA(tmp_path / "upstream_ca")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HttpsHandler)
    srv.socket = upstream_ca.ssl_context_for_host("127.0.0.1").wrap_socket(srv.socket, server_side=True)
    https_port = srv.server_address[1]
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()

    store = HuntStore(cfg.db_path, config=cfg)
    notes_dir = tmp_path / "notes"
    (notes_dir / "scratch").mkdir(parents=True)
    sandbox_tmp = notes_dir / ".tmp"
    sandbox_tmp.mkdir(parents=True)

    def _run_in_bwrap(cmd: str, env_map: dict[str, str], ca_file: str) -> subprocess.CompletedProcess[str]:
        argv = [
            bwrap_bin,
            "--unshare-all",
            "--share-net",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--bind",
            str(sandbox_tmp),
            "/tmp",
        ]
        for ro_dir in (
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib32",
            "/lib64",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/ld.so.cache",
            "/etc/alternatives",
            "/etc/localtime",
            "/etc/fonts",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/gai.conf",
            "/opt/hb-tools",
            ca_file,
        ):
            argv.extend(["--ro-bind-try", ro_dir, ro_dir])
        argv.extend(["--bind", str(notes_dir), str(notes_dir), "--chdir", str(notes_dir)])
        base_env = {
            "PATH": "/opt/hb-tools/bin:/usr/local/bin:/usr/bin:/bin",
            "HOME": "/tmp",
            "PYTHONUNBUFFERED": "1",
            **env_map,
        }
        for k, v in base_env.items():
            argv.extend(["--setenv", k, v])
        argv.extend(["--", "/bin/bash", "-lc", cmd])
        return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)

    async def _run_test() -> None:
        tid = hq.add_web_target(
            store,
            cfg,
            handle="ab-airgap-https",
            urls=[f"https://127.0.0.1:{https_port}"],
        )["target"]
        pid = str(store.get_target(tid)["program_id"])
        store.upsert_session(
            SessionRecord(
                session_id="sess_ab_https",
                program_id=pid,
                target_id=tid,
                actor_profile="user_a",
                cookies_json=json.dumps({"sid": "alice_airgap_https"}),
                headers_json="{}",
                status="active",
                updated_at=utc_now_iso(),
            )
        )
        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            upstream_transport=UpstreamTransportConfig(upstream_verify_tls=False),
        )
        await proxy.start()
        try:
            # Seed TWO concurrent running web_deep runs so single-run inference cannot disambiguate:
            # WebScopeProxy MUST issue a 407 Proxy-Authenticate challenge on CONNECT so Chromium sends
            # Proxy-Authorization: Basic <run_id>:<cap_token> and attributes flows to run_ab_1.
            tok_a = seed_run(store, target_id=tid, run_id="run_ab_1", role="web_deep")
            seed_run(store, target_id=tid, run_id="run_ab_2", role="web_deep")
            scheme, rest = proxy.url.split("://", 1)
            auth_proxy_url = f"{scheme}://run_ab_1:{tok_a}@{rest}"
            full_env = proxy_env_vars(auth_proxy_url, proxy.ca_bundle, allow_local_fixture_scope=True)
            shot = notes_dir / "scratch" / "https-ok.png"

            # Positive: AGENT_BROWSER_CA_CERT + 407 Proxy-Authorization -> HTTPS MITM + X-HB-Actor + run_id + screenshot succeed
            pos_cmd = (
                f'agent-browser --session abpos --headers \'{{"X-HB-Actor":"user_a"}}\' '
                f'open "https://127.0.0.1:{https_port}/" '
                f'&& agent-browser --session abpos eval "window.__CK" '
                f'&& agent-browser --session abpos screenshot "{shot}" '
                f'; rc=$?; agent-browser --session abpos close >/dev/null 2>&1 || true; exit $rc'
            )
            pos = await asyncio.to_thread(_run_in_bwrap, pos_cmd, full_env, str(proxy.ca_bundle))
            assert pos.returncode == 0, f"stdout={pos.stdout!r} stderr={pos.stderr!r}"
            assert "alice_airgap_https" in pos.stdout
            assert shot.is_file() and shot.stat().st_size > 1000
            obs = store.list_observations(tid, limit=50)
            assert any(
                r["actor_profile"] == "user_a"
                and r["run_id"] == "run_ab_1"
                and r["status"] == 200
                and r["path_shape"] == "/"
                for r in obs
            ), obs

            # Negative: removing AGENT_BROWSER_CA_CERT fails closed on HTTPS MITM
            no_ca_env = {k: v for k, v in full_env.items() if k != "AGENT_BROWSER_CA_CERT"}
            neg_cmd = (
                f'agent-browser --session abneg open "https://127.0.0.1:{https_port}/" '
                f'; rc=$?; agent-browser --session abneg close >/dev/null 2>&1 || true; exit $rc'
            )
            neg = await asyncio.to_thread(_run_in_bwrap, neg_cmd, no_ca_env, str(proxy.ca_bundle))
            assert neg.returncode != 0
            assert "ERR_CERT_AUTHORITY_INVALID" in (neg.stderr + neg.stdout)
        finally:
            await proxy.stop()

    try:
        asyncio.run(_run_test())
    finally:
        store.close()
        srv.shutdown()


