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
   while keeping `final_gate`/`jury` offline.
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
            upstream_verify_tls=False,  # upstream test server uses a self-signed cert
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
                # Clear WAF freeze on 127.0.0.1 first so browser test runs cleanly
                proxy.guard._frozen_until.clear()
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

            # 8. WebSurfaceDriver.role_sandbox() exposes allowNetwork=True + proxyUrl/proxyCaFile for live roles
            drv = driver_for("web")
            sb_deep = drv.role_sandbox(cfg, store, tid, "web_deep")
            assert sb_deep["allowNetwork"] is True
            assert sb_deep["proxyUrl"] == proxy.url
            shared_dir = Path(str(store.get_target(tid)["shared_folder"]))
            assert sb_deep["proxyCaFile"] == str(shared_dir / "proxy-ca-bundle.pem")
            assert (shared_dir / "proxy.json").is_file()
            assert not (shared_dir / "proxy.env").exists()
            assert "hostsFile" not in sb_deep
            sb_fg = drv.role_sandbox(cfg, store, tid, "final_gate")
            assert sb_fg["allowNetwork"] is False
            assert "proxyUrl" not in sb_fg
        finally:
            _stop_proxy_thread(loop, th, holder)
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
        tid = hq.add_web_target(store, cfg, handle="pub-app", urls=["https://app.example.com"])["target"]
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
        proxy = WebScopeProxy(store, cfg, tid_tls, port=0, allow_local_fixture_scope=True, upstream_verify_tls=False)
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
            await orch2._check_web_proxies()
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
    from hackbot.surfaces.web.browse import _verify_host_public

    def _mk_resolver(ips: list[str]) -> Any:
        def _res(host: Any, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
            out = []
            for ip in ips:
                fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
                addr = (ip, int(port or 80), 0, 0) if fam == socket.AF_INET6 else (ip, int(port or 80))
                out.append((fam, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", addr))
            return out
        return _res

    assert _verify_host_public("https://ok.example/path", resolver=_mk_resolver(["93.184.216.34"])) == ["93.184.216.34"]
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
            _verify_host_public("https://bad.example/path", resolver=_mk_resolver(bad))

    # Proxy must reject mixed public + private answer with 403 ssrf_denied before dialing
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(store, cfg, handle="mixed-ip", urls=["http://mixed.allowed.example:8080"])["target"]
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
        upstream_ssl = ssl.create_default_context(cafile=str(up_ca.cert_path))
        proxy = WebScopeProxy(
            store,
            cfg,
            tid,
            port=0,
            allow_local_fixture_scope=True,
            dns_resolver=_resolve_to_loopback,
            upstream_verify_tls=upstream_ssl,  # type: ignore[arg-type]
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


def test_httpx_fallbacks_pin_dns_in_gateway_and_race(tmp_path: Path, monkeypatch: Any) -> None:
    """When CurlAsyncSession is unavailable, gateway.async_http_request and race._shared_session_burst
    MUST validate and pin DNS via the shared PinnedDNSNetworkBackend."""
    import pytest
    from hackbot.gateway import server as gateway
    from hackbot.surfaces.web import race as race_mod

    seen_hosts: list[str] = []

    class LoopHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            seen_hosts.append(str(self.headers.get("Host") or ""))
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), LoopHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    monkeypatch.setattr(gateway, "CurlAsyncSession", None)
    try:
        # 1. Production mode blocks private/multicast/mixed IPs before dialing
        for bad_ips in (["127.0.0.1"], ["224.0.0.1"], ["93.184.216.34", "::ffff:10.0.0.1"]):
            async def _bad(_h: str, _p: int, _ips: list[str] = bad_ips) -> list[str]:
                return list(_ips)

            monkeypatch.setattr(gateway, "resolve_for_pin", _bad)
            with pytest.raises(PermissionError):
                asyncio.run(gateway.async_http_request("GET", f"http://pinned.local.test:{port}/x", {}, None))

        # 2. Local fixture mode pins to 127.0.0.1 with 1 DNS lookup and preserves Host header
        lookups = 0

        async def _local(_h: str, _p: int) -> list[str]:
            nonlocal lookups
            lookups += 1
            return ["127.0.0.1"]

        monkeypatch.setattr(gateway, "resolve_for_pin", _local)
        res = asyncio.run(
            gateway.async_http_request(
                "GET",
                f"http://pinned.local.test:{port}/ok",
                {},
                None,
                allow_local_fixture_scope=True,
            )
        )
        assert res["transport"] == "httpx"
        assert res["status"] == 200
        assert lookups == 1
        assert seen_hosts[-1] == f"pinned.local.test:{port}"

        # 3. race._shared_session_burst httpx fallback: blocks private IPs when allow_local_fixture_scope=False
        cfg = _make_cfg(tmp_path)
        dummy_handler_prod = type("H", (), {"config": cfg, "allow_local_fixture_scope": False})()
        with pytest.raises(PermissionError):
            asyncio.run(
                race_mod._shared_session_burst(
                    dummy_handler_prod,
                    "GET",
                    f"http://pinned.local.test:{port}/race",
                    {},
                    None,
                    3,
                    [],
                )
            )

        # 4. race._shared_session_burst httpx fallback: pins across burst with single DNS lookup when fixture scope enabled
        lookups = 0
        dummy_handler_local = type("H", (), {"config": cfg, "allow_local_fixture_scope": True})()
        burst_res = asyncio.run(
            race_mod._shared_session_burst(
                dummy_handler_local,
                "GET",
                f"http://pinned.local.test:{port}/race",
                {},
                None,
                3,
                [],
            )
        )
        assert len(burst_res) == 3
        assert all(isinstance(item, dict) and item["status"] == 200 for item in burst_res)
        assert lookups == 1
    finally:
        srv.shutdown()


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
        proxy_url="http://127.0.0.1:45678",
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
        proxy_url=None,
    )
    assert len(captured_argvs) == 2
    argv_local = captured_argvs[1]
    assert "-deny" not in argv_local
    assert "-http-proxy" not in argv_local

