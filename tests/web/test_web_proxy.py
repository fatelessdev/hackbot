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
