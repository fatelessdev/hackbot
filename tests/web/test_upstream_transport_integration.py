"""Live integration tests for shared UpstreamTransportConfig across all 5 web transport paths:
1. WebScopeProxy (HTTP proxy, SOCKS5 proxy, mTLS + private CA, insecure TLS warning, credential redaction)
2. gateway/server.py async_http_request (curl_cffi + httpx: HTTP proxy, SOCKS5/SOCKS5H proxy, mTLS, remote DNS)
3. surfaces/web/race.py _shared_session_burst (curl_cffi + httpx: HTTP proxy, mTLS)
4. surfaces/web/stage0.py _probe_hosts_pd_httpx + collect_live_stage0 _safe_http_get
5. surfaces/web/browse.py AgentBrowserDriver + BrowserABroker remote proxy DNS & SSRF
"""

from __future__ import annotations

import asyncio
import datetime as dt
import http.server
import ipaddress
import json
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.core.transport import UpstreamTransportConfig
from hackbot.gateway import server as gateway
from hackbot.runtime import hq
from hackbot.surfaces.web import browse, race, stage0
from hackbot.surfaces.web.proxy import WebScopeProxy, proxy_state_path
from hackbot.surfaces.web.scope import ScopeChecker


# --------------------------------------------------------------------------- PKI & Test Servers
def _build_mtls_pki(tmp_path: Path) -> dict[str, Path]:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Hackbot Private Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    cli_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cli_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mtls-operator")]))
        .issuer_name(ca_name)
        .public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = tmp_path / "ca.pem"
    srv_cert_path = tmp_path / "server.crt"
    srv_key_path = tmp_path / "server.key"
    cli_cert_path = tmp_path / "client.crt"
    cli_key_path = tmp_path / "client.key"

    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    cli_cert_path.write_bytes(cli_cert.public_bytes(serialization.Encoding.PEM))
    cli_key_path.write_bytes(
        cli_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return {
        "ca": ca_path,
        "srv_cert": srv_cert_path,
        "srv_key": srv_key_path,
        "cli_cert": cli_cert_path,
        "cli_key": cli_key_path,
    }


class _TargetHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        peer_cert = self.connection.getpeercert() if isinstance(self.connection, ssl.SSLSocket) else None
        payload = json.dumps({"ok": True, "path": self.path, "mtls_peer": bool(peer_cert)}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: Any) -> None:
        return


def _start_http_server(*, ssl_ctx: ssl.SSLContext | None = None) -> tuple[http.server.ThreadingHTTPServer, str]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    if ssl_ctx is not None:
        srv.socket = ssl_ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    scheme = "https" if ssl_ctx is not None else "http"
    return srv, f"{scheme}://127.0.0.1:{port}"


def _start_http_forward_proxy() -> tuple[socketserver.ThreadingTCPServer, str, list[str]]:
    """Minimal HTTP forward proxy (plain HTTP + CONNECT tunnel) recording every proxied target."""
    seen: list[str] = []

    class _ProxyHandler(http.server.BaseHTTPRequestHandler):
        def do_CONNECT(self) -> None:
            seen.append(f"CONNECT {self.path}")
            host, _, port_s = self.path.rpartition(":")
            port = int(port_s)
            upstream = socket.create_connection((host, port), timeout=5.0)
            self.send_response(200, "Connection Established")
            self.end_headers()
            self._relay(self.connection, upstream)

        def do_GET(self) -> None:
            seen.append(f"GET {self.path}")
            with httpx.Client(trust_env=False, timeout=5.0) as c:
                r = c.get(self.path)
            self.send_response(r.status_code)
            for k, v in r.headers.items():
                if k.lower() not in ("transfer-encoding", "connection"):
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(r.content)

        @staticmethod
        def _relay(a: socket.socket, b: socket.socket) -> None:
            try:
                while True:
                    r, _, _ = select.select([a, b], [], [], 2.0)
                    if not r:
                        break
                    for sock in r:
                        data = sock.recv(8192)
                        if not data:
                            return
                        (b if sock is a else a).sendall(data)
            except OSError:
                pass
            finally:
                b.close()

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}", seen


def _start_socks5_proxy() -> tuple[socketserver.ThreadingTCPServer, str, list[str]]:
    """Minimal SOCKS5 server (no-auth, IPv4 + domain ATYP=3) recording every proxied destination."""
    seen: list[str] = []

    class _Socks5Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            conn = self.request
            conn.settimeout(5.0)
            header = conn.recv(2)
            if len(header) < 2 or header[0] != 5:
                return
            nmethods = header[1]
            conn.recv(nmethods)
            conn.sendall(b"\x05\x00")  # NO AUTH

            req = conn.recv(4)
            if len(req) < 4 or req[0] != 5 or req[1] != 1:
                return
            atyp = req[3]
            if atyp == 1:  # IPv4
                addr = socket.inet_ntoa(conn.recv(4))
            elif atyp == 3:  # Domain (socks5h)
                ln = conn.recv(1)[0]
                addr = conn.recv(ln).decode("utf-8")
            else:
                return
            port = struct.unpack("!H", conn.recv(2))[0]
            seen.append(f"{addr}:{port}")
            target_host = "127.0.0.1" if addr == "staging.internal.test" else addr
            upstream = socket.create_connection((target_host, port), timeout=5.0)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            try:
                while True:
                    r, _, _ = select.select([conn, upstream], [], [], 2.0)
                    if not r:
                        break
                    for sock in r:
                        data = sock.recv(8192)
                        if not data:
                            return
                        (upstream if sock is conn else conn).sendall(data)
            except OSError:
                pass
            finally:
                upstream.close()

    class _ReusableTCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _ReusableTCP(("127.0.0.1", 0), _Socks5Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"socks5://127.0.0.1:{port}", seen


def _make_cfg(tmp_path: Path) -> HackbotConfig:
    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
    )
    cfg.ensure_dirs()
    return cfg


def _run_proxy_in_thread(proxy: WebScopeProxy) -> tuple[asyncio.AbstractEventLoop, threading.Thread, dict[str, Any]]:
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    holder: dict[str, Any] = {}

    def _runner() -> None:
        asyncio.set_event_loop(loop)
        try:
            holder["info"] = loop.run_until_complete(proxy.start())
        except BaseException as exc:
            holder["error"] = exc
        finally:
            ready.set()
        if "error" not in holder:
            loop.run_forever()

    th = threading.Thread(target=_runner, daemon=True)
    th.start()
    assert ready.wait(timeout=10.0)
    if "error" in holder:
        raise holder["error"]
    return loop, th, holder


def _stop_proxy_thread(loop: asyncio.AbstractEventLoop, th: threading.Thread) -> None:
    loop.call_soon_threadsafe(loop.stop)
    th.join(timeout=5.0)
    loop.close()


# --------------------------------------------------------------------------- Tests
def test_mtls_and_private_ca_across_proxy_gateway_and_race(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pki = _build_mtls_pki(tmp_path)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(pki["srv_cert"]), keyfile=str(pki["srv_key"]))
    srv_ctx.load_verify_locations(cafile=str(pki["ca"]))
    srv_ctx.verify_mode = ssl.CERT_REQUIRED

    mtls_srv, mtls_url = _start_http_server(ssl_ctx=srv_ctx)
    try:
        good_transport = UpstreamTransportConfig(
            upstream_ca_bundle=pki["ca"],
            client_cert=pki["cli_cert"],
            client_key=pki["cli_key"],
            upstream_verify_tls=True,
        )
        default_transport = UpstreamTransportConfig()

        # 1. GatewayHttpPool (curl_cffi): succeeds with mTLS+CA, fails without
        from hackbot.gateway.http_pool import GatewayHttpPool

        with GatewayHttpPool(allow_local_fixture_scope=True) as pool:
            res_curl = pool.request(
                "GET",
                f"{mtls_url}/mtls-curl",
                {},
                None,
                allow_local_fixture_scope=True,
                upstream_transport=good_transport,
            )
            assert res_curl["status"] == 200
            assert json.loads(res_curl["body"])["mtls_peer"] is True

            with pytest.raises(Exception):
                pool.request(
                    "GET",
                    f"{mtls_url}/mtls-curl-fail",
                    {},
                    None,
                    allow_local_fixture_scope=True,
                    upstream_transport=default_transport,
                )

        # 3. WebScopeProxy: succeeds with mTLS+CA, returns 502 TLS error when omitted
        cfg = _make_cfg(tmp_path)
        store = HuntStore(cfg.db_path, config=cfg)
        try:
            tid = hq.add_web_target(store, cfg, handle="mtls-lab", urls=[mtls_url])["target"]

            # Succeeds with mTLS+CA
            proxy_ok = WebScopeProxy(
                store,
                cfg,
                tid,
                port=0,
                allow_local_fixture_scope=True,
                upstream_transport=good_transport,
            )
            loop, th, _ = _run_proxy_in_thread(proxy_ok)
            try:
                tls_ctx = ssl.create_default_context(cafile=str(proxy_ok.ca_bundle))
                with httpx.Client(proxy=proxy_ok.url, verify=tls_ctx, trust_env=False, timeout=5.0) as client:
                    r = client.get(f"{mtls_url}/via-proxy-mtls")
                assert r.status_code == 200
                assert r.json()["mtls_peer"] is True
            finally:
                asyncio.run_coroutine_threadsafe(proxy_ok.stop(), loop).result(timeout=5.0)
                _stop_proxy_thread(loop, th)

            # Fails with TLS error when omitted
            proxy_fail = WebScopeProxy(
                store,
                cfg,
                tid,
                port=0,
                allow_local_fixture_scope=True,
                upstream_transport=default_transport,
            )
            loop2, th2, _ = _run_proxy_in_thread(proxy_fail)
            try:
                tls_ctx2 = ssl.create_default_context(cafile=str(proxy_fail.ca_bundle))
                with httpx.Client(proxy=proxy_fail.url, verify=tls_ctx2, trust_env=False, timeout=5.0) as client:
                    r2 = client.get(f"{mtls_url}/via-proxy-mtls-fail")
                assert r2.status_code == 502
            finally:
                asyncio.run_coroutine_threadsafe(proxy_fail.stop(), loop2).result(timeout=5.0)
                _stop_proxy_thread(loop2, th2)

            # 4. race._shared_session_burst: succeeds with mTLS+CA
            cfg.upstream_ca_bundle = str(pki["ca"])
            cfg.client_cert = str(pki["cli_cert"])
            cfg.client_key = str(pki["cli_key"])
            handler = gateway.GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)
            parsed_mtls = urlparse(mtls_url)
            mtls_specs = [
                race._RaceRequestSpec(
                    url=f"{mtls_url}/race-mtls",
                    method="GET",
                    actor="user_a",
                    extra_headers={},
                    body=None,
                    scheme="https",
                    host=str(parsed_mtls.hostname or "127.0.0.1"),
                    port=int(parsed_mtls.port or 443),
                    path_and_query="/race-mtls",
                )
                for _ in range(2)
            ]
            outcome = asyncio.run(race._shared_session_burst(handler, mtls_specs))
            assert len(outcome.responses) == 2
            assert all(isinstance(x, dict) and x["status"] == 200 for x in outcome.responses)
        finally:
            store.close()
    finally:
        mtls_srv.shutdown()
        mtls_srv.server_close()


def test_http_and_socks5_upstream_proxy_routing_and_credential_redaction(tmp_path: Path) -> None:
    target_srv, target_url = _start_http_server()
    http_proxy_srv, http_proxy_url, http_seen = _start_http_forward_proxy()
    socks_srv, socks_url, socks_seen = _start_socks5_proxy()
    try:
        # 1. HTTP upstream proxy with embedded credentials -> redacted in proxy.json & events.jsonl
        cred_http_proxy = http_proxy_url.replace("http://", "http://alice:topsecretpass@")
        cfg = _make_cfg(tmp_path)
        store = HuntStore(cfg.db_path, config=cfg)
        try:
            tid = hq.add_web_target(store, cfg, handle="chain-lab", urls=[target_url])["target"]
            proxy = WebScopeProxy(
                store,
                cfg,
                tid,
                port=0,
                allow_local_fixture_scope=True,
                upstream_transport=UpstreamTransportConfig(
                    upstream_proxy=cred_http_proxy,
                    upstream_verify_tls=False,
                ),
            )
            loop, th, _ = _run_proxy_in_thread(proxy)
            try:
                with httpx.Client(proxy=proxy.url, trust_env=False, timeout=5.0) as client:
                    r = client.get(f"{target_url}/via-http-chain")
                assert r.status_code == 200
                assert any("/via-http-chain" in entry for entry in http_seen)

                # Verify host-owned proxy.json and events.jsonl redact credentials and record insecure_tls warning
                pjson_text = proxy_state_path(cfg, tid).read_text(encoding="utf-8")
                assert "alice" not in pjson_text
                assert "topsecretpass" not in pjson_text
                assert "[REDACTED]" in pjson_text

                # Also verify arbitrary event payloads containing embedded proxy URLs are scrubbed in events.jsonl
                store.append_event(
                    "http_transport_error",
                    {"target_id": tid, "error": f"connect failed via {cred_http_proxy}"},
                )
                events_text = cfg.events_log_path.read_text(encoding="utf-8")
                assert "alice" not in events_text
                assert "topsecretpass" not in events_text
                assert "web_proxy_insecure_tls" in events_text
            finally:
                asyncio.run_coroutine_threadsafe(proxy.stop(), loop).result(timeout=5.0)
                _stop_proxy_thread(loop, th)

            # 2. SOCKS5 upstream proxy via WebScopeProxy
            proxy_s5 = WebScopeProxy(
                store,
                cfg,
                tid,
                port=0,
                allow_local_fixture_scope=True,
                upstream_transport=UpstreamTransportConfig(upstream_proxy=socks_url),
            )
            loop2, th2, _ = _run_proxy_in_thread(proxy_s5)
            try:
                with httpx.Client(proxy=proxy_s5.url, trust_env=False, timeout=5.0) as client:
                    r_s5 = client.get(f"{target_url}/via-socks5-proxy")
                assert r_s5.status_code == 200
                assert len(socks_seen) >= 1
            finally:
                asyncio.run_coroutine_threadsafe(proxy_s5.stop(), loop2).result(timeout=5.0)
                _stop_proxy_thread(loop2, th2)

            # 3. SOCKS5H upstream proxy via GatewayHttpPool (remote DNS resolves on SOCKS5 server!)
            from hackbot.gateway.http_pool import GatewayHttpPool

            socks5h_url = socks_url.replace("socks5://", "socks5h://")
            target_port = target_srv.server_address[1]
            with GatewayHttpPool(allow_local_fixture_scope=False) as pool:
                res_s5h = pool.request(
                    "GET",
                    f"http://staging.internal.test:{target_port}/remote-dns",
                    {},
                    None,
                    allow_local_fixture_scope=False,  # NOT local scope, yet succeeds because remote DNS!
                    upstream_transport=UpstreamTransportConfig(upstream_proxy=socks5h_url),
                )
                assert res_s5h["status"] == 200
                assert f"staging.internal.test:{target_port}" in socks_seen

                # 4. Remote proxy DNS still blocks literal private IP and metadata hosts when not local scope
                with pytest.raises(PermissionError):
                    pool.request(
                        "GET",
                        "http://169.254.169.254/latest/meta-data/",
                        {},
                        None,
                        allow_local_fixture_scope=False,
                        upstream_transport=UpstreamTransportConfig(upstream_proxy=socks5h_url),
                    )
                with pytest.raises(PermissionError):
                    pool.request(
                        "GET",
                        "http://10.0.0.1/admin",
                        {},
                        None,
                        allow_local_fixture_scope=False,
                        upstream_transport=UpstreamTransportConfig(upstream_proxy=socks5h_url),
                    )

            # 5. race._shared_session_burst routes through HTTP upstream proxy
            http_seen.clear()
            cfg.upstream_proxy = http_proxy_url
            handler = gateway.GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)
            parsed_target = urlparse(target_url)
            proxy_specs = [
                race._RaceRequestSpec(
                    url=f"{target_url}/race-proxy",
                    method="GET",
                    actor="user_a",
                    extra_headers={},
                    body=None,
                    scheme="http",
                    host=str(parsed_target.hostname or "127.0.0.1"),
                    port=int(parsed_target.port or 80),
                    path_and_query="/race-proxy",
                )
                for _ in range(2)
            ]
            outcome = asyncio.run(race._shared_session_burst(handler, proxy_specs))
            assert len(outcome.responses) == 2
            assert all(isinstance(x, dict) and x["status"] == 200 for x in outcome.responses)
            assert any("/race-proxy" in entry for entry in http_seen)
        finally:
            store.close()
    finally:
        target_srv.shutdown()
        target_srv.server_close()
        http_proxy_srv.shutdown()
        http_proxy_srv.server_close()
        socks_srv.shutdown()
        socks_srv.server_close()


def test_stage0_and_browser_transport_propagation_and_remote_dns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pki = _build_mtls_pki(tmp_path)
    transport = UpstreamTransportConfig(
        upstream_proxy="socks5h://127.0.0.1:1080",
        upstream_ca_bundle=pki["ca"],
    )

    # 1. stage0._probe_hosts_pd_httpx passes -http-proxy
    captured_argv: list[str] = []

    def _fake_subproc(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_argv.extend(argv)
        return subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout=json.dumps({"url": "https://staging.example.com", "status_code": 200, "title": "OK"}) + "\n",
            stderr="",
        )

    monkeypatch.setattr(stage0.subprocess, "run", _fake_subproc)
    rows = stage0._probe_hosts_pd_httpx(
        "/opt/hb-tools/bin/pd-httpx",
        ["https://staging.example.com"],
        req_headers={"X-Test": "1"},
        rate_limit=2,
        upstream_transport=transport,
    )
    assert len(rows) == 1
    assert "-http-proxy" in captured_argv
    idx = captured_argv.index("-http-proxy")
    assert captured_argv[idx + 1] == "socks5h://127.0.0.1:1080"

    # 2. AgentBrowserDriver passes --proxy and CA env vars
    driver = browse.AgentBrowserDriver(
        binary="/opt/hb-tools/bin/agent-browser",
        executable_path="/usr/bin/chromium",
        upstream_transport=transport,
    )
    argv = driver._base_argv("hb-t1-user_a", ["staging.example.com"])
    assert "--proxy" in argv
    assert argv[argv.index("--proxy") + 1] == "socks5h://127.0.0.1:1080"
    env = driver._env()
    assert env["SSL_CERT_FILE"] == str(pki["ca"])
    assert env["NODE_EXTRA_CA_CERTS"] == str(pki["ca"])

    # 3. BrowserABroker.run_action respects remote proxy DNS while keeping scope & literal private-IP checks
    cfg = _make_cfg(tmp_path)
    cfg.upstream_proxy = "socks5h://127.0.0.1:1080"
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid = hq.add_web_target(store, cfg, handle="browse-s5h", urls=["https://staging.internal.corp"])["target"]
        t = store.get_target(tid)
        p = store.get_program(str(t["program_id"]))
        checker = ScopeChecker(
            str(p["scope_json"]),
            str(p["approved_scope_hash"]),
            anti_ai_status="allowed",
        )

        class _FakeDriver:
            def execute_action(self, actor: str, action: str, args: dict[str, Any], cookies: Any, headers: Any) -> dict[str, Any]:
                return {"ok": True, "dom_text": "hello", "captured_flows": []}

        broker = browse.BrowserABroker(store, config=cfg, driver=_FakeDriver())  # type: ignore[arg-type]

        # DNS resolver that fails for staging.internal.corp (only resolvable remotely) but resolves proxy 127.0.0.1
        def _dns(host: str, port: int, **kw: Any) -> list[Any]:
            if host == "127.0.0.1":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            raise socket.gaierror(f"local DNS cannot resolve {host}")

        # Succeeds for in-scope remote-only hostname via socks5h proxy!
        res_ok = broker.run_action(
            tid,
            "user_a",
            "open",
            {"url": "https://staging.internal.corp/dashboard"},
            checker,
            allow_local_fixture_scope=False,
            dns_resolver=_dns,
        )
        assert res_ok["ok"] is True

        # Still blocks metadata/link-local IP
        res_meta = broker.run_action(
            tid,
            "user_a",
            "open",
            {"url": "http://169.254.169.254/latest/meta-data/"},
            checker,
            allow_local_fixture_scope=False,
            dns_resolver=_dns,
        )
        assert res_meta["ok"] is False
        assert "ssrf denied" in res_meta["error"]

        # Still blocks out-of-scope host
        res_oos = broker.run_action(
            tid,
            "user_a",
            "open",
            {"url": "https://evil.other.com/"},
            checker,
            allow_local_fixture_scope=False,
            dns_resolver=_dns,
        )
        assert res_oos["ok"] is False
        assert "scope denied" in res_oos["error"]
    finally:
        store.close()
