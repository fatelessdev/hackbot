"""Regression and contract tests for DnsPinCache and GatewayHttpPool."""

from __future__ import annotations

import asyncio
import http.server
import json
import socket
import threading
import warnings
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import SessionRecord
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway import http_pool as hp_mod
from hackbot.gateway.http_pool import CURL_IMPERSONATE, DnsPinCache, GatewayHttpPool
from hackbot.gateway.server import GatewayHandler
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target


class _FakeSyncCurlSession:
    """In-memory stand-in for curl_cffi.requests.Session tracking pins, kwargs, requests, and close()."""

    instances: list["_FakeSyncCurlSession"] = []

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.requests: list[tuple[str, str, dict[str, Any]]] = []
        self.closed = False
        _FakeSyncCurlSession.instances.append(self)

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        assert not self.closed, "request called on closed session"
        self.requests.append((method, url, kwargs))
        return type("R", (), {"status_code": 200, "headers": {"Content-Type": "text/plain"}, "text": "ok"})()

    def close(self) -> None:
        self.closed = True


class _LocalTestServer:
    """Real HTTP/1.1 keep-alive server counting accepted TCP connections and recording incoming Cookie headers."""

    def __init__(self) -> None:
        self.tcp_connections = 0
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def setup(self) -> None:
                with parent._lock:
                    parent.tcp_connections += 1
                super().setup()

            def do_GET(self) -> None:
                with parent._lock:
                    parent.requests.append({"path": self.path, "cookie": self.headers.get("Cookie")})
                if self.path == "/redirect":
                    body = b"redirecting"
                    self.send_response(302)
                    self.send_header("Location", "/target")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if self.path == "/set-cookie":
                    self.send_header("Set-Cookie", "sid=user_a_secret; Path=/; HttpOnly")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                return None

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_LocalTestServer":
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=3.0)


def _seed_local_target(
    store: HuntStore,
    port: int,
    *,
    target_id: str = "tgt_local",
    shared_folder: str | None = None,
) -> tuple[str, dict[str, Any]]:
    prog = make_program(
        "prg_local",
        handle="local-bench",
        scope_obj={"include": [f"http://127.0.0.1:{port}"], "exclude": [], "blocked_paths": []},
        max_rps=10.0,
    )
    store.upsert_program(prog)
    store.upsert_target(
        make_target(
            target_id,
            "prg_local",
            surface_type="web",
            status="scouting",
            shared_folder=shared_folder or str(store.config.work_dir / target_id / "shared"),
        )
    )
    tok = seed_run(store, run_id="run_local", target_id=target_id, role="scout_lead")
    run_row = dict(store.get_run("run_local") or {})
    return tok, run_row


def test_50_consecutive_localhost_requests_reuse_1_dns_1_tcp_0_event_loops(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tmp_cfg.max_rps_per_host = 10.0
    tmp_cfg.max_rps_global = 10.0

    now = [100.0]
    dns_calls = 0

    def counting_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        nonlocal dns_calls
        dns_calls += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    loop_creations = 0
    real_loop_init = asyncio.BaseEventLoop.__init__

    def counting_loop_init(self: Any, *args: Any, **kwargs: Any) -> None:
        nonlocal loop_creations
        loop_creations += 1
        real_loop_init(self, *args, **kwargs)

    monkeypatch.setattr(asyncio.BaseEventLoop, "__init__", counting_loop_init)

    with _LocalTestServer() as srv:
        _tok, run_row = _seed_local_target(store, srv.port)
        gw = GatewayHandler(
            store,
            config=tmp_cfg,
            allow_local_fixture_scope=True,
            dns_resolver=counting_resolver,
            clock=lambda: now[0],
            notifier=lambda *a: None,
        )
        try:
            for i in range(50):
                now[0] += 0.2  # 50 * 0.2s = 10s < 30s DNS TTL, while staying within 10 RPS token bucket
                res = gw._execute_scoped_http(
                    run_row,
                    "tgt_local",
                    "unauth",
                    "GET",
                    f"http://127.0.0.1:{srv.port}/item/{i}",
                )
                assert res["ok"] is True, res
                assert res["status"] == 200
        finally:
            gw.close()

        assert dns_calls == 1
        assert srv.tcp_connections == 1
        assert loop_creations == 0


def test_dns_ttl_expiry_rebinding_rejects_private_ip_and_rotates_public_pin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _FakeSyncCurlSession.instances = []
    monkeypatch.setattr(hp_mod, "CurlSession", _FakeSyncCurlSession)

    now = [100.0]
    current_ip = ["93.184.216.34"]
    dns_calls = 0

    def dynamic_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        nonlocal dns_calls
        dns_calls += 1
        af = socket.AF_INET6 if ":" in current_ip[0] else socket.AF_INET
        sockaddr = (current_ip[0], port, 0, 0) if af == socket.AF_INET6 else (current_ip[0], port)
        return [(af, socket.SOCK_STREAM, 6, "", sockaddr)]

    pool = GatewayHttpPool(resolver=dynamic_resolver, dns_ttl_s=30.0, clock=lambda: now[0])
    try:
        # First 2 requests within TTL hit resolver once and reuse the same pinned session.
        r1 = pool.request("GET", "https://api.example.com/1", {}, None)
        r2 = pool.request("GET", "https://api.example.com/2", {}, None)
        assert r1["status"] == 200 and r2["status"] == 200
        assert dns_calls == 1
        assert len(_FakeSyncCurlSession.instances) == 1
        first_sess = _FakeSyncCurlSession.instances[0]
        assert first_sess.kwargs["impersonate"] == CURL_IMPERSONATE
        assert first_sess.kwargs["verify"] is True
        assert first_sess.kwargs["allow_redirects"] is False
        assert first_sess.kwargs["trust_env"] is False
        assert first_sess.kwargs["use_thread_local_curl"] is True
        assert first_sess.kwargs["discard_cookies"] is True
        assert first_sess.kwargs["curl_options"][hp_mod.CurlOpt.RESOLVE] == ["api.example.com:443:93.184.216.34"]
        assert first_sess.closed is False

        # Advance past TTL and rebind to private/metadata/IPv4-mapped loopback IPs -> rejected!
        now[0] += 31.0
        for bad_ip in ("169.254.169.254", "127.0.0.1", "::ffff:127.0.0.1"):
            current_ip[0] = bad_ip
            with pytest.raises(PermissionError, match="blocked private/metadata IP"):
                pool.request("GET", "https://api.example.com/rebind", {}, None)
        assert len(_FakeSyncCurlSession.instances) == 1

        # Now resolve to a new public IP -> rotates CURLOPT_RESOLVE pin and closes replaced session.
        current_ip[0] = "93.184.216.35"
        r3 = pool.request("GET", "https://api.example.com/3", {}, None)
        assert r3["status"] == 200
        assert len(_FakeSyncCurlSession.instances) == 2
        second_sess = _FakeSyncCurlSession.instances[1]
        assert second_sess.kwargs["curl_options"][hp_mod.CurlOpt.RESOLVE] == ["api.example.com:443:93.184.216.35"]
        assert first_sess.closed is True
        assert second_sess.closed is False
    finally:
        pool.close()
    assert second_sess.closed is True


def test_dns_cache_isolates_fixture_scope_from_production() -> None:
    def loopback_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    cache = DnsPinCache(resolver=loopback_resolver, ttl_s=30.0)
    assert cache.resolve("local.test", 8080, allow_local_fixture_scope=True) == ["127.0.0.1"]
    with pytest.raises(PermissionError, match="blocked private/metadata IP"):
        cache.resolve("local.test", 8080, allow_local_fixture_scope=False)


def test_multi_actor_cookie_isolation_over_pooled_curl_cffi(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
) -> None:
    tmp_cfg.max_rps_per_host = 10.0
    tmp_cfg.max_rps_global = 10.0
    now = [100.0]

    with _LocalTestServer() as srv:
        _tok, run_row = _seed_local_target(store, srv.port)
        store.upsert_session(
            SessionRecord(
                session_id="sess_a",
                target_id="tgt_local",
                actor_profile="user_a",
                cookies_json=json.dumps({"token": "aaa"}),
                updated_at=utc_now_iso(),
            )
        )
        store.upsert_session(
            SessionRecord(
                session_id="sess_b",
                target_id="tgt_local",
                actor_profile="user_b",
                cookies_json=json.dumps({"token": "bbb"}),
                updated_at=utc_now_iso(),
            )
        )

        gw = GatewayHandler(
            store,
            config=tmp_cfg,
            allow_local_fixture_scope=True,
            clock=lambda: now[0],
            notifier=lambda *a: None,
        )
        try:
            r_a = gw._execute_scoped_http(run_row, "tgt_local", "user_a", "GET", f"http://127.0.0.1:{srv.port}/set-cookie")
            now[0] += 0.2
            r_b = gw._execute_scoped_http(run_row, "tgt_local", "user_b", "GET", f"http://127.0.0.1:{srv.port}/me")
            now[0] += 0.2
            r_u = gw._execute_scoped_http(run_row, "tgt_local", "unauth", "GET", f"http://127.0.0.1:{srv.port}/public")
            assert r_a["ok"] and r_b["ok"] and r_u["ok"]
        finally:
            gw.close()

        assert srv.tcp_connections == 1
        assert srv.requests[0]["cookie"] == "token=aaa"
        assert srv.requests[1]["cookie"] == "token=bbb"
        assert srv.requests[2]["cookie"] is None


def test_lru_eviction_closes_least_recently_used_session(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakeSyncCurlSession.instances = []
    monkeypatch.setattr(hp_mod, "CurlSession", _FakeSyncCurlSession)

    def public_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    pool = GatewayHttpPool(resolver=public_resolver, max_sessions=2)
    try:
        pool.request("GET", "https://a.example.com/", {}, None)
        pool.request("GET", "https://b.example.com/", {}, None)
        # Touch 'a' so 'b' becomes least-recently-used.
        pool.request("GET", "https://a.example.com/2", {}, None)
        assert len(_FakeSyncCurlSession.instances) == 2
        sess_a, sess_b = _FakeSyncCurlSession.instances
        assert not sess_a.closed and not sess_b.closed

        # Adding 'c' evicts and closes 'b', keeping 'a' and 'c' open.
        pool.request("GET", "https://c.example.com/", {}, None)
        assert len(_FakeSyncCurlSession.instances) == 3
        sess_c = _FakeSyncCurlSession.instances[2]
        assert sess_b.closed is True
        assert sess_a.closed is False
        assert sess_c.closed is False
    finally:
        pool.close()
    assert sess_a.closed is True and sess_c.closed is True


def test_httpx_fallback_reuses_connections_ignores_proxy_env_no_redirects_and_isolates_cookies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(hp_mod, "CurlSession", None)
    # Set a broken proxy env var to prove trust_env=False ignores proxy environment variables.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")

    with _LocalTestServer() as srv:
        pool = GatewayHttpPool(allow_local_fixture_scope=True)
        try:
            r1 = pool.request("GET", f"http://127.0.0.1:{srv.port}/set-cookie", {"Cookie": "actor=a"}, None)
            r2 = pool.request("GET", f"http://127.0.0.1:{srv.port}/me", {"Cookie": "actor=b"}, None)
            r3 = pool.request("GET", f"http://127.0.0.1:{srv.port}/unauth", {}, None)
            r4 = pool.request("GET", f"http://127.0.0.1:{srv.port}/redirect", {}, None)
            assert r1["transport"] == "httpx" and r1["status"] == 200
            assert r2["transport"] == "httpx" and r2["status"] == 200
            assert r3["transport"] == "httpx" and r3["status"] == 200
            assert r4["transport"] == "httpx" and r4["status"] == 302
            assert r4["headers"].get("location") == "/target" or r4["headers"].get("Location") == "/target"
        finally:
            pool.close()

        assert srv.tcp_connections == 1
        assert srv.requests[0]["cookie"] == "actor=a"
        assert srv.requests[1]["cookie"] == "actor=b"
        assert srv.requests[2]["cookie"] is None


def test_gateway_handler_close_closes_sessions_and_clears_dns_without_warnings(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
) -> None:
    tmp_cfg.max_rps_per_host = 1000.0
    tmp_cfg.max_rps_global = 1000.0

    with _LocalTestServer() as srv:
        _tok, run_row = _seed_local_target(store, srv.port)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            gw = GatewayHandler(
                store,
                config=tmp_cfg,
                allow_local_fixture_scope=True,
                notifier=lambda *a: None,
            )
            res = gw._execute_scoped_http(run_row, "tgt_local", "unauth", "GET", f"http://127.0.0.1:{srv.port}/ok")
            assert res["ok"] is True
            assert gw._http_pool is not None
            assert len(gw._http_pool._sessions) == 1
            assert len(gw._dns_cache._entries) == 1
            gw.close()
            assert len(gw._http_pool._sessions) == 0
            assert len(gw._dns_cache._entries) == 0
        resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        assert resource_warnings == []


def test_stage0_reuses_and_closes_scoped_http_pool(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from hackbot.surfaces.web import stage0

    created_pools: list[Any] = []
    real_pool_cls = GatewayHttpPool

    class SpyPool(real_pool_cls):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.close_calls = 0
            self.request_calls = 0
            created_pools.append(self)

        def request(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            self.request_calls += 1
            return super().request(*args, **kwargs)

        def close(self) -> None:
            self.close_calls += 1
            super().close()

    monkeypatch.setattr(hp_mod, "GatewayHttpPool", SpyPool)
    # Skip external binaries & browser so the test exercises pure Stage-0 HTTP discovery deterministically.
    monkeypatch.setattr(stage0, "_resolve_bin", lambda _b: None)

    class _NoopBroker:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def run_action(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {"ok": False, "flow_ids": [], "dom_text": ""}

    monkeypatch.setattr(stage0, "BrowserABroker", _NoopBroker)

    with _LocalTestServer() as srv:
        _seed_local_target(store, srv.port, target_id="tgt_s0_pool")
        res = stage0.collect_live_stage0(
            store,
            tmp_cfg,
            "tgt_s0_pool",
            allow_local_fixture_scope=True,
            enable_network=True,
            max_well_known=4,
            max_seed_pages=1,
        )
        assert res["ok"] is True
        assert len(created_pools) == 1
        assert created_pools[0].request_calls >= 4
        assert created_pools[0].close_calls == 1
        assert srv.tcp_connections == 1
