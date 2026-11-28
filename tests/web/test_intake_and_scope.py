"""Tests for T3.2: Intake Catalog, Anti-AI ToS Guard, Aliases, Self-Lockout Paths, 401 & 429/WAF Circuit Breakers."""

from __future__ import annotations

import json
import socket
import time
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import hq
from hackbot.surfaces.web.intake import (
    catalog_staleness,
    classify_anti_ai,
    search_catalog,
    sync_catalog,
)
from hackbot.surfaces.web.scope import ScopeChecker, validate_researcher_alias
from tests.seed import seed_run, seed_web_target


def _public(host: str, port: int, **kw: Any) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def test_catalog_sync_search_staleness_and_hq_add_web(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sample = {
        "yeswehack": [
            {
                "id": "acme-pay",
                "name": "Acme Pay",
                "bounty": True,
                "policy": "AI tools are allowed when researcher verifies findings.",
                "targets": {"in_scope": [{"target": "https://app.acmepay.test"}], "out_of_scope": [{"target": "status.acmepay.test"}]},
            },
            {
                "id": "strict-bank",
                "name": "Strict Bank",
                "bounty": True,
                "policy": "Zero tolerance for AI-generated reports; do not use AI tools.",
                "targets": {"in_scope": [{"target": "https://bank.test"}]},
            },
        ],
        "intigriti": [
            {
                "id": "shop-eu",
                "name": "Shop EU",
                "bounty": False,
                "policy": "Researchers must disclose AI assistance.",
                "targets": {"in_scope": [{"target": "*.shopeu.test"}]},
            }
        ],
    }

    res = sync_catalog(tmp_cfg, fetcher=lambda plat, url: sample.get(plat, []), platforms=("yeswehack", "intigriti"))
    assert res["ok"] is True and res["counts"]["yeswehack"] == 2 and res["counts"]["intigriti"] == 1

    # Fresh catalog (< 6h) vs stale catalog (> 6h)
    stale_now, age = catalog_staleness(tmp_cfg)
    assert stale_now is False and age is not None and age < 1.0
    stale_future, age_future = catalog_staleness(tmp_cfg, now=time.time() + 7 * 3600)
    assert stale_future is True and age_future is not None and age_future > 6.0

    # Search filtering + bounty-only
    found = search_catalog(tmp_cfg, platform="yeswehack", bounty_only=True)
    assert found["ok"] is True and found["total"] == 2 and found["stale"] is False
    assert found["programs"][0]["handle"] == "acme-pay" and found["programs"][0]["anti_ai_status"] == "allowed"
    assert found["programs"][1]["handle"] == "strict-bank" and found["programs"][1]["anti_ai_status"] == "prohibited"

    # hb hq add-web --from-catalog blocks prohibited programs, admits allowed ones
    with pytest.raises(ValueError, match="prohibits AI"):
        hq.add_web_target(store, tmp_cfg, from_catalog="strict-bank", platform="yeswehack")

    added = hq.add_web_target(store, tmp_cfg, from_catalog="acme-pay", platform="yeswehack")
    assert added["ok"] is True and added["platform"] == "yeswehack" and added["anti_ai_status"] == "allowed"
    assert store.get_target(added["target"])["surface_type"] == "web"

    # Manual add-web
    manual = hq.add_web_target(
        store,
        tmp_cfg,
        platform="intigriti",
        handle="manual-app",
        urls=["https://api.manual.test"],
        excludes=["https://admin.manual.test"],
    )
    assert manual["ok"] is True and manual["anti_ai_status"] == "unknown" and "warning" in manual


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("AI-generated reports are strictly not allowed on this program.", "prohibited"),
        ("Do not use AI scanners or LLM agents.", "prohibited"),
        ("Researchers must disclose AI usage in submissions.", "restricted"),
        ("AI-assisted research is welcome with manual validation.", "allowed"),
        ("Standard safe harbor policy.", "unknown"),
    ],
)
def test_anti_ai_classifier(text: str, expected: str) -> None:
    status, _hits = classify_anti_ai(text)
    assert status == expected


def test_aliases_all_four_platforms_and_default_self_lockout_paths() -> None:
    # All 4 platforms: YesWeHack, Intigriti, HackerOne, Bugcrowd
    assert validate_researcher_alias("alice+u1@yeswehack.ninja", "yeswehack", "alice")[0] is True
    assert validate_researcher_alias("alice@gmail.com", "yeswehack", "alice")[0] is False
    assert validate_researcher_alias("alice+u2@intigriti.me", "intigriti", "alice")[0] is True
    assert validate_researcher_alias("bob+u2@intigriti.me", "intigriti", "alice")[0] is False
    assert validate_researcher_alias("alice+u1@wearehackerone.com", "hackerone", "alice")[0] is True
    assert validate_researcher_alias("alice+u1@bugcrowdninja.com", "bugcrowd", "alice")[0] is True

    # Default protected self-lockout paths block even when program scope didn't specify blocked_paths
    scope = {"include": ["app.example.com"], "exclude": [], "blocked_paths": []}
    checker = ScopeChecker(scope, compute_scope_hash(scope))
    for danger in ("/logout", "/LOGOUT", "/%6cogout", "/delete-account", "/revoke-all", "/signout"):
        dec = checker.check_url(f"https://app.example.com{danger}")
        assert dec.allowed is False and "self-lockout" in dec.reason
    assert checker.check_url("https://app.example.com/api/orders").allowed is True


def test_proxy_401_session_breaker_and_multipath_429_waf_freeze(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import asyncio
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import httpx
    from hackbot.surfaces.web.proxy import WebScopeProxy

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path in ("/ep1", "/ep2"):
                self.send_response(429)
                self.send_header("Content-Length", "22")
                self.end_headers()
                self.wfile.write(b'{"error":"rate limit"}')
            elif self.path == "/auth-fail":
                self.send_response(401)
                self.send_header("Content-Length", "18")
                self.end_headers()
                self.wfile.write(b'{"error":"unauth"}')
            else:
                self.send_response(200)
                self.send_header("Content-Length", "11")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        tid = hq.add_web_target(store, tmp_cfg, handle="cb-proxy", urls=[base_url])["target"]
        store.save_session(tid, "user_a", cookies={"sid": "valid"}, headers={}, status="valid")
        proxy = WebScopeProxy(store, tmp_cfg, tid, port=0, allow_local_fixture_scope=True)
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
                # 1. >= 3 consecutive 401s trip session_expired for user_a!
                for _ in range(3):
                    r = client.get(f"{base_url}/auth-fail", headers={"X-HB-Actor": "user_a"})
                    assert r.status_code == 401
                assert store.get_session(tid, "user_a")["status"] == "expired"
                blocked = client.get(f"{base_url}/orders", headers={"X-HB-Actor": "user_a"})
                assert blocked.status_code == 401 and "session_expired" in blocked.text

                # 2. Two distinct paths returning 429 within 60s escalate to 15-min host WAF freeze!
                assert client.get(f"{base_url}/ep1").status_code == 429
                assert proxy.guard.frozen_remaining("127.0.0.1") == 0.0
                assert client.get(f"{base_url}/ep2").status_code == 429
                assert proxy.guard.frozen_remaining("127.0.0.1") > 800.0
                frozen = client.get(f"{base_url}/orders")
                assert frozen.status_code == 429 and "waf_frozen" in frozen.text
        finally:
            loop.call_soon_threadsafe(holder["stop"].set)
            th.join(timeout=5.0)
    finally:
        srv.shutdown()
        srv.server_close()
