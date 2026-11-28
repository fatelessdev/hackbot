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


def test_single_endpoint_429_cooldown_vs_waf_freeze_and_401_session_breaker(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    seed_web_target(store)
    tok = seed_run(store, run_id="run_cb", role="web_deep")
    store.save_session("tgt_gw", "user_a", cookies={"sid": "valid_cookie"}, headers={}, status="valid")
    clock = [1000.0]

    def fake_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        if url.endswith("/burst-ep"):
            return {"status": 429, "headers": {"Retry-After": "60"}, "body": '{"error":"slow down"}'}
        if url.endswith("/auth-fail"):
            return {"status": 401, "headers": {}, "body": '{"error":"unauthorized"}'}
        if url.endswith("/waf-hit"):
            return {"status": 403, "headers": {}, "body": "<title>Attention Required! | Cloudflare</title>"}
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok":true}'}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=fake_http, clock=lambda: clock[0], dns_resolver=_public, notifier=lambda *a: None)

    # 1. Plain app 429 triggers 60s single-endpoint cooldown WITHOUT freezing sibling endpoints!
    r429 = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/burst-ep", "actor": "user_a"})
    assert r429["ok"] is False and r429["error"] == "endpoint_rate_limited"
    clock[0] += 5.0
    # Same endpoint blocked during 60s cooldown
    r_again = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/burst-ep", "actor": "user_a"})
    assert r_again["ok"] is False and r_again["error"] == "endpoint_rate_limited"
    # Sibling endpoint STILL succeeds!
    r_sib = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/orders", "actor": "user_a"})
    assert r_sib["ok"] is True and r_sib["status"] == 200

    # After 65s, endpoint cooldown expires
    clock[0] += 65.0

    # 2. >= 3 consecutive 401s trip `session_expired` circuit breaker for actor
    for i in range(3):
        clock[0] += 5.0
        r = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/auth-fail", "actor": "user_a"})
        assert r["status"] == 401
        if i == 2:
            assert "SESSION_EXPIRED:user_a" in r["signals"]
    assert store.get_session("tgt_gw", "user_a")["status"] == "expired"
    clock[0] += 5.0
    blocked = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/orders", "actor": "user_a"})
    assert blocked["ok"] is False and "session_expired" in blocked["error"]

    # 3. WAF challenge freezes entire host for 15 minutes
    store.save_session("tgt_gw", "user_a", cookies={"sid": "refreshed"}, headers={}, status="valid")
    clock[0] += 5.0
    waf = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/waf-hit", "actor": "user_a"})
    assert waf["ok"] is False and waf["error"] == "waf_frozen"
    clock[0] += 5.0
    frozen = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/orders", "actor": "user_a"})
    assert frozen["ok"] is False and frozen["error"] == "waf_frozen"


def test_multipath_429_escalates_to_waf_freeze_and_via_browser_and_login_redirect(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    seed_web_target(store)
    tok = seed_run(store, run_id="run_mp429", role="web_deep")
    store.save_session("tgt_gw", "user_a", cookies={"sid": "ok"}, headers={}, status="valid")
    clock = [2000.0]

    def fake_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        if url.endswith("/ep1") or url.endswith("/ep2"):
            return {"status": 429, "headers": {}, "body": '{"error":"rate limited"}'}
        if url.endswith("/redir-login"):
            return {"status": 302, "headers": {"Location": "https://api.example.com/login"}, "body": ""}
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok":true}'}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=fake_http, clock=lambda: clock[0], dns_resolver=_public, notifier=lambda *a: None)

    # First path 429 -> endpoint cooldown only
    r1 = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/ep1", "actor": "user_a"})
    assert r1["ok"] is False and r1["error"] == "endpoint_rate_limited"
    clock[0] += 5.0
    # Second distinct path 429 within 60s -> escalates to 15-min host WAF freeze!
    r2 = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/ep2", "actor": "user_a"})
    assert r2["ok"] is False and r2["error"] == "waf_frozen"
    clock[0] += 5.0
    assert gw.guard.frozen_remaining("api.example.com") > 800.0

    # Fast-forward past 15-min freeze and verify 3x login redirect trips session_expired
    clock[0] += 950.0
    for i in range(3):
        clock[0] += 5.0
        rr = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/redir-login", "actor": "user_a", "follow_redirects": False})
        assert rr["status"] == 302
        if i == 2:
            assert "SESSION_EXPIRED:user_a" in rr["signals"]
    assert store.get_session("tgt_gw", "user_a")["status"] == "expired"

    # --via-browser fallback routes cleanly through BrowserABroker.run_action
    store.save_session("tgt_gw", "user_a", cookies={"sid": "fresh"}, headers={}, status="valid")
    clock[0] += 5.0
    vb = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/orders", "actor": "user_a", "via_browser": True})
    assert vb["ok"] is True and vb["flow_ids"]
