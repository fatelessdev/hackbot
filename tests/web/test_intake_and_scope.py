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
    _ANTI_AI_ALLOWED_RES,
    _normalize_catalog_entry,
    catalog_meta_path,
    catalog_staleness,
    classify_anti_ai,
    merge_anti_ai_status,
    search_catalog,
    show_catalog_program,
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
    assert manual["ok"] is True and manual["anti_ai_status"] == "unknown"
    assert "warning" not in manual
    assert any("anti_ai_status=unknown" in w for w in manual["warnings"])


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
    checker = ScopeChecker(scope, compute_scope_hash(scope), anti_ai_status="allowed")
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

    state = {"auth_expired": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path in ("/ep1", "/ep2", "/ep3", "/ep4"):
                self.send_response(429)
                self.send_header("Content-Length", "22")
                self.end_headers()
                self.wfile.write(b'{"error":"rate limit"}')
            elif self.path == "/other-domain":
                self.send_response(401)
                self.send_header("Content-Length", "18")
                self.end_headers()
                self.wfile.write(b'{"error":"unauth"}')
            elif self.path == "/auth-fail":
                if state["auth_expired"]:
                    self.send_response(401)
                    self.send_header("Content-Length", "18")
                    self.end_headers()
                    self.wfile.write(b'{"error":"unauth"}')
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", "11")
                    self.end_headers()
                    self.wfile.write(b'{"ok":true}')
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
                # 1a. Probing a different auth domain (never 2xx for user_a) does NOT falsely brick user_a!
                for _ in range(4):
                    r = client.get(f"{base_url}/other-domain", headers={"X-HB-Actor": "user_a"})
                    assert r.status_code == 401
                assert store.get_session(tid, "user_a")["status"] == "valid"

                # 1b. >= 3 consecutive 401s on a path where user_a previously got 2xx DOES trip session_expired!
                assert client.get(f"{base_url}/auth-fail", headers={"X-HB-Actor": "user_a"}).status_code == 200
                state["auth_expired"] = True
                for _ in range(3):
                    r = client.get(f"{base_url}/auth-fail", headers={"X-HB-Actor": "user_a"})
                    assert r.status_code == 401
                assert store.get_session(tid, "user_a")["status"] == "expired"
                blocked = client.get(f"{base_url}/orders", headers={"X-HB-Actor": "user_a"})
                assert blocked.status_code == 401 and "session_expired" in blocked.text
                assert blocked.headers.get("x-hb-proxy-error")

                # 2. First 3 distinct 429 paths step AIMD backoff without premature host lockout;
                #    4th distinct path within 60s escalates to 15-min host WAF freeze!
                assert client.get(f"{base_url}/ep1").status_code == 429
                assert proxy.guard.frozen_remaining("127.0.0.1") == 0.0
                assert proxy.guard.aimd_multiplier("127.0.0.1") == pytest.approx(0.5)
                assert client.get(f"{base_url}/ep2").status_code == 429
                assert proxy.guard.frozen_remaining("127.0.0.1") == 0.0
                assert proxy.guard.aimd_multiplier("127.0.0.1") == pytest.approx(0.25)
                assert client.get(f"{base_url}/ep3").status_code == 429
                assert proxy.guard.frozen_remaining("127.0.0.1") == 0.0
                assert client.get(f"{base_url}/ep4").status_code == 429
                assert proxy.guard.frozen_remaining("127.0.0.1") > 800.0
                frozen = client.get(f"{base_url}/orders")
                assert frozen.status_code == 429 and "waf_frozen" in frozen.text
        finally:
            loop.call_soon_threadsafe(holder["stop"].set)
            th.join(timeout=5.0)
    finally:
        srv.shutdown()
        srv.server_close()


def test_add_web_rps_self_lockout_policy_text_and_cloudflare_429(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import Path

    from hackbot.cli import build_parser
    from hackbot.gateway.server import RateAndWafGuard, classify_rate_or_waf
    from hackbot.surfaces.web.driver import compile_surface_dossier
    from hackbot.surfaces.web.scope import ScopeChecker

    # 1. CLI flags --max-rps and --allow-self-lockout parse cleanly
    parsed = build_parser().parse_args(
        [
            "hq",
            "add-web",
            "--handle",
            "lab-ferrymoor",
            "--platform",
            "other",
            "--url",
            "https://abc123.ctfbox.net",
            "--max-rps",
            "5.0",
            "--allow-self-lockout",
            "--policy-text",
            "Authorized lab: capture all 4 ordered BBCTF flags.",
        ]
    )
    assert parsed.max_rps == 5.0
    assert parsed.allow_self_lockout is True

    # 2. add_web_target persists max_rps, allow_self_lockout_paths, and policy_text
    res = hq.add_web_target(
        store,
        tmp_cfg,
        handle="lab-ferrymoor",
        platform="other",
        urls=["https://abc123.ctfbox.net"],
        policy_text="Authorized lab: capture all 4 ordered BBCTF flags.",
        max_rps=5.0,
        allow_self_lockout=True,
    )
    tid = str(res["target"])
    t = store.get_target(tid)
    assert t is not None
    prog = store.get_program(str(t["program_id"]))
    assert prog is not None
    assert float(prog["max_rps"]) == 5.0
    checker = ScopeChecker(str(prog["scope_json"]), str(prog["approved_scope_hash"]), anti_ai_status="allowed")
    assert checker.check_url("https://abc123.ctfbox.net/logout").allowed is True

    # 3. surface-dossier.md surfaces policy_text
    dossier = compile_surface_dossier(store, tid, Path(str(t["shared_folder"])))
    dossier_txt = dossier.read_text(encoding="utf-8")
    assert "Program Rules & Engagement Policy" in dossier_txt
    assert "capture all 4 ordered BBCTF flags" in dossier_txt

    # 4. vpn_mode unlocks global RPS alongside per-host RPS and HACKBOT_WAF_FREEZE_SECONDS is respected
    monkeypatch.setenv("HACKBOT_VPN_MODE", "1")
    monkeypatch.setenv("HACKBOT_WAF_FREEZE_SECONDS", "15")
    vpn_cfg = HackbotConfig(data_dir=tmp_cfg.data_dir, var_dir=tmp_cfg.var_dir, work_dir=tmp_cfg.work_dir)
    assert vpn_cfg.effective_host_rps(5.0) == 5.0
    assert vpn_cfg.effective_global_rps() == 10.0
    assert vpn_cfg.waf_freeze_seconds == 15
    guard = RateAndWafGuard(vpn_cfg)
    assert guard._global.rate == 10.0

    # 5. Cloudflare CDN pass-through headers on a plain 429 do NOT trigger instant waf_freeze;
    # genuine Cloudflare challenge markers still do.
    assert (
        classify_rate_or_waf(429, "Too Many Requests", {"server": "cloudflare", "cf-ray": "abc-SIN", "retry-after": "1"})
        == "endpoint_429"
    )
    assert (
        classify_rate_or_waf(429, "Rate limited", {"server": "cloudflare", "cf-mitigated": "challenge"})
        == "waf_freeze"
    )


def test_sync_diff_ledger_freshness_ev_and_search_filters(tmp_cfg: HackbotConfig) -> None:
    from hackbot.cli import HbClient, build_parser, dispatch
    from hackbot.surfaces.web.intake import load_catalog_ledger

    t0 = 1_750_000_000.0
    snap1 = {
        "yeswehack": [
            {
                "id": "steady-pay",
                "name": "Steady Pay",
                "bounty": True,
                "min_bounty": 200,
                "max_bounty": 5000,
                "reports_count": 50,
                "policy": "AI tools are allowed when researcher verifies findings.",
                "targets": {"in_scope": [{"target": "https://app.steady.test"}]},
            },
            {
                "id": "expand-pay",
                "name": "Expand Pay",
                "bounty": True,
                "min_bounty": 200,
                "max_bounty": 5000,
                "reports_count": 50,
                "policy": "AI tools are allowed when researcher verifies findings.",
                "targets": {"in_scope": [{"target": "https://app.expand.test"}]},
            },
        ],
        "intigriti": [
            {
                "id": "euro-shop",
                "name": "Euro Shop",
                "max_bounty": {"value": 10000, "currency": "EUR"},
                "min_bounty": {"value": 250, "currency": "EUR"},
                "managed_program": True,
                "policy": "Standard safe harbor.",
                "targets": {"in_scope": [{"target": "*.euroshop.test"}]},
            }
        ],
    }

    # 1. Cold-start first sync: all existing programs are baseline `normal`, NOT `hot`
    r1 = sync_catalog(tmp_cfg, fetcher=lambda plat, url: snap1.get(plat, []), platforms=("yeswehack", "intigriti"), now=t0)
    assert r1["ok"] is True
    assert set(r1["diff"]["cold_start_platforms"]) == {"yeswehack", "intigriti"}
    assert r1["diff"]["new_programs"] == 0

    s1 = search_catalog(tmp_cfg, now=t0)
    by_handle1 = {p["handle"]: p for p in s1["programs"]}
    assert all(p["freshness_tier"] == "normal" for p in s1["programs"])
    assert by_handle1["euro-shop"]["max_bounty"] == 10000.0
    assert by_handle1["euro-shop"]["min_bounty"] == 250.0
    assert by_handle1["euro-shop"]["bounty_currency"] == "EUR"
    assert by_handle1["euro-shop"]["managed"] is True
    assert by_handle1["steady-pay"]["reports_count"] == 50
    assert by_handle1["steady-pay"]["first_seen_at"] is not None
    assert by_handle1["steady-pay"]["ev_score"] == by_handle1["expand-pay"]["ev_score"]
    bd = by_handle1["steady-pay"]["ev_breakdown"]
    assert set(bd.keys()) == {"payout", "freshness", "competition", "anti_ai", "total"}
    assert bd["total"] == by_handle1["steady-pay"]["ev_score"]
    assert round(bd["payout"] + bd["freshness"] + bd["competition"] + bd["anti_ai"], 2) == bd["total"]

    ledger1 = load_catalog_ledger(tmp_cfg)
    assert ledger1["entries"]["yeswehack:steady-pay"]["prev_max_bounty"] == 5000.0
    assert ledger1["entries"]["yeswehack:steady-pay"]["prev_scope_hash"]

    # 2. Second sync (+2h): new program appears + existing program expands in_scope + euro-shop raises bounty
    t1 = t0 + 2 * 3600.0
    snap2 = {
        "yeswehack": [
            snap1["yeswehack"][0],  # steady-pay unchanged
            {
                **snap1["yeswehack"][1],
                "targets": {
                    "in_scope": [
                        {"target": "https://app.expand.test"},
                        {"target": "https://api-v2.expand.test"},
                    ]
                },
            },
            {
                "id": "brand-new",
                "name": "Brand New",
                "bounty": True,
                "min_bounty": 200,
                "max_bounty": 5000,
                "reports_count": 50,
                "policy": "AI tools are allowed when researcher verifies findings.",
                "targets": {"in_scope": [{"target": "https://new.test"}]},
            },
        ],
        "intigriti": [
            {
                **snap1["intigriti"][0],
                "max_bounty": {"value": 25000, "currency": "EUR"},
            }
        ],
    }
    r2 = sync_catalog(tmp_cfg, fetcher=lambda plat, url: snap2.get(plat, []), platforms=("yeswehack", "intigriti"), now=t1)
    assert r2["ok"] is True
    assert r2["diff"]["new_programs"] == 1
    assert r2["diff"]["scope_expansions"] == 1
    assert r2["diff"]["bounty_changes"] == 1

    s2 = search_catalog(tmp_cfg, platform="yeswehack", now=t1)
    by_handle2 = {p["handle"]: p for p in s2["programs"]}
    assert by_handle2["brand-new"]["freshness_tier"] == "hot"
    assert by_handle2["expand-pay"]["freshness_tier"] == "hot"
    assert by_handle2["steady-pay"]["freshness_tier"] == "normal"
    # Hot programs strictly outrank unchanged peer with identical payout and competition
    assert by_handle2["brand-new"]["ev_score"] > by_handle2["steady-pay"]["ev_score"]
    assert by_handle2["expand-pay"]["ev_score"] > by_handle2["steady-pay"]["ev_score"]
    assert s2["programs"][-1]["handle"] == "steady-pay"

    # Bounty hike without scope expansion classifies as `fresh`
    s2_int = search_catalog(tmp_cfg, platform="intigriti", now=t1)
    assert s2_int["programs"][0]["freshness_tier"] == "fresh"
    assert s2_int["programs"][0]["ev_score"] > by_handle1["euro-shop"]["ev_score"]

    # 3. Filters: --freshness, --min-bounty, --min-ev (both API and CLI dispatch)
    hot_only = search_catalog(tmp_cfg, freshness="hot", now=t1)
    assert {p["handle"] for p in hot_only["programs"]} == {"brand-new", "expand-pay"}

    high_bounty = search_catalog(tmp_cfg, min_bounty=15000, now=t1)
    assert [p["handle"] for p in high_bounty["programs"]] == ["euro-shop"]

    high_ev = search_catalog(tmp_cfg, min_ev=by_handle2["brand-new"]["ev_score"], now=t1)
    assert "steady-pay" not in {p["handle"] for p in high_ev["programs"]}

    parsed = build_parser().parse_args(
        ["intake", "search", "--platform", "yeswehack", "--min-bounty", "1000", "--min-ev", "5.0", "--freshness", "hot"]
    )
    assert parsed.min_bounty == 1000.0 and parsed.min_ev == 5.0 and parsed.freshness == "hot"
    cli_res = dispatch(parsed, HbClient(tmp_cfg.gateway_socket_path, cap_token=None), cfg=tmp_cfg)
    assert cli_res["ok"] is True

    # 4. Time decay: +5 days -> `fresh`; +65 days -> `stale`
    s_5d = search_catalog(tmp_cfg, platform="yeswehack", now=t1 + 5 * 86400.0)
    by_5d = {p["handle"]: p for p in s_5d["programs"]}
    assert by_5d["brand-new"]["freshness_tier"] == "fresh"
    assert by_5d["expand-pay"]["freshness_tier"] == "fresh"
    assert by_5d["steady-pay"]["freshness_tier"] == "normal"

    s_65d = search_catalog(tmp_cfg, platform="yeswehack", now=t1 + 65 * 86400.0)
    assert all(p["freshness_tier"] == "stale" for p in s_65d["programs"])


def test_rescore_queued_targets_pinning_active_guard_and_prohibited_flip(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.cli import HbClient, build_parser, dispatch
    from hackbot.surfaces.web.intake import rescore_queued_targets

    t0 = 1_750_100_000.0
    snap1 = {
        "yeswehack": [
            {
                "id": "alpha-app",
                "name": "Alpha App",
                "bounty": True,
                "max_bounty": 1000,
                "policy": "AI tools are allowed.",
                "targets": {"in_scope": [{"target": "https://alpha.test"}]},
            },
            {
                "id": "beta-app",
                "name": "Beta App",
                "bounty": True,
                "max_bounty": 10000,
                "policy": "AI tools are allowed.",
                "targets": {"in_scope": [{"target": "https://beta.test"}]},
            },
            {
                "id": "gamma-active",
                "name": "Gamma Active",
                "bounty": True,
                "max_bounty": 1000,
                "policy": "AI tools are allowed.",
                "targets": {"in_scope": [{"target": "https://gamma.test"}]},
            },
            {
                "id": "delta-pinned",
                "name": "Delta Pinned",
                "bounty": True,
                "max_bounty": 1000,
                "policy": "AI tools are allowed.",
                "targets": {"in_scope": [{"target": "https://delta.test"}]},
            },
            {
                "id": "omega-flip",
                "name": "Omega Flip",
                "bounty": True,
                "max_bounty": 2000,
                "policy": "AI tools are allowed.",
                "targets": {"in_scope": [{"target": "https://omega.test"}]},
            },
        ]
    }

    sync_catalog(tmp_cfg, fetcher=lambda plat, url: snap1.get(plat, []), platforms=("yeswehack",), now=t0)

    # Onboard targets: catalog targets get catalog-derived ev_score & freshness_tier (not hardcoded 5.0)
    a = hq.add_web_target(store, tmp_cfg, from_catalog="alpha-app", platform="yeswehack")
    b = hq.add_web_target(store, tmp_cfg, from_catalog="beta-app", platform="yeswehack")
    g = hq.add_web_target(store, tmp_cfg, from_catalog="gamma-active", platform="yeswehack")
    d = hq.add_web_target(store, tmp_cfg, from_catalog="delta-pinned", platform="yeswehack", ev_score=9.5)
    o = hq.add_web_target(store, tmp_cfg, from_catalog="omega-flip", platform="yeswehack")
    m = hq.add_web_target(store, tmp_cfg, platform="yeswehack", handle="manual-vip", urls=["https://vip.test"])

    assert a["ev_pinned"] is False and b["ev_pinned"] is False
    assert b["ev_score"] > a["ev_score"]
    assert a["ev_score"] != hq.OPERATOR_EV and b["ev_score"] != hq.OPERATOR_EV
    assert d["ev_pinned"] is True and d["ev_score"] == 9.5
    assert m["ev_pinned"] is True and m["ev_score"] == hq.OPERATOR_EV

    # Mark gamma-active as actively scouting
    store.set_target_status(g["target"], "scouting")
    gamma_before = float(store.get_target(g["target"])["ev_score"])

    # Before sync 2, beta-app outranks alpha-app
    queued_before = [str(r["target_id"]) for r in store.list_targets(status="queued")]
    assert queued_before.index(b["target"]) < queued_before.index(a["target"])

    # Sync 2 (+3h): alpha-app raises bounty to 50k and expands scope (becomes hot!),
    # gamma-active & delta-pinned also expand scope, omega-flip flips policy to prohibited.
    t1 = t0 + 3 * 3600.0
    snap2 = {
        "yeswehack": [
            {
                **snap1["yeswehack"][0],
                "max_bounty": 50000,
                "targets": {"in_scope": [{"target": "https://alpha.test"}, {"target": "https://api.alpha.test"}]},
            },
            snap1["yeswehack"][1],  # beta-app unchanged
            {
                **snap1["yeswehack"][2],
                "max_bounty": 50000,
                "targets": {"in_scope": [{"target": "https://gamma.test"}, {"target": "https://new.gamma.test"}]},
            },
            {
                **snap1["yeswehack"][3],
                "max_bounty": 50000,
                "targets": {"in_scope": [{"target": "https://delta.test"}, {"target": "https://new.delta.test"}]},
            },
            {
                **snap1["yeswehack"][4],
                "max_bounty": 50000,
                "policy": "Zero tolerance for AI-generated reports; do not use AI tools.",
            },
        ]
    }
    r2 = sync_catalog(tmp_cfg, fetcher=lambda plat, url: snap2.get(plat, []), platforms=("yeswehack",), now=t1)
    assert r2["diff"]["anti_ai_prohibited_flips"] == 1

    # Run rescore
    rescored = rescore_queued_targets(store, tmp_cfg, now=t1)
    assert rescored["ok"] is True
    assert rescored["skipped_active"] == 1
    assert rescored["skipped_pinned"] == 2  # delta-pinned + manual-vip
    assert [f["target_id"] for f in rescored["flagged_prohibited"]] == [o["target"]]

    # Verify alpha-app promoted above beta-app in HuntStore.list_targets() immediately
    alpha_row = store.get_target(a["target"])
    assert alpha_row["freshness_tier"] == "hot"
    assert float(alpha_row["ev_score"]) > float(store.get_target(b["target"])["ev_score"])
    queued_after = [str(r["target_id"]) for r in store.list_targets(status="queued")]
    assert queued_after.index(a["target"]) < queued_after.index(b["target"])

    # Active and pinned targets untouched
    assert float(store.get_target(g["target"])["ev_score"]) == gamma_before
    assert float(store.get_target(d["target"])["ev_score"]) == 9.5
    assert float(store.get_target(m["target"])["ev_score"]) == hq.OPERATOR_EV

    # Fail-closed Anti-AI flip: omega-flip paused, ev_score=0.0, anti_ai_status='prohibited'
    omega_row = store.get_target(o["target"])
    assert omega_row["status"] == "paused"
    assert float(omega_row["ev_score"]) == 0.0
    assert store.get_program(str(omega_row["program_id"]))["anti_ai_status"] == "prohibited"

    # CLI `hb intake rescore` and `hb hq add-web --ev-score` parse & dispatch cleanly
    p_rescore = build_parser().parse_args(["intake", "rescore"])
    cli_rescore = dispatch(p_rescore, HbClient(tmp_cfg.gateway_socket_path, cap_token=None), cfg=tmp_cfg)
    assert cli_rescore["ok"] is True

    # Passing store to sync_catalog automatically rescores queued catalog targets
    t2 = t1 + 3600.0
    snap3 = {
        "yeswehack": [
            snap2["yeswehack"][0],
            {
                **snap2["yeswehack"][1],
                "targets": {"in_scope": [{"target": "https://beta.test"}, {"target": "https://new-api.beta.test"}]},
            },
            snap2["yeswehack"][2],
            snap2["yeswehack"][3],
            snap2["yeswehack"][4],
        ]
    }
    r3 = sync_catalog(tmp_cfg, fetcher=lambda plat, url: snap3.get(plat, []), platforms=("yeswehack",), now=t2, store=store)
    assert r3["ok"] is True
    assert r3["rescore"]["updated_count"] >= 1
    assert store.get_target(b["target"])["freshness_tier"] == "hot"

    p_add = build_parser().parse_args(
        ["hq", "add-web", "--from-catalog", "alpha-app", "--ev-score", "8.75", "--freshness-tier", "hot"]
    )
    assert p_add.ev_score == 8.75 and p_add.freshness_tier == "hot"

    # Explicit --freshness-tier override on catalog & manual targets pins ev_pinned=1 and rejects invalid tiers
    tier_only = hq.add_web_target(
        store,
        tmp_cfg,
        from_catalog="beta-app",
        platform="yeswehack",
        name="beta-tier-pinned",
        freshness_tier="hot",
    )
    assert tier_only["ev_pinned"] is True
    assert tier_only["freshness_tier"] == "hot"
    assert tier_only["ev_score"] > b["ev_score"]

    manual_override = hq.add_web_target(
        store,
        tmp_cfg,
        platform="yeswehack",
        handle="manual-hot",
        urls=["https://hot.manual.test"],
        ev_score=8.25,
        freshness_tier="hot",
    )
    assert manual_override["ev_pinned"] is True
    assert manual_override["ev_score"] == 8.25
    assert manual_override["freshness_tier"] == "hot"

    with pytest.raises(ValueError, match="invalid freshness_tier"):
        hq.add_web_target(
            store,
            tmp_cfg,
            platform="yeswehack",
            handle="bad-tier",
            urls=["https://bad.test"],
            freshness_tier="blazing",
        )

    # Even an operator-pinned queued catalog target MUST pause & zero EV if sync flips its policy to prohibited
    pinned_flip = hq.add_web_target(
        store,
        tmp_cfg,
        from_catalog="beta-app",
        platform="yeswehack",
        name="beta-pinned-flip",
        ev_score=9.9,
        freshness_tier="hot",
    )
    assert pinned_flip["ev_pinned"] is True
    # Point program handle to beta-app while flipping beta-app to prohibited on sync 4
    t3 = t2 + 3600.0
    snap4 = {
        "yeswehack": [
            {
                **snap3["yeswehack"][0],
            },
            {
                **snap3["yeswehack"][1],
                "policy": "Zero tolerance for AI-generated reports; do not use AI tools.",
            },
            snap3["yeswehack"][2],
            snap3["yeswehack"][3],
            snap3["yeswehack"][4],
        ]
    }
    # Link beta-pinned-flip's program handle to beta-app so rescore matches it
    store.conn.execute(
        "UPDATE programs SET handle = 'beta-app' WHERE program_id = ?",
        (pinned_flip["program"],),
    )
    store.conn.commit()
    r4 = sync_catalog(tmp_cfg, fetcher=lambda plat, url: snap4.get(plat, []), platforms=("yeswehack",), now=t3, store=store)
    assert r4["ok"] is True
    flagged_ids = {f["target_id"] for f in r4["rescore"]["flagged_prohibited"]}
    assert {b["target"], pinned_flip["target"]}.issubset(flagged_ids)
    pf_row = store.get_target(pinned_flip["target"])
    assert pf_row["status"] == "paused"
    assert float(pf_row["ev_score"]) == 0.0
    assert store.get_program(str(pf_row["program_id"]))["anti_ai_status"] == "prohibited"


def test_search_catalog_anti_ai_sort_order_and_prohibited_breakdown(tmp_cfg: HackbotConfig) -> None:
    t0 = 1_750_200_000.0
    sample = {
        "yeswehack": [
            {
                "id": "z-prohibited-huge",
                "name": "Prohibited Huge",
                "bounty": True,
                "max_bounty": 100000,
                "policy": "Zero tolerance for AI-generated reports; do not use AI tools.",
                "targets": {"in_scope": [{"target": "https://prohib.test"}]},
            },
            {
                "id": "y-unknown-large",
                "name": "Unknown Large",
                "bounty": True,
                "max_bounty": 50000,
                "policy": "Standard safe harbor policy.",
                "targets": {"in_scope": [{"target": "https://unknown.test"}]},
            },
            {
                "id": "x-restricted-mid",
                "name": "Restricted Mid",
                "bounty": True,
                "max_bounty": 2000,
                "policy": "Researchers must disclose AI usage in submissions.",
                "targets": {"in_scope": [{"target": "https://restricted.test"}]},
            },
            {
                "id": "w-allowed-small",
                "name": "Allowed Small",
                "bounty": True,
                "max_bounty": 500,
                "policy": "AI tools are allowed when researcher verifies findings.",
                "targets": {"in_scope": [{"target": "https://allowed.test"}]},
            },
        ]
    }
    sync_catalog(tmp_cfg, fetcher=lambda plat, url: sample.get(plat, []), platforms=("yeswehack",), now=t0)
    res = search_catalog(tmp_cfg, platform="yeswehack", now=t0)
    statuses = [p["anti_ai_status"] for p in res["programs"]]
    assert statuses == ["allowed", "restricted", "unknown", "prohibited"]
    prohib = res["programs"][-1]
    assert prohib["ev_score"] == 0.0
    assert prohib["ev_breakdown"] == {
        "payout": 0.0,
        "freshness": 0.0,
        "competition": 0.0,
        "anti_ai": 0.0,
        "total": 0.0,
    }


def test_transparent_catalog_metadata_ranking_show_and_long_policy_refusal(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Any
) -> None:
    from hackbot.cli import HbClient, HbError, build_parser, dispatch, main

    long_prefix = "Standard safe harbor rules and scope overview. " * 100  # > 4,500 chars
    assert len(long_prefix) > 4000
    long_prohibited_policy = long_prefix + "\nDo not use AI tools or automated scanners on this program."

    sample = {
        "yeswehack": [
            {
                "id": "prog-unknown",
                "name": "Unknown Corp",
                "url": "https://yeswehack.com/programs/prog-unknown",
                "bounty": True,
                "policy": "",
                "targets": {"in_scope": [{"target": "https://a.unknown.test"}, {"target": "https://b.unknown.test"}]},
            },
            {
                "id": "prog-restricted",
                "name": "Restricted Corp",
                "url": "https://yeswehack.com/programs/prog-restricted",
                "bounty": True,
                "policy": "Researchers must disclose AI usage in all reports.",
                "targets": {"in_scope": [{"target": "https://app.restricted.test"}]},
            },
            {
                "id": "prog-allowed",
                "name": "Allowed Corp",
                "url": "https://yeswehack.com/programs/prog-allowed",
                "bounty": True,
                "policy": "AI tools are allowed when manually verified.",
                "targets": {"in_scope": [{"target": "https://app.allowed.test"}]},
            },
            {
                "id": "prog-long-ban",
                "name": "Long Ban Corp",
                "url": "https://yeswehack.com/programs/prog-long-ban",
                "bounty": True,
                "policy": long_prohibited_policy,
                "targets": {
                    "in_scope": [{"target": "https://app.longban.test"}],
                    "out_of_scope": [{"target": "https://status.longban.test"}],
                },
            },
        ]
    }

    res = sync_catalog(tmp_cfg, fetcher=lambda plat, url: sample.get(plat, []), platforms=("yeswehack",))
    assert res["ok"] is True

    # 1. Stored catalog JSON keeps untruncated policy_text and policy_length > 4000
    stored = json.loads((tmp_cfg.data_dir / "catalog" / "yeswehack.json").read_text(encoding="utf-8"))
    long_entry = next(r for r in stored if r["handle"] == "prog-long-ban")
    assert long_entry["policy_text"] == long_prohibited_policy
    assert long_entry["policy_length"] == len(long_prohibited_policy)
    assert long_entry["policy_length"] > 4000
    assert long_entry["anti_ai_status"] == "prohibited"
    assert long_entry["anti_ai_hits"]

    # 2. Ranking order: allowed -> restricted -> unknown -> prohibited, with full metadata on every row
    found = search_catalog(tmp_cfg, platform="yeswehack")
    handles = [p["handle"] for p in found["programs"]]
    assert handles == ["prog-allowed", "prog-restricted", "prog-unknown", "prog-long-ban"]
    by_handle = {p["handle"]: p for p in found["programs"]}
    assert by_handle["prog-allowed"]["url"] == "https://yeswehack.com/programs/prog-allowed"
    assert by_handle["prog-allowed"]["anti_ai_hits"]
    assert by_handle["prog-allowed"]["policy_present"] is True
    assert by_handle["prog-allowed"]["verification_required"] is False

    assert by_handle["prog-restricted"]["url"] == "https://yeswehack.com/programs/prog-restricted"
    assert by_handle["prog-restricted"]["anti_ai_hits"]
    assert by_handle["prog-restricted"]["policy_present"] is True
    assert by_handle["prog-restricted"]["verification_required"] is True

    assert by_handle["prog-unknown"]["url"] == "https://yeswehack.com/programs/prog-unknown"
    assert by_handle["prog-unknown"]["anti_ai_hits"] == []
    assert by_handle["prog-unknown"]["policy_present"] is False
    assert by_handle["prog-unknown"]["verification_required"] is True

    # 3. --anti-ai filter in search_catalog and CLI
    restricted_only = search_catalog(tmp_cfg, platform="yeswehack", anti_ai="restricted")
    assert [p["handle"] for p in restricted_only["programs"]] == ["prog-restricted"]
    args_search = build_parser().parse_args(["intake", "search", "--platform", "yeswehack", "--anti-ai", "restricted"])
    cli_search = dispatch(args_search, HbClient(tmp_cfg.gateway_socket_path), tmp_cfg)
    assert cli_search["ok"] is True
    assert [p["handle"] for p in cli_search["programs"]] == ["prog-restricted"]

    # 4. hb intake show returns full untruncated policy_text, url, hits, scope lists; missing exits cleanly
    shown = show_catalog_program(tmp_cfg, "prog-long-ban", platform="yeswehack")
    assert shown["ok"] is True
    assert shown["url"] == "https://yeswehack.com/programs/prog-long-ban"
    assert shown["anti_ai_status"] == "prohibited"
    assert shown["anti_ai_hits"]
    assert shown["in_scope"] == ["https://app.longban.test"]
    assert shown["out_of_scope"] == ["https://status.longban.test"]
    assert shown["policy_text"] == long_prohibited_policy
    assert shown["policy_length"] == len(long_prohibited_policy)

    args_show = build_parser().parse_args(["intake", "show", "prog-long-ban", "--platform", "yeswehack"])
    cli_show = dispatch(args_show, HbClient(tmp_cfg.gateway_socket_path), tmp_cfg)
    assert cli_show["policy_text"] == long_prohibited_policy

    args_missing = build_parser().parse_args(["intake", "show", "does-not-exist"])
    with pytest.raises(HbError, match="not found in local catalog"):
        dispatch(args_missing, HbClient(tmp_cfg.gateway_socket_path), tmp_cfg)

    # Host-only guard for hb intake show
    sandbox_client = HbClient(tmp_cfg.gateway_socket_path, cap_token="tok_sandbox")
    with pytest.raises(HbError, match="host"):
        dispatch(args_show, sandbox_client, tmp_cfg)

    # 5. Prohibition phrase after char 4,000 refuses onboarding with matched phrase and program url
    with pytest.raises(ValueError) as exc_info:
        hq.add_web_target(store, tmp_cfg, from_catalog="prog-long-ban", platform="yeswehack")
    err_msg = str(exc_info.value)
    assert "prohibits AI" in err_msg
    assert "https://yeswehack.com/programs/prog-long-ban" in err_msg
    assert "Do not use AI tools" in err_msg

    # 6. Stale catalog + restricted/unknown program emits BOTH warnings without suppression
    meta = json.loads(catalog_meta_path(tmp_cfg).read_text(encoding="utf-8"))
    meta["synced_at"] = "2020-01-01T00:00:00Z"
    catalog_meta_path(tmp_cfg).write_text(json.dumps(meta), encoding="utf-8")

    stale_added = hq.add_web_target(store, tmp_cfg, from_catalog="prog-restricted", platform="yeswehack")
    assert stale_added["ok"] is True
    assert "warning" not in stale_added
    assert stale_added["url"] == "https://yeswehack.com/programs/prog-restricted"
    assert stale_added["anti_ai_hits"]
    assert len(stale_added["warnings"]) == 2
    assert any("catalog is stale" in w for w in stale_added["warnings"])
    assert any(
        "anti_ai_status=restricted" in w and "https://yeswehack.com/programs/prog-restricted" in w
        for w in stale_added["warnings"]
    )

    # 7. hb hq add-web --policy-file reads file, classifies Anti-AI, and persists to SQLite programs.policy_text
    policy_path = tmp_path / "live-policy.txt"
    live_policy = "Live portal policy: Researchers must disclose AI assistance in submissions."
    policy_path.write_text(live_policy, encoding="utf-8")
    args_pf = build_parser().parse_args(
        [
            "hq",
            "add-web",
            "--from-catalog",
            "prog-unknown",
            "--platform",
            "yeswehack",
            "--policy-file",
            str(policy_path),
        ]
    )
    pf_out = dispatch(args_pf, HbClient(tmp_cfg.gateway_socket_path), tmp_cfg)
    assert pf_out["ok"] is True
    assert pf_out["anti_ai_status"] == "restricted"
    assert pf_out["anti_ai_hits"]
    assert pf_out["url"] == "https://yeswehack.com/programs/prog-unknown"
    assert len(pf_out["warnings"]) == 2
    # Verify persisted to SQLite programs.policy_text (using the store created by dispatch at tmp_cfg.db_path)
    verify_store = HuntStore(tmp_cfg.db_path, config=tmp_cfg)
    try:
        prog = verify_store.get_program(str(pf_out["program"]))
        assert prog is not None
        assert prog["policy_text"] == live_policy
        assert prog["anti_ai_status"] == "restricted"
    finally:
        verify_store.close()

    # Prohibited --policy-file refuses onboarding cleanly
    ban_path = tmp_path / "ban-policy.txt"
    ban_path.write_text("AI-generated reports are strictly prohibited.", encoding="utf-8")
    with pytest.raises(ValueError, match="prohibits AI"):
        hq.add_web_target(
            store,
            tmp_cfg,
            handle="manual-banned",
            platform="yeswehack",
            urls=["https://banned.test"],
            policy_file=ban_path,
        )

    # Clean non-zero exit from CLI main() when show handle is missing
    assert main(["intake", "show", "nonexistent-handle-xyz"]) == 1


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("No automated testing is allowed.", "prohibited"),
        ("No automated scanning or vulnerability scanners.", "prohibited"),
        ("Do not use automated tools on production targets.", "prohibited"),
        ("Automated testing is not permitted on this program.", "prohibited"),
        ("Automated scanning is strictly prohibited.", "prohibited"),
        ("AI reports are forbidden.", "prohibited"),
        ("AI agents are not allowed.", "prohibited"),
        ("AI tools are banned for all submissions.", "prohibited"),
        ("AI-assisted research is welcome, but automated scanning is prohibited.", "prohibited"),
        ("AI tools are allowed for note-taking. No automated testing is allowed.", "prohibited"),
        ("Never are AI tools permitted in this program.", "prohibited"),
        ("Automated testing is allowed with rate limits.", "allowed"),
        ("Standard policy. AI tools are permitted when manually verified.", "allowed"),
    ],
)
def test_anti_ai_classifier_hardened_and_negation_guard(text: str, expected: str) -> None:
    status, hits = classify_anti_ai(text)
    assert status == expected
    assert hits


@pytest.mark.parametrize(
    "negated_clause",
    [
        "No automated testing is allowed.",
        "Never is automated testing allowed.",
        "We do not say AI tools are allowed.",
        "We prohibit cases where automated testing is permitted.",
        "This program forbids AI tools and automated testing is welcome only nowhere.",
    ],
)
def test_anti_ai_allowed_regex_rejects_negated_clauses(negated_clause: str) -> None:
    assert not any(pat.search(negated_clause) for pat in _ANTI_AI_ALLOWED_RES)


def test_merge_anti_ai_status_strict_precedence() -> None:
    assert merge_anti_ai_status() == ("unknown", [])
    assert merge_anti_ai_status(("unknown", []), ("allowed", ["AI tools are allowed"])) == (
        "allowed",
        ["AI tools are allowed"],
    )
    assert merge_anti_ai_status(("allowed", ["AI tools are allowed"]), ("restricted", ["must disclose AI"])) == (
        "restricted",
        ["must disclose AI"],
    )
    assert merge_anti_ai_status(
        ("allowed", ["AI tools are allowed"]),
        ("prohibited", ["no automated testing"]),
        ("restricted", ["must disclose AI"]),
        ("prohibited", ["no automated testing", "AI agents are banned"]),
    ) == ("prohibited", ["no automated testing", "AI agents are banned"])


def test_normalize_catalog_entry_flat_targets_fallback() -> None:
    flat_no_targets = _normalize_catalog_entry(
        "yeswehack",
        {
            "id": "flat-app",
            "name": "Flat App",
            "in_scope": ["https://app.flat.test", {"target": "https://api.flat.test"}],
            "out_of_scope": ["status.flat.test", {"asset_identifier": "legacy.flat.test"}],
        },
    )
    assert flat_no_targets["in_scope"] == ["https://app.flat.test", "https://api.flat.test"]
    assert flat_no_targets["out_of_scope"] == ["status.flat.test", "legacy.flat.test"]

    empty_targets_dict = _normalize_catalog_entry(
        "hackerone",
        {
            "handle": "empty-targets",
            "targets": {},
            "in_scope": ["https://a.example.test"],
            "out_of_scope": ["https://exclude.example.test"],
        },
    )
    assert empty_targets_dict["in_scope"] == ["https://a.example.test"]
    assert empty_targets_dict["out_of_scope"] == ["https://exclude.example.test"]

    partial_targets_dict = _normalize_catalog_entry(
        "bugcrowd",
        {
            "handle": "partial-targets",
            "targets": {"in_scope": [{"target": "https://nested.example.test"}]},
            "out_of_scope": ["https://top-level-exclude.example.test"],
        },
    )
    assert partial_targets_dict["in_scope"] == ["https://nested.example.test"]
    assert partial_targets_dict["out_of_scope"] == ["https://top-level-exclude.example.test"]


def test_add_web_target_preserves_full_policy_status_and_unions_excludes(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    long_policy = (
        "AI tools are allowed for note taking.\n"
        + ("Standard safe harbor rules apply. " * 140)
        + "\nNo automated testing is allowed on this program."
    )
    assert len(long_policy) > 4500

    sample = {
        "yeswehack": [
            {
                "id": "truncated-ban",
                "name": "Truncated Ban",
                "bounty": True,
                "policy": long_policy,
                "targets": {"in_scope": [{"target": "https://app.truncated.test"}]},
            },
            {
                "id": "union-scope",
                "name": "Union Scope",
                "bounty": True,
                "policy": "AI tools are allowed when researcher verifies findings.",
                "targets": {
                    "in_scope": [{"target": "https://app.union.test"}],
                    "out_of_scope": [{"target": "status.union.test"}, {"target": "legacy.union.test"}],
                },
            },
        ]
    }
    sync_res = sync_catalog(tmp_cfg, fetcher=lambda plat, url: sample[plat], platforms=("yeswehack",))
    assert sync_res["ok"] is True

    # 1. Full-policy prohibition past 4,000-char truncation still refuses registration even with benign operator policy
    with pytest.raises(ValueError, match="prohibits AI"):
        hq.add_web_target(
            store,
            tmp_cfg,
            from_catalog="truncated-ban",
            platform="yeswehack",
            policy_text="AI tools are allowed.",
        )

    # allow_prohibited bypass was removed; prohibited programs cannot be registered
    with pytest.raises(TypeError, match="allow_prohibited"):
        hq.add_web_target(
            store,
            tmp_cfg,
            from_catalog="truncated-ban",
            platform="yeswehack",
            allow_prohibited=True,  # type: ignore[call-arg]
        )

    # 2. Operator policy_text prohibition blocks an otherwise allowed catalog entry
    with pytest.raises(ValueError, match="prohibits AI"):
        hq.add_web_target(
            store,
            tmp_cfg,
            from_catalog="union-scope",
            platform="yeswehack",
            policy_text="Do not use AI agents.",
        )

    # 3. Passing --exclude unions and deduplicates with catalog out_of_scope in order
    added = hq.add_web_target(
        store,
        tmp_cfg,
        from_catalog="union-scope",
        platform="yeswehack",
        excludes=["legacy.union.test", "admin.union.test", "admin.union.test"],
    )
    prog = store.get_program(str(added["program"]))
    assert prog is not None
    scope = json.loads(str(prog["scope_json"]))
    assert scope["exclude"] == ["status.union.test", "legacy.union.test", "admin.union.test"]


def test_sync_catalog_preserves_staleness_on_total_failure_and_handles_partial_sync(tmp_cfg: HackbotConfig) -> None:
    def _always_fail(plat: str, url: str) -> Any:
        raise RuntimeError(f"{plat} unreachable")

    # 1. First-ever sync fails completely -> synced_at is None and catalog_staleness is (True, None)
    first = sync_catalog(tmp_cfg, fetcher=_always_fail, platforms=("yeswehack", "intigriti"))
    assert first["ok"] is False
    assert first["synced_at"] is None
    assert first["counts"] == {}
    assert set(first["errors"].keys()) == {"yeswehack", "intigriti"}
    assert catalog_staleness(tmp_cfg) == (True, None)

    # 2. Seed an old (stale) synced_at in meta.json, then fail all fetches -> prior synced_at preserved
    old_ts = "2020-01-01T00:00:00Z"
    catalog_meta_path(tmp_cfg).write_text(
        json.dumps({"synced_at": old_ts, "counts": {"yeswehack": 1}, "errors": {}}),
        encoding="utf-8",
    )
    stale_before, age_before = catalog_staleness(tmp_cfg)
    assert stale_before is True and age_before is not None and age_before > 6.0

    failed_again = sync_catalog(tmp_cfg, fetcher=_always_fail, platforms=("yeswehack", "intigriti"))
    assert failed_again["ok"] is False
    assert failed_again["synced_at"] == old_ts
    meta_after = json.loads(catalog_meta_path(tmp_cfg).read_text(encoding="utf-8"))
    assert meta_after["synced_at"] == old_ts
    stale_after, age_after = catalog_staleness(tmp_cfg)
    assert stale_after is True and age_after is not None and age_after > 6.0

    # 3. Partial sync (one succeeds, one fails) -> ok=False, errors recorded, synced_at refreshed
    def _partial(plat: str, url: str) -> Any:
        if plat == "yeswehack":
            return [{"id": "ok-prog", "in_scope": ["https://ok.test"]}]
        raise RuntimeError("intigriti down")

    partial = sync_catalog(tmp_cfg, fetcher=_partial, platforms=("yeswehack", "intigriti"))
    assert partial["ok"] is False
    assert partial["counts"] == {"yeswehack": 1}
    assert "intigriti" in partial["errors"]
    assert partial["synced_at"] is not None and partial["synced_at"] != old_ts
    stale_partial, age_partial = catalog_staleness(tmp_cfg)
    assert stale_partial is False and age_partial is not None and age_partial < 1.0
