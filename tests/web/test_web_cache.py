"""Unit and gateway tests for host cache headers, deterministic cache signals, bb-web-cache routing,
and cache-buster-isolated cache-poison / cache-deception sweep probes."""

from __future__ import annotations

import gzip
import json
import socket
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

import pytest

from hackbot.cli import build_parser
from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Observation
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, sha256_text, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web.proxy import WebScopeProxy
from hackbot.surfaces.web.sweep import ParameterSweeper
from tests.seed import seed_run, seed_web_target

REPO_ROOT = Path(__file__).resolve().parents[2]


def _public(host: str, port: int, **_: Any) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _mkgw(
    store: HuntStore,
    cfg: HackbotConfig,
    *,
    http: Callable[..., dict[str, Any]] | None = None,
    clock_step: float = 5.0,
) -> GatewayHandler:
    tick = [1000.0]

    def clock() -> float:
        tick[0] += clock_step
        return tick[0]

    return GatewayHandler(
        store,
        config=cfg,
        http_transport=http,
        clock=clock,
        allow_local_fixture_scope=True,
        dns_resolver=_public,
    )


# --------------------------------------------------------------------------- 1. Receipt header visibility
def test_filter_security_headers_and_compact_receipt_retain_cache_headers_under_1500b(tmp_path: Path) -> None:
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        "CF-Cache-Status": "HIT",
        "X-Cache": "HIT from cloudfront",
        "X-Cache-Hits": "4",
        "Age": "120",
        "Vary": "Accept-Encoding",
        "Surrogate-Control": "max-age=600",
        "CDN-Cache-Control": "max-age=300",
        "CF-Ray": "89abcdef-SJC",
        "X-Powered-By": "Express",
    }
    filtered = web_ops.filter_security_headers(headers)
    low_keys = {k.lower() for k in filtered}
    for expected in (
        "cf-cache-status",
        "x-cache",
        "x-cache-hits",
        "age",
        "vary",
        "surrogate-control",
        "cdn-cache-control",
    ):
        assert expected in low_keys
    assert "cf-ray" not in low_keys
    assert "x-powered-by" not in low_keys

    receipt = web_ops.build_compact_receipt(
        flow_id="flow_01TESTCACHE0000000000000",
        status=200,
        elapsed_ms=42,
        content_type="text/html",
        resp_headers=headers,
        resp_body="<html><body>hello cached world</body></html>",
        body_file=str(tmp_path / "body.txt"),
        auto_ids=[],
        signals=["CACHE_HIT_AUTHENTICATED"],
        final_url="https://app.example.com/dashboard",
        redirect_chain=[],
        is_waf=False,
    )
    receipt_hdrs = {k.lower(): v for k, v in receipt["headers"].items()}
    assert receipt_hdrs["cf-cache-status"] == "HIT"
    assert receipt_hdrs["x-cache"] == "HIT from cloudfront"
    assert receipt_hdrs["x-cache-hits"] == "4"
    assert receipt_hdrs["age"] == "120"
    assert receipt_hdrs["vary"] == "Accept-Encoding"
    assert len(json.dumps(receipt).encode("utf-8")) < 1536


# --------------------------------------------------------------------------- 2. Deterministic cache auto-signals
def test_compute_auto_signals_emits_cache_signals_and_ignores_private_or_uncached(store: HuntStore) -> None:
    _prog, tid = seed_web_target(store)

    # Authenticated cache hit on non-static 200 JSON
    sigs_hit = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="user_a",
        method="GET",
        url="https://api.example.com/v1/me",
        req_headers={"Cookie": "session=abc"},
        status=200,
        resp_headers={"Content-Type": "application/json", "CF-Cache-Status": "HIT", "Age": "45"},
        resp_body='{"user":"alice","email":"alice@example.com"}',
        body_hash=sha256_text('{"user":"alice"}'),
    )
    assert "CACHE_HIT_AUTHENTICATED" in sigs_hit

    # Unkeyed header reflected in body (absent from Vary) on cached response
    sigs_unkeyed = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="unauth",
        method="GET",
        url="https://app.example.com/",
        req_headers={"X-Forwarded-Host": "hb-canary.invalid"},
        status=200,
        resp_headers={
            "Content-Type": "text/html",
            "X-Cache": "MISS",
            "Vary": "Accept-Encoding",
        },
        resp_body='<script src="https://hb-canary.invalid/app.js"></script>',
        body_hash=sha256_text("body1"),
    )
    assert "UNKEYED_HEADER_REFLECTED:x-forwarded-host" in sigs_unkeyed

    # Unkeyed header reflected in Location header
    sigs_loc = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="unauth",
        method="GET",
        url="https://app.example.com/old",
        req_headers={"X-Forwarded-Host": "evil-redir.invalid"},
        status=302,
        resp_headers={
            "Location": "https://evil-redir.invalid/new",
            "CF-Cache-Status": "MISS",
            "Vary": "Accept-Encoding",
        },
        resp_body="",
        body_hash=sha256_text(""),
    )
    assert "UNKEYED_HEADER_REFLECTED:x-forwarded-host" in sigs_loc

    # Keyed in Vary -> must NOT emit UNKEYED_HEADER_REFLECTED
    sigs_keyed = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="unauth",
        method="GET",
        url="https://app.example.com/",
        req_headers={"X-Forwarded-Host": "hb-canary.invalid"},
        status=200,
        resp_headers={
            "Content-Type": "text/html",
            "X-Cache": "MISS",
            "Vary": "Accept-Encoding, X-Forwarded-Host",
        },
        resp_body='<script src="https://hb-canary.invalid/app.js"></script>',
        body_hash=sha256_text("body1"),
    )
    assert not any(s.startswith("UNKEYED_HEADER_REFLECTED") for s in sigs_keyed)

    # Cache deception candidate on static/delimiter suffix returning authenticated dynamic JSON
    sigs_deception = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="user_a",
        method="GET",
        url="https://app.example.com/account;hb.css",
        req_headers={"Cookie": "session=abc"},
        status=200,
        resp_headers={"Content-Type": "application/json", "Cache-Control": "public, max-age=60"},
        resp_body='{"user":"alice","api_key":"secret"}',
        body_hash=sha256_text("decep"),
    )
    assert "CACHE_DECEPTION_CANDIDATE" in sigs_deception

    # Private / no-store response -> emit NOTHING
    sigs_private = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="user_a",
        method="GET",
        url="https://app.example.com/account/hb.css",
        req_headers={"X-Forwarded-Host": "hb-canary.invalid"},
        status=200,
        resp_headers={
            "Content-Type": "application/json",
            "Cache-Control": "private, no-store",
            "CF-Cache-Status": "HIT",
            "Age": "30",
        },
        resp_body='{"host":"hb-canary.invalid"}',
        body_hash=sha256_text("priv"),
    )
    assert sigs_private == []

    # Uncached response (no cache headers at all) -> emit NOTHING
    sigs_uncached = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="user_a",
        method="GET",
        url="https://app.example.com/account/hb.css",
        req_headers={"X-Forwarded-Host": "hb-canary.invalid"},
        status=200,
        resp_headers={"Content-Type": "application/json"},
        resp_body='{"host":"hb-canary.invalid"}',
        body_hash=sha256_text("uncached"),
    )
    assert sigs_uncached == []


def test_web_scope_proxy_persist_flow_emits_cache_signals_and_headers(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    proxy = WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)

    fid, markers, _delta = proxy._persist_flow(
        actor="user_a",
        method="GET",
        url="https://app.example.com/profile/hb.css",
        req_headers={"X-Forwarded-Host": "poison-proxy.invalid"},
        req_body=b"",
        status=200,
        resp_headers={
            "Content-Type": "application/json",
            "CF-Cache-Status": "HIT",
            "Age": "25",
            "Vary": "Accept-Encoding",
        },
        resp_body=b'{"user":"alice","link":"https://poison-proxy.invalid/x"}',
    )
    assert "CACHE_HIT_AUTHENTICATED" in markers
    assert "UNKEYED_HEADER_REFLECTED:x-forwarded-host" in markers
    assert "CACHE_DECEPTION_CANDIDATE" in markers

    obs = store.get_observation(fid)
    assert obs is not None
    ent = json.loads(str(obs["entities_json"]))
    assert "CACHE_HIT_AUTHENTICATED" in ent["signals"]
    assert ent["cache_headers"]["cf-cache-status"] == "HIT"

    # Private response persists zero cache signals
    _fid2, markers2, _delta2 = proxy._persist_flow(
        actor="user_a",
        method="GET",
        url="https://app.example.com/profile",
        req_headers={},
        req_body=b"",
        status=200,
        resp_headers={"Content-Type": "application/json", "Cache-Control": "private, no-store"},
        resp_body=b'{"user":"alice"}',
    )
    assert markers2 == []


# --------------------------------------------------------------------------- 3. Progressive micro-skill routing
def test_recommend_micro_skills_routes_bb_web_cache_only_with_caching_evidence(
    store: HuntStore, tmp_path: Path
) -> None:
    _prog, tid = seed_web_target(store)

    # No caching observations -> omitted
    store.insert_observation(
        Observation(
            flow_id=new_ulid("flow_"),
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="unauth",
            host="app.example.com",
            method="GET",
            path_shape="/health",
            status=200,
            content_type="application/json",
            body_hash="aaa",
            body_len=10,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    recs_none = web_ops.recommend_micro_skills(store, tid)
    assert all(r["skill"] != "bb-web-cache" for r in recs_none)

    # Flow file with X-Cache header -> recommends bb-web-cache
    flow_gz = tmp_path / "flow_cache.json.gz"
    with gzip.open(flow_gz, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": "https://app.example.com/",
                "response_headers": {"Content-Type": "text/html", "X-Cache": "Miss from cloudfront"},
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id=new_ulid("flow_"),
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="unauth",
            host="app.example.com",
            method="GET",
            path_shape="/",
            status=200,
            content_type="text/html",
            body_hash="bbb",
            body_len=20,
            flow_file_ref=str(flow_gz),
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    recs_cached = web_ops.recommend_micro_skills(store, tid)
    cache_rec = [r for r in recs_cached if r["skill"] == "bb-web-cache"]
    assert len(cache_rec) == 1
    assert "x-cache" in cache_rec[0]["reason"].lower()


# --------------------------------------------------------------------------- 4. Cache-poison & cache-deception sweep probes
def test_cache_poison_probe_isolates_with_cache_busters_and_confirms_persistence(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_cp", target_id=tid, role="web_deep")

    edge_cache: dict[str, dict[str, Any]] = {}
    seen_urls: list[str] = []

    def http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        seen_urls.append(url)
        qs = parse_qs(urlsplit(url).query)
        assert "hbcb" in qs and len(qs["hbcb"][0]) >= 6
        if url in edge_cache:
            cached = dict(edge_cache[url])
            cached["headers"] = {**cached["headers"], "CF-Cache-Status": "HIT", "Age": "12"}
            return cached
        xfh = next((v for k, v in headers.items() if k.lower() == "x-forwarded-host"), "")
        if xfh:
            resp = {
                "status": 200,
                "headers": {"Content-Type": "text/html", "CF-Cache-Status": "MISS", "Vary": "Accept-Encoding"},
                "body": f'<html><script src="https://{xfh}/bundle.js"></script></html>',
            }
        else:
            resp = {
                "status": 200,
                "headers": {"Content-Type": "text/html", "CF-Cache-Status": "MISS", "Vary": "Accept-Encoding"},
                "body": '<html><script src="https://api.example.com/bundle.js"></script></html>',
            }
        edge_cache[url] = resp
        return resp

    gw = _mkgw(store, tmp_cfg, http=http)
    res = gw.handle_rpc(
        {
            "token": tok,
            "op": "sweep",
            "mode": "cache-poison",
            "url": "https://api.example.com/home",
            "actor_owner": "unauth",
        }
    )
    assert res["ok"] is True
    assert not res.get("incomplete")
    assert res["mode"] == "cache-poison"
    assert res["requests_sent"] <= 20
    assert len(res["confirmed"]) == 1
    hit = res["confirmed"][0]
    assert hit["header"] == "X-Forwarded-Host"
    assert hit["persisted"] is True
    assert hit["poison_flow_id"]
    assert hit["verify_flow_id"]
    assert hit["poison_flow_id"] != hit["verify_flow_id"]
    # Baseline + 7 distinct headers = 8 distinct cache-buster tokens
    tokens = {parse_qs(urlsplit(u).query)["hbcb"][0] for u in seen_urls}
    assert len(tokens) == 8


def test_cache_deception_probe_confirms_unauth_readback_with_unique_busters(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    store.save_session(tid, "user_a", cookies={"session": "alice_secret_cookie"}, headers={}, status="valid")
    store.insert_actor_object(
        ActorObject(
            obj_id=new_ulid("obj_"),
            target_id=tid,
            actor="user_a",
            entity_type="account",
            field_name="account_id",
            value="acct_alice",
            canary_token="ALICE_CANARY_999",
            created_at=utc_now_iso(),
        )
    )
    tok = seed_run(store, run_id="run_cd", target_id=tid, role="web_deep")

    edge_cache: dict[str, dict[str, Any]] = {}
    seen_urls: list[str] = []

    def http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        seen_urls.append(url)
        parts = urlsplit(url)
        qs = parse_qs(parts.query)
        assert "hbcb" in qs and len(qs["hbcb"][0]) >= 6
        is_alice = "alice_secret_cookie" in str(headers.get("Cookie", ""))
        if url in edge_cache:
            cached = dict(edge_cache[url])
            cached["headers"] = {**cached["headers"], "X-Cache": "HIT from cloudfront", "Age": "5"}
            return cached
        if is_alice and parts.path.startswith("/profile"):
            resp = {
                "status": 200,
                "headers": {"Content-Type": "application/json", "Cache-Control": "public, max-age=120", "X-Cache": "MISS"},
                "body": json.dumps({"user": "alice", "token": "ALICE_CANARY_999", "role": "member"}),
            }
            if parts.path.endswith(".css"):
                edge_cache[url] = resp
            return resp
        return {
            "status": 401,
            "headers": {"Content-Type": "application/json"},
            "body": '{"error":"unauthorized"}',
        }

    gw = _mkgw(store, tmp_cfg, http=http)
    res = gw.handle_rpc(
        {
            "token": tok,
            "op": "sweep",
            "mode": "cache-deception",
            "url": "https://api.example.com/profile",
            "actor_owner": "user_a",
        }
    )
    assert res["ok"] is True
    assert not res.get("incomplete")
    assert res["mode"] == "cache-deception"
    assert res["requests_sent"] <= 20
    assert len(res["confirmed"]) >= 1
    first = res["confirmed"][0]
    assert "ALICE_CANARY_999" in first["canary_leaked"]
    assert first["owner_flow_id"] and first["unauth_flow_id"]
    tokens = {parse_qs(urlsplit(u).query)["hbcb"][0] for u in seen_urls}
    assert len(tokens) == 6  # 2 baselines + 4 variants


@pytest.mark.parametrize("stop_err", ["waf_frozen", "host_rate_limit"])
def test_cache_probes_hard_stop_cleanly_on_waf_or_rate_limit(store: HuntStore, stop_err: str) -> None:
    _prog, tid = seed_web_target(store)
    sweeper = ParameterSweeper(store)

    calls_cp = 0

    def caller_cp(actor: str, method: str, url: str, body: Any, hdrs: dict[str, str] | None = None) -> dict[str, Any]:
        nonlocal calls_cp
        calls_cp += 1
        if calls_cp <= 2:
            return {"ok": True, "status": 200, "headers": {"Content-Type": "text/html"}, "body": "ok", "flow_id": f"flow_{calls_cp}"}
        return {"ok": False, "error": stop_err}

    res_cp = sweeper.cache_poison_probe("https://app.example.com/", caller_cp)
    assert res_cp["incomplete"] is True
    assert res_cp["stopped_reason"] == stop_err
    assert "INCOMPLETE" in res_cp["warning"]
    assert calls_cp == 3  # stopped immediately on first error

    calls_cd = 0

    def caller_cd(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        nonlocal calls_cd
        calls_cd += 1
        if calls_cd <= 2:
            return {"ok": True, "status": 200, "headers": {}, "body": "baseline", "flow_id": f"flow_cd_{calls_cd}"}
        return {"ok": False, "error": stop_err}

    res_cd = sweeper.cache_deception_probe(tid, "https://app.example.com/profile", caller_cd)
    assert res_cd["incomplete"] is True
    assert res_cd["stopped_reason"] == stop_err
    assert "INCOMPLETE" in res_cd["warning"]
    assert calls_cd == 3


def test_cli_sweep_accepts_cache_modes_and_skill_budgets_hold() -> None:
    parser = build_parser()
    ns1 = parser.parse_args(["sweep", "https://app.example.com/", "--mode", "cache-poison"])
    assert ns1.mode == "cache-poison"
    ns2 = parser.parse_args(["sweep", "https://app.example.com/profile", "--mode", "cache-deception"])
    assert ns2.mode == "cache-deception"

    cache_skill = REPO_ROOT / "skills" / "bb-web-cache" / "SKILL.md"
    assert cache_skill.is_file()
    raw = cache_skill.read_text(encoding="utf-8")
    assert len(raw.encode("utf-8")) < 1800
    assert 15 <= len(raw.splitlines()) <= 20

    hunt_skill = (REPO_ROOT / "skills" / "bb-web-hunt" / "SKILL.md").read_text(encoding="utf-8")
    assert "bb-web-cache" in hunt_skill
    assert "cache-poison" in hunt_skill and "cache-deception" in hunt_skill
    assert "hbcb=" in hunt_skill


def test_cache_poison_status_repeat_without_clean_followup_hit_is_not_persisted(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Origin flips to 403 once any probe header arrives and stays 403 (rate/WAF state, MISS): a bare status repeat
    on the clean follow-up is origin behaviour, not cache storage."""
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_cp_nohit", target_id=tid, role="web_deep")
    state = {"tripped": False}

    def http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        if any(k.lower().startswith("x-forwarded") or k.lower().startswith("x-original") for k in headers):
            state["tripped"] = True
        status = 403 if state["tripped"] else 200
        return {"status": status, "headers": {"Content-Type": "text/html", "CF-Cache-Status": "MISS"}, "body": "<html>x</html>"}

    gw = _mkgw(store, tmp_cfg, http=http)
    res = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "cache-poison", "url": "https://api.example.com/home", "actor_owner": "unauth"})
    assert res["ok"] is True
    assert res["confirmed"] == []
