"""The gateway's unchanged parts (spec §1 `gateway.py`): tokens, rate limits, the WAF freeze, scoped fetch and
replay, browse, sweep, facts and actor objects, one target's token kept off another's state, private-address
checks, and redaction."""

from __future__ import annotations

import asyncio
import json
import os
import re
import socket
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.gateway.server import GatewayHandler, verify_resolved_host_public
from hackbot.core.redact import redact_data, redact_text
from hackbot.core.store import HuntStore
from tests.conftest import make_target
from tests.seed import seed_run, seed_web_target


def _public(host: str, port: int, **kw: Any) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def test_redaction_takes_out_secrets_and_the_operators_home() -> None:
    tok = "hb_" + "k" * 30
    text = redact_text(f"Authorization: Bearer abc.def\nX: {tok}\nHome: {Path.home()}/x\nkey sk-{'a' * 20}")
    assert "abc.def" not in text and tok not in text and str(Path.home()) not in text and "sk-aaaa" not in text
    assert redact_data({"api_key": "secret123", "ok": "val", "nested": [{"password": "p"}]}) == {
        "api_key": "[REDACTED]", "ok": "val", "nested": [{"password": "[REDACTED]"}]
    }


def test_gateway_auth_state_sweep_and_removed_http_rpc(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    seed_web_target(store)
    now_clock = [100.0]

    def fake_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": json.dumps({"order_id": "ord_99", "owner": "user_a"})}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=fake_http, notifier=lambda *a: None,
                        clock=lambda: now_clock[0], dns_resolver=_public)

    # Status works unauthenticated on the host; every worker op needs a valid token.
    assert gw.handle_rpc({"op": "status"})["ok"] is True
    assert gw.handle_rpc({"op": "fact", "action": "list"})["ok"] is False
    assert gw.handle_rpc({"token": "hb_not_a_real_token_000000", "op": "fact", "action": "list"})["ok"] is False

    tok = seed_run(store, run_id="run_scout", role="scout_lead")
    # Retired HTTP/browser/recon RPC shims return unknown op cleanly (web traffic uses WebScopeProxy natively).
    for retired in ({"op": "fetch", "url": "https://api.example.com/"}, {"op": "replay", "flow_id": "flow_1"}, {"op": "browse", "action": "goto"}, {"op": "recon", "action": "subdomains", "domain": "example.com"}):
        assert gw.handle_rpc({"token": tok, **retired})["ok"] is False

    assert gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": "auth", "summary": "Orders API returns owner field"})["ok"] is True
    assert gw.handle_rpc({"token": tok, "op": "fact", "action": "list"})["ok"] is True
    obj = {"token": tok, "op": "obj", "action": "add", "entity_type": "order", "field_name": "order_id", "value": "ord_99"}
    assert gw.handle_rpc({**obj, "signup_email": "bad@gmail.com", "researcher_handle": "dashi"})["ok"] is False
    assert gw.handle_rpc({**obj, "signup_email": "dashi+u1@bugcrowdninja.com", "researcher_handle": "dashi"})["ok"] is False
    tmp_cfg.researcher_handle = "dashi"
    assert gw.handle_rpc({**obj, "signup_email": "dashi+u1@bugcrowdninja.com"})["ok"] is True
    now_clock[0] += 5.0
    assert gw.handle_rpc({"token": tok, "op": "sweep", "mode": "id_swap", "url": "https://api.example.com/v1/orders/{order_id}"})["ok"] is True

    # Agent 2 has no sweep or actor objects: those are the scout's.
    prover = seed_run(store, run_id="run_prover", role="prover")
    for req in ({"op": "sweep", "mode": "id_swap", "url": "https://api.example.com/v1/orders/{order_id}"}, {**obj, "token": prover}):
        assert gw.handle_rpc({"token": prover, **req})["ok"] is False


def test_gateway_token_cannot_touch_another_targets_state(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    seed_web_target(store)
    store.upsert_target(make_target("tgt_other", "prg_gw", surface_type="web", status="scouting"))
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"}, notifier=lambda t, d: None)
    other_scout = seed_run(store, run_id="run_other", target_id="tgt_other")
    added = gw.handle_rpc({"token": other_scout, "op": "candidate", "action": "add", "title": "theirs", "locations": ["a.rs:1"],
                           "version": "v1", "story": "s"})
    assert added["ok"], added
    tok = seed_run(store, run_id="run_scoped", target_id="tgt_gw")
    shown = gw.handle_rpc({"token": tok, "op": "candidate", "action": "show", "cand_id": added["cand_id"]})
    assert shown["ok"] is False
    listed = gw.handle_rpc({"token": tok, "op": "candidate", "action": "list"})
    assert listed["ok"] and listed["candidates"] == []

    # Requests that are valid JSON but not objects get an error reply instead of an exception.
    for bad in ([], "status", 7, None):
        assert gw.handle_rpc(bad)["ok"] is False  # type: ignore[arg-type]


def test_verify_resolved_host_public_blocks_private_and_metadata_dns() -> None:
    def meta_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    def loop_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    def mapped_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", port, 0, 0))]

    for bad in (meta_resolver, loop_resolver, mapped_resolver):
        with pytest.raises(PermissionError, match="blocked private/metadata IP"):
            verify_resolved_host_public("https://rebind.example.com/v1/me", resolver=bad)
    verify_resolved_host_public("https://public.example.com/v1/me", resolver=_public)


def test_hb_static_mounts_nothing_from_the_operators_home(tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.gateway.hostexec import build_static_argv

    ws = tmp_path / "ws"
    ws.mkdir()
    argv, _env = build_static_argv(tmp_cfg, "semgrep", run_cwd=ws, target=ws, config_paths=[])
    mounted = {argv[i + 2] for i, a in enumerate(argv) if a in ("--ro-bind", "--ro-bind-try", "--bind")}
    assert not mounted & {"/opt/hb-cache/cargo", "/opt/hb-cache/rustup", "/opt/hb-cache/foundry"}
    assert "/opt/hb-tools" in mounted


# ---------------------------------------------------------------- facts: an agent learns the allowed kinds, not a SQL error
@pytest.mark.parametrize(("kind", "flow", "needle"), [("root_cause", None, "policy, waf, patched, sibling, architecture, auth"), ("architecture", "flow_nope", "flow_nope")])
def test_a_bad_fact_is_refused_with_a_reason_an_agent_can_act_on(store: HuntStore, tmp_cfg: HackbotConfig, kind: str, flow: str | None, needle: str) -> None:
    seed_web_target(store)
    tok = seed_run(store, run_id="run_fact")
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"}, notifier=lambda t, d: None)
    res = gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": kind, "summary": "s", **({"proof_flow_id": flow} if flow else {})})
    assert res["ok"] is False and needle in res["error"] and "constraint" not in res["error"], res


def test_hb_fact_add_lists_the_allowed_kinds() -> None:
    from hackbot.cli import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(["fact", "add", "root_cause", "x"])
    assert build_parser().parse_args(["fact", "add", "auth", "x"]).fact_kind == "auth"


@pytest.mark.parametrize(
    ("status", "body", "waf"),
    [
        (403, '{"webserver": "cloudflare", "cf-ray": "1"} Forbidden', False),
        (403, "<title>Attention Required! | Cloudflare</title>", True),
        (503, "<title>Just a moment...</title> /cdn-cgi/challenge-platform", True),
        (429, "", True),
        (403, "Access denied: you don't own this invoice", False),
    ],
)
def test_a_waf_is_a_challenge_not_a_hosting_company(status: int, body: str, waf: bool) -> None:
    from hackbot.gateway.server import is_waf_response
    assert is_waf_response(status, body) is waf


def test_v8_compact_receipt_auto_signals_evidence_index_and_file_submission(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    from hackbot.cli import build_parser

    seed_web_target(store)
    tok = seed_run(store, run_id="run_web_deep", role="web_deep")

    big_payload = json.dumps({"id": "ord_777", "secret": "CANARY_SECRET_999", "pad": "A" * 8000})

    def http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        if url.endswith("/noop"):
            return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"affected": 0}'}
        return {
            "status": 200,
            "headers": {"content-type": "application/json", "set-cookie": "session=abc", "x-noise": "drop-me"},
            "body": big_payload,
        }

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=http, dns_resolver=_public)
    # Seed user_a object with canary so user_b fetch triggers CANARY_LEAK
    gw.handle_rpc({
        "token": tok, "op": "obj", "action": "add",
        "entity_type": "order", "field_name": "order_id", "value": "ord_777",
        "actor": "user_a", "canary_token": "CANARY_SECRET_999",
    })

    # File-based candidate submission + candidate amend + overlap advisory
    md = tmp_path / "cand.md"
    md.write_text(
        "---\ntitle: Cross-tenant order read\nat:\n  - GET /v1/orders/{id}\nchecked: Verified negative control\n---\nuser_b reads user_a canary.\n",
        encoding="utf-8",
    )
    c1 = gw.handle_rpc({"token": tok, "op": "candidate", "action": "add", "file": str(md)})
    assert c1["ok"] is True
    c2 = gw.handle_rpc({"token": tok, "op": "candidate", "action": "add", "file": str(md)})
    assert c2["ok"] is True and any("overlaps candidate" in a for a in c2.get("advisory", []))
    am = gw.handle_rpc({"token": tok, "op": "candidate", "action": "amend", "cand_id": c1["cand_id"], "title": "Cross-tenant order read (amended)"})
    assert am["ok"] is True
    assert store.get_candidate(c1["cand_id"])["title"] == "Cross-tenant order read (amended)"

    # HB_SURFACE filtered hb --help hides code-only subcommands on web and web-only on code
    web_help = build_parser(surface="web").format_help()
    code_help = build_parser(surface="code").format_help()
    assert "race" in web_help and "build" not in web_help.split("positional arguments:")[1]
    assert "build" in code_help and "race" not in code_help.split("positional arguments:")[1]


@pytest.mark.parametrize(
    ("scope", "url", "allowed"),
    [
        ({"include": ["*.example.com"], "exclude": ["https://billing.example.com"]}, "https://billing.example.com/invoices", False),
        ({"include": ["https://api.example.com/v2/*"]}, "https://api.example.com/admin", False),
        ({"include": ["https://api.example.com/v2/*"]}, "https://api.example.com/v2/users", True),
        ({"include": ["api.example.com/v2"]}, "https://api.example.com/v2/users", True),
        ({"include": ["app.example.com"], "blocked_paths": ["/logout*"]}, "https://app.example.com/LOGOUT", False),
        ({"include": ["app.example.com"], "blocked_paths": ["/logout*"]}, "https://app.example.com//logout", False),
        ({"include": ["app.example.com"], "blocked_paths": ["/logout*"]}, "https://app.example.com/%6Cogout", False),
        ({"include": ["app.example.com"], "blocked_paths": ["/logout*"]}, "https://app.example.com/login", True),
    ],
)
def test_scope_reads_exclusions_paths_and_disguised_paths(scope: dict[str, Any], url: str, allowed: bool) -> None:
    from hackbot.surfaces.web.scope import ScopeChecker
    from hackbot.core.util import compute_scope_hash

    full = {"include": [], "exclude": [], "blocked_paths": [], **scope}
    assert ScopeChecker(json.dumps(full), compute_scope_hash(full)).check_url(url).allowed is allowed


@pytest.mark.parametrize("ip", ["100.64.0.1", "::ffff:10.0.0.1", "169.254.169.254", "192.0.2.1"])
def test_no_non_public_address_is_ever_reached(ip: str) -> None:
    from hackbot.surfaces.web.scope import _is_private_or_metadata_ip

    assert _is_private_or_metadata_ip(ip)


def test_the_address_checked_is_the_address_used(monkeypatch: pytest.MonkeyPatch) -> None:
    from hackbot.gateway import server as gateway

    seen: dict[str, Any] = {}

    class Session:
        def __init__(self, **kw: Any) -> None:
            seen.update(kw)

        async def __aenter__(self) -> "Session":
            return self

        async def __aexit__(self, *_: Any) -> None:
            return None

        async def request(self, *_a: Any, **_k: Any) -> Any:
            return type("R", (), {"status_code": 200, "headers": {}, "text": ""})()

    async def rebinding(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(gateway, "CurlAsyncSession", Session)
    monkeypatch.setattr(gateway, "resolve_for_pin", rebinding)
    asyncio.run(gateway.async_http_request("GET", "https://api.example.com/x", {}, None))
    assert seen["curl_options"][gateway.CurlOpt.RESOLVE] == ["api.example.com:443:93.184.216.34"]

    async def private(_h: str, _p: int) -> list[str]:
        return ["169.254.169.254"]

    monkeypatch.setattr(gateway, "resolve_for_pin", private)
    with pytest.raises(PermissionError):
        asyncio.run(gateway.async_http_request("GET", "https://api.example.com/x", {}, None))


def test_loopback_blocked_by_default_but_reachable_under_fixture_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    """Production SSRF guard still blocks loopback; the test-mode fixture exemption permits it
    so local benchmark labs (eval4 A/B) are reachable through the gateway transport."""
    from hackbot.gateway import server as gateway

    seen: dict[str, Any] = {}

    class Session:
        def __init__(self, **kw: Any) -> None:
            seen.update(kw)

        async def __aenter__(self) -> "Session":
            return self

        async def __aexit__(self, *_: Any) -> None:
            return None

        async def request(self, *_a: Any, **_k: Any) -> Any:
            return type("R", (), {"status_code": 200, "headers": {}, "text": "ok"})()

    async def loopback(_h: str, _p: int) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(gateway, "CurlAsyncSession", Session)
    monkeypatch.setattr(gateway, "resolve_for_pin", loopback)

    # Default: loopback is a blocked address (production SSRF protection unchanged).
    with pytest.raises(PermissionError):
        asyncio.run(gateway.async_http_request("GET", "http://127.0.0.1:18881/", {}, None))

    # Fixture scope: loopback is reachable and the request is pinned to 127.0.0.1.
    resp = asyncio.run(
        gateway.async_http_request("GET", "http://127.0.0.1:18881/", {}, None, allow_local_fixture_scope=True)
    )
    assert resp["status"] == 200
    assert seen["curl_options"][gateway.CurlOpt.RESOLVE] == ["127.0.0.1:18881:127.0.0.1"]


def test_quoted_values_in_the_operators_env_file_are_read_as_systemd_reads_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hackbot import cli as hb

    (tmp_path / ".config" / "hackbot").mkdir(parents=True)
    (tmp_path / ".config" / "hackbot" / "env").write_text('HACKBOT_BRAKE2="m|muse|acp.daemon-droid"\nHACKBOT_X=\'y\'\n', encoding="utf-8")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.delenv("HACKBOT_BRAKE2", raising=False)
    monkeypatch.delenv("HACKBOT_X", raising=False)
    hb._load_operator_env()
    assert os.environ["HACKBOT_BRAKE2"] == "m|muse|acp.daemon-droid" and os.environ["HACKBOT_X"] == "y"


def test_race_shared_burst_blocks_loopback_by_default_and_allows_fixture_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    from hackbot.gateway import server as gateway
    from hackbot.surfaces.web import race

    class Session:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> "Session":
            return self

        async def __aexit__(self, *_: Any) -> None:
            return None

        async def request(self, *_a: Any, **_k: Any) -> Any:
            return type("R", (), {"status_code": 200, "headers": {}, "text": '{"ok":true}'})()

    async def loopback(_h: str, _p: int) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(gateway, "CurlAsyncSession", Session)
    monkeypatch.setattr(gateway, "resolve_for_pin", loopback)

    handler_prod = type("H", (), {"allow_local_fixture_scope": False, "config": type("C", (), {"http_timeout_seconds": 5.0})()})()
    with pytest.raises(PermissionError):
        asyncio.run(race._shared_session_burst(handler_prod, "POST", "http://127.0.0.1:18882/redeem", {}, "{}", 2, []))

    handler_fix = type("H", (), {"allow_local_fixture_scope": True, "config": type("C", (), {"http_timeout_seconds": 5.0})()})()
    res = asyncio.run(race._shared_session_burst(handler_fix, "POST", "http://127.0.0.1:18882/redeem", {}, "{}", 3, []))
    assert len(res) == 3 and all(r["status"] == 200 for r in res)


def test_hunt_store_locked_connection_handles_concurrent_threads(tmp_path: Path) -> None:
    import concurrent.futures
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore
    from tests.seed import seed_run, seed_web_target

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        _pid, tid = seed_web_target(store)
        seed_run(store, run_id="run_conc", target_id=tid, role="web_deep")
        run = store.get_run("run_conc")

        def worker(i: int) -> int:
            cid = store.add_candidate(
                target_id=tid,
                reporter=run,
                title=f"Concurrent cand {i}",
                locations=[f"/api/item/{i}"],
                shipped_version="live",
                attacker_story=f"story {i}",
            )
            c = store.get_candidate(cid)
            assert c is not None and c["title"] == f"Concurrent cand {i}"
            return cid

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            ids = list(ex.map(worker, range(16)))
        assert len(set(ids)) == 16
    finally:
        store.close()
