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


def test_gateway_auth_rate_limit_waf_and_web_ops(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    seed_web_target(store)
    alerts: list[tuple[str, dict[str, Any]]] = []
    now_clock = [100.0]

    def fake_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        if "ratelimit" in url:
            return {"status": 429, "headers": {"content-type": "text/plain"}, "body": "Rate limit exceeded cf-ray: 123"}
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": json.dumps({"order_id": "ord_99", "owner": "user_a"})}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=fake_http, notifier=lambda title, data: alerts.append((title, data)),
                        clock=lambda: now_clock[0], dns_resolver=_public)

    # Status works unauthenticated on the host; every worker op needs a valid token.
    assert gw.handle_rpc({"op": "status"})["ok"] is True
    assert gw.handle_rpc({"op": "fetch", "url": "https://api.example.com/v1/orders"})["ok"] is False
    assert gw.handle_rpc({"token": "hb_not_a_real_token_000000", "op": "fetch", "url": "https://api.example.com/v1/orders"})["ok"] is False

    tok = seed_run(store, run_id="run_scout", role="scout_lead")
    f1 = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})
    assert f1["ok"] is True and f1["status"] == 200
    assert gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://admin.example.com/"})["ok"] is False  # excluded
    now_clock[0] += 5.0
    rep = gw.handle_rpc({"token": tok, "op": "replay", "flow_id": f1["flow_id"]})
    assert rep["ok"] is True and rep["status"] == 200
    assert gw.handle_rpc({"token": tok, "op": "obs", "action": "get", "flow_id": f1["flow_id"]})["ok"] is True
    assert gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": "auth", "summary": "Orders API returns owner field"})["ok"] is True
    assert gw.handle_rpc({"token": tok, "op": "fact", "action": "list"})["ok"] is True
    obj = {"token": tok, "op": "obj", "action": "add", "entity_type": "order", "field_name": "order_id", "value": "ord_99"}
    assert gw.handle_rpc({**obj, "signup_email": "bad@gmail.com", "researcher_handle": "dashi"})["ok"] is False
    # The handle is the Operator's: an agent naming its own is ignored.
    assert gw.handle_rpc({**obj, "signup_email": "dashi+u1@bugcrowdninja.com", "researcher_handle": "dashi"})["ok"] is False
    tmp_cfg.researcher_handle = "dashi"
    assert gw.handle_rpc({**obj, "signup_email": "dashi+u1@bugcrowdninja.com"})["ok"] is True
    now_clock[0] += 5.0
    assert gw.handle_rpc({"token": tok, "op": "browse", "action": "goto", "args": {"url": "https://api.example.com/app"}})["ok"] is True
    now_clock[0] += 5.0
    assert gw.handle_rpc({"token": tok, "op": "sweep", "mode": "id_swap", "url": "https://api.example.com/v1/orders/{order_id}"})["ok"] is True

    # Agent 2 has no recon, sweep or actor objects: those are the scout's.
    prover = seed_run(store, run_id="run_prover", role="prover")
    for req in ({"op": "sweep", "mode": "id_swap", "url": "https://api.example.com/v1/orders/{order_id}"},
                {"op": "recon", "action": "probe", "targets": ["api.example.com"]}, {**obj, "token": prover}):
        assert gw.handle_rpc({"token": prover, **req})["ok"] is False

    # A 429 freezes the host for 15 minutes and says so.
    now_clock[0] += 10.0
    waf = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/ratelimit"})
    assert waf["ok"] is False and waf["error"] == "waf_frozen"
    assert any("WAF Cooldown" in title for title, _ in alerts)
    now_clock[0] += 5.0
    assert gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})["error"] == "waf_frozen"

    # Bursts without the clock moving hit the rate limit.
    now_clock[0] += 1000.0
    r_ok = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})
    gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})
    r_lim = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})
    assert r_ok["ok"] and not r_lim["ok"] and "rate_limit" in r_lim["error"]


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


def test_gateway_browse_blocks_private_dns_resolution(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    seed_web_target(store)
    tok = seed_run(store, run_id="run_br_dns")
    gw = GatewayHandler(store, config=tmp_cfg, dns_resolver=lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))])
    resp = gw.handle_rpc({"token": tok, "op": "browse", "action": "goto", "args": {"url": "https://api.example.com/admin"}})
    assert resp["ok"] is False and "blocked private/metadata IP" in resp["error"]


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


# ---------------------------------------------------------------- fetch, replay, scope and addresses
def _gw(store: HuntStore, cfg: HackbotConfig, sent: list[tuple[str, str, dict[str, str], Any]], *, required: dict[str, str] | None = None) -> tuple[GatewayHandler, str]:
    seed_web_target(store)
    if required is not None:
        store.conn.execute("UPDATE programs SET required_headers_json=?", (json.dumps(required),))
        store.conn.commit()

    def http(method: str, url: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
        sent.append((method, url, headers, body))
        if url.endswith("/old"):
            return {"status": 302, "headers": {"location": "https://api.example.com/new"}, "body": ""}
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": "{}"}

    gw = GatewayHandler(store, config=cfg, http_transport=http, dns_resolver=_public)
    return gw, seed_run(store, run_id="run_scout")


def test_replay_resends_what_was_sent(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sent: list[Any] = []
    gw, tok = _gw(store, tmp_cfg, sent)
    first = gw.handle_rpc({"token": tok, "op": "fetch", "method": "POST", "url": "https://api.example.com/v1/orders", "body": '{"a": 1, "b": 2}', "headers": {"X-Trace": "1"}})
    gw.guard = type(gw.guard)(tmp_cfg)  # a fresh second: rate limits aren't what this tests
    gw.handle_rpc({"token": tok, "op": "replay", "flow_id": first["flow_id"]})
    gw.guard = type(gw.guard)(tmp_cfg)
    gw.handle_rpc({"token": tok, "op": "replay", "flow_id": first["flow_id"], "mutations": [{"b": 9}]})
    assert sent[1][3] == '{"a": 1, "b": 2}' and sent[1][2].get("X-Trace") == "1"
    assert json.loads(sent[2][3]) == {"a": 1, "b": 9}


def test_an_agent_cannot_override_the_programs_required_header(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sent: list[Any] = []
    gw, tok = _gw(store, tmp_cfg, sent, required={"X-Bug-Bounty": "dashi"})
    gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/v1/orders", "headers": {"x-bug-bounty": "fake", "AUTHORIZATION": "x"}})
    h = sent[0][2]
    assert h["X-Bug-Bounty"] == "dashi" and "x-bug-bounty" not in h and sum(k.lower() == "authorization" for k in h) == 1


def test_an_observation_names_where_the_answer_came_from(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sent: list[Any] = []
    gw, tok = _gw(store, tmp_cfg, sent)
    store.conn.execute("UPDATE programs SET max_rps=10")  # both hops now: pacing isn't what this tests
    store.conn.commit()
    tmp_cfg.vpn_mode = True
    r = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/old"})
    assert len(sent) == 2 and store.get_observation(r["flow_id"])["path_shape"] == "/new"


def test_browse_checks_scope_before_opening_anything(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sent: list[Any] = []
    gw, tok = _gw(store, tmp_cfg, sent)
    r = gw.handle_rpc({"token": tok, "op": "browse", "action": "open", "args": {"url": "https://elsewhere.example.net/"}})
    assert "scope denied" in r["error"] and sent == []


def test_crawling_skips_the_scopes_exclusions_and_never_exceeds_the_global_rate(tmp_cfg: HackbotConfig) -> None:
    from hackbot.gateway import hostexec

    tmp_cfg.vpn_mode = True
    rate = hostexec.recon_rate_args(tmp_cfg.recon_rps(10.0))
    argv = hostexec.build_katana_argv(tmp_cfg, "https://app.example.com/", 2, rate, [], excluded=["billing.example.com", "https://app.example.com/admin/*"], crawl_seconds=60)
    outs = [argv[i + 1] for i, a in enumerate(argv) if a == "-cos"]
    assert any(re.search(o, "https://billing.example.com/x") for o in outs)
    assert any(re.search(o, "https://app.example.com/admin/users") for o in outs)
    assert not any(re.search(o, "https://app.example.com/ok") for o in outs)
    assert rate.rate_limit_minute <= int(tmp_cfg.max_rps_global * 60)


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

    res = gw.handle_rpc({"token": tok, "op": "fetch", "url": "https://api.example.com/v1/orders/ord_777", "actor": "user_b"})
    assert res["ok"] is True
    assert isinstance(res["elapsed_ms"], int) and res["elapsed_ms"] >= 0
    assert len(json.dumps(res).encode("utf-8")) <= 1536
    assert Path(res["body_file"]).read_text(encoding="utf-8") == big_payload
    assert any(i["value"] == "ord_777" for i in res["auto_ids"])
    assert any(s.startswith("CANARY_LEAK:user_a:") for s in res["signals"])
    assert any(s.startswith("COOKIE_MISSING_FLAGS:") for s in res["signals"])
    assert "x-noise" not in res["headers"]

    # EMPTY_200_NOOP on state-changing POST
    gw.guard = type(gw.guard)(tmp_cfg)
    noop = gw.handle_rpc({"token": tok, "op": "fetch", "method": "POST", "url": "https://api.example.com/v1/noop", "actor": "user_b"})
    assert "EMPTY_200_NOOP" in noop["signals"]

    # evidence_index pagination
    ev = gw.handle_rpc({"token": tok, "op": "evidence_index", "collection": "flows", "offset": 0, "limit": 5})
    assert ev["ok"] is True and ev["total"] >= 2 and len(ev["items"]) >= 2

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
