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


# ---------------------------------------------------------------- facts: clean slug validation + actionable errors
@pytest.mark.parametrize(("kind", "flow", "needle"), [("bad kind!", None, "policy, waf, patched, sibling, architecture, auth"), ("architecture", "flow_nope", "flow_nope")])
def test_a_bad_fact_is_refused_with_a_reason_an_agent_can_act_on(store: HuntStore, tmp_cfg: HackbotConfig, kind: str, flow: str | None, needle: str) -> None:
    seed_web_target(store)
    tok = seed_run(store, run_id="run_fact")
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"}, notifier=lambda t, d: None)
    res = gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": kind, "summary": "s", **({"proof_flow_id": flow} if flow else {})})
    assert res["ok"] is False and needle in res["error"] and "constraint" not in res["error"], res


def test_hb_fact_add_lists_the_allowed_kinds() -> None:
    from hackbot.cli import build_parser
    from hackbot.core.models import normalize_fact_kind

    assert build_parser().parse_args(["fact", "add", "credential", "x"]).fact_kind == "credential"
    assert build_parser().parse_args(["fact", "add", "--kind", "auth", "--text", "x"]).summary_opt == "x"
    with pytest.raises(ValueError):
        normalize_fact_kind("bad kind!")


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
    notes_dir = gw.notes_path("tgt_gw", "web_deep")
    notes_dir.mkdir(parents=True, exist_ok=True)
    md = notes_dir / "cand.md"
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
    assert ScopeChecker(json.dumps(full), compute_scope_hash(full), anti_ai_status="allowed").check_url(url).allowed is allowed


@pytest.mark.parametrize("ip", ["100.64.0.1", "::ffff:10.0.0.1", "169.254.169.254", "192.0.2.1"])
def test_no_non_public_address_is_ever_reached(ip: str) -> None:
    from hackbot.core.net import is_private_or_metadata_ip

    assert is_private_or_metadata_ip(ip)


def test_curl_resolve_pin_orders_ipv4_first_and_keeps_every_checked_ip() -> None:
    """Dual-stack pinning orders IPv4 first and retains all SSRF-checked IPs so a blackholed IPv6 never stalls requests.
    (Pin-is-the-checked-address, rebinding and fixture-scope behaviour live in tests/gateway/test_http_pool.py.)"""
    from hackbot.gateway.http_pool import format_curl_resolve_pin

    assert (
        format_curl_resolve_pin(
            "api.example.com",
            443,
            ["2606:4700:3034::ac43:c8b6", "2606:4700:3035::6815:4ccc", "172.67.200.182", "104.21.76.204"],
        )
        == "api.example.com:443:172.67.200.182,104.21.76.204,[2606:4700:3034::ac43:c8b6],[2606:4700:3035::6815:4ccc]"
    )
    assert format_curl_resolve_pin("v6only.example", 443, ["2001:db8::1"]) == "v6only.example:443:[2001:db8::1]"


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

    def _specs(n: int) -> list[Any]:
        return [
            race._RaceRequestSpec(
                url="http://127.0.0.1:18882/redeem",
                method="POST",
                actor="user_a",
                extra_headers={},
                body="{}",
                headers={},
                scheme="http",
                host="127.0.0.1",
                port=18882,
                path_and_query="/redeem",
            )
            for _ in range(n)
        ]

    handler_prod = type("H", (), {"allow_local_fixture_scope": False, "config": type("C", (), {"http_timeout_seconds": 5.0})()})()
    with pytest.raises(PermissionError):
        asyncio.run(race._shared_session_burst(handler_prod, _specs(2)))

    handler_fix = type("H", (), {"allow_local_fixture_scope": True, "config": type("C", (), {"http_timeout_seconds": 5.0})()})()
    outcome = asyncio.run(race._shared_session_burst(handler_fix, _specs(3)))
    assert len(outcome.responses) == 3 and all(r["status"] == 200 for r in outcome.responses)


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


def test_agent_sandbox_safety_parity_obs_primitives_cli_help_and_verdict_inputs(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import gzip
    from hackbot.cli import build_parser
    from hackbot.core.models import Observation
    from hackbot.core.util import utc_now_iso
    from hackbot.surfaces.registry import driver_for

    _pid, tid = seed_web_target(store)
    prep = driver_for("web").prepare(tmp_cfg, store, tid)
    shared = Path(prep["shared_folder"])
    assert (shared / "primitives.md").is_file()

    # Target brief never points agents at host-unreadable `var/twins/` paths
    brief = "\n".join(store.compile_target_brief(tid))
    assert "var/twins/" not in brief and "hb evidence-index" in brief

    # CLI parser accepts all 8 evidence-index collections and hides host-only commands in sandbox
    args = build_parser(surface="web").parse_args(["evidence-index", "graphql_ops", "--limit", "100"])
    assert args.collection == "graphql_ops" and args.limit == 100
    web_help = build_parser(surface="web").format_help()
    web_pos = web_help.split("positional arguments:")[1]
    for host_cmd in ("daemon", "orchestrator", "hq", "intake", "stage0", "proxy", "coverage-hook"):
        assert not re.search(rf"(?:^|\{{|,)\s*{re.escape(host_cmd)}\b", web_pos, re.M)
    monkeypatch.setenv("HB_CAP_TOKEN", "tok_test")
    env_pos = build_parser().format_help().split("positional arguments:")[1]
    assert not re.search(r"(?:^|\{)\s*hq\b", env_pos, re.M)
    host_pos = build_parser(sandboxed=False).format_help().split("positional arguments:")[1]
    assert re.search(r"(?:^|\{)\s*hq\b", host_pos, re.M)

    # Gateway obs get / obs list strips host `flow_file_ref`; evidence_index supports all 8 incl. safe `hypotheses` without ag_hypotheses table
    flow_file = tmp_cfg.flows_dir / "flow_strip_1.json.gz"
    flow_file.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(flow_file, "wt", encoding="utf-8") as gz:
        json.dump({"url": "https://api.example.com/v1/item", "method": "GET", "status": 200, "request_headers": {}, "response_headers": {"content-type": "application/json"}, "response_body": '{"ok":1}'}, gz)
    for fid, act, st in (("flow_strip_1", "user_b", 200), ("flow_strip_ctrl", "user_a", 403)):
        store.insert_observation(
            Observation(
                flow_id=fid, ts=utc_now_iso(), target_id=tid, actor_profile=act, host="api.example.com",
                method="GET", path_shape="/v1/item", status=st, content_type="application/json",
                body_hash="x", body_len=8, flow_file_ref=str(flow_file), entities_json="{}", scope_status="in_scope", unreliable=0,
            )
        )
    tok_deep = seed_run(store, run_id="run_d_cov", target_id=tid, role="web_deep")
    tok_fg = seed_run(store, run_id="run_fg_cov", target_id=tid, role="final_gate")
    cid_obs = store.add_candidate(
        target_id=tid, reporter=store.get_run("run_d_cov"), title="Obs strip check",
        locations=["GET /v1/item"], shipped_version="live", attacker_story="flow_strip_1 and flow_strip_ctrl",
    )
    store.set_current_cand("run_fg_cov", cid_obs)
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"})
    obs_g = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "get", "flow_id": "flow_strip_1"})
    assert obs_g["ok"] is True and "flow_file_ref" not in obs_g["observation"]
    obs_l = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "limit": 10})
    assert obs_l["ok"] is True and all("flow_file_ref" not in row for row in obs_l["observations"])
    for col in ("routes", "graphql_ops", "feature_flags", "sinks", "flows", "objects", "unknowns", "forms"):
        ei = gw.handle_rpc({"token": tok_fg, "op": "evidence_index", "collection": col, "limit": 100})
        assert ei["ok"] is True and ei["limit"] == 100

    # Cookie/opaque actor session gives actionable jwt error hint
    store.save_session(tid, "user_a", cookies={"sid": "opaque123"}, headers={"Cookie": "sid=opaque123"})
    jwt_res = gw.handle_rpc({"token": tok_deep, "op": "jwt", "action": "inspect", "actor": "user_a"})
    assert jwt_res["ok"] is False and "cookie/opaque auth" in jwt_res["error"]

    # Scalar proof_flows / control_flows string + relative verdict_file & report_path resolve cleanly in notes/final_gate/
    cid = store.add_candidate(
        target_id=tid, reporter=store.get_run("run_d_cov"), title="IDOR item",
        locations=["GET /v1/item"], shipped_version="live", attacker_story="proven",
    )
    store.set_candidate_status(cid, "tiebreak")
    store.set_current_cand("run_fg_cov", cid)
    fg_notes = tmp_cfg.work_dir / tid / "notes" / "final_gate" / "run_fg_cov"
    fg_notes.mkdir(parents=True, exist_ok=True)
    (fg_notes / f"report-{cid}.md").write_text("# IDOR\n\nConfirmed cross-tenant read.\n", encoding="utf-8")
    (fg_notes / f"verdict-{cid}.md").write_text(
        f"---\nverdict: proved\nproof_flows: flow_strip_1\ncontrol_flows: flow_strip_ctrl\nseverity: medium\ncvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N\ncwe: CWE-639\nreport_path: report-{cid}.md\nfile: approve\n---\nConfirmed via flow_strip_1 vs flow_strip_ctrl.\n",
        encoding="utf-8",
    )
    v_res = gw.handle_rpc({"token": tok_fg, "op": "verdict", "cand_id": cid, "verdict_file": f"verdict-{cid}.md"})
    assert v_res["ok"] is True, v_res
    assert store.get_candidate(cid)["status"] == "reported"


def test_obs_list_filter_scans_beyond_latest_500_observations(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """`hb obs list --filter` must scan all target observations, never truncating at the latest 500."""
    from hackbot.core.models import Observation

    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_obs_scan", target_id=tid, role="web_deep")
    # Insert 2 early target flows followed by 600 newer noise flows (pushing the matches past row 500)
    for idx in range(602):
        is_needle = idx in (0, 1)
        ts = f"2026-12-06T00:{idx // 60:02d}:{idx % 60:02d}.000000Z"
        store.insert_observation(
            Observation(
                flow_id=f"flow_scan_{idx:04d}",
                ts=ts,
                target_id=tid,
                actor_profile="user_a" if is_needle else "direct",
                host="api.example.com",
                method="POST" if is_needle else "GET",
                path_shape="/api/v1/early-needle" if is_needle else f"/api/v1/noise/{idx}",
                status=201 if is_needle else 200,
                content_type="application/json",
                body_hash=f"h{idx}",
                body_len=16,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
                unreliable=0,
            )
        )
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"})
    res = gw.handle_rpc({"token": tok, "op": "obs", "action": "list", "filter": "early-needle", "limit": 10})
    assert res["ok"] is True
    found_ids = [r["flow_id"] for r in res["observations"]]
    assert found_ids == ["flow_scan_0001", "flow_scan_0000"], f"Filter missed flows older than 500: {found_ids}"


def test_shared_sqlite_waf_freeze_and_status_token_budget_telemetry(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.gateway.server import RateAndWafGuard

    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_status_tok", target_id=tid, role="web_deep")
    store.update_run_sync("run_status_tok", context_tokens=23456)

    # 1. RateAndWafGuard without a store remains purely in-memory
    mem_clock = [1000.0]
    mem_guard = RateAndWafGuard(tmp_cfg, clock=lambda: mem_clock[0])
    mem_guard.trigger_waf_freeze("Solo.Example.Com")
    assert mem_guard.frozen_remaining("solo.example.com") == float(tmp_cfg.waf_freeze_seconds)
    assert store.list_active_waf_freezes(now_epoch=mem_clock[0]) == {}

    # 2. Two independent RateAndWafGuard instances sharing SQLite see each other's UTC-epoch freezes
    shared_epoch = [1_700_000_000.0]
    g_proxy = RateAndWafGuard(tmp_cfg, store=store, wall_clock=lambda: shared_epoch[0])
    g_gw = RateAndWafGuard(tmp_cfg, store=store, wall_clock=lambda: shared_epoch[0])
    g_proxy.trigger_waf_freeze("API.Example.Com", target_id=tid, status=403, source="proxy")
    assert g_gw.frozen_remaining("api.example.com") == float(tmp_cfg.waf_freeze_seconds)
    ok, reason, wait_s = g_gw.check_and_consume("api.example.com", 0.8)
    assert ok is False and reason == "waf_frozen" and wait_s == float(tmp_cfg.waf_freeze_seconds)
    assert "api.example.com" in g_gw.frozen_hosts()

    # After cooldown elapses, both guards and SQLite release the freeze
    shared_epoch[0] += tmp_cfg.waf_freeze_seconds + 1.0
    assert g_gw.frozen_remaining("api.example.com") == 0.0
    assert g_gw.frozen_hosts() == {}
    ok2, reason2, _ = g_gw.check_and_consume("api.example.com", 0.8)
    assert ok2 is True and reason2 == "ok"

    # 3. _op_status exposes context_tokens and budget for authenticated runs
    gw = GatewayHandler(store, config=tmp_cfg, notifier=lambda *a: None)
    host_status = gw.handle_rpc({"op": "status"})
    assert host_status["ok"] is True and "context_tokens" not in host_status and "budget" not in host_status
    run_status = gw.handle_rpc({"token": tok, "op": "status"})
    assert run_status["ok"] is True
    assert run_status["context_tokens"] == 23456
    assert run_status["budget"] is not None and run_status["budget"]["budget_m"] == float(tmp_cfg.max_hunt_minutes)


def test_gateway_executor_pool_sizing_and_routing(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GatewayHandler sizes `_fast_worker` (default 4) and `_network_worker` (default 8) from HackbotConfig
    and routes `_NETWORK_SYNC_OPS` separately from fast metadata RPCs."""
    import threading
    from hackbot.gateway.ops import _NETWORK_SYNC_OPS

    assert tmp_cfg.gateway_fast_workers == 4
    assert tmp_cfg.gateway_network_workers == 8
    assert _NETWORK_SYNC_OPS == frozenset({
        "sweep", "probe", "crawl",
        "js_mirror", "js_decompile",
        "oob_new", "oob_poll", "oob_list",
    })

    monkeypatch.setenv("HACKBOT_GATEWAY_FAST_WORKERS", "3")
    monkeypatch.setenv("HACKBOT_GATEWAY_NETWORK_WORKERS", "6")
    env_cfg = HackbotConfig(data_dir=tmp_cfg.data_dir, var_dir=tmp_cfg.var_dir, work_dir=tmp_cfg.work_dir)
    assert env_cfg.gateway_fast_workers == 3
    assert env_cfg.gateway_network_workers == 6

    seed_web_target(store)
    tok = seed_run(store, run_id="run_pool_route", role="web_deep")
    gw = GatewayHandler(
        store,
        config=env_cfg,
        http_transport=lambda *a: {"status": 200, "headers": {"content-type": "application/json"}, "body": "{}"},
        notifier=lambda *a: None,
        dns_resolver=_public,
    )
    assert not hasattr(gw, "_sync_worker")
    assert gw._fast_worker._max_workers == 3
    assert gw._network_worker._max_workers == 6

    seen_threads: dict[str, str] = {}
    orig_dispatch = gw._dispatch_sync

    def spy_dispatch(run: dict[str, Any], op: str, payload: dict[str, Any]) -> dict[str, Any]:
        seen_threads[op] = threading.current_thread().name
        return orig_dispatch(run, op, payload)

    gw._dispatch_sync = spy_dispatch  # type: ignore[method-assign]

    async def _exercise() -> None:
        r_status = await gw.handle_rpc_async({"token": tok, "op": "status"})
        r_facts = await gw.handle_rpc_async({"token": tok, "op": "fact", "action": "list"})
        r_oob = await gw.handle_rpc_async({"token": tok, "op": "oob_list"})
        r_sweep = await gw.handle_rpc_async({
            "token": tok, "op": "sweep", "mode": "matrix",
            "url": "https://api.example.com/v1/item", "actors": ["user_a"],
        })
        assert r_status["ok"] and r_facts["ok"] and r_oob["ok"] and r_sweep["ok"]

    try:
        asyncio.run(_exercise())
    finally:
        gw.close()

    assert seen_threads["status"].startswith("hb-fast")
    assert seen_threads["fact"].startswith("hb-fast")
    assert seen_threads["oob_list"].startswith("hb-network")
    assert seen_threads["sweep"].startswith("hb-network")

    # Zero leaked executor threads after close()
    leaked = [t.name for t in threading.enumerate() if t.name.startswith(("hb-fast", "hb-network"))]
    assert leaked == [], f"Leaked gateway worker threads after close(): {leaked}"


def test_saturated_network_worker_pool_does_not_stall_fast_metadata_rpcs(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Blocking every `_network_worker` thread with rate-limited/slow sweeps must never stall fast metadata
    RPCs (`status`, `fact_list`) on `_fast_worker`, and `close()` leaves zero leaked threads."""
    import threading
    import time

    seed_web_target(store)
    tok = seed_run(store, run_id="run_starve", role="web_deep")
    tmp_cfg.gateway_fast_workers = 4
    tmp_cfg.gateway_network_workers = 2

    all_blocked = threading.Event()
    release_sweeps = threading.Event()
    in_flight = 0
    in_flight_lock = threading.Lock()

    def blocking_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        nonlocal in_flight
        with in_flight_lock:
            in_flight += 1
            if in_flight >= tmp_cfg.gateway_network_workers:
                all_blocked.set()
        release_sweeps.wait(timeout=5.0)
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok": true}'}

    clock_lock = threading.Lock()
    now_clock = [100.0]

    def advancing_clock() -> float:
        with clock_lock:
            now_clock[0] += 5.0
            return now_clock[0]

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=blocking_http,
        notifier=lambda *a: None,
        clock=advancing_clock,
        dns_resolver=_public,
    )

    async def _run() -> tuple[float, float]:
        # Warm up fast pool
        assert (await gw.handle_rpc_async({"token": tok, "op": "status"}))["ok"] is True

        # Saturate every thread in `_network_worker`
        sweeps = [
            asyncio.create_task(gw.handle_rpc_async({
                "token": tok, "op": "sweep", "mode": "matrix",
                "url": f"https://api.example.com/v1/orders/{i}",
                "actors": ["user_a"],
            }))
            for i in range(tmp_cfg.gateway_network_workers)
        ]
        assert await asyncio.to_thread(all_blocked.wait, 2.0), "network worker threads failed to saturate"

        t0 = time.perf_counter()
        r_status = await gw.handle_rpc_async({"token": tok, "op": "status"})
        status_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        r_fact = await gw.handle_rpc_async({"token": tok, "op": "fact", "action": "list"})
        fact_ms = (time.perf_counter() - t1) * 1000.0

        assert r_status["ok"] is True and r_fact["ok"] is True
        release_sweeps.set()
        results = await asyncio.gather(*sweeps)
        assert all(r["ok"] for r in results), results
        return status_ms, fact_ms

    try:
        status_ms, fact_ms = asyncio.run(_run())
    finally:
        release_sweeps.set()
        gw.close()

    assert status_ms < 50.0, f"status RPC stalled while network pool saturated: {status_ms:.2f}ms"
    assert fact_ms < 50.0, f"fact_list RPC stalled while network pool saturated: {fact_ms:.2f}ms"
    leaked = [t.name for t in threading.enumerate() if t.name.startswith(("hb-fast", "hb-network"))]
    assert leaked == [], f"Leaked gateway worker threads after close(): {leaked}"


def test_concurrent_rate_limited_sweeps_and_crawls_keep_metadata_under_10ms(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Repro benchmark regression: 4 concurrent 3-actor sweeps and 4 concurrent 2-page crawls keep
    authenticated `status` and `fact_list` latency under 10 ms."""
    import threading
    import time

    seed_web_target(store)
    tok = seed_run(store, run_id="run_bench_reg", role="web_deep")

    def fake_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        # Real sleep simulates live network/pacing wait even when tests/virtual_pacing.py virtualizes
        # server.time.sleep, ensuring all 4 sweeps/crawls actively occupy `_network_worker` threads.
        time.sleep(0.15)
        if url.endswith("/page1"):
            return {"status": 200, "headers": {"content-type": "text/html"}, "body": '<a href="/page2">next</a>'}
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok": true}'}

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=fake_http,
        notifier=lambda *a: None,
        dns_resolver=_public,
    )

    async def _run() -> tuple[float, float, float]:
        # Warm up SQLite + fast pool
        assert (await gw.handle_rpc_async({"token": tok, "op": "status"}))["ok"] is True

        # 4 concurrent 3-actor sweeps (sleeping on host_rate_limit in `_network_worker`)
        sweeps = [
            asyncio.create_task(gw.handle_rpc_async({
                "token": tok, "op": "sweep", "mode": "matrix",
                "url": f"https://api.example.com/v1/orders/{i}",
                "actors": ["user_a", "user_b", "admin"],
            }))
            for i in range(4)
        ]
        await asyncio.sleep(0.05)
        t0 = time.perf_counter()
        r_status = await gw.handle_rpc_async({"token": tok, "op": "status"})
        sweep_status_ms = (time.perf_counter() - t0) * 1000.0
        t1 = time.perf_counter()
        r_fact = await gw.handle_rpc_async({"token": tok, "op": "fact", "action": "list"})
        sweep_fact_ms = (time.perf_counter() - t1) * 1000.0
        assert r_status["ok"] is True and r_fact["ok"] is True
        await asyncio.gather(*sweeps)

        # 4 concurrent 2-page crawls (sleeping on host_rate_limit in `_network_worker`)
        crawls = [
            asyncio.create_task(gw.handle_rpc_async({
                "token": tok, "op": "crawl",
                "url": "https://api.example.com/page1",
                "max_pages": 2,
            }))
            for _ in range(4)
        ]
        await asyncio.sleep(0.05)
        t2 = time.perf_counter()
        r_status2 = await gw.handle_rpc_async({"token": tok, "op": "status"})
        crawl_status_ms = (time.perf_counter() - t2) * 1000.0
        assert r_status2["ok"] is True
        await asyncio.gather(*crawls)
        return sweep_status_ms, sweep_fact_ms, crawl_status_ms

    try:
        sweep_status_ms, sweep_fact_ms, crawl_status_ms = asyncio.run(_run())
    finally:
        gw.close()

    assert sweep_status_ms < 10.0, f"status during 4 sweeps took {sweep_status_ms:.2f}ms (>= 10ms)"
    assert sweep_fact_ms < 10.0, f"fact_list during 4 sweeps took {sweep_fact_ms:.2f}ms (>= 10ms)"
    assert crawl_status_ms < 10.0, f"status during 4 crawls took {crawl_status_ms:.2f}ms (>= 10ms)"
    leaked = [t.name for t in threading.enumerate() if t.name.startswith(("hb-fast", "hb-network"))]
    assert leaked == [], f"Leaked gateway worker threads after close(): {leaked}"


def test_obs_list_redacts_secrets_for_final_gate_and_avoids_redos(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """`final_gate` must only search redacted bodies in `obs_list`, and pattern matching must be linear-time."""
    import gzip
    import time
    from hackbot.core.models import Observation
    from hackbot.core.util import utc_now_iso

    _prog, tid = seed_web_target(store)
    tok_fg = seed_run(store, run_id="run_obs_fg", target_id=tid, role="final_gate")
    tok_hunter = seed_run(store, run_id="run_obs_hunter", target_id=tid, role="web_deep")

    jwt_canary = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyX3NlY3JldCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    flow_file = tmp_cfg.flows_dir / "flow_redaction_redos.json.gz"
    flow_file.parent.mkdir(parents=True, exist_ok=True)
    req_body = json.dumps({"password": "REQ_PASS_CANARY_991", "action": "login_visible_marker"})
    resp_body = json.dumps(
        {
            "password": "HB_REDACTED_CANARY_XYZ",
            "api_token": "TOK_SECRET_CANARY_777",
            "bearer_blob": f"prefix {jwt_canary} suffix",
            "note": "a" * 24 + "!",
            "public_tag": "SAFE_VISIBLE_TAG_42",
        }
    )
    with gzip.open(flow_file, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": "https://api.example.com/v1/auth/login",
                "method": "POST",
                "status": 200,
                "request_headers": {},
                "request_body": req_body,
                "response_headers": {"content-type": "application/json"},
                "response_body": resp_body,
            },
            gz,
        )

    long_flow_file = tmp_cfg.flows_dir / "flow_long_body.json.gz"
    with gzip.open(long_flow_file, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": "https://api.example.com/v1/long",
                "method": "GET",
                "status": 200,
                "request_headers": {},
                "response_headers": {"content-type": "text/plain"},
                "response_body": ("x" * 33_000) + "TAIL_BEYOND_32K_CAP",
            },
            gz,
        )

    for fid, path_shape, fref in (
        ("flow_redaction_redos", "/v1/auth/login", flow_file),
        ("flow_long_body", "/v1/long", long_flow_file),
    ):
        store.insert_observation(
            Observation(
                flow_id=fid,
                ts=utc_now_iso(),
                target_id=tid,
                actor_profile="user_a",
                host="api.example.com",
                method="POST" if fid == "flow_redaction_redos" else "GET",
                path_shape=path_shape,
                status=200,
                content_type="application/json",
                body_hash=f"h_{fid}",
                body_len=128,
                flow_file_ref=str(fref),
                entities_json="{}",
                scope_status="in_scope",
                unreliable=0,
            )
        )

    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_obs_hunter"),
        title="Auth flow redaction test candidate",
        locations=["POST /v1/auth/login"],
        shipped_version="live",
        attacker_story="Cited flows: flow_redaction_redos and flow_long_body",
    )
    store.set_current_cand("run_obs_fg", cid)
    store.set_current_cand("run_obs_jury", cid)

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"})

    # 1. final_gate cannot match redacted password, token, or JWT values via obs list body_grep,
    #    while non-sensitive fields in both request and response remain searchable.
    for role_tok in (tok_fg,):
        for secret_needle in ("HB_REDACTED_CANARY_X", "REQ_PASS_CANARY_991", "TOK_SECRET_CANARY_777", "SflKxwRJSMeKKF2"):
            res = gw.handle_rpc({"token": role_tok, "op": "obs", "action": "list", "body_grep": secret_needle})
            assert res["ok"] is True
            assert [r["flow_id"] for r in res["observations"]] == [], f"leaked {secret_needle} via obs list"
        for safe_needle in ("SAFE_VISIBLE_TAG_42", "login_visible_marker"):
            res_ok = gw.handle_rpc({"token": role_tok, "op": "obs", "action": "list", "body_grep": safe_needle})
            assert res_ok["ok"] is True
            assert [r["flow_id"] for r in res_ok["observations"]] == ["flow_redaction_redos"]

    # 2. Non-redacted hunter roles can still search unredacted bodies as before.
    hunter_res = gw.handle_rpc({"token": tok_hunter, "op": "obs", "action": "list", "body_grep": "HB_REDACTED_CANARY_X"})
    assert hunter_res["ok"] is True
    assert [r["flow_id"] for r in hunter_res["observations"]] == ["flow_redaction_redos"]

    # 3. Pathological ReDoS pattern `(a+)+$` against 24 repeated 'a's + '!' must complete in < 0.1s (no backtracking).
    t0 = time.monotonic()
    redos_res = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "body_grep": "(a+)+$"})
    elapsed = time.monotonic() - t0
    assert elapsed < 0.1, f"obs list body_grep took {elapsed:.3f}s on ReDoS pattern"
    assert redos_res["ok"] is True or "error" in redos_res

    # 4. Simple `|` alternation continues to work safely across filter, path, and body_grep.
    alt_res = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "body_grep": "NOPE_1|SAFE_VISIBLE_TAG_42"})
    assert alt_res["ok"] is True and [r["flow_id"] for r in alt_res["observations"]] == ["flow_redaction_redos"]
    path_alt = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "path": "/v1/nope|/v1/auth/login"})
    assert path_alt["ok"] is True and [r["flow_id"] for r in path_alt["observations"]] == ["flow_redaction_redos"]

    # 5. Patterns exceeding 256 characters are rejected cleanly.
    too_long = "a" * 257
    for field in ("filter", "path", "body_grep"):
        err_res = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", field: too_long})
        assert err_res["ok"] is False and "maximum length" in err_res["error"]

    # 6. Per-flow body_grep slice is capped at 32,768 chars.
    tail_res = gw.handle_rpc({"token": tok_hunter, "op": "obs", "action": "list", "body_grep": "TAIL_BEYOND_32K_CAP"})
    assert tail_res["ok"] is True and tail_res["observations"] == []

