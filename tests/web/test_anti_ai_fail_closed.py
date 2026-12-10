"""Tests for fail-closed Anti-AI eligibility across ScopeChecker, Stage 0, WebScopeProxy, Gateway, HQ, and Orchestrator."""

from __future__ import annotations

import asyncio
import inspect
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from hackbot.cli import build_parser, main as cli_main
from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import hq
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.surfaces.web.intake import catalog_meta_path, search_catalog, sync_catalog
from hackbot.surfaces.web.pipeline import start_web_target
from hackbot.surfaces.web.proxy import WebScopeProxy
from hackbot.surfaces.web.scope import ScopeChecker
from hackbot.surfaces.web.stage0 import collect_live_stage0
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target


def _public_dns(host: str, port: int = 443, **kw: Any) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port or 443)))]


def _events_of_type(store: HuntStore, kind: str) -> list[dict[str, Any]]:
    path = store.config.events_log_path
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("kind") == kind:
            out.append(row)
    return out


def test_scope_checker_requires_anti_ai_status_and_enforces_fail_closed() -> None:
    scope = {"include": ["app.example.com"], "exclude": [], "blocked_paths": []}
    h = compute_scope_hash(scope)

    # anti_ai_status is a required keyword-only argument
    with pytest.raises(TypeError):
        ScopeChecker(scope, h)  # type: ignore[call-arg]

    for blocked_status in ("prohibited", "unknown", ""):
        checker = ScopeChecker(scope, h, anti_ai_status=blocked_status, allow_local_fixture=False)
        dec = checker.check_url("https://app.example.com/api/me")
        assert dec.allowed is False
        assert "anti_ai_denied" in dec.reason
        host_dec = checker.check_host("app.example.com")
        assert host_dec.allowed is False
        assert "anti_ai_denied" in host_dec.reason

    for ok_status in ("allowed", "restricted"):
        checker = ScopeChecker(scope, h, anti_ai_status=ok_status, allow_local_fixture=False)
        assert checker.check_url("https://app.example.com/api/me").allowed is True
        assert checker.check_host("app.example.com").allowed is True
        assert checker.check_url("https://evil.example.org/").allowed is False
        assert checker.check_host("evil.example.org").allowed is False

    # Local loopback CTF fixtures remain exempt when allow_local_fixture=True
    local_scope = {"include": ["http://127.0.0.1:8080"], "exclude": [], "blocked_paths": []}
    local_checker = ScopeChecker(
        local_scope,
        compute_scope_hash(local_scope),
        anti_ai_status="unknown",
        allow_local_fixture=True,
    )
    assert local_checker.check_url("http://127.0.0.1:8080/health").allowed is True


@pytest.mark.parametrize("status", ["unknown", "prohibited"])
def test_stage0_blocks_ineligible_targets_without_sending_packets(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    monkeypatch: pytest.MonkeyPatch,
    status: str,
) -> None:
    _pid, tid = seed_web_target(store, anti_ai_status=status)
    sent_requests: list[str] = []

    def _forbid_http(self: Any, method: str, url: str, headers: dict[str, str], body: Any, **kw: Any) -> dict[str, Any]:
        sent_requests.append(url)
        raise AssertionError(f"upstream HTTP request must not fire for anti_ai_status={status}: {url}")

    monkeypatch.setattr("hackbot.gateway.http_pool.GatewayHttpPool.request", _forbid_http)

    res = collect_live_stage0(
        store,
        tmp_cfg,
        tid,
        allow_local_fixture_scope=False,
        enable_network=True,
    )
    assert res["ok"] is True
    assert sent_requests == []
    assert any("anti_ai_denied" in u for u in res["unknowns"])
    denied = _events_of_type(store, "anti_ai_denied")
    assert len(denied) == 1
    assert denied[0]["target_id"] == tid
    assert denied[0]["anti_ai_status"] == status
    assert denied[0]["via"] == "stage0"


@pytest.mark.parametrize("status", ["unknown", "prohibited"])
def test_proxy_blocks_ineligible_and_midrun_tampered_targets(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    status: str,
) -> None:
    pid, tid = seed_web_target(store, anti_ai_status="allowed")
    proxy = WebScopeProxy(
        store,
        tmp_cfg,
        tid,
        port=0,
        allow_local_fixture_scope=False,
        dns_resolver=_public_dns,
    )
    ready = threading.Event()
    holder: dict[str, Any] = {}
    loop = asyncio.new_event_loop()
    upstream_called = False

    def _bg() -> None:
        asyncio.set_event_loop(loop)

        async def _main() -> None:
            await proxy.start()
            assert proxy._client is not None
            orig_request = proxy._client.request

            async def _forbid_upstream(*args: Any, **kwargs: Any) -> Any:
                nonlocal upstream_called
                upstream_called = True
                return await orig_request(*args, **kwargs)

            proxy._client.request = _forbid_upstream  # type: ignore[method-assign]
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
        # Mutate SQLite record mid-run to simulate a policy downgrade or DB tampering
        store.conn.execute("UPDATE programs SET anti_ai_status=? WHERE program_id=?", (status, pid))
        store.conn.commit()

        with httpx.Client(proxy=proxy.url, timeout=5.0) as client:
            resp = client.get("http://api.example.com/v1/items")
            assert resp.status_code == 403
            assert "anti_ai_denied" in resp.text
            assert "anti_ai_denied" in (resp.headers.get("x-hb-proxy-error") or "")
        assert upstream_called is False
        denied = _events_of_type(store, "anti_ai_denied")
        assert len(denied) >= 1
        assert denied[-1]["target_id"] == tid
        assert denied[-1]["anti_ai_status"] == status
        assert denied[-1]["via"] == "proxy"
    finally:
        loop.call_soon_threadsafe(holder["stop"].set)
        th.join(timeout=5.0)


@pytest.mark.parametrize("status", ["unknown", "prohibited"])
def test_gateway_preflight_blocks_live_network_ops_and_exposes_scope_status(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    status: str,
) -> None:
    pid, tid = seed_web_target(store, anti_ai_status="allowed")
    tok = seed_run(store, run_id=f"run_ai_{status}", target_id=tid, role="web_deep")
    http_calls: list[str] = []

    def _forbid_http(method: str, url: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
        http_calls.append(url)
        return {"status": 200, "headers": {}, "body": "ok"}

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=_forbid_http,
        notifier=lambda *a: None,
        dns_resolver=_public_dns,
    )

    # Downgrade status in SQLite while gateway is running
    store.conn.execute("UPDATE programs SET anti_ai_status=? WHERE program_id=?", (status, pid))
    store.conn.commit()

    # Read-only `scope` op remains allowed and exposes anti_ai_status
    scope_res = gw.handle_rpc({"token": tok, "op": "scope"})
    assert scope_res["ok"] is True
    assert scope_res["anti_ai_status"] == status

    # Live network op is denied before any upstream HTTP call
    mir = gw.handle_rpc({"token": tok, "op": "js_mirror", "urls": ["https://api.example.com/app.js"]})
    assert mir["ok"] is False
    assert "anti_ai_denied" in str(mir["error"])
    assert http_calls == []

    denied = _events_of_type(store, "anti_ai_denied")
    assert len(denied) == 1
    assert denied[0]["target_id"] == tid
    assert denied[0]["op"] == "js_mirror"
    assert denied[0]["anti_ai_status"] == status
    assert denied[0]["via"] == "gateway"


@pytest.mark.parametrize("status", ["unknown", "prohibited"])
def test_hq_set_hunting_and_orchestrator_pause_ineligible_targets(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    tmp_path: Path,
    status: str,
) -> None:
    shared = tmp_path / f"shared_{status}"
    shared.mkdir()
    pid = f"prg_gate_{status}"
    tid = f"tgt_gate_{status}"
    store.upsert_program(
        make_program(
            pid,
            platform="yeswehack",
            handle=f"gate-{status}",
            scope_obj={"include": ["https://app.example.com"], "exclude": []},
            anti_ai_status=status,
        )
    )
    store.upsert_target(make_target(tid, pid, surface_type="web", status="queued", shared_folder=str(shared)))

    # 1. hq.set_hunting refuses activation and pauses target
    with pytest.raises(ValueError, match="anti_ai_denied"):
        hq.set_hunting(store, tmp_cfg, tid, True)
    assert store.get_target(tid)["status"] == "paused"
    assert tid not in hq.read_settings(tmp_cfg)["hunting"]

    # 2. Orchestrator.start_targets also refuses even if target is re-queued directly in DB
    store.set_target_status(tid, "queued")
    tmp_cfg.web_variant = "template-1"
    tmp_cfg.web_proxy_enabled = True
    proxy_started = False

    class _DummyDaemon:
        async def list_sessions(self) -> list[dict[str, Any]]:
            return []

    orch = Orchestrator(store, _DummyDaemon(), config=tmp_cfg, target_ids=[tid])

    async def _forbid_proxy(_tid: str) -> None:
        nonlocal proxy_started
        proxy_started = True
        raise AssertionError("WebScopeProxy must not start for ineligible target")

    orch._start_web_proxy = _forbid_proxy  # type: ignore[method-assign]
    asyncio.run(orch.start_targets())

    assert proxy_started is False
    assert store.get_target(tid)["status"] == "paused"
    assert store.list_runs(target_id=tid) == []
    denied = _events_of_type(store, "anti_ai_denied")
    assert any(d.get("via") == "hq" and d.get("target_id") == tid for d in denied)
    assert any(d.get("via") == "orchestrator" and d.get("target_id") == tid for d in denied)


def test_verify_policy_cli_unlocks_unknown_and_restricted_inserts_policy_fact(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    added = hq.add_web_target(
        store,
        tmp_cfg,
        platform="yeswehack",
        handle="verify-flow",
        urls=["https://app.verify.test"],
    )
    tid = str(added["target"])
    assert added["anti_ai_status"] == "unknown"

    # Attempting to hunt before verification pauses target
    with pytest.raises(ValueError, match="verify-policy"):
        hq.set_hunting(store, tmp_cfg, tid, True)
    assert store.get_target(tid)["status"] == "paused"

    # Operator runs `hb hq verify-policy <tid> --status restricted --policy-file <path>`
    policy_path = tmp_path / "policy.txt"
    policy_path.write_text("AI-assisted research is permitted; researchers must disclose AI usage.", encoding="utf-8")

    parsed = build_parser().parse_args(
        ["hq", "verify-policy", tid, "--status", "restricted", "--policy-file", str(policy_path)]
    )
    assert parsed.status == "restricted"
    rc = cli_main(
        ["hq", "verify-policy", tid, "--status", "restricted", "--policy-file", str(policy_path)],
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["anti_ai_status"] == "restricted"
    assert out["target_status"] == "queued"

    # Target now unlocks cleanly in set_hunting
    hunt_res = hq.set_hunting(store, tmp_cfg, tid, True)
    assert hunt_res["ok"] is True
    assert tid in hunt_res["settings"]["hunting"]

    # Starting the web target attaches a mandatory (idempotent) `policy` Fact to Target Brief
    spawned: list[str] = []

    class _MiniOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.cfg.web_variant = "template-1"
            self.cfg.stage0_live_collect = False

        def new_run(self, target_id: str, role: str) -> None:
            spawned.append(role)

    orch = _MiniOrch()
    start_web_target(orch, tid)
    start_web_target(orch, tid)  # idempotent check

    assert spawned == ["cartographer", "cartographer"]
    prog_id = str(store.get_target(tid)["program_id"])
    facts = [
        f
        for f in store.search_facts("*", program_id=prog_id, limit=50)
        if f["fact_kind"] == "policy" and str(f["target_id"]) == tid
    ]
    assert len(facts) == 1
    assert "Anti-AI policy restricted" in str(facts[0]["summary"])
    assert "must disclose AI usage" in str(facts[0]["summary"])


def test_add_web_target_warnings_no_allow_prohibited_full_policy_and_ranking(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
) -> None:
    # 1. allow_prohibited parameter is completely removed
    assert "allow_prohibited" not in inspect.signature(hq.add_web_target).parameters

    # 2. Policy text longer than 4000 chars is NOT truncated and still classifies clauses past char 4500
    long_prefix = "Standard bug bounty scope guidance. " * 140  # > 5000 chars
    long_policy_prohibited = long_prefix + "Do not use AI scanners or LLM agents on this program."
    sample = {
        "yeswehack": [
            {
                "id": "z-unknown",
                "name": "Z Unknown",
                "bounty": True,
                "policy": "",
                "targets": {"in_scope": [{"target": "https://u.test"}, {"target": "https://u2.test"}]},
            },
            {
                "id": "r-restricted",
                "name": "R Restricted",
                "bounty": True,
                "policy": "Researchers must disclose AI assistance.",
                "targets": {"in_scope": [{"target": "https://r.test"}]},
            },
            {
                "id": "a-allowed",
                "name": "A Allowed",
                "bounty": True,
                "policy": "AI tools are allowed for testing.",
                "targets": {"in_scope": [{"target": "https://a.test"}]},
            },
            {
                "id": "p-long-prohibited",
                "name": "P Long Prohibited",
                "bounty": True,
                "policy": long_policy_prohibited,
                "targets": {"in_scope": [{"target": "https://p.test"}]},
            },
        ]
    }
    sync_res = sync_catalog(tmp_cfg, fetcher=lambda plat, url: sample.get(plat, []), platforms=("yeswehack",))
    assert sync_res["ok"] is True

    # 3. search_catalog ranks allowed -> restricted -> unknown -> prohibited
    found = search_catalog(tmp_cfg, platform="yeswehack")
    handles = [p["handle"] for p in found["programs"]]
    assert handles == ["a-allowed", "r-restricted", "z-unknown", "p-long-prohibited"]

    # 4. Full untruncated policy_text (>4000 chars) refuses prohibited program
    with pytest.raises(ValueError, match="prohibits AI"):
        hq.add_web_target(store, tmp_cfg, from_catalog="p-long-prohibited", platform="yeswehack")

    # 5. Stale catalog + unknown policy returns BOTH warnings in `warnings` list (no legacy `warning` key)
    meta_p = catalog_meta_path(tmp_cfg)
    meta = json.loads(meta_p.read_text(encoding="utf-8"))
    meta["synced_at"] = "2020-01-01T00:00:00+00:00"
    meta_p.write_text(json.dumps(meta), encoding="utf-8")

    res = hq.add_web_target(store, tmp_cfg, from_catalog="z-unknown", platform="yeswehack")
    assert res["ok"] is True
    assert res["anti_ai_status"] == "unknown"
    assert "warning" not in res
    assert isinstance(res.get("warnings"), list) and len(res["warnings"]) == 2
    assert any("stale" in w for w in res["warnings"])
    assert any("anti_ai_status=unknown" in w and "verify-policy" in w for w in res["warnings"])
