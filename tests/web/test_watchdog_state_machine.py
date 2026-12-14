"""Unit and integration tests for the persisted run-scoped web watchdog state machine."""

from __future__ import annotations

import asyncio
import gzip
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Fact, Observation, Program, Run, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import canonical_path_shape, generate_cap_token, new_ulid, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.surfaces.web import browse as web_browse
from hackbot.surfaces.web import proxy as web_proxy
from hackbot.surfaces.web import race as web_race
from hackbot.surfaces.web import watchdog
from hackbot.surfaces.web.scope import ScopeChecker


def _seed_web_env(
    store: HuntStore,
    cfg: HackbotConfig,
    base_url: str = "https://wd-sm.example/",
    *,
    run_id: str = "run_wd_active",
    role: str = "web_deep",
    started_at: str | None = None,
) -> tuple[str, str, str, str]:
    now = started_at or utc_now_iso()
    pid = new_ulid("prg_")
    tid = new_ulid("tgt_")
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    scope_obj = {"include": [base_url], "exclude": []}
    from hackbot.core.util import compute_scope_hash

    scope_hash = compute_scope_hash(scope_obj)
    store.upsert_program(
        Program(
            program_id=pid,
            handle="wd-sm-prog",
            platform="oss",
            scope_json=json.dumps(scope_obj),
            approved_scope_hash=scope_hash,
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
        )
    )
    store.upsert_target(
        Target(
            target_id=tid,
            program_id=pid,
            campaign_mode="bounty_ev",
            surface_type="web",
            source_path=base_url,
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    raw_tok, tok_hash = generate_cap_token()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=tid,
            role=role,
            harness="droid",
            model_id="m",
            model_family="deepseek",
            script_mode="on",
            chat_id=f"chat_{run_id}",
            cap_token_hash=tok_hash,
            status="running",
            last_progress_at=now,
            started_at=now,
        )
    )
    return pid, tid, run_id, raw_tok


def _add_sibling_run(store: HuntStore, tid: str, run_id: str = "run_wd_sibling", started_at: str | None = None) -> str:
    now = started_at or utc_now_iso()
    raw_tok, tok_hash = generate_cap_token()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=tid,
            role="web_broad",
            harness="droid",
            model_id="m",
            model_family="deepseek",
            script_mode="on",
            chat_id=f"chat_{run_id}",
            cap_token_hash=tok_hash,
            status="running",
            last_progress_at=now,
            started_at=now,
        )
    )
    return raw_tok


def _insert_obs(
    store: HuntStore,
    *,
    tid: str,
    ts: str,
    status: int,
    host: str = "wd-sm.example",
    method: str = "POST",
    path_shape: str = "/api/v1/items",
    body_hash: str = "h_default",
    content_type: str = "application/json",
    flow_file_ref: str = "",
    entities_json: str = "{}",
    run_id: str | None = None,
    flow_id: str | None = None,
) -> str:
    fid = flow_id or new_ulid("flow_")
    store.insert_observation(
        Observation(
            flow_id=fid,
            ts=ts,
            target_id=tid,
            actor_profile="user_a",
            host=host,
            method=method,
            path_shape=path_shape,
            status=status,
            content_type=content_type,
            body_hash=body_hash,
            body_len=32,
            flow_file_ref=flow_file_ref,
            entities_json=entities_json,
            scope_status="in_scope",
            run_id=run_id,
        )
    )
    return fid


# --------------------------------------------------------------------------- 1. SQLite migration on existing DBs
def test_sqlite_migration_adds_run_id_and_watchdog_state_json_on_existing_db(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    # Create legacy schema WITHOUT runs.watchdog_state_json, observations.run_id, or facts.run_id
    conn.executescript(
        """
        CREATE TABLE programs (
            program_id TEXT PRIMARY KEY,
            platform TEXT NOT NULL,
            handle TEXT NOT NULL,
            scope_json TEXT NOT NULL,
            approved_scope_hash TEXT NOT NULL,
            approved_by TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE targets (
            target_id TEXT PRIMARY KEY,
            program_id TEXT NOT NULL,
            campaign_mode TEXT NOT NULL,
            surface_type TEXT NOT NULL,
            source_path TEXT NOT NULL,
            shared_folder TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            updated_at TEXT NOT NULL
        );
        CREATE TABLE runs (
            run_id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL,
            role TEXT NOT NULL,
            harness TEXT NOT NULL,
            model_id TEXT NOT NULL,
            model_family TEXT NOT NULL,
            chat_id TEXT,
            session_id TEXT,
            session_title TEXT,
            parent_run_id TEXT,
            script_mode TEXT NOT NULL,
            cap_token_hash TEXT UNIQUE,
            current_cand_id INTEGER,
            verdicts_seen_at TEXT,
            status TEXT NOT NULL DEFAULT 'running',
            last_progress_at TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT
        );
        CREATE TABLE observations (
            flow_id TEXT PRIMARY KEY,
            ts TEXT NOT NULL,
            target_id TEXT NOT NULL,
            actor_profile TEXT NOT NULL,
            host TEXT NOT NULL,
            method TEXT NOT NULL,
            path_shape TEXT NOT NULL,
            status INTEGER NOT NULL,
            content_type TEXT,
            body_hash TEXT NOT NULL,
            body_len INTEGER NOT NULL,
            flow_file_ref TEXT NOT NULL,
            entities_json TEXT NOT NULL DEFAULT '{}',
            scope_status TEXT NOT NULL,
            unreliable INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE facts (
            fact_id TEXT PRIMARY KEY,
            program_id TEXT NOT NULL,
            target_id TEXT,
            commit_sha TEXT,
            fact_kind TEXT NOT NULL CHECK (fact_kind IN ('policy','waf','patched','sibling','architecture','auth','unknown','primitive')),
            summary TEXT NOT NULL,
            proof_flow_id TEXT,
            superseded_by TEXT,
            created_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version"):
        HuntStore(db_path, config=cfg)

    fresh_store = HuntStore(tmp_path / "v8.db", config=cfg)
    try:
        run_cols = {r[1] for r in fresh_store.conn.execute("PRAGMA table_info(runs)").fetchall()}
        obs_cols = {r[1] for r in fresh_store.conn.execute("PRAGMA table_info(observations)").fetchall()}
        fact_cols = {r[1] for r in fresh_store.conn.execute("PRAGMA table_info(facts)").fetchall()}
        assert "watchdog_state_json" in run_cols
        assert "run_id" in obs_cols
        assert "run_id" in fact_cols

        indexes = {r[1] for r in fresh_store.conn.execute("PRAGMA index_list(observations)").fetchall()}
        fact_indexes = {r[1] for r in fresh_store.conn.execute("PRAGMA index_list(facts)").fetchall()}
        assert "idx_obs_target_run_ts" in indexes
        assert "idx_facts_target_run_ts" in fact_indexes
    finally:
        fresh_store.close()


# --------------------------------------------------------------------------- 2. run_id population across insert sites
def test_run_id_populated_across_gateway_proxy_race_and_browse(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    pid, tid, rid, tok = _seed_web_env(store, tmp_cfg, "https://pop.example/", run_id="run_pop_1")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    # 1. Race insert site
    race_fid = web_race._persist_race_flow(
        gw,
        tid,
        "web_deep",
        "user_a",
        "POST",
        "https://pop.example/api/redeem",
        {},
        "{}",
        {"status": 200, "body": '{"ok":true}', "content_type": "application/json"},
        run_id=rid,
    )
    assert store.get_observation(race_fid)["run_id"] == rid

    # 2. Browse insert site
    scope_checker = ScopeChecker(
        json.dumps({"include": ["https://pop.example/"], "exclude": []}),
        store.get_program(pid)["approved_scope_hash"],
        anti_ai_status=store.get_program(pid)["anti_ai_status"],
        allow_local_fixture=True,
    )
    broker = web_browse.BrowserABroker(store, config=tmp_cfg)
    browse_fid = broker._persist_flow(
        tid,
        "user_a",
        {"url": "https://pop.example/dashboard", "method": "GET", "status": 200, "response_body": "ok"},
        scope_checker,
        run_id=rid,
    )
    assert browse_fid is not None
    assert store.get_observation(browse_fid)["run_id"] == rid

    # 3. Proxy insert site (explicit X-HB-Run-Id header stripped from forwarded headers + active run resolution)
    px = web_proxy.WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)
    fwd, _actor, _err = px._merge_actor_and_required_headers([("X-HB-Run-Id", rid), ("Accept", "application/json")])
    assert not any(k.lower() == "x-hb-run-id" for k in fwd)
    assert px._resolve_request_run_id([("X-HB-Run-Id", rid)]) == rid
    assert px._resolve_request_run_id([]) == rid  # unambiguous single active web run
    px_fid, _m, _d = px._persist_flow(
        actor="user_a",
        method="GET",
        url="https://pop.example/api/me",
        req_headers={},
        req_body=b"",
        status=200,
        resp_headers={"Content-Type": "application/json"},
        resp_body=b'{"id":1}',
        run_id=rid,
    )
    assert store.get_observation(px_fid)["run_id"] == rid

    # 4. Gateway _op_fact + _record_waf_freeze
    res_fact = gw.handle_rpc(
        {
            "token": tok,
            "op": "fact",
            "action": "add",
            "fact_kind": "ruled_out",
            "proof_flow_id": px_fid,
            "summary": "endpoint strictly rejects non-admin",
        }
    )
    assert res_fact["ok"] is True
    f_row = store.conn.execute("SELECT run_id FROM facts WHERE fact_id=?", (res_fact["fact_id"],)).fetchone()
    assert f_row["run_id"] == rid

    gw._record_waf_freeze(dict(store.get_program(pid)), tid, "pop.example", 429, run_id=rid)
    waf_row = store.conn.execute("SELECT run_id FROM facts WHERE fact_kind='waf' AND target_id=?", (tid,)).fetchone()
    assert waf_row["run_id"] == rid


# --------------------------------------------------------------------------- 3. Physical 410 Gone dead-target breaker
def test_is_target_gone_410_triggers_on_5_consecutive_across_2_paths(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    t0 = 1_800_000_000.0
    _pid, tid, rid, _tok = _seed_web_env(
        store, tmp_cfg, "https://gone.example/", run_id="run_gone_1", started_at=watchdog._iso_from_ts(t0)
    )
    paths = ("/api/v1/users", "/api/v1/orders", "/api/v1/users", "/api/v1/projects", "/api/v1/orders")
    for i, path in enumerate(paths):
        _insert_obs(
            store,
            tid=tid,
            ts=watchdog._iso_from_ts(t0 + 10 + i * 5),
            status=410,
            host="gone.example",
            method="GET",
            path_shape=path,
            body_hash="h410",
            run_id=rid,
        )

    res = watchdog.is_target_gone_410(store, tid, now=t0 + 60)
    assert res is not None
    assert res["consecutive_410"] == 5
    assert res["distinct_paths"] == ["/api/v1/orders", "/api/v1/projects", "/api/v1/users"]
    assert res["host"] == "gone.example"


def test_is_target_gone_410_suppressed_on_single_path_fewer_than_5_non_410_and_window_expiry(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    t0 = 1_800_010_000.0

    # 1. Single deprecated endpoint returning 410 (even >=5 consecutive) -> suppressed
    _p1, tid1, rid1, _ = _seed_web_env(
        store, tmp_cfg, "https://single410.example/", run_id="run_single410", started_at=watchdog._iso_from_ts(t0)
    )
    for i in range(6):
        _insert_obs(
            store,
            tid=tid1,
            ts=watchdog._iso_from_ts(t0 + 10 + i * 5),
            status=410,
            host="single410.example",
            method="GET",
            path_shape="/api/v1/deprecated",
            body_hash="h410",
            run_id=rid1,
        )
    assert watchdog.is_target_gone_410(store, tid1, now=t0 + 60) is None

    # 2. Fewer than 5 consecutive 410s across multiple paths -> suppressed
    _p2, tid2, rid2, _ = _seed_web_env(
        store, tmp_cfg, "https://few410.example/", run_id="run_few410", started_at=watchdog._iso_from_ts(t0)
    )
    for i, path in enumerate(("/a", "/b", "/c", "/d")):
        _insert_obs(
            store,
            tid=tid2,
            ts=watchdog._iso_from_ts(t0 + 10 + i * 5),
            status=410,
            host="few410.example",
            method="GET",
            path_shape=path,
            body_hash="h410",
            run_id=rid2,
        )
    assert watchdog.is_target_gone_410(store, tid2, now=t0 + 60) is None

    # 3. Non-410 interruption among the 5 most recent requests -> suppressed
    _p3, tid3, rid3, _ = _seed_web_env(
        store, tmp_cfg, "https://mixed410.example/", run_id="run_mixed410", started_at=watchdog._iso_from_ts(t0)
    )
    for i, (st, path) in enumerate([(410, "/a"), (410, "/b"), (200, "/health"), (410, "/c"), (410, "/d")]):
        _insert_obs(
            store,
            tid=tid3,
            ts=watchdog._iso_from_ts(t0 + 10 + i * 5),
            status=st,
            host="mixed410.example",
            method="GET",
            path_shape=path,
            body_hash=f"h_{st}",
            run_id=rid3,
        )
    assert watchdog.is_target_gone_410(store, tid3, now=t0 + 60) is None

    # 4. Window expiry: 5 consecutive 410s older than 180s -> suppressed
    _p4, tid4, rid4, _ = _seed_web_env(
        store, tmp_cfg, "https://stale410.example/", run_id="run_stale410", started_at=watchdog._iso_from_ts(t0)
    )
    for i, path in enumerate(("/a", "/b", "/c", "/d", "/e")):
        _insert_obs(
            store,
            tid=tid4,
            ts=watchdog._iso_from_ts(t0 + i * 5),
            status=410,
            host="stale410.example",
            method="GET",
            path_shape=path,
            body_hash="h410",
            run_id=rid4,
        )
    assert watchdog.is_target_gone_410(store, tid4, now=t0 + 100) is not None
    assert watchdog.is_target_gone_410(store, tid4, now=t0 + 250) is None


def test_gone_410_paused_latch_persists_across_restart_and_resets_on_resume(tmp_path: Path) -> None:
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        t0 = 1_800_020_000.0
        _pid, tid, rid, _tok = _seed_web_env(
            store, cfg, "https://latch410.example/", run_id="run_latch410", started_at=watchdog._iso_from_ts(t0)
        )

        class _FakeIpc:
            def __init__(self) -> None:
                self.commands: list[tuple[str, dict[str, Any]]] = []

            async def command(self, chat_id: str, cmd: dict[str, Any]) -> dict[str, Any]:
                self.commands.append((chat_id, cmd))
                return {"ok": True}

            async def list_chats(self) -> list[dict[str, Any]]:
                return []

        from hackbot.surfaces.registry import driver_for

        for i, path in enumerate(("/api/a", "/api/b", "/api/a", "/api/c", "/api/b")):
            _insert_obs(
                store,
                tid=tid,
                ts=watchdog._iso_from_ts(t0 + 10 + i * 2),
                status=410,
                host="latch410.example",
                method="GET",
                path_shape=path,
                body_hash="h410_1",
                run_id=rid,
            )

        ipc1 = _FakeIpc()
        orch1 = Orchestrator(store, ipc1, config=cfg, target_ids=[tid], notifier=lambda *a: None)
        asyncio.run(driver_for("web").maybe_steer_run(orch1, store.get_run(rid), now=t0 + 30))
        assert store.get_target(tid)["status"] == "paused"
        assert len(ipc1.commands) == 1
        assert "410 Gone" in ipc1.commands[0][1]["prompt"]

        # Simulate orchestrator restart: gone_410_paused hydrates from runs.watchdog_state_json and prevents duplicate pause/steer
        ipc2 = _FakeIpc()
        orch2 = Orchestrator(store, ipc2, config=cfg, target_ids=[tid], notifier=lambda *a: None)
        assert orch2._web_watchdog_state.get(rid, {}).get("gone_410_paused") is True
        asyncio.run(driver_for("web").maybe_steer_run(orch2, store.get_run(rid), now=t0 + 35))
        assert ipc2.commands == []

        # Operator resume clears gone_410_paused in memory and SQLite so a later 410 wave can pause again
        resumed = driver_for("web").resume_target(orch2, tid)
        assert resumed is True
        assert store.get_target(tid)["status"] == "scouting"
        assert orch2._web_watchdog_state.get(rid, {}).get("gone_410_paused") is None
        persisted = json.loads(str(store.get_run(rid)["watchdog_state_json"] or "{}"))
        assert "gone_410_paused" not in persisted

        # Target later returns 5 consecutive 410s across 2 paths -> pauses again
        for i, path in enumerate(("/api/x", "/api/y", "/api/x", "/api/y", "/api/z")):
            _insert_obs(
                store,
                tid=tid,
                ts=watchdog._iso_from_ts(t0 + 500 + i * 2),
                status=410,
                host="latch410.example",
                method="GET",
                path_shape=path,
                body_hash="h410_2",
                run_id=rid,
            )
        asyncio.run(driver_for("web").maybe_steer_run(orch2, store.get_run(rid), now=t0 + 520))
        assert store.get_target(tid)["status"] == "paused"
        assert len(ipc2.commands) == 1
        assert orch2._web_watchdog_state.get(rid, {}).get("gone_410_paused") is True
    finally:
        store.close()


# --------------------------------------------------------------------------- 5. canonical_path_shape extensions
def test_canonical_path_shape_collapses_ulids_tokens_and_dynamic_slugs() -> None:
    assert canonical_path_shape("/users/01ARZ3NDEKTSV4RRFFQ69G5FAV/profile") == "/users/:ulid/profile"
    assert canonical_path_shape("/orgs/org_01ARZ3NDEKTSV4RRFFQ69G5FAV/members") == "/orgs/:id/members"
    assert canonical_path_shape("/reset/dGhpcy1pcy1hLXJhbmRvbS10b2tlbi0xMjM0NTY") == "/reset/:token"
    assert (
        canonical_path_shape("/auth/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
        == "/auth/:token"
    )
    assert canonical_path_shape("/projects/acme-corp-9a8b7c/settings") == "/projects/:slug/settings"
    assert canonical_path_shape("/items/guess-42") == "/items/:slug"
    # Normal REST paths and asset filenames must stay intact
    assert canonical_path_shape("/api/v1/status") == "/api/v1/status"
    assert canonical_path_shape("/v1-beta/items") == "/v1-beta/items"
    assert canonical_path_shape("/api/v2/user-profile") == "/api/v2/user-profile"
    assert canonical_path_shape("/static/chunk-main.js") == "/static/chunk-main.js"


def test_proxy_ignores_unknown_or_cross_target_run_id_header(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.surfaces.web.proxy import WebScopeProxy

    _pid, tid, rid, _tok = _seed_web_env(store, tmp_cfg, "https://app.example/", run_id="run_valid_1")
    proxy = WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)
    # Valid run_id for this target resolves
    assert proxy._resolve_request_run_id([("X-HB-Run-Id", rid)]) == rid
    # Forged / nonexistent run_id returns None instead of crashing FK insert_observation
    assert proxy._resolve_request_run_id([("X-HB-Run-Id", "run_forged_999")]) is None
