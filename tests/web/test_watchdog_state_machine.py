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


# --------------------------------------------------------------------------- 3. WAF & sibling traffic never suppress
def test_waf_fact_and_sibling_traffic_never_suppress_fixation(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    t0 = 1_800_000_000.0
    pid, tid, rid, _tok = _seed_web_env(store, tmp_cfg, "https://iso.example/", run_id="run_iso_a", started_at=watchdog._iso_from_ts(t0))
    sib_tok = _add_sibling_run(store, tid, run_id="run_iso_sib", started_at=watchdog._iso_from_ts(t0))

    # Active run loops on 25x identical 403
    for i in range(25):
        _insert_obs(
            store,
            tid=tid,
            ts=watchdog._iso_from_ts(t0 + 60 + i * 2),
            status=403,
            host="iso.example",
            method="POST",
            path_shape="/api/admin/export",
            body_hash="h403_wall",
            run_id=rid,
        )

    # Insert WAF freeze fact via _record_waf_freeze inside the loop window
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    gw._record_waf_freeze(dict(store.get_program(pid)), tid, "iso.example", 429, run_id=rid)

    # Sibling run files a candidate, logs a non-WAF fact, and discovers 5 new 2xx endpoints + a 200 on the same path
    sib_res = gw.handle_rpc(
        {"token": sib_tok, "op": "candidate", "action": "add", "title": "Sibling Finding", "at": ["GET /api/sib"], "story": "sib"}
    )
    assert sib_res["ok"] is True
    store.conn.execute("UPDATE candidates SET created_at=? WHERE cand_id=?", (watchdog._iso_from_ts(t0 + 90), sib_res["cand_id"]))
    store.insert_fact(
        Fact(
            fact_id=new_ulid("fact_"),
            program_id=pid,
            target_id=tid,
            fact_kind="architecture",
            summary="sibling discovered internal route",
            created_at=watchdog._iso_from_ts(t0 + 95),
            run_id="run_iso_sib",
        )
    )
    for j in range(5):
        _insert_obs(
            store,
            tid=tid,
            ts=watchdog._iso_from_ts(t0 + 80 + j * 2),
            status=200,
            host="iso.example",
            method="GET",
            path_shape=f"/api/sib/ep_{j}",
            body_hash=f"sib_body_{j}",
            run_id="run_iso_sib",
        )
    _insert_obs(
        store,
        tid=tid,
        ts=watchdog._iso_from_ts(t0 + 90),
        status=200,
        host="iso.example",
        method="POST",
        path_shape="/api/admin/export",
        body_hash="sib_ok",
        run_id="run_iso_sib",
    )
    store.conn.commit()

    # Active run MUST STILL trigger static_gate_fixation despite WAF fact & sibling progress!
    state: dict[str, Any] = {}
    dec = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=t0 + 130, state=state)
    assert dec is not None and dec[0] == "static_gate_fixation"


# --------------------------------------------------------------------------- 4. Response-class detectors + dedup + no LIMIT 3
@pytest.mark.parametrize(
    ("status", "expected_trigger"),
    [
        (302, "redirect_loop_fixation"),
        (400, "static_gate_fixation"),
        (415, "static_gate_fixation"),
        (500, "server_error_fixation"),
    ],
)
def test_response_class_detectors_302_400_415_500_and_cross_method_grouping(
    store: HuntStore, tmp_cfg: HackbotConfig, status: int, expected_trigger: str
) -> None:
    t0 = 1_800_010_000.0
    _pid, tid, rid, _tok = _seed_web_env(
        store, tmp_cfg, f"https://rc-{status}.example/", run_id=f"run_rc_{status}", started_at=watchdog._iso_from_ts(t0)
    )
    # Split 22 identical errors across GET and POST (11 each) — must group across HTTP methods!
    for i in range(22):
        _insert_obs(
            store,
            tid=tid,
            ts=watchdog._iso_from_ts(t0 + 30 + i * 2),
            status=status,
            host=f"rc-{status}.example",
            method="GET" if i % 2 == 0 else "POST",
            path_shape="/api/v1/resource",
            body_hash=f"h_{status}",
            run_id=rid,
        )
    state: dict[str, Any] = {}
    dec = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=t0 + 100, state=state)
    assert dec is not None and dec[0] == expected_trigger

    # Past cooldown (11m later) within GATE_DEDUP_SECONDS: must NOT re-fire on same (host, path_shape, response_class)
    for i in range(25):
        _insert_obs(
            store,
            tid=tid,
            ts=watchdog._iso_from_ts(t0 + 700 + i * 2),
            status=status,
            host=f"rc-{status}.example",
            method="PUT",
            path_shape="/api/v1/resource",
            body_hash=f"h_{status}_alt",
            run_id=rid,
        )
    dec2 = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=t0 + 760, state=state)
    assert dec2 is None


def test_graphql_200_error_loop_and_spa_soft_404_spray(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    t0 = 1_800_020_000.0
    # A. GraphQL 200 error loop detected via flow_file_ref JSON payload
    _pid, tid_gql, rid_gql, _tok = _seed_web_env(
        store, tmp_cfg, "https://gql.example/", run_id="run_gql_1", started_at=watchdog._iso_from_ts(t0)
    )
    gql_flow_path = tmp_cfg.flows_dir / "flow_gql_sample.json.gz"
    gql_flow_path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(gql_flow_path, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({"response_body": json.dumps({"data": None, "errors": [{"message": "Unauthorized"}]})}))
    for i in range(22):
        _insert_obs(
            store,
            tid=tid_gql,
            ts=watchdog._iso_from_ts(t0 + 20 + i * 2),
            status=200,
            host="gql.example",
            method="POST",
            path_shape="/graphql",
            body_hash="gql_unauth_hash",
            content_type="application/json",
            flow_file_ref=str(gql_flow_path),
            run_id=rid_gql,
        )
    dec_gql = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid_gql), now=t0 + 90, state={})
    assert dec_gql is not None and dec_gql[0] == "graphql_error_fixation"

    # B. SPA soft-404 catch-all spray (45x HTTP 200 text/html with identical body_hash across distinct paths)
    _pid2, tid_spa, rid_spa, _tok2 = _seed_web_env(
        store, tmp_cfg, "https://spa404.example/", run_id="run_spa_1", started_at=watchdog._iso_from_ts(t0)
    )
    for i in range(45):
        _insert_obs(
            store,
            tid=tid_spa,
            ts=watchdog._iso_from_ts(t0 + 20 + i * 2),
            status=200,
            host="spa404.example",
            method="GET",
            path_shape=f"/admin/route_{i}" if i < 10 else canonical_path_shape(f"/guess-{i}"),
            body_hash="spa_index_shell_hash",
            content_type="text/html; charset=utf-8",
            run_id=rid_spa,
        )
    dec_spa = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid_spa), now=t0 + 150, state={})
    assert dec_spa is not None and dec_spa[0] == "spa_soft_404_spray"


def test_no_limit_3_shadowing_finds_fourth_fixated_endpoint(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    t0 = 1_800_030_000.0
    _pid, tid, rid, _tok = _seed_web_env(
        store, tmp_cfg, "https://shadow.example/", run_id="run_shadow_1", started_at=watchdog._iso_from_ts(t0)
    )
    # 3 higher-count endpoints that are ALREADY steered (deduped), plus a 4th fixated endpoint
    state: dict[str, Any] = {"steered_gates": {}}
    for idx, cnt in enumerate((40, 35, 30, 22)):
        path = f"/api/ep_{idx}"
        if idx < 3:
            state["steered_gates"][f"shadow.example|{path}|4xx_gate"] = t0 + 10
        for i in range(cnt):
            _insert_obs(
                store,
                tid=tid,
                ts=watchdog._iso_from_ts(t0 + 20 + i),
                status=403,
                host="shadow.example",
                method="POST",
                path_shape=path,
                body_hash=f"h_{idx}",
                run_id=rid,
            )
    dec = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=t0 + 120, state=state)
    assert dec is not None and dec[0] == "static_gate_fixation"
    assert "/api/ep_3" in dec[1]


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


# --------------------------------------------------------------------------- 6. Independent low_budget_checkpoint lane
def test_low_budget_checkpoint_fires_despite_steer_cap_and_active_cooldown(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    tmp_cfg.max_hunt_minutes = 60
    t0 = 1_800_040_000.0
    now = t0 + 50 * 60.0  # 10m remaining (<= 15m)
    _pid, tid, rid, _tok = _seed_web_env(
        store, tmp_cfg, "https://lb-lane.example/", run_id="run_lb_lane", started_at=watchdog._iso_from_ts(t0)
    )
    for i in range(25):
        _insert_obs(
            store,
            tid=tid,
            ts=watchdog._iso_from_ts(now - 200 + i * 5),
            status=200,
            host="lb-lane.example",
            method="GET",
            path_shape=f"/api/ep/{i}",
            body_hash=f"u_{i}",
            run_id=rid,
        )
    # Steer cap ALREADY exhausted AND cooldown active (just steered 30s ago)!
    state: dict[str, Any] = {
        "steer_count": watchdog.MAX_WATCHDOG_STEERS_PER_RUN,
        "last_steer_ts": now - 30.0,
    }
    dec = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=now, state=state)
    assert dec is not None and dec[0] == "low_budget_checkpoint"
    assert state.get("low_budget_steered") is True
    # Fires only once per run
    assert watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=now + 60.0, state=state) is None


# --------------------------------------------------------------------------- 7. Steer prompt emits valid --flow accepted by _op_fact
def test_steer_prompt_ruled_out_command_succeeds_against_op_fact(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    t0 = 1_800_050_000.0
    _pid, tid, rid, tok = _seed_web_env(
        store, tmp_cfg, "https://flowcmd.example/", run_id="run_flowcmd", started_at=watchdog._iso_from_ts(t0)
    )
    for i in range(22):
        _insert_obs(
            store,
            tid=tid,
            ts=watchdog._iso_from_ts(t0 + 20 + i * 2),
            status=401,
            host="flowcmd.example",
            method="POST",
            path_shape="/api/secret",
            body_hash="h401_s",
            run_id=rid,
        )
    dec = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=t0 + 90, state={})
    assert dec is not None
    m = re.search(r"hb fact add ruled_out --flow (flow_[A-Za-z0-9]+)", dec[1])
    assert m is not None, f"Missing valid --flow <flow_id> command in steer prompt: {dec[1]}"
    flow_id = m.group(1)

    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    res = gw.handle_rpc(
        {
            "token": tok,
            "op": "fact",
            "action": "add",
            "fact_kind": "ruled_out",
            "proof_flow_id": flow_id,
            "summary": "static 401 gate verified",
        }
    )
    assert res["ok"] is True


# --------------------------------------------------------------------------- 8. Restart persistence & bounded escalation
def test_orchestrator_restart_preserves_state_and_escalates_unrecovered_fixation(tmp_path: Path) -> None:
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    t0 = 1_800_060_000.0
    _pid, tid, rid, _tok = _seed_web_env(
        store, cfg, "https://esc.example/", run_id="run_esc_1", role="web_broad", started_at=watchdog._iso_from_ts(t0)
    )

    class _FakeIpc:
        def __init__(self) -> None:
            self.commands: list[tuple[str, dict[str, Any]]] = []

        async def command(self, chat_id: str, cmd: dict[str, Any]) -> dict[str, Any]:
            self.commands.append((chat_id, cmd))
            return {"ok": True}

        async def list_chats(self) -> list[dict[str, Any]]:
            return []

    ipc1 = _FakeIpc()
    orch1 = Orchestrator(store, ipc1, config=cfg, target_ids=[tid], notifier=lambda *a: None)

    for i in range(22):
        _insert_obs(
            store,
            tid=tid,
            ts=watchdog._iso_from_ts(t0 + 20 + i * 2),
            status=403,
            host="esc.example",
            method="POST",
            path_shape="/api/locked",
            body_hash="h403_locked",
            run_id=rid,
        )

    from hackbot.surfaces.registry import driver_for

    asyncio.run(driver_for("web").maybe_steer_run(orch1, store.get_run(rid), now=t0 + 90))
    assert len(ipc1.commands) == 1

    # Simulate orchestrator restart: new Orchestrator instance hydrates state from SQLite `runs.watchdog_state_json`
    ipc2 = _FakeIpc()
    orch2 = Orchestrator(store, ipc2, config=cfg, target_ids=[tid], notifier=lambda *a: None)
    hydrated = orch2._web_watchdog_state.get(rid)
    assert hydrated is not None
    assert hydrated["steer_count"] == 1
    assert hydrated["consecutive_unrecovered_steers"] == 1
    assert "esc.example|/api/locked|4xx_gate" in hydrated["steered_gates"]

    # Fast-forward to exhausted fixation steers (6/6) with zero progress and past final cooldown -> escalates to replace()
    hydrated["steer_count"] = watchdog.MAX_WATCHDOG_STEERS_PER_RUN
    hydrated["consecutive_unrecovered_steers"] = watchdog.MAX_WATCHDOG_STEERS_PER_RUN
    hydrated["last_steer_ts"] = t0 + 90
    store.set_run_watchdog_state(rid, hydrated)

    replaced_calls: list[tuple[str, str]] = []

    async def _fake_replace(run_row: Any, why: str) -> None:
        replaced_calls.append((str(run_row["run_id"]), why))

    orch2.replace = _fake_replace  # type: ignore[method-assign]
    asyncio.run(driver_for("web").maybe_steer_run(orch2, store.get_run(rid), now=t0 + 90 + watchdog.STEER_COOLDOWN_SECONDS + 10))
    assert len(replaced_calls) == 1
    assert replaced_calls[0][0] == rid
    assert "unrecovered fixation steers" in replaced_calls[0][1]

    handoff_file = Path(str(store.get_target(tid)["shared_folder"])) / "watchdog-handoff.md"
    assert handoff_file.is_file()
    handoff_text = handoff_file.read_text(encoding="utf-8")
    assert "Watchdog Escalation Handoff" in handoff_text
    assert "/api/locked" in handoff_text


# --------------------------------------------------------------------------- 9. Healthy varied run stays inert
def test_healthy_varied_web_run_triggers_zero_steers(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    t0 = 1_800_070_000.0
    _pid, tid, rid, _tok = _seed_web_env(
        store, tmp_cfg, "https://healthy.example/", run_id="run_healthy_1", started_at=watchdog._iso_from_ts(t0)
    )
    for i in range(40):
        _insert_obs(
            store,
            tid=tid,
            ts=watchdog._iso_from_ts(t0 + 10 + i * 5),
            status=200 if i % 3 != 0 else 403,
            host="healthy.example",
            method="GET",
            path_shape=f"/api/v1/ep_{i % 15}",
            body_hash=f"body_{i}",
            run_id=rid,
        )
    state: dict[str, Any] = {}
    dec = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=t0 + 300, state=state)
    assert dec is None
    assert watchdog.should_escalate_unrecovered_fixation(store, store.get_run(rid), now=t0 + 1000, state=state) is None


def test_proxy_ignores_unknown_or_cross_target_run_id_header(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.surfaces.web.proxy import WebScopeProxy

    _pid, tid, rid, _tok = _seed_web_env(store, tmp_cfg, "https://app.example/", run_id="run_valid_1")
    proxy = WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)
    # Valid run_id for this target resolves
    assert proxy._resolve_request_run_id([("X-HB-Run-Id", rid)]) == rid
    # Forged / nonexistent run_id returns None instead of crashing FK insert_observation
    assert proxy._resolve_request_run_id([("X-HB-Run-Id", "run_forged_999")]) is None


def test_watchdog_escalation_respects_frontier_locked_roles(tmp_path: Path) -> None:
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        t0 = 1_800_080_000.0
        _pid, tid, rid, _tok = _seed_web_env(
            store, cfg, "https://frontier.example/", run_id="run_frontier_1", started_at=watchdog._iso_from_ts(t0)
        )
        # Assign a frontier model to web_deep and verify real Orchestrator.replace() restarts on the SAME model (never downgrades)
        frontier_model = "anthropic:claude-opus-4-8"
        store.conn.execute(
            "UPDATE runs SET model_id=?, chat_id='chat_f1', status='running' WHERE run_id=?",
            (frontier_model, rid),
        )
        store.conn.commit()
        for i in range(6):
            _insert_obs(
                store,
                tid=tid,
                ts=watchdog._iso_from_ts(t0 + 10 + i * 5),
                status=403,
                host="frontier.example",
                method="GET",
                path_shape="/api/secret",
                body_hash="fh",
                run_id=rid,
            )
        state = {
            "steer_count": watchdog.MAX_WATCHDOG_STEERS_PER_RUN,
            "consecutive_unrecovered_steers": watchdog.MAX_WATCHDOG_STEERS_PER_RUN,
            "last_steer_ts": t0 + 90,
            "last_steer_obs_count": 6,
            "last_steer_fact_count": 0,
            "steered_gates": {"frontier.example|/api/secret|4xx_gate": {"ts": t0 + 90, "obs_count": 6}},
        }
        store.set_run_watchdog_state(rid, state)

        class _StubIpc:
            async def command(self, chat_id: str, cmd: dict[str, Any]) -> dict[str, Any]:
                return {"ok": True}

            async def list_chats(self) -> list[dict[str, Any]]:
                return []

            async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
                return {"ok": True}

            async def create_chat(self, *a: Any, **kw: Any) -> dict[str, Any]:
                return {"chatId": "chat_f2"}

        from hackbot.surfaces.registry import driver_for

        orch = Orchestrator(store, _StubIpc(), config=cfg, target_ids=[tid], notifier=lambda *a: None)
        asyncio.run(driver_for("web").maybe_steer_run(orch, store.get_run(rid), now=t0 + 90 + watchdog.STEER_COOLDOWN_SECONDS + 10))
        runs = store.list_runs(target_id=tid, role="web_deep")
        rotated = [r for r in runs if r["status"] == "rotated"]
        replacements = [r for r in runs if r["run_id"] != rid]
        assert len(rotated) == 1
        assert len(replacements) == 1
        assert replacements[0]["model_id"] == frontier_model
    finally:
        store.close()
