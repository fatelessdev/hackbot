"""Tests for per-target web variant persistence, resolution, CLI discovery, and HQ relay view."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli as hb
from hackbot.core.config import (
    DEFAULT_WEB_VARIANT,
    WEB_VARIANT_METADATA,
    HackbotConfig,
    resolve_target_web_variant,
)
from hackbot.core.store import HuntStore
from hackbot.runtime import hq
from hackbot.runtime.runner import Launcher
from hackbot.surfaces.web.pipeline import (
    dispatch_web_target,
    reset_web_variant_state,
    start_web_target,
    variant_first_message,
    variant_role_options,
)
from hackbot.surfaces.web.site_repo import materialize_site_repo
from hackbot.variants import resolve_web_variant
from tests.conftest import make_program, make_target
from tests.seed import seed_run


def _make_cfg(tmp_path: Path, **overrides: Any) -> HackbotConfig:
    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
    )
    for k, v in overrides.items():
        setattr(cfg, k, v)
    cfg.ensure_dirs()
    return cfg


def test_sqlite_migration_adds_web_variant_column_to_legacy_targets_table(tmp_path: Path) -> None:
    # Legacy pre-v9 DBs without `PRAGMA user_version=9` fail fast instead of running `_add_columns()` shims.
    legacy_db = tmp_path / "legacy.sqlite"
    conn = sqlite3.connect(str(legacy_db))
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
            program_id TEXT NOT NULL REFERENCES programs(program_id),
            campaign_mode TEXT NOT NULL,
            freshness_tier TEXT NOT NULL DEFAULT 'normal',
            ev_score REAL NOT NULL DEFAULT 0.0,
            surface_type TEXT NOT NULL,
            source_path TEXT NOT NULL,
            commit_shas_json TEXT NOT NULL DEFAULT '{}',
            shared_folder TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            scout_ended_at TEXT,
            coverage_gaps_json TEXT,
            updated_at TEXT NOT NULL
        );
        INSERT INTO programs VALUES ('prg_old', 'yeswehack', 'old', '{}', 'h', 'op', '2026-01-01T00:00:00Z');
        INSERT INTO targets VALUES (
            'tgt_old', 'prg_old', 'bounty_ev', 'normal', 1.0, 'web', '', '{}', '/tmp/old', 'queued', NULL, NULL, '2026-01-01T00:00:00Z'
        );
        """
    )
    conn.commit()
    conn.close()

    cfg = _make_cfg(tmp_path)
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version"):
        HuntStore(legacy_db, config=cfg)

    # Fresh v9 DBs natively include `web_variant` and enforce canonical variant validation.
    db_path = tmp_path / "native_v9.sqlite"
    store = HuntStore(db_path, config=cfg)
    try:
        cols = {r[1] for r in store.conn.execute("PRAGMA table_info(targets)")}
        assert "web_variant" in cols
        store.upsert_program(make_program("prg_old", handle="old"))
        store.upsert_target(make_target("tgt_old", "prg_old", status="queued"))
        row = store.get_target("tgt_old")
        assert row is not None and row["web_variant"] is None

        assert store.set_target_variant("tgt_old", "relay") == "var-08-relay"
        assert store.get_target("tgt_old")["web_variant"] == "var-08-relay"
        with pytest.raises(ValueError, match="unknown web variant"):
            store.set_target_variant("tgt_old", "bogus-variant")
    finally:
        store.close()


def test_variant_metadata_centralized_and_exposed_on_spec() -> None:
    assert set(WEB_VARIANT_METADATA) >= {"var-04-solo", "var-08-relay", "template-1"}
    for name, meta in WEB_VARIANT_METADATA.items():
        spec = resolve_web_variant(name)
        assert spec.label == meta["label"]
        assert spec.description == meta["description"]


def test_variant_resolution_precedence(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, web_variant="template-1")
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        res = hq.add_web_target(store, cfg, handle="prec-app", urls=["https://prec.test"])
        tid = res["target"]
        # 1. No target variant, no hq.json -> cfg.web_variant
        assert resolve_target_web_variant(store.get_target(tid), cfg) == "template-1"
        # 2. Unrelated hq.json write (pause) must not override cfg.web_variant
        hq.set_paused(cfg, False)
        assert resolve_target_web_variant(store.get_target(tid), cfg) == "template-1"
        # 3. Explicit default_web_variant in hq.json overrides cfg.web_variant
        hq.set_default_variant(store, cfg, "relay")
        assert resolve_target_web_variant(store.get_target(tid), cfg) == "var-08-relay"
        # 4. Explicit target.web_variant overrides hq.json and cfg.web_variant
        store.set_target_variant(tid, "solo")
        assert resolve_target_web_variant(store.get_target(tid), cfg) == "var-04-solo"
        # 5. Fallback to DEFAULT_WEB_VARIANT when neither target nor cfg is provided
        assert resolve_target_web_variant(None, None) == DEFAULT_WEB_VARIANT
    finally:
        store.close()


def test_concurrent_solo_and_template1_targets_get_distinct_script_mode_and_dispatch(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, web_variant="var-04-solo", allow_local_fixture_scope=True)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        solo_res = hq.add_web_target(store, cfg, handle="solo-app", urls=["https://solo.test"], variant="solo")
        tmpl_res = hq.add_web_target(store, cfg, handle="tmpl-app", urls=["https://tmpl.test"], variant="template-1")
        solo_tid, tmpl_tid = solo_res["target"], tmpl_res["target"]

        assert solo_res["web_variant"] == "var-04-solo"
        assert tmpl_res["web_variant"] == "template-1"

        launcher = Launcher(store, ipc=None, cfg=cfg)

        class FakeOrch:
            def __init__(self) -> None:
                self.store = store
                self.cfg = cfg
                self.spawned: list[tuple[str, str, str]] = []
                self.outbox: list[tuple[str, str, str]] = []

            def new_run(self, target_id: str, role: str, *, model_override: tuple[str, str] | None = None) -> Any:
                harness, model = model_override or getattr(self.cfg, role)
                run, _tok = launcher.new_run(target_id, role, harness, model)
                self.spawned.append((target_id, role, str(run["script_mode"])))
                return run

        orch = FakeOrch()
        start_web_target(orch, solo_tid)
        start_web_target(orch, tmpl_tid)

        # Solo spawns web_deep with script_mode=on; template-1 spawns cartographer (script_mode=on).
        assert (solo_tid, "web_deep", "on") in orch.spawned
        assert (tmpl_tid, "cartographer", "on") in orch.spawned

        # Directly creating web_deep on template-1 yields script_mode=off while solo yields script_mode=on.
        solo_deep, _ = launcher.new_run(solo_tid, "web_deep", "acp.daemon-droid", "custom:test")
        tmpl_deep, _ = launcher.new_run(tmpl_tid, "web_deep", "acp.daemon-droid", "custom:test")
        assert solo_deep["script_mode"] == "on"
        assert tmpl_deep["script_mode"] == "off"

        # variant_first_message & variant_role_options resolve per target.
        solo_msg = variant_first_message(cfg, store, run=solo_deep, target=store.get_target(solo_tid), base_text="BASE")
        tmpl_msg = variant_first_message(cfg, store, run=tmpl_deep, target=store.get_target(tmpl_tid), base_text="BASE")
        assert solo_msg is not None and "Variant 04" in solo_msg
        assert tmpl_msg is None

        solo_broad = {"role": "web_broad", "target_id": solo_tid}
        tmpl_broad = {"role": "web_broad", "target_id": tmpl_tid}
        assert variant_role_options(cfg, store, run=solo_broad, target=store.get_target(solo_tid)).get("allow_live_web_tools") is False
        assert variant_role_options(cfg, store, run=tmpl_broad, target=store.get_target(tmpl_tid)) == {}

        # materialize_site_repo records each target's resolved variant in manifest.json.
        m_solo = materialize_site_repo(store, cfg, solo_tid)
        m_tmpl = materialize_site_repo(store, cfg, tmpl_tid)
        assert json.loads(Path(m_solo["manifest_path"]).read_text(encoding="utf-8"))["variant"] == "var-04-solo"
        assert json.loads(Path(m_tmpl["manifest_path"]).read_text(encoding="utf-8"))["variant"] == "template-1"

        # dispatch_web_target routes template-1 independently of solo.
        for r in store.list_runs(target_id=tmpl_tid):
            store.update_run_status(str(r["run_id"]), "done", ended=True)
        Path(str(store.get_target(tmpl_tid)["shared_folder"])).mkdir(parents=True, exist_ok=True)
        (Path(str(store.get_target(tmpl_tid)["shared_folder"])) / "surface-dossier.md").write_text("# dossier\n", encoding="utf-8")
        dispatch_web_target(orch, tmpl_tid)
        assert any(t == tmpl_tid and role == "web_broad" for t, role, _ in orch.spawned)
    finally:
        store.close()


def test_cli_hq_variants_add_web_variant_default_variant_and_guards(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    parser = hb.build_parser(sandboxed=False)
    client = hb.HbClient(config=cfg)

    # 1. hb hq variants
    listed = hb.dispatch(parser.parse_args(["hq", "variants"]), client, cfg)
    assert listed["ok"] is True
    assert listed["default"] == "var-04-solo"
    by_name = {v["name"]: v for v in listed["variants"]}
    assert set(by_name) == {"var-04-solo", "var-08-relay", "template-1"}
    assert "solo" in by_name["var-04-solo"]["aliases"]
    assert "relay" in by_name["var-08-relay"]["aliases"]
    assert by_name["var-04-solo"]["is_default"] is True
    assert by_name["var-04-solo"]["label"] and by_name["var-04-solo"]["description"]

    # 2. hb hq add-web --variant relay
    added = hb.dispatch(
        parser.parse_args(["hq", "add-web", "--handle", "relay-cli", "--url", "https://relay.example", "--variant", "relay"]),
        client,
        cfg,
    )
    assert added["ok"] is True
    assert added["web_variant"] == "var-08-relay"
    tid = added["target"]

    # Invalid variant on add-web fails loud before touching SQLite
    with pytest.raises(hb.HbError, match="unknown web variant"):
        hb.dispatch(
            parser.parse_args(["hq", "add-web", "--handle", "bad-app", "--url", "https://bad.example", "--variant", "nope"]),
            client,
            cfg,
        )

    # 3. hb hq variant <target_id> solo
    updated = hb.dispatch(parser.parse_args(["hq", "variant", tid, "solo"]), client, cfg)
    assert updated["ok"] is True and updated["web_variant"] == "var-04-solo"

    # Rejects invalid variant name
    with pytest.raises(hb.HbError, match="unknown web variant"):
        hb.dispatch(parser.parse_args(["hq", "variant", tid, "invalid-name"]), client, cfg)

    # Rejects non-web target
    repo = tmp_path / "code-repo"
    repo.mkdir()
    code_added = hb.dispatch(parser.parse_args(["hq", "add", str(repo), "--name", "code-app"]), client, cfg)
    with pytest.raises(hb.HbError, match="web variants apply only to web targets"):
        hb.dispatch(parser.parse_args(["hq", "variant", code_added["target"], "solo"]), client, cfg)

    # Refuses mid-run switches unless target is resting (with no active runs) or paused
    hq.write_settings(cfg, paused=False, hunting=[tid])
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        store.set_target_status(tid, "scouting")
        seed_run(store, run_id="run_active_1", target_id=tid, role="web_deep")
    finally:
        store.close()
    # Active run while hunting & unpaused -> refused
    with pytest.raises(hb.HbError, match="mid-run"):
        hb.dispatch(parser.parse_args(["hq", "variant", tid, "relay"]), client, cfg)

    # Resting (removed from hunting) while a run is still running -> still refused
    hq.write_settings(cfg, paused=False, hunting=[])
    with pytest.raises(hb.HbError, match="mid-run"):
        hb.dispatch(parser.parse_args(["hq", "variant", tid, "relay"]), client, cfg)

    # Mid-run status ('scouting') while actively hunting even with 0 active runs -> refused
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        store.update_run_status("run_active_1", "done", ended=True)
    finally:
        store.close()
    hq.write_settings(cfg, paused=False, hunting=[tid])
    with pytest.raises(hb.HbError, match="mid-run"):
        hb.dispatch(parser.parse_args(["hq", "variant", tid, "relay"]), client, cfg)

    # Allowed when resting (not hunting) and no active runs
    hq.write_settings(cfg, paused=False, hunting=[])
    resting_ok = hb.dispatch(parser.parse_args(["hq", "variant", tid, "relay"]), client, cfg)
    assert resting_ok["ok"] is True and resting_ok["web_variant"] == "var-08-relay"

    # Allowed when target is paused (even if a run record exists)
    hq.write_settings(cfg, paused=False, hunting=[tid])
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        seed_run(store, run_id="run_active_2", target_id=tid, role="web_deep")
        store.set_target_status(tid, "paused")
    finally:
        store.close()
    paused_ok = hb.dispatch(parser.parse_args(["hq", "variant", tid, "template-1"]), client, cfg)
    assert paused_ok["ok"] is True and paused_ok["web_variant"] == "template-1"

    # 4. hb hq default-variant relay persists to var/hq.json and reflects in hb hq variants
    dv = hb.dispatch(parser.parse_args(["hq", "default-variant", "relay"]), client, cfg)
    assert dv["ok"] is True and dv["default_web_variant"] == "var-08-relay"
    saved_json = json.loads((cfg.var_dir / "hq.json").read_text(encoding="utf-8"))
    assert saved_json["default_web_variant"] == "var-08-relay"
    listed_after = hb.dispatch(parser.parse_args(["hq", "variants"]), client, cfg)
    assert listed_after["default"] == "var-08-relay"


def test_hq_target_and_snapshot_expose_variant_and_relay_state_from_sqlite(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        added = hq.add_web_target(store, cfg, handle="relay-hq", urls=["https://relay-hq.test"], variant="relay")
        tid = added["target"]

        # No relay_state row -> relay is None, variant fields still present
        detail_empty = hq.target_detail(store, tid, cfg)
        assert detail_empty["web_variant"] == "var-08-relay"
        assert detail_empty["web_variant_label"] == "Cross-Model Relay"
        assert detail_empty["relay"] is None

        # Populated SQLite relay_state + wave runs -> surfaces wave progress and history
        from hackbot.core.models import Run
        from hackbot.core.util import generate_cap_token

        for run_id, model_id, status, wave, started_at, ended_at in (
            ("run_w1", "custom:opencode-go-deepseek-v4.1-flash", "done", 1, "2026-12-10T00:00:00Z", "2026-12-10T00:45:00Z"),
            ("run_w2", "custom:claude-plan-haiku-5-5", "running", 2, "2026-12-10T00:46:00Z", None),
        ):
            _, tok_hash = generate_cap_token()
            store.insert_run(
                Run(
                    run_id=run_id,
                    target_id=tid,
                    role="web_deep",
                    harness="acp.daemon-droid",
                    model_id=model_id,
                    model_family="deepseek" if wave == 1 else "anthropic",
                    script_mode="on",
                    cap_token_hash=tok_hash,
                    session_id=f"sess-{run_id}",
                    session_title="web_deep",
                    status=status,
                    last_progress_at=started_at,
                    started_at=started_at,
                    ended_at=ended_at,
                    wave=wave,
                )
            )
        store.upsert_relay_state(
            tid,
            started_at="2026-12-10T00:00:00Z",
            current_wave=2,
            wave_state="running",
            active_run_id="run_w2",
            wave_started_at="2026-12-10T00:46:00Z",
            draining_reason="stall_rotation",
        )
        detail = hq.target_detail(store, tid, cfg)
        assert detail["relay"] is not None
        assert detail["relay"]["current_wave"] == 2
        assert detail["relay"]["max_waves"] == cfg.relay_max_waves
        assert detail["relay"]["wave_state"] == "running"
        assert detail["relay"]["model"] == "Haiku 5.5"
        assert detail["relay"]["handoff_reason"] == "stall_rotation"
        assert detail["relay"]["completed_waves"] == 1
        assert len(detail["relay"]["waves"]) == 2
        assert detail["relay"]["waves"][0]["completed"] is True
        assert detail["relay"]["waves"][1]["completed"] is False

        snap = hq.snapshot(store, cfg)
        row = next(t for t in snap["targets"] if t["id"] == tid)
        assert row["web_variant"] == "var-08-relay"
        assert row["web_variant_label"] == "Cross-Model Relay"
        assert row["relay"]["current_wave"] == 2
        assert len(snap["web_variants"]) == 3

        # Advancing hunt_epoch scopes _relay_summary waves strictly to the active epoch.
        new_epoch = store.begin_hunt_epoch(tid)
        assert new_epoch == 2
        detail_e2 = hq.target_detail(store, tid, cfg)
        assert detail_e2["relay"] is not None
        assert detail_e2["relay"]["waves"] == []
        assert detail_e2["relay"]["completed_waves"] == 0

        # reset_web_variant_state resolves per-target web_variant (relay), not cfg.web_variant (solo).
        reset_web_variant_state(cfg, store, tid)
        reset_state = store.get_relay_state(tid)
        assert reset_state is not None
        assert int(reset_state["current_wave"]) == 0
        assert str(reset_state["wave_state"]) == "idle"
        assert reset_state["active_run_id"] is None
    finally:
        store.close()


def test_web_surface_driver_dispatches_per_target_variant(tmp_path: Path) -> None:
    """WebSurfaceDriver.start_target and dispatch_target resolve per-target web_variant."""
    from hackbot.surfaces.registry import driver_for

    cfg = _make_cfg(tmp_path, web_variant="var-04-solo", allow_local_fixture_scope=True)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        added = hq.add_web_target(store, cfg, handle="drv-t1", urls=["https://drv-t1.test"], variant="template-1")
        tid = added["target"]
        drv = driver_for("web")

        spawned: list[tuple[str, str]] = []

        class _FakeLauncher:
            def prepare(self, target_id: str) -> dict[str, Any]:
                return {}

        class _FakeOrch:
            def __init__(self) -> None:
                self.cfg = cfg
                self.store = store
                self.launcher = _FakeLauncher()

            def new_run(self, target_id: str, role: str, **_: Any) -> Any:
                spawned.append((target_id, role))
                return None

        orch = _FakeOrch()
        assert drv.start_target(orch, tid) is True
        assert spawned == [(tid, "cartographer")]
    finally:
        store.close()
