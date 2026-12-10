"""End-to-end tests for full target lifecycle (edit, archive, unarchive, delete) and live WebScopeProxy reload."""

from __future__ import annotations

import asyncio
import inspect
import json
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.models import (
    ActorObject,
    Fact,
    Observation,
    Run,
    SessionRecord,
)
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, generate_cap_token, new_ulid, utc_now_iso
from hackbot.runtime import hq
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.surfaces.web.proxy import WebScopeProxy
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target


def test_legacy_targets_table_migration_adds_archived_status(tmp_path: Path, tmp_cfg: HackbotConfig) -> None:
    db_path = tmp_path / "legacy_targets.db"
    # Create a fresh DB first, then downgrade `targets` to a pre-archived, pre-last_audited_shas_json,
    # pre-apk_path schema to prove older SQLite DBs upgrade cleanly.
    s0 = HuntStore(db_path, config=tmp_cfg)
    prog = make_program("prg_leg", handle="leg")
    s0.upsert_program(prog)
    tgt = make_target("tgt_leg", "prg_leg", status="queued")
    s0.upsert_target(tgt)
    s0.conn.execute("PRAGMA foreign_keys=OFF;")
    s0.conn.executescript(
        """
        BEGIN IMMEDIATE;
        CREATE TABLE targets__old (
            target_id TEXT PRIMARY KEY,
            program_id TEXT NOT NULL REFERENCES programs(program_id),
            campaign_mode TEXT NOT NULL CHECK (campaign_mode IN ('signal_bootstrap','bounty_ev')),
            freshness_tier TEXT NOT NULL DEFAULT 'normal',
            ev_score REAL NOT NULL DEFAULT 0.0,
            surface_type TEXT NOT NULL CHECK (surface_type IN ('code','web','web3','mobile')),
            source_path TEXT NOT NULL,
            commit_shas_json TEXT NOT NULL DEFAULT '{}',
            shared_folder TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued','scouting','verifying','chaining','done','paused')),
            scout_ended_at TEXT,
            coverage_gaps_json TEXT,
            updated_at TEXT NOT NULL
        );
        INSERT INTO targets__old(
            target_id, program_id, campaign_mode, freshness_tier, ev_score, surface_type,
            source_path, commit_shas_json, shared_folder, status, scout_ended_at,
            coverage_gaps_json, updated_at
        )
        SELECT
            target_id, program_id, campaign_mode, freshness_tier, ev_score, surface_type,
            source_path, commit_shas_json, shared_folder, status, scout_ended_at,
            coverage_gaps_json, updated_at
        FROM targets;
        DROP TABLE targets;
        ALTER TABLE targets__old RENAME TO targets;
        COMMIT;
        """
    )
    s0.conn.execute("PRAGMA foreign_keys=ON;")
    s0.close()

    # Reopening HuntStore must rebuild `targets` with `'archived'` in CHECK constraint and new columns.
    s1 = HuntStore(db_path, config=tmp_cfg)
    try:
        ddl = str(s1.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='targets'").fetchone()[0])
        assert "'archived'" in ddl
        cols = {str(r[1]) for r in s1.conn.execute("PRAGMA table_info(targets)")}
        assert "apk_path" in cols
        assert "last_audited_shas_json" in cols
        assert "hunt_epoch" in cols
        assert int(s1.get_target("tgt_leg")["hunt_epoch"]) == 1
        s1.archive_target("tgt_leg")
        assert s1.get_target("tgt_leg")["status"] == "archived"
    finally:
        s1.close()

    # Second open is idempotent and preserves archived row.
    s2 = HuntStore(db_path, config=tmp_cfg)
    try:
        assert s2.get_target("tgt_leg")["status"] == "archived"
    finally:
        s2.close()

    # Upgrading a pre-archived DB that already has `hunt_epoch=3`, `ev_pinned=1`, and `paused_from_status='scouting'` must preserve all three.
    db_epoch = tmp_path / "legacy_targets_epoch.db"
    se0 = HuntStore(db_epoch, config=tmp_cfg)
    se0.upsert_program(make_program("prg_ep", handle="ep"))
    se0.upsert_target(make_target("tgt_ep", "prg_ep", status="scouting"))
    se0.conn.execute("UPDATE targets SET ev_pinned=1 WHERE target_id='tgt_ep'")
    se0.conn.commit()
    se0.begin_hunt_epoch("tgt_ep")
    se0.begin_hunt_epoch("tgt_ep")
    se0.pause_target("tgt_ep", "testing_pause")
    assert int(se0.get_target("tgt_ep")["hunt_epoch"]) == 3
    assert int(se0.get_target("tgt_ep")["ev_pinned"]) == 1
    assert se0.get_target("tgt_ep")["paused_from_status"] == "scouting"
    se0.conn.execute("PRAGMA foreign_keys=OFF;")
    se0.conn.executescript(
        """
        BEGIN IMMEDIATE;
        CREATE TABLE targets__pre_arch (
            target_id TEXT PRIMARY KEY,
            program_id TEXT NOT NULL REFERENCES programs(program_id),
            campaign_mode TEXT NOT NULL CHECK (campaign_mode IN ('signal_bootstrap','bounty_ev')),
            freshness_tier TEXT NOT NULL DEFAULT 'normal',
            ev_score REAL NOT NULL DEFAULT 0.0,
            ev_pinned INTEGER NOT NULL DEFAULT 0 CHECK (ev_pinned IN (0,1)),
            surface_type TEXT NOT NULL CHECK (surface_type IN ('code','web','web3','mobile')),
            source_path TEXT NOT NULL,
            commit_shas_json TEXT NOT NULL DEFAULT '{}',
            last_audited_shas_json TEXT NOT NULL DEFAULT '{}',
            shared_folder TEXT NOT NULL,
            apk_path TEXT,
            status TEXT NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued','scouting','verifying','chaining','done','paused')),
            paused_from_status TEXT,
            scout_ended_at TEXT,
            coverage_gaps_json TEXT,
            hunt_epoch INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL
        );
        INSERT INTO targets__pre_arch(
            target_id, program_id, campaign_mode, freshness_tier, ev_score, ev_pinned,
            surface_type, source_path, commit_shas_json, last_audited_shas_json,
            shared_folder, apk_path, status, paused_from_status, scout_ended_at,
            coverage_gaps_json, hunt_epoch, updated_at
        )
        SELECT
            target_id, program_id, campaign_mode, freshness_tier, ev_score, ev_pinned,
            surface_type, source_path, commit_shas_json, last_audited_shas_json,
            shared_folder, apk_path, status, paused_from_status, scout_ended_at,
            coverage_gaps_json, hunt_epoch, updated_at
        FROM targets;
        DROP TABLE targets;
        ALTER TABLE targets__pre_arch RENAME TO targets;
        COMMIT;
        """
    )
    se0.conn.execute("PRAGMA foreign_keys=ON;")
    se0.close()

    se1 = HuntStore(db_epoch, config=tmp_cfg)
    try:
        assert int(se1.get_target("tgt_ep")["hunt_epoch"]) == 3
        assert int(se1.get_target("tgt_ep")["ev_pinned"]) == 1
        assert se1.get_target("tgt_ep")["paused_from_status"] == "scouting"
        se1.archive_target("tgt_ep")
        assert se1.get_target("tgt_ep")["status"] == "archived"
        assert int(se1.get_target("tgt_ep")["hunt_epoch"]) == 3
        assert int(se1.get_target("tgt_ep")["ev_pinned"]) == 1
    finally:
        se1.close()


def test_transactional_delete_target_clears_all_child_tables_including_dynamic_and_orphan_program(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
) -> None:
    now = utc_now_iso()
    pid, tid = seed_web_target(store)

    # Seed parent + child run (self-referential FK `parent_run_id`).
    seed_run(store, run_id="run_parent", target_id=tid, role="web_deep")
    _, tok_hash = generate_cap_token()
    store.insert_run(
        Run(
            run_id="run_child",
            target_id=tid,
            role="verifier",
            harness="acp.daemon-droid",
            model_id="custom:model-verifier",
            model_family="x",
            script_mode="off",
            parent_run_id="run_parent",
            cap_token_hash=tok_hash,
            session_id="sess-child",
            session_title="verifier",
            last_progress_at=now,
            started_at=now,
        )
    )

    # Seed relay_state
    store.conn.execute(
        "INSERT INTO relay_state(target_id, started_at, current_wave, active_run_id, updated_at) VALUES (?,?,?,?,?)",
        (tid, now, 1, "run_parent", now),
    )

    # Seed session
    store.upsert_session(
        SessionRecord(
            session_id=new_ulid("sess_"),
            program_id=pid,
            target_id=tid,
            actor_profile="user_a",
            cookies_json='{"sid":"abc"}',
            headers_json="{}",
            updated_at=now,
        )
    )

    # Seed observation
    flow_id = new_ulid("flow_")
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=now,
            target_id=tid,
            actor_profile="user_a",
            host="api.example.com",
            method="GET",
            path_shape="/api/items/{id}",
            status=200,
            body_hash="deadbeef",
            body_len=42,
            flow_file_ref="/tmp/f.json.gz",
            scope_status="in_scope",
            run_id="run_parent",
        )
    )

    # Seed actor_objects (references observations)
    store.insert_actor_object(
        ActorObject(
            obj_id=new_ulid("obj_"),
            program_id=pid,
            target_id=tid,
            actor="user_a",
            entity_type="item",
            field_name="id",
            value="item-123",
            read_verify_flow_id=flow_id,
            created_at=now,
        )
    )

    # Seed facts with self-referential `superseded_by` + `proof_flow_id` + FTS5
    f1 = Fact(fact_id="fact_1", program_id=pid, target_id=tid, fact_kind="architecture", summary="old fact", proof_flow_id=flow_id, created_at=now, run_id="run_parent")
    f2 = Fact(fact_id="fact_2", program_id=pid, target_id=tid, fact_kind="architecture", summary="new fact", created_at=now, run_id="run_parent")
    store.insert_fact(f1)
    store.insert_fact(f2)
    store.conn.execute("UPDATE facts SET superseded_by='fact_2' WHERE fact_id='fact_1'")
    store.conn.commit()

    # Seed 2 candidates + verdicts (with `duplicate_of` FK) + priors + drafts + reports + handoffs
    c1 = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_parent"),
        title="IDOR on items",
        locations=["GET /api/items/{id}"],
        shipped_version="live",
        attacker_story="user_b reads user_a item",
    )
    c2 = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_parent"),
        title="Duplicate IDOR",
        locations=["GET /api/items/{id}"],
        shipped_version="live",
        attacker_story="duplicate",
    )
    store.add_prior(cand_id=c1, run=store.get_run("run_child"), stance="real", severity="high", view="looks real")
    store.set_draft(cand_id=c1, run_id="run_child", title="Draft title", markdown="## Draft")
    store.add_verdict(cand_id=c1, run=store.get_run("run_child"), verdict="proved", reason="confirmed", severity="high")
    store.add_verdict(cand_id=c2, run=store.get_run("run_child"), verdict="drop", reason="dup", drop_rule="duplicate", duplicate_of=c1)
    rep_id = new_ulid("rep_")
    store.conn.execute(
        "INSERT INTO reports(report_id, cand_id, written_by, title, markdown, created_at) VALUES (?,?,?,?,?,?)",
        (rep_id, c1, "verifier", "IDOR report", "## Proof", now),
    )
    store.conn.execute(
        "INSERT INTO handoffs(handoff_id, target_id, report_id, browser, status, created_at) VALUES (?,?,?,?,?,?)",
        (new_ulid("hoff_"), tid, rep_id, "browser_b", "waiting_human", now),
    )

    # Seed oob_probes + oob_hits
    probe_id = new_ulid("oob_")
    store.conn.execute(
        "INSERT INTO oob_probes(probe_id, target_id, run_id, label, canary_host, created_at) VALUES (?,?,?,?,?,?)",
        (probe_id, tid, "run_parent", "ssrf", "c1.oob.test", now),
    )
    store.conn.execute(
        "INSERT INTO oob_hits(hit_id, probe_id, target_id, protocol, remote_ip, raw_request, received_at) VALUES (?,?,?,?,?,?,?)",
        (new_ulid("hit_"), probe_id, tid, "http", "1.2.3.4", "GET /", now),
    )

    # Seed workflow_graphs + workflow_nodes + workflow_edges + workflow_breaks
    store.conn.execute(
        "INSERT INTO workflow_graphs(graph_id, target_id, name, actors_json, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
        ("wf_g1", tid, "checkout", '["user_a"]', "recorded", now, now),
    )
    store.conn.execute(
        "INSERT INTO workflow_nodes(node_id, graph_id, step_index, flow_id, actor_profile, method, path_shape, url, request_template_json, readback_hint_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("wf_n1", "wf_g1", 0, flow_id, "user_a", "POST", "/api/cart", "https://api.example.com/api/cart", "{}", "{}"),
    )
    store.conn.execute(
        "INSERT INTO workflow_nodes(node_id, graph_id, step_index, flow_id, actor_profile, method, path_shape, url, request_template_json, readback_hint_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("wf_n2", "wf_g1", 1, flow_id, "user_a", "POST", "/api/pay", "https://api.example.com/api/pay", "{}", "{}"),
    )
    store.conn.execute(
        "INSERT INTO workflow_edges(edge_id, graph_id, src_node_id, dst_node_id, edge_kind, artifact_class, src_locator, dst_locator) VALUES (?,?,?,?,?,?,?,?)",
        ("wf_e1", "wf_g1", "wf_n1", "wf_n2", "dataflow_id", "order_id", "body.id", "body.order_id"),
    )
    store.conn.execute(
        "INSERT INTO workflow_breaks(break_id, graph_id, mutation_kind, violated_edge_id, actor_sequence_json, proof_flow_ids_json, readback_before_sig, readback_after_sig, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ("wf_b1", "wf_g1", "step_skip", "wf_e1", '["user_a"]', f'["{flow_id}"]', "before", "after", now),
    )

    # Seed real `sweep_checkpoints` row (PR #34), real `target_lockouts` row (PR #70),
    # plus a dynamically added future child table (`future_surface_notes`).
    store.save_sweep_checkpoint(
        checkpoint_id="cp_1",
        target_id=tid,
        op_kind="sweep_id_swap",
        params_hash="deadbeef",
        cursor_index=2,
        completed_json=json.dumps({"completed": ["item_0", "item_1"], "findings": []}),
        stopped_reason="rate_limit",
    )
    store.open_lockout(tid, "waf_freeze", scope_key="api.example.com", reason="rate_limit")
    store.conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS future_surface_notes (
            note_id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL REFERENCES targets(target_id),
            body TEXT NOT NULL
        );
        """
    )
    store.conn.execute("INSERT INTO future_surface_notes(note_id, target_id, body) VALUES (?,?,?)", ("fn_1", tid, "extra"))
    store.conn.commit()

    # Verify foreign_keys=ON is active and delete transactionally.
    assert int(store.conn.execute("PRAGMA foreign_keys").fetchone()[0]) == 1
    res = store.delete_target(tid)
    assert res["program_deleted"] is True
    assert res["deleted_counts"]["target_lockouts"] == 1
    assert res["deleted_counts"]["sweep_checkpoints"] == 1
    assert res["deleted_counts"]["future_surface_notes"] == 1
    assert res["deleted_counts"]["relay_state"] == 1
    assert res["deleted_counts"]["handoffs"] == 1
    assert store.get_target(tid) is None
    assert store.get_program(pid) is None

    for table in (
        "handoffs",
        "oob_hits",
        "oob_probes",
        "reports",
        "drafts",
        "priors",
        "verdicts",
        "candidates",
        "actor_objects",
        "facts",
        "observations",
        "sessions",
        "workflow_breaks",
        "workflow_edges",
        "workflow_nodes",
        "workflow_graphs",
        "relay_state",
        "target_lockouts",
        "sweep_checkpoints",
        "future_surface_notes",
        "runs",
        "targets",
        "programs",
    ):
        cnt = int(store.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        assert cnt == 0, f"orphaned rows remaining in {table}: {cnt}"

    # Verify shared program is NOT deleted when another target still references it.
    p_shared = make_program("prg_shared", handle="shared")
    store.upsert_program(p_shared)
    store.upsert_target(make_target("tgt_s1", "prg_shared"))
    store.upsert_target(make_target("tgt_s2", "prg_shared"))
    res_s1 = store.delete_target("tgt_s1")
    assert res_s1["program_deleted"] is False
    assert store.get_program("prg_shared") is not None
    assert store.get_target("tgt_s2") is not None


def test_hq_update_target_and_target_detail_and_anti_ai_and_scope_validation(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
) -> None:
    # Zero bypasses: allow_prohibited must not exist on update_target.
    assert "allow_prohibited" not in inspect.signature(hq.update_target).parameters

    added = hq.add_web_target(
        store,
        tmp_cfg,
        handle="acme-live",
        urls=["https://app.acme.test"],
        excludes=["https://app.acme.test/static"],
        headers={"X-Safe": "v1"},
        max_rps=0.8,
        policy_text="AI-assisted research is permitted.",
    )
    tid = added["target"]

    detail = hq.target_detail(store, tid)
    assert detail["platform"] == "yeswehack"
    assert detail["max_rps"] == pytest.approx(0.8)
    assert detail["required_headers"] == {"X-Safe": "v1"}
    assert detail["scope"]["include"] == ["https://app.acme.test"]
    assert detail["scope"]["exclude"] == ["https://app.acme.test/static"]
    assert detail["policy_text"] == "AI-assisted research is permitted."
    assert detail["campaign_mode"] == "bounty_ev"
    assert detail["hunting"] is False
    old_hash = detail["approved_scope_hash"]

    # Prohibited policy text is always refused (zero bypass).
    with pytest.raises(ValueError, match="prohibits AI"):
        hq.update_target(store, tmp_cfg, tid, policy_text="AI-generated reports are strictly prohibited on this program.")

    # Malformed scope entries are rejected cleanly by ScopeChecker/validate_scope_entries before DB mutation.
    with pytest.raises(ValueError, match="invalid include scope entry"):
        hq.update_target(store, tmp_cfg, tid, urls=["https://app.acme.test:99999/bad"])
    with pytest.raises(ValueError, match="invalid exclude scope entry"):
        hq.update_target(store, tmp_cfg, tid, excludes=["http://:bad-host"])
    assert hq.target_detail(store, tid)["approved_scope_hash"] == old_hash

    # Valid update recomputes scope hash and updates fields.
    updated = hq.update_target(
        store,
        tmp_cfg,
        tid,
        urls=["https://app.acme.test", "https://api.acme.test"],
        excludes=["https://app.acme.test/noisy"],
        headers={"X-Safe": "v2", "X-Team": "hb"},
        max_rps=2.5,
        allow_self_lockout=True,
        campaign_mode="vdp",
    )
    assert updated["ok"] is True
    assert updated["approved_scope_hash"] != old_hash
    assert updated["approved_scope_hash"] == compute_scope_hash(updated["scope"])
    assert updated["scope"]["include"] == ["https://app.acme.test", "https://api.acme.test"]
    assert updated["scope"]["exclude"] == ["https://app.acme.test/noisy"]
    assert updated["scope"]["allow_self_lockout_paths"] is True
    assert updated["required_headers"] == {"X-Safe": "v2", "X-Team": "hb"}
    assert updated["max_rps"] == pytest.approx(2.5)
    assert updated["campaign_mode"] == "signal_bootstrap"
    assert updated["anti_ai_status"] == "allowed"

    # Even when --policy-text is omitted, classify_anti_ai still runs on the stored policy_text.
    store.conn.execute(
        "UPDATE programs SET policy_text=? WHERE program_id=?",
        ("Automated scanning is strictly prohibited.", detail["program_id"]),
    )
    store.conn.commit()
    with pytest.raises(ValueError, match="prohibits AI"):
        hq.update_target(store, tmp_cfg, tid, max_rps=1.0)

    # Restore clean policy and verify target_detail reflects prior valid update.
    store.conn.execute(
        "UPDATE programs SET policy_text=? WHERE program_id=?",
        ("AI-assisted research is permitted.", detail["program_id"]),
    )
    store.conn.commit()
    detail2 = hq.target_detail(store, tid)
    assert detail2["approved_scope_hash"] == updated["approved_scope_hash"]
    assert detail2["max_rps"] == pytest.approx(2.5)
    assert detail2["required_headers"] == {"X-Safe": "v2", "X-Team": "hb"}
    assert detail2["campaign_mode"] == "signal_bootstrap"


def test_hq_archive_unarchive_snapshot_filter_and_delete_guards(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    added = hq.add_web_target(
        store,
        tmp_cfg,
        handle="arch-demo",
        urls=["https://demo.test"],
        policy_text="AI-assisted research is permitted.",
    )
    tid = added["target"]
    hq.set_hunting(store, tmp_cfg, tid, True)
    assert tid in hq.read_settings(tmp_cfg)["hunting"]

    # Archive removes from hunting and hides from default snapshot.
    arch = hq.archive_target(store, tmp_cfg, tid)
    assert arch["status"] == "archived"
    assert tid not in hq.read_settings(tmp_cfg)["hunting"]
    snap_default = hq.snapshot(store, tmp_cfg)
    assert [t["id"] for t in snap_default["targets"]] == []
    assert snap_default["archived_count"] == 1
    snap_all = hq.snapshot(store, tmp_cfg, include_archived=True)
    assert [t["id"] for t in snap_all["targets"]] == [tid]

    # Starting an archived target is refused.
    with pytest.raises(ValueError, match="archived"):
        hq.set_hunting(store, tmp_cfg, tid, True)

    # Unarchive restores to queued and shows up again in default snapshot.
    unarch = hq.unarchive_target(store, tmp_cfg, tid)
    assert unarch["status"] == "queued"
    assert [t["id"] for t in hq.snapshot(store, tmp_cfg)["targets"]] == [tid]

    # Delete refuses while a run is running unless force=True.
    seed_run(store, run_id="run_active_1", target_id=tid, role="web_deep")
    work_dir = tmp_cfg.work_dir / tid
    (work_dir / "shared").mkdir(parents=True, exist_ok=True)
    (work_dir / "shared" / "artifact.txt").write_text("data", encoding="utf-8")

    with pytest.raises(ValueError, match="running agent"):
        hq.delete_target(store, tmp_cfg, tid)

    # Delete without purge_files preserves workdir artifacts.
    deleted_keep = hq.delete_target(store, tmp_cfg, tid, force=True, purge_files=False)
    assert deleted_keep["ok"] is True
    assert deleted_keep["ended_runs"] == 1
    assert deleted_keep["program_deleted"] is True
    assert deleted_keep["purged_files"] is None
    assert (work_dir / "shared" / "artifact.txt").is_file()
    assert store.get_target(tid) is None

    # Delete with explicit purge_files=True removes workdir artifacts.
    added2 = hq.add_web_target(
        store,
        tmp_cfg,
        handle="purge-demo",
        urls=["https://purge.test"],
        policy_text="AI-assisted testing is allowed.",
    )
    tid2 = added2["target"]
    work_dir2 = tmp_cfg.work_dir / tid2
    (work_dir2 / "shared").mkdir(parents=True, exist_ok=True)
    (work_dir2 / "shared" / "artifact.txt").write_text("temp", encoding="utf-8")
    deleted_purge = hq.delete_target(store, tmp_cfg, tid2, purge_files=True)
    assert deleted_purge["ok"] is True
    assert deleted_purge["purged_files"] == str(work_dir2.resolve())
    assert not work_dir2.exists()


def test_cli_hq_lifecycle_subcommands(tmp_cfg: HackbotConfig) -> None:
    parser = hb.build_parser()
    client = hb.HbClient(config=tmp_cfg)

    add_res = hb.dispatch(
        parser.parse_args(
            ["hq", "add-web", "--handle", "cli-life", "--url", "https://cli.test", "--policy-text", "AI tools allowed."]
        ),
        client,
        tmp_cfg,
    )
    tid = add_res["target"]

    # Prohibited policy or malformed scope entry fails cleanly via HbError.
    with pytest.raises(hb.HbError, match="prohibits AI"):
        hb.dispatch(
            parser.parse_args(["hq", "edit", tid, "--policy-text", "No AI or automated scanning allowed."]),
            client,
            tmp_cfg,
        )
    with pytest.raises(hb.HbError, match="invalid include scope entry"):
        hb.dispatch(
            parser.parse_args(["hq", "edit", tid, "--url", "https://cli.test:99999"]),
            client,
            tmp_cfg,
        )

    edit_res = hb.dispatch(
        parser.parse_args(
            [
                "hq",
                "edit",
                tid,
                "--url",
                "https://cli.test",
                "--url",
                "https://api.cli.test",
                "--exclude",
                "https://cli.test/health",
                "-H",
                "X-Test: yes",
                "--max-rps",
                "1.2",
                "--allow-self-lockout",
                "--campaign-mode",
                "vdp",
            ]
        ),
        client,
        tmp_cfg,
    )
    assert edit_res["ok"] is True
    assert edit_res["max_rps"] == pytest.approx(1.2)
    assert edit_res["required_headers"] == {"X-Test": "yes"}
    assert edit_res["scope"]["allow_self_lockout_paths"] is True
    assert edit_res["campaign_mode"] == "signal_bootstrap"

    arch_res = hb.dispatch(parser.parse_args(["hq", "archive", tid]), client, tmp_cfg)
    assert arch_res["status"] == "archived"

    show_default = hb.dispatch(parser.parse_args(["hq", "show"]), client, tmp_cfg)
    assert tid not in [t["id"] for t in show_default["targets"]]
    show_all = hb.dispatch(parser.parse_args(["hq", "show", "--include-archived"]), client, tmp_cfg)
    assert tid in [t["id"] for t in show_all["targets"]]

    unarch_res = hb.dispatch(parser.parse_args(["hq", "unarchive", tid]), client, tmp_cfg)
    assert unarch_res["status"] == "queued"

    work_dir = tmp_cfg.work_dir / tid
    (work_dir / "shared").mkdir(parents=True, exist_ok=True)
    (work_dir / "shared" / "keep.txt").write_text("keep", encoding="utf-8")

    del_res = hb.dispatch(parser.parse_args(["hq", "delete", tid, "--purge-files"]), client, tmp_cfg)
    assert del_res["ok"] is True
    assert del_res["program_deleted"] is True
    assert not work_dir.exists()


def test_live_proxy_hot_reload_and_failure_safe_sqlite_error(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _run() -> None:
        seen_headers: list[dict[str, str]] = []

        async def upstream_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                raw = await reader.readuntil(b"\r\n\r\n")
                lines = raw.decode("iso-8859-1").split("\r\n")
                hdrs: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                seen_headers.append(hdrs)
                body = json.dumps({"ok": True}).encode("utf-8")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                writer.write(resp)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        upstream = await asyncio.start_server(upstream_handler, "127.0.0.1", 0)
        up_port = int(upstream.sockets[0].getsockname()[1])
        base_url = f"http://127.0.0.1:{up_port}"

        added = hq.add_web_target(
            store,
            tmp_cfg,
            handle="live-reload",
            urls=[base_url],
            headers={"X-Safe-Harbor": "v1"},
            max_rps=0.8,
            policy_text="AI-assisted testing is allowed.",
        )
        tid = added["target"]

        proxy = WebScopeProxy(store, tmp_cfg, tid, port=0, allow_local_fixture_scope=True)
        # Shorten TTL slightly so the test runs fast while exercising the real TTL check path.
        proxy._config_reload_ttl = 0.05
        await proxy.start()

        try:
            async with httpx.AsyncClient(proxy=proxy.url, trust_env=False) as client:
                r1 = await client.get(f"{base_url}/secret")
                assert r1.status_code == 200
                assert seen_headers[-1].get("x-safe-harbor") == "v1"

                # Live-update target: exclude /secret, update header to v2, bump max_rps to 1.5.
                hq.update_target(
                    store,
                    tmp_cfg,
                    tid,
                    excludes=[f"{base_url}/secret"],
                    headers={"X-Safe-Harbor": "v2"},
                    max_rps=1.5,
                )
                await asyncio.sleep(0.08)

                # Same running proxy now blocks /secret with 403 and injects v2 header on /ok!
                r2 = await client.get(f"{base_url}/secret")
                assert r2.status_code == 403
                assert "scope_denied" in r2.text

                r3 = await client.get(f"{base_url}/ok")
                assert r3.status_code == 200
                assert seen_headers[-1].get("x-safe-harbor") == "v2"
                assert proxy.program_max_rps == pytest.approx(1.5)

                # Failure-safe check: transient SQLite error retains last valid checker & headers (never fails open).
                def _boom(_pid: str) -> Any:
                    raise sqlite3.OperationalError("database is locked")

                monkeypatch.setattr(store, "get_program", _boom)
                await asyncio.sleep(0.08)

                r4 = await client.get(f"{base_url}/secret")
                assert r4.status_code == 403  # still blocked!
                r5 = await client.get(f"{base_url}/ok")
                assert r5.status_code == 200
                assert seen_headers[-1].get("x-safe-harbor") == "v2"  # still injected!
        finally:
            await proxy.stop()
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(_run())


def test_orchestrator_cleanup_stops_proxy_on_archived_target(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
) -> None:
    async def _run() -> None:
        _pid, tid = seed_web_target(store)
        proxy = WebScopeProxy(store, tmp_cfg, tid, port=0, allow_local_fixture_scope=True)
        await proxy.start()
        assert proxy.is_alive()

        orch = Orchestrator(store=store, ipc=object(), config=tmp_cfg, target_ids=[tid])
        orch._web_proxies[tid] = proxy

        # Archiving target causes _cleanup_finished_targets -> WebSurfaceDriver.cleanup_target to stop and pop the proxy.
        hq.archive_target(store, tmp_cfg, tid)
        await orch._cleanup_finished_targets()
        assert tid not in orch._web_proxies
        assert not proxy.is_alive()

    asyncio.run(_run())
