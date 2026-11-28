from __future__ import annotations

import json

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.surfaces.web.intake import IntakeRegistry
from hackbot.core.models import Fact
from hackbot.surfaces.web.scope import ScopeChecker, validate_researcher_alias
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, new_ulid, utc_now_iso
from tests.seed import seed_run


def test_store_tables_and_fts5_triggers(store: HuntStore) -> None:
    tables = {
        row[0]
        for row in store.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }
    expected = {
        "programs", "targets", "runs", "sessions", "observations", "actor_objects",
        "facts", "candidates", "verdicts", "reports",
        "oob_probes", "oob_hits", "workflows",
        "ag_assets", "ag_evidence", "ag_unknowns", "ag_hypotheses", "ag_primitives",
    }
    assert expected <= tables and not {"hypotheses", "claims", "asks"} & tables
    assert "facts_fts" in tables

    # Seed program and target via Intake
    reg = IntakeRegistry(store)
    reg.ingest_records(
        [
            {
                "program_id": "prg_store",
                "platform": "oss",
                "handle": "store-oss",
                "scope": {"include": ["api.store.test"]},
                "targets": [{"target_id": "tgt_store", "surface_type": "code", "campaign_mode": "bounty_ev"}],
            }
        ]
    )

    # Insert both NULL and non-NULL target_id facts, update via supersede, search, delete
    f_null = Fact(
        fact_id=new_ulid("fact_"),
        program_id="prg_store",
        target_id=None,
        fact_kind="policy",
        summary="Strict CSRF header requirement across gateways",
        created_at=utc_now_iso(),
    )
    f_tgt = Fact(
        fact_id=new_ulid("fact_"),
        program_id="prg_store",
        target_id="tgt_store",
        fact_kind="architecture",
        summary="Ledger transfer misses duplicate self-debit check",
        created_at=utc_now_iso(),
    )
    store.insert_fact(f_null)
    store.insert_fact(f_tgt)

    assert len(store.search_facts("CSRF", program_id="prg_store")) == 1
    assert len(store.search_facts("self-debit", program_id="prg_store")) == 1
    assert len(store.search_facts("*", program_id="prg_store")) == 2

    f_new = Fact(
        fact_id=new_ulid("fact_"),
        program_id="prg_store",
        target_id="tgt_store",
        fact_kind="architecture",
        summary="Superseded note about transfer ledger batch path",
        created_at=utc_now_iso(),
    )
    store.supersede_fact(f_tgt.fact_id, f_new)
    active_all = store.search_facts("*", program_id="prg_store")
    assert {r["fact_id"] for r in active_all} == {f_null.fact_id, f_new.fact_id}

    store.conn.execute("DELETE FROM facts WHERE fact_id=?", (f_null.fact_id,))
    store.conn.commit()
    assert store.search_facts("CSRF", program_id="prg_store") == []

    check = store.conn.execute("PRAGMA integrity_check").fetchone()
    assert check is not None and check[0] == "ok"


def test_scope_checker_hash_tamper_blocklists_and_aliases() -> None:
    scope_obj = {
        "include": ["*.example.com", "https://api.example.com"],
        "exclude": ["billing.example.com"],
        "blocked_paths": ["/logout*", "/admin/destroy*"],
    }
    good_hash = compute_scope_hash(scope_obj)
    with pytest.raises(ValueError, match="approved_scope_hash mismatch"):
        ScopeChecker(json.dumps(scope_obj), "deadbeef")

    checker = ScopeChecker(scope_obj, good_hash)
    assert checker.check_url("https://app.example.com/v1/orders").allowed
    assert checker.check_url("https://example.com/root").allowed
    assert not checker.check_url("https://billing.example.com/invoices").allowed
    assert not checker.check_url("https://app.example.com/logout").allowed
    assert not checker.check_url("http://169.254.169.254/latest/meta-data/").allowed
    assert not checker.check_url("https://accounts.google.com/o/oauth2/auth").allowed
    assert not checker.check_url("https://evil.com/steal").allowed
    assert not checker.check_url("file:///etc/passwd").allowed

    # Researcher alias guardrail: forbids 2nd accounts
    ok_bc, _ = validate_researcher_alias("dashi+userb@bugcrowdninja.com", "bugcrowd", "dashi")
    assert ok_bc
    bad_bc, _ = validate_researcher_alias("throwaway123@gmail.com", "bugcrowd", "dashi")
    assert not bad_bc
    bad_bc2, _ = validate_researcher_alias("other+a@bugcrowdninja.com", "bugcrowd", "dashi")
    assert not bad_bc2
    ok_h1, _ = validate_researcher_alias("dashi+test1@wearehackerone.com", "hackerone", "dashi")
    assert ok_h1
    bad_h1, _ = validate_researcher_alias("dashi@gmail.com", "hackerone", "dashi")
    assert not bad_h1


def test_intake_signal_bootstrap_filters_signal_gated(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    reg = IntakeRegistry(store, tmp_cfg)
    reg.ingest_records(
        [
            {
                "program_id": "prg_h1_gated",
                "platform": "hackerone",
                "handle": "h1-gated",
                "signal_gated": 1,
                "scope": {"include": ["api.h1gated.test"]},
                "targets": [{"target_id": "tgt_gated", "campaign_mode": "bounty_ev", "ev_score": 10.0}],
            },
            {
                "program_id": "prg_vdp_open",
                "platform": "bugcrowd",
                "handle": "open-vdp",
                "signal_gated": 0,
                "scope": {"include": ["app.openvdp.test"]},
                "targets": [{"target_id": "tgt_vdp", "campaign_mode": "signal_bootstrap", "ev_score": 1.0}],
            },
        ]
    )
    selected = reg.select_next_targets()
    assert [t["target_id"] for t in selected] == ["tgt_vdp"]

    # After >= 3 filed bootstrap VDPs, signal_gated programs unlock
    for i in range(3):
        tid = f"tgt_boot_{i}"
        reg.ingest_records(
            [
                {
                    "program_id": f"prg_boot_{i}",
                    "platform": "bugcrowd",
                    "handle": f"boot-{i}",
                    "signal_gated": 0,
                    "scope": {"include": [f"b{i}.test"]},
                    "targets": [{"target_id": tid, "campaign_mode": "signal_bootstrap", "status": "done"}],
                }
            ]
        )
        rid = f"run_boot_{i}"
        seed_run(store, run_id=rid, target_id=tid, role="checker")
        cid = store.add_candidate(target_id=tid, reporter=store.get_run(rid), title=f"Boot {i}", locations=["a:1"], shipped_version="v1", attacker_story="s")
        rep_id = store.add_report(cand_id=cid, written_by="checker", title="t", markdown="m", self_proved=False, auto_submit_after=utc_now_iso())
        store.set_operator_status(rep_id, "approved")
    unlocked = reg.select_next_targets()
    assert "tgt_gated" in [t["target_id"] for t in unlocked]


def test_v7_to_v8_migration_preserves_rows_and_adds_v8_tables(tmp_path, tmp_cfg: HackbotConfig) -> None:
    import sqlite3
    from tests.conftest import make_program

    db = tmp_path / "legacy_v7.db"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA user_version=7")
    conn.execute(
        """
        CREATE TABLE programs (
            program_id TEXT PRIMARY KEY,
            platform TEXT NOT NULL CHECK (platform IN ('hackerone','bugcrowd','intigriti','oss','local')),
            handle TEXT NOT NULL, signal_gated INTEGER NOT NULL DEFAULT 0,
            auto_signup_allowed INTEGER NOT NULL DEFAULT 0, max_rps REAL NOT NULL DEFAULT 0.8,
            shared_code_family TEXT, required_headers_json TEXT NOT NULL DEFAULT '{}',
            scope_json TEXT NOT NULL, approved_scope_hash TEXT NOT NULL,
            approved_by TEXT, status TEXT NOT NULL DEFAULT 'active', updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE targets (
            target_id TEXT PRIMARY KEY, program_id TEXT NOT NULL,
            campaign_mode TEXT NOT NULL CHECK (campaign_mode IN ('signal_bootstrap','bounty_ev')),
            freshness_tier TEXT NOT NULL DEFAULT 'warm', ev_score REAL NOT NULL DEFAULT 0.0,
            surface_type TEXT NOT NULL CHECK (surface_type IN ('web','code','web3')),
            source_path TEXT, commit_shas_json TEXT, shared_folder TEXT,
            status TEXT NOT NULL CHECK (status IN ('queued','scouting','verifying','done','paused','blocked')),
            scout_ended_at TEXT, coverage_gaps_json TEXT, updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO programs VALUES ('p1','oss','demo',0,0,0.8,NULL,'{}','{\"include\":[\"a.test\"]}','h1','operator','active','2026-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO targets VALUES ('t1','p1','bounty_ev','warm',1.0,'code','/tmp/src','{}','/tmp/sh','queued',NULL,NULL,'2026-01-01T00:00:00Z')"
    )
    conn.commit()
    conn.close()

    migrated = HuntStore(db, config=tmp_cfg)
    try:
        ver = migrated.conn.execute("PRAGMA user_version").fetchone()[0]
        assert ver == 8
        assert migrated.get_program("p1")["handle"] == "demo"
        assert migrated.get_target("t1")["surface_type"] == "code"
        migrated.upsert_program(make_program("p2", platform="yeswehack", handle="ywh-demo"))
        assert migrated.get_program("p2")["platform"] == "yeswehack"
    finally:
        migrated.close()

