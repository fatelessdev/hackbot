from __future__ import annotations

import json

import pytest

from hackbot.config import HackbotConfig
from hackbot.intake import IntakeRegistry
from hackbot.models import Claim, Fact, Hypothesis, Run
from hackbot.scope import ScopeChecker, validate_researcher_alias
from hackbot.store import HuntStore
from hackbot.util import compute_scope_hash, generate_cap_token, new_ulid, utc_now_iso


def test_store_9_tables_and_fts5_triggers(store: HuntStore) -> None:
    tables = {
        row[0]
        for row in store.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }
    expected_9 = {
        "programs",
        "targets",
        "runs",
        "sessions",
        "observations",
        "actor_objects",
        "facts",
        "hypotheses",
        "claims",
    }
    assert expected_9.issubset(tables)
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

    # After >= 3 triaged bootstrap VDPs, signal_gated programs unlock
    now = utc_now_iso()
    for i in range(3):
        tid = f"tgt_boot_{i}"
        hid = f"hyp_boot_{i}"
        rid = f"run_boot_{i}"
        reg.ingest_records(
            [
                {
                    "program_id": f"prg_boot_{i}",
                    "platform": "bugcrowd",
                    "handle": f"boot-{i}",
                    "signal_gated": 0,
                    "scope": {"include": [f"b{i}.test"]},
                    "targets": [
                        {
                            "target_id": tid,
                            "campaign_mode": "signal_bootstrap",
                            "status": "triaged",
                        }
                    ],
                }
            ]
        )
        _, tok_hash = generate_cap_token()
        store.insert_run(
            Run(
                run_id=rid,
                target_id=tid,
                task_kind="conveyor",
                resource_class="light_io",
                harness="acp.daemon-droid",
                model_id="custom:glm-5-3",
                model_family="zhipu",
                script_mode="off",
                cap_token_hash=tok_hash,
                token_scope="hunter",
                last_progress_at=now,
                started_at=now,
                status="completed",
            )
        )
        store.insert_hypothesis(
            Hypothesis(
                hyp_id=hid,
                target_id=tid,
                source="slice",
                domain_skill="bb-hunt-web",
                endpoint_or_commit=f"/v1/b{i}",
                boundary="authz",
                title=f"Boot {i}",
                slice_spec_json="{}",
                precommitted_bar="Medium+",
                status="claimed",
                updated_at=now,
            )
        )
        store.insert_claim(
            Claim(
                claim_id=f"clm_boot_{i}",
                target_id=tid,
                hyp_id=hid,
                builder_run_id=rid,
                builder_family="zhipu",
                authored_by="workhorse",
                severity_est="medium",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
                cwe="CWE-639",
                root_cause_hash=f"rc_b_{i}",
                dedup_fingerprint=f"fp_b_{i}",
                precommitted_bar="Medium+",
                repro_cmd="echo ok",
                neg_control_cmd="false",
                bundle_dir=str(tmp_cfg.bundles_dir / f"clm_boot_{i}"),
                bundle_sha256="abc",
                human_status="approved",
                created_at=now,
            )
        )
    unlocked = reg.select_next_targets()
    assert "tgt_gated" in [t["target_id"] for t in unlocked]
