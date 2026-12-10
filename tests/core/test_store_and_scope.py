from __future__ import annotations

import json

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Fact
from hackbot.surfaces.web.scope import ScopeChecker, validate_researcher_alias
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, new_ulid, utc_now_iso
from tests.conftest import make_program, make_target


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
        "oob_probes", "oob_hits",
        "workflow_graphs", "workflow_nodes", "workflow_edges", "workflow_breaks",
    }
    assert expected <= tables and not {"hypotheses", "claims", "asks", "ag_hypotheses", "ag_primitives", "workflows"} & tables
    assert "facts_fts" in tables

    # Seed program and target directly in HuntStore
    store.upsert_program(make_program("prg_store", platform="oss", handle="store-oss"))
    store.upsert_target(make_target("tgt_store", "prg_store", surface_type="code", campaign_mode="bounty_ev"))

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
    store.insert_fact(f_new)
    store.conn.execute("UPDATE facts SET superseded_by=? WHERE fact_id=?", (f_new.fact_id, f_tgt.fact_id))
    store.conn.commit()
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
        ScopeChecker(json.dumps(scope_obj), "deadbeef", anti_ai_status="allowed")

    checker = ScopeChecker(scope_obj, good_hash, anti_ai_status="allowed")
    assert checker.check_url("https://app.example.com/v1/orders").allowed
    # *.example.com is subdomain-only and must not match apex example.com
    assert not checker.check_url("https://example.com/root").allowed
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


def test_scope_checker_check_host_and_split_blocklists() -> None:
    # 1. Path-scoped inclusions and host-only vs path-scoped exclusions
    scope_paths = {
        "include": ["https://app.example.com/api/v1", "portal.example.com/v2/*"],
        "exclude": ["billing.example.com", "https://whole.example.com/", "https://app.example.com/api/v1/admin"],
        "blocked_paths": [],
    }
    checker = ScopeChecker(scope_paths, compute_scope_hash(scope_paths), anti_ai_status="allowed")

    assert not checker.check_host("").allowed
    assert not checker.check_host("   ").allowed
    assert not checker.check_host("127.0.0.1").allowed
    assert not checker.check_host("::1").allowed
    assert not checker.check_host("10.0.0.5").allowed

    # Path-scoped include allows host CONNECT, then check_url enforces paths
    assert checker.check_host("app.example.com").allowed
    assert checker.check_host("portal.example.com").allowed
    assert checker.check_url("https://app.example.com/api/v1/orders").allowed
    assert not checker.check_url("https://app.example.com/").allowed
    assert not checker.check_url("https://app.example.com/other").allowed
    assert checker.check_url("https://portal.example.com/v2/home").allowed
    assert not checker.check_url("https://portal.example.com/").allowed

    # Host-only exclusion rejects CONNECT immediately; path-scoped exclusion allows CONNECT and blocks in check_url
    assert not checker.check_host("billing.example.com").allowed
    assert not checker.check_host("whole.example.com").allowed
    assert checker.check_host("app.example.com").allowed
    assert not checker.check_url("https://app.example.com/api/v1/admin").allowed
    assert not checker.check_url("https://app.example.com/api/v1/admin/users").allowed

    # 2. Exact non-wildcard cloud/CDN/SSO host in include overrides THIRD_PARTY_BLOCKED_HOSTS
    scope_cloud = {
        "include": [
            "mybucket.s3.amazonaws.com",
            "https://mytenant.okta.com/app/custom",
            "accounts.google.com",
        ],
        "exclude": [],
        "blocked_paths": [],
    }
    cloud_checker = ScopeChecker(scope_cloud, compute_scope_hash(scope_cloud), anti_ai_status="allowed")
    assert cloud_checker.check_host("mybucket.s3.amazonaws.com").allowed
    assert cloud_checker.check_url("https://mybucket.s3.amazonaws.com/key").allowed
    assert not cloud_checker.check_host("otherbucket.s3.amazonaws.com").allowed
    assert not cloud_checker.check_url("https://otherbucket.s3.amazonaws.com/key").allowed

    assert cloud_checker.check_host("mytenant.okta.com").allowed
    assert cloud_checker.check_url("https://mytenant.okta.com/app/custom/login").allowed
    assert not cloud_checker.check_url("https://mytenant.okta.com/other").allowed
    assert not cloud_checker.check_host("other.okta.com").allowed

    assert cloud_checker.check_host("accounts.google.com").allowed
    assert cloud_checker.check_url("https://accounts.google.com/o/oauth2/auth").allowed

    # 3. Broad wildcards in include MUST NOT override THIRD_PARTY_BLOCKED_HOSTS
    scope_wild = {
        "include": ["*.amazonaws.com", "*.okta.com", "*-prod.cloudfront.net"],
        "exclude": [],
        "blocked_paths": [],
    }
    wild_checker = ScopeChecker(scope_wild, compute_scope_hash(scope_wild), anti_ai_status="allowed")
    assert not wild_checker.check_host("mybucket.s3.amazonaws.com").allowed
    assert not wild_checker.check_url("https://mybucket.s3.amazonaws.com/key").allowed
    assert not wild_checker.check_host("mytenant.okta.com").allowed
    assert not wild_checker.check_url("https://mytenant.okta.com/").allowed
    assert not wild_checker.check_host("edge-prod.cloudfront.net").allowed
    assert not wild_checker.check_url("https://edge-prod.cloudfront.net/asset.js").allowed

    # 4. METADATA_BLOCKED_HOSTS always block unconditionally, even if explicitly included or allow_local_fixture=True
    scope_meta = {
        "include": ["169.254.169.254", "metadata.google.internal", "metadata.goog"],
        "exclude": [],
        "blocked_paths": [],
    }
    for allow_local in (False, True):
        meta_checker = ScopeChecker(scope_meta, compute_scope_hash(scope_meta), anti_ai_status="allowed", allow_local_fixture=allow_local)
        for meta_host in ("169.254.169.254", "metadata.google.internal", "metadata.goog"):
            assert not meta_checker.check_host(meta_host).allowed
            assert not meta_checker.check_url(f"http://{meta_host}/latest/meta-data/").allowed


def test_port_qualified_exclusions_fail_closed_on_every_port() -> None:
    """Counterexample (Stitch PR #22 review): `admin.example.com:443` in `exclude` used to leave the host IN scope."""
    from hackbot.surfaces.web.scope import ScopeChecker, compute_scope_hash

    scope = {"include": ["*.example.com", "[2001:db8::1]"], "exclude": ["admin.example.com:443", "[2001:db8::1]:8443"]}
    sc = ScopeChecker(scope, compute_scope_hash(scope), anti_ai_status="allowed")
    for url in ("https://admin.example.com/x", "http://admin.example.com:8080/x", "https://admin.example.com./x"):
        assert sc.check_url(url).allowed is False, url
    assert sc.check_host("admin.example.com").allowed is False
    assert sc.check_url("https://[2001:db8::1]/x").allowed is False
    assert sc.check_url("https://app.example.com/x").allowed is True

def test_scope_checker_and_workflow_canonicalize_dot_segments_and_encodings() -> None:
    from hackbot.surfaces.web.workflow import _is_self_lockout_url

    scope_obj = {
        "include": ["target.example.com"],
        "exclude": ["target.example.com/admin"],
    }
    checker = ScopeChecker(scope_obj, compute_scope_hash(scope_obj), anti_ai_status="allowed")

    blocked_urls = [
        "https://target.example.com/./admin",
        "https://target.example.com/public/../admin",
        "https://target.example.com/%2e/admin",
        "https://target.example.com/public/%2e%2e/admin",
        "https://target.example.com/%252e/admin",
        "https://target.example.com/public\\..\\admin",
        "https://target.example.com/./logout",
        "https://target.example.com//logout",
        "https://target.example.com/%6cogout",
        "https://target.example.com/%2e/logout",
        "https://target.example.com/public/%2e%2e/logout",
        "https://target.example.com/%252e/logout",
        "https://target.example.com/public/../logout",
    ]
    for url in blocked_urls:
        dec = checker.check_url(url)
        assert not dec.allowed, f"expected scope denial for {url}, got {dec}"

    # Valid in-scope paths remain allowed
    assert checker.check_url("https://target.example.com/").allowed
    assert checker.check_url("https://target.example.com/public/profile").allowed
    assert checker.check_url("https://target.example.com/public/../public/items").allowed

    # Wildcard globs in include/exclude and allow_self_lockout_paths=True preserved
    glob_scope = {
        "include": ["target.example.com/api/*"],
        "exclude": ["target.example.com/api/internal/*"],
        "allow_self_lockout_paths": True,
    }
    glob_checker = ScopeChecker(glob_scope, compute_scope_hash(glob_scope), anti_ai_status="allowed")
    assert glob_checker.check_url("https://target.example.com/api/v1/orders").allowed
    assert not glob_checker.check_url("https://target.example.com/api/v1/../internal/secret").allowed
    assert not glob_checker.check_url("https://target.example.com/api/../outside").allowed

    allow_lockout_scope = {
        "include": ["target.example.com"],
        "allow_self_lockout_paths": True,
    }
    allow_lockout_checker = ScopeChecker(allow_lockout_scope, compute_scope_hash(allow_lockout_scope), anti_ai_status="allowed")
    assert allow_lockout_checker.check_url("https://target.example.com/logout").allowed

    # workflow._is_self_lockout_url canonicalizes dot-segments, repeated slashes, and percent-encoding
    for lockout_target in [
        "/./logout",
        "//logout",
        "/%6cogout",
        "/public/../logout",
        "https://target.example.com/./logout",
        "https://target.example.com//logout",
        "https://target.example.com/%6cogout",
        "https://target.example.com/%2e/logout",
        "https://target.example.com/public/%2e%2e/logout",
        "https://target.example.com/%252e/logout",
        "https://target.example.com/public/../logout",
    ]:
        assert _is_self_lockout_url(lockout_target), f"expected self-lockout detection for {lockout_target}"

    assert not _is_self_lockout_url("https://target.example.com/public/orders")
    assert not _is_self_lockout_url("/api/v1/status")


