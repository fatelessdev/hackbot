"""Regression tests for shared-context and SQL-pushed `page_evidence_index` paging."""

from __future__ import annotations

import io
import json
import time
import tracemalloc
from pathlib import Path
from typing import Any

from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Fact, Observation
from hackbot.core.store import HuntStore
from hackbot.surfaces.web import html_forms
from hackbot.surfaces.web import ops as web_ops
from tests.conftest import make_program, make_target


def _seed_target_with_evidence(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    *,
    num_flows: int = 600,
    num_objects: int = 40,
    shared_code_family: str | None = "acme_shared_family",
) -> tuple[str, str, Path]:
    prog = make_program(program_id="prog_ei", handle="acme_ei")
    prog.shared_code_family = shared_code_family
    store.upsert_program(prog)
    shared = tmp_cfg.work_dir / "tgt_ei" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    tgt = make_target(target_id="tgt_ei", program_id=prog.program_id, surface_type="web", shared_folder=str(shared))
    store.upsert_target(tgt)

    # Seed twin sidecars
    store.write_twin_sidecar(prog.program_id, "routes", ["/api/v1/users", "/api/v1/coupon/apply", "/api/v1/orders"])
    store.write_twin_sidecar(prog.program_id, "graphql_ops", ["query GetWallet", "mutation RedeemCoupon"])
    store.write_twin_sidecar(prog.program_id, "flags", ["beta_checkout", "coupon_v2"])
    store.write_twin_sidecar(prog.program_id, "sinks", ["innerHTML@app.js:10", "eval@legacy.js:42"])

    # Seed forms artifact
    html_forms.write_forms_artifact(
        shared,
        [
            {
                "method": "POST",
                "action_path": "/coupon/redeem",
                "fields": [{"name": "code"}, {"name": "wallet_id"}],
                "hidden_fields": {"_csrf": "tok1"},
            },
            {
                "method": "GET",
                "action_path": "/search",
                "fields": [{"name": "q"}],
                "hidden_fields": {},
            },
        ],
    )

    # Seed pages index
    pages_dir = shared / "site-repo" / "pages"
    pages_dir.mkdir(parents=True, exist_ok=True)
    (pages_dir / "index.json").write_text(
        json.dumps(
            {
                "pages": [
                    {"path": "/", "status": 200, "bytes": 1200, "file": "home.html"},
                    {"path": "/wallet", "status": 200, "bytes": 3400, "file": "wallet.html"},
                    "not-a-dict-ignored",
                ]
            }
        ),
        encoding="utf-8",
    )

    # Seed unknowns in both facts and evidence-index.json (with duplicates)
    store.insert_fact(
        Fact(
            fact_id="f_unk_1",
            program_id=prog.program_id,
            target_id=tgt.target_id,
            commit_sha=None,
            fact_kind="unknown",
            summary="Does /coupon/redeem enforce single-use?",
            proof_flow_id=None,
            superseded_by=None,
            created_at="2026-01-01T00:00:01Z",
        )
    )
    store.insert_fact(
        Fact(
            fact_id="f_unk_2",
            program_id=prog.program_id,
            target_id=None,
            commit_sha=None,
            fact_kind="unknown",
            summary="Check [unclosed bracket regex literal",
            proof_flow_id=None,
            superseded_by=None,
            created_at="2026-01-01T00:00:02Z",
        )
    )
    (shared / "evidence-index.json").write_text(
        json.dumps(
            {
                "unknowns": [
                    "Does /coupon/redeem enforce single-use?",
                    "   ",
                    "Can wallet transfer negative amount?",
                    "Can wallet transfer negative amount?",
                ]
            }
        ),
        encoding="utf-8",
    )

    # Bulk-insert observations and actor_objects in a single transaction for speed
    obs_rows = []
    paths = ["/api/v1/items", "/api/v1/coupon", "/api/v1/redeem", "/api/v1/wallet", "/api/v1/profile[unclosed"]
    large_entities = json.dumps({"ids": [f"ent_{k}" for k in range(20)]})
    for i in range(num_flows):
        path = paths[i % len(paths)]
        ts = f"2026-01-01T{i // 3600:02d}:{(i // 60) % 60:02d}:{i % 60:02d}.{i % 1000:03d}Z"
        obs_rows.append(
            (
                f"flow_{i:05d}",
                ts,
                tgt.target_id,
                "user_a" if i % 2 == 0 else "user_b",
                "api.acme.example",
                "POST" if i % 3 == 0 else "GET",
                path,
                200 if i % 5 else 403,
                "application/json",
                f"hash_{i:05d}",
                100 + (i % 500),
                f"/tmp/flows/flow_{i:05d}.json.gz",
                large_entities,
                "in_scope",
                0,
            )
        )
    store.conn.executemany(
        """
        INSERT INTO observations(
            flow_id, ts, target_id, actor_profile, host, method, path_shape,
            status, content_type, body_hash, body_len, flow_file_ref,
            entities_json, scope_status, unreliable
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        obs_rows,
    )

    obj_rows = []
    for i in range(num_objects):
        ts = f"2026-01-01T00:00:{i % 60:02d}.{i:03d}Z"
        obj_rows.append(
            (
                f"obj_{i:04d}",
                prog.program_id,
                tgt.target_id,
                "user_a" if i % 2 == 0 else "user_b",
                "wallet" if i % 3 == 0 else "order",
                "id",
                f"val_{i:04d}",
                None,
                None,
                None,
                ts,
            )
        )
    store.conn.executemany(
        """
        INSERT INTO actor_objects(
            obj_id, program_id, target_id, actor, entity_type, field_name, value,
            parent_org_id, read_verify_flow_id, canary_token, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        obj_rows,
    )
    store.conn.commit()
    return prog.program_id, tgt.target_id, shared


def _trace_queries(store: HuntStore, fn: Any) -> tuple[Any, list[str]]:
    queries: list[str] = []
    store.conn.set_trace_callback(queries.append)
    try:
        res = fn()
    finally:
        store.conn.set_trace_callback(None)
    return res, queries


def test_evidence_index_all_query_count_and_no_shared_code_family_requery(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _, tid, _ = _seed_target_with_evidence(store, tmp_cfg, num_flows=600, num_objects=40)

    res, queries = _trace_queries(store, lambda: web_ops.page_evidence_index(store, tid, "all"))
    assert res["ok"] is True
    assert res["collection"] == "all"
    assert res["counts"] == {
        "routes": 3,
        "forms": 2,
        "pages": 2,
        "graphql_ops": 2,
        "feature_flags": 2,
        "sinks": 2,
        "flows": 600,
        "objects": 40,
        "unknowns": 3,
    }
    assert res["total"] == sum(res["counts"].values())

    assert len(queries) <= 5, f"expected <= 5 SQLite queries, got {len(queries)}: {queries}"
    assert sum("FROM targets" in q for q in queries) == 1
    assert sum("FROM programs" in q for q in queries) == 1
    assert sum("COUNT(*)" in q and "FROM observations" in q for q in queries) == 1
    assert sum("COUNT(*)" in q and "FROM actor_objects" in q for q in queries) == 1
    assert sum("FROM facts" in q for q in queries) == 1
    assert not any("shared_code_family" in q for q in queries)


def test_evidence_index_flows_sql_paging_projection_and_index(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _, tid, _ = _seed_target_with_evidence(store, tmp_cfg, num_flows=600, num_objects=10)

    # Verify composite index exists and is used by EXPLAIN QUERY PLAN
    plan_rows = store.conn.execute(
        "EXPLAIN QUERY PLAN SELECT flow_id, actor_profile, method, host, path_shape, status, body_len "
        "FROM observations WHERE target_id=? ORDER BY ts DESC LIMIT 25 OFFSET 0",
        (tid,),
    ).fetchall()
    plan_text = " ".join(str(r["detail"]) for r in plan_rows)
    assert "idx_obs_target_ts" in plan_text

    fetched_rows: list[int] = []
    orig_page = store.page_observation_summaries

    def _wrapped_page(*args: Any, **kwargs: Any) -> list[Any]:
        rows = orig_page(*args, **kwargs)
        fetched_rows.append(len(rows))
        return rows

    store.page_observation_summaries = _wrapped_page  # type: ignore[method-assign]
    try:
        res, queries = _trace_queries(
            store, lambda: web_ops.page_evidence_index(store, tid, "flows", offset=0, limit=25)
        )
    finally:
        store.page_observation_summaries = orig_page  # type: ignore[method-assign]

    assert res["ok"] is True
    assert res["total"] == 600
    assert res["offset"] == 0
    assert res["limit"] == 25
    assert res["has_more"] is True
    assert len(res["items"]) == 25
    assert fetched_rows == [25]
    # Newest-first ordering
    assert res["items"][0].startswith("flow_00599 ")
    assert res["items"][-1].startswith("flow_00575 ")

    obs_queries = [q for q in queries if "FROM observations" in q]
    assert len(obs_queries) == 2
    assert any("COUNT(*)" in q for q in obs_queries)
    page_sql = [q for q in obs_queries if "LIMIT" in q][0]
    assert "OFFSET" in page_sql
    assert "SELECT *" not in page_sql
    assert "entities_json" not in page_sql
    assert "body_hash" not in page_sql
    assert "flow_file_ref" not in page_sql

    # Offset past total skips page query
    res_past, queries_past = _trace_queries(
        store, lambda: web_ops.page_evidence_index(store, tid, "flows", offset=1000, limit=25)
    )
    assert res_past["ok"] is True and res_past["total"] == 600 and res_past["items"] == [] and res_past["has_more"] is False
    assert sum("FROM observations" in q for q in queries_past) == 1


def test_evidence_index_filters_regex_fallback_and_unknowns_dedup(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _, tid, _ = _seed_target_with_evidence(store, tmp_cfg, num_flows=50, num_objects=12)

    # Regex alternation on flows
    rx_res = web_ops.page_evidence_index(store, tid, "flows", filter_str="coupon|redeem|wallet", offset=5, limit=10)
    assert rx_res["ok"] is True
    assert rx_res["total"] == 30  # 3 out of every 5 paths match
    assert rx_res["offset"] == 5
    assert rx_res["limit"] == 10
    assert rx_res["has_more"] is True
    assert len(rx_res["items"]) == 10
    assert all(any(tok in item for tok in ("coupon", "redeem", "wallet")) for item in rx_res["items"])

    # Invalid regex falls back to case-insensitive substring match
    bad_rx = web_ops.page_evidence_index(store, tid, "flows", filter_str="[UNCLOSED", offset=0, limit=25)
    assert bad_rx["ok"] is True
    assert bad_rx["total"] == 10
    assert all("[unclosed" in item.lower() for item in bad_rx["items"])

    # Unknowns deduplication preserves facts order then appends unique non-empty evidence-index.json entries
    unk_res = web_ops.page_evidence_index(store, tid, "unknowns", offset=0, limit=25)
    assert unk_res["ok"] is True
    assert unk_res["items"] == [
        "Check [unclosed bracket regex literal",
        "Does /coupon/redeem enforce single-use?",
        "Can wallet transfer negative amount?",
    ]

    # Invalid regex on unknowns
    unk_bad_rx = web_ops.page_evidence_index(store, tid, "unknowns", filter_str="[unclosed")
    assert unk_bad_rx["ok"] is True
    assert unk_bad_rx["items"] == ["Check [unclosed bracket regex literal"]

    # Objects paging & filtering
    obj_page = web_ops.page_evidence_index(store, tid, "objects", offset=2, limit=3)
    assert obj_page["ok"] is True and obj_page["total"] == 12 and len(obj_page["items"]) == 3
    assert obj_page["items"][0] == "user_a:order.id=val_0002"
    obj_filt = web_ops.page_evidence_index(store, tid, "objects", filter_str="wallet")
    assert obj_filt["ok"] is True and obj_filt["total"] == 4

    # Filtered `all` returns exact filtered counts across all 9 collections
    all_filt, queries = _trace_queries(
        store, lambda: web_ops.page_evidence_index(store, tid, "all", filter_str="coupon|wallet")
    )
    assert all_filt["ok"] is True
    assert all_filt["counts"] == {
        "routes": 1,
        "forms": 1,
        "pages": 1,
        "graphql_ops": 2,
        "feature_flags": 1,
        "sinks": 0,
        "flows": 20,
        "objects": 4,
        "unknowns": 2,
    }
    assert sum("FROM targets" in q for q in queries) == 1
    assert sum("FROM programs" in q for q in queries) == 1
    assert not any("shared_code_family" in q for q in queries)


def test_evidence_index_5000_observations_latency_and_memory_budget(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _, tid, _ = _seed_target_with_evidence(store, tmp_cfg, num_flows=5000, num_objects=50)

    # Warm up SQLite page cache
    assert web_ops.page_evidence_index(store, tid, "all")["counts"]["flows"] == 5000

    tracemalloc.start()
    t0 = time.perf_counter()
    res_all = web_ops.page_evidence_index(store, tid, "all")
    all_ms = (time.perf_counter() - t0) * 1000.0
    _, all_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert res_all["ok"] is True and res_all["counts"]["flows"] == 5000
    assert all_ms < 5.0, f"collection='all' took {all_ms:.2f} ms (budget < 5 ms)"
    # Budget = 100 KiB of working set + one transient file buffer (CPython 3.14 io.DEFAULT_BUFFER_SIZE = 128 KiB, paid
    # by any file-backed count). Materializing 5000 flow rows would blow it by an order of magnitude.
    budget = 100 * 1024 + io.DEFAULT_BUFFER_SIZE
    assert all_peak < budget, f"collection='all' peak memory {all_peak / 1024:.1f} KiB (budget < {budget / 1024:.0f} KiB)"

    tracemalloc.start()
    t0 = time.perf_counter()
    res_flows = web_ops.page_evidence_index(store, tid, "flows", offset=0, limit=25)
    flows_ms = (time.perf_counter() - t0) * 1000.0
    _, flows_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert res_flows["ok"] is True and res_flows["total"] == 5000 and len(res_flows["items"]) == 25
    assert flows_ms < 5.0, f"collection='flows' took {flows_ms:.2f} ms (budget < 5 ms)"
    assert flows_peak < 100 * 1024, f"collection='flows' peak memory {flows_peak / 1024:.1f} KiB (budget < 100 KiB, SQL-only path)"


def test_evidence_flow_paging_is_stable_across_same_second_ties_and_index_served(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _, tid, _ = _seed_target_with_evidence(store, tmp_cfg, num_flows=60, num_objects=5)
    store.conn.execute("UPDATE observations SET ts='2026-01-01T00:00:00Z' WHERE target_id=?", (tid,))  # all tie
    pages = [r["flow_id"] for off in range(0, 60, 7) for r in store.page_observation_summaries(tid, offset=off, limit=7)]
    assert len(pages) == 60 and len(set(pages)) == 60  # no row skipped or repeated across pages
    plan = " | ".join(
        str(r[3])
        for r in store.conn.execute(
            "EXPLAIN QUERY PLAN SELECT flow_id FROM observations WHERE target_id=? ORDER BY ts DESC, flow_id DESC LIMIT 7 OFFSET 7", (tid,)
        )
    )
    assert "idx_obs_target_ts_flow" in plan and "TEMP B-TREE" not in plan, plan
