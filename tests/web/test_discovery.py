"""Unit tests for shared web catch-all detection, prefixed ID normalization, and 2xx GET discovery."""

from __future__ import annotations

import ast
import gzip
import json
from pathlib import Path

from hackbot.core.models import Observation
from hackbot.core.store import HuntStore
from hackbot.surfaces.web.discovery import (
    PREFIXED_ID_RE,
    STATIC_ASSET_EXTS,
    discover_2xx_get_endpoints,
    query_spa_catchall_hashes,
)
from hackbot.surfaces.web.schema import learn_openapi_from_observations
from hackbot.surfaces.web.sweep import body_signature
from hackbot.surfaces.web.watchdog import _underexplored_2xx_endpoints
from tests.conftest import make_program, make_target


def _seed_target(store: HuntStore, target_id: str = "tgt_disc_1") -> str:
    store.upsert_program(make_program(program_id="prg_disc", handle="disc"))
    store.upsert_target(make_target(target_id=target_id, program_id="prg_disc", surface_type="web"))
    return target_id


def _add_obs(
    store: HuntStore,
    target_id: str,
    flow_id: str,
    *,
    actor: str = "user_a",
    host: str = "app.example.com",
    method: str = "GET",
    path_shape: str = "/api/v1/items",
    status: int = 200,
    content_type: str = "application/json",
    body_len: int = 42,
    body_hash: str = "hash_default",
    flow_file_ref: str = "",
    ts: str = "2026-06-01T12:00:00Z",
) -> None:
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            target_id=target_id,
            actor_profile=actor,
            host=host,
            method=method,
            path_shape=path_shape,
            status=status,
            content_type=content_type,
            body_len=body_len,
            body_hash=body_hash,
            scope_status="in_scope",
            flow_file_ref=flow_file_ref,
            ts=ts,
        )
    )


def _write_gz_flow(path: Path, payload: dict) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps(payload))
    return str(path)


def test_prefixed_id_re_normalization_and_schema_reuse(store: HuntStore) -> None:
    cases = [
        ("/api/customers/cus_9f8a7b6c/invoices/inv_01", "/api/customers/{id}/invoices/{id}"),
        ("/clients/client_5a61469b", "/clients/{id}"),
        ("/quotes/quote_00/pdf", "/quotes/{id}/pdf"),
        ("/api/v1/user_profile", "/api/v1/user_profile"),
    ]
    for raw_path, expected in cases:
        assert PREFIXED_ID_RE.sub("{id}", raw_path) == expected
    assert PREFIXED_ID_RE.sub("{id}", "/api/v1/tok_abcde") == "/api/v1/tok_abcde"  # non-digit hex < 6 chars
    assert PREFIXED_ID_RE.sub("{id}", "/api/v1/tok_abcdef") == "/api/v1/{id}"

    tid = _seed_target(store, "tgt_schema_norm")
    _add_obs(store, tid, "f_s1", path_shape="/api/invoices/101", body_hash="h1")
    _add_obs(store, tid, "f_s2", path_shape="/api/invoices/102", body_hash="h2")
    _add_obs(store, tid, "f_s3", path_shape="/api/customers/cus_9f8a7b6c", body_hash="h3")
    openapi = learn_openapi_from_observations(store, tid, handle="disc")
    assert "/api/invoices/:num" in openapi["paths"]
    assert "/api/customers/:id" in openapi["paths"]
    assert "/api/invoices/101" not in openapi["paths"]
    assert "/api/customers/cus_9f8a7b6c" not in openapi["paths"]


def test_query_spa_catchall_hashes_unbounded_and_bounded(store: HuntStore) -> None:
    tid = _seed_target(store, "tgt_catchall")
    # 2 HTML paths before cutoff, 3rd after cutoff -> catch-all only when unbounded or after t3
    _add_obs(store, tid, "f1", path_shape="/", content_type="text/html; charset=utf-8", body_hash="spa_shell", ts="2026-06-01T10:00:00Z")
    _add_obs(store, tid, "f2", path_shape="/dashboard", content_type="text/html", body_hash="spa_shell", ts="2026-06-01T10:01:00Z")
    _add_obs(store, tid, "f3", path_shape="/settings", content_type="text/html", body_hash="spa_shell", ts="2026-06-01T10:05:00Z")

    # Non-HTML with 3 distinct paths should NOT be treated as SPA catch-all
    for idx, p in enumerate(("/api/a", "/api/b", "/api/c"), start=1):
        _add_obs(store, tid, f"j{idx}", path_shape=p, content_type="application/json", body_hash="same_json", ts="2026-06-01T10:00:00Z")

    # HTML with only 2 distinct paths should NOT be treated as SPA catch-all
    _add_obs(store, tid, "p1", path_shape="/about", content_type="text/html", body_hash="two_paths", ts="2026-06-01T10:00:00Z")
    _add_obs(store, tid, "p2", path_shape="/contact", content_type="text/html", body_hash="two_paths", ts="2026-06-01T10:00:00Z")

    # Empty body_hash should be ignored
    for idx, p in enumerate(("/e1", "/e2", "/e3"), start=1):
        _add_obs(store, tid, f"e{idx}", path_shape=p, content_type="text/html", body_hash="", ts="2026-06-01T10:00:00Z")

    assert query_spa_catchall_hashes(store, tid) == {"spa_shell"}
    assert query_spa_catchall_hashes(store, tid, until_iso="2026-06-01T10:02:00Z") == set()
    assert query_spa_catchall_hashes(store, tid, until_iso="2026-06-01T10:05:00Z") == {"spa_shell"}

    # Watchdog _underexplored_2xx_endpoints uses the bounded query
    before_eps = _underexplored_2xx_endpoints(store, tid, until_iso="2026-06-01T10:02:00Z", limit=20)
    assert any("/dashboard" in e for e in before_eps)
    after_eps = _underexplored_2xx_endpoints(store, tid, until_iso="2026-06-01T10:05:00Z", limit=20)
    assert not any("/dashboard" in e for e in after_eps)
    assert not any("/settings" in e for e in after_eps)
    assert any("GET / (" in e for e in after_eps)


def test_discover_2xx_get_endpoints_autorize_and_authz_matrix_modes(store: HuntStore, tmp_path: Path) -> None:
    tid = _seed_target(store, "tgt_disc_modes")

    # Seed SPA catch-all across 3 paths
    _add_obs(store, tid, "spa0", path_shape="/", content_type="text/html", body_hash="spa_h", ts="2026-06-01T12:00:01Z")
    _add_obs(store, tid, "spa1", path_shape="/app/home", content_type="text/html", body_hash="spa_h", ts="2026-06-01T12:00:02Z")
    _add_obs(store, tid, "spa2", path_shape="/app/profile", content_type="text/html", body_hash="spa_h", ts="2026-06-01T12:00:03Z")

    # Static assets should be skipped
    for i, ext in enumerate(STATIC_ASSET_EXTS):
        _add_obs(store, tid, f"st_{i}", path_shape=f"/assets/file{ext}", body_hash=f"sh_{i}", ts="2026-06-01T12:00:04Z")

    # Prefixed IDs should deduplicate to a single candidate (newest by ts DESC)
    flow_inv2 = _write_gz_flow(
        tmp_path / "inv2.json.gz",
        {"url": "https://app.example.com/api/invoices/inv_02?expand=1", "response_body": '{"id":"inv_02","ts":123}'},
    )
    _add_obs(store, tid, "inv1", path_shape="/api/invoices/inv_01", body_hash="h_inv1", ts="2026-06-01T12:00:05Z")
    _add_obs(
        store,
        tid,
        "inv2",
        path_shape="/api/invoices/inv_02",
        body_hash="h_inv2",
        body_len=24,
        flow_file_ref=flow_inv2,
        ts="2026-06-01T12:00:06Z",
    )

    # Non-GET and non-2xx should be excluded
    _add_obs(store, tid, "post1", method="POST", path_shape="/api/invoices", body_hash="h_post", ts="2026-06-01T12:00:07Z")
    _add_obs(store, tid, "err404", status=404, path_shape="/api/missing", body_hash="h_404", ts="2026-06-01T12:00:08Z")

    # Autorize mode: body_sig_fn=body_signature, max_limit=50, fallback_non_unauth=False
    autorize_eps = discover_2xx_get_endpoints(
        store,
        tid,
        owner_actor="user_a",
        limit=25,
        max_limit=50,
        path_filter=None,
        fallback_non_unauth=False,
        body_sig_fn=body_signature,
    )
    paths = [e["path_shape"] for e in autorize_eps]
    assert "/api/invoices/inv_02" in paths
    assert "/api/invoices/inv_01" not in paths
    assert "/" in paths  # root '/' is kept even when matching catchall_hashes
    assert "/app/home" not in paths
    assert "/app/profile" not in paths
    assert not any(p.startswith("/assets/") for p in paths)

    inv_ep = next(e for e in autorize_eps if e["owner_flow_id"] == "inv2")
    assert inv_ep["url"] == "https://app.example.com/api/invoices/inv_02?expand=1"
    assert inv_ep["dedup_path_shape"] == "/api/invoices/{id}"
    assert inv_ep["owner_sig"] == body_signature('{"id":"inv_02","ts":123}')
    assert inv_ep["owner_body_len"] == 24

    # path_filter restricts results
    filtered = discover_2xx_get_endpoints(
        store,
        tid,
        owner_actor="user_a",
        limit=25,
        max_limit=50,
        path_filter=r"^/api/invoices/",
        fallback_non_unauth=False,
        body_sig_fn=body_signature,
    )
    assert len(filtered) == 1
    assert filtered[0]["owner_flow_id"] == "inv2"

    # Authz-matrix mode: body_sig_fn=None, max_limit=25, fallback_non_unauth=True
    matrix_eps = discover_2xx_get_endpoints(
        store,
        tid,
        owner_actor="user_a",
        limit=15,
        max_limit=25,
        path_filter=None,
        fallback_non_unauth=True,
        body_sig_fn=None,
    )
    inv_m = next(e for e in matrix_eps if e["owner_flow_id"] == "inv2")
    assert inv_m["owner_sig"] == ""

    # Fallback to non-unauth when owner_actor has no observations
    no_fb = discover_2xx_get_endpoints(
        store,
        tid,
        owner_actor="missing_actor",
        limit=15,
        max_limit=50,
        path_filter=None,
        fallback_non_unauth=False,
        body_sig_fn=body_signature,
    )
    assert no_fb == []

    with_fb = discover_2xx_get_endpoints(
        store,
        tid,
        owner_actor="missing_actor",
        limit=15,
        max_limit=25,
        path_filter=None,
        fallback_non_unauth=True,
        body_sig_fn=None,
    )
    assert any(e["owner_flow_id"] == "inv2" for e in with_fb)


def test_discover_2xx_get_endpoints_clamps_max_limit(store: HuntStore) -> None:
    tid = _seed_target(store, "tgt_disc_limit")
    for i in range(60):
        _add_obs(store, tid, f"f_{i}", path_shape=f"/api/r/{i}", body_hash=f"bh_{i}", ts=f"2026-06-01T12:00:{i:02d}Z")

    assert len(discover_2xx_get_endpoints(store, tid, limit=100, max_limit=50)) == 50
    assert len(discover_2xx_get_endpoints(store, tid, limit=100, max_limit=25)) == 25
    assert len(discover_2xx_get_endpoints(store, tid, limit=0, max_limit=25)) == 1


def test_discovery_module_has_no_circular_imports_and_sweep_has_no_local_gzip() -> None:
    web_dir = Path(__file__).resolve().parents[2] / "src" / "hackbot" / "surfaces" / "web"

    disc_tree = ast.parse((web_dir / "discovery.py").read_text(encoding="utf-8"))
    for node in ast.walk(disc_tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.endswith(("sweep", "watchdog", "schema")), f"forbidden import: {node.module}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.endswith(("sweep", "watchdog", "schema")), f"forbidden import: {alias.name}"

    sweep_tree = ast.parse((web_dir / "sweep.py").read_text(encoding="utf-8"))
    for node in ast.walk(sweep_tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.walk(node):
                if isinstance(child, ast.Import):
                    assert all(a.name != "gzip" for a in child.names), f"local import gzip in {node.name}"
