"""Unit tests for strict in-place closure validation, brief proof metadata, and route-actor/GraphQL/JS coverage."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import CLOSURE_FACT_KINDS, Observation, normalize_fact_kind
from hackbot.core.store import HuntStore
from hackbot.core.util import (
    PATH_PLACEHOLDER_HEX,
    PATH_PLACEHOLDER_ID,
    PATH_PLACEHOLDER_NUM,
    PATH_PLACEHOLDER_UUID,
    PATH_PLACEHOLDERS,
    utc_now_iso,
)
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import coverage
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target


def _add_obs(
    store: HuntStore,
    tid: str,
    flow_id: str,
    *,
    host: str = "api.example.com",
    method: str = "POST",
    path_shape: str = "/api/partner/v1/export",
    status: int = 403,
    actor: str = "user_a",
    unreliable: int = 0,
    scope_status: str = "in_scope",
    content_type: str = "application/json",
    entities_json: str = "{}",
    flow_file_ref: str = "",
) -> str:
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile=actor,
            host=host,
            method=method,
            path_shape=path_shape,
            status=status,
            content_type=content_type,
            body_hash=f"h_{flow_id}",
            body_len=64,
            flow_file_ref=flow_file_ref,
            entities_json=entities_json,
            scope_status=scope_status,
            unreliable=unreliable,
        )
    )
    return flow_id


def test_closure_fact_kinds_and_alias_rejection() -> None:
    assert CLOSURE_FACT_KINDS == ("ruled_out", "gate", "patched")
    for kind in CLOSURE_FACT_KINDS:
        assert normalize_fact_kind(kind) == kind
    for alias in ("ruled-out", "RULED-OUT", "ruled--out", "ruled__out"):
        with pytest.raises(ValueError, match="ruled_out"):
            normalize_fact_kind(alias)


@pytest.mark.parametrize("kind", ["ruled_out", "gate", "patched"])
def test_op_fact_rejects_invalid_closure_flows_on_web_and_mobile(
    store: HuntStore, tmp_cfg: HackbotConfig, kind: str
) -> None:
    prog_id, tid = seed_web_target(store)
    tok = seed_run(store, run_id=f"run_{kind}", target_id=tid)

    # Second target for cross-target flow rejection
    other_tid = "tgt_other"
    store.upsert_target(make_target(other_tid, prog_id, surface_type="web", status="scouting"))
    other_flow = _add_obs(store, other_tid, f"flow_other_{kind}", status=403)

    # Invalid observation flavors on the active target
    unreliable_flow = _add_obs(store, tid, f"flow_unrel_{kind}", status=403, unreliable=1)
    oos_flow = _add_obs(store, tid, f"flow_oos_{kind}", status=403, scope_status="out_of_scope")
    options_flow = _add_obs(store, tid, f"flow_opt_{kind}", method="OPTIONS", status=204)
    head_flow = _add_obs(store, tid, f"flow_head_{kind}", method="HEAD", status=403)
    status0_flow = _add_obs(store, tid, f"flow_0_{kind}", status=0)
    status422_flow = _add_obs(store, tid, f"flow_422_{kind}", status=422)
    status429_flow = _add_obs(store, tid, f"flow_429_{kind}", status=429)
    status500_flow = _add_obs(store, tid, f"flow_500_{kind}", status=500)
    status503_flow = _add_obs(store, tid, f"flow_503_{kind}", status=503)
    valid_flow = _add_obs(store, tid, f"flow_ok_{kind}", method="POST", path_shape="/api/partner/v1/export", status=403)

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"}, notifier=lambda *a: None)

    # Missing flow rejected
    res_missing = gw.handle_rpc({"token": tok, "op": "fact", "action": "add", "fact_kind": kind, "summary": "missing flow"})
    assert res_missing["ok"] is False and "--flow" in res_missing["error"]

    # Hyphenated alias rejected before flow checks
    res_alias = gw.handle_rpc(
        {"token": tok, "op": "fact", "action": "add", "fact_kind": "ruled-out", "summary": "alias bypass", "proof_flow_id": valid_flow}
    )
    assert res_alias["ok"] is False and "ruled_out" in res_alias["error"]

    # All invalid flow types rejected
    for bad_flow in (
        other_flow,
        unreliable_flow,
        oos_flow,
        options_flow,
        head_flow,
        status0_flow,
        status422_flow,
        status429_flow,
        status500_flow,
        status503_flow,
    ):
        res_bad = gw.handle_rpc(
            {"token": tok, "op": "fact", "action": "add", "fact_kind": kind, "summary": f"bad {bad_flow}", "proof_flow_id": bad_flow}
        )
        assert res_bad["ok"] is False, f"{kind} should reject {bad_flow}: {res_bad}"

    # Valid same-target reliable 403 flow succeeds
    res_ok = gw.handle_rpc(
        {"token": tok, "op": "fact", "action": "add", "fact_kind": kind, "summary": f"proved {kind}", "proof_flow_id": valid_flow}
    )
    assert res_ok["ok"] is True, res_ok

    # Mobile target also requires proof_flow_id for closure kinds
    mob_tid = "tgt_mobile"
    store.upsert_target(make_target(mob_tid, prog_id, surface_type="mobile", status="scouting"))
    mob_tok = seed_run(store, run_id=f"run_mob_{kind}", target_id=mob_tid)
    res_mob = gw.handle_rpc({"token": mob_tok, "op": "fact", "action": "add", "fact_kind": kind, "summary": "mobile closure"})
    assert res_mob["ok"] is False and "--flow" in res_mob["error"]


def test_brief_compilers_display_closure_proof_flow_metadata(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _prog_id, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_brief", target_id=tid)
    fid = _add_obs(
        store,
        tid,
        "flow_proof_403",
        method="POST",
        path_shape="/api/partner/v1/export",
        status=403,
        actor="user_b",
    )
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"}, notifier=lambda *a: None)
    assert gw.handle_rpc(
        {"token": tok, "op": "fact", "action": "add", "fact_kind": "ruled_out", "summary": "export enforces org check", "proof_flow_id": fid}
    )["ok"] is True
    assert gw.handle_rpc(
        {"token": tok, "op": "fact", "action": "add", "fact_kind": "gate", "summary": "admin role required", "proof_flow_id": fid}
    )["ok"] is True
    assert gw.handle_rpc(
        {"token": tok, "op": "fact", "action": "add", "fact_kind": "architecture", "summary": "REST JSON backend"}
    )["ok"] is True

    expected_tag = "[flow_proof_403 403 POST /api/partner/v1/export user_b]"

    target_brief = store.compile_target_brief(tid)
    assert len(target_brief) <= 50
    assert any(line.startswith(f"RULED_OUT: {expected_tag} export enforces org check") for line in target_brief), target_brief
    assert any(line.startswith(f"GATE: {expected_tag} admin role required") for line in target_brief), target_brief
    assert any(line == "ARCHITECTURE: REST JSON backend" for line in target_brief), target_brief

    compact = store.compact_brief(tid)
    compact_lines = compact.splitlines()
    assert len(compact_lines) <= 22
    assert f"RULED_OUT: {expected_tag} export enforces org check" in compact
    assert f"GATE: {expected_tag} admin role required" in compact
    assert "ARCHITECTURE: REST JSON backend" in compact


def test_route_group_separates_deep_sub_apis_and_stops_at_canonical_placeholders() -> None:
    from hackbot.core.util import (
        PATH_PLACEHOLDER_HEX,
        PATH_PLACEHOLDER_ID,
        PATH_PLACEHOLDER_NUM,
        PATH_PLACEHOLDER_SLUG,
        PATH_PLACEHOLDER_TOKEN,
        PATH_PLACEHOLDER_ULID,
        PATH_PLACEHOLDER_UUID,
        PATH_PLACEHOLDERS,
    )

    assert PATH_PLACEHOLDERS == (
        PATH_PLACEHOLDER_NUM,
        PATH_PLACEHOLDER_UUID,
        PATH_PLACEHOLDER_ULID,
        PATH_PLACEHOLDER_HEX,
        PATH_PLACEHOLDER_ID,
        PATH_PLACEHOLDER_TOKEN,
        PATH_PLACEHOLDER_SLUG,
    )
    assert coverage._route_group("/api/partner/v1/export") == "/api/partner/v1/export"
    assert coverage._route_group("/api/partner/v1/billing") == "/api/partner/v1/billing"
    assert coverage._route_group("/api/partner/v1/export") != coverage._route_group("/api/partner/v1/billing")
    assert coverage._route_group("/api/partner/v1/orders/12345/items") == "/api/partner/v1/orders"
    assert coverage._route_group("/api/partner/v1/orders/:num/items") == "/api/partner/v1/orders"
    assert coverage._route_group("/api/v1/items/550e8400-e29b-41d4-a716-446655440000/meta") == "/api/v1/items"
    assert coverage._route_group("/api/v1/items/:uuid/meta") == "/api/v1/items"
    assert coverage._route_group("/api/v1/blobs/0123456789abcdef0123456789abcdef/raw") == "/api/v1/blobs"
    assert coverage._route_group("/api/v1/blobs/:hex/raw") == "/api/v1/blobs"
    assert coverage._route_group("/api/v1/users/usr_deadbeef1234/profile") == "/api/v1/users"
    assert coverage._route_group("/api/v1/users/:id/profile") == "/api/v1/users"
    assert coverage._route_group("/projects/acme-corp-9a8b7c/settings") == "/projects"
    assert coverage._route_group("/orgs/01ARZ3NDEKTSV4RRFFQ69G5FAV/settings") == "/orgs"


def test_inventory_web_surface_filters_failed_probes_tracks_route_actors_and_surfaces_graphql_and_js(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    prog_id = "prg_cov_strict"
    tid = "tgt_cov_strict"
    handle = "cov-strict"
    store.upsert_program(
        make_program(prog_id, platform="bugcrowd", handle=handle, scope_obj={"include": ["api.example.com"], "exclude": []})
    )
    shared = tmp_cfg.work_dir / tid / "shared"
    (shared / "js").mkdir(parents=True, exist_ok=True)
    (shared / "js" / "app.js").write_text("console.log('app');", encoding="utf-8")
    (shared / "js" / "admin.js").write_text("console.log('admin');", encoding="utf-8")
    store.upsert_target(make_target(tid, prog_id, surface_type="web", status="scouting", shared_folder=str(shared)))

    store.merge_twin_sidecar(
        prog_id,
        "routes",
        [
            "/api/partner/v1/export",
            "/api/partner/v1/billing",
            "/api/partner/v1/failed",
        ],
    )
    store.merge_twin_sidecar(prog_id, "graphql_ops", ["query GetMe", "mutation DeleteOrg"])
    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={})
    store.save_session(tid, "user_b", cookies={"s": "b"}, headers={})

    # Failed / preflight / unreliable probes on /api/partner/v1/failed must NOT count as probed
    _add_obs(store, tid, "f_401", path_shape="/api/partner/v1/failed", status=401, actor="user_a")
    _add_obs(store, tid, "f_404", path_shape="/api/partner/v1/failed", status=404, actor="user_a")
    _add_obs(store, tid, "f_429", path_shape="/api/partner/v1/failed", status=429, actor="user_a")
    _add_obs(store, tid, "f_500", path_shape="/api/partner/v1/failed", status=500, actor="user_a")
    _add_obs(store, tid, "f_opt", method="OPTIONS", path_shape="/api/partner/v1/failed", status=200, actor="user_a")
    _add_obs(store, tid, "f_head", method="HEAD", path_shape="/api/partner/v1/failed", status=200, actor="user_a")
    _add_obs(store, tid, "f_unrel", path_shape="/api/partner/v1/failed", status=200, actor="user_a", unreliable=1)

    # Reliable probes: user_a probes /api/partner/v1/export (200); user_b probes /api/partner/v1/billing (403)
    # Neither actor has probed the other's route, even though both actors appear globally!
    _add_obs(store, tid, "f_export_a", method="POST", path_shape="/api/partner/v1/export", status=200, actor="user_a")
    _add_obs(store, tid, "f_billing_b", method="GET", path_shape="/api/partner/v1/billing", status=403, actor="user_b")

    # Observe GraphQL op `query GetMe` via gzipped flow file; leave `mutation DeleteOrg` untouched
    gql_flow_file = tmp_path / "gql_flow.json.gz"
    with gzip.open(gql_flow_file, "wt", encoding="utf-8") as fh:
        json.dump({"request_body": json.dumps({"operationName": "GetMe", "query": "query GetMe { me { id } }"})}, fh)
    _add_obs(
        store,
        tid,
        "f_gql_getme",
        method="POST",
        path_shape="/graphql",
        status=200,
        actor="user_a",
        flow_file_ref=str(gql_flow_file),
    )

    # Inspect app.js via non-recon 200 observation; leave admin.js untouched
    _add_obs(store, tid, "f_js_app", method="GET", path_shape="/static/app.js", status=200, actor="user_a", content_type="application/javascript")

    inv = coverage.inventory_web_surface(store, tid)

    # Failed / preflight / unreliable route remains untouched
    assert "/api/partner/v1/failed" not in inv["probed_route_groups"]
    assert "/api/partner/v1/failed" in inv["untouched_route_groups"]
    assert "route:/api/partner/v1/failed" in inv["unread"]

    # Deep sub-APIs kept distinct and per-route actor gaps reported
    assert "/api/partner/v1/export" in inv["probed_route_groups"]
    assert "/api/partner/v1/billing" in inv["probed_route_groups"]
    assert "route_actor:/api/partner/v1/export@user_b" in inv["unread"]
    assert "route_actor:/api/partner/v1/billing@user_a" in inv["unread"]

    # GraphQL & JS coverage in unread
    assert "query GetMe" in inv["observed_graphql_ops"]
    assert "graphql:query GetMe" not in inv["unread"]
    assert "graphql:mutation DeleteOrg" in inv["unread"]
    assert "app.js" in inv["inspected_js_bundles"]
    assert "js:app.js" not in inv["unread"]
    assert "js:admin.js" in inv["unread"]

    # Stop #1 advisory text does not instruct hunters to log gates via unproved `unknown` facts
    res = coverage.evaluate_web_coverage(tmp_cfg, store, tid, role="web_deep")
    assert res["block"] is True and res["advisory"] is True
    assert "hb fact add unknown" not in res["reason"]
    assert "hb fact add gate" in res["reason"]
    assert "--flow" in res["reason"]
