"""Tests for consolidated ops.py diff/no-op helpers, `hb obs diff`, and sweep/workflow/race fixes."""

from __future__ import annotations

import asyncio
import gzip
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest

from hackbot import cli
from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Observation
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web import race as web_race
from hackbot.surfaces.web import sweep as web_sweep
from hackbot.surfaces.web import workflow as web_workflow
from tests.seed import seed_run, seed_web_target


def _insert_flow(
    store: HuntStore,
    cfg: HackbotConfig,
    tid: str,
    flow_id: str,
    *,
    method: str = "GET",
    url: str = "https://api.example.com/v1/items",
    status: int = 200,
    content_type: str = "application/json",
    response_headers: dict[str, str] | None = None,
    response_body: str = "{}",
    request_body: str | None = None,
    actor: str = "user_a",
) -> None:
    cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    fpath = cfg.flows_dir / f"{flow_id}.json.gz"
    hdrs = dict(response_headers or {"Content-Type": content_type})
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": url,
                "method": method,
                "actor": actor,
                "status": status,
                "request_headers": {},
                "request_body": request_body,
                "response_headers": hdrs,
                "response_body": response_body,
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile=actor,
            host="api.example.com",
            method=method,
            path_shape=urlparse(url).path or "/",
            status=status,
            content_type=content_type,
            body_hash=f"h_{flow_id}",
            body_len=len(response_body.encode("utf-8")),
            flow_file_ref=str(fpath),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )


def test_single_canonical_volatile_regex_and_noop_detector() -> None:
    src_web = Path(__file__).resolve().parents[2] / "src" / "hackbot" / "surfaces" / "web"
    sweep_src = (src_web / "sweep.py").read_text(encoding="utf-8")
    race_src = (src_web / "race.py").read_text(encoding="utf-8")
    ops_src = (src_web / "ops.py").read_text(encoding="utf-8")

    assert "VOLATILE_KEY_RE" in ops_src
    assert "def is_silent_noop(" in ops_src
    assert "_VOLATILE_KEY_RE" not in sweep_src
    assert "def is_silent_noop(" not in sweep_src
    assert "_is_negative_noop_2xx" not in race_src
    assert "_NOOP_FALSE_KEYS" not in race_src

    assert web_ops.is_silent_noop("POST", 200, "{}") is True
    assert web_ops.is_silent_noop("PATCH", 200, '{"updated": 0}') is True
    assert web_ops.is_silent_noop("POST", 200, '{"replacement_available": false}') is True
    assert web_ops.is_silent_noop("POST", 200, '{"data": {"updateUser": null}}') is True
    assert web_ops.is_silent_noop("POST", 200, '{"ok": true, "id": 42}') is False
    assert web_ops.is_silent_noop("GET", 200, "{}") is False


def test_extract_semantic_units_inspects_arrays_beyond_index_0_and_keeps_monotonic_baseline() -> None:
    body1 = json.dumps(
        {
            "items": [
                {"id": 1, "role": "viewer"},
                {"id": 2, "role": "viewer"},
            ]
        }
    )
    body2 = json.dumps(
        {
            "items": [
                {"id": 1, "role": "viewer"},
                {"id": 2, "role": "admin", "secret_flag": "enabled"},
            ]
        }
    )
    u1, l1 = web_ops.extract_semantic_units(body1, "application/json")
    u2, l2 = web_ops.extract_semantic_units(body2, "application/json")

    base_u = {t for t, _ in u1}
    base_l = {t for t, _ in l1}
    delta = web_ops.compute_response_delta(base_u, base_l, u2, l2, mutate_baseline=True)
    assert delta is not None
    joined = " ".join(delta["new_lines"])
    assert "admin" in joined or "secret_flag" in joined

    # Monotonic: repeating body2 yields None
    delta_repeat = web_ops.compute_response_delta(base_u, base_l, u2, l2, mutate_baseline=True)
    assert delta_repeat is None

    # Top-level list beyond node[0]
    top_list = json.dumps([{"name": "a"}, {"name": "b", "role": "superadmin"}])
    ut, _ = web_ops.extract_semantic_units(top_list, "application/json")
    assert any("superadmin" in d for _, d in ut)


def test_obs_diff_gateway_and_cli_json_arrays_html_and_headers(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pid, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_diff", target_id=tid, role="web_deep")

    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_a1",
        response_headers={"Content-Type": "application/json", "X-Role": "user", "cf-ray": "aaa"},
        response_body=json.dumps(
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "request_id": "req_1",
                "users": [
                    {"id": 1, "role": "member"},
                    {"id": 2, "role": "member", "legacy": True},
                ],
            }
        ),
    )
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_b1",
        response_headers={"Content-Type": "application/json", "X-Role": "admin", "cf-ray": "bbb"},
        response_body=json.dumps(
            {
                "timestamp": "2026-01-01T00:00:05Z",
                "request_id": "req_2",
                "users": [
                    {"id": 1, "role": "member"},
                    {"id": 2, "role": "admin", "escalated": True},
                ],
            }
        ),
    )

    gw = GatewayHandler(store, config=tmp_cfg)
    res = gw.handle_rpc({"token": tok, "op": "obs", "action": "diff", "flow_a": "flow_a1", "flow_b": "flow_b1"})
    assert res["ok"] is True
    assert res["changed"] is True
    assert "users[1].escalated" in res["added_keys"]
    assert "users[1].legacy" in res["removed_keys"]
    assert res["changed_values"]["users[1].role"] == {"before": "member", "after": "admin"}
    # Volatile keys masked -> never show up as diffs
    assert "timestamp" not in res["changed_values"]
    assert "request_id" not in res["changed_values"]
    # Meaningful header diff captured, CDN noise stripped
    assert res["header_diffs"]["x-role"] == {"before": "user", "after": "admin"}
    assert "cf-ray" not in res["header_diffs"]

    # HTML diff
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_ha",
        content_type="text/html",
        response_headers={"Content-Type": "text/html"},
        response_body='<html><body><p>Welcome standard member</p><a href="/profile">Profile</a></body></html>',
    )
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_hb",
        content_type="text/html",
        response_headers={"Content-Type": "text/html"},
        response_body='<html><body><p>Welcome standard member</p><p>Admin billing console</p><a href="/admin/billing">Billing</a></body></html>',
    )
    hres = gw.handle_rpc({"token": tok, "op": "obs", "action": "diff", "flow_a": "flow_ha", "flow_b": "flow_hb"})
    assert hres["ok"] is True
    assert any("Admin billing console" in ln for ln in hres["html_diff"]["added_lines"])
    assert "/admin/billing" in hres["html_diff"]["added_links"]
    assert "/profile" in hres["html_diff"]["removed_links"]

    # CLI wiring (`hb obs diff flow_a1 flow_b1`)
    called: list[dict[str, Any]] = []

    class FakeClient:
        def call(self, op: str, **kwargs: Any) -> dict[str, Any]:
            called.append({"op": op, **kwargs})
            return {"ok": True}

    parser = cli.build_parser()
    args = parser.parse_args(["obs", "diff", "flow_a1", "flow_b1"])
    cli.dispatch(args, FakeClient())
    assert called == [{"op": "obs", "action": "diff", "flow_a": "flow_a1", "flow_b": "flow_b1", "raw_headers": False}]


def test_op_sweep_forwards_req_body_to_authz_matrix_and_error_precedence(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pid, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_sw_body", target_id=tid, role="web_deep")
    gw = GatewayHandler(store, config=tmp_cfg)

    seen_bodies: list[tuple[str, Any]] = []

    def fake_exec_http(_run: Any, _tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        seen_bodies.append((actor, body))
        return {"ok": True, "status": 200, "body": '{"ok":true}', "flow_id": f"flow_{len(seen_bodies)}"}

    monkeypatch.setattr(gw, "_execute_scoped_http", fake_exec_http)

    payload_body = '{"note":"hello"}'
    res_am = gw.handle_rpc(
        {
            "token": tok,
            "op": "sweep",
            "mode": "authz-matrix",
            "url": "https://api.example.com/v1/notes",
            "method": "POST",
            "body": payload_body,
            "actors": ["unauth", "user_a"],
        }
    )
    assert res_am["ok"] is True
    assert all(b == payload_body for _, b in seen_bodies)

    seen_bodies.clear()
    res_ep = gw.handle_rpc(
        {
            "token": tok,
            "op": "sweep",
            "mode": "error-precedence",
            "url": "https://api.example.com/v1/notes/123",
            "method": "PUT",
            "body": payload_body,
            "actors": ["user_a"],
        }
    )
    assert res_ep["ok"] is True
    # unauth and bogus_id probes must receive payload_body (bad_schema sends malformed JSON)
    assert sum(1 for _, b in seen_bodies if b == payload_body) == 2


def test_graft_ids_preserves_int_excludes_bool_and_handles_top_level_list() -> None:
    owner_objs = [
        {"field_name": "account_id", "value": "999"},
        {"field_name": "active", "value": "1"},
        {"field_name": "slug", "value": "owner-slug"},
    ]
    body_list = [
        {"account_id": 100, "active": False, "slug": "probe-slug"},
        {"nested": {"account_id": 200}},
    ]
    grafted, fields = web_sweep.graft_ids_into_body(body_list, owner_objs)
    assert isinstance(grafted, list)
    assert grafted[0]["account_id"] == 999 and type(grafted[0]["account_id"]) is int
    assert grafted[1]["nested"]["account_id"] == 999 and type(grafted[1]["nested"]["account_id"]) is int
    # bool must NOT be coerced as int
    assert grafted[0]["active"] == "1" and type(grafted[0]["active"]) is str
    assert grafted[0]["slug"] == "owner-slug"
    assert len(fields) == 4


def test_fk_graft_silent_noop_and_optional_readback_diffing(store: HuntStore) -> None:
    _pid, tid = seed_web_target(store)
    store.insert_actor_object(
        ActorObject(
            obj_id="obj_fk_1",
            target_id=tid,
            actor="user_a",
            entity_type="project",
            field_name="project_id",
            value="42",
            created_at=utc_now_iso(),
        )
    )
    sweeper = web_sweep.ParameterSweeper(store)

    def noop_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        return {"ok": True, "status": 200, "body": "{}", "flow_id": "flow_noop"}

    res_noop = sweeper.fk_graft(tid, "https://api.example.com/v1/projects", "PATCH", {"project_id": 7, "name": "x"}, noop_caller)
    assert res_noop["silent_noop"] is True
    assert res_noop["cross_tenant_write"] is False

    # With optional readback_url: unchanged readback -> cross_tenant_write False; changed -> True with readback_diff
    rb_state = {"name": "original"}

    def rb_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        if method == "GET":
            return {"ok": True, "status": 200, "body": json.dumps({**rb_state, "updated_at": "2026-01-01T00:00:00Z"}), "flow_id": "flow_rb"}
        if body and body.get("name") == "mutated":
            rb_state["name"] = "mutated"
        return {"ok": True, "status": 200, "body": '{"status":"saved"}', "flow_id": "flow_wr"}

    res_unchanged = sweeper.fk_graft(
        tid,
        "https://api.example.com/v1/projects",
        "PATCH",
        {"project_id": 7, "name": "ignored"},
        rb_caller,
        readback_url="https://api.example.com/v1/projects/42",
    )
    assert res_unchanged["silent_noop"] is False
    assert res_unchanged["readback_changed"] is False
    assert res_unchanged["cross_tenant_write"] is False

    res_changed = sweeper.fk_graft(
        tid,
        "https://api.example.com/v1/projects",
        "PATCH",
        {"project_id": 7, "name": "mutated"},
        rb_caller,
        readback_url="https://api.example.com/v1/projects/42",
    )
    assert res_changed["readback_changed"] is True
    assert res_changed["cross_tenant_write"] is True
    assert res_changed["readback_diff"]["changed_values"]["name"] == {"before": "original", "after": "mutated"}


def test_auto_surface_deduplicates_suspicious_and_results(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _pid, tid = seed_web_target(store)
    store.insert_actor_object(
        ActorObject(
            obj_id="obj_as_1",
            target_id=tid,
            actor="user_a",
            entity_type="item",
            field_name="item_id",
            value="1001",
            created_at=utc_now_iso(),
        )
    )
    _insert_flow(store, tmp_cfg, tid, "flow_g1", method="GET", url="https://api.example.com/v1/secret", response_body='{"secret":"s1"}')
    _insert_flow(store, tmp_cfg, tid, "flow_g2", method="GET", url="https://api.example.com/v1/private", response_body='{"priv":"p1"}')
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_p1",
        method="POST",
        url="https://api.example.com/v1/update",
        request_body='{"item_id": 2002}',
        response_body='{"ok":true,"id":1}',
    )
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_p2",
        method="PATCH",
        url="https://api.example.com/v1/noop",
        request_body='{"item_id": 2002}',
        response_body='{"ok":true,"id":2}',
    )

    sweeper = web_sweep.ParameterSweeper(store)

    def caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        if method == "GET":
            if url.endswith("/secret"):
                return {"ok": True, "status": 200, "body": '{"secret":"s1"}', "flow_id": f"f_{actor}"}
            return {
                "ok": True,
                "status": 200 if actor == "user_a" else 403,
                "body": '{"priv":"p1"}' if actor == "user_a" else '{"err":"denied"}',
                "flow_id": f"f_{actor}",
            }
        if url.endswith("/update"):
            return {"ok": True, "status": 200, "body": '{"updated":1}', "flow_id": "f_upd"}
        return {"ok": True, "status": 200, "body": "{}", "flow_id": "f_noop"}

    am = sweeper.authz_matrix_auto_surface(tid, caller, owner_actor="user_a", actors=("unauth", "user_a", "user_b"))
    assert am["endpoints_checked"] == 2
    assert am["suspicious_count"] == 1
    assert len(am["suspicious"]) == 1
    assert len(am["results"]) == 1
    assert {r["url"] for r in am["suspicious"]}.isdisjoint({r["url"] for r in am["results"]})

    fk = sweeper.fk_graft_auto_surface(tid, caller, from_actor="user_a", as_actor="user_b")
    assert fk["endpoints_checked"] == 2
    assert fk["suspicious_count"] == 1
    assert len(fk["suspicious"]) == 1
    assert len(fk["results"]) == 1
    assert {r["url"] for r in fk["suspicious"]}.isdisjoint({r["url"] for r in fk["results"]})


def test_mine_parameters_form_attaches_content_type_directly() -> None:
    seen_headers: list[dict[str, str] | None] = []

    def caller(actor: str, method: str, url: str, body: Any, extra_headers: dict[str, str] | None = None) -> dict[str, Any]:
        seen_headers.append(extra_headers)
        if isinstance(body, str) and "secret_param=" in body:
            return {"ok": True, "status": 200, "body": '{"hit":"secret_param"}', "flow_id": "f_hit"}
        return {"ok": True, "status": 200, "body": '{"hit":null}', "flow_id": "f_base"}

    res = web_sweep.mine_parameters(
        "https://api.example.com/form",
        caller,
        method="POST",
        location="form",
        param_names=["a", "b", "secret_param"],
        chunk_size=2,
    )
    assert res["ok"] is True
    assert [d["param"] for d in res["discovered"]] == ["secret_param"]
    assert seen_headers and all(h == {"Content-Type": "application/x-www-form-urlencoded"} for h in seen_headers)


def test_workflow_masked_readback_404_fail_closed_and_intermediate_step_replay(store: HuntStore) -> None:
    _pid, tid = seed_web_target(store)

    # 1. Volatile-only JSON readback difference must NOT count as genuine transition
    ok_vol, _, _ = web_workflow._is_genuine_transition(
        {"ok": True, "status": 200, "body": '{"status":"ok"}', "flow_id": "f1"},
        "POST",
        readback_before='{"status":"draft","updated_at":"2026-01-01T00:00:00Z","request_id":"r1"}',
        readback_after='{"status":"draft","updated_at":"2026-01-01T00:00:09Z","request_id":"r2"}',
        readback_after_status=200,
    )
    assert ok_vol is False

    # 2. Unexpected 404 read-back fails closed for POST, succeeds for DELETE
    ok_post_404, _, _ = web_workflow._is_genuine_transition(
        {"ok": True, "status": 200, "body": '{"status":"ok"}', "flow_id": "f2"},
        "POST",
        readback_before='{"status":"draft"}',
        readback_after=None,
        readback_after_status=404,
    )
    assert ok_post_404 is False

    ok_del_404, _, _ = web_workflow._is_genuine_transition(
        {"ok": True, "status": 200, "body": '{"deleted":1}', "flow_id": "f3"},
        "DELETE",
        readback_before='{"status":"draft"}',
        readback_after=None,
        readback_after_status=404,
    )
    assert ok_del_404 is True

    # 3. Intermediate step replay on replay_after_revoke & mid_flow_actor_swap:
    # Step 3 checks `paid == True` (so step_skip fails with 400), but omits actor check!
    # Replaying Step 2 as owner_actor via _run_prefix catches both replay_after_revoke & mid_flow_actor_swap
    # and attaches `readback_diff` to the mutation entry.
    orders: dict[str, dict[str, Any]] = {}
    seq = [0]

    def wf_caller(
        actor: str, method: str, url: str, body: Any, extra_headers: dict[str, str] | None = None
    ) -> dict[str, Any]:
        if method == "POST" and url.endswith("/orders"):
            seq[0] += 1
            oid = f"ord_{seq[0]:04d}"
            orders[oid] = {"id": oid, "paid": False, "status": "draft"}
            return {"ok": True, "status": 201, "body": json.dumps(orders[oid]), "flow_id": f"f_c_{oid}"}
        if method == "GET":
            oid = url.rsplit("/", 1)[-1]
            return {"ok": True, "status": 200, "body": json.dumps(orders[oid]), "flow_id": f"f_g_{oid}"}
        if url.endswith("/pay"):
            oid = url.split("/")[-2]
            if actor != "user_a" or orders[oid]["paid"]:
                return {"ok": True, "status": 403, "body": '{"err":"forbidden"}', "flow_id": f"f_p_{oid}"}
            orders[oid]["paid"] = True
            return {"ok": True, "status": 200, "body": json.dumps(orders[oid]), "flow_id": f"f_p_{oid}"}
        if url.endswith("/finalize"):
            oid = url.split("/")[-2]
            if not orders[oid]["paid"]:
                return {"ok": True, "status": 400, "body": '{"err":"must_pay_first"}', "flow_id": f"f_fin_{oid}"}
            # Missing actor check!
            orders[oid]["status"] = "finalized"
            return {"ok": True, "status": 200, "body": json.dumps(orders[oid]), "flow_id": f"f_fin_{oid}"}
        return {"ok": True, "status": 404, "body": "{}", "flow_id": "f_404"}

    wf_id = store.upsert_workflow_graph(
        target_id=tid,
        name="POST /orders -> POST /orders/{id}/pay -> POST /orders/{id}/finalize",
        actors=["user_a"],
        nodes=[
            {
                "node_id": "wfn_1",
                "step_index": 0,
                "flow_id": "f1",
                "actor_profile": "user_a",
                "method": "POST",
                "path_shape": "/orders",
                "url": "https://api.example.com/orders",
                "request_template": {"url": "https://api.example.com/orders"},
                "readback_hint": {},
            },
            {
                "node_id": "wfn_2",
                "step_index": 1,
                "flow_id": "f2",
                "actor_profile": "user_a",
                "method": "POST",
                "path_shape": "/orders/{id}/pay",
                "url": "https://api.example.com/orders/ord_seed/pay",
                "request_template": {"url": "https://api.example.com/orders/ord_seed/pay"},
                "readback_hint": {},
            },
            {
                "node_id": "wfn_3",
                "step_index": 2,
                "flow_id": "f3",
                "actor_profile": "user_a",
                "method": "POST",
                "path_shape": "/orders/{id}/finalize",
                "url": "https://api.example.com/orders/ord_seed/finalize",
                "request_template": {"url": "https://api.example.com/orders/ord_seed/finalize"},
                "readback_hint": {},
            },
        ],
        edges=[
            {
                "edge_id": "wfe_1",
                "src_node_id": "wfn_1",
                "dst_node_id": "wfn_2",
                "edge_kind": "dataflow_id",
                "artifact_class": "dataflow_id",
                "src_locator": "$.id",
                "dst_locator": "url_path:1",
            },
            {
                "edge_id": "wfe_2",
                "src_node_id": "wfn_1",
                "dst_node_id": "wfn_3",
                "edge_kind": "dataflow_id",
                "artifact_class": "dataflow_id",
                "src_locator": "$.id",
                "dst_locator": "url_path:1",
            },
        ],
        status="detected",
    )
    breaker = web_workflow.WorkflowBreaker(store)
    res = breaker.sweep_workflow(tid, wf_id, wf_caller)
    assert res["ok"] is True
    assert "WORKFLOW_BROKEN:step_skip" not in res["signals"]
    assert "WORKFLOW_BROKEN:replay_after_revoke" in res["signals"]
    assert "WORKFLOW_BROKEN:mid_flow_actor_swap" in res["signals"]
    rev_mut = next(m for m in res["mutations"] if m["mutation"] == "replay_after_revoke")
    assert rev_mut["readback_diff"]["changed_values"]["status"] == {"before": "draft", "after": "finalized"}


def test_race_cooldown_after_session_validation_and_json_body_serialization(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pid, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_rc_fix", target_id=tid, role="web_deep")

    # 1. Expired/missing session must NOT poison cooldown
    async def ok_transport(method: str, url: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"redeemed":true}'}

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        async_http_transport=ok_transport,
        dns_resolver=lambda host, port=443, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    # Expired user_b session -> fails assemble_session_headers
    store.save_session(tid, "user_b", cookies={"s": "old"}, headers={}, status="expired")
    bad_res = gw.handle_rpc(
        {"token": tok, "op": "race", "url": "https://api.example.com/v1/redeem", "method": "POST", "actor": "user_b", "count": 2}
    )
    assert bad_res["ok"] is False
    assert "api.example.com" not in gw._race_cooldown

    # Now save user_b session -> immediate retry succeeds (no false race_cooldown)
    store.save_session(tid, "user_b", cookies={"s": "ok"}, headers={}, status="valid")
    ok_res = gw.handle_rpc(
        {"token": tok, "op": "race", "url": "https://api.example.com/v1/redeem", "method": "POST", "actor": "user_b", "count": 2}
    )
    assert ok_res["ok"] is True
    assert "api.example.com" in gw._race_cooldown

    # 2. _shared_session_burst serializes dict body with json.dumps (not str(dict)) and sets Content-Type
    captured: list[tuple[dict[str, str], bytes | None]] = []

    class FakeResp:
        status_code = 200
        headers = {"content-type": "application/json"}
        text = '{"ok":true}'

    class FakeCurlSession:
        def __init__(self, *a: Any, **kw: Any) -> None:
            pass

        async def __aenter__(self) -> "FakeCurlSession":
            return self

        async def __aexit__(self, *a: Any) -> None:
            return None

        async def request(
            self,
            method: str,
            url: str,
            *,
            headers: dict[str, str],
            data: bytes | None = None,
            **kw: Any,
        ) -> FakeResp:
            captured.append((dict(headers), data))
            return FakeResp()

    from hackbot.gateway import server as _srv

    async def fake_resolve(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(_srv, "CurlAsyncSession", FakeCurlSession)
    monkeypatch.setattr(_srv, "resolve_for_pin", fake_resolve)

    starts: list[float] = []
    out = asyncio.run(
        web_race._shared_session_burst(
            gw,
            "POST",
            "https://api.example.com/v1/redeem",
            {},
            {"coupon": "SAVE50", "qty": 1},
            2,
            starts,
        )
    )
    assert len(out) == 2
    assert len(captured) == 2
    for hdrs, data in captured:
        assert hdrs.get("Content-Type") == "application/json"
        assert data is not None
        assert json.loads(data.decode("utf-8")) == {"coupon": "SAVE50", "qty": 1}
