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

    # HTTP 200/201/202 covered; 204 No Content is NEVER a silent no-op
    assert web_ops.is_silent_noop("POST", 201, "{}") is True
    assert web_ops.is_silent_noop("PATCH", 202, '{"affected": 0}') is True
    assert web_ops.is_silent_noop("DELETE", 204, "") is False

    # Empty/negative literals ('', '{}', '[]', 'null', 'false'); never 'true'
    for lit in ("", "{}", "[]", "null", "false"):
        assert web_ops.is_silent_noop("POST", 200, lit) is True
    assert web_ops.is_silent_noop("POST", 200, "true") is False

    # Bool-safe integer zero counts (excluding bool) + positive-evidence upsert guard
    assert web_ops.is_silent_noop("PUT", 200, '{"created": false, "updated": true, "id": 9}') is False
    assert web_ops.is_silent_noop("PUT", 200, '{"updated": false, "created": true, "id": 9}') is False
    assert web_ops.is_silent_noop("PUT", 200, '{"created": false, "affected": 1}') is False
    assert web_ops.is_silent_noop("PUT", 200, '{"ok": true, "updated": false}') is True
    assert web_ops.is_silent_noop("PUT", 200, '{"ok": false, "updated": true}') is True
    assert web_ops.is_silent_noop("PUT", 200, '{"updated": 0, "created": true}') is True

    # GraphQL errors / null-data / nested-data
    assert web_ops.is_silent_noop("POST", 200, '{"errors": [{"message": "Forbidden"}]}') is True
    assert web_ops.is_silent_noop("POST", 200, '{"data": null}') is True
    assert web_ops.is_silent_noop("POST", 200, '{"data": {}}') is True
    assert web_ops.is_silent_noop("POST", 200, '{"data": {"updateUser": {"ok": false}}}') is True
    assert web_ops.is_silent_noop("POST", 200, '{"data": {"deleteItem": {"affected": 0}}}') is True
    assert web_ops.is_silent_noop("POST", 200, '{"data": {"upsertItem": {"created": false, "updated": true}}}') is False
    assert web_ops.is_silent_noop("POST", 200, '{"data": {"updateUser": {"id": "u1"}}, "errors": []}') is False


def test_extract_semantic_units_preserves_turn50_delta_precision() -> None:
    # Turn-50 precision: array walking inspects [0] only (avoiding churn across list items),
    # while diff_flows() diffs full bounded arrays.
    body1 = json.dumps({"items": [{"id": 1, "role": "viewer"}, {"id": 2, "role": "viewer"}]})
    body2 = json.dumps({"items": [{"id": 1, "role": "viewer"}, {"id": 2, "role": "admin"}]})
    u1, l1 = web_ops.extract_semantic_units(body1, "application/json")
    u2, l2 = web_ops.extract_semantic_units(body2, "application/json")
    base_u = {t for t, _ in u1}
    base_l = {t for t, _ in l1}
    assert web_ops.compute_response_delta(base_u, base_l, u2, l2, mutate_baseline=True) is None

    # Change at index 0 still fires once monotonically
    body3 = json.dumps({"items": [{"id": 1, "role": "admin"}]})
    u3, l3 = web_ops.extract_semantic_units(body3, "application/json")
    delta = web_ops.compute_response_delta(base_u, base_l, u3, l3, mutate_baseline=True)
    assert delta is not None and any("admin" in ln for ln in delta["new_lines"])
    assert web_ops.compute_response_delta(base_u, base_l, u3, l3, mutate_baseline=True) is None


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


def test_obs_diff_enforces_secret_redaction_for_final_gate(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _pid, tid = seed_web_target(store)
    seed_run(store, run_id="run_hunter_diff", target_id=tid, role="web_deep")
    tok_fg = seed_run(store, run_id="run_fg_diff", target_id=tid, role="final_gate")
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_sec_a",
        response_headers={"Content-Type": "application/json", "Set-Cookie": "sid=supersecretA"},
        response_body=json.dumps({"role": "user", "api_key": "sk_live_secretAAAA11112222"}),
    )
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_sec_b",
        response_headers={"Content-Type": "application/json", "Set-Cookie": "sid=supersecretB", "X-Api-Key": "secret_hdr_999"},
        response_body=json.dumps({"role": "admin", "api_key": "sk_live_secretBBBB33334444", "note": f"jwt={fake_jwt}"}),
    )
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_hunter_diff"),
        title="Obs diff redaction check",
        locations=["GET /api/item"],
        shipped_version="live",
        attacker_story="Cited flows: flow_sec_a and flow_sec_b",
    )
    store.set_current_cand("run_fg_diff", cid)

    gw = GatewayHandler(store, config=tmp_cfg)
    res = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "diff", "flow_a": "flow_sec_a", "flow_b": "flow_sec_b"})
    assert res["ok"] is True
    dumped = json.dumps(res)
    assert "supersecretA" not in dumped
    assert "supersecretB" not in dumped
    assert "secret_hdr_999" not in dumped
    assert "sk_live_secretAAAA11112222" not in dumped
    assert "sk_live_secretBBBB33334444" not in dumped
    assert fake_jwt not in dumped
    assert res["changed_values"]["role"] == {"before": "user", "after": "admin"}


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


def test_graft_ids_preserves_int_excludes_bool_and_handles_top_level_list_and_duplicates() -> None:
    owner_objs = [
        {"field_name": "account_id", "value": "999"},
        {"field_name": "account_id", "value": "888"},
        {"field_name": "active", "value": "1"},
        {"field_name": "slug", "value": "owner-slug"},
    ]
    body_list = [
        {"account_id": 100, "active": False, "slug": "probe-slug"},
        {"nested": {"account_id": 200}},
        {"nested": {"account_id": 888}},
    ]
    grafted, fields, matched = web_sweep.graft_ids_into_body(body_list, owner_objs)
    assert isinstance(grafted, list)
    assert grafted[0]["account_id"] == 999 and type(grafted[0]["account_id"]) is int
    assert grafted[1]["nested"]["account_id"] == 888 and type(grafted[1]["nested"]["account_id"]) is int
    # bool must NOT be coerced as int
    assert grafted[0]["active"] == "1" and type(grafted[0]["active"]) is str
    assert grafted[0]["slug"] == "owner-slug"
    assert len(fields) == 4
    # Third item already held duplicate owner ID 888 -> recorded in matched_owner_fields
    assert matched == [{"field": "account_id", "value": "888"}]


def test_fk_graft_silent_noop_fail_closed_and_read_verify_flow_id(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _pid, tid = seed_web_target(store)
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_rv_42",
        method="GET",
        url="https://api.example.com/v1/projects/42",
        response_body='{"name":"original"}',
    )
    store.insert_actor_object(
        ActorObject(
            obj_id="obj_fk_1",
            target_id=tid,
            actor="user_a",
            entity_type="project",
            field_name="project_id",
            value="42",
            read_verify_flow_id="flow_rv_42",
            created_at=utc_now_iso(),
        )
    )
    store.insert_actor_object(
        ActorObject(
            obj_id="obj_fk_unver",
            target_id=tid,
            actor="user_a",
            entity_type="note",
            field_name="note_id",
            value="77",
            read_verify_flow_id=None,
            created_at=utc_now_iso(),
        )
    )
    sweeper = web_sweep.ParameterSweeper(store)

    def noop_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        return {"ok": True, "status": 200, "body": "{}", "flow_id": "flow_noop"}

    res_noop = sweeper.fk_graft(tid, "https://api.example.com/v1/projects", "PATCH", {"project_id": 7, "name": "x"}, noop_caller)
    assert res_noop["silent_noop"] is True
    assert res_noop["cross_tenant_write"] is False

    # Fail-closed when no readback_url, no read_verify_flow_id, and no CANARY_LEAK
    def plain_200_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        return {"ok": True, "status": 200, "body": '{"status":"saved"}', "flow_id": "flow_wr"}

    res_unverified = sweeper.fk_graft(tid, "https://api.example.com/v1/notes", "PATCH", {"note_id": 5, "text": "hi"}, plain_200_caller)
    assert res_unverified["silent_noop"] is False
    assert res_unverified["cross_tenant_write"] is False

    # Auto-resolved read-back GET via actor_objects.read_verify_flow_id (no explicit readback_url needed)
    rb_state = {"name": "original"}
    seen_rb_urls: list[str] = []

    def rb_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        if method == "GET":
            seen_rb_urls.append(url)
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
    )
    assert res_unchanged["readback_url"] == "https://api.example.com/v1/projects/42"
    assert res_unchanged["readback_changed"] is False
    assert res_unchanged["cross_tenant_write"] is False
    assert seen_rb_urls == ["https://api.example.com/v1/projects/42", "https://api.example.com/v1/projects/42"]

    # Also works when body ALREADY contains owner's ID (matched_owner_fields)
    res_changed = sweeper.fk_graft(
        tid,
        "https://api.example.com/v1/projects",
        "PATCH",
        {"project_id": 42, "name": "mutated"},
        rb_caller,
    )
    assert res_changed["grafted_fields"] == []
    assert res_changed["matched_owner_fields"] == [{"field": "project_id", "value": "42"}]
    assert res_changed["readback_changed"] is True
    assert res_changed["cross_tenant_write"] is True
    assert res_changed["readback_diff"]["changed_values"]["name"] == {"before": "original", "after": "mutated"}


def test_canary_leak_gating_and_authz_matrix_exclusions(store: HuntStore) -> None:
    _pid, tid = seed_web_target(store)
    store.insert_actor_object(
        ActorObject(
            obj_id="obj_cl_1",
            target_id=tid,
            actor="user_a",
            entity_type="doc",
            field_name="doc_id",
            value="doc_1",
            canary_token="CANARY_SECRET_XYZ",
            created_at=utc_now_iso(),
        )
    )

    # Reflected in req_body -> NOT CANARY_LEAK
    sigs_reflected = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="user_b",
        method="POST",
        url="https://api.example.com/echo",
        req_headers={},
        status=200,
        resp_headers={},
        resp_body='{"echo":"CANARY_SECRET_XYZ"}',
        body_hash="h1",
        req_body='{"input":"CANARY_SECRET_XYZ"}',
    )
    assert not any(s.startswith("CANARY_LEAK") for s in sigs_reflected)

    # Non-2xx error response -> NOT CANARY_LEAK
    sigs_400 = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="user_b",
        method="GET",
        url="https://api.example.com/docs/1",
        req_headers={},
        status=400,
        resp_headers={},
        resp_body='{"error":"invalid CANARY_SECRET_XYZ"}',
        body_hash="h2",
        req_body=None,
    )
    assert not any(s.startswith("CANARY_LEAK") for s in sigs_400)

    # Genuine 2xx non-reflected response -> CANARY_LEAK fires
    sigs_200 = web_ops.compute_auto_signals(
        store,
        target_id=tid,
        actor="user_b",
        method="GET",
        url="https://api.example.com/docs/1",
        req_headers={},
        status=200,
        resp_headers={},
        resp_body='{"secret":"CANARY_SECRET_XYZ"}',
        body_hash="h3",
        req_body=None,
    )
    assert "CANARY_LEAK:user_a:CANARY_SECRET_XYZ" in sigs_200

    # authz_matrix excludes admin/higher-privilege actors and silent_noop rows from same_as_owner
    sweeper = web_sweep.ParameterSweeper(store)

    def priv_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        return {"ok": True, "status": 200, "body": '{"secret":"owner_data"}', "flow_id": f"f_{actor}"}

    mat = sweeper.authz_matrix(tid, "https://api.example.com/v1/doc", priv_caller, method="GET", actors=("unauth", "user_a", "user_b", "admin", "staff"))["matrix"]
    assert mat["unauth"].get("same_as_owner") is True
    assert mat["user_b"].get("same_as_owner") is True
    assert mat["admin"].get("same_as_owner") is None
    assert mat["staff"].get("same_as_owner") is None

    def noop_post_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        return {"ok": True, "status": 200, "body": '{"updated":0}', "flow_id": f"f_{actor}"}

    mat_noop = sweeper.authz_matrix(tid, "https://api.example.com/v1/doc", noop_post_caller, method="PATCH", actors=("user_a", "user_b"))["matrix"]
    assert mat_noop["user_b"]["silent_noop"] is True
    assert mat_noop["user_b"].get("same_as_owner") is None


def test_op_sweep_5arg_caller_strips_credentials_and_forwards_req_headers(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pid, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_sw_hdrs", target_id=tid, role="web_deep")
    gw = GatewayHandler(store, config=tmp_cfg)

    seen_calls: list[tuple[str, dict[str, str] | None]] = []

    def fake_exec_http(_run: Any, _tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        seen_calls.append((actor, kw.get("extra_headers")))
        return {"ok": True, "status": 200, "body": '{"ok":true}', "flow_id": f"flow_{len(seen_calls)}"}

    monkeypatch.setattr(gw, "_execute_scoped_http", fake_exec_http)

    res = gw.handle_rpc(
        {
            "token": tok,
            "op": "sweep",
            "mode": "authz-matrix",
            "url": "https://api.example.com/v1/items",
            "method": "POST",
            "body": '{"k":"v"}',
            "headers": {
                "X-Tenant-Id": "t-123",
                "Authorization": "Bearer leak_me",
                "Cookie": "sid=leak_cookie",
                "Proxy-Authorization": "Basic leak_proxy",
            },
            "actors": ["user_a", "user_b"],
        }
    )
    assert res["ok"] is True
    assert len(seen_calls) == 2
    for _, hdrs in seen_calls:
        assert hdrs is not None
        assert hdrs.get("X-Tenant-Id") == "t-123"
        low_keys = {k.lower() for k in hdrs}
        assert "authorization" not in low_keys
        assert "cookie" not in low_keys
        assert "proxy-authorization" not in low_keys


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

    specs = [
        web_race._RaceRequestSpec(
            url="https://api.example.com/v1/redeem",
            method="POST",
            actor="user_b",
            extra_headers={},
            body={"coupon": "SAVE50", "qty": 1},  # type: ignore[arg-type]
            headers={},
            scheme="https",
            host="api.example.com",
            port=443,
            path_and_query="/v1/redeem",
        )
        for _ in range(2)
    ]
    out = asyncio.run(web_race._shared_session_burst(gw, specs))
    assert len(out.responses) == 2
    assert len(captured) == 2
    for hdrs, data in captured:
        assert hdrs.get("Content-Type") == "application/json"
        assert data is not None
        assert json.loads(data.decode("utf-8")) == {"coupon": "SAVE50", "qty": 1}


def test_workflow_keyed_by_step1_flow_id_observed_get_readback_and_mint_failed(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _pid, tid = seed_web_target(store)

    # 1. Two distinct workflow runs with identical path shapes get separate graph_ids keyed by Step 1 flow_id
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_wf1_step1",
        method="POST",
        url="https://api.example.com/v1/checkout/create",
        response_body='{"order_id":"ord_111111"}',
        actor="user_a",
    )
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_wf1_step2",
        method="POST",
        url="https://api.example.com/v1/checkout/confirm",
        request_body='{"order_id":"ord_111111"}',
        response_body='{"status":"confirmed"}',
        actor="user_a",
    )
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_wf2_step1",
        method="POST",
        url="https://api.example.com/v1/checkout/create",
        response_body='{"order_id":"ord_222222"}',
        actor="user_b",
    )
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_wf2_step2",
        method="POST",
        url="https://api.example.com/v1/checkout/confirm",
        request_body='{"order_id":"ord_222222"}',
        response_body='{"status":"confirmed"}',
        actor="user_b",
    )
    gids = web_workflow.stitch_from_observations(store, tid)
    assert len(gids) == 2
    assert len(set(gids)) == 2

    # 2. Observed 2xx GET lookup discovers read-back URL `/v1/orders/detail?id=<live_id>`
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_obs_get_ord",
        method="GET",
        url="https://api.example.com/v1/orders/detail?id=ord_111111",
        response_body='{"order_id":"ord_111111","status":"draft"}',
        actor="user_a",
    )
    seen_get_urls: list[str] = []
    live_state: dict[str, str] = {}
    seq = [0]

    def observed_rb_caller(actor: str, method: str, url: str, body: Any, headers: dict[str, str] | None = None) -> dict[str, Any]:
        if method == "POST" and url.endswith("/checkout/create"):
            seq[0] += 1
            oid = f"ord_live_{seq[0]}"
            live_state[oid] = "draft"
            return {"ok": True, "status": 200, "body": json.dumps({"order_id": oid}), "flow_id": f"fl_c_{seq[0]}"}
        if method == "GET":
            seen_get_urls.append(url)
            oid = url.split("id=")[-1]
            return {"ok": True, "status": 200, "body": json.dumps({"order_id": oid, "status": live_state.get(oid, "draft")}), "flow_id": f"fl_g_{len(seen_get_urls)}"}
        if method == "POST" and url.endswith("/checkout/confirm"):
            parsed = json.loads(body) if isinstance(body, str) else body
            oid = parsed["order_id"]
            if actor == "user_b":
                live_state[oid] = "confirmed"
                return {"ok": True, "status": 200, "body": '{"status":"confirmed"}', "flow_id": f"fl_m_{oid}"}
            return {"ok": True, "status": 403, "body": '{"error":"denied"}', "flow_id": f"fl_d_{oid}"}
        return {"ok": True, "status": 404, "body": "{}", "flow_id": "fl_404"}

    breaker = web_workflow.WorkflowBreaker(store)
    res_obs = breaker.sweep_workflow(tid, gids[0], observed_rb_caller)
    assert res_obs["ok"] is True
    assert any("/v1/orders/detail?id=ord_live_" in u for u in seen_get_urls)
    assert "WORKFLOW_BROKEN:mid_flow_actor_swap" in res_obs["signals"]

    # 3. Step 1 minting returning None -> ok=False, status='mint_failed'
    def fail_mint_caller(actor: str, method: str, url: str, body: Any, headers: dict[str, str] | None = None) -> dict[str, Any]:
        return {"ok": True, "status": 200, "body": "{}", "flow_id": "fl_empty"}

    res_fail = breaker.sweep_workflow(tid, gids[1], fail_mint_caller)
    assert res_fail["ok"] is False
    assert res_fail["status"] == "mint_failed"
    assert res_fail["mutations"] == []

