"""Add-On A tests: Cross-Actor Dataflow Provenance DAG & Stateful Token-Binding Replayer.

Verifies:
1. Normalized 4-table SQLite DAG schema (`workflow_graphs`, `workflow_nodes`, `workflow_edges`, `workflow_breaks`).
2. Structured field-level def-use extractor (`JSONPath`, `ETag`/`If-Match`, `X-CSRF-Token`, `Set-Cookie`/`Cookie`)
   with zero false matches on short strings like `"12"` or `"ok"`.
3. Cross-actor passive stitching (`user_a` -> `admin` -> `user_a`) separated by 50+ GET requests.
4. Stateful token-binding replayer detecting `step_skip`, `role_escalation_handoff`, `out_of_order_replay`,
   `mid_flow_actor_swap`, `replay_after_revoke`, and `stale_token_reuse` on CSRF + ETag protected targets.
5. Volatile-field-masked read-back oracle rejecting HTTP 200 silent no-ops, volatile timestamp bumps, and
   missing read-backs, with 0 false alarms on guarded decoys.
6. Guardrails: valid `proof_flow_ids_json` in `observations`, self-lockout path refusal, and `<= 0.8 RPS` pacing.
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, new_ulid, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web.ops import extract_request_artifacts, extract_response_artifacts
from hackbot.surfaces.web.proxy import WebScopeProxy
from hackbot.surfaces.web.workflow import WorkflowBreaker, _is_genuine_transition
from tests.seed import seed_run


def _make_loopback_http():
    """Minimal real loopback HTTP client returning `{status, headers, body, content_type}`."""

    def transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        data = body.encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method.upper())
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return {
                    "status": resp.status,
                    "headers": dict(resp.headers.items()),
                    "body": raw,
                    "content_type": resp.headers.get("Content-Type", ""),
                }
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            return {
                "status": err.code,
                "headers": dict(err.headers.items()),
                "body": raw,
                "content_type": err.headers.get("Content-Type", ""),
            }

    return transport


def _start_workflow_lab() -> tuple[ThreadingHTTPServer, str]:
    """Starts a real loopback HTTP server with:
    1. `/api/vuln/orders`     — Vulnerable 3-step checkout (step_skip, mid_flow_actor_swap, replay_after_revoke, out_of_order_replay).
    2. `/api/safe/orders`     — Hardened decoy (enforces auth, owner, paid==True, single-pay idempotency).
    3. `/api/noop/orders`     — Silent-200 noop decoy + volatile timestamp decoy (bumps updated_at without changing state).
    4. `/api/approval/vuln`   — Cross-actor (`user_a` -> `admin` -> `user_a`) CSRF + ETag protected flow with missing approval & role checks!
    5. `/api/approval/safe`   — Cross-actor (`user_a` -> `admin` -> `user_a`) CSRF + ETag protected hardened decoy (0 false alarms).
    6. `/api/stale/orders`    — CSRF + ETag flow that rotates ETag but forgets to reject stale `If-Match` on finalize (`stale_token_reuse`).
    7. `/api/noise/ping`      — GET noise endpoint (for testing 50+ GET requests between mutations).
    """
    state: dict[str, dict[str, dict[str, Any]]] = {
        "vuln": {},
        "safe": {},
        "noop": {},
        "app_vuln": {},
        "app_safe": {},
        "stale": {},
    }
    counter = [0]
    ts_tick = [0]

    def _next_tokens(prefix: str) -> tuple[str, str]:
        counter[0] += 1
        return f'"etag-{prefix}-{counter[0]:04d}"', f"csrf-{prefix}-{counter[0]:04d}"

    class LabHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _actor(self) -> str:
            return (self.headers.get("X-Actor") or "unauth").strip()

        def _send_json(self, code: int, obj: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path.startswith("/api/noise/ping"):
                self._send_json(200, {"ok": True, "seq": 12})
                return

            m = re.match(r"^/api/(vuln|safe|noop|stale)/orders/([A-Za-z0-9_-]+)$", self.path)
            if m:
                kind, oid = m.group(1), m.group(2)
                rec = state[kind].get(oid)
                if not rec:
                    self._send_json(404, {"error": "missing"})
                    return
                ts_tick[0] += 1
                payload = {**rec, "updated_at": f"2026-12-10T00:00:{ts_tick[0]:02d}Z"}
                self._send_json(200, payload, extra_headers={"ETag": rec["etag"]} if "etag" in rec else None)
                return

            ma = re.match(r"^/api/approval/(vuln|safe)/drafts/([A-Za-z0-9_-]+)$", self.path)
            if ma:
                kind, did = f"app_{ma.group(1)}", ma.group(2)
                rec = state[kind].get(did)
                if not rec:
                    self._send_json(404, {"error": "missing"})
                    return
                ts_tick[0] += 1
                payload = {**rec, "updated_at": f"2026-12-10T00:01:{ts_tick[0]:02d}Z"}
                self._send_json(200, payload, extra_headers={"ETag": rec["etag"], "X-CSRF-Token": rec["csrf"]})
                return

            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            actor = self._actor()

            # ---- Standard checkout flows (vuln / safe / noop) ----
            m1 = re.match(r"^/api/(vuln|safe|noop)/orders$", self.path)
            if m1:
                kind = m1.group(1)
                counter[0] += 1
                oid = f"ord_{kind}_{counter[0]:04d}"
                rec = {"order_id": oid, "owner": actor, "paid": False, "status": "draft", "pay_count": 0}
                state[kind][oid] = rec
                self._send_json(201, rec)
                return

            m2 = re.match(r"^/api/(vuln|safe|noop)/orders/([A-Za-z0-9_-]+)/pay$", self.path)
            if m2:
                kind, oid = m2.group(1), m2.group(2)
                rec = state[kind].get(oid)
                if not rec:
                    self._send_json(404, {"error": "missing"})
                    return
                if kind == "safe" and (actor != rec["owner"] or rec["paid"]):
                    self._send_json(409 if rec["paid"] else 403, {"error": "already paid or forbidden"})
                    return
                if kind == "noop" and (actor != rec["owner"] or rec["paid"]):
                    ts_tick[0] += 1
                    self._send_json(200, {"ok": True, "updated": 0, "updated_at": f"2026-12-10T00:02:{ts_tick[0]:02d}Z"})
                    return
                rec["paid"] = True
                rec["pay_count"] += 1
                self._send_json(200, rec)
                return

            m3 = re.match(r"^/api/(vuln|safe|noop)/orders/([A-Za-z0-9_-]+)/finalize$", self.path)
            if m3:
                kind, oid = m3.group(1), m3.group(2)
                rec = state[kind].get(oid)
                if not rec:
                    self._send_json(404, {"error": "missing"})
                    return
                if kind == "vuln":
                    rec["status"] = "finalized"
                    self._send_json(200, rec)
                    return
                if kind == "safe":
                    if actor != rec["owner"] or not rec["paid"]:
                        self._send_json(403, {"error": "payment and ownership required"})
                        return
                    rec["status"] = "finalized"
                    self._send_json(200, rec)
                    return
                if actor != rec["owner"] or not rec["paid"]:
                    ts_tick[0] += 1
                    self._send_json(200, {"ok": True, "updated": 0, "updated_at": f"2026-12-10T00:03:{ts_tick[0]:02d}Z"})
                    return
                rec["status"] = "finalized"
                self._send_json(200, rec)
                return

            # ---- Cross-actor CSRF + ETag approval flows (vuln / safe) ----
            ma1 = re.match(r"^/api/approval/(vuln|safe)/drafts$", self.path)
            if ma1:
                kind = f"app_{ma1.group(1)}"
                etag, csrf = _next_tokens(kind)
                did = f"drf_{ma1.group(1)}_{counter[0]:04d}"
                rec = {
                    "data": {"draft": {"id": did}},
                    "owner": actor,
                    "approved": False,
                    "approved_by": None,
                    "status": "draft",
                    "etag": etag,
                    "csrf": csrf,
                }
                state[kind][did] = rec
                self._send_json(201, rec, extra_headers={"ETag": etag, "X-CSRF-Token": csrf})
                return

            ma2 = re.match(r"^/api/approval/(vuln|safe)/drafts/([A-Za-z0-9_-]+)/approve$", self.path)
            if ma2:
                mode_name = ma2.group(1)
                kind, did = f"app_{mode_name}", ma2.group(2)
                rec = state[kind].get(did)
                if not rec:
                    self._send_json(404, {"error": "missing"})
                    return
                # Strict CSRF + ETag guard on BOTH vuln and safe (proves replayer MUST dynamically re-bind tokens!)
                if (self.headers.get("X-CSRF-Token") or "") != rec["csrf"]:
                    self._send_json(403, {"error": "invalid csrf token"})
                    return
                if (self.headers.get("If-Match") or "") != rec["etag"]:
                    self._send_json(412, {"error": "etag mismatch"})
                    return
                if mode_name == "safe":
                    if actor != "admin" or rec["approved"]:
                        self._send_json(403 if actor != "admin" else 409, {"error": "admin required or already approved"})
                        return
                elif rec["approved"]:
                    self._send_json(409, {"error": "already approved"})
                    return
                # In `vuln`, role check (`actor == "admin"`) is missing -> role_escalation_handoff!
                new_etag, new_csrf = _next_tokens(kind)
                rec["approved"] = True
                rec["approved_by"] = actor
                rec["status"] = "approved"
                rec["etag"] = new_etag
                rec["csrf"] = new_csrf
                self._send_json(200, rec, extra_headers={"ETag": new_etag, "X-CSRF-Token": new_csrf})
                return

            ma3 = re.match(r"^/api/approval/(vuln|safe)/drafts/([A-Za-z0-9_-]+)/finalize$", self.path)
            if ma3:
                mode_name = ma3.group(1)
                kind, did = f"app_{mode_name}", ma3.group(2)
                rec = state[kind].get(did)
                if not rec:
                    self._send_json(404, {"error": "missing"})
                    return
                if (self.headers.get("X-CSRF-Token") or "") != rec["csrf"]:
                    self._send_json(403, {"error": "invalid csrf token"})
                    return
                if (self.headers.get("If-Match") or "") != rec["etag"]:
                    self._send_json(412, {"error": "etag mismatch"})
                    return
                if mode_name == "safe":
                    if actor != rec["owner"] or not rec["approved"]:
                        self._send_json(403, {"error": "approval and owner required"})
                        return
                else:
                    # In `vuln`, misses `approved` check -> step_skip (still enforces owner so only step_skip triggers here)
                    if actor != rec["owner"]:
                        self._send_json(403, {"error": "owner required"})
                        return
                new_etag, new_csrf = _next_tokens(kind)
                rec["status"] = "finalized"
                rec["etag"] = new_etag
                rec["csrf"] = new_csrf
                self._send_json(200, rec, extra_headers={"ETag": new_etag, "X-CSRF-Token": new_csrf})
                return

            # ---- Stale ETag reuse vulnerable flow ----
            ms1 = re.match(r"^/api/stale/orders$", self.path)
            if ms1:
                etag, csrf = _next_tokens("stale")
                oid = f"stl_{counter[0]:04d}"
                rec = {"order_id": oid, "owner": actor, "paid": False, "status": "draft", "etag": etag, "csrf": csrf}
                state["stale"][oid] = rec
                self._send_json(201, rec, extra_headers={"ETag": etag, "X-CSRF-Token": csrf})
                return

            ms2 = re.match(r"^/api/stale/orders/([A-Za-z0-9_-]+)/pay$", self.path)
            if ms2:
                oid = ms2.group(1)
                rec = state["stale"].get(oid)
                if not rec or actor != rec["owner"] or rec["paid"]:
                    self._send_json(403, {"error": "forbidden"})
                    return
                new_etag, new_csrf = _next_tokens("stale")
                rec["paid"] = True
                rec["etag"] = new_etag
                rec["csrf"] = new_csrf
                self._send_json(200, rec, extra_headers={"ETag": new_etag, "X-CSRF-Token": new_csrf})
                return

            ms3 = re.match(r"^/api/stale/orders/([A-Za-z0-9_-]+)/finalize$", self.path)
            if ms3:
                oid = ms3.group(1)
                rec = state["stale"].get(oid)
                if not rec or actor != rec["owner"] or not rec["paid"]:
                    self._send_json(403, {"error": "forbidden"})
                    return
                # BUG: accepts ANY non-empty If-Match / X-CSRF-Token (including stale ones)!
                if not self.headers.get("If-Match") or not self.headers.get("X-CSRF-Token"):
                    self._send_json(412, {"error": "headers required"})
                    return
                rec["status"] = "finalized"
                self._send_json(200, rec)
                return

            _ = raw_body
            self._send_json(404, {"error": "unknown"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _seed_loopback_target(store: HuntStore, cfg: HackbotConfig, base_url: str) -> str:
    now = utc_now_iso()
    scope = {"include": [base_url], "exclude": [], "blocked_paths": []}
    store.upsert_program(
        Program(
            program_id="prg_wf",
            platform="yeswehack",
            handle="wf-lab",
            scope_json=json.dumps(scope, sort_keys=True),
            approved_scope_hash=compute_scope_hash(scope),
            approved_by="operator",
            max_rps=0.8,
            updated_at=now,
        )
    )
    tid = "tgt_wf"
    store.upsert_target(
        Target(
            target_id=tid,
            program_id="prg_wf",
            campaign_mode="bounty_ev",
            surface_type="web",
            source_path="",
            shared_folder=str(cfg.work_dir / tid / "shared"),
            updated_at=now,
        )
    )
    store.save_session(tid, "user_a", cookies={}, headers={"X-Actor": "user_a"}, status="valid")
    store.save_session(tid, "user_b", cookies={}, headers={"X-Actor": "user_b"}, status="valid")
    store.save_session(tid, "admin", cookies={}, headers={"X-Actor": "admin"}, status="valid")
    return tid


def test_structured_def_use_extractor_and_no_short_false_matches() -> None:
    resp_body = json.dumps(
        {
            "ok": "ok",
            "short_num": "12",
            "data": {"order": {"id": "ord_987654", "status": "draft"}},
            "csrf_token": "tok_a1b2c3d4e5",
        }
    )
    resp_hdrs = {
        "ETag": '"v1-deadbeef"',
        "X-CSRF-Token": "hdr_csrf_998877",
        "Set-Cookie": "checkout_state=st_xyz9876; Path=/; HttpOnly",
        "Location": "/api/orders/ord_987654",
    }
    produced = extract_response_artifacts(201, resp_hdrs, resp_body, "application/json")
    by_val = {(a["artifact_class"], a["locator_path"]): a["value"] for a in produced}

    assert by_val[("dataflow_id", "$.data.order.id")] == "ord_987654"
    assert by_val[("etag_version", "header:ETag")] == '"v1-deadbeef"'
    assert by_val[("csrf_token", "header:X-CSRF-Token")] == "hdr_csrf_998877"
    assert by_val[("csrf_token", "$.csrf_token")] == "tok_a1b2c3d4e5"
    assert by_val[("cookie_state", "cookie:checkout_state")] == "st_xyz9876"
    # Short/trivial strings MUST NOT be extracted
    all_vals = {a["value"] for a in produced}
    assert "12" not in all_vals
    assert "ok" not in all_vals
    assert "draft" not in all_vals

    consumed = extract_request_artifacts(
        "http://127.0.0.1/api/orders/ord_987654/approve?ref=12&flag=ok",
        {
            "If-Match": '"v1-deadbeef"',
            "X-CSRF-Token": "hdr_csrf_998877",
            "Cookie": "checkout_state=st_xyz9876; theme=ok",
        },
        json.dumps({"order_id": "ord_987654", "short": "12", "note": "ok"}),
    )
    c_map = {(a["artifact_class"], a["locator_path"]): a["value"] for a in consumed}
    assert c_map[("dataflow_id", "url_path:2")] == "ord_987654"
    assert c_map[("dataflow_id", "$.order_id")] == "ord_987654"
    assert c_map[("etag_version", "header:If-Match")] == '"v1-deadbeef"'
    assert c_map[("csrf_token", "header:X-CSRF-Token")] == "hdr_csrf_998877"
    assert c_map[("cookie_state", "cookie:checkout_state")] == "st_xyz9876"
    assert "12" not in {a["value"] for a in consumed}
    assert "ok" not in {a["value"] for a in consumed}


def test_is_genuine_transition_requires_readbacks_and_masks_volatile_fields() -> None:
    reply_ok = {"ok": True, "status": 200, "body": '{"status":"finalized"}', "flow_id": "flow_1"}
    # Missing readback MUST return False (no default `return True` fallback)
    ok_missing, _, _ = _is_genuine_transition(reply_ok, "POST", readback_before=None, readback_after='{"status":"finalized"}')
    assert ok_missing is False
    ok_missing2, _, _ = _is_genuine_transition(reply_ok, "POST", readback_before='{"status":"draft"}', readback_after=None)
    assert ok_missing2 is False

    # Volatile-only changes (updated_at, timestamp, etag, nonce) MUST return False
    rb1 = json.dumps({"order_id": "ord_1001", "status": "draft", "updated_at": "2026-01-01T00:00:00Z", "nonce": "aaa"})
    rb2 = json.dumps({"order_id": "ord_1001", "status": "draft", "updated_at": "2026-01-01T00:05:00Z", "nonce": "bbb"})
    ok_vol, sig1, sig2 = _is_genuine_transition(reply_ok, "POST", readback_before=rb1, readback_after=rb2)
    assert ok_vol is False and sig1 == sig2

    # Real state transition MUST return True with distinct signatures
    rb3 = json.dumps({"order_id": "ord_1001", "status": "finalized", "updated_at": "2026-01-01T00:06:00Z"})
    ok_real, sig_b, sig_a = _is_genuine_transition(reply_ok, "POST", readback_before=rb1, readback_after=rb3)
    assert ok_real is True and sig_b != sig_a


def test_workflow_breaker_cross_actor_dag_token_binding_and_guardrails(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    srv, base_url = _start_workflow_lab()
    try:
        tid = _seed_loopback_target(store, tmp_cfg, base_url)
        tok = seed_run(store, run_id="run_wf", target_id=tid, role="web_deep")
        tick = [1000.0]

        def clock() -> float:
            tick[0] += 5.0
            return tick[0]

        gw = GatewayHandler(
            store,
            config=tmp_cfg,
            http_transport=_make_loopback_http(),
            clock=clock,
            allow_local_fixture_scope=True,
            notifier=lambda *a: None,
        )

        proxy = WebScopeProxy(store, tmp_cfg, tid, port=0, allow_local_fixture_scope=True)
        ready = threading.Event()
        holder: dict[str, Any] = {}
        loop = asyncio.new_event_loop()

        def _bg() -> None:
            asyncio.set_event_loop(loop)

            async def _main() -> None:
                await proxy.start()
                holder["stop"] = asyncio.Event()
                ready.set()
                await holder["stop"].wait()
                await proxy.stop()

            loop.run_until_complete(_main())
            loop.close()

        th = threading.Thread(target=_bg, daemon=True)
        th.start()
        assert ready.wait(timeout=5.0)
        try:
            with httpx.Client(proxy=proxy.url, timeout=10.0) as client:
                # 1. Cross-actor approval flow (user_a -> admin -> user_a) separated by 50 GET requests!
                a1 = client.post(f"{base_url}/api/approval/vuln/drafts", headers={"X-HB-Actor": "user_a"})
                did_v = a1.json()["data"]["draft"]["id"]
                etag1, csrf1 = a1.headers["etag"], a1.headers["x-csrf-token"]
                for _ in range(50):
                    client.get(f"{base_url}/api/noise/ping", headers={"X-HB-Actor": "user_a"})
                a2 = client.post(
                    f"{base_url}/api/approval/vuln/drafts/{did_v}/approve",
                    headers={"X-HB-Actor": "admin", "If-Match": etag1, "X-CSRF-Token": csrf1},
                )
                etag2, csrf2 = a2.headers["etag"], a2.headers["x-csrf-token"]
                for _ in range(50):
                    client.get(f"{base_url}/api/noise/ping", headers={"X-HB-Actor": "admin"})
                client.post(
                    f"{base_url}/api/approval/vuln/drafts/{did_v}/finalize",
                    headers={"X-HB-Actor": "user_a", "If-Match": etag2, "X-CSRF-Token": csrf2},
                )

                graphs = store.list_workflow_graphs(tid)
                app_vuln_g = next(g for g in graphs if "/api/approval/vuln/drafts" in g["name"])
                full_g = store.get_workflow_graph(str(app_vuln_g["graph_id"]))
                assert full_g is not None
                assert full_g["actors"] == ["user_a", "admin"]
                assert len(full_g["nodes"]) == 3
                edge_kinds = {e["edge_kind"] for e in full_g["edges"]}
                assert {"dataflow_id", "csrf_token", "etag_version", "role_handoff"} <= edge_kinds

                # Sweep CSRF+ETag-protected multi-actor vulnerable flow -> MUST detect step_skip & role_escalation_handoff!
                sw_app_v = gw.handle_rpc(
                    {"token": tok, "op": "sweep", "mode": "workflow", "workflow_id": str(app_vuln_g["graph_id"])}
                )
                assert sw_app_v["ok"] is True and sw_app_v["broken"] is True
                assert "WORKFLOW_BROKEN:step_skip" in sw_app_v["signals"]
                assert "WORKFLOW_BROKEN:role_escalation_handoff" in sw_app_v["signals"]

                # 2. Hardened CSRF + ETag cross-actor approval decoy -> 0 false alarms!
                as1 = client.post(f"{base_url}/api/approval/safe/drafts", headers={"X-HB-Actor": "user_a"})
                did_s = as1.json()["data"]["draft"]["id"]
                as2 = client.post(
                    f"{base_url}/api/approval/safe/drafts/{did_s}/approve",
                    headers={"X-HB-Actor": "admin", "If-Match": as1.headers["etag"], "X-CSRF-Token": as1.headers["x-csrf-token"]},
                )
                client.post(
                    f"{base_url}/api/approval/safe/drafts/{did_s}/finalize",
                    headers={"X-HB-Actor": "user_a", "If-Match": as2.headers["etag"], "X-CSRF-Token": as2.headers["x-csrf-token"]},
                )
                app_safe_g = next(g for g in store.list_workflow_graphs(tid) if "/api/approval/safe/drafts" in g["name"])
                sw_app_s = gw.handle_rpc(
                    {"token": tok, "op": "sweep", "mode": "workflow", "workflow_id": str(app_safe_g["graph_id"])}
                )
                assert sw_app_s["ok"] is True and sw_app_s["broken"] is False and sw_app_s["signals"] == []

                # 3. Stale token reuse vulnerable flow -> MUST detect stale_token_reuse!
                st1 = client.post(f"{base_url}/api/stale/orders", headers={"X-HB-Actor": "user_a"})
                oid_st = st1.json()["order_id"]
                st2 = client.post(
                    f"{base_url}/api/stale/orders/{oid_st}/pay",
                    headers={"X-HB-Actor": "user_a", "If-Match": st1.headers["etag"], "X-CSRF-Token": st1.headers["x-csrf-token"]},
                )
                client.post(
                    f"{base_url}/api/stale/orders/{oid_st}/finalize",
                    headers={"X-HB-Actor": "user_a", "If-Match": st2.headers["etag"], "X-CSRF-Token": st2.headers["x-csrf-token"]},
                )
                stale_g = next(g for g in store.list_workflow_graphs(tid) if "/api/stale/orders" in g["name"])
                sw_stale = gw.handle_rpc(
                    {"token": tok, "op": "sweep", "mode": "workflow", "workflow_id": str(stale_g["graph_id"])}
                )
                assert sw_stale["ok"] is True and "WORKFLOW_BROKEN:stale_token_reuse" in sw_stale["signals"]

                # 4. Standard vulnerable checkout -> detects step_skip, out_of_order_replay, replay_after_revoke, mid_flow_actor_swap
                r1 = client.post(f"{base_url}/api/vuln/orders", headers={"X-HB-Actor": "user_a"})
                oid_v = r1.json()["order_id"]
                client.post(f"{base_url}/api/vuln/orders/{oid_v}/pay", headers={"X-HB-Actor": "user_a"})
                client.post(f"{base_url}/api/vuln/orders/{oid_v}/finalize", headers={"X-HB-Actor": "user_a"})
                vuln_g = next(g for g in store.list_workflow_graphs(tid) if "/api/vuln/orders" in g["name"])
                sw_vuln = gw.handle_rpc(
                    {"token": tok, "op": "sweep", "mode": "workflow", "workflow_id": str(vuln_g["graph_id"])}
                )
                assert sw_vuln["ok"] is True and sw_vuln["broken"] is True
                assert "WORKFLOW_BROKEN:step_skip" in sw_vuln["signals"]
                assert "WORKFLOW_BROKEN:out_of_order_replay" in sw_vuln["signals"]
                assert "WORKFLOW_BROKEN:mid_flow_actor_swap" in sw_vuln["signals"]
                assert "WORKFLOW_BROKEN:replay_after_revoke" in sw_vuln["signals"]

                # 5. Safe checkout decoy & HTTP-200 silent-noop / volatile-timestamp decoy -> 0 false alarms!
                s1 = client.post(f"{base_url}/api/safe/orders", headers={"X-HB-Actor": "user_a"})
                oid_s = s1.json()["order_id"]
                client.post(f"{base_url}/api/safe/orders/{oid_s}/pay", headers={"X-HB-Actor": "user_a"})
                client.post(f"{base_url}/api/safe/orders/{oid_s}/finalize", headers={"X-HB-Actor": "user_a"})
                safe_g = next(g for g in store.list_workflow_graphs(tid) if "/api/safe/orders" in g["name"])
                sw_safe = gw.handle_rpc(
                    {"token": tok, "op": "sweep", "mode": "workflow", "workflow_id": str(safe_g["graph_id"])}
                )
                assert sw_safe["ok"] is True and sw_safe["broken"] is False and sw_safe["signals"] == []

                n1 = client.post(f"{base_url}/api/noop/orders", headers={"X-HB-Actor": "user_a"})
                oid_n = n1.json()["order_id"]
                client.post(f"{base_url}/api/noop/orders/{oid_n}/pay", headers={"X-HB-Actor": "user_a"})
                client.post(f"{base_url}/api/noop/orders/{oid_n}/finalize", headers={"X-HB-Actor": "user_a"})
                noop_g = next(g for g in store.list_workflow_graphs(tid) if "/api/noop/orders" in g["name"])
                sw_noop = gw.handle_rpc(
                    {"token": tok, "op": "sweep", "mode": "workflow", "workflow_id": str(noop_g["graph_id"])}
                )
                assert sw_noop["ok"] is True and sw_noop["broken"] is False and sw_noop["signals"] == []

                # 6. Verify every workflow_breaks record has valid proof_flow_ids in observations
                all_breaks = store.list_workflow_breaks(target_id=tid)
                assert len(all_breaks) >= 7
                for br in all_breaks:
                    fids = json.loads(br["proof_flow_ids_json"])
                    assert isinstance(fids, list) and len(fids) >= 2
                    for fid in fids:
                        assert store.get_observation(fid) is not None, f"missing observation for {fid}"
                    assert br["readback_before_sig"] and br["readback_after_sig"]
                    assert br["readback_before_sig"] != br["readback_after_sig"]
        finally:
            loop.call_soon_threadsafe(holder["stop"].set)
            th.join(timeout=5.0)
    finally:
        srv.shutdown()
        srv.server_close()


def test_workflow_breaker_refuses_self_lockout_and_respects_rate_limit(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    base_url = "http://127.0.0.1:9999"
    tid = _seed_loopback_target(store, tmp_cfg, base_url)
    n1_id, n2_id = new_ulid("wfn_"), new_ulid("wfn_")
    gid = store.upsert_workflow_graph(
        target_id=tid,
        name="POST /api/orders -> POST /logout",
        actors=["user_a"],
        nodes=[
            {
                "node_id": n1_id,
                "step_index": 0,
                "flow_id": "flow_a",
                "actor_profile": "user_a",
                "method": "POST",
                "path_shape": "/api/orders",
                "url": f"{base_url}/api/orders",
                "request_template": {"url": f"{base_url}/api/orders"},
                "readback_hint": {},
            },
            {
                "node_id": n2_id,
                "step_index": 1,
                "flow_id": "flow_b",
                "actor_profile": "user_a",
                "method": "POST",
                "path_shape": "/logout",
                "url": f"{base_url}/logout",
                "request_template": {"url": f"{base_url}/logout"},
                "readback_hint": {},
            },
        ],
        edges=[
            {
                "edge_id": new_ulid("wfe_"),
                "src_node_id": n1_id,
                "dst_node_id": n2_id,
                "edge_kind": "dataflow_id",
                "artifact_class": "dataflow_id",
                "src_locator": "$.id",
                "dst_locator": "$.id",
            }
        ],
    )
    called = []

    def _never_call(a: str, m: str, u: str, b: Any, h: dict[str, str] | None) -> dict[str, Any]:
        called.append((a, m, u))
        return {"ok": True, "status": 200}

    res = WorkflowBreaker(store).sweep_workflow(tid, gid, _never_call)
    assert res["ok"] is False
    assert "self-lockout" in res["error"]
    assert called == []

    # Verify RateAndWafGuard enforces per-host RPS + proportional burst capacity on the gateway
    tok = seed_run(store, run_id="run_rl", target_id=tid, role="web_deep")
    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=lambda m, u, h, b: {"status": 200, "headers": {}, "body": '{"ok":true}', "content_type": "application/json"},
        clock=lambda: 1000.0,  # frozen clock: at max_rps=0.8 burst capacity is 2.0 tokens -> 3rd request must be rate-limited!
        allow_local_fixture_scope=True,
        notifier=lambda *a: None,
    )
    run_row = dict(store.get_run("run_rl") or {})
    r1 = gw._execute_scoped_http(run_row, tid, "user_a", "GET", f"{base_url}/api/orders/ord_1")
    r2 = gw._execute_scoped_http(run_row, tid, "user_a", "GET", f"{base_url}/api/orders/ord_2")
    r3 = gw._execute_scoped_http(run_row, tid, "user_a", "GET", f"{base_url}/api/orders/ord_3")
    assert r1["ok"] is True
    assert r2["ok"] is True
    assert r3["ok"] is False and r3["error"] == "host_rate_limit"
    _ = tok


def _write_gz_flow(path, payload: dict[str, Any]) -> str:
    import gzip

    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps(payload, ensure_ascii=True))
    return str(path)


def test_workflow_stitch_warm_cache_zero_gzip_reads_and_zero_get_decompressions(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: Any
) -> None:
    from hackbot.core.models import Observation
    from hackbot.surfaces.web import workflow as wf_mod

    tid = _seed_loopback_target(store, tmp_cfg, "https://app.example.test")
    flows_dir = tmp_cfg.flows_dir
    flows_dir.mkdir(parents=True, exist_ok=True)

    # Seed 40 GET observations with gzip files — none of these should ever be decompressed.
    for i in range(40):
        fid = f"flow_get_{i:03d}"
        fpath = _write_gz_flow(
            flows_dir / f"{fid}.json.gz",
            {
                "url": f"https://app.example.test/api/items/{i}",
                "method": "GET",
                "request_body": None,
                "request_headers": {"X-Trace": str(i)},
                "response_body": "x" * 4096,
            },
        )
        store.insert_observation(
            Observation(
                flow_id=fid,
                ts=f"2026-01-01T00:00:{i:02d}.000000Z",
                target_id=tid,
                actor_profile="user_a",
                host="app.example.test",
                method="GET",
                path_shape="/api/items/{id}",
                status=200,
                content_type="application/json",
                body_hash="a" * 16,
                body_len=4096,
                entities_json=json.dumps({"auto_ids": []}),
                flow_file_ref=fpath,
                scope_status="in_scope",
            )
        )

    load_calls: list[str | None] = []
    orig_load = wf_mod._load_flow_raw

    def _counting_load(ref: str | None) -> dict[str, Any]:
        load_calls.append(ref)
        return orig_load(ref)

    monkeypatch.setattr(wf_mod, "_load_flow_raw", _counting_load)

    # Record 3 chained mutations via record_step_and_stitch with in-memory metadata.
    steps_spec = [
        (
            "flow_m1",
            "2026-01-01T00:01:01.000000Z",
            "POST",
            "https://app.example.test/api/orders",
            "/api/orders",
            json.dumps({"sku": "widget"}),
            {"X-Client": "web"},
            [{"field": "order_id", "value": "ord_9001"}],
        ),
        (
            "flow_m2",
            "2026-01-01T00:01:02.000000Z",
            "POST",
            "https://app.example.test/api/orders/ord_9001/pay",
            "/api/orders/{id}/pay",
            json.dumps({"amount": 100}),
            {"X-Client": "web"},
            [{"field": "receipt_id", "value": "rcpt_9001"}],
        ),
        (
            "flow_m3",
            "2026-01-01T00:01:03.000000Z",
            "POST",
            "https://app.example.test/api/orders/ord_9001/finalize",
            "/api/orders/{id}/finalize",
            json.dumps({"receipt": "rcpt_9001"}),
            {"X-Client": "web"},
            [],
        ),
    ]

    for fid, ts, method, url, path_shape, req_body, req_headers, auto_ids in steps_spec:
        fpath = _write_gz_flow(
            flows_dir / f"{fid}.json.gz",
            {
                "url": url,
                "method": method,
                "request_body": req_body,
                "request_headers": req_headers,
                "response_body": "BIG_RESPONSE_SHOULD_NOT_BE_CACHED",
            },
        )
        store.insert_observation(
            Observation(
                flow_id=fid,
                ts=ts,
                target_id=tid,
                actor_profile="user_a",
                host="app.example.test",
                method=method,
                path_shape=path_shape,
                status=200,
                content_type="application/json",
                body_hash="b" * 16,
                body_len=32,
                entities_json=json.dumps({"auto_ids": auto_ids}),
                flow_file_ref=fpath,
                scope_status="in_scope",
            )
        )
        wf_mod.record_step_and_stitch(
            store,
            target_id=tid,
            actor="user_a",
            method=method,
            status=200,
            url=url,
            request_body=req_body,
            flow_id=fid,
            path_shape=path_shape,
            request_headers=req_headers,
            auto_ids=auto_ids,
        )

    # Zero gzip reads on warm mutations and zero GET decompressions!
    assert load_calls == []
    graphs_warm = store.list_workflow_graphs(tid)
    assert len(graphs_warm) == 1
    warm_nodes = store.list_workflow_nodes(graphs_warm[0]["graph_id"])
    assert len(warm_nodes) == 3
    assert [n["flow_id"] for n in warm_nodes] == ["flow_m1", "flow_m2", "flow_m3"]
    warm_edges = store.list_workflow_edges(graphs_warm[0]["graph_id"])
    assert len(warm_edges) >= 2

    # Verify cached entries never retain response_body
    hit, cached_entry = wf_mod._cache_get(store, tid, "user_a", "flow_m1")
    assert hit is True and cached_entry is not None
    assert "response_body" not in cached_entry

    # Cold-start equivalence: open a second HuntStore on the same DB file (empty cache)
    # and confirm stitch_from_observations produces identical nodes with only 3 mutation reads (0 GET reads).
    cold_store = HuntStore(tmp_cfg.db_path, config=tmp_cfg)
    try:
        wf_ids = wf_mod.stitch_from_observations(cold_store, tid)
        assert len(wf_ids) == 1
        assert len(load_calls) == 3
        assert all("flow_get_" not in (c or "") for c in load_calls)
        cold_nodes = cold_store.list_workflow_nodes(wf_ids[0])
        assert [n["flow_id"] for n in cold_nodes] == [n["flow_id"] for n in warm_nodes]
        assert [n["url"] for n in cold_nodes] == [n["url"] for n in warm_nodes]

        # Second call on the now-warm cold_store performs 0 additional gzip reads.
        wf_mod.stitch_from_observations(cold_store, tid)
        assert len(load_calls) == 3

        # run_workflow_sweep with workflow_id="auto" also reuses the warm cache (0 extra gzip reads).
        def _dummy_caller(
            actor: str, method: str, url: str, body: Any, extra_headers: dict[str, str] | None = None
        ) -> dict[str, Any]:
            return {"ok": True, "status": 403, "body": '{"error":"forbidden"}', "signals": []}

        res = wf_mod.run_workflow_sweep(cold_store, tid, {"workflow_id": "auto"}, _dummy_caller)
        assert res["ok"] is False
        assert res["status"] == "mint_failed"
        assert res["graph_id"] == wf_ids[0]
        assert res["step_count"] == 3
        assert len(load_calls) == 3
    finally:
        cold_store.close()


def test_workflow_stitch_graphql_read_filter_missing_gz_fallback_and_store_isolation(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Any, monkeypatch: Any
) -> None:
    from hackbot.core.models import Observation
    from hackbot.surfaces.web import workflow as wf_mod

    tid = _seed_loopback_target(store, tmp_cfg, "https://gql.example.test")
    flows_dir = tmp_cfg.flows_dir
    flows_dir.mkdir(parents=True, exist_ok=True)

    # 1. GraphQL read query over POST should be filtered out and negative-cached.
    gql_fid = "flow_gql_read"
    gql_body = json.dumps({"query": "{ viewer { id } }"})
    gql_path = _write_gz_flow(
        flows_dir / f"{gql_fid}.json.gz",
        {
            "url": "https://gql.example.test/graphql",
            "method": "POST",
            "request_body": gql_body,
            "request_headers": {},
        },
    )
    store.insert_observation(
        Observation(
            flow_id=gql_fid,
            ts="2026-01-01T00:00:01.000000Z",
            target_id=tid,
            actor_profile="user_a",
            host="gql.example.test",
            method="POST",
            path_shape="/graphql",
            status=200,
            content_type="application/json",
            body_hash="c" * 16,
            body_len=24,
            entities_json=json.dumps({"auto_ids": [{"field": "id", "value": "usr_42"}]}),
            flow_file_ref=gql_path,
            scope_status="in_scope",
        )
    )

    # 2. Corrupt/missing gzip file should fall back to https://{host}{path_shape}.
    miss1 = "flow_miss_1"
    miss2 = "flow_miss_2"
    store.insert_observation(
        Observation(
            flow_id=miss1,
            ts="2026-01-01T00:00:02.000000Z",
            target_id=tid,
            actor_profile="user_a",
            host="gql.example.test",
            method="POST",
            path_shape="/api/cart",
            status=200,
            content_type="application/json",
            body_hash="d" * 16,
            body_len=20,
            entities_json=json.dumps({"auto_ids": [{"field": "cart_id", "value": "cart_777"}]}),
            flow_file_ref=str(flows_dir / "does_not_exist_1.json.gz"),
            scope_status="in_scope",
        )
    )
    store.insert_observation(
        Observation(
            flow_id=miss2,
            ts="2026-01-01T00:00:03.000000Z",
            target_id=tid,
            actor_profile="user_a",
            host="gql.example.test",
            method="POST",
            path_shape="/api/cart/cart_777/checkout",
            status=200,
            content_type="application/json",
            body_hash="e" * 16,
            body_len=20,
            entities_json=json.dumps({"auto_ids": []}),
            flow_file_ref=str(flows_dir / "does_not_exist_2.json.gz"),
            scope_status="in_scope",
        )
    )

    load_calls: list[str | None] = []
    orig_load = wf_mod._load_flow_raw

    def _counting_load(ref: str | None) -> dict[str, Any]:
        load_calls.append(ref)
        return orig_load(ref)

    monkeypatch.setattr(wf_mod, "_load_flow_raw", _counting_load)

    wf_ids = wf_mod.stitch_from_observations(store, tid)
    assert len(wf_ids) == 1
    assert len(load_calls) == 3

    wf_nodes = store.list_workflow_nodes(wf_ids[0])
    assert [n["flow_id"] for n in wf_nodes] == [miss1, miss2]
    assert wf_nodes[0]["url"] == "https://gql.example.test/api/cart"
    assert wf_nodes[1]["url"] == "https://gql.example.test/api/cart/cart_777/checkout"

    # Second stitch call hits negative cache for gql_fid and positive cache for miss1/miss2 -> 0 reads.
    wf_mod.stitch_from_observations(store, tid)
    assert len(load_calls) == 3

    # 3. Cache isolation across separate HuntStore instances.
    other_store = HuntStore(tmp_path / "other.db", config=tmp_cfg)
    try:
        hit_primary, val_primary = wf_mod._cache_get(store, tid, "user_a", miss1)
        hit_other, val_other = wf_mod._cache_get(other_store, tid, "user_a", miss1)
        assert hit_primary is True and val_primary is not None
        assert hit_other is False and val_other is None
    finally:
        other_store.close()


def test_workflow_step_cache_strips_credentials_and_mutation_window_uses_partial_index(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.surfaces.web import workflow as wf_mod

    tid = _seed_loopback_target(store, tmp_cfg, "https://app.example.test")
    wf_mod._cache_put(
        store,
        tid,
        "user_a",
        "flow_cred",
        {
            "url": "https://app.example.test/api/orders",
            "request_headers": {"Cookie": "sid=s3cr3t", "AUTHORIZATION": "Bearer t0k", "X-Trace": "1"},
        },
    )
    hit, entry = wf_mod._cache_get(store, tid, "user_a", "flow_cred")
    assert hit and entry is not None and entry["request_headers"] == {"X-Trace": "1"}

    plan = " | ".join(
        str(r[3])
        for r in store.conn.execute(
            "EXPLAIN QUERY PLAN SELECT flow_id FROM observations INDEXED BY idx_obs_mutation_2xx_3xx WHERE target_id=? "
            "AND status >= 200 AND status < 400 AND method IN ('POST', 'PUT', 'PATCH', 'DELETE') ORDER BY ts DESC, rowid DESC LIMIT 100",
            (tid,),
        ).fetchall()
    )
    assert "idx_obs_mutation_2xx_3xx" in plan and "TEMP B-TREE" not in plan, plan
