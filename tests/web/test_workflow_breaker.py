"""T4.3 tests: Add-On A (Automatic Workflow State-Machine Breaker) — passive multi-step stitching,
vulnerable 3-step checkout Step-Skip + Mid-Flow Actor Swap detection (`WORKFLOW_BROKEN:*`),
and 0 false alarms on BOTH a 403 state-guarded decoy AND an HTTP-200 silent-noop decoy."""

from __future__ import annotations

import json
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, utc_now_iso
from hackbot.gateway.server import GatewayHandler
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
    """Starts a real loopback HTTP server with 3 multi-step workflows:
    1. `/api/vuln/orders`  — Vulnerable: finalize skips `paid` check AND skips owner/auth check!
    2. `/api/safe/orders`  — Hardened decoy: enforces auth, owner, paid==True, and single-pay idempotency!
    3. `/api/noop/orders`  — Silent-200 noop decoy: finalize returns 200 `{"ok":true,"updated":0}` without changing state!
    """
    state: dict[str, dict[str, dict[str, Any]]] = {"vuln": {}, "safe": {}, "noop": {}}
    counter = [0]

    class LabHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _actor(self) -> str:
            return (self.headers.get("X-Actor") or "unauth").strip()

        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            m = re.match(r"^/api/(vuln|safe|noop)/orders/([A-Za-z0-9_-]+)$", self.path)
            if not m:
                self._send_json(404, {"error": "not found"})
                return
            kind, oid = m.group(1), m.group(2)
            rec = state[kind].get(oid)
            if not rec:
                self._send_json(404, {"error": "missing"})
                return
            self._send_json(200, rec)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(length) if length else b""
            actor = self._actor()

            # Step 1: Create draft order
            m1 = re.match(r"^/api/(vuln|safe|noop)/orders$", self.path)
            if m1:
                kind = m1.group(1)
                counter[0] += 1
                oid = f"ord_{kind}_{counter[0]}"
                rec = {"order_id": oid, "owner": actor, "paid": False, "status": "draft", "pay_count": 0}
                state[kind][oid] = rec
                self._send_json(201, rec)
                return

            # Step 2: Pay order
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
                    self._send_json(200, {"ok": True, "updated": 0})
                    return
                rec["paid"] = True
                rec["pay_count"] += 1
                self._send_json(200, rec)
                return

            # Step 3: Finalize order
            m3 = re.match(r"^/api/(vuln|safe|noop)/orders/([A-Za-z0-9_-]+)/finalize$", self.path)
            if m3:
                kind, oid = m3.group(1), m3.group(2)
                rec = state[kind].get(oid)
                if not rec:
                    self._send_json(404, {"error": "missing"})
                    return
                if kind == "vuln":
                    # BUG: missing `paid` check AND missing owner/auth check!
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
                # noop decoy: returns HTTP 200 with updated=0 and leaves state unchanged if unpaid/wrong actor!
                if actor != rec["owner"] or not rec["paid"]:
                    self._send_json(200, {"ok": True, "updated": 0})
                    return
                rec["status"] = "finalized"
                self._send_json(200, rec)
                return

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
    return tid


def test_workflow_breaker_stitches_and_detects_step_skip_and_ignores_guarded_and_noop_decoys(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    import asyncio
    import threading
    import httpx
    from hackbot.surfaces.web.proxy import WebScopeProxy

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

        # Start transparent WebScopeProxy -> native httpx traffic passively stitches 3-step workflows!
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
                # 1. Walk vulnerable 3-step checkout natively via proxy -> passive stitching creates workflow!
                r1 = client.post(f"{base_url}/api/vuln/orders", headers={"X-HB-Actor": "user_a"})
                oid_v = r1.json()["order_id"]
                client.post(f"{base_url}/api/vuln/orders/{oid_v}/pay", headers={"X-HB-Actor": "user_a"})
                client.post(f"{base_url}/api/vuln/orders/{oid_v}/finalize", headers={"X-HB-Actor": "user_a"})

                wfs = store.list_workflows(tid)
                vuln_wf = next(w for w in wfs if "/api/vuln/orders" in w["name"])
                assert len(json.loads(vuln_wf["steps_json"])) == 3

                # Run `hb sweep workflow <wf_id>` -> MUST detect step_skip, replay_after_revoke, and mid_flow_actor_swap!
                sw_vuln = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "workflow", "workflow_id": vuln_wf["workflow_id"]})
                assert sw_vuln["ok"] is True and sw_vuln["broken"] is True
                assert "WORKFLOW_BROKEN:step_skip" in sw_vuln["signals"]
                assert "WORKFLOW_BROKEN:mid_flow_actor_swap" in sw_vuln["signals"]
                assert "WORKFLOW_BROKEN:replay_after_revoke" in sw_vuln["signals"]

                # 2. Walk properly state-guarded decoy -> 0 false alarms!
                s1 = client.post(f"{base_url}/api/safe/orders", headers={"X-HB-Actor": "user_a"})
                oid_s = s1.json()["order_id"]
                client.post(f"{base_url}/api/safe/orders/{oid_s}/pay", headers={"X-HB-Actor": "user_a"})
                client.post(f"{base_url}/api/safe/orders/{oid_s}/finalize", headers={"X-HB-Actor": "user_a"})

                safe_wf = next(w for w in store.list_workflows(tid) if "/api/safe/orders" in w["name"])
                sw_safe = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "workflow", "workflow_id": safe_wf["workflow_id"]})
                assert sw_safe["ok"] is True and sw_safe["broken"] is False and sw_safe["signals"] == []

                # 3. Walk HTTP-200 silent-noop decoy -> 0 false alarms!
                n1 = client.post(f"{base_url}/api/noop/orders", headers={"X-HB-Actor": "user_a"})
                oid_n = n1.json()["order_id"]
                client.post(f"{base_url}/api/noop/orders/{oid_n}/pay", headers={"X-HB-Actor": "user_a"})
                client.post(f"{base_url}/api/noop/orders/{oid_n}/finalize", headers={"X-HB-Actor": "user_a"})

                noop_wf = next(w for w in store.list_workflows(tid) if "/api/noop/orders" in w["name"])
                sw_noop = gw.handle_rpc({"token": tok, "op": "sweep", "mode": "workflow", "workflow_id": noop_wf["workflow_id"]})
                assert sw_noop["ok"] is True and sw_noop["broken"] is False and sw_noop["signals"] == []
        finally:
            loop.call_soon_threadsafe(holder["stop"].set)
            th.join(timeout=5.0)
    finally:
        srv.shutdown()
        srv.server_close()
