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
    wfs_warm = store.list_workflows(tid)
    assert len(wfs_warm) == 1
    warm_steps = json.loads(wfs_warm[0]["steps_json"])
    assert len(warm_steps) == 3
    assert [s["flow_id"] for s in warm_steps] == ["flow_m1", "flow_m2", "flow_m3"]
    assert warm_steps[0]["produced_ids"] == [{"field": "order_id", "value": "ord_9001"}]
    assert set(warm_steps[1]["consumed_ids"]) == {"ord_9001"}
    assert set(warm_steps[2]["consumed_ids"]) == {"ord_9001", "rcpt_9001"}

    # Verify cached entries never retain response_body
    hit, cached_entry = wf_mod._cache_get(store, tid, "user_a", "flow_m1")
    assert hit is True and cached_entry is not None
    assert "response_body" not in cached_entry

    # Cold-start equivalence: open a second HuntStore on the same DB file (empty cache)
    # and confirm stitch_from_observations produces identical steps with only 3 mutation reads (0 GET reads).
    cold_store = HuntStore(tmp_cfg.db_path, config=tmp_cfg)
    try:
        wf_ids = wf_mod.stitch_from_observations(cold_store, tid, "user_a")
        assert len(wf_ids) == 1
        assert len(load_calls) == 3
        assert all("flow_get_" not in (c or "") for c in load_calls)
        cold_steps = json.loads(cold_store.list_workflows(tid)[0]["steps_json"])
        assert cold_steps == warm_steps

        # Second call on the now-warm cold_store performs 0 additional gzip reads.
        wf_mod.stitch_from_observations(cold_store, tid, "user_a")
        assert len(load_calls) == 3

        # run_workflow_sweep with workflow_id="auto" also reuses the warm cache (0 extra gzip reads).
        def _dummy_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
            return {"ok": True, "status": 403, "body": '{"error":"forbidden"}', "signals": []}

        res = wf_mod.run_workflow_sweep(cold_store, tid, {"workflow_id": "auto"}, _dummy_caller)
        assert res["ok"] is True
        assert res["workflow_id"] == wf_ids[0]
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

    wf_ids = wf_mod.stitch_from_observations(store, tid, "user_a")
    assert len(wf_ids) == 1
    assert len(load_calls) == 3

    wf_steps = json.loads(store.list_workflows(tid)[0]["steps_json"])
    assert [s["flow_id"] for s in wf_steps] == [miss1, miss2]
    assert wf_steps[0]["url"] == "https://gql.example.test/api/cart"
    assert wf_steps[1]["url"] == "https://gql.example.test/api/cart/cart_777/checkout"

    # Second stitch call hits negative cache for gql_fid and positive cache for miss1/miss2 -> 0 reads.
    wf_mod.stitch_from_observations(store, tid, "user_a")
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
        store, tid, "user_a", "flow_cred",
        {"url": "https://app.example.test/api/orders", "request_headers": {"Cookie": "sid=s3cr3t", "AUTHORIZATION": "Bearer t0k", "X-Trace": "1"}},
    )
    hit, entry = wf_mod._cache_get(store, tid, "user_a", "flow_cred")
    assert hit and entry is not None and entry["request_headers"] == {"X-Trace": "1"}

    plan = " | ".join(
        str(r[3])
        for r in store.conn.execute(
            "EXPLAIN QUERY PLAN SELECT flow_id FROM observations INDEXED BY idx_obs_mutation_2xx WHERE target_id=? AND actor_profile=? "
            "AND status >= 200 AND status < 300 AND method IN ('POST', 'PUT', 'PATCH', 'DELETE') ORDER BY ts DESC, rowid DESC LIMIT 50",
            (tid, "user_a"),
        ).fetchall()
    )
    assert "idx_obs_mutation_2xx" in plan and "TEMP B-TREE" not in plan, plan
