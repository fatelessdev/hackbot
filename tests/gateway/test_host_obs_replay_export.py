"""Tests for host-side `hb obs`, HAR 1.2 & cURL export, SQLite FTS5 `observations_fts` search,
`hb req --from-flow` scoped proxy replay, and Hackbot HQ HTTP transcript viewer."""

from __future__ import annotations

import asyncio
import gzip
import json
import shlex
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.flows import FTS_MAX_BODY_CHARS, build_curl_command, build_har_archive, strip_hop_by_hop_headers
from hackbot.core.models import Observation, Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, new_ulid, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import hq
from hackbot.surfaces.web.proxy import WebScopeProxy
from tests.seed import seed_run, seed_web_target


def _write_flow_gz(
    cfg: HackbotConfig,
    flow_id: str,
    *,
    url: str,
    method: str = "GET",
    actor: str = "user_a",
    status: int = 200,
    content_type: str = "application/json",
    request_headers: dict[str, str] | None = None,
    request_body: str | None = None,
    response_headers: dict[str, str] | None = None,
    response_body: str = '{"ok":true}',
) -> Path:
    cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    fpath = cfg.flows_dir / f"{flow_id}.json.gz"
    payload = {
        "actor": actor,
        "via": "web_proxy",
        "url": url,
        "method": method,
        "status": status,
        "content_type": content_type,
        "request_headers": request_headers or {},
        "request_body": request_body,
        "response_headers": response_headers or {"Content-Type": content_type},
        "response_body": response_body,
    }
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps(payload, ensure_ascii=True))
    return fpath


def _insert_flow(
    store: HuntStore,
    cfg: HackbotConfig,
    tid: str,
    flow_id: str,
    *,
    ts: str | None = None,
    url: str = "https://api.example.com/v1/items",
    method: str = "GET",
    actor: str = "user_a",
    status: int = 200,
    content_type: str = "application/json",
    request_headers: dict[str, str] | None = None,
    request_body: str | None = None,
    response_headers: dict[str, str] | None = None,
    response_body: str = '{"ok":true}',
) -> Path:
    fpath = _write_flow_gz(
        cfg,
        flow_id,
        url=url,
        method=method,
        actor=actor,
        status=status,
        content_type=content_type,
        request_headers=request_headers,
        request_body=request_body,
        response_headers=response_headers,
        response_body=response_body,
    )
    from urllib.parse import urlparse

    pu = urlparse(url)
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=ts or utc_now_iso(),
            target_id=tid,
            actor_profile=actor,
            host=pu.hostname or "api.example.com",
            method=method,
            path_shape=pu.path or "/",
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
    return fpath


def test_host_obs_list_get_and_export_without_cap_token(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Operators on the host run `hb obs list`, `get` (`--max-body`, `--full`), and `export` (`har`/`curl`) without HB_CAP_TOKEN."""
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.setenv("HACKBOT_VAR_DIR", str(tmp_cfg.var_dir))
    monkeypatch.setenv("HACKBOT_WORK_DIR", str(tmp_cfg.work_dir))
    monkeypatch.setenv("HACKBOT_DB_PATH", str(tmp_cfg.db_path))
    monkeypatch.setattr(hb, "get_config", lambda: tmp_cfg)
    _prog, tid = seed_web_target(store)

    big_req = '{"payload":"' + ("R" * 40_000) + '"}'
    big_resp = '{"secret_field":"' + ("S" * 45_000) + '","token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigval123"}'
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_big_1",
        url="https://api.example.com/v1/export-me?api_key=supersecret123&page=1",
        method="POST",
        actor="user_a",
        status=201,
        request_headers={
            "Host": "api.example.com",
            "Content-Type": "application/json",
            "Authorization": "Bearer super-secret-bearer-token",
            "Cookie": "sid=topsecretcookie",
            "X-Trace-Id": "trace-alpha-999",
        },
        request_body=big_req,
        response_headers={
            "Content-Type": "application/json",
            "X-Server-Tag": "canary-hdr-777",
            "Set-Cookie": "session=respsecret; HttpOnly",
        },
        response_body=big_resp,
    )

    # 1. Host `hb obs list` without --target (auto-resolves single active target) and without HB_CAP_TOKEN
    cl = hb.HbClient(config=tmp_cfg)
    assert cl.cap_token is None
    res_list = hb.dispatch(hb.build_parser().parse_args(["obs", "list", "--header-grep", "canary-hdr-777"]), cl, tmp_cfg)
    assert res_list["ok"] is True
    assert res_list["scanned_truncated"] is False
    assert [r["flow_id"] for r in res_list["observations"]] == ["flow_big_1"]

    # 2. Host `hb obs get` default truncates at 32 KiB; `--max-body` and `--full` override it
    res_default = hb.dispatch(hb.build_parser().parse_args(["obs", "get", "flow_big_1"]), cl, tmp_cfg)
    assert res_default["ok"] is True
    assert res_default["flow"]["body_truncated"] is True
    assert len(res_default["flow"]["response_body"]) == 32_768

    res_40k = hb.dispatch(hb.build_parser().parse_args(["obs", "get", "flow_big_1", "--max-body", "40000"]), cl, tmp_cfg)
    assert res_40k["ok"] is True
    assert len(res_40k["flow"]["response_body"]) == 40_000
    assert res_40k["flow"]["body_truncated"] is True

    res_full = hb.dispatch(hb.build_parser().parse_args(["obs", "get", "flow_big_1", "--full"]), cl, tmp_cfg)
    assert res_full["ok"] is True
    assert res_full["flow"]["body_truncated"] is False
    assert res_full["flow"]["request_body"] == big_req
    assert res_full["flow"]["response_body"] == big_resp

    # 3. Host `hb obs export --format har` produces valid HAR 1.2 JSON with full un-truncated bodies
    har_res = hb.dispatch(hb.build_parser().parse_args(["obs", "export", "flow_big_1", "--format", "har"]), cl, tmp_cfg)
    assert har_res["log"]["version"] == "1.2"
    assert len(har_res["log"]["entries"]) == 1
    entry = har_res["log"]["entries"][0]
    assert entry["request"]["method"] == "POST"
    assert entry["request"]["postData"]["text"] == big_req
    assert entry["response"]["content"]["text"] == big_resp
    assert entry["response"]["status"] == 201

    # 4. Host `hb obs export --format har --redact --out <file>` scrubs secrets cleanly
    har_file = tmp_path / "redacted.har"
    har_out = hb.dispatch(
        hb.build_parser().parse_args(["obs", "export", "flow_big_1", "--format", "har", "--redact", "--out", str(har_file)]),
        cl,
        tmp_cfg,
    )
    assert har_out["ok"] is True and har_out["redacted"] is True and har_file.is_file()
    har_text = har_file.read_text(encoding="utf-8")
    assert "super-secret-bearer-token" not in har_text
    assert "topsecretcookie" not in har_text
    assert "respsecret" not in har_text
    assert "sigval123" not in har_text
    assert "[REDACTED]" in har_text

    # 5. Host `hb obs export --format curl` outputs runnable POSIX shell-escaped cURL command
    rc = hb.main(["obs", "export", "flow_big_1", "--format", "curl"])
    assert rc == 0
    curl_stdout = capsys.readouterr().out.strip()
    assert curl_stdout.startswith("curl -X POST ")
    tokens = shlex.split(curl_stdout)
    assert "curl" == tokens[0]
    assert "-X" in tokens and "POST" in tokens
    assert "--data-raw" in tokens and big_req in tokens
    assert "https://api.example.com/v1/export-me?api_key=supersecret123&page=1" in tokens
    # Hop-by-hop Host header must not be emitted in cURL
    assert not any(t.lower().startswith("host:") for t in tokens)


def test_fts5_search_beyond_1500_flows_with_backfill_and_binary_skip(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """`observations_fts` indexes headers/bodies, skips binary MIME types, backfills legacy rows, and searches >1,500 flows without truncation."""
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_fts", target_id=tid, role="web_deep")

    # Early needle flow at index 0 (older than 1,600 newer flows)
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_needle_early",
        ts="2026-12-01T00:00:00.000000Z",
        url="https://api.example.com/v1/legacy-secret",
        request_headers={"X-Special-Canary": "needle-hdr-alpha"},
        response_headers={"X-Resp-Marker": "resp-marker-omega"},
        response_body='{"flag":"deep_body_needle_xyz"}',
    )

    # Binary PNG flow should NOT have its binary body indexed in observations_fts
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_binary_png",
        ts="2026-12-01T00:00:01.000000Z",
        url="https://api.example.com/static/logo.png",
        content_type="image/png",
        response_headers={"Content-Type": "image/png", "X-Img-Hdr": "png-header-ok"},
        response_body="PNG_BINARY_SENTINEL_SHOULD_NOT_INDEX",
    )

    # Simulate a legacy pre-migration unindexed row (fts_indexed = 0, removed from observations_fts)
    store.conn.execute("DELETE FROM observations_fts WHERE flow_id=?", ("flow_needle_early",))
    store.conn.execute("UPDATE observations SET fts_indexed=0 WHERE flow_id=?", ("flow_needle_early",))
    store.conn.commit()

    # Insert 1,600 newer noise rows directly in a batch so the early needle is past the old 1,500 cap
    noise_rows = [
        (
            f"flow_noise_{i:04d}",
            f"2026-12-02T{i // 3600:02d}:{(i % 3600) // 60:02d}:{i % 60:02d}.000000Z",
            tid,
            "user_a",
            "api.example.com",
            "GET",
            f"/v1/noise/{i}",
            200,
            "application/json",
            f"h{i}",
            12,
            "",
            "{}",
            "in_scope",
            0,
            1,
        )
        for i in range(1600)
    ]
    store.conn.executemany(
        """
        INSERT INTO observations(
            flow_id, ts, target_id, actor_profile, host, method, path_shape,
            status, content_type, body_hash, body_len, flow_file_ref,
            entities_json, scope_status, unreliable, fts_indexed
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        noise_rows,
    )
    store.conn.commit()

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"})

    # Body grep finds early needle past 1,600 flows via lazy backfill + FTS5 with scanned_truncated=False
    res_body = gw.handle_rpc({"token": tok, "op": "obs", "action": "list", "body_grep": "deep_body_needle_xyz"})
    assert res_body["ok"] is True
    assert res_body["scanned_truncated"] is False
    assert [r["flow_id"] for r in res_body["observations"]] == ["flow_needle_early"]

    # Header grep finds request and response headers past 1,600 flows with scanned_truncated=False
    res_req_hdr = gw.handle_rpc({"token": tok, "op": "obs", "action": "list", "header_grep": "needle-hdr-alpha"})
    assert res_req_hdr["ok"] is True
    assert res_req_hdr["scanned_truncated"] is False
    assert [r["flow_id"] for r in res_req_hdr["observations"]] == ["flow_needle_early"]

    res_resp_hdr = gw.handle_rpc({"token": tok, "op": "obs", "action": "list", "header_grep": "resp-marker-omega"})
    assert res_resp_hdr["ok"] is True
    assert [r["flow_id"] for r in res_resp_hdr["observations"]] == ["flow_needle_early"]

    # Binary response body was skipped from FTS5, while its headers remain searchable
    fts_png = store.get_observation_fts("flow_binary_png")
    assert fts_png is not None
    assert fts_png["resp_body"] == ""
    assert "png-header-ok" in fts_png["resp_headers"]


def test_sandbox_isolation_preserves_role_redaction(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """Sandboxed `final_gate` agents cannot bypass secret redaction or `scoped_flows` isolation via `obs get --full` or `obs export`."""
    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_h_red", target_id=tid, role="web_deep")
    tok_fg = seed_run(store, run_id="run_fg_red", target_id=tid, role="final_gate")
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_sec_1",
        url="https://api.example.com/v1/me",
        request_headers={"Authorization": "Bearer live-secret-tok-999", "Cookie": "sid=live-cookie-999"},
        response_headers={"Set-Cookie": "sid=new-cookie-999"},
        response_body='{"api_key":"sk-live-secret-1234567890abcdef","user":"alice"}',
    )
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_sec_unrelated",
        url="https://api.example.com/v1/other",
        request_headers={"Authorization": "Bearer other-secret-tok-111"},
        response_body='{"user":"bob"}',
    )
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_h_red"),
        title="Secret redaction candidate",
        locations=["GET /v1/me"],
        shipped_version="live",
        attacker_story="Cited flow flow_sec_1",
    )
    store.set_current_cand("run_fg_red", cid)

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"})
    g = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "get", "flow_id": "flow_sec_1", "full": True})
    assert g["ok"] is True
    blob = json.dumps(g)
    assert "live-secret-tok-999" not in blob
    assert "live-cookie-999" not in blob
    assert "sk-live-secret-1234567890abcdef" not in blob

    ex = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "export", "flow_ids": ["flow_sec_1"], "format": "curl", "redact": False})
    assert ex["ok"] is True and ex["redacted"] is True
    assert "live-secret-tok-999" not in ex["curl"]
    assert "live-cookie-999" not in ex["curl"]

    # Unrelated flow outside assigned candidate's cited flows must be denied for both get and export
    g_denied = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "get", "flow_id": "flow_sec_unrelated"})
    assert g_denied["ok"] is False and "isolation" in g_denied["error"].lower()
    ex_denied = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "export", "flow_ids": ["flow_sec_unrelated"], "format": "har"})
    assert ex_denied["ok"] is False and "isolation" in ex_denied["error"].lower()
    assert ex_denied["denied"] == ["flow_sec_unrelated"]


def test_req_from_flow_replays_through_web_scope_proxy_with_overrides(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`hb req --from-flow <flow_id>` loads stored flow, strips hop-by-hop headers, applies overrides, routes through WebScopeProxy, and records a new flow_id."""
    received: list[dict[str, Any]] = []

    class _EchoHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(n).decode("utf-8", errors="replace") if n else ""
            received.append(
                {
                    "method": "POST",
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
            )
            resp = json.dumps({"replayed": True, "echo": body}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def do_PUT(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(n).decode("utf-8", errors="replace") if n else ""
            received.append(
                {
                    "method": "PUT",
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
            )
            resp = json.dumps({"replayed": True, "verb": "PUT", "echo": body}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: Any) -> None:
            return

    httpd = HTTPServer(("127.0.0.1", 0), _EchoHandler)
    port = httpd.server_address[1]
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_http.start()

    base_url = f"http://127.0.0.1:{port}"
    now = utc_now_iso()
    pid, tid = new_ulid("prg_"), new_ulid("tgt_")
    shared = tmp_cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    scope_obj = {"include": [base_url], "exclude": []}
    store.upsert_program(
        Program(
            program_id=pid,
            handle="local-replay",
            platform="hackerone",
            scope_json=json.dumps(scope_obj),
            approved_scope_hash=compute_scope_hash(scope_obj),
            approved_by="operator",
            anti_ai_status="allowed",
            max_rps=10.0,
            updated_at=now,
        )
    )
    store.upsert_target(
        Target(
            target_id=tid,
            program_id=pid,
            campaign_mode="bounty_ev",
            source_path="",
            surface_type="web",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    store.save_session(tid, "user_b", cookies={"sid": "user_b_cookie"}, headers={"Authorization": "Bearer user_b_jwt"})

    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_orig_1",
        url=f"{base_url}/api/items",
        method="POST",
        actor="user_a",
        request_headers={
            "Host": "wrong-stale-host.invalid",
            "Content-Length": "9999",
            "Transfer-Encoding": "chunked",
            "Connection": "keep-alive",
            "X-Orig": "keep-me",
            "X-Override": "old-val",
            "Content-Type": "application/json",
        },
        request_body='{"item":"original"}',
    )

    loop = asyncio.new_event_loop()
    proxy = WebScopeProxy(store, tmp_cfg, tid, host="127.0.0.1", port=0, allow_local_fixture_scope=True)
    proxy_ready = threading.Event()
    proxy_info: dict[str, Any] = {}

    def _run_proxy() -> None:
        asyncio.set_event_loop(loop)
        info = loop.run_until_complete(proxy.start())
        proxy_info.update(info)
        proxy_ready.set()
        loop.run_forever()

    t_proxy = threading.Thread(target=_run_proxy, daemon=True)
    t_proxy.start()
    assert proxy_ready.wait(timeout=5.0)

    try:
        monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
        monkeypatch.setenv("HTTP_PROXY", proxy_info["proxy_url"])
        monkeypatch.setenv("HTTPS_PROXY", proxy_info["proxy_url"])
        cl = hb.HbClient(config=tmp_cfg)
        args = hb.build_parser().parse_args(
            [
                "req",
                "--from-flow",
                "flow_orig_1",
                "-X",
                "PUT",
                "-H",
                "X-Override: new-val",
                "--json",
                '{"item":"mutated"}',
                "--actor",
                "user_b",
            ]
        )
        res = hb.dispatch(args, cl, tmp_cfg)
        assert res["ok"] is True, res
        assert res["replayed_from"] == "flow_orig_1"
        assert res["flow_id"] and res["flow_id"] != "flow_orig_1"
        assert res["status"] == 200
        assert res["method"] == "PUT"
        assert res["actor"] == "user_b"
        assert store.get_observation(res["flow_id"]) is not None

        assert len(received) == 1
        req_seen = received[0]
        assert req_seen["method"] == "PUT"
        assert req_seen["headers"].get("x-orig") == "keep-me"
        assert req_seen["headers"].get("x-override") == "new-val"
        # Proxy injected user_b session credentials
        assert "user_b_cookie" in req_seen["headers"].get("cookie", "")
        assert req_seen["body"] == '{"item":"mutated"}'
        # Stale hop-by-hop Content-Length=9999 was stripped and recomputed accurately
        assert int(req_seen["headers"]["content-length"]) == len('{"item":"mutated"}')
    finally:
        asyncio.run_coroutine_threadsafe(proxy.stop(), loop).result(timeout=3.0)
        loop.call_soon_threadsafe(loop.stop)
        t_proxy.join(timeout=3.0)
        loop.close()
        httpd.shutdown()
        httpd.server_close()


def test_hq_finding_detail_enriches_web_proof_flows_and_luau_has_viewer(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """`hq.finding_detail()` resolves proof/control flows with 8 KiB preview cap and cURL, and `finding.luau` renders FlowCard + Copy as cURL."""
    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_w_deep", target_id=tid, role="web_deep")
    seed_run(store, run_id="run_w_fg", target_id=tid, role="final_gate")

    large_resp = "A" * 10_000
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_proof_hq",
        url="https://api.example.com/v1/admin/users",
        method="POST",
        actor="user_b",
        status=200,
        request_headers={"Content-Type": "application/json", "X-Custom": "proof-hdr"},
        request_body='{"role":"admin"}',
        response_headers={"Content-Type": "application/json", "X-Resp": "leaked"},
        response_body=large_resp,
    )
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_ctrl_hq",
        url="https://api.example.com/v1/admin/users",
        method="POST",
        actor="unauth",
        status=403,
        response_body='{"error":"forbidden"}',
    )

    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_w_deep"),
        title="Broken access control on admin users",
        locations=["POST /v1/admin/users"],
        shipped_version="live",
        attacker_story="user_b accesses admin endpoint",
    )
    store.add_verdict(
        cand_id=cid,
        run=store.get_run("run_w_fg"),
        verdict="proved",
        reason="Confirmed 200 vs 403 control",
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        cwe="CWE-862",
        proof_artifacts_json=json.dumps(
            {
                "proof_flows": ["flow_proof_hq"],
                "control_flows": ["flow_ctrl_hq"],
            }
        ),
    )

    fd = hq.finding_detail(store, cid, tmp_cfg)
    assert fd["ok"] is True
    wp = fd["verdicts"][-1]["web_proof"]
    assert wp["proof_flows"] == ["flow_proof_hq"]
    assert wp["control_flows"] == ["flow_ctrl_hq"]
    assert len(wp["proof_flow_details"]) == 1
    assert len(wp["control_flow_details"]) == 1

    pf = wp["proof_flow_details"][0]
    assert pf["found"] is True
    assert pf["method"] == "POST"
    assert pf["url"] == "https://api.example.com/v1/admin/users"
    assert pf["status"] == 200
    assert pf["request_headers"]["X-Custom"] == "proof-hdr"
    assert pf["response_headers"]["X-Resp"] == "leaked"
    assert pf["response_body_truncated"] is True
    assert len(pf["response_body"]) == hq.HQ_FLOW_PREVIEW_CAP
    assert pf["curl"].startswith("curl -X POST ")
    assert "--data-raw" in pf["curl"]

    cf = wp["control_flow_details"][0]
    assert cf["found"] is True and cf["status"] == 403 and cf["response_body_truncated"] is False

    # Verify hq-plugin/finding.luau coordinates FlowCard + Copy as cURL cleanly inside PR #42's tabbed `Proofs & Flows` view
    luau_src = (Path(__file__).resolve().parents[2] / "hq-plugin" / "finding.luau").read_text(encoding="utf-8")
    assert 'require("@ds/tabs")' in luau_src
    assert 'label = "Report"' in luau_src
    assert 'label = "Proofs & Flows"' in luau_src
    assert 'label = "Artifacts & Chain"' in luau_src
    assert "proof_flow_details" in luau_src
    assert "control_flow_details" in luau_src
    assert "Copy as cURL" in luau_src
    assert "ui.clipboard.write" in luau_src
    assert "FlowCard" in luau_src
    # FlowCard must live inside proofs_tab (Proofs & Flows tab), not duplicated in verdict_card or report_tab
    verdict_section = luau_src.split("local function verdict_card", 1)[1].split("local SECRET_LABELS", 1)[0]
    report_section = luau_src.split("local function report_tab", 1)[1].split("local function proofs_tab", 1)[0]
    proofs_section = luau_src.split("local function proofs_tab", 1)[1].split("local function artifacts_tab", 1)[0]
    assert "FlowCard" not in verdict_section
    assert "FlowCard" not in report_section
    assert "FlowCard" in proofs_section

    # Deleting the target must also purge observations_fts rows cleanly (no orphaned FTS5 index entries)
    assert store.get_observation_fts("flow_proof_hq") is not None
    del_res = store.delete_target(tid)
    assert del_res["deleted_counts"]["observations_fts"] >= 2
    assert store.get_observation_fts("flow_proof_hq") is None
    assert store.get_observation_fts("flow_ctrl_hq") is None


def test_unified_secret_redaction_on_har_and_curl_exports_and_header_grep(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """`--redact` HAR/cURL exports use unified `core.redact` across URLs, credential headers, form bodies, and PEM keys, and `final_gate` cannot grep raw credential headers."""
    _prog, tid = seed_web_target(store)
    tok_fg = seed_run(store, run_id="run_fg_hdr", target_id=tid, role="final_gate")

    pem_key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtokenbody123\n-----END RSA PRIVATE KEY-----"
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_redact_all",
        url="https://alice:urlpass99@api.example.com/v1/login?api_key=UrlKeySecret77&page=2",
        method="POST",
        actor="user_a",
        status=200,
        request_headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": "Bearer auth-secret-val-888",
            "Proxy-Authorization": "Basic cHJveHk6c2VjcmV0",
            "X-Api-Key": "sk_live_0123456789abcdef012345",
            "Cookie": "sid=cookie-secret-555",
            "X-Safe-Header": "visible-hdr-ok",
        },
        request_body="user=alice&password=FormPassword99&csrf_token=CsrfSecret44",
        response_headers={"Content-Type": "text/plain"},
        response_body=f"ok\n{pem_key}\nAKIAIOSFODNN7EXAMPLE\n",
    )

    cl = hb.HbClient(config=tmp_cfg)
    har_res = hb.dispatch(
        hb.build_parser().parse_args(["obs", "export", "flow_redact_all", "--format", "har", "--redact"]),
        cl,
        tmp_cfg,
    )
    har_text = json.dumps(har_res)
    for leaked in (
        "urlpass99",
        "UrlKeySecret77",
        "auth-secret-val-888",
        "cHJveHk6c2VjcmV0",
        "sk_live_0123456789abcdef012345",
        "cookie-secret-555",
        "FormPassword99",
        "CsrfSecret44",
        "MIIEowIBAAKCAQEAtokenbody123",
        "AKIAIOSFODNN7EXAMPLE",
    ):
        assert leaked not in har_text, f"HAR --redact leaked {leaked}"
    assert "page=2" in har_text
    assert "user=alice" in har_text
    assert "visible-hdr-ok" in har_text
    assert "[REDACTED_PRIVATE_KEY]" in har_text

    curl_res = hb.dispatch(
        hb.build_parser().parse_args(["obs", "export", "flow_redact_all", "--format", "curl", "--redact"]),
        cl,
        tmp_cfg,
    )
    curl_cmd = curl_res["_raw_stdout"]
    for leaked in (
        "urlpass99",
        "UrlKeySecret77",
        "auth-secret-val-888",
        "cHJveHk6c2VjcmV0",
        "sk_live_0123456789abcdef012345",
        "cookie-secret-555",
        "FormPassword99",
        "CsrfSecret44",
    ):
        assert leaked not in curl_cmd, f"cURL --redact leaked {leaked}"
    assert "page=2" in curl_cmd
    assert "user=alice" in curl_cmd

    # final_gate must not match redacted credential header values or see observations/FTS5 matches outside scoped_flows
    seed_run(store, run_id="run_h_hdr", target_id=tid, role="web_deep")
    _insert_flow(
        store,
        tmp_cfg,
        tid,
        "flow_unrelated_hdr",
        url="https://api.example.com/v1/unrelated",
        method="GET",
        actor="user_a",
        status=200,
        request_headers={"X-Safe-Header": "visible-hdr-ok"},
        response_headers={"Content-Type": "text/plain"},
        response_body="unrelated-fts-secret-marker-777",
    )
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_h_hdr"),
        title="Header grep redaction candidate",
        locations=["POST /v1/login"],
        shipped_version="live",
        attacker_story="Cited flow flow_redact_all",
    )
    store.set_current_cand("run_fg_hdr", cid)

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"})
    fg_leak = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "header_grep": "auth-secret-val-888"})
    assert fg_leak["ok"] is True and fg_leak["observations"] == []
    fg_safe = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "header_grep": "visible-hdr-ok"})
    assert fg_safe["ok"] is True and [r["flow_id"] for r in fg_safe["observations"]] == ["flow_redact_all"]
    fg_unrel = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "body_grep": "unrelated-fts-secret-marker-777"})
    assert fg_unrel["ok"] is True and fg_unrel["observations"] == []
    fg_all = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "limit": 20})
    assert fg_all["ok"] is True and [r["flow_id"] for r in fg_all["observations"]] == ["flow_redact_all"]

    # Direct list_obs_flows with FTS5 enabled (redact_secrets=False) also intersects FTS5 candidates with scoped_flows
    from hackbot.gateway.server import list_obs_flows

    scoped_fts_hdr = list_obs_flows(
        store,
        tid,
        {"header_grep": "visible-hdr-ok"},
        redact_secrets=False,
        scoped_flows={"flow_redact_all"},
    )
    assert scoped_fts_hdr["ok"] is True
    assert [r["flow_id"] for r in scoped_fts_hdr["observations"]] == ["flow_redact_all"]
    scoped_fts_body = list_obs_flows(
        store,
        tid,
        {"body_grep": "unrelated-fts-secret-marker-777"},
        redact_secrets=False,
        scoped_flows={"flow_redact_all"},
    )
    assert scoped_fts_body["ok"] is True
    assert scoped_fts_body["observations"] == []

