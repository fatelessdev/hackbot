"""End-to-end tests for unified session lifecycle, JWT expiry, auto-pause guard, and Hackbot HQ credential manager."""

from __future__ import annotations

import asyncio
import base64
import gzip
import io
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation
from hackbot.core.store import HuntStore
from hackbot.core.util import safe_json_loads, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import hq
from hackbot.surfaces.web.jwt_proto import describe_session_auth
from hackbot.surfaces.web.proxy import WebScopeProxy
from tests.seed import seed_run, seed_web_target


def _make_jwt(payload: dict[str, Any], header: dict[str, Any] | None = None) -> str:
    hdr = header or {"alg": "RS256", "typ": "JWT", "kid": "k1"}

    def _b64(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{_b64(hdr)}.{_b64(payload)}.fake_sig_secret_xyz"


class _StubAuthServer:
    """Local HTTP server whose /api/me endpoint returns 200 for valid_token and 401 otherwise."""

    def __init__(self) -> None:
        self.valid_token = "tok_initial_ok"
        self.valid_cookie = "sid_initial_ok"
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                auth = self.headers.get("Authorization", "")
                cookie = self.headers.get("Cookie", "")
                ok_auth = (parent.valid_token and f"Bearer {parent.valid_token}" == auth) or (
                    parent.valid_cookie and f"session_id={parent.valid_cookie}" in cookie
                )
                if ok_auth:
                    body = json.dumps({"ok": True, "user": "alice"}).encode("utf-8")
                    self.send_response(200)
                else:
                    body = json.dumps({"ok": False, "error": "unauthorized"}).encode("utf-8")
                    self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> _StubAuthServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _seed_local_web_target(store: HuntStore, cfg: HackbotConfig, base_url: str, *, handle: str = "acme") -> str:
    tid = hq.add_web_target(store, cfg, handle=handle, urls=[base_url])["target"]
    store.set_target_status(tid, "scouting")
    return tid


def _write_login_flow(store: HuntStore, cfg: HackbotConfig, tid: str, flow_id: str, *, jwt_tok: str) -> None:
    cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    fpath = cfg.flows_dir / f"{flow_id}.json.gz"
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        json.dump(
            {
                "url": "https://acme.example/api/login",
                "method": "POST",
                "status": 200,
                "response_headers": {"Set-Cookie": "session_id=imported_cookie_secret; HttpOnly; Path=/"},
                "response_body": json.dumps({"access_token": jwt_tok}),
            },
            gz,
        )
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="unauth",
            host="acme.example",
            method="POST",
            path_shape="/api/login",
            status=200,
            content_type="application/json",
            body_hash="h1",
            body_len=40,
            flow_file_ref=str(fpath),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )


def test_store_save_session_merge_and_delete(store: HuntStore) -> None:
    _prog, tid = seed_web_target(store)
    jwt1 = _make_jwt({"sub": "u1", "exp": int(time.time()) + 3600})
    store.save_session(
        tid,
        "user_a",
        cookies={"session_id": "s1", "csrf": "c1"},
        headers={"Authorization": f"Bearer {jwt1}", "X-Org-Id": "org1"},
        jwt_raw=jwt1,
        status="expired",
    )

    # Partial merge preserves csrf, X-Org-Id, and jwt_raw while updating session_id and resetting status.
    store.save_session(
        tid,
        "user_a",
        cookies={"session_id": "s2"},
        headers={"x-extra": "v1"},
        status="valid",
        merge=True,
    )
    row = store.get_session(tid, "user_a")
    assert row is not None
    assert row["status"] == "valid"
    assert safe_json_loads(row["cookies_json"], {}) == {"session_id": "s2", "csrf": "c1"}
    assert safe_json_loads(row["headers_json"], {}) == {
        "Authorization": f"Bearer {jwt1}",
        "X-Org-Id": "org1",
        "x-extra": "v1",
    }
    assert row["jwt_raw"] == jwt1

    # Updating authorization with a case-insensitive key replaces old Authorization without duplicating it.
    store.save_session(
        tid,
        "user_a",
        headers={"authorization": "Bearer opaque_new_token"},
        jwt_raw=None,
        status="valid",
        merge=True,
    )
    row2 = store.get_session(tid, "user_a")
    assert row2 is not None
    hdrs2 = safe_json_loads(row2["headers_json"], {})
    assert [k for k in hdrs2 if k.lower() == "authorization"] == ["authorization"]
    assert hdrs2["authorization"] == "Bearer opaque_new_token"
    assert row2["jwt_raw"] is None

    assert store.delete_session(tid, "user_a") is True
    assert store.get_session(tid, "user_a") is None
    assert store.delete_session(tid, "user_a") is False


def test_describe_session_auth_evaluates_jwt_exp_without_leaking_secret() -> None:
    past_jwt = _make_jwt({"sub": "alice", "exp": int(time.time()) - 900})
    future_jwt = _make_jwt({"sub": "bob", "exp": int(time.time()) + 1800})

    expired_meta = describe_session_auth({"jwt_raw": past_jwt, "headers_json": "{}"})
    assert expired_meta["auth_kind"] == "jwt"
    assert expired_meta["alg"] == "RS256"
    assert expired_meta["expired"] is True
    assert expired_meta["expires_in_s"] <= 0
    assert "EXPIRED" in expired_meta["flags"]
    assert expired_meta["expires_at"].endswith("Z")
    assert "fake_sig_secret_xyz" not in json.dumps(expired_meta)

    valid_meta = describe_session_auth({"jwt_raw": future_jwt, "headers_json": "{}"})
    assert valid_meta["auth_kind"] == "jwt"
    assert valid_meta["expired"] is False
    assert valid_meta["expires_in_s"] > 0
    assert "EXPIRED" not in valid_meta["flags"]
    assert "fake_sig_secret_xyz" not in json.dumps(valid_meta)


def test_host_cli_and_gateway_session_parity(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    tmp_cfg.allow_local_fixture_scope = True
    with _StubAuthServer() as srv:
        tid = _seed_local_web_target(store, tmp_cfg, srv.base_url)
        jwt_tok = _make_jwt({"sub": "user_a", "exp": int(time.time()) + 3600})
        _write_login_flow(store, tmp_cfg, tid, "flow_login_host", jwt_tok=jwt_tok)
        tok = seed_run(store, run_id="run_web_1", target_id=tid, role="web_deep")
        gw = GatewayHandler(store, config=tmp_cfg)
        host_cl = hb.HbClient(config=tmp_cfg)
        host_cl.cap_token = ""

        # 1. Host CLI import -> list -> set --merge -> check --probe -> delete
        imp_host = hb.dispatch(
            hb.build_parser().parse_args(["session", "import", tid, "user_a", "--from-flow", "flow_login_host"]),
            host_cl,
            tmp_cfg,
        )
        assert imp_host["ok"] is True
        assert imp_host["cookie_names"] == ["session_id"]
        assert imp_host["header_names"] == ["Authorization"]
        assert imp_host["has_jwt"] is True
        assert "imported_cookie_secret" not in json.dumps(imp_host)

        # Merge an additional cookie on host CLI without clobbering Authorization or session_id.
        merged_host = hb.dispatch(
            hb.build_parser().parse_args(
                ["session", "set", tid, "user_a", "--cookies-json", '{"csrf": "c1"}', "--merge"]
            ),
            host_cl,
            tmp_cfg,
        )
        assert merged_host["ok"] is True and merged_host["merged"] is True
        assert merged_host["cookie_names"] == ["csrf", "session_id"]
        assert merged_host["header_names"] == ["Authorization"]

        # Host list and gateway list return matching metadata keys.
        listed_host = hb.dispatch(hb.build_parser().parse_args(["session", "list", "--target", tid]), host_cl, tmp_cfg)
        listed_gw = gw.handle_rpc({"token": tok, "op": "session_list"})
        assert listed_host["ok"] is True and listed_gw["ok"] is True
        assert listed_host["sessions"][0]["cookie_names"] == listed_gw["sessions"][0]["cookie_names"]
        assert listed_host["sessions"][0]["header_names"] == listed_gw["sessions"][0]["header_names"]
        assert listed_host["sessions"][0]["auth"]["alg"] == listed_gw["sessions"][0]["auth"]["alg"] == "RS256"

        # Set valid live probe cookie via gateway RPC with merge, then probe via both host CLI and gateway RPC.
        set_gw = gw.handle_rpc(
            {
                "token": tok,
                "op": "session_set",
                "actor": "user_a",
                "cookies": {"session_id": srv.valid_cookie},
                "merge": True,
            }
        )
        assert set_gw["ok"] is True and set_gw["merged"] is True
        assert set_gw["cookie_names"] == ["csrf", "session_id"]

        chk_host = hb.dispatch(
            hb.build_parser().parse_args(
                ["session", "check", tid, "--actor", "user_a", "--probe", "--url", f"{srv.base_url}/api/me"]
            ),
            host_cl,
            tmp_cfg,
        )
        assert chk_host["sessions"][0]["probe"]["ok"] is True
        assert chk_host["sessions"][0]["probe"]["status"] == 200

        chk_gw = gw.handle_rpc(
            {
                "token": tok,
                "op": "session_check",
                "actor": "user_a",
                "probe": True,
                "url": f"{srv.base_url}/api/me",
            }
        )
        assert chk_gw["sessions"][0]["probe"]["ok"] is True
        assert chk_gw["sessions"][0]["probe"]["status"] == 200

        # Rotate server cookie so probe fails with 401 and marks session expired.
        srv.valid_cookie = "rotated_cookie"
        chk_fail = gw.handle_rpc(
            {
                "token": tok,
                "op": "session_check",
                "actor": "user_a",
                "probe": True,
                "url": f"{srv.base_url}/api/me",
            }
        )
        assert chk_fail["sessions"][0]["probe"]["ok"] is False
        assert chk_fail["sessions"][0]["probe"]["status"] == 401
        assert chk_fail["sessions"][0]["status"] == "expired"

        # Delete parity: gateway deletes user_a, host deletes user_b.
        del_gw = gw.handle_rpc({"token": tok, "op": "session_delete", "actor": "user_a"})
        assert del_gw["ok"] is True and del_gw["deleted"] is True
        assert store.get_session(tid, "user_a") is None

        store.save_session(tid, "user_b", cookies={"session_id": "b1"}, status="valid")
        del_host = hb.dispatch(
            hb.build_parser().parse_args(["session", "delete", tid, "user_b"]),
            host_cl,
            tmp_cfg,
        )
        assert del_host["ok"] is True and del_host["deleted"] is True
        assert store.get_session(tid, "user_b") is None


def test_proxy_3_strike_expiry_auto_pauses_and_ignores_unauth_and_auth_override(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tmp_cfg.allow_local_fixture_scope = True
    with _StubAuthServer() as srv:
        tid = _seed_local_web_target(store, tmp_cfg, srv.base_url, handle="acme-proxy")
        store.save_session(tid, "user_a", cookies={"session_id": srv.valid_cookie}, status="valid")

        async def _scenario() -> None:
            proxy = WebScopeProxy(store, tmp_cfg, tid, port=0, allow_local_fixture_scope=True)
            await proxy.start()
            try:
                async with httpx.AsyncClient(proxy=proxy.url, verify=False, timeout=10.0) as client:
                    # Establish prior_ok 2xx for user_a on /api/me.
                    r_ok = await client.get(f"{srv.base_url}/api/me", headers={"X-HB-Actor": "user_a"})
                    assert r_ok.status_code == 200

                    # Expire server-side token.
                    srv.valid_cookie = "different_cookie"

                    # 1. Unauthenticated 401s must NEVER pause the target.
                    for _ in range(4):
                        ru = await client.get(f"{srv.base_url}/api/me", headers={"X-HB-Actor": "unauth"})
                        assert ru.status_code == 401
                    assert store.get_target(tid)["status"] == "scouting"
                    assert store.get_session(tid, "user_a")["status"] == "valid"

                    # 2. Manual auth_override 401s must NEVER trip user_a or pause the target.
                    for _ in range(4):
                        ro = await client.get(
                            f"{srv.base_url}/api/me",
                            headers={"X-HB-Actor": "user_a", "Authorization": "Bearer wrong_manual_probe"},
                        )
                        assert ro.status_code == 401
                    assert store.get_target(tid)["status"] == "scouting"
                    assert store.get_session(tid, "user_a")["status"] == "valid"

                    # 3. 3 consecutive 401s with user_a's stored session trips breaker -> auto-pauses target.
                    for _ in range(3):
                        rf = await client.get(f"{srv.base_url}/api/me", headers={"X-HB-Actor": "user_a"})
                        assert rf.status_code == 401
            finally:
                await proxy.stop()

        asyncio.run(_scenario())

        assert store.get_session(tid, "user_a")["status"] == "expired"
        assert store.get_target(tid)["status"] == "paused"

        snap = hq.snapshot(store, tmp_cfg)
        waiting_kinds = {(w["kind"], w["target"]) for w in snap["waiting"]}
        assert ("paused", tid) in waiting_kinds
        assert ("session_expired", tid) in waiting_kinds
        t_row = next(t for t in snap["targets"] if t["id"] == tid)
        assert "user_a session expired" in t_row["paused"]

        events = hq.activity(store, tmp_cfg, limit=20)
        assert any("Session expired" in e["title"] or "user_a" in e["under"] for e in events)


def test_hq_stdin_credential_refresh_never_leaks_secrets_and_resumes_target(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_cfg.allow_local_fixture_scope = True
    with _StubAuthServer() as srv:
        tid = _seed_local_web_target(store, tmp_cfg, srv.base_url, handle="acme-hq")
        secret_cookie = "super_secret_cookie_val_999"
        secret_bearer = "super_secret_bearer_val_888"
        srv.valid_token = secret_bearer

        # Simulate expired session + paused target.
        store.save_session(tid, "user_a", cookies={"session_id": "old_cookie", "csrf": "keep_csrf"}, status="expired")
        store.set_target_status(tid, "paused")
        hq.record_target_pause(tmp_cfg, tid, "user_a session expired after 3 auth failures")

        # Verify target_detail exposes sessions & paused reason with ZERO raw secret values.
        detail_before = hq.target_detail(store, tid, tmp_cfg)
        assert detail_before["paused"] == "user_a session expired after 3 auth failures"
        assert len(detail_before["sessions"]) == 1
        assert detail_before["sessions"][0]["actor"] == "user_a"
        assert detail_before["sessions"][0]["status"] == "expired"
        assert "old_cookie" not in json.dumps(detail_before)
        assert "keep_csrf" not in json.dumps(detail_before)

        # Refresh credentials via `hb hq session-set <tid> user_a --stdin --probe` (zero secrets in argv).
        stdin_payload = json.dumps(
            {
                "cookies_json": json.dumps({"session_id": secret_cookie}),
                "header": f"Authorization: Bearer {secret_bearer}",
                "merge": True,
                "url": f"{srv.base_url}/api/me",
            }
        )
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin_payload))
        host_cl = hb.HbClient(config=tmp_cfg)
        host_cl.cap_token = ""
        res = hb.dispatch(
            hb.build_parser().parse_args(["hq", "session-set", tid, "user_a", "--stdin", "--probe"]),
            host_cl,
            tmp_cfg,
        )
        assert res["ok"] is True
        assert res["status"] == "valid"
        assert res["merged"] is True
        assert res["cookie_names"] == ["csrf", "session_id"]
        assert res["header_names"] == ["Authorization"]
        assert res["probe"]["ok"] is True and res["probe"]["status"] == 200
        assert secret_cookie not in json.dumps(res)
        assert secret_bearer not in json.dumps(res)

        # Check target_detail again: valid status and still zero raw secrets.
        detail_after = hq.target_detail(store, tid, tmp_cfg)
        assert detail_after["sessions"][0]["status"] == "valid"
        assert secret_cookie not in json.dumps(detail_after)
        assert secret_bearer not in json.dumps(detail_after)

        # Resume target via `hb hq hunt <tid>` clears pause reason and restores active status.
        resumed = hb.dispatch(hb.build_parser().parse_args(["hq", "hunt", tid]), host_cl, tmp_cfg)
        assert resumed["ok"] is True
        assert store.get_target(tid)["status"] in ("queued", "scouting", "verifying")
        assert hq.target_detail(store, tid, tmp_cfg)["paused"] == ""

        # Delete via `hb hq session-delete`.
        deleted = hb.dispatch(
            hb.build_parser().parse_args(["hq", "session-delete", tid, "user_a"]),
            host_cl,
            tmp_cfg,
        )
        assert deleted["ok"] is True and deleted["deleted"] is True
        assert hq.target_detail(store, tid, tmp_cfg)["sessions"] == []


def test_hq_plugin_luau_contracts_use_stdin_and_render_sessions_ui() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    init_src = (repo_root / "hq-plugin" / "init.luau").read_text(encoding="utf-8")
    target_src = (repo_root / "hq-plugin" / "target.luau").read_text(encoding="utf-8")

    # init.luau passes stdin through zeron.run and handles session_expired waiting alerts.
    assert "stdin = opts and opts.stdin" in init_src
    assert 'w0.kind == "session_expired"' in init_src

    # target.luau renders Sessions tab, expiry Banner, Resume button, and passes secrets via stdin only.
    assert 'value = "sessions"' in target_src
    assert 'label = "Sessions"' in target_src
    assert "Banner {" in target_src
    assert '"Resume"' in target_src
    assert '"Save and verify"' in target_src
    assert '{ "hq", "session-set", props.id, actor, "--stdin", "--probe" }' in target_src
    assert "{ stdin = stdin_json }" in target_src
    assert '"--cookies-json"' not in target_src
    assert '{ "hq", "session-check", props.id, actor, "--probe" }' in target_src
    assert '{ "hq", "session-delete", props.id, actor }' in target_src
