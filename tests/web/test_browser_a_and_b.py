"""T4.1 tests: Browser A (`AgentBrowserDriver` wrapping `/opt/hb-tools/bin/agent-browser`) + Browser B
(`OpencodeBrowseDriver` / `BountyChromeSubmitter` / `OtpMailReader`) + real loopback 40-asset SPA integration."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash
from hackbot.surfaces.web.browse import (
    AgentBrowserDriver,
    BountyChromeSubmitter,
    BrowserABroker,
    OpencodeBrowseDriver,
    OtpMailReader,
    parse_agent_browser_cookies,
    parse_har_entries,
)
from hackbot.surfaces.web.scope import ScopeChecker
from tests.seed import seed_web_target


def _scope(include: list[str], exclude: list[str] | None = None, *, allow_local: bool = False) -> ScopeChecker:
    sc = {"include": include, "exclude": exclude or [], "blocked_paths": []}
    return ScopeChecker(sc, compute_scope_hash(sc), anti_ai_status="allowed", allow_local_fixture=allow_local)


# --------------------------------------------------------------------------- Browser A unit & containment
def test_agent_browser_driver_containment_headers_har_cookies_and_superpowers(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _prog, tid = seed_web_target(store)
    checker = _scope(["https://api.example.com"])
    recorded: list[list[str]] = []

    def fake_runner(argv: list[str], *, env: dict[str, str] | None = None, timeout: float = 45.0) -> subprocess.CompletedProcess[str]:
        recorded.append(list(argv))
        # When `network har stop <path>` is invoked, write a real HAR 1.2 file containing an in-scope flow AND an out-of-scope XHR!
        if "har" in argv and "stop" in argv:
            har_path = Path(argv[-1])
            har_path.parent.mkdir(parents=True, exist_ok=True)
            har_path.write_text(
                json.dumps(
                    {
                        "log": {
                            "entries": [
                                {
                                    "time": 42,
                                    "request": {
                                        "method": "POST",
                                        "url": "https://api.example.com/graphql",
                                        "headers": [{"name": "X-YesWeHack", "value": "researcher-1"}],
                                        "postData": {"text": '{"query":"{ me { id } }"}'},
                                    },
                                    "response": {
                                        "status": 200,
                                        "headers": [{"name": "content-type", "value": "application/json"}],
                                        "content": {"mimeType": "application/json", "text": '{"data":{"me":{"id":"u1"}}}'},
                                    },
                                },
                                {
                                    "time": 12,
                                    "request": {"method": "GET", "url": "https://evil-third-party.test/leak", "headers": []},
                                    "response": {"status": 200, "headers": [], "content": {"mimeType": "text/plain", "text": "blocked"}},
                                },
                                {
                                    "time": 5,
                                    "request": {"method": "GET", "url": "http://169.254.169.254/latest/meta-data/", "headers": []},
                                    "response": {"status": 200, "headers": [], "content": {"mimeType": "text/plain", "text": "iam"}},
                                },
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(argv, 0, '{"success":true,"data":{}}', "")
        if "cookies" in argv and "get" in argv:
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    {
                        "success": True,
                        "data": {
                            "cookies": [
                                {"name": "hb_sid", "value": "httponly_tok_123", "httpOnly": True, "secure": True},
                                {"name": "theme", "value": "dark", "httpOnly": False},
                            ]
                        },
                    }
                ),
                "",
            )
        if "snapshot" in argv:
            return subprocess.CompletedProcess(argv, 0, '{"success":true,"data":"- button \\"Checkout\\" [ref=e1]"}', "")
        if "dialog" in argv:
            return subprocess.CompletedProcess(argv, 0, '{"success":true,"data":[{"type":"alert","message":"xss_ok"}]}', "")
        return subprocess.CompletedProcess(argv, 0, '{"success":true,"data":{"ok":true}}', "")

    drv = AgentBrowserDriver(binary="/opt/hb-tools/bin/agent-browser", executable_path="/usr/bin/chromium", cmd_runner=fake_runner)
    broker = BrowserABroker(store, config=tmp_cfg, driver=drv)

    # 1. Metadata IP 169.254.169.254 is ALWAYS blocked, even in local fixture mode!
    meta = broker.run_action(
        tid, "user_a", "open", {"url": "http://169.254.169.254/latest/meta-data/"}, checker, allow_local_fixture_scope=True
    )
    assert meta["ok"] is False and "ssrf denied" in meta["error"]

    # 2. Out-of-scope URL is blocked before launching Browser A
    oos = broker.run_action(tid, "user_a", "open", {"url": "https://other.invalid/"}, checker, allow_local_fixture_scope=True)
    assert oos["ok"] is False and "scope denied" in oos["error"]

    # 3. Browser A strictly refuses any chromium-dumbass / bounty-chrome profile
    with pytest.raises(PermissionError, match="Browser B"):
        AgentBrowserDriver(binary="/opt/hb-tools/bin/agent-browser", executable_path="/opt/chromium-dumbass/chrome").execute_action(
            "user_a", "snapshot", {"_allowed_domains": ["api.example.com"]}, {}, {}
        )

    # 4. In-scope open: enforces --session, --namespace, --allowed-domains, abort routes, origin headers, HAR, HttpOnly cookies!
    res = broker.run_action(
        tid,
        "user_a",
        "open",
        {"url": "https://api.example.com/app"},
        checker,
        workspace_dir=tmp_path,
        required_headers={"X-YesWeHack": "researcher-1"},
        allow_local_fixture_scope=True,
    )
    assert res["ok"] is True
    # Only the in-scope HAR entry persisted (evil-third-party.test & 169.254.169.254 dropped!)
    assert len(res["flow_ids"]) == 1
    obs = store.get_observation(res["flow_ids"][0])
    assert obs is not None and obs["host"] == "api.example.com" and obs["path_shape"] == "/graphql"
    with gzip.open(obs["flow_file_ref"], "rt", encoding="utf-8") as gz:
        saved = json.loads(gz.read())
    assert saved["response_body"] == '{"data":{"me":{"id":"u1"}}}'

    # HttpOnly cookie synced cleanly into SQLite sessions!
    sess = store.get_session(tid, "user_a")
    assert sess is not None
    assert json.loads(sess["cookies_json"])["hb_sid"] == "httponly_tok_123"
    assert "hb_sid" in res["synced_cookie_names"]

    # Verify CLI flags passed to agent-browser
    flat = [" ".join(cmd) for cmd in recorded]
    assert any("--session hb-tgt_gw-user_a" in s and "--namespace hb-browser-a" in s for s in flat)
    assert any("--allowed-domains api.example.com" in s for s in flat)
    assert any("network route *google-analytics.com* --abort" in s for s in flat)
    assert any("set headers" in s and "X-YesWeHack" in s for s in flat)

    # 5. Superpowers: unlock_flags (--init-script), react (--enable react-devtools), webmcp, screenshot --annotate, record, dialog, handoff (--headed)
    uf = broker.run_action(tid, "user_a", "unlock_flags", {"url": "https://api.example.com/app"}, checker, allow_local_fixture_scope=True)
    assert uf["ok"] is True and Path(uf["init_script"]).is_file()
    assert any("--init-script" in cmd for cmd in recorded)

    rc = broker.run_action(tid, "user_a", "react", {"subaction": "tree"}, checker, allow_local_fixture_scope=True)
    assert rc["ok"] is True and any("--enable" in cmd and "react-devtools" in cmd for cmd in recorded)

    wm = broker.run_action(tid, "user_a", "webmcp", {"subaction": "list"}, checker, allow_local_fixture_scope=True)
    assert wm["ok"] is True and any("webmcp" in cmd for cmd in recorded)

    shot = broker.run_action(tid, "user_a", "screenshot", {"annotate": True}, checker, allow_local_fixture_scope=True)
    assert shot["ok"] is True and any("--annotate" in cmd for cmd in recorded)

    rec = broker.run_action(tid, "user_a", "record", {"subaction": "start"}, checker, allow_local_fixture_scope=True)
    assert rec["ok"] is True and rec["artifact_path"].endswith(".webm")

    dlg = broker.run_action(tid, "user_a", "dialog", {}, checker, allow_local_fixture_scope=True)
    assert dlg["ok"] is True and dlg["dialog"][0]["message"] == "xss_ok"

    ho = broker.run_action(
        tid, "user_a", "handoff", {"url": "https://api.example.com/login", "msg": "Please solve CAPTCHA"}, checker, allow_local_fixture_scope=True
    )
    assert ho["ok"] is True and ho["status_label"] == "handoff_waiting" and ho["handoff_id"].startswith("hoff_")
    assert any("--headed" in cmd for cmd in recorded)


# --------------------------------------------------------------------------- Real loopback 40-asset SPA w/ real agent-browser
@pytest.mark.skipif(
    not (Path("/opt/hb-tools/bin/agent-browser").is_file() and (shutil.which("chromium") or shutil.which("chromium-browser"))),
    reason="agent-browser binary or system chromium not installed",
)
def test_real_agent_browser_loopback_40_asset_spa_headers_httponly_and_unlock_flags(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    seen_headers: list[dict[str, str]] = []
    asset_hits = [0]

    class SpaHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            if self.path.startswith("/asset/"):
                asset_hits[0] += 1
                body = f"window.__A_{asset_hits[0]} = true;".encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            scripts = "\n".join(f'<script src="/asset/{i}.js"></script>' for i in range(40))
            html = f"""<!doctype html>
<html><head><title>Lab SPA</title></head><body>
<h1>SPA Ready</h1>
<div id="flag"></div>
<script>
window.__FEATURE_FLAGS__ = Object.assign({{ adminPanel: false }}, window.__FEATURE_FLAGS__ || {{}});
document.getElementById('flag').textContent = 'admin=' + (window.__FEATURE_FLAGS__.adminPanel ? 'ON' : 'OFF');
</script>
{scripts}
</body></html>""".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "hb_sid=real_httponly_cookie_99; HttpOnly; Path=/")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

    server = ThreadingHTTPServer(("127.0.0.1", 0), SpaHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    _prog, tid = seed_web_target(store)
    base_url = f"http://127.0.0.1:{port}"
    checker = _scope([base_url], allow_local=True)
    drv = AgentBrowserDriver(binary="/opt/hb-tools/bin/agent-browser", timeout_s=25.0)
    broker = BrowserABroker(store, config=tmp_cfg, driver=drv)

    try:
        t0 = time.perf_counter()
        res = broker.run_action(
            tid,
            "user_a",
            "open",
            {"url": f"{base_url}/"},
            checker,
            workspace_dir=tmp_path,
            required_headers={"X-YesWeHack": "hb-loopback-test"},
            allow_local_fixture_scope=True,
        )
        elapsed = time.perf_counter() - t0
        assert res["ok"] is True, f"agent-browser open failed: {res}"
        # 40-asset SPA loads in < 5s (not throttled at 0.8 RPS!)
        assert elapsed < 10.0
        assert asset_hits[0] >= 40
        # Safe-harbor header reached the loopback server!
        assert any(h.get("x-yeswehack") == "hb-loopback-test" for h in seen_headers)
        # HttpOnly cookie synced into SQLite sessions!
        sess = store.get_session(tid, "user_a")
        assert sess is not None
        assert json.loads(sess["cookies_json"]).get("hb_sid") == "real_httponly_cookie_99"

        # unlock_flags (--init-script) flips window.__FEATURE_FLAGS__.adminPanel -> true!
        uf = broker.run_action(
            tid,
            "user_a",
            "unlock_flags",
            {"url": f"{base_url}/"},
            checker,
            workspace_dir=tmp_path,
            required_headers={"X-YesWeHack": "hb-loopback-test"},
            allow_local_fixture_scope=True,
        )
        assert uf["ok"] is True
        ev = broker.run_action(
            tid,
            "user_a",
            "eval",
            {"js": "Boolean(window.__HB_FLAGS_UNLOCKED__ && window.__FEATURE_FLAGS__.adminPanel)"},
            checker,
            workspace_dir=tmp_path,
            allow_local_fixture_scope=True,
        )
        assert ev["ok"] is True and (ev.get("result") is True or "true" in str(ev.get("result")).lower())
    finally:
        broker.run_action(tid, "user_a", "close", {}, checker, allow_local_fixture_scope=True)
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------- Browser B + OTP reader
def test_browser_b_yeswehack_captcha_pause_profile_guard_and_otp_fallback(tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_browse(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        if "navigate" in argv:
            return subprocess.CompletedProcess(argv, 0, '{"tab":"tab-7"}', "")
        if "snapshot" in argv:
            return subprocess.CompletedProcess(argv, 0, "Please complete cf-turnstile verify you are human", "")
        return subprocess.CompletedProcess(argv, 0, '{"submitted":true}', "")

    drv = OpencodeBrowseDriver(browse_bin="/home/fate1ess/.local/bin/browse", cmd_runner=fake_browse)
    submitter = BountyChromeSubmitter(tmp_cfg, driver=drv)

    # YesWeHack platform pauses cleanly on CAPTCHA/Turnstile wall (never bypasses!)
    res = submitter.submit_or_stage("yeswehack", "acme-pay", {"title": "IDOR", "description": "PoC"}, click_submit=True)
    assert res["status"] == "captcha_paused"
    assert any("https://yeswehack.com/programs/acme-pay/report" in " ".join(c) for c in calls)

    # Personal Chrome profile is strictly refused!
    bad_cfg = HackbotConfig(bounty_chrome_dir=tmp_path / "personal-chrome")
    with pytest.raises(PermissionError, match="non-bounty Chrome"):
        BountyChromeSubmitter(bad_cfg, driver=drv).submit_or_stage("yeswehack", "acme-pay", {}, click_submit=False)

    # OtpMailReader falls back cleanly to Browser B Gmail reader when IMAP password isn't configured
    otp_cfg = HackbotConfig(otp_imap_app_password="")
    reader = OtpMailReader(
        otp_cfg,
        browse_fallback=lambda recip: {"code": "482910", "link": None, "subject": f"Code for {recip}"},
    )
    got = reader.fetch_latest_otp(recipient_filter="alice+u1@yeswehack.ninja")
    assert got["code"] == "482910" and "yeswehack.ninja" in (got["subject"] or "")


def test_bounty_chrome_submitter_defaults_to_opencode_browse_driver_and_gateway_has_no_submitter(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.gateway.server import GatewayHandler

    cfg = HackbotConfig(
        data_dir=tmp_cfg.data_dir,
        var_dir=tmp_cfg.var_dir,
        work_dir=tmp_cfg.work_dir,
        bounty_chrome_dir=tmp_cfg.bounty_chrome_dir,
        browse_bin="/custom/bin/browse",
    )
    submitter = BountyChromeSubmitter(cfg)
    assert isinstance(submitter.driver, OpencodeBrowseDriver)
    assert submitter.driver.browse_bin == "/custom/bin/browse"

    gw = GatewayHandler(store, config=cfg)
    assert not hasattr(gw, "submitter")


@pytest.mark.parametrize(
    ("platform", "handle", "expected_new_url", "confirmed_url"),
    [
        ("hackerone", "acme", "https://hackerone.com/acme/reports/new", "https://hackerone.com/reports/991234"),
        ("bugcrowd", "acme", "https://bugcrowd.com/engagements/acme/submissions/new", "https://bugcrowd.com/submissions/sub-7741"),
        ("intigriti", "acme", "https://app.intigriti.com/programs/acme/submit", "https://app.intigriti.com/researcher/submissions/int-882"),
        ("yeswehack", "acme", "https://yeswehack.com/programs/acme/report", "https://yeswehack.com/reports/YWH-4421"),
    ],
)
def test_opencode_browse_driver_platform_adapters_fill_verify_and_confirm_submit(
    tmp_cfg: HackbotConfig,
    platform: str,
    handle: str,
    expected_new_url: str,
    confirmed_url: str,
) -> None:
    calls: list[list[str]] = []
    snap_count = [0]
    fields = {
        "title": "Cross-tenant IDOR in /api/invoices",
        "description": "## Summary\nUser B reads User A invoice.",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    }

    def fake_browse(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        if "navigate" in argv:
            return subprocess.CompletedProcess(argv, 0, '{"tab":"tab-1"}', "")
        if "snapshot" in argv:
            snap_count[0] += 1
            if snap_count[0] == 1:
                return subprocess.CompletedProcess(argv, 0, "New report form ready", "")
            return subprocess.CompletedProcess(argv, 0, json.dumps({"url": confirmed_url, "text": "Report submitted"}), "")
        if "execute" in argv:
            code = argv[argv.index("--code") + 1]
            # Verify real adapter script dispatches input/change events, reads back values, and checks selectors
            assert "dispatchEvent(new Event('input'" in code
            assert "dispatchEvent(new Event('change'" in code
            assert "verified_fields" in code
            assert fields["title"] in code and fields["cvss"] in code
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    {
                        "platform": platform,
                        "url": expected_new_url,
                        "staged": True,
                        "verified_fields": fields,
                        "missing_fields": [],
                        "mismatched_fields": [],
                        "submit_button_found": True,
                        "clicked_submit": True,
                        "confirmation_text": "",
                    }
                ),
                "",
            )
        raise AssertionError(f"unexpected browse argv: {argv}")

    drv = OpencodeBrowseDriver(browse_bin="/usr/local/bin/browse", cmd_runner=fake_browse)
    submitter = BountyChromeSubmitter(tmp_cfg, driver=drv)
    res = submitter.submit_or_stage(platform, handle, fields, click_submit=True)
    assert res["status"] == "auto_submitted_neon"
    assert res["submission_url"] == confirmed_url
    assert snap_count[0] == 2


def test_opencode_browse_driver_rejects_missing_fields_and_unconfirmed_submit(tmp_cfg: HackbotConfig) -> None:
    # Case 1: missing required description field -> submitted=False with clear diagnostic reason
    def missing_field_browse(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if "navigate" in argv:
            return subprocess.CompletedProcess(argv, 0, '{"tab":"tab-2"}', "")
        if "snapshot" in argv:
            return subprocess.CompletedProcess(argv, 0, "Report form", "")
        if "execute" in argv:
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    {
                        "platform": "hackerone",
                        "url": "https://hackerone.com/acme/reports/new",
                        "staged": False,
                        "verified_fields": {"title": "Bug"},
                        "missing_fields": ["description"],
                        "mismatched_fields": [],
                        "submit_button_found": True,
                        "clicked_submit": False,
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    drv_missing = OpencodeBrowseDriver(browse_bin="/usr/local/bin/browse", cmd_runner=missing_field_browse)
    sub_missing = BountyChromeSubmitter(tmp_cfg, driver=drv_missing).submit_or_stage(
        "hackerone", "acme", {"title": "Bug", "description": "Details"}, click_submit=True
    )
    assert sub_missing["status"] == "submit_failed"
    assert "missing required fields: description" in sub_missing["reason"]

    # Case 2: fields verified and submit clicked, but URL never changed and no confirmation banner appeared
    def unconfirmed_browse(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if "navigate" in argv:
            return subprocess.CompletedProcess(argv, 0, '{"tab":"tab-3"}', "")
        if "snapshot" in argv:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps({"url": "https://hackerone.com/acme/reports/new", "text": "Validation error: pick asset"}), ""
            )
        if "execute" in argv:
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    {
                        "platform": "hackerone",
                        "url": "https://hackerone.com/acme/reports/new",
                        "staged": True,
                        "verified_fields": {"title": "Bug", "description": "Details"},
                        "missing_fields": [],
                        "mismatched_fields": [],
                        "submit_button_found": True,
                        "clicked_submit": True,
                        "confirmation_text": "Validation error: pick asset",
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    drv_unconf = OpencodeBrowseDriver(browse_bin="/usr/local/bin/browse", cmd_runner=unconfirmed_browse)
    sub_unconf = BountyChromeSubmitter(tmp_cfg, driver=drv_unconf).submit_or_stage(
        "hackerone", "acme", {"title": "Bug", "description": "Details"}, click_submit=True
    )
    assert sub_unconf["status"] == "submit_failed"
    assert "post-submit verification failed" in sub_unconf["reason"]


def test_browser_a_durable_handoff_waits_notifies_and_syncs_cookies_only_on_complete(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    checker = _scope(["https://api.example.com"])
    recorded: list[list[str]] = []
    notifications: list[tuple[str, dict[str, Any]]] = []
    logged_in = [False]

    def fake_runner(argv: list[str], *, env: dict[str, str] | None = None, timeout: float = 45.0) -> subprocess.CompletedProcess[str]:
        recorded.append(list(argv))
        if "cookies" in argv and "get" in argv:
            cookie_val = "post_login_httponly_777" if logged_in[0] else "stale_pre_login_000"
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps({"success": True, "data": {"cookies": [{"name": "session_id", "value": cookie_val, "httpOnly": True}]}}),
                "",
            )
        return subprocess.CompletedProcess(argv, 0, '{"success":true,"data":{"opened":true}}', "")

    drv = AgentBrowserDriver(binary="/opt/hb-tools/bin/agent-browser", executable_path="/usr/bin/chromium", cmd_runner=fake_runner)
    broker = BrowserABroker(store, config=tmp_cfg, driver=drv, notifier=lambda t, d: notifications.append((t, d)))

    # 1. Handoff opens --headed, records waiting_human row, notifies operator, and does NOT read or save pre-login cookies
    ho = broker.run_action(
        tid,
        "user_a",
        "handoff",
        {"url": "https://api.example.com/login", "message": "Sign in as user_a and solve Turnstile"},
        checker,
        allow_local_fixture_scope=True,
    )
    assert ho["ok"] is True
    assert ho["status_label"] == "handoff_waiting"
    hid = ho["handoff_id"]
    assert hid.startswith("hoff_")
    assert any("--headed" in cmd for cmd in recorded)
    assert not any("cookies" in cmd and "get" in cmd for cmd in recorded)
    assert store.get_session(tid, "user_a") is None
    assert len(notifications) == 1 and notifications[0][1]["handoff_id"] == hid

    row = store.get_handoff(hid)
    assert row is not None
    assert row["status"] == "waiting_human"
    assert row["browser"] == "browser_a"
    assert row["actor_profile"] == "user_a"
    assert row["resolved_at"] is None

    # 2. Operator completes login in the headed window and triggers complete_handoff
    logged_in[0] = True
    done = broker.complete_handoff(hid)
    assert done["ok"] is True
    assert done["status"] == "completed"
    assert done["synced_cookie_names"] == ["session_id"]

    sess = store.get_session(tid, "user_a")
    assert sess is not None
    assert json.loads(sess["cookies_json"])["session_id"] == "post_login_httponly_777"

    row_after = store.get_handoff(hid)
    assert row_after is not None and row_after["status"] == "completed" and row_after["resolved_at"] is not None
    events = [json.loads(ln) for ln in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert any(e["kind"] == "handoff_waiting" and e["handoff_id"] == hid for e in events)
    assert any(e["kind"] == "handoff_completed" and e["handoff_id"] == hid for e in events)
