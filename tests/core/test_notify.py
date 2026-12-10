"""Unit tests for redacted multi-webhook fan-out (`src/hackbot/core/notify.py`) and filing notifications."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Run
from hackbot.core.notify import (
    GENERIC_SIGNATURE_HEADER,
    WEBHOOK_TIMEOUT_SECONDS,
    collect_session_secrets,
    dispatch_webhooks,
    dispatch_webhooks_async,
    meets_severity_threshold,
    shutdown_notify_executor,
    sign_generic_payload,
)
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.runtime.pipeline import record_verdict
from hackbot.surfaces.web.pipeline import record_web_verdict
from tests.conftest import make_program, make_target


class _FakeResponse:
    def __init__(self, status_code: int, text: str = "ok") -> None:
        self.status_code = status_code
        self.text = text

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300


def _read_events(store: HuntStore) -> list[dict[str, Any]]:
    path = store.config.events_log_path
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _add_run(store: HuntStore, target_id: str, role: str, run_id: str) -> None:
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=target_id,
            role=role,
            harness="droid",
            model_id="custom:test-model",
            model_family="test",
            script_mode="off",
            last_progress_at=now,
            started_at=now,
        )
    )


def test_dispatch_webhooks_formats_and_redacts_all_channels(tmp_cfg: HackbotConfig, store: HuntStore) -> None:
    home = str(Path.home())
    tmp_cfg.discord_webhook_url = "https://discord.example/api/webhooks/111/secret-discord-token"
    tmp_cfg.slack_webhook_url = "https://hooks.slack.example/services/T000/B000/secret-slack-token"
    tmp_cfg.generic_webhook_url = "https://relay.example/hooks/hackbot"
    tmp_cfg.otp_imap_app_password = "imap-super-secret-password"

    sent: list[tuple[str, dict[str, Any], float]] = []

    def fake_post(url: str, *, json: dict[str, Any], timeout: float) -> _FakeResponse:
        sent.append((url, json, timeout))
        return _FakeResponse(200)

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig1234567890"
    title = f"Finding at {home}/repo with Authorization: Bearer supersecretvalue123"
    payload = {
        "event": "finding.submit_approved",
        "severity": "high",
        "cwe": "CWE-639",
        "api_key": "raw-api-key-value",
        "password": "raw-password-value",
        "summary": f"Leaked JWT {jwt}, token sk-testkey1234567890abcd, imap imap-super-secret-password, path {home}/work",
        "nested": {"cookie": "session=abc123", "note": f"Cookie: sid=xyz789 in {home}/notes"},
    }

    results = dispatch_webhooks(tmp_cfg, title, payload, store=store, post=fake_post)

    assert results == {"discord": True, "slack": True, "generic": True}
    assert len(sent) == 3

    # Verify 5-second timeout enforced on every request
    for _url, _body, timeout in sent:
        assert timeout == WEBHOOK_TIMEOUT_SECONDS == 5.0

    # Discord body format
    discord_url, discord_body, _ = sent[0]
    assert discord_url == tmp_cfg.discord_webhook_url
    assert "content" in discord_body
    assert discord_body["content"].startswith("**Finding at /home/operator/repo")
    assert "```json\n" in discord_body["content"]

    # Slack body format
    slack_url, slack_body, _ = sent[1]
    assert slack_url == tmp_cfg.slack_webhook_url
    assert "text" in slack_body
    assert slack_body["text"].startswith("*Finding at /home/operator/repo")
    assert "```" in slack_body["text"]

    # Generic JSON event format
    generic_url, generic_body, _ = sent[2]
    assert generic_url == tmp_cfg.generic_webhook_url
    assert generic_body["event"] == "finding.submit_approved"
    assert generic_body["title"].startswith("Finding at /home/operator/repo")
    assert "timestamp" in generic_body
    assert generic_body["payload"]["cwe"] == "CWE-639"
    assert generic_body["payload"]["api_key"] == "[REDACTED]"
    assert generic_body["payload"]["password"] == "[REDACTED]"
    assert generic_body["payload"]["nested"]["cookie"] == "[REDACTED]"

    # Zero unredacted secrets or home paths leave via any channel
    for _url, body, _timeout in sent:
        wire = json.dumps(body)
        assert jwt not in wire
        assert "supersecretvalue123" not in wire
        assert "raw-api-key-value" not in wire
        assert "raw-password-value" not in wire
        assert "sk-testkey1234567890abcd" not in wire
        assert "imap-super-secret-password" not in wire
        assert "sid=xyz789" not in wire
        if len(home) > 3:
            assert home not in wire


@pytest.mark.parametrize("bad_status", [400, 429, 500])
def test_dispatch_webhooks_non_2xx_returns_false_and_logs_event_without_crashing_other_channels(
    tmp_cfg: HackbotConfig, store: HuntStore, bad_status: int
) -> None:
    tmp_cfg.discord_webhook_url = "https://discord.example/api/webhooks/1/tok-discord"
    tmp_cfg.slack_webhook_url = "https://hooks.slack.example/services/1/2/tok-slack"
    tmp_cfg.generic_webhook_url = "https://relay.example/hook"

    def fake_post(url: str, *, json: dict[str, Any], timeout: float) -> _FakeResponse:
        if "discord" in url:
            return _FakeResponse(bad_status, f"error from {url}")
        return _FakeResponse(200, "ok")

    results = dispatch_webhooks(tmp_cfg, "Test Alert", {"severity": "high", "cand_id": 7}, store=store, post=fake_post)

    assert results == {"discord": False, "slack": True, "generic": True}

    failed_events = [e for e in _read_events(store) if e["kind"] == "notification_failed"]
    assert len(failed_events) == 1
    ev = failed_events[0]
    assert ev["channel"] == "discord"
    assert ev["status_code"] == bad_status
    assert ev["title"] == "Test Alert"
    # Webhook secret URL must not leak into events log
    assert "tok-discord" not in json.dumps(ev)


def test_dispatch_webhooks_transport_exception_returns_false_and_continues(
    tmp_cfg: HackbotConfig, store: HuntStore
) -> None:
    tmp_cfg.discord_webhook_url = "https://discord.example/api/webhooks/1/tok-secret"
    tmp_cfg.slack_webhook_url = "https://hooks.slack.example/services/1/2/tok-slack"

    def fake_post(url: str, *, json: dict[str, Any], timeout: float) -> _FakeResponse:
        if "discord" in url:
            raise httpx.ConnectTimeout(f"timed out connecting to {url}")
        return _FakeResponse(204, "")

    results = dispatch_webhooks(tmp_cfg, "Timeout Alert", {"target_id": "tgt_1"}, store=store, post=fake_post)

    assert results == {"discord": False, "slack": True}
    failed_events = [e for e in _read_events(store) if e["kind"] == "notification_failed"]
    assert len(failed_events) == 1
    assert failed_events[0]["channel"] == "discord"
    assert "ConnectTimeout" in failed_events[0]["error"]
    assert "tok-secret" not in json.dumps(failed_events[0])


def test_dispatch_webhooks_respects_notify_min_severity(tmp_cfg: HackbotConfig, store: HuntStore) -> None:
    tmp_cfg.generic_webhook_url = "https://relay.example/hook"
    tmp_cfg.notify_min_severity = "high"

    calls: list[dict[str, Any]] = []

    def fake_post(url: str, *, json: dict[str, Any], timeout: float) -> _FakeResponse:
        calls.append(json)
        return _FakeResponse(200)

    # Below threshold -> suppressed
    assert dispatch_webhooks(tmp_cfg, "Low finding", {"severity": "low"}, store=store, post=fake_post) == {}
    assert dispatch_webhooks(tmp_cfg, "Med finding", {"severity": "medium"}, store=store, post=fake_post) == {}
    assert len(calls) == 0

    # At/above threshold -> sent
    assert dispatch_webhooks(tmp_cfg, "High finding", {"severity": "high"}, store=store, post=fake_post) == {"generic": True}
    assert dispatch_webhooks(tmp_cfg, "Crit finding", {"severity": "critical"}, store=store, post=fake_post) == {"generic": True}
    # Operational alert without severity -> always sent
    assert dispatch_webhooks(tmp_cfg, "WAF freeze", {"host": "api.example.com"}, store=store, post=fake_post) == {"generic": True}
    assert len(calls) == 3

    assert meets_severity_threshold("high", "medium") is True
    assert meets_severity_threshold("low", "high") is False
    assert meets_severity_threshold("", "high") is True


def test_record_verdict_emits_notifications_under_auto_submit_false(
    tmp_cfg: HackbotConfig, store: HuntStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_cfg.generic_webhook_url = "https://relay.example/hook"
    posted: list[dict[str, Any]] = []

    def fake_post(url: str, *, json: dict[str, Any], timeout: float) -> _FakeResponse:
        posted.append(json)
        return _FakeResponse(200)

    monkeypatch.setattr(httpx, "post", fake_post)

    store.upsert_program(make_program())
    store.upsert_target(make_target(status="scouting", surface_type="code"))
    _add_run(store, "tgt_acme_1", "scout_lead", "run_lead")
    _add_run(store, "tgt_acme_1", "tiebreaker", "run_tb")
    lead = store.get_run("run_lead")

    # 1. SUBMIT_APPROVED finding
    cid1 = store.add_candidate(
        target_id="tgt_acme_1",
        reporter=lead,
        title="Auth bypass in vault",
        locations=["src/vault.rs:42"],
        shipped_version="v1",
        attacker_story="attacker drains vault",
    )
    store.set_candidate_status(cid1, "tiebreak")
    store.set_current_cand("run_tb", cid1)
    store.add_prior(cand_id=cid1, run=store.get_run("run_tb"), stance="real", severity="high", view="real bypass")

    record_verdict(
        store,
        store.get_run("run_tb"),
        cid1,
        "proved",
        "reproduced end-to-end",
        report=("Vault auth bypass", "# Vault auth bypass\nDirect drain proof with Authorization: Bearer tok_secret123456.\n"),
        filing=("approve", None),
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe="CWE-287",
    )

    # 2. HOLD finding
    cid2 = store.add_candidate(
        target_id="tgt_acme_1",
        reporter=lead,
        title="Minor info leak",
        locations=["src/info.rs:10"],
        shipped_version="v1",
        attacker_story="leaks version string",
    )
    store.set_candidate_status(cid2, "tiebreak")
    store.set_current_cand("run_tb", cid2)
    store.add_prior(cand_id=cid2, run=store.get_run("run_tb"), stance="real", severity="medium", view="needs operator check")

    record_verdict(
        store,
        store.get_run("run_tb"),
        cid2,
        "proved",
        "reproduced but borderline impact",
        report=("Minor info leak", "# Minor info leak\nExposes internal metadata.\n"),
        filing=("hold", "Confirm program accepts this scope"),
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe="CWE-200",
    )

    shutdown_notify_executor(wait=True)
    assert len(posted) == 2
    assert posted[0]["event"] == "finding.submit_approved"
    assert posted[0]["payload"]["verdict"] == "SUBMIT_APPROVED"
    assert posted[0]["payload"]["severity"] == "high"
    assert posted[0]["payload"]["cwe"] == "CWE-287"
    assert posted[0]["payload"]["surface"] == "code"
    assert "tok_secret123456" not in json.dumps(posted[0])

    assert posted[1]["event"] == "finding.held"
    assert posted[1]["payload"]["verdict"] == "HOLD"
    assert posted[1]["payload"]["hold_reason"] == "Confirm program accepts this scope"


def test_record_web_verdict_emits_notifications_under_auto_submit_false(
    tmp_cfg: HackbotConfig, store: HuntStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_cfg.slack_webhook_url = "https://hooks.slack.example/services/T1/B1/tok"
    tmp_cfg.generic_webhook_url = "https://relay.example/hook"
    posted: list[tuple[str, dict[str, Any]]] = []

    def fake_post(url: str, *, json: dict[str, Any], timeout: float) -> _FakeResponse:
        posted.append((url, json))
        return _FakeResponse(200)

    monkeypatch.setattr(httpx, "post", fake_post)

    store.upsert_program(make_program(platform="oss", handle="internal-app"))
    store.upsert_target(make_target(target_id="tgt_web_1", status="scouting", surface_type="web"))
    _add_run(store, "tgt_web_1", "web_deep", "run_web")
    _add_run(store, "tgt_web_1", "final_gate", "run_fg")
    web_run = store.get_run("run_web")

    cid = store.add_candidate(
        target_id="tgt_web_1",
        reporter=web_run,
        title="Cross-tenant IDOR on /api/v1/orders",
        locations=["GET /api/v1/orders/{id}"],
        shipped_version="live",
        attacker_story="user_b reads user_a order",
    )
    store.set_candidate_status(cid, "tiebreak")
    store.set_current_cand("run_fg", cid)

    record_web_verdict(
        store,
        store.get_run("run_fg"),
        cid,
        "proved",
        "verified cross-tenant read",
        report=("Cross-tenant IDOR on /api/v1/orders", "# Cross-tenant IDOR\nuser_b reads user_a invoice.\n"),
        filing=("approve", None),
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        cwe="CWE-639",
    )

    shutdown_notify_executor(wait=True)
    # Both Slack and generic webhooks fired even on non-bounty platform with auto_submit=False
    assert len(posted) == 2
    urls = {u for u, _ in posted}
    assert urls == {tmp_cfg.slack_webhook_url, tmp_cfg.generic_webhook_url}
    generic_body = next(b for u, b in posted if u == tmp_cfg.generic_webhook_url)
    assert generic_body["event"] == "finding.submit_approved"
    assert generic_body["payload"]["verdict"] == "SUBMIT_APPROVED"
    assert generic_body["payload"]["surface"] == "web"
    assert generic_body["payload"]["cwe"] == "CWE-639"
    assert generic_body["payload"]["program"] == "internal-app"

    # Also test HOLD path via record_web_verdict
    posted.clear()
    cid_hold = store.add_candidate(
        target_id="tgt_web_1",
        reporter=web_run,
        title="Reflected XSS behind admin cookie",
        locations=["GET /admin/search"],
        shipped_version="live",
        attacker_story="admin self-xss",
    )
    store.set_candidate_status(cid_hold, "tiebreak")
    store.set_current_cand("run_fg", cid_hold)

    record_web_verdict(
        store,
        store.get_run("run_fg"),
        cid_hold,
        "proved",
        "reproduced but requires admin",
        report=("Admin reflected XSS", "# Admin reflected XSS\nNeeds operator triage.\n"),
        filing=("hold", "Requires privileged victim"),
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N",
        cwe="CWE-79",
    )

    shutdown_notify_executor(wait=True)
    assert len(posted) == 2
    generic_hold = next(b for u, b in posted if u == tmp_cfg.generic_webhook_url)
    assert generic_hold["event"] == "finding.held"
    assert generic_hold["payload"]["verdict"] == "HOLD"
    assert generic_hold["payload"]["hold_reason"] == "Requires privileged victim"


def test_gateway_and_orchestrator_default_notifiers_use_dispatch_webhooks(
    tmp_cfg: HackbotConfig, store: HuntStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_cfg.slack_webhook_url = "https://hooks.slack.example/services/T1/B1/tok"
    seen: list[tuple[str, dict[str, Any]]] = []

    def fake_post(url: str, *, json: dict[str, Any], timeout: float) -> _FakeResponse:
        seen.append((url, json))
        return _FakeResponse(200)

    monkeypatch.setattr(httpx, "post", fake_post)

    gw = GatewayHandler(store, config=tmp_cfg)
    try:
        fut_gw = gw.notifier("Gateway WAF alert", {"host": "api.example.com", "token": "secret-val"})
        assert fut_gw is not None
        assert fut_gw.result(timeout=5.0) == {"slack": True}

        orch = Orchestrator(store, ipc=object(), config=tmp_cfg)
        fut_orch = orch.notifier("Orchestrator pause alert", {"target_id": "tgt_1", "password": "pw"})
        assert fut_orch is not None
        assert fut_orch.result(timeout=5.0) == {"slack": True}
    finally:
        gw.close()
        shutdown_notify_executor(wait=True)

    assert len(seen) == 2
    assert "secret-val" not in json.dumps(seen[0][1])
    assert "pw" not in json.dumps(seen[1][1])


def test_dispatch_webhooks_redacts_live_session_extra_secrets(tmp_cfg: HackbotConfig, store: HuntStore) -> None:
    store.upsert_program(make_program())
    store.upsert_target(make_target(target_id="tgt_sess", status="scouting", surface_type="web"))
    store.save_session(
        "tgt_sess",
        "auth_user_a",
        cookies={"sid": "opaque_cookie_9f8e7d6c5b4a", "prefs": {"value": "nested_cookie_secret_778899"}},
        headers={
            "Authorization": "Bearer opaque_bearer_token_abc123xyz",
            "X-Api-Key": "custom_api_key_value_998877",
            "Accept": "application/json",
        },
        jwt_raw="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyX2EifQ.livejwt987654321",
    )

    extracted = collect_session_secrets(store, target_id="tgt_sess")
    assert "opaque_cookie_9f8e7d6c5b4a" in extracted
    assert "nested_cookie_secret_778899" in extracted
    assert "opaque_bearer_token_abc123xyz" in extracted
    assert "custom_api_key_value_998877" in extracted
    assert "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyX2EifQ.livejwt987654321" in extracted
    assert "application/json" not in extracted

    tmp_cfg.generic_webhook_url = "https://relay.example/hook"
    tmp_cfg.discord_webhook_url = "https://discord.example/api/webhooks/1/tok-secret"
    sent: list[tuple[str, dict[str, Any]]] = []

    def fake_post(url: str, *, json: dict[str, Any], timeout: float) -> _FakeResponse:
        if "discord" in url:
            return _FakeResponse(500, "Upstream rejected opaque_cookie_9f8e7d6c5b4a")
        sent.append((url, json))
        return _FakeResponse(200)

    results = dispatch_webhooks(
        tmp_cfg,
        "Session leak opaque_bearer_token_abc123xyz in title",
        {
            "target_id": "tgt_sess",
            "summary": (
                "Replayed with opaque_cookie_9f8e7d6c5b4a, nested_cookie_secret_778899, "
                "custom_api_key_value_998877 and Accept application/json"
            ),
        },
        store=store,
        post=fake_post,
    )

    assert results == {"discord": False, "generic": True}
    assert len(sent) == 1
    wire = json.dumps(sent[0][1])
    assert "opaque_cookie_9f8e7d6c5b4a" not in wire
    assert "nested_cookie_secret_778899" not in wire
    assert "opaque_bearer_token_abc123xyz" not in wire
    assert "custom_api_key_value_998877" not in wire
    # Benign non-credential header value remains intact
    assert "application/json" in wire

    # notification_failed error log must also scrub live session secrets
    failed_events = [e for e in _read_events(store) if e["kind"] == "notification_failed"]
    assert len(failed_events) == 1
    assert "opaque_cookie_9f8e7d6c5b4a" not in json.dumps(failed_events[0])


def test_generic_webhook_hmac_sha256_signature_header(tmp_cfg: HackbotConfig, store: HuntStore) -> None:
    tmp_cfg.generic_webhook_url = "https://relay.example/hook"
    tmp_cfg.generic_webhook_secret = "whsec_test_signing_key_123456"
    tmp_cfg.slack_webhook_url = "https://hooks.slack.example/services/T1/B1/tok"

    captured: list[dict[str, Any]] = []

    def fake_post(url: str, **kwargs: Any) -> _FakeResponse:
        captured.append({"url": url, **kwargs})
        return _FakeResponse(200)

    results = dispatch_webhooks(
        tmp_cfg,
        "Signed alert mentioning whsec_test_signing_key_123456",
        {"event": "finding.submit_approved", "severity": "high", "note": "whsec_test_signing_key_123456"},
        store=store,
        post=fake_post,
    )
    assert results == {"slack": True, "generic": True}
    assert len(captured) == 2

    slack_call = next(c for c in captured if c["url"] == tmp_cfg.slack_webhook_url)
    assert "json" in slack_call
    assert "headers" not in slack_call

    generic_call = next(c for c in captured if c["url"] == tmp_cfg.generic_webhook_url)
    raw_bytes = generic_call["content"]
    assert isinstance(raw_bytes, bytes)
    headers = generic_call["headers"]
    assert headers["Content-Type"] == "application/json"
    expected_sig = "sha256=" + hmac.new(
        tmp_cfg.generic_webhook_secret.encode("utf-8"), raw_bytes, hashlib.sha256
    ).hexdigest()
    assert headers[GENERIC_SIGNATURE_HEADER] == expected_sig
    assert sign_generic_payload(raw_bytes, tmp_cfg.generic_webhook_secret) == expected_sig

    # Signing secret itself must never leak into the JSON body
    decoded = json.loads(raw_bytes.decode("utf-8"))
    assert decoded["event"] == "finding.submit_approved"
    assert "whsec_test_signing_key_123456" not in raw_bytes.decode("utf-8")


def test_non_blocking_webhook_dispatch_never_stalls_verdicts_or_gateway(
    tmp_cfg: HackbotConfig, store: HuntStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_cfg.generic_webhook_url = "https://relay.example/slow-hook"
    started = threading.Event()
    release = threading.Event()
    worker_threads: list[str] = []

    def slow_post(url: str, **kwargs: Any) -> _FakeResponse:
        worker_threads.append(threading.current_thread().name)
        started.set()
        assert release.wait(timeout=5.0), "test failed to release slow webhook"
        return _FakeResponse(200)

    monkeypatch.setattr(httpx, "post", slow_post)

    # 1. GatewayHandler default notifier returns immediately while slow webhook blocks off-thread
    gw = GatewayHandler(store, config=tmp_cfg)
    try:
        t0 = time.monotonic()
        fut = gw.notifier("Slow alert", {"host": "api.example.com"})
        elapsed_gw = time.monotonic() - t0
        assert fut is not None
        assert elapsed_gw < 0.5, f"Gateway notifier stalled caller for {elapsed_gw:.3f}s"
        assert started.wait(timeout=2.0), "Background webhook worker did not start"
        assert not fut.done(), "Future should still be blocked on slow_post"
        release.set()
        assert fut.result(timeout=5.0) == {"generic": True}
    finally:
        gw.close()

    # Zero leaked hb-notify threads from GatewayHandler after close()
    leaked_gw = [t.name for t in threading.enumerate() if t.name.startswith("hb-notify")]
    assert leaked_gw == [], f"Leaked notify threads after GatewayHandler.close(): {leaked_gw}"
    assert any(name.startswith("hb-notify") for name in worker_threads)

    # 2. record_verdict() returns immediately while slow webhook blocks off-thread
    started.clear()
    release.clear()
    store.upsert_program(make_program())
    store.upsert_target(make_target(status="scouting", surface_type="code"))
    _add_run(store, "tgt_acme_1", "scout_lead", "run_lead_nb")
    _add_run(store, "tgt_acme_1", "tiebreaker", "run_tb_nb")
    cid = store.add_candidate(
        target_id="tgt_acme_1",
        reporter=store.get_run("run_lead_nb"),
        title="Non-blocking verdict test",
        locations=["src/app.rs:10"],
        shipped_version="v1",
        attacker_story="attacker triggers alert",
    )
    store.set_candidate_status(cid, "tiebreak")
    store.set_current_cand("run_tb_nb", cid)
    store.add_prior(cand_id=cid, run=store.get_run("run_tb_nb"), stance="real", severity="high", view="real")

    t1 = time.monotonic()
    record_verdict(
        store,
        store.get_run("run_tb_nb"),
        cid,
        "proved",
        "reproduced",
        report=("Non-blocking verdict", "# Non-blocking verdict\nVerified cleanly.\n"),
        filing=("approve", None),
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-287",
    )
    elapsed_verdict = time.monotonic() - t1
    assert elapsed_verdict < 0.5, f"record_verdict stalled on slow webhook for {elapsed_verdict:.3f}s"
    assert started.wait(timeout=2.0), "Background webhook worker did not start for record_verdict"
    release.set()
    shutdown_notify_executor(wait=True)

    # Zero threads spawned when no webhook is configured
    tmp_cfg.generic_webhook_url = ""
    assert dispatch_webhooks_async(tmp_cfg, "No-op", {"a": 1}, store=store) is None
    assert [t.name for t in threading.enumerate() if t.name.startswith("hb-notify")] == []


def test_no_send_discord_webhook_references_remain_in_src() -> None:
    src_root = Path(__file__).resolve().parents[2] / "src" / "hackbot"
    hits = [
        str(py.relative_to(src_root))
        for py in src_root.rglob("*.py")
        if "send_discord_webhook" in py.read_text(encoding="utf-8")
    ]
    assert hits == []
