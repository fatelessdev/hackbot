"""End-to-end tests for unified core redaction, fail-closed leak gates, and Hackbot HQ secret audit + one-click scrub."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation
from hackbot.core.redact import (
    is_sensitive_key,
    redact_body_text,
    redact_headers,
    redact_text,
    redact_url,
    scan_secret_leaks,
)
from hackbot.core.report_lint import lint_report_text
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import gate, hq
from hackbot.surfaces.web import browse, ops as web_ops, pipeline as web_pipeline
from tests.conftest import make_program, make_target
from tests.runtime.test_gate import FakeSubmitter, TID, _report
from tests.seed import seed_run, seed_web_target


def test_unified_redact_text_url_headers_and_scan_secret_leaks_mask_all_secrets() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7V8secretkeymaterial\n-----END RSA PRIVATE KEY-----"
    live_cookie = "super_live_session_cookie_99887766"
    stripe_key = "sk_live_51AbCdEfGhIjKlMnOpQrStUvWx"
    google_key = "AIzaSyD-1234567890abcdefghijklmnopqrstu"
    csrf_val = "csrf_live_token_abcdef123456"
    sess_val = "custom_opaque_session_secret_xyz987"
    jwt_val = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.signature12345"

    dirty = "\n".join(
        [
            "### Reproduction",
            f"GET /api/v2/export?report_id=1042&access_token={csrf_val} HTTP/1.1",
            f"Cookie: session={live_cookie}; theme=dark",
            f"X-CSRF-Token: {csrf_val}",
            f"X-Session-Token: {sess_val}",
            f"Authorization: Bearer {jwt_val}",
            f"Stripe: {stripe_key} Google: {google_key}",
            f'{{"api_key": "{stripe_key}", "status_code": "200"}}',
            "Path: /home/alice/secrets/dump.txt and /var/flows/flow_1.json.gz",
            pem,
        ]
    )

    audit = scan_secret_leaks(dirty, extra_secrets=[sess_val])
    assert audit["clean"] is False
    assert audit["issue_count"] >= 8
    kinds = {i["kind"] for i in audit["issues"]}
    assert {"raw_cookie", "private_key", "raw_jwt", "auth_header", "api_key", "local_path", "url_secret", "json_secret"} <= kinds

    # Guardrail: raw secret values MUST NEVER appear in scan_secret_leaks output
    serialized = json.dumps(audit)
    for secret in (live_cookie, stripe_key, google_key, csrf_val, sess_val, jwt_val, "MIIEowIBAAKCAQEA7V8secretkeymaterial"):
        assert secret not in serialized

    # Redacting with active session secrets produces a completely clean text
    cleaned = redact_text(dirty, extra_secrets=[sess_val])
    for secret in (live_cookie, stripe_key, google_key, csrf_val, sess_val, jwt_val, "MIIEowIBAAKCAQEA7V8secretkeymaterial", "/home/alice", "/var/flows"):
        assert secret not in cleaned
    assert "report_id=1042" in cleaned
    assert '"status_code": "200"' in cleaned

    recheck = scan_secret_leaks(cleaned, extra_secrets=[sess_val])
    assert recheck["clean"] is True
    assert recheck["issue_count"] == 0

    # redact_url scrubs userinfo, sensitive query params, and extra_secrets while keeping benign params
    url_clean = redact_url(
        f"https://admin:hunter2@api.acme.test/v1/{sess_val}?report_id=1042&access_token={csrf_val}#tok={stripe_key}",
        extra_secrets=[sess_val],
    )
    assert "hunter2" not in url_clean
    assert csrf_val not in url_clean
    assert sess_val not in url_clean
    assert stripe_key not in url_clean
    assert "report_id=1042" in url_clean
    assert "access_token=[REDACTED]" in url_clean

    # redact_headers scrubs X-CSRF-Token, X-Session-Token, Cookie, Set-Cookie, Authorization, Proxy-Authorization
    hdrs = redact_headers(
        {
            "Cookie": f"sid={live_cookie}; pref=1",
            "Set-Cookie": f"sid={live_cookie}; HttpOnly; Path=/",
            "Authorization": f"Bearer {jwt_val}",
            "Proxy-Authorization": f"Basic {sess_val}",
            "X-CSRF-Token": csrf_val,
            "X-Session-Token": sess_val,
            "Content-Type": "application/json",
        },
        extra_secrets=[sess_val],
    )
    assert hdrs["Cookie"] == "sid=[REDACTED]; pref=[REDACTED]"
    assert hdrs["Set-Cookie"] == "sid=[REDACTED]; HttpOnly; Path=/"
    assert hdrs["Authorization"] == "Bearer [REDACTED]"
    assert hdrs["Proxy-Authorization"] == "Basic [REDACTED]"
    assert hdrs["X-CSRF-Token"] == "[REDACTED]"
    assert hdrs["X-Session-Token"] == "[REDACTED]"
    assert hdrs["Content-Type"] == "application/json"


def test_store_active_session_secrets_and_no_duplicate_lint_patterns(store: HuntStore) -> None:
    _prog, tid = seed_web_target(store)
    store.save_session(
        tid,
        "user_a",
        cookies={
            "sid": "cookie_secret_alpha_12345",
            "status": "active",
            "mode": "bearer",
            "short": "short11char",
            "repeat": "aaaaaaaaaaaa",
        },
        headers={
            "Authorization": "Bearer bearer_secret_beta_987654",
            "X-CSRF-Token": "csrf_secret_gamma_555555",
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 TestBrowser",
        },
        jwt_raw="eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYSJ9.sig_delta_9999",
    )
    secrets = store.active_session_secrets(tid)
    assert "cookie_secret_alpha_12345" in secrets
    assert "bearer_secret_beta_987654" in secrets
    assert "csrf_secret_gamma_555555" in secrets
    assert "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYSJ9.sig_delta_9999" in secrets
    # Short words, low-entropy values, and non-sensitive headers MUST NOT be extracted
    for excluded in ("active", "bearer", "short11char", "aaaaaaaaaaaa", "application/json", "Mozilla/5.0 TestBrowser"):
        assert excluded not in secrets
    # Common prose words remain untouched when redacting with active_session_secrets
    prose = "The active bearer token uses application/json."
    assert redact_text(prose, extra_secrets=secrets) == prose

    # No legacy lint definitions remain in surfaces/web/ops.py (linting lives in core/report_lint.py)
    assert not hasattr(web_ops, "_LINT_PATTERNS")
    assert not hasattr(web_ops, "lint_report_text")
    # core/report_lint.py catches active session secrets with masked matches
    lres = lint_report_text(
        "Leaked token: cookie_secret_alpha_12345\n",
        extra_secrets=secrets,
    )
    assert lres["clean"] is False
    assert "cookie_secret_alpha_12345" not in json.dumps(lres)


def test_hq_finding_detail_secret_audit_blocks_approval_and_scrub_recovers(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    rid = _report(store, filing=("approve", None))
    rep = store.get_report(rid)
    cand_id = int(rep["cand_id"])

    # Add an active session secret and inject an unredacted report + draft + proof output
    sess_tok = "live_session_opaque_token_424242"
    store.save_session(TID, "user_a", cookies={"sid": sess_tok})

    raw_cookie = "session=live_cookie_value_9988776655"
    dirty_md = (
        "## Summary\n"
        "IDOR exposes admin invoice exports.\n\n"
        "### Reproduction Request\n"
        f"Cookie: {raw_cookie}\n"
        f"X-Custom: {sess_tok}\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA7V8secretmaterial\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    store.update_report_text(
        rid,
        title="IDOR exposes admin invoice exports",
        markdown=dirty_md,
        polished_title="IDOR exposes admin invoice exports",
        polished_markdown=dirty_md,
    )
    store.set_draft(cand_id=cand_id, run_id="run_checker", title="Draft", markdown=dirty_md)

    # Write a proof output file with a raw secret and confirm _output() redacts it
    exp_file = tmp_path / "exploit.out"
    exp_file.write_text(f"Authorization: Bearer {sess_tok}\n", encoding="utf-8")
    store.conn.execute("UPDATE verdicts SET exploit_output_path=? WHERE cand_id=?", (str(exp_file), cand_id))
    store.conn.commit()

    # 1. finding_detail() returns secret_audit with clean=False and ZERO raw secrets
    detail = hq.finding_detail(store, cand_id, tmp_cfg)
    sa = detail["report"]["secret_audit"]
    assert sa["clean"] is False
    assert sa["issue_count"] >= 3
    assert detail["secret_audit"] == sa
    # Proof output returned by finding_detail() is redacted
    assert sess_tok not in detail["verdicts"][-1]["exploit"]["out"]
    # Zero raw secret values in secret_audit JSON
    sa_json = json.dumps(sa)
    assert "live_cookie_value_9988776655" not in sa_json
    assert sess_tok not in sa_json
    assert "MIIEowIBAAKCAQEA7V8secretmaterial" not in sa_json

    # 2. hq.decide(..., "approve") rejects uncleaned reports fail-closed
    blocked = hq.decide(store, tmp_cfg, cand_id, "approve")
    assert blocked["ok"] is False
    assert "report" not in blocked
    assert store.get_report(rid)["operator_status"] == "pending"

    # 3. `hb hq scrub <cand_id>` cleans report + draft in SQLite and passes secret check
    client = hb.HbClient(config=tmp_cfg)
    client.cap_token = None
    scrub_res = hb.dispatch(hb.build_parser().parse_args(["hq", "scrub", str(cand_id)]), client, tmp_cfg)
    assert scrub_res["ok"] is True
    assert scrub_res["clean"] is True
    assert scrub_res["secret_audit"]["issue_count"] == 0

    # Stored report and draft are both scrubbed
    clean_rep = store.get_report(rid)
    for blob in (clean_rep["markdown"], clean_rep["polished_markdown"], store.get_draft(cand_id)["markdown"]):
        assert "live_cookie_value_9988776655" not in blob
        assert sess_tok not in blob
        assert "MIIEowIBAAKCAQEA7V8secretmaterial" not in blob

    # 4. finding_detail() now reports clean=True and approval succeeds
    detail_after = hq.finding_detail(store, cand_id, tmp_cfg)
    assert detail_after["report"]["secret_audit"]["clean"] is True
    approved = hq.decide(store, tmp_cfg, cand_id, "approve")
    assert approved["ok"] is True
    assert approved["operator_status"] == "approved"
    assert sess_tok not in approved["report"]


def test_filer_and_bounty_chrome_submitter_fail_closed_on_secret_leaks(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    rid = _report(store, minutes=0, platform="hackerone", filing=("approve", None))
    store.conn.execute("UPDATE reports SET auto_submit_after=? WHERE report_id=?", (utc_now_iso(-5), rid))
    sess_tok = "opaque_session_secret_filer_998877"
    store.save_session(TID, "user_a", cookies={"sid": sess_tok})
    dirty_md = f"X-Session-Token: {sess_tok}\n"
    store.update_report_text(
        rid,
        title="Leaky report",
        markdown=dirty_md,
        polished_title="Leaky report",
        polished_markdown=dirty_md,
    )

    sub = FakeSubmitter()
    filer = gate.Filer(store, tmp_cfg, submitter=sub)  # type: ignore[arg-type]
    results = filer.file_due()
    assert len(results) == 1
    assert results[0]["status"] == "blocked_secret_leak"
    assert sub.calls == []
    assert "Secret check blocked filing" in str(store.get_report(rid)["submit_note"])

    # Direct BountyChromeSubmitter.submit_or_stage() also fails closed before calling driver
    class _ForbiddenDriver:
        def __init__(self) -> None:
            self.called = False

        def inspect_and_fill_report(self, *a: Any, **kw: Any) -> dict[str, Any]:
            self.called = True
            return {"submitted": True}

    drv = _ForbiddenDriver()
    submitter = browse.BountyChromeSubmitter(tmp_cfg, driver=drv)  # type: ignore[arg-type]
    out = submitter.submit_or_stage(
        "hackerone",
        "acme-sec",
        {"title": "Leaky", "description": "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."},
        click_submit=True,
    )
    assert out["status"] == "blocked_secret_leak"
    assert drv.called is False


def test_web_evidence_pack_and_gateway_obs_redact_headers_urls_and_session_secrets(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_fg_sec", target_id=tid, role="final_gate")
    seed_run(store, run_id="run_vd_sec", target_id=tid, role="web_deep")
    vd_run = store.get_run("run_vd_sec")
    assert vd_run is not None

    sess_secret = "opaque_session_secret_77889900"
    csrf_secret = "csrf_header_secret_11223344"
    store.save_session(tid, "user_a", cookies={"sid": sess_secret})

    flow_path = tmp_path / "flow_sec1.json.gz"
    raw_flow = {
        "url": f"https://app.example.test/api/export?report_id=7&access_token={csrf_secret}",
        "method": "GET",
        "status": 200,
        "request_headers": {
            "Cookie": f"sid={sess_secret}",
            "X-CSRF-Token": csrf_secret,
            "X-Session-Token": sess_secret,
        },
        "response_headers": {
            "Set-Cookie": f"sid={sess_secret}; HttpOnly",
            "X-Auth-Token": csrf_secret,
        },
        "request_body": json.dumps({"token": csrf_secret, "note": sess_secret}),
        "response_body": json.dumps({"ok": True, "echo": sess_secret}),
    }
    with gzip.open(flow_path, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps(raw_flow))

    store.insert_observation(
        Observation(
            flow_id="flow_01SEC0000000000000001",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            host="app.example.test",
            method="GET",
            path_shape="/api/export",
            status=200,
            content_type="application/json",
            body_hash="h1",
            body_len=40,
            flow_file_ref=str(flow_path),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )

    # 1. Gateway `_read_obs_flow(..., redact_secrets=True)` redacts URL, headers, body, and session secrets
    gw = GatewayHandler(store, config=tmp_cfg)
    obs_res = gw._read_obs_flow(tid, "flow_01SEC0000000000000001", redact_secrets=True)
    assert obs_res is not None
    obs_json = json.dumps(obs_res)
    assert sess_secret not in obs_json
    assert csrf_secret not in obs_json
    assert obs_res["flow"]["request_headers"]["X-CSRF-Token"] == "[REDACTED]"
    assert obs_res["flow"]["request_headers"]["X-Session-Token"] == "[REDACTED]"
    assert "report_id=7" in obs_res["flow"]["url"]

    # 2. Web draft scrubbing + evidence pack redaction
    cid = store.add_candidate(
        target_id=tid,
        reporter=vd_run,
        title="Export leak",
        locations=["GET /api/export"],
        shipped_version="live",
        attacker_story="leaks export",
    )
    web_pipeline.record_web_verdict(
        store,
        vd_run,
        cid,
        "proved",
        "verified",
        report=("Export leak", f"Used token {sess_secret} and X-CSRF-Token: {csrf_secret}"),
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-639",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_01SEC0000000000000001"]}),
    )
    # Stored draft must already be scrubbed
    draft = store.get_draft(cid)
    assert draft is not None
    assert sess_secret not in draft["markdown"]
    assert csrf_secret not in draft["markdown"]

    fg_notes = tmp_path / "fg_notes"
    fg_notes.mkdir()
    rep_file = fg_notes / f"report-{cid}.md"
    rep_file.write_text(draft["markdown"], encoding="utf-8")
    pack_path, _overlaps = web_pipeline._build_final_gate_evidence_pack(
        store,
        tid,
        store.get_candidate(cid),
        rep_file,
        ["flow_01SEC0000000000000001"],
        [],
        fg_notes,
    )
    pack_text = pack_path.read_text(encoding="utf-8")
    assert sess_secret not in pack_text
    assert csrf_secret not in pack_text
    assert "report_id=7" in pack_text
    assert not hasattr(web_pipeline, "_redact_evidence_headers")


def test_hq_finding_luau_renders_secret_check_and_scrub_and_approve_cta() -> None:
    luau = (Path(__file__).resolve().parents[2] / "hq-plugin" / "finding.luau").read_text(encoding="utf-8")
    assert "Secret check passed" in luau
    assert "Secret check blocked approval" in luau
    assert "Scrub & approve" in luau
    assert '"hq", "scrub"' in luau
    assert '"hq", "approve"' in luau
    assert "r.secret_audit" in luau
    assert "P.STUCK" in luau
    assert "OK" in luau


def test_empirical_audit_twelve_patterns_form_body_benign_codes_and_home_tmp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Unsigned alg:none JWT + multiline & \n-escaped PEM + Digest auth + modern provider keys + Luhn card + SSN + deterministic email hash
    alg_none_jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9."
    escaped_pem = '"key": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBK\\n-----END PRIVATE KEY-----"'
    digest_hdr = 'Authorization: Digest username="alice", realm="api", nonce="dcd98b71", response="6629fae49393a05397450978507c4ef1"'
    anthropic_key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456"
    gitlab_pat = "glpat-abcdefghijklmnopqrstuvwx"
    hf_tok = "hf_abcdefghijklmnopqrstuvwxyz1234"
    card_num = "4532-0151-1283-0366"
    ssn_num = "123-45-6789"
    email_a = "Alice@Victim.test"
    email_b = "bob@victim.test"

    blob = "\n".join(
        [
            f"Unsigned JWT: {alg_none_jwt}",
            escaped_pem,
            digest_hdr,
            f"Keys: {anthropic_key} {gitlab_pat} {hf_tok}",
            f"Card: {card_num} SSN: {ssn_num}",
            f"Actors: {email_a} and {email_a.lower()} vs {email_b}",
        ]
    )
    audit = scan_secret_leaks(blob)
    assert audit["clean"] is False
    kinds = {i["kind"] for i in audit["issues"]}
    assert {"raw_jwt", "private_key", "raw_bearer", "api_key", "credit_card", "ssn", "pii_email"} <= kinds
    serialized = json.dumps(audit)
    for raw_secret in (alg_none_jwt, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBK", "6629fae49393a05397450978507c4ef1", anthropic_key, gitlab_pat, hf_tok, card_num, ssn_num, email_a, email_b):
        assert raw_secret not in serialized

    cleaned = redact_text(blob)
    for raw_secret in (alg_none_jwt, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBK", "6629fae49393a05397450978507c4ef1", anthropic_key, gitlab_pat, hf_tok, card_num, ssn_num, email_a, email_a.lower(), email_b):
        assert raw_secret not in cleaned
    assert "[REDACTED_JWT]" in cleaned
    assert "[REDACTED_PRIVATE_KEY]" in cleaned
    assert "Authorization: Digest [REDACTED]" in cleaned
    assert "[REDACTED_CARD]" in cleaned
    assert "[REDACTED_SSN]" in cleaned
    # Deterministic short-hash email tags preserve identity correlation across case variants
    import hashlib

    tag_a = f"[REDACTED_EMAIL:{hashlib.sha256(email_a.lower().encode()).hexdigest()[:6]}]"
    tag_b = f"[REDACTED_EMAIL:{hashlib.sha256(email_b.lower().encode()).hexdigest()[:6]}]"
    assert cleaned.count(tag_a) == 2
    assert tag_b in cleaned and tag_a != tag_b
    assert scan_secret_leaks(cleaned)["clean"] is True

    # 2. Pair-preserving JSON + application/x-www-form-urlencoded body scrubbing
    dup_json = '{"role": "user", "role": "admin", "password": "secretValue12345", "status_code": 200}'
    red_json = redact_body_text(dup_json, content_type="application/json")
    assert red_json is not None
    assert red_json.count('"role"') == 2
    assert '"password": "[REDACTED]"' in red_json
    assert '"status_code": 200' in red_json

    form_body = "role=user&role=admin&password=secretValue12345&email=alice%40victim.test&status_code=200"
    red_form = redact_body_text(form_body, content_type="application/x-www-form-urlencoded")
    assert red_form is not None
    assert "role=user&role=admin" in red_form
    assert "password=[REDACTED]" in red_form
    assert "alice" not in red_form
    assert tag_a in red_form
    assert "status_code=200" in red_form

    # 3. Benign *_code exemptions in is_sensitive_key()
    for benign in ("status_code", "country_code", "error_code", "http_code", "auth_error_code", "access_status_code", "currency_code", "postal_code"):
        assert not is_sensitive_key(benign), f"benign key should not be flagged: {benign}"
    for sensitive in ("invite_code", "join_code", "verification_code", "reset_code", "otp_code", "mfa_code", "auth_code", "access_code", "passcode"):
        assert is_sensitive_key(sensitive), f"sensitive key should be flagged: {sensitive}"

    # 4. HOME=/tmp boundary matching skips /, /tmp, /var/tmp, /root without corrupting /tmp paths
    for skip_home in ("/", "/tmp", "/var/tmp", "/root"):
        monkeypatch.setenv("HOME", skip_home)
        sample = "Saved artifact at /tmp/report.txt and /var/tmp/out.log and /tmpfiles/a"
        assert redact_text(sample) == sample


def test_gateway_op_obs_redacts_url_race_burst_entities_brief_and_body_grep_for_final_gate(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _prog, tid = seed_web_target(store)
    seed_run(store, run_id="run_fg_obs", target_id=tid, role="final_gate")
    seed_run(store, run_id="run_jury_obs", target_id=tid, role="jury")
    seed_run(store, run_id="run_deep_obs", target_id=tid, role="web_deep")

    sess_secret = "opaque_session_secret_gateway_991122"
    csrf_secret = "csrf_token_gateway_88223344"
    victim_email = "victim@acme.test"
    store.save_session(tid, "user_a", cookies={"sid": sess_secret})

    flow_path = tmp_path / "flow_gw_obs.json.gz"
    raw_flow = {
        "url": f"https://app.example.test/api/pay?access_token={csrf_secret}&id=99",
        "method": "POST",
        "status": 200,
        "request_headers": {
            "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": f"sid={sess_secret}",
        },
        "response_headers": {
            "Content-Type": "application/json",
            "Location": f"https://app.example.test/done?token={csrf_secret}",
        },
        "request_body": f"amount=10&password={csrf_secret}&note={sess_secret}",
        "response_body": json.dumps({"ok": True, "email": victim_email, "token": sess_secret}),
        "race_burst": {
            "count": 2,
            "samples": [
                {"url": f"https://app.example.test/api/pay?token={csrf_secret}", "email": victim_email, "note": sess_secret}
            ],
        },
    }
    with gzip.open(flow_path, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps(raw_flow))

    fid = "flow_01GWOBS000000000001"
    store.insert_observation(
        Observation(
            flow_id=fid,
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            host="app.example.test",
            method="POST",
            path_shape=f"/api/pay?access_token={csrf_secret}",
            status=200,
            content_type="application/json",
            body_hash="h_gw",
            body_len=64,
            flow_file_ref=str(flow_path),
            entities_json=json.dumps({"emails": [victim_email], "signals": [f"leaked {sess_secret}"]}),
            scope_status="in_scope",
            unreliable=0,
        )
    )

    gw = GatewayHandler(store, config=tmp_cfg)
    for role_run_id in ("run_fg_obs", "run_jury_obs"):
        run = dict(store.get_run(role_run_id))  # type: ignore[arg-type]

        # obs get (full): url, path_shape, race_burst, entities, observation.entities_json, bodies all redacted
        full = gw._op_obs(run, {"action": "get", "flow_id": fid})
        full_json = json.dumps(full)
        for leak in (sess_secret, csrf_secret, victim_email):
            assert leak not in full_json, f"{role_run_id} obs get leaked {leak}"
        assert "id=99" in full["flow"]["url"]

        # obs get (brief): url, location, previews, signals all redacted
        brief = gw._op_obs(run, {"action": "get", "flow_id": fid, "brief": True})
        brief_json = json.dumps(brief)
        for leak in (sess_secret, csrf_secret, victim_email):
            assert leak not in brief_json, f"{role_run_id} obs brief leaked {leak}"

        # obs list without filter redacts path_shape & entities_json
        listed = gw._op_obs(run, {"action": "list"})
        listed_json = json.dumps(listed)
        for leak in (sess_secret, csrf_secret, victim_email):
            assert leak not in listed_json, f"{role_run_id} obs list leaked {leak}"

        # obs list --body-grep runs against redacted bodies (cannot match raw secret/PII, CAN match benign text)
        probe_secret = gw._op_obs(run, {"action": "list", "body_grep": sess_secret})
        assert probe_secret["observations"] == []
        probe_csrf = gw._op_obs(run, {"action": "list", "body_grep": csrf_secret})
        assert probe_csrf["observations"] == []
        probe_email = gw._op_obs(run, {"action": "list", "body_grep": victim_email})
        assert probe_email["observations"] == []
        probe_benign = gw._op_obs(run, {"action": "list", "body_grep": "amount=10"})
        assert len(probe_benign["observations"]) == 1

    # Non-restricted role (web_deep) can still grep raw body for live investigation
    deep_run = dict(store.get_run("run_deep_obs"))  # type: ignore[arg-type]
    assert len(gw._op_obs(deep_run, {"action": "list", "body_grep": sess_secret})["observations"]) == 1
