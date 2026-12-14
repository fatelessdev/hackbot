"""Tests for unified secret redaction (`core/redact.py`), stdlib export engine (`core/export.py`),
host-only `hb report export` / `hb hq export`, and enriched `_host_status()` report summaries."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.export import export_reports, load_export_records, render_sarif
from hackbot.core.redact import redact_text
from hackbot.core.report_lint import lint_report_text
from hackbot.core.store import HuntStore
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target


_SAMPLE_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n"
    "-----END RSA PRIVATE KEY-----"
)
_SAMPLE_GH_PAT = "github_pat_11ABCDEFG0123456789_abcdefghijklmnopQRSTUV"
_SAMPLE_STRIPE = "sk_live_51H7xY2AbCdEfGhIjKlMnOpQr"
_SAMPLE_SLACK_BOT = "xoxb-1234567890-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
_SAMPLE_SLACK_USER = "xoxp-9876543210-123456789012-ZyXwVuTsRqPoNmLkJiHgFeDc"
_SAMPLE_GOOGLE = "AIzaSyD-1234567890abcdefGHIJKLMN_opqrST"
_SAMPLE_URL_CRED = "postgres://admin:S3cr3tP4ss!@db.internal.example.com:5432/prod"
_SAMPLE_HTTPS_CRED = "https://alice:hunter2@api.example.com/v1/export"


def test_redact_text_scrubs_private_keys_saas_tokens_and_url_credentials_idempotently() -> None:
    raw = "\n".join(
        [
            f"PEM:\n{_SAMPLE_PEM}",
            f"Bare header: -----BEGIN EC PRIVATE KEY-----",
            f"GH: {_SAMPLE_GH_PAT}",
            f"Stripe: {_SAMPLE_STRIPE}",
            f"Slack bot: {_SAMPLE_SLACK_BOT}",
            f"Slack user: {_SAMPLE_SLACK_USER}",
            f"Google: {_SAMPLE_GOOGLE}",
            f"DB: {_SAMPLE_URL_CRED}",
            f"API: {_SAMPLE_HTTPS_CRED}",
        ]
    )
    redacted = redact_text(raw)

    for leaked in (
        "MIIEpAIBAAKCAQEA",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "github_pat_",
        "sk_live_",
        "xoxb-",
        "xoxp-",
        "AIza",
        "admin:S3cr3tP4ss!",
        "alice:hunter2",
    ):
        assert leaked not in redacted, f"secret leaked: {leaked}"

    assert "[REDACTED_PRIVATE_KEY]" in redacted
    assert "[REDACTED_GH_TOKEN]" in redacted
    assert "[REDACTED_STRIPE_KEY]" in redacted
    assert "[REDACTED_SLACK_TOKEN]" in redacted
    assert "[REDACTED_GOOGLE_KEY]" in redacted
    assert "postgres://[REDACTED]@db.internal.example.com:5432/prod" in redacted
    assert "https://[REDACTED]@api.example.com/v1/export" in redacted
    # Idempotency check
    assert redact_text(redacted) == redacted

    # Unified scanner parity with core/report_lint.py (maintain #5):
    # raw github_pat_, Slack tokens, and URL credentials fail lint; redacted text passes cleanly.
    for raw_snippet, expected_kind in (
        (_SAMPLE_GH_PAT, "raw_secret_token"),
        (_SAMPLE_SLACK_BOT, "raw_secret_token"),
        (_SAMPLE_SLACK_USER, "raw_secret_token"),
        (_SAMPLE_URL_CRED, "url_credentials"),
        (_SAMPLE_HTTPS_CRED, "url_credentials"),
    ):
        lint_bad = lint_report_text(f"# Finding\n\n{raw_snippet}\n")
        assert lint_bad["ok"] is False, f"{raw_snippet} should fail report_lint"
        assert any(i["kind"] == expected_kind for i in lint_bad["issues"]), lint_bad["issues"]
    lint_clean = lint_report_text(f"# Finding\n\n{redacted}\n")
    assert lint_clean["ok"] is True, lint_clean["issues"]


def _validate_sarif_2_1_0(doc: dict[str, Any]) -> None:
    """Validate an emitted document against OASIS SARIF 2.1.0 structural invariants."""
    assert isinstance(doc, dict)
    assert doc.get("$schema") == "https://json.schemastore.org/sarif-2.1.0.json"
    assert doc.get("version") == "2.1.0"
    runs = doc.get("runs")
    assert isinstance(runs, list) and len(runs) >= 1

    valid_levels = {"error", "warning", "note", "none"}
    for run in runs:
        assert isinstance(run, dict)
        tool = run.get("tool")
        assert isinstance(tool, dict)
        driver = tool.get("driver")
        assert isinstance(driver, dict)
        assert isinstance(driver.get("name"), str) and driver["name"]
        assert isinstance(driver.get("version"), str) and driver["version"]
        assert isinstance(driver.get("informationUri"), str) and driver["informationUri"].startswith("https://")

        rules = driver.get("rules")
        assert isinstance(rules, list)
        rule_ids: set[str] = set()
        for rule in rules:
            assert isinstance(rule, dict)
            rid = rule.get("id")
            assert isinstance(rid, str) and rid and rid not in rule_ids
            rule_ids.add(rid)
            assert isinstance(rule.get("name"), str) and rule["name"]
            assert isinstance(rule.get("shortDescription"), dict)
            assert isinstance(rule["shortDescription"].get("text"), str) and rule["shortDescription"]["text"]
            assert isinstance(rule.get("help"), dict)
            assert isinstance(rule["help"].get("text"), str) and rule["help"]["text"]
            rprops = rule.get("properties")
            assert isinstance(rprops, dict)
            assert isinstance(rprops.get("tags"), list) and all(isinstance(t, str) for t in rprops["tags"])
            sec_sev = float(rprops["security-severity"])
            assert 0.0 <= sec_sev <= 10.0

        results = run.get("results")
        assert isinstance(results, list)
        for res in results:
            assert isinstance(res, dict)
            assert res.get("ruleId") in rule_ids
            assert res.get("level") in valid_levels
            msg = res.get("message")
            assert isinstance(msg, dict)
            assert isinstance(msg.get("text"), str) and msg["text"]
            if "markdown" in msg:
                assert isinstance(msg["markdown"], str)
            locs = res.get("locations")
            assert isinstance(locs, list) and len(locs) >= 1
            for loc in locs:
                assert isinstance(loc, dict)
                phys = loc.get("physicalLocation")
                assert isinstance(phys, dict)
                art = phys.get("artifactLocation")
                assert isinstance(art, dict)
                assert isinstance(art.get("uri"), str) and art["uri"]
                if "region" in phys:
                    reg = phys["region"]
                    assert isinstance(reg, dict)
                    assert isinstance(reg.get("startLine"), int) and reg["startLine"] >= 1
                    if "endLine" in reg:
                        assert isinstance(reg["endLine"], int) and reg["endLine"] >= reg["startLine"]
                if "logicalLocations" in loc:
                    assert isinstance(loc["logicalLocations"], list) and len(loc["logicalLocations"]) >= 1
                    for lloc in loc["logicalLocations"]:
                        assert isinstance(lloc.get("name"), str) and lloc["name"]
                        assert isinstance(lloc.get("fullyQualifiedName"), str) and lloc["fullyQualifiedName"]
            fps = res.get("partialFingerprints")
            assert isinstance(fps, dict) and all(isinstance(k, str) and isinstance(v, str) and v for k, v in fps.items())
            props = res.get("properties")
            assert isinstance(props, dict)
            assert 0.0 <= float(props["security-severity"]) <= 10.0
            if "cvss_score" in props:
                assert 0.0 <= float(props["cvss_score"]) <= 10.0


def _seed_two_reports(store: HuntStore) -> dict[str, Any]:
    """Seed one code target (critical, approved, SUBMIT_APPROVED) and one web target (medium, pending, HOLD)
    including raw secrets and XSS payloads in stored SQLite rows to test export-time scrubbing & escaping."""
    p_code = make_program("prg_code", platform="oss", handle="acme-core")
    store.upsert_program(p_code)
    t_code = "tgt_code"
    store.upsert_target(make_target(t_code, "prg_code", surface_type="code", status="done"))
    seed_run(store, run_id="run_code_fg", target_id=t_code, role="checker")
    r_code = store.get_run("run_code_fg")
    assert r_code is not None
    c1 = store.add_candidate(
        target_id=t_code,
        reporter=r_code,
        title="Arbitrary RCE via <script>alert(1)</script> deserializer",
        locations=["src/deser.rs:42-55"],
        shipped_version="v2.1.0",
        attacker_story="Attacker sends crafted payload with https://ops:topsecret@ci.example.com/hook",
    )
    store.add_verdict(
        cand_id=c1,
        run=r_code,
        verdict="proved",
        reason="Exploited cleanly",
        severity="critical",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-502",
    )
    rep1 = store.add_report(
        cand_id=c1,
        written_by="checker",
        title="Arbitrary RCE via <script>alert(1)</script> deserializer",
        markdown=(
            "## Summary\n"
            f"Leaked key:\n```\n{_SAMPLE_PEM}\n```\n"
            f"Tokens: {_SAMPLE_GH_PAT} {_SAMPLE_STRIPE} {_SAMPLE_SLACK_BOT} {_SAMPLE_SLACK_USER} {_SAMPLE_GOOGLE}\n"
            f"DB URL: {_SAMPLE_URL_CRED}\n"
            "Payload: <img src=x onerror=alert(1)>\n"
        ),
        self_proved=False,
        auto_submit_after=None,
    )
    store.set_final_look(rep1, verdict="SUBMIT_APPROVED", note="Verified", polished_title=None, polished_markdown=None)
    store.set_operator_status(rep1, "approved")

    _p2, t_web = seed_web_target(store)
    seed_run(store, run_id="run_web_fg", target_id=t_web, role="final_gate")
    r_web = store.get_run("run_web_fg")
    assert r_web is not None
    c2 = store.add_candidate(
        target_id=t_web,
        reporter=r_web,
        title="Cross-tenant read on /api/v1/orders",
        locations=["GET /api/v1/orders"],
        shipped_version="live",
        attacker_story="user_b reads user_a order",
    )
    store.add_verdict(
        cand_id=c2,
        run=r_web,
        verdict="proved",
        reason="Verified IDOR",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-639",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_1"], "token_leak": _SAMPLE_GOOGLE}),
    )
    rep2 = store.add_report(
        cand_id=c2,
        written_by="final_gate",
        title="Cross-tenant read on /api/v1/orders",
        markdown=f"## PoC\nReplay against {_SAMPLE_HTTPS_CRED}\n",
        self_proved=False,
        auto_submit_after=None,
    )
    store.set_final_look(rep2, verdict="HOLD", note="Check scope", polished_title=None, polished_markdown=None)
    return {"t_code": t_code, "t_web": t_web, "c1": c1, "c2": c2, "rep1": rep1, "rep2": rep2}


def _assert_zero_leaked_secrets(text: str) -> None:
    for secret in (
        "MIIEpAIBAAKCAQEA",
        "-----BEGIN RSA PRIVATE KEY-----",
        "github_pat_",
        "sk_live_",
        "xoxb-",
        "xoxp-",
        "AIza",
        "admin:S3cr3tP4ss!",
        "alice:hunter2",
        "ops:topsecret",
    ):
        assert secret not in text, f"exported output leaked {secret!r}"


def test_sarif_export_schema_mapping_and_secret_scrubbing(store: HuntStore, tmp_path: Path) -> None:
    ids = _seed_two_reports(store)
    out_file = tmp_path / "findings.sarif"
    res = export_reports(store, fmt="sarif", output=out_file)
    assert res["ok"] is True and res["count"] == 2 and out_file.is_file()

    raw = out_file.read_text(encoding="utf-8")
    _assert_zero_leaked_secrets(raw)

    sarif = json.loads(raw)
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Hackbot"
    rule_ids = {r["id"] for r in driver["rules"]}
    assert rule_ids == {"CWE-502", "CWE-639"}

    results = run["results"]
    assert len(results) == 2
    # Sorted by severity desc -> critical first, medium second
    r_crit, r_med = results[0], results[1]
    assert r_crit["ruleId"] == "CWE-502"
    assert r_crit["level"] == "error"
    assert r_crit["properties"]["cvss_score"] == 9.8
    assert r_crit["properties"]["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert r_crit["properties"]["cwe"] == "CWE-502"
    assert r_crit["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/deser.rs"
    assert r_crit["locations"][0]["physicalLocation"]["region"] == {"startLine": 42, "endLine": 55}
    assert r_crit["partialFingerprints"]["hackbotReportId"] == ids["rep1"]

    assert r_med["ruleId"] == "CWE-639"
    assert r_med["level"] == "warning"
    assert r_med["properties"]["cvss_score"] == 6.5
    assert r_med["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "/api/v1/orders"
    assert r_med["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "GET /api/v1/orders"

    # Strict SARIF 2.1.0 structural validation (populated + empty edge cases)
    _validate_sarif_2_1_0(sarif)
    _validate_sarif_2_1_0(render_sarif([]))

    # Determinism check
    assert render_sarif(load_export_records(store)) == sarif


def test_jsonl_html_and_markdown_exports_and_xss_escaping(store: HuntStore, tmp_path: Path) -> None:
    _seed_two_reports(store)

    # JSONL
    jsonl_file = tmp_path / "findings.jsonl"
    res_jsonl = export_reports(store, fmt="jsonl", output=jsonl_file)
    assert res_jsonl["ok"] is True and res_jsonl["count"] == 2
    jsonl_text = jsonl_file.read_text(encoding="utf-8")
    _assert_zero_leaked_secrets(jsonl_text)
    rows = [json.loads(line) for line in jsonl_text.splitlines() if line.strip()]
    assert len(rows) == 2 and rows[0]["severity"] == "critical" and rows[1]["severity"] == "medium"

    # HTML
    html_file = tmp_path / "report.html"
    res_html = export_reports(store, fmt="html", output=html_file)
    assert res_html["ok"] is True and res_html["count"] == 2
    html_text = html_file.read_text(encoding="utf-8")
    _assert_zero_leaked_secrets(html_text)
    assert "<!DOCTYPE html>" in html_text
    # Strict XSS escaping: no raw script or img onerror tags
    assert "<script>alert(1)</script>" not in html_text
    assert "<img src=x onerror=alert(1)>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_text

    # Markdown directory
    md_dir = tmp_path / "md-export"
    res_md = export_reports(store, fmt="markdown", output=md_dir)
    assert res_md["ok"] is True and res_md["count"] == 2
    index_path = md_dir / "README.md"
    assert index_path.is_file()
    assert len(res_md["files"]) == 3  # README.md + 2 findings
    for p_str in res_md["files"]:
        content = Path(p_str).read_text(encoding="utf-8")
        _assert_zero_leaked_secrets(content)
    index_text = index_path.read_text(encoding="utf-8")
    assert "CWE-502" in index_text and "CWE-639" in index_text


def test_export_filters_target_cand_status_verdict_min_severity(store: HuntStore) -> None:
    ids = _seed_two_reports(store)
    assert len(load_export_records(store, target_id=ids["t_web"])) == 1
    assert len(load_export_records(store, cand_id=ids["c1"])) == 1
    assert len(load_export_records(store, operator_status="approved")) == 1
    assert len(load_export_records(store, neon_verdict="HOLD")) == 1
    assert len(load_export_records(store, min_severity="high")) == 1
    assert len(load_export_records(store, min_severity="medium")) == 2
    assert len(load_export_records(store, target_id=ids["t_web"], min_severity="high")) == 0


def test_cli_report_export_stdout_and_host_only_rejection(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ids = _seed_two_reports(store)
    monkeypatch.setenv("HACKBOT_HOME", str(tmp_cfg.var_dir))
    monkeypatch.setenv("HACKBOT_DB", str(tmp_cfg.db_path))
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.delenv("HB_SURFACE", raising=False)

    # 1. `hb report export --format sarif` writes valid SARIF 2.1.0 directly to stdout
    buf = io.StringIO()
    monkeypatch.setattr("sys.stdout", buf)
    rc = hb.main(["report", "export", "--format", "sarif"])
    assert rc == 0
    sarif = json.loads(buf.getvalue())
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 2
    _assert_zero_leaked_secrets(buf.getvalue())

    # 2. `hb report export --format jsonl --output <file>` writes file and prints JSON summary
    out_jsonl = tmp_path / "out.jsonl"
    buf2 = io.StringIO()
    monkeypatch.setattr("sys.stdout", buf2)
    rc2 = hb.main(["report", "export", "--format", "jsonl", "--output", str(out_jsonl), "--target", ids["t_code"]])
    assert rc2 == 0
    summary = json.loads(buf2.getvalue())
    assert summary["ok"] is True and summary["count"] == 1 and out_jsonl.is_file()

    # 3. Worker with HB_CAP_TOKEN fails with host-only error on BOTH `hb report export` and `hb hq export`
    worker = hb.HbClient(config=tmp_cfg, cap_token="hb_worker_token_12345")
    with pytest.raises(hb.HbError, match="host-only"):
        hb.dispatch(hb.build_parser(sandboxed=False).parse_args(["report", "export", "--format", "sarif"]), worker, tmp_cfg)
    with pytest.raises(hb.HbError, match="not available to agents"):
        hb.dispatch(hb.build_parser(sandboxed=False).parse_args(["hq", "export", "--format", "sarif"]), worker, tmp_cfg)

    # Also test CLI main() with HB_CAP_TOKEN in env for `hb report export`
    monkeypatch.setenv("HB_CAP_TOKEN", "hb_worker_token_12345")
    buf3 = io.StringIO()
    monkeypatch.setattr("sys.stdout", buf3)
    rc3 = hb.main(["report", "export", "--format", "sarif"])
    assert rc3 == 1
    err_payload = json.loads(buf3.getvalue())
    assert err_payload["ok"] is False and "host-only" in err_payload["error"]


def test_host_status_enriches_reports_with_severity_cvss_and_cwe(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _seed_two_reports(store)
    client = hb.HbClient(config=tmp_cfg, cap_token="")
    status = hb._host_status(tmp_cfg, client)
    assert status["ok"] is True
    by_cwe = {r["cwe"]: r for r in status["reports"]}
    assert "CWE-502" in by_cwe and "CWE-639" in by_cwe
    assert by_cwe["CWE-502"]["severity"] == "critical"
    assert by_cwe["CWE-502"]["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert by_cwe["CWE-639"]["severity"] == "medium"
    assert by_cwe["CWE-639"]["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"


def test_redact_and_scan_cover_generic_x_key_headers_and_escaped_json_secrets() -> None:
    from hackbot.core.flows import build_curl_command, build_har_archive
    from hackbot.core.redact import is_sensitive_key, scan_secret_leaks

    assert is_sensitive_key("X-Partner-Key") is True
    assert is_sensitive_key("x-custom-billing-key") is True
    assert is_sensitive_key("x-key") is True
    assert is_sensitive_key("X-Request-Id") is False
    assert is_sensitive_key("X-Forwarded-For") is False

    raw = (
        "X-Partner-Key: partner-secret-val-991\n"
        r'Log line: {\"token\":\"escaped_json_secret_772\",\"x-partner-key\":\"escaped_partner_883\",\"status\":\"ok\"}'
        "\n"
    )
    scan_before = scan_secret_leaks(raw)
    assert scan_before["ok"] is False
    kinds = {i["kind"] for i in scan_before["issues"]}
    assert "auth_header" in kinds
    assert "json_secret" in kinds
    for leaked in ("partner-secret-val-991", "escaped_json_secret_772", "escaped_partner_883"):
        assert leaked not in json.dumps(scan_before)

    redacted = redact_text(raw)
    for leaked in ("partner-secret-val-991", "escaped_json_secret_772", "escaped_partner_883"):
        assert leaked not in redacted
    assert "X-Partner-Key: [REDACTED]" in redacted
    assert r'\"token\":\"[REDACTED]\"' in redacted
    assert r'\"x-partner-key\":\"[REDACTED]\"' in redacted
    assert r'\"status\":\"ok\"' in redacted
    assert redact_text(redacted) == redacted
    assert scan_secret_leaks(redacted)["ok"] is True

    # Single-source flows.py cURL & HAR redaction uses core.redact (preserves Cookie names & Authorization scheme)
    opaque = "opaque_actor_tok_9876543210"
    flow = {
        "method": "POST",
        "url": f"https://api.example.com/v1/items?x-partner-key=url_partner_11&ref={opaque}",
        "request_headers": {
            "Authorization": "Bearer bearer_secret_12345",
            "Cookie": "sid=cookie_secret_456; theme=dark",
            "X-Partner-Key": "hdr_partner_secret_789",
            "X-Safe": f"trace-{opaque}",
        },
        "response_headers": {
            "Set-Cookie": "sid=setcookie_secret_321; HttpOnly; Path=/",
            "X-Partner-Key": "resp_partner_secret_654",
        },
        "request_body": r'{"blob":"{\"token\":\"escaped_body_tok_555\"}"}',
        "response_body": f"ok {opaque}",
    }
    curl_cmd = build_curl_command(flow, redact=True, extra_secrets=[opaque])
    har_str = json.dumps(build_har_archive([flow], redact=True, extra_secrets=[opaque]))
    for blob in (curl_cmd, har_str):
        for leaked in (
            "url_partner_11",
            "bearer_secret_12345",
            "cookie_secret_456",
            "hdr_partner_secret_789",
            "escaped_body_tok_555",
            opaque,
        ):
            assert leaked not in blob, f"leaked {leaked}"
    assert "Authorization: Bearer [REDACTED]" in curl_cmd
    assert "sid=[REDACTED]" in curl_cmd
    assert "setcookie_secret_321" not in har_str
    assert "resp_partner_secret_654" not in har_str


def test_export_reports_scrubs_registered_opaque_session_secrets_across_all_formats(
    store: HuntStore, tmp_path: Path
) -> None:
    from hackbot.core.models import SessionRecord
    from hackbot.core.util import utc_now_iso

    ids = _seed_two_reports(store)
    t_web = ids["t_web"]
    rep2 = ids["rep2"]
    c2 = ids["c2"]

    opaque_cookie = "OpaqueSessionCookieVal998877"
    opaque_hdr = "OpaqueCustomHeaderToken665544"
    store.upsert_session(
        SessionRecord(
            session_id="sess_export_1",
            program_id=str(store.get_target(t_web)["program_id"]),
            target_id=t_web,
            actor_profile="user_b",
            cookies_json=json.dumps({"sid": opaque_cookie}),
            headers_json=json.dumps({"X-Partner-Key": opaque_hdr}),
            jwt_raw="",
            expires_at=None,
            status="active",
            updated_at=utc_now_iso(),
        )
    )
    store.conn.execute(
        "UPDATE reports SET polished_title=?, polished_markdown=? WHERE report_id=?",
        (
            f"IDOR with {opaque_cookie}",
            (
                f"Replay with {opaque_cookie} and {opaque_hdr}\n"
                "X-Partner-Key: export_partner_secret_111\n"
                r'Escaped: {\"token\":\"export_escaped_secret_222\"}'
                "\nCookie: sid=export_cookie_secret_333\n"
                "Authorization: Bearer export_bearer_secret_444\n"
            ),
            rep2,
        ),
    )
    store.conn.commit()
    status_before = store.get_report(rep2)["operator_status"]

    for fmt in ("sarif", "jsonl", "html", "markdown"):
        out_path = tmp_path / f"exp_{fmt}"
        res = export_reports(store, fmt=fmt, output=out_path, cand_id=c2)
        assert res["ok"] is True and res["count"] == 1
        blobs = (
            [Path(p).read_text(encoding="utf-8") for p in res["files"]]
            if fmt == "markdown"
            else [out_path.read_text(encoding="utf-8")]
        )
        combined = "\n".join(blobs)
        for leaked in (
            opaque_cookie,
            opaque_hdr,
            "export_partner_secret_111",
            "export_escaped_secret_222",
            "export_cookie_secret_333",
            "export_bearer_secret_444",
        ):
            assert leaked not in combined, f"{fmt} export leaked {leaked}"
        assert "[REDACTED]" in combined

    # Strictly read-only: operator_status must remain unchanged
    assert store.get_report(rep2)["operator_status"] == status_before

