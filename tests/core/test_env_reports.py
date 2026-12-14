"""Unit tests for schema v10 `env_reports` persistence, redaction, fail-closed leak rejection, and HQ events."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Run
from hackbot.core.store import ENV_REPORT_KINDS, SCHEMA_VERSION, HuntStore
from hackbot.core.util import new_ulid, utc_now_iso
from hackbot.runtime import hq
from tests.conftest import make_program, make_target


def _read_events(cfg: HackbotConfig) -> list[dict]:
    if not cfg.events_log_path.is_file():
        return []
    return [
        json.loads(line)
        for line in cfg.events_log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_schema_v10_has_env_reports_table_and_rejects_v9(tmp_path: Path, tmp_cfg: HackbotConfig) -> None:
    assert SCHEMA_VERSION == 10
    fresh_db = tmp_path / "fresh_v10.sqlite"
    st = HuntStore(fresh_db, config=tmp_cfg)
    try:
        assert st.conn.execute("PRAGMA user_version").fetchone()[0] == 10
        cols = [r[1] for r in st.conn.execute("PRAGMA table_info(env_reports)")]
        assert cols == [
            "report_id",
            "target_id",
            "run_id",
            "role",
            "kind",
            "summary",
            "evidence_flow_id",
            "blocking",
            "status",
            "created_at",
            "resolved_at",
        ]
        indexes = {r[1] for r in st.conn.execute("PRAGMA index_list(env_reports)")}
        assert "idx_env_reports_status" in indexes
        assert "idx_env_reports_target" in indexes
    finally:
        st.close()

    # Strict fail-fast version check: schema v9 DB is rejected without migration shims.
    v9_db = tmp_path / "legacy_v9.sqlite"
    raw = sqlite3.connect(str(v9_db))
    raw.execute("CREATE TABLE dummy (id INTEGER PRIMARY KEY)")
    raw.execute("PRAGMA user_version=9")
    raw.commit()
    raw.close()
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version 9"):
        HuntStore(v9_db, config=tmp_cfg)


def test_env_report_crud_events_and_hq_activity(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    store.upsert_program(make_program())
    store.upsert_target(make_target(surface_type="web"))
    now = utc_now_iso()
    rid = new_ulid("run_")
    store.insert_run(
        Run(
            run_id=rid,
            target_id="tgt_acme_1",
            role="web_deep",
            harness="acp.daemon-droid",
            model_id="test-model",
            model_family="test",
            script_mode="off",
            last_progress_at=now,
            started_at=now,
        )
    )

    rec1 = store.create_env_report(
        kind="auth_broken",
        summary="Session expired on /api/me with 401",
        target_id="tgt_acme_1",
        run_id=rid,
        role="web_deep",
        evidence_flow_id="flow_123",
        blocking=True,
    )
    assert rec1["report_id"].startswith("env_")
    assert rec1["target_id"] == "tgt_acme_1"
    assert rec1["run_id"] == rid
    assert rec1["role"] == "web_deep"
    assert rec1["kind"] == "auth_broken"
    assert rec1["summary"] == "Session expired on /api/me with 401"
    assert rec1["evidence_flow_id"] == "flow_123"
    assert rec1["blocking"] is True
    assert rec1["status"] == "open"
    assert rec1["resolved_at"] is None

    rec2 = store.create_env_report(
        kind="tool_missing",
        summary="curl binary not found in PATH",
        blocking=False,
    )
    assert rec2["target_id"] is None
    assert rec2["run_id"] is None
    assert rec2["role"] == "host"
    assert rec2["blocking"] is False

    # List filtering
    assert len(store.list_env_reports()) == 2
    assert [r["report_id"] for r in store.list_env_reports(target_id="tgt_acme_1")] == [rec1["report_id"]]
    assert [r["report_id"] for r in store.list_env_reports(blocking=True)] == [rec1["report_id"]]
    assert [r["report_id"] for r in store.list_env_reports(kind="tool_missing")] == [rec2["report_id"]]
    assert [r["report_id"] for r in store.list_env_reports(status="open")] == [rec2["report_id"], rec1["report_id"]]

    # Resolve & dismiss
    resolved = store.resolve_env_report(rec1["report_id"], status="resolved")
    assert resolved["status"] == "resolved"
    assert resolved["resolved_at"] is not None
    assert [r["report_id"] for r in store.list_env_reports(status="open")] == [rec2["report_id"]]

    dismissed = store.resolve_env_report(rec2["report_id"], status="dismissed")
    assert dismissed["status"] == "dismissed"
    assert dismissed["resolved_at"] is not None

    with pytest.raises(ValueError, match="invalid resolved env report status"):
        store.resolve_env_report(rec1["report_id"], status="open")
    with pytest.raises(KeyError, match="not found"):
        store.resolve_env_report("env_nonexistent")

    # Events + HQ activity feed mapping
    events = _read_events(tmp_cfg)
    env_events = [e for e in events if e["kind"] == "env_report_created"]
    assert len(env_events) == 2
    assert env_events[0]["report_id"] == rec1["report_id"]
    assert env_events[0]["target_id"] == "tgt_acme_1"
    assert env_events[0]["blocking"] is True
    assert "env_report_created" in hq._EVENTS

    feed = hq.activity(store, tmp_cfg, limit=5)
    assert any(item["title"] == "Environment failure reported" and item["target"] == "tgt_acme_1" for item in feed)


def test_env_report_scrubs_redactable_secrets_before_persist_and_event(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    raw_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue12345"
    raw_cookie = "sessionid=supersecretcookievalue987654321"
    raw_proxy = "http://alice:proxyPass999@10.0.0.2:8080"
    summary = f"Proxy {raw_proxy} failed with Authorization: Bearer {raw_token} and Cookie: {raw_cookie}"

    rec = store.create_env_report(kind="proxy_error", summary=summary, blocking=True)
    for leaked in (raw_token, "supersecretcookievalue987654321", "proxyPass999"):
        assert leaked not in rec["summary"]

    row = store.get_env_report(rec["report_id"])
    assert row is not None
    for leaked in (raw_token, "supersecretcookievalue987654321", "proxyPass999"):
        assert leaked not in row["summary"]

    events_text = tmp_cfg.events_log_path.read_text(encoding="utf-8")
    for leaked in (raw_token, "supersecretcookievalue987654321", "proxyPass999"):
        assert leaked not in events_text


def test_env_report_fail_closed_rejects_residual_secret_leaks(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Real residual leak flagged by scan_secret_leaks even after redact_text (csrf_input)
    raw_csrf_val = "supersecretcsrfvalue987654321"
    raw_csrf = f'<input name="_csrf" value="{raw_csrf_val}">'
    with pytest.raises(ValueError, match="residual secret/PII detected") as exc_info:
        store.create_env_report(
            kind="other",
            summary=f"Unexpected form field {raw_csrf} in diagnostic output",
        )
    assert raw_csrf_val not in str(exc_info.value)
    assert "csrf_input" in str(exc_info.value)
    assert store.list_env_reports() == []
    assert _read_events(tmp_cfg) == []

    # 2. Residual leak in evidence_flow_id is also rejected fail-closed
    with pytest.raises(ValueError, match="evidence_flow_id") as flow_exc:
        store.create_env_report(
            kind="proxy_error",
            summary="Proxy TLS handshake error",
            evidence_flow_id=raw_csrf,
        )
    assert raw_csrf_val not in str(flow_exc.value)
    assert store.list_env_reports() == []
    assert _read_events(tmp_cfg) == []

    # 3. Any scan_secret_leaks ok=False result blocks write without echoing raw value
    monkeypatch.setattr(
        "hackbot.core.store.scan_secret_leaks",
        lambda text, **kw: {"ok": False, "clean": False, "issue_count": 1, "issues": [{"kind": "custom_leak", "snippet": "[MASKED]"}]},
    )
    with pytest.raises(ValueError, match="custom_leak") as mock_exc:
        store.create_env_report(kind="target_down", summary="SUPER_SECRET_NEVER_ECHO_12345")
    assert "SUPER_SECRET_NEVER_ECHO_12345" not in str(mock_exc.value)
    assert store.list_env_reports() == []
    assert _read_events(tmp_cfg) == []


def test_env_report_rejects_empty_summary_and_unknown_kind(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    assert ENV_REPORT_KINDS == ("auth_broken", "tool_missing", "proxy_error", "target_down", "other")
    with pytest.raises(ValueError, match="summary must not be empty"):
        store.create_env_report(kind="tool_missing", summary="   ")
    with pytest.raises(ValueError, match="invalid env report kind"):
        store.create_env_report(kind="bogus_kind", summary="valid summary")
    with pytest.raises(KeyError, match="target tgt_missing not found"):
        store.create_env_report(kind="target_down", summary="down", target_id="tgt_missing")
    assert store.list_env_reports() == []
    assert _read_events(tmp_cfg) == []
