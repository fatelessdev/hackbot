"""End-to-end tests for SQLite schema v9 lockout ledger, SurfaceDriver.resume_target(),
WebScopeProxy Unix control socket (`proxy.ctl.sock`), operator alerts, `hb hq unfreeze`,
and lockout-adjusted watchdog budget accounting."""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import socket
import socketserver
import sqlite3
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation, Program, Target
from hackbot.core.store import SCHEMA_VERSION, HuntStore
from hackbot.core.util import compute_scope_hash, new_ulid, utc_now_iso
from hackbot.gateway.server import RateAndWafGuard
from hackbot.runtime import hq
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web.pipeline import dispatch_web_target
from hackbot.surfaces.web.proxy import (
    WebScopeProxy,
    proxy_control_dir,
    proxy_control_socket_path,
    proxy_control_token_path,
)
from hackbot.surfaces.web.watchdog import evaluate_web_hunter_steer
from tests.seed import seed_run, seed_web_target


def _iso_at(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class _FakeIpc:
    def __init__(self) -> None:
        self.sessions: dict[str, dict[str, Any]] = {}
        self.messages: dict[str, list[str]] = {}
        self.commands: dict[str, list[dict[str, Any]]] = {}
        self._n = 0

    async def list_sessions(self) -> list[dict[str, Any]]:
        return list(self.sessions.values())

    async def create_session(self, **kwargs: Any) -> dict[str, Any]:
        self._n += 1
        cid = f"chat_{self._n}"
        self.sessions[cid] = {
            "chatId": cid,
            "status": "idle",
            "pendingInput": None,
            "lastTurnOutcome": {"finishedAt": utc_now_iso(), "status": "completed"},
            "updatedAt": utc_now_iso(),
        }
        self.messages[cid] = []
        self.commands[cid] = []
        return {"chatId": cid}

    async def queue_message(self, chat_id: str, text: str) -> dict[str, Any]:
        self.messages.setdefault(chat_id, []).append(text)
        return {"id": str(len(self.messages[chat_id]))}

    async def command(self, chat_id: str, cmd: dict[str, Any]) -> dict[str, Any]:
        self.commands.setdefault(chat_id, []).append(cmd)
        return {"ok": True}

    async def snapshot(self, kind: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"reset": []}


def test_schema_v9_fresh_init_and_v8_migration(tmp_path: Path, tmp_cfg: HackbotConfig) -> None:
    # 1. Fresh DB initializes at schema version 9 with paused_from_status and target_lockouts
    fresh_db = tmp_path / "fresh.sqlite"
    fresh = HuntStore(fresh_db, config=tmp_cfg)
    try:
        assert fresh.conn.execute("PRAGMA user_version").fetchone()[0] == 9
        assert SCHEMA_VERSION == 9
        t_cols = {r[1] for r in fresh.conn.execute("PRAGMA table_info(targets)")}
        assert "paused_from_status" in t_cols
        l_cols = [r[1] for r in fresh.conn.execute("PRAGMA table_info(target_lockouts)")]
        assert l_cols == [
            "lockout_id",
            "target_id",
            "kind",
            "scope_key",
            "reason",
            "started_at",
            "expires_at",
            "cleared_at",
            "cleared_by",
        ]
    finally:
        fresh.close()

    # 2. Existing v8 DB (no paused_from_status column, no target_lockouts table) upgrades cleanly
    v8_db = tmp_path / "legacy_v8.sqlite"
    raw = sqlite3.connect(str(v8_db))
    raw.executescript(
        """
        CREATE TABLE programs (
            program_id TEXT PRIMARY KEY,
            platform TEXT NOT NULL,
            handle TEXT NOT NULL,
            signal_gated INTEGER NOT NULL DEFAULT 0,
            auto_signup_allowed INTEGER NOT NULL DEFAULT 1,
            max_rps REAL NOT NULL DEFAULT 0.8,
            shared_code_family TEXT,
            required_headers_json TEXT NOT NULL DEFAULT '{}',
            scope_json TEXT NOT NULL,
            approved_scope_hash TEXT NOT NULL,
            approved_by TEXT NOT NULL,
            anti_ai_status TEXT NOT NULL DEFAULT 'unknown',
            policy_text TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active',
            updated_at TEXT NOT NULL
        );
        CREATE TABLE targets (
            target_id TEXT PRIMARY KEY,
            program_id TEXT NOT NULL REFERENCES programs(program_id),
            campaign_mode TEXT NOT NULL,
            freshness_tier TEXT NOT NULL DEFAULT 'normal',
            ev_score REAL NOT NULL DEFAULT 0.0,
            surface_type TEXT NOT NULL,
            source_path TEXT NOT NULL,
            commit_shas_json TEXT NOT NULL DEFAULT '{}',
            shared_folder TEXT NOT NULL,
            apk_path TEXT,
            status TEXT NOT NULL DEFAULT 'queued',
            scout_ended_at TEXT,
            coverage_gaps_json TEXT,
            updated_at TEXT NOT NULL
        );
        INSERT INTO programs(program_id, platform, handle, scope_json, approved_scope_hash, approved_by, updated_at)
        VALUES ('prg_old', 'oss', 'old', '{}', 'h', 'op', '2026-01-01T00:00:00Z');
        INSERT INTO targets(target_id, program_id, campaign_mode, surface_type, source_path, shared_folder, status, updated_at)
        VALUES ('tgt_old', 'prg_old', 'bounty_ev', 'web', '', '/tmp/old', 'scouting', '2026-01-01T00:00:00Z');
        PRAGMA user_version=8;
        """
    )
    raw.commit()
    raw.close()

    migrated = HuntStore(v8_db, config=tmp_cfg)
    try:
        assert migrated.conn.execute("PRAGMA user_version").fetchone()[0] == 9
        t_cols = {r[1] for r in migrated.conn.execute("PRAGMA table_info(targets)")}
        assert "paused_from_status" in t_cols
        row = migrated.get_target("tgt_old")
        assert row is not None and row["status"] == "scouting" and row["paused_from_status"] is None
        lid = migrated.pause_target("tgt_old", "migrated pause")
        assert lid.startswith("lck_")
        row2 = migrated.get_target("tgt_old")
        assert row2["status"] == "paused" and row2["paused_from_status"] == "scouting"
    finally:
        migrated.close()


def test_total_locked_seconds_merges_overlaps_and_session_valid_closes_lockout(
    store: HuntStore,
) -> None:
    _prog, tid = seed_web_target(store)
    base = 1_700_000_000.0
    # 1. WAF freeze: [base + 100, base + 400] (300s) via expires_at
    store.open_lockout(
        tid,
        "waf_freeze",
        scope_key="api.example.com",
        reason="403 waf",
        started_at=_iso_at(base + 100),
        expires_at=_iso_at(base + 400),
    )
    # 2. Overlapping session_expired: [base + 300, base + 600] (overlaps 100s -> merged [100, 600] = 500s)
    store.save_session(tid, "user_a", cookies={"sid": "a"}, status="expired")
    store.save_session(tid, "user_b", cookies={"sid": "b"}, status="expired")
    store.open_lockout(
        tid,
        "session_expired",
        scope_key="user_a",
        reason="3x 401",
        started_at=_iso_at(base + 300),
    )
    store.close_lockouts(tid, kind="session_expired", scope_key="user_a", cleared_by="session_refresh", cleared_at=_iso_at(base + 600))
    # 3. Separate paused interval starting before window and ending at base + 50: [base - 50, base + 50] -> clamped [0, 50] = 50s
    store.open_lockout(tid, "paused", reason="brief pause", started_at=_iso_at(base - 50))
    store.close_lockouts(tid, kind="paused", cleared_by="operator", cleared_at=_iso_at(base + 50))

    # Total merged locked seconds in [base, base + 1000]: 50s + 500s = 550s
    assert store.total_locked_seconds(tid, base, base + 1000) == pytest.approx(550.0, abs=0.01)

    # Opening session_expired for user_a and user_b, then setting user_a to "valid" closes ONLY user_a
    store.open_lockout(tid, "session_expired", scope_key="user_a", reason="expired a", started_at=_iso_at(base + 700))
    store.open_lockout(tid, "session_expired", scope_key="user_b", reason="expired b", started_at=_iso_at(base + 700))
    store.set_session_status(tid, "user_a", "valid")
    open_sess = store.list_open_lockouts(tid, kind="session_expired")
    assert [r["scope_key"] for r in open_sess] == ["user_b"]


def test_orchestrator_resume_registered_surfaces_and_targeted_retry(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    now = utc_now_iso()
    scope = {"include": ["https://app.example.com"], "exclude": [], "blocked_paths": []}
    store.upsert_program(
        Program(
            program_id="prg_all",
            platform="oss",
            handle="all",
            scope_json=json.dumps(scope),
            approved_scope_hash=compute_scope_hash(scope),
            approved_by="op",
            updated_at=now,
        )
    )
    specs = [
        ("tgt_code", "code", "verifying", str(repo)),
        ("tgt_web3", "web3", "scouting", str(repo)),
        ("tgt_web", "web", "chaining", ""),
    ]
    for tid, surf, init_status, src_path in specs:
        shared = tmp_cfg.work_dir / tid / "shared"
        shared.mkdir(parents=True, exist_ok=True)
        store.upsert_target(
            Target(
                target_id=tid,
                program_id="prg_all",
                campaign_mode="bounty_ev",
                surface_type=surf,
                source_path=src_path,
                shared_folder=str(shared),
                status=init_status,
                scout_ended_at=now if init_status == "verifying" else None,
                updated_at=now,
            )
        )

    # Unregistered Phase-2 mobile surface must not have a shim driver
    with pytest.raises(KeyError, match="unsupported surface_type"):
        driver_for("mobile")

    ipc = _FakeIpc()
    notified: list[tuple[str, dict[str, Any]]] = []
    orch = Orchestrator(
        store,
        ipc,
        config=tmp_cfg,
        follow_hq=True,
        notifier=lambda title, detail: notified.append((title, detail)),
    )
    for tid, _surf, _init_status, _src in specs:
        orch._pause(tid, f"paused {tid}")
        t = store.get_target(tid)
        assert t["status"] == "paused"
        assert t["paused_from_status"] == _init_status
        assert orch.paused_why[tid] == f"paused {tid}"

    # Heartbeat must NOT dual-write `paused` dict
    hq.write_heartbeat(tmp_cfg)
    hb_data = hq.read_heartbeat(tmp_cfg)
    assert "paused" not in hb_data
    snap = hq.snapshot(store, tmp_cfg)
    paused_by_id = {row["id"]: row["paused"] for row in snap["targets"]}
    assert paused_by_id["tgt_code"] == "paused tgt_code"
    assert paused_by_id["tgt_web3"] == "paused tgt_web3"
    assert paused_by_id["tgt_web"] == "paused tgt_web"

    # Simulate restart + targeted `hb hq retry tgt_web` -> resumes ONLY tgt_web
    orch2 = Orchestrator(store, ipc, config=tmp_cfg, follow_hq=True, notifier=lambda *a: None)
    client = hb.HbClient(config=tmp_cfg)
    client.cap_token = None
    res_single = hb.dispatch(hb.build_parser().parse_args(["hq", "retry", "tgt_web"]), client, tmp_cfg)
    assert res_single["ok"] is True and res_single["target"] == "tgt_web"
    orch2._follow()

    assert store.get_target("tgt_web")["status"] == "chaining"
    assert store.get_target("tgt_web")["paused_from_status"] is None
    assert store.list_open_lockouts("tgt_web", kind="paused") == []
    assert store.get_target("tgt_code")["status"] == "paused"
    assert store.get_target("tgt_web3")["status"] == "paused"

    # Unknown target_id on `hb hq retry` fails fast
    with pytest.raises(hb.HbError, match="not found"):
        hb.dispatch(hb.build_parser().parse_args(["hq", "retry", "tgt_nonexistent"]), client, tmp_cfg)

    # Omitting target_id on `hb hq retry` resumes all remaining paused targets
    res_all = hb.dispatch(hb.build_parser().parse_args(["hq", "retry"]), client, tmp_cfg)
    assert res_all["ok"] is True and "retry_target" not in res_all["settings"]
    orch2._follow()

    for tid, _surf, expected_status, _src in specs:
        t = store.get_target(tid)
        assert t["status"] == expected_status, f"{tid} expected {expected_status}, got {t['status']}"
        assert t["paused_from_status"] is None
        assert store.list_open_lockouts(tid, kind="paused") == []
        assert tid not in orch2.paused_why


def test_web_resume_target_handles_solo_relay_and_template1_cleanly(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    ipc = _FakeIpc()

    # 1. `var-04-solo`: errored web_deep hitting retry cap -> pause -> retry -> fresh web_deep spawned
    tmp_cfg.web_variant = "var-04-solo"
    tmp_cfg.max_role_error_retries = 3
    tid_solo = hq.add_web_target(store, tmp_cfg, handle="solo-resume", urls=["https://solo.example.com"])["target"]
    store.set_target_status(tid_solo, "scouting")
    for i in range(3):
        rid = f"run_solo_err_{i}"
        seed_run(store, run_id=rid, target_id=tid_solo, role="web_deep")
        store.update_run_status(rid, "errored", ended=True)
    orch_solo = Orchestrator(store, ipc, config=tmp_cfg, follow_hq=False, notifier=lambda *a: None)
    dispatch_web_target(orch_solo, tid_solo)
    assert store.get_target(tid_solo)["status"] == "paused"

    orch_solo.resume(tid_solo)
    assert store.get_target(tid_solo)["status"] == "scouting"
    dispatch_web_target(orch_solo, tid_solo)
    assert store.get_target(tid_solo)["status"] == "scouting"
    assert store.live_run(tid_solo, "web_deep") is not None

    # 2. `var-08-relay`: Wave 1 errored -> retry relaunches Wave 1; Wave 2 errored -> retry relaunches Wave 2
    tmp_cfg.web_variant = "var-08-relay"
    tmp_cfg.relay_max_waves = 2
    tid_relay = hq.add_web_target(store, tmp_cfg, handle="relay-resume", urls=["https://relay.example.com"])["target"]
    store.set_target_status(tid_relay, "scouting")
    orch_relay = Orchestrator(store, ipc, config=tmp_cfg, follow_hq=False, notifier=lambda *a: None)
    seed_run(store, run_id="run_w1_err", target_id=tid_relay, role="web_deep")
    store.update_run_status("run_w1_err", "errored", ended=True)
    store.upsert_relay_state(
        tid_relay,
        current_wave=1,
        wave_state="paused",
        active_run_id="run_w1_err",
    )
    orch_relay._pause(tid_relay, "relay wave 1 (run_w1_err) ended with status=errored")
    assert store.get_target(tid_relay)["status"] == "paused"

    orch_relay.resume(tid_relay)
    assert store.get_target(tid_relay)["status"] == "scouting"
    dispatch_web_target(orch_relay, tid_relay)
    w1_live = store.live_run(tid_relay, "web_deep")
    assert w1_live is not None and int(w1_live["wave"]) == 1
    assert store.get_target(tid_relay)["status"] == "scouting"

    # Complete Wave 1, fail Wave 2 -> retry relaunches Wave 2 cleanly
    store.update_run_status(str(w1_live["run_id"]), "done", ended=True)
    seed_run(store, run_id="run_w2_err", target_id=tid_relay, role="web_deep")
    store.update_run_status("run_w2_err", "errored", ended=True)
    store.conn.execute("UPDATE runs SET wave=2 WHERE run_id='run_w2_err'")
    store.conn.commit()
    store.upsert_relay_state(
        tid_relay,
        current_wave=2,
        wave_state="paused",
        active_run_id="run_w2_err",
    )
    orch_relay._pause(tid_relay, "relay wave 2 (run_w2_err) ended with status=errored")
    assert store.get_target(tid_relay)["status"] == "paused"

    orch_relay.resume(tid_relay)
    assert store.get_target(tid_relay)["status"] == "scouting"
    dispatch_web_target(orch_relay, tid_relay)
    w2_live = store.live_run(tid_relay, "web_deep")
    assert w2_live is not None and int(w2_live["wave"]) == 2
    assert store.get_target(tid_relay)["status"] == "scouting"

    # 3. `template-1`: errored web_deep hitting retry cap with dossier ready -> retry spawns fresh web_deep
    tmp_cfg.web_variant = "template-1"
    tid_t1 = hq.add_web_target(store, tmp_cfg, handle="t1-resume", urls=["https://t1.example.com"])["target"]
    store.set_target_status(tid_t1, "scouting")
    shared_t1 = Path(str(store.get_target(tid_t1)["shared_folder"]))
    shared_t1.mkdir(parents=True, exist_ok=True)
    (shared_t1 / "surface-dossier.md").write_text("# Surface Dossier\n", encoding="utf-8")
    seed_run(store, run_id="run_t1_broad", target_id=tid_t1, role="web_broad")
    store.update_run_status("run_t1_broad", "done", ended=True)
    for i in range(3):
        rid = f"run_t1_err_{i}"
        seed_run(store, run_id=rid, target_id=tid_t1, role="web_deep")
        store.update_run_status(rid, "errored", ended=True)
    orch_t1 = Orchestrator(store, ipc, config=tmp_cfg, follow_hq=False, notifier=lambda *a: None)
    dispatch_web_target(orch_t1, tid_t1)
    assert store.get_target(tid_t1)["status"] == "paused"

    orch_t1.resume(tid_t1)
    assert store.get_target(tid_t1)["status"] == "scouting"
    dispatch_web_target(orch_t1, tid_t1)
    assert store.get_target(tid_t1)["status"] == "scouting"
    assert store.live_run(tid_t1, "web_deep") is not None


def test_gone_410_breaker_saves_paused_from_status_lockout_and_notifies(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    store.set_target_status(tid, "verifying")
    seed_run(store, run_id="run_410", target_id=tid, role="web_deep")
    store.set_run_session("run_410", chat_id="chat_410", session_id="sess_410")
    run = store.get_run("run_410")
    now = time.time()
    for i in range(5):
        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=_iso_at(now - 5 + i),
                target_id=tid,
                actor_profile="user_a",
                host="app.example.com",
                method="GET",
                path_shape=f"/api/v1/item{i % 2}",
                status=410,
                body_hash=f"h{i}",
                body_len=10,
                flow_file_ref="/tmp/f.json.gz",
                scope_status="in_scope",
            )
        )

    ipc = _FakeIpc()
    notified: list[tuple[str, dict[str, Any]]] = []
    orch = Orchestrator(
        store,
        ipc,
        config=tmp_cfg,
        notifier=lambda title, detail: notified.append((title, detail)),
    )
    asyncio.run(driver_for("web").maybe_steer_run(orch, run, now))

    t = store.get_target(tid)
    assert t["status"] == "paused"
    assert t["paused_from_status"] == "verifying"
    open_pauses = store.list_open_lockouts(tid, kind="paused")
    assert len(open_pauses) == 1 and "target_gone_410" in open_pauses[0]["reason"]
    assert any(title == "Hackbot paused a target" and d.get("target_id") == tid for title, d in notified)

    # Resuming restores "verifying" and posts continue prompt to live run
    orch.resume()
    t2 = store.get_target(tid)
    assert t2["status"] == "verifying" and t2["paused_from_status"] is None
    assert store.list_open_lockouts(tid, kind="paused") == []
    assert any(kind == "send" and key == "run_410" for kind, key, _ in orch.outbox)


def test_rate_and_waf_guard_unfreeze(tmp_cfg: HackbotConfig) -> None:
    guard = RateAndWafGuard(tmp_cfg)
    guard.trigger_waf_freeze("a.example.com")
    guard.trigger_waf_freeze("b.example.com")
    guard.trigger_endpoint_429("a.example.com", "/api/search")
    assert set(guard.frozen_hosts()) == {"a.example.com", "b.example.com"}

    assert guard.unfreeze("a.example.com") == ["a.example.com"]
    assert set(guard.frozen_hosts()) == {"b.example.com"}
    ok, reason, _wait = guard.check_and_consume("a.example.com", 0.8, path_shape="/api/search")
    assert ok is True and reason == "ok"

    assert guard.unfreeze() == ["b.example.com"]
    assert guard.frozen_hosts() == {}
    assert guard.unfreeze() == []


def test_proxy_control_socket_alerts_and_cli_unfreeze_subsecond(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    # Real local upstream HTTP server simulating WAF 403 block, 200 OK, and 3x 401 session expiry
    mode = {"waf": True, "auth_401": False}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/waf":
                if mode["waf"]:
                    body = b"Attention Required! | Cloudflare Ray ID: 12345"
                    self.send_response(403)
                    self.send_header("Server", "cloudflare")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b'{"ok":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                return
            if self.path == "/profile":
                if mode["auth_401"]:
                    body = b'{"error":"expired"}'
                    self.send_response(401)
                else:
                    body = b'{"user":"alice"}'
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    upstream = _TCP(("127.0.0.1", 0), _Handler)
    up_port = upstream.server_address[1]
    up_url = f"http://127.0.0.1:{up_port}"
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    tid = hq.add_web_target(store, tmp_cfg, handle="ctl-lab", urls=[up_url])["target"]
    store.save_session(tid, "user_a", cookies={"sid": "alice"}, status="valid")
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    shared.mkdir(parents=True, exist_ok=True)
    # Plant stale socket file in host-only `cfg.var_dir / "run"` to verify stale socket cleanup on start()
    ctl_dir = proxy_control_dir(tmp_cfg)
    ctl_dir.mkdir(parents=True, exist_ok=True)
    ctl_path = proxy_control_socket_path(tmp_cfg, tid)
    ctl_path.write_text("stale", encoding="utf-8")

    alerts: list[tuple[str, dict[str, Any]]] = []
    proxy = WebScopeProxy(
        store,
        tmp_cfg,
        tid,
        port=0,
        allow_local_fixture_scope=True,
        notifier=lambda title, detail: alerts.append((title, detail)),
    )

    loop = asyncio.new_event_loop()
    ready = threading.Event()
    holder: dict[str, Any] = {}

    def _run_loop() -> None:
        asyncio.set_event_loop(loop)
        holder["info"] = loop.run_until_complete(proxy.start())
        ready.set()
        loop.run_forever()

    th = threading.Thread(target=_run_loop, daemon=True)
    th.start()
    assert ready.wait(timeout=5.0)
    try:
        info = holder["info"]
        assert info["control_socket"] == str(ctl_path)
        assert ctl_path.is_relative_to(tmp_cfg.var_dir / "run")
        assert stat.S_IMODE(ctl_path.parent.stat().st_mode) == 0o700
        assert ctl_path.is_socket()
        assert stat.S_IMODE(ctl_path.stat().st_mode) == 0o600
        assert not (shared / "proxy.ctl.sock").exists()
        tok_path = proxy_control_token_path(tmp_cfg, tid)
        assert tok_path.is_relative_to(tmp_cfg.var_dir / "run")
        assert tok_path.is_file() and stat.S_IMODE(tok_path.stat().st_mode) == 0o600
        # Host-owned proxy state JSON must NOT leak host-only control token (and no proxy.json in shared folder)
        from hackbot.surfaces.web.proxy import proxy_state_path

        assert not (shared / "proxy.json").exists()
        pjson_text = proxy_state_path(tmp_cfg, tid).read_text(encoding="utf-8")
        assert tok_path.read_text(encoding="utf-8").strip() not in pjson_text

        # Direct unauthorized sandbox attempt to call proxy.ctl.sock without host token is rejected
        unauth_reply = hq._proxy_control_call(ctl_path, {"cmd": "unfreeze"})
        assert unauth_reply["ok"] is False and "unauthorized" in unauth_reply["error"]

        # Authorized `status` command succeeds
        tok = tok_path.read_text(encoding="utf-8").strip()
        st_reply = hq._proxy_control_call(ctl_path, {"cmd": "status", "token": tok})
        assert st_reply["ok"] is True and st_reply["frozen_hosts"] == {}

        # Trigger WAF freeze through proxy
        with httpx.Client(proxy=proxy.url, timeout=5.0) as client:
            r1 = client.get(f"{up_url}/waf")
            assert r1.status_code == 403
            r2 = client.get(f"{up_url}/waf")
            assert r2.status_code == 429 and "waf_frozen" in r2.text

        assert any(t == "Hackbot WAF Cooldown Triggered" and d.get("host") == "127.0.0.1" for t, d in alerts)
        open_waf = store.list_open_lockouts(tid, kind="waf_freeze")
        assert len(open_waf) == 1 and open_waf[0]["scope_key"] == "127.0.0.1" and open_waf[0]["expires_at"] is not None

        # Sandboxed worker token cannot call `hb hq unfreeze`
        worker_cl = hb.HbClient(config=tmp_cfg)
        worker_cl.cap_token = "hb_worker"
        with pytest.raises(hb.HbError):
            hb.dispatch(hb.build_parser().parse_args(["hq", "unfreeze", tid]), worker_cl, tmp_cfg)

        # Operator runs `hb hq unfreeze <tid> --host 127.0.0.1` synchronously in < 1 second
        mode["waf"] = False
        t0 = time.monotonic()
        res = hb.dispatch(
            hb.build_parser().parse_args(["hq", "unfreeze", tid, "--host", "127.0.0.1"]),
            hb.HbClient(config=tmp_cfg),
            tmp_cfg,
        )
        dt_s = time.monotonic() - t0
        assert dt_s < 1.0, f"unfreeze took too long: {dt_s:.3f}s"
        assert res["ok"] is True and res["unfrozen"] == ["127.0.0.1"]
        assert store.list_open_lockouts(tid, kind="waf_freeze") == []

        # Traffic flows immediately after unfreeze
        with httpx.Client(proxy=proxy.url, timeout=5.0) as client:
            r3 = client.get(f"{up_url}/waf")
            assert r3.status_code == 200

            # Trigger session_expired (1x 200 then 3x 401 on /profile for user_a)
            r_ok = client.get(f"{up_url}/profile", headers={"X-HB-Actor": "user_a"})
            assert r_ok.status_code == 200
            mode["auth_401"] = True
            for _ in range(3):
                r_401 = client.get(f"{up_url}/profile", headers={"X-HB-Actor": "user_a"})
                assert r_401.status_code == 401

        assert any(t == "Hackbot Session Expired" and d.get("actor") == "user_a" for t, d in alerts)
        open_sess = store.list_open_lockouts(tid, kind="session_expired")
        assert len(open_sess) == 1 and open_sess[0]["scope_key"] == "user_a"
        store.set_session_status(tid, "user_a", "valid")
        assert store.list_open_lockouts(tid, kind="session_expired") == []
    finally:
        fut = asyncio.run_coroutine_threadsafe(proxy.stop(), loop)
        fut.result(timeout=5.0)
        loop.call_soon_threadsafe(loop.stop)
        th.join(timeout=5.0)
        loop.close()
        upstream.shutdown()
        upstream.server_close()

    # stop() must unlink control socket and host-only token cleanly
    assert not ctl_path.exists()
    assert not proxy_control_token_path(tmp_cfg, tid).exists()


def test_watchdog_excludes_merged_lockouts_across_restarts(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    start_ts = 1_700_000_000.0
    seed_run(store, run_id="run_wd", target_id=tid, role="web_deep")
    store.set_run_session("run_wd", chat_id="chat_wd", session_id="sess_wd")
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (_iso_at(start_ts), "run_wd"))
    store.conn.commit()
    run = store.get_run("run_wd")

    # Seed 25 distinct 200 observations spread over the run so total_obs >= 20 and no fixation/404 triggers
    for i in range(25):
        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=_iso_at(start_ts + 60 + i * 30),
                target_id=tid,
                actor_profile="user_a",
                host="app.example.com",
                method="GET",
                path_shape=f"/api/v1/ok/{i}",
                status=200,
                body_hash=f"ok{i}",
                body_len=100,
                flow_file_ref="/tmp/ok.json.gz",
                scope_status="in_scope",
            )
        )

    # Record overlapping lockouts totaling 40 minutes:
    # waf_freeze: [start+600, start+2400] (30m) + session_expired: [start+1800, start+3000] (20m) => merged [600, 3000] = 40m
    store.open_lockout(
        tid,
        "waf_freeze",
        scope_key="app.example.com",
        reason="waf",
        started_at=_iso_at(start_ts + 600),
        expires_at=_iso_at(start_ts + 2400),
    )
    store.open_lockout(
        tid,
        "session_expired",
        scope_key="user_a",
        reason="401",
        started_at=_iso_at(start_ts + 1800),
    )
    store.close_lockouts(
        tid,
        kind="session_expired",
        scope_key="user_a",
        cleared_by="session_refresh",
        cleared_at=_iso_at(start_ts + 3000),
    )

    # At wall-clock +230m (budget=240m): raw remaining would be 10m (<=15m),
    # but locked_s=40m => active elapsed=190m, active remaining=50m -> MUST NOT trigger low_budget_zero_candidates!
    now_230m = start_ts + 230 * 60
    fresh_state_after_restart: dict[str, Any] = {"last_checkpoint_ts": now_230m, "last_checkpoint_obs": 25}
    decision = evaluate_web_hunter_steer(store, tmp_cfg, run, now=now_230m, state=fresh_state_after_restart)
    assert decision is None

    # At wall-clock +270m: active elapsed=230m, active remaining=10m (<=15m) -> triggers low_budget_zero_candidates!
    now_270m = start_ts + 270 * 60
    fresh_state_2: dict[str, Any] = {"last_checkpoint_ts": now_270m, "last_checkpoint_obs": 25}
    decision2 = evaluate_web_hunter_steer(store, tmp_cfg, run, now=now_270m, state=fresh_state_2)
    assert decision2 is not None
    trigger, prompt = decision2
    assert trigger == "low_budget_checkpoint"
    assert "~10m remaining of your 240m budget" in prompt
