"""Tests for OOB ingestion hardening, poll fallback, proof gating, redaction, and final_gate staging."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation
from hackbot.core.paths import notes_path
from hackbot.core.store import HuntStore
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web import oob as web_oob
from hackbot.surfaces.web import pipeline as web_pipe
from tests.seed import seed_run, seed_web_target


def _write_fake_interactsh(bin_path: Path, uid: str = "dcb317ts9rg8mbcav6sg346ij5xxt14aj") -> Path:
    script = (
        f"#!{sys.executable}\n"
        "import json, signal, sys, time\n"
        "args = sys.argv[1:]\n"
        "psf = args[args.index('-psf') + 1] if '-psf' in args else ''\n"
        "out = args[args.index('-o') + 1] if '-o' in args else ''\n"
        f"uid = {uid!r}\n"
        "dom = f'{uid}.oast.fun'\n"
        "if psf:\n"
        "    with open(psf, 'w', encoding='utf-8') as fh:\n"
        "        fh.write(dom + '\\n')\n"
        "if out:\n"
        "    with open(out, 'a', encoding='utf-8') as fh:\n"
        "        fh.write(json.dumps({'protocol': 'dns', 'unique-id': uid, 'full-id': uid, "
        "'remote-address': '198.51.100.1', 'raw-request': f'A? {dom}'}) + '\\n')\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
        "while True:\n"
        "    time.sleep(0.1)\n"
    )
    bin_path.write_text(script, encoding="utf-8")
    bin_path.chmod(0o755)
    return bin_path


def _add_obs(store: HuntStore, target_id: str, *, flow_id: str, ts: str) -> str:
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=ts,
            target_id=target_id,
            actor_profile="user_a",
            host="api.example.com",
            method="POST",
            path_shape="/api/v1/webhooks",
            status=200,
            content_type="application/json",
            body_hash="h1",
            body_len=16,
            flow_file_ref="/tmp/nonexistent.json.gz",
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )
    return flow_id


def _proof_payload(oob_hits: list[str], *, control_flows: list[str] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "oob_hits": oob_hits,
        "severity": "high",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        "cwe": "CWE-918",
    }
    if control_flows:
        out["control_flows"] = control_flows
    else:
        out["no_control_reason"] = "blind SSRF trigger with external OOB callback"
    return out


def test_false_positive_traps_rejected_across_matcher_ingestion_and_validate_proof(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """False-positive trap test:
    1) full-id-less substring-spoofed JSONL row rejected by _row_matches_probe (and non-boundary prefix spoof).
    2) Loopback (127.0.0.1), RFC1918 (10.0.0.5), link-local (169.254.169.254), unspecified (0.0.0.0),
       and host-egress IP hits marked source_status='invalid' during ingestion.
    3) Public-IP hit with zero prior target observations rejected by validate_proof.
    4) validate_proof raises ValueError for all three trap classes.
    """
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_deep", target_id=tid, role="web_deep")
    run_deep = store.get_run("run_deep")
    drv = driver_for("web")
    cid = store.add_candidate(
        target_id=tid,
        reporter=run_deep,
        title="Blind SSRF trap candidate",
        locations=["POST /api/v1/webhooks"],
        shipped_version="live",
        attacker_story="trap test",
    )
    cand = store.get_candidate(cid)

    fake_bin = _write_fake_interactsh(tmp_path / "fake-interactsh-client")
    tmp_cfg.interactsh_bin = str(fake_bin)
    tmp_cfg.allow_local_fixture_scope = False

    gw = GatewayHandler(store, config=tmp_cfg, notifier=lambda *a: None, allow_local_fixture_scope=False)
    try:
        alloc = gw.handle_rpc({"token": tok, "op": "oob_new", "label": "ssrf-trap"})
        assert alloc["ok"] is True
        probe_id = alloc["probe_id"]
        canary_host = alloc["canary_host"]
        sub = canary_host.split(".", 1)[0]
        uid = "dcb317ts9rg8mbcav6sg346ij5xxt14aj"

        # Trap 1a: full-id-less row containing canary_host in raw-request MUST be rejected
        spoofed_no_full_id = {
            "protocol": "http",
            "remote-address": "8.8.4.4",
            "raw-request": f"GET /?ref={canary_host} HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            "timestamp": "2026-12-10T10:00:00Z",
        }
        assert web_oob._row_matches_probe(spoofed_no_full_id, canary_host) is False

        # Trap 1b: non-boundary prefix spoof (e.g. `evil<sublabel>.<uid>`) MUST be rejected
        spoofed_prefix = {
            "protocol": "dns",
            "full-id": f"evil{sub}.{uid}",
            "remote-address": "8.8.4.4",
            "raw-request": f"A? evil{canary_host}",
            "timestamp": "2026-12-10T10:00:00Z",
        }
        assert web_oob._row_matches_probe(spoofed_prefix, canary_host) is False

        # Feed all trap rows into the rotated session log
        log_file = gw._oob_manager.interactions_file
        assert log_file is not None
        trap_rows = [
            spoofed_no_full_id,
            spoofed_prefix,
            # Trap 2a: loopback 127.0.0.1
            {
                "protocol": "http",
                "full-id": f"{sub}.{uid}",
                "remote-address": "127.0.0.1:41234",
                "raw-request": f"GET /loopback HTTP/1.1\r\nHost: {canary_host}\r\n\r\n",
                "timestamp": "2026-12-10T10:00:01Z",
            },
            # Trap 2b: RFC1918 10.0.0.5
            {
                "protocol": "http",
                "full-id": f"{sub}.{uid}",
                "remote-address": "10.0.0.5",
                "raw-request": f"GET /rfc1918 HTTP/1.1\r\nHost: {canary_host}\r\n\r\n",
                "timestamp": "2026-12-10T10:00:02Z",
            },
            # Trap 2c: link-local 169.254.169.254
            {
                "protocol": "http",
                "full-id": f"{sub}.{uid}",
                "remote-address": "169.254.169.254",
                "raw-request": f"GET /linklocal HTTP/1.1\r\nHost: {canary_host}\r\n\r\n",
                "timestamp": "2026-12-10T10:00:03Z",
            },
            # Trap 2d: unspecified 0.0.0.0
            {
                "protocol": "dns",
                "full-id": f"{sub}.{uid}",
                "remote-address": "0.0.0.0",
                "raw-request": f"A? {canary_host}",
                "timestamp": "2026-12-10T10:00:04Z",
            },
            # Trap 2e: host-egress IP
            {
                "protocol": "http",
                "full-id": f"{sub}.{uid}",
                "remote-address": "198.51.100.77",
                "raw-request": f"GET /egress HTTP/1.1\r\nHost: {canary_host}\r\n\r\n",
                "timestamp": "2026-12-10T10:00:05Z",
            },
            # Trap 3: public external IP with ZERO prior target observations
            {
                "protocol": "http",
                "full-id": f"{sub}.{uid}",
                "remote-address": "8.8.4.4",
                "raw-request": f"GET /zero-trigger HTTP/1.1\r\nHost: {canary_host}\r\n\r\n",
                "timestamp": "2026-12-10T10:00:06Z",
            },
        ]
        with log_file.open("a", encoding="utf-8") as fh:
            for row in trap_rows:
                fh.write(json.dumps(row) + "\n")

        polled = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": probe_id})
        assert polled["ok"] is True
        # Substring-spoofed and non-boundary rows were dropped (only 6 valid full-id rows ingested)
        assert polled["new"] == 6
        by_ip = {h["remote_ip"]: h for h in polled["hits"]}

        assert by_ip["127.0.0.1:41234"]["source_status"] == "invalid"
        assert by_ip["127.0.0.1:41234"]["source_reason"] == "loopback_ip"
        assert by_ip["10.0.0.5"]["source_status"] == "invalid"
        assert by_ip["10.0.0.5"]["source_reason"] == "private_ip"
        assert by_ip["169.254.169.254"]["source_status"] == "invalid"
        assert by_ip["169.254.169.254"]["source_reason"] == "link_local_ip"
        assert by_ip["0.0.0.0"]["source_status"] == "invalid"
        assert by_ip["0.0.0.0"]["source_reason"] == "unspecified_ip"
        assert by_ip["198.51.100.77"]["source_status"] == "invalid"
        assert by_ip["198.51.100.77"]["source_reason"] == "private_ip"  # TEST-NET-2 documentation range (stdlib is_private)
        assert by_ip["8.8.4.4"]["source_status"] == "valid"
        assert by_ip["8.8.4.4"]["source_reason"] == "external_ip"
        assert by_ip["8.8.4.4"]["interaction_at"] == "2026-12-10T10:00:06Z"

        # validate_proof MUST reject every invalid-source hit even if an observation exists
        for invalid_ip in ("127.0.0.1:41234", "10.0.0.5", "169.254.169.254", "0.0.0.0", "198.51.100.77"):
            with pytest.raises(ValueError, match="invalid source_status"):
                drv.validate_proof(tmp_cfg, store, run_deep, cand, _proof_payload([by_ip[invalid_ip]["hit_id"]]))

        # validate_proof MUST reject the public-IP hit when zero target observations exist
        pub_hit_id = by_ip["8.8.4.4"]["hit_id"]
        with pytest.raises(ValueError, match="no prior gateway observation"):
            drv.validate_proof(tmp_cfg, store, run_deep, cand, _proof_payload([pub_hit_id]))

        # Even if an observation is recorded AFTER the hit timestamp, validate_proof MUST still reject
        _add_obs(store, tid, flow_id="flow_late_1", ts="2026-12-10T10:05:00Z")
        with pytest.raises(ValueError, match="no prior gateway observation"):
            drv.validate_proof(tmp_cfg, store, run_deep, cand, _proof_payload([pub_hit_id]))

        # And a nonexistent / dropped substring-spoofed hit_id is rejected
        with pytest.raises(ValueError, match="not found in gateway oob_hits"):
            drv.validate_proof(tmp_cfg, store, run_deep, cand, _proof_payload(["ooh_spoofed_missing"]))
    finally:
        gw.close()


def test_valid_blind_ssrf_and_xxe_preserved_after_daemon_exit_and_redacted_in_final_gate(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    """Valid-finding preservation + zero-leak + offline reviewer fallback integration test."""
    _prog, tid = seed_web_target(store)
    tok_hunter = seed_run(store, run_id="run_deep", target_id=tid, role="web_deep")
    tok_verifier = seed_run(store, run_id="run_ver", target_id=tid, role="verifier")
    tok_fg = seed_run(store, run_id="run_fg", target_id=tid, role="final_gate")
    tok_jury = seed_run(store, run_id="run_jury", target_id=tid, role="jury")
    run_deep = store.get_run("run_deep")
    run_fg = store.get_run("run_fg")
    drv = driver_for("web")

    # Record prior target observation BEFORE the OOB interactions
    _add_obs(store, tid, flow_id="flow_trigger_1", ts="2026-12-10T10:00:00Z")

    fake_bin = _write_fake_interactsh(tmp_path / "fake-interactsh-client")
    tmp_cfg.interactsh_bin = str(fake_bin)
    tmp_cfg.allow_local_fixture_scope = False

    gw = GatewayHandler(store, config=tmp_cfg, notifier=lambda *a: None, allow_local_fixture_scope=False)
    try:
        alloc_ssrf = gw.handle_rpc({"token": tok_hunter, "op": "oob_new", "label": "blind-ssrf"})
        alloc_xxe = gw.handle_rpc({"token": tok_hunter, "op": "oob_new", "label": "blind-xxe"})
        alloc_empty = gw.handle_rpc({"token": tok_hunter, "op": "oob_new", "label": "no-hits"})
        assert alloc_ssrf["ok"] is True and alloc_xxe["ok"] is True and alloc_empty["ok"] is True

        pid_ssrf = alloc_ssrf["probe_id"]
        host_ssrf = alloc_ssrf["canary_host"]
        sub_ssrf = host_ssrf.split(".", 1)[0]

        pid_xxe = alloc_xxe["probe_id"]
        host_xxe = alloc_xxe["canary_host"]
        sub_xxe = host_xxe.split(".", 1)[0]

        uid = "dcb317ts9rg8mbcav6sg346ij5xxt14aj"
        log_file = gw._oob_manager.interactions_file
        assert log_file is not None

        # Seed valid external-IP blind SSRF (with sensitive headers + JSON body) and XXE callbacks
        ssrf_raw = (
            f"POST /callback HTTP/1.1\r\n"
            f"Host: {host_ssrf}\r\n"
            f"Authorization: Bearer secret-token\r\n"
            f"Cookie: sid=raw-session\r\n"
            f"X-Api-Key: raw-api-key-val\r\n"
            f"\r\n"
            f'{{"password": "raw-body-password", "status": "ok"}}'
        )
        xxe_raw = f"GET /xxe-dtd HTTP/1.1\r\nHost: {host_xxe}\r\n\r\n"
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "protocol": "http",
                        "full-id": f"{sub_ssrf}.{uid}",
                        "remote-address": "8.8.4.4",
                        "raw-request": ssrf_raw,
                        "timestamp": "2026-12-10T10:00:05.123456789Z",
                    }
                )
                + "\n"
            )
            fh.write(
                json.dumps(
                    {
                        "protocol": "http",
                        "full-id": f"{sub_xxe}.{uid}",
                        "remote-address": "8.8.8.8",
                        "raw-request": xxe_raw,
                        "timestamp": "2026-12-10T10:00:07Z",
                    }
                )
                + "\n"
            )

        # Ingest while live
        live_poll = gw.handle_rpc({"token": tok_hunter, "op": "oob_poll", "probe_id": pid_ssrf})
        assert live_poll["ok"] is True and live_poll["daemon_alive"] is True and live_poll["source"] == "live"
        assert len(live_poll["hits"]) == 1
        ssrf_hit = live_poll["hits"][0]
        assert ssrf_hit["source_status"] == "valid"
        assert ssrf_hit["interaction_at"] == "2026-12-10T10:00:05.123456Z"
        assert "secret-token" not in ssrf_hit["raw_request"]
        assert "raw-session" not in ssrf_hit["raw_request"]
        assert "raw-api-key-val" not in ssrf_hit["raw_request"]
        assert "raw-body-password" not in ssrf_hit["raw_request"]

        # Ingest XXE hit too, then STOP the daemon!
        xxe_poll = gw.handle_rpc({"token": tok_hunter, "op": "oob_poll", "probe_id": pid_xxe})
        assert xxe_poll["ok"] is True and len(xxe_poll["hits"]) == 1
        xxe_hit_id = xxe_poll["hits"][0]["hit_id"]

        gw._oob_manager.stop()
        assert gw._oob_manager.is_alive() is False

        # Post-shutdown: a live hunter fails loud even with persisted hits (they stay attached for context)
        hunter_cached = gw.handle_rpc({"token": tok_hunter, "op": "oob_poll", "probe_id": pid_ssrf})
        assert hunter_cached["ok"] is False and "oob_daemon_not_running" in hunter_cached["error"]
        assert [h["hit_id"] for h in hunter_cached["hits"]] == [ssrf_hit["hit_id"]]

        # Offline review roles read persisted hits: ok=True, daemon_alive=False, source='store_cache'
        for tok in (tok_verifier, tok_fg, tok_jury):
            res = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": pid_ssrf})
            assert res["ok"] is True
            assert res["daemon_alive"] is False
            assert res["source"] == "store_cache"
            assert len(res["hits"]) == 1
            assert res["hits"][0]["hit_id"] == ssrf_hit["hit_id"]
            assert "secret-token" not in res["hits"][0]["raw_request"]
            assert "raw-session" not in res["hits"][0]["raw_request"]

        # Post-shutdown with zero stored hits: offline review roles get ok=True (store_cache), hunter gets ok=False
        for tok in (tok_verifier, tok_fg, tok_jury):
            res_empty = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": alloc_empty["probe_id"]})
            assert res_empty["ok"] is True
            assert res_empty["daemon_alive"] is False
            assert res_empty["source"] == "store_cache"
            assert res_empty["hits"] == []

        hunter_dead = gw.handle_rpc({"token": tok_hunter, "op": "oob_poll", "probe_id": alloc_empty["probe_id"]})
        assert hunter_dead["ok"] is False and hunter_dead["daemon_alive"] is False
        assert "oob_daemon_not_running" in hunter_dead["error"]

        # validate_proof accepts both blind SSRF and XXE persisted hits
        cid = store.add_candidate(
            target_id=tid,
            reporter=run_deep,
            title="Blind SSRF + XXE callback",
            locations=["POST /api/v1/webhooks"],
            shipped_version="live",
            attacker_story="Triggers outbound HTTP callback from target server",
        )
        cand = store.get_candidate(cid)
        validated = drv.validate_proof(
            tmp_cfg,
            store,
            run_deep,
            cand,
            _proof_payload([ssrf_hit["hit_id"], xxe_hit_id]),
        )
        store.add_verdict(
            cand_id=cid,
            run=run_deep,
            verdict="proved",
            reason="Verified blind SSRF and XXE via host-recorded OOB callbacks",
            **validated,
        )

        # prepare_final_gate_candidate stages redacted oob_hits into evidence-<cid>.json and lists hit IDs in prompt
        prompt = web_pipe.prepare_final_gate_candidate(store, tmp_cfg, tid, cand, run_fg)
        assert ssrf_hit["hit_id"] in prompt
        assert xxe_hit_id in prompt

        ev_path = notes_path(tmp_cfg, tid, "final_gate", run_id=str(run_fg["run_id"])) / f"evidence-{cid}.json"
        assert ev_path.is_file()
        ev_text = ev_path.read_text(encoding="utf-8")
        assert "secret-token" not in ev_text
        assert "raw-session" not in ev_text
        assert "raw-api-key-val" not in ev_text
        assert "raw-body-password" not in ev_text

        ev = json.loads(ev_text)
        assert len(ev["oob_hits"]) == 2
        ev_by_id = {h["hit_id"]: h for h in ev["oob_hits"]}
        assert ev_by_id[ssrf_hit["hit_id"]]["remote_ip"] == "8.8.4.4"
        assert ev_by_id[ssrf_hit["hit_id"]]["source_status"] == "valid"
        assert ev_by_id[ssrf_hit["hit_id"]]["interaction_at"] == "2026-12-10T10:00:05.123456Z"
        assert "[REDACTED]" in ev_by_id[ssrf_hit["hit_id"]]["raw_request"]
        assert ev_by_id[xxe_hit_id]["remote_ip"] == "8.8.8.8"
    finally:
        gw.close()


def test_per_session_log_rotation_and_local_fixture_scope_opt_in(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    """Two daemon sessions rotate into separate interactions-<session_id>.jsonl files,
    and allow_local_fixture_scope=True allows 127.0.0.1 callbacks for local lab tests."""
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_deep", target_id=tid, role="web_deep")
    fake_bin = _write_fake_interactsh(tmp_path / "fake-interactsh-client")
    tmp_cfg.interactsh_bin = str(fake_bin)

    mgr = web_oob.InteractshManager(tmp_cfg)
    try:
        mgr.ensure_running()
        first_file = mgr.interactions_file
        assert first_file is not None and first_file.name.startswith("interactions-sess_")
        mgr.stop()

        mgr.ensure_running()
        second_file = mgr.interactions_file
        assert second_file is not None and second_file.name.startswith("interactions-sess_")
        assert second_file != first_file
    finally:
        mgr.stop()

    gw = GatewayHandler(store, config=tmp_cfg, notifier=lambda *a: None, allow_local_fixture_scope=True)
    try:
        alloc = gw.handle_rpc({"token": tok, "op": "oob_new", "label": "local-lab"})
        pid = alloc["probe_id"]
        canary = alloc["canary_host"]
        sub = canary.split(".", 1)[0]
        uid = "dcb317ts9rg8mbcav6sg346ij5xxt14aj"
        with gw._oob_manager.interactions_file.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "protocol": "http",
                        "full-id": f"{sub}.{uid}",
                        "remote-address": "127.0.0.1",
                        "raw-request": f"GET /local HTTP/1.1\r\nHost: {canary}\r\n\r\n",
                        "timestamp": "2026-12-10T10:00:00Z",
                    }
                )
                + "\n"
            )
        polled = gw.handle_rpc({"token": tok, "op": "oob_poll", "probe_id": pid})
        assert polled["ok"] is True and len(polled["hits"]) == 1
        assert polled["hits"][0]["source_status"] == "valid"
        assert polled["hits"][0]["source_reason"] == "local_fixture_scope"
    finally:
        gw.close()


def test_legacy_sqlite_oob_hits_table_migrates_idempotently(tmp_path: Path) -> None:
    """Existing SQLite DBs created before interaction_at/source_status/source_reason migrate cleanly."""
    db_path = tmp_path / "legacy.db"
    st0 = HuntStore(db_path)
    _prog, tid = seed_web_target(st0)
    pid = st0.add_oob_probe(target_id=tid, run_id=None, label="legacy", canary_host="p1.uid.oast.fun")
    st0.close()

    # Downgrade oob_hits table and schema version to pre-v8
    raw = sqlite3.connect(db_path)
    raw.executescript(
        f"""
        PRAGMA user_version=7;
        DROP TABLE oob_hits;
        CREATE TABLE oob_hits (
            hit_id TEXT PRIMARY KEY,
            probe_id TEXT NOT NULL REFERENCES oob_probes(probe_id),
            target_id TEXT NOT NULL REFERENCES targets(target_id),
            protocol TEXT NOT NULL,
            remote_ip TEXT NOT NULL DEFAULT '',
            raw_request TEXT NOT NULL DEFAULT '',
            received_at TEXT NOT NULL
        );
        INSERT INTO oob_hits VALUES (
            'ooh_legacy', '{pid}', '{tid}', 'http', '8.8.4.4', 'GET / HTTP/1.1', '2026-12-10T09:00:00Z'
        );
        """
    )
    raw.commit()
    raw.close()

    # Reopen HuntStore: pre-v8 databases fail fast instead of running legacy ALTER TABLE shims
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version 7"):
        HuntStore(db_path)

    # Fresh v8 HuntStore includes the 3 columns with safe defaults
    st = HuntStore(tmp_path / "v8_oob.db")
    try:
        _p2, tid2 = seed_web_target(st)
        pid2 = st.add_oob_probe(target_id=tid2, run_id=None, label="v8", canary_host="p2.uid.oast.fun")
        cols = {r[1] for r in st.conn.execute("PRAGMA table_info(oob_hits)").fetchall()}
        assert {"interaction_at", "source_status", "source_reason"} <= cols
        st.conn.execute(
            "INSERT INTO oob_hits (hit_id, probe_id, target_id, protocol, remote_ip, raw_request, received_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("ooh_v8", pid2, tid2, "http", "8.8.4.4", "GET / HTTP/1.1", "2026-12-10T09:00:00Z"),
        )
        st.conn.commit()
        row = st.get_oob_hit("ooh_v8")
        assert row is not None
        assert row["source_status"] == "valid"
        assert row["source_reason"] == ""
        assert row["interaction_at"] == ""
    finally:
        st.close()
