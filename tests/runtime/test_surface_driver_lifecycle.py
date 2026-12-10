"""Deterministic offline regression tests for expanded SurfaceDriver lifecycle,
worker-thread offloading of blocking flow scans, unsupported surface safety,
empty shared_folder safety, and unified target completion across web variants."""

from __future__ import annotations

import asyncio
import gzip
import json
import time
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Program, Target
from hackbot.core.paths import notes_path
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.runtime.runner import Launcher
from hackbot.surfaces.registry import driver_for
from tests.seed import seed_run, seed_web_target
from tests.web.test_live_prod_wiring import _FakeIpc


def test_orchestrator_tick_offloads_1200_gzip_flow_scan_without_stalling_event_loop(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    """Seeding 1,200 gzipped flow files + a tiebreak candidate must not stall
    the asyncio event loop during Orchestrator.tick()."""
    tmp_cfg.web_proxy_enabled = False
    tmp_cfg.web_variant = "var-04-solo"
    _pid, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    store.set_target_status(tid, "scouting")

    # Seed a completed hunter run and an idle final_gate run; dispatch_fresh_final_gate
    # will close the idle gate and spawn a fresh final_gate run for the tiebreak candidate.
    seed_run(store, run_id="run_deep_1", target_id=tid, role="web_deep")
    store.update_run_status("run_deep_1", "done", ended=True)
    deep_run = store.get_run("run_deep_1")
    assert deep_run is not None
    seed_run(store, run_id="run_fg_1", target_id=tid, role="final_gate")
    store.conn.execute("UPDATE runs SET chat_id=? WHERE run_id=?", ("chat_fg_1", "run_fg_1"))
    store.conn.commit()

    # Materialize 1,200 real gzipped flow files so _build_final_gate_evidence_pack scans all 1,200.
    tracked_uuid = "11111111-2222-3333-4444-555555555555"
    flows_dir = tmp_path / "flows_1200"
    flows_dir.mkdir(parents=True, exist_ok=True)
    base_ts = "2026-01-01T00:00:"
    payload_hit = gzip.compress(
        json.dumps(
            {
                "url": f"https://app.example.test/api/orders/{tracked_uuid}",
                "request_body": json.dumps({"order_id": tracked_uuid}),
                "response_body": json.dumps({"id": tracked_uuid, "owner": "victim", "total": 999}),
            }
        ).encode("utf-8")
    )
    payload_noise = gzip.compress(
        json.dumps(
            {
                "url": "https://app.example.test/api/items/item_noise",
                "request_body": '{"item":"noise"}',
                "response_body": '{"ok":true,"padding":"' + ("x" * 2048) + '"}',
            }
        ).encode("utf-8")
    )

    obs_rows: list[tuple[Any, ...]] = []
    for i in range(1200):
        fid = f"flow_{i:04d}"
        fpath = flows_dir / f"{fid}.json.gz"
        is_hit = i in (0, 600, 1199)
        fpath.write_bytes(payload_hit if is_hit else payload_noise)
        ent = json.dumps({"auto_ids": [{"value": tracked_uuid}]}) if i == 0 else "{}"
        obs_rows.append(
            (
                fid,
                f"{base_ts}{i // 60:02d}.{i % 60:02d}Z",
                tid,
                "user_b" if i == 0 else "user_a",
                "app.example.test",
                "GET",
                "/api/orders/{id}" if is_hit else "/api/items/{id}",
                200,
                "application/json",
                f"hash_{i}",
                2100,
                str(fpath),
                ent,
                "in_scope",
                0,
            )
        )
    store.conn.executemany(
        """
        INSERT INTO observations (
            flow_id, ts, target_id, actor_profile, host, method, path_shape, status,
            content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status, unreliable
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        obs_rows,
    )
    store.conn.commit()

    cid = store.add_candidate(
        target_id=tid,
        reporter=deep_run,
        title="Cross-tenant order read via IDOR",
        locations=["GET /api/orders/{id}"],
        shipped_version="live",
        attacker_story=f"user_b reads {tracked_uuid} owned by user_a",
    )
    store.add_verdict(
        cand_id=cid,
        run=deep_run,
        verdict="proved",
        reason=f"Confirmed cross-tenant read of {tracked_uuid}",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_0000"], "control_flows": ["flow_0001"]}),
    )
    store.set_candidate_status(cid, "tiebreak")

    ipc = _FakeIpc()
    ipc.chats["chat_fg_1"] = {
        "chatId": "chat_fg_1",
        "status": "idle",
        "lastTurnOutcome": {"finishedAt": utc_now_iso(), "status": "completed"},
    }
    orch = Orchestrator(store, ipc, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)

    async def _run_with_heartbeat() -> tuple[float, int]:
        done = asyncio.Event()
        gaps_ms: list[float] = []

        async def _heartbeat() -> None:
            prev = time.perf_counter()
            while not done.is_set():
                await asyncio.sleep(0.01)
                now = time.perf_counter()
                gaps_ms.append((now - prev) * 1000.0)
                prev = now

        hb_task = asyncio.create_task(_heartbeat())
        try:
            await orch.tick()
        finally:
            done.set()
            await hb_task
        return (max(gaps_ms) if gaps_ms else 0.0, len(gaps_ms))

    max_gap_ms, ticks = asyncio.run(_run_with_heartbeat())

    # Verify a fresh final_gate run was assigned and the 1,200-flow evidence pack was materialized.
    fg = store.live_run(tid, "final_gate")
    assert fg is not None and int(fg["current_cand_id"] or 0) == cid
    pack_path = notes_path(tmp_cfg, tid, "final_gate", run_id=str(fg["run_id"])) / f"evidence-{cid}.json"
    assert pack_path.is_file()
    pack = json.loads(pack_path.read_text(encoding="utf-8"))
    assert tracked_uuid in (pack.get("value_lineage") or {})
    assert len(pack["value_lineage"][tracked_uuid]) >= 3

    # Verify the event loop heartbeat was never stalled (>= 50 ms) during the 1,200-file gunzip scan.
    assert ticks >= 1
    assert max_gap_ms < 50.0, f"Event loop stalled during 1,200-flow scan: max heartbeat gap={max_gap_ms:.1f}ms"


def test_mobile_surface_target_pauses_instead_of_keyerror(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """Queueing a target with surface_type='mobile' must pause it with an unsupported-surface reason
    rather than crashing Orchestrator.start_targets() with KeyError."""
    now = utc_now_iso()
    store.upsert_program(
        Program(
            program_id="prg_mobile",
            platform="oss",
            handle="mobile-app",
            scope_json='{"include": ["com.example.mobile"]}',
            approved_scope_hash="hash_mobile",
            approved_by="operator",
            updated_at=now,
        )
    )
    store.upsert_target(
        Target(
            target_id="tgt_mobile",
            program_id="prg_mobile",
            campaign_mode="bounty_ev",
            surface_type="mobile",
            source_path="",
            shared_folder="",
            status="queued",
            updated_at=now,
        )
    )
    ipc = _FakeIpc()
    orch = Orchestrator(store, ipc, config=tmp_cfg, target_ids=["tgt_mobile"], notifier=lambda *a: None)
    asyncio.run(orch.start_targets())
    tgt = store.get_target("tgt_mobile")
    assert tgt is not None and tgt["status"] == "paused"
    assert "tgt_mobile" in orch.paused_why
    assert "unsupported surface" in orch.paused_why["tgt_mobile"].lower()
    assert "mobile" in orch.paused_why["tgt_mobile"].lower()


def test_empty_shared_folder_writes_program_policy_without_typeerror(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Launching a web run when target.shared_folder == '' and program.policy_text is non-empty
    must write program-policy.md under cfg.work_dir / target_id / 'shared' without TypeError."""
    tmp_cfg.web_proxy_enabled = False
    now = utc_now_iso()
    store.upsert_program(
        Program(
            program_id="prg_empty_shared",
            platform="yeswehack",
            handle="empty-shared-web",
            scope_json='{"include": ["https://empty.example.test"]}',
            approved_scope_hash="hash_empty_shared",
            approved_by="operator",
            policy_text="Strictly no automated DoS or production billing mutations.",
            updated_at=now,
        )
    )
    store.upsert_target(
        Target(
            target_id="tgt_empty_shared",
            program_id="prg_empty_shared",
            campaign_mode="bounty_ev",
            surface_type="web",
            source_path="",
            shared_folder="",
            status="scouting",
            updated_at=now,
        )
    )
    ipc = _FakeIpc()
    launcher = Launcher(store, ipc, tmp_cfg)
    run, tok = launcher.new_run("tgt_empty_shared", "web_deep", "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash")
    cid = asyncio.run(launcher.launch(run, tok))
    assert cid in ipc.chats
    expected_policy = tmp_cfg.work_dir / "tgt_empty_shared" / "shared" / "program-policy.md"
    assert expected_policy.is_file()
    assert "Strictly no automated DoS" in expected_policy.read_text(encoding="utf-8")


@pytest.mark.parametrize("variant", ["var-04-solo", "var-08-relay", "template-1"])
def test_unified_completion_across_solo_relay_and_template1(
    store: HuntStore, tmp_cfg: HackbotConfig, variant: str
) -> None:
    """Solo, relay, and template-1 drain scenarios must each emit exactly one target_done event
    via complete_target and leave zero live final_gate runs."""
    tmp_cfg.web_proxy_enabled = False
    tmp_cfg.web_variant = variant
    _pid, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    store.set_target_status(tid, "scouting")

    # Seed completed producer run(s) appropriate to the variant, plus one live idle final_gate run.
    if variant == "template-1":
        for role in ("cartographer", "web_broad", "web_deep", "chainer"):
            rid = f"run_{role}_1"
            seed_run(store, run_id=rid, target_id=tid, role=role)
            store.update_run_status(rid, "done", ended=True)
        reporter = store.get_run("run_web_deep_1")
    else:
        seed_run(store, run_id="run_web_deep_1", target_id=tid, role="web_deep")
        store.update_run_status("run_web_deep_1", "done", ended=True)
        reporter = store.get_run("run_web_deep_1")
        if variant == "var-08-relay":
            from hackbot.variants.relay import save_relay_state

            t_row = store.get_target(tid)
            shared = Path(str(t_row["shared_folder"])) if (t_row and t_row["shared_folder"]) else (tmp_cfg.work_dir / tid / "shared")
            save_relay_state(shared, {"current_wave": 2, "started_at": utc_now_iso()})
    assert reporter is not None

    # Seed a finalized candidate so there is no pending verification work left.
    cid = store.add_candidate(
        target_id=tid,
        reporter=reporter,
        title="Verified IDOR",
        locations=["GET /api/me"],
        shipped_version="live",
        attacker_story="proved",
    )
    store.set_candidate_status(cid, "reported")

    seed_run(store, run_id="run_fg_live", target_id=tid, role="final_gate")
    store.conn.execute("UPDATE runs SET chat_id=? WHERE run_id=?", ("chat_fg_live", "run_fg_live"))
    store.conn.commit()

    ipc = _FakeIpc()
    ipc.chats["chat_fg_live"] = {
        "chatId": "chat_fg_live",
        "status": "idle",
        "lastTurnOutcome": {"finishedAt": utc_now_iso(), "status": "completed"},
    }
    orch = Orchestrator(store, ipc, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)

    async def _drain() -> None:
        await orch.tick()
        # Second tick verifies idempotency (no duplicate target_done).
        await orch.tick()

    asyncio.run(_drain())

    assert store.get_target(tid)["status"] == "done"
    assert store.list_runs(target_id=tid, status="running") == []
    events = [
        json.loads(ln)
        for ln in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    done_events = [e for e in events if e.get("kind") == "target_done" and e.get("target_id") == tid]
    assert len(done_events) == 1, f"Expected exactly 1 target_done for {variant}, got {done_events}"
