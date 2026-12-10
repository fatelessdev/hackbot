"""Tests for targeted web handoff, queued drain, solo bounce, and paused web resume guards."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation, Run
from hackbot.core.paths import notes_path
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, utc_now_iso
from hackbot.runtime import hq
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.runtime.runner import infer_model_family
from hackbot.surfaces.web.driver import WebSurfaceDriver
from hackbot.surfaces.web.pipeline import (
    _stage_final_gate_artifacts,
    close_idle_final_gate_if_drained,
    dispatch_web_target,
    prepare_final_gate_candidate,
    record_web_verdict,
)
from hackbot.variants.relay import (
    dispatch_relay_target,
    load_relay_state,
    save_relay_state,
    start_relay_target,
)
from hackbot.variants.solo import dispatch_solo_target, read_bounces, start_solo_target


def _make_cfg(tmp_path: Path, **overrides: object) -> HackbotConfig:
    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        max_hunt_minutes=90,
        web_variant="var-04-solo",
        allow_local_fixture_scope=True,
    )
    for k, v in overrides.items():
        setattr(cfg, k, v)
    cfg.ensure_dirs()
    return cfg


def _read_events(cfg: HackbotConfig, kind: str) -> list[dict[str, Any]]:
    if not cfg.events_log_path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in cfg.events_log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("kind") == kind:
            out.append(rec)
    return out


def _seed_target(store: HuntStore, cfg: HackbotConfig, handle: str = "guard-app", *, surface: str = "web") -> tuple[str, Path]:
    res = hq.add_web_target(store, cfg, handle=handle, urls=[f"https://{handle}.test"])
    tid = str(res["target"])
    if surface != "web":
        store.conn.execute("UPDATE targets SET surface_type=? WHERE target_id=?", (surface, tid))
        store.conn.commit()
    t = store.get_target(tid)
    assert t is not None
    return tid, Path(str(t["shared_folder"]))


def _seed_obs(store: HuntStore, tid: str, flow_id: str, path: str = "/api/v1/items") -> None:
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            method="GET",
            host="guard-app.test",
            path_shape=path,
            status=200,
            body_hash=f"h_{flow_id}",
            body_len=64,
            flow_file_ref="",
            scope_status="in_scope",
            entities_json="{}",
        )
    )


class _FakeOrch:
    def __init__(self, store: HuntStore, cfg: HackbotConfig, *, fg_idle: bool = True, ver_idle: bool = True) -> None:
        self.store = store
        self.cfg = cfg
        self.fg_idle = fg_idle
        self.ver_idle = ver_idle
        self.spawned: list[tuple[str, str, str]] = []
        self.posted: list[tuple[str, str, str]] = []
        self.outbox: list[tuple[str, str, str]] = []

    def new_run(
        self,
        target_id: str,
        role: str,
        *,
        replacing: object = None,
        model_override: tuple[str, str] | None = None,
    ) -> Any:
        del replacing
        harness, model = model_override if model_override is not None else getattr(self.cfg, role)
        rid = new_ulid("run_")
        now = utc_now_iso()
        self.store.insert_run(
            Run(
                run_id=rid,
                target_id=target_id,
                role=role,
                harness=harness,
                model_id=model,
                model_family=infer_model_family(model),
                script_mode=self.cfg.script_mode_for(role),
                last_progress_at=now,
                started_at=now,
                cap_token_hash=f"hash_{rid}",
            )
        )
        run = self.store.get_run(rid)
        self.spawned.append((target_id, role, model))
        return run

    def post(self, run: Any, text: str) -> None:
        self.posted.append((str(run["run_id"]), str(run["role"]), text))

    def idle(self, run: Any) -> bool:
        role = str(run["role"])
        if role == "final_gate":
            return self.fg_idle
        if role == "verifier":
            return self.ver_idle
        return True


def test_wave2_handoff_preserves_pending_candidate_proof_artifacts(tmp_path: Path) -> None:
    """AC1: Wave 2 archiving moves scratch notes without moving proof files referenced by pending Wave 1 tiebreak candidates."""
    cfg = _make_cfg(tmp_path, web_variant="var-08-relay")
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, shared = _seed_target(store, cfg, "relay-artifacts")
        _seed_obs(store, tid, "flow_p1")
        _seed_obs(store, tid, "flow_c1")
        _seed_obs(store, tid, "flow_p2")
        _seed_obs(store, tid, "flow_c2")

        orch = _FakeOrch(store, cfg)
        start_relay_target(orch, tid)
        w1 = store.live_run(tid, "web_deep")
        assert w1 is not None

        ndir = notes_path(cfg, tid, "web_deep")
        ndir.mkdir(parents=True, exist_ok=True)
        (ndir / "wave1_scratch.md").write_text("scratch thoughts", encoding="utf-8")
        art1 = ndir / "proof-cand1.png"
        art1.write_bytes(b"\x89PNG\r\n\x1a\ncand1")
        art2 = ndir / "proof-cand2.png"
        art2.write_bytes(b"\x89PNG\r\n\x1a\ncand2")
        poc_dir = ndir / "pocs"
        poc_dir.mkdir(parents=True, exist_ok=True)
        art2_sub = poc_dir / "exploit2.py"
        art2_sub.write_text("print('poc2')\n", encoding="utf-8")

        cid1 = store.add_candidate(
            target_id=tid, reporter=w1, title="Bug 1", locations=["GET /a"], shipped_version="live", attacker_story="proved 1"
        )
        cid2 = store.add_candidate(
            target_id=tid, reporter=w1, title="Bug 2", locations=["GET /b"], shipped_version="live", attacker_story="proved 2"
        )
        for cid, pf, cf, arts in (
            (cid1, "flow_p1", "flow_c1", [str(art1)]),
            (cid2, "flow_p2", "flow_c2", [str(art2), str(art2_sub)]),
        ):
            record_web_verdict(
                store,
                w1,
                cid,
                "proved",
                "Verified on wire",
                report=(f"Report {cid}", f"# Report {cid}\n\nDetails."),
                proof_artifacts_json=json.dumps({"proof_flows": [pf], "control_flows": [cf], "artifacts": arts}),
                severity="high",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                cwe="CWE-639",
            )

        # Tick 1: final_gate picks up candidate 1 while Wave 1 finishes.
        dispatch_relay_target(orch, tid)
        fg1 = store.live_run(tid, "final_gate")
        assert fg1 is not None and int(fg1["current_cand_id"]) == cid1

        # Wave 1 finishes -> Wave 2 launches while candidate 2 is still pending tiebreak.
        store.update_run_status(str(w1["run_id"]), "done", ended=True)
        dispatch_relay_target(orch, tid)
        w2 = store.live_run(tid, "web_deep")
        assert w2 is not None and str(w2["run_id"]) != str(w1["run_id"])

        # Scratch file was archived, but candidate 2's proof artifacts stayed in place!
        assert not (ndir / "wave1_scratch.md").exists()
        assert (ndir / ".wave1-archive" / "wave1_scratch.md").is_file()
        assert art2.is_file(), "Wave 2 archiving moved candidate 2's proof artifact!"
        assert art2_sub.is_file(), "Wave 2 archiving moved candidate 2's nested proof artifact!"

        # Finalize candidate 1 -> fresh final_gate dispatches candidate 2.
        record_web_verdict(
            store,
            fg1,
            cid1,
            "proved",
            "Confirmed",
            report=("Report 1", "# Report 1\n\nConfirmed."),
            filing=("approve", None),
            proof_artifacts_json=json.dumps({"proof_flows": ["flow_p1"], "control_flows": ["flow_c1"], "artifacts": []}),
            severity="high",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            cwe="CWE-639",
        )
        dispatch_relay_target(orch, tid)
        fg2 = store.live_run(tid, "final_gate")
        assert fg2 is not None and str(fg2["run_id"]) != str(fg1["run_id"])
        assert int(fg2["current_cand_id"]) == cid2

        fg_notes = notes_path(cfg, tid, "final_gate")
        staged_dir = fg_notes / f"artifacts-{cid2}"
        staged_files = sorted(p.name for p in staged_dir.iterdir() if p.is_file())
        assert len(staged_files) >= 2
        assert "proof-cand2.png" in staged_files
        assert "exploit2.py" in staged_files
        assert (staged_dir / "proof-cand2.png").read_bytes() == b"\x89PNG\r\n\x1a\ncand2"
        pack = json.loads((fg_notes / f"evidence-{cid2}.json").read_text(encoding="utf-8"))
        assert "missing_artifacts" not in pack
    finally:
        store.close()


def test_queued_drain_and_solo_needs_repro_bounce(tmp_path: Path) -> None:
    """AC2: Queued candidates block target_done and dispatch verifier in both solo & relay; solo wires needs_repro bounce."""
    # Part A: var-04-solo bounce wiring + max bounce enforcement + queued drain via verifier
    cfg_solo = _make_cfg(tmp_path / "solo", web_variant="var-04-solo", solo_max_bounces=1)
    store = HuntStore(cfg_solo.db_path, config=cfg_solo)
    try:
        tid, shared = _seed_target(store, cfg_solo, "solo-bounce")
        _seed_obs(store, tid, "flow_sp1")
        _seed_obs(store, tid, "flow_sc1")

        orch = _FakeOrch(store, cfg_solo)
        start_solo_target(orch, tid)
        deep = store.live_run(tid, "web_deep")
        assert deep is not None

        cid = store.add_candidate(
            target_id=tid, reporter=deep, title="IDOR export", locations=["GET /export"], shipped_version="live", attacker_story="oob_hit confirmed"
        )
        store.set_candidate_status(cid, "tiebreak")
        dispatch_solo_target(orch, tid)
        fg1 = store.live_run(tid, "final_gate")
        assert fg1 is not None and int(fg1["current_cand_id"]) == cid

        # final_gate marks unproved while web_deep is live -> dispatch_solo_target triggers needs_repro bounce!
        record_web_verdict(store, fg1, cid, "unproved", "Attach negative control flow for user_b")
        assert store.get_candidate(cid)["status"] == "unproved"

        dispatch_solo_target(orch, tid)
        assert store.get_candidate(cid)["status"] == "queued"
        assert read_bounces(shared).get(str(cid)) == 1
        assert any(role == "web_deep" and "bounce 1/1" in txt for _, role, txt in orch.posted)
        bounce_events = _read_events(cfg_solo, "solo_needs_repro_bounce")
        assert len(bounce_events) == 1
        assert set(bounce_events[0].keys()) == {"ts", "kind", "target_id", "cand_id", "bounce"}

        # web_deep finishes without re-verdicting the queued candidate -> target MUST NOT close!
        store.update_run_status(str(deep["run_id"]), "done", ended=True)
        dispatch_solo_target(orch, tid)
        assert store.get_target(tid)["status"] != "done"
        ver = store.live_run(tid, "verifier")
        assert ver is not None

        # Next tick feeds queued candidate to idle verifier -> status becomes checking.
        dispatch_solo_target(orch, tid)
        assert store.get_candidate(cid)["status"] == "checking"
        assert int(store.live_run(tid, "verifier")["current_cand_id"]) == cid
        assert store.get_target(tid)["status"] != "done"

        # Verifier proves candidate -> tiebreak -> fresh final_gate -> unproved (bounce already exhausted: 1/1).
        record_web_verdict(
            store,
            store.live_run(tid, "verifier"),
            cid,
            "proved",
            "Verified",
            report=("IDOR export", "# IDOR export\n\nProof."),
            proof_artifacts_json=json.dumps({"proof_flows": ["flow_sp1"], "control_flows": ["flow_sc1"], "artifacts": []}),
            severity="high",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            cwe="CWE-639",
        )
        dispatch_solo_target(orch, tid)
        assert store.get_target(tid)["status"] != "done"
        fg2 = store.live_run(tid, "final_gate")
        assert fg2 is not None and int(fg2["current_cand_id"]) == cid

        record_web_verdict(store, fg2, cid, "unproved", "Still missing negative control")
        dispatch_solo_target(orch, tid)
        assert store.get_candidate(cid)["status"] == "unproved"
        assert read_bounces(shared).get(str(cid)) == 1
        assert store.get_target(tid)["status"] == "done"
    finally:
        store.close()

    # Part B: var-08-relay queued drain after final wave completes
    cfg_relay = _make_cfg(tmp_path / "relay", web_variant="var-08-relay", max_hunt_minutes=60, relay_min_wave2_minutes=12.0)
    store_r = HuntStore(cfg_relay.db_path, config=cfg_relay)
    try:
        tid_r, shared_r = _seed_target(store_r, cfg_relay, "relay-queued")
        orch_r = _FakeOrch(store_r, cfg_relay)
        start_relay_target(orch_r, tid_r)
        w1 = store_r.live_run(tid_r, "web_deep")
        assert w1 is not None

        t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
        state = load_relay_state(shared_r)
        state["started_at"] = t0.isoformat().replace("+00:00", "Z")
        save_relay_state(shared_r, state)

        # Two queued candidates: second has higher priority (oob_hit).
        cid_low = store_r.add_candidate(
            target_id=tid_r, reporter=w1, title="Low prio", locations=["GET /low"], shipped_version="live", attacker_story="normal issue"
        )
        cid_hi = store_r.add_candidate(
            target_id=tid_r, reporter=w1, title="SSRF OOB", locations=["POST /hook"], shipped_version="live", attacker_story="oob_hit critical"
        )
        store_r.update_run_status(str(w1["run_id"]), "done", ended=True)
        late_ts = (t0 + timedelta(minutes=55)).timestamp()

        dispatch_relay_target(orch_r, tid_r, now_ts=late_ts)
        assert store_r.get_target(tid_r)["status"] != "done"
        assert store_r.live_run(tid_r, "verifier") is not None

        # Next tick assigns highest-priority queued candidate (cid_hi) to verifier.
        dispatch_relay_target(orch_r, tid_r, now_ts=late_ts)
        ver_r = store_r.live_run(tid_r, "verifier")
        assert ver_r is not None and int(ver_r["current_cand_id"]) == cid_hi
        assert store_r.get_candidate(cid_hi)["status"] == "checking"
        assert store_r.get_target(tid_r)["status"] != "done"

        # Settle both candidates -> target cleanly reaches done.
        record_web_verdict(store_r, ver_r, cid_hi, "drop", "Not reproducible", drop_rule="guard-holds")
        dispatch_relay_target(orch_r, tid_r, now_ts=late_ts)
        ver_r = store_r.live_run(tid_r, "verifier")
        assert ver_r is not None and int(ver_r["current_cand_id"]) == cid_low
        assert store_r.get_target(tid_r)["status"] != "done"

        record_web_verdict(store_r, ver_r, cid_low, "drop", "False positive", drop_rule="guard-holds")
        dispatch_relay_target(orch_r, tid_r, now_ts=late_ts)
        assert store_r.live_run(tid_r, "verifier") is None
        assert store_r.get_target(tid_r)["status"] == "done"
    finally:
        store_r.close()


def test_paused_web_target_resume_restores_proxy_and_dispatches_tiebreak(tmp_path: Path) -> None:
    """AC3: Orchestrator.resume restores paused web/mobile targets, _check_web_proxies restarts proxy, and dispatch dispatches tiebreak."""
    cfg = _make_cfg(tmp_path, web_variant="var-04-solo", web_proxy_enabled=True)
    store = HuntStore(cfg.db_path, config=cfg)

    class _FakeIpc:
        async def list_sessions(self) -> list[dict[str, Any]]:
            return []

        async def create_chat(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {"chatId": new_ulid("chat_")}

        async def queue_message(self, chat_id: str, text: str) -> dict[str, Any]:
            return {"id": "1"}

        async def command(self, chat_id: str, cmd: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True}

    async def _run() -> None:
        tid, _shared = _seed_target(store, cfg, "web-resume")
        tid_mob, _shared_m = _seed_target(store, cfg, "mob-resume", surface="mobile")
        orch = Orchestrator(store, _FakeIpc(), config=cfg, target_ids=[tid, tid_mob])
        try:
            # Seed a completed web_deep and a pending tiebreak candidate, then simulate web_proxy_dead pause.
            deep = orch.new_run(tid, "web_deep")
            store.update_run_status(str(deep["run_id"]), "done", ended=True)
            orch.outbox.clear()
            cid = store.add_candidate(
                target_id=tid, reporter=deep, title="Pending tiebreak", locations=["GET /admin"], shipped_version="live", attacker_story="proved"
            )
            store.set_candidate_status(cid, "tiebreak")
            orch._pause(tid, "web_proxy_dead: scope proxy died")
            orch._pause(tid_mob, "outbox_error: send failed")
            assert store.get_target(tid)["status"] == "paused"
            assert store.get_target(tid_mob)["status"] == "paused"

            # Resume both paused web and mobile targets.
            orch.resume()
            assert tid not in orch.paused_why
            assert tid_mob not in orch.paused_why
            assert store.get_target(tid)["status"] == "verifying"
            assert store.get_target(tid_mob)["status"] == "scouting"

            # Verify target_resumed events contain ONLY target_id (zero leak).
            resumed_events = _read_events(cfg, "target_resumed")
            resumed_tids = {e["target_id"] for e in resumed_events}
            assert {tid, tid_mob}.issubset(resumed_tids)
            for ev in resumed_events:
                assert set(ev.keys()) == {"ts", "kind", "target_id"}

            # _check_web_proxies restores a live scope proxy for the resumed web target!
            await orch._check_web_proxies()
            proxy = orch._web_proxies.get(tid)
            assert proxy is not None and proxy.is_alive()

            # dispatch_web_target dispatches the pending tiebreak candidate to final_gate!
            dispatch_web_target(orch, tid)
            fg = store.live_run(tid, "final_gate")
            assert fg is not None and int(fg["current_cand_id"]) == cid
        finally:
            for p in list(orch._web_proxies.values()):
                await p.stop()
            orch._web_proxies.clear()

    try:
        asyncio.run(_run())
    finally:
        store.close()


def test_artifact_staging_blocks_out_of_scope_symlink_escape_and_flags_missing(tmp_path: Path) -> None:
    """AC4: _stage_final_gate_artifacts rejects /etc/passwd, symlink escapes, and missing files; records sanitized warnings in evidence-<cid>.json."""
    cfg = _make_cfg(tmp_path, web_variant="var-04-solo")
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _shared = _seed_target(store, cfg, "art-trap")
        orch = _FakeOrch(store, cfg)
        deep = orch.new_run(tid, "web_deep")
        fg = orch.new_run(tid, "final_gate")

        ndir = notes_path(cfg, tid, "web_deep")
        ndir.mkdir(parents=True, exist_ok=True)
        valid_file = ndir / "valid-proof.png"
        valid_file.write_bytes(b"\x89PNG\r\n\x1a\nok")
        escape_link = ndir / "escape-link.png"
        escape_link.symlink_to(Path("/etc/passwd"))
        deleted_file = ndir / "deleted-proof.png"
        traversal_path = str(ndir / ".." / ".." / ".." / ".." / "etc" / "passwd")

        cid = store.add_candidate(
            target_id=tid, reporter=deep, title="Artifact trap", locations=["GET /x"], shipped_version="live", attacker_story="test"
        )
        store.add_verdict(
            cand_id=cid,
            run=deep,
            verdict="proved",
            reason="Proof with tampered artifacts",
            proof_artifacts_json=json.dumps(
                {
                    "proof_flows": [],
                    "control_flows": [],
                    "artifacts": [
                        "/etc/passwd",
                        str(escape_link),
                        traversal_path,
                        str(deleted_file),
                        str(valid_file),
                    ],
                }
            ),
            severity="medium",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            cwe="CWE-200",
        )
        store.set_candidate_status(cid, "tiebreak")

        fg_notes = notes_path(cfg, tid, "final_gate")
        prepare_final_gate_candidate(store, cfg, tid, store.get_candidate(cid), fg)

        staged_dir = fg_notes / f"artifacts-{cid}"
        staged_names = sorted(p.name for p in staged_dir.iterdir() if p.is_file())
        assert staged_names == ["valid-proof.png"]
        assert not (staged_dir / "passwd").exists()
        assert not (staged_dir / "escape-link.png").exists()

        pack_text = (fg_notes / f"evidence-{cid}.json").read_text(encoding="utf-8")
        pack = json.loads(pack_text)
        warnings = pack.get("missing_artifacts") or []
        assert len(warnings) == 4
        assert all(w["warning"] == "missing_artifact" for w in warnings)
        reasons = [w["reason"] for w in warnings]
        assert reasons.count("out_of_scope") == 3
        assert reasons.count("missing") == 1

        # Zero-leak check: neither evidence pack nor missing_artifact events contain full host paths.
        assert "/etc/passwd" not in pack_text
        assert str(cfg.work_dir) not in pack_text
        ma_events = _read_events(cfg, "missing_artifact")
        assert len(ma_events) == 4
        for ev in ma_events:
            raw = json.dumps(ev)
            assert "/etc/passwd" not in raw
            assert str(cfg.work_dir) not in raw
            assert set(ev.keys()) == {"ts", "kind", "target_id", "cand_id", "artifact", "reason"}
    finally:
        store.close()


def test_unverified_queued_candidate_never_bypasses_verifier_or_proof_validation(tmp_path: Path) -> None:
    """AC5: Unverified queued candidates never auto-promote to tiebreak/final_gate/reported and prose-only proofs are rejected."""
    cfg = _make_cfg(tmp_path, web_variant="var-04-solo", web_proxy_enabled=False)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _shared = _seed_target(store, cfg, "fp-queued")
        orch = _FakeOrch(store, cfg)
        start_solo_target(orch, tid)
        deep = store.live_run(tid, "web_deep")
        assert deep is not None

        cid = store.add_candidate(
            target_id=tid,
            reporter=deep,
            title="Prose-only claim",
            locations=["GET /maybe"],
            shipped_version="live",
            attacker_story="I think this might be vulnerable with no flows.",
        )
        store.update_run_status(str(deep["run_id"]), "done", ended=True)

        # Drain dispatch spawns verifier (NEVER final_gate) and never promotes directly to tiebreak/reported.
        dispatch_solo_target(orch, tid)
        assert store.live_run(tid, "final_gate") is None
        assert store.live_run(tid, "verifier") is not None
        assert store.get_candidate(cid)["status"] == "queued"

        # Pause and resume: candidate still never bypasses verifier into tiebreak/reported.
        store.set_target_status(tid, "paused")
        real_orch = Orchestrator(store, None, config=cfg, target_ids=[tid])
        real_orch.resume()
        assert store.get_candidate(cid)["status"] == "queued"
        assert store.live_run(tid, "final_gate") is None

        # close_idle_final_gate_if_drained refuses to drain while queued candidate exists.
        assert (
            close_idle_final_gate_if_drained(
                orch, tid, producers_done=True, tiebreaks=[], queued=[store.get_candidate(cid)]
            )
            is False
        )

        # Verifier prose-only proof is rejected by WebSurfaceDriver.validate_proof.
        driver = WebSurfaceDriver()
        ver = store.live_run(tid, "verifier")
        with pytest.raises(ValueError, match="prose-only proofs refused"):
            driver.validate_proof(
                cfg,
                store,
                ver,
                store.get_candidate(cid),
                {
                    "reason": "Looks bad in prose",
                    "severity": "high",
                    "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "cwe": "CWE-639",
                },
            )
    finally:
        store.close()
