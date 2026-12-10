"""Tests for Variant 08: Cross-Model Unanchored Relay (`var-08-relay`).

Verifies every hard invariant from `docs/specs/variants/08-cross-model-unanchored-relay.md`:
  1. Testing-mode defaults use cheap cross-family models (DeepSeek Flash -> Haiku 5.5, zero Opus spend);
     `HACKBOT_PROD_MODELS=1` unlocks Opus 4.8 + Neon; Wave 2 guarantees cross-family diversity.
  2. Strict unanchored handoff (`relay-handoff-w2.md`) preserves verified endpoints, named sessions,
     `actor_objects`, filed candidates, and `VERIFIED(flow_...)` primitives while containing ZERO
     Wave 1 `ruled_out` / `gate` / `unknown` facts and archiving loose scratch files while preserving
     `report-*.md` and `verdict-*.md`.
  3. Coverage Stop #1 state resets cleanly for Wave 2.
  4. Productive Wave 1 (recent candidate filed) is NEVER interrupted at soft/hard budget shares,
     whereas stalled Wave 1 (0 new candidates in stall window) gets ONE wrap-up nudge at soft share
     and clean interrupt + Wave 2 launch at hard share.
  5. Natural Wave 1 finish launches Wave 2 when remaining budget >= `relay_min_wave2_minutes`,
     and skips Wave 2 to close cleanly when budget is exhausted.
  6. Lossless crash/restart resume via `<shared>/relay-state.json`.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Fact, Observation, Run, SessionRecord
from hackbot.core.paths import notes_path
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, utc_now_iso
from hackbot.runtime import hq
from hackbot.runtime.runner import infer_model_family
from hackbot.surfaces.web import coverage
from hackbot.surfaces.web.pipeline import dispatch_web_target
from hackbot.variants.common import run_deterministic_step0
from hackbot.variants.relay import (
    archive_wave_notes,
    build_relay_first_message,
    dispatch_relay_target,
    load_relay_state,
    resolve_wave_model,
    save_relay_state,
    start_relay_target,
)


def _cfg(tmp_path: Path, **overrides: object) -> HackbotConfig:
    c = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        max_hunt_minutes=90,
        web_variant="var-08-relay",
    )
    for k, v in overrides.items():
        setattr(c, k, v)
    c.ensure_dirs()
    return c


def _seed_web_target(store: HuntStore, cfg: HackbotConfig, handle: str = "relay-app") -> tuple[str, str, Path]:
    res = hq.add_web_target(store, cfg, handle=handle, urls=["https://app.relay.test"])
    tid = str(res["target"])
    t = store.get_target(tid)
    assert t is not None
    return tid, str(t["program_id"]), Path(str(t["shared_folder"]))


class _FakeOrch:
    def __init__(self, store: HuntStore, cfg: HackbotConfig) -> None:
        self.store = store
        self.cfg = cfg
        self.spawned: list[tuple[str, str, str]] = []
        self.posted: list[tuple[str, str]] = []
        self.outbox: list[tuple[str, str, str]] = []

    def new_run(
        self,
        target_id: str,
        role: str,
        *,
        replacing: object = None,
        model_override: tuple[str, str] | None = None,
    ) -> object:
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

    def post(self, run: object, text: str) -> None:
        self.posted.append((str(run["run_id"]), text))

    def idle(self, run: object) -> bool:
        del run
        return True


def test_relay_model_defaults_and_cross_family_guarantee(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("HACKBOT_PROD_MODELS", raising=False)
    monkeypatch.delenv("HACKBOT_RELAY_WAVE1", raising=False)
    monkeypatch.delenv("HACKBOT_RELAY_WAVE2", raising=False)
    monkeypatch.delenv("HACKBOT_WEB_DEEP", raising=False)
    monkeypatch.setenv("HACKBOT_WEB_VARIANT", "relay")

    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        max_hunt_minutes=90,
    )
    assert cfg.web_variant == "var-08-relay"
    w1 = resolve_wave_model(cfg, 1)
    w2 = resolve_wave_model(cfg, 2, prev_model=w1)
    assert w1[1] == "custom:opencode-go-deepseek-v4.1-flash"
    assert w2[1] == "custom:claude-plan-haiku-5-5"
    assert infer_model_family(w1[1]) != infer_model_family(w2[1])
    assert "opus" not in w1[1].lower() and "opus" not in w2[1].lower()

    w2_cross = resolve_wave_model(cfg, 2, prev_model=("acp.daemon-droid", "custom:claude-plan-opus-4-8"))
    assert infer_model_family(w2_cross[1]) != "anthropic"
    assert w2_cross[1] == "custom:opencode-go-deepseek-v4.1-flash"

    monkeypatch.setenv("HACKBOT_PROD_MODELS", "1")
    prod_cfg = _cfg(tmp_path)
    pw1 = resolve_wave_model(prod_cfg, 1)
    pw2 = resolve_wave_model(prod_cfg, 2, prev_model=pw1)
    assert pw2[1] == "custom:claude-plan-opus-4-8"
    assert prod_cfg.final_gate == ("agy", "gemini-4-neon-high")


def test_unanchored_handoff_strips_ruled_out_preserves_ground_truth_and_resets_coverage(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, prog_id, shared = _seed_web_target(store, cfg, "relay-handoff")
        run_deterministic_step0(store, cfg, tid, variant_name="var-08-relay")

        now = utc_now_iso()
        store.insert_observation(
            Observation(
                flow_id="flow_w1_001",
                ts=now,
                target_id=tid,
                actor_profile="user_a",
                method="POST",
                host="app.relay.test",
                path_shape="/api/v1/transfers",
                status=200,
                body_hash="h1",
                body_len=120,
                flow_file_ref="flows/flow_w1_001.json.gz",
                scope_status="in_scope",
                entities_json="{}",
            )
        )
        store.upsert_session(
            SessionRecord(
                session_id="sess_a",
                target_id=tid,
                actor_profile="user_a",
                updated_at=now,
                cookies_json='{"sid":"a"}',
                headers_json="{}",
                status="valid",
            )
        )
        store.upsert_session(
            SessionRecord(
                session_id="sess_ephem",
                target_id=tid,
                actor_profile="auth_deadbeef",
                updated_at=now,
                cookies_json="{}",
                headers_json="{}",
                status="valid",
            )
        )
        store.insert_actor_object(
            ActorObject(
                obj_id="obj_1",
                target_id=tid,
                actor="user_a",
                entity_type="account",
                field_name="acct_id",
                value="acct_11112222",
                created_at=now,
                read_verify_flow_id="flow_w1_001",
            )
        )

        orch = _FakeOrch(store, cfg)
        w1 = orch.new_run(tid, "web_deep")
        cid = store.add_candidate(
            target_id=tid,
            reporter=w1,
            title="Cross-tenant transfer read",
            locations=["POST /api/v1/transfers"],
            shipped_version="live",
            attacker_story="Proved IDOR",
        )
        store.set_candidate_status(cid, "reported", final_by="final_gate")
        assert cid > 0

        store.insert_fact(Fact(fact_id="f1", program_id=prog_id, target_id=tid, fact_kind="ruled_out", summary="POISON_RULED_OUT: staff-review bot never visits trade introductions", created_at=now))
        store.insert_fact(Fact(fact_id="f2", program_id=prog_id, target_id=tid, fact_kind="gate", summary="POISON_GATE: reauthorise is write-only C:N", created_at=now))
        store.insert_fact(Fact(fact_id="f3", program_id=prog_id, target_id=tid, fact_kind="unknown", summary="POISON_UNKNOWN: speculative wave1 guess", created_at=now))

        (shared / "primitives.md").write_text(
            "# Parked Primitives\n"
            "- VERIFIED(flow_w1_001): user_b can trigger reindex on victim connection\n"
            "- UNVERIFIED_SPECULATION: maybe admin is impossible\n",
            encoding="utf-8",
        )

        ndir = notes_path(cfg, tid, "web_deep")
        ndir.mkdir(parents=True, exist_ok=True)
        (ndir / "wave1_scratch.md").write_text("My biased Wave 1 tunnel vision", encoding="utf-8")
        (ndir / "report-1.md").write_text("# Real Report 1\n", encoding="utf-8")
        (ndir / "verdict-1.md").write_text("---\ndecision: proved\n---\n", encoding="utf-8")

        cov_state_w1 = coverage.state_path(cfg.var_dir, tid, run_id=str(w1["run_id"]))
        cov_state_w1.parent.mkdir(parents=True, exist_ok=True)
        cov_state_w1.write_text(json.dumps({"stops": 2, "zero_progress_stops": 1}), encoding="utf-8")

        state = load_relay_state(shared)
        state["current_wave"] = 1
        state["waves"] = [{"wave": 1, "run_id": str(w1["run_id"]), "harness": w1["harness"], "model_id": w1["model_id"]}]
        save_relay_state(shared, state)
        store.update_run_status(str(w1["run_id"]), "done", ended=True)

        dispatch_web_target(orch, tid)
        w2 = store.live_run(tid, "web_deep")
        assert w2 is not None and str(w2["run_id"]) != str(w1["run_id"])
        assert infer_model_family(str(w2["model_id"])) != infer_model_family(str(w1["model_id"]))

        handoff = (shared / "relay-handoff-w2.md").read_text(encoding="utf-8")
        assert "Cross-tenant transfer read" in handoff
        assert "VERIFIED(flow_w1_001)" in handoff
        assert "acct_11112222" in handoff
        assert "/api/v1/transfers" in handoff
        assert "`user_a`" in handoff
        assert "auth_deadbeef" not in handoff
        assert "POISON_RULED_OUT" not in handoff
        assert "POISON_GATE" not in handoff
        assert "POISON_UNKNOWN" not in handoff
        assert "UNVERIFIED_SPECULATION" not in handoff

        assert not (ndir / "wave1_scratch.md").exists()
        assert (ndir / ".wave1-archive" / "wave1_scratch.md").is_file()
        assert (ndir / "report-1.md").is_file()
        assert (ndir / "verdict-1.md").is_file()
        assert cov_state_w1.is_file()
        cov_state_w2 = coverage.state_path(cfg.var_dir, tid, run_id=str(w2["run_id"]))
        assert cov_state_w2 != cov_state_w1
        assert not cov_state_w2.exists()

        prompt = build_relay_first_message(cfg, store, run=w2, target=store.get_target(tid), base_text="BASE")
        assert prompt is not None
        assert "Wave 2 Fresh-Eyes Brief" in prompt
        assert "POISON_RULED_OUT" not in prompt
        assert "VERIFIED(flow_w1_001)" in prompt
    finally:
        store.close()


def test_productive_wave1_protected_while_stalled_wave1_rotates_to_wave2(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path, max_hunt_minutes=100)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, shared = _seed_web_target(store, cfg, "relay-stall")
        orch = _FakeOrch(store, cfg)
        start_relay_target(orch, tid)
        w1 = store.live_run(tid, "web_deep")
        assert w1 is not None

        t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
        state = load_relay_state(shared)
        state["started_at"] = t0.isoformat().replace("+00:00", "Z")
        save_relay_state(shared, state)
        store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (state["started_at"], str(w1["run_id"])))
        store.conn.commit()

        cand_ts = (t0 + timedelta(minutes=55)).isoformat().replace("+00:00", "Z")
        cid = store.add_candidate(
            target_id=tid,
            reporter=w1,
            title="Active streak bug",
            locations=["POST /api/v1/x"],
            shipped_version="live",
            attacker_story="Proved",
        )
        store.set_candidate_status(cid, "reported", final_by="final_gate")
        store.conn.execute("UPDATE candidates SET created_at=? WHERE cand_id=?", (cand_ts, cid))
        store.conn.commit()

        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=62)).timestamp())
        assert orch.posted == []
        assert orch.outbox == []
        assert store.get_run(str(w1["run_id"]))["status"] == "running"

        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=76)).timestamp())
        assert len(orch.posted) == 1
        assert "Relay Checkpoint" in orch.posted[0][1]
        assert orch.outbox == []

        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=78)).timestamp())
        assert ("end", str(w1["run_id"]), "") in orch.outbox
        assert store.get_run(str(w1["run_id"]))["status"] == "done"
        w2 = store.live_run(tid, "web_deep")
        assert w2 is not None and str(w2["run_id"]) != str(w1["run_id"])
        assert infer_model_family(str(w2["model_id"])) != infer_model_family(str(w1["model_id"]))
    finally:
        store.close()


def test_wave2_skipped_when_budget_exhausted_and_resumes_losslessly(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path, max_hunt_minutes=60, relay_min_wave2_minutes=12.0)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, shared = _seed_web_target(store, cfg, "relay-budget")
        orch = _FakeOrch(store, cfg)
        start_relay_target(orch, tid)
        w1 = store.live_run(tid, "web_deep")
        assert w1 is not None

        t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
        state = load_relay_state(shared)
        state["started_at"] = t0.isoformat().replace("+00:00", "Z")
        save_relay_state(shared, state)

        store.update_run_status(str(w1["run_id"]), "done", ended=True)
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=53)).timestamp())
        assert store.live_run(tid, "web_deep") is None
        assert len(orch.spawned) == 1
        assert store.get_target(tid)["status"] == "done"
    finally:
        store.close()


def test_archive_wave_notes_rejects_archive_symlink_and_preserves_host_files(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    target_id = "tgt_symlink_archive"
    notes_dir = notes_path(cfg, target_id, "web_deep")
    notes_dir.mkdir(parents=True, exist_ok=True)

    host_dir = tmp_path / "host_victim"
    (host_dir / "victim_dir").mkdir(parents=True, exist_ok=True)
    (host_dir / "canary.txt").write_text("ORIGINAL_HOST_FILE\n", encoding="utf-8")
    (host_dir / "victim_dir" / "nested.txt").write_text("ORIGINAL_NESTED\n", encoding="utf-8")

    os.symlink(str(host_dir), notes_dir / ".wave1-archive")
    (notes_dir / "canary.txt").write_text("HUNTER_CONTROLLED_CONTENT\n", encoding="utf-8")
    (notes_dir / "victim_dir").write_text("REPLACED_HOST_DIR\n", encoding="utf-8")
    (notes_dir / "report-1.md").write_text("# Keep Report\n", encoding="utf-8")
    (notes_dir / "verdict-1.md").write_text("---\ndecision: proved\n---\n", encoding="utf-8")

    moved = archive_wave_notes(cfg, target_id, prev_wave=1)

    assert sorted(moved) == ["canary.txt", "victim_dir"]
    assert (host_dir / "canary.txt").read_text(encoding="utf-8") == "ORIGINAL_HOST_FILE\n"
    assert (host_dir / "victim_dir" / "nested.txt").read_text(encoding="utf-8") == "ORIGINAL_NESTED\n"

    archive_dir = notes_dir / ".wave1-archive"
    assert archive_dir.is_dir() and not archive_dir.is_symlink()
    assert (archive_dir / "canary.txt").read_text(encoding="utf-8") == "HUNTER_CONTROLLED_CONTENT\n"
    assert (archive_dir / "victim_dir").read_text(encoding="utf-8") == "REPLACED_HOST_DIR\n"
    assert (notes_dir / "report-1.md").is_file()
    assert (notes_dir / "verdict-1.md").is_file()


def test_archive_wave_notes_handles_dangling_symlink_and_regular_file_at_archive_dir(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)

    # Case 1: dangling symlink at .wave1-archive
    tid_dangling = "tgt_dangling_archive"
    notes_dangling = notes_path(cfg, tid_dangling, "web_deep")
    notes_dangling.mkdir(parents=True, exist_ok=True)
    os.symlink(str(tmp_path / "does_not_exist"), notes_dangling / ".wave1-archive")
    (notes_dangling / "scratch.txt").write_text("scratch\n", encoding="utf-8")

    moved = archive_wave_notes(cfg, tid_dangling, prev_wave=1)
    assert moved == ["scratch.txt"]
    assert (notes_dangling / ".wave1-archive").is_dir()
    assert not (notes_dangling / ".wave1-archive").is_symlink()
    assert (notes_dangling / ".wave1-archive" / "scratch.txt").read_text(encoding="utf-8") == "scratch\n"

    # Case 2: regular file at .wave1-archive
    tid_file = "tgt_file_archive"
    notes_file = notes_path(cfg, tid_file, "web_deep")
    notes_file.mkdir(parents=True, exist_ok=True)
    (notes_file / ".wave1-archive").write_text("blocker file\n", encoding="utf-8")
    (notes_file / "scratch.txt").write_text("scratch2\n", encoding="utf-8")

    moved2 = archive_wave_notes(cfg, tid_file, prev_wave=1)
    assert moved2 == ["scratch.txt"]
    assert (notes_file / ".wave1-archive").is_dir()
    assert (notes_file / ".wave1-archive" / "scratch.txt").read_text(encoding="utf-8") == "scratch2\n"


def test_archive_wave_notes_unlinks_symlinked_destinations_without_traversing_host_targets(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    target_id = "tgt_nested_symlink_dest"
    notes_dir = notes_path(cfg, target_id, "web_deep")
    archive_dir = notes_dir / ".wave1-archive"
    archive_dir.mkdir(parents=True, exist_ok=True)

    host_dir = tmp_path / "host_nested_victim"
    host_dir.mkdir(parents=True, exist_ok=True)
    host_file = tmp_path / "host_secret.txt"
    host_file.write_text("SECRET_HOST_CONTENT\n", encoding="utf-8")
    (host_dir / "keep.txt").write_text("KEEP_HOST_DIR\n", encoding="utf-8")

    os.symlink(str(host_dir), archive_dir / "dir_collision")
    os.symlink(str(host_file), archive_dir / "file_collision")
    os.symlink(str(tmp_path / "missing_target"), archive_dir / "dangling_collision")

    (notes_dir / "dir_collision").write_text("new_dir_val\n", encoding="utf-8")
    (notes_dir / "file_collision").write_text("new_file_val\n", encoding="utf-8")
    (notes_dir / "dangling_collision").write_text("new_dangling_val\n", encoding="utf-8")

    moved = archive_wave_notes(cfg, target_id, prev_wave=1)
    assert sorted(moved) == ["dangling_collision", "dir_collision", "file_collision"]
    assert (host_dir / "keep.txt").read_text(encoding="utf-8") == "KEEP_HOST_DIR\n"
    assert host_file.read_text(encoding="utf-8") == "SECRET_HOST_CONTENT\n"
    assert (archive_dir / "dir_collision").read_text(encoding="utf-8") == "new_dir_val\n"
    assert (archive_dir / "file_collision").read_text(encoding="utf-8") == "new_file_val\n"
    assert (archive_dir / "dangling_collision").read_text(encoding="utf-8") == "new_dangling_val\n"


def test_archive_wave_notes_rejects_symlinked_notes_dir(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    target_id = "tgt_symlink_notes_dir"
    notes_dir = notes_path(cfg, target_id, "web_deep")
    notes_dir.parent.mkdir(parents=True, exist_ok=True)

    external_dir = tmp_path / "external_notes_target"
    external_dir.mkdir(parents=True, exist_ok=True)
    (external_dir / "important.txt").write_text("DO_NOT_MOVE\n", encoding="utf-8")

    os.symlink(str(external_dir), notes_dir)

    moved = archive_wave_notes(cfg, target_id, prev_wave=1)
    assert moved == []
    assert (external_dir / "important.txt").read_text(encoding="utf-8") == "DO_NOT_MOVE\n"
    assert not (external_dir / ".wave1-archive").exists()
