"""Tests for Variant 08: Cross-Model Unanchored Relay (`var-08-relay`).

Verifies every hard invariant & SQLite wave state machine contract:
  1. Schema v9 (`runs.wave`, `facts.wave`, `facts.run_id`, `relay_state` table) & zero `relay-state.json`.
  2. Run-scoped fact isolation: Wave 2 receives ZERO Wave 1 `ruled_out`/`gate`/`unknown` facts across
     `hb fact list`, `hb fact brief`, `compile_target_brief`, and `compact_brief` (both gateway & CLI
     `--run`), while Wave 1 `policy` and `waf` facts remain visible and Wave 2's own facts remain visible.
  3. Testing-mode defaults use cheap cross-family models (DeepSeek Flash -> Haiku 5.5, zero Opus spend);
     `HACKBOT_PROD_MODELS=1` unlocks Opus 4.8 + Neon; Wave 2 guarantees cross-family diversity.
  4. Strict unanchored handoff (`relay-handoff-w2.md`) moves Wave 1 scratch files out of `notes/web_deep/`
     into `<shared>/wave-archives/wave-1/` (no `.wave1-archive/` inside `notes/web_deep/`), preserves
     `report-*.md`, `verdict-*.md`, and `.tmp/`, rewrites `<shared>/primitives.md` on disk to keep only
     `VERIFIED(flow_...)` lines (archiving raw `primitives.md`), and resets coverage Stop #1 state.
  5. SQL filters static extensions BEFORE `LIMIT 80` and samples `actor_objects` with per-actor window
     quotas so secondary actors always appear.
  6. Hard rotation enters `draining`, interrupts Wave 1, delays archival & Wave 2 launch while Wave 1
     is busy, and completes archival + Wave 2 launch once Wave 1 stops.
  7. Late active candidate clears `wrapup_sent_for_run` and prevents zero-grace kills; dropped/closed
     candidates do NOT reset the stall timer.
  8. `max_waves = 3` gives Wave 2 its own wave-local clock without immediate termination.
  9. Repeated watchdog fixation steers trigger early wrap-up via mid-turn `steer` outbox action rather
     than queued `post`, and `Orchestrator.flush()` delivers `("steer", rid, text)` via `ipc.command`.
 10. Errored Wave 1 or Wave 2 pauses the target explicitly and never advances silently, closes as done,
     or deadlocks.
 11. `Orchestrator.replace` restarts a stuck Wave 2 run on its original cross-family model and wave.
"""

from __future__ import annotations

import asyncio
import json
import os
from argparse import Namespace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from hackbot.cli import HbClient, _compact_brief, build_parser
from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Fact, Observation, Run, SessionRecord
from hackbot.core.paths import notes_path
from hackbot.core.store import SCHEMA_VERSION, HuntStore
from hackbot.core.util import new_ulid, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import hq
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.core.config import infer_model_family
from hackbot.runtime.runner import precompact_hook_command
from hackbot.surfaces.web import coverage
from hackbot.surfaces.web.pipeline import dispatch_web_target
from hackbot.variants.common import run_deterministic_step0
from hackbot.variants.relay import (
    archive_wave_notes,
    build_relay_first_message,
    compile_unanchored_handoff,
    dispatch_relay_target,
    resolve_wave_model,
    start_relay_target,
    wave_archive_dir,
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
    hq.verify_web_policy(store, cfg, tid, status="allowed")
    t = store.get_target(tid)
    assert t is not None
    return tid, str(t["program_id"]), Path(str(t["shared_folder"]))


class _FakeOrch:
    def __init__(self, store: HuntStore, cfg: HackbotConfig) -> None:
        self.store = store
        self.cfg = cfg
        self.spawned: list[tuple[str, str, str, int]] = []
        self.posted: list[tuple[str, str]] = []
        self.steered: list[tuple[str, str]] = []
        self.paused: list[tuple[str, str]] = []
        self.outbox: list[tuple[str, str, str]] = []
        self.sessions: dict[str, dict[str, Any]] = {}
        self._web_watchdog_state: dict[str, dict[str, Any]] = {}

    def new_run(
        self,
        target_id: str,
        role: str,
        *,
        replacing: object = None,
        model_override: tuple[str, str] | None = None,
        wave: int = 1,
    ) -> object:
        del replacing
        harness, model = model_override if model_override is not None else getattr(self.cfg, role)
        rid = new_ulid("run_")
        now = utc_now_iso()
        t = self.store.get_target(target_id)
        hunt_epoch = int(t["hunt_epoch"]) if (t is not None and t["hunt_epoch"] is not None) else 1
        chat_id = f"chat_{rid}"
        self.store.insert_run(
            Run(
                run_id=rid,
                target_id=target_id,
                role=role,
                harness=harness,
                model_id=model,
                model_family=infer_model_family(model),
                script_mode=self.cfg.script_mode_for(role),
                chat_id=chat_id,
                last_progress_at=now,
                started_at=now,
                cap_token_hash=f"hash_{rid}",
                hunt_epoch=hunt_epoch,
                wave=wave,
            )
        )
        self.sessions[chat_id] = {"status": "running"}
        run = self.store.get_run(rid)
        self.spawned.append((target_id, role, model, int(wave)))
        return run

    def post(self, run: object, text: str) -> None:
        self.posted.append((str(run["run_id"]), text))
        self.outbox.append(("send", str(run["run_id"]), text))

    def steer(self, run: object, text: str) -> None:
        self.steered.append((str(run["run_id"]), text))
        self.outbox.append(("steer", str(run["run_id"]), text))

    def _pause(self, target_id: str, why: str) -> None:
        self.paused.append((target_id, why))
        self.store.set_target_status(target_id, "paused")
        self.store.append_event("target_paused", {"target_id": target_id, "why": why})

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
    assert prod_cfg.relay_fallback_models[1][1] == "custom:claude-plan-opus-4-8"

    custom_pool_cfg = _cfg(
        tmp_path,
        relay_wave2_model=("acp.daemon-droid", "custom:claude-plan-opus-4-8"),
        relay_fallback_models=(
            ("acp.daemon-droid", "custom:claude-plan-haiku-5-5"),
            ("acp.daemon-droid", "custom:opencode-go-glm-5.3"),
        ),
    )
    assert resolve_wave_model(
        custom_pool_cfg,
        2,
        prev_model=("acp.daemon-droid", "custom:claude-plan-sonnet-4"),
    ) == ("acp.daemon-droid", "custom:opencode-go-glm-5.3")

    monkeypatch.setenv("HACKBOT_RELAY_WAVE2", "acp.daemon-droid|custom:claude-plan-opus-4-8")
    override_cfg = _cfg(tmp_path)
    assert resolve_wave_model(
        override_cfg,
        2,
        prev_model=("acp.daemon-droid", "custom:claude-plan-haiku-5-5"),
    ) == ("acp.daemon-droid", "custom:claude-plan-opus-4-8")


def test_wave_fact_isolation_across_cli_gateway_and_briefs(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        assert SCHEMA_VERSION == 9
        uv = store.conn.execute("PRAGMA user_version").fetchone()[0]
        assert int(uv) == 9

        tid, prog_id, _shared = _seed_web_target(store, cfg, "relay-fact-iso")
        now = utc_now_iso()
        store.insert_observation(
            Observation(
                flow_id="flow_iso_1",
                ts=now,
                target_id=tid,
                actor_profile="user_a",
                method="GET",
                host="app.relay.test",
                path_shape="/api/admin",
                status=403,
                body_hash="h403",
                body_len=20,
                flow_file_ref="flows/flow_iso_1.json.gz",
                scope_status="in_scope",
                entities_json="{}",
            )
        )

        orch = _FakeOrch(store, cfg)
        w1 = orch.new_run(tid, "web_deep", wave=1)
        w2 = orch.new_run(tid, "web_deep", wave=2)
        gw = GatewayHandler(store, config=cfg)

        # Wave 1 adds ruled_out, gate, unknown, policy, and waf facts via gateway _op_fact
        w1_dict = dict(w1)
        r_ro = gw._op_fact(w1_dict, {"action": "add", "fact_kind": "ruled_out", "summary": "W1_RULED_OUT_DEAD_END", "proof_flow_id": "flow_iso_1"})
        assert r_ro["ok"] is True
        r_gate = gw._op_fact(w1_dict, {"action": "add", "fact_kind": "gate", "summary": "W1_GATE_LOCKED", "proof_flow_id": "flow_iso_1"})
        assert r_gate["ok"] is True
        r_unk = gw._op_fact(w1_dict, {"action": "add", "fact_kind": "unknown", "summary": "W1_UNKNOWN_SPECULATION"})
        assert r_unk["ok"] is True
        r_pol = gw._op_fact(w1_dict, {"action": "add", "fact_kind": "policy", "summary": "W1_POLICY_KEEP_ME"})
        assert r_pol["ok"] is True
        r_waf = gw._op_fact(w1_dict, {"action": "add", "fact_kind": "waf", "summary": "W1_WAF_KEEP_ME"})
        assert r_waf["ok"] is True

        # Verify SQLite tagged facts with Wave 1 run_id and wave=1
        f_row = store.conn.execute("SELECT run_id, wave FROM facts WHERE fact_id=?", (r_ro["fact_id"],)).fetchone()
        assert f_row["run_id"] == str(w1["run_id"])
        assert int(f_row["wave"]) == 1

        # Wave 2 adds its own ruled_out fact (must remain visible to Wave 2)
        w2_dict = dict(w2)
        r_w2_ro = gw._op_fact(w2_dict, {"action": "add", "fact_kind": "ruled_out", "summary": "W2_OWN_RULED_OUT", "proof_flow_id": "flow_iso_1"})
        assert r_w2_ro["ok"] is True
        f2_row = store.conn.execute("SELECT run_id, wave FROM facts WHERE fact_id=?", (r_w2_ro["fact_id"],)).fetchone()
        assert f2_row["run_id"] == str(w2["run_id"])
        assert int(f2_row["wave"]) == 2

        # 1. hb fact list (wildcard & FTS search) for Wave 2
        res_list = gw._op_fact(w2_dict, {"action": "list", "query": "*"})
        summaries = [f["summary"] for f in res_list["facts"]]
        assert "W1_RULED_OUT_DEAD_END" not in summaries
        assert "W1_GATE_LOCKED" not in summaries
        assert "W1_UNKNOWN_SPECULATION" not in summaries
        assert "W1_POLICY_KEEP_ME" in summaries
        assert "W1_WAF_KEEP_ME" in summaries
        assert "W2_OWN_RULED_OUT" in summaries

        res_fts = gw._op_fact(w2_dict, {"action": "list", "query": "W1_RULED_OUT_DEAD_END"})
        assert res_fts["facts"] == []
        res_fts_pol = gw._op_fact(w2_dict, {"action": "list", "query": "W1_POLICY_KEEP_ME"})
        assert len(res_fts_pol["facts"]) == 1

        # 2. hb fact brief for Wave 2
        res_brief = gw._op_fact(w2_dict, {"action": "brief"})
        brief_txt = "\n".join(res_brief["brief_lines"])
        assert "W1_RULED_OUT_DEAD_END" not in brief_txt
        assert "W1_GATE_LOCKED" not in brief_txt
        assert "W1_UNKNOWN_SPECULATION" not in brief_txt
        assert "W1_POLICY_KEEP_ME" in brief_txt
        assert "W1_WAF_KEEP_ME" in brief_txt
        assert "W2_OWN_RULED_OUT" in brief_txt

        # 3. store.compile_target_brief(tid, run_id=w2)
        direct_brief = "\n".join(store.compile_target_brief(tid, run_id=str(w2["run_id"])))
        assert "W1_RULED_OUT_DEAD_END" not in direct_brief
        assert "W1_GATE_LOCKED" not in direct_brief
        assert "W1_POLICY_KEEP_ME" in direct_brief
        assert "W1_WAF_KEEP_ME" in direct_brief

        # 4. compact_brief via gateway _op_compact_brief and CLI `hb compact-brief --target ... --run ...`
        res_cb = gw._op_compact_brief(w2_dict, {})
        cb_txt = res_cb["brief"]
        assert "W1_RULED_OUT_DEAD_END" not in cb_txt
        assert "W1_GATE_LOCKED" not in cb_txt
        assert "W1_UNKNOWN_SPECULATION" not in cb_txt
        assert "W1_POLICY_KEEP_ME" in cb_txt
        assert "W1_WAF_KEEP_ME" in cb_txt
        assert "W2_OWN_RULED_OUT" in cb_txt

        hook_cmd = precompact_hook_command(cfg, tid, run_id=str(w2["run_id"]))
        assert "--run" in hook_cmd and str(w2["run_id"]) in hook_cmd

        parser = build_parser()
        parsed = parser.parse_args(["compact-brief", "--target", tid, "--run", str(w2["run_id"])])
        cli_cb = _compact_brief(parsed, cfg, HbClient(config=cfg, cap_token=""))
        assert "W1_RULED_OUT_DEAD_END" not in cli_cb
        assert "W1_GATE_LOCKED" not in cli_cb
        assert "W1_POLICY_KEEP_ME" in cli_cb
        assert "W1_WAF_KEEP_ME" in cli_cb
    finally:
        store.close()


def test_unanchored_handoff_archives_externally_rewrites_primitives_and_resets_coverage(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, prog_id, shared = _seed_web_target(store, cfg, "relay-handoff")
        run_deterministic_step0(store, cfg, tid, variant_name="var-08-relay")
        assert not (shared / "relay-state.json").exists()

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
        w1 = orch.new_run(tid, "web_deep", wave=1)
        cid = store.add_candidate(
            target_id=tid,
            reporter=w1,
            title="Cross-tenant transfer read",
            locations=["POST /api/v1/transfers"],
            shipped_version="live",
            attacker_story="Proved IDOR",
        )
        store.set_candidate_status(cid, "reported", final_by="final_gate")

        store.insert_fact(Fact(fact_id="f1", program_id=prog_id, target_id=tid, fact_kind="ruled_out", summary="POISON_RULED_OUT: dead end", created_at=now, run_id=str(w1["run_id"]), wave=1))
        store.insert_fact(Fact(fact_id="f2", program_id=prog_id, target_id=tid, fact_kind="gate", summary="POISON_GATE: write-only", created_at=now, run_id=str(w1["run_id"]), wave=1))
        store.insert_fact(Fact(fact_id="f3", program_id=prog_id, target_id=tid, fact_kind="unknown", summary="POISON_UNKNOWN: speculative", created_at=now, run_id=str(w1["run_id"]), wave=1))

        raw_prim_text = (
            "# Parked Primitives\n"
            "- VERIFIED(flow_w1_001): user_b can trigger reindex on victim connection\n"
            "- UNVERIFIED_SPECULATION: maybe admin is impossible\n"
        )
        (shared / "primitives.md").write_text(raw_prim_text, encoding="utf-8")

        ndir = notes_path(cfg, tid, "web_deep")
        ndir.mkdir(parents=True, exist_ok=True)
        (ndir / ".tmp").mkdir(exist_ok=True)
        (ndir / ".tmp" / "scratch.bin").write_text("keep", encoding="utf-8")
        (ndir / "wave1_scratch.md").write_text("My biased Wave 1 tunnel vision", encoding="utf-8")
        (ndir / "report-1.md").write_text("# Real Report 1\n", encoding="utf-8")
        (ndir / "verdict-1.md").write_text("---\ndecision: proved\n---\n", encoding="utf-8")

        cov_state_w1 = coverage.state_path(cfg.var_dir, tid, run_id=str(w1["run_id"]))
        cov_state_w1.parent.mkdir(parents=True, exist_ok=True)
        cov_state_w1.write_text(json.dumps({"stops": 2, "zero_progress_stops": 1}), encoding="utf-8")

        store.upsert_relay_state(
            tid,
            current_wave=1,
            wave_state="running",
            active_run_id=str(w1["run_id"]),
            wave_started_at=now,
            wave_budget_m=90.0,
        )
        store.update_run_status(str(w1["run_id"]), "done", ended=True)

        dispatch_web_target(orch, tid)
        w2 = store.live_run(tid, "web_deep")
        assert w2 is not None and str(w2["run_id"]) != str(w1["run_id"])
        assert int(w2["wave"]) == 2
        assert infer_model_family(str(w2["model_id"])) != infer_model_family(str(w1["model_id"]))
        assert not (shared / "relay-state.json").exists()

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

        # External archive outside notes/web_deep/ (no .wave1-archive/ inside notes/web_deep/)
        assert not (ndir / ".wave1-archive").exists()
        assert not (ndir / "wave1_scratch.md").exists()
        ext_arch = wave_archive_dir(shared, 1)
        assert (ext_arch / "wave1_scratch.md").is_file()
        assert (ext_arch / "primitives.md").read_text(encoding="utf-8") == raw_prim_text
        assert (ndir / "report-1.md").is_file()
        assert (ndir / "verdict-1.md").is_file()
        assert cov_state_w1.is_file()
        cov_state_w2 = coverage.state_path(cfg.var_dir, tid, run_id=str(w2["run_id"]))
        assert cov_state_w2 != cov_state_w1
        assert not cov_state_w2.exists()
        assert (ndir / ".tmp" / "scratch.bin").is_file()

        # primitives.md on disk contains ONLY VERIFIED(flow_...) lines
        prims_on_disk = [ln for ln in (shared / "primitives.md").read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(prims_on_disk) == 1
        assert "VERIFIED(flow_w1_001)" in prims_on_disk[0]
        assert "UNVERIFIED_SPECULATION" not in "\n".join(prims_on_disk)

        prompt = build_relay_first_message(cfg, store, run=w2, target=store.get_target(tid), base_text="BASE")
        assert prompt is not None
        assert "Wave 2 Fresh-Eyes Brief" in prompt
        assert "POISON_RULED_OUT" not in prompt
        assert "VERIFIED(flow_w1_001)" in prompt
    finally:
        store.close()


def test_handoff_sql_filters_static_exts_before_limit_and_samples_every_actor(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, _shared = _seed_web_target(store, cfg, "relay-sql")
        now = utc_now_iso()
        # Insert 95 high-hit static assets that would previously crowd out LIMIT 80
        for i in range(95):
            store.insert_observation(
                Observation(
                    flow_id=f"flow_js_{i}",
                    ts=now,
                    target_id=tid,
                    actor_profile="unauth",
                    method="GET",
                    host="app.relay.test",
                    path_shape=f"/static/chunk-{i}.js",
                    status=200,
                    body_hash=f"hj{i}",
                    body_len=500,
                    flow_file_ref=f"flows/flow_js_{i}.json.gz",
                    scope_status="in_scope",
                    entities_json="{}",
                )
            )
        # Insert 2 real API endpoints (lower hit count / 403 status)
        store.insert_observation(
            Observation(
                flow_id="flow_api_1",
                ts=now,
                target_id=tid,
                actor_profile="user_a",
                method="POST",
                host="app.relay.test",
                path_shape="/api/v2/payouts",
                status=403,
                body_hash="hapi1",
                body_len=40,
                flow_file_ref="flows/flow_api_1.json.gz",
                scope_status="in_scope",
                entities_json="{}",
            )
        )
        # Insert 50 objects for actor_a and 2 for actor_b, 1 for actor_c
        for i in range(50):
            store.insert_actor_object(
                ActorObject(
                    obj_id=f"obj_a_{i}",
                    target_id=tid,
                    actor="actor_a",
                    entity_type="invoice",
                    field_name="id",
                    value=f"inv_a_{i:03d}",
                    created_at=now,
                )
            )
        for i in range(2):
            store.insert_actor_object(
                ActorObject(
                    obj_id=f"obj_b_{i}",
                    target_id=tid,
                    actor="actor_b",
                    entity_type="invoice",
                    field_name="id",
                    value=f"inv_b_{i:03d}",
                    created_at=now,
                )
            )
        store.insert_actor_object(
            ActorObject(
                obj_id="obj_c_0",
                target_id=tid,
                actor="actor_c",
                entity_type="vault",
                field_name="id",
                value="vault_c_000",
                created_at=now,
            )
        )

        out = compile_unanchored_handoff(store, cfg, tid, wave=2, remaining_m=45.0, budget_m=90.0)
        txt = out.read_text(encoding="utf-8")
        assert "/api/v2/payouts" in txt
        assert ".js" not in txt
        assert "`actor_a`" in txt
        assert "`actor_b`" in txt and "inv_b_000" in txt
        assert "`actor_c`" in txt and "vault_c_000" in txt
    finally:
        store.close()


def test_draining_waits_for_wave1_stop_and_late_candidate_clears_wrapup(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path, max_hunt_minutes=100)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, shared = _seed_web_target(store, cfg, "relay-drain")
        orch = _FakeOrch(store, cfg)
        start_relay_target(orch, tid)
        w1 = store.live_run(tid, "web_deep")
        assert w1 is not None
        w1_id = str(w1["run_id"])
        w1_chat = str(w1["chat_id"])

        ndir = notes_path(cfg, tid, "web_deep")
        ndir.mkdir(parents=True, exist_ok=True)
        (ndir / "w1_notes.md").write_text("in-flight wave 1 scratch", encoding="utf-8")

        t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
        t0_iso = t0.isoformat().replace("+00:00", "Z")
        store.upsert_relay_state(tid, started_at=t0_iso, wave_started_at=t0_iso, wave_budget_m=100.0)
        store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (t0_iso, w1_id))
        store.conn.commit()

        # Dropped/closed candidate at t0+55m MUST NOT reset stall timer
        dropped_cid = store.add_candidate(
            target_id=tid,
            reporter=w1,
            title="Closed false alarm",
            locations=["GET /x"],
            shipped_version="live",
            attacker_story="Nope",
        )
        store.set_candidate_status(dropped_cid, "closed", final_by="final_gate")
        store.conn.execute(
            "UPDATE candidates SET created_at=? WHERE cand_id=?",
            ((t0 + timedelta(minutes=55)).isoformat().replace("+00:00", "Z"), dropped_cid),
        )
        store.conn.commit()

        # At t0+62m (> soft_share 60m, 0 active candidates -> stalled): mid-turn steer sent (NOT post!)
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=62)).timestamp())
        assert orch.posted == []
        assert len(orch.steered) == 1
        assert ("steer", w1_id, orch.steered[0][1]) in orch.outbox
        assert "Relay Checkpoint" in orch.steered[0][1]
        assert store.get_relay_state(tid)["wrapup_sent_for_run"] == w1_id
        orch.outbox.clear()

        # Late active candidate filed at t0+65m clears wrapup_sent_for_run and prevents zero-grace kill at t0+69m!
        active_cid = store.add_candidate(
            target_id=tid,
            reporter=w1,
            title="Real late bug",
            locations=["POST /api/v1/x"],
            shipped_version="live",
            attacker_story="Proved",
        )
        store.set_candidate_status(active_cid, "reported", final_by="final_gate")
        store.conn.execute(
            "UPDATE candidates SET created_at=? WHERE cand_id=?",
            ((t0 + timedelta(minutes=65)).isoformat().replace("+00:00", "Z"), active_cid),
        )
        store.conn.commit()

        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=69)).timestamp())
        st = store.get_relay_state(tid)
        assert st["wrapup_sent_for_run"] is None
        assert st["wave_state"] == "running"
        assert orch.outbox == []

        # Now stall again: t0+86m (21m since active_cid, > soft_share) -> fresh wrap-up steer
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=86)).timestamp())
        assert len(orch.steered) == 2
        assert store.get_relay_state(tid)["wrapup_sent_for_run"] == w1_id
        orch.outbox.clear()

        # At t0+87m (> hard_share 68m, remaining 13m >= 12m): enters `draining`, interrupts Wave 1, DOES NOT archive or launch Wave 2 yet
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=87)).timestamp())
        st = store.get_relay_state(tid)
        assert st["wave_state"] == "draining"
        assert ("end", w1_id, "") in orch.outbox
        assert (ndir / "w1_notes.md").is_file()  # NOT archived while busy
        assert len(orch.spawned) == 1  # Wave 2 NOT launched yet

        # Flush outbox, but Wave 1 session is STILL busy -> stays in `draining`
        orch.outbox.clear()
        orch.sessions[w1_chat] = {"status": "running"}
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=87.5)).timestamp())
        assert store.get_relay_state(tid)["wave_state"] == "draining"
        assert (ndir / "w1_notes.md").is_file()
        assert len(orch.spawned) == 1

        # Wave 1 stops being busy -> completes archival & launches Wave 2
        orch.sessions[w1_chat] = {"status": "idle"}
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=88)).timestamp())
        assert store.get_run(w1_id)["status"] == "done"
        assert not (ndir / "w1_notes.md").exists()
        assert (wave_archive_dir(shared, 1) / "w1_notes.md").is_file()
        w2 = store.live_run(tid, "web_deep")
        assert w2 is not None and int(w2["wave"]) == 2
        assert store.get_relay_state(tid)["wave_state"] == "running"
    finally:
        store.close()


def test_max_waves_3_gives_wave2_own_wave_local_clock(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path, max_hunt_minutes=100, relay_max_waves=3, relay_min_wave2_minutes=12.0)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, _shared = _seed_web_target(store, cfg, "relay-3wave")
        orch = _FakeOrch(store, cfg)
        start_relay_target(orch, tid)
        w1 = store.live_run(tid, "web_deep")
        assert w1 is not None

        t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
        t0_iso = t0.isoformat().replace("+00:00", "Z")
        store.upsert_relay_state(tid, started_at=t0_iso, wave_started_at=t0_iso, wave_budget_m=100.0)
        store.update_run_status(str(w1["run_id"]), "done", ended=True)

        # Wave 1 finishes at t0+70m (already past 68% of target budget!), leaving 30m for Wave 2 & 3
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=70)).timestamp())
        w2 = store.live_run(tid, "web_deep")
        assert w2 is not None and int(w2["wave"]) == 2
        st = store.get_relay_state(tid)
        assert float(st["wave_budget_m"]) == 30.0

        # 5 minutes into Wave 2 (t0+75m): MUST NOT be steered or terminated!
        orch.outbox.clear()
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=75)).timestamp())
        assert orch.steered == []
        assert orch.outbox == []
        assert store.get_relay_state(tid)["wave_state"] == "running"
        assert store.get_run(str(w2["run_id"]))["status"] == "running"
    finally:
        store.close()


def test_watchdog_fixation_steers_trigger_early_wrapup_via_steer_and_flush(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path, max_hunt_minutes=100, relay_fixation_steer_threshold=2, relay_wrapup_grace_minutes=5.0)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, _shared = _seed_web_target(store, cfg, "relay-wd")
        orch = _FakeOrch(store, cfg)
        start_relay_target(orch, tid)
        w1 = store.live_run(tid, "web_deep")
        assert w1 is not None
        w1_id = str(w1["run_id"])

        t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
        t0_iso = t0.isoformat().replace("+00:00", "Z")
        store.upsert_relay_state(tid, started_at=t0_iso, wave_started_at=t0_iso, wave_budget_m=100.0)
        store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (t0_iso, w1_id))
        store.conn.commit()

        # Simulate 2 watchdog fixation steers early in Wave 1 (only 18m elapsed, well before 60% soft share)
        orch._web_watchdog_state[w1_id] = {
            "fixation_steer_timestamps": [
                (t0 + timedelta(minutes=8)).timestamp(),
                (t0 + timedelta(minutes=18)).timestamp(),
            ]
        }
        orch.outbox.clear()
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=19)).timestamp())
        assert orch.posted == []
        assert len(orch.steered) == 1
        assert ("steer", w1_id, orch.steered[0][1]) in orch.outbox
        assert "fixation steers" in orch.steered[0][1]
        assert store.get_relay_state(tid)["wrapup_trigger"] == "watchdog_fixation"

        # After 5m grace period with 0 new candidates -> enters `draining`
        orch.outbox.clear()
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=24)).timestamp())
        assert store.get_relay_state(tid)["wave_state"] == "draining"
        assert ("end", w1_id, "") in orch.outbox

        # Verify real Orchestrator.flush() dispatches ("steer", rid, text) via ipc.command
        commands: list[tuple[str, dict[str, Any]]] = []

        class _FakeIPC:
            async def command(self, chat_id: str, payload: dict[str, Any]) -> dict[str, Any]:
                commands.append((chat_id, payload))
                return {"ok": True}

        real_orch = Orchestrator(store, _FakeIPC(), config=cfg)
        real_orch.steer(w1, "Wrap up now")
        asyncio.run(real_orch.flush())
        assert commands == [(str(w1["chat_id"]), {"kind": "steer", "prompt": "Wrap up now"})]
    finally:
        store.close()


def test_errored_waves_pause_target_explicitly_without_advancing_closing_or_deadlocking(tmp_path: Path) -> None:
    # Case A: Errored Wave 1 with remaining budget -> pauses (does NOT advance to Wave 2)
    cfg = _cfg(tmp_path / "case_a", max_hunt_minutes=100)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, _shared = _seed_web_target(store, cfg, "relay-err-w1")
        orch = _FakeOrch(store, cfg)
        start_relay_target(orch, tid)
        w1 = store.live_run(tid, "web_deep")
        assert w1 is not None
        store.update_run_status(str(w1["run_id"]), "errored", ended=True)

        dispatch_relay_target(orch, tid)
        assert store.get_target(tid)["status"] == "paused"
        assert store.get_relay_state(tid)["wave_state"] == "paused"
        assert len(orch.spawned) == 1
        assert len(orch.paused) == 1
    finally:
        store.close()

    # Case B: Errored Wave 1 with exhausted budget -> pauses (does NOT deadlock)
    cfg_b = _cfg(tmp_path / "case_b", max_hunt_minutes=60, relay_min_wave2_minutes=12.0)
    store_b = HuntStore(cfg_b.db_path, config=cfg_b)
    try:
        tid_b, _prog_id, _shared = _seed_web_target(store_b, cfg_b, "relay-err-w1-late")
        orch_b = _FakeOrch(store_b, cfg_b)
        start_relay_target(orch_b, tid_b)
        w1_b = store_b.live_run(tid_b, "web_deep")
        t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
        store_b.upsert_relay_state(tid_b, started_at=t0.isoformat().replace("+00:00", "Z"))
        store_b.update_run_status(str(w1_b["run_id"]), "errored", ended=True)

        dispatch_relay_target(orch_b, tid_b, now_ts=(t0 + timedelta(minutes=55)).timestamp())
        assert store_b.get_target(tid_b)["status"] == "paused"
        assert store_b.get_relay_state(tid_b)["wave_state"] == "paused"
    finally:
        store_b.close()

    # Case C: Errored Wave 2 after clean Wave 1 -> pauses (does NOT close as done)
    cfg_c = _cfg(tmp_path / "case_c", max_hunt_minutes=100)
    store_c = HuntStore(cfg_c.db_path, config=cfg_c)
    try:
        tid_c, _prog_id, _shared = _seed_web_target(store_c, cfg_c, "relay-err-w2")
        orch_c = _FakeOrch(store_c, cfg_c)
        start_relay_target(orch_c, tid_c)
        w1_c = store_c.live_run(tid_c, "web_deep")
        store_c.update_run_status(str(w1_c["run_id"]), "done", ended=True)
        dispatch_relay_target(orch_c, tid_c)
        w2_c = store_c.live_run(tid_c, "web_deep")
        assert w2_c is not None and int(w2_c["wave"]) == 2
        store_c.update_run_status(str(w2_c["run_id"]), "errored", ended=True)

        dispatch_relay_target(orch_c, tid_c)
        assert store_c.get_target(tid_c)["status"] == "paused"
        assert store_c.get_relay_state(tid_c)["wave_state"] == "paused"
    finally:
        store_c.close()


def test_orchestrator_replace_preserves_wave2_cross_family_model_and_wave(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, _shared = _seed_web_target(store, cfg, "relay-replace")

        class _FakeIPC:
            async def command(self, chat_id: str, payload: dict[str, Any]) -> dict[str, Any]:
                return {"ok": True}

            async def create_chat(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
                return {"chatId": "chat_replaced_w2", "sessionId": "sess_replaced_w2"}

        orch = Orchestrator(store, _FakeIPC(), config=cfg)
        w2_model = ("acp.daemon-droid", "custom:claude-plan-haiku-5-5")
        assert w2_model != cfg.web_deep
        w2 = orch.new_run(tid, "web_deep", model_override=w2_model, wave=2)
        orch.outbox.clear()  # skip initial launch
        store.set_run_session(str(w2["run_id"]), chat_id="chat_orig_w2")
        w2 = store.get_run(str(w2["run_id"]))

        asyncio.run(orch.replace(w2, "its session went idle without finishing"))

        replaced = store.live_run(tid, "web_deep")
        assert replaced is not None
        assert str(replaced["run_id"]) != str(w2["run_id"])
        assert str(replaced["harness"]) == w2_model[0]
        assert str(replaced["model_id"]) == w2_model[1]
        assert int(replaced["wave"]) == 2
    finally:
        store.close()


def test_wave2_skipped_when_budget_exhausted(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path, max_hunt_minutes=60, relay_min_wave2_minutes=12.0)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, _shared = _seed_web_target(store, cfg, "relay-budget")
        orch = _FakeOrch(store, cfg)
        start_relay_target(orch, tid)
        w1 = store.live_run(tid, "web_deep")
        assert w1 is not None

        t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
        store.upsert_relay_state(tid, started_at=t0.isoformat().replace("+00:00", "Z"))
        store.update_run_status(str(w1["run_id"]), "done", ended=True)
        dispatch_relay_target(orch, tid, now_ts=(t0 + timedelta(minutes=53)).timestamp())
        assert store.live_run(tid, "web_deep") is None
        assert len(orch.spawned) == 1
        assert store.get_target(tid)["status"] == "done"
        assert store.get_relay_state(tid)["wave_state"] == "done"
    finally:
        store.close()


def test_relay_rerun_after_done_resets_state_ignores_prior_candidates_and_rotates_to_wave2(tmp_path: Path) -> None:
    """Rerunning a `done` target after `web_broad` resets `relay-state.json`, runs Wave 1 with full budget,
    ignores prior-hunt candidates for stall detection, and rotates cleanly to Wave 2."""
    from hackbot.surfaces.registry import driver_for

    cfg = _cfg(tmp_path, max_hunt_minutes=90, relay_min_wave2_minutes=12.0, relay_stall_window_minutes=20.0)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, shared = _seed_web_target(store, cfg, "relay-rerun")
        orch = _FakeOrch(store, cfg)

        # Epoch 1: completed Wave 1 + Wave 2 + stale handoff + prior-hunt candidate + old started_at
        old_t0 = datetime(2026, 12, 8, 8, 0, 0, tzinfo=timezone.utc)
        old_iso = old_t0.isoformat().replace("+00:00", "Z")
        e1_w1 = orch.new_run(tid, "web_deep")
        store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (old_iso, str(e1_w1["run_id"])))
        cid_old = store.add_candidate(
            target_id=tid,
            reporter=e1_w1,
            title="Epoch 1 historical finding",
            locations=["GET /api/v1/old"],
            shipped_version="live",
            attacker_story="Proved in epoch 1",
        )
        store.set_candidate_status(cid_old, "reported", final_by="final_gate")
        store.conn.execute("UPDATE candidates SET created_at=? WHERE cand_id=?", (old_iso, cid_old))
        store.update_run_status(str(e1_w1["run_id"]), "done", ended=True)
        store.conn.commit()

        store.upsert_relay_state(
            tid,
            started_at=old_iso,
            current_wave=2,
            wave_state="done",
            active_run_id=str(e1_w1["run_id"]),
            wave_started_at=old_iso,
            wave_budget_m=90.0,
            wrapup_sent_for_run=str(e1_w1["run_id"]),
            wrapup_sent_at=old_iso,
            wrapup_trigger="stall_timer",
        )
        shared.mkdir(parents=True, exist_ok=True)
        legacy_state_file = shared / "relay-state.json"
        legacy_state_file.write_text('{"current_wave": 2}', encoding="utf-8")
        stale_handoff = shared / "relay-handoff-w2.md"
        stale_handoff.write_text("# Stale epoch 1 handoff\n", encoding="utf-8")
        store.set_target_status(tid, "done")

        # Operator triggers rerun on `done` target via HQ
        hq.set_hunting(store, cfg, tid, True)
        t_after_hq = store.get_target(tid)
        assert t_after_hq is not None
        assert t_after_hq["status"] == "queued"
        assert int(t_after_hq["hunt_epoch"]) == 2

        # Preparation invokes reset_relay_state via WebSurfaceDriver.prepare()
        driver_for("web").prepare(cfg, store, tid)
        assert not stale_handoff.exists()
        assert not legacy_state_file.exists()
        reset_state = store.get_relay_state(tid)
        assert reset_state is not None
        assert int(reset_state["current_wave"]) == 0
        assert str(reset_state["wave_state"]) == "idle"
        assert reset_state["active_run_id"] is None
        assert reset_state["wrapup_sent_for_run"] is None
        assert str(reset_state["started_at"]) != old_iso

        # Simulate offline web_broad completing in epoch 2 before Wave 1 launches
        broad = orch.new_run(tid, "web_broad")
        assert int(broad["hunt_epoch"]) == 2
        store.update_run_status(str(broad["run_id"]), "done", ended=True)

        # First dispatch after web_broad launches Wave 1 in epoch 2 with full remaining budget
        t_rerun = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
        t_rerun_iso = t_rerun.isoformat().replace("+00:00", "Z")
        store.upsert_relay_state(tid, started_at=t_rerun_iso)

        dispatch_relay_target(orch, tid, now_ts=(t_rerun + timedelta(minutes=1)).timestamp())
        e2_w1 = store.live_run(tid, "web_deep")
        assert e2_w1 is not None
        assert int(e2_w1["hunt_epoch"]) == 2
        assert int(store.get_relay_state(tid)["current_wave"]) == 1
        store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (t_rerun_iso, str(e2_w1["run_id"])))
        store.conn.commit()

        # Even past soft_share (60% of 90m = 54m -> test at 10m with prior-epoch candidate),
        # prior-hunt candidate from old_t0 must NOT cause immediate stall nudge/rotation.
        # Specifically test at t_rerun + 56m with Wave 1 started at t_rerun + 45m (only 11m into Wave 1 < 20m stall window):
        w1_start_iso = (t_rerun + timedelta(minutes=45)).isoformat().replace("+00:00", "Z")
        store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (w1_start_iso, str(e2_w1["run_id"])))
        store.conn.commit()
        store.upsert_relay_state(tid, wave_started_at=w1_start_iso)
        dispatch_relay_target(orch, tid, now_ts=(t_rerun + timedelta(minutes=56)).timestamp())
        assert orch.posted == []
        assert orch.steered == []
        assert orch.outbox == []
        assert store.get_run(str(e2_w1["run_id"]))["status"] == "running"

        # Wave 1 finishes naturally with remaining budget (90 - 56 = 34m >= 12m) -> rotates to Wave 2!
        store.update_run_status(str(e2_w1["run_id"]), "done", ended=True)
        dispatch_relay_target(orch, tid, now_ts=(t_rerun + timedelta(minutes=56)).timestamp())
        e2_w2 = store.live_run(tid, "web_deep")
        assert e2_w2 is not None and str(e2_w2["run_id"]) != str(e2_w1["run_id"])
        assert int(e2_w2["hunt_epoch"]) == 2
        assert int(store.get_relay_state(tid)["current_wave"]) == 2
        assert (shared / "relay-handoff-w2.md").is_file()
        assert not (shared / "relay-state.json").exists()
        assert infer_model_family(str(e2_w2["model_id"])) != infer_model_family(str(e2_w1["model_id"]))
        # Historical epoch 1 runs and candidates are preserved
        assert len(store.list_runs(target_id=tid, hunt_epoch=1)) == 1
        assert store.get_candidate(cid_old) is not None
    finally:
        store.close()


def test_relay_crash_resume_mid_epoch_preserves_epoch_and_wave1_state(tmp_path: Path) -> None:
    """Restarting the orchestrator while a target is mid-epoch (`scouting`, Wave 1 running)
    preserves `hunt_epoch` and SQLite `relay_state` without resetting Wave 1 or spawning duplicates."""
    cfg = _cfg(tmp_path, max_hunt_minutes=90)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        tid, _prog_id, _shared = _seed_web_target(store, cfg, "relay-crash-resume")
        store.begin_hunt_epoch(tid)
        store.set_target_status(tid, "scouting")
        assert int(store.get_target(tid)["hunt_epoch"]) == 2

        orch1 = _FakeOrch(store, cfg)
        t0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
        t0_iso = t0.isoformat().replace("+00:00", "Z")
        store.upsert_relay_state(tid, started_at=t0_iso, current_wave=0, wave_state="idle")
        dispatch_relay_target(orch1, tid, now_ts=(t0 + timedelta(minutes=1)).timestamp())
        w1 = store.live_run(tid, "web_deep")
        assert w1 is not None
        assert int(w1["hunt_epoch"]) == 2
        state_before = store.get_relay_state(tid)
        assert state_before is not None
        assert int(state_before["current_wave"]) == 1
        assert str(state_before["active_run_id"]) == str(w1["run_id"])

        # Simulate process restart: HQ re-asserts hunting=True on an already-`scouting` target,
        # and a fresh orchestrator instance ticks dispatch (never re-preparing a non-queued target).
        hq.set_hunting(store, cfg, tid, True)
        assert int(store.get_target(tid)["hunt_epoch"]) == 2
        assert store.get_target(tid)["status"] == "scouting"

        orch2 = _FakeOrch(store, cfg)
        dispatch_relay_target(orch2, tid, now_ts=(t0 + timedelta(minutes=10)).timestamp())
        assert orch2.spawned == []
        state_after = store.get_relay_state(tid)
        assert state_after is not None
        assert int(state_after["current_wave"]) == 1
        assert str(state_after["started_at"]) == t0_iso
        assert str(state_after["active_run_id"]) == str(w1["run_id"])
    finally:
        store.close()


def test_archive_wave_notes_rejects_archive_symlink_and_preserves_host_files(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    target_id = "tgt_symlink_archive"
    notes_dir = notes_path(cfg, target_id, "web_deep")
    notes_dir.mkdir(parents=True, exist_ok=True)
    shared_dir = notes_dir.parent.parent / "shared"
    (shared_dir / "wave-archives").mkdir(parents=True, exist_ok=True)

    host_dir = tmp_path / "host_victim"
    (host_dir / "victim_dir").mkdir(parents=True, exist_ok=True)
    (host_dir / "canary.txt").write_text("ORIGINAL_HOST_FILE\n", encoding="utf-8")
    (host_dir / "victim_dir" / "nested.txt").write_text("ORIGINAL_NESTED\n", encoding="utf-8")

    os.symlink(str(host_dir), shared_dir / "wave-archives" / "wave-1")
    (notes_dir / "canary.txt").write_text("HUNTER_CONTROLLED_CONTENT\n", encoding="utf-8")
    (notes_dir / "victim_dir").write_text("REPLACED_HOST_DIR\n", encoding="utf-8")
    (notes_dir / "report-1.md").write_text("# Keep Report\n", encoding="utf-8")
    (notes_dir / "verdict-1.md").write_text("---\ndecision: proved\n---\n", encoding="utf-8")

    moved = archive_wave_notes(cfg, target_id, prev_wave=1)

    assert sorted(moved) == ["canary.txt", "victim_dir"]
    assert (host_dir / "canary.txt").read_text(encoding="utf-8") == "ORIGINAL_HOST_FILE\n"
    assert (host_dir / "victim_dir" / "nested.txt").read_text(encoding="utf-8") == "ORIGINAL_NESTED\n"

    archive_dir = shared_dir / "wave-archives" / "wave-1"
    assert archive_dir.is_dir() and not archive_dir.is_symlink()
    assert not (notes_dir / ".wave1-archive").exists()
    assert (archive_dir / "canary.txt").read_text(encoding="utf-8") == "HUNTER_CONTROLLED_CONTENT\n"
    assert (archive_dir / "victim_dir").read_text(encoding="utf-8") == "REPLACED_HOST_DIR\n"
    assert (notes_dir / "report-1.md").is_file()
    assert (notes_dir / "verdict-1.md").is_file()


def test_archive_wave_notes_handles_dangling_symlink_and_regular_file_at_archive_dir(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)

    # Case 1: dangling symlink at <shared>/wave-archives/wave-1
    tid_dangling = "tgt_dangling_archive"
    notes_dangling = notes_path(cfg, tid_dangling, "web_deep")
    notes_dangling.mkdir(parents=True, exist_ok=True)
    shared_dangling = notes_dangling.parent.parent / "shared"
    (shared_dangling / "wave-archives").mkdir(parents=True, exist_ok=True)
    os.symlink(str(tmp_path / "does_not_exist"), shared_dangling / "wave-archives" / "wave-1")
    (notes_dangling / "scratch.txt").write_text("scratch\n", encoding="utf-8")

    moved = archive_wave_notes(cfg, tid_dangling, prev_wave=1)
    assert moved == ["scratch.txt"]
    assert (shared_dangling / "wave-archives" / "wave-1").is_dir()
    assert not (shared_dangling / "wave-archives" / "wave-1").is_symlink()
    assert (shared_dangling / "wave-archives" / "wave-1" / "scratch.txt").read_text(encoding="utf-8") == "scratch\n"

    # Case 2: regular file at <shared>/wave-archives/wave-1
    tid_file = "tgt_file_archive"
    notes_file = notes_path(cfg, tid_file, "web_deep")
    notes_file.mkdir(parents=True, exist_ok=True)
    shared_file = notes_file.parent.parent / "shared"
    (shared_file / "wave-archives").mkdir(parents=True, exist_ok=True)
    (shared_file / "wave-archives" / "wave-1").write_text("blocker file\n", encoding="utf-8")
    (notes_file / "scratch.txt").write_text("scratch2\n", encoding="utf-8")

    moved2 = archive_wave_notes(cfg, tid_file, prev_wave=1)
    assert moved2 == ["scratch.txt"]
    assert (shared_file / "wave-archives" / "wave-1").is_dir()
    assert (shared_file / "wave-archives" / "wave-1" / "scratch.txt").read_text(encoding="utf-8") == "scratch2\n"


def test_archive_wave_notes_unlinks_symlinked_destinations_without_traversing_host_targets(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    target_id = "tgt_nested_symlink_dest"
    notes_dir = notes_path(cfg, target_id, "web_deep")
    notes_dir.mkdir(parents=True, exist_ok=True)
    archive_dir = notes_dir.parent.parent / "shared" / "wave-archives" / "wave-1"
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
    assert not (notes_dir.parent.parent / "shared" / "wave-archives").exists()
