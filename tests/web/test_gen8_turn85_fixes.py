"""Regression & invariant tests for Turn 85 (Gen 8 Ferrymoor + Tarnbuckle hy4-flash audit fixes)."""

from __future__ import annotations

import asyncio
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation, Run, SessionRecord
from hackbot.core.report_lint import lint_report_text
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import coverage as web_cov
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web import pipeline as web_pipe
from hackbot.surfaces.web import race as web_race
from hackbot.surfaces.web import sweep as web_sweep
from hackbot.surfaces.web import watchdog as web_wd
from tests.conftest import make_program, make_target


def _seed_web(store: HuntStore, cfg: HackbotConfig, tid: str = "tgt_t85") -> tuple[str, Path]:
    pid = f"prg_{tid}"
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_program(
        make_program(
            pid,
            handle=f"h-{tid}",
            platform="oss",
            scope_obj={"include": ["app.example.test"], "exclude": []},
            max_rps=5.0,
        )
    )
    store.upsert_target(
        make_target(tid, pid, surface_type="web", status="scouting", shared_folder=str(shared))
    )
    return pid, shared


def _seed_run(
    store: HuntStore,
    tid: str,
    role: str,
    run_id: str,
    *,
    model_id: str = "custom:opencode-go-hy4-flash",
    model_family: str = "unknown",
) -> dict[str, Any]:
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=tid,
            role=role,
            harness="acp.daemon-droid",
            model_id=model_id,
            model_family=model_family,
            script_mode="off",
            started_at=now,
            last_progress_at=now,
            status="running",
        )
    )
    return dict(store.get_run(run_id))


def test_t85_1_pre_prior_blindness_and_cross_endpoint_overlap_unlock(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web(store, tmp_cfg, "tgt_blind85")
    hunter = _seed_run(store, "tgt_blind85", "web_deep", "run_h85")
    fg1 = _seed_run(store, "tgt_blind85", "final_gate", "run_fg85_1")
    fg2 = _seed_run(store, "tgt_blind85", "final_gate", "run_fg85_2")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    f1 = web_ops.persist_observation(
        store, tmp_cfg.flows_dir, target_id="tgt_blind85", actor="user_a", method="GET",
        url="https://app.example.test/api/partner/v1/commissions", req_headers={}, req_body=None,
        status=200, resp_headers={"Content-Type": "application/json"}, resp_body='{"ok":true}', run_id="run_h85",
    )["flow_id"]
    f2 = web_ops.persist_observation(
        store, tmp_cfg.flows_dir, target_id="tgt_blind85", actor="user_a", method="GET",
        url="https://app.example.test/api/partner/v1/session", req_headers={}, req_body=None,
        status=200, resp_headers={"Content-Type": "application/json"}, resp_body='{"partner":"victim"}', run_id="run_h85",
    )["flow_id"]

    c1_id = store.add_candidate(
        target_id="tgt_blind85", reporter=store.get_run("run_h85"),
        title="SECRET_TITLE_ONE_JWT_CONFUSION",
        locations=["https://app.example.test/api/partner/v1/commissions"],
        shipped_version="live", attacker_story="story 1",
    )
    store.conn.execute("UPDATE candidates SET status='reported' WHERE cand_id=?", (c1_id,))
    store.conn.commit()
    store.add_verdict(
        cand_id=c1_id, run=store.get_run("run_fg85_1"), verdict="proved", reason="cwe-347",
        cwe="CWE-347", proof_artifacts_json=json.dumps({"proof_flows": [f1], "control_flows": []}),
    )

    c2_id = store.add_candidate(
        target_id="tgt_blind85", reporter=store.get_run("run_h85"),
        title="SECRET_TITLE_TWO_SESSION_BYPASS",
        locations=["https://app.example.test/api/partner/v1/session"],
        shipped_version="live", attacker_story="story 2",
    )
    store.conn.execute("UPDATE candidates SET status='tiebreak' WHERE cand_id=?", (c2_id,))
    store.conn.commit()
    store.add_verdict(
        cand_id=c2_id, run=store.get_run("run_h85"), verdict="proved", reason="cwe-347 on session",
        cwe="CWE-347", proof_artifacts_json=json.dumps({"proof_flows": [f2], "control_flows": []}),
    )

    brief = web_pipe.prepare_final_gate_candidate(
        store, tmp_cfg, "tgt_blind85", store.get_candidate(c2_id), store.get_run("run_fg85_2")
    )
    # Pre-prior launch prompt MUST NOT leak candidate title or sibling title!
    assert "SECRET_TITLE_TWO_SESSION_BYPASS" not in brief
    assert "SECRET_TITLE_ONE_JWT_CONFUSION" not in brief
    assert f"cand #{c1_id}" in brief

    # Pre-prior evidence pack MUST detect cross-endpoint overlap (CWE-347 + /api/partner/v1) WITHOUT leaking titles!
    pack_path = tmp_cfg.work_dir / "tgt_blind85" / "notes" / "final_gate" / "run_fg85_2" / f"evidence-{c2_id}.json"
    pack_pre = json.loads(pack_path.read_text(encoding="utf-8"))
    assert "title" not in pack_pre
    assert "locations" not in pack_pre
    assert "SECRET_TITLE_TWO_SESSION_BYPASS" not in pack_path.read_text(encoding="utf-8")
    assert "SECRET_TITLE_ONE_JWT_CONFUSION" not in pack_path.read_text(encoding="utf-8")
    assert len(pack_pre["overlapping_candidates"]) == 1
    ov_pre = pack_pre["overlapping_candidates"][0]
    assert ov_pre["cand_id"] == c1_id
    assert "title" not in ov_pre
    assert "CWE-347" in (ov_pre.get("shared_cwe") or [])
    assert any("/api/partner/v1" in p for p in (ov_pre.get("shared_api_prefix") or []))

    # Post-prior: `hb prior` unlocks title, locations, and sibling title in BOTH response and evidence pack!
    prior_res = gw._op_prior(
        dict(store.get_run("run_fg85_2")),
        {
            "cand_id": c2_id,
            "stance": "real",
            "severity": "medium",
            "view": "Raw proof flow shows forged HS256 JWT accepted on /api/partner/v1/session returning victim data.",
        },
    )
    assert prior_res["ok"] is True, prior_res
    assert prior_res["candidate"]["title"] == "SECRET_TITLE_TWO_SESSION_BYPASS"
    assert prior_res["overlapping_candidates"][0]["title"] == "SECRET_TITLE_ONE_JWT_CONFUSION"
    pack_post = json.loads(pack_path.read_text(encoding="utf-8"))
    assert pack_post["title"] == "SECRET_TITLE_TWO_SESSION_BYPASS"
    assert pack_post["overlapping_candidates"][0]["title"] == "SECRET_TITLE_ONE_JWT_CONFUSION"


def test_t85_2_same_family_unknown_and_final_gate_direct_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    # Two different unknown-family custom models MUST NOT be flagged as same-family
    same_diff, label_diff = web_pipe._same_family_or_model(
        {"model_family": "unknown", "model_id": "custom:model-a"},
        {"model_family": "unknown", "model_id": "custom:model-b"},
    )
    assert same_diff is False and label_diff == ""

    # Exact same unknown-family custom model IS flagged with its real model_id (never "unknown")
    same_eq, label_eq = web_pipe._same_family_or_model(
        {"model_family": "unknown", "model_id": "custom:opencode-go-hy4-flash"},
        {"model_family": "unknown", "model_id": "custom:opencode-go-hy4-flash"},
    )
    assert same_eq is True and label_eq == "custom:opencode-go-hy4-flash"

    # Even with HACKBOT_SCRIPT_MODE=on, final_gate/verifier MUST stay in direct mode ("off")
    monkeypatch.setenv("HACKBOT_SCRIPT_MODE", "on")
    cfg = HackbotConfig()
    assert cfg.script_mode_for("final_gate") == "off"
    assert cfg.script_mode_for("verifier") == "off"
    assert cfg.script_mode_for("web_deep") == "on"


def test_t85_3_budget_hidden_in_ops_above_15m_and_sigusr1_extension_resets_low_budget(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web(store, tmp_cfg, "tgt_bud85")
    run = _seed_run(store, "tgt_bud85", "web_deep", "run_bud85")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    # At start of 85m run (remaining ~85m > 15m): candidate add & list MUST NOT leak `budget`
    add_res = gw._op_candidate(
        run,
        {"action": "add", "title": "Test finding", "at": ["https://app.example.test/x"], "story": "Real story"},
    )
    assert add_res["ok"] is True
    assert "budget" not in add_res
    list_res = gw._op_candidate(run, {"action": "list"})
    assert list_res["ok"] is True
    assert "budget" not in list_res

    # Watchdog: if low_budget_steered already fired and budget was extended (remaining > 17m),
    # watchdog clears low_budget_steered and emits `budget_extended` anti-wrap-up steer!
    now_ts = datetime.now(timezone.utc).timestamp()
    state: dict[str, Any] = {"low_budget_steered": True}
    start_iso = datetime.fromtimestamp(now_ts - 72 * 60, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (start_iso, "run_bud85"))
    for i in range(30):
        obs_iso = datetime.fromtimestamp(now_ts - 60 * 60 + i, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        store.insert_observation(
            Observation(
                flow_id=f"flow_bud85_{i:02d}", ts=obs_iso, target_id="tgt_bud85",
                actor_profile="user_a", host="app.example.test", method="GET",
                path_shape=f"/api/p/{i}", status=200, content_type="application/json",
                body_hash=f"{i:064x}", body_len=10, flow_file_ref="",
                entities_json="{}", scope_status="in_scope", unreliable=0, run_id="run_bud85",
            )
        )
    store.conn.commit()
    (tmp_cfg.var_dir / ".hunt-budget-minutes").write_text("115\n", encoding="utf-8")
    (tmp_cfg.data_dir / ".hunt-budget-minutes").write_text("115\n", encoding="utf-8")
    res = web_wd.evaluate_web_hunter_steer(
        store,
        tmp_cfg,
        store.get_run("run_bud85"),
        now=now_ts,
        state=state,
    )
    assert res is not None
    trig, prompt = res
    assert trig == "budget_extended"
    assert state["low_budget_steered"] is False
    assert "extended" in prompt.lower() and "do not wrap up early" in prompt.lower()


def test_t85_4_obs_list_no_filter_returns_total_and_has_more(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _seed_web(store, tmp_cfg, "tgt_obs85")
    run = _seed_run(store, "tgt_obs85", "web_deep", "run_obs85")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    for i in range(5):
        web_ops.persist_observation(
            store, tmp_cfg.flows_dir, target_id="tgt_obs85", actor="user_a", method="GET",
            url=f"https://app.example.test/api/item/{i}", req_headers={}, req_body=None,
            status=200, resp_headers={"Content-Type": "application/json"}, resp_body=f'{{"id":{i}}}', run_id="run_obs85",
        )
    res = gw._op_obs(run, {"action": "list", "limit": 2})
    assert res["ok"] is True
    assert len(res["observations"]) == 2
    assert res["total"] == 5
    assert res["has_more"] is True


def test_t85_5_candidate_add_yaml_datetime_at_does_not_crash(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _seed_web(store, tmp_cfg, "tgt_dt85")
    run = _seed_run(store, "tgt_dt85", "web_deep", "run_dt85")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    res = gw._op_candidate(
        run,
        {"action": "add", "title": "Timestamp At Bug", "at": datetime(2026, 12, 14, 0, 30, 0), "story": "Test story"},
    )
    assert res["ok"] is False
    assert "missing --at" in res["error"]


def test_t85_6_ruled_out_2xx_denial_and_duplicate_of_closed_rejected(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web(store, tmp_cfg, "tgt_grd85")
    hunter = _seed_run(store, "tgt_grd85", "web_deep", "run_gh85")
    fg = _seed_run(store, "tgt_grd85", "final_gate", "run_gfg85")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    f200 = web_ops.persist_observation(
        store, tmp_cfg.flows_dir, target_id="tgt_grd85", actor="user_a", method="POST",
        url="https://app.example.test/api/export", req_headers={}, req_body='{"action":"mark_review"}',
        status=200, resp_headers={"Content-Type": "application/json"}, resp_body='{"status":"queued"}', run_id="run_gh85",
    )["flow_id"]

    # Contradictory 200-anchored denial/422 claim MUST be rejected
    bad_fact = gw._op_fact(
        hunter,
        {
            "action": "add",
            "fact_kind": "ruled_out",
            "summary": "export mark_review is role-gated (422 invalid_choice)",
            "proof_flow_id": f200,
        },
    )
    assert bad_fact["ok"] is False
    assert "contradicts" in bad_fact["error"].lower()

    # Non-denial 200-anchored ruled_out (e.g. returns only self data) remains allowed
    ok_fact = gw._op_fact(
        hunter,
        {
            "action": "add",
            "fact_kind": "ruled_out",
            "summary": "GET /api/me only returns current user profile",
            "proof_flow_id": f200,
        },
    )
    assert ok_fact["ok"] is True

    # --duplicate-of pointing to a closed/dropped candidate MUST be rejected
    c1 = store.add_candidate(
        target_id="tgt_grd85", reporter=store.get_run("run_gh85"), title="Dropped non-bug",
        locations=["POST /api/export"], shipped_version="live", attacker_story="story",
    )
    store.conn.execute("UPDATE candidates SET status='closed' WHERE cand_id=?", (c1,))
    c2 = store.add_candidate(
        target_id="tgt_grd85", reporter=store.get_run("run_gh85"), title="Real SSRF",
        locations=["POST /api/webhook"], shipped_version="live", attacker_story="story 2",
    )
    store.conn.execute("UPDATE candidates SET status='tiebreak' WHERE cand_id=?", (c2,))
    store.conn.commit()
    store.set_current_cand("run_gfg85", c2)
    dup_res = gw._op_verdict(
        dict(store.get_run("run_gfg85")),
        {"cand_id": c2, "verdict": "drop", "rule": "duplicate", "duplicate_of": c1, "reason": "dup of closed"},
    )
    assert dup_res["ok"] is False
    assert "closed/dropped" in dup_res["error"]


def test_t85_7_parser_diff_emits_and_detects_csrf_absent_and_invalid(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web(store, tmp_cfg, "tgt_csrf85")
    run = _seed_run(store, "tgt_csrf85", "web_deep", "run_csrf85")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    spec = {
        "kind": "form",
        "base_url": "https://app.example.test/account/preferences",
        "method": "POST",
        "base_body": "_csrf=valid_tok_123&preference=weekly",
        "base_headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "pairs": [("_csrf", "valid_tok_123"), ("preference", "weekly")],
        "json_obj": None,
        "query_pairs": [],
        "mutable_keys": ["preference"],
    }
    muts = web_sweep._build_parser_diff_mutations(spec)
    variants = [m["variant"] for m in muts]
    assert "csrf_absent:_csrf" in variants
    assert "csrf_invalid:_csrf" in variants

    # Simulate a fail-open endpoint accepting POST with missing/invalid _csrf
    def _fake_http(method: str, url: str, actor: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
        return {
            "ok": True,
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": '{"saved":true,"preference":"weekly"}',
            "flow_id": "flow_csrf_test",
        }

    res = web_sweep.ParameterSweeper(store).parser_diff(
        "tgt_csrf85",
        "https://app.example.test/account/preferences",
        _fake_http,
        method="POST",
        actor="user_a",
        body="_csrf=valid_tok_123&preference=weekly",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        max_probes=6,
    )
    diffs = res["differentials"]
    assert any(d["variant"] == "csrf_absent:_csrf" and d["classification"] == "csrf_accepted_without_valid_token" for d in diffs)
    assert any(d["variant"] == "csrf_invalid:_csrf" and d["classification"] == "csrf_accepted_without_valid_token" for d in diffs)


def test_t85_8_coverage_expired_401_actorless_gate_and_unread_total(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    pid, _ = _seed_web(store, tmp_cfg, "tgt_cov85")
    _seed_run(store, "tgt_cov85", "web_deep", "run_cov85")
    now = utc_now_iso()
    store.upsert_session(
        SessionRecord(
            session_id="s_a", target_id="tgt_cov85", actor_profile="user_a",
            cookies_json='{"s":"a"}', headers_json="{}", jwt_raw=None, status="valid", updated_at=now,
        )
    )
    store.upsert_session(
        SessionRecord(
            session_id="s_dead", target_id="tgt_cov85", actor_profile="user_dead",
            cookies_json='{"s":"dead"}', headers_json="{}", jwt_raw=None, status="expired", updated_at=now,
        )
    )
    # Seed probed group /api/orders with user_a 200 and user_dead 401 (expired session!)
    web_ops.persist_observation(
        store, tmp_cfg.flows_dir, target_id="tgt_cov85", actor="user_a", method="GET",
        url="https://app.example.test/api/orders/1", req_headers={}, req_body=None,
        status=200, resp_headers={"Content-Type": "application/json"}, resp_body='{"ok":true}', run_id="run_cov85",
    )
    web_ops.persist_observation(
        store, tmp_cfg.flows_dir, target_id="tgt_cov85", actor="user_dead", method="GET",
        url="https://app.example.test/api/orders/1", req_headers={}, req_body=None,
        status=401, resp_headers={"Content-Type": "application/json"}, resp_body='{"error":"expired"}', run_id="run_cov85",
    )
    inv = web_cov.inventory_web_surface(store, "tgt_cov85")
    assert "user_dead" not in (inv["probed_actors_by_group"].get("/api/orders") or [])
    assert isinstance(inv.get("unread_total"), int)
    assert inv["unread_total"] >= len(inv["unread"])


def test_t85_9_race_pure_queue_ack_and_status_counts_and_report_lint_mask(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web(store, tmp_cfg, "tgt_rc85")
    run = _seed_run(store, "tgt_rc85", "web_deep", "run_rc85")
    store.upsert_session(
        SessionRecord(
            session_id="s_rc85", target_id="tgt_rc85", actor_profile="user_a",
            cookies_json='{"sid":"tok123456"}', headers_json="{}", jwt_raw=None, status="valid", updated_at=utc_now_iso(),
        )
    )
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    async def _fake_transport(_m: str, _u: str, _h: dict[str, str], _b: Any) -> dict[str, Any]:
        return {"status": 200, "headers": {"Content-Type": "application/json"}, "body": '{"status":"queued"}', "elapsed_ms": 5}

    gw.async_http_transport = _fake_transport  # type: ignore[method-assign]
    out = asyncio.run(
        web_race.execute_race_burst(
            gw,
            run,
            {
                "url": "https://app.example.test/api/export",
                "method": "POST",
                "actor": "user_a",
                "count": 4,
                "headers": {"Content-Type": "application/json"},
                "body": "{}",
            },
        )
    )
    assert out["ok"] is True, out
    assert not any(s.startswith("RACE_MULTI_SUCCESS") for s in out["signals"])
    ev_lines = [json.loads(l) for l in (tmp_cfg.var_dir / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    rb = [e for e in ev_lines if e.get("kind") == "race_burst"][-1]
    assert rb["status_counts"] == {"200": 4}

    # report_lint MUST mask matched raw secrets instead of echoing 80 raw chars
    fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMzQ1Njc4OTAifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    lint = lint_report_text(f"# Test\n\nAuthorization: Bearer {fake_jwt}\n")
    assert lint["ok"] is False
    for issue in lint["issues"]:
        assert fake_jwt not in str(issue.get("match") or "")
        assert "[REDACTED]" in str(issue.get("match") or "")


def test_t85_10_archive_transcript_scrub(tmp_path: Path) -> None:
    import importlib.util

    run_ctf_path = Path(__file__).resolve().parents[2] / "evals" / "bbarena-ctf" / "run_ctf.py"
    if not run_ctf_path.is_file():
        pytest.skip("gitignored evals/bbarena-ctf/run_ctf.py not present")
    spec = importlib.util.spec_from_file_location("run_ctf_t85", run_ctf_path)
    assert spec and spec.loader
    run_ctf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(run_ctf)

    src_tr = tmp_path / "raw.jsonl"
    dst_tr = tmp_path / "scrubbed.jsonl"
    raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2aWN0aW1fOTk5In0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    src_tr.write_text(
        json.dumps({"cmd": f"hb session set user_a --cookies-json '{{\"session\":\"supersecretcookieval123456\"}}'", "tok": raw_jwt}) + "\n",
        encoding="utf-8",
    )
    run_ctf._copy_and_scrub_archived_transcript(src_tr, dst_tr)
    assert stat.S_IMODE(dst_tr.stat().st_mode) == 0o600
    scrubbed_txt = dst_tr.read_text(encoding="utf-8")
    assert "supersecretcookieval123456" not in scrubbed_txt
    assert raw_jwt not in scrubbed_txt


def test_t85_10_no_cookies_json_advertised() -> None:
    # Verify zero stale `--cookies-json` advertisements in hunter skill, proxy hint, and web prompts spec
    repo = Path(__file__).resolve().parents[2]
    skill_text = (repo / "skills/bb-web-hunt/SKILL.md").read_text(encoding="utf-8")
    assert len(skill_text.splitlines()) <= 55
    assert "--cookies-json" not in skill_text
    assert "--cookies-json" not in (repo / "src/hackbot/surfaces/web/proxy.py").read_text(encoding="utf-8")
    assert "--cookies-json" not in (repo / "docs/specs/prompts-web.md").read_text(encoding="utf-8")
