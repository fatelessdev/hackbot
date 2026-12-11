"""Deterministic offline regression suite for Stage 3 final_gate isolation and launch-time dispatch."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation, Run
from hackbot.core.paths import notes_path
from hackbot.core.store import HuntStore
from hackbot.core.util import hash_cap_token, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.runtime.runner import Launcher
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web import pipeline as web_pipe
from tests.runtime.test_orchestrator import FakeDaemon, tick
from tests.seed import seed_run, seed_web_target


def _seed_tiebreak_candidate(
    store: HuntStore,
    tid: str,
    reporter_run_id: str,
    *,
    title: str,
    location: str,
    proof_flow: str,
    control_flow: str,
    draft_md: str,
) -> int:
    for fid, actor, status in ((proof_flow, "user_b", 200), (control_flow, "user_a", 403)):
        store.insert_observation(
            Observation(
                flow_id=fid,
                ts=utc_now_iso(),
                target_id=tid,
                actor_profile=actor,
                host="app.example.test",
                method="GET",
                path_shape=location.split(" ", 1)[-1],
                status=status,
                content_type="application/json",
                body_hash=f"hash_{fid}",
                body_len=24,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )
    reporter = store.get_run(reporter_run_id)
    cid = store.add_candidate(
        target_id=tid,
        reporter=reporter,
        title=title,
        locations=[location],
        shipped_version="live",
        attacker_story=f"Exploit story for {title}",
    )
    store.add_verdict(
        cand_id=cid,
        run=reporter,
        verdict="proved",
        reason=f"Verified {title}",
        proof_artifacts_json=json.dumps({"proof_flows": [proof_flow], "control_flows": [control_flow]}),
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-639",
    )
    store.set_draft(cand_id=cid, run_id=reporter_run_id, title=title, markdown=draft_md)
    store.set_candidate_status(cid, "tiebreak")
    return cid


def test_final_gate_per_run_notes_zero_shared_mount_and_isolated_verdict_report(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)

    n1 = notes_path(tmp_cfg, tid, "final_gate", run_id="run_fg_1")
    n2 = notes_path(tmp_cfg, tid, "final_gate", run_id="run_fg_2")
    assert n1 == tmp_cfg.work_dir / tid / "notes" / "final_gate" / "run_fg_1"
    assert n2 == tmp_cfg.work_dir / tid / "notes" / "final_gate" / "run_fg_2"
    assert n1 != n2

    drv = driver_for("web")
    sb1 = drv.role_sandbox(tmp_cfg, store, tid, "final_gate", run_id="run_fg_1")
    sb2 = drv.role_sandbox(tmp_cfg, store, tid, "final_gate", run_id="run_fg_2")
    assert sb1["readOnlyRoots"] == []
    assert sb1["writableRoots"] == [str(n1)]
    assert sb2["readOnlyRoots"] == []
    assert sb2["writableRoots"] == [str(n2)]

    # Seed reporter + tiebreak candidate and two isolated final_gate runs
    seed_run(store, run_id="run_deep_iso", target_id=tid, role="web_deep")
    cid = _seed_tiebreak_candidate(
        store,
        tid,
        "run_deep_iso",
        title="Cross-tenant invoice read",
        location="GET /api/v1/invoices/{id}",
        proof_flow="flow_iso_p1",
        control_flow="flow_iso_c1",
        draft_md="# Cross-tenant invoice read\n\nObserved flow_iso_p1 vs flow_iso_c1.",
    )
    tok1 = "cap_run_fg_1"
    tok2 = "cap_run_fg_2"
    for rid, tok in (("run_fg_1", tok1), ("run_fg_2", tok2)):
        store.insert_run(
            Run(
                run_id=rid,
                target_id=tid,
                role="final_gate",
                harness="acp.daemon-droid",
                model_id="gemini-4-neon-high",
                model_family="google",
                script_mode="off",
                cap_token_hash=hash_cap_token(tok),
                status="running",
                started_at=utc_now_iso(),
                last_progress_at=utc_now_iso(),
            )
        )

    web_pipe.prepare_final_gate_candidate(store, tmp_cfg, tid, store.get_candidate(cid), store.get_run("run_fg_1"))
    rep1 = n1 / f"report-{cid}.md"
    # Physical pre-prior blindness: draft report stays withheld until final_gate records its independent prior.
    assert not rep1.exists()
    assert not (n2 / f"report-{cid}.md").exists()

    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    pr1 = gw.handle_rpc(
        {
            "token": tok1,
            "op": "prior",
            "cand_id": cid,
            "stance": "real",
            "severity": "medium",
            "view": "Independent reading of raw proof and control flows confirms cross-tenant read on export.",
        }
    )
    assert pr1["ok"] is True
    assert rep1.is_file()
    assert not (n2 / f"report-{cid}.md").exists()
    # run_fg_2 cannot submit run_fg_1's report path
    bad_v = gw.handle_rpc(
        {
            "token": tok2,
            "op": "verdict",
            "cand_id": cid,
            "verdict": "proved",
            "reason": "Cross-run report path must be rejected",
            "proof_flows": ["flow_iso_p1"],
            "control_flows": ["flow_iso_c1"],
            "severity": "medium",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-639",
            "report": str(rep1),
            "file": "approve",
        }
    )
    assert bad_v["ok"] is False and "notes folder" in str(bad_v.get("error", ""))

    # run_fg_1 succeeds with --report inside its own isolated folder
    ok_v = gw.handle_rpc(
        {
            "token": tok1,
            "op": "verdict",
            "cand_id": cid,
            "verdict": "proved",
            "reason": "Verified strictly from raw flows",
            "proof_flows": ["flow_iso_p1"],
            "control_flows": ["flow_iso_c1"],
            "severity": "medium",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-639",
            "report": str(rep1),
            "file": "approve",
        }
    )
    assert ok_v["ok"] is True, ok_v


def test_final_gate_excluded_from_precompact_hook_compact_brief_op_and_steer_scan(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    (shared / "proxy.json").write_text(
        json.dumps({"proxy_url": "http://127.0.0.1:18080", "ca_bundle": str(shared / "proxy-ca-bundle.pem")}),
        encoding="utf-8",
    )
    # Long policy text to verify final_gate policy_file is written inside its own notes folder, not shared/
    long_pol = "Rule: Never test production billing.\n" + ("Additional program guideline sentence. " * 200)
    store.conn.execute("UPDATE programs SET policy_text=? WHERE program_id=?", (long_pol, prog))
    store.conn.commit()

    captured: list[dict[str, Any]] = []

    class _FakeIpc:
        async def create_chat(self, _proj, cwd, _harness, _model, _r, prompt, **kw):
            captured.append({"cwd": cwd, "prompt": prompt, "ds": dict(kw.get("droid_session") or {})})
            return {"chatId": f"chat_cb_{len(captured)}"}

        async def list_sessions(self):
            return []

    launcher = Launcher(store, _FakeIpc(), tmp_cfg)
    deep_run, deep_tok = launcher.new_run(tid, "web_deep", "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash")
    fg_run, fg_tok = launcher.new_run(tid, "final_gate", "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash")
    asyncio.run(launcher.launch(store.get_run(str(deep_run["run_id"])), deep_tok))
    asyncio.run(launcher.launch(store.get_run(str(fg_run["run_id"])), fg_tok))

    assert len(captured) == 2
    deep_cap, fg_cap = captured[0], captured[1]
    assert "hbPreCompactHook" in deep_cap["ds"]
    assert "hbPreCompactHook" not in fg_cap["ds"]
    assert fg_cap["ds"]["hbSandbox"]["readOnlyRoots"] == []
    fg_notes_dir = notes_path(tmp_cfg, tid, "final_gate", run_id=str(fg_run["run_id"]))
    assert (fg_notes_dir / "program-policy.md").is_file()
    assert str(shared / "program-policy.md") not in fg_cap["prompt"]
    assert str(fg_notes_dir / "program-policy.md") in fg_cap["prompt"]

    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    res_deep = gw.handle_rpc({"token": deep_tok, "op": "compact_brief"})
    res_fg = gw.handle_rpc({"token": fg_tok, "op": "compact_brief"})
    assert res_deep["ok"] is True
    assert res_fg["ok"] is False and "final_gate" in str(res_fg.get("error", "")).lower()

    # HuntStore.compact_brief ignores final_gate transcripts when scraping OPERATOR_STEER
    sid_deep = "sess-hunter-steer"
    sid_fg = "sess-fg-steer"
    store.set_run_session(str(deep_run["run_id"]), session_id=sid_deep)
    store.set_run_session(str(fg_run["run_id"]), session_id=sid_fg)
    sess_dir = tmp_cfg.droid_sessions_dir / "proj-iso"
    sess_dir.mkdir(parents=True, exist_ok=True)
    for sid, steer_text in (
        (sid_deep, "HUNTER_ONLY_STEER_KEEP_ME"),
        (sid_fg, "FINAL_GATE_PRIVATE_STEER_NEVER_LEAK"),
    ):
        (sess_dir / f"{sid}.jsonl").write_text(
            "\n".join(
                [
                    json.dumps({"type": "session_start"}),
                    json.dumps({"message": {"role": "user", "content": "L2"}}),
                    json.dumps({"message": {"role": "user", "content": "L3"}}),
                    json.dumps({"message": {"role": "user", "content": steer_text}}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
    brief = store.compact_brief(tid)
    assert "OPERATOR_STEER: HUNTER_ONLY_STEER_KEEP_ME" in brief
    assert "FINAL_GATE_PRIVATE_STEER_NEVER_LEAK" not in brief


def test_dispatch_then_launch_prepares_evidence_pack_and_same_family_event_once(
    store: HuntStore, tmp_cfg: HackbotConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)

    store.insert_run(
        Run(
            run_id="run_deep_sf",
            target_id=tid,
            role="web_deep",
            harness="acp.daemon-droid",
            model_id="custom:opencode-go-deepseek-v4.1-flash",
            model_family="deepseek",
            script_mode="off",
            cap_token_hash=hash_cap_token("tok_deep_sf"),
            status="running",
            started_at=utc_now_iso(),
            last_progress_at=utc_now_iso(),
        )
    )
    cid = _seed_tiebreak_candidate(
        store,
        tid,
        "run_deep_sf",
        title="Same-family BOLA",
        location="GET /api/v1/accounts/{id}",
        proof_flow="flow_sf_p1",
        control_flow="flow_sf_c1",
        draft_md="# Same-family BOLA\n\nObserved flow_sf_p1.",
    )

    build_calls = 0
    orig_build = web_pipe._build_final_gate_evidence_pack

    def _counted_build(*args: Any, **kwargs: Any) -> Any:
        nonlocal build_calls
        build_calls += 1
        return orig_build(*args, **kwargs)

    monkeypatch.setattr(web_pipe, "_build_final_gate_evidence_pack", _counted_build)

    class _FakeIpc:
        async def create_chat(self, _proj, _cwd, _harness, _model, _r, _prompt, **_kw):
            return {"chatId": "chat_sf_1"}

        async def list_sessions(self):
            return []

    launcher = Launcher(store, _FakeIpc(), tmp_cfg)
    tokens: dict[str, str] = {}

    class _DispatchOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.outbox: list[tuple[str, str, str]] = []

        def idle(self, _run: Any) -> bool:
            return True

        def new_run(self, target_id: str, role: str) -> Any:
            run, tok = launcher.new_run(target_id, role, "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash")
            tokens[str(run["run_id"])] = tok
            return run

    orch = _DispatchOrch()
    web_pipe.dispatch_fresh_final_gate(orch, tid, [store.get_candidate(cid)])
    assert build_calls == 0

    fg_live = store.live_run(tid, "final_gate")
    assert fg_live is not None and int(fg_live["current_cand_id"]) == cid
    asyncio.run(launcher.launch(fg_live, tokens[str(fg_live["run_id"])]))
    assert build_calls == 1

    ev_lines = [
        json.loads(ln)
        for ln in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    sf_events = [e for e in ev_lines if e.get("kind") == "final_gate_same_family"]
    assert len(sf_events) == 1
    assert sf_events[0]["cand_id"] == cid
    assert sf_events[0]["fg_run_id"] == str(fg_live["run_id"])


def test_prepare_final_gate_candidate_overwrites_stale_report_from_sqlite_draft(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)

    seed_run(store, run_id="run_deep_ow", target_id=tid, role="web_deep")
    fg_tok = seed_run(store, run_id="run_fg_ow", target_id=tid, role="final_gate")
    clean_draft = "# Clean Draft From SQLite\n\nAuthoritative proof body."
    cid = _seed_tiebreak_candidate(
        store,
        tid,
        "run_deep_ow",
        title="Clean Draft From SQLite",
        location="GET /api/v1/export",
        proof_flow="flow_ow_p1",
        control_flow="flow_ow_c1",
        draft_md=clean_draft,
    )

    fg_notes = notes_path(tmp_cfg, tid, "final_gate", run_id="run_fg_ow")
    fg_notes.mkdir(parents=True, exist_ok=True)
    rep_file = fg_notes / f"report-{cid}.md"
    rep_file.write_text("# STALE CORRUPTED DRAFT FROM EARLIER ATTEMPT\n", encoding="utf-8")

    web_pipe.prepare_final_gate_candidate(store, tmp_cfg, tid, store.get_candidate(cid), store.get_run("run_fg_ow"))
    assert not rep_file.exists(), "stale report must be scrubbed before hb prior"
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    pr = gw.handle_rpc(
        {
            "token": fg_tok,
            "op": "prior",
            "cand_id": cid,
            "stance": "real",
            "severity": "medium",
            "view": "Independent reading of raw proof and control flows confirms clean export issue.",
        }
    )
    assert pr["ok"] is True
    assert rep_file.read_text(encoding="utf-8") == clean_draft


def test_final_gate_rotation_cap_is_per_candidate_not_target_wide(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    seed_run(store, run_id="run_deep_rot", target_id=tid, role="web_deep")
    store.update_run_status("run_deep_rot", "done", ended=True)

    cid1 = _seed_tiebreak_candidate(
        store,
        tid,
        "run_deep_rot",
        title="Candidate One",
        location="GET /api/v1/one",
        proof_flow="flow_rot_p1",
        control_flow="flow_rot_c1",
        draft_md="# Candidate One\n\nObserved flow_rot_p1.",
    )
    cid2 = _seed_tiebreak_candidate(
        store,
        tid,
        "run_deep_rot",
        title="Candidate Two",
        location="GET /api/v1/two",
        proof_flow="flow_rot_p2",
        control_flow="flow_rot_c2",
        draft_md="# Candidate Two\n\nObserved flow_rot_p2.",
    )

    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid], notifier=lambda *a: None)

    # Candidate 1: first rotation succeeds
    fg1 = orch.new_run(tid, "final_gate")
    store.set_current_cand(str(fg1["run_id"]), cid1)
    tick(orch)
    fg1 = store.get_run(str(fg1["run_id"]))
    asyncio.run(orch.replace(fg1, "stalled on cand 1 attempt 1"))
    assert store.get_target(tid)["status"] == "scouting"
    assert store.count_frontier_restarts(tid, "final_gate", cand_id=cid1) == 1
    assert store.count_frontier_restarts(tid, "final_gate", cand_id=cid2) == 0

    fg1_retry = store.live_run(tid, "final_gate")
    assert fg1_retry is not None and str(fg1_retry["run_id"]) != str(fg1["run_id"])
    assert int(fg1_retry["current_cand_id"]) == cid1

    # Candidate 1: second rotation pauses the target
    asyncio.run(orch.replace(fg1_retry, "stalled on cand 1 attempt 2"))
    assert store.get_target(tid)["status"] == "paused"
    assert store.live_run(tid, "final_gate") is None

    # Resume target and judge Candidate 2: its first rotation MUST succeed despite Candidate 1's earlier rotation
    store.update_target_status(tid, "scouting")
    fg2 = orch.new_run(tid, "final_gate")
    store.set_current_cand(str(fg2["run_id"]), cid2)
    tick(orch)
    fg2 = store.get_run(str(fg2["run_id"]))
    asyncio.run(orch.replace(fg2, "stalled on cand 2 attempt 1"))
    assert store.get_target(tid)["status"] == "scouting"
    assert store.count_frontier_restarts(tid, "final_gate", cand_id=cid2) == 1
    fg2_retry = store.live_run(tid, "final_gate")
    assert fg2_retry is not None and str(fg2_retry["run_id"]) != str(fg2["run_id"])
    assert int(fg2_retry["current_cand_id"]) == cid2
