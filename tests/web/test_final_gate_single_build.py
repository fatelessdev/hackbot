"""Regression tests for single-build final_gate handoff, per-build caching, and asyncio.to_thread offloading."""

from __future__ import annotations

import asyncio
import base64
import gzip
import inspect
import json
import threading
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import DAEMON_HARNESS, HackbotConfig
from hackbot.core.models import Observation, Run
from hackbot.core.store import HuntStore
from hackbot.core.util import hash_cap_token, utc_now_iso
from hackbot.runtime.orchestrator import Orchestrator
from hackbot.runtime.runner import Launcher
from hackbot.surfaces.web import jwt_proto, pipeline as web_pipe
from tests.conftest import make_program, make_target
from tests.runtime.test_orchestrator import FakeDaemon


def _fake_jwt(sub: str = "user_a") -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    pay = base64.urlsafe_b64encode(json.dumps({"sub": sub, "role": "member"}).encode()).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(b"sigbytes1234567890").rstrip(b"=").decode()
    return f"{hdr}.{pay}.{sig}"


def _write_flow(
    store: HuntStore,
    flows_dir: Path,
    target_id: str,
    flow_id: str,
    *,
    ts: str,
    path: str = "/api/items",
    method: str = "GET",
    status: int = 200,
    actor: str = "user_a",
    req_headers: dict[str, str] | None = None,
    req_body: str = "",
    resp_body: str = '{"ok":true}',
) -> Path:
    fpath = flows_dir / f"{flow_id}.json.gz"
    payload = {
        "flow_id": flow_id,
        "method": method,
        "url": f"https://app.example{path}",
        "actor": actor,
        "status": status,
        "request_headers": req_headers or {},
        "request_body": req_body,
        "response_headers": {"content-type": "application/json"},
        "response_body": resp_body,
    }
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        json.dump(payload, gz)
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=ts,
            target_id=target_id,
            actor_profile=actor,
            method=method,
            host="app.example",
            path_shape=path,
            status=status,
            body_len=len(resp_body.encode("utf-8")),
            body_hash="deadbeef",
            scope_status="in_scope",
            flow_file_ref=str(fpath),
            entities_json="{}",
        )
    )
    return fpath


def _seed_web_target_and_tiebreak(
    store: HuntStore,
    tmp_path: Path,
    *,
    target_id: str = "tgt_fg_sb",
) -> tuple[str, int, Path]:
    shared = tmp_path / f"shared_{target_id}"
    shared.mkdir(parents=True, exist_ok=True)
    flows_dir = tmp_path / f"flows_{target_id}"
    flows_dir.mkdir(parents=True, exist_ok=True)
    store.upsert_program(make_program(f"prg_{target_id}", handle=f"prog-{target_id}"))
    store.upsert_target(
        make_target(
            target_id,
            f"prg_{target_id}",
            surface_type="web",
            status="scouting",
            shared_folder=str(shared),
        )
    )
    rep_rid = f"run_rep_{target_id}"
    store.insert_run(
        Run(
            run_id=rep_rid,
            target_id=target_id,
            role="web_deep",
            harness="droid",
            model_id="test",
            model_family="deepseek",
            script_mode="on",
            status="done",
            cap_token_hash=hash_cap_token(f"tok_{rep_rid}"),
            started_at=utc_now_iso(),
            last_progress_at=utc_now_iso(),
        )
    )
    fid = f"flow_01SEED{target_id[-4:].upper()}00000001"
    _write_flow(
        store,
        flows_dir,
        target_id,
        fid,
        ts="2026-01-01T00:00:01Z",
        path="/api/orders/ord_deadbeef01",
        resp_body='{"id":"ord_deadbeef01","owner":"user_a"}',
    )
    cid = store.add_candidate(
        target_id=target_id,
        reporter=store.get_run(rep_rid),
        title="IDOR on /api/orders/{id}",
        locations=["GET /api/orders/{id}"],
        shipped_version="live",
        attacker_story="user_b reads user_a order ord_deadbeef01",
    )
    store.add_verdict(
        cand_id=cid,
        run=store.get_run(rep_rid),
        verdict="proved",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-639",
        reason="verified cross-tenant read",
        proof_artifacts_json=json.dumps({"proof_flows": [fid], "control_flows": []}),
    )
    store.set_candidate_status(cid, "tiebreak")
    return target_id, cid, flows_dir


@pytest.mark.parametrize(
    ("harness", "web_variant", "expected_label"),
    [
        ("droid", "var-04-solo", "solo"),
        ("droid", "var-08-relay", "relay"),
        ("droid", "template-1", ""),
        (next(iter(DAEMON_HARNESS.keys())), "var-04-solo", "solo"),
    ],
)
def test_dispatch_fresh_final_gate_and_launch_builds_once_off_event_loop(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    harness: str,
    web_variant: str,
    expected_label: str,
) -> None:
    cfg = replace(tmp_cfg, web_variant=web_variant, final_gate=(harness, "gemini-test"))
    tid, cid, _ = _seed_web_target_and_tiebreak(store, tmp_path, target_id=f"tgt_{harness}_{web_variant}".replace("-", "_"))
    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=cfg, target_ids=[tid])

    calls: list[dict[str, Any]] = []
    main_tid = threading.get_ident()
    orig_prepare = web_pipe.prepare_final_gate_candidate

    def _spy_prepare(*args: Any, **kwargs: Any) -> str:
        calls.append({"thread_id": threading.get_ident(), "label": web_pipe.final_gate_variant_label(args[1])})
        return orig_prepare(*args, **kwargs)

    monkeypatch.setattr(web_pipe, "prepare_final_gate_candidate", _spy_prepare)

    gzip_opens: list[str] = []
    orig_gzip_open = gzip.open

    def _spy_gzip_open(filename: Any, *args: Any, **kwargs: Any) -> Any:
        gzip_opens.append(str(filename))
        return orig_gzip_open(filename, *args, **kwargs)

    monkeypatch.setattr(gzip, "open", _spy_gzip_open)

    # 1. Dispatch assigns current_cand_id without building evidence pack or opening any gzip archives
    web_pipe.dispatch_fresh_final_gate(orch, tid, [store.get_candidate(cid)])
    fg = store.live_run(tid, "final_gate")
    assert fg is not None
    assert int(fg["current_cand_id"]) == cid
    assert len(calls) == 0, "dispatch_fresh_final_gate must not eagerly build the evidence pack"
    assert len(gzip_opens) == 0, "dispatch_fresh_final_gate must not decompress any flow archives"

    # 2. Flushing launches the run and builds the evidence pack exactly once in a worker thread
    asyncio.run(orch.flush())
    assert len(calls) == 1, f"expected prepare_final_gate_candidate to run once, got {len(calls)}"
    assert calls[0]["thread_id"] != main_tid, "prepare_final_gate_candidate must run via asyncio.to_thread"
    assert calls[0]["label"] == expected_label

    fg_after = store.get_run(str(fg["run_id"]))
    assert fg_after["chat_id"]
    first_prompt = daemon.chats[str(fg_after["chat_id"])]["prompt"]
    assert "## Assigned Candidate" in first_prompt
    if expected_label:
        assert f"Final Gate review for {expected_label} candidate {cid}" in first_prompt
    else:
        assert f"Final gate review for proved candidate {cid}" in first_prompt


def test_orchestrator_replace_final_gate_builds_once_during_flush(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tid, cid, _ = _seed_web_target_and_tiebreak(store, tmp_path, target_id="tgt_fg_replace")
    daemon = FakeDaemon()
    orch = Orchestrator(store, daemon, config=tmp_cfg, target_ids=[tid])

    # Create and launch an initial final_gate run holding cid
    fg1 = orch.new_run(tid, "final_gate")
    store.set_current_cand(str(fg1["run_id"]), cid)
    asyncio.run(orch.flush())
    fg1 = store.get_run(str(fg1["run_id"]))
    assert int(fg1["current_cand_id"]) == cid

    # Now instrument prepare_final_gate_candidate and rotate the stalled run
    calls: list[int] = []
    main_tid = threading.get_ident()
    orig_prepare = web_pipe.prepare_final_gate_candidate

    def _spy_prepare(*args: Any, **kwargs: Any) -> str:
        calls.append(threading.get_ident())
        return orig_prepare(*args, **kwargs)

    monkeypatch.setattr(web_pipe, "prepare_final_gate_candidate", _spy_prepare)

    asyncio.run(orch.replace(fg1, "stalled after nudge"))

    assert len(calls) == 1, f"Orchestrator.replace must build evidence pack once, got {len(calls)}"
    assert calls[0] != main_tid, "replacement launch must offload prepare_final_gate_candidate via asyncio.to_thread"
    fg2 = store.live_run(tid, "final_gate")
    assert fg2 is not None and str(fg2["run_id"]) != str(fg1["run_id"])
    assert int(fg2["current_cand_id"]) == cid


def test_evidence_pack_caches_flows_pubkeys_verdicts_and_exits_lineage_early(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tid, cid, flows_dir = _seed_web_target_and_tiebreak(store, tmp_path, target_id="tgt_fg_cache")
    rep_rid = f"run_rep_{tid}"
    token = _fake_jwt("user_a")
    obj_id = "ord_deadbeef01"

    # Create 12 cited flows (6 proof + 6 control), each carrying a JWT and the tracked object ID
    proof_fids: list[str] = []
    control_fids: list[str] = []
    for idx in range(12):
        fid = f"flow_01CITED00000000000{idx:02d}"
        _write_flow(
            store,
            flows_dir,
            tid,
            fid,
            ts=f"2026-01-01T00:01:{idx:02d}Z",
            path=f"/api/orders/{obj_id}",
            req_headers={"Authorization": f"Bearer {token}"},
            resp_body=json.dumps({"id": obj_id, "idx": idx, "padding": "x" * 120}),
        )
        if idx < 6:
            proof_fids.append(fid)
        else:
            control_fids.append(fid)

    # Create 40 related non-cited flows matching obj_id (exceeds 25 related_entity_flows and 12 lineage entries)
    for idx in range(40):
        fid = f"flow_01RELAT00000000000{idx:02d}"
        _write_flow(
            store,
            flows_dir,
            tid,
            fid,
            ts=f"2026-01-01T00:02:{idx:02d}Z",
            path=f"/api/orders/{obj_id}/events",
            resp_body=json.dumps({"order_id": obj_id, "event": idx, "padding": "y" * 120}),
        )

    # Create 60 trailing unrelated 2xx flows (also serve as fallback 2xx candidates for JWT pubkey scan)
    trailing_fids: list[str] = []
    for idx in range(60):
        fid = f"flow_01TRAIL00000000000{idx:02d}"
        trailing_fids.append(fid)
        _write_flow(
            store,
            flows_dir,
            tid,
            fid,
            ts=f"2026-01-01T00:03:{idx:02d}Z",
            path=f"/api/catalog/{idx}",
            resp_body=json.dumps({"item": idx, "padding": "z" * 120}),
        )

    # Update candidate's verdict to reference all 12 cited flows
    store.add_verdict(
        cand_id=cid,
        run=store.get_run(rep_rid),
        verdict="proved",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-639",
        reason="full cited flows",
        proof_artifacts_json=json.dumps({"proof_flows": proof_fids, "control_flows": control_fids}),
    )

    # Create an overlapping sibling candidate sharing flows and object IDs
    sib_cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run(rep_rid),
        title="Sibling order leak",
        locations=["GET /api/orders/{id}"],
        shipped_version="live",
        attacker_story="sibling candidate",
    )
    store.add_verdict(
        cand_id=sib_cid,
        run=store.get_run(rep_rid),
        verdict="proved",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
        cwe="CWE-639",
        reason="sibling verdict",
        proof_artifacts_json=json.dumps({"proof_flows": proof_fids[:3], "control_flows": []}),
    )

    # Instrument gzip.open, resolve_target_pubkeys, and store.list_verdicts
    open_counts: Counter[str] = Counter()
    orig_gzip_open = gzip.open

    def _counting_gzip_open(filename: Any, *args: Any, **kwargs: Any) -> Any:
        open_counts[str(filename)] += 1
        return orig_gzip_open(filename, *args, **kwargs)

    monkeypatch.setattr(gzip, "open", _counting_gzip_open)

    pubkey_resolve_calls = 0
    orig_resolve_pubkeys = jwt_proto.resolve_target_pubkeys

    def _counting_resolve_pubkeys(*args: Any, **kwargs: Any) -> Any:
        nonlocal pubkey_resolve_calls
        pubkey_resolve_calls += 1
        return orig_resolve_pubkeys(*args, **kwargs)

    monkeypatch.setattr(jwt_proto, "resolve_target_pubkeys", _counting_resolve_pubkeys)

    verdict_calls: Counter[int] = Counter()
    orig_list_verdicts = store.list_verdicts

    def _counting_list_verdicts(cand_id_arg: int) -> Any:
        verdict_calls[int(cand_id_arg)] += 1
        return orig_list_verdicts(cand_id_arg)

    monkeypatch.setattr(store, "list_verdicts", _counting_list_verdicts)

    fg_notes = tmp_path / "fg_notes"
    fg_notes.mkdir(parents=True, exist_ok=True)
    rep_file = fg_notes / f"report-{cid}.md"
    rep_file.write_text("# Report\n\nCVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N\n", encoding="utf-8")

    pack_path, overlaps = web_pipe._build_final_gate_evidence_pack(
        store, tid, store.get_candidate(cid), rep_file, proof_fids, control_fids, fg_notes
    )
    pack = json.loads(pack_path.read_text(encoding="utf-8"))

    # 1. Zero duplicate gzip opens for any archive across the entire build
    dupes = {k: v for k, v in open_counts.items() if v > 1}
    assert not dupes, f"expected each flow archive to be opened at most once, found duplicates: {dupes}"

    # 2. JWT fallback pubkeys resolved exactly once across all 12 cited JWT flows
    assert pubkey_resolve_calls == 1, f"expected 1 pubkey resolution across 12 JWT flows, got {pubkey_resolve_calls}"
    assert len(pack["jwt_inspections"]) == 12

    # 3. store.list_verdicts called once for the overlapping sibling candidate
    assert verdict_calls[sib_cid] == 1, f"expected 1 list_verdicts call for sibling {sib_cid}, got {verdict_calls[sib_cid]}"
    assert len(overlaps) == 1 and overlaps[0]["cand_id"] == sib_cid

    # 4. Lineage loop exited early once related_entity_flows (25) and value_lineage (12) saturated:
    #    the earliest 20 trailing flows (neither in the top-40 newest 2xx pubkey scan nor needed for lineage) were never opened!
    assert len(pack["related_entity_flows"]) == 25
    assert len(pack["value_lineage"][obj_id]) == 12
    unopened_early_trailing = [
        fid for fid in trailing_fids[:20] if str(flows_dir / f"{fid}.json.gz") not in open_counts
    ]
    assert len(unopened_early_trailing) == 20, "expected lineage early exit to skip trailing flows past saturation"

    # 5. Backward-compatible direct inspect_flow_jwts call still works without new optional kwargs
    direct_res = jwt_proto.inspect_flow_jwts(store, tid, proof_fids[0])
    assert direct_res["ok"] is True
    assert direct_res["jwt_count"] == 1


def test_route_describe_covers_held_and_final_gate_label_comes_from_cfg(tmp_cfg: HackbotConfig) -> None:
    from hackbot.runtime import pipeline as rt_pipe

    assert rt_pipe.Route("held", "final_gate", needs_report=True).describe() == "held for the Operator's review"
    assert "label" not in inspect.signature(web_pipe.dispatch_fresh_final_gate).parameters
    assert "label" not in inspect.signature(web_pipe.prepare_final_gate_candidate).parameters
