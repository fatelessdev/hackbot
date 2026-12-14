"""T4.2 tests: WebSurfaceDriver (Stage 0 prepare + surface-dossier.md + unknowns[], validate_proof),
Soft Web Surface Coverage hook, Settled Target Ledger (primitive_summary=NULL excluded!),
Plane B Opus -> Fresh Neon final_gate routing, lazy dispatch, and Neon 1-turn ideation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, utc_now_iso
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web.pipeline import (
    build_neon_ideation_prompt,
    candidate_priority_key,
    dispatch_web_target,
    parse_neon_ideation_response,
    record_web_verdict,
    render_settled_ledger,
    settled_target_ledger,
    should_spawn_chainer,
)
from tests.seed import seed_run, seed_web_target


def _obs(store: HuntStore, tid: str, *, flow_id: str, host: str = "api.example.com", path: str = "/api/v1/orders", actor: str = "user_a", status: int = 200) -> str:
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile=actor,
            host=host,
            method="GET",
            path_shape=path,
            status=status,
            content_type="application/json",
            body_hash="abc",
            body_len=42,
            flow_file_ref="/tmp/dummy.json.gz",
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )
    return flow_id


def test_web_driver_prepare_compiles_dossier_with_unknowns_and_validates_proof(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _prog, tid = seed_web_target(store)
    drv = driver_for("web")

    prep = drv.prepare(tmp_cfg, store, tid)
    dossier = Path(prep["dossier_path"])
    assert dossier.is_file()
    text = dossier.read_text(encoding="utf-8")
    assert len(text.splitlines()) <= 250
    assert "Explicit `unknowns[]`" in text
    assert "api.example.com" in text

    # Seed verified proof flow, negative control flow, OOB hit, and screenshot artifact
    _obs(store, tid, flow_id="flow_proof_1", actor="user_b")
    _obs(store, tid, flow_id="flow_ctrl_1", actor="user_a", status=403)
    seed_run(store, run_id="run_deep", target_id=tid, role="web_deep")
    probe_id = store.add_oob_probe(target_id=tid, run_id="run_deep", canary_host="p1.oast.fun", label="ssrf")
    hit_id = store.add_oob_hit(probe_id=probe_id, target_id=tid, protocol="http", remote_ip="198.51.100.5", raw_request="GET / HTTP/1.1")
    notes_dir = tmp_cfg.work_dir / tid / "notes" / "web_deep"
    notes_dir.mkdir(parents=True, exist_ok=True)
    shot = notes_dir / "xss.png"
    shot.write_bytes(b"PNG")

    run_deep = store.get_run("run_deep")
    cid = store.add_candidate(
        target_id=tid,
        reporter=run_deep,
        title="Cross-tenant order read",
        locations=["GET /api/v1/orders/{id}"],
        shipped_version="live",
        attacker_story="user_b reads user_a order",
    )
    cand = store.get_candidate(cid)

    # 1. Fabricated flow_id is strictly rejected!
    with pytest.raises(ValueError, match="not found in gateway observations"):
        drv.validate_proof(
            tmp_cfg,
            store,
            run_deep,
            cand,
            {
                "proof_flows": ["flow_fabricated_999"],
                "control_flows": ["flow_ctrl_1"],
                "severity": "medium",
                "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                "cwe": "CWE-639",
            },
        )

    # 2. Prose-only proof (no flows/OOB/artifacts) is strictly rejected!
    with pytest.raises(ValueError, match="prose-only proofs refused"):
        drv.validate_proof(
            tmp_cfg,
            store,
            run_deep,
            cand,
            {"control_flows": ["flow_ctrl_1"], "severity": "medium", "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-639"},
        )

    # 3. Missing negative control AND no_control_reason is rejected!
    with pytest.raises(ValueError, match="negative control"):
        drv.validate_proof(
            tmp_cfg,
            store,
            run_deep,
            cand,
            {"proof_flows": ["flow_proof_1"], "severity": "medium", "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-639"},
        )

    # 4. Valid gateway-backed proof passes and serializes proof_artifacts_json!
    valid = drv.validate_proof(
        tmp_cfg,
        store,
        run_deep,
        cand,
        {
            "proof_flows": ["flow_proof_1"],
            "control_flows": ["flow_ctrl_1"],
            "oob_hits": [hit_id],
            "artifacts": [str(shot)],
            "severity": "medium",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-639",
            "origin_tag": "opus_deep",
        },
    )
    pa = json.loads(valid["proof_artifacts_json"])
    assert pa["proof_flows"] == ["flow_proof_1"] and pa["oob_hits"] == [hit_id] and pa["artifacts"] == [str(shot)]
    assert valid["cwe"] == "CWE-639" and valid["origin_tag"] == "opus_deep"


def test_soft_web_coverage_hook_filters_static_blocks_once_then_logs_gaps(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    pid, tid = seed_web_target(store)
    prog = store.get_program(pid)
    drv = driver_for("web")
    drv.prepare(tmp_cfg, store, tid)

    store.merge_twin_sidecar(str(prog["program_id"]), "hosts", ["api.example.com", "admin.example.com"])
    store.merge_twin_sidecar(
        str(prog["program_id"]),
        "routes",
        ["/api/v1/orders/123", "/api/v1/billing/invoices", "/static/app.css", "/assets/logo.png", "/healthz"],
    )
    store.save_session(tid, "user_a", cookies={"sid": "a"}, headers={})
    store.save_session(tid, "user_b", cookies={"sid": "b"}, headers={})
    # Only probed user_a on /api/v1/orders; admin.example.com, /api/v1/billing/invoices, and user_b on /api/v1/orders remain untouched!
    _obs(store, tid, flow_id="flow_cov1", host="api.example.com", path="/api/v1/orders/:num", actor="user_a")

    # First stop: soft advisory blocks once, naming untouched host/route/route_actor (and IGNORING .css/.png/healthz!)
    first = drv.coverage_check(tmp_cfg, store, tid)
    assert first["block"] is True and first["advisory"] is True
    assert "host:admin.example.com" in first["unread"]
    assert "route:/api/v1/billing/invoices" in first["unread"]
    assert "route_actor:/api/v1/orders@user_b" in first["unread"]
    assert not any(x.endswith((".css", ".png", "healthz")) for x in first["unread"])

    # Second stop: allows ending and writes remaining gaps into targets.coverage_gaps_json
    second = drv.coverage_check(tmp_cfg, store, tid)
    assert second["block"] is False
    gaps = json.loads(store.get_target(tid)["coverage_gaps_json"])
    assert "host:admin.example.com" in gaps["unread"]


def test_web_pipeline_routing_settled_ledger_filtering_lazy_dispatch_and_neon_ideation(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    drv = driver_for("web")
    drv.prepare(tmp_cfg, store, tid)
    shared = Path(store.get_target(tid)["shared_folder"])

    seed_run(store, run_id="run_broad", target_id=tid, role="web_broad")
    seed_run(store, run_id="run_deep", target_id=tid, role="web_deep")
    seed_run(store, run_id="run_ver", target_id=tid, role="verifier")

    # 1. Plane B Opus `web_deep` proved candidate skips self-verification -> straight to `tiebreak` (Fresh Neon final_gate)!
    c_deep = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_deep"),
        title="BOLA on billing export",
        locations=["POST /api/v1/billing/export"],
        shipped_version="live",
        attacker_story="CANARY_LEAK on user_b export",
    )
    _msg, route = record_web_verdict(
        store,
        store.get_run("run_deep"),
        c_deep,
        "proved",
        "Verified cross-tenant canary read-back",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-639",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_1"], "control_flows": ["flow_2"]}),
        origin_tag="opus_deep",
    )
    assert route.status == "tiebreak"
    assert store.get_candidate(c_deep)["status"] == "tiebreak"

    # 2. Verifier drops a HALLUCINATED Flash candidate with primitive_summary=NULL -> MUST NOT enter Settled Ledger!
    c_fp = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_broad"),
        title="Hallucinated XSS",
        locations=["GET /search"],
        shipped_version="live",
        attacker_story="Reflected input (actually escaped)",
    )
    store.set_current_cand("run_ver", c_fp)
    record_web_verdict(store, store.get_run("run_ver"), c_fp, "drop", "HTML-escaped; not real", drop_rule="intended")

    # 3. Verifier drops a REAL sub-bar primitive WITH primitive_summary -> MUST enter Settled Ledger!
    c_prim = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_broad"),
        title="Unauthenticated user UUID leak",
        locations=["GET /api/public/profile"],
        shipped_version="live",
        attacker_story="Exposes internal UUIDs",
    )
    store.set_current_cand("run_ver", c_prim)
    record_web_verdict(
        store,
        store.get_run("run_ver"),
        c_prim,
        "drop",
        "Real UUID leak but below bar alone",
        drop_rule="bar",
        primitive_summary="GET /api/public/profile leaks internal org/user UUIDs (flow_uuid1)",
    )

    # Park a VERIFIED(flow_id) primitive + an unverified noisy line in shared/primitives.md
    (shared / "primitives.md").write_text(
        "- VERIFIED(flow_cors99) CORS reflects arbitrary Origin with credentials on /api/v1/me\n"
        "- unverified guess without flow id should be ignored\n",
        encoding="utf-8",
    )

    ledger = settled_target_ledger(store, tid)
    ids = {e["cand_id"] for e in ledger}
    assert c_deep in ids and c_prim in ids and c_fp not in ids

    path, meta = render_settled_ledger(store, tmp_cfg, tid)
    content = path.read_text(encoding="utf-8")
    assert len(content.splitlines()) <= 150
    assert "Hallucinated XSS" not in content
    assert "GET /api/public/profile leaks internal org/user UUIDs" in content
    assert "VERIFIED(flow_cors99)" in content
    assert "unverified guess" not in content
    assert should_spawn_chainer(store, tmp_cfg, tid) is True

    # 4. Optional Neon 1-turn ideation prompt + JSON parser
    prompt = build_neon_ideation_prompt(store, tmp_cfg, tid)
    assert prompt is not None and "Do NOT run live probes" in prompt
    parsed = parse_neon_ideation_response(
        '```json\n[{"title": "UUID leak -> BOLA export chain", "chain_of": [1, 3], "endpoints": ["/api/public/profile", "/api/v1/billing/export"], "attack_steps": ["fetch UUID", "call export"], "expected_proof": "CANARY_LEAK"}]\n```'
    )
    assert len(parsed) == 1 and parsed[0]["chain_of"] == [1, 3]

    # 5. Priority queue ranks OOB/CANARY_LEAK ahead of plain low leads
    c_low = store.add_candidate(
        target_id=tid, reporter=store.get_run("run_broad"), title="Low header", locations=["/"], shipped_version="live", attacker_story="minor info"
    )
    c_oob = store.add_candidate(
        target_id=tid, reporter=store.get_run("run_broad"), title="Blind SSRF", locations=["/hook"], shipped_version="live", attacker_story="confirmed oob_hit via interactsh"
    )
    assert candidate_priority_key(store, store.get_candidate(c_oob)) < candidate_priority_key(store, store.get_candidate(c_low))

    # 6. Lazy stage-gated dispatch spawns chainer once Stage 1 & Pass A drain
    store.update_run_status("run_broad", "done", ended=True)
    store.update_run_status("run_deep", "done", ended=True)
    store.set_candidate_status(c_low, "closed", final_by="verifier")
    store.set_candidate_status(c_oob, "closed", final_by="verifier")

    class FakeOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.spawned: list[tuple[str, str]] = []
            self.outbox: list[tuple[str, str, str]] = []

        def new_run(self, t_id: str, role: str) -> None:
            self.spawned.append((t_id, role))
            seed_run(store, run_id=f"run_auto_{role}", target_id=t_id, role=role)

    tmp_cfg.web_variant = "template-1"
    orch = FakeOrch()
    dispatch_web_target(orch, tid)
    roles_spawned = [r for _, r in orch.spawned]
    assert "final_gate" in roles_spawned
    assert "chainer" in roles_spawned
    assert store.get_target(tid)["status"] == "chaining"


def test_web_deep_draft_report_handoff_and_final_gate_approval(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.surfaces.web.pipeline import prepare_final_gate_candidate

    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    seed_run(store, run_id="run_deep_draft", target_id=tid, role="web_deep")
    seed_run(store, run_id="run_fg_draft", target_id=tid, role="final_gate")
    deep_run = store.get_run("run_deep_draft")
    fg_run = store.get_run("run_fg_draft")

    cid = store.add_candidate(
        target_id=tid,
        reporter=deep_run,
        title="Admin audit-log JWT alg=none bypass",
        locations=["GET /api/v1/admin/audit-log"],
        shipped_version="live",
        attacker_story="alg=none bypass returns admin audit log",
    )
    _msg, route = record_web_verdict(
        store,
        deep_run,
        cid,
        "proved",
        "Verified alg=none bypass with negative control",
        report=("Admin audit-log JWT alg=none bypass", "# Title\n\nDetailed steps and impact."),
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-347",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_jwt_1"], "control_flows": ["flow_jwt_ctl"]}),
    )
    assert route.status == "tiebreak"
    assert store.get_draft(cid) is not None

    prompt_msg = prepare_final_gate_candidate(store, tmp_cfg, tid, store.get_candidate(cid), fg_run)
    rep_path = tmp_cfg.work_dir / tid / "notes" / "final_gate" / str(fg_run["run_id"]) / f"report-{cid}.md"
    assert not rep_path.exists(), "draft report must stay withheld until hb prior"
    assert str(rep_path) in prompt_msg

    msg2, route2 = record_web_verdict(
        store,
        store.get_run("run_fg_draft"),
        cid,
        "proved",
        "Independent check confirmed",
        report=("Admin audit-log JWT alg=none bypass", "# Title\n\nDetailed steps and impact."),
        filing=("approve", None),
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-347",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_jwt_1"], "control_flows": ["flow_jwt_ctl"]}),
    )
    assert route2.status == "reported"
    assert "cleared to file" in msg2
    rep = store.report_for(cid)
    assert rep is not None and rep["neon_verdict"] == "SUBMIT_APPROVED"


def test_actor_jwt_cli_and_dossier_surface(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import base64
    from hackbot.surfaces.web.driver import compile_surface_dossier
    from hackbot.surfaces.web.jwt_proto import handle_jwt_op

    _prog, tid = seed_web_target(store)
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(b'{"sub":"u_alice","role":"customer"}').rstrip(b"=").decode()
    tok = f"{hdr}.{pld}.fakesig"
    store.save_session(tid, "user_a", cookies={}, headers={"Authorization": f"Bearer {tok}"}, jwt_raw=tok, status="valid")
    seed_run(store, run_id="run_jwt_act", target_id=tid, role="web_deep")
    run = store.get_run("run_jwt_act")

    insp = handle_jwt_op({"action": "inspect", "actor": "user_a"}, store=store, run=run)
    assert insp["ok"] is True and insp["alg"] == "HS256" and insp["claims"]["role"] == "customer"
    tamp = handle_jwt_op({"action": "tamper", "actor": "user_a", "mode": "alg_none", "claims": {"role": "admin"}}, store=store, run=run)
    assert tamp["ok"] is True and tamp["variants"]["alg_none"]["token"].endswith(".")

    shared = Path(store.get_target(tid)["shared_folder"])
    dossier = compile_surface_dossier(store, tid, shared).read_text(encoding="utf-8")
    assert "auth=`JWT`" in dossier and "alg=`HS256`" in dossier and "--actor user_a" in dossier


def test_final_gate_receives_assigned_candidate_on_turn_one_without_proxy_network_blurb(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    import asyncio
    from hackbot.runtime.runner import Launcher
    from hackbot.surfaces.web.pipeline import prepare_final_gate_candidate

    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    from hackbot.surfaces.web.proxy import proxy_ca_dir, proxy_state_path

    ca_dir = proxy_ca_dir(tmp_cfg)
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca_bundle = ca_dir / "ca-bundle.pem"
    ca_bundle.write_text("DUMMY CA", encoding="utf-8")
    pstate = proxy_state_path(tmp_cfg, tid)
    pstate.parent.mkdir(parents=True, exist_ok=True)
    pstate.write_text(
        json.dumps({"proxy_url": "http://127.0.0.1:18080", "ca_bundle": str(ca_bundle)}),
        encoding="utf-8",
    )

    seed_run(store, run_id="run_d1", target_id=tid, role="web_deep")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_d1"),
        title="BOLA on GET /api/v1/documents/{id}",
        locations=["GET /api/v1/documents/{id}"],
        shipped_version="live",
        attacker_story="user_b reads user_a doc_a1",
    )
    store.set_draft(cand_id=cid, run_id="run_d1", title="BOLA on GET /api/v1/documents/{id}", markdown="# BOLA\n\nProof details.")
    store.set_candidate_status(cid, "tiebreak")

    captured: list[tuple[str, str]] = []

    class _FakeIpc:
        async def create_chat(self, _proj, _cwd, harness, _model, _r, prompt, **_kw):
            captured.append((harness, prompt))
            return {"chatId": f"chat_{len(captured)}"}

        async def list_sessions(self):
            return []

    launcher = Launcher(store, _FakeIpc(), tmp_cfg)
    for harness, model in (("acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash"), ("agy", "gemini-4-neon-high")):
        fg_run, tok = launcher.new_run(tid, "final_gate", harness, model)
        prepare_final_gate_candidate(store, tmp_cfg, tid, store.get_candidate(cid), fg_run)
        asyncio.run(launcher.launch(store.get_run(str(fg_run["run_id"])), tok))

    assert len(captured) == 2
    for harness, prompt in captured:
        assert "## Assigned Candidate" in prompt, harness
        assert f"candidate {cid}" in prompt, harness
        assert f"report-{cid}.md" in prompt, harness
        assert "Native Web Network via" not in prompt, harness


def test_launcher_sends_v8_proxy_sandbox_fields_by_default(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import asyncio
    from hackbot.runtime.runner import Launcher

    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    from hackbot.surfaces.web.proxy import proxy_ca_dir, proxy_socket_path, proxy_state_path

    ca_dir = proxy_ca_dir(tmp_cfg)
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca_bundle = ca_dir / "ca-bundle.pem"
    ca_bundle.write_text("DUMMY CA", encoding="utf-8")
    sock_path = str(proxy_socket_path(tmp_cfg, tid))
    pstate = proxy_state_path(tmp_cfg, tid)
    pstate.parent.mkdir(parents=True, exist_ok=True)
    pstate.write_text(
        json.dumps(
            {
                "proxy_url": "http://127.0.0.1:18080",
                "proxy_socket": sock_path,
                "ca_bundle": str(ca_bundle),
                "allow_local_fixture_scope": True,
            }
        ),
        encoding="utf-8",
    )

    seen_ds: list[dict[str, Any]] = []
    seen_prompts: list[str] = []

    class _FakeIpc:
        async def create_chat(self, _proj, _cwd, _harness, _model, _r, prompt, **kw):
            seen_ds.append(dict(kw.get("droid_session") or {}))
            seen_prompts.append(prompt)
            return {"chatId": "chat_v8_proxy"}

        async def list_sessions(self):
            return []

    launcher = Launcher(store, _FakeIpc(), tmp_cfg)
    run, tok = launcher.new_run(tid, "web_deep", "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash")
    asyncio.run(launcher.launch(run, tok))

    assert len(seen_ds) == 1
    sb = seen_ds[0]["hbSandbox"]
    assert sb["allowNetwork"] is False
    assert sb["proxySocketPath"] == sock_path
    assert sb["proxyUrl"].startswith(f"http://{run['run_id']}:")
    assert sb["proxyUrl"].endswith("@127.0.0.1:18080")
    assert sb["proxyCaFile"] == str(ca_bundle.resolve())
    assert sb["proxyNoProxy"] == ""
    assert sb["surface"] == "web"
    assert "unshared network namespace" in seen_prompts[0]
    assert "(`--share-net`" not in seen_prompts[0]


def test_web_pointer_envelope_omits_nonexistent_work_path_and_empty_target_path(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Web roles mount `notes` + `shared`, never `work/<tid>-<role>/target`; Pointer Envelope must not advertise nonexistent paths."""
    import asyncio
    from hackbot.core.paths import notes_path, work_path
    from hackbot.runtime.runner import Launcher
    from hackbot.surfaces.web.pipeline import prepare_final_gate_candidate

    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    from hackbot.surfaces.web.proxy import proxy_ca_dir, proxy_state_path

    ca_dir = proxy_ca_dir(tmp_cfg)
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca_bundle = ca_dir / "ca-bundle.pem"
    ca_bundle.write_text("DUMMY CA", encoding="utf-8")
    pstate = proxy_state_path(tmp_cfg, tid)
    pstate.parent.mkdir(parents=True, exist_ok=True)
    pstate.write_text(
        json.dumps({"proxy_url": "http://127.0.0.1:18080", "ca_bundle": str(ca_bundle)}),
        encoding="utf-8",
    )
    seed_run(store, run_id="run_env_deep", target_id=tid, role="web_deep")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_env_deep"),
        title="IDOR read",
        locations=["GET /api/v1/x"],
        shipped_version="live",
        attacker_story="cross-tenant read",
    )
    store.set_candidate_status(cid, "tiebreak")

    captured: list[tuple[str, str, str]] = []

    class _FakeIpc:
        async def create_chat(self, _proj, _cwd, harness, _model, _r, prompt, **_kw):
            captured.append((harness, _cwd, prompt))
            return {"chatId": f"chat_env_{len(captured)}"}

        async def list_sessions(self):
            return []

    launcher = Launcher(store, _FakeIpc(), tmp_cfg)
    for role, harness, model in (
        ("web_deep", "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash"),
        ("final_gate", "acp.daemon-droid", "custom:opencode-go-deepseek-v4.1-flash"),
        ("final_gate", "agy", "gemini-4-neon-high"),
    ):
        run, tok = launcher.new_run(tid, role, harness, model)
        if role == "final_gate":
            prepare_final_gate_candidate(store, tmp_cfg, tid, store.get_candidate(cid), run)
        asyncio.run(launcher.launch(store.get_run(str(run["run_id"])), tok))

    assert len(captured) == 3
    for (role, _, _), (harness, _cwd, prompt) in zip(
        (("web_deep", "", ""), ("final_gate", "", ""), ("final_gate", "", "")),
        captured,
    ):
        marker = "Pointer Envelope:\n```json\n"
        assert marker in prompt
        env_raw = prompt.split(marker, 1)[1].split("\n```", 1)[0]
        env = json.loads(env_raw)
        assert "work_path" not in env, f"{role}/{harness} advertised unmounted work_path: {env}"
        assert "target_path" not in env, f"{role}/{harness} advertised empty target_path: {env}"
        assert env["notes_folder"] == str(notes_path(tmp_cfg, tid, role, run_id=str(env["run_id"])))
        if role == "final_gate":
            assert "shared_folder" not in env
        assert not work_path(tmp_cfg, tid, role).exists(), f"Should not create unused target/ dir for web {role}"


def test_dispatch_web_target_respawns_after_errored_hunter_runs(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """If Stage-1 hunters were hard-failed (`errored`, e.g. web_proxy_dead), resume must respawn them rather than marking target done."""
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    seed_run(store, run_id="run_c_done", target_id=tid, role="cartographer")
    store.update_run_status("run_c_done", "done", ended=True)
    seed_run(store, run_id="run_b_err", target_id=tid, role="web_broad")
    store.update_run_status("run_b_err", "errored", ended=True)
    seed_run(store, run_id="run_d_err", target_id=tid, role="web_deep")
    store.update_run_status("run_d_err", "errored", ended=True)

    class _FakeOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.spawned: list[str] = []
            self.outbox: list[tuple[str, str, str]] = []

        def new_run(self, t_id: str, role: str) -> Any:
            self.spawned.append(role)
            seed_run(store, run_id=f"run_respawn_{role}_{len(self.spawned)}", target_id=t_id, role=role)
            return store.live_run(t_id, role)

    from hackbot.surfaces.web import pipeline as web_pipe

    orch = _FakeOrch()
    dispatch_fn = getattr(web_pipe, "_dispatch_template1_web_target", web_pipe.dispatch_web_target)
    dispatch_fn(orch, tid)
    assert "web_broad" in orch.spawned and "web_deep" in orch.spawned
    assert store.get_target(tid)["status"] != "done"


def test_final_gate_hold_report_syncs_authoritative_cvss_and_clears_auto_submit_deadline(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    deep_run = seed_run(store, run_id="run_deep_cvss", target_id=tid, role="web_deep")
    fg_run = seed_run(store, run_id="run_fg_cvss", target_id=tid, role="final_gate")
    deep_run = store.get_run("run_deep_cvss")
    fg_run = store.get_run("run_fg_cvss")

    cid = store.add_candidate(
        target_id=tid,
        reporter=deep_run,
        title="Cleartext session cookie over HTTP",
        locations=["GET /api/v1/me"],
        shipped_version="live",
        attacker_story="Cookie accepted over HTTP",
    )
    record_web_verdict(
        store,
        deep_run,
        cid,
        "proved",
        "Upstream proof",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",  # 6.8
        cwe="CWE-614",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_1"], "control_flows": ["flow_2"]}),
    )
    store.set_current_cand("run_fg_cvss", cid)
    record_web_verdict(
        store,
        store.get_run("run_fg_cvss"),
        cid,
        "proved",
        "Reads only; reduced integrity to N",
        report=("Cleartext session cookie over HTTP", "# Cleartext session cookie over HTTP\n\n## Summary\nReads only."),
        filing=("hold", "Hardening class; CVSS reduced from 6.8 to 5.3."),
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",  # 5.3
        cwe="CWE-614",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_1"], "control_flows": ["flow_2"]}),
    )

    rep = store.report_for(cid)
    assert rep is not None
    assert rep["neon_verdict"] == "HOLD"
    assert rep["auto_submit_after"] is None
    assert "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N" in rep["markdown"]
    assert "(5.3)" in rep["markdown"]
    assert "HOLD" not in rep["markdown"]
    assert "Hardening class" in str(rep["neon_note"] or "")
    assert "CWE-614" in rep["markdown"]
    events = [json.loads(line) for line in tmp_cfg.events_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    ev_reasons = [e.get("reason") for e in events if e.get("kind") == "auto_submit_skipped"]
    assert "held_for_operator" in ev_reasons


def test_template1_dispatch_rerun_launches_fresh_stage_runs_in_new_epoch(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Rerunning a `done` template-1 target in `hunt_epoch=2` launches fresh `cartographer`, `web_broad`,
    `web_deep`, and `chainer` runs while keeping historical epoch 1 runs intact."""
    from hackbot.runtime import hq
    from hackbot.runtime.runner import Launcher
    from hackbot.surfaces.web.pipeline import _dispatch_template1_web_target

    tmp_cfg.web_variant = "template-1"
    _prog, tid = seed_web_target(store)
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    launcher = Launcher(store, None, tmp_cfg)

    # Seed completed epoch 1 runs for every template-1 stage + parked primitives so chainer is eligible
    for role in ("cartographer", "web_broad", "web_deep", "chainer"):
        r, _ = launcher.new_run(tid, role, *getattr(tmp_cfg, role))
        assert int(r["hunt_epoch"]) == 1
        store.update_run_status(str(r["run_id"]), "done", ended=True)
    (shared / "primitives.md").write_text(
        "- VERIFIED(flow_p1) Primitive A\n- VERIFIED(flow_p2) Primitive B\n",
        encoding="utf-8",
    )
    store.set_target_status(tid, "done")

    # Rerun via HQ -> hunt_epoch=2
    hq.set_hunting(store, tmp_cfg, tid, True)
    assert store.get_target(tid)["status"] == "queued"
    assert int(store.get_target(tid)["hunt_epoch"]) == 2
    store.set_target_status(tid, "scouting")
    (shared / "surface-dossier.md").unlink(missing_ok=True)

    class _FakeOrch:
        def __init__(self) -> None:
            self.store = store
            self.cfg = tmp_cfg
            self.spawned: list[tuple[str, int]] = []
            self.outbox: list[tuple[str, str, str]] = []

        def new_run(self, t_id: str, role: str) -> Any:
            run, _ = launcher.new_run(t_id, role, *getattr(tmp_cfg, role))
            self.spawned.append((role, int(run["hunt_epoch"])))
            return run

        def idle(self, run: Any) -> bool:
            del run
            return True

    orch = _FakeOrch()

    # 1. No dossier yet -> spawns fresh cartographer in epoch 2
    _dispatch_template1_web_target(orch, tid)
    assert orch.spawned == [("cartographer", 2)]
    carto = store.live_run(tid, "cartographer")
    assert carto is not None
    (shared / "surface-dossier.md").write_text("# Surface Dossier\n", encoding="utf-8")
    store.update_run_status(str(carto["run_id"]), "done", ended=True)

    # 2. Dossier ready & cartographer done -> spawns fresh web_broad & web_deep in epoch 2
    _dispatch_template1_web_target(orch, tid)
    assert ("web_broad", 2) in orch.spawned
    assert ("web_deep", 2) in orch.spawned
    for role in ("web_broad", "web_deep"):
        live = store.live_run(tid, role)
        assert live is not None and int(live["hunt_epoch"]) == 2
        store.update_run_status(str(live["run_id"]), "done", ended=True)

    # 3. Stage 1 drained with >= 2 primitives -> spawns fresh chainer in epoch 2
    _dispatch_template1_web_target(orch, tid)
    assert ("chainer", 2) in orch.spawned
    chainer = store.live_run(tid, "chainer")
    assert chainer is not None and int(chainer["hunt_epoch"]) == 2
    store.update_run_status(str(chainer["run_id"]), "done", ended=True)

    # 4. Chainer done -> target closes cleanly while all 4 epoch 1 runs remain preserved
    _dispatch_template1_web_target(orch, tid)
    assert store.get_target(tid)["status"] == "done"
    assert len(store.list_runs(target_id=tid, hunt_epoch=1)) == 4
    assert len(store.list_runs(target_id=tid, hunt_epoch=2)) == 4


def test_store_schema_v9_migrates_legacy_db_without_hunt_epoch(tmp_path: Path) -> None:
    """Pre-v9 SQLite databases without `hunt_epoch` fail fast on `HuntStore` init (no `_add_columns()` shim),
    while fresh v9 databases natively include `hunt_epoch` with default `1` on `targets` and `runs`."""
    import sqlite3

    from hackbot.core.store import SCHEMA_VERSION

    assert SCHEMA_VERSION == 9
    db_path = tmp_path / "legacy_pre_v9_no_epoch.sqlite"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE programs (
            program_id TEXT PRIMARY KEY, platform TEXT NOT NULL, handle TEXT NOT NULL,
            signal_gated INTEGER NOT NULL DEFAULT 0, auto_signup_allowed INTEGER NOT NULL DEFAULT 1,
            max_rps REAL NOT NULL DEFAULT 0.8, shared_code_family TEXT,
            required_headers_json TEXT NOT NULL DEFAULT '{}', scope_json TEXT NOT NULL,
            approved_scope_hash TEXT NOT NULL, approved_by TEXT NOT NULL,
            anti_ai_status TEXT NOT NULL DEFAULT 'unknown', policy_text TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active', updated_at TEXT NOT NULL
        );
        CREATE TABLE targets (
            target_id TEXT PRIMARY KEY, program_id TEXT NOT NULL, campaign_mode TEXT NOT NULL,
            freshness_tier TEXT NOT NULL DEFAULT 'normal', ev_score REAL NOT NULL DEFAULT 0.0,
            surface_type TEXT NOT NULL, source_path TEXT NOT NULL,
            commit_shas_json TEXT NOT NULL DEFAULT '{}', shared_folder TEXT NOT NULL,
            apk_path TEXT, status TEXT NOT NULL DEFAULT 'queued',
            scout_ended_at TEXT, coverage_gaps_json TEXT, updated_at TEXT NOT NULL
        );
        CREATE TABLE runs (
            run_id TEXT PRIMARY KEY, target_id TEXT NOT NULL, role TEXT NOT NULL,
            harness TEXT NOT NULL, model_id TEXT NOT NULL, model_family TEXT NOT NULL,
            chat_id TEXT, session_id TEXT, session_title TEXT, parent_run_id TEXT,
            script_mode TEXT NOT NULL, cap_token_hash TEXT UNIQUE, current_cand_id INTEGER,
            verdicts_seen_at TEXT, sent_after_ts TEXT, last_seen_turn_ts TEXT,
            queued_row_id INTEGER, queued_at TEXT, nudge_count INTEGER NOT NULL DEFAULT 0,
            retry_count INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'running',
            last_progress_at TEXT NOT NULL, started_at TEXT NOT NULL, ended_at TEXT
        );
        INSERT INTO programs VALUES ('p1','oss','h1',0,1,0.8,NULL,'{}','{}','abc','op','allowed','','active','2026-01-01T00:00:00Z');
        INSERT INTO targets VALUES ('t1','p1','bounty_ev','normal',0.0,'web','','{}','/tmp/s',NULL,'done',NULL,NULL,'2026-01-01T00:00:00Z');
        INSERT INTO runs VALUES ('r1','t1','web_deep','h','m','f',NULL,NULL,NULL,NULL,'on','tok',NULL,NULL,NULL,NULL,NULL,NULL,0,0,'done','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',NULL);
        PRAGMA user_version=8;
        """
    )
    conn.close()

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version"):
        HuntStore(db_path, config=cfg)

    fresh_db = tmp_path / "fresh_v9_epoch.sqlite"
    fresh = HuntStore(fresh_db, config=cfg)
    try:
        uv = fresh.conn.execute("PRAGMA user_version").fetchone()[0]
        assert uv == 9
        _prog, tid = seed_web_target(fresh)
        seed_run(fresh, target_id=tid, run_id="r1", role="web_deep")
        assert int(fresh.get_target(tid)["hunt_epoch"]) == 1
        assert int(fresh.get_run("r1")["hunt_epoch"]) == 1
        assert len(fresh.list_runs(target_id=tid, hunt_epoch=1)) == 1
        assert fresh.list_runs(target_id=tid, hunt_epoch=2) == []
    finally:
        fresh.close()


def test_forged_shared_proxy_json_ignored_and_invalid_host_state_rejected(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    """Writing a forged `<shared>/proxy.json` must never alter role_sandbox for verifier/chainer/hunters,
    and non-loopback proxy_url or outside ca_bundle in host state must be rejected."""
    from hackbot.surfaces.web.proxy import proxy_ca_dir, proxy_state_path

    _prog, tid = seed_web_target(store)
    drv = driver_for("web")
    drv.prepare(tmp_cfg, store, tid)
    shared = Path(store.get_target(tid)["shared_folder"])
    outside = tmp_path / "outside.pem"
    outside.write_text("OUTSIDE", encoding="utf-8")

    # 1. Forged <shared>/proxy.json alone has zero effect on verifier or chainer
    (shared / "proxy.json").write_text(
        json.dumps({"proxy_url": "http://127.0.0.1:19999", "ca_bundle": str(outside), "allow_local_fixture_scope": True}),
        encoding="utf-8",
    )
    for role in ("verifier", "chainer", "web_deep"):
        sb = drv.role_sandbox(tmp_cfg, store, tid, role)
        assert "proxyUrl" not in sb
        assert "proxyCaFile" not in sb

    # 2. Valid host-owned proxy state takes precedence over forged <shared>/proxy.json
    ca_dir = proxy_ca_dir(tmp_cfg)
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca_bundle = ca_dir / "ca-bundle.pem"
    ca_bundle.write_text("HOST CA", encoding="utf-8")
    pstate = proxy_state_path(tmp_cfg, tid)
    pstate.parent.mkdir(parents=True, exist_ok=True)
    pstate.write_text(
        json.dumps({"proxy_url": "http://127.0.0.1:18080", "ca_bundle": str(ca_bundle)}),
        encoding="utf-8",
    )
    for role in ("verifier", "chainer"):
        sb = drv.role_sandbox(tmp_cfg, store, tid, role)
        assert sb["proxyUrl"] == "http://127.0.0.1:18080"
        assert sb["proxyCaFile"] == str(ca_bundle.resolve())
        assert sb["proxyCaFile"] != str(outside)

    # 3. Non-loopback proxy_url or outside ca_bundle in host state is rejected
    for bad in (
        {"proxy_url": "http://10.0.0.1:8080", "ca_bundle": str(ca_bundle)},
        {"proxy_url": "http://127.0.0.1:18080", "ca_bundle": str(outside)},
    ):
        pstate.write_text(json.dumps(bad), encoding="utf-8")
        tmp_cfg.web_proxy_enabled = False
        sb_bad = drv.role_sandbox(tmp_cfg, store, tid, "verifier")
        assert "proxyUrl" not in sb_bad
        assert "proxyCaFile" not in sb_bad
        tmp_cfg.web_proxy_enabled = True
        with pytest.raises(RuntimeError, match="web_proxy_dead"):
            drv.role_sandbox(tmp_cfg, store, tid, "verifier")
