"""Zero-trust projection gateway, actor leases, X-HB-Run-Id proxy isolation, and host OracleVerifier tests."""

from __future__ import annotations

import asyncio
import base64
import gzip
import http.server
import json
import socketserver
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest

from hackbot.cli import build_parser, dispatch
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Fact, Observation, ProjectionContext, Run
from hackbot.core.store import HuntStore
from hackbot.core.util import generate_cap_token, hash_cap_token, parse_cap_token_claims, utc_now_iso
from hackbot.gateway.ops import ROLE_PROJECTIONS
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime.pipeline import BLIND_ROLES, BLIND_UNTIL_PRIOR
from hackbot.runtime.prompts import first_message
from hackbot.runtime.runner import Launcher
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web.oracle import MAX_REPLAYS_PER_DOCKET, OracleVerifier
from hackbot.surfaces.web.pipeline import run_borderline_oracle_check
from hackbot.surfaces.web.proxy import WebScopeProxy
from tests.conftest import make_program, make_target


def seed_web_target(store: HuntStore, *, prog_id: str = "prg_zt", target_id: str = "tgt_zt") -> tuple[str, str]:
    store.upsert_program(
        make_program(
            prog_id,
            handle="zt-prog",
            scope_obj={"include": ["api.example.com"], "exclude": []},
        )
    )
    shared = store.config.work_dir / f"shared_{target_id}"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        make_target(
            target_id,
            prog_id,
            surface_type="web",
            status="scouting",
            shared_folder=str(shared),
        )
    )
    return prog_id, target_id


def seed_run(
    store: HuntStore,
    *,
    run_id: str,
    target_id: str,
    role: str,
    wave_epoch: int = 1,
    cand_id: int | None = None,
    harness: str = "acp.daemon-droid",
    model: str = "test",
) -> str:
    tok, tok_hash = generate_cap_token(
        run_id=run_id,
        role=role,
        wave_epoch=wave_epoch,
        cand_id=cand_id,
        allowed_ops=ROLE_PROJECTIONS[role].allowed_ops if role in ROLE_PROJECTIONS else None,
    )
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=target_id,
            role=role,
            harness=harness,
            model_id=model,
            model_family="test",
            script_mode="off",
            cap_token_hash=tok_hash,
            status="running",
            started_at=now,
            last_progress_at=now,
            current_cand_id=cand_id,
            wave_epoch=wave_epoch,
        )
    )
    return tok


def _write_flow(
    store: HuntStore,
    cfg: HackbotConfig,
    tid: str,
    flow_id: str,
    *,
    url: str,
    method: str = "GET",
    actor: str = "user_a",
    status: int = 200,
    req_headers: dict[str, str] | None = None,
    resp_headers: dict[str, str] | None = None,
    resp_body: str = '{"ok": true}',
    run_id: str | None = None,
) -> Path:
    cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    p = cfg.flows_dir / f"{flow_id}.json.gz"
    payload = {
        "flow_id": flow_id,
        "url": url,
        "method": method,
        "actor": actor,
        "status": status,
        "request_headers": req_headers or {},
        "request_body": "",
        "response_headers": resp_headers or {"content-type": "application/json"},
        "response_body": resp_body,
    }
    with gzip.open(p, "wt", encoding="utf-8") as gz:
        json.dump(payload, gz)
    from urllib.parse import urlparse

    parsed = urlparse(url)
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile=actor,
            host=parsed.hostname or "127.0.0.1",
            method=method,
            path_shape=parsed.path or "/",
            status=status,
            content_type=(resp_headers or {}).get("content-type", "application/json"),
            body_hash=f"hash_{flow_id}",
            body_len=len(resp_body.encode("utf-8")),
            flow_file_ref=str(p),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
            run_id=run_id,
        )
    )
    return p


class _LoopbackAppHandler(http.server.BaseHTTPRequestHandler):
    revoke_valid_sid: bool = False

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        auth_cookie = self.headers.get("Cookie", "")
        custom_hdr = self.headers.get("X-Oracle-Test", "")
        if path == "/api/unauth-check":
            # Intentionally leaks 200 data even without auth (refutes a false ruled_out closure)
            body = json.dumps({"secret": "leaked_record", "path": self.path, "hdr": custom_hdr}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/protected":
            if "sid=valid" in auth_cookie and not self.revoke_valid_sid:
                body = b'{"user": "alice", "role": "member"}'
                self.send_response(200)
            else:
                body = b'{"error": "unauthorized"}'
                self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/items/1":
            body = json.dumps({"item": 1, "cookie": auth_cookie}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b'{"error": "not_found"}'
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_loopback_server() -> tuple[socketserver.TCPServer, int, threading.Thread]:
    class _ReusableTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _ReusableTCPServer(("127.0.0.1", 0), _LoopbackAppHandler)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, t


# ---------------------------------------------------------------------------
# 1. Blind prior commitment, ROLE_PROJECTIONS, and scoped _op_obs
# ---------------------------------------------------------------------------


def test_final_gate_blind_until_prior_and_obs_scoped(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    assert "final_gate" in BLIND_ROLES and "verifier" in BLIND_ROLES
    assert "final_gate" in BLIND_UNTIL_PRIOR and "verifier" in BLIND_UNTIL_PRIOR
    assert "final_gate" in ROLE_PROJECTIONS and "oracle_replay" in ROLE_PROJECTIONS["final_gate"].allowed_ops

    _pid, tid = seed_web_target(store)
    _write_flow(store, tmp_cfg, tid, "flow_cited_proof", url="https://api.example.com/api/invoice/42", actor="user_b", status=200, resp_body='{"invoice": 42, "owner": "victim"}')
    _write_flow(store, tmp_cfg, tid, "flow_cited_ctrl", url="https://api.example.com/api/invoice/42", actor="unauth", status=401, resp_body='{"error": "unauth"}')
    _write_flow(store, tmp_cfg, tid, "flow_unrelated_99", url="https://api.example.com/api/other", actor="user_a", status=200, resp_body='{"other": true}')

    seed_run(store, run_id="run_h1", target_id=tid, role="web_deep")
    cid = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_h1"),
        title="IDOR on /api/invoice/{id}",
        locations=["GET /api/invoice/42"],
        shipped_version="live",
        attacker_story="HUNTER_SECRET_NARRATIVE: user_b reads victim invoice via flow_cited_proof",
    )
    store.add_verdict(
        cand_id=cid,
        run=store.get_run("run_h1"),
        verdict="proved",
        reason="HUNTER_VERDICT_REASON",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_cited_proof"], "control_flows": ["flow_cited_ctrl"]}),
    )
    store.set_draft(cand_id=cid, run_id="run_h1", title="IDOR draft", markdown="# Draft\nHUNTER_DRAFT_SECRET_TEXT\nflow_cited_proof")
    store.set_candidate_status(cid, "tiebreak")

    # Mint structured hb_v2 capability token for final_gate bound to cid
    tok_fg, tok_fg_hash = generate_cap_token(
        run_id="run_fg_blind",
        role="final_gate",
        wave_epoch=1,
        cand_id=cid,
        allowed_ops=ROLE_PROJECTIONS["final_gate"].allowed_ops,
    )
    claims = parse_cap_token_claims(tok_fg)
    assert claims is not None
    assert claims["run_id"] == "run_fg_blind"
    assert claims["role"] == "final_gate"
    assert claims["cand_id"] == cid
    assert "oracle_replay" in claims["allowed_ops"]

    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id="run_fg_blind",
            target_id=tid,
            role="final_gate",
            harness="agy",
            model_id="gemini-4-neon-high",
            model_family="gemini",
            script_mode="off",
            cap_token_hash=tok_fg_hash,
            status="running",
            started_at=now,
            last_progress_at=now,
            current_cand_id=cid,
            wave_epoch=1,
        )
    )

    gw = GatewayHandler(store, config=tmp_cfg)

    # Before `hb prior`: candidate show hides title, locations, reported_by, attacker_story, draft_report, and earlier verdicts
    blind_view = gw.handle_rpc({"token": tok_fg, "op": "candidate", "action": "show", "cand_id": cid})
    assert blind_view["ok"] is True
    blind_cand = blind_view["candidate"]
    assert "earlier_work" in blind_cand and "hb prior" in blind_cand["earlier_work"]
    assert "IDOR on /api/invoice/{id}" not in blind_cand["title"]
    assert blind_cand["locations"] == []
    assert blind_cand["reported_by"] == "hidden"
    assert "story" not in blind_cand
    assert "draft_report" not in blind_cand
    assert "history" not in blind_cand
    assert "HUNTER_SECRET_NARRATIVE" not in json.dumps(blind_view)
    assert "HUNTER_DRAFT_SECRET_TEXT" not in json.dumps(blind_view)
    assert blind_cand["proof_flows"] == ["flow_cited_proof"]
    assert blind_cand["control_flows"] == ["flow_cited_ctrl"]

    # _op_obs allows cited flows and denies unrelated flows
    ok_cited = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "get", "flow_id": "flow_cited_proof"})
    assert ok_cited["ok"] is True
    denied_other = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "get", "flow_id": "flow_unrelated_99"})
    assert denied_other["ok"] is False
    assert "isolation" in denied_other["error"].lower()

    obs_list = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "limit": 20})
    assert obs_list["ok"] is True
    listed_ids = {r["flow_id"] for r in obs_list["observations"]}
    assert listed_ids == {"flow_cited_proof", "flow_cited_ctrl"}
    assert "flow_unrelated_99" not in listed_ids

    # Record independent prior via `hb prior`
    prior_res = gw.handle_rpc(
        {
            "token": tok_fg,
            "op": "prior",
            "cand_id": cid,
            "stance": "real",
            "severity": "high",
            "view": "Raw flows show cross-tenant invoice read without ownership check.",
        }
    )
    assert prior_res["ok"] is True

    # After `hb prior`: candidate show reveals title, locations, attacker_story, draft_report, and prior verdicts,
    # AND target-wide redacted HTTP observations unlock so `final_gate` can verify negative controls.
    unlocked_view = gw.handle_rpc({"token": tok_fg, "op": "candidate", "action": "show", "cand_id": cid})
    assert unlocked_view["ok"] is True
    unlocked_cand = unlocked_view["candidate"]
    assert unlocked_cand["title"] == "IDOR on /api/invoice/{id}"
    assert unlocked_cand["locations"] == ["GET /api/invoice/42"]
    assert "HUNTER_SECRET_NARRATIVE" in unlocked_cand["story"]
    assert "HUNTER_DRAFT_SECRET_TEXT" in unlocked_cand["draft_report"]["markdown"]
    assert len(unlocked_cand["history"]) >= 1

    post_prior_list = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "list", "limit": 20})
    assert post_prior_list["ok"] is True
    assert "flow_unrelated_99" in {r["flow_id"] for r in post_prior_list["observations"]}
    post_prior_get = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "get", "flow_id": "flow_unrelated_99"})
    assert post_prior_get["ok"] is True


# ---------------------------------------------------------------------------
# 2. Wave 2 epoch isolation & policy-only judge projections
# ---------------------------------------------------------------------------


def test_wave2_epoch_and_final_gate_fact_projections(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _pid, tid = seed_web_target(store)
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    (shared / "primitives.md").write_text("# Primitives\n- leaked_primitive_from_hunter\n", encoding="utf-8")

    # Wave 1 inserts ruled_out, gate, auth, and policy facts
    for idx, (kind, summary) in enumerate(
        [
            ("ruled_out", "WAVE1_DEAD_END: /api/admin is locked down"),
            ("gate", "WAVE1_GATE: WAF blocks all POST"),
            ("auth", "WAVE1_AUTH: user_a uses cookie sid"),
            ("policy", "POLICY_RULE: No DoS testing"),
        ]
    ):
        store.insert_fact(
            Fact(
                fact_id=f"fct_w1_{idx}",
                program_id=_pid,
                target_id=tid,
                fact_kind=kind,
                summary=summary,
                created_at=utc_now_iso(),
                wave_epoch=1,
            )
        )
    # Wave 2 inserts its own ruled_out fact
    store.insert_fact(
        Fact(
            fact_id="fct_w2_ro",
            program_id=_pid,
            target_id=tid,
            fact_kind="ruled_out",
            summary="WAVE2_OWN_RULED_OUT: /api/healthz is static",
            created_at=utc_now_iso(),
            wave_epoch=2,
        )
    )

    now = utc_now_iso()
    tok_w2, tok_w2_hash = generate_cap_token(
        run_id="run_w2",
        role="web_deep",
        wave_epoch=2,
        allowed_ops=ROLE_PROJECTIONS["web_deep"].allowed_ops,
    )
    store.insert_run(
        Run(
            run_id="run_w2",
            target_id=tid,
            role="web_deep",
            harness="acp.daemon-droid",
            model_id="test",
            model_family="deepseek",
            script_mode="off",
            cap_token_hash=tok_w2_hash,
            status="running",
            started_at=now,
            last_progress_at=now,
            wave_epoch=2,
        )
    )

    tok_fg, tok_fg_hash = generate_cap_token(
        run_id="run_fg_proj",
        role="final_gate",
        wave_epoch=2,
        allowed_ops=ROLE_PROJECTIONS["final_gate"].allowed_ops,
    )
    store.insert_run(
        Run(
            run_id="run_fg_proj",
            target_id=tid,
            role="final_gate",
            harness="agy",
            model_id="gemini-4-neon-high",
            model_family="gemini",
            script_mode="off",
            cap_token_hash=tok_fg_hash,
            status="running",
            started_at=now,
            last_progress_at=now,
            wave_epoch=2,
        )
    )

    gw = GatewayHandler(store, config=tmp_cfg)

    # Wave 2 _op_fact list & brief exclude Wave 1 ruled_out and gate rows
    w2_list = gw.handle_rpc({"token": tok_w2, "op": "fact", "action": "list"})
    assert w2_list["ok"] is True
    w2_summaries = "\n".join(f["summary"] for f in w2_list["facts"])
    assert "WAVE1_DEAD_END" not in w2_summaries
    assert "WAVE1_GATE" not in w2_summaries
    assert "WAVE1_AUTH" in w2_summaries
    assert "POLICY_RULE" in w2_summaries
    assert "WAVE2_OWN_RULED_OUT" in w2_summaries

    w2_brief = gw.handle_rpc({"token": tok_w2, "op": "fact", "action": "brief"})
    assert w2_brief["ok"] is True
    w2_brief_text = "\n".join(w2_brief.get("lines") or w2_brief.get("brief") or [])
    assert "WAVE1_DEAD_END" not in w2_brief_text
    assert "WAVE1_GATE" not in w2_brief_text

    # compile_target_brief & compact_brief & PreCompact CLI hook for Wave 2
    proj_w2 = ProjectionContext(run_id="run_w2", role="web_deep", wave_epoch=2)
    ctb_w2 = "\n".join(store.compile_target_brief(tid, role=proj_w2.role, wave_epoch=proj_w2.wave_epoch))
    assert "WAVE1_DEAD_END" not in ctb_w2 and "WAVE1_GATE" not in ctb_w2
    assert "WAVE1_AUTH" in ctb_w2

    cb_w2 = store.compact_brief(tid, role=proj_w2.role, wave_epoch=proj_w2.wave_epoch)
    assert "WAVE1_DEAD_END" not in cb_w2 and "WAVE1_GATE" not in cb_w2
    assert "WAVE1_AUTH" in cb_w2

    # PreCompact hook CLI parser supports --role and --wave-epoch
    parsed = build_parser(sandboxed=False).parse_args(
        ["compact-brief", "--target", tid, "--role", "web_deep", "--wave-epoch", "2"]
    )
    assert parsed.role == "web_deep" and parsed.wave_epoch == 2

    # final_gate receives ONLY policy facts and NO shared/primitives.md
    fg_list = gw.handle_rpc({"token": tok_fg, "op": "fact", "action": "list"})
    assert fg_list["ok"] is True
    assert [f["fact_kind"] for f in fg_list["facts"]] == ["policy"]

    # final_gate compact_brief RPC is disabled (PR #61 isolation), and store.compact_brief(role="final_gate")
    # exposes ONLY policy facts and NO shared/primitives.md.
    fg_cb_rpc = gw.handle_rpc({"token": tok_fg, "op": "compact_brief"})
    assert fg_cb_rpc["ok"] is False and "final_gate" in str(fg_cb_rpc.get("error", "")).lower()

    fg_cb = store.compact_brief(tid, role="final_gate")
    assert "POLICY_RULE" in fg_cb
    assert "WAVE1_DEAD_END" not in fg_cb
    assert "WAVE1_AUTH" not in fg_cb
    assert "leaked_primitive_from_hunter" not in fg_cb


# ---------------------------------------------------------------------------
# 3. Filesystem & host-launch leak closure
# ---------------------------------------------------------------------------


def test_verification_roles_no_shared_mount_no_shared_envelope_no_full_access(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _pid, tid = seed_web_target(store)
    driver = driver_for("web")
    driver.prepare(tmp_cfg, store, tid)
    target = store.get_target(tid)
    shared = str(target["shared_folder"])

    for role in ("verifier", "final_gate"):
        sb = driver.role_sandbox(tmp_cfg, store, tid, role)
        assert shared not in sb["readOnlyRoots"]
        if role == "final_gate":
            assert sb["allowNetwork"] is False

        if role in ("verifier", "final_gate"):
            env = first_message(
                tmp_cfg,
                role=role,
                run_id=f"run_{role}_env",
                target=target,
                brief=[],
                notes_path=tmp_cfg.work_dir / tid / role,
            )
            pointer_block = env.split("Pointer Envelope:", 1)[1]
            assert '"shared_folder"' not in pointer_block
            assert shared not in pointer_block

    # Hunter still gets shared_folder in Pointer Envelope
    hunter_env = first_message(
        tmp_cfg,
        role="web_deep",
        run_id="run_web_deep_env",
        target=target,
        brief=[],
        notes_path=tmp_cfg.work_dir / tid / "web_deep",
    )
    hunter_block = hunter_env.split("Pointer Envelope:", 1)[1]
    assert '"shared_folder"' in hunter_block

    # Droid judge runs enforce bwrap isolation (no shared/ mount, never full-access),
    # while optional on_host (`agy`) test harness execution is preserved with Turn-213 staging.
    created: list[dict[str, Any]] = []

    class _FakeDaemon:
        async def create_chat(self, _proj, _cwd, harness, _model, _r, prompt, **kw):
            created.append({"harness": harness, "prompt": prompt, **dict(kw)})
            return {"chatId": f"chat_{len(created)}"}

        async def list_sessions(self):
            return []

    launcher = Launcher(store, _FakeDaemon(), tmp_cfg)
    for role, harness in (
        ("final_gate", "acp.daemon-droid"),
        ("verifier", "acp.daemon-droid"),
        ("final_gate", "agy"),
    ):
        run, tok = launcher.new_run(tid, role, harness, "test-model")
        asyncio.run(launcher.launch(run, tok))

    assert len(created) == 3
    droid_calls = [c for c in created if c["harness"] == "acp.daemon-droid"]
    agy_calls = [c for c in created if c["harness"] == "agy"]
    assert len(droid_calls) == 2
    for call in droid_calls:
        assert call.get("access") != "full-access"
        sb = call["droid_session"]["hbSandbox"]
        assert sb["readOnlyRoots"] == []
        assert shared not in sb["writableRoots"]
    assert len(agy_calls) == 1
    assert agy_calls[0].get("access") == "full-access"
    assert '"shared_folder"' not in agy_calls[0]["prompt"].split("Pointer Envelope:", 1)[1]


# ---------------------------------------------------------------------------
# 4. Actor leases & WebScopeProxy X-HB-Run-Id / Proxy-Authorization isolation
# ---------------------------------------------------------------------------


def test_actor_leases_and_proxy_per_run_isolation(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    srv, port, _t = _start_loopback_server()
    try:
        store.upsert_program(
            make_program(
                "prg_iso",
                handle="iso-prog",
                scope_obj={"include": ["127.0.0.1", f"127.0.0.1:{port}"], "exclude": []},
                max_rps=10.0,
            )
        )
        shared = tmp_cfg.work_dir / "shared_iso"
        shared.mkdir(parents=True, exist_ok=True)
        store.upsert_target(
            make_target(
                "tgt_iso",
                "prg_iso",
                surface_type="web",
                status="scouting",
                shared_folder=str(shared),
            )
        )
        tok1 = seed_run(store, run_id="run_worker_1", target_id="tgt_iso", role="web_deep")
        tok2 = seed_run(store, run_id="run_worker_2", target_id="tgt_iso", role="web_deep")

        gw = GatewayHandler(store, config=tmp_cfg)
        # Worker 1 acquires lease and sets session
        r1 = gw.handle_rpc({"token": tok1, "op": "session_set", "actor": "user_a", "cookies": {"sid": "valid"}})
        assert r1["ok"] is True
        assert int(r1["fencing_token"]) >= 1

        # Worker 2 is rejected when trying to overwrite Worker 1's leased actor session
        r2 = gw.handle_rpc({"token": tok2, "op": "session_set", "actor": "user_a", "cookies": {"sid": "hijack"}})
        assert r2["ok"] is False
        assert "actor_lease_denied" in r2["error"]
        assert r2["owner_run_id"] == "run_worker_1"

        # Start live WebScopeProxy and verify per-run attribution + isolated auth_fail_streak & path_baselines
        async def _run_proxy_checks() -> None:
            proxy = WebScopeProxy(store, tmp_cfg, "tgt_iso", port=0, allow_local_fixture_scope=True)
            info = await proxy.start()
            try:
                proxy_url_1 = f"http://run_worker_1:{tok1}@127.0.0.1:{proxy.port}"
                proxy_url_2 = f"http://run_worker_2:{tok2}@127.0.0.1:{proxy.port}"

                def _sync_proxy_requests() -> None:
                    # Worker 1 establishes baseline on /api/items/1 and gets run_id attributed
                    with httpx.Client(proxy=proxy_url_1, timeout=10.0) as c1:
                        resp1 = c1.get(f"http://127.0.0.1:{port}/api/items/1", headers={"X-HB-Actor": "user_a"})
                        assert resp1.status_code == 200
                        fid1 = resp1.headers["x-hb-flow-id"]
                    obs1 = store.get_observation(fid1)
                    assert obs1 is not None and obs1["run_id"] == "run_worker_1"

                    # Worker 2 establishes its own baseline on /api/items/1 using X-HB-Run-Id header
                    with httpx.Client(proxy=proxy_url_2, timeout=10.0) as c2:
                        resp2 = c2.get(
                            f"http://127.0.0.1:{port}/api/items/1",
                            headers={"X-HB-Actor": "user_a", "X-HB-Run-Id": "run_worker_2"},
                        )
                        assert resp2.status_code == 200
                        fid2 = resp2.headers["x-hb-flow-id"]
                    obs2 = store.get_observation(fid2)
                    assert obs2 is not None and obs2["run_id"] == "run_worker_2"

                    # Path baselines are isolated by (run_id, actor_profile)
                    assert ("run_worker_1", "user_a") in {k[:2] for k in proxy._path_baselines}
                    assert ("run_worker_2", "user_a") in {k[:2] for k in proxy._path_baselines}

                    # Establish prior 200 OK on /api/protected, then revoke cookie server-side and check isolated 401 streak
                    _LoopbackAppHandler.revoke_valid_sid = False
                    with httpx.Client(proxy=proxy_url_1, timeout=10.0) as c1:
                        r200 = c1.get(f"http://127.0.0.1:{port}/api/protected", headers={"X-HB-Actor": "user_a"})
                        assert r200.status_code == 200
                    _LoopbackAppHandler.revoke_valid_sid = True
                    try:
                        with httpx.Client(proxy=proxy_url_1, timeout=10.0) as c1:
                            for _ in range(2):
                                r401 = c1.get(f"http://127.0.0.1:{port}/api/protected", headers={"X-HB-Actor": "user_a"})
                                assert r401.status_code == 401
                        assert proxy._auth_fail_streak.get(("run_worker_1", "user_a"), 0) == 2
                        assert proxy._auth_fail_streak.get(("run_worker_2", "user_a"), 0) == 0
                    finally:
                        _LoopbackAppHandler.revoke_valid_sid = False

                await asyncio.to_thread(_sync_proxy_requests)
            finally:
                await proxy.stop()

        asyncio.run(_run_proxy_checks())
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 5. Host OracleVerifier, oracle_replay RPC, 5-replay cap, missing-controls gate, out-of-scope block & refuted ruled_out
# ---------------------------------------------------------------------------


def test_oracle_verifier_live_proxy_cap_out_of_scope_and_refuted_ruled_out(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    assert MAX_REPLAYS_PER_DOCKET == 5
    srv, port, _t = _start_loopback_server()
    try:
        store.upsert_program(
            make_program(
                "prg_orc",
                handle="orc-prog",
                scope_obj={"include": ["127.0.0.1", f"127.0.0.1:{port}"], "exclude": []},
                max_rps=10.0,
            )
        )
        shared = tmp_cfg.work_dir / "shared_orc"
        shared.mkdir(parents=True, exist_ok=True)
        store.upsert_target(
            make_target(
                "tgt_orc",
                "prg_orc",
                surface_type="web",
                status="scouting",
                shared_folder=str(shared),
            )
        )
        tok_h = seed_run(store, run_id="run_h_orc", target_id="tgt_orc", role="web_deep")
        tok_fg = seed_run(store, run_id="run_fg_orc", target_id="tgt_orc", role="final_gate")

        # Parent flow captured on in-scope loopback server
        _write_flow(
            store,
            tmp_cfg,
            "tgt_orc",
            "flow_parent_open",
            url=f"http://127.0.0.1:{port}/api/unauth-check",
            actor="user_a",
            status=200,
            resp_body='{"secret": "leaked_record", "path": "/api/unauth-check", "hdr": ""}',
            run_id="run_h_orc",
        )
        # Parent flow pointing at out-of-scope external URL (must be rejected)
        _write_flow(
            store,
            tmp_cfg,
            "tgt_orc",
            "flow_parent_oos",
            url="https://evil-out-of-scope.example.net/steal",
            actor="user_a",
            status=200,
            resp_body="{}",
            run_id="run_h_orc",
        )

        cid = store.add_candidate(
            target_id="tgt_orc",
            reporter=store.get_run("run_h_orc"),
            title="Borderline unauth leak",
            locations=["GET /api/unauth-check"],
            shipped_version="live",
            attacker_story="See flow_parent_open",
        )
        store.set_current_cand("run_fg_orc", cid)

        async def _run_oracle_e2e() -> None:
            proxy = WebScopeProxy(store, tmp_cfg, "tgt_orc", port=0, allow_local_fixture_scope=True)
            await proxy.start()
            try:
                def _sync_oracle_checks() -> None:
                    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

                    # 1. Offline final_gate calls oracle_replay RPC (missing controls) -> executes through WebScopeProxy
                    rep = gw.handle_rpc(
                        {
                            "token": tok_fg,
                            "op": "oracle_replay",
                            "flow_id": "flow_parent_open",
                            "actor": "unauth",
                            "header_override": {"X-Oracle-Test": "hdr1"},
                            "param_override": {"probe": "1"},
                        }
                    )
                    assert rep["ok"] is True, f"oracle_replay failed: {rep}"
                    assert rep["parent_flow_id"] == "flow_parent_open"
                    assert str(rep["replay_flow_id"]).startswith("flow_")
                    assert rep["replay_status"] == 200
                    assert rep["remaining_budget"] == MAX_REPLAYS_PER_DOCKET - 1

                    # Immutable observation persisted with run_id and accessible via scoped final_gate _op_obs
                    obs_rep = store.get_observation(rep["replay_flow_id"])
                    assert obs_rep is not None and obs_rep["run_id"] == "run_fg_orc"
                    fg_obs = gw.handle_rpc({"token": tok_fg, "op": "obs", "action": "get", "flow_id": rep["replay_flow_id"]})
                    assert fg_obs["ok"] is True

                    # 2. Out-of-scope URL, arbitrary URL, or unknown flow_id is rejected fail-closed
                    arb_url = gw.handle_rpc({"token": tok_fg, "op": "oracle_replay", "url": f"http://127.0.0.1:{port}/api/unauth-check"})
                    assert arb_url["ok"] is False

                    oos_res = gw.handle_rpc({"token": tok_fg, "op": "oracle_replay", "flow_id": "flow_parent_oos", "actor": "unauth"})
                    assert oos_res["ok"] is False
                    assert "scope" in oos_res["error"].lower() or "out" in oos_res["error"].lower()

                    bad_flow = gw.handle_rpc({"token": tok_fg, "op": "oracle_replay", "flow_id": "flow_nonexistent"})
                    assert bad_flow["ok"] is False

                    # 3. CLI `hb oracle replay` parser & dispatch wiring
                    class _StubClient:
                        def __init__(self) -> None:
                            self.calls: list[tuple[str, dict[str, Any]]] = []

                        def call(self, op: str, **kw: Any) -> dict[str, Any]:
                            self.calls.append((op, kw))
                            return {"ok": True, "op": op, **kw}

                    cli_args = build_parser(surface="web").parse_args(
                        ["oracle", "replay", "flow_parent_open", "--actor", "unauth", "-H", "X-Oracle-Test: cli", "-p", "k=v", "--idempotency"]
                    )
                    stub = _StubClient()
                    cli_out = dispatch(cli_args, stub, tmp_cfg)  # type: ignore[arg-type]
                    assert cli_out["ok"] is True
                    assert stub.calls[0][0] == "oracle_replay"
                    assert stub.calls[0][1]["idempotency"] is True
                    assert stub.calls[0][1]["header_override"] == {"X-Oracle-Test": "cli"}
                    assert stub.calls[0][1]["param_override"] == {"k": "v"}

                    # 4. Borderline helper in surfaces/web/pipeline.py
                    bl_res = run_borderline_oracle_check(
                        store,
                        tmp_cfg,
                        "tgt_orc",
                        cid,
                        "flow_parent_open",
                        run_id="run_fg_orc",
                        actor="unauth",
                        idempotency=True,
                        allow_local_fixture_scope=True,
                    )
                    assert bl_res["ok"] is True
                    assert bl_res["replay_status"] == 200

                    # 5. Enforce MAX_REPLAYS_PER_DOCKET (5 replays per candidate)
                    # Already used: 1 (direct RPC) + 1 (borderline check) = 2
                    for i in range(MAX_REPLAYS_PER_DOCKET - 2):
                        r = gw.handle_rpc({"token": tok_fg, "op": "oracle_replay", "flow_id": "flow_parent_open", "actor": "unauth"})
                        assert r["ok"] is True, f"replay {i} failed: {r}"
                    capped = gw.handle_rpc({"token": tok_fg, "op": "oracle_replay", "flow_id": "flow_parent_open", "actor": "unauth"})
                    assert capped["ok"] is False
                    assert "budget" in capped["error"].lower() or "cap" in capped["error"].lower()

                    # 5b. Missing-controls gate: a candidate that already has verified control_flows is rejected
                    _write_flow(
                        store,
                        tmp_cfg,
                        "tgt_orc",
                        "flow_ctrl_verified",
                        url=f"http://127.0.0.1:{port}/api/protected",
                        actor="unauth",
                        status=401,
                        resp_body='{"error": "unauthorized"}',
                        run_id="run_h_orc",
                    )
                    cid_with_ctrl = store.add_candidate(
                        target_id="tgt_orc",
                        reporter=store.get_run("run_h_orc"),
                        title="Candidate with existing control",
                        locations=["GET /api/unauth-check"],
                        shipped_version="live",
                        attacker_story="Already has negative control",
                    )
                    store.add_verdict(
                        cand_id=cid_with_ctrl,
                        run=store.get_run("run_h_orc"),
                        verdict="proved",
                        reason="Verified with control",
                        proof_artifacts_json=json.dumps(
                            {"proof_flows": ["flow_parent_open"], "control_flows": ["flow_ctrl_verified"]}
                        ),
                        severity="medium",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                        cwe="CWE-639",
                    )
                    denied_ctrl = gw.handle_rpc(
                        {
                            "token": tok_fg,
                            "op": "oracle_replay",
                            "flow_id": "flow_parent_open",
                            "actor": "unauth",
                            "cand_id": cid_with_ctrl,
                        }
                    )
                    assert denied_ctrl["ok"] is False
                    assert "missing controls" in denied_ctrl["error"].lower()

                    # 6. Automatic ruled_out closure check in _op_fact flags refuted closure
                    fact_res = gw.handle_rpc(
                        {
                            "token": tok_h,
                            "op": "fact",
                            "action": "add",
                            "fact_kind": "ruled_out",
                            "summary": "Claimed /api/unauth-check requires auth",
                            "proof_flow_id": "flow_parent_open",
                        }
                    )
                    assert fact_res["ok"] is True
                    assert fact_res.get("oracle_check", {}).get("refuted") is True
                    assert str(fact_res["oracle_check"]["replay_flow_id"]).startswith("flow_")

                await asyncio.to_thread(_sync_oracle_checks)
            finally:
                await proxy.stop()

        asyncio.run(_run_oracle_e2e())
    finally:
        srv.shutdown()
        srv.server_close()
