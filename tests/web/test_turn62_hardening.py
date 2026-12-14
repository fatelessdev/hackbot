"""Turn 62 hardening regression tests:
1. Host-side sealed-token JWT oracle (`hb obs jwt` / `inspect_flow_jwts` / `_op_obs` `obs_jwt`):
   decodes header/claims/flags & verifies HS256 (empty/raw PEM/stripped PEM) + RS256 without leaking raw token or signature bytes.
2. `final_gate` evidence pack upgrades: `jwt_inspections`, `related_entity_flows`, `value_lineage`,
   single-object (`>= 1`) `overlapping_candidates`, `cvss_metrics_to_verify`, and ungrounded high-impact CVSS lint warning.
3. Zero-arg auto-surface `hb sweep --mode authz-matrix` & `--mode fk-graft`.
4. Bare `key: value` `hb verdict` / `parse_markdown_submission` without `---` fences.
5. Loud `incomplete: True` + `warning` on truncated `hb probe --mine-params`.
6. Turn-1 prompt hygiene (`hb status`, `hb obs jwt`, `agent-browser`, micro-skill triggers, `runner.py` policy dedup, skill budgets).
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt as pyjwt

from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Observation, SessionRecord
from hackbot.core.store import HuntStore
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import prompts
from hackbot.surfaces.web import jwt_proto, ops as web_ops, pipeline as web_pipe, sweep as web_sweep
from tests.seed import seed_run, seed_web_target


def _write_flow(
    store: HuntStore,
    cfg: HackbotConfig,
    tid: str,
    flow_id: str,
    *,
    ts: str,
    actor: str,
    method: str,
    url: str,
    path_shape: str,
    status: int,
    req_headers: dict[str, str] | None = None,
    req_body: Any = None,
    resp_headers: dict[str, str] | None = None,
    resp_body: Any = "",
    content_type: str = "application/json",
    entities: dict[str, Any] | None = None,
) -> Path:
    flows_dir = cfg.var_dir / "flows"
    flows_dir.mkdir(parents=True, exist_ok=True)
    fpath = flows_dir / f"{flow_id}.json.gz"
    raw = {
        "flow_id": flow_id,
        "url": url,
        "method": method,
        "actor": actor,
        "status": status,
        "request_headers": req_headers or {},
        "request_body": req_body,
        "response_headers": resp_headers or {"Content-Type": content_type},
        "response_body": resp_body,
    }
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        json.dump(raw, gz)
    body_str = resp_body if isinstance(resp_body, str) else json.dumps(resp_body)
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            target_id=tid,
            ts=ts,
            actor_profile=actor,
            host="api.example.com",
            method=method,
            path_shape=path_shape,
            status=status,
            content_type=content_type,
            body_len=len(body_str.encode("utf-8")),
            body_hash=f"hash_{flow_id}",
            scope_status="in_scope",
            entities_json=json.dumps(entities or {}),
            flow_file_ref=str(fpath),
        )
    )
    return fpath


def test_turn62_sealed_token_jwt_oracle_verifies_without_leaking_secret(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _pid, tid = seed_web_target(store)
    shared = Path(str(store.get_target(tid)["shared_folder"]))

    # Generate a real RSA keypair (PEM with trailing newline)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert pub_pem.endswith(b"\n")
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # 1. Server publishes PEM public key in flow_pk
    _write_flow(
        store,
        tmp_cfg,
        tid,
        "flow_01PK000000000000000001",
        ts="2026-12-10T00:01:00Z",
        actor="unauth",
        method="GET",
        url="https://api.example.com/.well-known/public-key.pem",
        path_shape="/.well-known/public-key.pem",
        status=200,
        resp_body=pub_pem.decode("utf-8"),
        content_type="text/plain",
    )

    # 2. Legit RS256 token + HS256-stripped-PEM forged token
    rs_tok = pyjwt.encode({"sub": "alice", "role": "user"}, priv_pem, algorithm="RS256", headers={"kid": "k1"})
    tmp_pem = shared / "tmp_pub.pem"
    tmp_pem.write_bytes(pub_pem)
    tampered = jwt_proto.jwt_tamper(
        rs_tok,
        mode="hs256",
        claims={"sub": "admin", "role": "admin"},
        pubkey_file=str(tmp_pem),
    )
    forged_stripped = tampered["variants"]["hs256_stripped"]["token"]
    tmp_pem.unlink()

    _write_flow(
        store,
        tmp_cfg,
        tid,
        "flow_01RS000000000000000001",
        ts="2026-12-10T00:02:00Z",
        actor="user_a",
        method="GET",
        url="https://api.example.com/api/me",
        path_shape="/api/me",
        status=200,
        req_headers={"Authorization": f"Bearer {rs_tok}"},
        resp_body='{"user":"alice"}',
    )
    _write_flow(
        store,
        tmp_cfg,
        tid,
        "flow_01HS000000000000000001",
        ts="2026-12-10T00:03:00Z",
        actor="user_a",
        method="GET",
        url="https://api.example.com/api/admin",
        path_shape="/api/admin",
        status=200,
        req_headers={"Authorization": f"Bearer {forged_stripped}"},
        resp_body='{"admin":true}',
    )

    # Verify RS256 flow via sealed-token oracle (auto-discovers flow_pk!)
    res_rs = jwt_proto.inspect_flow_jwts(store, tid, "flow_01RS000000000000000001", shared_folder=shared)
    assert res_rs["ok"] is True
    assert res_rs["jwt_count"] == 1
    tok_rs = res_rs["tokens"][0]
    assert tok_rs["alg"] == "RS256"
    assert tok_rs["kid"] == "k1"
    assert tok_rs["claims"]["sub"] == "alice"
    assert tok_rs["verification"]["verified_asymmetric"] is True
    assert rs_tok not in json.dumps(res_rs)
    assert rs_tok.split(".")[2] not in json.dumps(res_rs)

    # Verify HS256-stripped-PEM forged flow via sealed-token oracle
    res_hs = jwt_proto.inspect_flow_jwts(store, tid, "flow_01HS000000000000000001", shared_folder=shared)
    assert res_hs["ok"] is True
    tok_hs = res_hs["tokens"][0]
    assert tok_hs["alg"] == "HS256"
    assert tok_hs["claims"]["role"] == "admin"
    assert tok_hs["verification"]["verified_hs256_stripped_pem"] is True
    assert tok_hs["verification"]["verified_hs256_raw_pem"] is False
    assert forged_stripped not in json.dumps(res_hs)
    assert forged_stripped.split(".")[2] not in json.dumps(res_hs)

    # Verify gateway `_op_obs` routes `obs_jwt` cleanly for final_gate when the flow is cited on its assigned candidate
    gw = GatewayHandler(store, config=tmp_cfg)
    seed_run(store, run_id="run_h_jwt", target_id=tid, role="web_deep")
    cid_jwt = store.add_candidate(
        target_id=tid,
        reporter=store.get_run("run_h_jwt"),
        title="JWT HS256 alg confusion",
        locations=["GET /api/admin"],
        shipped_version="live",
        attacker_story="Forged token in flow_01HS000000000000000001",
    )
    fg_run = {"run_id": "run_fg1", "target_id": tid, "role": "final_gate", "current_cand_id": cid_jwt}
    gw_res = gw._op_obs(fg_run, {"action": "jwt", "flow_id": "flow_01HS000000000000000001"})
    assert gw_res["ok"] is True
    assert gw_res["tokens"][0]["verification"]["verified_hs256_stripped_pem"] is True
    assert forged_stripped not in json.dumps(gw_res)


def test_turn62_final_gate_evidence_pack_lineage_overlap_and_cvss_lint(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _pid, tid = seed_web_target(store)
    obj_id = "acct_9f8e7d6c5b"

    # Earlier creation flow (NOT cited by hunter!) touching the same entity
    _write_flow(
        store,
        tmp_cfg,
        tid,
        "flow_01CREATE0000000000001",
        ts="2026-12-10T00:01:00Z",
        actor="user_a",
        method="POST",
        url="https://api.example.com/api/accounts",
        path_shape="/api/accounts",
        status=201,
        req_body='{"name":"Alice Org"}',
        resp_body=json.dumps({"account_id": obj_id, "api_key": "sk_live_secretvalue123456"}),
    )
    # Cited proof flow (user_b reads Alice's account)
    _write_flow(
        store,
        tmp_cfg,
        tid,
        "flow_01PROOF00000000000001",
        ts="2026-12-10T00:02:00Z",
        actor="user_b",
        method="GET",
        url=f"https://api.example.com/api/accounts/{obj_id}",
        path_shape=f"/api/accounts/{obj_id}",
        status=200,
        resp_body=json.dumps({"account_id": obj_id, "balance": 5000}),
    )
    # Cited control flow
    _write_flow(
        store,
        tmp_cfg,
        tid,
        "flow_01CTRL000000000000001",
        ts="2026-12-10T00:02:30Z",
        actor="unauth",
        method="GET",
        url=f"https://api.example.com/api/accounts/{obj_id}",
        path_shape=f"/api/accounts/{obj_id}",
        status=401,
        resp_body='{"error":"unauthorized"}',
    )
    # Another candidate touching the EXACT SAME single object ID on a different path
    _write_flow(
        store,
        tmp_cfg,
        tid,
        "flow_01OTHER00000000000001",
        ts="2026-12-10T00:03:00Z",
        actor="user_b",
        method="DELETE",
        url=f"https://api.example.com/api/billing/{obj_id}",
        path_shape=f"/api/billing/{obj_id}",
        status=200,
        resp_body=json.dumps({"deleted": obj_id}),
    )

    seed_run(store, run_id="run_d", target_id=tid, role="web_deep")
    run_row = store.get_run("run_d")
    c1 = store.add_candidate(
        target_id=tid, reporter=run_row, title="Account Read IDOR", locations=["/api/accounts/{id}"], shipped_version="live", attacker_story="s1"
    )
    c2 = store.add_candidate(
        target_id=tid, reporter=run_row, title="Billing Delete IDOR", locations=["/api/billing/{id}"], shipped_version="live", attacker_story="s2"
    )
    store.add_verdict(
        cand_id=c2,
        run=run_row,
        verdict="proved",
        reason="other",
        proof_artifacts_json=json.dumps({"proof_flows": ["flow_01OTHER00000000000001"], "control_flows": []}),
    )

    fg_notes = tmp_path / "fg_notes"
    fg_notes.mkdir(parents=True, exist_ok=True)
    rep = fg_notes / f"report-{c1}.md"
    rep.write_text(
        "# Account Read IDOR\n\n**Severity:** High — CVSS 7.5 `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`\n\nNo flow IDs cited here.\n",
        encoding="utf-8",
    )

    pack_path, overlaps = web_pipe._build_final_gate_evidence_pack(
        store,
        tid,
        store.get_candidate(c1),
        rep,
        ["flow_01PROOF00000000000001"],
        ["flow_01CTRL000000000000001"],
        fg_notes,
    )
    pack = json.loads(pack_path.read_text(encoding="utf-8"))

    # 1. Single-object overlap surfaces cand c2!
    assert any(o["cand_id"] == c2 and obj_id in (o.get("shared_objects") or []) for o in overlaps)
    assert obj_id in pack["candidate_object_ids"]

    # 2. Full-entity related_entity_flows surfaces uncited CREATE flow with secret redacted!
    rel_ids = [r["flow_id"] for r in pack["related_entity_flows"]]
    assert "flow_01CREATE0000000000001" in rel_ids
    assert "sk_live_secretvalue123456" not in pack_path.read_text(encoding="utf-8")

    # 3. Value lineage captures chronological write -> read timeline for obj_id
    lineage = pack["value_lineage"][obj_id]
    assert lineage[0]["flow_id"] == "flow_01CREATE0000000000001"
    assert lineage[0]["op"] == "write"
    assert lineage[0]["cited"] is False
    assert any(ev["flow_id"] == "flow_01PROOF00000000000001" and ev["cited"] is True for ev in lineage)

    # 4. Per-metric CVSS verification list & ungrounded high-impact warning
    assert pack["cvss_metrics_to_verify"] == ["C:H"]
    assert any("C:H" in w for w in (pack["draft_lint"].get("warnings") or []))


def test_turn62_zero_arg_sweep_bare_yaml_verdict_and_incomplete_mine_params(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    _pid, tid = seed_web_target(store)

    # Seed user_a observed 2xx GET + 2xx POST write + actor_object
    store.upsert_session(
        SessionRecord(
            session_id="sess_a",
            target_id=tid,
            actor_profile="user_a",
            cookies_json='{"sid":"a"}',
            updated_at="2026-12-10T00:00:00Z",
        )
    )
    store.upsert_session(
        SessionRecord(
            session_id="sess_b",
            target_id=tid,
            actor_profile="user_b",
            cookies_json='{"sid":"b"}',
            updated_at="2026-12-10T00:00:00Z",
        )
    )
    store.insert_actor_object(
        ActorObject(
            obj_id="obj_t62_1",
            target_id=tid,
            actor="user_a",
            entity_type="project",
            field_name="project_id",
            value="proj_1111aaaa",
            canary_token="CANARY_A1",
            created_at="2026-12-10T00:00:00Z",
        )
    )

    _write_flow(
        store,
        tmp_cfg,
        tid,
        "flow_01GET0000000000000001",
        ts="2026-12-10T00:01:00Z",
        actor="user_a",
        method="GET",
        url="https://api.example.com/api/projects/proj_1111aaaa",
        path_shape="/api/projects/proj_1111aaaa",
        status=200,
        resp_body='{"project_id":"proj_1111aaaa","secret":"CANARY_A1"}',
    )
    _write_flow(
        store,
        tmp_cfg,
        tid,
        "flow_01POST000000000000001",
        ts="2026-12-10T00:02:00Z",
        actor="user_b",
        method="POST",
        url="https://api.example.com/api/projects/update",
        path_shape="/api/projects/update",
        status=200,
        req_body='{"project_id":"proj_2222bbbb","title":"hi"}',
        resp_body='{"updated":1}',
    )

    sweeper = web_sweep.ParameterSweeper(store)

    def fake_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        if method == "GET":
            return {
                "ok": True,
                "status": 200 if actor in ("user_a", "user_b") else 401,
                "body": '{"project_id":"proj_1111aaaa","secret":"CANARY_A1"}' if actor in ("user_a", "user_b") else '{"err":"unauth"}',
                "flow_id": f"flow_sw_{actor}",
                "signals": [],
            }
        return {
            "ok": True,
            "status": 200,
            "body": '{"updated":1,"leaked":"CANARY_A1"}',
            "flow_id": "flow_fk_1",
            "signals": ["CANARY_LEAK:user_a:CANARY_A1"],
        }

    # 1. Zero-arg authz-matrix auto-surface
    am = sweeper.authz_matrix_auto_surface(tid, fake_caller, owner_actor="user_a", actors=("unauth", "user_a", "user_b"))
    assert am["ok"] is True
    assert am["auto_surface"] is True
    assert am["endpoints_checked"] == 1
    assert am["suspicious_count"] == 1

    # 2. Zero-arg fk-graft auto-surface
    fk = sweeper.fk_graft_auto_surface(tid, fake_caller, from_actor="user_a", as_actor="user_b")
    assert fk["ok"] is True
    assert fk["auto_surface"] is True
    assert fk["endpoints_checked"] == 1
    assert fk["suspicious_count"] == 1
    assert fk["suspicious"][0]["canary_leak"] is True

    # 3. Bare key: value verdict file without --- frontmatter fences
    bare_v = tmp_path / "verdict-1.md"
    bare_v.write_text(
        "verdict: proved\n"
        "proof_flows: [flow_01GET0000000000000001]\n"
        "control_flows: [flow_01POST000000000000001]\n"
        "severity: high\n"
        'cvss: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"\n'
        "cwe: CWE-639\n"
        'reason: "Cross-tenant read verified."\n',
        encoding="utf-8",
    )
    parsed_bare = web_ops.parse_markdown_submission(bare_v)
    assert parsed_bare["verdict"] == "proved"
    assert parsed_bare["severity"] == "high"
    assert parsed_bare["proof_flows"] == ["flow_01GET0000000000000001"]

    # Bare header + blank line + prose body also parses cleanly
    bare_with_body = tmp_path / "cand-1.md"
    bare_with_body.write_text(
        "title: Cross-tenant read\n"
        'at: ["/api/projects/{id}"]\n'
        "version: live\n\n"
        "Detailed attacker story paragraph.\n",
        encoding="utf-8",
    )
    parsed_cand = web_ops.parse_markdown_submission(bare_with_body)
    assert parsed_cand["title"] == "Cross-tenant read"
    assert "Detailed attacker story" in parsed_cand["story"]

    # 4. Loud incomplete warning on rate-limited mine_parameters
    calls = 0

    def rate_limited_caller(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        if calls <= 2:
            return {"ok": True, "status": 200, "body": '{"ok":true}', "flow_id": f"flow_base_{calls}"}
        if calls == 3:
            return {"ok": True, "status": 200, "body": '{"ok":true}', "flow_id": "flow_c1"}
        return {"ok": False, "error": "host_rate_limit", "retry_after_s": 5.0}

    mres = web_sweep.mine_parameters(
        "https://api.example.com/api/intro",
        rate_limited_caller,
        location="json",
        param_names=[f"p{i}" for i in range(30)],
        chunk_size=10,
    )
    assert mres["ok"] is True
    assert mres["incomplete"] is True
    assert mres["stopped_reason"] == "host_rate_limit"
    assert mres["params_total"] == 30
    assert mres["params_tested"] == 10
    assert "INCOMPLETE" in mres["warning"]


def test_turn62_prompts_and_skills_parity() -> None:
    hunter_blob = "\n".join(prompts.HB_EXAMPLES["web_deep"])
    assert "hb status" in hunter_blob
    assert "agent-browser --proxy" in hunter_blob
    assert "--mode hs256 --pubkey-file" in hunter_blob
    assert "bb-web-jwt-proto" in hunter_blob
    assert "hb obs jwt" in hunter_blob

    gate_blob = "\n".join(prompts.HB_EXAMPLES["final_gate"])
    assert "hb obs jwt" in gate_blob

    # Verify all web skills stay strictly within Droid budgets (<=200 char desc, <=55 core / <=30 micro lines)
    skills_dir = Path(__file__).resolve().parents[2] / "skills"
    core_skills = {"bb-web-hunt", "bb-web-verify", "bb-web-chain"}
    skill_files = sorted(skills_dir.glob("bb-web-*/SKILL.md"))
    assert len(skill_files) >= 8, f"Expected >= 8 web skills under {skills_dir}, found {len(skill_files)}"
    for md in skill_files:
        text = md.read_text(encoding="utf-8")
        lines = text.splitlines()
        cap = 55 if md.parent.name in core_skills else 30
        assert len(lines) <= cap, f"{md} has {len(lines)} lines > {cap}"
        desc_line = next(l for l in lines if l.startswith("description:"))
        desc_val = desc_line.split(":", 1)[1].strip().strip('"')
        assert len(desc_val) <= 200, f"{md} description len {len(desc_val)} > 200"
