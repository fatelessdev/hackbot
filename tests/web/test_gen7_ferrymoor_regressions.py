"""Gen 7 Turn 79 regression tests — 7 verified harness fixes + adjacent hygiene fixes.

Locks in:
1. Coverage Stop Gate (`coverage.py`): credits reliable 401/404/405/422 live actor probes against
   already-discovered route groups AND honors recorded `fact_kind='gate'` facts so Stop gates never
   spin on legitimately 404/gated `(route_group, actor)` pairs.
2. `gateway/ops.py` `candidate add`: parses scalar YAML `chain_of: "1,2"` and `chain_of: 1` cleanly
   without character-by-character iteration or `TypeError`.
3. `gateway/ops.py` `verdict`: persists `verdicts.duplicate_of` on `final_gate` `proved --file hold --duplicate-of`.
4. `surfaces/web/pipeline.py` & `gateway/server.py`: host-only evidence-pack allowlist includes
   `jwt_inspections` `flow_...` IDs (`pubkey_sources_checked`, `matched_pubkey_source`) so `final_gate`
   `hb obs get` never denies a flow surfaced in `evidence-<N>.json`, and `report-<N>.md` stays physically
   withheld until `hb prior` is recorded.
5. `gateway/server.py` `_execute_scoped_http`: credential-header overrides (`-H "Authorization: ..."`)
   never record `actor="unauth"` or empty `request_headers` (records `auth_<hash8>` + redacted header key).
6. `core/store.py` `update_run_status`: terminal run transitions immediately release `actor_leases`.
7. `cli.py`: `hb probe --paths-file ... --paths ...` unions both sources, and `hb req` surfaces
   `proxy_blocked=True, status=429` on `httpx.ProxyError("429 Too Many Requests")`.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from hackbot.cli import _req_cmd, build_parser, dispatch
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Fact, Observation, SessionRecord
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web import coverage as web_cov
from hackbot.surfaces.web import pipeline as web_pipe
from tests.seed import seed_run, seed_web_target


def _obs(
    store: HuntStore,
    cfg: HackbotConfig,
    tid: str,
    flow_id: str,
    *,
    actor: str,
    path_shape: str,
    status: int,
    method: str = "GET",
    body: str = '{"ok":true}',
    req_headers: dict[str, str] | None = None,
    resp_headers: dict[str, str] | None = None,
) -> Path:
    cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    fpath = cfg.flows_dir / f"{flow_id}.json.gz"
    payload = {
        "url": f"https://api.example.test{path_shape}",
        "method": method,
        "actor": actor,
        "via": "web_proxy",
        "status": status,
        "content_type": "application/json",
        "request_headers": req_headers or {},
        "request_body": "",
        "response_headers": resp_headers or {"content-type": "application/json"},
        "response_body": body,
    }
    with gzip.open(fpath, "wt", encoding="utf-8") as gz:
        gz.write(json.dumps(payload))
    store.insert_observation(
        Observation(
            flow_id=flow_id,
            target_id=tid,
            ts=utc_now_iso(),
            actor_profile=actor,
            method=method,
            host="api.example.test",
            path_shape=path_shape,
            status=status,
            content_type="application/json",
            body_len=len(body.encode("utf-8")),
            body_hash=f"h_{flow_id}",
            scope_status="in_scope",
            flow_file_ref=str(fpath),
            entities_json="{}",
            unreliable=0,
        )
    )
    return fpath


def test_coverage_credits_404_actor_probes_and_gate_facts(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    pid, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    seed_run(store, run_id="run_cov", target_id=tid, role="web_deep")
    for actor in ("user_a", "user_b"):
        store.upsert_session(
            SessionRecord(
                session_id=f"sess_{actor}",
                program_id=pid,
                target_id=tid,
                actor_profile=actor,
                cookies_json=json.dumps({"sid": f"tok_{actor}"}),
                headers_json="{}",
                status="active",
                updated_at=utc_now_iso(),
            )
        )

    # user_a gets 200 on both /api/v1/export and /api/v1/reports
    _obs(store, tmp_cfg, tid, "flow_cov_a1", actor="user_a", path_shape="/api/v1/export", status=200)
    _obs(store, tmp_cfg, tid, "flow_cov_a2", actor="user_a", path_shape="/api/v1/reports", status=200)
    # user_b legitimately probes /api/v1/export and gets 404 (no seeded resource)
    _obs(store, tmp_cfg, tid, "flow_cov_b1", actor="user_b", path_shape="/api/v1/export", status=404)

    inv1 = web_cov.inventory_web_surface(store, tid)
    assert "/api/v1/export@user_b" not in inv1["untouched_route_actors"], inv1["untouched_route_actors"]
    assert "/api/v1/reports@user_b" in inv1["untouched_route_actors"]

    # Recording a `gate` fact naming /api/v1/reports clears the remaining route_actor gap
    store.insert_fact(
        Fact(
            fact_id="fact_gate_reports",
            program_id=pid,
            target_id=tid,
            fact_kind="gate",
            summary="GET /api/v1/reports blocked for user_b by billing tier gate",
            run_id="run_cov",
            created_at=utc_now_iso(),
        )
    )
    inv2 = web_cov.inventory_web_surface(store, tid)
    assert "/api/v1/reports@user_b" not in inv2["untouched_route_actors"], inv2["untouched_route_actors"]


def test_chain_of_scalar_yaml_and_duplicate_of_on_final_gate_hold(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    tok_deep = seed_run(store, run_id="run_deep_ch", target_id=tid, role="web_deep")
    tok_fg = seed_run(store, run_id="run_fg_ch", target_id=tid, role="final_gate")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    _obs(store, tmp_cfg, tid, "flow_ch_p1", actor="user_a", path_shape="/api/v1/token", status=200)
    _obs(store, tmp_cfg, tid, "flow_ch_c1", actor="unauth", path_shape="/api/v1/token", status=401)

    c1 = gw.handle_rpc(
        {
            "token": tok_deep,
            "op": "candidate",
            "action": "add",
            "title": "Root token forgery",
            "at": ["POST /api/v1/token"],
            "version": "live",
            "story": "Forged HS256 token using public key.",
        }
    )
    assert c1["ok"] is True
    c2 = gw.handle_rpc(
        {
            "token": tok_deep,
            "op": "candidate",
            "action": "add",
            "title": "Second step using scalar int chain_of",
            "at": ["GET /api/v1/session"],
            "version": "live",
            "story": "Chains on candidate 1.",
            "chain_of": c1["cand_id"],  # scalar int (YAML `chain_of: 1`)
        }
    )
    assert c2["ok"] is True, c2
    assert json.loads(store.get_candidate(c2["cand_id"])["chain_of_json"]) == [c1["cand_id"]]

    c3 = gw.handle_rpc(
        {
            "token": tok_deep,
            "op": "candidate",
            "action": "add",
            "title": "Full chain using comma string chain_of",
            "at": ["POST /api/v1/export"],
            "version": "live",
            "story": "Chains on candidates 1 and 2.",
            "chain_of": f"{c1['cand_id']},{c2['cand_id']}",  # scalar YAML string `chain_of: 1,2`
        }
    )
    assert c3["ok"] is True, c3
    assert json.loads(store.get_candidate(c3["cand_id"])["chain_of_json"]) == [c1["cand_id"], c2["cand_id"]]

    # Bad non-integer chain_of fails cleanly with an informative error (no TypeError / char-iteration)
    bad_ch = gw.handle_rpc(
        {
            "token": tok_deep,
            "op": "candidate",
            "action": "add",
            "title": "Bad chain",
            "at": ["GET /api/v1/bad"],
            "version": "live",
            "story": "Invalid chain ref.",
            "chain_of": "1,abc",
        }
    )
    assert bad_ch["ok"] is False and "invalid candidate id" in str(bad_ch.get("error", ""))

    # Prove c3 as hunter -> tiebreak -> final_gate holds with --duplicate-of c1 -> verdicts.duplicate_of persisted!
    v_h = gw.handle_rpc(
        {
            "token": tok_deep,
            "op": "verdict",
            "cand_id": c3["cand_id"],
            "verdict": "proved",
            "reason": "Proved full chain",
            "proof_flows": ["flow_ch_p1"],
            "control_flows": ["flow_ch_c1"],
            "severity": "medium",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-347",
        }
    )
    assert v_h["ok"] is True, v_h

    web_pipe.prepare_final_gate_candidate(
        store, tmp_cfg, tid, store.get_candidate(c3["cand_id"]), store.get_run("run_fg_ch")
    )
    fg_rep = tmp_cfg.work_dir / tid / "notes" / "final_gate" / "run_fg_ch" / f"report-{c3['cand_id']}.md"
    assert not fg_rep.exists(), "report-<N>.md must stay withheld until hb prior"

    pr = gw.handle_rpc(
        {
            "token": tok_fg,
            "op": "prior",
            "cand_id": c3["cand_id"],
            "stance": "real",
            "severity": "medium",
            "view": "Independent review of proof and control flows confirms same root key-confusion primitive.",
        }
    )
    assert pr["ok"] is True, pr
    assert fg_rep.is_file(), "hb prior must materialize report-<N>.md even when hunter omitted --report"

    fg_rep.write_text(
        "# Full Chain\n\n## Severity\nSeverity: Medium\nCVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N = 6.5\n"
        "CWE-347\n\n## Steps to Reproduce\n1. Replay `flow_ch_p1` vs `flow_ch_c1`.\n\n## Impact\nCross-tenant access.\n",
        encoding="utf-8",
    )
    fg_v = gw.handle_rpc(
        {
            "token": tok_fg,
            "op": "verdict",
            "cand_id": c3["cand_id"],
            "verdict": "proved",
            "reason": "Root-cause duplicate of candidate 1; holding for merge.",
            "proof_flows": ["flow_ch_p1"],
            "control_flows": ["flow_ch_c1"],
            "severity": "medium",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-347",
            "report": str(fg_rep),
            "file": "hold",
            "hold_reason": "Root-cause duplicate of candidate 1",
            "duplicate_of": c1["cand_id"],
        }
    )
    assert fg_v["ok"] is True, fg_v
    fg_rows = [r for r in store.list_verdicts(c3["cand_id"]) if r["role"] == "final_gate"]
    assert len(fg_rows) == 1 and int(fg_rows[0]["duplicate_of"]) == c1["cand_id"]


def test_final_gate_obs_get_allows_jwt_pubkey_source_flows(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    import jwt as pyjwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    tok_deep = seed_run(store, run_id="run_deep_jwtp", target_id=tid, role="web_deep")
    tok_fg = seed_run(store, run_id="run_fg_jwtp", target_id=tid, role="final_gate")
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    # Pubkey flow is NOT cited in proof_flows/control_flows — only discovered by jwt_inspections!
    _obs(
        store,
        tmp_cfg,
        tid,
        "flow_pubkey_src_001",
        actor="unauth",
        path_shape="/api/v1/keys",
        status=200,
        body=json.dumps({"pem": pub_pem}),
    )
    tok = pyjwt.encode({"sub": "acct_1", "role": "partner"}, priv, algorithm="RS256")
    _obs(
        store,
        tmp_cfg,
        tid,
        "flow_jwt_proof_001",
        actor="user_a",
        path_shape="/api/v1/session",
        status=200,
        req_headers={"Authorization": f"Bearer {tok}"},
    )
    _obs(store, tmp_cfg, tid, "flow_jwt_ctrl_001", actor="unauth", path_shape="/api/v1/session", status=401)

    c = gw.handle_rpc(
        {
            "token": tok_deep,
            "op": "candidate",
            "action": "add",
            "title": "JWT verification finding",
            "at": ["GET /api/v1/session"],
            "version": "live",
            "story": "JWT accepted.",
        }
    )
    v = gw.handle_rpc(
        {
            "token": tok_deep,
            "op": "verdict",
            "cand_id": c["cand_id"],
            "verdict": "proved",
            "reason": "Proved",
            "proof_flows": ["flow_jwt_proof_001"],
            "control_flows": ["flow_jwt_ctrl_001"],
            "severity": "medium",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-347",
        }
    )
    assert v["ok"] is True

    web_pipe.prepare_final_gate_candidate(
        store, tmp_cfg, tid, store.get_candidate(c["cand_id"]), store.get_run("run_fg_jwtp")
    )
    # Evidence pack surfaces flow_pubkey_src_001 under jwt_inspections -> hb obs get MUST allow it!
    pack_file = tmp_cfg.work_dir / tid / "notes" / "final_gate" / "run_fg_jwtp" / f"evidence-{c['cand_id']}.json"
    pack_text = pack_file.read_text(encoding="utf-8")
    assert "flow_pubkey_src_001" in pack_text

    res = gw.handle_rpc(
        {"token": tok_fg, "op": "obs", "action": "get", "flow_id": "flow_pubkey_src_001", "brief": True}
    )
    assert res["ok"] is True, res


def test_gateway_http_auth_override_never_records_unauth_and_releases_leases(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    driver_for("web").prepare(tmp_cfg, store, tid)
    tok_deep = seed_run(store, run_id="run_deep_ao", target_id=tid, role="web_deep")

    def fake_transport(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        return {
            "status": 200,
            "content_type": "application/json",
            "headers": {"content-type": "application/json"},
            "body": '{"partner":"seeded"}',
        }

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=fake_transport, allow_local_fixture_scope=True)
    res = gw.handle_rpc(
        {
            "token": tok_deep,
            "op": "probe",
            "url": "https://api.example.com/api/v1",
            "paths": ["commissions"],
            "headers": {"Authorization": "Bearer forged_jwt_secret_value_12345"},
        }
    )
    assert res["ok"] is True, res
    obs = store.list_observations(tid, limit=20)
    assert obs, "expected recorded observation"
    row = obs[0]
    assert row["actor_profile"].startswith("auth_"), f"must never mislabel as unauth: {row['actor_profile']!r}"
    assert row["actor_profile"] != "unauth"
    with gzip.open(Path(str(row["flow_file_ref"])), "rt", encoding="utf-8") as gz:
        flow = json.loads(gz.read())
    assert flow["actor"] == row["actor_profile"]
    assert flow["request_headers"].get("Authorization") == "[REDACTED]"
    assert "forged_jwt_secret_value_12345" not in json.dumps(flow)

    # Actor lease acquired by run_deep_ao is automatically released on terminal run status transition
    lease = store.acquire_actor_lease(tid, "user_a", "run_deep_ao", ttl_seconds=600)
    assert lease["ok"] is True
    assert store.conn.execute("SELECT COUNT(*) FROM actor_leases WHERE owner_run_id='run_deep_ao'").fetchone()[0] == 1
    store.update_run_status("run_deep_ao", "done", ended=True)
    assert store.conn.execute("SELECT COUNT(*) FROM actor_leases WHERE owner_run_id='run_deep_ao'").fetchone()[0] == 0


def test_cli_probe_unions_paths_file_and_paths_and_req_marks_proxy_429(tmp_path: Path, monkeypatch: Any) -> None:
    pf = tmp_path / "paths.txt"
    pf.write_text("# comment\nadmin\ndebug\n", encoding="utf-8")
    captured: dict[str, Any] = {}

    class _FakeClient:
        def call(self, op: str, **kwargs: Any) -> dict[str, Any]:
            captured["op"] = op
            captured["kwargs"] = kwargs
            return {"ok": True}

    parser = build_parser(surface="web", sandboxed=True)
    args = parser.parse_args(
        ["probe", "https://api.example.com", "--paths-file", str(pf), "--paths", "debug,metrics,status"]
    )
    res = dispatch(args, _FakeClient(), HackbotConfig(var_dir=tmp_path / "var"))
    assert res["ok"] is True
    assert captured["op"] == "probe"
    assert captured["kwargs"]["paths"] == ["admin", "debug", "metrics", "status"]

    # hb req surfaces proxy_blocked=True & status=429 when CONNECT fails with proxy WAF freeze 429
    class _FreezeClient:
        def __init__(self, *a: Any, **kw: Any) -> None:
            pass

        def __enter__(self) -> "_FreezeClient":
            return self

        def __exit__(self, *a: Any) -> None:
            pass

        def request(self, *a: Any, **kw: Any) -> Any:
            raise httpx.ProxyError("429 Too Many Requests")

    monkeypatch.setenv("HB_PROXY_URL", "http://127.0.0.1:18080")
    monkeypatch.setattr(httpx, "Client", _FreezeClient)
    req_args = parser.parse_args(["req", "GET", "https://api.example.com/api/v1/export"])
    req_out = _req_cmd(req_args)
    assert req_out["ok"] is False
    assert req_out.get("proxy_blocked") is True
    assert req_out.get("status") == 429
    assert req_out.get("retry_after_s") == 15
