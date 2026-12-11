"""Regression tests for the 7 generalizable bugs surfaced by the Gen 7 Tarnbuckle forensic audit.

1. Proxy Set-Cookie sliding rotation must NEVER overwrite a named actor's stored session on
   mutating auth/login/signup/session endpoints (`POST /api/v1/sessions`, `POST /api/v1/accounts`).
2. Bundled `ast-grep` rules (`sgconfig.yml` + `framework-sinks.yml`) must parse and match cleanly
   under the real installed `ast-grep` binary, and `spa_analyzer` must invoke `wakaru --unpack --force`
   (matching the real installed `wakaru` CLI) while treating non-bundled plain JS cleanly.
3. `site_repo.py` must not promote 404-only paths into twin `routes`, and `coverage.py` must clear
   route groups once a live hunter probes them and gets 404.
4. `final_gate` evidence packs must prioritize `actor_objects.read_verify_flow_id` flows beyond
   the 1,200-row chronological scan, persist a tamper-proof host-only flow allowlist so
   `GatewayHandler._judge_allowed_flows` allows `hb obs get` on flows listed in `evidence-<N>.json`,
   and prompt the exact `hb prior <cid> --stance ... --severity ...` CLI syntax.
5. `list_obs_flows` must expose `fts_used` and `fts_candidate_count` alongside `bodies_scanned`.
6. `fk-graft` must emit `self_mutated_warning` when a 2xx write succeeds as `as_actor` with
   `cross_tenant_write=False`.
"""

from __future__ import annotations

import gzip
import json
import subprocess
from pathlib import Path
from typing import Any

import httpx

from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Observation, Run
from hackbot.core.store import HuntStore
from hackbot.core.util import sha256_text, utc_now_iso
from hackbot.gateway import hostexec
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import coverage as web_cov
from hackbot.surfaces.web import pipeline as web_pipe
from hackbot.surfaces.web import site_repo as web_site_repo
from hackbot.surfaces.web import spa_analyzer
from hackbot.surfaces.web.proxy import WebScopeProxy
from hackbot.surfaces.web.sweep import ParameterSweeper
from tests.conftest import make_program, make_target


def _seed_web_target(store: HuntStore, cfg: HackbotConfig, tid: str = "tgt_gen7reg") -> Path:
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    pid = f"prg_{tid}"
    store.upsert_program(
        make_program(
            pid,
            platform="hackerone",
            handle=tid,
            scope_obj={"include": ["https://app.example.test"], "exclude": []},
        )
    )
    store.conn.execute("UPDATE programs SET anti_ai_status='allowed' WHERE program_id=?", (pid,))
    store.conn.commit()
    store.upsert_target(make_target(tid, pid, shared_folder=str(shared), surface_type="web", status="scouting"))
    return shared


def _seed_run(store: HuntStore, target_id: str, role: str, run_id: str, *, cand_id: int | None = None) -> tuple[Any, str]:
    tok = f"hb_{run_id}_tok_0123456789abcdef"
    tok_hash = sha256_text(tok)
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=target_id,
            role=role,
            harness="droid",
            model_id="deepseek",
            model_family="deepseek",
            script_mode="off",
            cap_token_hash=tok_hash,
            status="running",
            started_at=now,
            last_progress_at=now,
            current_cand_id=cand_id,
            wave_epoch=1,
        )
    )
    return store.get_run(run_id), tok


def test_proxy_rotate_actor_cookies_blocks_cross_account_login_and_signup_rebind(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web_target(store, tmp_cfg, "tgt_rebind")
    store.save_session("tgt_rebind", "user_a", cookies={"session": "alice_original_cookie_123456"}, headers={})
    proxy = WebScopeProxy(store, tmp_cfg, "tgt_rebind", port=0, allow_local_fixture_scope=True)

    # 1. POST /api/v1/sessions (logging in as Bob under X-HB-Actor: user_a) must NOT hijack user_a's cookie.
    bob_hdrs = httpx.Headers([("set-cookie", "session=bob_hijack_cookie_999999; Path=/; HttpOnly")])
    proxy._rotate_actor_cookies(
        "user_a", "app.example.test", 200, bob_hdrs, has_auth_override=False, method="POST", path_shape="/api/v1/sessions"
    )
    assert json.loads(store.get_session("tgt_rebind", "user_a")["cookies_json"])["session"] == "alice_original_cookie_123456"

    # 2. POST /api/v1/accounts (registering a throwaway account under user_a) must NOT hijack user_a's cookie.
    proxy._rotate_actor_cookies(
        "user_a", "app.example.test", 201, bob_hdrs, has_auth_override=False, method="POST", path_shape="/api/v1/accounts"
    )
    assert json.loads(store.get_session("tgt_rebind", "user_a")["cookies_json"])["session"] == "alice_original_cookie_123456"

    # 3. Normal sliding-session refresh on a non-auth route (GET /dashboard) MUST still rotate cleanly.
    renewed_hdrs = httpx.Headers([("set-cookie", "session=alice_sliding_renewed_789012; Path=/; HttpOnly")])
    proxy._rotate_actor_cookies(
        "user_a", "app.example.test", 200, renewed_hdrs, has_auth_override=False, method="GET", path_shape="/dashboard"
    )
    assert json.loads(store.get_session("tgt_rebind", "user_a")["cookies_json"])["session"] == "alice_sliding_renewed_789012"


def test_real_ast_grep_and_wakaru_binaries_parse_and_unpack(tmp_path: Path, tmp_cfg: HackbotConfig) -> None:
    sg_bin = Path(tmp_cfg.ast_grep_bin)
    if sg_bin.is_file():
        sg_cfg = Path(__file__).resolve().parents[2] / "src/hackbot/surfaces/web/ast_grep_rules/sgconfig.yml"
        (tmp_path / "app.js").write_text(
            'const a = sanitizer.bypassSecurityTrustHtml(raw);\n'
            'target.__proto__[k] = raw;\n'
            'window.location.href = nextUrl;\n'
            'window.addEventListener("message", (e) => { eval(e.data); });\n',
            encoding="utf-8",
        )
        (tmp_path / "view.html").write_text('<div v-html="bio"></div><div>{@html raw}</div>\n', encoding="utf-8")
        proc = subprocess.run(
            [str(sg_bin), "scan", "--config", str(sg_cfg), "--json", str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, f"ast-grep failed: {proc.stderr}"
        rules = {r["ruleId"] for r in json.loads(proc.stdout)}
        assert "vue-v-html-template" in rules
        assert "svelte-at-html-template" in rules
        assert "angular-bypass-security-trust-js" in rules
        assert "prototype-pollution-proto-assign" in rules
        assert "dom-navigation-sink" in rules

    wakaru_bin = Path(tmp_cfg.wakaru_bin)
    if wakaru_bin.is_file():
        wp_dir = tmp_path / "wp"
        out_dir = tmp_path / "wp_out"
        wp_dir.mkdir()
        out_dir.mkdir()
        (wp_dir / "main.js").write_text(
            '(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{100:function(e,t){t.api="/api/v1/admin"}}]);\n',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [str(wakaru_bin), "--unpack", "--force", str(wp_dir), "--output", str(out_dir)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, f"wakaru failed: {proc.stderr}"
        assert any(out_dir.glob("*.js"))

    # Also verify spa_analyzer treats wakaru "no bundle or chunk files detected" as clean no-op (not an error unknown).
    js_root = tmp_path / "shared_js"
    (js_root / "js").mkdir(parents=True)
    (js_root / "js" / "plain.js").write_text("console.log('hi');\n", encoding="utf-8")
    seen_wakaru_argv: list[str] = []

    def _fake_runner(wrapped: list[str], env: dict[str, str], timeout_s: float) -> hostexec.ProcResult:
        sep = wrapped.index("--")
        inner = wrapped[sep + 1 :]
        if Path(inner[0]).name == "wakaru":
            seen_wakaru_argv.extend(inner)
            return hostexec.ProcResult(1, b"", b"Error: no bundle or chunk files detected in directory input\n")
        return hostexec.ProcResult(0, b"", b"")

    cfg2 = HackbotConfig(
        data_dir=tmp_path / "d",
        var_dir=tmp_path / "v",
        work_dir=tmp_path / "w",
        bwrap_bin="/usr/bin/bwrap",
        wakaru_bin="/opt/hb-tools/bin/wakaru",
        jsluice_bin=str(tmp_path / "no-jsluice"),
        ast_grep_bin=str(tmp_path / "no-ast-grep"),
        wasm_decompile_bin=str(tmp_path / "no-wasm"),
    )
    if Path("/opt/hb-tools/bin/wakaru").is_file() and Path("/usr/bin/bwrap").is_file():
        res = spa_analyzer.analyze_offline_spa(cfg2, js_root / "js", root=js_root, run_decompile=True, runner=_fake_runner)
        assert "--unpack" in seen_wakaru_argv and "--force" in seen_wakaru_argv
        assert not any("wakaru unbundle failed" in u for u in res["unknowns"])


def test_site_repo_skips_404_routes_and_coverage_clears_probed_404_groups(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    shared = _seed_web_target(store, tmp_cfg, "tgt_cov404")
    pid = "prg_tgt_cov404"
    store.insert_observation(
        Observation(
            flow_id="flow_01GEN7OK0000000000000001",
            ts="2026-12-11T00:00:01Z",
            target_id="tgt_cov404",
            actor_profile="user_a",
            host="app.example.test",
            method="GET",
            path_shape="/api/orders",
            status=200,
            content_type="application/json",
            body_hash="a" * 64,
            body_len=20,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    store.insert_observation(
        Observation(
            flow_id="flow_01GEN7NF0000000000000002",
            ts="2026-12-11T00:00:02Z",
            target_id="tgt_cov404",
            actor_profile="user_a",
            host="app.example.test",
            method="GET",
            path_shape="/api/openapi.json",
            status=404,
            content_type="text/plain",
            body_hash="b" * 64,
            body_len=9,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    web_site_repo.materialize_site_repo(store, tmp_cfg, "tgt_cov404")
    twin_routes = store.read_twin_sidecar(pid, "routes")
    assert "/api/orders" in twin_routes
    assert "/api/openapi.json" not in twin_routes

    # Even if a stale manifest/sidecar already listed /swagger.json and /api/openapi.json,
    # probing /api/openapi.json (404 by user_a) must clear it from untouched_groups while unprobed /swagger.json stays.
    store.merge_twin_sidecar(pid, "routes", ["/api/openapi.json", "/swagger.json"])
    cov = web_cov.inventory_web_surface(store, "tgt_cov404")
    assert "/api/openapi.json" not in cov["untouched_route_groups"]
    assert "/swagger.json" in cov["untouched_route_groups"]


def test_final_gate_evidence_pack_prioritizes_actor_object_provenance_and_allows_obs_get(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web_target(store, tmp_cfg, "tgt_fgallow")
    pid = "prg_tgt_fgallow"
    hunter, _ = _seed_run(store, "tgt_fgallow", "web_deep", "run_gen7_hunter")

    def _write_flow(fid: str, method: str, path: str, body: dict[str, Any]) -> str:
        fp = tmp_cfg.flows_dir / f"{fid}.json.gz"
        raw_body = json.dumps(body)
        with gzip.open(fp, "wt", encoding="utf-8") as gz:
            json.dump(
                {
                    "url": f"https://app.example.test{path}",
                    "method": method,
                    "status": 200,
                    "request_headers": {},
                    "response_headers": {"Content-Type": "application/json"},
                    "response_body": raw_body,
                },
                gz,
            )
        store.insert_observation(
            Observation(
                flow_id=fid,
                ts="2026-12-11T00:00:05Z",
                target_id="tgt_fgallow",
                actor_profile="user_a",
                host="app.example.test",
                method=method,
                path_shape=path,
                status=200,
                content_type="application/json",
                body_hash=sha256_text(raw_body),
                body_len=len(raw_body),
                flow_file_ref=str(fp),
                entities_json="{}",
                scope_status="in_scope",
                run_id=str(hunter["run_id"]),
            )
        )
        return str(fp)

    proof_fid = "flow_01GEN7PRF0000000000001"
    prov_get_fid = "flow_01GEN7GET0000000000002"
    unrelated_fid = "flow_01GEN7OTH0000000000003"
    _write_flow(proof_fid, "POST", "/trade/account/introduction", {"client_id": "client_25356f50ae1ebb3f"})
    _write_flow(prov_get_fid, "GET", "/trade/account/clients/client_25356f50ae1ebb3f", {"officer_id": "acct_2d04b1c73edb10db"})
    _write_flow(unrelated_fid, "GET", "/other/secret", {"note": "unrelated"})

    store.insert_actor_object(
        ActorObject(
            obj_id="obj_client_1",
            program_id=pid,
            target_id="tgt_fgallow",
            actor="user_a",
            entity_type="client",
            field_name="client_id",
            value="client_25356f50ae1ebb3f",
            read_verify_flow_id=prov_get_fid,
            created_at="2026-12-11T00:00:05Z",
        )
    )

    cid = store.add_candidate(
        target_id="tgt_fgallow",
        reporter=hunter,
        title="Missing role check on trade introduction",
        locations=["POST /trade/account/introduction"],
        shipped_version="live",
        attacker_story=f"Created client_25356f50ae1ebb3f via {proof_fid}",
    )
    store.add_verdict(
        cand_id=cid,
        run=hunter,
        verdict="proved",
        reason="verified",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        proof_artifacts_json=json.dumps({"proof_flows": [proof_fid], "control_flows": []}),
    )
    fg_run, tok = _seed_run(store, "tgt_fgallow", "final_gate", "run_gen7_fg", cand_id=cid)
    cand = store.get_candidate(cid)
    prompt = web_pipe.prepare_final_gate_candidate(store, tmp_cfg, "tgt_fgallow", cand, fg_run)
    # Prompt must use exact CLI syntax (`--stance <real|drop|unsure> --severity ...`)
    assert "--stance <real|drop|unsure>" in prompt
    assert "<real|false_positive|uncertain>" not in prompt

    # Gateway `_judge_allowed_flows` must allow `hb obs get` on the host-surfaced `prov_get_fid`,
    # while STILL denying unrelated flows (`unrelated_fid`)!
    gw = GatewayHandler(store, config=tmp_cfg)
    try:
        res_ok = gw.handle_rpc({"op": "obs", "action": "get", "token": tok, "flow_id": prov_get_fid})
        assert res_ok["ok"] is True
        assert "acct_2d04b1c73edb10db" in str((res_ok.get("flow") or {}).get("response_body") or "")

        res_deny = gw.handle_rpc({"op": "obs", "action": "get", "token": tok, "flow_id": unrelated_fid})
        assert res_deny["ok"] is False
        assert "isolation" in res_deny["error"]
    finally:
        gw.close()


def test_obs_list_exposes_fts_used_and_fk_graft_warns_on_self_mutation(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web_target(store, tmp_cfg, "tgt_fts_fk")
    _, tok = _seed_run(store, "tgt_fts_fk", "web_deep", "run_gen7_fts")
    gw = GatewayHandler(store, config=tmp_cfg)
    try:
        res = gw.handle_rpc({"op": "obs", "action": "list", "token": tok, "body_grep": "nomatchtoken"})
        assert res["ok"] is True
        assert res["bodies_scanned"] == 0
        assert res["fts_used"] is True
        assert res["fts_candidate_count"] == 0
    finally:
        gw.close()

    # fk-graft: 2xx write as user_b that does NOT alter user_a's readback emits self_mutated_warning
    store.insert_actor_object(
        ActorObject(
            obj_id="obj_a",
            program_id="prg_tgt_fts_fk",
            target_id="tgt_fts_fk",
            actor="user_a",
            entity_type="account",
            field_name="account_id",
            value="acct_owner_a_1234",
            created_at="2026-12-11T00:00:01Z",
        )
    )
    eng = ParameterSweeper(store)

    def _fake_http(actor: str, method: str, url: str, body: Any = None, headers: Any = None) -> dict[str, Any]:
        if method == "GET":
            return {"ok": True, "status": 200, "flow_id": "flow_rb", "body": '{"id":"acct_owner_a_1234","name":"Alice"}', "signals": []}
        return {"ok": True, "status": 200, "flow_id": "flow_mut", "body": '{"id":"acct_other_b_5678","name":"Alice"}', "signals": []}

    out = eng.fk_graft(
        "tgt_fts_fk",
        "https://app.example.test/api/v1/me",
        "PATCH",
        {"account_id": "acct_other_b_5678", "name": "Alice"},
        _fake_http,
        from_actor="user_a",
        as_actor="user_b",
        readback_url="https://app.example.test/api/v1/me",
    )
    assert out["cross_tenant_write"] is False
    assert "self_mutated_warning" in out
    assert "user_b" in out["self_mutated_warning"]
