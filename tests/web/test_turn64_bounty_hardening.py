"""Turn 64 real-bounty structural hardening regression & invariant tests:
1. Full `<shared>/program-policy.md` + non-silent word-boundary `format_inline_policy()` (`driver.py` + `runner.py`).
2. Real-bounty-safe `mine_parameters()` (`sweep.py` + `server.py` + `cli.py`):
   - 2-baseline non-idempotent POST abort (prevents O(2N) signup/order spam & false positives)
   - `401`/`403`/`405` and `400` CSRF middleware rejection guards
   - Volatile JSON key masking (`request_id`/`timestamp`) + dynamic HTML fallback
   - `--mine-params form|all` encoding + target-vocabulary harvesting (`harvest_target_param_names`)
3. Local Unix socket dead-gateway fail-open in `hb coverage-hook` (`coverage.py` + `cli.py` + `runner.py`).
4. Canonical `scripts/build-hb-zipapp.sh` builds a verified zipapp with `hackbot.cli.entrypoint()` and non-zero exit on error.
5. Abstract sibling-router / Content-Type parity rule in `bb-web-hunt` within Droid budgets & zero lab-specific nouns.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import socket
import subprocess
import threading
import zipfile
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli
from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject, Observation
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime.runner import coverage_hook_command
from hackbot.surfaces.web import coverage as web_cov
from hackbot.surfaces.web import driver as web_driver
from hackbot.surfaces.web import sweep as web_sweep
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target


def test_turn64_policy_file_and_clean_non_silent_inline_truncation(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    # 1. Medium 1,800-char policy (previously clipped mid-word at 1,500) stays 100% intact
    medium_tail = "NEVER_CLIP_THIS_FINAL_RULE_TOKEN"
    medium_policy = ("Authorized scope and safe-harbor rule line.\n" * 40) + medium_tail
    assert 1600 < len(medium_policy) < web_driver.POLICY_INLINE_MAX_CHARS

    prog = make_program(
        "prg_pol_med",
        platform="hackerone",
        handle="medcorp",
        scope_obj={"include": ["api.medcorp.test"], "exclude": []},
    )
    prog.policy_text = medium_policy
    store.upsert_program(prog)
    shared = tmp_cfg.work_dir / "tgt_pol_med" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(make_target("tgt_pol_med", "prg_pol_med", surface_type="web", shared_folder=str(shared)))

    dossier_path = web_driver.compile_surface_dossier(store, "tgt_pol_med", shared)
    dossier_txt = dossier_path.read_text(encoding="utf-8")
    policy_file = shared / "program-policy.md"
    assert policy_file.is_file()
    assert medium_tail in policy_file.read_text(encoding="utf-8")
    assert medium_tail in dossier_txt
    assert "Policy truncated" not in dossier_txt

    # 2. Long 6,000-char real-bounty policy writes full file AND truncates cleanly on a boundary with explicit notice
    long_tail = "BOTTOM_OUT_OF_SCOPE_EXCLUSION_RULE"
    long_policy = ("Rule paragraph explaining rate limits, test accounts, and exclusions.\n" * 90) + long_tail
    assert len(long_policy) > web_driver.POLICY_INLINE_MAX_CHARS

    prog2 = make_program(
        "prg_pol_long",
        platform="bugcrowd",
        handle="bigcorp",
        scope_obj={"include": ["app.bigcorp.test"], "exclude": []},
    )
    prog2.policy_text = long_policy
    store.upsert_program(prog2)
    shared2 = tmp_cfg.work_dir / "tgt_pol_long" / "shared"
    shared2.mkdir(parents=True, exist_ok=True)
    store.upsert_target(make_target("tgt_pol_long", "prg_pol_long", surface_type="web", shared_folder=str(shared2)))

    dossier_path2 = web_driver.compile_surface_dossier(store, "tgt_pol_long", shared2)
    dossier_txt2 = dossier_path2.read_text(encoding="utf-8")
    policy_file2 = shared2 / "program-policy.md"
    assert long_tail in policy_file2.read_text(encoding="utf-8")
    assert "Policy truncated" in dossier_txt2
    assert "program-policy.md" in dossier_txt2
    # Must never end a rule line mid-word ("exclusi")
    assert "exclusi\n" not in dossier_txt2


def test_turn64_mine_parameters_stability_gates_volatile_masking_and_form_vocab(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Non-idempotent POST (201 then 409) aborts after EXACTLY 2 requests (zero 150-req storm, zero FPs)
    signup_calls = 0

    def non_idempotent_signup(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        nonlocal signup_calls
        signup_calls += 1
        if signup_calls == 1:
            return {"ok": True, "status": 201, "body": '{"id":"acct_1"}', "flow_id": "flow_s1"}
        return {"ok": True, "status": 409, "body": '{"error":"email_taken"}', "flow_id": f"flow_s{signup_calls}"}

    res_ni = web_sweep.mine_parameters(
        "https://api.example.com/api/v1/accounts",
        non_idempotent_signup,
        method="POST",
        location="json",
        base_body={"email": "probe@example.com"},
    )
    assert signup_calls == 2
    assert res_ni["incomplete"] is True
    assert res_ni["stopped_reason"] == "non_idempotent_baseline_201_to_409"
    assert res_ni["discovered"] == []

    # 2. Middleware 405 & 400-CSRF baselines abort in 1 request with loud incomplete warning
    def reject_405(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        return {"ok": True, "status": 405, "body": '{"error":"method_not_allowed"}', "flow_id": "flow_405"}

    res_405 = web_sweep.mine_parameters("https://api.example.com/submit", reject_405, method="GET", location="query")
    assert res_405["requests_sent"] == 1
    assert res_405["stopped_reason"] == "baseline_rejected_405"

    def reject_csrf(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        return {"ok": True, "status": 400, "body": '{"error":"antiforgery_token_invalid"}', "flow_id": "flow_csrf"}

    res_csrf = web_sweep.mine_parameters("https://api.example.com/submit", reject_csrf, method="POST", location="form")
    assert res_csrf["requests_sent"] == 1
    assert res_csrf["stopped_reason"] == "baseline_csrf_rejected"

    # 3. Custom app-specific volatile JSON keys (`ephemeral_handle`, `render_slot`) produce 0 FPs while finding real hidden key
    seq = 0

    def volatile_json_api(actor: str, method: str, url: str, body: Any) -> dict[str, Any]:
        nonlocal seq
        seq += 1
        base = {"ok": True, "ephemeral_handle": f"eh_{seq}", "render_slot": f"slot_{seq}"}
        if isinstance(body, dict) and "workspace_tier" in body:
            return {"ok": True, "status": 422, "body": json.dumps({**base, "err": "bad_tier"}), "flow_id": f"flow_v{seq}"}
        return {"ok": True, "status": 200, "body": json.dumps(base), "flow_id": f"flow_v{seq}"}

    res_vol = web_sweep.mine_parameters(
        "https://api.example.com/v1/settings",
        volatile_json_api,
        method="POST",
        location="json",
        param_names=[f"noise_{i}" for i in range(25)] + ["workspace_tier"],
        chunk_size=10,
    )
    assert res_vol.get("incomplete") is not True
    assert set(res_vol["baseline"]["volatile_keys_masked"]) == {"ephemeral_handle", "render_slot"}
    assert [d["param"] for d in res_vol["discovered"]] == ["workspace_tier"]
    assert res_vol["requests_sent"] < 15  # O(log N), NOT O(2N)

    # 4. Target-vocabulary harvesting + Gateway `_op_probe` `--mine-params all` discovers domain field via form encoding
    _pid, tid = seed_web_target(store)
    t = store.get_target(tid)
    shared = Path(str(t["shared_folder"]))
    api_dir = shared / "site-repo" / "api"
    api_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "forms.json").write_text(
        json.dumps({"forms": [{"action": "/update", "fields": [{"name": "_csrf"}, {"name": "billing_group_code"}]}]}),
        encoding="utf-8",
    )
    store.insert_actor_object(
        ActorObject(
            obj_id="obj_t64_1",
            target_id=tid,
            actor="user_a",
            entity_type="account",
            field_name="tenant_ledger_id",
            value="led_1234",
            created_at=utc_now_iso(),
        )
    )
    flow_file = tmp_cfg.flows_dir / "flow_t64_json.json.gz"
    flow_file.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(flow_file, "wt", encoding="utf-8") as gz:
        json.dump({"response_body": json.dumps({"division_slug": "north", "timestamp": 123})}, gz)
    store.insert_observation(
        Observation(
            flow_id="flow_t64_json",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            host="api.example.com",
            method="GET",
            path_shape="/api/v1/me",
            status=200,
            content_type="application/json",
            body_hash="h64",
            body_len=40,
            flow_file_ref=str(flow_file),
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )

    harvested = web_sweep.harvest_target_param_names(store, tid, shared=shared)
    assert "tenant_ledger_id" in harvested
    assert "billing_group_code" in harvested
    assert "division_slug" in harvested
    assert "_csrf" not in harvested
    assert "timestamp" not in harvested

    # Run GatewayHandler._op_probe with mine_params="all" and verify form Content-Type & vocab discovery!
    gw = GatewayHandler(store, config=tmp_cfg)
    seed_run(store, run_id="run_t64_probe", target_id=tid, role="web_deep")
    run = dict(store.get_run("run_t64_probe"))
    seen_form_ct = False

    def fake_exec_http(
        _run: Any,
        _tid: str,
        actor: str,
        method: str,
        url: str,
        body: Any,
        *,
        extra_headers: dict[str, str] | None = None,
        follow_redirects: bool = False,
    ) -> dict[str, Any]:
        nonlocal seen_form_ct
        ct = {k.lower(): v for k, v in (extra_headers or {}).items()}.get("content-type", "")
        if "application/x-www-form-urlencoded" in ct:
            seen_form_ct = True
            if isinstance(body, str) and "billing_group_code=" in body:
                return {"ok": True, "status": 200, "body": '{"accepted":"billing_group_code"}', "flow_id": "flow_f_hit"}
            return {"ok": True, "status": 200, "body": '{"accepted":null}', "flow_id": "flow_f_base"}
        return {"ok": True, "status": 200, "body": '{"ok":true}', "flow_id": "flow_other"}

    monkeypatch.setattr(gw, "_execute_scoped_http", fake_exec_http)
    probe_res = gw._op_probe(run, {"url": "https://api.example.com/update", "method": "POST", "actor": "user_a", "mine_params": "all"})
    assert probe_res["ok"] is True
    assert seen_form_ct is True
    assert probe_res["vocab_harvested_count"] >= 3
    assert any(d["param"] == "billing_group_code" and d["location"] == "form" for d in probe_res["discovered"])


def test_turn64_coverage_hook_dead_socket_fail_open_vs_live_socket_block(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _pid, tid = seed_web_target(store)
    web_driver.WebSurfaceDriver().prepare(tmp_cfg, store, tid)
    store.save_session(tid, "user_a", cookies={"s": "a"}, headers={})
    store.insert_observation(
        Observation(
            flow_id="flow_t64_cov1",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_a",
            host="api.example.com",
            method="GET",
            path_shape="/api/v1/items",
            status=200,
            content_type="application/json",
            body_hash="hc1",
            body_len=20,
            flow_file_ref="/tmp/none.json.gz",
            entities_json="{}",
            scope_status="in_scope",
            unreliable=0,
        )
    )

    # 1. coverage_hook_command passes HACKBOT_SOCKET while keeping `--target <tid>` suffix intact
    cmd = coverage_hook_command(tmp_cfg, tid)
    assert f"HACKBOT_SOCKET={tmp_cfg.gateway_socket_path}" in cmd
    assert cmd.endswith(f"coverage-hook --target {tid}")

    monkeypatch.setenv("HACKBOT_DATA_DIR", str(tmp_cfg.data_dir))
    monkeypatch.setenv("HACKBOT_VAR_DIR", str(tmp_cfg.var_dir))
    monkeypatch.setenv("HACKBOT_WORK_DIR", str(tmp_cfg.work_dir))
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)

    # 2. Dead/missing HACKBOT_SOCKET fails open cleanly (empty stdout, does NOT burn Stop #1!)
    dead_sock = tmp_path / "dead-gw.sock"
    monkeypatch.setenv("HACKBOT_SOCKET", str(dead_sock))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "sess-dead"})))
    assert cli.main(["coverage-hook", "--target", tid, "--role", "web_deep", "--run-id", "run_dead_1"]) == 0
    assert capsys.readouterr().out.strip() == ""
    assert not web_cov.state_path(tmp_cfg.var_dir, tid, run_id="run_dead_1").exists()

    # 3. Live listening AF_UNIX socket runs coverage normally and blocks Stop #1 on 0 candidates
    live_sock_path = Path(f"/tmp/hb-test-cov-{os.getpid()}.sock")
    live_sock_path.unlink(missing_ok=True)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(live_sock_path))
    srv.listen(4)
    stop_evt = threading.Event()

    def _accept_loop() -> None:
        srv.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                continue

    t_srv = threading.Thread(target=_accept_loop, daemon=True)
    t_srv.start()
    try:
        monkeypatch.setenv("HACKBOT_SOCKET", str(live_sock_path))
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"session_id": "sess-live"})))
        assert cli.main(["coverage-hook", "--target", tid, "--role", "web_deep"]) == 0
        out = capsys.readouterr().out.strip()
        assert json.loads(out)["decision"] == "block"
    finally:
        stop_evt.set()
        t_srv.join(timeout=2.0)
        srv.close()
        live_sock_path.unlink(missing_ok=True)


def test_turn64_canonical_zipapp_builder_enforces_entrypoint_exit_code(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    builder = repo_root / "scripts" / "build-hb-zipapp.sh"
    assert builder.is_file()
    assert os.access(builder, os.X_OK)
    assert "hackbot.cli:entrypoint" in builder.read_text(encoding="utf-8")

    out_bin = tmp_path / "hb-test"
    build = subprocess.run([str(builder), str(out_bin)], capture_output=True, text=True, check=False)
    assert build.returncode == 0, build.stderr
    with zipfile.ZipFile(out_bin) as zf:
        assert "hackbot.cli.entrypoint()" in zf.read("__main__.py").decode("utf-8")

    # Built zipapp MUST exit non-zero (1) on Connection refused (`ok: false`)
    proc = subprocess.run([str(out_bin), "req", "GET", "http://127.0.0.1:1/test"], capture_output=True, text=True, check=False)
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["ok"] is False


def test_turn64_bb_web_hunt_parity_rule_stays_within_budget_and_general() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    skill_text = (repo_root / "skills" / "bb-web-hunt" / "SKILL.md").read_text(encoding="utf-8")
    lines = skill_text.splitlines()
    assert len(lines) <= 55
    assert "--mine-params both|form|all" in skill_text
    assert "route prefixes or request encodings" in skill_text
    # Zero lab/CTF-specific overfitting terms
    for forbidden in ("tarnbuckle", "ferrymoor", "thornquist", "introducer_code", "/trade/", "/customer/", "BBCTF"):
        assert forbidden.lower() not in skill_text.lower()
