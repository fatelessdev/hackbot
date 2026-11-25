from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import make_program, make_target

from hackbot.config import HackbotConfig
from hackbot.gateway import GatewayHandler, verify_resolved_host_public
from hackbot.models import Claim, Hypothesis, Run
from hackbot.pack import redact_data, redact_text, seal_bundle, verify_bundle_sha256
from hackbot.store import HuntStore
from hackbot.util import compute_dedup_fingerprint, generate_cap_token, new_ulid, safe_json_dumps, utc_now_iso


def _seed_run(
    store: HuntStore,
    *,
    run_id: str = "run_hunt1",
    target_id: str = "tgt_gw",
    task_kind: str = "conveyor",
    token_scope: str = "hunter",
    scoped_claim_id: str | None = None,
    model_family: str = "zhipu",
) -> str:
    raw_tok, tok_hash = generate_cap_token()
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_id,
            target_id=target_id,
            task_kind=task_kind,
            resource_class="light_io",
            harness="acp.daemon-droid",
            model_id="custom:glm-5-3",
            model_family=model_family,
            script_mode="off",
            cap_token_hash=tok_hash,
            token_scope=token_scope,
            scoped_claim_id=scoped_claim_id,
            last_progress_at=now,
            started_at=now,
            status="running",
        )
    )
    return raw_tok


def _seed_gw_env(store: HuntStore) -> tuple[str, str, str]:
    prog = make_program(
        "prg_gw",
        platform="bugcrowd",
        handle="acme-bc",
        scope_obj={"include": ["api.example.com"], "exclude": ["admin.example.com"], "blocked_paths": ["/logout"]},
        max_rps=0.8,
    )
    store.upsert_program(prog)
    tgt = make_target("tgt_gw", "prg_gw", surface_type="web", status="running")
    store.upsert_target(tgt)
    hyp = Hypothesis(
        hyp_id="hyp_gw_1",
        target_id="tgt_gw",
        source="slice",
        domain_skill="bb-hunt-web",
        endpoint_or_commit="https://api.example.com/v1/orders",
        boundary="owner check on order_id",
        title="Orders IDOR boundary",
        slice_spec_json=safe_json_dumps({"slice_id": "slice_gw_1"}),
        precommitted_bar="Cross-tenant order read verified",
        status="queued",
        updated_at=utc_now_iso(),
    )
    store.insert_hypothesis(hyp)
    return prog.program_id, tgt.target_id, hyp.hyp_id


def test_pack_redaction_and_tamper_detection(tmp_path: Path) -> None:
    src = tmp_path / "raw_bundle"
    src.mkdir()
    secret_tok = "ghp_1234567890abcdefghijklmnopqrstuv"
    (src / "notes.md").write_text(f"Authorization: Bearer {secret_tok}\nHome: {Path.home()}\n", encoding="utf-8")
    (src / "meta.json").write_text(json.dumps({"password": "hunter2_password", "url": "https://api.example.com/x"}), encoding="utf-8")

    assert secret_tok not in redact_text(f"Authorization: Bearer {secret_tok}")
    assert redact_data({"api_key": "secret123", "ok": "val"})["api_key"] == "[REDACTED]"

    sealed, digest = seal_bundle(src, tmp_path / "sealed", metadata={"claim_id": "clm_1"})
    ok, _ = verify_bundle_sha256(sealed, digest)
    assert ok
    assert secret_tok not in (sealed / "notes.md").read_text(encoding="utf-8")
    assert json.loads((sealed / "meta.json").read_text(encoding="utf-8"))["password"] == "[REDACTED]"

    # Tampering fails hash check
    (sealed / "notes.md").write_text("tampered content", encoding="utf-8")
    ok_after, reason = verify_bundle_sha256(sealed, digest)
    assert not ok_after
    assert "mismatch" in reason.lower()


def test_gateway_auth_fast_pass_claims_rate_limit_and_waf(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_gw_env(store)
    alerts: list[tuple[str, dict[str, Any]]] = []
    now_clock = [100.0]

    def fake_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        if "ratelimit" in url:
            return {"status": 429, "headers": {"content-type": "text/plain"}, "body": "Rate limit exceeded cf-ray: 123"}
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": json.dumps({"order_id": "ord_99", "owner": "user_a"})}

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=fake_http,
        notifier=lambda title, data: alerts.append((title, data)),
        clock=lambda: now_clock[0],
        dns_resolver=lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )

    # Host Mission Control status works unauthenticated; worker ops require valid token
    st = gw.handle_rpc({"op": "status"})
    assert st["ok"] is True
    assert gw.handle_rpc({"op": "fetch", "url": "https://api.example.com/v1/orders"})["ok"] is False

    # fast_pass cannot call dead_end, can mark fast_pass_done & submit claim without closing hyp_id
    fp_tok = _seed_run(store, run_id="run_fp1", task_kind="fast_pass")
    assert gw.handle_rpc({"token": fp_tok, "op": "dead_end", "hyp_id": "hyp_gw_1"})["ok"] is False
    assert gw.handle_rpc({"token": fp_tok, "op": "fast_pass_done", "hyp_id": "hyp_gw_1"})["ok"] is True
    hyp = store.get_hypothesis("hyp_gw_1")
    assert hyp is not None and hyp["fast_pass_done"] == 1 and hyp["status"] == "queued"

    # Two distinct claims on same hyp_id succeed; duplicate dedup_fingerprint fails
    b1 = tmp_cfg.work_dir / "run_fp1" / "bundle"
    b1.mkdir(parents=True)
    (b1 / "repro.txt").write_text("ok", encoding="utf-8")
    r_c1 = gw.handle_rpc(
        {
            "token": fp_tok,
            "op": "claim",
            "action": "submit",
            "hyp_id": "hyp_gw_1",
            "raw_bundle_dir": "./bundle",
            "severity_est": "medium",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            "cwe": "CWE-639",
            "root_cause_hash": "rc_hash_1",
            "repro_cmd": "echo ok",
            "neg_control_cmd": "false",
        }
    )
    assert r_c1["ok"] is True
    assert store.get_hypothesis("hyp_gw_1")["status"] == "queued"  # fast_pass still leaves queued

    conv_tok = _seed_run(store, run_id="run_conv1", task_kind="conveyor")
    b2 = tmp_cfg.work_dir / "run_conv1" / "bundle"
    b2.mkdir(parents=True)
    (b2 / "repro.txt").write_text("ok2", encoding="utf-8")
    r_c2 = gw.handle_rpc(
        {
            "token": conv_tok,
            "op": "claim",
            "action": "submit",
            "hyp_id": "hyp_gw_1",
            "raw_bundle_dir": str(b2),
            "severity_est": "high",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-285",
            "root_cause_hash": "rc_hash_2",
            "repro_cmd": "echo ok2",
            "neg_control_cmd": "false",
        }
    )
    assert r_c2["ok"] is True

    # Duplicate root_cause_hash/endpoint/cwe blocked
    r_dup = gw.handle_rpc(
        {
            "token": conv_tok,
            "op": "claim",
            "action": "submit",
            "hyp_id": "hyp_gw_1",
            "raw_bundle_dir": str(b2),
            "severity_est": "high",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-285",
            "root_cause_hash": "rc_hash_2",
            "repro_cmd": "echo ok2",
            "neg_control_cmd": "false",
        }
    )
    assert r_dup["ok"] is False and "duplicate claim" in r_dup["error"]

    # Falsifier token locked strictly to scoped_claim_id
    fal_tok = _seed_run(store, run_id="run_fal1", task_kind="brake2_falsify", token_scope="falsifier", scoped_claim_id=r_c1["claim_id"], model_family="anthropic")
    assert gw.handle_rpc({"token": fal_tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})["ok"] is False
    assert gw.handle_rpc({"token": fal_tok, "op": "dead_end", "hyp_id": "hyp_gw_1"})["ok"] is False
    assert gw.handle_rpc({"token": fal_tok, "op": "claim", "action": "get", "claim_id": r_c2["claim_id"]})["ok"] is False
    assert gw.handle_rpc({"token": fal_tok, "op": "claim", "action": "get", "claim_id": r_c1["claim_id"]})["ok"] is True

    # RPS & WAF freeze + ops (fetch, replay, sweep, browse, obs, fact, obj, attempt)
    f1 = gw.handle_rpc({"token": conv_tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})
    assert f1["ok"] is True and f1["status"] == 200
    now_clock[0] += 5.0
    rep = gw.handle_rpc({"token": conv_tok, "op": "replay", "flow_id": f1["flow_id"]})
    assert rep["ok"] is True and rep["status"] == 200
    assert gw.handle_rpc({"token": conv_tok, "op": "obs", "action": "get", "flow_id": f1["flow_id"]})["ok"] is True
    assert gw.handle_rpc({"token": conv_tok, "op": "fact", "action": "add", "fact_kind": "auth", "summary": "Orders API returns owner field"})["ok"] is True
    assert gw.handle_rpc({"token": conv_tok, "op": "fact", "action": "list"})["ok"] is True
    assert gw.handle_rpc({"token": conv_tok, "op": "obj", "action": "add", "entity_type": "order", "field_name": "order_id", "value": "ord_99", "signup_email": "bad@gmail.com", "researcher_handle": "dashi"})["ok"] is False
    # The handle is the Operator's: an agent naming its own is ignored.
    assert gw.handle_rpc({"token": conv_tok, "op": "obj", "action": "add", "entity_type": "order", "field_name": "order_id", "value": "ord_99", "signup_email": "dashi+u1@bugcrowdninja.com", "researcher_handle": "dashi"})["ok"] is False
    tmp_cfg.researcher_handle = "dashi"
    assert gw.handle_rpc({"token": conv_tok, "op": "obj", "action": "add", "entity_type": "order", "field_name": "order_id", "value": "ord_99", "signup_email": "dashi+u1@bugcrowdninja.com"})["ok"] is True
    assert gw.handle_rpc({"token": conv_tok, "op": "attempt", "hyp_id": "hyp_gw_1", "probe": "swap-order-id"})["ok"] is True

    now_clock[0] += 5.0
    assert gw.handle_rpc({"token": conv_tok, "op": "slice", "action": "show", "hyp_id": "slice_gw_1"})["hypothesis"]["hyp_id"] == "hyp_gw_1"
    assert gw.handle_rpc({"token": conv_tok, "op": "browse", "action": "goto", "args": {"url": "https://api.example.com/app"}})["ok"] is True
    now_clock[0] += 5.0
    assert gw.handle_rpc({"token": conv_tok, "op": "sweep", "mode": "id_swap", "url": "https://api.example.com/v1/orders/{order_id}"})["ok"] is True

    # Trigger 429 WAF freeze -> 15 min freeze + Discord alert
    now_clock[0] += 10.0
    waf_resp = gw.handle_rpc({"token": conv_tok, "op": "fetch", "url": "https://api.example.com/ratelimit"})
    assert waf_resp["ok"] is False and waf_resp["error"] == "waf_frozen"
    assert any("WAF Cooldown" in title for title, _ in alerts)
    now_clock[0] += 5.0
    blocked_again = gw.handle_rpc({"token": conv_tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})
    assert blocked_again["ok"] is False and blocked_again["error"] == "waf_frozen"

    # Rate limit triggers when firing rapid bursts without advancing clock
    now_clock[0] += 1000.0
    r_ok1 = gw.handle_rpc({"token": conv_tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})
    r_ok2 = gw.handle_rpc({"token": conv_tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})
    r_lim = gw.handle_rpc({"token": conv_tok, "op": "fetch", "url": "https://api.example.com/v1/orders"})
    assert r_ok1["ok"] and (not r_lim["ok"]) and "rate_limit" in r_lim["error"]


def test_gateway_token_cannot_touch_another_targets_state(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_gw_env(store)
    store.upsert_target(make_target("tgt_other", "prg_gw", surface_type="web", status="running"))
    store.insert_hypothesis(
        Hypothesis(
            hyp_id="hyp_other",
            target_id="tgt_other",
            source="slice",
            domain_skill="bb-hunt-web",
            endpoint_or_commit="https://api.example.com/v1/invoices",
            boundary="owner check on invoice_id",
            title="Invoices IDOR boundary",
            slice_spec_json=safe_json_dumps({"slice_id": "slice_other"}),
            precommitted_bar="Cross-tenant invoice read verified",
            status="queued",
            updated_at=utc_now_iso(),
        )
    )
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"}, notifier=lambda t, d: None)
    tok = _seed_run(store, run_id="run_scoped", target_id="tgt_gw", task_kind="conveyor")

    for req in (
        {"op": "dead_end", "hyp_id": "hyp_other"},
        {"op": "fast_pass_done", "hyp_id": "hyp_other"},
        {"op": "attempt", "hyp_id": "hyp_other", "probe": "swap-invoice-id"},
    ):
        assert gw.handle_rpc({"token": tok, **req})["ok"] is False
    other = store.get_hypothesis("hyp_other")
    assert other is not None and other["status"] == "queued" and other["fast_pass_done"] == 0
    assert json.loads(other["attempt_hashes_json"] or "[]") == []

    # Requests that are valid JSON but not objects get an error reply instead of an exception
    for bad in ([], "status", 7, None):
        assert gw.handle_rpc(bad)["ok"] is False  # type: ignore[arg-type]


def test_verify_resolved_host_public_blocks_private_and_metadata_dns() -> None:
    def meta_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    def loop_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    def mapped_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", port, 0, 0))]

    def public_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    for bad in (meta_resolver, loop_resolver, mapped_resolver):
        with pytest.raises(PermissionError, match="blocked private/metadata IP"):
            verify_resolved_host_public("https://rebind.example.com/v1/me", resolver=bad)

    verify_resolved_host_public("https://public.example.com/v1/me", resolver=public_resolver)


def test_gateway_browse_blocks_private_dns_resolution(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _seed_gw_env(store)
    tok = _seed_run(store, run_id="run_br_dns", target_id="tgt_gw", task_kind="conveyor")
    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        dns_resolver=lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))],
    )
    resp = gw.handle_rpc({"token": tok, "op": "browse", "action": "goto", "args": {"url": "https://api.example.com/admin"}})
    assert resp["ok"] is False and "blocked private/metadata IP" in resp["error"]


def test_claim_submit_confines_bundle_to_run_workspace(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    _seed_gw_env(store)
    tok = _seed_run(store, run_id="run_bconf", target_id="tgt_gw", task_kind="conveyor")
    ws = tmp_cfg.work_dir / "run_bconf"
    ws.mkdir(parents=True)
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=lambda *a: {"status": 200, "headers": {}, "body": "{}"},
        notifier=lambda t, d: None,
    )
    for bad in (".", "../outside_secret", str(outside), "~/bundle"):
        res = gw.handle_rpc(
            {
                "token": tok,
                "op": "claim",
                "action": "submit",
                "hyp_id": "hyp_gw_1",
                "raw_bundle_dir": bad,
                "severity_est": "medium",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
                "cwe": "CWE-639",
                "root_cause_hash": "rc_bconf_bad",
                "repro_cmd": "echo ok",
                "neg_control_cmd": "false",
            }
        )
        assert res["ok"] is False and "bundle path denied" in res["error"], (bad, res)

    bundle = ws / "bundle"
    bundle.mkdir()
    (bundle / "repro.txt").write_text("poc", encoding="utf-8")
    ok_res = gw.handle_rpc(
        {
            "token": tok,
            "op": "claim",
            "action": "submit",
            "hyp_id": "hyp_gw_1",
            "raw_bundle_dir": "./bundle",
            "severity_est": "medium",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            "cwe": "CWE-639",
            "root_cause_hash": "rc_bconf_ok",
            "repro_cmd": "echo ok",
            "neg_control_cmd": "false",
        }
    )
    assert ok_res["ok"] is True, ok_res


def test_seal_bundle_rejects_symlinks_and_caps(tmp_path: Path) -> None:
    src_many = tmp_path / "many"
    src_many.mkdir()
    for idx in range(3):
        (src_many / f"f{idx}.txt").write_text("ok", encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds 2 files"):
        seal_bundle(src_many, tmp_path / "out_many", max_files=2)

    src_big = tmp_path / "big"
    src_big.mkdir()
    (src_big / "big.txt").write_text("x" * 32, encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds 10 bytes"):
        seal_bundle(src_big, tmp_path / "out_big", max_bytes=10)

    ext = tmp_path / "host_secret.txt"
    ext.write_text("top-secret", encoding="utf-8")
    src_link = tmp_path / "with_link"
    src_link.mkdir()
    (src_link / "ok.txt").write_text("poc", encoding="utf-8")
    dest_link = tmp_path / "out_link"
    try:
        (src_link / "poc.txt").symlink_to(ext)
    except OSError:
        pass
    else:
        with pytest.raises(ValueError, match="symlinks are forbidden"):
            seal_bundle(src_link, dest_link)
        assert not (dest_link / "poc.txt").exists()
