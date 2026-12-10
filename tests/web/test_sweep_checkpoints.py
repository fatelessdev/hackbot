"""Tests for persistent SQLite sweep_checkpoints and `hb sweep` / `hb probe --resume`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli as hb
from hackbot.core.config import HackbotConfig
from hackbot.core.models import ActorObject
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway.server import GatewayHandler
from tests.conftest import make_program, make_target
from tests.seed import seed_run


def _seed_gateway_web_run(
    store: HuntStore,
    tmp_cfg: HackbotConfig,
    tmp_path: Path,
    tid: str = "tgt_swp",
) -> tuple[GatewayHandler, str]:
    pid = f"prg_{tid}"
    url = "https://api.example.com"
    store.upsert_program(
        make_program(
            pid,
            handle=f"prog-{tid}",
            scope_obj={"include": [url, "api.example.com"], "exclude": [], "blocked_paths": ["/logout*"]},
            anti_ai_status="allowed",
        )
    )
    shared = tmp_path / f"shared_{tid}"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        make_target(
            tid,
            pid,
            surface_type="web",
            status="scouting",
            source_path=url,
            shared_folder=str(shared),
        )
    )
    tok = seed_run(store, run_id=f"run_{tid}", target_id=tid, role="web_deep")
    handler = GatewayHandler(store, config=tmp_cfg)
    return handler, tok


def test_sweep_id_swap_checkpoint_resume_and_params_hash_validation(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler, tok = _seed_gateway_web_run(store, tmp_cfg, tmp_path, "tgt_idswap")
    for i in range(4):
        store.insert_actor_object(
            ActorObject(
                obj_id=f"obj_{i}",
                target_id="tgt_idswap",
                actor="user_a",
                entity_type="order",
                field_name="order_id",
                value=str(100 + i),
                canary_token=f"CANARY_{i}",
                created_at=utc_now_iso(),
            )
        )

    calls: list[str] = []
    block_on_third = True

    def fake_exec(run: Any, tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        calls.append(url)
        if block_on_third and url.endswith("/102"):
            return {"ok": False, "error": "waf_frozen: host cooling down"}
        idx = int(url.rsplit("/", 1)[-1]) - 100
        return {"ok": True, "status": 200, "body": f"leaked CANARY_{idx}", "flow_id": f"flow_{idx}"}

    monkeypatch.setattr(handler, "_execute_scoped_http", fake_exec)

    # First run stops on index 2 (/102) due to waf_frozen
    res1 = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "id_swap", "url": "https://api.example.com/orders/{order_id}", "method": "GET"}
    )
    assert res1["ok"] is True
    assert res1["incomplete"] is True
    assert "waf_frozen" in res1["stopped_reason"]
    ckpt_id = res1["checkpoint_id"]
    assert ckpt_id.startswith("chk_")
    row = store.get_sweep_checkpoint(ckpt_id)
    assert row is not None and row["status"] == "incomplete" and int(row["cursor_index"]) == 2
    assert calls == [
        "https://api.example.com/orders/100",
        "https://api.example.com/orders/101",
        "https://api.example.com/orders/102",
    ]

    # Mismatched endpoint/method/actor must be rejected
    bad = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "id_swap", "url": "https://api.example.com/other/{order_id}", "method": "GET", "resume": ckpt_id}
    )
    assert bad["ok"] is False and "params_hash mismatch" in bad["error"]

    # Resume after cooldown: skips /100 and /101, continues from /102 and /103, merges all 4 findings, marks complete
    block_on_third = False
    calls.clear()
    res2 = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "id_swap", "url": "https://api.example.com/orders/{order_id}", "method": "GET", "resume": ckpt_id}
    )
    assert res2["ok"] is True
    assert not res2.get("incomplete")
    assert res2["resumed_from"] == ckpt_id and res2["checkpoint_completed"] is True
    assert calls == ["https://api.example.com/orders/102", "https://api.example.com/orders/103"]
    assert len(res2["findings"]) == 4
    assert all(f["canary_hit"] is True for f in res2["findings"])
    row2 = store.get_sweep_checkpoint(ckpt_id)
    assert row2 is not None and row2["status"] == "complete"


def test_replay_set_and_authz_matrix_checkpoint_and_resume(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler, tok = _seed_gateway_web_run(store, tmp_cfg, tmp_path, "tgt_rep_am")

    # 1. replay_set via `hb probe --mutations-json` + `--resume`
    rep_calls: list[dict[str, Any]] = []
    fail_rep = True

    def fake_rep(run: Any, tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        parsed = json.loads(body) if isinstance(body, str) else {}
        rep_calls.append(parsed)
        if fail_rep and parsed.get("role") == "admin":
            return {"ok": False, "error": "budget_exhausted"}
        return {"ok": True, "status": 200, "body": f"ok:{parsed.get('role')}", "flow_id": f"flow_r_{parsed.get('role')}"}

    monkeypatch.setattr(handler, "_execute_scoped_http", fake_rep)
    muts = [{"role": "user"}, {"role": "staff"}, {"role": "admin"}, {"role": "superadmin"}]
    r1 = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/profile", "method": "POST", "mutations": muts}
    )
    assert r1["ok"] is True and r1["incomplete"] is True and r1["checkpoint_id"].startswith("chk_")
    assert len(rep_calls) == 3

    fail_rep = False
    rep_calls.clear()
    r2 = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/profile", "method": "POST", "mutations": muts, "resume": r1["checkpoint_id"]}
    )
    assert r2["ok"] is True and not r2.get("incomplete") and r2["checkpoint_completed"] is True
    assert [c["role"] for c in rep_calls] == ["admin", "superadmin"]
    assert len(r2["outcomes"]) == 4
    row_rep = store.get_sweep_checkpoint(r1["checkpoint_id"])
    assert row_rep is not None and row_rep["status"] == "complete"

    # 2. authz_matrix via `hb sweep --mode authz-matrix` + `--resume`
    am_calls: list[str] = []
    fail_am = True

    def fake_am(run: Any, tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        am_calls.append(actor)
        if fail_am and actor == "user_b":
            return {"ok": False, "error": "session_expired: user_b cookie invalid"}
        if actor == "unauth":
            return {"ok": True, "status": 401, "body": "unauthorized", "flow_id": "flow_unauth"}
        return {"ok": True, "status": 200, "body": '{"secret":"alice_data"}', "flow_id": f"flow_{actor}"}

    monkeypatch.setattr(handler, "_execute_scoped_http", fake_am)
    actors = ["unauth", "user_a", "user_b", "admin"]
    a1 = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "authz-matrix", "url": "https://api.example.com/vault", "actors": actors}
    )
    assert a1["ok"] is True and a1["incomplete"] is True and a1["checkpoint_id"].startswith("chk_")
    assert am_calls == ["unauth", "user_a", "user_b"]

    fail_am = False
    am_calls.clear()
    a2 = handler.handle_rpc(
        {"token": tok, "op": "sweep", "mode": "authz-matrix", "url": "https://api.example.com/vault", "actors": actors, "resume": a1["checkpoint_id"]}
    )
    assert a2["ok"] is True and not a2.get("incomplete") and a2["checkpoint_completed"] is True
    assert am_calls == ["user_b", "admin"]
    assert a2["matrix"]["user_b"]["same_as_owner"] is True
    assert set(a2["matrix"].keys()) == set(actors)
    row_am = store.get_sweep_checkpoint(a1["checkpoint_id"])
    assert row_am is not None and row_am["status"] == "complete"


def test_mine_parameters_checkpoint_resume_and_cli_flags(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Verify CLI parsers accept `--resume` on both `hb sweep` and `hb probe`
    parser = hb.build_parser()
    sw_args = parser.parse_args(["sweep", "https://api.example.com/orders/{id}", "--resume", "chk_123"])
    pb_args = parser.parse_args(["probe", "https://api.example.com/search", "--mine-params", "query", "--resume", "chk_456"])
    assert sw_args.resume == "chk_123"
    assert pb_args.resume == "chk_456"

    handler, tok = _seed_gateway_web_run(store, tmp_cfg, tmp_path, "tgt_mine")
    params = [f"p{i}" for i in range(30)]
    probed_urls: list[str] = []
    stop_second_chunk = True

    def fake_mine(run: Any, tid: str, actor: str, method: str, url: str, body: Any, **kw: Any) -> dict[str, Any]:
        probed_urls.append(url)
        if stop_second_chunk and "p15=" in url:
            return {"ok": False, "error": "rate_limit_exceeded"}
        if "p2=" in url:
            return {"ok": True, "status": 200, "body": '{"hit":"p2_found"}', "flow_id": "flow_p2"}
        if "p22=" in url:
            return {"ok": True, "status": 200, "body": '{"hit":"p22_found"}', "flow_id": "flow_p22"}
        return {"ok": True, "status": 200, "body": '{"ok":true}', "flow_id": "flow_base"}

    monkeypatch.setattr(handler, "_execute_scoped_http", fake_mine)

    # First run: chunk 0..14 discovers p2; chunk 15..29 stops on rate_limit
    m1 = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/search", "mine_params": "query", "param_names": params}
    )
    assert m1["ok"] is True
    assert m1["incomplete"] is True
    assert "rate_limit" in m1["stopped_reason"]
    ckpt_id = m1["checkpoint_id"]
    assert ckpt_id.startswith("chk_")
    assert [d["param"] for d in m1["discovered"]] == ["p2"]
    row = store.get_sweep_checkpoint(ckpt_id)
    assert row is not None and row["status"] == "incomplete" and int(row["cursor_index"]) == 15

    # Mismatched actor rejected
    bad = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/search", "actor": "user_b", "mine_params": "query", "param_names": params, "resume": ckpt_id}
    )
    assert bad["ok"] is False and "params_hash mismatch" in bad["error"]

    # Resume: skips chunk 0..14 (never sends p2= again), probes chunk 15..29, discovers p22, merges p2+p22, marks complete
    stop_second_chunk = False
    probed_urls.clear()
    m2 = handler.handle_rpc(
        {"token": tok, "op": "probe", "url": "https://api.example.com/search", "mine_params": "query", "param_names": params, "resume": ckpt_id}
    )
    assert m2["ok"] is True
    assert not m2.get("incomplete")
    assert m2["resumed_from"] == ckpt_id and m2["checkpoint_completed"] is True
    assert all("p2=" not in u for u in probed_urls)
    assert {d["param"] for d in m2["discovered"]} == {"p2", "p22"}
    row2 = store.get_sweep_checkpoint(ckpt_id)
    assert row2 is not None and row2["status"] == "complete"
