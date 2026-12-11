"""Turn 66 regression & property tests for all 6 genuine + 4 adjacent real-bounty fixes surfaced on Thrandlecote."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation, Program, Run, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, new_ulid, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import coverage, ops as web_ops, pipeline as web_pipe, site_repo, watchdog
from hackbot.surfaces.web.proxy import WebScopeProxy


def _seed_target_and_run(
    store: HuntStore,
    cfg: HackbotConfig,
    url: str,
    *,
    role: str = "web_deep",
    model_id: str = "custom:opencode-go-deepseek-v4.1-flash",
    model_family: str = "deepseek",
    policy_text: str = "",
    session_id: str | None = None,
) -> tuple[str, str, str]:
    now = utc_now_iso()
    pid = new_ulid("prg_")
    tid = new_ulid("tgt_")
    rid = new_ulid("run_")
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    scope_obj = {"include": [url], "exclude": []}
    scope_json = json.dumps(scope_obj)
    store.upsert_program(
        Program(
            program_id=pid,
            handle=f"prog-{pid[-6:].lower()}",
            platform="hackerone",
            scope_json=scope_json,
            approved_scope_hash=compute_scope_hash(scope_obj),
            approved_by="operator",
            anti_ai_status="allowed",
            policy_text=policy_text,
            max_rps=10.0,
            updated_at=now,
        )
    )
    store.upsert_target(
        Target(
            target_id=tid,
            program_id=pid,
            campaign_mode="bounty_ev",
            source_path="",
            surface_type="web",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    tok = f"cap_{rid}"
    from hackbot.core.util import hash_cap_token

    store.insert_run(
        Run(
            run_id=rid,
            target_id=tid,
            role=role,
            harness="acp.daemon-droid",
            model_id=model_id,
            model_family=model_family,
            script_mode="off" if role == "final_gate" else "on",
            session_id=session_id,
            cap_token_hash=hash_cap_token(tok),
            status="running",
            started_at=now,
            last_progress_at=now,
        )
    )
    return tid, rid, tok


# --------------------------------------------------------------------------- 1. Binary X-HB-Delta & RFC 9110 header sanitization
def test_proxy_skips_binary_delta_and_sanitizes_headers_live_loopback(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """Property + live wire check: repeated binary TTF/WASM/PDF responses with NUL/CTL bytes NEVER crash httpx
    with `illegal header line`, and `sanitize_http_header_value` strips every byte outside printable ASCII 0x20..0x7e."""
    # Property check across all 256 byte/codepoint values
    all_bytes_str = "".join(chr(i) for i in range(256))
    sanitized = web_ops.sanitize_http_header_value(all_bytes_str, max_len=500)
    assert all(0x20 <= ord(c) <= 0x7E for c in sanitized)
    assert "\x00" not in sanitized and "\r" not in sanitized and "\n" not in sanitized
    assert web_ops.is_binary_response("font/ttf", b"\x00\x01\x00\x00\x00\x0eOS/2cmap") is True
    assert web_ops.is_binary_response("application/octet-stream", b"hello") is True
    assert web_ops.is_binary_response("text/plain", b"abc\x00def") is True
    assert web_ops.is_binary_response("application/json", b'{"ok": true}') is False

    # Live loopback server returning changing binary TTF payloads on the same GET path
    call_n = {"n": 0}

    class BinaryHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            call_n["n"] += 1
            # Mimic real TrueType binary header bytes that crashed Thrandlecote L1539
            body = b"\x00\x01\x00\x00\x00\x0e\x00\x00\x03\x00`OS/2][\x00\x00\x01h\x00\x00\x00`cmap\x01\x00" + (
                b"variant_A\r\nEvil: injected\x00" if call_n["n"] == 1 else b"variant_B\x07\x0b\x0c\x7f\x00"
            )
            self.send_response(200)
            self.send_header("Content-Type", "font/ttf")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), BinaryHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        tid, _rid, _tok = _seed_target_and_run(store, tmp_cfg, f"http://127.0.0.1:{port}/")  # URL scope = origin incl. port
        proxy = WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)

        async def _run_two_gets() -> list[httpx.Response]:
            info = await proxy.start()
            try:
                async with httpx.AsyncClient(proxy=str(info["proxy_url"]), timeout=5.0) as client:
                    r1 = await client.get(f"http://127.0.0.1:{port}/fonts/deskprint.ttf")
                    r2 = await client.get(f"http://127.0.0.1:{port}/fonts/deskprint.ttf")
                    return [r1, r2]
            finally:
                await proxy.stop()

        r1, r2 = asyncio.run(_run_two_gets())
        assert r1.status_code == 200 and r2.status_code == 200
        assert "x-hb-flow-id" in r1.headers and "x-hb-flow-id" in r2.headers
        assert "x-hb-delta" not in r1.headers
        assert "x-hb-delta" not in r2.headers
        assert b"OS/2" in r2.content
    finally:
        srv.shutdown()


# --------------------------------------------------------------------------- 2. Watchdog window & 2xx accuracy
def test_watchdog_checkpoint_window_and_static_gate_2xx_accuracy(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    """Reproduces exact Thrandlecote L491 & L974 watchdog inaccuracies and proves both are fixed."""
    tid, rid, _tok = _seed_target_and_run(store, tmp_cfg, "https://wd.example/")
    t0 = 1_796_850_000.0
    from hackbot.surfaces.web.watchdog import _iso_from_ts

    store.conn.execute("UPDATE runs SET started_at=? WHERE run_id=?", (_iso_from_ts(t0), rid))
    store.conn.commit()

    # Case A (L491): 25x 401 AND 5x 200 on the SAME endpoint inside the fixation loop -> MUST NOT claim static 401 wall
    for i in range(25):
        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=_iso_from_ts(t0 + 60 + i * 5),
                target_id=tid,
                actor_profile="user_a",
                host="wd.example",
                method="POST",
                path_shape="/ops/api/session",
                status=401,
                content_type="application/json",
                body_hash="h401",
                body_len=20,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )
    for j in range(5):
        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=_iso_from_ts(t0 + 100 + j * 5),
                target_id=tid,
                actor_profile="user_a",
                host="wd.example",
                method="POST",
                path_shape="/ops/api/session",
                status=200,
                content_type="application/json",
                body_hash=f"h200_{j}",
                body_len=20,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )
    res_a = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=t0 + 250, state={})
    assert res_a is None, f"Should not fire static_gate_fixation when endpoint returned 2xx in loop: {res_a}"

    # Case B (L974): 31m since last checkpoint, candidates filed 20m ago, 40 obs in last 15m (160 total since last_cp)
    # Headline MUST report the exact 15m window (40 requests in the last 15m), NEVER "160 requests over the last 31m with 0 candidates"
    state = {"last_checkpoint_ts": t0, "last_checkpoint_obs": 0}
    now_cp = t0 + 31 * 60
    # 120 older observations (25m ago) + 1 candidate (20m ago)
    for i in range(120):
        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=_iso_from_ts(t0 + 6 * 60 + i),
                target_id=tid,
                actor_profile="user_a",
                host="wd.example",
                method="GET",
                path_shape="/api/v1/items",
                status=200,
                content_type="application/json",
                body_hash="same_body",
                body_len=20,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )
    gw_wd = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    c_res = gw_wd.handle_rpc(
        {"token": _tok, "op": "candidate", "action": "add", "title": "Early Finding", "at": ["GET /api/v1/items"], "story": "proved"}
    )
    assert c_res["ok"]
    cid = c_res["cand_id"]
    store.conn.execute("UPDATE candidates SET created_at=? WHERE cand_id=?", (_iso_from_ts(now_cp - 20 * 60), cid))
    # 40 observations inside the last 15m
    for i in range(40):
        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=_iso_from_ts(now_cp - 10 * 60 + i * 5),
                target_id=tid,
                actor_profile="user_a",
                host="wd.example",
                method="GET",
                path_shape="/api/v1/items",
                status=200,
                content_type="application/json",
                body_hash="same_body",
                body_len=20,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )
    store.conn.commit()
    res_b = watchdog.evaluate_web_hunter_steer(store, tmp_cfg, store.get_run(rid), now=now_cp, state=state)
    assert res_b is not None and res_b[0] == "stalled_progress_checkpoint"
    assert "40 requests in the last 15m" in res_b[1]
    assert "last 31m" not in res_b[1]


# --------------------------------------------------------------------------- 3. Coverage SPA HTML shell filtering
def test_coverage_excludes_spa_html_shells_and_catchalls_while_keeping_docs_and_apis(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    tid, _rid, _tok = _seed_target_and_run(store, tmp_cfg, "https://spa.example/")
    now = utc_now_iso()
    rows = [
        # Recon-only frontend nav shells (different hashes) -> excluded from untouched API route groups
        ("recon", "/app", "text/html; charset=utf-8", "h_app"),
        ("recon", "/login", "text/html; charset=utf-8", "h_login"),
        ("recon", "/signup", "text/html; charset=utf-8", "h_signup"),
        # SPA catch-all HTML routes (identical hash across >=2 non-root paths) -> excluded
        ("recon", "/settings/billing", "text/html", "h_spa_catchall"),
        ("recon", "/workspace/team", "text/html", "h_spa_catchall"),
        # Genuine API route (untouched by hunter) -> MUST remain untouched
        ("recon", "/api/v1/exports", "application/json", "h_api"),
        # Genuine /docs page probed by hunter -> MUST stay in probed_route_groups
        ("user_a", "/docs", "text/html", "h_docs"),
    ]
    for actor, path, ct, bh in rows:
        store.insert_observation(
            Observation(
                flow_id=new_ulid("flow_"),
                ts=now,
                target_id=tid,
                actor_profile=actor,
                host="spa.example",
                method="GET",
                path_shape=path,
                status=200,
                content_type=ct,
                body_hash=bh,
                body_len=100,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )
    inv = coverage.inventory_web_surface(store, tid)
    for shell in ("/app", "/login", "/signup", "/settings/billing", "/workspace/team"):
        assert shell not in inv["untouched_route_groups"], f"SPA shell {shell} leaked into untouched_route_groups"
    assert "/api/v1/exports" in inv["untouched_route_groups"]
    assert "/docs" in inv["probed_route_groups"]


# --------------------------------------------------------------------------- 4. Compact-brief steering & ruled_out primitives
def test_compact_brief_preserves_operator_steering_and_filters_superseded_primitives(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    sid = "sess-compact-test-1234"
    tid, _rid, _tok = _seed_target_and_run(store, tmp_cfg, "https://cb.example/", session_id=sid)
    t = store.get_target(tid)
    shared = Path(str(t["shared_folder"]))
    (shared / "primitives.md").write_text(
        "# Parked Primitives\n"
        "- **PLAINTEXT_REF_EXPORT** VERIFIED(flow_1): plaintext csv export\n"
        "- **STALE_ONE** VERIFIED(flow_2): marked DECOY by operator\n"
        "- ~~**STRUCK_ONE** VERIFIED(flow_3): struck through~~\n"
        "- **DESKPRINT_FONT_DECODE** VERIFIED(flow_4): real font glyph decode\n",
        encoding="utf-8",
    )
    gw_cb = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    f_res = gw_cb.handle_rpc(
        {
            "token": _tok,
            "op": "fact",
            "action": "add",
            "kind": "ruled_out",
            "summary": "PLAINTEXT_REF_EXPORT is a honeypot decoy; never touch /export",
        }
    )
    assert f_res["ok"], f_res
    sess_dir = tmp_cfg.droid_sessions_dir / "proj-cb"
    sess_dir.mkdir(parents=True, exist_ok=True)
    transcript = sess_dir / f"{sid}.jsonl"
    transcript.write_text(
        "\n".join(
            [
                json.dumps({"type": "session_start"}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "<system-reminder>L2</system-reminder>"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Initial brief L3"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "tool_result", "content": "ignored"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "[Progress & Pivot Advisory] ignored"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "NEVER touch /export or /api/v0 — use DeskPrint font decode only."}]}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    brief = store.compact_brief(tid)
    assert "OPERATOR_STEER: NEVER touch /export or /api/v0" in brief
    assert "DESKPRINT_FONT_DECODE" in brief
    assert "PRIMITIVE: **PLAINTEXT_REF_EXPORT**" not in brief
    assert "STALE_ONE" not in brief
    assert "STRUCK_ONE" not in brief


def test_compact_brief_scopes_steering_per_run_and_fixes_primitive_filtering(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    """Multi-run regression: concurrent final_gate + web_deep runs, heading/tag/flow_id primitive filtering,
    automated prompt exclusion, and run_id forwarding through runner, CLI, and gateway."""
    from hackbot.cli import HbClient, _compact_brief, build_parser
    from hackbot.core.util import hash_cap_token
    from hackbot.runtime.runner import precompact_hook_command

    sid_deep = "sess-web-deep-multi-1"
    sid_fg = "sess-final-gate-multi-2"
    tid, rid_deep, tok_deep = _seed_target_and_run(
        store, tmp_cfg, "https://multi-cb.example/", role="web_deep", session_id=sid_deep
    )
    rid_fg = new_ulid("run_")
    tok_fg = f"cap_{rid_fg}"
    store.insert_run(
        Run(
            run_id=rid_fg,
            target_id=tid,
            role="final_gate",
            harness="acp.daemon-droid",
            model_id="custom:opencode-go-deepseek-v4.1-flash",
            model_family="deepseek",
            script_mode="off",
            session_id=sid_fg,
            cap_token_hash=hash_cap_token(tok_fg),
            status="running",
            started_at="2099-01-01T00:00:00Z",
            last_progress_at="2099-01-01T00:00:00Z",
        )
    )
    rid_no_sess = new_ulid("run_")
    tok_no_sess = f"cap_{rid_no_sess}"
    store.insert_run(
        Run(
            run_id=rid_no_sess,
            target_id=tid,
            role="web_broad",
            harness="acp.daemon-droid",
            model_id="custom:opencode-go-deepseek-v4.1-flash",
            model_family="deepseek",
            script_mode="on",
            session_id=None,
            cap_token_hash=hash_cap_token(tok_no_sess),
            status="running",
            started_at="2099-01-01T00:01:00Z",
            last_progress_at="2099-01-01T00:01:00Z",
        )
    )

    t = store.get_target(tid)
    shared = Path(str(t["shared_folder"]))
    (shared / "primitives.md").write_text(
        "# Parked Primitives (VERIFIED(flow_id))\n"
        "- VERIFIED(flow_1): PLAINTEXT_REF_EXPORT — plaintext csv export decoy\n"
        "- PATCH /api/v2/users/me VERIFIED(flow_2): mass assignment on role\n"
        "- ADMIN impersonation header VERIFIED(flow_3): bypasses tenant check\n"
        "- VERIFIED(flow_5): unlabeled decoy referenced only by flow_id\n"
        "- VERIFIED(flow_6): unrelated surviving primitive\n",
        encoding="utf-8",
    )

    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    for summary in (
        "PLAINTEXT_REF_EXPORT is a honeypot decoy; do not patch or probe admin export endpoints",
        "flow_5 is a confirmed decoy; ignore it",
    ):
        res = gw.handle_rpc({"token": tok_deep, "op": "fact", "action": "add", "kind": "ruled_out", "summary": summary})
        assert res["ok"], res

    sess_dir = tmp_cfg.droid_sessions_dir / "proj-multi"
    sess_dir.mkdir(parents=True, exist_ok=True)
    (sess_dir / f"{sid_deep}.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"type": "session_start"}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "<system-reminder>sys</system-reminder>"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Initial hunter prompt"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Focus on tenant B billing workflow only."}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "[Relay Checkpoint] Elapsed 20.0m / 60m with no new candidate."}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "You have gone quiet. Take the next step."}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Hackbot runs unattended: decide yourself."}]}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (sess_dir / f"{sid_fg}.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"type": "session_start"}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Initial final_gate prompt"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Verify candidate 7: `IDOR on /api/v2/invoices`"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Final Gate requested ONE targeted proof clarification"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Review candidate 7 extra note 1"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Review candidate 7 extra note 2"}]}}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "Review candidate 7 extra note 3"}]}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    for brief in (store.compact_brief(tid, run_id=rid_deep), store.compact_brief(tid)):
        assert "# Parked Primitives (VERIFIED(flow_id))" not in brief
        assert "PRIMITIVE: VERIFIED(flow_1): PLAINTEXT_REF_EXPORT" not in brief
        assert "PRIMITIVE: PATCH /api/v2/users/me VERIFIED(flow_2)" in brief
        assert "PRIMITIVE: ADMIN impersonation header VERIFIED(flow_3)" in brief
        assert "PRIMITIVE: VERIFIED(flow_5)" not in brief
        assert "PRIMITIVE: VERIFIED(flow_6)" in brief
        assert "[Relay Checkpoint]" not in brief
        assert "Verify candidate 7" not in brief
        assert "Review candidate 7 extra note" not in brief
        assert "OPERATOR_STEER: Focus on tenant B billing workflow only." in brief

    # Missing session_id on a scoped run skips OPERATOR_STEER cleanly without falling back to other roles.
    brief_no_sess = store.compact_brief(tid, run_id=rid_no_sess)
    assert "OPERATOR_STEER:" not in brief_no_sess

    # Hook command, CLI --run-id forwarding, and gateway RPC scoping all propagate run_id.
    cmd_with_run = precompact_hook_command(tmp_cfg, tid, run_id=rid_deep)
    assert "--run-id" in cmd_with_run and rid_deep in cmd_with_run
    assert "--run-id" not in precompact_hook_command(tmp_cfg, tid)

    host_client = HbClient(config=tmp_cfg, cap_token=None)
    parsed_deep = build_parser().parse_args(["compact-brief", "--target", tid, "--run-id", rid_deep])
    assert "OPERATOR_STEER: Focus on tenant B billing workflow only." in _compact_brief(parsed_deep, tmp_cfg, host_client)
    parsed_no_sess = build_parser().parse_args(["compact-brief", "--target", tid, "--run-id", rid_no_sess])
    assert "OPERATOR_STEER:" not in _compact_brief(parsed_no_sess, tmp_cfg, host_client)

    gw_deep = gw.handle_rpc({"token": tok_deep, "op": "compact_brief"})
    assert gw_deep["ok"] and "OPERATOR_STEER: Focus on tenant B billing workflow only." in gw_deep["brief"]
    gw_no_sess = gw.handle_rpc({"token": tok_no_sess, "op": "compact_brief"})
    assert gw_no_sess["ok"] and "OPERATOR_STEER:" not in gw_no_sess["brief"]

    # PreCompact hook `transcript_path`: read exactly that run's transcript, not every same-sid file under sessions/.
    stale_dir = tmp_cfg.droid_sessions_dir / "proj-stale-fork"
    stale_dir.mkdir(parents=True, exist_ok=True)
    (stale_dir / f"{sid_deep}.jsonl").write_text(
        "\n".join(
            json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": t}]}})
            for t in ("Initial hunter prompt", "STALE fork steer: go test the admin panel.")
        )
        + "\n",
        encoding="utf-8",
    )
    hooked = store.compact_brief(tid, run_id=rid_deep, transcript_path=str(sess_dir / f"{sid_deep}.jsonl"))
    assert "OPERATOR_STEER: Focus on tenant B billing workflow only." in hooked
    assert "STALE fork steer" not in hooked
    # A transcript_path for another session never substitutes for this run's own transcript.
    foreign = store.compact_brief(tid, run_id=rid_deep, transcript_path=str(sess_dir / f"{sid_fg}.jsonl"))
    assert "Verify candidate 7" not in foreign


# --------------------------------------------------------------------------- 5. Final Gate same-family, overlap pack & idle close
def test_final_gate_same_family_flag_enriched_overlap_and_idle_close(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    tid, rid_deep, tok_deep = _seed_target_and_run(
        store, tmp_cfg, "https://fg.example/", role="web_deep", model_family="deepseek"
    )
    # Seed a second run on the SAME model family as final_gate
    from hackbot.core.util import hash_cap_token

    fg_rid = new_ulid("run_")
    fg_tok = f"cap_{fg_rid}"
    store.insert_run(
        Run(
            run_id=fg_rid,
            target_id=tid,
            role="final_gate",
            harness="acp.daemon-droid",
            model_id="custom:opencode-go-deepseek-v4.1-flash",
            model_family="deepseek",
            script_mode="off",
            cap_token_hash=hash_cap_token(fg_tok),
            status="running",
            started_at=utc_now_iso(),
            last_progress_at=utc_now_iso(),
        )
    )
    store.insert_observation(
        Observation(
            flow_id="flow_fg_proof_1",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_b",
            host="fg.example",
            method="GET",
            path_shape="/api/v1/items/1",
            status=200,
            content_type="application/json",
            body_hash="h1",
            body_len=20,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    c1 = gw.handle_rpc(
        {"token": tok_deep, "op": "candidate", "action": "add", "title": "First IDOR", "at": ["GET /api/v1/items/1"], "story": "First story"}
    )
    c2 = gw.handle_rpc(
        {
            "token": tok_deep,
            "op": "candidate",
            "action": "add",
            "title": "Second Chain IDOR",
            "at": ["GET /api/v1/items/1"],
            "story": "Second story",
            "chain_of": [c1["cand_id"]],
        }
    )
    assert c1["ok"] and c2["ok"]

    brief = web_pipe.prepare_final_gate_candidate(
        store, tmp_cfg, tid, store.get_candidate(c2["cand_id"]), store.get_run(fg_rid)
    )
    assert "SAME_MODEL_FAMILY_GATE WARNING" in brief
    assert "do NOT call `hb candidate show` on sibling IDs" in brief

    # Verify overlap pack includes structural metadata (locations, chain_relation) without leaking
    # sibling hunter narrative (`story_preview`) or `latest_verdict` before blind `hb prior` (Turn 76).
    pack_path = tmp_cfg.work_dir / tid / "notes" / "final_gate" / fg_rid / f"evidence-{c2['cand_id']}.json"
    pack = json.loads(pack_path.read_text(encoding="utf-8"))
    assert len(pack["overlapping_candidates"]) == 1
    ov = pack["overlapping_candidates"][0]
    assert ov["cand_id"] == c1["cand_id"]
    assert ov["locations"] == ["get /api/v1/items/1"]
    assert "story_preview" not in ov
    assert "latest_verdict" not in ov

    # Record a HOLD verdict and verify message + same_family_gate event
    rep = tmp_cfg.work_dir / tid / "notes" / "final_gate" / fg_rid / f"report-{c2['cand_id']}.md"
    rep.write_text("# Chain\n\nObserved flow_fg_proof_1.", encoding="utf-8")
    msg, route = web_pipe.record_web_verdict(
        store,
        store.get_run(fg_rid),
        c2["cand_id"],
        "proved",
        "Duplicate composite of #1",
        report=("Chain", rep.read_text(encoding="utf-8")),
        filing=("hold", "Composite overlap with #1"),
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe="CWE-639",
    )
    assert "(HOLD)" in msg and route.status == "held"

    # close_idle_final_gate_if_drained MUST wait while orch.idle(fg_live) is False, then close once True
    class _BusyOrch:
        def __init__(self, s: HuntStore, is_idle: bool) -> None:
            self.store = s
            self._is_idle = is_idle
            self.outbox: list[tuple[str, str, str]] = []

        def idle(self, _run: Any) -> bool:
            return self._is_idle

    busy_orch = _BusyOrch(store, is_idle=False)
    assert web_pipe.close_idle_final_gate_if_drained(busy_orch, tid, producers_done=True, tiebreaks=[]) is False
    assert store.live_run(tid, "final_gate") is not None

    idle_orch = _BusyOrch(store, is_idle=True)
    assert web_pipe.close_idle_final_gate_if_drained(idle_orch, tid, producers_done=True, tiebreaks=[]) is True
    assert store.live_run(tid, "final_gate") is None


# --------------------------------------------------------------------------- 6a/6b/6c + Adjacent #3 (site_repo, race, verdict YAML, hb scope)
def test_small_sourcemap_skips_web_broad_race_all_5xx_fails_yaml_unquoted_colon_and_scope_policy(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    # 6a: Small 13.9 KB bundle WITH 3 sourcemaps MUST NOT trigger offline web_broad
    assert (
        site_repo.should_run_offline_decompile(
            {"ssr_fallback": False, "total_src_bytes": 13_923, "counts": {"sourcemap_files": 3, "wasm_files": 0, "graphql_ops": 0}}
        )
        is False
    )
    assert (
        site_repo.should_run_offline_decompile(
            {"ssr_fallback": False, "total_src_bytes": 55_000, "counts": {"sourcemap_files": 3, "wasm_files": 0, "graphql_ops": 0}}
        )
        is True
    )
    assert (
        site_repo.should_run_offline_decompile(
            {"ssr_fallback": False, "total_src_bytes": 4_000, "counts": {"sourcemap_files": 0, "wasm_files": 1, "graphql_ops": 0}}
        )
        is True
    )

    # 6c: Unquoted `: ` inside verdict reason auto-repairs cleanly; truly broken YAML gives actionable guidance
    v_auto = tmp_path / "verdict-auto.md"
    v_auto.write_text(
        "---\n"
        "verdict: proved\n"
        "proof_flows: [flow_1]\n"
        "reason: Step 1: bound foreign pass; Step 2: decoded font\n"
        "---\n",
        encoding="utf-8",
    )
    parsed = web_ops.parse_markdown_submission(v_auto)
    assert parsed["verdict"] == "proved"
    assert "Step 1: bound foreign pass" in parsed["reason"]

    v_bad = tmp_path / "verdict-bad.md"
    v_bad.write_text("---\nverdict: [unterminated\n---\n", encoding="utf-8")
    with pytest.raises(ValueError, match="YAML parse error"):
        web_ops.parse_markdown_submission(v_bad)

    # 6b + Adjacent #3: hb race all-503 returns ok=False; hb scope surfaces policy_text & policy_file
    pol_text = "## Engagement Rules\nNever test third-party SSO.\nRate limit <= 5 RPS."
    tid, _rid, tok = _seed_target_and_run(store, tmp_cfg, "https://race-scope.example/", policy_text=pol_text)
    t = store.get_target(tid)
    pol_file = Path(str(t["shared_folder"])) / "program-policy.md"
    pol_file.write_text(pol_text + "\n", encoding="utf-8")

    async def _always_503(_m: str, _u: str, _h: dict[str, str], _b: Any) -> dict[str, Any]:
        return {"status": 503, "headers": {"content-type": "text/html"}, "body": "<html>Still starting</html>"}

    gw = GatewayHandler(store, config=tmp_cfg, async_http_transport=_always_503, allow_local_fixture_scope=True)
    race_res = gw.handle_rpc(
        {"token": tok, "op": "race", "url": "https://race-scope.example/api/v1/redeem", "method": "POST", "count": 4}
    )
    assert race_res["ok"] is False
    assert "race_target_unavailable" in str(race_res.get("error") or "")
    assert race_res["statuses"] == [503, 503, 503, 503]

    scope_res = gw.handle_rpc({"token": tok, "op": "scope"})
    assert scope_res["ok"] is True
    assert scope_res["policy_text"] == pol_text
    assert scope_res["policy_file"] == str(pol_file)
    assert len(scope_res["policy"]) >= 2
    assert any("third-party SSO" in line for line in scope_res["policy"])
