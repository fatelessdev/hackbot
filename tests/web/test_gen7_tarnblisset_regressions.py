"""Regression tests for all 6 Gen 7 Tarnblisset forensic bugs (Turn 76)."""

from __future__ import annotations

import gzip
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from hackbot.core import redact
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation, Run
from hackbot.core.store import HuntStore
from hackbot.core.util import canonical_path_shape, sha256_text, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import browse as web_browse
from hackbot.surfaces.web import desync as web_desync
from hackbot.surfaces.web import pipeline as web_pipe
from hackbot.surfaces.web import race as web_race
from hackbot.surfaces.web import site_repo as web_site_repo
from hackbot.surfaces.web import spa_analyzer
from tests.conftest import make_program, make_target


def _seed_web_target(store: HuntStore, cfg: HackbotConfig, tid: str) -> tuple[str, Path]:
    pid = f"prg_{tid}"
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_program(
        make_program(
            pid,
            platform="hackerone",
            handle=tid,
            scope_obj={"include": ["app.example.test"], "exclude": []},
            max_rps=10.0,
        )
    )
    store.upsert_target(
        make_target(
            tid,
            pid,
            surface_type="web",
            status="scouting",
            shared_folder=str(shared),
        )
    )
    return pid, shared


def _seed_run(store: HuntStore, tid: str, role: str, run_id: str) -> Run:
    now = utc_now_iso()
    run = Run(
        run_id=run_id,
        target_id=tid,
        role=role,
        harness="droid",
        model_id="test",
        model_family="deepseek",
        script_mode="on" if role == "web_deep" else "off",
        chat_id=f"chat_{run_id}",
        cap_token_hash=sha256_text(f"tok_{run_id}"),
        status="running",
        started_at=now,
        last_progress_at=now,
    )
    store.insert_run(run)
    return run


def test_real_jsluice_binary_extracts_urls_from_directory_input(tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    jsluice_bin = shutil.which(tmp_cfg.jsluice_bin) or (tmp_cfg.jsluice_bin if Path(tmp_cfg.jsluice_bin).is_file() else None)
    if not jsluice_bin:
        pytest.skip("jsluice binary not installed on host")
    js_dir = tmp_path / "js"
    js_dir.mkdir(parents=True, exist_ok=True)
    (js_dir / "app.js").write_text(
        'async function go(){ await fetch("/api/v1/transfers", {method:"POST"}); await fetch("/exports/bundles"); }\n',
        encoding="utf-8",
    )
    res = spa_analyzer.analyze_offline_spa(tmp_cfg, js_dir, root=tmp_path, run_decompile=False)
    assert any("/api/v1/transfers" in u for u in res["urls"])
    assert any("/exports/bundles" in u for u in res["urls"])
    assert not any("jsluice" in u.lower() and "directory" in u.lower() for u in res["unknowns"])


def test_redact_text_preserves_cookie_attributes_and_markdown_prose() -> None:
    # 1. Already-redacted Set-Cookie inside markdown backticks must survive verbatim
    already_clean = (
        "Response returns `set-cookie: session=[REDACTED]; HttpOnly; Path=/; SameSite=Lax` (no `Secure` attribute)."
    )
    assert redact.redact_text(already_clean) == already_clean

    # 2. Raw Set-Cookie inside markdown backticks redacts ONLY the secret value, keeping flags + trailing prose
    raw_sc = (
        "Response returns `set-cookie: session=9f8e7d6c5b4a3210abcdef1234567890; HttpOnly; Path=/` (no `Secure` attribute)."
    )
    red_sc = redact.redact_text(raw_sc)
    assert "9f8e7d6c5b4a3210" not in red_sc
    assert "`set-cookie: session=[REDACTED]; HttpOnly; Path=/`" in red_sc
    assert "(no `Secure` attribute)." in red_sc

    # 3. Raw Cookie header still redacts values and triggers leak scanner
    raw_ck = "Cookie: session=abc%2Fdef%2B1234567890%3D%3D; pref=dark"
    red_ck = redact.redact_text(raw_ck)
    assert "abc%2Fdef" not in red_ck
    assert red_ck == "Cookie: session=[REDACTED]; pref=[REDACTED]"
    scan = redact.scan_secret_leaks(raw_ck)
    assert any(i["kind"] == "raw_cookie" for i in scan["issues"])


def test_final_gate_evidence_pack_strips_sibling_story_preview_and_verdict(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web_target(store, tmp_cfg, "tgt_blindov")
    _seed_run(store, "tgt_blindov", "web_deep", "run_bov_h")
    _seed_run(store, "tgt_blindov", "final_gate", "run_bov_fg")

    cid1 = store.add_candidate(
        target_id="tgt_blindov",
        reporter=store.get_run("run_bov_h"),
        title="Bundle signer spoof",
        locations=["POST /transfers"],
        shipped_version="live",
        attacker_story="SENSITIVE_HUNTER_NARRATIVE_MUST_NOT_LEAK_PRE_PRIOR",
    )
    store.add_verdict(
        cand_id=cid1,
        run=store.get_run("run_bov_h"),
        verdict="proved",
        reason="hunter proved",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        cwe="CWE-345",
    )
    cid2 = store.add_candidate(
        target_id="tgt_blindov",
        reporter=store.get_run("run_bov_h"),
        title="Bundle transfer replay",
        locations=["POST /transfers"],
        shipped_version="live",
        attacker_story="Replay story",
    )
    fg_notes = tmp_cfg.work_dir / "tgt_blindov" / "notes" / "final_gate" / "run_bov_fg"
    fg_notes.mkdir(parents=True, exist_ok=True)
    rep_file = fg_notes / f"report-{cid2}.md"
    rep_file.write_text("# Replay\n", encoding="utf-8")

    pack_path, overlaps = web_pipe._build_final_gate_evidence_pack(
        store,
        "tgt_blindov",
        store.get_candidate(cid2),
        rep_file,
        [],
        [],
        fg_notes,
    )
    assert overlaps and overlaps[0]["cand_id"] == cid1
    pack_doc = json.loads(pack_path.read_text(encoding="utf-8"))
    ov = pack_doc["overlapping_candidates"][0]
    assert "story_preview" not in ov
    assert "latest_verdict" not in ov
    assert "SENSITIVE_HUNTER_NARRATIVE_MUST_NOT_LEAK_PRE_PRIOR" not in pack_path.read_text(encoding="utf-8")


def test_canonical_path_shape_decodes_unreserved_percent_encoding_only() -> None:
    assert canonical_path_shape("/%63ases/%63ase_42e56f49d016daf2") == "/cases/:id"
    assert canonical_path_shape("/api/v1/%75sers/12345") == "/api/v1/users/:num"
    # Reserved slash / dot encodings must stay intact so traversal probes remain distinct
    trav = canonical_path_shape("/files/..%2fetc%2fpasswd")
    assert "%2f" in trav.lower()


def test_site_repo_full_history_404_prune_canonical_flow_writers_and_cdn_desync_filter(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    pid, shared = _seed_web_target(store, tmp_cfg, "tgt_full404")
    _seed_run(store, "tgt_full404", "web_deep", "run_f404_h")
    store.merge_twin_sidecar(pid, "routes", ["/api/openapi.json", "/api/orders"])

    # Older 404 observation pushed beyond the newest 500 rows
    store.insert_observation(
        Observation(
            flow_id="flow_01OLD4040000000000000001",
            ts="2026-12-11T00:00:01Z",
            target_id="tgt_full404",
            actor_profile="unauth",
            host="app.example.test",
            method="GET",
            path_shape="/api/openapi.json",
            status=404,
            content_type="text/plain",
            body_hash="a" * 64,
            body_len=9,
            flow_file_ref="",
            entities_json="{}",
            scope_status="in_scope",
        )
    )
    for idx in range(510):
        store.insert_observation(
            Observation(
                flow_id=f"flow_01NEW2000000000000{idx:04d}",
                ts=f"2026-12-11T00:{1 + idx // 60:02d}:{idx % 60:02d}Z",
                target_id="tgt_full404",
                actor_profile="user_a",
                host="app.example.test",
                method="GET",
                path_shape="/api/orders",
                status=200,
                content_type="application/json",
                body_hash="b" * 64,
                body_len=12,
                flow_file_ref="",
                entities_json="{}",
                scope_status="in_scope",
            )
        )

    web_site_repo.materialize_site_repo(store, tmp_cfg, "tgt_full404")
    routes_doc = json.loads((shared / "site-repo" / "api" / "routes.json").read_text(encoding="utf-8"))
    assert "/api/orders" in routes_doc["routes"]
    assert "/api/openapi.json" not in routes_doc["routes"]
    # Twin sidecar itself must also drop `/api/openapi.json` so dossier never resurrects it
    assert "/api/openapi.json" not in store.read_twin_sidecar(pid, "routes")

    # Canonical flow schema across race, desync, and browser writers
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)
    rfid = web_race._persist_race_flow(
        gw,
        "tgt_full404",
        "web_deep",
        "user_a",
        "POST",
        "https://app.example.test/transfers",
        {"Host": "app.example.test"},
        "{}",
        {"status": 201, "headers": {"Content-Type": "application/json"}, "body": '{"id":1}', "content_type": "application/json"},
        run_id="run_f404_h",
    )
    dfid = web_desync._persist_desync_flow(
        gw,
        "tgt_full404",
        "user_a",
        "POST",
        "https://app.example.test/transfers",
        {"Host": "app.example.test"},
        {"status": 400, "headers": {"Server": "cloudflare"}, "body": "<html>400 Bad Request</html>", "content_type": "text/html"},
        mode="cl-te",
        role_kind="probe_1",
        signals=[],
        run_id="run_f404_h",
    )
    bfid = web_browse.BrowserABroker(store, config=tmp_cfg)._persist_flow(
        "tgt_full404",
        "user_a",
        {
            "url": "https://app.example.test/favicon.ico",
            "method": "GET",
            "status": 0,
            "request_headers": {},
            "response_headers": {},
            "response_body": "",
        },
        gw._scope_checker_for_target("tgt_full404")[2],
        run_id="run_f404_h",
    )
    for fid, expected_via in ((rfid, "race_burst"), (dfid, "desync_probe"), (bfid, "browser")):
        obs = store.get_observation(fid)
        assert obs is not None
        with gzip.open(Path(str(obs["flow_file_ref"])), "rt", encoding="utf-8") as gz:
            doc = json.loads(gz.read())
        assert doc["via"] == expected_via
        assert "response_body" in doc
        assert "response_headers" in doc
        assert "body" not in doc
        assert "headers" not in doc

    # Cloudflare 400 rejection is suppressed, while real origin 504 is NOT suppressed
    assert web_desync._is_cdn_framing_rejection(
        {"status": 400, "headers": {"Server": "cloudflare", "CF-Ray": "abc"}, "body": "<title>400 Bad Request</title>"}
    ) is True
    assert web_desync._is_cdn_framing_rejection(
        {"status": 504, "headers": {"Server": "nginx"}, "body": "Gateway Timeout"}
    ) is False


def test_hunter_responses_attach_budget_remaining_and_persist_large_sweeps(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _seed_web_target(store, tmp_cfg, "tgt_budswp")
    _seed_run(store, "tgt_budswp", "web_deep", "run_bud_h")
    run_dict = dict(store.get_run("run_bud_h"))
    tmp_cfg.max_hunt_minutes = 85.0
    gw = GatewayHandler(store, config=tmp_cfg, allow_local_fixture_scope=True)

    # 1. Hunter tool responses HIDE `budget_remaining_m` while > 15m remain (Turn 83/84 clock-hiding)
    #    and surface it once <= 15m remain.
    out_mid = gw._attach_hunter_budget(run_dict, "probe", {"ok": True})
    assert "budget_remaining_m" not in out_mid
    tmp_cfg.max_hunt_minutes = 12.0
    out_low = gw._attach_hunter_budget(run_dict, "probe", {"ok": True})
    assert isinstance(out_low.get("budget_remaining_m"), float)
    assert 0.0 <= out_low["budget_remaining_m"] <= 12.0

    # 2. Large sweep outputs (> 8 KiB) persist full JSON into sandbox-readable `<notes>/scratch/`
    big_sweep = {"ok": True, "mode": "authz-matrix", "rows": [{"endpoint": f"/ep/{i}", "pad": "x" * 400} for i in range(30)]}
    persisted = gw._persist_large_sweep_output(run_dict, "authz-matrix", big_sweep)
    full_path = Path(str(persisted["full_output_file"]))
    assert full_path.is_file()
    assert str(full_path).startswith(str(tmp_cfg.work_dir / "tgt_budswp" / "notes"))
    loaded = json.loads(full_path.read_text(encoding="utf-8"))
    assert len(loaded["rows"]) == 30
