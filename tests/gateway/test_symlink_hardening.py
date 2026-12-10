"""End-to-end symlink traversal & host-write hardening tests across GatewayServer and web surface writers."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.paths import SafePathError, notes_path
from hackbot.core.store import HuntStore
from hackbot.gateway.server import GatewayHandler, GatewayServer
from hackbot.surfaces.web import crawl, driver, html_forms, js_intel, site_repo
from tests.conftest import make_program, make_target
from tests.seed import seed_run, seed_web_target


async def _send_unix_rpc(sock_path: Path, req: dict[str, Any]) -> dict[str, Any]:
    reader, writer = await asyncio.open_unix_connection(str(sock_path))
    try:
        writer.write((json.dumps(req) + "\n").encode("utf-8"))
        await writer.drain()
        line = await reader.readline()
        return json.loads(line.decode("utf-8"))
    finally:
        writer.close()
        await writer.wait_closed()


def _seed_web_with_shared(store: HuntStore, tmp_path: Path, *, policy_text: str = "") -> tuple[str, Path]:
    shared = tmp_path / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    prog = make_program("prg_sym", "hackerone", "symtest")
    prog.policy_text = policy_text
    store.upsert_program(prog)
    store.upsert_target(
        make_target("tgt_sym", "prg_sym", surface_type="web", status="scouting", shared_folder=str(shared))
    )
    tok = seed_run(store, run_id="run_wb", target_id="tgt_sym", role="web_broad")
    return tok, shared


@pytest.mark.skipif(os.name != "posix", reason="AF_UNIX GatewayServer test requires POSIX")
def test_gateway_server_js_decompile_blocks_file_and_dir_symlinks(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    """Reproduces the exact AF_UNIX GatewayServer symlink exploit for both file and parent-dir symlinks."""
    raw_tok, shared = _seed_web_with_shared(store, tmp_path)
    canary_outside = tmp_path / "canary-outside.txt"
    canary_dir_outside = tmp_path / "canary-dir-outside"
    canary_dir_outside.mkdir()

    # Case 1: symlink at <shared>/js/decompiled/probe-src/canary.txt
    decompiled_target_dir = shared / "js" / "decompiled" / "probe-src"
    decompiled_target_dir.mkdir(parents=True, exist_ok=True)
    (shared / "js" / "probe.js").write_text("// inert probe\n", encoding="utf-8")
    (shared / "js" / "probe.js.map").write_text(
        json.dumps({"version": 3, "sources": ["canary.txt"], "sourcesContent": ["HB_SYMLINK_CANARY"]}),
        encoding="utf-8",
    )
    (decompiled_target_dir / "canary.txt").symlink_to(canary_outside)

    sock = tmp_path / "hb.sock"
    gw = GatewayHandler(store, config=tmp_cfg, notifier=lambda *a: None)
    srv = GatewayServer(gw, socket_path=sock)

    async def _run() -> tuple[dict[str, Any], dict[str, Any]]:
        await srv.start()
        try:
            resp1 = await _send_unix_rpc(sock, {"op": "js_decompile", "token": raw_tok})

            # Case 2: symlink at <shared>/js/decompiled/probe-src directory itself
            (decompiled_target_dir / "canary.txt").unlink()
            decompiled_target_dir.rmdir()
            decompiled_target_dir.symlink_to(canary_dir_outside)
            resp2 = await _send_unix_rpc(sock, {"op": "js_decompile", "token": raw_tok})
            return resp1, resp2
        finally:
            await srv.stop()

    resp1, resp2 = asyncio.run(_run())
    assert resp1["ok"] is False
    assert not canary_outside.exists()
    assert resp2["ok"] is False
    assert not (canary_dir_outside / "canary.txt").exists()


def test_unpack_sourcemap_rejects_file_and_dir_symlinks(tmp_path: Path) -> None:
    outside_file = tmp_path / "outside.txt"
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    smap = json.dumps({"version": 3, "sources": ["sub/canary.txt"], "sourcesContent": ["PWNED"]})

    # Direct call with symlinked target file
    out1 = tmp_path / "out1"
    (out1 / "sub").mkdir(parents=True)
    (out1 / "sub" / "canary.txt").symlink_to(outside_file)
    with pytest.raises(SafePathError):
        js_intel.unpack_sourcemap(smap, out1)
    assert not outside_file.exists()

    # Direct call with symlinked out_dir itself
    out2 = tmp_path / "out2-link"
    out2.symlink_to(outside_dir)
    with pytest.raises(SafePathError):
        js_intel.unpack_sourcemap(smap, out2)
    assert not (outside_dir / "sub").exists()


def test_js_decompile_and_extract_reject_out_of_root_path_and_symlinked_inputs(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    raw_tok, shared = _seed_web_with_shared(store, tmp_path)
    outside_dir = tmp_path / "outside-js"
    outside_dir.mkdir()
    (outside_dir / "secret.js").write_text("query SecretOp { id }", encoding="utf-8")
    outside_map = tmp_path / "host-secret.map"
    outside_map.write_text(
        json.dumps({"version": 3, "sources": ["leaked.txt"], "sourcesContent": ["HOST_SECRET_CONTENT"]}),
        encoding="utf-8",
    )

    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)
    (js_dir / "app.js").write_text("console.log('ok');", encoding="utf-8")
    (js_dir / "app.js.map").symlink_to(outside_map)

    gw = GatewayHandler(store, config=tmp_cfg, notifier=lambda *a: None)

    # payload.path outside <shared>/ must be rejected
    r_dec_escape = gw.handle_rpc({"op": "js_decompile", "token": raw_tok, "path": str(outside_dir)})
    assert r_dec_escape["ok"] is False

    r_ext_escape = gw.handle_rpc({"op": "js_extract", "token": raw_tok, "path": str(outside_dir)})
    assert r_ext_escape["ok"] is False

    # Symlinked .js.map input inside <shared>/js/ must be skipped and never unpacked
    r_dec_sym_input = gw.handle_rpc({"op": "js_decompile", "token": raw_tok})
    assert r_dec_sym_input["ok"] is True
    assert r_dec_sym_input["sourcemaps_unpacked"] == []
    assert not (js_dir / "decompiled" / "app-src" / "leaked.txt").exists()

    # Symlink at <shared>/evidence-index.json must fail safely
    canary = tmp_path / "evidence-outside.json"
    (shared / "evidence-index.json").symlink_to(canary)
    r_ext_sym = gw.handle_rpc({"op": "js_extract", "token": raw_tok})
    assert r_ext_sym["ok"] is False
    assert not canary.exists()


def test_dossier_policy_forms_openapi_attack_targets_symlinks_rejected(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    raw_tok, shared = _seed_web_with_shared(store, tmp_path, policy_text="Do not touch production.")

    # 1. <shared>/program-policy.md symlink
    outside_policy = tmp_path / "outside-policy.md"
    (shared / "program-policy.md").symlink_to(outside_policy)
    with pytest.raises(SafePathError):
        driver.compile_surface_dossier(store, "tgt_sym", shared)
    assert not outside_policy.exists()
    (shared / "program-policy.md").unlink()

    # 2. <shared>/surface-dossier.md symlink (including via session_set RPC)
    outside_dossier = tmp_path / "outside-dossier.md"
    (shared / "surface-dossier.md").symlink_to(outside_dossier)
    with pytest.raises(SafePathError):
        driver.compile_surface_dossier(store, "tgt_sym", shared)
    assert not outside_dossier.exists()

    gw = GatewayHandler(store, config=tmp_cfg, notifier=lambda *a: None)
    r_sess = gw.handle_rpc({"op": "session_set", "token": raw_tok, "actor": "user_a", "cookies_json": '{"sid":"1"}'})
    assert r_sess["ok"] is False
    assert not outside_dossier.exists()
    (shared / "surface-dossier.md").unlink()

    # 3. <shared>/site-repo/api/forms.json symlink
    api_dir = shared / "site-repo" / "api"
    api_dir.mkdir(parents=True, exist_ok=True)
    outside_forms = tmp_path / "outside-forms.json"
    (api_dir / "forms.json").symlink_to(outside_forms)
    with pytest.raises(SafePathError):
        html_forms.write_forms_artifact(shared, [{"method": "POST", "action_path": "/login", "fields": []}])
    assert not outside_forms.exists()
    (api_dir / "forms.json").unlink()

    # 4. <shared>/site-repo/api/openapi-inferred.json symlink via materialize_site_repo and crawl_authenticated
    outside_openapi = tmp_path / "outside-openapi.json"
    (api_dir / "openapi-inferred.json").symlink_to(outside_openapi)
    with pytest.raises(SafePathError):
        site_repo.materialize_site_repo(store, tmp_cfg, "tgt_sym")
    assert not outside_openapi.exists()

    def fake_http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        return {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html><body>Hi</body></html>"}

    gw_crawl = GatewayHandler(store, config=tmp_cfg, http_transport=fake_http, notifier=lambda *a: None)
    run_row = dict(store.get_run("run_wb"))
    with pytest.raises(SafePathError):
        crawl.crawl_authenticated(gw_crawl, run_row, {"url": "https://api.example.com/", "max_pages": 1})
    assert not outside_openapi.exists()
    (api_dir / "openapi-inferred.json").unlink()

    # 5. <shared>/attack-targets.md symlink
    outside_targets = tmp_path / "outside-targets.md"
    (shared / "attack-targets.md").symlink_to(outside_targets)
    with pytest.raises(SafePathError):
        site_repo.write_attack_targets_md(shared, [], [])
    assert not outside_targets.exists()


def test_v7_op_prior_rejects_symlinked_notes_report(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    seed_web_target(store)
    gw = GatewayHandler(store, config=tmp_cfg, notifier=lambda *a: None)
    scout_tok = seed_run(store, run_id="run_s1", target_id="tgt_gw", role="scout_lead")
    added = gw.handle_rpc(
        {
            "token": scout_tok,
            "op": "candidate",
            "action": "add",
            "title": "IDOR in invoices",
            "locations": ["api/invoices.py:42"],
            "version": "v1",
            "story": "Attacker reads victim invoice by swapping numeric id.",
        }
    )
    assert added["ok"] is True
    cid = int(added["cand_id"])
    store.set_draft(cand_id=cid, run_id="run_s1", title="IDOR in invoices", markdown="# Draft report\n")

    tb_tok = seed_run(store, run_id="run_tb", target_id="tgt_gw", role="tiebreaker")
    store.set_current_cand("run_tb", cid)

    tb_notes = notes_path(tmp_cfg, "tgt_gw", "tiebreaker")
    tb_notes.mkdir(parents=True, exist_ok=True)
    outside_report = tmp_path / "outside-report.md"
    (tb_notes / f"report-{cid}.md").symlink_to(outside_report)

    resp = gw.handle_rpc(
        {
            "token": tb_tok,
            "op": "prior",
            "cand_id": cid,
            "stance": "real",
            "severity": "high",
            "view": "Reachable invoice handler in shipped v1 lacks owner check allowing cross-tenant data disclosure.",
        }
    )
    assert resp["ok"] is False
    assert "symlink" in str(resp.get("error", "")).lower()
    assert not outside_report.exists()


def test_variant_step0_and_relay_handoff_refuse_symlinked_shared_files(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    """Audit tweak sinks: variants/common.py Step 0 writes and relay hand-off writes never follow hunter-planted symlinks."""
    from hackbot.variants.common import run_deterministic_step0
    from hackbot.variants.relay import compile_unanchored_handoff

    _tok, shared = _seed_web_with_shared(store, tmp_path)
    outside_sig = tmp_path / "outside-signals.json"
    outside_sig.write_text("ORIGINAL", encoding="utf-8")
    (shared / "auto-signals.json").symlink_to(outside_sig)
    with pytest.raises(SafePathError):
        run_deterministic_step0(store, tmp_cfg, "tgt_sym", variant_name="var-04-solo")
    assert outside_sig.read_text(encoding="utf-8") == "ORIGINAL"

    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    (shared / "auto-signals.json").unlink()
    (shared / "scratch").rmdir()  # created legitimately by the first Step 0 call
    (shared / "scratch").symlink_to(outside_dir, target_is_directory=True)
    with pytest.raises(SafePathError):
        run_deterministic_step0(store, tmp_cfg, "tgt_sym", variant_name="var-04-solo")
    assert list(outside_dir.iterdir()) == []

    outside_handoff = tmp_path / "outside-handoff.md"
    (shared / "relay-handoff-w2.md").symlink_to(outside_handoff)
    with pytest.raises(SafePathError):
        compile_unanchored_handoff(store, tmp_cfg, "tgt_sym", wave=2, remaining_m=30.0, budget_m=60.0)
    assert not outside_handoff.exists()
