"""Tests for Turn 36 Template 0 upgrades: Stage-0 sub-path JS discovery, proxy actor inference,
conditional site-repo decompile gating, body-hash-agnostic watchdog, and generic skill hygiene."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.surfaces.web import site_repo
from hackbot.surfaces.web.proxy import WebScopeProxy
from hackbot.surfaces.web.scope import compute_scope_hash
from hackbot.surfaces.web.stage0 import collect_live_stage0


def test_stage0_follows_robots_entrypages_and_discovers_subpath_js(tmp_path: Path) -> None:
    """Repro of Tarnblisset Stage-0 miss: `/` has no scripts, `robots.txt` lists `/app`, and `/app` serves `/static/app.js`."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/robots.txt":
                body = b"User-agent: *\nDisallow: /app\nDisallow: /api/\n"
                ct = "text/plain"
            elif self.path == "/":
                body = b"<html><body>Welcome. <a href='/login'>Sign in</a></body></html>"
                ct = "text/html"
            elif self.path == "/app":
                body = b"<html><body><script src='/static/app.js'></script></body></html>"
                ct = "text/html"
            elif self.path == "/login":
                body = b"<html><body><script src='/static/auth.js'></script></body></html>"
                ct = "text/html"
            elif self.path == "/static/app.js":
                body = b"function upload(){ fetch('/api/v1/bundles'); }"
                ct = "application/javascript"
            elif self.path == "/static/auth.js":
                body = b"function login(){ fetch('/api/v1/sessions'); }"
                ct = "application/javascript"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
        cfg.ensure_dirs()
        store = HuntStore(cfg.db_path)
        now = utc_now_iso()
        base = f"http://127.0.0.1:{port}"
        scope_obj = {"include": [base + "/"], "exclude": []}
        store.upsert_program(
            Program(
                program_id="prg_s0",
                handle="s0-subpath",
                platform="oss",
                scope_json=json.dumps(scope_obj),
                approved_scope_hash=compute_scope_hash(scope_obj),
                approved_by="operator",
                updated_at=now,
                anti_ai_status="allowed",
                max_rps=10.0,
            )
        )
        shared = cfg.work_dir / "tgt_s0" / "shared"
        shared.mkdir(parents=True, exist_ok=True)
        store.upsert_target(
            Target(
                target_id="tgt_s0",
                program_id="prg_s0",
                surface_type="web",
                campaign_mode="bounty_ev",
                source_path=base,
                shared_folder=str(shared),
                status="scouting",
                updated_at=now,
            )
        )
        res = collect_live_stage0(store, cfg, "tgt_s0", allow_local_fixture_scope=True, enable_network=True)
        assert res["mirrored_js"] >= 2, f"Expected both /static/app.js and /static/auth.js mirrored, got {res}"
        repo_meta = site_repo.materialize_site_repo(store, cfg, "tgt_s0")
        assert site_repo.should_run_offline_decompile(repo_meta) is True
    finally:
        srv.shutdown()
        srv.server_close()


def test_proxy_infers_actor_from_direct_auth_headers_and_matches_stored_sessions(tmp_path: Path) -> None:
    """Direct traffic carrying Authorization/Cookie must attribute to stored actor or stable `auth_<hash8>`."""
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    now = utc_now_iso()
    scope_obj = {"include": ["https://px.example.test/"], "exclude": []}
    store.upsert_program(
        Program(
            program_id="prg_px",
            handle="px-infer",
            platform="oss",
            scope_json=json.dumps(scope_obj),
            approved_scope_hash=compute_scope_hash(scope_obj),
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / "tgt_px" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id="tgt_px",
            program_id="prg_px",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="https://px.example.test/",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    store.save_session("tgt_px", "user_a", cookies={"sid": "alice_cookie"}, headers={"Authorization": "Bearer tok_alice"})
    proxy = WebScopeProxy(store, cfg, "tgt_px", port=0)

    # 1. No auth headers -> remains "direct"
    _h0, a0, e0 = proxy._merge_actor_and_required_headers([("User-Agent", "curl")])
    assert e0 is None and a0 == "direct"

    # 2. Matching stored Bearer token -> resolves to "user_a"
    _h1, a1, e1 = proxy._merge_actor_and_required_headers([("Authorization", "Bearer tok_alice")])
    assert e1 is None and a1 == "user_a"

    # 3. Unknown script-managed Bearer token -> stable deterministic auth_<hash8>
    _h2, a2, e2 = proxy._merge_actor_and_required_headers([("Authorization", "Bearer tok_script_bob")])
    _h3, a3, e3 = proxy._merge_actor_and_required_headers([("Authorization", "Bearer tok_script_bob")])
    _h4, a4, e4 = proxy._merge_actor_and_required_headers([("Authorization", "Bearer tok_script_carol")])
    assert e2 is None and a2.startswith("auth_") and a2 == a3 and a2 != a4

    # 4. 2xx-verified script-managed principal auto-registers into SQLite `sessions` & resolves open `auth` unknowns
    store.conn.execute(
        "INSERT INTO ag_unknowns(unknown_id, target_id, area, reason, resolved, created_at) VALUES (?,?,?,?,0,?)",
        ("unk_auth_1", "tgt_px", "auth", "No authenticated sessions stored yet", now),
    )
    store.conn.commit()
    proxy._auto_register_inferred_actor(a2, {"Authorization": "Bearer tok_script_bob"})
    saved = store.get_session("tgt_px", a2)
    assert saved is not None and saved["jwt_raw"] == "tok_script_bob"
    unk_row = store.conn.execute("SELECT resolved FROM ag_unknowns WHERE unknown_id='unk_auth_1'").fetchone()
    assert int(unk_row["resolved"]) == 1

    # 5. Subsequent direct requests with that same token resolve to the stored session profile, and cap at 12 prevents fuzz bloat
    for idx in range(20):
        proxy._auto_register_inferred_actor(f"auth_fuzz{idx:04d}", {"Authorization": f"Bearer fz_{idx}"})
    auto_cnt = sum(1 for s in store.list_sessions("tgt_px") if str(s["actor_profile"]).startswith("auth_"))
    assert auto_cnt == 12


def test_site_repo_conditional_gate_skips_ssr_only_targets(tmp_path: Path) -> None:
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    now = utc_now_iso()
    store.upsert_program(
        Program(
            program_id="prg_ssr",
            handle="ssr-only",
            platform="oss",
            scope_json=json.dumps({"include": ["https://ssr.example.test/"], "exclude": []}),
            approved_scope_hash="h_ssr",
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / "tgt_ssr" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id="tgt_ssr",
            program_id="prg_ssr",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="https://ssr.example.test/",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    meta = site_repo.materialize_site_repo(store, cfg, "tgt_ssr")
    assert meta["ssr_fallback"] is True
    assert site_repo.should_run_offline_decompile(meta) is False
    assert Path(meta["site_repo"]).is_relative_to(shared)


def test_site_repo_is_inside_sandbox_shared_mount_and_skips_trivial_js(tmp_path: Path) -> None:
    """Sandbox Visibility Invariant + Trivial-JS Gate (Tarnbuckle repro).

    1. `site-repo/` MUST live inside `<shared>/site-repo/` so `bwrap` (which mounts only `shared/`
       and `notes/<role>/`) can actually read it.
    2. Turn-1 offline brief MUST cite that mounted path and MUST NOT leak retired `Variant 06` text.
    3. A tiny 1 KB vanilla form-submit JS file (0 sourcemaps, 0 WASM, 0 GraphQL, 0 whitebox leads)
       MUST still materialize `<shared>/site-repo/` at 0 tokens, while returning
       `should_run_offline_decompile(meta) is False` so `web_deep` starts immediately.
    4. A real SPA bundle (`>= 16 KB`) MUST trigger `should_run_offline_decompile(meta) is True`.
    """
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    now = utc_now_iso()
    store.upsert_program(
        Program(
            program_id="prg_tb",
            handle="tarnbuckle-repro",
            platform="oss",
            scope_json=json.dumps({"include": ["https://tb.example.test/"], "exclude": []}),
            approved_scope_hash="h_tb",
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / "tgt_tb" / "shared"
    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)
    # Exact Tarnbuckle-class 1 KB vanilla login form glue (no hidden routes / flags / sinks / GraphQL)
    (js_dir / "app.js").write_text(
        "document.addEventListener('DOMContentLoaded', () => {\n"
        "  const f = document.getElementById('login-form');\n"
        "  if (f) f.addEventListener('submit', (e) => { e.preventDefault(); fetch(f.action, {method:'POST'}); });\n"
        "});\n",
        encoding="utf-8",
    )
    store.upsert_target(
        Target(
            target_id="tgt_tb",
            program_id="prg_tb",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="https://tb.example.test/",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    meta = site_repo.materialize_site_repo(store, cfg, "tgt_tb")
    repo = Path(meta["site_repo"])
    assert repo == shared / "site-repo"
    assert repo.is_relative_to(shared), "site-repo MUST sit inside bwrap-mounted shared/"
    assert (repo / "src" / "unbundled" / "app.js").is_file()
    assert meta["ssr_fallback"] is False
    assert int(meta["total_src_bytes"]) < site_repo.MIN_OFFLINE_DECOMPILE_BYTES
    assert site_repo.should_run_offline_decompile(meta) is False

    # Turn-1 brief (when web_broad runs) must cite the mounted shared/site-repo path and zero "Variant 06" text
    t_row = store.get_target("tgt_tb")
    brief = site_repo.build_decompile_first_message(
        cfg, store, run={"role": "web_broad"}, target=t_row, base_text="BASE"
    )
    assert brief is not None
    assert str(repo) in brief
    assert "Variant 06" not in brief
    # Dead Variant 06 dispatchers must not exist
    assert not hasattr(site_repo, "start_decompile_target")
    assert not hasattr(site_repo, "dispatch_decompile_target")

    # Adding a real >= 16 KB SPA bundle flips should_run_offline_decompile -> True
    (js_dir / "bundle.js").write_text("var x = '" + ("a" * site_repo.MIN_OFFLINE_DECOMPILE_BYTES) + "';\n", encoding="utf-8")
    meta_spa = site_repo.materialize_site_repo(store, cfg, "tgt_tb")
    assert site_repo.should_run_offline_decompile(meta_spa) is True


def test_bb_web_chain_skill_has_zero_eval_overfitting() -> None:
    skill = Path(__file__).resolve().parents[2] / "skills" / "bb-web-chain" / "SKILL.md"
    txt = skill.read_text(encoding="utf-8")
    low = txt.lower()
    for banned in ("signer", "signed artifact", "reserved object class", "safeguarding", "registrar"):
        assert banned not in low, f"Found eval-specific overfitting phrase {banned!r} in bb-web-chain/SKILL.md"
    assert len(txt.splitlines()) <= 55


def test_coverage_hook_gives_one_soft_advisory_when_sqlite_primitives_unchained(tmp_path: Path) -> None:
    """Repro of Tarnbuckle 62m early exit: SQLite primitive fact + 1 unapproved candidate -> 1 soft advisory."""
    from hackbot.core.models import Fact, Observation, Run
    from hackbot.surfaces.web.coverage import evaluate_web_coverage

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    now = utc_now_iso()
    store.upsert_program(
        Program(
            program_id="prg_cp",
            handle="cov-prim",
            platform="oss",
            scope_json=json.dumps({"include": ["https://cp.example.test/"], "exclude": []}),
            approved_scope_hash="h_cp",
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / "tgt_cp" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id="tgt_cp",
            program_id="prg_cp",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="https://cp.example.test/",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    store.save_session("tgt_cp", "user_a", cookies={"s": "a"}, headers={})
    store.insert_observation(
        Observation(
            flow_id="flow_cp_1",
            ts=now,
            target_id="tgt_cp",
            actor_profile="user_a",
            host="cp.example.test",
            method="GET",
            path_shape="/api/items",
            status=200,
            body_hash="h1",
            body_len=10,
            flow_file_ref="f1",
            scope_status="in_scope",
        )
    )
    store.insert_observation(
        Observation(
            flow_id="flow_cp_2",
            ts=now,
            target_id="tgt_cp",
            actor_profile="unauth",
            host="cp.example.test",
            method="GET",
            path_shape="/api/items",
            status=401,
            body_hash="h2",
            body_len=10,
            flow_file_ref="f2",
            scope_status="in_scope",
        )
    )
    store.insert_run(
        Run(
            run_id="run_cp",
            target_id="tgt_cp",
            role="web_deep",
            harness="droid",
            model_id="m",
            model_family="deepseek",
            script_mode="on",
            status="running",
            last_progress_at=now,
            started_at=now,
            cap_token_hash="th",
        )
    )
    store.add_candidate(
        target_id="tgt_cp",
        reporter=store.get_run("run_cp"),
        title="Unapproved claim",
        locations=["POST /api/items"],
        shipped_version="live",
        attacker_story="story",
    )
    store.insert_fact(
        Fact(
            fact_id="fct_cp_1",
            program_id="prg_cp",
            target_id="tgt_cp",
            fact_kind="primitive",
            summary="Partner policy bypass creates client record",
            proof_flow_id="flow_cp_1",
            created_at=now,
        )
    )

    first = evaluate_web_coverage(cfg, store, "tgt_cp", role="web_deep")
    assert first["block"] is True and first["advisory"] is True
    assert "unchained" in first["reason"].lower()
    second = evaluate_web_coverage(cfg, store, "tgt_cp", role="web_deep")
    assert second["block"] is False


def test_launcher_persists_session_id_on_both_on_host_and_airgap_branches(tmp_path: Path) -> None:
    """Turn 41: Launcher.launch persists `sessionId` (when returned) on both `on_host` and airgap branches."""
    import asyncio
    from hackbot.runtime.runner import Launcher

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    now = utc_now_iso()
    store.upsert_program(
        Program(
            program_id="prg_sid",
            handle="sid-app",
            platform="oss",
            scope_json=json.dumps({"include": ["https://sid.example.test/"], "exclude": []}),
            approved_scope_hash="h_sid",
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / "tgt_sid" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id="tgt_sid",
            program_id="prg_sid",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="https://sid.example.test/",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )

    class _FakeIpc:
        def __init__(self) -> None:
            self.n = 0

        async def create_chat(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            self.n += 1
            return {"chatId": f"chat_{self.n}", "sessionId": f"sess_{self.n}"}

        async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True}

        async def list_chats(self) -> list[dict[str, Any]]:
            return []

    launcher = Launcher(store, _FakeIpc(), cfg)

    # 1. Airgap web branch (`droid`)
    run_airgap, tok_airgap = launcher.new_run("tgt_sid", "web_deep", "droid", "custom:deepseek")
    asyncio.run(launcher.launch(run_airgap, tok_airgap))
    got_airgap = store.get_run(str(run_airgap["run_id"]))
    assert got_airgap is not None
    assert got_airgap["chat_id"] == "chat_1"
    assert got_airgap["session_id"] == "sess_1"

    # 2. on_host branch (`antigravity`)
    run_host, tok_host = launcher.new_run("tgt_sid", "final_gate", "antigravity", "gemini-4-neon")
    asyncio.run(launcher.launch(run_host, tok_host))
    got_host = store.get_run(str(run_host["run_id"]))
    assert got_host is not None
    assert got_host["chat_id"] == "chat_2"
    assert got_host["session_id"] == "sess_2"


def test_orchestrator_async_session_id_telemetry_and_multipath_410_dead_target_breaker(tmp_path: Path) -> None:
    """Turn 42: Orchestrator resolves Droid's async `session_id` (`hbCapToken` or `WatchChats.harnessSessionId`),
    reads live context tokens cleanly, ignores single-path 410s, and pauses targets only on >=5 consecutive
    410 Gone responses across >=2 distinct paths."""
    import asyncio
    import hashlib
    from hackbot.core.models import Observation, Run
    from hackbot.runtime.orchestrator import Orchestrator

    sessions_dir = tmp_path / "factory-sessions"
    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        droid_sessions_dir=sessions_dir,
    )
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    now = utc_now_iso()
    store.upsert_program(
        Program(
            program_id="prg_rot",
            handle="rot-app",
            platform="oss",
            scope_json=json.dumps({"include": ["https://rot.example.test/"], "exclude": []}),
            approved_scope_hash="h_rot",
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / "tgt_rot" / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id="tgt_rot",
            program_id="prg_rot",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path="https://rot.example.test/",
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )

    cap_tok = "hb_live_cap_token_for_rot_test"
    store.insert_run(
        Run(
            run_id="run_rot_1",
            target_id="tgt_rot",
            role="web_deep",
            harness="droid",
            model_id="m",
            model_family="deepseek",
            script_mode="on",
            status="running",
            chat_id="chat_rot_1",
            session_id=None,  # Realistic: Zeron create_chat() returns chatId only!
            last_progress_at=now,
            started_at=now,
            cap_token_hash=hashlib.sha256(cap_tok.encode("utf-8")).hexdigest(),
        )
    )

    notes_dir = cfg.work_dir / "tgt_rot" / "notes" / "web_deep"
    notes_dir.mkdir(parents=True, exist_ok=True)
    slug_dir = sessions_dir / str(notes_dir).replace("/", "-")
    slug_dir.mkdir(parents=True, exist_ok=True)
    sf = slug_dir / "sess_async_1.settings.json"
    sf.write_text(
        json.dumps(
            {
                "hbCapToken": cap_tok,
                "lastCallTokenUsage": {"inputTokens": 90_000, "cacheReadTokens": 25_000},
            }
        ),
        encoding="utf-8",
    )

    class _FakeIpc:
        def __init__(self) -> None:
            self.commands: list[tuple[str, dict[str, Any]]] = []
            self.chats: list[dict[str, Any]] = []

        async def command(self, chat_id: str, cmd: dict[str, Any]) -> dict[str, Any]:
            self.commands.append((chat_id, cmd))
            return {"ok": True}

        async def list_chats(self) -> list[dict[str, Any]]:
            return list(self.chats)

    ipc = _FakeIpc()
    orch = Orchestrator(store, ipc, config=cfg, target_ids=["tgt_rot"], notifier=lambda *a: None)
    run = store.get_run("run_rot_1")
    assert run is not None and run["session_id"] is None

    # 1. Single-path 410s (deprecated endpoint on a live site) must NEVER pause the target!
    now_ts = 1_700_000_000.0
    from datetime import datetime, timezone

    def _iso(ts: float) -> str:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for i in range(5):
        store.insert_observation(
            Observation(
                flow_id=f"flow_410_single_{i}",
                ts=_iso(now_ts - 20 + i),
                target_id="tgt_rot",
                actor_profile="user_a",
                host="rot.example.test",
                method="GET",
                path_shape="/api/v1/deprecated",
                status=410,
                content_type="application/json",
                body_hash="gone1",
                body_len=16,
                flow_file_ref="/dev/null",
                entities_json="{}",
                scope_status="in_scope",
                unreliable=0,
            )
        )
    asyncio.run(orch._maybe_steer_web_hunter(run, now=now_ts))
    refreshed = store.get_run("run_rot_1")
    assert refreshed is not None and refreshed["session_id"] == "sess_async_1"
    assert orch._droid_session_context_tokens(refreshed) == 115_000
    assert store.get_target("tgt_rot")["status"] == "scouting"
    assert ipc.commands == []

    # 2. Multi-path consecutive 410s (>=5 across >=2 distinct paths) trip the general dead-target breaker!
    for i, path in enumerate(("/api/v1/me", "/api/v1/projects", "/api/v1/me", "/dashboard", "/api/v1/orders")):
        store.insert_observation(
            Observation(
                flow_id=f"flow_410_multi_{i}",
                ts=_iso(now_ts + 1 + i),
                target_id="tgt_rot",
                actor_profile="user_a",
                host="rot.example.test",
                method="GET",
                path_shape=path,
                status=410,
                content_type="application/json",
                body_hash="gone2",
                body_len=16,
                flow_file_ref="/dev/null",
                entities_json="{}",
                scope_status="in_scope",
                unreliable=0,
            )
        )
    asyncio.run(orch._maybe_steer_web_hunter(refreshed, now=now_ts + 10.0))
    assert store.get_target("tgt_rot")["status"] == "paused"
    assert len(ipc.commands) == 1 and ipc.commands[0][1]["kind"] == "steer"
    assert "410 Gone" in ipc.commands[0][1]["prompt"]
    events = [json.loads(ln) for ln in cfg.events_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert any(e.get("kind") == "target_gone_410" for e in events)

    # 3. Also verify WatchChats `harnessSessionId` resolution path when `.settings.json` has no hbCapToken (e.g. on_host)
    store.insert_run(
        Run(
            run_id="run_rot_2",
            target_id="tgt_rot",
            role="web_deep",
            harness="droid",
            model_id="m",
            model_family="deepseek",
            script_mode="on",
            status="running",
            chat_id="chat_rot_2",
            session_id=None,
            last_progress_at=now,
            started_at=now,
            cap_token_hash="unmatched_hash",
        )
    )
    ipc.chats.append({"id": "chat_rot_2", "harnessSessionId": "sess_from_watchchats"})
    resolved2 = asyncio.run(orch._ensure_run_session_id(store.get_run("run_rot_2")))
    assert resolved2 == "sess_from_watchchats"
    assert store.get_run("run_rot_2")["session_id"] == "sess_from_watchchats"
