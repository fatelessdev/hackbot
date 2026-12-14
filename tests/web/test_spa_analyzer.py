"""Tests for the unified host-layer offline SPA analyzer (`surfaces/web/spa_analyzer.py`),
bundled ast-grep YAML rules, Stage-0 / `hb js` / `site-repo` parity, sandbox wrapping,
pure-Python fallback, manifest parsing, and `bb-web-spa-xss` micro-skill triggering."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import yaml

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway import hostexec
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web import site_repo, spa_analyzer
from hackbot.surfaces.web.scope import compute_scope_hash
from hackbot.surfaces.web.stage0 import collect_live_stage0


def _seed_target(tmp_path: Path, base_url: str, *, tid: str = "tgt_spa", pid: str = "prg_spa") -> tuple[HackbotConfig, HuntStore, Path]:
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path)
    now = utc_now_iso()
    scope_obj = {"include": [base_url + "/"], "exclude": []}
    store.upsert_program(
        Program(
            program_id=pid,
            handle=f"handle-{tid}",
            platform="oss",
            scope_json=json.dumps(scope_obj),
            approved_scope_hash=compute_scope_hash(scope_obj),
            approved_by="operator",
            updated_at=now,
            anti_ai_status="allowed",
            max_rps=10.0,
        )
    )
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id=tid,
            program_id=pid,
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path=base_url,
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    return cfg, store, shared


def _dummy_bin(tmp_path: Path, name: str) -> str:
    p = tmp_path / "bin" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    p.chmod(0o755)
    return str(p)


def test_bundled_ast_grep_yaml_rules_parse_cleanly() -> None:
    assert spa_analyzer.AST_GREP_CONFIG_PATH.is_file()
    cfg_doc = yaml.safe_load(spa_analyzer.AST_GREP_CONFIG_PATH.read_text(encoding="utf-8"))
    assert cfg_doc["ruleDirs"] == ["rules"]
    rule_files = sorted((spa_analyzer.AST_GREP_RULES_DIR / "rules").glob("*.yml"))
    assert len(rule_files) >= 5
    rule_ids: set[str] = set()
    for rf in rule_files:
        for doc in yaml.safe_load_all(rf.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("id"):
                rule_ids.add(str(doc["id"]))
                assert "language" in doc and "rule" in doc
    for expected in (
        "cspt-fetch-template",
        "cspt-axios-concat",
        "cspt-xhr-open",
        "prototype-pollution-proto-assign",
        "prototype-pollution-deep-merge",
        "postmessage-receiver-no-origin",
        "postmessage-onmessage-no-origin",
        "dom-navigation-sink",
        "angular-bypass-security-trust",
        "vue-v-html-template",
        "svelte-at-html-template",
    ):
        assert expected in rule_ids


def test_stage0_and_site_repo_full_spa_fixture_with_sandboxed_tools(tmp_path: Path, monkeypatch: Any) -> None:
    requested_paths: list[str] = []

    class _FixtureHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            requested_paths.append(self.path)
            if self.path == "/":
                body = (
                    "<html><head>"
                    '<script id="__NEXT_DATA__" type="application/json">'
                    '{"page":"/next/dashboard/[id]","props":{"pageProps":{"featureFlags":{"next_beta_api":true}}}}'
                    "</script>"
                    '<script src="/_next/static/build/_buildManifest.js"></script>'
                    '<script src="/_next/static/build/_ssgManifest.js"></script>'
                    '<script src="/static/app.js"></script>'
                    '<script src="/static/nuxt-entry.js"></script>'
                    '<script src="/static/sveltekit-app.js"></script>'
                    "</head><body>"
                    "<script>window.onmessage = function(ev) { document.body.innerHTML = ev.data; };</script>"
                    "</body></html>"
                ).encode("utf-8")
                ct = "text/html"
            elif self.path == "/_next/static/build/_buildManifest.js":
                body = b'self.__BUILD_MANIFEST = { sortedPages: ["/admin/panel", "/users/[id]"], "/billing/invoices": ["static/chunks/billing.js"] };'
                ct = "application/javascript"
            elif self.path == "/_next/static/build/_ssgManifest.js":
                body = b'self.__SSG_MANIFEST = new Set(["/ssg/secret-docs"]);'
                ct = "application/javascript"
            elif self.path == "/static/app.js":
                body = (
                    "export function App({html, id, path, raw, nextUrl}) {\n"
                    "  const el = <div dangerouslySetInnerHTML={{__html: html}} />;\n"
                    "  fetch(`/api/users/${id}/profile`);\n"
                    '  axios.get("/api/files/" + path);\n'
                    '  xhr.open("GET", "/api/docs/" + path);\n'
                    "  target.__proto__[key] = raw;\n"
                    "  _.merge(cfg, raw);\n"
                    '  window.addEventListener("message", (e) => { eval(e.data); });\n'
                    '  window.addEventListener("message", (e) => { if (e.origin === "https://trusted.example") console.log(e.data); });\n'
                    "  window.location.href = nextUrl;\n"
                    "  this.sanitizer.bypassSecurityTrustHtml(raw);\n"
                    '  if (isFeatureEnabled("dark_launch_billing")) { fetch("/api/internal/billing"); }\n'
                    "}\n"
                ).encode("utf-8")
                ct = "application/javascript"
            elif self.path == "/static/nuxt-entry.js":
                body = b'window.__NUXT__={"routePath":"/nuxt/console","apiBase":"/api/nuxt/v1"};'
                ct = "application/javascript"
            elif self.path == "/static/sveltekit-app.js":
                body = b'const __sveltekit_123 = { routes: [{ id: "/sveltekit/internal" }] };'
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

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        cfg, store, shared = _seed_target(tmp_path, base, tid="tgt_spa_full", pid="prg_spa_full")
        js_dir = shared / "js"
        js_dir.mkdir(parents=True, exist_ok=True)
        # Pre-populate Vue, Svelte, and WASM artifacts in <shared>/js/
        (js_dir / "Widget.vue").write_text('<template><div v-html="userBio"></div></template>\n', encoding="utf-8")
        (js_dir / "Card.svelte").write_text("<script>export let bio;</script>\n{@html bio}\n", encoding="utf-8")
        (js_dir / "crypto.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")

        cfg.bwrap_bin = _dummy_bin(tmp_path, "bwrap")
        cfg.wakaru_bin = _dummy_bin(tmp_path, "wakaru")
        cfg.jsluice_bin = _dummy_bin(tmp_path, "jsluice")
        cfg.ast_grep_bin = _dummy_bin(tmp_path, "ast-grep")
        cfg.wasm_decompile_bin = _dummy_bin(tmp_path, "wasm-decompile")
        cfg.katana_bin = str(tmp_path / "no-katana")
        cfg.agent_browser_bin = str(tmp_path / "no-browser")
        cfg.pd_httpx_bin = str(tmp_path / "no-pd-httpx")

        # Spy on wrap_offline_argv and intercept wrapped execution to assert bwrap --unshare-all & ro-binds
        wrap_calls: list[tuple[list[str], list[tuple[str, str]]]] = []
        orig_wrap = hostexec.wrap_offline_argv

        def spy_wrap(
            c: HackbotConfig,
            tool_argv: list[str],
            *,
            ro_binds: Any = (),
            rw_binds: Any = (),
        ) -> tuple[list[str], dict[str, str]]:
            binds = list(ro_binds)
            wrap_calls.append((list(tool_argv), binds))
            return orig_wrap(c, tool_argv, ro_binds=binds, rw_binds=list(rw_binds))

        monkeypatch.setattr(hostexec, "wrap_offline_argv", spy_wrap)

        def fake_sync_runner(wrapped: list[str], env: dict[str, str], timeout_s: float) -> hostexec.ProcResult:
            assert "--unshare-all" in wrapped
            assert "--share-net" not in wrapped
            assert "--ro-bind-try" in wrapped
            sep = wrapped.index("--")
            inner = wrapped[sep + 1 :]
            if inner[0] == cfg.jsluice_bin and inner[1] == "urls":
                return hostexec.ProcResult(0, b'{"url":"/api/jsluice/hidden"}\n', b"")
            if inner[0] == cfg.jsluice_bin and inner[1] == "secrets":
                return hostexec.ProcResult(0, b'{"kind":"aws_access_key","filename":"app.js"}\n', b"")
            if inner[0] == cfg.ast_grep_bin:
                assert inner[1] == "scan" and "--config" in inner and "--json" in inner
                matches = [
                    {"ruleId": "cspt-fetch-template", "file": str(js_dir / "app.js"), "range": {"start": {"line": 2}}, "text": "fetch(`/api/users/${id}/profile`)"},
                    {"ruleId": "prototype-pollution-proto-assign", "file": str(js_dir / "app.js"), "range": {"start": {"line": 5}}, "text": "target.__proto__[key] = raw"},
                    {"ruleId": "postmessage-receiver-no-origin", "file": str(js_dir / "app.js"), "range": {"start": {"line": 7}}, "text": 'window.addEventListener("message", ...)'},
                    {"ruleId": "dom-navigation-sink", "file": str(js_dir / "app.js"), "range": {"start": {"line": 9}}, "text": "window.location.href = nextUrl"},
                    {"ruleId": "angular-bypass-security-trust", "file": str(js_dir / "app.js"), "range": {"start": {"line": 10}}, "text": "bypassSecurityTrustHtml(raw)"},
                ]
                return hostexec.ProcResult(0, json.dumps(matches).encode("utf-8"), b"")
            if inner[0] == cfg.wasm_decompile_bin:
                return hostexec.ProcResult(0, b"export function verify_token(a:int):int { return 1; }\n", b"")
            return hostexec.ProcResult(0, b"", b"")

        monkeypatch.setattr(spa_analyzer, "_default_sync_runner", fake_sync_runner)

        s0 = collect_live_stage0(store, cfg, "tgt_spa_full", allow_local_fixture_scope=True, enable_network=True)
        assert s0["ok"] is True
        assert s0["llm_tokens_used"] == 0
        assert s0["secrets_count"] == 1
        assert any(p.endswith("crypto.wasm.dcmp") for p in s0["wasm_decompiled"])
        assert (js_dir / "decompiled" / "crypto.wasm.dcmp").is_file()

        # Verify all 4 tools went through wrap_offline_argv
        invoked_bins = {argv[0] for argv, _binds in wrap_calls}
        assert {cfg.wakaru_bin, cfg.jsluice_bin, cfg.ast_grep_bin, cfg.wasm_decompile_bin}.issubset(invoked_bins)
        # Single-pass ast-grep scan
        ast_grep_calls = [argv for argv, _ in wrap_calls if argv[0] == cfg.ast_grep_bin]
        assert len(ast_grep_calls) == 1 and ast_grep_calls[0][1] == "scan"

        # Manifest routes must NEVER be auto-fetched!
        for manifest_rt in ("/admin/panel", "/users/[id]", "/ssg/secret-docs", "/nuxt/console", "/sveltekit/internal"):
            assert manifest_rt not in requested_paths

        # Verify evidence-index.json & surface-dossier.md
        idx = json.loads((shared / "evidence-index.json").read_text(encoding="utf-8"))
        assert idx["secrets_count"] == 1
        assert any(w.endswith("crypto.wasm.dcmp") for w in idx["wasm_decompiled"])
        sink_cats = {s["sink"] for s in idx["sink_categories"]}
        for expected_cat in (
            "cspt",
            "prototype_pollution",
            "postmessage_receiver",
            "dom_navigation_sink",
            "dangerouslySetInnerHTML",
            "vue_v_html",
            "angular_bypass_security",
            "svelte_at_html",
        ):
            assert expected_cat in sink_cats, f"Missing {expected_cat} in {sink_cats}"
        for expected_route in (
            "/api/jsluice/hidden",
            "/admin/panel",
            "/users/[id]",
            "/ssg/secret-docs",
            "/nuxt/console",
            "/sveltekit/internal",
        ):
            assert expected_route in idx["routes"], f"Missing route {expected_route} in {idx['routes']}"

        dossier = (shared / "surface-dossier.md").read_text(encoding="utf-8")
        assert "secrets_count=1" in dossier
        assert "crypto.wasm.dcmp" in dossier
        assert "cspt@" in dossier

        # Materialize site-repo without ui_artifacts -> static event-listeners.json & feature-flags.json
        repo_meta = site_repo.materialize_site_repo(store, cfg, "tgt_spa_full")
        assert repo_meta["ok"] is True
        repo = Path(repo_meta["site_repo"])
        assert (repo / "src" / "unbundled" / "Card.svelte").is_file()
        assert (repo / "src" / "wasm" / "crypto.wasm.dcmp").is_file()

        listeners = json.loads((repo / "ui" / "event-listeners.json").read_text(encoding="utf-8"))
        assert listeners, "Expected static message event listeners when ui_artifacts is empty"
        assert any(l["event"] == "message" and l["has_strict_origin_check"] is False and l["line"] >= 1 for l in listeners)
        assert any(l["event"] == "message" and l["has_strict_origin_check"] is True for l in listeners)

        flags = json.loads((repo / "ui" / "feature-flags.json").read_text(encoding="utf-8"))
        assert "dark_launch_billing" in flags or "next_beta_api" in flags

        api_routes = json.loads((repo / "api" / "routes.json").read_text(encoding="utf-8"))["routes"]
        for expected_route in ("/admin/panel", "/ssg/secret-docs", "/nuxt/console", "/sveltekit/internal"):
            assert expected_route in api_routes

        attack_targets = (shared / "attack-targets.md").read_text(encoding="utf-8")
        for kind in ("cspt", "prototype_pollution", "postmessage_receiver", "vue_v_html", "angular_bypass_security", "svelte_at_html", "wasm_module"):
            assert f"**[{kind}]**" in attack_targets, f"Missing {kind} in attack-targets.md"
    finally:
        srv.shutdown()
        srv.server_close()


def test_missing_binaries_fallback_to_pure_python_and_record_unknowns(tmp_path: Path) -> None:
    cfg, store, shared = _seed_target(tmp_path, "https://offline.example.test", tid="tgt_fb", pid="prg_fb")
    cfg.ast_grep_bin = "/nonexistent/ast-grep"
    cfg.wasm_decompile_bin = "/nonexistent/wasm-decompile"
    cfg.wakaru_bin = "/nonexistent/wakaru"
    cfg.jsluice_bin = "/nonexistent/jsluice"

    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)
    (js_dir / "bundle.js").write_text(
        "fetch(`/api/items/${itemId}`);\n"
        "obj.__proto__.polluted = 1;\n"
        'window.addEventListener("message", (e) => { eval(e.data); });\n'
        "location.assign(nextUrl);\n"
        "sanitizer.bypassSecurityTrustResourceUrl(u);\n",
        encoding="utf-8",
    )
    (js_dir / "Comp.vue").write_text('<div v-html="x"></div>\n', encoding="utf-8")
    (js_dir / "View.svelte").write_text("{@html rawHtml}\n", encoding="utf-8")
    (js_dir / "mod.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")

    res = collect_live_stage0(store, cfg, "tgt_fb", enable_network=False)
    assert res["ok"] is True
    assert any("ast-grep" in u for u in res["unknowns"])
    assert any("wasm-decompile" in u for u in res["unknowns"])
    idx = json.loads((shared / "evidence-index.json").read_text(encoding="utf-8"))
    cats = {s["sink"] for s in idx["sink_categories"]}
    assert {"cspt", "prototype_pollution", "postmessage_receiver", "dom_navigation_sink", "vue_v_html", "angular_bypass_security", "svelte_at_html"}.issubset(cats)


def test_stage0_and_hb_js_extract_parity(tmp_path: Path) -> None:
    cfg, store, shared = _seed_target(tmp_path, "https://parity.example.test", tid="tgt_par", pid="prg_par")
    cfg.ast_grep_bin = "/nonexistent/ast-grep"
    cfg.wasm_decompile_bin = "/nonexistent/wasm-decompile"
    cfg.wakaru_bin = "/nonexistent/wakaru"
    cfg.jsluice_bin = "/nonexistent/jsluice"

    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)
    (js_dir / "main.js").write_text(
        'axios.post("/api/v1/users/" + id);\n'
        "deepMerge(a, b);\n"
        'self.__BUILD_MANIFEST = { sortedPages: ["/parity/route"] };\n',
        encoding="utf-8",
    )
    (js_dir / "Page.svelte").write_text("{@html content}\n", encoding="utf-8")

    # 1. Stage-0 offline run
    collect_live_stage0(store, cfg, "tgt_par", enable_network=False)
    idx_stage0 = json.loads((shared / "evidence-index.json").read_text(encoding="utf-8"))

    # 2. hb js extract via GatewayHandler
    from tests.seed import seed_run

    tok = seed_run(store, run_id="run_par", target_id="tgt_par", role="web_deep")
    gw = GatewayHandler(store, config=cfg)
    ext = gw.handle_rpc({"token": tok, "op": "js_extract", "path": None})
    assert ext["ok"] is True
    idx_extract = json.loads((shared / "evidence-index.json").read_text(encoding="utf-8"))

    assert idx_stage0["sink_categories"] == ext["summary"]["sinks"] == idx_extract["sink_categories"]
    assert idx_stage0["manifest_routes"] == idx_extract["manifest_routes"]
    assert idx_stage0["secrets_count"] == idx_extract["secrets_count"]
    assert idx_stage0["wasm_decompiled"] == idx_extract["wasm_decompiled"]


def test_recommend_micro_skills_triggers_spa_xss_on_new_sinks_and_skill_budget(tmp_path: Path) -> None:
    skill_path = Path(__file__).resolve().parents[2] / "skills" / "bb-web-spa-xss" / "SKILL.md"
    txt = skill_path.read_text(encoding="utf-8")
    assert len(txt.splitlines()) <= 30
    fm = yaml.safe_load(txt.split("---", 2)[1])
    assert len(str(fm["description"])) <= 200

    for sink_tag in (
        "cspt@app.js",
        "prototype_pollution@merge.js",
        "postmessage_receiver@frame.js",
        "vue_v_html@Widget.vue",
        "angular_bypass_security@view.ts",
        "svelte_at_html@Card.svelte",
    ):
        tid = f"tgt_rec_{sink_tag.split('@')[0]}"
        cfg, store, shared = _seed_target(tmp_path / tid, "https://rec.example.test", tid=tid, pid=f"prg_{tid}")
        store.merge_twin_sidecar(f"prg_{tid}", "sinks", [sink_tag])
        recs = web_ops.recommend_micro_skills(store, tid, shared=shared)
        assert any(r["skill"] == "bb-web-spa-xss" for r in recs), f"Expected bb-web-spa-xss for {sink_tag}, got {recs}"


def test_minified_vendor_runtimes_cannot_flood_dossier_or_attack_targets(tmp_path: Path) -> None:
    cfg, store, shared = _seed_target(tmp_path, "https://vendor.example.test", tid="tgt_vendor", pid="prg_vendor")
    cfg.ast_grep_bin = "/nonexistent/ast-grep"
    cfg.wasm_decompile_bin = "/nonexistent/wasm-decompile"
    cfg.wakaru_bin = "/nonexistent/wakaru"
    cfg.jsluice_bin = "/nonexistent/jsluice"

    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)

    # Simulate 10 noisy minified vendor runtime chunks sorted alphabetically BEFORE first-party app code.
    # Each vendor file has 40 innerHTML_assign + 20 eval + 20 dom_navigation_sink + 10 prototype_pollution hits.
    noisy_vendor_body = "\n".join(
        [*(f"el{i}.innerHTML = x{i};" for i in range(40))]
        + [*(f"eval(code{i});" for i in range(20))]
        + [*(f"window.location.href = u{i};" for i in range(20))]
        + [*(f"obj{i}.__proto__[k] = v{i};" for i in range(10))]
    )
    for idx in range(10):
        (js_dir / f"00-vendor-runtime-{idx:02d}.min.js").write_text(noisy_vendor_body + "\n", encoding="utf-8")

    # First-party application files sorted alphabetically AFTER all vendor chunks.
    (js_dir / "z-app.js").write_text(
        "fetch(`/api/users/${userId}/profile`);\n"
        'window.addEventListener("message", (ev) => { console.log(ev.data); });\n'
        "this.sanitizer.bypassSecurityTrustHtml(bio);\n",
        encoding="utf-8",
    )
    (js_dir / "z-widget.vue").write_text('<template><div v-html="bio"></div></template>\n', encoding="utf-8")
    (js_dir / "z-card.svelte").write_text("{@html bio}\n", encoding="utf-8")

    s0 = collect_live_stage0(store, cfg, "tgt_vendor", enable_network=False)
    assert s0["ok"] is True

    dossier = (shared / "surface-dossier.md").read_text(encoding="utf-8")
    assert len(dossier.encode("utf-8")) <= 12_000, f"Stage-0 dossier exceeded 12 KB: {len(dossier.encode('utf-8'))} bytes"
    sinks_line = next(ln for ln in dossier.splitlines() if ln.startswith("- **JS Sinks ("))
    assert "omitted by per-file/per-category caps" in sinks_line
    # Per-category cap prevents 10 vendor innerHTML_assign tags from crowding out first-party categories
    assert sinks_line.count("innerHTML_assign@") <= spa_analyzer.MAX_DOSSIER_SINKS_PER_CATEGORY
    assert sinks_line.count("00-vendor-runtime-00.min.js") <= spa_analyzer.MAX_DOSSIER_SINKS_PER_FILE
    assert "cspt@z-app.js" in sinks_line

    repo_meta = site_repo.materialize_site_repo(store, cfg, "tgt_vendor")
    assert repo_meta["ok"] is True
    attack_targets = (shared / "attack-targets.md").read_text(encoding="utf-8")
    assert "omitted by per-file/per-category caps" in attack_targets
    # Verify per-file and per-category caps in attack-targets.md
    assert attack_targets.count("00-vendor-runtime-00.min.js:") <= spa_analyzer.MAX_ATTACK_TARGET_LEADS_PER_FILE
    assert attack_targets.count("**[innerHTML_assign]**") <= spa_analyzer.MAX_ATTACK_TARGET_LEADS_PER_CATEGORY
    assert attack_targets.count("**[eval]**") <= spa_analyzer.MAX_ATTACK_TARGET_LEADS_PER_CATEGORY
    # First-party app leads MUST survive despite 900+ vendor sink matches ahead of them
    for expected in ("**[cspt]**", "**[postmessage_receiver]**", "**[angular_bypass_security]**", "**[vue_v_html]**", "**[svelte_at_html]**"):
        assert expected in attack_targets, f"First-party lead {expected} starved out of attack-targets.md"


def test_js_mirror_auto_discovers_http_parameterized_urls_and_mixed_case_content_type(tmp_path: Path) -> None:
    from hackbot.core.flows import write_flow_gz
    from hackbot.core.models import Observation
    from hackbot.core.util import canonical_path_shape
    from tests.seed import seed_run

    requested_paths: list[str] = []
    num_path = "/assets/12345/app.js?v=2"
    uuid_path = "/bundles/550e8400-e29b-41d4-a716-446655440000/chunk.mjs"
    hex_ct_path = "/cdn/0123456789abcdef0123456789abcdef/loader"

    class _JsHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            requested_paths.append(self.path)
            if self.path == num_path:
                body = b"console.log('num-js');\n"
                ct = "application/javascript"
            elif self.path == uuid_path:
                body = b"export const ok = true;\n"
                ct = "text/javascript"
            elif self.path == hex_ct_path:
                body = b"window.__LOADER = 1;\n"
                ct = "Application/JavaScript; charset=utf-8"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _JsHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        cfg, store, _shared = _seed_target(tmp_path, base, tid="tgt_js_auto", pid="prg_js_auto")
        now = utc_now_iso()

        # 1. Numeric segment + HTTP scheme + query string
        f1 = cfg.flows_dir / "flow_num.json.gz"
        write_flow_gz(f1, {"url": base + num_path, "method": "GET", "status": 200})
        store.insert_observation(
            Observation(
                flow_id="flow_num",
                target_id="tgt_js_auto",
                actor_profile="user_a",
                method="GET",
                host=f"127.0.0.1:{port}",
                path_shape=canonical_path_shape(num_path),
                status=200,
                content_type="application/javascript",
                body_len=24,
                body_hash="h_num",
                scope_status="in_scope",
                flow_file_ref=str(f1),
                ts=now,
            )
        )
        # 2. UUID segment + .mjs
        f2 = cfg.flows_dir / "flow_uuid.json.gz"
        write_flow_gz(f2, {"url": base + uuid_path, "method": "GET", "status": 200})
        store.insert_observation(
            Observation(
                flow_id="flow_uuid",
                target_id="tgt_js_auto",
                actor_profile="user_a",
                method="GET",
                host=f"127.0.0.1:{port}",
                path_shape=canonical_path_shape(uuid_path),
                status=200,
                content_type="text/javascript",
                body_len=24,
                body_hash="h_uuid",
                scope_status="in_scope",
                flow_file_ref=str(f2),
                ts=now,
            )
        )
        # 3. Hex segment + mixed-case Content-Type without .js extension
        f3 = cfg.flows_dir / "flow_hex.json.gz"
        write_flow_gz(f3, {"url": base + hex_ct_path, "method": "GET", "status": 200})
        store.insert_observation(
            Observation(
                flow_id="flow_hex",
                target_id="tgt_js_auto",
                actor_profile="user_a",
                method="GET",
                host=f"127.0.0.1:{port}",
                path_shape=canonical_path_shape(hex_ct_path),
                status=200,
                content_type="Application/JavaScript; charset=utf-8",
                body_len=24,
                body_hash="h_hex",
                scope_status="in_scope",
                flow_file_ref=str(f3),
                ts=now,
            )
        )
        # 4. Missing/corrupt flow_file_ref with PATH_PLACEHOLDERS must be skipped without crashing or 404ing
        corrupt_flow = cfg.flows_dir / "flow_corrupt.json.gz"
        corrupt_flow.write_bytes(b"not-valid-gzip-or-json")
        store.insert_observation(
            Observation(
                flow_id="flow_missing_placeholder",
                target_id="tgt_js_auto",
                actor_profile="user_a",
                method="GET",
                host=f"127.0.0.1:{port}",
                path_shape="/assets/:num/ghost.js",
                status=200,
                content_type="application/javascript",
                body_len=10,
                body_hash="h_corrupt",
                scope_status="in_scope",
                flow_file_ref=str(corrupt_flow),
                ts=now,
            )
        )

        tok = seed_run(store, run_id="run_js_auto", target_id="tgt_js_auto", role="web_deep")
        gw = GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)
        try:
            res = gw.handle_rpc({"token": tok, "op": "js_mirror", "actor": "user_a"})
            assert res["ok"] is True
            assert res["count"] == 3
            mirrored_urls = {m["url"] for m in res["mirrored"]}
            assert mirrored_urls == {base + num_path, base + uuid_path, base + hex_ct_path}
            assert not any(":num" in p or ":uuid" in p or ":hex" in p for p in requested_paths)
        finally:
            gw.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_crawl_persists_js_urls_sidecar_for_js_mirror_auto_discovery(tmp_path: Path) -> None:
    from tests.seed import seed_run

    class _CrawlJsHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/":
                body = (
                    "<html><head>"
                    '<script src="/static/9988/portal.js?rev=7"></script>'
                    "</head><body><h1>Portal</h1></body></html>"
                ).encode("utf-8")
                ct = "text/html"
            elif self.path == "/static/9988/portal.js?rev=7":
                body = b'fetch("/api/v2/portal/secret");\n'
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

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _CrawlJsHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        cfg, store, shared = _seed_target(tmp_path, base, tid="tgt_crawl_js", pid="prg_crawl_js")
        tok = seed_run(store, run_id="run_crawl_js", target_id="tgt_crawl_js", role="web_deep")
        gw = GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)
        try:
            crawl_res = gw.handle_rpc({"token": tok, "op": "crawl", "actor": "user_a", "url": base + "/"})
            assert crawl_res["ok"] is True
            expected_js = f"{base}/static/9988/portal.js?rev=7"
            assert expected_js in store.read_twin_sidecar("prg_crawl_js", "js_urls")

            # js_mirror without explicit url/urls must pick up the crawled script URL from the js_urls sidecar
            mir = gw.handle_rpc({"token": tok, "op": "js_mirror", "actor": "user_a"})
            assert mir["ok"] is True
            assert mir["count"] == 1
            assert mir["mirrored"][0]["url"] == expected_js
            assert Path(mir["mirrored"][0]["file"]).is_file()
            assert (shared / "js").is_dir()
        finally:
            gw.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_js_extract_diff_prev_computes_incremental_changes(tmp_path: Path, monkeypatch: Any) -> None:
    import asyncio

    from hackbot.surfaces.web import js_intel
    from tests.seed import seed_run

    cfg, store, shared = _seed_target(tmp_path, "https://diff.example.test", tid="tgt_diff", pid="prg_diff")
    cfg.ast_grep_bin = "/nonexistent/ast-grep"
    cfg.wasm_decompile_bin = "/nonexistent/wasm-decompile"
    cfg.wakaru_bin = "/nonexistent/wakaru"
    cfg.jsluice_bin = _dummy_bin(tmp_path, "jsluice")
    cfg.bwrap_bin = _dummy_bin(tmp_path, "bwrap")

    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)
    (js_dir / "v1.js").write_text(
        'fetch(`/api/v1/orders/${orderId}`);\n'
        'const Q1 = `query GetOrder { order { id } }`;\n',
        encoding="utf-8",
    )

    secret_stage = {"stage": 1}

    async def fake_async_runner(wrapped: list[str], env: dict[str, str], timeout_s: float) -> hostexec.ProcResult:
        sep = wrapped.index("--")
        inner = wrapped[sep + 1 :]
        if inner[0] == cfg.jsluice_bin and inner[1] == "urls":
            if secret_stage["stage"] == 1:
                return hostexec.ProcResult(0, b'{"url":"/api/v1/orders"}\n', b"")
            return hostexec.ProcResult(0, b'{"url":"/api/v1/orders"}\n{"url":"/api/v2/admin/export"}\n', b"")
        if inner[0] == cfg.jsluice_bin and inner[1] == "secrets":
            if secret_stage["stage"] == 1:
                return hostexec.ProcResult(0, b'{"kind":"stripe_key","filename":"v1.js"}\n', b"")
            return hostexec.ProcResult(
                0,
                b'{"kind":"stripe_key","filename":"v1.js"}\n{"kind":"aws_access_key","filename":"v2.js"}\n',
                b"",
            )
        return hostexec.ProcResult(0, b"", b"")

    tok = seed_run(store, run_id="run_diff", target_id="tgt_diff", role="web_deep")
    run_row = store.get_run("run_diff")
    assert run_row is not None
    gw = GatewayHandler(store, config=cfg)
    monkeypatch.setattr(gw, "subprocess_runner", fake_async_runner)
    try:
        # 1. First run with diff_prev=True and no prior evidence-index.json -> all items are newly added
        first = asyncio.run(js_intel.extract_async(gw, dict(run_row), {"path": None, "diff_prev": True}))
        assert first["ok"] is True
        assert "diff" in first
        assert "/api/v1/orders" in first["diff"]["routes"]
        assert "query GetOrder" in first["diff"]["graphql_ops"]
        assert any(tag.startswith("cspt@v1.js") for tag in first["diff"]["sink_tags"])
        assert first["diff"]["secrets"] == [{"kind": "stripe_key", "file": "v1.js"}]

        # 2. Repeat run with no changes -> empty diff
        repeat = asyncio.run(js_intel.extract_async(gw, dict(run_row), {"path": None, "diff_prev": True}))
        assert repeat["ok"] is True
        assert repeat["diff"] == {"routes": [], "graphql_ops": [], "sink_tags": [], "secrets": []}

        # 3. Add a new bundle with new route, GraphQL op, sink, and secret -> only newly added items in diff
        secret_stage["stage"] = 2
        (js_dir / "v2.js").write_text(
            'const M2 = `mutation ExportAdminData { exportAdminData { url } }`;\n'
            'obj.__proto__.admin = true;\n',
            encoding="utf-8",
        )
        second = asyncio.run(js_intel.extract_async(gw, dict(run_row), {"path": None, "diff_prev": True}))
        assert second["ok"] is True
        assert second["diff"]["routes"] == ["/api/v2/admin/export"]
        assert second["diff"]["graphql_ops"] == ["mutation ExportAdminData"]
        assert any(tag.startswith("prototype_pollution@v2.js") for tag in second["diff"]["sink_tags"])
        assert not any("v1.js" in tag for tag in second["diff"]["sink_tags"])
        assert second["diff"]["secrets"] == [{"kind": "aws_access_key", "file": "v2.js"}]

        # 4. diff_prev=False omits the diff key
        no_diff = gw.handle_rpc({"token": tok, "op": "js_extract", "path": None, "diff_prev": False})
        assert no_diff["ok"] is True
        assert "diff" not in no_diff
    finally:
        gw.close()


