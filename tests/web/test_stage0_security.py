"""Regression tests for Stage-0 offline decompiler sandboxing (`bwrap`) and `katana` pre-request scope/proxy enforcement."""

from __future__ import annotations

import http.server
import json
import os
import re
import socketserver
import stat
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, utc_now_iso
from hackbot.gateway import hostexec
from hackbot.surfaces.web import stage0
from hackbot.surfaces.web.proxy import probe_proxy_url_sync
from hackbot.surfaces.web.scope import ScopeChecker


def _make_executable(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _seed_target(
    store: HuntStore,
    cfg: HackbotConfig,
    tid: str,
    scope: dict[str, Any],
    source_url: str,
) -> Path:
    now = utc_now_iso()
    store.upsert_program(
        Program(
            program_id=f"prg_{tid}",
            handle=f"app-{tid}",
            platform="oss",
            scope_json=json.dumps(scope),
            approved_scope_hash=compute_scope_hash(scope),
            approved_by="operator",
            updated_at=now,
            max_rps=10.0,
            anti_ai_status="allowed",
        )
    )
    shared = cfg.work_dir / tid / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    store.upsert_target(
        Target(
            target_id=tid,
            program_id=f"prg_{tid}",
            surface_type="web",
            campaign_mode="bounty_ev",
            source_path=source_url,
            shared_folder=str(shared),
            status="scouting",
            updated_at=now,
        )
    )
    return shared


def _start_http_server(routes: dict[str, tuple[int, str, bytes]]) -> tuple[socketserver.ThreadingTCPServer, str, list[str]]:
    seen_paths: list[str] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            seen_paths.append(self.path)
            code, ct, body = routes.get(self.path, (404, "text/plain", b"not found"))
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class _TCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _TCP(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}", seen_paths


def test_wrap_offline_argv_supports_rw_binds_after_ro_binds(tmp_path: Path) -> None:
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    js_dir = str(tmp_path / "js")
    out_dir = str(tmp_path / "js" / "decompiled" / "wakaru")

    argv_ro, env_ro = hostexec.wrap_offline_argv(cfg, ["/opt/hb-tools/bin/jsluice", "urls", js_dir], ro_binds=[(js_dir, js_dir)])
    assert "--unshare-all" in argv_ro
    assert "--clearenv" in argv_ro
    assert "--share-net" not in argv_ro
    assert "--bind" not in argv_ro
    assert env_ro["HOME"] == "/tmp"

    argv_rw, env_rw = hostexec.wrap_offline_argv(
        cfg,
        ["/opt/hb-tools/bin/wakaru", "--unpack", "--force", js_dir, "--output", out_dir],
        ro_binds=[(js_dir, js_dir)],
        rw_binds=[(out_dir, out_dir)],
    )
    assert "--unshare-all" in argv_rw
    assert "--clearenv" in argv_rw
    assert "--share-net" not in argv_rw
    assert env_rw["HOME"] == "/tmp"

    ro_idx = next(i for i in range(len(argv_rw) - 2) if argv_rw[i : i + 3] == ["--ro-bind-try", js_dir, js_dir])
    rw_idx = next(i for i in range(len(argv_rw) - 2) if argv_rw[i : i + 3] == ["--bind", out_dir, out_dir])
    assert rw_idx > ro_idx


def test_wrap_offline_argv_binds_custom_tool_outside_hb_tools(tmp_path: Path) -> None:
    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    custom = str(tmp_path / "home" / ".local" / "bin" / "wakaru")
    argv, _env = hostexec.wrap_offline_argv(cfg, [custom, "--unpack", "x"])
    assert any(argv[i : i + 3] == ["--ro-bind-try", custom, custom] for i in range(len(argv) - 2))
    sys_argv, _ = hostexec.wrap_offline_argv(cfg, ["/usr/bin/wasm-decompile", "x"])
    assert "/usr/bin/wasm-decompile" not in sys_argv[: sys_argv.index("--")]


def test_katana_scope_args_wildcards_exclusions_and_lockout() -> None:
    scope = {
        "include": ["*.example.com", "https://api.partner.test:8443/v1"],
        "exclude": ["admin.example.com", "https://app.example.com/internal/*"],
    }
    checker = ScopeChecker(scope, compute_scope_hash(scope), anti_ai_status="allowed")
    args = stage0._katana_scope_args("https://app.example.com", checker)

    assert args[:2] == ["-fs", "fqdn"]
    cs_patterns = [args[i + 1] for i in range(len(args) - 1) if args[i] == "-cs"]
    cos_patterns = [args[i + 1] for i in range(len(args) - 1) if args[i] == "-cos"]

    assert len(cs_patterns) == 2
    cs_compiled = [re.compile(p) for p in cs_patterns]
    assert any(r.search("https://app.example.com/dashboard") for r in cs_compiled)
    assert any(r.search("https://example.com/") for r in cs_compiled)
    assert any(r.search("https://api.partner.test:8443/v1/users") for r in cs_compiled)
    assert not any(r.search("https://evil-example.com/") for r in cs_compiled)
    assert not any(r.search("https://api.partner.test:9999/v1/users") for r in cs_compiled)

    cos_compiled = [re.compile(p) for p in cos_patterns]
    assert any(r.search("https://admin.example.com/panel") for r in cos_compiled)
    assert any(r.search("https://app.example.com/internal/debug") for r in cos_compiled)
    assert any(r.search("https://app.example.com/logout") for r in cos_compiled)
    assert any(r.search("https://app.example.com/LOGOUT?next=/") for r in cos_compiled)
    assert any(r.search("https://app.example.com/delete-account") for r in cos_compiled)
    assert not any(r.search("https://app.example.com/api/v1/orders") for r in cos_compiled)


def test_stage0_sandboxes_wakaru_and_jsluice_with_bwrap_and_clean_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    (fake_home / "host_canary.txt").write_text("TOP_SECRET_CANARY", encoding="utf-8")
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("HB_HOST_CANARY_SECRET", "INERT_HOST_ENV_CANARY")

    srv, base_url, _seen = _start_http_server(
        {
            "/": (200, "text/html", b'<html><body><script src="/app.js"></script></body></html>'),
            "/app.js": (200, "application/javascript", b'fetch("/api/v1/from-bundle");'),
        }
    )

    bwrap_log = tmp_path / "bwrap_calls.jsonl"
    fake_bwrap = _make_executable(
        tmp_path / "bin" / "fake-bwrap",
        f"""#!{sys.executable}
import json, os, subprocess, sys
from pathlib import Path

args = sys.argv[1:]
sep = args.index("--")
bwrap_opts = args[:sep]
tool_argv = args[sep + 1 :]

# Parse --setenv pairs from bwrap_opts to emulate --clearenv + --setenv
sandbox_env = {{}}
i = 0
ro_binds = []
rw_binds = []
while i < len(bwrap_opts):
    tok = bwrap_opts[i]
    if tok == "--setenv":
        sandbox_env[bwrap_opts[i + 1]] = bwrap_opts[i + 2]
        i += 3
    elif tok == "--ro-bind-try":
        ro_binds.append([bwrap_opts[i + 1], bwrap_opts[i + 2]])
        i += 3
    elif tok == "--bind":
        rw_binds.append([bwrap_opts[i + 1], bwrap_opts[i + 2]])
        assert Path(bwrap_opts[i + 1]).is_dir(), f"rw bind missing: {{bwrap_opts[i + 1]}}"
        i += 3
    else:
        i += 1

record = {{
    "bwrap_opts": bwrap_opts,
    "tool_argv": tool_argv,
    "launch_env": dict(os.environ),
    "sandbox_env": sandbox_env,
    "ro_binds": ro_binds,
    "rw_binds": rw_binds,
}}
with open({json.dumps(str(bwrap_log))}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\\n")

proc = subprocess.run(tool_argv, env=sandbox_env)
sys.exit(proc.returncode)
""",
    )

    wakaru_report = tmp_path / "wakaru_seen.json"
    mock_wakaru = _make_executable(
        tmp_path / "bin" / "mock-wakaru",
        f"""#!{sys.executable}
import json, os, sys
with open({json.dumps(str(wakaru_report))}, "w", encoding="utf-8") as fh:
    json.dump({{"argv": sys.argv[1:], "env": dict(os.environ)}}, fh)
""",
    )

    jsluice_report = tmp_path / "jsluice_seen.json"
    mock_jsluice = _make_executable(
        tmp_path / "bin" / "mock-jsluice",
        f"""#!{sys.executable}
import json, os, sys
with open({json.dumps(str(jsluice_report))}, "w", encoding="utf-8") as fh:
    json.dump({{"argv": sys.argv[1:], "env": dict(os.environ)}}, fh)
print(json.dumps({{"url": "/api/from-jsluice"}}))
""",
    )

    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        bwrap_bin=str(fake_bwrap),
        wakaru_bin=str(mock_wakaru),
        jsluice_bin=str(mock_jsluice),
        katana_bin=str(tmp_path / "no-katana"),
        agent_browser_bin=str(tmp_path / "no-browser"),
        pd_httpx_bin=str(tmp_path / "no-pd-httpx"),
    )
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        shared = _seed_target(store, cfg, "tgt_stage0_bwrap", {"include": [base_url], "exclude": []}, base_url)
        res = stage0.collect_live_stage0(store, cfg, "tgt_stage0_bwrap", allow_local_fixture_scope=True, enable_network=True)
        assert res["ok"] is True

        records = [json.loads(ln) for ln in bwrap_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(records) >= 3  # wakaru + jsluice urls/secrets (+ ast-grep when installed)

        js_dir = str(shared / "js")
        wakaru_out = str(shared / "js" / "decompiled" / "wakaru")
        assert Path(wakaru_out).is_dir()

        wakaru_rec = next(r for r in records if Path(r["tool_argv"][0]).name == "mock-wakaru")
        jsluice_recs = [r for r in records if Path(r["tool_argv"][0]).name == "mock-jsluice"]
        assert len(jsluice_recs) == 2
        assert {r["tool_argv"][1] for r in jsluice_recs} == {"urls", "secrets"}

        for rec in records:
            assert "--unshare-all" in rec["bwrap_opts"]
            assert "--clearenv" in rec["bwrap_opts"]
            assert "--share-net" not in rec["bwrap_opts"]
            assert "HB_HOST_CANARY_SECRET" not in rec["launch_env"]
            assert "HOME" not in rec["launch_env"]
            assert "HB_HOST_CANARY_SECRET" not in rec["sandbox_env"]
            assert rec["sandbox_env"]["HOME"] == "/tmp"
            assert [js_dir, js_dir] in rec["ro_binds"]

        assert [wakaru_out, wakaru_out] in wakaru_rec["rw_binds"]
        assert all(r["rw_binds"] == [] for r in jsluice_recs)

        for report_path in (wakaru_report, jsluice_report):
            seen = json.loads(report_path.read_text(encoding="utf-8"))
            assert "HB_HOST_CANARY_SECRET" not in seen["env"]
            assert seen["env"].get("HOME") == "/tmp"

        idx = json.loads(Path(res["evidence_index"]).read_text(encoding="utf-8"))
        assert "/api/from-jsluice" in idx["routes"]
        assert "/api/from-jsluice" in idx["jsluice_urls"]
    finally:
        store.close()
        srv.shutdown()
        srv.server_close()


def test_stage0_decompilers_fail_closed_when_bwrap_unavailable(tmp_path: Path) -> None:
    srv, base_url, _seen = _start_http_server(
        {
            "/": (200, "text/html", b'<html><body><script src="/app.js"></script></body></html>'),
            "/app.js": (200, "application/javascript", b'const x = "/api/v1/items";'),
        }
    )

    sentinel = tmp_path / "unsandboxed_ran.txt"
    mock_wakaru = _make_executable(
        tmp_path / "bin" / "mock-wakaru",
        f"""#!{sys.executable}
from pathlib import Path
Path({json.dumps(str(sentinel))}).write_text("wakaru_ran", encoding="utf-8")
""",
    )
    mock_jsluice = _make_executable(
        tmp_path / "bin" / "mock-jsluice",
        f"""#!{sys.executable}
from pathlib import Path
Path({json.dumps(str(sentinel))}).write_text("jsluice_ran", encoding="utf-8")
""",
    )

    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        bwrap_bin=str(tmp_path / "missing-bwrap"),
        wakaru_bin=str(mock_wakaru),
        jsluice_bin=str(mock_jsluice),
        katana_bin=str(tmp_path / "no-katana"),
        agent_browser_bin=str(tmp_path / "no-browser"),
        pd_httpx_bin=str(tmp_path / "no-pd-httpx"),
    )
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        _seed_target(store, cfg, "tgt_stage0_nobwrap", {"include": [base_url], "exclude": []}, base_url)
        res = stage0.collect_live_stage0(store, cfg, "tgt_stage0_nobwrap", allow_local_fixture_scope=True, enable_network=True)
        assert res["ok"] is True
        assert not sentinel.exists()
        assert any("wakaru" in u and "bwrap" in u for u in res["unknowns"])
        assert any("jsluice" in u and "bwrap" in u for u in res["unknowns"])
    finally:
        store.close()
        srv.shutdown()
        srv.server_close()


def test_stage0_katana_enforces_proxy_and_scope_flags_live_loopback(tmp_path: Path) -> None:
    in_srv, in_url, in_seen = _start_http_server(
        {
            "/": (200, "text/html", b'<html><body><a href="/app">App</a></body></html>'),
            "/excluded/secret": (200, "text/plain", b"should_never_be_reached"),
            "/logout": (200, "text/plain", b"should_never_logout"),
        }
    )
    out_srv, _out_url_ip, out_seen = _start_http_server(
        {
            "/external": (200, "text/plain", b"out_of_scope_server"),
        }
    )
    out_url = f"http://localhost:{out_srv.server_address[1]}"

    katana_report = tmp_path / "katana_seen.json"
    mock_katana = _make_executable(
        tmp_path / "bin" / "mock-katana",
        f"""#!{sys.executable}
import json, sys, urllib.error, urllib.request

argv = sys.argv[1:]
proxy_url = None
if "-proxy" in argv:
    proxy_url = argv[argv.index("-proxy") + 1]

statuses = {{}}
if proxy_url:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({{"http": proxy_url, "https": proxy_url}}))
    for label, url in (
        ("in_scope", {json.dumps(in_url + "/")}),
        ("excluded", {json.dumps(in_url + "/excluded/secret")}),
        ("logout", {json.dumps(in_url + "/logout")}),
        ("out_of_scope", {json.dumps(out_url + "/external")}),
    ):
        try:
            with opener.open(url, timeout=5) as resp:
                statuses[label] = resp.status
        except urllib.error.HTTPError as err:
            statuses[label] = err.code

with open({json.dumps(str(katana_report))}, "w", encoding="utf-8") as fh:
    json.dump({{"argv": argv, "proxy_url": proxy_url, "statuses": statuses}}, fh)

print({json.dumps(in_url + "/api/katana-ok")})
print({json.dumps(out_url + "/api/leak")})
""",
    )

    cfg = HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        katana_bin=str(mock_katana),
        wakaru_bin=str(tmp_path / "no-wakaru"),
        jsluice_bin=str(tmp_path / "no-jsluice"),
        agent_browser_bin=str(tmp_path / "no-browser"),
        pd_httpx_bin=str(tmp_path / "no-pd-httpx"),
    )
    cfg.ensure_dirs()
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        scope = {"include": [in_url], "exclude": [f"{in_url}/excluded/*"]}
        _seed_target(store, cfg, "tgt_stage0_katana", scope, in_url)
        res = stage0.collect_live_stage0(store, cfg, "tgt_stage0_katana", allow_local_fixture_scope=True, enable_network=True)
        assert res["ok"] is True

        seen = json.loads(katana_report.read_text(encoding="utf-8"))
        argv = seen["argv"]
        assert "-proxy" in argv
        assert seen["proxy_url"] and seen["proxy_url"].startswith("http://127.0.0.1:")
        assert "-fs" in argv and argv[argv.index("-fs") + 1] == "fqdn"
        assert "-cs" in argv
        assert "-cos" in argv
        assert "-dr" in argv
        assert "private-ips" not in argv  # loopback fixture: excluding private IPs would drop the target itself
        assert argv[argv.index("-timeout") + 1] == "1"  # loopback: no 8 s idle tail after the queue drains

        # WebScopeProxy enforced scope, exclusions, and self-lockout BEFORE any upstream request
        assert seen["statuses"]["in_scope"] == 200
        assert seen["statuses"]["excluded"] == 403
        assert seen["statuses"]["logout"] == 403
        assert seen["statuses"]["out_of_scope"] == 403
        assert out_seen == []
        assert "/excluded/secret" not in in_seen
        assert "/logout" not in in_seen

        # Defense-in-depth stdout filter kept in-scope route and dropped out-of-scope route
        idx = json.loads(Path(res["evidence_index"]).read_text(encoding="utf-8"))
        assert "/api/katana-ok" in idx["routes"]
        assert "/api/leak" not in idx["routes"]

        # Temporary WebScopeProxy shut down cleanly after katana finished
        alive, _ = probe_proxy_url_sync(seen["proxy_url"], timeout_s=0.5)
        assert alive is False
    finally:
        store.close()
        in_srv.shutdown()
        in_srv.server_close()
        out_srv.shutdown()
        out_srv.server_close()
