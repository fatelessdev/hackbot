from __future__ import annotations

import asyncio
import json
import os
import socket
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import httpx
import pytest

from tests.conftest import make_program, make_target
from tests.seed import seed_run as _seed_run

from hackbot.gateway import server as gateway
from hackbot.gateway import hostexec
from hackbot.core.config import RECON_DENY_CIDRS, HackbotConfig
from hackbot.gateway.server import GatewayHandler, async_http_request, run_coro_blocking
from hackbot.gateway.hostexec import ProcResult
from hackbot.core.store import HuntStore

PUBLIC_IP = "93.184.216.34"


def resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
    ip = "10.0.0.5" if host.startswith("internal.") else PUBLIC_IP
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]


def _seed_target(store: HuntStore, *, max_rps: float = 0.8, required_headers: dict[str, str] | None = None) -> None:
    prog = make_program("prg_t2", handle="acme-t2", max_rps=max_rps)
    prog.required_headers_json = json.dumps(required_headers or {"X-Bug-Bounty": "hb-researcher"})
    store.upsert_program(prog)
    store.upsert_target(make_target("tgt_t2", "prg_t2", surface_type="web", status="scouting"))


class FakeRunner:
    """Stands in for run_bounded_subprocess; streams canned stdout lines through the line callback."""

    def __init__(self, lines: list[str] | None = None, *, stdout: bytes = b"", during: Callable[[list[str]], None] | None = None, delay: float = 0.0) -> None:
        self.lines = lines or []
        self.stdout = stdout
        self.during = during
        self.delay = delay
        self.calls: list[dict[str, Any]] = []
        self.active = 0
        self.max_active = 0

    async def __call__(self, argv: list[str], *, env: dict[str, str], timeout_s: float, on_stdout_line: Any = None) -> ProcResult:
        self.calls.append({"argv": list(argv), "env": dict(env), "timeout_s": timeout_s})
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            if self.during:
                self.during(argv)
            if self.delay:
                await asyncio.sleep(self.delay)
            stopped = False
            emitted: list[str] = []
            for line in self.lines:
                emitted.append(line)
                if on_stdout_line is not None and on_stdout_line(line) is False:
                    stopped = True
                    break
            out = self.stdout or "\n".join(emitted).encode()
            return ProcResult(0, out, b"", stopped_early=stopped)
        finally:
            self.active -= 1


def _handler(store: HuntStore, cfg: HackbotConfig, runner: FakeRunner | None = None, **kw: Any) -> GatewayHandler:
    return GatewayHandler(store, config=cfg, dns_resolver=resolver, subprocess_runner=runner or FakeRunner(), **kw)


# ---------------------------------------------------------------------------- transport
class FakeCurlSession:
    instances: list["FakeCurlSession"] = []
    routes: dict[str, tuple[int, dict[str, str], str]] = {}

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.requests: list[tuple[str, str, dict[str, Any]]] = []
        FakeCurlSession.instances.append(self)

    async def __aenter__(self) -> "FakeCurlSession":
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        return False

    async def request(self, method: str, url: str, **kwargs: Any) -> Any:
        self.requests.append((method, url, kwargs))
        status, headers, text = self.routes.get(url, (200, {"Content-Type": "text/html"}, "ok"))
        return SimpleNamespace(status_code=status, headers=headers, text=text)


@pytest.fixture()
def fake_curl(monkeypatch: pytest.MonkeyPatch) -> type[FakeCurlSession]:
    FakeCurlSession.instances = []
    FakeCurlSession.routes = {}
    monkeypatch.setattr(gateway, "CurlAsyncSession", FakeCurlSession)

    async def public(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(gateway, "resolve_for_pin", public)
    return FakeCurlSession


def test_curl_cffi_transport_impersonates_chrome_without_redirects_or_proxy_env(fake_curl: type[FakeCurlSession]) -> None:
    fake_curl.routes["https://api.example.com/a"] = (302, {"Location": "/b"}, "")
    resp = asyncio.run(async_http_request("POST", "https://api.example.com/a", {"X-A": "1"}, "x=1", timeout_s=7))
    assert resp["transport"] == "curl_cffi"
    assert resp["status"] == 302 and resp["headers"] == {"Location": "/b"}
    (sess,) = fake_curl.instances
    for kw in (sess.kwargs, sess.requests[0][2]):
        assert kw["impersonate"] == "chrome"
        assert kw["verify"] is True
        assert kw["allow_redirects"] is False
    assert sess.kwargs["trust_env"] is False
    assert sess.requests[0][2]["data"] == b"x=1"


def test_httpx_fallback_when_curl_cffi_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gateway, "CurlAsyncSession", None)
    captured: dict[str, Any] = {}
    real_client = httpx.AsyncClient

    class MockedClient(real_client):  # type: ignore[misc,valid-type]
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)
            super().__init__(transport=httpx.MockTransport(lambda req: httpx.Response(301, headers={"Location": "https://evil.test/"})), **kwargs)

    monkeypatch.setattr(gateway.httpx, "AsyncClient", MockedClient)
    resp = asyncio.run(async_http_request("GET", "https://api.example.com/", {}, None))
    assert resp["transport"] == "httpx"
    assert resp["status"] == 301  # not followed
    assert captured["follow_redirects"] is False and captured["trust_env"] is False and captured["verify"] is True


def test_run_coro_blocking_works_inside_running_loop() -> None:
    async def inner() -> int:
        return 7

    async def outer() -> int:
        return run_coro_blocking(inner())

    assert run_coro_blocking(inner()) == 7
    assert asyncio.run(outer()) == 7


# ---------------------------------------------------------------------------- hb static
@pytest.fixture()
def static_env(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> tuple[str, Path]:
    _seed_target(store)
    tok = _seed_run(store, run_id="run_st1", target_id="tgt_t2")
    ws = tmp_cfg.work_dir / "run_st1"  # a scout's `hb static` reads the target itself
    store.conn.execute("UPDATE targets SET source_path=? WHERE target_id='tgt_t2'", (str(ws),))
    store.conn.commit()
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "app.py").write_text("eval(input())\n", encoding="utf-8")
    (ws / "contracts" / "src").mkdir(parents=True)
    (ws / "contracts" / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
    (ws / "contracts" / "src" / "V.sol").write_text("contract V {}\n", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("secret", encoding="utf-8")
    tmp_cfg.hb_cache_root = tmp_path / "cache"
    for rel in ("python", "javascript", "generic/secrets"):
        (tmp_cfg.semgrep_rules_dir / rel).mkdir(parents=True)
    return tok, ws


SEMGREP_JSON = json.dumps(
    {
        "results": [
            {"check_id": "python.eval", "path": "SRCROOT/src/app.py", "start": {"line": 1}, "end": {"line": 1}, "extra": {"severity": "ERROR", "message": "eval of input", "metadata": {"cwe": ["CWE-95"]}}}
        ],
        "errors": [],
    }
)


def test_static_semgrep_argv_is_offline_sandboxed_and_memory_capped(store: HuntStore, tmp_cfg: HackbotConfig, static_env: tuple[str, Path]) -> None:
    tok, ws = static_env
    runner = FakeRunner(stdout=SEMGREP_JSON.replace("SRCROOT", str(ws.resolve()).replace("\\", "\\\\")).encode())
    gw = _handler(store, tmp_cfg, runner)
    res = gw.handle_rpc({"token": tok, "op": "static", "tool": "semgrep", "subpath": "src", "ruleset": "python"})
    assert res["ok"] is True, res
    assert res["findings"][0]["check_id"] == "python.eval"
    assert res["findings"][0]["path"].replace("\\", "/") == "src/app.py"
    (call,) = runner.calls
    argv = call["argv"]
    assert argv[:2] == [tmp_cfg.prlimit_bin, f"--as={tmp_cfg.static_memory_limit_bytes}"]
    assert argv[2:4] == [tmp_cfg.bwrap_bin, "--unshare-all"]
    assert "--share-net" not in argv and "--clearenv" in argv
    sep = argv.index("--")
    tool = argv[sep + 1 :]
    assert tool[0] == tmp_cfg.semgrep_bin and "--metrics=off" in tool
    assert tool[tool.index("--config") + 1] == "/opt/hb-cache/semgrep-rules/python"
    ws_str = str(ws.resolve())
    i = argv.index(ws_str)
    assert argv[i - 1] == "--ro-bind"
    assert "--bind" not in argv[:sep]
    assert call["env"] == hostexec.host_launch_env()
    assert call["timeout_s"] == float(tmp_cfg.static_timeout_seconds)


def test_static_slither_uses_scratch_bind_foundry_and_ffi_off(store: HuntStore, tmp_cfg: HackbotConfig, static_env: tuple[str, Path]) -> None:
    tok, ws = static_env
    seen: dict[str, Any] = {}

    def during(argv: list[str]) -> None:
        i = argv.index("--bind")
        seen["scratch"] = Path(argv[i + 1])
        seen["mount"] = argv[i + 2]
        seen["exists"] = (seen["scratch"] / "foundry.toml").is_file()

    runner = FakeRunner(stdout=json.dumps({"success": True, "error": None, "results": {"detectors": [{"check": "reentrancy-eth", "impact": "High", "confidence": "Medium", "description": "d", "elements": []}]}}).encode(), during=during)
    gw = _handler(store, tmp_cfg, runner)
    res = gw.handle_rpc({"token": tok, "op": "static", "tool": "slither", "subpath": "contracts"})
    assert res["ok"] is True, res
    assert res["findings"][0]["check"] == "reentrancy-eth"
    argv = runner.calls[0]["argv"]
    tool = argv[argv.index("--") + 1 :]
    assert tool[0] == tmp_cfg.slither_bin
    assert tool[tool.index("--compile-force-framework") + 1] == "foundry"
    envs = {argv[i + 1]: argv[i + 2] for i, a in enumerate(argv) if a == "--setenv"}
    assert envs["FOUNDRY_FFI"] == "false" and envs["FOUNDRY_OFFLINE"] == "true"
    assert seen["exists"] and seen["mount"] == str((ws / "contracts").resolve())
    assert not seen["scratch"].exists()  # scratch removed afterwards


@pytest.mark.parametrize(
    "subpath",
    ["../outside.txt", "src/../../outside.txt", "/etc/passwd", "C:\\Windows", "~/.ssh", "", "nope/missing"],
)
def test_static_rejects_paths_outside_workspace(store: HuntStore, tmp_cfg: HackbotConfig, static_env: tuple[str, Path], subpath: str) -> None:
    tok, _ = static_env
    runner = FakeRunner()
    res = _handler(store, tmp_cfg, runner).handle_rpc({"token": tok, "op": "static", "tool": "semgrep", "subpath": subpath})
    assert res["ok"] is False and "subpath" in res["error"]
    assert runner.calls == []


def test_static_rejects_symlink_escape(store: HuntStore, tmp_cfg: HackbotConfig, static_env: tuple[str, Path], tmp_path: Path) -> None:
    tok, ws = static_env
    try:
        (ws / "link").symlink_to(tmp_path / "outside.txt")
    except OSError:
        pytest.skip("symlink creation not permitted on this host")
    runner = FakeRunner()
    res = _handler(store, tmp_cfg, runner).handle_rpc({"token": tok, "op": "static", "tool": "semgrep", "subpath": "link"})
    assert res["ok"] is False and "outside the run workspace" in res["error"]
    assert runner.calls == []


@pytest.mark.parametrize(
    "payload,needle",
    [
        ({"tool": "semgrep", "subpath": "src", "ruleset": "p/default"}, "unknown semgrep ruleset"),
        ({"tool": "semgrep", "subpath": "src", "ruleset": "../../etc"}, "unknown semgrep ruleset"),
        ({"tool": "semgrep", "subpath": "src", "ruleset": "go"}, "not staged"),
        ({"tool": "semgrep", "subpath": "src", "config": "/tmp/r.yaml"}, "unsupported arguments"),
        ({"tool": "slither", "subpath": "contracts", "ruleset": "python"}, "unsupported arguments"),
        ({"tool": "bash", "subpath": "src"}, "unsupported static tool"),
    ],
)
def test_static_refuses_unlisted_rulesets_tools_and_args(store: HuntStore, tmp_cfg: HackbotConfig, static_env: tuple[str, Path], payload: dict[str, Any], needle: str) -> None:
    tok, _ = static_env
    runner = FakeRunner()
    res = _handler(store, tmp_cfg, runner).handle_rpc({"token": tok, "op": "static", **payload})
    assert res["ok"] is False and needle in res["error"]
    assert runner.calls == []


def test_static_heavy_compute_is_serialized_and_queue_times_out(store: HuntStore, tmp_cfg: HackbotConfig, static_env: tuple[str, Path]) -> None:
    tok, _ = static_env
    runner = FakeRunner(stdout=b'{"results": []}', delay=0.05)
    gw = _handler(store, tmp_cfg, runner)
    req = {"token": tok, "op": "static", "tool": "semgrep", "subpath": "src"}

    async def concurrent() -> list[dict[str, Any]]:
        return list(await asyncio.gather(*(gw.handle_rpc_async(dict(req)) for _ in range(3))))

    results = asyncio.run(concurrent())
    assert all(r["ok"] for r in results)
    assert len(runner.calls) == 3 and runner.max_active == 1

    tmp_cfg.static_queue_timeout_seconds = 0.05  # type: ignore[assignment]
    gw2 = _handler(store, tmp_cfg, FakeRunner())

    async def blocked() -> dict[str, Any]:
        await gw2.heavy_compute.acquire()
        try:
            return await gw2.handle_rpc_async(dict(req))
        finally:
            gw2.heavy_compute.release()

    res = asyncio.run(blocked())
    assert res["ok"] is False and "queue timeout" in res["error"]


def test_static_output_is_bounded(store: HuntStore, tmp_cfg: HackbotConfig, static_env: tuple[str, Path]) -> None:
    tok, _ = static_env
    many = {"results": [{"check_id": f"r{i}", "path": "a.py", "start": {"line": i}, "end": {"line": i}, "extra": {"message": "m" * 300}} for i in range(1000)]}
    tmp_cfg.static_max_output_bytes = 8 * 1024
    res = _handler(store, tmp_cfg, FakeRunner(stdout=json.dumps(many).encode())).handle_rpc({"token": tok, "op": "static", "tool": "semgrep", "subpath": "src"})
    assert res["truncated"] is True and res["total_results"] == 1000
    assert len(json.dumps(res)) <= 8 * 1024


@pytest.mark.skipif(os.name == "posix", reason="native refusal only applies off-Linux")
def test_static_and_recon_refuse_native_exec_off_linux(store: HuntStore, tmp_cfg: HackbotConfig, static_env: tuple[str, Path]) -> None:
    tok, _ = static_env
    gw = GatewayHandler(store, config=tmp_cfg, dns_resolver=resolver)
    for req in ({"op": "static", "tool": "semgrep", "subpath": "src"}, {"op": "recon", "action": "subdomains", "domain": "example.com"}):
        res = gw.handle_rpc({"token": tok, **req})
        assert res["ok"] is False and "bwrap" in res["error"]


def test_only_the_scout_runs_recon_and_nothing_runs_without_a_token(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _seed_target(store)
    runner = FakeRunner()
    gw = _handler(store, tmp_cfg, runner)
    for role in ("prover", "checker", "tiebreaker"):
        tok = _seed_run(store, run_id=f"run_{role}", target_id="tgt_t2", role=role)
        assert gw.handle_rpc({"token": tok, "op": "recon", "action": "probe", "targets": ["api.example.com"]})["ok"] is False
    assert gw.handle_rpc({"op": "static", "tool": "semgrep", "subpath": "."})["ok"] is False  # no token
    assert runner.calls == []


# ---------------------------------------------------------------------------- recon argv builders
def test_recon_rate_args_use_per_minute_cap() -> None:
    assert hostexec.recon_rate_args(0.8).rate_limit_minute == 48
    assert hostexec.recon_rate_args(0.8).delay_ms == 1250
    assert hostexec.recon_rate_args(0.05).rate_limit_minute == 3
    assert hostexec.recon_rate_args(0.001).rate_limit_minute == 1


def test_recon_argv_builders_are_passive_rate_capped_and_non_headless(tmp_cfg: HackbotConfig) -> None:
    rate = hostexec.recon_rate_args(0.8)
    hdrs = hostexec.sanitize_recon_headers({"X-Bug-Bounty": "me", "Bad\nName": "x", "X-Inj": "a\r\nb"}, "hb-ua")
    assert hdrs == [("X-Bug-Bounty", "me"), ("User-Agent", "hb-ua")]

    sf = hostexec.build_subfinder_argv(tmp_cfg, "example.com")
    assert not {"-active", "-nW", "-all", "-recursive", "-ip"} & set(sf)
    assert sf[sf.index("-d") + 1] == "example.com"

    hx = hostexec.build_pd_httpx_argv(tmp_cfg, ["api.example.com"], rate, hdrs)
    assert hx[0] == tmp_cfg.pd_httpx_bin
    assert hx[hx.index("-rlm") + 1] == "48" and hx[hx.index("-t") + 1] == "1"
    assert "-follow-host-redirects" in hx and "-follow-redirects" not in hx and "-fr" not in hx
    assert hx[hx.index("-deny") + 1] == ",".join(RECON_DENY_CIDRS)
    assert "-random-agent=false" in hx and "-rl" not in hx
    assert "X-Bug-Bounty: me" in hx and "User-Agent: hb-ua" in hx

    kt = hostexec.build_katana_argv(tmp_cfg, "https://api.example.com/", 2, rate, hdrs, blocked_paths=["/logout*"], crawl_seconds=570)
    assert not {"-headless", "-hl", "-system-chrome", "-sc", "-xhr", "-jsluice", "-fx", "-aff"} & set(kt)
    assert kt[kt.index("-fs") + 1] == "fqdn" and "-dr" in kt
    assert kt[kt.index("-c") + 1] == "1" and kt[kt.index("-p") + 1] == "1"
    assert kt[kt.index("-rlm") + 1] == "48" and kt[kt.index("-d") + 1] == "2"
    assert kt[kt.index("-e") + 1].startswith("private-ips,")
    assert kt[kt.index("-cos") + 1] == "/logout.*"


@pytest.mark.parametrize("bad", ["-oJ", "a b.example.com", "https://u:p@api.example.com/", "file:///etc/passwd", "api.example.com;id", "", "x" * 3000])
def test_recon_target_normalization_rejects_flag_like_and_odd_input(bad: str) -> None:
    with pytest.raises(ValueError):
        hostexec.normalize_recon_target(bad)


def test_wrap_recon_argv_shares_only_network(tmp_cfg: HackbotConfig) -> None:
    argv, env = hostexec.wrap_recon_argv(tmp_cfg, ["katana", "-u", "https://api.example.com/"])
    assert argv[:3] == [tmp_cfg.bwrap_bin, "--unshare-all", "--share-net"]
    assert "--clearenv" in argv
    joined = " ".join(argv)
    assert str(tmp_cfg.work_dir) not in joined and str(tmp_cfg.data_dir) not in joined
    assert argv[argv.index("--") + 1 :] == ["katana", "-u", "https://api.example.com/"]
    assert env["HOME"] == "/tmp"
