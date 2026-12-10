"""What Hackbot tells Daemon about each role's sandbox (ADR-0011)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.paths import run_sandbox
from hackbot.core.store import HuntStore
from tests.conftest import make_program, make_target


def _program(store: HuntStore, scope: dict[str, list[str]], surface: str) -> None:
    store.upsert_program(make_program("prg_sb", platform="oss", handle="sb", scope_obj=scope))
    store.upsert_target(make_target("tgt_sb", "prg_sb", surface_type=surface))


@pytest.mark.parametrize(("surface", "hunter", "net"), [("code", True, True), ("web3", True, True), ("web", True, False), ("code", False, False)])
def test_only_source_hunters_get_the_network(store: HuntStore, tmp_cfg: HackbotConfig, surface: str, hunter: bool, net: bool) -> None:
    _program(store, {"include": [], "exclude": []}, surface)
    sb = run_sandbox(tmp_cfg, store, "tgt_sb", hunter=hunter)
    assert sb["allowNetwork"] is net
    assert sb["surface"] == surface
    assert Path(sb["cacheDir"]).is_dir() and (Path(sb["cacheDir"]) / "svm").is_dir()
    assert sb["toolsDir"] == str(tmp_cfg.hb_tools_root) and "hostsFile" not in sb


def test_missing_target_fails_closed_on_network(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    sb = run_sandbox(tmp_cfg, store, "tgt_missing", hunter=True)
    assert sb["allowNetwork"] is False
    assert sb["surface"] == "code"
    assert "hostsFile" not in sb


def test_a_programs_live_hosts_point_nowhere_but_localhost_stays(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    _program(store, {"include": ["https://app.example.com/login", "*.api.example.com", "10.0.0.0/8"], "exclude": ["admin.example.com:8443"]}, "code")
    twins = tmp_cfg.twins_dir / store.twin_key("prg_sb")
    twins.mkdir(parents=True)
    (twins / "hosts.txt").write_text("cdn.example.com\n", encoding="utf-8")
    sb = run_sandbox(tmp_cfg, store, "tgt_sb", hunter=True)
    hosts_path = Path(str(sb["hostsFile"]))
    assert hosts_path == tmp_cfg.var_dir / "hosts" / "prg_sb.hosts"
    hosts = hosts_path.read_text(encoding="utf-8").split("\n")
    assert "127.0.0.1 localhost" in hosts and "::1 localhost" in hosts
    for name in ("app.example.com", "api.example.com", "admin.example.com", "cdn.example.com"):
        assert f"0.0.0.0 {name}" in hosts and f":: {name}" in hosts
    assert not any("10.0.0.0" in h for h in hosts)


def test_dispatches_and_reviews_carry_the_sandbox_to_daemon(store: HuntStore, tmp_cfg: HackbotConfig) -> None:
    from hackbot.runtime.ipc import build_workstream_launch_options

    opts = build_workstream_launch_options(model_id="m", hb_sandbox={"allowNetwork": True, "cacheDir": "/c", "toolsDir": "/t"})
    assert opts["droidSession"]["hbSandbox"] == {"allowNetwork": True, "cacheDir": "/c", "toolsDir": "/t"}
