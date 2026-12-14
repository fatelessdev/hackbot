"""`hb` client rides out a gateway bounce at connect time (the incident: the shared gateway was stopped
mid-run, so every later op got ECONNREFUSED and proven findings could not be filed).

External check for the reconnect fix: a socket that is missing, or present-but-refusing, then comes back
must connect within the retry window; a socket that never returns must fail cleanly (no hang)."""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
import time
from pathlib import Path

import pytest

from hackbot import cli as hb
from hackbot.cli import HbClient, HbError
from hackbot.core.config import HackbotConfig, get_config, set_config

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="AF_UNIX requires POSIX")


def _serve_after(path: Path, delay: float, stop: threading.Event) -> threading.Thread:
    """Start an accepting AF_UNIX listener at *path* after *delay* seconds; accept until *stop*."""

    def run() -> None:
        time.sleep(delay)
        if path.exists():
            path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(path))
        srv.listen(8)
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            conn.close()
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def test_connect_rides_out_a_late_socket(tmp_path: Path) -> None:
    path = tmp_path / "hb.sock"  # does not exist yet, mirrors the unlink during a restart
    stop = threading.Event()
    server = _serve_after(path, delay=0.5, stop=stop)
    client = HbClient(socket_path=path, cap_token="t")
    client.connect_retry_s = 5.0
    t0 = time.monotonic()
    conn = client.connect()  # must wait for the listener to appear, not fail immediately
    conn.sock.close()
    assert time.monotonic() - t0 >= 0.4
    stop.set()
    server.join(timeout=2)


def test_connect_rides_out_a_refusing_socket(tmp_path: Path) -> None:
    path = tmp_path / "hb.sock"
    # Leave a stale socket file with no listener -> connect() raises ConnectionRefusedError until the real
    # listener replaces it. This is the exact shape of a gateway that died leaving its socket inode behind.
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(path))
    stale.close()  # file remains, nothing accepts
    assert path.exists()
    stop = threading.Event()
    server = _serve_after(path, delay=0.5, stop=stop)
    client = HbClient(socket_path=path, cap_token="t")
    client.connect_retry_s = 5.0
    conn = client.connect()
    conn.sock.close()
    stop.set()
    server.join(timeout=2)


def test_connect_gives_up_cleanly_when_gateway_never_returns(tmp_path: Path) -> None:
    path = tmp_path / "hb.sock"  # never created
    client = HbClient(socket_path=path, cap_token="t")
    client.connect_retry_s = 0.3
    t0 = time.monotonic()
    with pytest.raises(HbError):
        client.connect()
    assert time.monotonic() - t0 < 3.0  # bounded, no hang


def test_host_fast_fail_and_sandbox_retry_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.delenv("HB_CONNECT_RETRY_S", raising=False)
    sock = tmp_path / "hb.sock"

    # Host caller without HB_CAP_TOKEN defaults to 2s fast-fail
    host_client = HbClient(socket_path=sock)
    assert host_client.connect_retry_s == 2.0

    # Sandboxed agent with cap_token retains 30s reconnect window
    sandbox_client = HbClient(socket_path=sock, cap_token="tok_worker")
    assert sandbox_client.connect_retry_s == 30.0

    monkeypatch.setenv("HB_CAP_TOKEN", "tok_env")
    env_sandbox_client = HbClient(socket_path=sock)
    assert env_sandbox_client.connect_retry_s == 30.0

    # Explicit HB_CONNECT_RETRY_S overrides both host and sandbox defaults
    monkeypatch.setenv("HB_CONNECT_RETRY_S", "7.5")
    assert HbClient(socket_path=sock).connect_retry_s == 7.5
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    assert HbClient(socket_path=sock).connect_retry_s == 7.5


def test_connect_emits_stderr_waiting_notice_and_hint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    sock = tmp_path / "missing.sock"
    client = HbClient(socket_path=sock)
    client.connect_retry_s = 0.3

    with pytest.raises(HbError) as exc_info:
        client.connect()

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "waiting for gateway socket" in captured.err
    assert str(sock) in captured.err
    assert "hb doctor" in exc_info.value.message
    assert "hint" in exc_info.value.payload


def test_main_writes_json_errors_to_stdout_and_hints_to_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.setenv("HB_CONNECT_RETRY_S", "0.05")
    monkeypatch.setenv("HOME", str(tmp_path))
    sock = tmp_path / "missing.sock"

    rc = hb.main(["--socket", str(sock), "scope"])
    captured = capsys.readouterr()

    assert rc == 1
    payload = json.loads(captured.out)
    assert payload["ok"] is False
    assert "hb doctor" in payload["error"]
    assert payload["details"]["socket"] == str(sock)
    assert "waiting for gateway socket" in captured.err
    assert "[hb] hint:" in captured.err
    assert "hb doctor" in captured.err


def test_load_operator_env_prefixes_comments_and_sandbox_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_dir = tmp_path / ".config" / "hackbot"
    env_dir.mkdir(parents=True)
    (env_dir / "env").write_text(
        "\n"
        "# operator config comment\n"
        "HACKBOT_TEST_ONE=alpha\n"
        'HB_TEST_TWO="beta"\n'
        "ZERON_TEST_THREE='gamma'\n"
        "UNRELATED_IGNORED=nope\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(tmp_path))
    for k in ("HACKBOT_TEST_ONE", "HB_TEST_TWO", "ZERON_TEST_THREE", "UNRELATED_IGNORED"):
        monkeypatch.delenv(k, raising=False)

    # Inside sandbox (HB_CAP_TOKEN set): never loads operator env
    monkeypatch.setenv("HB_CAP_TOKEN", "sandbox_tok")
    hb._load_operator_env()
    assert "HACKBOT_TEST_ONE" not in os.environ
    assert "HB_TEST_TWO" not in os.environ
    assert "ZERON_TEST_THREE" not in os.environ

    # On host (no HB_CAP_TOKEN): loads HACKBOT_*, HB_*, ZERON_* and skips comments/unrelated keys
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    hb._load_operator_env()
    assert os.environ.get("HACKBOT_TEST_ONE") == "alpha"
    assert os.environ.get("HB_TEST_TWO") == "beta"
    assert os.environ.get("ZERON_TEST_THREE") == "gamma"
    assert "UNRELATED_IGNORED" not in os.environ


def _make_stub_exe(path: Path) -> str:
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return str(path)


def test_hb_doctor_pass_fail_and_sandbox_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("HB_CAP_TOKEN", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))

    # 1. Fail case: missing socket, missing env file, missing tools, missing Zeron IPC token
    missing_bin = str(tmp_path / "missing-bin")
    fail_cfg = HackbotConfig(
        gateway_socket_path=tmp_path / "missing.sock",
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        ipc_token_path=tmp_path / "missing-ipc-token",
        bwrap_bin=missing_bin,
        prlimit_bin=missing_bin,
        agent_browser_bin=missing_bin,
        subfinder_bin=missing_bin,
        pd_httpx_bin=missing_bin,
        katana_bin=missing_bin,
        gau_bin=missing_bin,
        interactsh_bin=missing_bin,
        jsluice_bin=missing_bin,
        wakaru_bin=missing_bin,
        ast_grep_bin=missing_bin,
        semgrep_bin=missing_bin,
        slither_bin=missing_bin,
    )
    prev = get_config()
    set_config(fail_cfg)
    try:
        rc = hb.main(["--socket", str(tmp_path / "missing.sock"), "doctor"])
        captured = capsys.readouterr()
        assert rc == 1
        report = json.loads(captured.out)
        assert report["ok"] is False
        assert set(report["checks"]) == {
            "gateway_socket",
            "operator_env",
            "python_imports",
            "external_tools",
            "zeron_ipc_token",
            "web_skills",
        }
        assert report["checks"]["gateway_socket"]["ok"] is False
        assert report["checks"]["operator_env"]["ok"] is False
        assert report["checks"]["python_imports"]["ok"] is True
        assert report["checks"]["external_tools"]["ok"] is False
        assert report["checks"]["zeron_ipc_token"]["ok"] is False
        assert report["checks"]["web_skills"]["ok"] is False
        assert len(report["hints"]) >= 5
        assert "[hb doctor]" in captured.err

        # 2. Pass case: live socket, valid env file, stub executables, valid Zeron IPC token
        sock_path = tmp_path / "live.sock"
        stop = threading.Event()
        server = _serve_after(sock_path, delay=0.0, stop=stop)
        for _ in range(50):
            if sock_path.exists():
                break
            time.sleep(0.02)

        env_dir = tmp_path / ".config" / "hackbot"
        env_dir.mkdir(parents=True, exist_ok=True)
        (env_dir / "env").write_text(f"# ok\nHB_SOCKET={sock_path}\nZERON_IPC_PORT=27690\n", encoding="utf-8")

        token_file = tmp_path / "ipc-token"
        token_file.write_text("secret-ipc-token\n", encoding="utf-8")

        from hackbot.runtime.prompts import WEB_SKILLS

        skills_dir = tmp_path / ".factory" / "skills"
        for skill_name in sorted({s for skills in WEB_SKILLS.values() for s in skills}):
            sd = skills_dir / skill_name
            sd.mkdir(parents=True, exist_ok=True)
            (sd / "SKILL.md").write_text(f"---\nname: {skill_name}\ndescription: ok\n---\n", encoding="utf-8")

        stub = _make_stub_exe(tmp_path / "tool-stub")
        pass_cfg = HackbotConfig(
            gateway_socket_path=sock_path,
            data_dir=tmp_path / "data",
            var_dir=tmp_path / "var",
            work_dir=tmp_path / "work",
            ipc_token_path=token_file,
            bwrap_bin=stub,
            prlimit_bin=stub,
            agent_browser_bin=stub,
            subfinder_bin=stub,
            pd_httpx_bin=stub,
            katana_bin=stub,
            gau_bin=stub,
            interactsh_bin=stub,
            jsluice_bin=stub,
            wakaru_bin=stub,
            ast_grep_bin=stub,
            semgrep_bin=stub,
            slither_bin=stub,
        )
        set_config(pass_cfg)
        try:
            rc_ok = hb.main(["--socket", str(sock_path), "doctor"])
            cap_ok = capsys.readouterr()
            assert rc_ok == 0
            assert cap_ok.err == ""
            ok_report = json.loads(cap_ok.out)
            assert ok_report["ok"] is True
            assert ok_report["hints"] == []
            assert all(c["ok"] is True for c in ok_report["checks"].values())
        finally:
            stop.set()
            server.join(timeout=2)

        # 3. Sandboxed agents cannot see or run doctor
        with pytest.raises(SystemExit):
            hb.build_parser(sandboxed=True).parse_args(["doctor"])
        sandbox_cl = HbClient(socket_path=sock_path, cap_token="worker_tok", config=pass_cfg)
        with pytest.raises(HbError, match="host"):
            hb.dispatch(hb.build_parser(sandboxed=False).parse_args(["doctor"]), sandbox_cl, pass_cfg)
    finally:
        set_config(prev)

