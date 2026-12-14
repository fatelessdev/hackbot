"""`hb build` outside a sandbox must give agent 3's commands exactly the sandbox Daemon gives agent 2's."""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
from pathlib import Path

import pytest

from hackbot.gateway.airgap import HB_SOCKET_PATH, NETWORK_RO_BINDS, bwrap_argv, find_token_file, sandbox_socket_path
from hackbot.gateway.proxy_bridge import BRIDGE_INLINE_SCRIPT

DAEMON_POLICY = Path(
    os.environ.get("HACKBOT_DAEMON_REPO", str(Path.home() / "Documents/Projects/daemon"))
) / "droid/src/sandbox/hackbotAirgapPolicy.ts"
BUN = os.environ.get("HACKBOT_BUN") or shutil.which("bun") or str(Path.home() / ".local/opt/bun-1.4.4/bun-linux-x64/bun")


def _random_case(rng: random.Random, root: Path) -> dict:
    def folder(*parts: str) -> str:
        return str(root.joinpath(*parts))

    pool = [folder("t"), folder("t", "arc-node"), folder("w"), folder("w", "target"), folder("s"), folder("w", "target", "x")]
    sb: dict = {}
    if rng.random() < 0.5:
        sb["allowNetwork"] = rng.random() < 0.7
    for key, value in (
        ("cacheDir", folder("cache", str(rng.randrange(3)))),
        ("toolsDir", "/opt/hb-tools"),
        ("hostsFile", folder("hosts")),
        ("cgroupSlice", "hackbot-builds.slice"),
        ("cargoTargetDir", folder("ctd", str(rng.randrange(3)))),
    ):
        if rng.random() < 0.5:
            sb[key] = value
    if rng.random() < 0.7:
        sb["readOnlyRoots"] = rng.sample(pool, rng.randrange(0, 3))
    if rng.random() < 0.7:
        sb["writableRoots"] = rng.sample(pool, rng.randrange(0, 3))
    case = {
        "cwd": rng.choice(pool),
        "command": rng.choice([["hb", "build", "--", "cargo", "test", "-p", "x"], ["sh", "-c", "a && b"]]),
        "capToken": rng.choice([None, "tok_" + str(rng.randrange(1000))]),
        "hbSandbox": sb if rng.random() < 0.9 else None,
    }
    if rng.random() < 0.4:
        case["session"] = {"id": "sess-" + str(rng.randrange(100)), "title": rng.choice([None, "Worker: Audit x"])}
    if rng.random() < 0.2:
        case["extraReadOnly"] = [folder("extra")]
    return case


@pytest.mark.skipif(not DAEMON_POLICY.is_file() or not Path(BUN).exists(), reason="needs Daemon's droid/ and bun")
def test_matches_daemon_bwrap_argv(tmp_path: Path) -> None:
    rng = random.Random(7)
    cases = [_random_case(rng, tmp_path) for _ in range(300)]
    script = tmp_path / "argv.ts"
    script.write_text(
        f"import {{ buildAirgapBwrapArgv }} from {json.dumps(str(DAEMON_POLICY))};\n"
        "const cases = JSON.parse(await Bun.stdin.text());\n"
        "console.log(JSON.stringify(cases.map((c: any) => buildAirgapBwrapArgv({...c, capToken: c.capToken ?? undefined,"
        " hbSandbox: c.hbSandbox ?? undefined}))));\n"
    )
    done = subprocess.run([BUN, str(script)], input=json.dumps(cases), capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    expected = json.loads(done.stdout)
    for case, want in zip(cases, expected, strict=True):
        session = case.get("session") or {}
        got = bwrap_argv(
            case["hbSandbox"],
            case["cwd"],
            case["command"],
            case["capToken"],
            session_id=session.get("id"),
            session_title=session.get("title"),
            extra_read_only=case.get("extraReadOnly", ()),
        )
        assert got == want, json.dumps(case)


def _pairs(argv: list[str], flag: str) -> list[tuple[str, str]]:
    return [(argv[i + 1], argv[i + 2]) for i, tok in enumerate(argv) if tok == flag and i + 2 < len(argv)]


def test_socket_path_defaults_to_shared_run_socket() -> None:
    assert sandbox_socket_path(None) == HB_SOCKET_PATH
    assert sandbox_socket_path({}) == HB_SOCKET_PATH
    argv = bwrap_argv(None, "/w", ["hb", "status"], "tok")
    assert ("--bind-try" in argv) and (HB_SOCKET_PATH, HB_SOCKET_PATH) in _pairs(argv, "--bind-try")
    assert ("HB_SOCKET", HB_SOCKET_PATH) in _pairs(argv, "--setenv")


def test_socket_path_override_isolates_the_variant_gateway() -> None:
    sock = "/tmp/hackbot-var-04-solo.sock"
    assert sandbox_socket_path({"socketPath": sock}) == sock
    argv = bwrap_argv({"socketPath": sock}, "/w", ["hb", "status"], "tok")
    # bound into the sandbox at the same path connect(2) uses, and exposed as HB_SOCKET
    assert (sock, sock) in _pairs(argv, "--bind-try")
    assert ("HB_SOCKET", sock) in _pairs(argv, "--setenv")
    # the shared production socket must not leak in when overridden
    assert (HB_SOCKET_PATH, HB_SOCKET_PATH) not in _pairs(argv, "--bind-try")
    assert ("HB_SOCKET", HB_SOCKET_PATH) not in _pairs(argv, "--setenv")


def test_token_file_found_from_inside_the_work_folder(tmp_path: Path) -> None:
    role = tmp_path / "tgt_arc-checker"
    deep = role / "target" / "arc-node" / "crates"
    deep.mkdir(parents=True)
    assert find_token_file(deep) is None
    (role / ".hb-token").write_text("tok")
    assert find_token_file(deep) == role / ".hb-token"


def test_proxy_socket_path_keeps_unshared_netns_and_launches_bridge(tmp_path: Path) -> None:
    psock = str(tmp_path / "proxy.sock")
    ca_file = str(tmp_path / "proxy-ca-bundle.pem")
    for allow_net in (False, True):
        argv = bwrap_argv(
            {
                "allowNetwork": allow_net,
                "proxySocketPath": psock,
                "proxyCaFile": ca_file,
                "proxyNoProxy": "",
                "readOnlyRoots": [str(tmp_path)],
                "writableRoots": [str(tmp_path / "notes")],
            },
            str(tmp_path / "notes"),
            ["curl", "-sS", "https://example.com/api/v1"],
            "tok_web",
        )
        assert "--unshare-all" in argv
        assert "--share-net" not in argv
        ro_binds = _pairs(argv, "--ro-bind-try")
        for net_file in NETWORK_RO_BINDS:
            assert (net_file, net_file) not in ro_binds
        assert (psock, psock) in _pairs(argv, "--ro-bind")
        assert (psock, psock) not in _pairs(argv, "--bind")
        assert (ca_file, ca_file) in ro_binds
        envs = dict(_pairs(argv, "--setenv"))
        assert envs["HB_PROXY_SOCKET"] == psock
        assert envs["SSL_CERT_FILE"] == ca_file
        assert envs["CURL_CA_BUNDLE"] == ca_file
        assert envs["REQUESTS_CA_BUNDLE"] == ca_file
        assert envs["NODE_EXTRA_CA_CERTS"] == ca_file
        assert envs["NO_PROXY"] == ""
        assert envs["AGENT_BROWSER_PROXY_BYPASS"] == "<-loopback>"
        sep = argv.index("--")
        wrapped = argv[sep + 1 :]
        assert wrapped[0].endswith("python3")
        assert wrapped[1:5] == ["-c", BRIDGE_INLINE_SCRIPT, psock, "--"]
        assert wrapped[5:] == ["curl", "-sS", "https://example.com/api/v1"]
        assert "HB_PROXY_AUTH" not in envs

    argv_auth = bwrap_argv(
        {
            "allowNetwork": False,
            "proxySocketPath": psock,
            "proxyUrl": "http://run_abc:tok_secret@127.0.0.1:18080",
            "proxyCaFile": ca_file,
        },
        str(tmp_path / "notes"),
        ["curl", "-sS", "https://example.com/api/v1"],
        "tok_secret",
    )
    assert dict(_pairs(argv_auth, "--setenv"))["HB_PROXY_AUTH"] == "run_abc:tok_secret"

