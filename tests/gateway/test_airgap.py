"""`hb build` outside a sandbox must give agent 3's commands exactly the sandbox Daemon gives agent 2's."""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
from pathlib import Path

import pytest

from hackbot.gateway.airgap import bwrap_argv, find_token_file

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


def test_token_file_found_from_inside_the_work_folder(tmp_path: Path) -> None:
    role = tmp_path / "tgt_arc-checker"
    deep = role / "target" / "arc-node" / "crates"
    deep.mkdir(parents=True)
    assert find_token_file(deep) is None
    (role / ".hb-token").write_text("tok")
    assert find_token_file(deep) == role / ".hb-token"
