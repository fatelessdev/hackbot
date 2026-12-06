from __future__ import annotations

import asyncio
import json
import random
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from hackbot.surfaces.code.buildrunner import (
    BUILDS_SLICE,
    GIB,
    MIB,
    BuildAdmission,
    Grant,
    Profile,
    ProfileStore,
    ScopeStats,
    ScopeWatch,
    expected_peak,
    looks_split,
    normalize_command,
    peer_pid,
    scope_of,
    scope_oom_policy,
    set_scope_limits,
)

REPO = Path(__file__).resolve().parents[2]
MEM_AVAILABLE = 16 * GIB
RESERVE = 3 * GIB
BUDGET = MEM_AVAILABLE - RESERVE


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _stats(peak: int, oom_kills: int = 0) -> ScopeStats:
    return ScopeStats(
        peak_bytes=peak, swap_peak_bytes=0, current_bytes=None, oom_kills=oom_kills,
        max_events=0, memory_max=None, gone=False, sampled_at=0.0,
    )


def _admission(tmp_path: Path, clock: FakeClock, **kw) -> BuildAdmission:
    return BuildAdmission(
        ProfileStore(tmp_path / "build-profiles.json"),
        reserve_bytes=RESERVE,
        mem_available=lambda: MEM_AVAILABLE,
        clock=clock,
        recheck_s=0.001,
        **kw,
    )


async def _settle() -> None:
    for _ in range(10):
        await asyncio.sleep(0)


def test_admission_never_over_budget_and_unmeasured_runs_alone(tmp_path: Path) -> None:
    for seed in range(30):
        rng = random.Random(seed)
        clock = FakeClock()
        adm = _admission(tmp_path / str(seed), clock, backfill_window_s=50)
        keys = [f"k{i}" for i in range(8)]
        for key in keys[:6]:
            adm.profiles.put("t", key, Profile(peak_bytes=rng.choice([300 * MIB, 2 * GIB, 6 * GIB, 14 * GIB])))

        async def scenario() -> None:
            tasks: list[asyncio.Task[Grant]] = []
            unmeasured_ids: set[int] = set()

            def check() -> None:
                running = adm.running
                for g in running:
                    assert g.caps.memory_max == g.reserved_bytes <= BUDGET
                    if not g.measured:
                        unmeasured_ids.add(g.grant_id)
                        assert g.exclusive
                if len(running) > 1:
                    assert not any(g.exclusive for g in running)
                    assert all(g.measured for g in running)
                    assert sum(g.reserved_bytes for g in running) <= BUDGET
                    assert all(g.caps.swap_max == adm.swap_shared_bytes for g in running)

            for _ in range(120):
                if rng.random() < 0.55 or not adm.running:
                    key = rng.choice(keys)
                    tasks.append(asyncio.create_task(adm.acquire("t", key)))
                else:
                    g = rng.choice(adm.running)
                    peak = rng.randint(1, g.caps.memory_max)
                    adm.release(g, _stats(peak, oom_kills=int(rng.random() < 0.15)), exit_code=0)
                clock.now += rng.choice([0, 1, 20])
                await _settle()
                check()
            while not all(t.done() for t in tasks):
                for g in adm.running:
                    adm.release(g, _stats(g.caps.memory_max // 2), exit_code=0)
                await _settle()
                check()
            for g in adm.running:
                adm.release(g, _stats(GIB), exit_code=0)
            assert adm.waiting == 0 and not adm.running
            assert unmeasured_ids, "the scenario never ran an unmeasured command"

        asyncio.run(asyncio.wait_for(scenario(), timeout=30))


def test_fifo_with_bounded_backfill(tmp_path: Path) -> None:
    clock = FakeClock()
    lowered: list[Grant] = []

    async def on_caps_changed(g: Grant) -> None:
        lowered.append(g)

    adm = _admission(tmp_path, clock, backfill_window_s=300, on_caps_changed=on_caps_changed)
    adm.profiles.put("t", "mid", Profile(peak_bytes=4 * GIB))  # expects 5 GiB
    adm.profiles.put("t", "big", Profile(peak_bytes=8 * GIB))  # expects 10 GiB
    adm.profiles.put("t", "small", Profile(peak_bytes=1 * GIB))  # expects 1.25 GiB
    order: list[str] = []

    async def acq(name: str, key: str) -> Grant:
        g = await adm.acquire("t", key)
        order.append(name)
        return g

    async def scenario() -> None:
        mid = await acq("mid", "mid")
        assert mid.caps.swap_max == adm.swap_alone_bytes
        big = asyncio.create_task(acq("big", "big"))
        await _settle()
        assert not big.done()
        small1 = await asyncio.wait_for(acq("small1", "small"), 1)  # backfills inside the window
        assert lowered == [mid] and mid.caps.swap_max == adm.swap_shared_bytes
        clock.now += 301
        small2 = asyncio.create_task(acq("small2", "small"))
        await _settle()
        assert not small2.done(), "past the window nothing may pass the oldest waiter"
        adm.release(small1, _stats(GIB), exit_code=0)
        await _settle()
        assert not small2.done() and not big.done()
        adm.release(mid, _stats(4 * GIB), exit_code=0)
        await asyncio.wait_for(asyncio.gather(big, small2), 1)
        assert order == ["mid", "small1", "big", "small2"]

    asyncio.run(scenario())


def test_release_after_oom_raises_profile_and_retry_runs_alone(tmp_path: Path) -> None:
    clock = FakeClock()
    adm = _admission(tmp_path, clock)
    adm.profiles.put("t", "other", Profile(peak_bytes=GIB))
    key = normalize_command("cargo test -p arc-signer exploit_foo", "/w", cwd="/w/arc-node")

    async def scenario() -> None:
        first = await adm.acquire("t", key)
        assert first.exclusive and not first.measured
        assert first.caps.memory_max == BUDGET and first.caps.swap_max == adm.swap_alone_bytes
        other = asyncio.create_task(adm.acquire("t", "other"))
        await _settle()
        assert not other.done(), "nothing runs beside a never-measured command"
        adm.release(first, _stats(2 * GIB), exit_code=0)
        other_grant = await asyncio.wait_for(other, 1)

        second = await asyncio.wait_for(adm.acquire("t", key), 1)  # measured now: runs beside "other"
        assert not second.exclusive and second.caps.memory_max == expected_peak(Profile(peak_bytes=2 * GIB))
        assert second.caps.swap_max == adm.swap_shared_bytes
        res = adm.release(second, _stats(second.caps.memory_max, oom_kills=1), exit_code=137)
        assert res.oom_killed and res.retry_alone and res.profile_peak_bytes >= second.caps.memory_max

        reloaded = ProfileStore(tmp_path / "build-profiles.json").get("t", key)
        assert reloaded is not None and reloaded.needs_alone and reloaded.oom_kills == 1

        retry = asyncio.create_task(adm.acquire("t", key))
        await _settle()
        assert not retry.done(), "the retry after an OOM kill waits to run alone"
        adm.release(other_grant, _stats(GIB), exit_code=0)
        retry_grant = await asyncio.wait_for(retry, 1)
        assert retry_grant.exclusive and retry_grant.caps.memory_max == BUDGET

        # The client vanished without build_release; the cached peak sat at the cap.
        res = adm.release(retry_grant, _stats(int(BUDGET * 0.97)), exit_code=None)
        assert res.killed and res.oom_killed and res.retry_alone

    asyncio.run(scenario())


def test_normalize_command_shares_profiles_across_test_names_and_roles() -> None:
    w1, w2 = "/home/u/hackbot/work/t1-prover/target", "/home/u/hackbot/work/t1-checker/target"
    same = [
        (("cargo test -p arc-signer exploit_foo", w1, w1 + "/arc-node"),
         ("cargo test -p arc-signer exploit_bar", w2, w2 + "/arc-node")),
        (("cargo test -p a exploit_foo -- --nocapture --skip slow", w1, w1),
         ("/usr/bin/cargo test -p a exploit_bar -- --nocapture", w1, w1)),
        ((f"cargo test --manifest-path {w1}/x/Cargo.toml it_a", w1, w1),
         (f"cargo test --manifest-path {w2}/x/Cargo.toml it_b", w2, w2)),
        (("go test ./pkg/... -run TestA -count=1", w1, w1), ("go test ./pkg/... -run=TestB -count=1", w1, w1)),
        (("forge test --mt test_a -vvv", w1, w1), ("forge test --match-test=test_b -vvv", w1, w1)),
        (("python -m pytest tests/test_x.py::test_a -k a", w1, w1), ("python -m pytest tests/test_x.py::test_b", w1, w1)),
    ]
    for (a, wa, ca), (b, wb, cb) in same:
        assert normalize_command(a, wa, cwd=ca) == normalize_command(b, wb, cwd=cb), (a, b)
    different = [
        ("cargo test -p arc-signer x", "cargo test -p arc-node x"),
        ("cargo test -p a", "cargo test -p a --features fuzz"),
        ("cargo test -p a", "cargo test -p a --release"),
        ("cargo test -p a", "cargo build -p a"),
    ]
    for a, b in different:
        assert normalize_command(a, w1, cwd=w1) != normalize_command(b, w1, cwd=w1), (a, b)
    assert normalize_command("cargo test", w1, cwd=w1 + "/a") != normalize_command("cargo test", w1, cwd=w1 + "/b")


def test_looks_split_flags_what_ran_outside() -> None:
    assert looks_split([], parent_script="cd a && hb build -- cargo test -p x 2>&1") is None
    assert looks_split([], parent_script="hb build -- sh -c 'cargo build && cargo test'") is None
    for script in ("cd a && hb build -- cargo build && cargo test", "hb build -- cargo test; echo x",
                   "/opt/hb-tools/bin/hb build -- cargo test | tail"):
        assert looks_split([], parent_script=script), script
    assert looks_split(["make", "&&", "make", "test"], parent_script="")
    assert looks_split(["sh", "-c", "make && make test"], parent_script="") is None


def _user_systemd_ok() -> bool:
    if not (shutil.which("systemd-run") and shutil.which("bwrap") and Path("/usr/bin/python3").exists()):
        return False
    try:
        return subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


GUEST = r"""
import json, os, socket, sys
from hackbot.surfaces.code.buildrunner import run_guest_command
s = socket.socket(socket.AF_UNIX)
s.connect("/hb.sock")
s.sendall(json.dumps({"pid": os.getpid()}).encode() + b"\n")
s.makefile("rb").readline()
r = run_guest_command(
    [sys.executable, "-c", "print(open('/proc/self/oom_score_adj').read().strip(), flush=True); b = b'\x01' * (200 << 20)"],
    "/", 4096, stream=False)
s.sendall(json.dumps(r._asdict()).encode() + b"\n")
"""


@pytest.mark.skipif(not _user_systemd_ok(), reason="needs systemd --user, systemd-run and bwrap")
@pytest.mark.parametrize("oom_policy", ["continue", "stop"])
def test_real_scope_found_through_bwrap_capped_and_oom_seen(tmp_path: Path, oom_policy: str) -> None:
    sock_dir = Path(tempfile.mkdtemp(prefix="hb-br-", dir="/tmp"))
    sock_path = sock_dir / "hb.sock"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(sock_path))
    srv.listen(1)
    srv.settimeout(20)
    argv = [
        "systemd-run", "--user", "--scope", "--collect", "--quiet", f"--slice={BUILDS_SLICE}",
        f"--property=OOMPolicy={oom_policy}", "--",
        "bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(REPO), str(REPO), "--bind", str(sock_path), "/hb.sock",
        "--setenv", "PYTHONPATH", str(REPO / "src"), "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        "--", "/usr/bin/python3", "-c", GUEST,
    ]
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        conn, _ = srv.accept()
        conn.settimeout(30)
        reader = conn.makefile("rb")
        sandbox_pid = json.loads(reader.readline())["pid"]
        pid = peer_pid(conn)
        nspid = [line for line in Path(f"/proc/{pid}/status").read_text().splitlines() if line.startswith("NSpid:")][0]
        assert pid != sandbox_pid and nspid.split()[1:] == [str(pid), str(sandbox_pid)]

        scope = scope_of(pid)
        assert scope is not None and scope.parent.name == BUILDS_SLICE and scope.name.endswith(".scope")
        assert scope_oom_policy(scope) == oom_policy
        watch = ScopeWatch.open(scope).start()
        assert set_scope_limits(scope, 64 * MIB, 0) == "systemctl"
        assert (scope / "memory.max").read_text().strip() == str(64 * MIB)
        assert (scope / "memory.swap.max").read_text().strip() == "0"

        adm = BuildAdmission(ProfileStore(tmp_path / "profiles.json"), reserve_bytes=0, mem_available=lambda: 8 * GIB)
        grant = asyncio.run(adm.acquire("t", "alloc"))
        conn.sendall(b"go\n")
        line = reader.readline()
        proc.wait(timeout=30)
        for _ in range(100):  # systemd removes the emptied scope asynchronously
            if not scope.exists():
                break
            time.sleep(0.05)
        stats = watch.close()  # the scope is gone by now: this is the cached sample

        assert stats.gone and stats.oom_kills >= 1, stats
        assert stats.peak_bytes is not None and stats.peak_bytes >= 48 * MIB, stats
        if oom_policy == "continue":
            result = json.loads(line)
            assert result["exit_code"] == 137 and result["stdout"].strip() == "500", result
            res = adm.release(grant, stats, exit_code=result["exit_code"])
        else:
            # systemd stops the whole scope, hb build included, soon after the kill; whether
            # hb build reported first is a race, and the cached sample must tell either way.
            res = adm.release(grant, stats, exit_code=None)
        assert res.oom_killed and res.retry_alone
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        srv.close()
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_scopewatch_preserves_oom_on_partial_enodev_and_parent_propagation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When OOMPolicy=stop unlinks a scope right as oom_kill increments, ScopeWatch must:
    (a) read memory.events first and never discard it if a sibling fd returns ENODEV, and
    (b) fall back to parent slice memory.events oom_kill delta when the leaf hit its cap and disappeared."""
    import errno
    import os

    # Regular tmpfs files aren't kernfs virtual files; stub os.write on peak reset so it raises EINVAL like older kernels
    real_write = os.write
    monkeypatch.setattr(
        "hackbot.surfaces.code.buildrunner.os.write",
        lambda fd, data: (_ for _ in ()).throw(OSError(errno.EINVAL, "not kernfs")) if data == b"reset\n" else real_write(fd, data),
    )

    parent = tmp_path / "hackbot-builds.slice"
    scope = parent / "run-test.scope"
    scope.mkdir(parents=True)
    (parent / "memory.events").write_text("low 0\nhigh 0\nmax 0\noom 0\noom_kill 2\n")
    (scope / "memory.peak").write_text(f"{16 * MIB}\n")
    (scope / "memory.swap.peak").write_text("0\n")
    (scope / "memory.current").write_text(f"{16 * MIB}\n")
    (scope / "memory.events").write_text("low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n")
    (scope / "memory.max").write_text(f"{64 * MIB}\n")

    # Case A: memory.events reads oom_kill=1, then memory.max raises ENODEV mid-sample
    watch_a = ScopeWatch.open(scope)
    try:
        (scope / "memory.peak").write_text(f"{64 * MIB}\n")
        (scope / "memory.events").write_text("low 0\nhigh 0\nmax 1\noom 1\noom_kill 1\n")
        orig_read_a = watch_a._read

        def _partial_enodev(name: str) -> str | None:
            if name == "memory.max":
                raise OSError(errno.ENODEV, "No such device")
            return orig_read_a(name)

        watch_a._read = _partial_enodev  # type: ignore[method-assign]
        stats_a = watch_a.sample()
        assert stats_a.gone is True and stats_a.oom_kills == 1 and stats_a.peak_bytes == 64 * MIB, stats_a
    finally:
        watch_a.close()

    # Case B: leaf hits max=1, then systemd rmdirs scope before leaf oom_kill=1 is read,
    # while Linux cgroup v2 synchronously propagated oom_kill +1 to parent slice.
    (scope / "memory.events").write_text("low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n")
    watch_b = ScopeWatch.open(scope)
    try:
        (scope / "memory.peak").write_text(f"{63 * MIB}\n")
        (scope / "memory.events").write_text("low 0\nhigh 0\nmax 1\noom 0\noom_kill 0\n")
        pre = watch_b.sample()
        assert pre.max_events == 1 and pre.oom_kills == 0

        (parent / "memory.events").write_text("low 0\nhigh 0\nmax 1\noom 1\noom_kill 3\n")

        def _all_enodev(name: str) -> str | None:
            raise OSError(errno.ENODEV, "No such device")

        watch_b._read = _all_enodev  # type: ignore[method-assign]
        stats_b = watch_b.sample()
        assert stats_b.gone is True and stats_b.max_events == 1 and stats_b.oom_kills >= 1, stats_b
    finally:
        watch_b.close()

    # Case C (negative control): scope exits cleanly (never hit cap) while a sibling OOM bumps parent oom_kill -> must NOT false-positive!
    (scope / "memory.peak").write_text(f"{8 * MIB}\n")
    (scope / "memory.events").write_text("low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n")
    watch_c = ScopeWatch.open(scope)
    try:
        (parent / "memory.events").write_text("low 0\nhigh 0\nmax 2\noom 2\noom_kill 4\n")

        def _clean_enodev(name: str) -> str | None:
            raise OSError(errno.ENODEV, "No such device")

        watch_c._read = _clean_enodev  # type: ignore[method-assign]
        stats_c = watch_c.sample()
        assert stats_c.gone is True and stats_c.oom_kills == 0, f"False-positive parent OOM on clean scope: {stats_c}"
    finally:
        watch_c.close()
