"""Memory-aware build runner for ``hb build`` (spec §3.7, architecture §6.4).

Every ``Execute`` of agents 2, 3 and 4 runs in its own transient systemd user
scope under ``hackbot-builds.slice`` (Daemon wraps bubblewrap in
``systemd-run --user --scope --collect --quiet --slice=hackbot-builds.slice``).
The gateway admits each ``hb build`` command against available memory, caps
the caller's scope, and records the command's peak per (target, command).

Host side (gateway): ``peer_pid``, ``scope_of``, ``ScopeWatch``,
``set_scope_limits``/``set_scope_limits_async``, ``ProfileStore``,
``BuildAdmission``, ``normalize_command``, ``slice_safety_net``.

Guest side (``hb build`` inside the sandbox): ``run_guest_command``,
``looks_split``. The guest side runs inside bubblewrap with only the standard
library, so this module imports nothing from the rest of Hackbot.
"""

from __future__ import annotations

import asyncio
import errno
import json
import math
import os
import re
import select
import shlex
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Awaitable, Callable, NamedTuple, Sequence

KIB = 1 << 10
MIB = 1 << 20
GIB = 1 << 30

BUILDS_SLICE = "hackbot-builds.slice"
CGROUP_ROOT = Path("/sys/fs/cgroup")
PROC_ROOT = Path("/proc")

DEFAULT_RESERVE_BYTES = 3 * GIB
GATEWAY_ENV = frozenset({"HB_CAP_TOKEN", "HB_SOCKET", "HB_SESSION_ID", "HB_SESSION_TITLE"})
DEFAULT_SWAP_SHARED_BYTES = 1 * GIB
DEFAULT_SWAP_ALONE_BYTES = 4 * GIB
DEFAULT_ACQUIRE_TIMEOUT_S = 1800.0
DEFAULT_BACKFILL_WINDOW_S = 300.0
DEFAULT_RECHECK_S = 5.0
PEAK_HEADROOM = 1.25
# A tiny measured command (``ls``, ``go vet`` on one file) must not get a cap so tight that ordinary
# variance kills it.
MIN_EXPECTED_BYTES = 256 * MIB
# Below this much budget even a lone build waits: the machine is short of memory for reasons that
# are not builds, and a cap this small would only kill the build.
MIN_ALONE_BYTES = 512 * MIB
# A run that disappeared without build_release and with its peak this close to its cap is treated
# as killed by its cap even when memory.events was never read with oom_kill set.
NEAR_CAP_FRACTION = 0.95
# Lower measurements pull the profile down by at most this fraction per run, so one small
# incremental build after a clean build does not undo the clean build's peak.
PROFILE_DECAY = 0.10
OOM_SCORE_ADJ_CHILD = 500
GUEST_KILL_GRACE_S = 5.0


# ---------------------------------------------------------------------------
# Host side: finding and capping the caller's scope
# ---------------------------------------------------------------------------


def peer_pid(sock: socket.socket) -> int:
    """Host PID of the process on the other end of an AF_UNIX socket (SO_PEERCRED).

    The kernel translates the PID into the reader's PID namespace, so a client inside
    ``bwrap --unshare-all`` (its own PID namespace) is reported with its host PID.
    """
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, _uid, _gid = struct.unpack("3i", raw)
    if pid <= 0:
        raise OSError(errno.ESRCH, "socket peer has no PID in this namespace")
    return pid


def scope_of(
    pid: int,
    *,
    slice_name: str = BUILDS_SLICE,
    cgroup_root: Path = CGROUP_ROOT,
    proc_root: Path = PROC_ROOT,
) -> Path | None:
    """The cgroup directory of ``pid``'s scope, or None when it is not a scope directly under ``slice_name``.

    Only a ``*.scope`` whose parent is the builds slice qualifies, so a caller outside it
    (the scout, a host process) can never make the gateway cap some other unit.
    """
    try:
        text = (proc_root / str(pid) / "cgroup").read_text()
    except OSError:
        return None
    rel = None
    for line in text.splitlines():
        if line.startswith("0::"):
            rel = line[3:].strip()
            break
    if not rel or not rel.startswith("/"):
        return None
    parts = [p for p in rel.split("/") if p]
    if len(parts) < 2 or not parts[-1].endswith(".scope") or parts[-2] != slice_name:
        return None
    if any(p in (".", "..") for p in parts):
        return None
    path = cgroup_root.joinpath(*parts)
    return path if path.is_dir() else None


def scope_unit(scope: Path) -> str:
    return scope.name


def _limits_argv(scope: Path, memory_max: int, swap_max: int) -> list[str]:
    return [
        "systemctl",
        "--user",
        "set-property",
        "--runtime",
        scope_unit(scope),
        f"MemoryMax={int(memory_max)}",
        f"MemorySwapMax={int(swap_max)}",
    ]


def _write_limits_cgroupfs(scope: Path, memory_max: int, swap_max: int) -> None:
    (scope / "memory.max").write_text(f"{int(memory_max)}\n")
    (scope / "memory.swap.max").write_text(f"{int(swap_max)}\n")


def set_scope_limits(scope: Path, memory_max: int, swap_max: int) -> str:
    """Cap a scope's RAM and swap. Returns the method that worked: "systemctl" or "cgroupfs".

    ``systemctl --user set-property --runtime`` is preferred: systemd re-applies a unit's
    cgroup attributes whenever it re-realizes the unit (any later set-property, a
    daemon-reload), and that resets a direct ``memory.max`` write back to ``max``.
    The direct write is used only when the user manager can't be reached.
    """
    try:
        res = subprocess.run(_limits_argv(scope, memory_max, swap_max), capture_output=True, timeout=10)
        if res.returncode == 0:
            return "systemctl"
    except (OSError, subprocess.TimeoutExpired):
        pass
    _write_limits_cgroupfs(scope, memory_max, swap_max)
    return "cgroupfs"


async def set_scope_limits_async(scope: Path, memory_max: int, swap_max: int) -> str:
    """Asyncio form of ``set_scope_limits`` for the gateway's event loop."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *_limits_argv(scope, memory_max, swap_max),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        proc = None
    if proc is not None:
        try:
            if await asyncio.wait_for(proc.wait(), timeout=10) == 0:
                return "systemctl"
        except TimeoutError:
            proc.kill()
            await proc.wait()
    _write_limits_cgroupfs(scope, memory_max, swap_max)
    return "cgroupfs"


def scope_oom_policy(scope: Path) -> str | None:
    """The scope's systemd ``OOMPolicy`` ("stop", "continue", "kill"), or None when unknown.

    With "stop" (systemd's default) systemd stops the whole scope as soon as the kernel
    kills one process in it, so ``hb build`` dies with the compiler and can't call
    ``build_release``; only the ``ScopeWatch`` cache then records the kill.
    """
    try:
        res = subprocess.run(
            ["systemctl", "--user", "show", "-p", "OOMPolicy", "--value", scope_unit(scope)],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    value = res.stdout.strip()
    return value or None


@dataclass(frozen=True)
class ScopeStats:
    peak_bytes: int | None
    swap_peak_bytes: int | None
    current_bytes: int | None
    oom_kills: int
    max_events: int
    memory_max: int | None
    gone: bool
    sampled_at: float


def _parse_flat_keyed(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        try:
            out[key] = int(value)
        except ValueError:
            continue
    return out


def _parse_limit(text: str) -> int | None:
    text = text.strip()
    if not text or text == "max":
        return None
    return int(text)


class ScopeWatch:
    """Reads one scope's ``memory.peak``, ``memory.swap.peak``, ``memory.current`` and ``memory.events``.

    The files are opened once; on kernels >= 6.12 writing to an open ``memory.peak`` fd resets
    the peak as seen through that fd, so the peak covers only the command since ``open``.
    A background thread waits on ``memory.events`` (POLLPRI fires on each change) and samples
    on every change and at least once a second, so the last sample survives the scope: reads on
    a removed cgroup fail with ENODEV, and with OOMPolicy=stop systemd removes the scope within
    milliseconds of an OOM kill.
    """

    _FILES = ("memory.events", "memory.peak", "memory.swap.peak", "memory.current", "memory.max")

    def __init__(self, scope: Path) -> None:
        self.scope = scope
        self._fds: dict[str, int] = {}
        self._parent_events_fd = -1
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._wake_r, self._wake_w = -1, -1
        self._closed = False
        self.peak_is_local = False
        self._baseline_oom = 0
        self._baseline_max = 0
        self._baseline_parent_oom = 0
        self._last: ScopeStats | None = None

    @classmethod
    def open(cls, scope: Path) -> "ScopeWatch":
        watch = cls(scope)
        try:
            for name in cls._FILES:
                flags = os.O_RDWR if name.endswith(".peak") else os.O_RDONLY
                try:
                    watch._fds[name] = os.open(scope / name, flags | os.O_CLOEXEC)
                except OSError as exc:
                    if exc.errno == errno.ENOENT and name == "memory.swap.peak":
                        continue
                    raise
            # Open parent slice memory.events so if OOMPolicy=stop rmdirs this scope before our
            # Python thread acquires the GIL to read leaf memory.events, we can confirm a cap-hitting
            # OOM kill via cgroup v2's synchronous hierarchical oom_kill propagation.
            parent_events_path = scope.parent / "memory.events"
            try:
                watch._parent_events_fd = os.open(parent_events_path, os.O_RDONLY | os.O_CLOEXEC)
                p_events = _parse_flat_keyed(os.pread(watch._parent_events_fd, 4096, 0).decode())
                watch._baseline_parent_oom = p_events.get("oom_kill", 0)
            except OSError:
                watch._parent_events_fd = -1
            local = True
            for name in ("memory.peak", "memory.swap.peak"):
                fd = watch._fds.get(name)
                if fd is None:
                    continue
                try:
                    os.write(fd, b"reset\n")
                except OSError:
                    local = False
            watch.peak_is_local = local
            events = _parse_flat_keyed(os.pread(watch._fds["memory.events"], 4096, 0).decode())
            watch._baseline_oom = events.get("oom_kill", 0)
            watch._baseline_max = events.get("max", 0)
        except BaseException:
            watch._close_fds()
            raise
        watch.sample()
        return watch

    def _read(self, name: str) -> str | None:
        fd = self._fds.get(name)
        if fd is None:
            return None
        return os.pread(fd, 4096, 0).decode()

    def _read_parent_oom_delta(self) -> int:
        if self._parent_events_fd < 0:
            return 0
        try:
            p_events = _parse_flat_keyed(os.pread(self._parent_events_fd, 4096, 0).decode())
            return max(0, p_events.get("oom_kill", 0) - self._baseline_parent_oom)
        except OSError:
            return 0

    def sample(self) -> ScopeStats:
        """Read the scope now; read `memory.events` first and never discard partial reads on ENODEV."""
        with self._lock:
            if self._closed or (self._last is not None and self._last.gone):
                assert self._last is not None
                return self._last
            last = self._last
            saw_gone = False
            raw: dict[str, str | None] = {}
            for name in self._FILES:
                try:
                    raw[name] = self._read(name)
                except OSError:
                    saw_gone = True

            events = _parse_flat_keyed(raw["memory.events"] or "") if raw.get("memory.events") is not None else None
            oom_kills = last.oom_kills if last else 0
            max_events = last.max_events if last else 0
            if events is not None:
                oom_kills = max(oom_kills, max(0, events.get("oom_kill", 0) - self._baseline_oom))
                max_events = max(max_events, max(0, events.get("max", 0) - self._baseline_max))

            peak_bytes = last.peak_bytes if last else None
            if raw.get("memory.peak") is not None:
                val = int(raw["memory.peak"])  # type: ignore[arg-type]
                peak_bytes = val if peak_bytes is None else max(peak_bytes, val)

            swap_peak_bytes = last.swap_peak_bytes if last else None
            if raw.get("memory.swap.peak") is not None:
                val = int(raw["memory.swap.peak"])  # type: ignore[arg-type]
                swap_peak_bytes = val if swap_peak_bytes is None else max(swap_peak_bytes, val)

            memory_max = last.memory_max if last else None
            if raw.get("memory.max") is not None:
                memory_max = _parse_limit(raw["memory.max"])  # type: ignore[arg-type]

            if saw_gone:
                # If this scope hit its cap (`max_events > 0` or peak >= 95% of cap) and disappeared before
                # leaf `memory.events` could be read with `oom_kill`, check the parent slice's hierarchical counter.
                hit_cap = max_events > 0 or (
                    peak_bytes is not None and memory_max is not None and peak_bytes >= NEAR_CAP_FRACTION * memory_max
                )
                if oom_kills == 0 and hit_cap:
                    oom_kills = max(oom_kills, self._read_parent_oom_delta())
                current_bytes = None
            else:
                current_bytes = int(raw["memory.current"]) if raw.get("memory.current") is not None else None

            self._last = ScopeStats(
                peak_bytes=peak_bytes,
                swap_peak_bytes=swap_peak_bytes,
                current_bytes=current_bytes,
                oom_kills=oom_kills,
                max_events=max_events,
                memory_max=memory_max,
                gone=saw_gone,
                sampled_at=time.time() if not saw_gone else (last.sampled_at if last else time.time()),
            )
            return self._last

    @property
    def last(self) -> ScopeStats | None:
        return self._last

    def current_bytes(self) -> int:
        last = self._last
        if last is None or last.gone:
            return 0
        return last.current_bytes or 0

    def start(self) -> "ScopeWatch":
        if self._thread is not None:
            return self
        self._wake_r, self._wake_w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        self._thread = threading.Thread(target=self._run, name=f"scopewatch-{self.scope.name}", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        poller = select.poll()
        poller.register(self._fds["memory.events"], select.POLLPRI | select.POLLERR)
        poller.register(self._wake_r, select.POLLIN)
        while True:
            ready = poller.poll(1000)
            if any(fd == self._wake_r for fd, _ in ready):
                return
            if self.sample().gone:
                return

    def close(self) -> ScopeStats:
        """Final sample, stop the thread, close the files. Safe to call more than once."""
        stats = self.sample()
        if self._thread is not None:
            try:
                os.write(self._wake_w, b"x")
            except OSError:
                pass
            self._thread.join(timeout=5)
            self._thread = None
        with self._lock:
            self._closed = True
            self._close_fds()
        return stats

    def _close_fds(self) -> None:
        for fd in list(self._fds.values()) + [self._parent_events_fd, self._wake_r, self._wake_w]:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self._fds.clear()
        self._parent_events_fd = -1
        self._wake_r = self._wake_w = -1


# ---------------------------------------------------------------------------
# Host side: memory figures and the slice safety net
# ---------------------------------------------------------------------------


def read_meminfo(path: Path = PROC_ROOT / "meminfo") -> dict[str, int]:
    """``/proc/meminfo`` in bytes."""
    out: dict[str, int] = {}
    for line in path.read_text().splitlines():
        key, _, rest = line.partition(":")
        fields = rest.split()
        if not fields:
            continue
        try:
            value = int(fields[0])
        except ValueError:
            continue
        out[key] = value * KIB if len(fields) > 1 and fields[1] == "kB" else value
    return out


def mem_available_bytes() -> int:
    return read_meminfo()["MemAvailable"]


@dataclass(frozen=True)
class SliceSafetyNet:
    slice_name: str
    memory_max_bytes: int
    systemctl_argv: list[str]
    unit_line: str


def slice_safety_net(
    *,
    total_bytes: int | None = None,
    reserve_bytes: int = DEFAULT_RESERVE_BYTES,
    slice_name: str = BUILDS_SLICE,
) -> SliceSafetyNet:
    """``MemoryMax`` for the builds slice: total RAM minus the reserve. Computes only; changes nothing."""
    total = total_bytes if total_bytes is not None else read_meminfo()["MemTotal"]
    value = max(MIN_ALONE_BYTES, total - reserve_bytes)
    return SliceSafetyNet(
        slice_name=slice_name,
        memory_max_bytes=value,
        systemctl_argv=["systemctl", "--user", "set-property", slice_name, f"MemoryMax={value}"],
        unit_line=f"MemoryMax={value}",
    )


# ---------------------------------------------------------------------------
# Host side: command normalization
# ---------------------------------------------------------------------------

_CARGO_VALUE_OPTS = frozenset(
    {
        "-p", "--package", "-F", "--features", "--target", "--test", "--bin", "--example", "--bench",
        "-j", "--jobs", "--profile", "--manifest-path", "--target-dir", "--exclude", "--color",
        "--message-format", "-Z", "--config", "-C",
    }
)
_LIBTEST_VALUE_OPTS = frozenset({"--skip", "--test-threads", "--format", "--color", "-Z", "--report-time"})
_GO_FILTER_OPTS = frozenset({"-run", "-skip", "-test.run", "-test.skip"})
_GO_VALUE_OPTS = frozenset(
    {"-bench", "-benchtime", "-count", "-cpu", "-parallel", "-timeout", "-tags", "-coverprofile",
     "-cpuprofile", "-memprofile", "-o", "-p", "-ldflags", "-gcflags", "-exec", "-covermode", "-coverpkg"}
)
_FORGE_FILTER_OPTS = frozenset(
    {"--match-test", "--mt", "--match-contract", "--mc", "--match-path", "--mp",
     "--no-match-test", "--nmt", "--no-match-contract", "--nmc", "--no-match-path", "--nmp"}
)
_PYTEST_FILTER_OPTS = frozenset({"-k", "-m"})


def _norm_path(token: str, work: str | None) -> str:
    if not token.startswith("/"):
        return token
    p = os.path.normpath(token)
    if work and (p == work or p.startswith(work + "/")):
        rel = os.path.relpath(p, work)
        return "." if rel == "." else "./" + rel
    return "<path>"


def _norm_token(token: str, work: str | None) -> str:
    if token.startswith("/"):
        return _norm_path(token, work)
    if token.startswith("-") and "=" in token:
        flag, _, value = token.partition("=")
        return f"{flag}={_norm_path(value, work)}"
    return token


def _split_eq(token: str) -> tuple[str, str | None]:
    if token.startswith("-") and "=" in token:
        flag, _, value = token.partition("=")
        return flag, value
    return token, None


def _norm_cargo(args: list[str]) -> list[str]:
    out: list[str] = []
    i = 0
    sub: list[str] = []
    # Toolchain and global options before the subcommand are kept as they are.
    while i < len(args):
        tok = args[i]
        if tok.startswith("+") or tok.startswith("-"):
            out.append(tok)
            if _split_eq(tok)[1] is None and tok in _CARGO_VALUE_OPTS and i + 1 < len(args):
                out.append(args[i + 1])
                i += 1
            i += 1
            continue
        break
    if i < len(args):
        sub.append(args[i])
        out.append(args[i])
        i += 1
        if sub[0] == "nextest" and i < len(args) and not args[i].startswith("-"):
            sub.append(args[i])
            out.append(args[i])
            i += 1
    filtering = sub[:1] in (["test"], ["bench"], ["t"]) or sub == ["nextest", "run"]
    if not filtering:
        return out + args[i:]
    while i < len(args):
        tok = args[i]
        if tok == "--":
            out.append(tok)
            i += 1
            while i < len(args):
                t = args[i]
                flag, val = _split_eq(t)
                if flag == "--skip":
                    i += 1 if val is not None else 2
                    continue
                if t.startswith("-"):
                    out.append(t)
                    if val is None and t in _LIBTEST_VALUE_OPTS and i + 1 < len(args):
                        out.append(args[i + 1])
                        i += 1
                i += 1
            break
        if tok.startswith("-"):
            out.append(tok)
            if _split_eq(tok)[1] is None and tok in _CARGO_VALUE_OPTS and i + 1 < len(args):
                out.append(args[i + 1])
                i += 1
        i += 1
    return out


def _norm_go(args: list[str]) -> list[str]:
    if not args or args[0] != "test":
        return args
    out = [args[0]]
    i = 1
    while i < len(args):
        tok = args[i]
        if tok in ("-args", "--args"):
            break
        flag, val = _split_eq(tok)
        if flag in _GO_FILTER_OPTS:
            i += 1 if val is not None else 2
            continue
        out.append(tok)
        if val is None and tok in _GO_VALUE_OPTS and i + 1 < len(args):
            out.append(args[i + 1])
            i += 1
        i += 1
    return out


def _norm_forge(args: list[str]) -> list[str]:
    if not args or args[0] != "test":
        return args
    out = [args[0]]
    i = 1
    while i < len(args):
        flag, val = _split_eq(args[i])
        if flag in _FORGE_FILTER_OPTS:
            i += 1 if val is not None else 2
            continue
        out.append(args[i])
        i += 1
    return out


def _norm_pytest(args: list[str]) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        flag, val = _split_eq(tok)
        if flag in _PYTEST_FILTER_OPTS:
            i += 1 if val is not None else 2
            continue
        if len(tok) > 2 and tok[:2] in ("-k", "-m") and not tok.startswith("--"):
            i += 1
            continue
        if not tok.startswith("-") and "::" in tok:
            tok = tok.split("::", 1)[0]
        out.append(tok)
        i += 1
    return out


def normalize_command(
    cmd: Sequence[str] | str,
    work_folder: str | os.PathLike[str] | None,
    *,
    cwd: str | os.PathLike[str] | None = None,
) -> str:
    """The profile key of a build command: "<cwd relative to the work folder>: <command>".

    Rules, in order:
    - A string is split with ``shlex``. The program is reduced to its base name
      (``/usr/bin/cargo`` == ``cargo``).
    - Absolute paths (bare, or as ``--flag=/path``) inside the work folder become
      ``./relative``; any other absolute path becomes ``<path>``. Relative paths stay.
    - ``cargo test|bench|t`` and ``cargo nextest run``: positional arguments (test-name
      filters) are dropped; options and their values stay (``-p``, ``--features``, ``--test``,
      ``--release``, ...). After ``--`` (libtest arguments) only options stay; ``--skip NAME``
      goes. Other cargo subcommands keep all arguments.
    - ``go test``: ``-run``/``-skip`` and their values go, and everything after ``-args``.
      Packages (``./...``) and other flags stay.
    - ``forge test``: the ``--match-*``/``--no-match-*`` filters (and short forms) go.
    - ``pytest`` / ``python -m pytest``: ``-k``/``-m`` expressions go; ``file::test`` node ids
      keep only the file.
    - The working folder relative to the work folder is part of the key, since
      ``cargo test`` in two crates of one workspace builds different things; a cwd outside
      the work folder is ``<path>``.
    """
    argv = shlex.split(cmd) if isinstance(cmd, str) else [str(a) for a in cmd]
    work = os.path.normpath(os.fspath(work_folder)) if work_folder else None
    if not argv:
        return f"{_cwd_key(cwd, work)}: "
    prog = os.path.basename(argv[0]) or argv[0]
    rest = [_norm_token(a, work) for a in argv[1:]]
    if prog == "cargo":
        rest = _norm_cargo(rest)
    elif prog == "go":
        rest = _norm_go(rest)
    elif prog == "forge":
        rest = _norm_forge(rest)
    elif prog in ("pytest", "py.test"):
        rest = _norm_pytest(rest)
    elif re.fullmatch(r"python[0-9.]*", prog) and rest[:2] == ["-m", "pytest"]:
        rest = rest[:2] + _norm_pytest(rest[2:])
    return f"{_cwd_key(cwd, work)}: " + " ".join([prog, *rest])


def _cwd_key(cwd: str | os.PathLike[str] | None, work: str | None) -> str:
    if cwd is None:
        return "."
    c = os.path.normpath(os.fspath(cwd))
    if not c.startswith("/"):
        return c
    return _norm_path(c, work)


# ---------------------------------------------------------------------------
# Host side: profiles
# ---------------------------------------------------------------------------


@dataclass
class Profile:
    peak_bytes: int
    runs: int = 0
    oom_kills: int = 0
    needs_alone: bool = False
    last_peak_bytes: int | None = None
    updated_at: str = ""


class ProfileStore:
    """Recorded peaks per (target_id, normalized command), persisted as JSON (``var/build-profiles.json``).

    Layout: ``{"version": 1, "profiles": {target_id: {command_key: Profile fields}}}``.
    Every change rewrites the file atomically (temp file in the same folder, fsync, rename).
    """

    VERSION = 1

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._data: dict[str, dict[str, Profile]] = {}
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return
        profiles = raw.get("profiles") if isinstance(raw, dict) else None
        if not isinstance(profiles, dict):
            return
        for target_id, by_cmd in profiles.items():
            if not isinstance(by_cmd, dict):
                continue
            for key, rec in by_cmd.items():
                try:
                    self._data.setdefault(str(target_id), {})[str(key)] = Profile(
                        peak_bytes=int(rec["peak_bytes"]),
                        runs=int(rec.get("runs", 0)),
                        oom_kills=int(rec.get("oom_kills", 0)),
                        needs_alone=bool(rec.get("needs_alone", False)),
                        last_peak_bytes=rec.get("last_peak_bytes"),
                        updated_at=str(rec.get("updated_at", "")),
                    )
                except (KeyError, TypeError, ValueError):
                    continue

    def get(self, target_id: str, key: str) -> Profile | None:
        return self._data.get(target_id, {}).get(key)

    def put(self, target_id: str, key: str, profile: Profile) -> None:
        profile.updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._data.setdefault(target_id, {})[key] = profile
        self._save()

    def _save(self) -> None:
        payload = {
            "version": self.VERSION,
            "profiles": {
                t: {k: p.__dict__.copy() for k, p in sorted(by_cmd.items())}
                for t, by_cmd in sorted(self._data.items())
            },
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".build-profiles.", suffix=".tmp", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(payload, fh, indent=1, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


# ---------------------------------------------------------------------------
# Host side: admission
# ---------------------------------------------------------------------------


class AdmissionTimeout(TimeoutError):
    pass


@dataclass
class Caps:
    memory_max: int
    swap_max: int


@dataclass(eq=False)
class Grant:
    """One admitted build. ``usage`` may be set by the caller (``ScopeWatch.current_bytes``)."""

    grant_id: int
    target_id: str
    command_key: str
    measured: bool
    exclusive: bool
    expected_peak: int | None
    reserved_bytes: int
    caps: Caps
    waited_s: float
    scope: Path | None = None
    usage: Callable[[], int] | None = None
    released: bool = False


@dataclass(frozen=True)
class ReleaseResult:
    oom_killed: bool
    killed: bool
    peak_bytes: int | None
    memory_max: int
    profile_peak_bytes: int | None
    retry_alone: bool
    message: str


@dataclass(eq=False)
class _Waiter:
    seq: int
    target_id: str
    command_key: str
    enqueued_at: float
    scope: Path | None
    fut: asyncio.Future = field(repr=False)
    lowered: list[Grant] = field(default_factory=list)


def expected_peak(profile: Profile | None) -> int | None:
    if profile is None:
        return None
    return max(MIN_EXPECTED_BYTES, math.ceil(profile.peak_bytes * PEAK_HEADROOM))


class BuildAdmission:
    """Admits ``hb build`` commands so the sum of their expected peaks fits in memory.

    Budget = MemAvailable + (memory the running builds already use, up to what each reserved)
    - reserve. ``MemAvailable`` already excludes what running builds hold, so without the
    add-back every running build would count twice; with ``usage`` unset the add-back is 0
    and the rule is the spec's literal (more conservative) one.

    - Measured command: reserves and is capped at expected peak = recorded peak * 1.25
      (at least 256 MiB); admitted when running reservations + this <= budget.
    - Never measured, or last run killed by its cap (``needs_alone``): admitted only when
      nothing else runs; reserves everything and is capped at the whole budget. While it
      runs nothing else is admitted.
    - Nothing running: the head waiter is always admitted (capped at most at the budget),
      unless the budget is below 512 MiB.
    - Swap: ``swap_shared`` when other builds run, ``swap_alone`` when alone; a build that
      started alone is lowered to ``swap_shared`` when a second build is admitted
      (``on_caps_changed`` is awaited for it).

    Fairness: arrival order with bounded backfill. Waiters are considered oldest first; a
    younger waiter that fits may start ahead of an older one that doesn't, but only while
    the oldest waiter has waited less than ``backfill_window_s``. After that nothing new
    starts until the oldest is admitted, so a big build waits at most the window plus the
    time the builds already running take. Strict FIFO would idle memory whenever one big
    build waits; unbounded backfill would let a stream of small builds starve it.
    """

    def __init__(
        self,
        profiles: ProfileStore,
        *,
        reserve_bytes: int = DEFAULT_RESERVE_BYTES,
        swap_shared_bytes: int = DEFAULT_SWAP_SHARED_BYTES,
        swap_alone_bytes: int = DEFAULT_SWAP_ALONE_BYTES,
        timeout_s: float = DEFAULT_ACQUIRE_TIMEOUT_S,
        backfill_window_s: float = DEFAULT_BACKFILL_WINDOW_S,
        recheck_s: float = DEFAULT_RECHECK_S,
        mem_available: Callable[[], int] = mem_available_bytes,
        clock: Callable[[], float] = time.monotonic,
        on_caps_changed: Callable[[Grant], Awaitable[object]] | None = None,
    ) -> None:
        self.profiles = profiles
        self.reserve_bytes = reserve_bytes
        self.swap_shared_bytes = swap_shared_bytes
        self.swap_alone_bytes = swap_alone_bytes
        self.timeout_s = timeout_s
        self.backfill_window_s = backfill_window_s
        self.recheck_s = recheck_s
        self._mem_available = mem_available
        self._clock = clock
        self._on_caps_changed = on_caps_changed
        self._queue: list[_Waiter] = []
        self._running: list[Grant] = []
        self._seq = 0

    @property
    def running(self) -> list[Grant]:
        return list(self._running)

    @property
    def waiting(self) -> int:
        return len(self._queue)

    def budget(self) -> int:
        add_back = 0
        for g in self._running:
            if g.usage is not None:
                try:
                    add_back += min(max(0, int(g.usage())), g.reserved_bytes)
                except Exception:
                    pass
        return self._mem_available() + add_back - self.reserve_bytes

    async def acquire(
        self,
        target_id: str,
        command_key: str,
        *,
        scope: Path | None = None,
        timeout_s: float | None = None,
        on_wait: Callable[[float], object] | None = None,
    ) -> Grant:
        """Wait until the command may start. Raises ``AdmissionTimeout`` after ``timeout_s``.

        ``on_wait(waited_s)`` is called about every ``recheck_s`` while waiting (watchdog progress).
        Cancelling the call (the client went away) removes the waiter.
        """
        loop = asyncio.get_running_loop()
        self._seq += 1
        waiter = _Waiter(
            seq=self._seq,
            target_id=target_id,
            command_key=command_key,
            enqueued_at=self._clock(),
            scope=scope,
            fut=loop.create_future(),
        )
        self._queue.append(waiter)
        deadline = waiter.enqueued_at + (self.timeout_s if timeout_s is None else timeout_s)
        try:
            while True:
                self._pump()
                if waiter.fut.done():
                    break
                if self._clock() >= deadline:
                    raise AdmissionTimeout(f"no memory for this build after {self._clock() - waiter.enqueued_at:.0f} s")
                try:
                    await asyncio.wait_for(asyncio.shield(waiter.fut), timeout=self.recheck_s)
                except TimeoutError:
                    pass
                if not waiter.fut.done() and on_wait is not None:
                    on_wait(self._clock() - waiter.enqueued_at)
        except BaseException:
            if waiter in self._queue:
                self._queue.remove(waiter)
            if waiter.fut.done() and not waiter.fut.cancelled():
                self._drop(waiter.fut.result())
            else:
                waiter.fut.cancel()
            self._pump()
            raise
        grant: Grant = waiter.fut.result()
        if self._on_caps_changed is not None:
            for other in waiter.lowered:
                if not other.released:
                    await self._on_caps_changed(other)
        return grant

    def _pump(self) -> None:
        if not self._queue:
            return
        now = self._clock()
        budget = self.budget()
        for waiter in list(self._queue):
            if waiter.fut.done():
                self._queue.remove(waiter)
                continue
            grant = self._try_admit(waiter, budget, now)
            if grant is None:
                if waiter is self._queue[0] and now - waiter.enqueued_at >= self.backfill_window_s:
                    break
                continue
            self._queue.remove(waiter)
            waiter.fut.set_result(grant)

    def _try_admit(self, waiter: _Waiter, budget: int, now: float) -> Grant | None:
        profile = self.profiles.get(waiter.target_id, waiter.command_key)
        exp = expected_peak(profile)
        measured = profile is not None
        needs_alone = profile is None or profile.needs_alone
        if not self._running:
            if budget < MIN_ALONE_BYTES:
                return None
            if needs_alone or exp is None or exp > budget:
                return self._admit(waiter, measured, True, exp, budget, budget, self.swap_alone_bytes, now)
            return self._admit(waiter, measured, False, exp, exp, exp, self.swap_alone_bytes, now)
        if needs_alone or exp is None or any(g.exclusive for g in self._running):
            return None
        if sum(g.reserved_bytes for g in self._running) + exp > budget:
            return None
        for other in self._running:
            if other.caps.swap_max > self.swap_shared_bytes:
                other.caps.swap_max = self.swap_shared_bytes
                waiter.lowered.append(other)
        return self._admit(waiter, measured, False, exp, exp, exp, self.swap_shared_bytes, now)

    def _admit(
        self,
        waiter: _Waiter,
        measured: bool,
        exclusive: bool,
        exp: int | None,
        reserved: int,
        memory_max: int,
        swap_max: int,
        now: float,
    ) -> Grant:
        grant = Grant(
            grant_id=waiter.seq,
            target_id=waiter.target_id,
            command_key=waiter.command_key,
            measured=measured,
            exclusive=exclusive,
            expected_peak=exp,
            reserved_bytes=reserved,
            caps=Caps(memory_max=memory_max, swap_max=swap_max),
            waited_s=now - waiter.enqueued_at,
            scope=waiter.scope,
        )
        self._running.append(grant)
        return grant

    def _drop(self, grant: Grant) -> None:
        grant.released = True
        if grant in self._running:
            self._running.remove(grant)

    def release(self, grant: Grant, stats: ScopeStats | None, *, exit_code: int | None) -> ReleaseResult:
        """Record the run and free its reservation.

        ``exit_code=None`` means the client went away before ``build_release``; the run is then
        reported as killed. It counts as killed by its cap when ``memory.events`` showed an OOM
        kill, or (cache only) its peak reached 95% of its cap. A run killed by its cap raises
        the profile to at least the observed peak and marks it ``needs_alone``, so the retry
        runs alone with the whole budget; the next clean run records its true peak.
        """
        if grant.released:
            return ReleaseResult(False, False, None, grant.caps.memory_max, None, False, "already released")
        self._drop(grant)
        try:
            return self._record(grant, stats, exit_code)
        finally:
            self._pump()

    def _record(self, grant: Grant, stats: ScopeStats | None, exit_code: int | None) -> ReleaseResult:
        cap = grant.caps.memory_max
        effective_cap = min(cap, stats.memory_max) if (stats and stats.memory_max) else cap
        peak = stats.peak_bytes if stats else None
        oom = bool(stats and stats.oom_kills > 0)
        if not oom and exit_code is None and peak is not None and peak >= NEAR_CAP_FRACTION * effective_cap:
            oom = True
        killed = oom or exit_code is None
        old = self.profiles.get(grant.target_id, grant.command_key)
        if peak is None:
            msg = "killed; no memory figures for this run" if killed else "no memory figures for this run"
            return ReleaseResult(oom, killed, None, cap, old.peak_bytes if old else None, bool(old and old.needs_alone), msg)
        prof = Profile(peak_bytes=peak) if old is None else Profile(**old.__dict__)
        prof.runs += 1
        prof.last_peak_bytes = peak
        if oom:
            prof.peak_bytes = max(prof.peak_bytes, peak) if old is not None else peak
            prof.oom_kills += 1
            prof.needs_alone = True
            msg = (
                f"the kernel stopped this command at its memory cap ({cap / GIB:.2f} GiB, peak "
                f"{peak / GIB:.2f} GiB); its next run waits until it can run alone with more memory"
            )
        elif exit_code is None:
            prof.peak_bytes = max(prof.peak_bytes, peak) if old is not None else peak
            msg = f"killed before it reported (peak {peak / GIB:.2f} GiB)"
        else:
            if old is not None and peak < old.peak_bytes:
                prof.peak_bytes = max(peak, int(old.peak_bytes * (1 - PROFILE_DECAY)))
            else:
                prof.peak_bytes = peak
            prof.needs_alone = False
            msg = f"peak {peak / GIB:.2f} GiB of a {cap / GIB:.2f} GiB cap"
        self.profiles.put(grant.target_id, grant.command_key, prof)
        return ReleaseResult(oom, killed, peak, cap, prof.peak_bytes, prof.needs_alone, msg)


# ---------------------------------------------------------------------------
# Guest side (inside the sandbox)
# ---------------------------------------------------------------------------


class GuestResult(NamedTuple):
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool


class _CappedBuffer:
    """Keeps the first quarter and the last three quarters of ``cap`` bytes; errors sit at the end."""

    def __init__(self, cap: int) -> None:
        self.cap = max(0, cap)
        self.head_cap = self.cap // 4
        self.tail_cap = self.cap - self.head_cap
        self.head = bytearray()
        self.tail: deque[bytes] = deque()
        self.tail_len = 0
        self.dropped = 0

    def add(self, data: bytes) -> None:
        room = self.head_cap - len(self.head)
        if room > 0:
            self.head += data[:room]
            data = data[room:]
        if not data:
            return
        self.tail.append(data)
        self.tail_len += len(data)
        while self.tail_len > self.tail_cap and self.tail:
            excess = self.tail_len - self.tail_cap
            first = self.tail[0]
            if len(first) <= excess:
                self.tail.popleft()
                self.tail_len -= len(first)
                self.dropped += len(first)
            else:
                self.tail[0] = first[excess:]
                self.tail_len -= excess
                self.dropped += excess

    def render(self) -> str:
        middle = f"\n[... {self.dropped} bytes cut ...]\n".encode() if self.dropped else b""
        return (bytes(self.head) + middle + b"".join(self.tail)).decode("utf-8", errors="replace")


def _raise_oom_score_adj() -> None:
    path = "/proc/self/oom_score_adj"
    try:
        fd = os.open(path, os.O_RDWR)
    except OSError:
        return
    try:
        try:
            current = int(os.read(fd, 32).decode().strip() or "0")
        except ValueError:
            current = 0
        if current < OOM_SCORE_ADJ_CHILD:
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, str(OOM_SCORE_ADJ_CHILD).encode())
    except OSError:
        pass
    finally:
        os.close(fd)


def _pump_stream(src: IO[bytes], buf: _CappedBuffer, sink: IO[bytes] | None) -> None:
    while True:
        chunk = src.read1(65536) if hasattr(src, "read1") else src.read(65536)
        if not chunk:
            break
        buf.add(chunk)
        if sink is not None:
            try:
                sink.write(chunk)
                sink.flush()
            except (OSError, ValueError):
                sink = None


def run_guest_command(
    argv: Sequence[str],
    cwd: str | os.PathLike[str],
    output_cap_bytes: int,
    *,
    stream: bool = True,
    stdout_sink: IO[bytes] | None = None,
    stderr_sink: IO[bytes] | None = None,
) -> GuestResult:
    """Run a build command for ``hb build``; returns (exit_code, stdout, stderr, truncated).

    - The child gets ``oom_score_adj`` +500 (raising needs no privilege), so at its scope's
      memory cap the kernel kills the compiler, not ``hb build``.
    - The child leads its own process group; SIGINT, SIGTERM and SIGHUP to ``hb build`` send
      SIGTERM to that group, then SIGKILL after 5 s.
    - stdout and stderr are each kept up to ``output_cap_bytes`` (first quarter and last three
      quarters) and, with ``stream``, echoed to the terminal as they arrive.
    - Exit code follows the shell: a child killed by signal N gives 128 + N (137 after an OOM kill).
    """
    if stream:
        stdout_sink = stdout_sink if stdout_sink is not None else sys.stdout.buffer
        stderr_sink = stderr_sink if stderr_sink is not None else sys.stderr.buffer
    else:
        stdout_sink = stderr_sink = None
    out_buf, err_buf = _CappedBuffer(output_cap_bytes), _CappedBuffer(output_cap_bytes)
    # The target's own build and test code (build.rs, Makefiles, test suites) is untrusted: it must not be able to
    # speak to the gateway as the agent.
    child_env = {k: v for k, v in os.environ.items() if k not in GATEWAY_ENV}
    proc = subprocess.Popen(
        list(argv),
        cwd=os.fspath(cwd),
        env=child_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        process_group=0,
        preexec_fn=_raise_oom_score_adj,
    )
    killer: list[threading.Timer] = []

    def _forward(signum: int, _frame: object) -> None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        if not killer:
            def _hard_kill() -> None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

            timer = threading.Timer(GUEST_KILL_GRACE_S, _hard_kill)
            timer.daemon = True
            timer.start()
            killer.append(timer)

    previous: dict[int, object] = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[sig] = signal.signal(sig, _forward)
    readers = [
        threading.Thread(target=_pump_stream, args=(proc.stdout, out_buf, stdout_sink), daemon=True),
        threading.Thread(target=_pump_stream, args=(proc.stderr, err_buf, stderr_sink), daemon=True),
    ]
    try:
        for t in readers:
            t.start()
        rc = proc.wait()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)  # type: ignore[arg-type]
        for timer in killer:
            timer.cancel()
        # Anything the build left in its process group (a stray test server) goes with it;
        # it would otherwise hold the pipes open and the readers would never finish. The
        # kernel doesn't reuse a PID while it names a live process group, so this can't hit
        # an unrelated process.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        for t in readers:
            t.join(timeout=GUEST_KILL_GRACE_S)
        for stream_ in (proc.stdout, proc.stderr):
            if stream_ is not None:
                stream_.close()
    exit_code = 128 - rc if rc < 0 else rc
    return GuestResult(exit_code, out_buf.render(), err_buf.render(), bool(out_buf.dropped or err_buf.dropped))


_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ash", "ksh", "mksh"})
_OPERATORS = frozenset({"&&", "||", ";", "|", "&", "|&", ";;"})


def _parent_script(pid: int | None = None) -> str | None:
    ppid = os.getppid() if pid is None else pid
    try:
        raw = (PROC_ROOT / str(ppid) / "cmdline").read_bytes()
    except OSError:
        return None
    args = [a.decode(errors="replace") for a in raw.split(b"\0") if a]
    if len(args) < 3 or os.path.basename(args[0]).lstrip("-") not in _SHELLS:
        return None
    for i, a in enumerate(args[1:-1], start=1):
        if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
            return args[i + 1]
    return None


def looks_split(argv: Sequence[str], parent_script: str | None = None) -> str | None:
    """A warning when ``hb build -- <argv>`` looks like the shell split the intended command.

    The shell consumes unquoted ``&&``, ``||``, ``;``, ``|`` and ``&`` before ``hb build`` runs,
    so ``argv`` alone can't show what ran outside. Two checks, kept simple:
    1. The parent shell's script (``sh -c '<script>'``, read from ``/proc/<ppid>/cmdline``
       unless given) has an operator after ``hb build --``: the part after it ran outside.
    2. ``argv`` holds a quoted operator as its own word (``hb build -- make '&&' make test``),
       which the program would get as an argument; a ``sh -c`` command is not flagged.
    Returns None when nothing looks wrong.
    """
    args = list(argv)
    script = parent_script if parent_script is not None else _parent_script()
    if script:
        try:
            # '<' and '>' are punctuation too, so a redirect like 2>&1 lexes as '2' '>&' '1', not as '&'.
            lexer = shlex.shlex(script, posix=True, punctuation_chars="&|;<>()")
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            tokens = []
        for i in range(len(tokens) - 2):
            if tokens[i] in ("hb", "./hb") or tokens[i].endswith("/hb"):
                if tokens[i + 1] == "build" and "--" in tokens[i + 2 :]:
                    tail = tokens[i + 2 :]
                    for j, tok in enumerate(tail):
                        if tok in _OPERATORS:
                            outside = " ".join(tail[j:])
                            return (
                                f"warning: '{outside}' ran outside hb build (the shell split the command at "
                                f"'{tok}'); run each command as its own hb build, or use "
                                "hb build -- sh -c '<a> && <b>'"
                            )
                    break
    if len(args) >= 2 and os.path.basename(args[0]) in _SHELLS and args[1].startswith("-") and "c" in args[1]:
        return None
    for tok in args[1:]:
        if tok in _OPERATORS:
            return (
                f"warning: '{tok}' reached the command as an argument, not as a shell operator; "
                "use hb build -- sh -c '<a> && <b>' to run several commands"
            )
    return None
