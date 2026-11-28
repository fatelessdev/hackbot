"""The builds the gateway runs for `hb build` (spec §3.7).

A build runs outside the agent's own command, in the role's sandbox, so the agent's command timeout (Droid kills the
command) never kills it: the next identical `hb build` reattaches to it, or returns its result once it has ended. A
job waits for its role's build folder (`seeds`) and for admission, then runs `systemd-run --scope ... bwrap ...` with
its memory caps set when the scope is made. Its output goes to files the client follows with `build_poll`; its record
is written when it ends, whether or not a client is following it.
"""

from __future__ import annotations

import asyncio
import base64
import os
import re
import shutil
import time
import tomllib
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hackbot.gateway import airgap
from hackbot.surfaces.code import buildrunner
from hackbot.core.util import utc_now_iso

CHUNK = 64 * 1024
REPLAY_TAIL = 64 * 1024  # what a reattached client is shown of each stream so far
OUTPUT_CAP = 256 * 1024  # of each stream, kept in the build's record
DETACHED_S = 15.0  # a job no client polled for this long has lost its client
KEEP_UNCOLLECTED_S = 3 * 3600.0
SCOPE_WAIT_S = 5.0
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CHANNEL = re.compile(r"^[A-Za-z0-9._-]+$")


@dataclass(eq=False)
class Job:
    job_id: str
    target_id: str
    role: str  # an agent role, or "seed"
    argv: list[str]
    cwd: str
    key: str  # the admission profile key
    sandbox: dict[str, Any]
    dir: Path
    env: dict[str, str] = field(default_factory=dict)
    run_id: str | None = None
    cand_id: int | None = None
    rel_cwd: str = "."
    match: tuple[Any, ...] = ()  # what an identical `hb build` repeats, to reattach
    admission_timeout_s: float | None = None
    prepare: Callable[["Job"], Awaitable[None]] | None = None
    on_wait: Callable[[], None] | None = None
    beat: Callable[[], Awaitable[None]] | None = None
    on_done: Callable[["Job"], None] | None = None
    state: str = "waiting"  # waiting | running | done
    notes: list[str] = field(default_factory=list)
    ran: bool = False
    exit_code: int | None = None
    message: str = ""
    stopped: str | None = None
    result: buildrunner.ReleaseResult | None = None
    started_at: str = field(default_factory=utc_now_iso)
    last_poll: float = field(default_factory=time.monotonic)
    ended: float | None = None
    proc: Any = None
    scope: Path | None = None
    task: asyncio.Task | None = None

    @property
    def stdout_path(self) -> Path:
        return self.dir / "stdout"

    @property
    def stderr_path(self) -> Path:
        return self.dir / "stderr"

    def note(self, text: str) -> None:
        self.notes.append(text)

    def output(self) -> tuple[str, str, bool]:
        out, cut_out = render(self.stdout_path)
        err, cut_err = render(self.stderr_path)
        return out, err, cut_out or cut_err


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def render(path: Path, cap: int = OUTPUT_CAP) -> tuple[str, bool]:
    """A stream as the record keeps it: the first quarter and the last three quarters of *cap*; errors sit at the end."""
    size = _size(path)
    try:
        with path.open("rb") as f:
            if size <= cap:
                return f.read().decode("utf-8", errors="replace"), False
            head = f.read(cap // 4)
            f.seek(size - (cap - cap // 4))
            tail = f.read()
    except OSError:
        return "", False
    return (head + f"\n[... {size - cap} bytes cut ...]\n".encode() + tail).decode("utf-8", errors="replace"), True


def _chunk(path: Path, offset: int) -> tuple[bytes, int]:
    size = _size(path)
    offset = min(max(0, offset), size)
    if offset == size:
        return b"", offset
    with path.open("rb") as f:
        f.seek(offset)
        data = f.read(min(CHUNK, size - offset))
    return data, offset + len(data)


def clean_env(raw: Any) -> dict[str, str]:
    """The variables a sandboxed `hb build` passes on (`RUST_LOG=x hb build -- ...`), minus Hackbot's own: the target's
    build code must never hold the agent's token."""
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, str] = {}
    for k, v in raw.items():
        name, value = str(k), str(v)
        if _ENV_NAME.match(name) and not name.startswith("HB_") and name not in buildrunner.GATEWAY_ENV and "\0" not in value:
            out[name] = value
    return out


# ------------------------------------------------------------------------------------------- the pinned toolchain
def _toolchain_file(start: Path, work: Path) -> Path | None:
    """The nearest toolchain file at or above *start*, as rustup finds it, looking no higher than *work*."""
    d = Path(os.path.abspath(start))
    while d == work or work in d.parents:
        for name in ("rust-toolchain", "rust-toolchain.toml"):  # rustup prefers the old name when both exist
            if (d / name).is_file():
                return d / name
        if d == work:
            return None
        d = d.parent
    return None


def _channel(path: Path, work: Path) -> str | None:
    real = Path(os.path.realpath(path))
    if not real.is_relative_to(Path(os.path.realpath(work))):
        return None
    try:
        text = real.read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError:
        return None
    try:
        channel = (tomllib.loads(text).get("toolchain") or {}).get("channel")
    except tomllib.TOMLDecodeError:
        channel = text.strip() if path.name == "rust-toolchain" else None  # the old one-line form
    # The agent sees the value: only a plain toolchain name is used.
    return channel if isinstance(channel, str) and _CHANNEL.match(channel) else None


def _manifest_path(argv: Sequence[str]) -> str | None:
    for i, arg in enumerate(argv[1:], start=1):
        if arg == "--":
            return None
        if arg == "--manifest-path" and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith("--manifest-path="):
            return arg.split("=", 1)[1]
    return None


def pinned_toolchain(argv: Sequence[str], cwd: str | Path, work: Path, env: Mapping[str, str]) -> tuple[str, str] | None:
    """`(channel, toolchain file relative to work)` when `cargo --manifest-path` builds a folder whose toolchain file
    isn't the one rustup reads from *cwd*: rustup looks only from where cargo runs, so arc-node's pinned 1.93.0 is
    skipped for stable when cargo runs from the top. None when the command names its toolchain itself."""
    if not argv or os.path.basename(argv[0]) != "cargo" or "RUSTUP_TOOLCHAIN" in env:
        return None
    if len(argv) > 1 and argv[1].startswith("+"):
        return None
    manifest = _manifest_path(argv)
    if manifest is None:
        return None
    work = Path(os.path.abspath(work))
    pinned = _toolchain_file((Path(cwd) / manifest).parent, work)
    if pinned is None or pinned == _toolchain_file(Path(cwd), work):
        return None
    channel = _channel(pinned, work)
    return (channel, pinned.relative_to(work).as_posix()) if channel else None


# ---------------------------------------------------------------------------------------------------- the jobs
# The command waits for one line on stdin, sent once the gateway watches its scope: a command that ends at once would
# otherwise take its scope (and its peak) with it first, and a command never measured always runs alone.
HOLD = ("sh", "-c", 'read -r _ || :; exec "$@"', "hb-build")


async def launch_in_sandbox(job: Job, properties: list[str]) -> asyncio.subprocess.Process:
    """The job's command in its sandbox, in a scope named after the job and capped from the start. No capability
    token: the build is the target's own code."""
    argv = airgap.bwrap_argv(
        job.sandbox, job.cwd, [*HOLD, *job.argv], None, unit=f"hb-{job.job_id}", properties=properties,
        extra_env=sorted(job.env.items()),
    )
    with job.stdout_path.open("wb") as out, job.stderr_path.open("wb") as err:
        return await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.PIPE, stdout=out, stderr=err)


async def _go(proc: asyncio.subprocess.Process) -> None:
    """Lets a held command start; its stdin is then at end of file, as /dev/null would be."""
    if proc.stdin is None:
        return
    try:
        proc.stdin.write(b"\n")
        await proc.stdin.drain()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        proc.stdin.close()


async def find_scope(proc: asyncio.subprocess.Process) -> Path | None:
    """systemd-run registers the scope, then execs bwrap under the same PID."""
    deadline = time.monotonic() + SCOPE_WAIT_S
    while True:
        scope = buildrunner.scope_of(proc.pid)
        if scope is not None or proc.returncode is not None or time.monotonic() >= deadline:
            return scope
        await asyncio.sleep(0.05)


class BuildJobs:
    def __init__(
        self,
        admission: Callable[[], buildrunner.BuildAdmission],
        *,
        root: Path,
        events: Callable[[str, dict[str, Any]], None] = lambda kind, payload: None,
    ) -> None:
        self.admission = admission
        self.root = root
        self.events = events
        self.launch: Callable[[Job, list[str]], Awaitable[asyncio.subprocess.Process]] = launch_in_sandbox
        self.find_scope: Callable[[asyncio.subprocess.Process], Awaitable[Path | None]] = find_scope
        self.jobs: dict[str, Job] = {}

    def clear_leftovers(self) -> None:
        """A gateway restart ends every build (bwrap dies with its parent): their output files are left behind."""
        shutil.rmtree(self.root, ignore_errors=True)

    def job_dir(self, job_id: str) -> Path:
        return self.root / job_id

    def start(self, job: Job) -> Job:
        job.dir.mkdir(parents=True, exist_ok=True)
        job.stdout_path.touch()
        job.stderr_path.touch()
        self.jobs[job.job_id] = job
        job.task = asyncio.get_running_loop().create_task(self._run(job))
        return job

    def attachable(self, match: tuple[Any, ...]) -> Job | None:
        return next((j for j in self.jobs.values() if j.match == match), None)

    def stop_detached(self, target_id: str, role: str, reason: str) -> list[Job]:
        """Stops the role's builds no client follows: one holds the role's Cargo lock, and the next build would wait
        behind it unseen."""
        now = time.monotonic()
        out = [j for j in self.jobs.values()
               if j.target_id == target_id and j.role == role and j.state != "done" and now - j.last_poll > DETACHED_S]
        for job in out:
            self.stop(job, reason)
        return out

    def stop(self, job: Job, reason: str) -> None:
        job.stopped = reason
        if job.proc is not None and job.proc.returncode is None:
            self._kill(job)
        elif job.task is not None and not job.task.done():
            job.task.cancel()

    @staticmethod
    def _kill(job: Job) -> None:
        if job.scope is not None:
            try:
                (job.scope / "cgroup.kill").write_text("1\n")
            except OSError:
                pass
        try:
            job.proc.kill()
        except ProcessLookupError:
            pass

    def sweep(self) -> None:
        now = time.monotonic()
        for job in list(self.jobs.values()):
            if job.ended is not None and now - job.ended > KEEP_UNCOLLECTED_S:
                self.drop(job)

    def drop(self, job: Job) -> None:
        self.jobs.pop(job.job_id, None)
        shutil.rmtree(job.dir, ignore_errors=True)

    def started(self, job: Job, *, reattached: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": True, "job_id": job.job_id, "state": job.state, "out_off": 0, "err_off": 0, "reattached": reattached}
        if reattached:
            out["out_off"] = max(0, _size(job.stdout_path) - REPLAY_TAIL)
            out["err_off"] = max(0, _size(job.stderr_path) - REPLAY_TAIL)
            ended = "it has ended" if job.state == "done" else "it is still running"
            out["notice"] = (f"this command's build started at {job.started_at} and {ended}: following it, from the last "
                             f"{REPLAY_TAIL // 1024} KiB of its output")
        return out

    def poll(self, job: Job, out_off: int, err_off: int, note_off: int) -> dict[str, Any]:
        job.last_poll = time.monotonic()
        done = job.state == "done"  # read first: once done, the files are final
        out, out_off = _chunk(job.stdout_path, out_off)
        err, err_off = _chunk(job.stderr_path, err_off)
        resp: dict[str, Any] = {
            "ok": True,
            "state": job.state,
            "out": base64.b64encode(out).decode(),
            "err": base64.b64encode(err).decode(),
            "out_off": out_off,
            "err_off": err_off,
            "notes": job.notes[max(0, note_off):],
            "note_off": len(job.notes),
        }
        if done:
            resp.update(exit_code=job.exit_code, message=job.message,
                        killed_at_cap=bool(job.result and job.result.oom_killed))
            if out_off >= _size(job.stdout_path) and err_off >= _size(job.stderr_path):
                resp["complete"] = True
                self.drop(job)
        return resp

    async def _run(self, job: Job) -> None:
        grant: buildrunner.Grant | None = None
        watch: buildrunner.ScopeWatch | None = None
        beat: asyncio.Task | None = None
        admission = self.admission()
        try:
            if job.prepare is not None:
                await job.prepare(job)

            def waiting(_waited: float) -> None:
                if job.on_wait is not None:
                    job.on_wait()

            grant = await admission.acquire(job.target_id, job.key, timeout_s=job.admission_timeout_s, on_wait=waiting)
            self.events("build_admitted", {"job_id": job.job_id, "run_id": job.run_id, "key": job.key,
                                           "waited_s": grant.waited_s, "memory_max": grant.caps.memory_max})
            if grant.waited_s >= 1:
                job.note(f"waited {grant.waited_s:.0f} s for memory")
            job.state = "running"
            job.proc = await self.launch(job, [f"MemoryMax={grant.caps.memory_max}", f"MemorySwapMax={grant.caps.swap_max}"])
            job.ran = True
            if job.stopped:
                self._kill(job)
            job.scope = await self.find_scope(job.proc)
            if job.scope is not None:
                try:
                    watch = buildrunner.ScopeWatch.open(job.scope).start()
                    grant.usage = watch.current_bytes
                except OSError:
                    watch = None
                grant.scope = job.scope
            await _go(job.proc)
            if job.beat is not None:
                beat = asyncio.get_running_loop().create_task(job.beat())
            rc = await job.proc.wait()
            if not job.stopped:
                job.exit_code = 128 - rc if rc < 0 else rc
        except buildrunner.AdmissionTimeout:
            job.message = f"not enough memory came free in {(job.admission_timeout_s or admission.timeout_s) / 60:.0f} minutes; try again later"
        except asyncio.CancelledError:
            job.stopped = job.stopped or "the gateway stopped"
        except Exception as exc:
            job.message = f"hb build couldn't run the command: {exc}"
            self.events("build_error", {"job_id": job.job_id, "run_id": job.run_id, "error": str(exc)})
        finally:
            if beat is not None:
                beat.cancel()
            if job.proc is not None and job.proc.returncode is None:
                self._kill(job)
                try:
                    await asyncio.shield(job.proc.wait())
                except BaseException:
                    pass
            stats = watch.close() if watch is not None else None
            if grant is not None:
                job.result = admission.release(grant, stats, exit_code=job.exit_code)
                job.message = job.message or job.result.message
            if job.stopped:
                job.exit_code = None
                job.message = f"stopped by Hackbot: {job.stopped}"
            job.state = "done"
            job.ended = time.monotonic()
            if job.on_done is not None:
                try:
                    job.on_done(job)
                except Exception as exc:
                    self.events("build_record_error", {"job_id": job.job_id, "run_id": job.run_id, "error": str(exc)})
            if job.stopped:
                # Nobody follows a stopped build, and the same command again must run, not return "stopped".
                self.drop(job)
