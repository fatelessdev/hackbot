"""The seed build (spec §3.7): each program's untouched target, built once while the scout reads, so agents 2, 3
and 4 don't each compile the same dependencies from nothing.

The seed is `cargo test --workspace --no-run` in each Cargo workspace of a fresh copy of the target, run from the
workspace's folder (so rustup applies its toolchain file), in a hunter's sandbox and under build admission. It holds
no agent's code. A role's build folder starts as a reflink copy of it: Cargo keeps the dependencies and rebuilds only
the workspace's own crates, whose fingerprints carry the work copy's path. Each role keeps its own folder, so nothing
one agent compiled is visible to another. The seed stays with the program and is rebuilt (incrementally) when the
target's commits change.

The same goes for every other build cache (Go, npm, pip, Foundry, ...): the seed writes the program cache, and each
role's `/opt/hb-cache` is its own reflink copy of it (`sync_role_cache`), topped up after each seed.
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import shutil
import subprocess
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hackbot.surfaces.code import buildjobs
from hackbot.surfaces.code import buildrunner
from hackbot.surfaces.code import workcopy
from hackbot.core.paths import BUILD_SLICE, build_targets_dir, program_cache_dir, program_of, run_sandbox
from hackbot.core.util import new_ulid, utc_now_iso

if TYPE_CHECKING:
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

SKIP_DIRS = frozenset({"target", "node_modules", "vendor"})
MAX_WORKSPACES = 8
SEED_JOBS = 4
SEED_ADMISSION_S = 6 * 3600.0  # the seed waits behind agents' builds rather than give up
WAIT_POLL_S = 2.0
CHECK_S = 60.0  # how often the gateway looks for targets whose scout has started
MARKER = ".hb-seed"
BASE_MARKER = ".hb-base"  # in a role's cache: the seed state it was last topped up from
COPY = ("cp", "-a", "--reflink=always")


def seed_stamp(var_dir: Path, program_id: str) -> str:
    """Changes whenever a seed of the program starts or ends, so a role's cache knows the base may have grown."""
    try:
        data = json.loads((build_targets_dir(var_dir, program_id) / "seed.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    entries = data.items() if isinstance(data, dict) else []
    return json.dumps({t: [e.get("status"), e.get("started_at"), e.get("ended_at")] for t, e in entries if isinstance(e, dict)}, sort_keys=True)


def sync_role_cache(var_dir: Path, program_id: str, cache_dir: Path) -> str | None:
    """Adds to a role's cache what the program cache has and it lacks, never replacing the role's own files; again
    only once the seed state has changed. Returns the error, if any. Locked across processes: the orchestrator calls
    it before a session starts and the gateway before a build."""
    base = program_cache_dir(var_dir, program_id)
    if cache_dir.resolve() == base.resolve():
        return None
    cache_dir.mkdir(parents=True, exist_ok=True)
    stamp = seed_stamp(var_dir, program_id)
    marker = cache_dir / BASE_MARKER
    with open(cache_dir.parent / f".{cache_dir.name}.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            if marker.read_text(encoding="utf-8") == stamp:
                return None
        except OSError:
            pass
        if base.is_dir():
            # Go's module cache is read-only on disk; `--update=none` never writes into an existing file or folder.
            res = subprocess.run([*COPY, "--update=none", "--", f"{base}/.", f"{cache_dir}/"], capture_output=True, text=True)
            if res.returncode != 0:
                return (res.stderr.strip() or f"cp exited {res.returncode}")[-500:]
        marker.write_text(stamp, encoding="utf-8")
    return None


def cargo_roots(root: Path) -> list[str]:
    """The folders to build under *root*: each outermost Cargo workspace, and each package under none of them."""
    workspaces: list[Path] = []
    packages: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS)
        if "Cargo.toml" not in filenames:
            continue
        try:
            manifest = tomllib.loads((Path(dirpath) / "Cargo.toml").read_text(encoding="utf-8", errors="replace"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        rel = Path(dirpath).relative_to(root)
        if "workspace" in manifest:
            workspaces.append(rel)
        elif "package" in manifest:
            packages.append(rel)

    def outermost(found: list[Path], also: list[Path]) -> list[Path]:
        return [p for p in found if not any(o != p and o in p.parents for o in found) and not any(o == p or o in p.parents for o in also)]

    roots = outermost(workspaces, [])
    roots += outermost(packages, roots)
    roots.sort(key=lambda p: (len(p.parts), p.as_posix()))
    return [p.as_posix() for p in roots[:MAX_WORKSPACES]]


def _empty(folder: Path) -> None:
    for entry in folder.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)


class Seeds:
    def __init__(self, store: "HuntStore", config: "HackbotConfig", jobs: buildjobs.BuildJobs) -> None:
        self.store = store
        self.config = config
        self.jobs = jobs
        self.enabled = True
        self._tasks: dict[str, asyncio.Task] = {}
        self._folder_locks: dict[str, asyncio.Lock] = {}

    def folder(self, program_id: str) -> Path:
        return build_targets_dir(self.config.var_dir, program_id)

    def load(self, program_id: str) -> dict[str, Any]:
        try:
            data = json.loads((self.folder(program_id) / "seed.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, program_id: str, target_id: str, entry: dict[str, Any]) -> None:
        path = self.folder(program_id) / "seed.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        state = self.load(program_id)
        state[target_id] = entry
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, path)

    def building(self, program_id: str) -> bool:
        task = self._tasks.get(program_id)
        return task is not None and not task.done()

    def ensure(self, target_id: str) -> None:
        """Starts the target's seed unless it is building or built for the target's current commits. A "building"
        entry with no live task is left from a gateway that stopped: it starts again."""
        if not self.enabled:
            return
        t = self.store.get_target(target_id)
        if t is None or t["surface_type"] not in ("code", "web3") or not Path(str(t["source_path"])).is_dir():
            return
        program_id = program_of(self.store, target_id)
        if self.building(program_id):
            return
        shas = self.store.commit_shas(target_id)
        entry = self.load(program_id).get(target_id) or {}
        if entry.get("shas") == shas and entry.get("status") in ("done", "failed"):
            return
        self._tasks[program_id] = asyncio.get_running_loop().create_task(self._build(target_id, program_id, shas))

    async def _build(self, target_id: str, program_id: str, shas: dict[str, str]) -> None:
        base = self.folder(program_id)
        seed, src_root = base / "seed", base / "seed-src"
        entry: dict[str, Any] = {"shas": shas, "status": "building", "started_at": utc_now_iso(), "workspaces": []}
        self._save(program_id, target_id, entry)
        self.store.append_event("seed_started", {"target_id": target_id, "program_id": program_id})
        try:
            t = self.store.get_target(target_id)
            seed.mkdir(parents=True, exist_ok=True)
            src_root.mkdir(parents=True, exist_ok=True)
            # A copy, so a missing Cargo.lock or a build script that writes into the source still builds.
            src = await asyncio.to_thread(workcopy.refresh, str(t["source_path"]), src_root / target_id, work_root=src_root)
            sandbox = run_sandbox(self.config, self.store, target_id, hunter=True)
            sandbox.update(readOnlyRoots=[str(t["source_path"])], writableRoots=[str(src_root), str(seed)],
                           cgroupSlice=BUILD_SLICE, cargoTargetDir=str(seed))
            for rel in await asyncio.to_thread(cargo_roots, src):
                jobs = SEED_JOBS
                code, at_cap = await self._one(target_id, sandbox, src, rel, jobs, base / "seed-logs")
                if at_cap:
                    jobs = 1
                    code, at_cap = await self._one(target_id, sandbox, src, rel, jobs, base / "seed-logs")
                entry["workspaces"].append({"dir": rel, "exit_code": code, "jobs": jobs, "killed_at_cap": at_cap})
                self._save(program_id, target_id, entry)
            entry["status"] = "done"
        except Exception as exc:
            entry.update(status="failed", error=str(exc)[-500:])
        finally:
            # Cancelled (the gateway stopped): left "building", so the next gateway starts it again.
            entry["ended_at"] = utc_now_iso()
            self._save(program_id, target_id, entry)
            self.store.append_event("seed_done", {"target_id": target_id, "status": entry["status"], "workspaces": entry["workspaces"]})

    async def _one(self, target_id: str, sandbox: dict[str, Any], src: Path, rel: str, jobs: int, logs: Path) -> tuple[int | None, bool]:
        argv = ["cargo", "test", "--workspace", "--no-run", "--jobs", str(jobs)]
        cwd = str(src / rel) if rel != "." else str(src)
        job_id = new_ulid("seed_")
        job = buildjobs.Job(
            job_id=job_id,
            target_id=target_id,
            role="seed",
            argv=argv,
            cwd=cwd,
            key=buildrunner.normalize_command(argv, str(src), cwd=cwd),
            sandbox=sandbox,
            dir=self.jobs.job_dir(job_id),
            rel_cwd=rel,
            admission_timeout_s=SEED_ADMISSION_S,
        )
        self.jobs.start(job)
        try:
            await job.task  # type: ignore[misc]
        finally:
            out, err, cut = job.output()
            logs.mkdir(parents=True, exist_ok=True)
            (logs / f"{target_id}-{rel.replace('/', '_')}-{job_id}.txt").write_text(
                f"$ (cd {rel}) {' '.join(argv)}\nexit: {job.exit_code}\n{job.message}\n--- stdout ---\n{out}\n--- stderr ---\n{err}\n"
                + ("[output cut]\n" if cut else ""),
                encoding="utf-8",
            )
            self.jobs.drop(job)
        return job.exit_code, bool(job.result and job.result.oom_killed)

    async def prepare_role_folder(self, job: buildjobs.Job, touch: Callable[[], None]) -> None:
        """A role's first build starts from a copy of the seed, after waiting for a seed still building. A folder
        with the marker, or already used without it, is left as it is. Every build first tops up the role's cache
        from the program cache if a seed has changed it since."""
        folder = Path(str(job.sandbox["cargoTargetDir"]))
        program_id = folder.parent.name
        lock = self._folder_locks.setdefault(str(folder), asyncio.Lock())
        async with lock:
            folder.mkdir(parents=True, exist_ok=True)
            marker = folder / MARKER
            fresh = not marker.exists() and not any(folder.iterdir())
            if not fresh and not marker.exists():
                marker.write_text(json.dumps({"seeded": False, "at": utc_now_iso()}) + "\n", encoding="utf-8")
            if fresh and self.building(program_id):
                job.note("waiting for the seed build: Hackbot builds the untouched target's dependencies once, for every agent")
                while self.building(program_id):
                    touch()
                    await asyncio.sleep(WAIT_POLL_S)
            if job.sandbox.get("cacheDir"):
                err = await asyncio.to_thread(sync_role_cache, self.config.var_dir, program_id, Path(str(job.sandbox["cacheDir"])))
                if err:
                    self.store.append_event("role_cache_copy_failed", {"folder": str(job.sandbox["cacheDir"]), "error": err})
                    job.note("couldn't copy the program cache into this role's cache; missing downloads are fetched again")
            if not fresh:
                return
            seed = folder.parent / "seed"
            if not seed.is_dir() or not any(seed.iterdir()):
                return
            proc = await asyncio.create_subprocess_exec(*COPY, "--", f"{seed}/.", f"{folder}/",
                                                        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
            try:
                _, err = await proc.communicate()
            except BaseException:
                proc.kill()
                await asyncio.shield(proc.wait())
                await asyncio.to_thread(_empty, folder)
                raise
            if proc.returncode != 0:
                await asyncio.to_thread(_empty, folder)  # it was empty before the copy
                self.store.append_event("seed_copy_failed", {"folder": str(folder), "error": err.decode(errors="replace")[-500:]})
                job.note("couldn't copy the seed build; this build starts from an empty build folder")
                return
            marker.write_text(json.dumps({"seeded": True, "at": utc_now_iso()}) + "\n", encoding="utf-8")
            job.note("this build folder starts from a copy of the seed build: the dependencies are already compiled")
