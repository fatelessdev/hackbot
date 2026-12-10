"""Work folders of agents 2, 3 and 4, their per-repository change sets, and the test-only check (spec §3.6).

Paths in, results out; no store access.

Every git command here runs against a private, throw-away git dir (`_View`), never the repository's own: the
work folder's `.git` is writable by the agent, and its config could name filters, an fsmonitor, hooks or an
external diff that the host would otherwise run. The private git dir has an empty config, no hooks, an index
built from the recorded commit, the base repository's `info/exclude`, and the base repository's objects as an
alternate (so objects git writes, such as the empty blob of `git add -N`, land in the throw-away dir and the
target's `.git` is never written). Pass `source_path` to `capture`, `change_set_hash` and
`test_only_violations` to take the baseline (objects and `info/exclude`) from the read-only target instead of
the agent-writable copy.

The change set is "working tree versus the recorded commit": the result doesn't depend on what the agent did to
its own index, branches or commits. That is the spec's `git add -A -N` + `git diff --binary <sha>`, done in the
private index.

Repository keys follow `targets.commit_shas_json`: paths relative to the target, `""` (or `"."`) for a
repository at the target root.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import quote, unquote

from hackbot.core.git_safe import SAFE_GIT_ARGS, git_env as _git_env

__all__ = [
    "ApplyResult",
    "ChangeSet",
    "DELTA_MANIFEST_NAME",
    "FileChange",
    "Patch",
    "Violation",
    "WorkcopyError",
    "apply",
    "capture",
    "change_set_hash",
    "diff_commits",
    "dry_run",
    "head_shas",
    "is_test_path",
    "load_patches",
    "patch_file_name",
    "refresh",
    "remove",
    "repos",
    "rust_product_changes",
    "test_only_violations",
    "EMPTY_CHANGE_SET_HASH",
]

GIT_TIMEOUT = 900


class WorkcopyError(RuntimeError):
    pass


@dataclass(frozen=True)
class FileChange:
    path: str  # relative to its repository, posix
    status: str  # git's letter: A (new), M (modified), D (deleted), T (type change)


@dataclass(frozen=True)
class Patch:
    repo: str  # "" for the target root
    path: Path


@dataclass(frozen=True)
class ChangeSet:
    patches: list[Patch]
    changes: dict[str, list[FileChange]]  # only repositories with changes
    hash: str


class ApplyResult(NamedTuple):
    repo: str
    ok: bool
    error: str


class Violation(NamedTuple):
    file: str  # relative to the work folder
    line: int  # 1-based; line of the new file unless `why` says "of the original"
    why: str


EMPTY_CHANGE_SET_HASH = hashlib.sha256(b"").hexdigest()
DELTA_MANIFEST_NAME = "delta-manifest.json"


# --------------------------------------------------------------------------------------------- paths & folders


def _norm_repo(key: str) -> str:
    return "" if key in ("", ".") else Path(key).as_posix().strip("/")


def _join(repo: str, path: str) -> str:
    return path if not repo else f"{repo}/{path}"


def _under(child: Path, parent: Path) -> bool:
    return child != parent and parent in child.parents


def _checked_folder(work_folder: str | Path, work_root: str | Path) -> Path:
    """The real path of `work_folder`, refusing anything that isn't strictly inside `work_root` or is a symlink."""
    root = Path(os.path.realpath(work_root))
    if root == Path(root.anchor):
        raise WorkcopyError(f"refusing work root {root}: it is a filesystem root")
    lexical = Path(os.path.abspath(work_folder))
    if lexical.is_symlink():
        raise WorkcopyError(f"refusing {lexical}: the work folder is a symlink")
    real = Path(os.path.realpath(lexical))
    if not _under(real, root):
        raise WorkcopyError(f"refusing {lexical}: not inside the work root {root}")
    return real


def _rmtree_onexc(root: Path):
    def handler(func: Any, path: str, exc: BaseException) -> None:
        # Read-only directories (Go's module cache, `chmod -w` fixtures) stop unlinking their entries.
        parent = os.path.dirname(path)
        real_parent = Path(os.path.realpath(parent))
        if isinstance(exc, PermissionError) and not os.path.islink(parent) and _under(real_parent, root):
            os.chmod(real_parent, 0o700)
            func(path)
            return
        raise exc

    return handler


def _empty_folder(folder: Path, root: Path) -> None:
    onexc = _rmtree_onexc(root)
    with os.scandir(folder) as it:
        entries = list(it)
    for entry in entries:
        if entry.is_dir(follow_symlinks=False):
            shutil.rmtree(entry.path, onexc=onexc)
        else:
            try:
                os.unlink(entry.path)
            except PermissionError as exc:
                onexc(os.unlink, entry.path, exc)


def refresh(source_path: str | Path, work_folder: str | Path, *, work_root: str | Path) -> Path:
    """Make `work_folder` an exact copy of `source_path` (`.git` included) with `cp -a --reflink=auto`.

    The folder itself is kept (its contents are replaced), so a bind mount of that path stays valid. Refuses a
    folder outside `work_root`, a symlinked folder, and a source and work folder that contain each other. Deleting
    never follows symlinks. Returns the real path of the work folder.
    """
    folder = _checked_folder(work_folder, work_root)
    source = Path(os.path.realpath(source_path))
    if not source.is_dir():
        raise WorkcopyError(f"source {source} is not a folder")
    if source == folder or _under(folder, source) or _under(source, folder):
        raise WorkcopyError(f"refusing to copy {source} into {folder}: one contains the other")
    root = Path(os.path.realpath(work_root))
    if folder.exists():
        if not folder.is_dir():
            raise WorkcopyError(f"refusing {folder}: not a folder")
        _empty_folder(folder, root)
    else:
        folder.mkdir(parents=True)
    proc = subprocess.run(
        ["cp", "-a", "--reflink=auto", "--", f"{source}/.", f"{folder}/"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise WorkcopyError(f"copying {source} to {folder} failed: {proc.stderr.strip()[-500:]}")
    return folder


def remove(work_folder: str | Path, *, work_root: str | Path) -> bool:
    """Delete `work_folder` (same safety rules as `refresh`). False when it didn't exist."""
    lexical = Path(os.path.abspath(work_folder))
    if not lexical.exists() and not lexical.is_symlink():
        return False
    folder = _checked_folder(work_folder, work_root)
    shutil.rmtree(folder, onexc=_rmtree_onexc(Path(os.path.realpath(work_root))))
    return True


def _is_git_marker(p: Path) -> bool:
    if p.is_symlink():
        return False
    if p.is_dir():
        return (p / "HEAD").exists()
    if p.is_file():
        try:
            with open(p, "rb") as fh:
                return fh.read(8) == b"gitdir: "
        except OSError:
            return False
    return False


def repos(root: str | Path) -> list[str]:
    """Every git repository under `root` (any folder with a `.git` dir or gitfile), nested ones included.

    Paths relative to `root`, posix, sorted; `""` is the root itself. Symlinks are not followed.
    """
    base = Path(root)
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        here = Path(dirpath)
        if (".git" in dirnames or ".git" in filenames) and _is_git_marker(here / ".git"):
            rel = here.relative_to(base).as_posix()
            out.append("" if rel == "." else rel)
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
    return sorted(out)


def _resolve_head_sha(repo_dir: Path) -> str | None:
    """Resolve `HEAD^{commit}` using a throw-away `GIT_DIR` with empty config so untrusted `.git/config` is never parsed."""
    try:
        gitdir, common = _git_dirs(repo_dir)
    except (WorkcopyError, OSError):
        return None
    objects = common / "objects"
    head_file = gitdir / "HEAD"
    if not objects.is_dir() or not head_file.is_file() or head_file.is_symlink():
        return None
    with tempfile.TemporaryDirectory(prefix="hb-head-") as td:
        tmp = Path(td)
        (tmp / "objects" / "info").mkdir(parents=True)
        (tmp / "objects" / "info" / "alternates").write_text(f"{objects}\n", encoding="utf-8")
        common_refs = common / "refs"
        gitdir_refs = gitdir / "refs"
        if gitdir != common and gitdir_refs.is_dir() and not gitdir_refs.is_symlink():
            (tmp / "refs").mkdir()
            if common_refs.is_dir() and not common_refs.is_symlink():
                for entry in common_refs.iterdir():
                    (tmp / "refs" / entry.name).symlink_to(entry)
            for entry in gitdir_refs.iterdir():
                dest = tmp / "refs" / entry.name
                if dest.exists() or dest.is_symlink():
                    dest.unlink()
                dest.symlink_to(entry)
        elif common_refs.is_dir() and not common_refs.is_symlink():
            (tmp / "refs").symlink_to(common_refs)
        else:
            (tmp / "refs").mkdir()
        packed_refs = common / "packed-refs"
        if packed_refs.is_file() and not packed_refs.is_symlink():
            (tmp / "packed-refs").symlink_to(packed_refs)
        fmt = _object_format(common)
        cfg = "[core]\n\trepositoryformatversion = %d\n\tbare = true\n" % (1 if fmt else 0)
        if fmt:
            cfg += f"[extensions]\n\tobjectformat = {fmt}\n"
        (tmp / "config").write_text(cfg, encoding="utf-8")
        try:
            (tmp / "HEAD").write_bytes(head_file.read_bytes())
        except OSError:
            return None
        env = _git_env()
        env["GIT_DIR"] = str(tmp)
        done = subprocess.run(
            ["git", *_SAFE_ARGS, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
            cwd=str(tmp),
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
            check=False,
        )
        if done.returncode == 0 and done.stdout.strip():
            return done.stdout.strip()
    return None


def head_shas(root: str | Path) -> dict[str, str]:
    """Each repository's HEAD commit under `root`, keyed as `repos` names them; one without a commit is left out."""
    out = {}
    for repo in repos(root):
        sha = _resolve_head_sha(Path(root) / repo)
        if sha:
            out[repo] = sha
    return out


def _commit_exists(repo_dir: Path, sha: str) -> bool:
    proc = subprocess.run(
        ["git", *_SAFE_ARGS, "-C", str(repo_dir), "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}"],
        capture_output=True, text=True, env=_git_env(), timeout=60, check=False,
    )
    return proc.returncode == 0 and bool(proc.stdout.strip())


def diff_commits(
    root: str | Path,
    prior_shas: Mapping[str, str],
    current_shas: Mapping[str, str],
) -> dict[str, Any]:
    """Read-only git diff between `prior_shas` and `current_shas` per repository under `root`.

    Returns a structured delta manifest:
    - `unchanged` repos contribute zero files.
    - `delta` repos list only added/copied/modified/type-changed paths (excluding nested repos).
    - Newly added repos or repos whose prior commit is missing/unreachable fail open with `mode="full"`.
    """
    base = Path(root)
    prior = {_norm_repo(k): str(v).strip() for k, v in prior_shas.items() if str(v).strip()}
    current = {_norm_repo(k): str(v).strip() for k, v in current_shas.items() if str(v).strip()}
    all_repos = set(repos(base)) | set(current) | set(prior)

    changed_target_files: set[str] = set()
    full_coverage_repos: list[str] = []
    repo_entries: dict[str, dict[str, Any]] = {}

    for repo in sorted(current):
        new_sha = current[repo]
        old_sha = prior.get(repo, "")
        repo_dir = base / repo

        if old_sha and old_sha == new_sha:
            repo_entries[repo] = {
                "old_sha": old_sha,
                "new_sha": new_sha,
                "mode": "unchanged",
                "changed_files": [],
            }
            continue

        if not old_sha:
            full_coverage_repos.append(repo)
            repo_entries[repo] = {
                "old_sha": None,
                "new_sha": new_sha,
                "mode": "full",
                "changed_files": [],
                "fallback_reason": "new_repo",
            }
            continue

        if not repo_dir.is_dir() or not _commit_exists(repo_dir, old_sha) or not _commit_exists(repo_dir, new_sha):
            full_coverage_repos.append(repo)
            repo_entries[repo] = {
                "old_sha": old_sha,
                "new_sha": new_sha,
                "mode": "full",
                "changed_files": [],
                "fallback_reason": "prior_commit_unreachable",
            }
            continue

        excl = _excludes(repo, all_repos)
        proc = subprocess.run(
            [
                "git", *_SAFE_ARGS, "-C", str(repo_dir),
                "diff", "--name-status", "-z", "--diff-filter=ACMT",
                "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv",
                "--ignore-submodules=all",
                old_sha, new_sha, "--", ".", *excl,
            ],
            capture_output=True, env=_git_env(), timeout=GIT_TIMEOUT, check=False,
        )
        if proc.returncode != 0:
            full_coverage_repos.append(repo)
            repo_entries[repo] = {
                "old_sha": old_sha,
                "new_sha": new_sha,
                "mode": "full",
                "changed_files": [],
                "fallback_reason": "git_diff_failed",
            }
            continue

        parts = proc.stdout.split(b"\0")
        repo_changed: list[str] = []
        for i in range(0, len(parts) - 1, 2):
            if not parts[i] or not parts[i + 1]:
                continue
            rel_in_repo = parts[i + 1].decode("utf-8", "surrogateescape")
            repo_changed.append(rel_in_repo)
            changed_target_files.add(_join(repo, rel_in_repo))
        repo_changed = sorted(set(repo_changed))
        repo_entries[repo] = {
            "old_sha": old_sha,
            "new_sha": new_sha,
            "mode": "delta",
            "changed_files": repo_changed,
        }

    return {
        "version": 1,
        "prior_commit_shas": prior,
        "commit_shas": current,
        "changed_files": sorted(changed_target_files),
        "full_coverage_repos": sorted(set(full_coverage_repos)),
        "repos": repo_entries,
    }


def patch_file_name(repo: str) -> str:
    repo = _norm_repo(repo)
    return ("%2E" if repo == "" else quote(repo, safe="-_.")) + ".patch"


def load_patches(out_dir: str | Path) -> list[Patch]:
    """The patches `capture` wrote into `out_dir` (a `verdicts.change_set_dir`)."""
    d = Path(out_dir)
    if not d.is_dir():
        return []
    found = []
    for p in sorted(d.glob("*.patch")):
        repo = unquote(p.name[: -len(".patch")])
        found.append(Patch(_norm_repo(repo), p))
    return found


# --------------------------------------------------------------------------------------------- private git view


_SAFE_ARGS = list(SAFE_GIT_ARGS)


def _git_dirs(repo_dir: Path) -> tuple[Path, Path]:
    """(git dir, common dir) of a worktree, read without running git."""
    dot = repo_dir / ".git"
    if dot.is_dir() and not dot.is_symlink():
        gitdir = dot
    elif dot.is_file() and not dot.is_symlink():
        text = dot.read_text(encoding="utf-8", errors="replace").strip()
        if not text.startswith("gitdir:"):
            raise WorkcopyError(f"{repo_dir}: .git file has no gitdir")
        gitdir = (repo_dir / text[len("gitdir:"):].strip()).resolve()
    else:
        raise WorkcopyError(f"{repo_dir}: not a git repository")
    common = gitdir
    cd = gitdir / "commondir"
    if cd.is_file():
        common = (gitdir / cd.read_text(encoding="utf-8").strip()).resolve()
    return gitdir, common


def _object_format(common: Path) -> str | None:
    cfg = common / "config"
    if not cfg.is_file() or cfg.is_symlink():
        return None
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "config", "--no-includes", "--file", str(cfg), "--get", "extensions.objectformat"],
        capture_output=True, text=True, env=_git_env(), check=False,
    )
    value = proc.stdout.strip()
    return value or None


class _View:
    def __init__(self, tmp: Path, worktree: Path | None, label: str) -> None:
        self.tmp = tmp
        self.worktree = worktree
        self.label = label
        self.env = _git_env()
        self.env["GIT_DIR"] = str(tmp)
        if worktree is not None:
            self.env["GIT_WORK_TREE"] = str(worktree)

    def run(self, *args: str, input: bytes | None = None, check: bool = True,
            extra_env: Mapping[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        try:
            proc = subprocess.run(
                ["git", *_SAFE_ARGS, *args], cwd=str(self.worktree or self.tmp), input=input,
                capture_output=True, env=env, timeout=GIT_TIMEOUT, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise WorkcopyError(f"{self.label}: git {args[0]} timed out") from exc
        if check and proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip()[-600:]
            raise WorkcopyError(f"{self.label}: git {args[0]} failed: {err}")
        return proc


@contextmanager
def _view(base_repo: Path, sha: str | None, worktree: Path | None, label: str) -> Iterator[_View]:
    """A throw-away git dir using `base_repo`'s objects and `info/exclude`, index = `sha`'s tree (if given)."""
    _gitdir, common = _git_dirs(base_repo)
    objects = common / "objects"
    if not objects.is_dir():
        raise WorkcopyError(f"{label}: {base_repo} has no object store")
    with tempfile.TemporaryDirectory(prefix="hb-wc-") as td:
        tmp = Path(td)
        (tmp / "refs").mkdir()
        (tmp / "objects" / "info").mkdir(parents=True)
        (tmp / "objects" / "info" / "alternates").write_text(f"{objects}\n", encoding="utf-8")
        (tmp / "info").mkdir()
        exclude = common / "info" / "exclude"
        if exclude.is_file() and not exclude.is_symlink():
            shutil.copyfile(exclude, tmp / "info" / "exclude")
        fmt = _object_format(common)
        cfg = "[core]\n\trepositoryformatversion = %d\n\tbare = false\n" % (1 if fmt else 0)
        if fmt:
            cfg += f"[extensions]\n\tobjectformat = {fmt}\n"
        (tmp / "config").write_text(cfg, encoding="utf-8")
        (tmp / "HEAD").write_text((sha or "ref: refs/heads/unborn") + "\n", encoding="utf-8")
        v = _View(tmp, worktree, label)
        if sha:
            proc = v.run("read-tree", sha, check=False)
            if proc.returncode != 0:
                raise WorkcopyError(f"{label}: recorded commit {sha} not found in {base_repo}")
        yield v


def _excludes(repo: str, all_repos: Iterable[str]) -> list[str]:
    """Pathspecs that keep nested repositories (and their gitlinks) out of `repo`'s diff."""
    out = []
    for other in sorted(set(all_repos)):
        if other == repo:
            continue
        if repo == "":
            rel = other
        elif other.startswith(repo + "/"):
            rel = other[len(repo) + 1:]
        else:
            continue
        out.append(f":(exclude,literal){rel}")
    return out


def _diff_repo(v: _View, sha: str, excl: list[str], *, names: bool) -> tuple[bytes, list[FileChange]]:
    others = v.run("ls-files", "-z", "--others", "--exclude-standard", "--", ".", *excl).stdout
    if others:
        v.run("add", "-N", "--pathspec-from-file=-", "--pathspec-file-nul", input=others,
              extra_env={"GIT_LITERAL_PATHSPECS": "1"})
    v.run("update-index", "-q", "--refresh", check=False)
    common = ["--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all"]
    patch = v.run("diff", "--binary", "--full-index", *common, sha, "--", ".", *excl).stdout
    files: list[FileChange] = []
    if names and patch:
        raw = v.run("diff", "--name-status", "-z", *common, sha, "--", ".", *excl).stdout
        parts = raw.split(b"\0")
        for i in range(0, len(parts) - 1, 2):
            status = parts[i].decode()[:1]
            files.append(FileChange(parts[i + 1].decode("utf-8", "surrogateescape"), status))
    return patch, files


def _base_repo(work_folder: Path, source_path: str | Path | None, repo: str) -> Path:
    return (Path(source_path) if source_path is not None else work_folder) / repo


def _iter_repo_diffs(work_folder: Path, commit_shas: Mapping[str, str], source_path: str | Path | None,
                     *, names: bool) -> Iterator[tuple[str, bytes, list[FileChange]]]:
    shas = {_norm_repo(k): v for k, v in commit_shas.items()}
    all_repos = set(repos(work_folder)) | set(shas)
    for repo in sorted(shas):
        tree = work_folder / repo
        if not tree.is_dir():
            yield repo, b"", []
            continue
        label = repo or "(target root)"
        with _view(_base_repo(work_folder, source_path, repo), shas[repo], tree, label) as v:
            patch, files = _diff_repo(v, shas[repo], _excludes(repo, all_repos), names=names)
        yield repo, patch, files


def _hash_update(h: Any, repo: str, patch: bytes, missing: bool) -> None:
    if missing:
        h.update(b"missing\0" + repo.encode() + b"\0")
    elif patch:
        h.update(repo.encode() + b"\0" + str(len(patch)).encode() + b"\0" + patch)


def capture(work_folder: str | Path, commit_shas: Mapping[str, str], out_dir: str | Path, *,
            source_path: str | Path | None = None) -> ChangeSet:
    """Save one patch per changed repository into `out_dir` (`<escaped repo>.patch`, paths relative to the repo).

    Stale `*.patch` files in `out_dir` are removed first. New files are included; files ignored by the
    repository's own `.gitignore`/`info/exclude` and the contents of nested repositories are not.
    """
    work = Path(work_folder)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.patch"):
        old.unlink()
    h = hashlib.sha256()
    patches: list[Patch] = []
    changes: dict[str, list[FileChange]] = {}
    for repo, patch, files in _iter_repo_diffs(work, commit_shas, source_path, names=True):
        _hash_update(h, repo, patch, not (work / repo).is_dir())
        if not patch:
            continue
        p = out / patch_file_name(repo)
        p.write_bytes(patch)
        patches.append(Patch(repo, p))
        changes[repo] = files
    return ChangeSet(patches, changes, h.hexdigest())


def change_set_hash(work_folder: str | Path, commit_shas: Mapping[str, str], *,
                    source_path: str | Path | None = None) -> str:
    """The hash `capture` would return now, without writing patches. `EMPTY_CHANGE_SET_HASH` when nothing changed."""
    work = Path(work_folder)
    h = hashlib.sha256()
    for repo, patch, _files in _iter_repo_diffs(work, commit_shas, source_path, names=False):
        _hash_update(h, repo, patch, not (work / repo).is_dir())
    return h.hexdigest()


def dry_run(source_path: str | Path, commit_shas: Mapping[str, str], patches: Sequence[Patch]) -> list[ApplyResult]:
    """`git apply --check` of each patch against the recorded commit of the read-only target.

    Checked against the commit's tree in a private index (`--cached`), so no checkout is needed and the target is
    never written.
    """
    shas = {_norm_repo(k): v for k, v in commit_shas.items()}
    results = []
    for p in patches:
        repo = _norm_repo(p.repo)
        if repo not in shas:
            results.append(ApplyResult(repo, False, "repository has no recorded commit"))
            continue
        try:
            with _view(Path(source_path) / repo, shas[repo], None, repo or "(target root)") as v:
                proc = v.run("apply", "--check", "--cached", "--whitespace=nowarn", str(Path(p.path).resolve()),
                             check=False)
        except WorkcopyError as exc:
            results.append(ApplyResult(repo, False, str(exc)))
            continue
        err = proc.stderr.decode("utf-8", "replace").strip()
        results.append(ApplyResult(repo, proc.returncode == 0, "" if proc.returncode == 0 else err[-800:]))
    return results


def apply(work_folder: str | Path, patches: Sequence[Patch]) -> list[ApplyResult]:
    """`git apply` each patch into its repository of a freshly refreshed work folder (each patch all-or-nothing)."""
    work = Path(work_folder)
    results = []
    for p in patches:
        repo = _norm_repo(p.repo)
        tree = work / repo
        inside = repo == "" or _under(Path(os.path.realpath(tree)), Path(os.path.realpath(work)))
        if not tree.is_dir() or not inside:
            results.append(ApplyResult(repo, False, "repository not in the work folder"))
            continue
        try:
            with _view(tree, None, tree, repo or "(target root)") as v:
                proc = v.run("apply", "--whitespace=nowarn", str(Path(p.path).resolve()), check=False)
        except WorkcopyError as exc:
            results.append(ApplyResult(repo, False, str(exc)))
            continue
        err = proc.stderr.decode("utf-8", "replace").strip()
        results.append(ApplyResult(repo, proc.returncode == 0, "" if proc.returncode == 0 else err[-800:]))
    return results


# --------------------------------------------------------------------------------------------- test paths

# A path is a test path when any of its parent folders is one of these (any language)...
_TEST_DIRS = frozenset({"tests", "test", "testdata", "__tests__", "__mocks__", "__snapshots__", "__fixtures__"})
# ...or, only for JS/TS/Ruby sources and fixture formats, `spec/` or `specs/` (Rust and Go code often has
# product crates or packages named `spec`).
_SPEC_DIRS = frozenset({"spec", "specs"})
_JS_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")
_SPEC_DIR_EXTS = _JS_EXTS + (".rb", ".json", ".snap", ".yml", ".yaml")
# ...or its file name matches one of these.
_TEST_NAME_RES = [
    re.compile(r".+_test\.go"),  # Go
    re.compile(r".+\.t\.sol"),  # Foundry
    re.compile(r"(test_.+|.+_test|tests|conftest)\.py"),  # Python (pytest, unittest, Django tests.py)
    re.compile(r".+\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs|mts|cts)"),  # Jest/Vitest/Mocha
    re.compile(r".+_(spec|test)\.rb"),  # Ruby
    re.compile(r"(tests?|.+_tests?)\.rs"),  # Rust module files declared with `#[cfg(test)] mod tests;`
]


def is_test_path(path: str) -> bool:
    """True when a repository-relative path is a test file by location or name (documented above)."""
    parts = Path(path).as_posix().split("/")
    name = parts[-1]
    dirs = [d.lower() for d in parts[:-1]]
    if any(d in _TEST_DIRS for d in dirs):
        return True
    if any(d in _SPEC_DIRS for d in dirs) and name.lower().endswith(_SPEC_DIR_EXTS):
        return True
    return any(r.fullmatch(name) for r in _TEST_NAME_RES)


# --------------------------------------------------------------------------------------------- Rust


class _Tok(NamedTuple):
    kind: str  # ident, lifetime, lit, punct, comment
    text: str
    line: int


_PUNCT3 = ("<<=", ">>=", "...", "..=")
_PUNCT2 = ("::", "->", "=>", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=",
           "<<", ">>", "..")
_RAW_STR = re.compile(r'(?:b|c)?r(#*)"')
_OPEN = {"(": ")", "[": "]", "{": "}"}
_CLOSE = frozenset(_OPEN.values())


def _ident_char(c: str) -> bool:
    return c == "_" or c.isalnum()


def _rust_tokens(src: str) -> list[_Tok]:
    """Rust tokens with their start line. Strings, raw strings, chars, lifetimes and nested comments are whole
    tokens, so braces inside them don't count."""
    toks: list[_Tok] = []
    n = len(src)
    i = 0
    line = 1
    if src.startswith("#!") and not src.startswith("#!["):
        j = src.find("\n")
        i = n if j < 0 else j

    def add(kind: str, j: int) -> None:
        nonlocal i, line
        text = src[i:j]
        toks.append(_Tok(kind, text, line))
        line += text.count("\n")
        i = j

    def quoted(j: int, quote_char: str) -> int:
        while j < n:
            if src[j] == "\\":
                j += 2
            elif src[j] == quote_char:
                return j + 1
            else:
                j += 1
        return n

    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c.isspace():
            i += 1
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            add("comment", n if j < 0 else j)
            continue
        if src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            add("comment", j)
            continue
        m = _RAW_STR.match(src, i)
        if m:
            close = '"' + m.group(1)
            j = src.find(close, m.end())
            add("lit", n if j < 0 else j + len(close))
            continue
        if c in "bc" and i + 1 < n and src[i + 1] == '"':
            add("lit", quoted(i + 2, '"'))
            continue
        if c == '"':
            add("lit", quoted(i + 1, '"'))
            continue
        if c == "b" and i + 1 < n and src[i + 1] == "'":
            add("lit", quoted(i + 2, "'"))
            continue
        if c == "'":
            if i + 1 < n and src[i + 1] == "\\":
                add("lit", quoted(i + 1, "'"))
                continue
            if i + 2 < n and src[i + 2] == "'":
                add("lit", i + 3)
                continue
            j = i + 1
            while j < n and _ident_char(src[j]):
                j += 1
            add("lifetime" if j > i + 1 else "punct", max(j, i + 1))
            continue
        if src.startswith("r#", i) and i + 2 < n and (src[i + 2].isalpha() or src[i + 2] == "_"):
            j = i + 2
            while j < n and _ident_char(src[j]):
                j += 1
            add("ident", j)
            continue
        if c.isdigit():
            j = i + 1
            while j < n and _ident_char(src[j]):
                j += 1
            if j + 1 < n and src[j] == "." and src[j + 1].isdigit():
                j += 1
                while j < n and _ident_char(src[j]):
                    j += 1
            add("lit", j)
            continue
        if _ident_char(c):
            j = i + 1
            while j < n and _ident_char(src[j]):
                j += 1
            add("ident", j)
            continue
        for p in _PUNCT3 + _PUNCT2:
            if src.startswith(p, i):
                add("punct", i + len(p))
                break
        else:
            add("punct", i + 1)
    return toks


def _match(toks: Sequence[_Tok], k: int) -> int:
    """Index of the bracket closing the one at `k` (last index when unbalanced)."""
    stack = []
    for idx in range(k, len(toks)):
        t = toks[idx].text
        if toks[idx].kind != "punct":
            continue
        if t in _OPEN:
            stack.append(_OPEN[t])
        elif t in _CLOSE and stack:
            stack.pop()
            if not stack:
                return idx
    return len(toks) - 1


def _cfg_test_only(toks: Sequence[_Tok]) -> bool:
    """Whether a `cfg(...)` predicate can only hold in test builds: `test`, `all(.., test, ..)`, `any` of such."""
    pos = 0

    def pred() -> bool:
        nonlocal pos
        if pos >= len(toks) or toks[pos].kind != "ident":
            raise ValueError
        name = toks[pos].text
        pos += 1
        if pos < len(toks) and toks[pos].text == "(":
            pos += 1
            args = []
            while pos < len(toks) and toks[pos].text != ")":
                args.append(pred())
                if pos < len(toks) and toks[pos].text == ",":
                    pos += 1
            if pos >= len(toks):
                raise ValueError
            pos += 1
            if name == "all":
                return any(args)
            if name == "any":
                return bool(args) and all(args)
            return False
        if pos < len(toks) and toks[pos].text == "=":
            pos += 2
            return False
        return name == "test"

    try:
        return pred() and pos == len(toks)
    except ValueError:
        return False


def _is_test_attr(body: Sequence[_Tok]) -> bool:
    texts = [t.text for t in body]
    if texts == ["test"]:
        return True
    return len(texts) >= 4 and texts[0] == "cfg" and texts[1] == "(" and texts[-1] == ")" and \
        _match(body, 1) == len(body) - 1 and _cfg_test_only(body[2:-1])


_BRACE_ITEMS = frozenset({"fn", "mod", "impl", "struct", "enum", "union", "trait"})
_SEMI_ITEMS = frozenset({"use", "const", "static", "type", "let"})
_QUALIFIERS = frozenset({"unsafe", "async", "default", "safe"})


def _item_end(t: Sequence[_Tok], j: int) -> int:
    """Last token index of the item (or statement, field, arm) starting at `j`. Errs on the short side: a token
    left outside the item is judged as product code, never the other way round."""
    n = len(t)
    k = j
    while k < n:
        x = t[k].text
        nxt = t[k + 1].text if k + 1 < n else ""
        if x == "pub":
            k = _match(t, k + 1) + 1 if nxt == "(" else k + 1
        elif x in _QUALIFIERS or (x == "const" and nxt in ("fn", "unsafe", "async", "extern")):
            k += 1
        elif x == "extern" and k + 1 < n and t[k + 1].kind == "lit":
            k += 2
        else:
            break
    if k >= n:
        return n - 1
    kw = t[k].text
    if kw in _BRACE_ITEMS or (kw == "{" and k > j):
        rule = "brace"
    elif kw in _SEMI_ITEMS or (kw == "extern" and k + 1 < n and t[k + 1].text == "crate"):
        rule = "semi"
    elif t[k].kind == "ident" and k + 1 < n and t[k + 1].text == "!":
        rule = "macro"
    else:
        rule = "expr"

    def after_block(close: int) -> int:
        if close + 1 < n and t[close + 1].text in ((";",) if rule != "expr" else (";", ",")):
            return close + 1
        return close

    depth = 0
    idx = j
    while idx < n:
        tok = t[idx]
        x = tok.text if tok.kind == "punct" else None
        if x in _OPEN:
            if depth == 0 and (x == "{" and rule in ("brace", "expr") or rule == "macro" and idx > k + 1):
                close = _match(t, idx)
                if rule == "brace":
                    return close
                if rule == "macro" and x != "{":
                    return close + 1 if close + 1 < n and t[close + 1].text == ";" else close
                return after_block(close)
            depth += 1
        elif x in _CLOSE:
            if depth == 0:
                return idx - 1
            depth -= 1
        elif depth == 0 and (x == ";" or (x == "," and rule == "expr")):
            return idx
        idx += 1
    return n - 1


def _test_ranges(t: Sequence[_Tok]) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    n = len(t)
    top = True
    i = 0
    while i < n:
        if t[i].text == "#" and i + 2 < n and t[i + 1].text == "!" and t[i + 2].text == "[":
            end = _match(t, i + 2)
            if top and _is_test_attr(t[i + 3:end]):
                return [(0, n - 1)]
            i = end + 1
            continue
        top = False
        if t[i].text == "#" and i + 1 < n and t[i + 1].text == "[":
            start, j, test = i, i, False
            while j + 1 < n and t[j].text == "#" and t[j + 1].text == "[":
                end = _match(t, j + 1)
                test = test or _is_test_attr(t[j + 2:end])
                j = end + 1
            if test and j < n:
                end = _item_end(t, j)
                ranges.append((start, end))
                i = end + 1
                continue
            i = j
            continue
        i += 1
    return ranges


def _split_tokens(src: str) -> tuple[list[_Tok], list[bool]]:
    """Non-comment tokens and, for each, whether it is product code (outside every test item)."""
    toks = [x for x in _rust_tokens(src) if x.kind != "comment"]
    product = [True] * len(toks)
    for a, b in _test_ranges(toks):
        for k in range(a, b + 1):
            product[k] = False
    return toks, product


def _by_line(toks: Sequence[_Tok]) -> list[tuple[int, str]]:
    lines: dict[int, list[str]] = {}
    for x in toks:
        lines.setdefault(x.line, []).append(x.text)
    return [(ln, " ".join(texts)) for ln, texts in sorted(lines.items())]


def _clip(s: str) -> str:
    s = s.replace("\n", "\\n")
    return s if len(s) <= 70 else s[:67] + "..."


def rust_product_changes(old: str, new: str, *, limit: int = 5) -> list[tuple[int, str]]:
    """(line, why) for every change to a Rust file outside `#[cfg(test)]`/`#[test]` items, judged on whole files.

    Both versions are reduced to their product tokens (comments and test items removed); the file is test-only
    exactly when those token sequences are equal. Any difference is a product change: added or changed code
    outside test items, deleted or commented-out product code, a test attribute added to or removed from existing
    code, or a test item's braces moved over product code. Lines are new-file lines; deletions also name the line
    of the original. Empty when test-only.
    """
    old_toks, old_prod = _split_tokens(old)
    new_toks, new_prod = _split_tokens(new)
    a = [x for x, p in zip(old_toks, old_prod) if p]
    b = [x for x, p in zip(new_toks, new_prod) if p]
    if [x.text for x in a] == [x.text for x in b]:
        return []
    al, bl = _by_line(a), _by_line(b)
    test_lines_new = _by_line([x for x, p in zip(new_toks, new_prod) if not p])
    out: list[tuple[int, str]] = []
    ops = difflib.SequenceMatcher(None, [t for _l, t in al], [t for _l, t in bl], autojunk=False).get_opcodes()
    changes = [op for op in ops if op[0] != "equal"]
    if not changes:  # same lines, different token boundaries across lines
        return [(b[0].line if b else 1, "changes product code outside #[cfg(test)]")]
    prev_old = prev_new = 0
    for tag, i1, i2, j1, j2 in ops:
        if tag == "equal":
            prev_old, prev_new = al[i2 - 1][0], bl[j2 - 1][0]
            continue
        if len(out) >= limit:
            break
        if tag == "delete":
            old_line, text = al[i1]
            moved = next((ln for ln, t in test_lines_new if t == text and ln > prev_new), None)
            if moved is not None:
                out.append((moved, f"turns product code into test-only code: `{_clip(text)}` "
                                   f"(line {old_line} of the original)"))
            else:
                out.append((max(1, prev_new + old_line - prev_old),
                            f"removes product code (line {old_line} of the original: `{_clip(text)}`)"))
        else:
            verb = "adds" if tag == "insert" else "changes"
            out.append((bl[j1][0], f"{verb} product code outside #[cfg(test)]: `{_clip(bl[j1][1])}`"))
    if len(changes) > limit:
        out.append((out[-1][0], f"and {len(changes) - limit} more product changes in this file"))
    return out


# --------------------------------------------------------------------------------------------- manifests

_DEV_KEYS = ("dev-dependencies", "dev_dependencies")
_PRODUCT_DEP_KEYS = ("dependencies", "build-dependencies", "build_dependencies")
_MISSING = object()


def _toml_split(key: str) -> tuple[str, ...]:
    parts = re.findall(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^.\s]+', key)
    return tuple(p[1:-1] if p[:1] in "\"'" else p for p in parts)


_HEADER = re.compile(r"^\[\[?\s*(.+?)\s*\]\]?\s*(#.*)?$")
_KEY = re.compile(r"""^((?:"[^"]*"|'[^']*'|[A-Za-z0-9_\-]+)(?:\s*\.\s*(?:"[^"]*"|'[^']*'|[A-Za-z0-9_\-]+))*)\s*=""")


def _toml_lines(text: str) -> dict[tuple[str, ...], int]:
    idx: dict[tuple[str, ...], int] = {}
    section: tuple[str, ...] = ()
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = _HEADER.match(s)
        if m:
            section = _toml_split(m.group(1))
            idx.setdefault(section, ln)
            continue
        m = _KEY.match(s)
        if m:
            idx.setdefault(section + _toml_split(m.group(1)), ln)
    return idx


def _line_for(path: Sequence[str], new_idx: Mapping[tuple[str, ...], int],
              old_idx: Mapping[tuple[str, ...], int]) -> tuple[int, bool]:
    for k in range(len(path), 0, -1):
        if tuple(path[:k]) in new_idx:
            return new_idx[tuple(path[:k])], False
        if tuple(path[:k]) in old_idx:
            return old_idx[tuple(path[:k])], True
    return 1, False


def _diff_paths(a: Any, b: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            x, y = a.get(k, _MISSING), b.get(k, _MISSING)
            if x != y:
                yield from _diff_paths(x, y, path + (k,))
    elif a != b:
        yield path


def _strip_cargo(d: Mapping[str, Any], old: Mapping[str, Any] | None) -> dict[str, Any]:
    out = {k: v for k, v in d.items() if k not in _DEV_KEYS and k != "test"}
    if isinstance(out.get("target"), dict):
        targets = {}
        for cfg, table in out["target"].items():
            if isinstance(table, dict):
                table = {k: v for k, v in table.items() if k not in _DEV_KEYS}
                if not table:
                    continue
            targets[cfg] = table
        if targets:
            out["target"] = targets
        else:
            out.pop("target")
    if old is not None and isinstance(out.get("workspace"), dict) and isinstance(out["workspace"].get("dependencies"), dict):
        old_ws = old.get("workspace", {}).get("dependencies", {}) if isinstance(old.get("workspace"), dict) else {}
        ws = dict(out["workspace"])
        ws["dependencies"] = {k: v for k, v in ws["dependencies"].items() if k in old_ws}
        if not ws["dependencies"] and "dependencies" not in old.get("workspace", {}):
            ws.pop("dependencies")
        out["workspace"] = ws
    return out


def _dev_tables(d: Mapping[str, Any]) -> Iterator[tuple[tuple[str, ...], Mapping[str, Any]]]:
    for k in _DEV_KEYS:
        if isinstance(d.get(k), dict):
            yield (k,), d[k]
    for cfg, table in (d.get("target") or {}).items():
        if isinstance(table, dict):
            for k in _DEV_KEYS:
                if isinstance(table.get(k), dict):
                    yield ("target", cfg, k), table[k]


def _product_dep_names(d: Mapping[str, Any]) -> set[str]:
    names: set[str] = set()
    tables = [d.get(k) for k in _PRODUCT_DEP_KEYS]
    for table in (d.get("target") or {}).values():
        if isinstance(table, dict):
            tables += [table.get(k) for k in _PRODUCT_DEP_KEYS]
    for table in tables:
        if isinstance(table, dict):
            for name, spec in table.items():
                names.add(spec.get("package", name) if isinstance(spec, dict) else name)
    pkg = d.get("package")
    if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
        names.add(pkg["name"])
    return names


def _cargo_toml_violations(old_text: str | None, new_text: str | None) -> list[tuple[int, str]]:
    if new_text is None:
        return [(1, "Cargo.toml deleted")]
    try:
        new = tomllib.loads(new_text)
    except tomllib.TOMLDecodeError as exc:
        return [(getattr(exc, "lineno", 1) or 1, f"Cargo.toml doesn't parse: {exc}")]
    try:
        old = tomllib.loads(old_text) if old_text is not None else {}
    except tomllib.TOMLDecodeError:
        old = None
    if old is None:
        return [(1, "the original Cargo.toml doesn't parse, so the change can't be judged")]
    new_idx, old_idx = _toml_lines(new_text), _toml_lines(old_text or "")
    out = []
    for path in _diff_paths(_strip_cargo(old, None), _strip_cargo(new, old)):
        line, was_old = _line_for(path, new_idx, old_idx)
        where = f" (line {line} of the original)" if was_old else ""
        out.append((1 if was_old else line,
                    f"changes `{'.'.join(path)}`{where}; only [dev-dependencies], [target.*.dev-dependencies], "
                    "[[test]] and new [workspace.dependencies] entries may change"))
    product = _product_dep_names(new)
    old_dev = {p: t for p, t in _dev_tables(old)}
    for path, table in _dev_tables(new):
        before = old_dev.get(path, {})
        for name, spec in table.items():
            if before.get(name, _MISSING) == spec or not isinstance(spec, dict) or not spec.get("features"):
                continue
            real = spec.get("package", name)
            if real in product:
                line, _ = _line_for(path + (name,), new_idx, {})
                out.append((line, f"dev-dependency `{name}` turns on features of `{real}`, which the product "
                                  "uses too, in test builds"))
    return out


def _lock_pkgs(lock: Mapping[str, Any]) -> dict[tuple[str, str, str | None], Mapping[str, Any]]:
    return {(p.get("name"), p.get("version"), p.get("source")): p for p in lock.get("package", []) if isinstance(p, dict)}


def _lock_deps(pkg: Mapping[str, Any], versions: Mapping[str, list[str]]) -> set[tuple[str, str]]:
    out = set()
    for dep in pkg.get("dependencies", []):
        parts = str(dep).split()
        name = parts[0]
        if len(parts) > 1:
            ver = parts[1]
        else:
            vs = versions.get(name, [])
            ver = vs[0] if len(vs) == 1 else "?"
        out.add((name, ver))
    return out


def _lock_lines(text: str) -> dict[tuple[str, str], int]:
    idx: dict[tuple[str, str], int] = {}
    lines = text.splitlines()
    for ln, raw in enumerate(lines, 1):
        m = re.match(r'^name\s*=\s*"([^"]+)"', raw.strip())
        if m and ln < len(lines):
            v = re.match(r'^version\s*=\s*"([^"]+)"', lines[ln].strip())
            idx.setdefault((m.group(1), v.group(1) if v else ""), ln)
    return idx


def _cargo_lock_violations(old_text: str | None, new_text: str | None) -> list[tuple[int, str]]:
    if new_text is None:
        return [(1, "Cargo.lock deleted")]
    try:
        new = tomllib.loads(new_text)
        old = tomllib.loads(old_text) if old_text is not None else {}
    except tomllib.TOMLDecodeError as exc:
        return [(getattr(exc, "lineno", 1) or 1, f"Cargo.lock doesn't parse: {exc}")]
    op, np_ = _lock_pkgs(old), _lock_pkgs(new)
    over: dict[str, list[str]] = {}
    nver: dict[str, list[str]] = {}
    for (name, ver, _s) in op:
        over.setdefault(name, []).append(ver)
    for (name, ver, _s) in np_:
        nver.setdefault(name, []).append(ver)
    old_lines, new_lines = _lock_lines(old_text or ""), _lock_lines(new_text)
    out = []
    for key, p in sorted(op.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        name, ver, source = key
        q = np_.get(key)
        if q is None:
            out.append((1, f"removes or changes the locked `{name} {ver}` (line {old_lines.get((name, ver), 1)} "
                           "of the original); only new packages may be added"))
            continue
        line = new_lines.get((name, ver), 1)
        if p.get("checksum") != q.get("checksum"):
            out.append((line, f"changes the checksum of `{name} {ver}`"))
        od, nd = _lock_deps(p, over), _lock_deps(q, nver)
        if not od <= nd:
            out.append((line, f"removes dependencies of `{name} {ver}`"))
        elif nd - od and source is not None:
            out.append((line, f"adds dependencies to the registry package `{name} {ver}` (features unified "
                              "into a product dependency)"))
        rest_p = {k: v for k, v in p.items() if k != "dependencies"}
        rest_q = {k: v for k, v in q.items() if k != "dependencies"}
        if rest_p != rest_q and p.get("checksum") == q.get("checksum"):
            out.append((line, f"changes the entry of `{name} {ver}`"))
    top_old = {k: v for k, v in old.items() if k not in ("package", "version")}
    top_new = {k: v for k, v in new.items() if k not in ("package", "version")}
    if old_text is not None and top_old != top_new:
        out.append((1, "changes Cargo.lock outside its [[package]] entries"))
    return out


_GO_BLOCK = re.compile(r"^(\w+)\s*\($")


def _go_mod_entries(text: str) -> list[tuple[str, tuple[str, ...], bool, int]]:
    """(directive, args, indirect, line) for each go.mod entry, blocks expanded."""
    out = []
    block = None
    for ln, raw in enumerate(text.splitlines(), 1):
        code, _, comment = raw.partition("//")
        indirect = comment.strip() == "indirect"
        s = code.strip()
        if not s:
            continue
        if block:
            if s == ")":
                block = None
                continue
            out.append((block, tuple(s.split()), indirect, ln))
            continue
        m = _GO_BLOCK.match(s)
        if m:
            block = m.group(1)
            continue
        parts = s.split()
        out.append((parts[0], tuple(parts[1:]), indirect, ln))
    return out


def _go_mod_violations(old_text: str | None, new_text: str | None) -> list[tuple[int, str]]:
    """New `require` lines are allowed (a module only tests import); anything else in go.mod is product."""
    if new_text is None:
        return [(1, "go.mod deleted")]
    old = _go_mod_entries(old_text or "")
    new = _go_mod_entries(new_text)
    out = []
    old_req = {e[1][0]: e for e in old if e[0] == "require" and e[1]}
    new_req = {e[1][0]: e for e in new if e[0] == "require" and e[1]}
    for mod, e in old_req.items():
        if mod not in new_req:
            out.append((1, f"removes the requirement `{mod}` (line {e[3]} of the original)"))
        elif new_req[mod][1][1:] != e[1][1:]:
            out.append((new_req[mod][3], f"changes the version of the product requirement `{mod}`"))
    old_other = Counter((e[0], e[1]) for e in old if e[0] != "require")
    new_other = Counter((e[0], e[1]) for e in new if e[0] != "require")
    if old_other != new_other:
        for e in new:
            if e[0] != "require" and old_other[(e[0], e[1])] < new_other[(e[0], e[1])]:
                out.append((e[3], f"changes the `{e[0]}` directive; only new `require` lines may be added"))
                break
        else:
            out.append((1, "removes a go.mod directive; only new `require` lines may be added"))
    return out


# --------------------------------------------------------------------------------------------- test-only check


@dataclass
class _RepoReader:
    work: Path
    repo: str
    base: Path
    sha: str
    _view_cm: Any = field(default=None)
    _v: _View | None = field(default=None)

    def old(self, path: str) -> str | None:
        if self._v is None:
            self._view_cm = _view(self.base, self.sha, None, self.repo or "(target root)")
            self._v = self._view_cm.__enter__()
        proc = self._v.run("cat-file", "blob", f"{self.sha}:{path}", check=False)
        return proc.stdout.decode("utf-8", "surrogateescape") if proc.returncode == 0 else None

    def new(self, path: str) -> tuple[str | None, str]:
        """(content or None when missing, problem) without following symlinks out of the work folder."""
        full = self.work / self.repo / path
        if full.is_symlink():
            return None, "symlink"
        if not full.exists():
            return None, ""
        real = Path(os.path.realpath(full))
        if not _under(real, Path(os.path.realpath(self.work))):
            return None, "outside the work folder"
        return real.read_bytes().decode("utf-8", "surrogateescape"), ""

    def close(self) -> None:
        if self._view_cm is not None:
            self._view_cm.__exit__(None, None, None)


def _is_ignored(work: Path, base: Path, repo: str, sha: str, rel: str) -> bool:
    try:
        with _view(base, sha, work / repo, repo or "(target root)") as v:
            return v.run("check-ignore", "-q", "--", rel, check=False).returncode == 0
    except WorkcopyError:
        return False


def test_only_violations(work_folder: str | Path, commit_shas: Mapping[str, str],
                         changes: ChangeSet | Mapping[str, Sequence[FileChange]], *,
                         source_path: str | Path | None = None) -> list[Violation]:
    """The host's backstop check before accepting `proved` (spec §3.6). Empty when the change set is test-only.

    A changed file passes when it is a test path (`is_test_path`); a Rust source file when its product tokens
    are unchanged (`rust_product_changes`); `Cargo.toml` when only dev-dependencies, `[[test]]` targets and new
    `[workspace.dependencies]` entries changed; `Cargo.lock` when the repository's Cargo.toml changes pass and no
    locked package was removed or changed (new packages only); `go.mod` when only new `require` lines were
    added; `go.sum` when the repository's go.mod changes pass. Also flags recorded repositories missing from the
    work folder and git repositories that weren't recorded (their files can't be captured), unless ignored.
    """
    work = Path(work_folder)
    shas = {_norm_repo(k): v for k, v in commit_shas.items()}
    per_repo = changes.changes if isinstance(changes, ChangeSet) else changes
    out: list[Violation] = []
    for repo in sorted(shas):
        if not (work / repo).is_dir():
            out.append(Violation(repo or ".", 1, "recorded repository is missing from the work folder"))
    for nested in repos(work):
        if nested in shas:
            continue
        enclosing = max((r for r in shas if r == "" or nested.startswith(r + "/")), key=len, default=None)
        if enclosing is not None:
            rel = nested if enclosing == "" else nested[len(enclosing) + 1:]
            if _is_ignored(work, _base_repo(work, source_path, enclosing), enclosing, shas[enclosing], rel):
                continue
        out.append(Violation(nested + "/", 1, "a git repository that isn't one of the target's recorded "
                                               "repositories; files in it are not part of the change set"))
    for repo in sorted(per_repo, key=_norm_repo):
        files = list(per_repo[repo])
        repo = _norm_repo(repo)
        if repo not in shas:
            out.extend(Violation(_join(repo, f.path), 1, "repository has no recorded commit") for f in files)
            continue
        reader = _RepoReader(work, repo, _base_repo(work, source_path, repo), shas[repo])
        try:
            out.extend(_repo_violations(reader, files))
        finally:
            reader.close()
    return out


test_only_violations.__test__ = False  # type: ignore[attr-defined]  # not a pytest test despite its name


def _repo_violations(reader: _RepoReader, files: Sequence[FileChange]) -> list[Violation]:
    out: list[Violation] = []
    manifests_ok = {"Cargo.toml": True, "go.mod": True}
    deferred: list[FileChange] = []
    for f in sorted(files, key=lambda f: f.path):
        shown = _join(reader.repo, f.path)
        if is_test_path(f.path):
            continue
        name = f.path.rsplit("/", 1)[-1]
        if name in ("Cargo.lock", "go.sum"):
            deferred.append(f)
            continue
        if not (f.path.endswith(".rs") or name in manifests_ok):
            what = {"A": "new file", "D": "deleted file", "T": "type change"}.get(f.status, "changed file")
            out.append(Violation(shown, 1, f"{what} outside the test paths (tests/, test/, *_test.go, *.t.sol, "
                                           "test_*.py, *.test.ts, __tests__/, ...) and not a Rust #[cfg(test)] "
                                           "item or a test-only manifest change"))
            continue
        new, problem = (None, "") if f.status == "D" else reader.new(f.path)
        if problem:
            out.append(Violation(shown, 1, f"not a test file ({problem})"))
            if name in manifests_ok:
                manifests_ok[name] = False
            continue
        old = None if f.status == "A" else reader.old(f.path)
        if f.path.endswith(".rs"):
            found = rust_product_changes(old or "", new or "")
            if found and new is None:
                found = [(1, f"deletes a Rust file with product code; {found[0][1]}")]
        elif name == "Cargo.toml":
            found = _cargo_toml_violations(old, new)
            manifests_ok[name] = manifests_ok[name] and not found
        else:
            found = _go_mod_violations(old, new)
            manifests_ok[name] = manifests_ok[name] and not found
        out.extend(Violation(shown, line, why) for line, why in found)
    for f in deferred:
        shown = _join(reader.repo, f.path)
        name = f.path.rsplit("/", 1)[-1]
        manifest = "Cargo.toml" if name == "Cargo.lock" else "go.mod"
        if not manifests_ok[manifest]:
            out.append(Violation(shown, 1, f"{name} may change only when the {manifest} changes are test-only"))
            continue
        if name == "Cargo.lock":
            new, problem = (None, "") if f.status == "D" else reader.new(f.path)
            if problem:
                out.append(Violation(shown, 1, f"not a test file ({problem})"))
                continue
            old = None if f.status == "A" else reader.old(f.path)
            out.extend(Violation(shown, line, why) for line, why in _cargo_lock_violations(old, new))
        elif f.status == "D":
            out.append(Violation(shown, 1, "go.sum deleted"))
    return out
