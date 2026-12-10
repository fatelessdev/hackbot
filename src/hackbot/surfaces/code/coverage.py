"""The scout lead's coverage hook (implementation spec §3.5, master architecture §6.2).

Pure parts only: what exists in the target, which line ranges `Read` returned in the lead's and its children's
Droid transcripts, the grouped unread list, and the stop decision. The caller (`hb coverage-hook`) supplies
Daemon's session state and the store's commits, and persists the returned state.

Transcript facts this relies on (Droid, checked on Eval #2 runs):
- `<session>.jsonl` starts with a `session_start` record; a Task subagent's carries `callingSessionId`. A
  mission (workstream) agent's `<session>.settings.json` has `tags: [{"name": "mission-v2", "metadata":
  {"missionId": <orchestrator session id>, ...}}]`; the orchestrator's own `missionId` is its session id.
- `Read` (tool id `read-cli`) is a `tool_use` block in an assistant message; its `tool_result` block (same
  `tool_use_id`, in a later user message) has `is_error`, `content` (what the tool returned) and, when Droid
  appended reminders, `model_content` (= content + `\\n\\n<system-reminder>[...]</system-reminder>`).
- A partial read's reminder is `[Showing lines X-Y of Z total lines]`, where Z counts the empty piece after a
  trailing newline (a 163-line file is "of 164"); a negative offset counts back from Z. `content` is the lines
  X..Y joined by `\\n`, so it holds Y-X+1 pieces. A whole-file read has no reminder.
- An outline's reminder is `[Outline: 75 declaration lines of 1447; files over 200 lines open as an outline...]`
  and its content is `N→declaration` lines with gaps in N.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

Range = tuple[int, int]

READ_TOOL_NAMES = frozenset({"Read"})

# The target's own git config must never run anything (ADR-0011).
_GIT = ["git", "--no-pager", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never"]
_BINARY_SNIFF = 8000  # git's own heuristic: a NUL in the first 8000 bytes means binary

_SHOWING_RE = re.compile(r"\[Showing lines (\d+)-(\d+) of (\d+) total lines\]")
_OUTLINE_RE = re.compile(r"\[Outline:")
_NUMBERED_RE = re.compile(r"^(\d+)→", re.M)

BLOCK_HEAD = "Before you finish: neither you nor your subagents have read these files or line ranges with `Read`:"
BLOCK_TAIL = (
    "Read the unread code (pass `offset` and `limit` on files over 200 lines so `Read` returns actual lines, not an "
    "outline), including the unread parts of files you only partly read (hand big parts to subagents), and report "
    "anything you find with `hb candidate add`. Don't skip code because of its name, a guess, or having read part "
    "of the file.\n\n"
    "You may leave unread only what isn't shipped code or is out of scope: for example vendored third-party code, "
    "generated files, lock files, documentation, build output, static assets, test suites, etc. For each file or "
    "folder you still leave unread, name it and say why."
)


# --------------------------------------------------------------------------- what exists


def _git(repo: Path, *args: str, timeout: int = 600) -> bytes | None:
    try:
        proc = subprocess.run([*_GIT, "-C", str(repo), *args], capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.returncode in (0, 1) else None


def _rev_ok(repo: Path, rev: str) -> bool:
    return _git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{tree}}") not in (None, b"")


def _repo_listing(repo: Path, rev: str | None) -> tuple[dict[str, int], set[str]] | None:
    """Text files git tracks at `rev` (or the index when there is none) with line counts, and the gitlink paths."""
    if rev is not None and not _rev_ok(repo, rev):
        rev = None
    if rev is None and _rev_ok(repo, "HEAD"):
        rev = "HEAD"
    tree = _git(repo, "ls-tree", "-r", "-z", "--full-tree", rev) if rev else _git(repo, "ls-files", "-s", "-z")
    if tree is None:
        return None
    regular: set[str] = set()
    gitlinks: set[str] = set()
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        meta, _, path = entry.partition(b"\t")
        mode = meta.split(b" ", 1)[0]
        name = path.decode("utf-8", "surrogateescape")
        if mode == b"160000":
            gitlinks.add(name)
        elif mode in (b"100644", b"100755"):
            regular.add(name)
    # `git grep -I -c ''` is one pass that drops binary files by git's own rule and counts lines (a last line
    # without a newline counts; empty files, having no line, drop out).
    out = _git(repo, "grep", "-I", "-c", "-z", "--full-name", "-e", "", *([rev] if rev else ["--cached"]), "--")
    if out is None:
        return None
    prefix = f"{rev}:".encode() if rev else b""
    counts: dict[str, int] = {}
    for line in out.split(b"\n"):
        name_b, sep, num = line.rpartition(b"\0")
        if not sep:
            continue
        if prefix and name_b.startswith(prefix):
            name_b = name_b[len(prefix):]
        name = name_b.decode("utf-8", "surrogateescape")
        if name in regular and num.isdigit() and int(num) > 0:
            counts[name] = int(num)
    return counts, gitlinks


def _untracked_dirs(repo: Path) -> tuple[list[str], list[str]]:
    """Top-level untracked folders inside a repository: (not ignored, ignored). Nested repositories show up here."""
    found: list[list[str]] = []
    for extra in ((), ("-i",)):
        out = _git(repo, "ls-files", "-o", "--directory", "--exclude-standard", "-z", *extra) or b""
        found.append([p.decode("utf-8", "surrogateescape").rstrip("/") for p in out.split(b"\0") if p.endswith(b"/")])
    return found[0], found[1]


def count_lines(data: bytes) -> int:
    """Lines as git and `wc -l` see them, plus a last line without a newline."""
    if not data:
        return 0
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


def _text_file_lines(path: Path) -> int | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:_BINARY_SNIFF]:
        return None
    return count_lines(data)


def _norm_repo_key(key: str) -> str:
    key = key.strip().strip("/")
    return "" if key in ("", ".") else Path(key).as_posix()


def load_delta_manifest(
    shared_folder: str | Path,
    *,
    expected_commit_shas: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    """Load `delta-manifest.json` from `shared_folder` when present and matching `expected_commit_shas`.

    Returns None (fail open to full coverage) when absent, malformed, or stale.
    """
    path = Path(shared_folder) / "delta-manifest.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("repos"), dict):
        return None
    if expected_commit_shas is not None:
        expected = {_norm_repo_key(k): str(v).strip() for k, v in expected_commit_shas.items() if str(v).strip()}
        raw_manifest_shas = data.get("commit_shas")
        if not isinstance(raw_manifest_shas, dict):
            return None
        manifest_shas = {_norm_repo_key(k): str(v).strip() for k, v in raw_manifest_shas.items() if str(v).strip()}
        if manifest_shas != expected:
            return None
    return data


def files_that_exist(
    target_root: str | Path,
    commit_shas: Mapping[str, str] | None = None,
    *,
    delta_manifest: Mapping[str, Any] | None = None,
) -> dict[str, int]:
    """Every text file of the target, relative to `target_root`, with its line count.

    Each git repository under the target (the root itself, nested ones, repositories inside untracked folders)
    contributes the regular files of its recorded commit (`commit_shas[<repo path relative to the target>]`, `""`
    or `"."` for the root; `HEAD` when none is recorded; the index for a repository with no commit). Submodule
    entries are left out, and so is a filled submodule's content (master architecture §6.2: "submodules ... are
    left out"). Folders that are in no repository are walked for text files. A `.git` that git refuses (a broken
    `gitdir:` file) makes its folder a plain folder.

    When `delta_manifest` is supplied (on reruns), each repository recorded with `mode == "unchanged"` contributes
    zero files, each repository with `mode == "delta"` contributes only its listed changed/added text files, and
    any repository marked `mode == "full"` (or absent from the manifest) falls back to full-repository enumeration.
    """
    root = Path(target_root)
    shas = {_norm_repo_key(k): v for k, v in (commit_shas or {}).items() if v}
    manifest_repos: dict[str, Mapping[str, Any]] | None = None
    full_repos: set[str] = set()
    if isinstance(delta_manifest, Mapping) and isinstance(delta_manifest.get("repos"), Mapping):
        manifest_repos = {_norm_repo_key(str(k)): v for k, v in delta_manifest["repos"].items() if isinstance(v, Mapping)}
        raw_full = delta_manifest.get("full_coverage_repos")
        if isinstance(raw_full, list):
            full_repos = {_norm_repo_key(str(k)) for k in raw_full}
    found: dict[str, int] = {}

    def rel(p: Path) -> str:
        r = p.relative_to(root).as_posix()
        return "" if r == "." else r

    def add(repo_rel: str, name: str, n: int) -> None:
        found[f"{repo_rel}/{name}" if repo_rel else name] = n

    def visit_repo(repo: Path) -> bool:
        repo_rel = rel(repo)
        listing = _repo_listing(repo, shas.get(repo_rel))
        if listing is None:
            return False
        counts, gitlinks = listing
        if manifest_repos is None or repo_rel in full_repos or repo_rel not in manifest_repos:
            for name, n in counts.items():
                add(repo_rel, name, n)
        else:
            entry = manifest_repos[repo_rel]
            mode = str(entry.get("mode") or "full")
            if mode == "unchanged":
                pass
            elif mode == "delta":
                allowed = {str(p) for p in (entry.get("changed_files") or [])}
                for name, n in counts.items():
                    if name in allowed:
                        add(repo_rel, name, n)
            else:
                for name, n in counts.items():
                    add(repo_rel, name, n)
        plain, ignored = _untracked_dirs(repo)
        for d in plain:
            if d not in gitlinks:
                visit(repo / d, in_repo=True)
        for d in ignored:
            if d not in gitlinks and (repo / d / ".git").exists():
                visit(repo / d, in_repo=True)
        return True

    def visit(folder: Path, *, in_repo: bool) -> None:
        if (folder / ".git").exists() and visit_repo(folder):
            return
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError:
            return
        for e in entries:
            if e.name == ".git" or e.is_symlink():
                continue
            if e.is_dir():
                visit(Path(e.path), in_repo=in_repo)
            elif e.is_file() and not in_repo:
                n = _text_file_lines(Path(e.path))
                if n:
                    found[rel(Path(e.path))] = n

    visit(root, in_repo=False)
    return dict(sorted(found.items()))


# --------------------------------------------------------------------------- what was read


def _merge(ranges: Iterable[Range]) -> list[Range]:
    out: list[list[int]] = []
    for s, e in sorted(r for r in ranges if r[0] <= r[1]):
        if out and s <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return [(s, e) for s, e in out]


def _droid_total_lines(path: str) -> int | None:
    """Droid's line total for a file: the pieces of `text.split("\\n")`, so a trailing newline adds one."""
    try:
        return Path(path).read_bytes().count(b"\n") + 1
    except OSError:
        return None


def _result_text(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts = []
        for block in value:
            if not (isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str)):
                return None  # an image or PDF page is not lines of code
            parts.append(block["text"])
        return "\n".join(parts)
    return None


def _is_outline(content: str, full: str, args: Mapping[str, Any]) -> bool:
    if _OUTLINE_RE.search(full):
        return True
    # Droid always tags an outline with its reminder; the shape check is for results that carry no reminder.
    if "<system-reminder>" in full or args.get("offset") is not None or args.get("limit") is not None:
        return False
    lines = [ln for ln in content.split("\n") if ln]
    nums = [int(m) for m in _NUMBERED_RE.findall(content)]
    if not lines or len(nums) != len(lines):
        return False
    return nums[0] != 1 or any(b != a + 1 for a, b in zip(nums, nums[1:]))


def read_range(args: Mapping[str, Any], result: Mapping[str, Any],
               file_lines: Callable[[str], int | None] = _droid_total_lines) -> Range | None:
    """The line range one `Read` call returned, or None when it counts nothing (error, outline, nothing returned)."""
    if result.get("is_error"):
        return None
    content = _result_text(result.get("content"))
    if content is None:
        return None
    full = _result_text(result.get("model_content")) or content
    if _is_outline(content, full, args):
        return None
    if args.get("line_numbers"):
        nums = [int(m) for m in _NUMBERED_RE.findall(content)]
        if nums:
            return (min(nums), max(nums))
    if content == "":
        return None
    returned = content.count("\n") + 1
    shown = _SHOWING_RE.search(full)
    if shown:
        start = int(shown.group(1))
    else:
        offset = args.get("offset")
        try:
            offset = int(offset) if offset is not None else 1
        except (TypeError, ValueError):
            offset = 1
        if offset < 0:
            total = file_lines(str(args.get("file_path") or ""))
            if total is None:
                return None
            start = max(1, total + offset + 1)
        else:
            start = max(1, offset)
    end = start + returned - 1
    if shown:
        end = min(end, int(shown.group(2)))
    return (start, end)


def _iter_records(path: Path) -> Iterable[dict[str, Any]]:
    try:
        fh = path.open("r", encoding="utf-8", errors="replace")
    except OSError:
        return
    with fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                yield rec


def _blocks(rec: Mapping[str, Any]) -> list[dict[str, Any]]:
    msg = rec.get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def read_ranges(transcript_paths: Iterable[str | Path],
                file_lines: Callable[[str], int | None] = _droid_total_lines) -> dict[str, list[Range]]:
    """Absolute file path -> merged line ranges returned by successful `Read` calls across the transcripts.

    `file_lines` gives Droid's line total for a path; it is only needed for a negative offset whose result has
    no `[Showing lines ...]` reminder.
    """
    ranges: dict[str, list[Range]] = defaultdict(list)
    for tp in transcript_paths:
        cwd = ""
        pending: dict[str, dict[str, Any]] = {}
        for rec in _iter_records(Path(tp)):
            if rec.get("type") == "session_start":
                cwd = str(rec.get("cwd") or "")
                continue
            if rec.get("type") != "message":
                continue
            for b in _blocks(rec):
                if b.get("type") == "tool_use" and b.get("name") in READ_TOOL_NAMES and isinstance(b.get("input"), dict):
                    pending[str(b.get("id"))] = b["input"]
                elif b.get("type") == "tool_result":
                    args = pending.pop(str(b.get("tool_use_id")), None)
                    if args is None or not isinstance(args.get("file_path"), str):
                        continue
                    path = os.path.expanduser(args["file_path"])
                    if not os.path.isabs(path):
                        if not cwd:
                            continue
                        path = os.path.join(cwd, path)
                    path = os.path.normpath(path)
                    got = read_range({**args, "file_path": path}, b, file_lines)
                    if got:
                        ranges[path].append(got)
    return {p: _merge(r) for p, r in sorted(ranges.items())}


def _session_parents(jsonl: Path) -> set[str]:
    parents: set[str] = set()
    try:
        with jsonl.open("r", encoding="utf-8", errors="replace") as fh:
            first = json.loads(fh.readline() or "{}")
    except (OSError, ValueError):
        first = {}
    if isinstance(first, dict) and first.get("type") == "session_start" and first.get("callingSessionId"):
        parents.add(str(first["callingSessionId"]))
    settings = jsonl.with_name(jsonl.stem + ".settings.json")
    try:
        data = json.loads(settings.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    if isinstance(data, dict):
        if data.get("missionId"):
            parents.add(str(data["missionId"]))
        for tag in data.get("tags") or []:
            meta = tag.get("metadata") if isinstance(tag, dict) else None
            if isinstance(meta, dict):
                for key in ("missionId", "callingSessionId"):
                    if meta.get(key):
                        parents.add(str(meta[key]))
    parents.discard(jsonl.stem)  # a mission orchestrator's missionId is its own session id
    return parents


def child_transcripts(sessions_root: str | Path, lead_session_id: str, *,
                      modified_after: float | None = None) -> list[Path]:
    """The lead's transcript and every transcript descending from it (children of children included).

    Scans `<sessions_root>/<cwd-slug>/<id>.jsonl` across every slug, reading only each transcript's first record
    and its `.settings.json`. `modified_after` (epoch seconds, e.g. the run's start) skips older transcripts.
    """
    parents_of: dict[str, set[str]] = {}
    path_of: dict[str, Path] = {}
    root = Path(sessions_root)
    try:
        slugs = [d for d in root.iterdir() if d.is_dir()]
    except OSError:
        return []
    for slug in slugs:
        for jsonl in slug.glob("*.jsonl"):
            sid = jsonl.stem
            if sid != lead_session_id and modified_after is not None:
                try:
                    if jsonl.stat().st_mtime < modified_after:
                        continue
                except OSError:
                    continue
            path_of[sid] = jsonl
            if sid != lead_session_id:
                parents_of[sid] = _session_parents(jsonl)
    family = {lead_session_id}
    grew = True
    while grew:
        grew = False
        for sid, parents in parents_of.items():
            if sid not in family and parents & family:
                family.add(sid)
                grew = True
    lead = [path_of[lead_session_id]] if lead_session_id in path_of else []
    return lead + sorted(path_of[s] for s in family if s != lead_session_id and s in path_of)


def last_assistant_text(transcript_path: str | Path) -> str:
    """The text of the session's last assistant message (the lead's reasons at its final stop)."""
    last = ""
    for rec in _iter_records(Path(transcript_path)):
        if rec.get("type") != "message" or (rec.get("message") or {}).get("role") != "assistant":
            continue
        text = "\n".join(b["text"] for b in _blocks(rec) if b.get("type") == "text" and isinstance(b.get("text"), str))
        if text.strip():
            last = text.strip()
    return last


# --------------------------------------------------------------------------- the unread list


def _relative_reads(read: Mapping[str, list[Range]], target_root: str | Path) -> dict[str, list[Range]]:
    roots = {os.path.normpath(str(target_root)), os.path.realpath(str(target_root))}
    out: dict[str, list[Range]] = defaultdict(list)
    for path, rs in read.items():
        for candidate in {os.path.normpath(path), os.path.realpath(path)}:
            hit = next((r for r in roots if candidate == r or candidate.startswith(r.rstrip("/") + "/")), None)
            if hit:
                out[Path(os.path.relpath(candidate, hit)).as_posix()].extend(rs)
                break
    return out


def _complement(ranges: list[Range], n: int) -> list[Range]:
    gaps, at = [], 1
    for s, e in _merge((max(1, s), min(n, e)) for s, e in ranges):
        if s > at:
            gaps.append((at, s - 1))
        at = max(at, e + 1)
    if at <= n:
        gaps.append((at, n))
    return gaps


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def unread_list(existing: Mapping[str, int], read: Mapping[str, list[Range]], target_root: str | Path,
                limit_lines: int = 400) -> list[str]:
    """The grouped unread list, at most `limit_lines` lines.

    A folder with no line read anywhere under it is one line `dir/ (N files, M lines)` (the highest such folder;
    the target root itself is never collapsed). Every other file with unread lines is `path: 1-40, 90-200`.
    Folders come first, then files, each sorted. Past the limit the last line is `and N more files under a/, b/`.
    """
    reads = _relative_reads(read, target_root)
    unread: dict[str, list[Range]] = {}
    touched_dirs: set[str] = set()
    dir_files: dict[str, int] = defaultdict(int)
    dir_lines: dict[str, int] = defaultdict(int)
    for rel, n in existing.items():
        if n <= 0:
            continue
        gaps = _complement(reads.get(rel, []), n)
        parents = [p.as_posix() for p in Path(rel).parents if p.as_posix() != "."]
        for d in parents:
            dir_files[d] += 1
            dir_lines[d] += n
        if gaps != [(1, n)]:
            touched_dirs.update(parents)
        if gaps:
            unread[rel] = gaps

    folders: dict[str, None] = {}
    files: list[tuple[str, list[Range]]] = []
    for rel, gaps in sorted(unread.items()):
        top = next((d for d in reversed([p.as_posix() for p in Path(rel).parents if p.as_posix() != "."])
                    if d not in touched_dirs), None)
        if top is not None:
            folders.setdefault(top, None)
        else:
            files.append((rel, gaps))

    entries: list[tuple[str, int, str]] = []  # (line, file count, path)
    for d in sorted(folders):
        entries.append((f"{d}/ ({_plural(dir_files[d], 'file')}, {_plural(dir_lines[d], 'line')})", dir_files[d], d))
    for rel, gaps in files:
        entries.append((f"{rel}: " + ", ".join(f"{s}-{e}" if s != e else str(s) for s, e in gaps), 1, rel))

    if len(entries) <= limit_lines:
        return [e[0] for e in entries]
    keep, rest = entries[: max(0, limit_lines - 1)], entries[max(0, limit_lines - 1):]
    tops = sorted({(p.split("/", 1)[0] + "/") if "/" in p else "./" for _l, _n, p in rest})
    shown = ", ".join(tops[:10]) + (", ..." if len(tops) > 10 else "")
    return [e[0] for e in keep] + [f"and {sum(n for _l, n, _p in rest):,} more files under {shown}"]


def block_reason(unread: list[str]) -> str:
    """The coverage hook's message to the lead (agent prompts §3)."""
    return f"{BLOCK_HEAD}\n\n" + "\n".join(unread) + f"\n\n{BLOCK_TAIL}"


def unread_for_lead(target_root: str | Path, commit_shas: Mapping[str, str] | None, sessions_root: str | Path,
                    lead_session_id: str, *, modified_after: float | None = None,
                    limit_lines: int = 400, delta_manifest: Mapping[str, Any] | None = None) -> list[str]:
    """files_that_exist + child_transcripts + read_ranges + unread_list, for `hb coverage-hook`."""
    existing = files_that_exist(target_root, commit_shas, delta_manifest=delta_manifest)
    read = read_ranges(child_transcripts(sessions_root, lead_session_id, modified_after=modified_after))
    return unread_list(existing, read, target_root, limit_lines)


# --------------------------------------------------------------------------- the decision


def state_path(var_dir: Path, target_id: str) -> Path:
    """Where the stop hook keeps `decide`'s state between stops of one scout."""
    return var_dir / "coverage" / f"{target_id}.json"


def decide(state: Mapping[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """The stop hook's answer and the state to persist.

    `state` holds the persisted keys (`counted_stops`, `scout_ended`, `blocked_with`, `coverage_gaps`) from the
    previous call plus this stop's facts: `subagent_working`,
    `unread` (the list, or a zero-argument callable so it is only built when needed) and `last_message`.
    Returns `({"decision": "block", "reason": ...}, new_state)` to refuse the stop, or `(None, new_state)` to let
    it end; `new_state["scout_ended"]` turns true at the stop that ends the scout, with `coverage_gaps` =
    `{"unread": [...], "reasons": <last message>}` for `targets.coverage_gaps_json`.
    """
    new = {
        "counted_stops": int(state.get("counted_stops") or 0),
        "scout_ended": bool(state.get("scout_ended")),
        "blocked_with": state.get("blocked_with"),
        "coverage_gaps": state.get("coverage_gaps"),
    }
    if new["scout_ended"] or state.get("subagent_working"):
        return None, new
    new["counted_stops"] += 1
    raw = state.get("unread")
    unread = list((raw() if callable(raw) else raw) or [])
    if new["counted_stops"] == 1 and unread:
        new["blocked_with"] = unread
        return {"decision": "block", "reason": block_reason(unread)}, new
    new["scout_ended"] = True
    new["coverage_gaps"] = {"unread": unread, "reasons": str(state.get("last_message") or "")}
    return None, new
