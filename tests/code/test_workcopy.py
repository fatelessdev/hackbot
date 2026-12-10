"""Work folders and change sets of agents 2-4 (spec §3.6): refresh, capture, dry run, apply, the test-only check."""

from __future__ import annotations

import os
import random
import stat
import subprocess
from pathlib import Path

import pytest

import hackbot.surfaces.code.workcopy as wc

_ENV = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, env=_ENV, check=True, capture_output=True, text=True).stdout.strip()


def write(root: Path, rel: str, text: str | bytes) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        p.write_bytes(text)
    else:
        p.write_text(text, encoding="utf-8")
    return p


def init_repo(root: Path, files: dict[str, str]) -> str:
    root.mkdir(parents=True, exist_ok=True)
    git(root, "init", "-q", "-b", "main")
    for rel, text in files.items():
        write(root, rel, text)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "init", "--allow-empty")
    return git(root, "rev-parse", "HEAD")


LIB_RS = """pub fn product(x: u32) -> u32 {
    x + 1
}
"""


@pytest.fixture()
def target(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Root repo, an untracked nested repo (crates/sub), and a nested repo registered as a submodule (vendor/dep)."""
    src = tmp_path / "targets" / "arc"
    sub_sha = init_repo(src / "crates" / "sub", {"lib.rs": "pub fn s() {}\n", ".gitignore": "*.log\n"})
    dep_sha = init_repo(src / "vendor" / "dep", {"dep.txt": "dep\n"})
    src.mkdir(parents=True, exist_ok=True)
    git(src, "init", "-q", "-b", "main")
    for rel, text in {"Cargo.toml": '[package]\nname = "arc"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n',
                      "src/lib.rs": LIB_RS, "README.md": "readme\n", "run.sh": "echo hi\n",
                      ".gitignore": "target/\nnode_modules/\n/crates/sub/\n"}.items():
        write(src, rel, text)
    git(src, "add", "-A")
    git(src, "update-index", "--add", "--cacheinfo", f"160000,{dep_sha},vendor/dep")
    git(src, "commit", "-q", "-m", "init")
    shas = {"": git(src, "rev-parse", "HEAD"), "crates/sub": sub_sha, "vendor/dep": dep_sha}
    return src, shas


def tree_state(root: Path) -> dict[str, tuple[bytes, bool]]:
    """Every file outside .git and ignored build output, with content and executable bit."""
    out = {}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "target", "node_modules")]
        for f in files:
            p = Path(dirpath) / f
            if p.suffix == ".log":
                continue
            out[p.relative_to(root).as_posix()] = (p.read_bytes(), bool(p.stat().st_mode & stat.S_IXUSR))
    return out


def git_dir_snapshot(src: Path) -> dict[str, float]:
    return {p.as_posix(): p.stat().st_mtime for p in src.rglob("*") if ".git" in p.parts and p.is_file()}


def test_repos_finds_root_and_nested(target: tuple[Path, dict[str, str]]) -> None:
    src, shas = target
    assert wc.repos(src) == ["", "crates/sub", "vendor/dep"]
    assert set(wc.repos(src)) == set(shas)


def test_capture_dry_run_apply_reproduces_the_work_tree(tmp_path: Path, target: tuple[Path, dict[str, str]]) -> None:
    src, shas = target
    before = git_dir_snapshot(src)
    root = tmp_path / "work"
    prover = wc.refresh(src, root / "tgt_arc-prover" / "target", work_root=root)
    assert (prover / ".git").is_dir() and git(prover, "rev-parse", "HEAD") == shas[""]

    write(prover, "src/lib.rs", LIB_RS + "\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert_eq!(super::product(1), 2); }\n}\n")
    write(prover, "tests/exploit.rs", "#[test]\nfn exploit() {}\n")
    write(prover, "tests/data.bin", bytes(range(256)) * 4)
    (prover / "README.md").unlink()
    (prover / "run.sh").chmod(0o755)
    write(prover, "target/debug/out.o", b"\x7fELF build output")
    write(prover, "node_modules/x/index.js", "ignored\n")
    write(prover, "crates/sub/lib.rs", "pub fn s() { let _ = 1; }\n")
    write(prover, "crates/sub/tests/new_test.rs", "#[test] fn n() {}\n")
    write(prover, "crates/sub/debug.log", "ignored by the nested repo\n")
    write(prover, "vendor/dep/dep.txt", "dep changed\n")

    cs = wc.capture(prover, shas, tmp_path / "var" / "candidates" / "7" / "prover-patches")
    by_repo = {p.repo: p.path for p in cs.patches}
    assert set(by_repo) == {"", "crates/sub", "vendor/dep"}
    assert by_repo[""].name == "%2E.patch" and by_repo["crates/sub"].name == "crates%2Fsub.patch"
    assert {p.repo for p in wc.load_patches(by_repo[""].parent)} == set(by_repo)
    root_patch = by_repo[""].read_text(errors="replace")
    assert "crates/sub" not in root_patch and "vendor/dep" not in root_patch and "Subproject" not in root_patch
    assert "target/debug" not in root_patch and "node_modules" not in root_patch
    assert "debug.log" not in by_repo["crates/sub"].read_text()
    assert {(f.path, f.status) for f in cs.changes[""]} == {
        ("src/lib.rs", "M"), ("tests/exploit.rs", "A"), ("tests/data.bin", "A"), ("README.md", "D"), ("run.sh", "M")}
    assert cs.hash == wc.change_set_hash(prover, shas) == wc.change_set_hash(prover, shas, source_path=src)

    assert all(r.ok for r in wc.dry_run(src, shas, cs.patches)), wc.dry_run(src, shas, cs.patches)

    checker = wc.refresh(src, root / "tgt_arc-checker" / "target", work_root=root)
    results = wc.apply(checker, cs.patches)
    assert all(r.ok for r in results), results
    got, want = tree_state(checker), tree_state(prover)
    assert got == want, {k: (got.get(k), want.get(k)) for k in set(got) | set(want) if got.get(k) != want.get(k)}
    assert not (checker / "target").exists() and not (checker / "node_modules").exists()
    assert wc.change_set_hash(checker, shas) == cs.hash
    assert git_dir_snapshot(src) == before, "the target's .git must never be written"

    # A patch that doesn't fit the recorded commit is refused, per repository.
    bad = write(tmp_path, "bad/%2E.patch", "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n"
                                           "@@ -1 +1 @@\n-not the original\n+x\n")
    [res] = wc.dry_run(src, shas, [wc.Patch("", bad)])
    assert not res.ok and "README.md" in res.error


def test_hash_tracks_every_non_ignored_change_and_ignores_build_output(tmp_path: Path, target: tuple[Path, dict[str, str]]) -> None:
    src, shas = target
    root = tmp_path / "work"
    work = wc.refresh(src, root / "t-prover" / "target", work_root=root)
    clean = wc.change_set_hash(work, shas)
    assert clean == wc.EMPTY_CHANGE_SET_HASH == wc.change_set_hash(src, shas)
    rng = random.Random(1234)
    relevant = ["src/lib.rs", "README.md", "tests/new.rs", "crates/sub/lib.rs", "crates/sub/new.rs", "vendor/dep/dep.txt",
                "deep/new/dir/file.txt"]
    ignored = ["target/x.o", "node_modules/a/b.js", "crates/sub/run.log", "target/deep/y"]
    seen = {clean}
    current = clean
    for step in range(12):
        rel = rng.choice(ignored)
        write(work, rel, f"ignored {step} {rng.random()}")
        assert wc.change_set_hash(work, shas) == current, (step, rel)
        rel = rng.choice(relevant)
        write(work, rel, f"change {step} {rng.random()}\n")
        current = wc.change_set_hash(work, shas)
        assert current not in seen, (step, rel)
        seen.add(current)
    # Undoing every change brings the clean hash back.
    for rel in relevant:
        p = work / rel
        if git_has(src, rel):
            p.write_bytes((src / rel).read_bytes())
        elif p.exists():
            p.unlink()
    assert wc.change_set_hash(work, shas) == clean
    (work / "README.md").chmod(0o755)
    assert wc.change_set_hash(work, shas) != clean


def git_has(src: Path, rel: str) -> bool:
    return (src / rel).is_file()


# ----------------------------------------------------------------------------------------------- Rust cfg(test)

RUST_BASE = '''//! crate docs
pub fn transfer(from: &str, amount: u64) -> u64 {
    let msg = "}{ not a brace";
    if from == "attacker" { return 0; }
    amount
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing() {
        assert_eq!(transfer("a", 1), 1);
    }
}

pub fn after() -> &'static str {
    r#"raw } string"#
}
'''


def _swap(src: str, old: str, new: str) -> str:
    assert old in src
    return src.replace(old, new, 1)


RUST_ACCEPTED = {
    "new test in the test module": _swap(RUST_BASE, "    #[test]\n    fn existing", "    #[test]\n    fn exploit() {\n        let s = \"}}}\"; let c = '}'; let r = r##\"}\"#\"##; /* } */\n        assert_eq!(transfer(\"attacker\", 5), 0);\n    }\n\n    #[test]\n    fn existing"),
    "edit inside an existing test": _swap(RUST_BASE, 'transfer("a", 1), 1', 'transfer("a", 2), 2'),
    "nested module inside the test module": _swap(RUST_BASE, "    use super::*;\n", "    use super::*;\n    mod inner {\n        pub fn helper() -> u8 { b'}' }\n    }\n"),
    "cfg(test) fn next to product code": _swap(RUST_BASE, "pub fn after", "#[cfg(test)]\n#[allow(dead_code)]\nfn helper(x: &[u8; 4]) -> usize { x.len() }\n\npub fn after"),
    "cfg(all(test, unix)) item": RUST_BASE + "\n#[cfg(all(test, unix))]\nmod unix_tests {\n    #[test] fn u() {}\n}\n",
    "bare #[test] fn at top level": RUST_BASE + "\n#[test]\nfn top() { let _ = transfer(\"x\", 1); }\n",
    "cfg(test) use with braces": _swap(RUST_BASE, "pub fn after", "#[cfg(test)]\nuse std::collections::{HashMap, HashSet};\n\npub fn after"),
    "comment and blank lines in product code": _swap(RUST_BASE, "    amount\n", "    // why this is fine\n\n    amount\n"),
}

RUST_REFUSED = {
    "one-line product change": (_swap(RUST_BASE, "return 0;", "return amount;"), 4),
    "product line deleted": (_swap(RUST_BASE, '    if from == "attacker" { return 0; }\n', ""), 4),
    "product fn after the test module": (RUST_BASE + "\npub fn evil() {}\n", 22),
    "cfg(test) put on an existing product fn": (_swap(RUST_BASE, "pub fn after", "#[cfg(test)]\npub fn after"), 19),
    "cfg(test) attribute removed": (_swap(RUST_BASE, "#[cfg(test)]\nmod tests", "mod tests"), 8),
    "test module brace moved over product fn": (
        _swap(_swap(RUST_BASE, "    }\n}\n\npub fn after", "    }\n\npub fn after"), "    r#\"raw } string\"#\n}\n", "    r#\"raw } string\"#\n}\n}\n"), 17),
    "string with a brace hiding a product change": (_swap(RUST_BASE, '"}{ not a brace"', '"}{ not a brace!"'), 3),
    "cfg(any(test, feature)) is not test-only": (RUST_BASE + "\n#[cfg(any(test, feature = \"x\"))]\npub fn f() {}\n", 22),
    "cfg(not(test))": (RUST_BASE + "\n#[cfg(not(test))]\npub fn f() {}\n", 22),
    "commenting out product code": (_swap(RUST_BASE, '    if from == "attacker" { return 0; }\n', '    /* if from == "attacker" { return 0; } */\n'), 4),
}


@pytest.mark.parametrize("name", sorted(RUST_ACCEPTED))
def test_rust_changes_inside_cfg_test_are_accepted(name: str) -> None:
    assert wc.rust_product_changes(RUST_BASE, RUST_ACCEPTED[name]) == []


@pytest.mark.parametrize("name", sorted(RUST_REFUSED))
def test_rust_product_changes_are_refused_with_a_line(name: str) -> None:
    new, line = RUST_REFUSED[name]
    found = wc.rust_product_changes(RUST_BASE, new)
    assert found, name
    assert found[0][0] == line, found


def test_rust_new_file_and_whole_file_cfg_test() -> None:
    assert wc.rust_product_changes("", "#![cfg(test)]\nuse super::*;\nfn helper() {}\n") == []
    assert wc.rust_product_changes("", "#[cfg(test)]\nmod t { fn a() {} }\n") == []
    assert wc.rust_product_changes("", "pub fn product() {}\n")[0][0] == 1


# ----------------------------------------------------------------------------------------------- manifests

CARGO = '''[package]
name = "arc"
version = "0.1.0"

[dependencies]
serde = "1"
tokio = { version = "1", features = ["rt"] }

[dev-dependencies]
proptest = "1"
'''

CARGO_CASES = {
    "dev-dependency added": (CARGO + 'hex = "0.4"\n', []),
    "dev-dependency table form": (CARGO + '\n[dev-dependencies.rand]\nversion = "0.8"\n', []),
    "target dev-dependencies": (CARGO + "\n[target.'cfg(unix)'.dev-dependencies]\nnix = \"0.29\"\n", []),
    "[[test]] target": (CARGO + '\n[[test]]\nname = "exploit"\nharness = true\n', []),
    "comment in [dependencies]": (CARGO.replace('serde = "1"', 'serde = "1" # json'), []),
    "[dependencies] changed": (CARGO.replace('serde = "1"', 'serde = "1.0.200"'), [6]),
    "[dependencies] added": (CARGO.replace('[dependencies]\n', '[dependencies]\nevil = "1"\n'), [6]),
    "features changed": (CARGO.replace('[package]\n', '[features]\ndefault = ["x"]\n\n[package]\n'), [1]),
    "dev-dep enables product dep features": (CARGO + 'tokio = { version = "1", features = ["full"] }\n', [11]),
}


@pytest.mark.parametrize("name", sorted(CARGO_CASES))
def test_cargo_toml_rules(name: str) -> None:
    new, lines = CARGO_CASES[name]
    assert [ln for ln, _why in wc._cargo_toml_violations(CARGO, new)] == lines


LOCK = '''version = 3

[[package]]
name = "arc"
version = "0.1.0"
dependencies = [
 "serde",
]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaa"
'''


def test_cargo_lock_and_go_mod_rules() -> None:
    added = LOCK.replace('"serde",\n', '"hex",\n "serde",\n') + '\n[[package]]\nname = "hex"\nversion = "0.4.3"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "bbbb"\n'
    assert wc._cargo_lock_violations(LOCK, added) == []
    bumped = LOCK.replace('version = "1.0.0"', 'version = "1.0.9"')
    assert wc._cargo_lock_violations(LOCK, bumped)

    gomod = "module example.com/x\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/sys v0.20.0\n)\n"
    assert wc._go_mod_violations(gomod, gomod.replace(")\n", "\tgithub.com/stretchr/testify v1.9.0\n)\n")) == []
    assert wc._go_mod_violations(gomod, gomod.replace("v0.20.0", "v0.21.0"))[0][0] == 6
    assert wc._go_mod_violations(gomod, gomod + "\nreplace golang.org/x/sys => ../sys\n")[0][0] == 9


@pytest.mark.parametrize("path,ok", [
    ("tests/exploit.rs", True), ("crates/a/tests/it.rs", True), ("pkg/x/handler_test.go", True),
    ("test/Exploit.t.sol", True), ("src/Exploit.t.sol", True), ("tests/test_x.py", True), ("pkg/foo_test.py", True),
    ("app/x.test.ts", True), ("app/x.spec.tsx", True), ("web/__tests__/a.js", True), ("spec/a_spec.rb", True),
    ("pkg/testdata/in.json", True), ("src/foo/tests.rs", True),
    ("src/lib.rs", False), ("crates/spec/src/lib.rs", False), ("pkg/handler.go", False), ("src/Vault.sol", False),
    ("app/x.ts", False), ("Cargo.toml", False), (".gitignore", False), ("build.rs", False), ("testing/x.py", False),
])
def test_test_paths(path: str, ok: bool) -> None:
    assert wc.is_test_path(path) is ok


def test_test_only_violations_on_a_work_folder(tmp_path: Path, target: tuple[Path, dict[str, str]]) -> None:
    src, shas = target
    root = tmp_path / "work"
    work = wc.refresh(src, root / "t-prover" / "target", work_root=root)
    write(work, "tests/exploit.rs", "#[test] fn e() {}\n")
    write(work, "src/lib.rs", LIB_RS + "\n#[cfg(test)]\nmod tests {\n    #[test] fn t() {}\n}\n")
    write(work, "Cargo.toml", (src / "Cargo.toml").read_text() + '\n[dev-dependencies]\nhex = "0.4"\n')
    write(work, "crates/sub/tests/t.rs", "#[test] fn t() {}\n")
    cs = wc.capture(work, shas, tmp_path / "out")
    assert wc.test_only_violations(work, shas, cs, source_path=src) == []

    write(work, "src/lib.rs", LIB_RS.replace("x + 1", "x + 2") + "\n#[cfg(test)]\nmod tests {}\n")
    write(work, "crates/sub/lib.rs", "pub fn s() { evil(); }\n")
    write(work, "README.md", "changed\n")
    init_repo(work / "scratch", {"a.txt": "a\n"})
    init_repo(work / "target" / "gitdep", {"a.txt": "a\n"})  # inside ignored build output: not flagged
    cs = wc.capture(work, shas, tmp_path / "out")
    found = wc.test_only_violations(work, shas, cs.changes, source_path=src)
    assert {(v.file, v.line) for v in found} == {
        ("src/lib.rs", 2), ("crates/sub/lib.rs", 1), ("README.md", 1), ("scratch/", 1)}, found
    assert not list((tmp_path / "out").glob("scratch*"))


def test_refresh_and_remove_stay_inside_the_work_root(tmp_path: Path, target: tuple[Path, dict[str, str]]) -> None:
    src, _shas = target
    root = tmp_path / "work"
    root.mkdir()
    for bad in (tmp_path / "elsewhere" / "target", root, root / ".." / "x", src / "inner"):
        with pytest.raises(wc.WorkcopyError):
            wc.refresh(src, bad, work_root=root)
    with pytest.raises(wc.WorkcopyError):
        wc.refresh(root / "a", root / "a" / "b", work_root=root)  # source inside its own copy
    outside = tmp_path / "precious"
    write(outside, "keep.txt", "keep\n")
    link = root / "linked"
    link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(wc.WorkcopyError):
        wc.refresh(src, link, work_root=root)
    with pytest.raises(wc.WorkcopyError):
        wc.refresh(src, link / "target", work_root=root)
    with pytest.raises(wc.WorkcopyError):
        wc.remove(link, work_root=root)

    work = wc.refresh(src, root / "t-prover" / "target", work_root=root)
    (work / "escape").symlink_to(outside, target_is_directory=True)
    ro = write(work, "ro/file.txt", "x")
    ro.parent.chmod(0o555)
    write(work, "stale.txt", "from the last candidate")
    inode = work.stat().st_ino
    assert wc.refresh(src, work, work_root=root) == work
    assert work.stat().st_ino == inode, "the folder itself stays, so bind mounts of it stay valid"
    assert not (work / "stale.txt").exists() and not (work / "ro").exists() and not (work / "escape").exists()
    assert (outside / "keep.txt").read_text() == "keep\n"
    assert wc.remove(work, work_root=root) and not work.exists()
    assert (outside / "keep.txt").exists() and src.exists()
    assert wc.remove(work, work_root=root) is False


def test_head_shas_isolates_malicious_config_and_supports_worktrees_and_sha256(tmp_path: Path) -> None:
    # 1. Standard repo + linked gitfile worktree, then inject malicious .git/config payloads
    repo = tmp_path / "malicious"
    sha = init_repo(repo, {"README.md": "hello\n"})
    wt = tmp_path / "linked-wt"
    git(repo, "worktree", "add", "-q", "-b", "wt-branch", str(wt))
    write(wt, "wt.txt", "worktree commit\n")
    git(wt, "add", "wt.txt")
    git(wt, "commit", "-q", "-m", "wt commit")
    wt_sha = git(wt, "rev-parse", "HEAD")
    assert (wt / ".git").is_file()

    canary_fs = tmp_path / "canary_fsmonitor"
    canary_sub = tmp_path / "canary_submodule"
    canary_flt = tmp_path / "canary_filter"
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(
            f"\n[core]\n\tfsmonitor = touch {canary_fs}\n"
            f"[submodule \"x\"]\n\tupdate = !touch {canary_sub}\n"
            f"[filter \"evil\"]\n\tsmudge = touch {canary_flt}\n"
        )
    assert wc.head_shas(repo) == {"": sha}
    assert wc.head_shas(wt) == {"": wt_sha}
    assert not canary_fs.exists() and not canary_sub.exists() and not canary_flt.exists()

    # 3. SHA-256 repository with malicious .git/config
    sha256_repo = tmp_path / "sha256-repo"
    sha256_repo.mkdir()
    git(sha256_repo, "init", "--object-format=sha256", "-q", "-b", "main")
    write(sha256_repo, "a.txt", "sha256\n")
    git(sha256_repo, "add", "a.txt")
    git(sha256_repo, "commit", "-q", "-m", "sha256 init")
    sha256_head = git(sha256_repo, "rev-parse", "HEAD")
    assert len(sha256_head) == 64
    canary_sha256 = tmp_path / "canary_sha256"
    with (sha256_repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(f"\n[core]\n\tfsmonitor = touch {canary_sha256}\n")
    assert wc.head_shas(sha256_repo) == {"": sha256_head}
    assert not canary_sha256.exists()
