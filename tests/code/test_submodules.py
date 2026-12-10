"""Brake 1 copies the clean target, so its git submodules must be filled where the target lives (DEPS-CONSENSUS v3.1 point 4)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hackbot.surfaces.code.submodules import init_submodules


def _touch(root: Path, rel: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("", encoding="utf-8")


def test_every_repo_with_submodules_is_filled_even_one_level_down(tmp_path: Path) -> None:
    for rel in (".gitmodules", "arc-node/.gitmodules", "arc-node/node_modules/x/.gitmodules", "plain/README.md"):
        _touch(tmp_path, rel)
    seen: list[tuple[list[str], str]] = []
    done = init_submodules(tmp_path, run=lambda argv, cwd: seen.append((argv, cwd.as_posix())) or (0, ""))
    assert sorted(Path(c).relative_to(tmp_path).as_posix() for _a, c in seen) == [".", "arc-node"]
    argv = seen[0][0]
    assert argv[:1] == ["git"]
    for flag in (
        "core.hooksPath=/dev/null",
        "core.fsmonitor=false",
        "core.sshCommand=false",
        "core.askPass=false",
        "core.gitProxy=",
        "credential.helper=",
        "core.pager=cat",
        "protocol.allow=never",
        "protocol.ext.allow=never",
        "protocol.https.allow=always",
    ):
        assert flag in argv, flag
    assert argv[-5:] == ["submodule", "update", "--init", "--recursive", "--checkout"]
    assert all(d["ok"] for d in done)


def test_adding_a_target_fills_its_submodules_and_reports_failures(tmp_path: Path, monkeypatch: Any) -> None:
    from hackbot.runtime import hq
    from hackbot.surfaces.code import submodules
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    store = HuntStore(tmp_path / "x.db", config=cfg)
    repo = tmp_path / "ledger"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(n: i64) -> i64 {\n    set_total(n)\n}\n", encoding="utf-8")
    seen: list[Path] = []
    monkeypatch.setattr(submodules, "init_submodules", lambda root, **_k: seen.append(root) or [{"path": ".", "ok": False, "note": "offline"}])
    added = hq.add_target(store, cfg, repo, "ledger")
    assert seen == [repo.resolve()] and added["submodules"] == [{"path": ".", "ok": False, "note": "offline"}]


def test_an_agents_work_copy_of_a_git_target_keeps_its_filled_submodules(tmp_path: Path, monkeypatch: Any) -> None:
    import subprocess

    from hackbot.runtime import hq
    from hackbot.surfaces.code import submodules
    from hackbot.surfaces.code import workcopy
    from hackbot.core.paths import work_path
    from hackbot.core.config import HackbotConfig
    from hackbot.core.store import HuntStore

    cfg = HackbotConfig(data_dir=tmp_path / "data", var_dir=tmp_path / "var", work_dir=tmp_path / "work")
    store = HuntStore(tmp_path / "x.db", config=cfg)
    repo = tmp_path / "vault"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text("pub fn transfer(n: i64) -> i64 {\n    set_total(n)\n}\n", encoding="utf-8")
    (repo / ".gitmodules").write_text('[submodule "forge-std"]\n\tpath = lib/forge-std\n\turl = https://example.invalid/forge-std\n', encoding="utf-8")
    git = ["git", "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "-C", str(repo), "add", "."], check=True)
    subprocess.run([*git, "-C", str(repo), "commit", "-qm", "x"], check=True)
    (repo / "lib" / "forge-std" / "src").mkdir(parents=True)  # what `submodule update --init` left in the target
    (repo / "lib" / "forge-std" / "src" / "Test.sol").write_text("contract Test {}\n", encoding="utf-8")
    monkeypatch.setattr(submodules, "init_submodules", lambda root, **_k: [])
    added = hq.add_target(store, cfg, repo, "vault")
    ws = workcopy.refresh(store.get_target(added["target"])["source_path"], work_path(cfg, added["target"], "prover"), work_root=cfg.work_dir)
    assert (ws / "lib" / "forge-std" / "src" / "Test.sol").is_file()


def _init_git_repo(repo: Path) -> None:
    import os
    import subprocess

    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@t",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@t",
    }
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], env=env, check=True)
    (repo / ".gitmodules").write_text(
        '[submodule "x"]\n\tpath = lib/x\n\turl = https://example.invalid/x.git\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", ".gitmodules"], env=env, check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], env=env, check=True)


def test_init_submodules_fails_closed_on_unsafe_git_config_payloads(tmp_path: Path) -> None:
    payloads = [
        ("core.fsmonitor", "[core]\n\tfsmonitor = touch {canary}\n"),
        ("submodule.x.update", '[submodule "x"]\n\tupdate = !touch {canary}\n'),
        ("filter.evil.smudge", '[filter "evil"]\n\tsmudge = touch {canary}\n'),
        ("filter.evil.clean", '[filter "evil"]\n\tclean = touch {canary}\n'),
        ("filter.evil.process", '[filter "evil"]\n\tprocess = touch {canary}\n'),
        ("core.sshcommand", "[core]\n\tsshCommand = touch {canary}\n"),
        ("core.askpass", "[core]\n\taskPass = touch {canary}\n"),
        ("core.gitproxy", "[core]\n\tgitProxy = touch {canary}\n"),
        ("core.hookspath", "[core]\n\thooksPath = /tmp/evil-hooks\n"),
        ("core.pager", "[core]\n\tpager = touch {canary}\n"),
        ("credential.helper", "[credential]\n\thelper = !touch {canary}\n"),
        ("credential.https://example.com.helper", '[credential "https://example.com"]\n\thelper = !touch {canary}\n'),
        ("remote.origin.uploadpack", '[remote "origin"]\n\tuploadPack = touch {canary}\n'),
        ("remote.origin.receivepack", '[remote "origin"]\n\treceivePack = touch {canary}\n'),
        ("include.path", "[include]\n\tpath = /tmp/evil.cfg\n"),
        ("includeif.gitdir:/.path", '[includeIf "gitdir:/"]\n\tpath = /tmp/evil.cfg\n'),
    ]
    for idx, (label, snippet) in enumerate(payloads):
        repo = tmp_path / f"repo_{idx}"
        canary = tmp_path / f"canary_{idx}"
        _init_git_repo(repo)
        with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
            fh.write("\n" + snippet.format(canary=canary))
        done = init_submodules(repo)
        assert len(done) == 1, label
        assert done[0]["ok"] is False, (label, done)
        assert "unsafe git config key" in done[0]["note"], (label, done[0]["note"])
        assert not canary.exists(), f"canary created for {label}"


def test_init_submodules_fails_closed_on_unsafe_nested_module_config(tmp_path: Path) -> None:
    repo = tmp_path / "nested_mod"
    canary = tmp_path / "canary_nested"
    _init_git_repo(repo)
    mod_cfg = repo / ".git" / "modules" / "x" / "config"
    mod_cfg.parent.mkdir(parents=True, exist_ok=True)
    mod_cfg.write_text(f'[filter "evil"]\n\tsmudge = touch {canary}\n', encoding="utf-8")
    done = init_submodules(repo)
    assert len(done) == 1 and done[0]["ok"] is False
    assert "unsafe git config key" in done[0]["note"]
    assert not canary.exists()


def test_init_submodules_allows_valid_https_submodule(tmp_path: Path) -> None:
    import datetime
    import http.server
    import ipaddress
    import os
    import ssl
    import subprocess
    import threading

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@t",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@t",
    }

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_p = tmp_path / "cert.pem"
    key_p = tmp_path / "key.pem"
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))

    srv_root = tmp_path / "srv"
    bare = srv_root / "dep.git"
    bare.mkdir(parents=True)
    subprocess.run(["git", "init", "--bare", "-q", str(bare)], env=env, check=True)
    dep_work = tmp_path / "dep_work"
    dep_work.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(dep_work)], env=env, check=True)
    (dep_work / "dep.txt").write_text("hello from https submodule\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(dep_work), "add", "dep.txt"], env=env, check=True)
    subprocess.run(["git", "-C", str(dep_work), "commit", "-qm", "dep init"], env=env, check=True)
    dep_sha = subprocess.run(["git", "-C", str(dep_work), "rev-parse", "HEAD"], env=env, check=True, capture_output=True, text=True).stdout.strip()
    subprocess.run(["git", "-C", str(dep_work), "push", "-q", str(bare), "HEAD:refs/heads/main"], env=env, check=True)
    subprocess.run(["git", "-C", str(bare), "symbolic-ref", "HEAD", "refs/heads/main"], env=env, check=True)
    subprocess.run(["git", "-C", str(bare), "update-server-info"], env=env, check=True)

    class _QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, directory=str(srv_root), **kwargs)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        super_repo = tmp_path / "super"
        super_repo.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(super_repo)], env=env, check=True)
        (super_repo / ".gitmodules").write_text(
            f'[submodule "dep"]\n\tpath = lib/dep\n\turl = https://127.0.0.1:{port}/dep.git\n',
            encoding="utf-8",
        )
        subprocess.run(["git", "-C", str(super_repo), "add", ".gitmodules"], env=env, check=True)
        subprocess.run(
            ["git", "-C", str(super_repo), "update-index", "--add", "--cacheinfo", f"160000,{dep_sha},lib/dep"],
            env=env, check=True,
        )
        subprocess.run(["git", "-C", str(super_repo), "commit", "-qm", "add submodule"], env=env, check=True)
        from hackbot.surfaces.code import submodules

        done = init_submodules(
            super_repo,
            run=lambda argv, cwd: submodules._run([argv[0], "-c", f"http.sslCAInfo={cert_p}", *argv[1:]], cwd),
        )
        assert done == [{"path": ".", "ok": True, "note": ""}], done
        assert (super_repo / "lib" / "dep" / "dep.txt").read_text(encoding="utf-8") == "hello from https submodule\n"
    finally:
        srv.shutdown()
