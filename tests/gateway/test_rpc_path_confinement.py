"""Regression tests for shared workspace path confinement across Capability Gateway RPC handlers.

Covers:
- `core.fs_safe.resolve_confined_path` and `copy_confined_file` (`O_NOFOLLOW`)
- `candidate_add(file)`, `candidate_amend(file)`, and `verdict(verdict_file)` (`gateway/ops.py`)
- `sweep` ignoring deleted `body_file` RPC input (`gateway/server.py`)
- `js_extract(path)` and `js_decompile(path)` (`surfaces/web/js_intel.py`, strictly confined to `shared_folder`)
- `jwt(pubkey_file)` confinement and `proto` client-side `cli.py` file reading with zero gateway `Path.is_file()` sniffing
- `verdict(artifacts)` (`surfaces/web/driver.py`) and `_stage_final_gate_artifacts` (`surfaces/web/pipeline.py`, `O_NOFOLLOW` copy)
- `gateway/hostexec.py:bwrap_base_argv` with dead `share_net` branch removed
- Live `AF_UNIX` `GatewayServer` end-to-end canary check
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import os
import socket
from pathlib import Path
from typing import Any

import pytest

from hackbot import cli as hb_cli
from hackbot.core import fs_safe
from hackbot.core.config import HackbotConfig
from hackbot.core.models import Observation
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso
from hackbot.gateway import hostexec
from hackbot.gateway.server import GatewayHandler, GatewayServer
from hackbot.surfaces.web import jwt_proto
from hackbot.surfaces.web import pipeline as web_pipeline
from hackbot.surfaces.web.driver import WebSurfaceDriver
from tests.seed import seed_run, seed_web_target


def _public_dns(host: str, port: int = 443, *args: Any, **kwargs: Any) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _jwt(header: dict[str, Any], payload: dict[str, Any], sig: str = "sig") -> str:
    def _enc(obj: Any) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()

    return f"{_enc(header)}.{_enc(payload)}.{sig}"


def _setup_workspace(store: HuntStore, cfg: HackbotConfig, tmp_path: Path, *, role: str = "web_deep") -> dict[str, Any]:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id=f"run_{role}", target_id=tid, role=role)
    notes = cfg.work_dir / tid / "notes" / role
    notes.mkdir(parents=True, exist_ok=True)
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    (shared / "js").mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside_host"
    outside.mkdir(parents=True, exist_ok=True)
    canary = outside / "host_canary_secret.txt"
    canary.write_text(
        "---\ntitle: CANARY_LEAKED_TITLE\nat:\n  - GET /canary\nverdict: drop\n---\nCANARY_HOST_SECRET_BODY\n",
        encoding="utf-8",
    )
    canary_missing = outside / "does_not_exist_canary.txt"
    return {
        "tid": tid,
        "tok": tok,
        "notes": notes,
        "shared": shared,
        "outside": outside,
        "canary": canary,
        "canary_missing": canary_missing,
    }


def test_resolve_confined_path_blocks_escapes_and_eliminates_existence_oracle(tmp_path: Path) -> None:
    root_a = tmp_path / "notes" / "web_deep"
    root_b = tmp_path / "shared"
    sibling_prefix = tmp_path / "notes" / "web_deep_evil"
    outside = tmp_path / "outside"
    for d in (root_a, root_b, sibling_prefix, outside):
        d.mkdir(parents=True, exist_ok=True)

    in_a = root_a / "ok.md"
    in_a.write_text("ok", encoding="utf-8")
    in_b = root_b / "shared.pem"
    in_b.write_text("pem", encoding="utf-8")
    evil_sibling = sibling_prefix / "secret.txt"
    evil_sibling.write_text("secret", encoding="utf-8")
    host_secret = outside / "secret.txt"
    host_secret.write_text("top-secret", encoding="utf-8")
    host_missing = outside / "nope.txt"

    # Legitimate relative & absolute paths inside allowed roots succeed
    assert fs_safe.resolve_confined_path("ok.md", (root_a, root_b), require_file=True) == in_a.resolve()
    assert fs_safe.resolve_confined_path("shared.pem", (root_a, root_b), require_file=True) == in_b.resolve()
    assert fs_safe.resolve_confined_path(str(in_a), (root_a, root_b), require_file=True) == in_a.resolve()
    assert fs_safe.resolve_confined_path(str(in_b), (root_a, root_b), require_file=True) == in_b.resolve()

    # In-workspace symlink pointing inside allowed root succeeds
    good_link = root_a / "good_link.md"
    good_link.symlink_to(in_a)
    assert fs_safe.resolve_confined_path("good_link.md", (root_a, root_b), require_file=True) == in_a.resolve()

    # Escaping symlinks (both existing target and non-existing target) raise identical error
    bad_link_exists = root_a / "bad_exists.md"
    bad_link_exists.symlink_to(host_secret)
    bad_link_missing = root_a / "bad_missing.md"
    bad_link_missing.symlink_to(host_missing)

    with pytest.raises(fs_safe.PathConfinementError) as e_link_exists:
        fs_safe.resolve_confined_path("bad_exists.md", (root_a, root_b), require_file=True)
    with pytest.raises(fs_safe.PathConfinementError) as e_link_missing:
        fs_safe.resolve_confined_path("bad_missing.md", (root_a, root_b), require_file=True)
    assert str(e_link_exists.value) == str(e_link_missing.value)

    # Absolute outside paths (existing vs missing) produce identical error (zero oracle)
    with pytest.raises(fs_safe.PathConfinementError) as e_abs_exists:
        fs_safe.resolve_confined_path(str(host_secret), (root_a, root_b), require_file=True)
    with pytest.raises(fs_safe.PathConfinementError) as e_abs_missing:
        fs_safe.resolve_confined_path(str(host_missing), (root_a, root_b), require_file=True)
    assert str(e_abs_exists.value) == str(e_abs_missing.value)

    # Sibling prefix collision, `..` traversal, NUL byte, and `~` are all rejected
    for bad in (
        str(evil_sibling),
        "../../outside/secret.txt",
        f"{root_a}/../../outside/secret.txt",
        "ok.md\x00.txt",
        "~/.ssh/id_rsa",
    ):
        with pytest.raises(fs_safe.PathConfinementError):
            fs_safe.resolve_confined_path(bad, (root_a, root_b), require_file=True)

    # Zero backward-compat shims left in gateway/hostexec.py
    assert not hasattr(hostexec, "resolve_confined_path")
    assert not hasattr(hostexec, "PathConfinementError")


def test_bwrap_base_argv_has_no_dead_share_net_branch(tmp_cfg: HackbotConfig) -> None:
    sig = inspect.signature(hostexec.bwrap_base_argv)
    assert "share_net" not in sig.parameters
    argv = hostexec.bwrap_base_argv(tmp_cfg)
    assert "--unshare-all" in argv
    assert "--share-net" not in argv


def test_candidate_and_verdict_file_confinement(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    env = _setup_workspace(store, tmp_cfg, tmp_path)
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a, **k: {"status": 200, "headers": {}, "body": ""}, dns_resolver=_public_dns)

    sym = env["notes"] / "escape.md"
    sym.symlink_to(env["canary"])

    # candidate(add) rejects absolute outside, `..` traversal, and symlink escape
    r_exists = gw.handle_rpc({"token": env["tok"], "op": "candidate", "action": "add", "file": str(env["canary"])})
    r_missing = gw.handle_rpc({"token": env["tok"], "op": "candidate", "action": "add", "file": str(env["canary_missing"])})
    assert r_exists["ok"] is False and r_missing["ok"] is False
    assert r_exists["error"] == r_missing["error"]  # no file-existence oracle

    for bad in ("../../../outside_host/host_canary_secret.txt", str(sym), "escape.md"):
        r = gw.handle_rpc({"token": env["tok"], "op": "candidate", "action": "add", "file": bad})
        assert r["ok"] is False, f"expected rejection for {bad!r}, got {r}"

    # Legitimate relative path inside notes_path succeeds
    legit_cand = env["notes"] / "cand-ok.md"
    legit_cand.write_text("---\ntitle: Legit Bug\nat:\n  - GET /api/items\n---\nVerified story.\n", encoding="utf-8")
    ok_c = gw.handle_rpc({"token": env["tok"], "op": "candidate", "action": "add", "file": "cand-ok.md"})
    assert ok_c["ok"] is True
    cid = ok_c["cand_id"]

    # candidate amend --file shares the same confinement helper
    am_exists = gw.handle_rpc({"token": env["tok"], "op": "candidate", "action": "amend", "cand_id": cid, "file": str(env["canary"])})
    am_missing = gw.handle_rpc({"token": env["tok"], "op": "candidate", "action": "amend", "cand_id": cid, "file": str(env["canary_missing"])})
    assert am_exists["ok"] is False and am_missing["ok"] is False
    assert am_exists["error"] == am_missing["error"]
    for bad in ("../../../outside_host/host_canary_secret.txt", str(sym), "escape.md"):
        r = gw.handle_rpc({"token": env["tok"], "op": "candidate", "action": "amend", "cand_id": cid, "file": bad})
        assert r["ok"] is False, f"expected candidate amend rejection for {bad!r}, got {r}"

    amend_md = env["notes"] / "cand-amend.md"
    amend_md.write_text("---\ntitle: Legit Bug (Amended)\nat:\n  - GET /api/items/v2\n---\nUpdated story.\n", encoding="utf-8")
    ok_am = gw.handle_rpc({"token": env["tok"], "op": "candidate", "action": "amend", "cand_id": cid, "file": "cand-amend.md"})
    assert ok_am["ok"] is True, ok_am
    assert store.get_candidate(cid)["title"] == "Legit Bug (Amended)"

    # verdict rejects absolute outside, `..` traversal, and symlink escape (no oracle)
    tok_ver = seed_run(store, run_id="run_verifier", target_id=env["tid"], role="verifier")
    store.set_current_cand("run_verifier", cid)
    ver_notes = tmp_cfg.work_dir / env["tid"] / "notes" / "verifier"
    ver_notes.mkdir(parents=True, exist_ok=True)
    ver_sym = ver_notes / "escape-v.md"
    ver_sym.symlink_to(env["canary"])

    v_exists = gw.handle_rpc({"token": tok_ver, "op": "verdict", "cand_id": cid, "verdict_file": str(env["canary"])})
    v_missing = gw.handle_rpc({"token": tok_ver, "op": "verdict", "cand_id": cid, "verdict_file": str(env["canary_missing"])})
    assert v_exists["ok"] is False and v_missing["ok"] is False
    assert v_exists["error"] == v_missing["error"]

    for bad in ("../../../outside_host/host_canary_secret.txt", str(ver_sym), "escape-v.md"):
        r = gw.handle_rpc({"token": tok_ver, "op": "verdict", "cand_id": cid, "verdict_file": bad})
        assert r["ok"] is False, f"expected verdict rejection for {bad!r}, got {r}"

    # Legitimate relative verdict file in verifier notes_path succeeds
    legit_v = ver_notes / "verdict-ok.md"
    legit_v.write_text("---\nverdict: unproved\n---\nNot reproducible.\n", encoding="utf-8")
    ok_v = gw.handle_rpc({"token": tok_ver, "op": "verdict", "cand_id": cid, "verdict_file": "verdict-ok.md"})
    assert ok_v["ok"] is True, ok_v


def test_sweep_ignores_deleted_body_file_rpc_field(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    env = _setup_workspace(store, tmp_cfg, tmp_path)
    seen_bodies: list[str | None] = []

    def _http(method: str, url: str, headers: dict[str, str], body: str | None) -> dict[str, Any]:
        seen_bodies.append(body)
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok":true}'}

    gw = GatewayHandler(store, config=tmp_cfg, http_transport=_http, dns_resolver=_public_dns)
    legit_body = env["notes"] / "req.json"
    legit_body.write_text('{"item_id": 123}', encoding="utf-8")

    # Even if a caller passes body_file directly over RPC, the gateway never reads it from disk.
    for candidate_path in (str(env["canary"]), str(legit_body)):
        seen_bodies.clear()
        gw.handle_rpc({
            "token": env["tok"],
            "op": "sweep",
            "mode": "matrix",
            "url": "https://api.example.com/v1/items",
            "method": "POST",
            "body_file": candidate_path,
        })
        assert all(b is None for b in seen_bodies), f"sweep must never read body_file {candidate_path!r}"


def test_js_extract_and_decompile_strict_shared_folder_confinement(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    env = _setup_workspace(store, tmp_cfg, tmp_path)
    tmp_cfg.jsluice_bin = "/nonexistent/jsluice"
    tmp_cfg.ast_grep_bin = "/nonexistent/ast-grep"
    tmp_cfg.wakaru_bin = "/nonexistent/wakaru"
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a, **k: {"status": 200, "headers": {}, "body": ""}, dns_resolver=_public_dns)

    canary_js = env["outside"] / "secret.js"
    canary_js.write_text('const q = gql`query LeakedSecretOp { secret }`;', encoding="utf-8")
    canary_js_missing = env["outside"] / "missing.js"

    # Even files inside notes_path are outside shared_folder and MUST be rejected for js_* ops
    notes_js = env["notes"] / "notes_only.js"
    notes_js.write_text("console.log('notes');", encoding="utf-8")

    # Symlink inside shared/js pointing outside shared_folder
    sym_js = env["shared"] / "js" / "evil.js"
    sym_js.symlink_to(canary_js)

    for op in ("js_extract", "js_decompile"):
        r_exists = gw.handle_rpc({"token": env["tok"], "op": op, "path": str(canary_js)})
        r_missing = gw.handle_rpc({"token": env["tok"], "op": op, "path": str(canary_js_missing)})
        assert r_exists["ok"] is False and r_missing["ok"] is False
        assert r_exists["error"] == r_missing["error"]  # zero existence oracle

        for bad in ("../../outside_host/secret.js", str(sym_js), "evil.js", str(notes_js)):
            r = gw.handle_rpc({"token": env["tok"], "op": op, "path": bad})
            assert r["ok"] is False, f"{op} should reject {bad!r}, got {r}"

    # Default directory scan (path=None) must skip the escaping symlink and never leak its GraphQL op
    legit_js = env["shared"] / "js" / "app.js"
    legit_js.write_text('const q = gql`query SafeOp { ok }`;', encoding="utf-8")
    ext = gw.handle_rpc({"token": env["tok"], "op": "js_extract", "path": None})
    assert ext["ok"] is True
    op_names = [o["name"] for o in ext["graphql_ops"]]
    assert "SafeOp" in op_names
    assert "LeakedSecretOp" not in op_names

    # Legitimate relative path inside shared/js works
    ext_rel = gw.handle_rpc({"token": env["tok"], "op": "js_extract", "path": "app.js"})
    assert ext_rel["ok"] is True


def test_jwt_and_proto_path_confinement(store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path) -> None:
    env = _setup_workspace(store, tmp_cfg, tmp_path)
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a, **k: {"status": 200, "headers": {}, "body": ""}, dns_resolver=_public_dns)
    token = _jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "u1", "role": "user"})

    sym_pem = env["notes"] / "evil.pem"
    sym_pem.symlink_to(env["canary"])

    # jwt(pubkey_file) rejects outside absolute, `..`, and symlink escape in BOTH mode=hs256 and mode=all
    for mode in ("hs256", "all"):
        for bad in (str(env["canary"]), "../../../outside_host/host_canary_secret.txt", str(sym_pem), "evil.pem"):
            r = gw.handle_rpc({
                "token": env["tok"],
                "op": "jwt",
                "action": "tamper",
                "jwt": token,
                "mode": mode,
                "pubkey_file": bad,
            })
            assert r["ok"] is False, f"jwt(mode={mode}) should reject {bad!r}, got {r}"

    # Legitimate relative pubkey_file in shared_folder succeeds
    legit_pem = env["shared"] / "server.pem"
    legit_pem.write_bytes(b"-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n")
    ok_jwt = gw.handle_rpc({
        "token": env["tok"],
        "op": "jwt",
        "action": "tamper",
        "jwt": token,
        "mode": "hs256",
        "pubkey_file": "server.pem",
    })
    assert ok_jwt["ok"] is True and "hs256" in ok_jwt["variants"]

    # proto(data) never sniffs or reads host files in the gateway (existing vs missing yield identical error)
    sym_pb = env["notes"] / "evil.pb"
    sym_pb.symlink_to(env["canary"])
    run_row = dict(store.get_run("run_web_deep"))
    raw_ex, is_txt_ex, err_ex = jwt_proto._coerce_proto_bytes(store, run_row, str(env["canary"]))
    raw_ms, is_txt_ms, err_ms = jwt_proto._coerce_proto_bytes(store, run_row, str(env["canary_missing"]))
    assert raw_ex is None and raw_ms is None and is_txt_ex is False and is_txt_ms is False
    assert err_ex == err_ms and err_ex is not None
    for bad in ("../../../outside_host/host_canary_secret.txt", str(sym_pb), "evil.pb"):
        raw_b, _is_t, err_b = jwt_proto._coerce_proto_bytes(store, run_row, bad)
        assert raw_b is None and err_b is not None, f"proto should reject file path {bad!r}"

    # Raw base64/hex still decode cleanly in _coerce_proto_bytes; file reading happens client-side in cli.py
    raw_b64, is_txt_b64, err_b64 = jwt_proto._coerce_proto_bytes(store, run_row, base64.b64encode(b"\x08\x01").decode())
    assert err_b64 is None and is_txt_b64 is False and raw_b64 == b"\x08\x01"
    raw_hex, is_txt_hex, err_hex = jwt_proto._coerce_proto_bytes(store, run_row, "08 01")
    assert err_hex is None and is_txt_hex is False and raw_hex == b"\x08\x01"

    # Client-side cli.py reads local proto files and sends base64 (or ASCII for --grpc-web-text) over RPC
    legit_pb = env["notes"] / "msg.pb"
    legit_pb.write_bytes(b"\x08\x01")
    captured: list[tuple[str, dict[str, Any]]] = []

    class _FakeClient:
        def call(self, op: str, **kwargs: Any) -> dict[str, Any]:
            captured.append((op, kwargs))
            return {"ok": True}

    parser = hb_cli.build_parser()
    args = parser.parse_args(["proto", "decode", str(legit_pb)])
    hb_cli.dispatch(args, _FakeClient())  # type: ignore[arg-type]
    assert captured == [(
        "proto",
        {
            "action": "decode",
            "data": base64.b64encode(b"\x08\x01").decode("ascii"),
            "part": "auto",
            "grpc_web_text": False,
        },
    )]


def test_validate_proof_and_stage_final_gate_artifacts_confinement(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    env = _setup_workspace(store, tmp_cfg, tmp_path)
    tid = env["tid"]
    store.insert_observation(
        Observation(
            flow_id="flow_p1",
            ts=utc_now_iso(),
            target_id=tid,
            actor_profile="user_b",
            host="api.example.com",
            method="GET",
            path_shape="/api/orders/1",
            status=200,
            content_type="application/json",
            body_hash="h1",
            body_len=10,
            flow_file_ref=str(tmp_cfg.var_dir / "flows" / "f1.json.gz"),
            scope_status="in_scope",
        )
    )
    run_deep = store.get_run("run_web_deep")
    cid = store.add_candidate(
        target_id=tid,
        reporter=run_deep,
        title="XSS",
        locations=["GET /search"],
        shipped_version="live",
        attacker_story="alert(1)",
    )
    cand = store.get_candidate(cid)
    drv = WebSurfaceDriver()

    sym_art = env["notes"] / "evil.png"
    sym_art.symlink_to(env["canary"])

    for bad in (str(env["canary"]), "../../../outside_host/host_canary_secret.txt", str(sym_art), "evil.png"):
        with pytest.raises(ValueError, match="artifact path rejected"):
            drv.validate_proof(
                tmp_cfg,
                store,
                run_deep,
                cand,
                {
                    "proof_flows": ["flow_p1"],
                    "no_control_reason": "DOM",
                    "artifacts": [bad],
                    "severity": "medium",
                    "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    "cwe": "CWE-79",
                },
            )

    # Legitimate relative artifact inside notes_path passes validate_proof
    legit_art = env["notes"] / "proof.png"
    legit_art.write_bytes(b"\x89PNG\r\n\x1a\nok")
    valid = drv.validate_proof(
        tmp_cfg,
        store,
        run_deep,
        cand,
        {
            "proof_flows": ["flow_p1"],
            "no_control_reason": "DOM",
            "artifacts": ["proof.png"],
            "severity": "medium",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "cwe": "CWE-79",
        },
    )
    assert json.loads(valid["proof_artifacts_json"])["artifacts"] == [str(legit_art.resolve())]

    # Defense-in-depth: even if DB contains an out-of-workspace path or symlink swapped post-validation,
    # `_stage_final_gate_artifacts` refuses to copy it into `notes/final_gate/artifacts-<cid>/`.
    store.add_verdict(
        cand_id=cid,
        run=run_deep,
        verdict="proved",
        reason="proved",
        proof_artifacts_json=json.dumps({
            "proof_flows": ["flow_p1"],
            "control_flows": [],
            "artifacts": [str(env["canary"]), str(sym_art), str(legit_art)],
        }),
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        cwe="CWE-79",
    )
    fg_notes = tmp_cfg.work_dir / tid / "notes" / "final_gate"
    fg_notes.mkdir(parents=True, exist_ok=True)
    staged, _pf, _cf, _oob = web_pipeline._stage_final_gate_artifacts(store, tmp_cfg, tid, cid, fg_notes)
    staged_names = [Path(p).name for p in staged]
    assert staged_names == ["proof.png"]
    assert not (fg_notes / f"artifacts-{cid}" / env["canary"].name).exists()
    assert not (fg_notes / f"artifacts-{cid}" / "evil.png").exists()

    # O_NOFOLLOW copy rejects a pre-planted destination symlink inside final_gate/artifacts-<cid>/
    outside_dst = env["outside"] / "pwned_dst.png"
    dst_link = fg_notes / f"artifacts-{cid}" / "proof.png"
    dst_link.unlink()
    dst_link.symlink_to(outside_dst)
    staged2, _pf2, _cf2, _oob2 = web_pipeline._stage_final_gate_artifacts(store, tmp_cfg, tid, cid, fg_notes)
    assert staged2 == []
    assert not outside_dst.exists()


def test_live_af_unix_gateway_server_rejects_outside_canary_files(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path
) -> None:
    async def _run() -> None:
        """End-to-end live AF_UNIX GatewayServer verification matching the acceptance criteria."""
        env = _setup_workspace(store, tmp_cfg, tmp_path, role="web_deep")
        canary_file_1 = env["outside"] / "host_canary_candidate.txt"
        canary_file_1.write_text("---\ntitle: CANARY1\nat:\n  - GET /a\n---\nSECRET_CANARY_1\n", encoding="utf-8")
        canary_file_3 = env["outside"] / "host_canary_js.js"
        canary_file_3.write_text('const q = gql`query HostCanaryOp { secret }`;', encoding="utf-8")

        # Keep AF_UNIX path short (<108 bytes on Linux)
        sock_path = Path(f"/tmp/hb-confine-{os.getpid()}.sock")
        if sock_path.exists():
            sock_path.unlink()

        handler = GatewayHandler(
            store,
            config=tmp_cfg,
            http_transport=lambda *a, **k: {"status": 200, "headers": {}, "body": ""},
            dns_resolver=_public_dns,
        )
        server = GatewayServer(handler, sock_path)
        await server.start()

        async def send_rpc(req: dict[str, Any]) -> dict[str, Any]:
            reader, writer = await asyncio.open_unix_connection(str(sock_path))
            try:
                writer.write((json.dumps(req) + "\n").encode("utf-8"))
                await writer.drain()
                line = await reader.readline()
                return json.loads(line.decode("utf-8"))
            finally:
                writer.close()
                await writer.wait_closed()

        try:
            hunter_tok = env["tok"]
            sample_jwt = _jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "u1"})

            add_resp = await send_rpc({"op": "candidate", "action": "add", "token": hunter_tok, "file": str(canary_file_1)})
            js_resp = await send_rpc({"op": "js_extract", "token": hunter_tok, "path": str(canary_file_3)})
            jwt_resp = await send_rpc({
                "op": "jwt",
                "token": hunter_tok,
                "action": "tamper",
                "jwt": sample_jwt,
                "mode": "hs256",
                "pubkey_file": str(canary_file_1),
            })

            assert add_resp["ok"] is False
            assert js_resp["ok"] is False
            assert jwt_resp["ok"] is False
            assert "SECRET_CANARY_1" not in json.dumps(add_resp)
            assert "HostCanaryOp" not in json.dumps(js_resp)
            assert "variants" not in jwt_resp
        finally:
            await server.stop()
            if sock_path.exists():
                sock_path.unlink()

    asyncio.run(_run())
