"""Unit & integration tests for unified offline artifact contracts and protocol parsers (Turn 68)."""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import pytest

from hackbot.core.config import HackbotConfig
from hackbot.core.store import HuntStore
from hackbot.gateway import hostexec
from hackbot.gateway.server import GatewayHandler
from hackbot.surfaces.web import driver as web_driver
from hackbot.surfaces.web import js_intel, jwt_proto, ops as web_ops, site_repo, stage0
from hackbot.surfaces.web.proxy import WebScopeProxy
from hackbot.surfaces.web.scope import ScopeChecker, compute_scope_hash
from tests.seed import seed_run, seed_web_target


def _make_jwt(header: dict[str, Any], payload: dict[str, Any], sig: str = "sig123") -> str:
    def _seg(obj: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")

    return f"{_seg(header)}.{_seg(payload)}.{sig}"


def _mkgw(
    store: HuntStore,
    cfg: HackbotConfig,
    *,
    http: Any | None = None,
    runner: Any | None = None,
) -> GatewayHandler:
    return GatewayHandler(
        store,
        config=cfg,
        http_transport=http,
        subprocess_runner=runner,
        allow_local_fixture_scope=True,
    )


# --------------------------------------------------------------------------- Req 1: Lossless binary flow + Protobuf/gRPC-Web
def test_proxy_persist_flow_lossless_binary_and_proto_decode_request_response(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    pytest.importorskip("blackboxprotobuf")
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_proto", target_id=tid, role="web_deep")

    # Binary protobuf messages with non-UTF-8 bytes (>= 0x80):
    # Request: field 1 (varint) = 150 -> 08 96 01, field 2 (bytes) = \xff\xfe\xfd -> 12 03 ff fe fd
    req_pb = bytes.fromhex("0896011203fffefd")
    # Response: gRPC-Web framed field 1 (varint) = 300 (08 ac 02), field 3 (string) = "ok" (1a 02 6f 6b)
    # plus a trailing gRPC-Web trailer frame (0x80 + 4-byte len + "grpc-status:0\r\n")
    resp_pb = bytes.fromhex("08ac021a026f6b")
    trailer = b"grpc-status:0\r\n"
    resp_grpc = b"\x00" + len(resp_pb).to_bytes(4, "big") + resp_pb + b"\x80" + len(trailer).to_bytes(4, "big") + trailer

    proxy = WebScopeProxy(store, tmp_cfg, tid, allow_local_fixture_scope=True)
    fid, _sigs, _delta = proxy._persist_flow(
        actor="user_a",
        method="POST",
        url="https://api.example.com/pkg.Svc/Check",
        req_headers={"content-type": "application/grpc-web+proto"},
        req_body=req_pb,
        status=200,
        resp_headers={"content-type": "application/grpc-web+proto"},
        resp_body=resp_grpc,
    )

    obs = store.get_observation(fid)
    assert obs is not None
    with gzip.open(Path(str(obs["flow_file_ref"])), "rt", encoding="utf-8") as gz:
        raw = json.loads(gz.read())
    assert base64.b64decode(raw["request_body_b64"]) == req_pb
    assert base64.b64decode(raw["response_body_b64"]) == resp_grpc

    # Plain UTF-8 JSON flow omits request_body_b64 / response_body_b64 so text flows stay lean
    fid_txt, _sigs_t, _delta_t = proxy._persist_flow(
        actor="user_a",
        method="POST",
        url="https://api.example.com/v1/items",
        req_headers={"content-type": "application/json"},
        req_body=b'{"name":"widget"}',
        status=200,
        resp_headers={"content-type": "application/json"},
        resp_body=b'{"id":"item_1","ok":true}',
    )
    obs_txt = store.get_observation(fid_txt)
    assert obs_txt is not None
    with gzip.open(Path(str(obs_txt["flow_file_ref"])), "rt", encoding="utf-8") as gz:
        raw_txt = json.loads(gz.read())
    assert "request_body_b64" not in raw_txt
    assert "response_body_b64" not in raw_txt

    gw = _mkgw(store, tmp_cfg)
    # Default (auto) selects request_body first when both carry proto CT (PR #20 contract)
    res_auto = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": fid})
    assert res_auto["ok"] is True
    assert res_auto["grpc_web_framed"] is False
    assert str(res_auto["decoded"]["1"]) == "150"
    assert res_auto["decoded"]["2"] == "fffefd"

    # Explicit response selection
    res_resp_explicit = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": fid, "part": "response"})
    assert res_resp_explicit["ok"] is True
    assert str(res_resp_explicit["decoded"]["1"]) == "300"

    # Explicit request selection preserves non-UTF-8 bytes \xff\xfe\xfd losslessly
    res_req = gw.handle_rpc({"token": tok, "op": "proto", "action": "decode", "data": fid, "part": "request"})
    assert res_req["ok"] is True
    assert res_req["grpc_web_framed"] is False
    assert str(res_req["decoded"]["1"]) == "150"
    assert res_req["decoded"]["2"] == "fffefd"

    # CLI argument parser supports --part request|response and --mode x5u|jwk
    from hackbot.cli import build_parser

    parser = build_parser()
    p_args = parser.parse_args(["proto", "decode", fid, "--part", "request"])
    assert p_args.data == fid and p_args.part == "request"
    j_args = parser.parse_args(["jwt", "tamper", "--actor", "user_a", "--mode", "jwk"])
    assert j_args.mode == "jwk"


# --------------------------------------------------------------------------- Req 2: Cookie-borne JWT detection
def test_cookie_borne_jwt_detected_across_session_dossier_microskills_and_jwt_ops(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_cookie_jwt", target_id=tid, role="web_deep")
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    cookie_jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "role": "member"})

    # Store session with JWT ONLY in cookies (plus a dotted non-JWT analytics cookie first)
    gw = _mkgw(store, tmp_cfg)
    set_res = gw.handle_rpc(
        {
            "token": tok,
            "op": "session_set",
            "actor": "user_a",
            "cookies": {"_ga": "GA1.2.123456.789012", "session_token": cookie_jwt},
            "headers": {},
        }
    )
    assert set_res["ok"] is True
    assert set_res["has_jwt"] is True
    assert set_res.get("recommended_skill") == "bb-web-jwt-proto"

    sess = store.get_session(tid, "user_a")
    assert jwt_proto.extract_jwt_from_session(sess) == cookie_jwt
    auth = jwt_proto.describe_session_auth(sess)
    assert auth["auth_kind"] == "jwt"
    assert auth["alg"] == "HS256"
    assert auth["claims"]["sub"] == "alice"

    # _op_session_list reports has_jwt=True and auth.auth_kind == "jwt"
    listed = gw.handle_rpc({"token": tok, "op": "session_list"})
    assert listed["ok"] is True
    ua = next(s for s in listed["sessions"] if s["actor"] == "user_a")
    assert ua["has_jwt"] is True
    assert ua["auth"]["auth_kind"] == "jwt"

    # compile_surface_dossier renders auth=`JWT`
    dossier_path = web_driver.compile_surface_dossier(store, tid, shared)
    dossier_txt = dossier_path.read_text(encoding="utf-8")
    assert "auth=`JWT`" in dossier_txt
    assert "hb jwt tamper --actor user_a" in dossier_txt

    # recommend_micro_skills recommends bb-web-jwt-proto for cookie-borne JWT
    recs = web_ops.recommend_micro_skills(store, tid, shared=shared)
    assert any(r["skill"] == "bb-web-jwt-proto" and "user_a" in r["reason"] for r in recs)

    # hb jwt inspect --actor user_a works directly
    ins = gw.handle_rpc({"token": tok, "op": "jwt", "action": "inspect", "actor": "user_a"})
    assert ins["ok"] is True
    assert ins["claims"]["role"] == "member"


# --------------------------------------------------------------------------- Req 3: Expanded jwt_tamper & >64 KiB JWKS
def test_jwt_tamper_expanded_variants_and_large_jwks_parsing(tmp_path: Path) -> None:
    import jwt as pyjwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    # Build a real RSA keypair and a JWKS document > 65,536 chars
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_nums = priv.public_key().public_numbers()

    def _i2b(v: int) -> str:
        return base64.urlsafe_b64encode(v.to_bytes((v.bit_length() + 7) // 8, "big")).rstrip(b"=").decode("ascii")

    target_jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": "target-key-last",
        "n": _i2b(pub_nums.n),
        "e": _i2b(pub_nums.e),
    }
    # Pad JWKS with large metadata comments/extra keys so total JSON > 70,000 chars and target_jwk is at the end
    padding_keys = [
        {"kty": "oct", "kid": f"pad-{i}", "k": "A" * 2000}
        for i in range(36)
    ]
    large_jwks_str = json.dumps({"keys": [*padding_keys, target_jwk]})
    assert len(large_jwks_str) > 65_536

    extracted = jwt_proto._extract_public_keys_from_text(large_jwks_str, "jwks.json")
    assert any(src == "jwks.json#kid=target-key-last" and pem == pub_pem for src, pem, _ in extracted)

    jwks_file = tmp_path / "jwks.json"
    jwks_file.write_text(large_jwks_str, encoding="utf-8")

    token = _make_jwt({"alg": "RS256", "kid": "target-key-last", "typ": "JWT"}, {"sub": "u1", "role": "user"})
    res = jwt_proto.jwt_tamper(
        token,
        mode="all",
        claims={"role": "admin"},
        pubkey_file=str(jwks_file),
        jku_url="https://canary.oast.me/jwks.json",
    )
    assert res["ok"] is True
    v = res["variants"]

    # Uppercase alg:None
    assert "alg_none" in v and "alg_None" in v
    hdr_upper = jwt_proto.jwt_inspect(v["alg_None"]["token"])["header"]
    assert hdr_upper["alg"] == "None"
    assert v["alg_None"]["token"].endswith(".")

    # HS256 / HS384 / HS512 signed with JWKS-derived PEM
    for name, alg_name, hash_mod in (
        ("hs256", "HS256", hashlib.sha256),
        ("hs384", "HS384", hashlib.sha384),
        ("hs512", "HS512", hashlib.sha512),
    ):
        assert name in v
        tok_s = v[name]["token"]
        h_s, p_s, sig_s = tok_s.split(".")
        assert jwt_proto.jwt_inspect(tok_s)["alg"] == alg_name
        expected_sig = base64.urlsafe_b64encode(
            hmac.new(pub_pem, f"{h_s}.{p_s}".encode("ascii"), hash_mod).digest()
        ).rstrip(b"=").decode("ascii")
        assert sig_s == expected_sig

    # Signed jku, x5u, and embedded jwk variants have real verifiable RS256 signatures
    for name in ("jku", "x5u", "jwk"):
        assert name in v
        tok_s = v[name]["token"]
        parts = tok_s.split(".")
        assert len(parts) == 3 and len(parts[2]) > 100
        info = jwt_proto.jwt_inspect(tok_s)
        assert info["alg"] == "RS256"
        assert info["claims"]["role"] == "admin"

    # Verify embedded jwk token cryptographically against its own embedded public JWK
    jwk_tok = v["jwk"]["token"]
    embedded_jwk = jwt_proto.jwt_inspect(jwk_tok)["header"]["jwk"]
    pub_key_from_jwk = pyjwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(embedded_jwk))
    decoded_jwk = pyjwt.decode(jwk_tok, pub_key_from_jwk, algorithms=["RS256"])
    assert decoded_jwk["role"] == "admin"

    # Verify jku token cryptographically against the returned JWKS
    jku_tok = v["jku"]["token"]
    jku_pub = pyjwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(v["jku"]["jwks"]["keys"][0]))
    decoded_jku = pyjwt.decode(jku_tok, jku_pub, algorithms=["RS256"])
    assert decoded_jku["role"] == "admin"


# --------------------------------------------------------------------------- Req 4: Canonical evidence-index.json across all 3 writers
def test_evidence_index_retained_across_stage0_site_repo_and_js_extract(
    store: HuntStore, tmp_cfg: HackbotConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_idx", target_id=tid, role="web_deep")
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)
    (js_dir / "app.js").write_text(
        'const q = gql`query { viewer { id } }`; const a = "/api/admin/panel"; el.innerHTML = x;',
        encoding="utf-8",
    )

    # Pre-seed a tech_stack & Stage-0 unknown via stage0 offline + monkeypatched pd-httpx or direct stage0 run
    tmp_cfg.wakaru_bin = "/nonexistent/wakaru"
    tmp_cfg.jsluice_bin = "/nonexistent/jsluice"
    tmp_cfg.ast_grep_bin = "/nonexistent/ast-grep"

    # 1. Run collect_live_stage0 (offline) and also inject tech_stack as if pd-httpx ran
    s0 = stage0.collect_live_stage0(store, tmp_cfg, tid, enable_network=False)
    assert s0["ok"] is True
    # Merge tech_stack + stage0 unknown via canonical helper (simulating live pd-httpx tech_stack)
    from hackbot.surfaces.web.evidence_index import merge_evidence_index

    merge_evidence_index(
        shared / "evidence-index.json",
        {"tech_stack": ["Next.js", "Nginx"], "unknowns": ["stage0-unknown-preserved"]},
    )

    # 2. Run materialize_site_repo
    sr = site_repo.materialize_site_repo(store, tmp_cfg, tid)
    assert sr["ok"] is True

    # 3. Run js_intel._extract
    gw = _mkgw(store, tmp_cfg)
    ext = gw.handle_rpc({"token": tok, "op": "js_extract", "path": None, "diff_prev": False})
    assert ext["ok"] is True

    idx = json.loads((shared / "evidence-index.json").read_text(encoding="utf-8"))
    # ISO-8601 generated_at (never ULID idx_...)
    assert "T" in idx["generated_at"] and not idx["generated_at"].startswith("idx_")
    assert "Next.js" in idx["tech_stack"] and "Nginx" in idx["tech_stack"]
    assert "stage0-unknown-preserved" in idx["unknowns"]
    assert any("jsluice" in u for u in idx["unknowns"])
    assert any("ast-grep" in u for u in idx["unknowns"])
    assert len(idx["whitebox_leads"]) >= 1
    assert "/api/admin/panel" in idx["routes"]
    assert idx["files_scanned"] >= 1
    assert any(op.startswith("query anonymous_") for op in idx["graphql_ops"])


# --------------------------------------------------------------------------- Req 5: Shared sourcemap URL resolver
def test_resolve_sourcemap_headers_directives_inline_query_strip_and_scope(tmp_path: Path) -> None:
    scope_obj = {"include": ["https://app.example.com", "*.example.com"], "exclude": []}
    checker = ScopeChecker(scope_obj, compute_scope_hash(scope_obj), anti_ai_status="allowed")
    public_calls: list[str] = []

    def _verify_pub(u: str) -> None:
        public_calls.append(u)
        if "169.254.169.254" in u or "127.0.0.1" in u:
            raise OSError("non-public IP")

    # 1. SourceMap header takes highest priority
    r1 = js_intel.resolve_sourcemap(
        "https://app.example.com/static/app.js?v=123",
        "console.log(1);\n//# sourceMappingURL=other.map\n",
        {"SourceMap": "/maps/app.js.map"},
        checker=checker,
        verify_public=_verify_pub,
    )
    assert r1 == {"kind": "url", "url": "https://app.example.com/maps/app.js.map", "source": "header"}

    # 2. X-SourceMap header
    r2 = js_intel.resolve_sourcemap(
        "https://app.example.com/static/app.js?v=123",
        "console.log(1);",
        {"X-SourceMap": "custom.map"},
        checker=checker,
        verify_public=_verify_pub,
    )
    assert r2 == {"kind": "url", "url": "https://app.example.com/static/custom.map", "source": "header"}

    # 3. //# sourceMappingURL= comment (last match wins)
    r3 = js_intel.resolve_sourcemap(
        "https://app.example.com/assets/chunk.js?hash=abc",
        "//# sourceMappingURL=first.map\nconsole.log(1);\n//# sourceMappingURL=real-chunk.js.map\n",
        {},
        checker=checker,
        verify_public=_verify_pub,
    )
    assert r3 == {"kind": "url", "url": "https://app.example.com/assets/real-chunk.js.map", "source": "directive"}

    # 4. Inline data: base64 sourcemap
    inline_map = json.dumps({"version": 3, "sources": ["src/a.ts"], "sourcesContent": ["export const a = 1;"]})
    b64_map = base64.b64encode(inline_map.encode("utf-8")).decode("ascii")
    r4 = js_intel.resolve_sourcemap(
        "https://app.example.com/assets/inline.js",
        f"console.log(1);\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{b64_map}\n",
        {},
        checker=checker,
        verify_public=_verify_pub,
    )
    assert r4 is not None and r4["kind"] == "inline"
    assert json.loads(r4["map_body"])["sources"] == ["src/a.ts"]

    # 5. Query-string stripped .map fallback
    r5 = js_intel.resolve_sourcemap(
        "https://app.example.com/assets/app.js?v=999&cb=1#top",
        "console.log(1);",
        {},
        checker=checker,
        verify_public=_verify_pub,
    )
    assert r5 == {"kind": "url", "url": "https://app.example.com/assets/app.js.map", "source": "fallback"}

    # 6. Out-of-scope URL rejected fail-closed
    r6 = js_intel.resolve_sourcemap(
        "https://app.example.com/assets/app.js",
        "//# sourceMappingURL=https://evil.attacker.invalid/pwn.map\n",
        {},
        checker=checker,
        verify_public=_verify_pub,
    )
    assert r6 is None

    # 7. SSRF / non-public IP rejected fail-closed
    wide_scope = {"include": ["*"], "exclude": []}
    checker_wide = ScopeChecker(wide_scope, compute_scope_hash(wide_scope), anti_ai_status="allowed")
    r7 = js_intel.resolve_sourcemap(
        "https://app.example.com/assets/app.js",
        "//# sourceMappingURL=http://169.254.169.254/latest/meta-data\n",
        {},
        checker=checker_wide,
        verify_public=_verify_pub,
    )
    assert r7 is None


# --------------------------------------------------------------------------- Req 6: Site-repo asset staging & non-doubled bytes
def test_site_repo_stages_mjs_cjs_wasm_excludes_stage0_src_and_counts_once(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    js_dir = shared / "js"
    decompiled_dir = js_dir / "decompiled"
    stage0_src_dir = decompiled_dir / "bundle.js-src" / "src"
    stage0_src_dir.mkdir(parents=True, exist_ok=True)

    # 30 KB source inside sourcemap (below 50 KB threshold if counted once, >50 KB if double-counted!)
    src_payload = "// " + ("A" * 30_000) + "\n"
    smap = json.dumps({"version": 3, "sources": ["src/app.ts"], "sourcesContent": [src_payload]})
    (js_dir / "bundle.js.map").write_text(smap, encoding="utf-8")
    # Simulate Stage-0 having already unpacked bundle.js.map into decompiled/bundle.js-src/
    (stage0_src_dir / "app.ts").write_text(src_payload, encoding="utf-8")

    # Top-level .mjs, .cjs, and .wasm assets beside decompiled/
    (js_dir / "module.mjs").write_text("export const m = 1;\n", encoding="utf-8")
    (js_dir / "helper.cjs").write_text("module.exports = { ok: true };\n", encoding="utf-8")
    (js_dir / "crypto.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")

    res = site_repo.materialize_site_repo(store, tmp_cfg, tid)
    assert res["ok"] is True
    repo = Path(res["site_repo"])

    # Top-level .mjs, .cjs, .wasm are copied even though js/decompiled/ exists
    assert (repo / "src" / "unbundled" / "module.mjs").is_file()
    assert (repo / "src" / "unbundled" / "helper.cjs").is_file()
    assert (repo / "src" / "wasm" / "crypto.wasm").is_file()

    # Stage-0 *-src/ directory is NOT duplicated into src/unbundled/
    assert not (repo / "src" / "unbundled" / "bundle.js-src").exists()
    assert (repo / "src" / "sourcemap-recovered" / "bundle.js" / "src" / "app.ts").is_file()

    # total_src_bytes counts the 30 KB sourcemap source ONCE (< 50_000)
    expected_bytes = (
        len(src_payload.encode("utf-8"))
        + len("export const m = 1;\n".encode("utf-8"))
        + len("module.exports = { ok: true };\n".encode("utf-8"))
        + 8
    )
    assert res["total_src_bytes"] == expected_bytes
    assert res["total_src_bytes"] < site_repo.MIN_OFFLINE_DECOMPILE_BYTES


# --------------------------------------------------------------------------- Req 7: Distinct anonymous GraphQL operations
def test_anonymous_graphql_operations_preserved_distinct_across_js_intel_stage0_and_site_repo(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    tok = seed_run(store, run_id="run_gql", target_id=tid, role="web_deep")
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)

    bundle = (
        "const q1 = `query { viewer { id email } }`;\n"
        "const q2 = `query { projects { id name } }`;\n"
        "const q2_dup = `query { projects { id name } }`;\n"
        "const m1 = `mutation { deleteUser(id: 1) { ok } }`;\n"
        "const m2 = `mutation { promoteRole(id: 1) { role } }`;\n"
        "const named = `query NamedOp { ping }`;\n"
    )
    (js_dir / "gql.js").write_text(bundle, encoding="utf-8")

    # 1. Direct reconstruct_graphql
    ops = js_intel.reconstruct_graphql(bundle)
    anon_queries = [o for o in ops if o["type"] == "query" and o["name"].startswith("anonymous_")]
    anon_muts = [o for o in ops if o["type"] == "mutation" and o["name"].startswith("anonymous_")]
    assert len(anon_queries) == 2
    assert len(anon_muts) == 2
    assert len({o["name"] for o in anon_queries}) == 2
    assert len({o["name"] for o in anon_muts}) == 2
    assert any(o["type"] == "query" and o["name"] == "NamedOp" for o in ops)

    # 2. stage0
    s0 = stage0.collect_live_stage0(store, tmp_cfg, tid, enable_network=False)
    assert s0["ok"] is True
    assert s0["graphql_ops"] == 5

    # 3. site_repo
    sr = site_repo.materialize_site_repo(store, tmp_cfg, tid)
    assert sr["ok"] is True
    assert sr["counts"]["graphql_ops"] == 5

    # 4. js_intel._extract
    gw = _mkgw(store, tmp_cfg)
    ext = gw.handle_rpc({"token": tok, "op": "js_extract", "path": None, "diff_prev": False})
    assert ext["ok"] is True
    assert ext["summary"]["graphql_ops"] == 5


# --------------------------------------------------------------------------- Audit follow-ups: bootstrap deduplication, twin sync, 200-line dossier ceiling, unauth Browser A
def test_site_repo_dedupes_sourcemapped_bundle_and_syncs_twin_sidecars(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    _prog, tid = seed_web_target(store)
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    js_dir = shared / "js"
    js_dir.mkdir(parents=True, exist_ok=True)

    # 20 KB bundle + matching 20 KB sourcemap containing a hidden route (must NOT be double-counted or double-scanned)
    src_body = 'const hidden = "/api/admin/audit-log";\n' + ("// " + "X" * 90 + "\n") * 200
    (js_dir / "app.js").write_text(src_body, encoding="utf-8")
    (js_dir / "app.js.map").write_text(
        json.dumps({"version": 3, "sources": ["src/audit.ts"], "sourcesContent": [src_body]}),
        encoding="utf-8",
    )

    res = site_repo.materialize_site_repo(store, tmp_cfg, tid)
    assert res["ok"] is True
    repo = Path(res["site_repo"])
    assert (repo / "src" / "sourcemap-recovered" / "app.js" / "src" / "audit.ts").is_file()
    assert not (repo / "src" / "unbundled" / "app.js").exists()
    assert not (repo / "evidence-index.json").exists()
    assert res["total_src_bytes"] == len(src_body.encode("utf-8"))
    assert res["total_src_bytes"] < site_repo.MIN_OFFLINE_DECOMPILE_BYTES
    assert site_repo.should_run_offline_decompile(res) is False

    leads = site_repo.scan_site_repo_targets(repo)
    route_leads = [l for l in leads if l["kind"] == "hidden_route" and "/api/admin/audit-log" in l["snippet"]]
    assert len(route_leads) == 1

    # Add a GraphQL op in an unmapped file and confirm site_repo syncs twin sidecars read by page_evidence_index
    (js_dir / "gql.js").write_text("const q = `query listTenants { tenants { id } }`;\n", encoding="utf-8")
    res2 = site_repo.materialize_site_repo(store, tmp_cfg, tid)
    assert res2["ok"] is True
    gql_page = web_ops.page_evidence_index(store, tid, "graphql_ops")
    assert any("listTenants" in str(it) for it in gql_page["items"])


def test_compile_surface_dossier_reserves_sections_4_5_within_200_lines(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    prog, tid = seed_web_target(store)
    shared = Path(str(store.get_target(tid)["shared_folder"]))
    # Seed a 90-line engagement policy and Stage-0 tech_stack/unknowns
    long_policy = "\n".join(f"- Policy rule #{i}: do not test out-of-scope host {i}." for i in range(1, 95))
    store.conn.execute("UPDATE programs SET policy_text=? WHERE program_id=?", (long_policy, prog))
    store.conn.commit()
    from hackbot.surfaces.web.evidence_index import merge_evidence_index

    merge_evidence_index(
        shared / "evidence-index.json",
        {"tech_stack": ["Next.js", "GraphQL"], "unknowns": ["authz-boundary-untested"]},
        root=shared,
    )

    dossier_path = web_driver.compile_surface_dossier(store, tid, shared)
    lines = dossier_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 200
    text = "\n".join(lines)
    assert "Next.js" in text
    assert "## 4. Explicit `unknowns[]`" in text
    assert "authz-boundary-untested" in text
    assert "## 5. Priority Seams to Attack Next" in text
    assert (shared / "program-policy.md").is_file()


def test_browser_broker_skips_session_persistence_for_reserved_unauth_actor(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    from hackbot.surfaces.web.browse import BrowserABroker

    _prog, tid = seed_web_target(store)
    shared = Path(str(store.get_target(tid)["shared_folder"]))

    class _FakeDriver:
        def execute_action(self, actor, action, args, cookies, headers):
            return {
                "ok": True,
                "dom_text": "<html><body>landing</body></html>",
                "synced_cookies": {"anon_sid": "prelogin_cookie_123"},
                "captured_flows": [
                    {
                        "method": "GET",
                        "url": "https://api.example.com/",
                        "status": 200,
                        "content_type": "text/html",
                        "response_headers": {"content-type": "text/html"},
                        "response_body": "<html>landing</html>",
                    }
                ],
            }

    scope = {"include": ["https://api.example.com"], "exclude": []}
    checker = ScopeChecker(scope, compute_scope_hash(scope), anti_ai_status="allowed")
    broker = BrowserABroker(store, config=tmp_cfg, driver=_FakeDriver())
    res = broker.run_action(
        tid,
        "unauth",
        "goto",
        {"url": "https://api.example.com/"},
        checker,
        workspace_dir=shared / "artifacts",
        allow_local_fixture_scope=True,
    )
    assert res["ok"] is True
    assert len(res["flow_ids"]) == 1
    assert store.list_sessions(tid) == []
    obs = store.get_observation(res["flow_ids"][0])
    assert obs is not None and obs["actor_profile"] == "unauth"
