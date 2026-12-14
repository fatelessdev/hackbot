"""Tests for CLI scope file importer, dry-run `hb scope test`, intake validation, ScopeChecker fixes, and run_sandbox hostsFile."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from hackbot.cli import HbClient, HbError, build_parser, dispatch
from hackbot.core.config import HackbotConfig
from hackbot.core.paths import run_sandbox as core_run_sandbox
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash
from hackbot.runtime import hq
from hackbot.surfaces.web.scope import ScopeChecker, validate_scope_entries
from hackbot.surfaces.web.scope_import import import_scope_file, import_scope_files, import_scope_text
from tests.conftest import make_program, make_target


# ---------------------------------------------------------------------------
# 1. ScopeChecker matcher fixes: port, scheme, IPv4/IPv6 CIDR, subdomain-only wildcard
# ---------------------------------------------------------------------------


def test_scope_checker_scheme_and_port_enforcement() -> None:
    scope = {
        "include": [
            "https://api.example.com:8443/v2",
            "https://portal.example.com",
            "legacy.example.com:8080",
            "anyport.example.com",
            "excluded.example.com",
        ],
        "exclude": [
            "https://portal.example.com/admin",
            "excluded.example.com:9000",
        ],
        "blocked_paths": [],
    }
    checker = ScopeChecker(scope, compute_scope_hash(scope), anti_ai_status="allowed")

    # Exact scheme + non-standard port + path prefix
    dec = checker.check_url("https://api.example.com:8443/v2/users")
    assert dec.allowed is True and dec.matched_rule == "https://api.example.com:8443/v2"
    # Wrong port on explicit-port rule
    assert checker.check_url("https://api.example.com/v2/users").allowed is False
    assert checker.check_url("https://api.example.com:9443/v2/users").allowed is False
    # Wrong scheme on explicit-scheme rule
    assert checker.check_url("http://api.example.com:8443/v2/users").allowed is False

    # Explicit https:// without port implies 443 only
    assert checker.check_url("https://portal.example.com/home").allowed is True
    assert checker.check_url("https://portal.example.com:443/home").allowed is True
    assert checker.check_url("https://portal.example.com:8443/home").allowed is False
    assert checker.check_url("http://portal.example.com/home").allowed is False
    # Excluded path on matching scheme/port
    ex_dec = checker.check_url("https://portal.example.com/admin/panel")
    assert ex_dec.allowed is False and ex_dec.matched_rule == "https://portal.example.com/admin"

    # Scheme-less host:port matches both http and https on that port only
    assert checker.check_url("http://legacy.example.com:8080/status").allowed is True
    assert checker.check_url("https://legacy.example.com:8080/status").allowed is True
    assert checker.check_url("http://legacy.example.com/status").allowed is False

    # Scheme-less, port-less host allows any port; port-qualified exclusions fail closed on every port
    assert checker.check_url("https://anyport.example.com:8443/ok").allowed is True
    assert checker.check_url("http://anyport.example.com:9000/ok").allowed is True
    assert checker.check_url("https://excluded.example.com:9000/blocked").allowed is False
    assert checker.check_url("https://excluded.example.com:8443/blocked").allowed is False

    # Invalid URL port fails closed instead of crashing
    bad_port = checker.check_url("https://anyport.example.com:99999/ok")
    assert bad_port.allowed is False and "port" in bad_port.reason.lower()


def test_scope_checker_ipv4_and_ipv6_cidr_matching() -> None:
    # Public IPv4 (93.184.216.0/24) and public IPv6 (2606:2800:220:1::/64)
    scope = {
        "include": ["93.184.216.0/24", "2606:2800:220:1::/64"],
        "exclude": ["93.184.216.99/32", "2606:2800:220:1::dead/128"],
        "blocked_paths": [],
    }
    checker = ScopeChecker(scope, compute_scope_hash(scope), anti_ai_status="allowed")

    assert checker.check_url("https://93.184.216.34/api").allowed is True
    assert checker.check_url("http://93.184.216.10:8080/health").allowed is True
    assert checker.check_url("https://93.184.216.99/api").allowed is False
    assert checker.check_url("https://93.184.217.1/api").allowed is False

    assert checker.check_url("https://[2606:2800:220:1::248]/v1").allowed is True
    assert checker.check_url("https://[2606:2800:220:1:0:0:0:248]:8443/v1").allowed is True
    assert checker.check_url("https://[2606:2800:220:1::dead]/v1").allowed is False
    assert checker.check_url("https://[2606:2800:220:2::1]/v1").allowed is False

    # Private/metadata IPs remain blocked unless allow_local_fixture=True
    priv_scope = {"include": ["10.0.0.0/8", "169.254.169.254/32"], "exclude": [], "blocked_paths": []}
    priv_checker = ScopeChecker(priv_scope, compute_scope_hash(priv_scope), anti_ai_status="allowed")
    assert priv_checker.check_url("http://10.1.2.3/internal").allowed is False
    assert priv_checker.check_url("http://169.254.169.254/latest/meta-data/").allowed is False


def test_scope_checker_subdomain_only_wildcard_and_guardrails() -> None:
    scope = {"include": ["*.example.com"], "exclude": [], "blocked_paths": []}
    checker = ScopeChecker(scope, compute_scope_hash(scope), anti_ai_status="allowed")

    assert checker.check_url("https://app.example.com/").allowed is True
    assert checker.check_url("https://a.b.example.com/api").allowed is True
    # Apex domain MUST NOT match *.example.com
    assert checker.check_url("https://example.com/").allowed is False
    assert checker.check_url("https://notexample.com/").allowed is False
    # Self-lockout & hardcoded blocklists still enforced
    assert checker.check_url("https://app.example.com/logout").allowed is False
    assert checker.check_url("https://s3.amazonaws.com/bucket").allowed is False


# ---------------------------------------------------------------------------
# 2. Intake validation in add_web_target
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_entry",
    [
        "ftp://example.com",
        "https://example.com:99999",
        "https://example.com:0",
        "https://example.com:abc",
        "api.example.com:70000",
        "198.51.100.0/33",
        "2001:db8::/129",
        "999.999.999.999/24",
        "https://",
        "http:/broken.example.com",
        "https://user:pass@example.com",
        "https://example.com/path with space",
        "*",
        "not_a_domain",
    ],
)
def test_add_web_target_rejects_malformed_scope_entries_before_db_write(
    store: HuntStore, tmp_cfg: HackbotConfig, bad_entry: str
) -> None:
    with pytest.raises(ValueError, match="invalid include scope entry"):
        hq.add_web_target(store, tmp_cfg, handle="bad-inc", urls=[bad_entry])
    assert store.get_target("tgt_bad-inc") is None
    assert store.get_program("prg_bad-inc") is None

    with pytest.raises(ValueError, match="invalid exclude scope entry"):
        hq.add_web_target(store, tmp_cfg, handle="bad-exc", urls=["https://good.example.com"], excludes=[bad_entry])
    assert store.get_target("tgt_bad-exc") is None
    assert store.get_program("prg_bad-exc") is None


def test_validate_scope_entries_accepts_valid_rules() -> None:
    valid = [
        "https://app.example.com",
        "https://api.example.com:8443/v2/*",
        "*.example.com",
        "legacy.example.com:8080",
        "93.184.216.0/24",
        "2606:2800:220:1::/64",
        "https://[2606:2800:220:1::1]:8443/api",
    ]
    assert validate_scope_entries(valid, kind="include") == valid


# ---------------------------------------------------------------------------
# 3. Multi-format scope_import.py (Burp, OpenAPI JSON/YAML, Postman, HAR, URLs)
# ---------------------------------------------------------------------------


def test_import_burp_suite_json(tmp_path: Path) -> None:
    burp = {
        "target": {
            "scope": {
                "advanced_mode": True,
                "include": [
                    {"enabled": True, "protocol": "https", "host": r"^api\.acme\.test$", "port": "^8443$", "file": r"^/v2/.*"},
                    {"enabled": True, "protocol": "any", "host": r"^(.+\.)?acme\.test$"},
                    {"enabled": False, "protocol": "https", "host": r"^disabled\.acme\.test$"},
                ],
                "exclude": [
                    {"enabled": True, "protocol": "https", "host": r"^billing\.acme\.test$"},
                ],
            }
        }
    }
    p = tmp_path / "burp-scope.json"
    p.write_text(json.dumps(burp), encoding="utf-8")

    res = import_scope_file(p, fmt="auto")
    assert res.format == "burp"
    assert res.include == ["https://api.acme.test:8443/v2/*", "acme.test", "*.acme.test"]
    assert res.exclude == ["https://billing.acme.test"]
    assert any("disabled" in w for w in res.warnings)


def test_import_openapi_json_and_yaml(tmp_path: Path) -> None:
    oas3_json = {
        "openapi": "3.0.3",
        "info": {"title": "Acme API", "version": "1.0"},
        "servers": [
            {
                "url": "https://{env}.api.acme.test:{port}/v1",
                "variables": {
                    "env": {"default": "prod", "enum": ["prod", "staging"]},
                    "port": {"default": "8443"},
                },
            },
            {"url": "/relative-only"},
        ],
        "paths": {},
    }
    p_json = tmp_path / "openapi.json"
    p_json.write_text(json.dumps(oas3_json), encoding="utf-8")
    res_json = import_scope_file(p_json, fmt="auto")
    assert res_json.format == "openapi"
    assert res_json.include == ["https://prod.api.acme.test:8443/v1", "https://staging.api.acme.test:8443/v1"]
    assert any("relative" in w for w in res_json.warnings)

    oas2_yaml = """
swagger: "2.0"
info:
  title: Legacy Swagger
  version: "1.0"
host: legacy.acme.test:8080
basePath: /api/v2
schemes:
  - https
  - http
paths: {}
"""
    p_yaml = tmp_path / "swagger.yaml"
    p_yaml.write_text(oas2_yaml, encoding="utf-8")
    res_yaml = import_scope_file(p_yaml, fmt="auto")
    assert res_yaml.format == "openapi"
    assert res_yaml.include == ["https://legacy.acme.test:8080/api/v2", "http://legacy.acme.test:8080/api/v2"]


def test_import_postman_v21_json(tmp_path: Path) -> None:
    postman = {
        "info": {
            "_postman_id": "1234",
            "name": "Acme Collection",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "variable": [{"key": "baseUrl", "value": "https://api.acme.test:8443"}],
        "item": [
            {
                "name": "Auth",
                "item": [
                    {"name": "Login", "request": {"method": "POST", "url": "{{baseUrl}}/v1/login"}},
                    {
                        "name": "Profile",
                        "request": {
                            "method": "GET",
                            "url": {
                                "protocol": "https",
                                "host": ["portal", "acme", "test"],
                                "path": ["me"],
                            },
                        },
                    },
                ],
            },
            {"name": "Unresolved", "request": {"method": "GET", "url": "{{missingHost}}/x"}},
        ],
    }
    p = tmp_path / "postman.json"
    p.write_text(json.dumps(postman), encoding="utf-8")
    res = import_scope_file(p, fmt="auto")
    assert res.format == "postman"
    assert res.include == ["https://api.acme.test:8443", "https://portal.acme.test"]
    assert any("unresolved" in w for w in res.warnings)


def test_import_har_and_url_list(tmp_path: Path) -> None:
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {"request": {"method": "GET", "url": "https://app.acme.test/dashboard"}},
                {"request": {"method": "POST", "url": "https://app.acme.test/api/orders?id=1"}},
                {"request": {"method": "GET", "url": "https://ws.acme.test:9443/events"}},
                {"request": {"method": "GET", "url": "data:text/plain;base64,SGVsbG8="}},
            ],
        }
    }
    p_har = tmp_path / "capture.har"
    p_har.write_text(json.dumps(har), encoding="utf-8")
    res_har = import_scope_file(p_har, fmt="auto")
    assert res_har.format == "har"
    assert res_har.include == ["https://app.acme.test", "https://ws.acme.test:9443"]
    assert any("non-HTTP" in w for w in res_har.warnings)

    urls_txt = """
# In-scope targets
https://app.acme.test/v1
*.sub.acme.test  # wildcard subdomains
93.184.216.0/24

# Out-of-scope
!admin.sub.acme.test
-https://billing.acme.test
"""
    p_urls = tmp_path / "targets.txt"
    p_urls.write_text(urls_txt, encoding="utf-8")
    res_urls = import_scope_file(p_urls, fmt="auto")
    assert res_urls.format == "urls"
    assert res_urls.include == ["https://app.acme.test/v1", "*.sub.acme.test", "93.184.216.0/24"]
    assert res_urls.exclude == ["admin.sub.acme.test", "https://billing.acme.test"]

    merged = import_scope_files([p_har, p_urls], fmt="auto")
    assert merged.format == "mixed"
    assert merged.formats == ["har", "urls"]
    assert "https://app.acme.test" in merged.include
    assert "93.184.216.0/24" in merged.include
    assert merged.exclude == ["admin.sub.acme.test", "https://billing.acme.test"]


# ---------------------------------------------------------------------------
# 4. CLI `hb hq add-web --import-file` and `hb scope test`
# ---------------------------------------------------------------------------


def test_cli_add_web_import_file_and_scope_test(tmp_path: Path, tmp_cfg: HackbotConfig) -> None:
    burp_file = tmp_path / "acme-burp.json"
    burp_file.write_text(
        json.dumps(
            {
                "target": {
                    "scope": {
                        "include": [
                            {"enabled": True, "protocol": "https", "host": r"^api\.acme\.test$", "port": "^8443$"},
                            {"enabled": True, "protocol": "any", "host": r"^.*\.acme\.test$"},
                        ],
                        "exclude": [
                            {"enabled": True, "protocol": "any", "host": r"^billing\.acme\.test$"},
                        ],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    extra_urls = tmp_path / "extra.txt"
    extra_urls.write_text("93.184.216.0/24\n", encoding="utf-8")

    parser = build_parser()
    host_client = HbClient(socket_path=tmp_cfg.gateway_socket_path, cap_token="", config=tmp_cfg)

    # 1. hb hq add-web --import-file (repeatable)
    add_args = parser.parse_args(
        [
            "hq",
            "add-web",
            "--handle",
            "acme",
            "--import-file",
            str(burp_file),
            "--import-file",
            str(extra_urls),
            "--import-format",
            "auto",
        ]
    )
    added = dispatch(add_args, host_client, cfg=tmp_cfg)
    assert added["ok"] is True
    assert added["target"] == "tgt_acme"
    assert added["in_scope_count"] == 3
    assert added["out_of_scope_count"] == 1
    assert added["imported"]["formats"] == ["burp", "urls"]

    # Verify DB persisted valid scope_json and approved_scope_hash
    store = HuntStore(tmp_cfg.db_path, config=tmp_cfg)
    try:
        prog = store.get_program("prg_acme")
        assert prog is not None
        scope_obj = json.loads(str(prog["scope_json"]))
        assert compute_scope_hash(scope_obj) == str(prog["approved_scope_hash"])
        assert "https://api.acme.test:8443" in scope_obj["include"]
        assert "*.acme.test" in scope_obj["include"]
        assert "93.184.216.0/24" in scope_obj["include"]
        assert "billing.acme.test" in scope_obj["exclude"]
    finally:
        store.close()

    # 2. hb scope test against registered --target fails closed until Anti-AI policy is verified
    test_target_args = parser.parse_args(
        [
            "scope",
            "test",
            "https://acme.test",
            "https://api.acme.test:8443/v1",
            "https://billing.acme.test/pay",
            "https://93.184.216.34/ping",
            "--target",
            "tgt_acme",
        ]
    )
    res_unverified = dispatch(test_target_args, host_client, cfg=tmp_cfg)
    assert res_unverified["ok"] is True
    assert res_unverified["anti_ai_status"] == "unknown"
    assert res_unverified["allowed_count"] == 0
    assert all("anti_ai_denied" in r["reason"] for r in res_unverified["results"])

    # Verify Anti-AI policy, then re-run hb scope test --target
    verify_args = parser.parse_args(["hq", "verify-policy", "tgt_acme", "--status", "allowed"])
    verified = dispatch(verify_args, host_client, cfg=tmp_cfg)
    assert verified["ok"] is True

    res_tgt = dispatch(test_target_args, host_client, cfg=tmp_cfg)
    assert res_tgt["ok"] is True
    assert res_tgt["target"] == "tgt_acme"
    assert res_tgt["anti_ai_status"] == "allowed"
    assert res_tgt["allowed_count"] == 2
    assert res_tgt["denied_count"] == 2
    by_url = {r["url"]: r for r in res_tgt["results"]}
    assert by_url["https://acme.test"]["allowed"] is False  # apex excluded by *.acme.test
    assert by_url["https://api.acme.test:8443/v1"]["allowed"] is True
    assert by_url["https://api.acme.test:8443/v1"]["matched_rule"] == "https://api.acme.test:8443"
    assert by_url["https://billing.acme.test/pay"]["allowed"] is False
    assert by_url["https://billing.acme.test/pay"]["matched_rule"] == "billing.acme.test"
    assert by_url["https://93.184.216.34/ping"]["allowed"] is True
    assert by_url["https://93.184.216.34/ping"]["matched_rule"] == "93.184.216.0/24"

    # 3. hb scope test against unimported --scope-file
    test_file_args = parser.parse_args(
        [
            "scope",
            "test",
            "https://api.acme.test:8443/health",
            "https://acme.test/",
            "--scope-file",
            str(burp_file),
        ]
    )
    res_file = dispatch(test_file_args, host_client, cfg=tmp_cfg)
    assert res_file["ok"] is True
    assert res_file["format"] == "burp"
    assert res_file["allowed_count"] == 1
    assert res_file["denied_count"] == 1

    # 4. Sandbox client cannot run `hb scope test`, while zero-arg `hb scope` calls gateway op "scope"
    sandbox_calls: list[str] = []

    class FakeSandboxClient(HbClient):
        def call(self, op: str, **params: Any) -> dict[str, Any]:
            sandbox_calls.append(op)
            return {"ok": True, "op": op}

    sb_client = FakeSandboxClient(socket_path=tmp_cfg.gateway_socket_path, cap_token="tok_agent", config=tmp_cfg)
    with pytest.raises(HbError, match="host-only"):
        dispatch(test_file_args, sb_client, cfg=tmp_cfg)

    zero_arg_scope = parser.parse_args(["scope"])
    sb_res = dispatch(zero_arg_scope, sb_client, cfg=tmp_cfg)
    assert sb_res == {"ok": True, "op": "scope"}
    assert sandbox_calls == ["scope"]


# ---------------------------------------------------------------------------
# 5. core/paths.py run_sandbox hostsFile fix (include/exclude + legacy in_scope/out_of_scope)
# ---------------------------------------------------------------------------


def test_core_run_sandbox_writes_hosts_file_for_include_scope(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    # Target created via add_web_target uses include/exclude keys
    added = hq.add_web_target(
        store,
        tmp_cfg,
        handle="hosts-new",
        urls=["https://app.newhost.test/v1", "*.api.newhost.test", "93.184.216.0/24"],
        excludes=["admin.newhost.test:8443"],
    )
    sb_new = core_run_sandbox(tmp_cfg, store, str(added["target"]), hunter=False)
    assert "hostsFile" in sb_new
    content_new = Path(str(sb_new["hostsFile"])).read_text(encoding="utf-8").splitlines()
    assert "0.0.0.0 app.newhost.test" in content_new
    assert "0.0.0.0 api.newhost.test" in content_new
    assert "0.0.0.0 admin.newhost.test" in content_new
    assert not any("93.184.216" in line for line in content_new)



def test_scope_url_entries_are_origins_and_websockets_ride_their_http_origin() -> None:
    from hackbot.surfaces.web.scope import ScopeChecker

    scope = {"include": ["https://app.example.com", "http://127.0.0.1:5000", "*.api.example.com"]}
    c = ScopeChecker(scope, compute_scope_hash(scope), anti_ai_status="allowed", allow_local_fixture=True)
    assert c.check_url("wss://app.example.com/socket").allowed
    assert not c.check_url("ws://app.example.com/socket").allowed  # https origin never matches cleartext
    assert not c.check_url("https://app.example.com:8443/").allowed  # scheme-qualified entry = default port only
    assert c.check_url("ws://127.0.0.1:5000/feed").allowed and not c.check_url("ws://127.0.0.1:5001/feed").allowed
    assert c.check_url("https://v2.api.example.com/").allowed and not c.check_url("https://api.example.com/").allowed


def test_import_graphql_introspection_and_sdl_and_scope_test(tmp_path: Path, tmp_cfg: HackbotConfig) -> None:
    # 1. Bare __schema introspection JSON without endpoint URL emits warning
    bare = {"__schema": {"queryType": {"name": "Query"}, "types": []}}
    res_bare = import_scope_text(json.dumps(bare), fmt="auto")
    assert res_bare.format == "graphql"
    assert res_bare.include == []
    assert any("omits a base/endpoint URL" in w for w in res_bare.warnings)

    # 2. Wrapped data.__schema with explicit servers list
    wrapped = {
        "servers": [{"url": "https://api.acme.test:8443/graphql"}],
        "data": {"__schema": {"queryType": {"name": "Query"}, "types": []}},
    }
    res_wrapped = import_scope_text(json.dumps(wrapped), fmt="auto")
    assert res_wrapped.format == "graphql"
    assert res_wrapped.include == ["https://api.acme.test:8443/graphql"]
    assert res_wrapped.warnings == []

    # 3. GraphQL SDL with explicit comment endpoint and directive endpoint, ignoring @link federation spec URL
    sdl_text = """
# endpoint: https://gql.acme.test/graphql
extend schema @link(url: "https://specs.apollo.dev/federation/v2.0")
type Query @server(url: "https://edge.acme.test/gql") {
  viewer: String
}
type Subscription {
  events: String
}
"""
    sdl_file = tmp_path / "api.graphql"
    sdl_file.write_text(sdl_text, encoding="utf-8")

    res_sdl_auto = import_scope_file(sdl_file, fmt="auto")
    assert res_sdl_auto.format == "graphql"
    assert res_sdl_auto.include == ["https://gql.acme.test/graphql", "https://edge.acme.test/gql"]
    assert not any("apollo.dev" in u for u in res_sdl_auto.include)

    res_sdl_explicit = import_scope_file(sdl_file, fmt="graphql")
    assert res_sdl_explicit.format == "graphql"
    assert res_sdl_explicit.include == ["https://gql.acme.test/graphql", "https://edge.acme.test/gql"]

    # 4. Invalid explicit fmt="graphql" raises ValueError
    with pytest.raises(ValueError, match="failed to parse graphql"):
        import_scope_text("not a graphql schema at all", fmt="graphql")

    # 5. hb scope test --import-format graphql works end-to-end
    parser = build_parser()
    host_client = HbClient(socket_path=tmp_cfg.gateway_socket_path, cap_token="", config=tmp_cfg)
    test_args = parser.parse_args(
        [
            "scope",
            "test",
            "https://gql.acme.test/graphql",
            "https://other.acme.test/graphql",
            "--scope-file",
            str(sdl_file),
            "--import-format",
            "graphql",
        ]
    )
    res_cli = dispatch(test_args, host_client, cfg=tmp_cfg)
    assert res_cli["ok"] is True
    assert res_cli["format"] == "graphql"
    assert res_cli["allowed_count"] == 1
    assert res_cli["denied_count"] == 1

