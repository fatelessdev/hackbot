"""Unit tests for shared `UpstreamTransportConfig`, builders, env vars, and CLI flags."""

from __future__ import annotations

import datetime as dt
import ipaddress
import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from hackbot.cli import build_parser
from hackbot.core.config import HackbotConfig
from hackbot.core.transport import (
    UpstreamTransportConfig,
    build_agent_browser_env,
    build_agent_browser_flags,
    build_curl_cffi_kwargs,
    build_httpx_kwargs,
    build_pd_httpx_flags,
    build_ssl_context,
    is_literal_private_or_metadata_host,
    is_metadata_or_link_local_host,
    redact_proxy_url,
)


def _gen_ca_and_client_pems(
    tmp_path: Path,
    *,
    key_password: bytes | None = None,
) -> dict[str, Path]:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Private CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hackbot-client")])
    client_cert = (
        x509.CertificateBuilder()
        .subject_name(client_name)
        .issuer_name(ca_name)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    enc = (
        serialization.BestAvailableEncryption(key_password)
        if key_password is not None
        else serialization.NoEncryption()
    )

    ca_pem = tmp_path / "ca.pem"
    cert_pem = tmp_path / "client.crt"
    key_pem = tmp_path / "client.key"
    other_key_pem = tmp_path / "other.key"
    combined_pem = tmp_path / "combined.pem"

    ca_bytes = ca_cert.public_bytes(serialization.Encoding.PEM)
    cert_bytes = client_cert.public_bytes(serialization.Encoding.PEM)
    key_bytes = client_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        enc,
    )
    other_key_bytes = other_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    ca_pem.write_bytes(ca_bytes)
    cert_pem.write_bytes(cert_bytes)
    key_pem.write_bytes(key_bytes)
    other_key_pem.write_bytes(other_key_bytes)
    combined_pem.write_bytes(cert_bytes + key_bytes)

    return {
        "ca": ca_pem,
        "cert": cert_pem,
        "key": key_pem,
        "other_key": other_key_pem,
        "combined": combined_pem,
    }


def test_default_config_is_immutable_and_strict() -> None:
    cfg = UpstreamTransportConfig()
    assert cfg.upstream_proxy is None
    assert cfg.upstream_ca_bundle is None
    assert cfg.client_cert is None
    assert cfg.client_key is None
    assert cfg.upstream_verify_tls is True
    assert cfg.upstream_proxy_dns is False
    assert cfg.uses_remote_proxy_dns is False
    assert cfg.is_default_tls is True
    assert cfg.is_configured is False
    with pytest.raises(AttributeError):
        cfg.upstream_verify_tls = False  # type: ignore[misc]


@pytest.mark.parametrize(
    "bad_proxy",
    [
        "ftp://127.0.0.1:8080",
        "socks4://127.0.0.1:1080",
        "http://",
        "http://127.0.0.1:99999",
        "not-a-url",
    ],
)
def test_invalid_proxy_urls_fail_fast(bad_proxy: str) -> None:
    with pytest.raises(ValueError):
        UpstreamTransportConfig(upstream_proxy=bad_proxy)


def test_valid_proxy_schemes_and_remote_dns_detection() -> None:
    for scheme in ("http", "https", "socks5", "socks5h"):
        cfg = UpstreamTransportConfig(upstream_proxy=f"{scheme}://127.0.0.1:8080")
        assert cfg.upstream_proxy == f"{scheme}://127.0.0.1:8080"
        assert cfg.uses_remote_proxy_dns is (scheme == "socks5h")

    cfg_dns = UpstreamTransportConfig(upstream_proxy="socks5://127.0.0.1:1080", upstream_proxy_dns=True)
    assert cfg_dns.uses_remote_proxy_dns is True


def test_pem_and_mtls_validation_fails_fast(tmp_path: Path) -> None:
    pems = _gen_ca_and_client_pems(tmp_path)
    bad_file = tmp_path / "not_pem.txt"
    bad_file.write_text("hello world", encoding="utf-8")

    # Missing CA bundle
    with pytest.raises(ValueError, match="does not exist"):
        UpstreamTransportConfig(upstream_ca_bundle=tmp_path / "missing.pem")

    # Non-PEM CA bundle
    with pytest.raises(ValueError, match="PEM"):
        UpstreamTransportConfig(upstream_ca_bundle=bad_file)

    # client_key without client_cert
    with pytest.raises(ValueError, match="requires client_cert"):
        UpstreamTransportConfig(client_key=pems["key"])

    # Mismatched cert/key pair
    with pytest.raises(ValueError, match="mismatched"):
        UpstreamTransportConfig(client_cert=pems["cert"], client_key=pems["other_key"])

    # Valid CA + matched cert/key pair
    ok = UpstreamTransportConfig(
        upstream_ca_bundle=pems["ca"],
        client_cert=pems["cert"],
        client_key=pems["key"],
    )
    assert ok.upstream_ca_bundle == pems["ca"]
    assert ok.client_cert == pems["cert"]
    assert ok.client_key == pems["key"]

    # Combined PEM (cert + key in one file)
    ok_combined = UpstreamTransportConfig(client_cert=pems["combined"])
    assert ok_combined.client_cert == pems["combined"]


def test_password_protected_client_key_validation(tmp_path: Path) -> None:
    pems = _gen_ca_and_client_pems(tmp_path, key_password=b"s3cr3t-pass")

    # Wrong password fails fast
    with pytest.raises(ValueError):
        UpstreamTransportConfig(
            client_cert=pems["cert"],
            client_key=pems["key"],
            client_key_password="wrong",
        )

    # Correct password succeeds and never leaks in safe_summary()
    cfg = UpstreamTransportConfig(
        client_cert=pems["cert"],
        client_key=pems["key"],
        client_key_password="s3cr3t-pass",
    )
    summary = cfg.safe_summary()
    assert "s3cr3t-pass" not in str(summary)
    assert summary["client_cert_configured"] is True
    ctx = build_ssl_context(cfg)
    assert isinstance(ctx, ssl.SSLContext)


def test_redact_proxy_url_strips_credentials() -> None:
    assert redact_proxy_url(None) is None
    assert redact_proxy_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    redacted = redact_proxy_url("http://alice:supersecret@127.0.0.1:8080")
    assert redacted == "http://[REDACTED]@127.0.0.1:8080"
    assert "alice" not in redacted
    assert "supersecret" not in redacted
    v6 = redact_proxy_url("socks5h://bob:pw@[::1]:1080")
    assert v6 == "socks5h://[REDACTED]@[::1]:1080"
    assert "bob" not in v6 and "pw" not in v6


def test_pure_builder_helpers(tmp_path: Path) -> None:
    pems = _gen_ca_and_client_pems(tmp_path)

    default = UpstreamTransportConfig()
    assert build_httpx_kwargs(default) == {"verify": True, "trust_env": False}
    assert isinstance(build_httpx_kwargs(default, always_ssl_context=True)["verify"], ssl.SSLContext)
    assert build_curl_cffi_kwargs(default) == {"verify": True, "trust_env": False}
    assert build_pd_httpx_flags(default) == []
    assert build_agent_browser_flags(default) == []
    assert build_agent_browser_env(default) == {}

    full = UpstreamTransportConfig(
        upstream_proxy="socks5://127.0.0.1:1080",
        upstream_ca_bundle=pems["ca"],
        client_cert=pems["cert"],
        client_key=pems["key"],
        upstream_verify_tls=True,
        upstream_proxy_dns=True,
    )
    httpx_kw = build_httpx_kwargs(full)
    assert httpx_kw["trust_env"] is False
    assert httpx_kw["proxy"] == "socks5://127.0.0.1:1080"
    assert isinstance(httpx_kw["verify"], ssl.SSLContext)

    curl_kw = build_curl_cffi_kwargs(full)
    assert curl_kw["trust_env"] is False
    assert curl_kw["proxy"] == "socks5h://127.0.0.1:1080"  # upgraded for remote DNS
    assert curl_kw["verify"] == str(pems["ca"])
    assert curl_kw["cert"] == (str(pems["cert"]), str(pems["key"]))

    assert build_pd_httpx_flags(full) == ["-http-proxy", "socks5://127.0.0.1:1080"]
    assert build_agent_browser_flags(full) == ["--proxy", "socks5://127.0.0.1:1080"]
    ab_env = build_agent_browser_env(full)
    assert ab_env["SSL_CERT_FILE"] == str(pems["ca"])
    assert ab_env["NODE_EXTRA_CA_CERTS"] == str(pems["ca"])
    assert ab_env["AGENT_BROWSER_CA_CERT"] == str(pems["ca"])

    insecure = UpstreamTransportConfig(upstream_verify_tls=False)
    ctx_insec = build_ssl_context(insecure)
    assert ctx_insec.check_hostname is False
    assert ctx_insec.verify_mode == ssl.CERT_NONE
    assert build_curl_cffi_kwargs(insecure)["verify"] is False
    assert "--ignore-https-errors" in build_agent_browser_flags(insecure)


def test_ssrf_host_helpers() -> None:
    assert is_metadata_or_link_local_host("169.254.169.254") is True
    assert is_metadata_or_link_local_host("metadata.google.internal") is True
    assert is_metadata_or_link_local_host("127.0.0.1") is False
    assert is_literal_private_or_metadata_host("127.0.0.1") is True
    assert is_literal_private_or_metadata_host("10.0.0.1") is True
    assert is_literal_private_or_metadata_host("localhost") is True
    assert is_literal_private_or_metadata_host("staging.example.com") is False


def test_hackbot_config_env_vars_and_cli_proxy_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pems = _gen_ca_and_client_pems(tmp_path)
    monkeypatch.setenv("HACKBOT_UPSTREAM_PROXY", "http://127.0.0.1:8080")
    monkeypatch.setenv("HACKBOT_UPSTREAM_CA_BUNDLE", str(pems["ca"]))
    monkeypatch.setenv("HACKBOT_CLIENT_CERT", str(pems["cert"]))
    monkeypatch.setenv("HACKBOT_CLIENT_KEY", str(pems["key"]))
    monkeypatch.setenv("HACKBOT_UPSTREAM_INSECURE_TLS", "1")

    cfg = HackbotConfig()
    ut = cfg.upstream_transport()
    assert ut.upstream_proxy == "http://127.0.0.1:8080"
    assert ut.upstream_ca_bundle == pems["ca"]
    assert ut.client_cert == pems["cert"]
    assert ut.client_key == pems["key"]
    assert ut.upstream_verify_tls is False

    parser = build_parser(sandboxed=False)
    ns = parser.parse_args(
        [
            "proxy",
            "--target",
            "tgt_1",
            "--upstream-proxy",
            "socks5h://127.0.0.1:1080",
            "--upstream-ca-bundle",
            str(pems["ca"]),
            "--client-cert",
            str(pems["cert"]),
            "--client-key",
            str(pems["key"]),
            "--upstream-insecure-tls",
        ]
    )
    assert ns.upstream_proxy == "socks5h://127.0.0.1:1080"
    assert ns.upstream_ca_bundle == str(pems["ca"])
    assert ns.client_cert == str(pems["cert"])
    assert ns.client_key == str(pems["key"])
    assert ns.upstream_insecure_tls is True


def test_scrub_proxy_credentials_in_text_data_redact_and_cli_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import json
    from hackbot import cli as cli_mod
    from hackbot.core.redact import redact_text
    from hackbot.core.transport import scrub_proxy_credentials_in_data, scrub_proxy_credentials_in_text

    raw_err = (
        "proxy connect failed for http://alice:supersecret@127.0.0.1:8080 "
        "and socks5h://bob:s3cr3t@bastion.internal:1080"
    )
    scrubbed = scrub_proxy_credentials_in_text(raw_err)
    assert "alice" not in scrubbed
    assert "supersecret" not in scrubbed
    assert "bob" not in scrubbed
    assert "s3cr3t" not in scrubbed
    assert "http://[REDACTED]@127.0.0.1:8080" in scrubbed
    assert "socks5h://[REDACTED]@bastion.internal:1080" in scrubbed

    redacted = redact_text(raw_err)
    assert "supersecret" not in redacted
    assert "s3cr3t" not in redacted

    payload = {
        "ok": True,
        "upstream_proxy": "https://user:pass123@proxy.corp:8443",
        "nested": [{"msg": raw_err}],
    }
    cleaned = scrub_proxy_credentials_in_data(payload)
    assert cleaned["upstream_proxy"] == "https://[REDACTED]@proxy.corp:8443"
    assert "supersecret" not in cleaned["nested"][0]["msg"]

    # CLI JSON success output scrubs embedded credentials
    monkeypatch.setattr(cli_mod, "dispatch", lambda _args, _cl: payload)
    rc_ok = cli_mod.main(["status"])
    assert rc_ok == 0
    out_ok = capsys.readouterr().out
    assert "pass123" not in out_ok
    assert "supersecret" not in out_ok
    assert json.loads(out_ok)["upstream_proxy"] == "https://[REDACTED]@proxy.corp:8443"

    # CLI JSON error output scrubs embedded credentials
    def _boom(_args: object, _cl: object) -> dict[str, object]:
        raise RuntimeError("dial failed via http://carol:hunter2@127.0.0.1:8080")

    monkeypatch.setattr(cli_mod, "dispatch", _boom)
    rc_err = cli_mod.main(["status"])
    assert rc_err == 1
    out_err = capsys.readouterr().out
    assert "carol" not in out_err
    assert "hunter2" not in out_err
    assert "http://[REDACTED]@127.0.0.1:8080" in json.loads(out_err)["error"]


def test_socksio_declared_in_pyproject_and_install_arch() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    assert "socksio>=1.0" in pyproject

    install_sh = (repo_root / "deploy" / "arch" / "install-arch.sh").read_text(encoding="utf-8")
    assert 'install -e "${REPO_ROOT}[browser]"' in install_sh
    assert 'semgrep slither-analyzer solc-select "h2>=4.1" socksio' in install_sh
    assert "scripts/build-hb-zipapp.sh" in install_sh

