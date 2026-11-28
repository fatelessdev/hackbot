from __future__ import annotations

from typing import Any

import pytest

from hackbot import cli as hb
from hackbot.core.config import SEMGREP_RULESETS, HackbotConfig


class RecordingClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(self, op: str, **params: Any) -> dict[str, Any]:
        self.calls.append((op, params))
        return {"ok": True}


def _run(argv: list[str], cfg: HackbotConfig) -> tuple[str, dict[str, Any]]:
    client = RecordingClient()
    hb.dispatch(hb.build_parser().parse_args(argv), client, cfg)  # type: ignore[arg-type]
    (call,) = client.calls
    return call


@pytest.mark.parametrize(
    "argv,expected",
    [
        (["static", "semgrep", "src"], ("static", {"tool": "semgrep", "subpath": "src", "ruleset": "default"})),
        (["static", "semgrep", "src/api", "--ruleset", "secrets"], ("static", {"tool": "semgrep", "subpath": "src/api", "ruleset": "secrets"})),
        (["static", "slither", "contracts"], ("static", {"tool": "slither", "subpath": "contracts"})),
    ],
)
def test_cli_dispatches_typed_gateway_requests(tmp_cfg: HackbotConfig, argv: list[str], expected: tuple[str, dict[str, Any]]) -> None:
    assert _run(argv, tmp_cfg) == expected


@pytest.mark.parametrize(
    "argv",
    [
        ["static", "semgrep", "src", "--ruleset", "p/ci"],
        ["static", "semgrep", "src", "--config", "/tmp/rules.yaml"],
        ["static", "bandit", "src"],
        ["fetch", "https://a.example.com/"],
        ["browse", "goto", "--url", "https://a.example.com/"],
        ["recon", "probe", "a.example.com"],
    ],
)
def test_cli_rejects_unsupported_static_and_removed_web_rpc_options(argv: list[str]) -> None:
    with pytest.raises(SystemExit):
        hb.build_parser().parse_args(argv)


def test_cli_ruleset_choices_match_gateway_allowlist() -> None:
    parser = hb.build_parser()
    for name in SEMGREP_RULESETS:
        args = parser.parse_args(["static", "semgrep", ".", "--ruleset", name])
        assert args.ruleset == name


def test_import_helpers_match_cli(monkeypatch: pytest.MonkeyPatch, tmp_cfg: HackbotConfig) -> None:
    client = RecordingClient()
    monkeypatch.setattr(hb, "_default_client", lambda: client)
    hb.static_semgrep("src", ruleset="python")
    hb.static_slither("contracts")
    assert client.calls == [
        ("static", {"tool": "semgrep", "subpath": "src", "ruleset": "python"}),
        ("static", {"tool": "slither", "subpath": "contracts"}),
    ]


def test_client_socket_timeout_covers_long_ops(tmp_cfg: HackbotConfig) -> None:
    client = hb.HbClient(config=tmp_cfg, timeout_s=300.0)
    assert client._timeout_for("fetch") == 300.0
    assert client._timeout_for("static") > tmp_cfg.static_queue_timeout_seconds + tmp_cfg.static_timeout_seconds
    assert client._timeout_for("recon") > tmp_cfg.recon_timeout_seconds
