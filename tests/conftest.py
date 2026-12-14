from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Iterator

import pytest
from _pytest.tmpdir import TempPathFactory

from hackbot.core.config import HackbotConfig, get_config, set_config
from hackbot.core.models import Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, utc_now_iso
from tests.virtual_pacing import pytest_configure as _virtual_pacing_configure
from tests.virtual_pacing import pytest_terminal_summary  # noqa: F401  (suite hooks)


def pytest_configure(config: pytest.Config) -> None:
    """Keep AF_UNIX socket paths under Linux's 108-byte `sun_path` cap even under long `TMPDIR` prefixes."""
    _virtual_pacing_configure(config)
    if (
        not getattr(config.option, "basetemp", None)
        and not hasattr(config, "workerinput")
        and len(tempfile.gettempdir()) > 20
        and Path("/tmp").is_dir()
    ):
        short_base = tempfile.mkdtemp(prefix="hbpt-", dir="/tmp")
        config.option.basetemp = short_base
        config._tmp_path_factory = TempPathFactory.from_config(config, _ispytest=True)
        config.add_cleanup(lambda: shutil.rmtree(short_base, ignore_errors=True))


def _cfg_in(root: Path) -> HackbotConfig:
    return HackbotConfig(
        repo_root=Path(__file__).resolve().parent.parent,
        gateway_socket_path=root / "hb.sock",
        data_dir=root / "data",
        var_dir=root / "var",
        work_dir=root / "work",
        bounty_chrome_dir=root / "bounty-chrome",
        droid_sessions_dir=root / "droid-sessions",
        ipc_token_path=root / "ipc-token",
        discord_webhook_url="",
        slack_webhook_url="",
        generic_webhook_url="",
        generic_webhook_secret="",
        notify_min_severity="low",
    )


@pytest.fixture(autouse=True)
def _isolated_default_config(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """The process-default `get_config()` points at a private tmp dir for every test, so code that falls back to it
    (e.g. `HuntStore(db_path)` without `config=`) can never write the operator's real `var/` (twins, events.jsonl)."""
    set_config(_cfg_in(tmp_path_factory.mktemp("default-cfg")))
    try:
        yield
    finally:
        set_config(None)


@pytest.fixture()
def tmp_cfg(tmp_path: Path) -> Iterator[HackbotConfig]:
    cfg = _cfg_in(tmp_path)
    cfg.ensure_dirs()
    prev = get_config()
    set_config(cfg)
    try:
        yield cfg
    finally:
        set_config(prev)


@pytest.fixture()
def store(tmp_cfg: HackbotConfig) -> Iterator[HuntStore]:
    st = HuntStore(tmp_cfg.db_path, config=tmp_cfg)
    try:
        yield st
    finally:
        st.close()


def make_program(
    program_id: str = "prg_acme",
    platform: str = "hackerone",
    handle: str = "acme",
    *,
    scope_obj: dict | None = None,
    signal_gated: int = 0,
    auto_signup_allowed: int = 1,
    max_rps: float = 0.8,
    anti_ai_status: str = "unknown",
    policy_text: str = "",
) -> Program:
    import json

    scope = scope_obj or {"include": ["*.example.com", "api.example.com"], "exclude": ["out.example.com"], "blocked_paths": ["/logout*"]}
    return Program(
        program_id=program_id,
        platform=platform,
        handle=handle,
        scope_json=json.dumps(scope, sort_keys=True),
        approved_scope_hash=compute_scope_hash(scope),
        approved_by="operator",
        updated_at=utc_now_iso(),
        signal_gated=signal_gated,
        auto_signup_allowed=auto_signup_allowed,
        max_rps=max_rps,
        anti_ai_status=anti_ai_status,
        policy_text=policy_text,
    )


def make_target(
    target_id: str = "tgt_acme_1",
    program_id: str = "prg_acme",
    *,
    campaign_mode: str = "bounty_ev",
    surface_type: str = "code",
    freshness_tier: str = "normal",
    status: str = "queued",
    ev_score: float = 5.0,
    source_path: str = "/nonexistent/target",
    shared_folder: str = "/nonexistent/shared",
    commit_shas_json: str = "{}",
) -> Target:
    return Target(
        target_id=target_id,
        program_id=program_id,
        campaign_mode=campaign_mode,
        surface_type=surface_type,
        source_path=source_path,
        shared_folder=shared_folder,
        commit_shas_json=commit_shas_json,
        freshness_tier=freshness_tier,
        status=status,
        ev_score=ev_score,
        updated_at=utc_now_iso(),
    )
