from __future__ import annotations

from pathlib import Path
from typing import Iterator

import pytest

from hackbot.core.config import HackbotConfig, set_config
from hackbot.core.models import Program, Target
from hackbot.core.store import HuntStore
from hackbot.core.util import compute_scope_hash, utc_now_iso


@pytest.fixture()
def tmp_cfg(tmp_path: Path) -> Iterator[HackbotConfig]:
    repo_root = Path(__file__).resolve().parent.parent
    cfg = HackbotConfig(
        repo_root=repo_root,
        gateway_socket_path=tmp_path / "hb.sock",
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
        bounty_chrome_dir=tmp_path / "bounty-chrome",
        droid_sessions_dir=tmp_path / "droid-sessions",
        ipc_token_path=tmp_path / "ipc-token",
        discord_webhook_url="",
    )
    cfg.ensure_dirs()
    set_config(cfg)
    try:
        yield cfg
    finally:
        set_config(None)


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
