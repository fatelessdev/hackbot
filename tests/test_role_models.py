"""Spec §1: the five roles run on five models; a temporary override lets the scouts share one with agents 3 and 4."""

from __future__ import annotations

import dataclasses

import pytest

from hackbot.config import HackbotConfig, check_role_models

MUSE = ("acp.daemon-droid", "custom:opencode-go-muse-spark-1.3-contributor")
MIMO = ("acp.daemon-droid", "custom:opencode-go-mimo-v2.6-flash")


def test_scouts_sharing_a_model_with_agents_3_and_4_needs_the_override(tmp_cfg: HackbotConfig, monkeypatch) -> None:
    check_role_models(tmp_cfg)
    shared = dataclasses.replace(tmp_cfg, scout_lead=MUSE, scout_sub=MIMO, checker=MUSE, tiebreaker=MIMO)
    monkeypatch.delenv("HACKBOT_SCOUTS_MAY_SHARE_MODELS", raising=False)
    with pytest.raises(ValueError, match="every role needs its own model"):
        check_role_models(shared)
    monkeypatch.setenv("HACKBOT_SCOUTS_MAY_SHARE_MODELS", "1")
    check_role_models(shared)
    with pytest.raises(ValueError, match="checker and prover"):
        check_role_models(dataclasses.replace(shared, checker=tmp_cfg.prover))
