"""Unit tests for centralized model family classification and relay fallback pool in core.config."""

from __future__ import annotations

import pytest

from hackbot.core.config import (
    PROD_GLM_MODEL,
    PROD_OPUS_MODEL,
    TEST_CROSS_MODEL,
    TEST_FLASH_MODEL,
    HackbotConfig,
    infer_model_family,
    prod_models_enabled,
)
from hackbot.runtime import runner


@pytest.mark.parametrize(
    ("model_id", "expected_family"),
    [
        ("custom:claude-3.7", "anthropic"),
        ("custom:opus-4-8", "anthropic"),
        ("custom:sonnet-4", "anthropic"),
        ("custom:haiku-5-5", "anthropic"),
        ("gemini-2.5-pro", "google"),
        ("gemini-4-neon-high", "google"),
        ("custom:neon-fast", "google"),
        ("custom:opencode-go-glm-5.3", "zhipu"),
        ("custom:opencode-go-deepseek-v4.1-flash", "deepseek"),
        ("gpt-5", "openai"),
        ("openai/o1-preview", "openai"),
        ("openai/o3-mini", "openai"),
        ("custom:opencode-go-muse-spark-1.3-contributor", "muse"),
        ("custom:opencode-go-mimo-v2.6-flash", "xiaomi"),
        ("  CLAUDE-OPUS-4  ", "anthropic"),
        ("  GPT-4o  ", "openai"),
    ],
)
def test_infer_model_family_all_rules(model_id: str, expected_family: str) -> None:
    assert infer_model_family(model_id) == expected_family
    assert infer_model_family(model_id, fallback_to_id=True) == expected_family
    assert runner.infer_model_family(model_id) == expected_family


def test_infer_model_family_fallback_modes() -> None:
    assert infer_model_family("custom:llama-4-scout") == "unknown"
    assert infer_model_family("  Custom:Llama-4-Scout  ", fallback_to_id=True) == "custom:llama-4-scout"
    assert infer_model_family("") == "unknown"
    assert infer_model_family("   ") == "unknown"
    assert infer_model_family("", fallback_to_id=True) == "unknown"
    assert infer_model_family("   ", fallback_to_id=True) == "unknown"


def test_runner_reexports_canonical_infer_model_family() -> None:
    assert runner.infer_model_family is infer_model_family


def test_prod_models_enabled_and_relay_fallback_models(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HACKBOT_PROD_MODELS", raising=False)
    assert prod_models_enabled() is False
    test_cfg = HackbotConfig()
    assert test_cfg.relay_fallback_models == (
        TEST_FLASH_MODEL,
        TEST_CROSS_MODEL,
        PROD_GLM_MODEL,
    )

    monkeypatch.setenv("HACKBOT_PROD_MODELS", "0")
    assert prod_models_enabled() is False
    assert HackbotConfig().relay_fallback_models == (
        TEST_FLASH_MODEL,
        TEST_CROSS_MODEL,
        PROD_GLM_MODEL,
    )

    monkeypatch.setenv("HACKBOT_PROD_MODELS", "1")
    assert prod_models_enabled() is True
    prod_cfg = HackbotConfig()
    assert prod_cfg.relay_fallback_models == (
        TEST_FLASH_MODEL,
        PROD_OPUS_MODEL,
        PROD_GLM_MODEL,
    )


@pytest.mark.parametrize(
    ("model_id", "family"),
    [
        ("mimo1", "xiaomi"),
        ("xiaomi/mimo1-flash", "xiaomi"),
        ("o3-mini", "openai"),
        ("openai/o1-preview", "openai"),
        ("custom:o3", "openai"),
    ],
)
def test_openai_o_series_matches_whole_tokens_only(model_id: str, family: str) -> None:
    from hackbot.core.config import infer_model_family

    assert infer_model_family(model_id) == family
