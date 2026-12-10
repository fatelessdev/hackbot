"""Unified in-repo Web hunting variant registry (`src/hackbot/variants/`).

Replaces separate variant git branches/worktrees (`exp/v8-var-*`) with a single-source runtime
registry selectable via ``--variant`` / ``HACKBOT_WEB_VARIANT`` on the default branch.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from hackbot.core.config import (
    DEFAULT_WEB_VARIANT,
    WEB_VARIANT_METADATA,
    normalize_web_variant as normalize_variant_name,
)
from hackbot.variants.common import offline_web_broad_role_options
from hackbot.variants.relay import build_relay_first_message, dispatch_relay_target, start_relay_target
from hackbot.variants.solo import build_solo_first_message, dispatch_solo_target, start_solo_target


@dataclass(frozen=True, slots=True)
class WebVariantSpec:
    name: str
    start_target: Callable[[Any, str], None]
    dispatch_target: Callable[[Any, str], None]
    build_first_message: Callable[..., str | None]
    role_options: Callable[..., dict[str, Any]]
    label: str = ""
    description: str = ""
    web_deep_script_mode: bool = True


def _start_template1(orch: Any, target_id: str) -> None:
    from hackbot.surfaces.web.pipeline import _start_template1_web_target

    _start_template1_web_target(orch, target_id)


def _dispatch_template1(orch: Any, target_id: str) -> None:
    from hackbot.surfaces.web.pipeline import _dispatch_template1_web_target

    _dispatch_template1_web_target(orch, target_id)


def _template1_first_message(cfg: Any, store: Any, *, run: Any, target: Any, base_text: str) -> str | None:
    del cfg, store, run, target, base_text
    return None


def _template1_role_options(cfg: Any, store: Any, *, run: Any, target: Any) -> dict[str, Any]:
    del cfg, store, run, target
    return {}


VARIANT_REGISTRY: dict[str, WebVariantSpec] = {
    "var-04-solo": WebVariantSpec(
        name="var-04-solo",
        start_target=start_solo_target,
        dispatch_target=dispatch_solo_target,
        build_first_message=build_solo_first_message,
        role_options=offline_web_broad_role_options,
        label=str(WEB_VARIANT_METADATA["var-04-solo"]["label"]),
        description=str(WEB_VARIANT_METADATA["var-04-solo"]["description"]),
        web_deep_script_mode=bool(WEB_VARIANT_METADATA["var-04-solo"]["web_deep_script_mode"]),
    ),
    "var-08-relay": WebVariantSpec(
        name="var-08-relay",
        start_target=start_relay_target,
        dispatch_target=dispatch_relay_target,
        build_first_message=build_relay_first_message,
        role_options=offline_web_broad_role_options,
        label=str(WEB_VARIANT_METADATA["var-08-relay"]["label"]),
        description=str(WEB_VARIANT_METADATA["var-08-relay"]["description"]),
        web_deep_script_mode=bool(WEB_VARIANT_METADATA["var-08-relay"]["web_deep_script_mode"]),
    ),
    "template-1": WebVariantSpec(
        name="template-1",
        start_target=_start_template1,
        dispatch_target=_dispatch_template1,
        build_first_message=_template1_first_message,
        role_options=_template1_role_options,
        label=str(WEB_VARIANT_METADATA["template-1"]["label"]),
        description=str(WEB_VARIANT_METADATA["template-1"]["description"]),
        web_deep_script_mode=bool(WEB_VARIANT_METADATA["template-1"]["web_deep_script_mode"]),
    ),
}


def list_web_variants() -> tuple[str, ...]:
    return tuple(VARIANT_REGISTRY.keys())


def resolve_web_variant(name: str | None) -> WebVariantSpec:
    return VARIANT_REGISTRY[normalize_variant_name(name)]


__all__ = [
    "DEFAULT_WEB_VARIANT",
    "VARIANT_REGISTRY",
    "WebVariantSpec",
    "list_web_variants",
    "normalize_variant_name",
    "resolve_web_variant",
]
