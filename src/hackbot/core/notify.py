"""Redacted multi-webhook notification fan-out (Discord, Slack, generic JSON)."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

import httpx

from hackbot.core.config import HackbotConfig
from hackbot.core.redact import redact_data, redact_text
from hackbot.core.store import HuntStore
from hackbot.core.util import utc_now_iso

log = logging.getLogger("hackbot.notify")

WEBHOOK_TIMEOUT_SECONDS = 5.0

_SEVERITY_RANK: dict[str, int] = {
    "none": 0,
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def meets_severity_threshold(severity: str | None, min_severity: str | None) -> bool:
    """Return True unless *severity* is a known level strictly below *min_severity*."""
    sev_key = str(severity or "").strip().lower()
    min_key = str(min_severity or "").strip().lower()
    if sev_key not in _SEVERITY_RANK or min_key not in _SEVERITY_RANK:
        return True
    return _SEVERITY_RANK[sev_key] >= _SEVERITY_RANK[min_key]


def format_discord_body(title: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Format a Discord webhook JSON payload within Discord's 2000-character content cap."""
    rendered = json.dumps(payload, indent=2, default=str)[:1800]
    return {"content": f"**{title}**\n```json\n{rendered}\n```"}


def format_slack_body(title: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Format a Slack Incoming Webhook JSON payload."""
    rendered = json.dumps(payload, indent=2, default=str)[:2800]
    return {"text": f"*{title}*\n```{rendered}```"}


def format_generic_body(title: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Format a structured JSON webhook event for external automation relays."""
    return {
        "event": str(payload.get("event") or "hackbot.notification"),
        "title": title,
        "timestamp": utc_now_iso(),
        "payload": payload,
    }


def _record_failure(
    store: HuntStore | None,
    *,
    channel: str,
    title: str,
    url: str,
    status_code: int | None = None,
    error: str = "",
) -> None:
    clean_error = redact_text(error, extra_secrets=[url])[:300]
    event_payload: dict[str, Any] = {
        "channel": channel,
        "title": title,
        "error": clean_error,
    }
    if status_code is not None:
        event_payload["status_code"] = int(status_code)
    log.warning("webhook notification failed channel=%s status=%s error=%s", channel, status_code, clean_error)
    if store is not None:
        store.append_event("notification_failed", event_payload)


def dispatch_webhooks(
    config: HackbotConfig,
    title: str,
    payload: dict[str, Any],
    *,
    store: HuntStore | None = None,
    severity: str | None = None,
    timeout_s: float = WEBHOOK_TIMEOUT_SECONDS,
    post: Callable[..., Any] | None = None,
) -> dict[str, bool]:
    """Scrub *title* and *payload* and fan out to every configured webhook channel.

    Returns a mapping of ``{channel_name: delivered_ok}`` for each configured channel.
    Non-2xx HTTP responses and transport exceptions return ``False`` for that channel and
    append a ``notification_failed`` event to *store* without interrupting other channels.
    """
    eff_severity = severity if severity is not None else (payload.get("severity") if isinstance(payload, dict) else None)
    if not meets_severity_threshold(str(eff_severity or ""), config.notify_min_severity):
        return {}

    channels: list[tuple[str, str, Callable[[str, dict[str, Any]], dict[str, Any]]]] = [
        ("discord", str(config.discord_webhook_url or "").strip(), format_discord_body),
        ("slack", str(config.slack_webhook_url or "").strip(), format_slack_body),
        ("generic", str(config.generic_webhook_url or "").strip(), format_generic_body),
    ]
    configured = [(name, url, fmt) for name, url, fmt in channels if url]
    if not configured:
        return {}

    extra_secrets = [s for s in (getattr(config, "otp_imap_app_password", ""),) if s]
    clean_title = redact_text(str(title), extra_secrets=extra_secrets)
    raw_payload: dict[str, Any] = payload if isinstance(payload, dict) else {"value": payload}
    clean_payload = redact_data(raw_payload, extra_secrets=extra_secrets)

    post_fn = post or httpx.post
    effective_timeout = max(0.1, min(float(timeout_s), WEBHOOK_TIMEOUT_SECONDS))
    results: dict[str, bool] = {}

    for channel, url, formatter in configured:
        body = formatter(clean_title, clean_payload)
        try:
            resp = post_fn(url, json=body, timeout=effective_timeout)
        except Exception as exc:
            results[channel] = False
            _record_failure(
                store,
                channel=channel,
                title=clean_title,
                url=url,
                error=f"{type(exc).__name__}: {exc}",
            )
            continue

        if getattr(resp, "is_success", False):
            results[channel] = True
        else:
            status_code = getattr(resp, "status_code", None)
            resp_text = str(getattr(resp, "text", "") or "")
            results[channel] = False
            _record_failure(
                store,
                channel=channel,
                title=clean_title,
                url=url,
                status_code=int(status_code) if status_code is not None else None,
                error=resp_text or f"HTTP {status_code}",
            )

    return results
