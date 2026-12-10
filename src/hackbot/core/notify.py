"""Redacted operator notifications leaving the host (Discord webhooks)."""

from __future__ import annotations

import json
from typing import Any

import httpx

from hackbot.core.redact import redact_data, redact_text


def send_discord_webhook(webhook_url: str, title: str, payload: dict[str, Any]) -> bool:
    if not webhook_url:
        return False
    safe_title = redact_text(str(title))
    safe_payload = redact_data(payload)
    serialized = redact_text(json.dumps(safe_payload, indent=2, default=str))
    body = {
        "content": f"**{safe_title}**\n```json\n{serialized[:1800]}\n```"
    }
    try:
        httpx.post(webhook_url, json=body, timeout=5.0)
        return True
    except Exception:
        return False
