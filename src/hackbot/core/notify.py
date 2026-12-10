"""Redacted multi-webhook notification fan-out (Discord, Slack, generic JSON)."""

from __future__ import annotations

import atexit
import concurrent.futures
import hashlib
import hmac
import json
import logging
import threading
from collections.abc import Callable, Iterable
from typing import Any

import httpx

from hackbot.core.config import HackbotConfig
from hackbot.core.redact import CREDENTIAL_HEADERS, is_sensitive_key, redact_data, redact_text
from hackbot.core.store import HuntStore
from hackbot.core.util import safe_json_loads, utc_now_iso

log = logging.getLogger("hackbot.notify")

WEBHOOK_TIMEOUT_SECONDS = 5.0
GENERIC_SIGNATURE_HEADER = "X-Hackbot-Signature-256"
_NOTIFY_MAX_WORKERS = 2

_SEVERITY_RANK: dict[str, int] = {
    "none": 0,
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_EXECUTOR_LOCK = threading.Lock()
_NOTIFY_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None


def _get_notify_executor() -> concurrent.futures.ThreadPoolExecutor:
    global _NOTIFY_EXECUTOR
    with _EXECUTOR_LOCK:
        if _NOTIFY_EXECUTOR is None:
            _NOTIFY_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
                max_workers=_NOTIFY_MAX_WORKERS,
                thread_name_prefix="hb-notify",
            )
        return _NOTIFY_EXECUTOR


def shutdown_notify_executor(*, wait: bool = True) -> None:
    """Cleanly shut down the shared background webhook executor."""
    global _NOTIFY_EXECUTOR
    with _EXECUTOR_LOCK:
        ex = _NOTIFY_EXECUTOR
        _NOTIFY_EXECUTOR = None
    if ex is not None:
        ex.shutdown(wait=wait, cancel_futures=False)


atexit.register(shutdown_notify_executor)


def meets_severity_threshold(severity: str | None, min_severity: str | None) -> bool:
    """Return True unless *severity* is a known level strictly below *min_severity*."""
    sev_key = str(severity or "").strip().lower()
    min_key = str(min_severity or "").strip().lower()
    if sev_key not in _SEVERITY_RANK or min_key not in _SEVERITY_RANK:
        return True
    return _SEVERITY_RANK[sev_key] >= _SEVERITY_RANK[min_key]


def sign_generic_payload(raw_body: bytes, secret: str) -> str:
    """Compute a ``sha256=<hex>`` HMAC-SHA256 signature over the exact UTF-8 wire bytes."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def collect_session_secrets(store: HuntStore | None, *, target_id: str | None = None) -> list[str]:
    """Extract live session secrets (cookies, sensitive headers, raw JWTs) from SQLite `sessions`.

    When *target_id* is provided, collects all sessions scoped to that target's program; otherwise
    collects all live sessions in *store*. Values shorter than 6 characters are omitted to avoid
    redacting benign short tokens.
    """
    if store is None:
        return []
    tid = str(target_id or "").strip() or None
    rows = store.list_sessions(tid) if tid else store.list_sessions()
    if tid and not rows:
        # Unknown target_id (or cross-target alert): fall back to all sessions only when target_id was absent.
        return []

    secrets: list[str] = []
    seen: set[str] = set()

    def _add(val: Any) -> None:
        if not isinstance(val, str):
            return
        tok = val.strip()
        if len(tok) >= 6 and tok not in seen:
            seen.add(tok)
            secrets.append(tok)

    for row in rows:
        _add(row["jwt_raw"])

        cookies = safe_json_loads(row["cookies_json"], {})
        if isinstance(cookies, dict):
            for cval in cookies.values():
                if isinstance(cval, str):
                    _add(cval)
                elif isinstance(cval, dict):
                    _add(cval.get("value"))

        headers = safe_json_loads(row["headers_json"], {})
        if isinstance(headers, dict):
            for hname, hval in headers.items():
                if not isinstance(hval, str):
                    continue
                key = str(hname or "").strip()
                if key.lower() not in CREDENTIAL_HEADERS and not is_sensitive_key(key):
                    continue
                _add(hval)
                parts = hval.strip().split(None, 1)
                if len(parts) == 2 and parts[0].lower() in ("bearer", "basic", "token", "digest"):
                    _add(parts[1])

    return secrets


def _collect_extra_secrets(
    config: HackbotConfig,
    *,
    store: HuntStore | None = None,
    target_id: str | None = None,
    extra_secrets: Iterable[str] | None = None,
) -> list[str]:
    combined: list[str] = []
    seen: set[str] = set()

    def _push(val: Any) -> None:
        if not isinstance(val, str):
            return
        tok = val.strip()
        if len(tok) >= 6 and tok not in seen:
            seen.add(tok)
            combined.append(tok)

    _push(getattr(config, "otp_imap_app_password", ""))
    _push(getattr(config, "generic_webhook_secret", ""))
    for sec in collect_session_secrets(store, target_id=target_id):
        _push(sec)
    for sec in extra_secrets or ():
        _push(sec)
    return combined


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
    extra_secrets: list[str] | None = None,
    status_code: int | None = None,
    error: str = "",
) -> None:
    scrub_secrets = [url, *(extra_secrets or [])]
    clean_error = redact_text(error, extra_secrets=scrub_secrets)[:300]
    event_payload: dict[str, Any] = {
        "channel": channel,
        "title": title,
        "error": clean_error,
    }
    if status_code is not None:
        event_payload["status_code"] = int(status_code)
    log.warning("webhook notification failed channel=%s status=%s error=%s", channel, status_code, clean_error)
    if store is not None:
        try:
            store.append_event("notification_failed", event_payload)
        except OSError:
            log.debug("failed to append notification_failed event for channel=%s", channel)


def _prepare_dispatch(
    config: HackbotConfig,
    title: str,
    payload: dict[str, Any],
    *,
    store: HuntStore | None = None,
    severity: str | None = None,
    extra_secrets: Iterable[str] | None = None,
) -> tuple[str, list[tuple[str, str, dict[str, Any]]], str, list[str]] | None:
    eff_severity = severity if severity is not None else (payload.get("severity") if isinstance(payload, dict) else None)
    if not meets_severity_threshold(str(eff_severity or ""), config.notify_min_severity):
        return None

    channels: list[tuple[str, str, Callable[[str, dict[str, Any]], dict[str, Any]]]] = [
        ("discord", str(config.discord_webhook_url or "").strip(), format_discord_body),
        ("slack", str(config.slack_webhook_url or "").strip(), format_slack_body),
        ("generic", str(config.generic_webhook_url or "").strip(), format_generic_body),
    ]
    configured = [(name, url, fmt) for name, url, fmt in channels if url]
    if not configured:
        return None

    target_id = str(payload.get("target_id") or "").strip() or None if isinstance(payload, dict) else None
    secrets = _collect_extra_secrets(config, store=store, target_id=target_id, extra_secrets=extra_secrets)
    clean_title = redact_text(str(title), extra_secrets=secrets)
    raw_payload: dict[str, Any] = payload if isinstance(payload, dict) else {"value": payload}
    clean_payload = redact_data(raw_payload, extra_secrets=secrets)

    deliveries = [(channel, url, formatter(clean_title, clean_payload)) for channel, url, formatter in configured]
    generic_secret = str(getattr(config, "generic_webhook_secret", "") or "").strip()
    return clean_title, deliveries, generic_secret, secrets


def _deliver_prepared(
    clean_title: str,
    deliveries: list[tuple[str, str, dict[str, Any]]],
    generic_secret: str,
    secrets: list[str],
    *,
    store: HuntStore | None = None,
    timeout_s: float = WEBHOOK_TIMEOUT_SECONDS,
    post: Callable[..., Any] | None = None,
) -> dict[str, bool]:
    post_fn = post or httpx.post
    effective_timeout = max(0.1, min(float(timeout_s), WEBHOOK_TIMEOUT_SECONDS))
    results: dict[str, bool] = {}

    for channel, url, body in deliveries:
        try:
            if channel == "generic" and generic_secret:
                raw_bytes = json.dumps(body, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
                headers = {
                    "Content-Type": "application/json",
                    GENERIC_SIGNATURE_HEADER: sign_generic_payload(raw_bytes, generic_secret),
                }
                resp = post_fn(url, content=raw_bytes, headers=headers, timeout=effective_timeout)
            else:
                resp = post_fn(url, json=body, timeout=effective_timeout)
        except Exception as exc:
            results[channel] = False
            _record_failure(
                store,
                channel=channel,
                title=clean_title,
                url=url,
                extra_secrets=secrets,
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
                extra_secrets=secrets,
                status_code=int(status_code) if status_code is not None else None,
                error=resp_text or f"HTTP {status_code}",
            )

    return results


def dispatch_webhooks(
    config: HackbotConfig,
    title: str,
    payload: dict[str, Any],
    *,
    store: HuntStore | None = None,
    severity: str | None = None,
    extra_secrets: Iterable[str] | None = None,
    timeout_s: float = WEBHOOK_TIMEOUT_SECONDS,
    post: Callable[..., Any] | None = None,
) -> dict[str, bool]:
    """Scrub *title* and *payload* (including live session secrets) and fan out synchronously.

    Returns a mapping of ``{channel_name: delivered_ok}`` for each configured channel.
    Non-2xx HTTP responses and transport exceptions return ``False`` for that channel and
    append a ``notification_failed`` event to *store* without interrupting other channels.
    """
    prepared = _prepare_dispatch(
        config,
        title,
        payload,
        store=store,
        severity=severity,
        extra_secrets=extra_secrets,
    )
    if prepared is None:
        return {}
    clean_title, deliveries, generic_secret, secrets = prepared
    return _deliver_prepared(
        clean_title,
        deliveries,
        generic_secret,
        secrets,
        store=store,
        timeout_s=timeout_s,
        post=post,
    )


def dispatch_webhooks_async(
    config: HackbotConfig,
    title: str,
    payload: dict[str, Any],
    *,
    store: HuntStore | None = None,
    severity: str | None = None,
    extra_secrets: Iterable[str] | None = None,
    timeout_s: float = WEBHOOK_TIMEOUT_SECONDS,
    post: Callable[..., Any] | None = None,
    executor: concurrent.futures.Executor | None = None,
) -> concurrent.futures.Future[dict[str, bool]] | None:
    """Scrub *title* and *payload* synchronously, then dispatch outbound HTTP off-thread.

    Returns ``None`` immediately when no channels are configured or the notification is below
    ``config.notify_min_severity`` (spawning zero worker threads). Otherwise submits delivery to
    *executor* (or the shared ``hb-notify`` background executor) and returns its ``Future``.
    """
    prepared = _prepare_dispatch(
        config,
        title,
        payload,
        store=store,
        severity=severity,
        extra_secrets=extra_secrets,
    )
    if prepared is None:
        return None
    clean_title, deliveries, generic_secret, secrets = prepared
    target_executor = executor or _get_notify_executor()
    try:
        return target_executor.submit(
            _deliver_prepared,
            clean_title,
            deliveries,
            generic_secret,
            secrets,
            store=store,
            timeout_s=timeout_s,
            post=post,
        )
    except RuntimeError as exc:
        log.warning("webhook async dispatch skipped (executor closed): %s", exc)
        return None
