"""Host Hybrid Browser A broker (@opencode/browse + exclusive CDP Fetch/Network capture),
imaplib throwaway OTP reader, and dedicated bounty-chrome submitter w/ CAPTCHA detection.
"""

from __future__ import annotations

import gzip
import imaplib
import json
import re
from dataclasses import dataclass, field
from email import message_from_bytes
from email.header import decode_header
from pathlib import Path
from typing import Any, Protocol

from hackbot.config import HackbotConfig, get_config
from hackbot.models import Observation
from hackbot.scope import ScopeChecker
from hackbot.store import HuntStore
from hackbot.util import canonical_path_shape, new_ulid, safe_json_dumps, sha256_text, utc_now_iso

_CAPTCHA_MARKERS = (
    "g-recaptcha",
    "hcaptcha",
    "cf-turnstile",
    "verify you are human",
    "one-time verification code",
    "two-factor authentication",
    "sign in to continue",
    "session expired",
)
_OTP_CODE_RE = re.compile(r"\b(\d{6,8})\b")
_OTP_LINK_RE = re.compile(r"https?://[^\s<>\"']+(?:verify|confirm|token|activate|magic)[^\s<>\"']*", re.I)


class BrowserDriverProtocol(Protocol):
    """Host-side Playwright / @opencode/browse driver interface."""

    def execute_action(
        self,
        actor: str,
        action: str,
        args: dict[str, Any],
        cookies: dict[str, Any],
        headers: dict[str, Any],
    ) -> dict[str, Any]:
        ...


class BountyChromeDriverProtocol(Protocol):
    """Host-side CDP controller for dedicated ~/.local/share/hackbot/bounty-chrome profile."""

    def inspect_and_fill_report(
        self,
        user_data_dir: Path,
        platform_url: str,
        fields: dict[str, str],
        *,
        click_submit: bool,
    ) -> dict[str, Any]:
        ...


def detect_captcha_or_auth_wall(page_text: str) -> str | None:
    lower = page_text.lower()
    for marker in _CAPTCHA_MARKERS:
        if marker in lower:
            return marker
    return None


@dataclass(slots=True)
class SimulatedBrowserDriver:
    """Default lightweight deterministic driver when live Playwright isn't attached."""

    canned_responses: dict[str, dict[str, Any]] = field(default_factory=dict)

    def execute_action(
        self,
        actor: str,
        action: str,
        args: dict[str, Any],
        cookies: dict[str, Any],
        headers: dict[str, Any],
    ) -> dict[str, Any]:
        url = str(args.get("url", "https://example.invalid/"))
        if url in self.canned_responses:
            return self.canned_responses[url]
        return {
            "ok": True,
            "dom_text": f"[stub dom for actor={actor} action={action} url={url}]",
            "captured_flows": [
                {
                    "url": url,
                    "method": "GET",
                    "status": 200,
                    "content_type": "text/html",
                    "request_headers": headers,
                    "response_body": "<html>ok</html>",
                }
            ],
        }


class BrowserABroker:
    """Host broker for hb browse: drives Test Browser and captures HTTPS via Fetch.enable."""

    def __init__(
        self,
        store: HuntStore,
        *,
        config: HackbotConfig | None = None,
        driver: BrowserDriverProtocol | None = None,
    ) -> None:
        self.store = store
        self.config = config or store.config
        self.driver: BrowserDriverProtocol = driver or SimulatedBrowserDriver()

    def run_action(
        self,
        target_id: str,
        actor: str,
        action: str,
        args: dict[str, Any],
        scope_checker: ScopeChecker,
        *,
        workspace_dir: Path | str | None = None,
    ) -> dict[str, Any]:
        if args.get("url"):
            dec = scope_checker.check_url(str(args["url"]))
            if not dec.allowed:
                return {"ok": False, "error": f"scope denied: {dec.reason}"}

        sess = self.store.get_session(target_id, actor)
        cookies = json.loads(sess["cookies_json"]) if sess else {}
        headers = json.loads(sess["headers_json"]) if sess else {}
        raw = self.driver.execute_action(actor, action, args, cookies, headers)

        flow_ids: list[str] = []
        for flow in raw.get("captured_flows", []):
            f_url = str(flow.get("url", args.get("url", "")))
            if not f_url:
                continue
            f_dec = scope_checker.check_url(f_url)
            if not f_dec.allowed:
                continue
            body = str(flow.get("response_body", ""))
            flow_id = new_ulid("flow_")
            self.config.flows_dir.mkdir(parents=True, exist_ok=True)
            flow_path = self.config.flows_dir / f"{flow_id}.json.gz"
            with gzip.open(flow_path, "wt", encoding="utf-8") as gz:
                gz.write(json.dumps({"actor": actor, **flow}, ensure_ascii=True))
            from urllib.parse import urlparse

            host = urlparse(f_url).hostname or ""
            obs = Observation(
                flow_id=flow_id,
                ts=utc_now_iso(),
                target_id=target_id,
                actor_profile=actor,
                host=host,
                method=str(flow.get("method", "GET")).upper(),
                path_shape=canonical_path_shape(f_url),
                status=int(flow.get("status", 200)),
                content_type=flow.get("content_type"),
                body_hash=sha256_text(body),
                body_len=len(body.encode("utf-8")),
                flow_file_ref=str(flow_path),
                entities_json=safe_json_dumps(flow.get("entities", {})),
                scope_status="in_scope",
                unreliable=0,
            )
            self.store.insert_observation(obs)
            flow_ids.append(flow_id)

        excerpt_name = f"dom_{flow_ids[-1] if flow_ids else new_ulid('dom_')}.txt"
        # Inside the run's own folder (the sandbox can't see ~/hackbot/var), and in the answer.
        base = Path(workspace_dir) if workspace_dir else self.config.var_dir / "logs"
        excerpt_path = base / ".hb" / excerpt_name if workspace_dir else base / excerpt_name
        excerpt_path.parent.mkdir(parents=True, exist_ok=True)
        dom_text = str(raw.get("dom_text", ""))[:8192]
        excerpt_path.write_text(dom_text, encoding="utf-8")

        return {
            "ok": bool(raw.get("ok", True)),
            "flow_ids": flow_ids,
            "dom_excerpt_path": str(excerpt_path),
            "dom_excerpt": dom_text[:2000],
            "status": int(raw.get("captured_flows", [{}])[-1].get("status", 200)) if raw.get("captured_flows") else 200,
        }


class OtpMailReader:
    """imaplib throwaway Gmail OTP reader receiving forwarded @bugcrowdninja.com / @wearehackerone.com mail."""

    def __init__(self, config: HackbotConfig | None = None, *, imap_factory: Any = None) -> None:
        self.config = config or get_config()
        self.imap_factory = imap_factory or (lambda h, p: imaplib.IMAP4_SSL(h, p))

    def fetch_latest_otp(self, *, recipient_filter: str | None = None, limit: int = 10) -> dict[str, str | None]:
        if not self.config.otp_imap_app_password:
            raise RuntimeError("HACKBOT_OTP_APP_PASSWORD not set for imaplib throwaway OTP reader")
        conn = self.imap_factory(self.config.otp_imap_host, self.config.otp_imap_port)
        try:
            conn.login(self.config.otp_imap_user, self.config.otp_imap_app_password)
            conn.select("INBOX")
            status, data = conn.search(None, "ALL")
            if status != "OK" or not data or not data[0]:
                return {"code": None, "link": None, "subject": None}
            msg_ids = list(reversed(data[0].split()))[:limit]
            for mid in msg_ids:
                st, msg_data = conn.fetch(mid, "(RFC822)")
                if st != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
                    continue
                email_msg = message_from_bytes(msg_data[0][1])
                to_hdr = str(email_msg.get("To", ""))
                delivered_hdr = str(email_msg.get("Delivered-To", ""))
                if recipient_filter and recipient_filter.lower() not in (to_hdr + " " + delivered_hdr).lower():
                    continue
                subj_raw = email_msg.get("Subject", "")
                subj_parts = decode_header(subj_raw)
                subject = "".join(
                    p.decode(enc or "utf-8", errors="replace") if isinstance(p, bytes) else str(p)
                    for p, enc in subj_parts
                )
                body_text = ""
                if email_msg.is_multipart():
                    for part in email_msg.walk():
                        if part.get_content_type() in ("text/plain", "text/html"):
                            payload = part.get_payload(decode=True)
                            if payload:
                                body_text += payload.decode(part.get_content_charset() or "utf-8", errors="replace") + "\n"
                else:
                    payload = email_msg.get_payload(decode=True)
                    if payload:
                        body_text = payload.decode(email_msg.get_content_charset() or "utf-8", errors="replace")
                link_m = _OTP_LINK_RE.search(body_text)
                code_m = _OTP_CODE_RE.search(body_text)
                if link_m or code_m:
                    return {
                        "code": code_m.group(1) if code_m else None,
                        "link": link_m.group(0) if link_m else None,
                        "subject": subject,
                    }
            return {"code": None, "link": None, "subject": None}
        finally:
            try:
                conn.logout()
            except Exception:
                pass


class BountyChromeSubmitter:
    """Fills (Stage Draft) or submits (after agent 4 cleared it and the ten minutes passed) strictly inside dedicated bounty-chrome."""

    def __init__(
        self,
        config: HackbotConfig | None = None,
        *,
        driver: BountyChromeDriverProtocol | None = None,
    ) -> None:
        self.config = config or get_config()
        self.driver = driver

    def submit_or_stage(
        self,
        platform: str,
        program_handle: str,
        fields: dict[str, str],
        *,
        click_submit: bool,
    ) -> dict[str, Any]:
        # Hard guard: never open personal Chrome directories
        chrome_dir = self.config.bounty_chrome_dir
        if "bounty-chrome" not in str(chrome_dir).replace("\\", "/"):
            raise PermissionError(f"Refusing non-bounty Chrome profile path: {chrome_dir}")

        if platform == "hackerone":
            url = f"https://hackerone.com/{program_handle}/reports/new"
        elif platform == "bugcrowd":
            url = f"https://bugcrowd.com/engagements/{program_handle}/submissions/new"
        elif platform == "intigriti":
            url = f"https://app.intigriti.com/programs/{program_handle}/submit"
        else:
            return {"status": "draft_saved_local", "submission_url": None, "reason": f"manual platform {platform}"}

        if self.driver is None:
            return {
                "status": "draft_staged_pending_cdp",
                "target_url": url,
                "user_data_dir": str(chrome_dir),
                "click_submit_requested": click_submit,
            }

        res = self.driver.inspect_and_fill_report(
            chrome_dir,
            url,
            fields,
            click_submit=click_submit,
        )
        wall = res.get("wall_detected") or detect_captcha_or_auth_wall(str(res.get("page_text", "")))
        if wall:
            return {
                "status": "captcha_paused",
                "submission_url": None,
                "reason": f"Anti-bot/CAPTCHA/auth wall detected ({wall}) — paused for human action",
            }
        if click_submit and res.get("submitted"):
            return {
                "status": "auto_submitted_neon",
                "submission_url": str(res.get("submission_url") or url),
                "reason": "Submitted via dedicated bounty-chrome after agent 4 cleared it",
            }
        return {
            "status": "staged_draft",
            "submission_url": res.get("draft_url") or url,
            "reason": "Draft populated in dedicated bounty-chrome",
        }
