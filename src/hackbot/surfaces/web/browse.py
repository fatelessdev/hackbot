"""Host Browser A (`agent-browser`, ADR-0016 amended) & Browser B (`@opencode/browse` on `bounty-chrome` / `chromium-dumbass`),
plus `OtpMailReader` (imaplib + Browser B fallback) and `BountyChromeSubmitter` w/ strict CAPTCHA/2FA handoff.

Trust boundary:
- Browser A runs strictly isolated per `(target_id, actor)` via `/opt/hb-tools/bin/agent-browser` with
  `--session hb-<tid>-<actor>`, `--namespace hb-browser-a`, `--allowed-domains`, host DNS/RFC1918/metadata
  (`169.254.169.254`) guards, `network route --abort` for third-party analytics/fonts/media, origin-scoped
  safe-harbor `--headers`, unredacted HAR persistence, `HttpOnly` cookie sync, `--init-script` flag unlocks,
  `react-devtools`, `webmcp`, annotated screenshots, `.webm` recordings, and `--headed` human handoff.
  Browser A NEVER touches `chromium-dumbass` or `bounty-chrome`.
- Browser B runs strictly host-only via `/home/fate1ess/.local/bin/browse` against dedicated `bounty-chrome`
  for platform report filing (`yeswehack`, `intigriti`, `hackerone`, `bugcrowd`) and OTP email fallback.
  Hunting agents never touch Browser B. Neither browser ever attempts to bypass CAPTCHAs or 2FA.
"""

from __future__ import annotations

import base64
import gzip
import imaplib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass, field
from email import message_from_bytes
from email.header import decode_header
from pathlib import Path
from typing import Any, Callable, Protocol
from urllib.parse import urlparse

from hackbot.core.config import HackbotConfig, get_config
from hackbot.core.models import Observation
from hackbot.core.redact import scan_secret_leaks
from hackbot.core.store import HuntStore
from hackbot.core.transport import (
    UpstreamTransportConfig,
    build_agent_browser_env,
    build_agent_browser_flags,
    is_literal_private_or_metadata_host,
    is_metadata_or_link_local_host,
)
from hackbot.core.util import canonical_path_shape, new_ulid, safe_json_dumps, sha256_text, utc_now_iso
from hackbot.core.net import verify_resolved_host_public
from hackbot.surfaces.web.scope import DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS, ScopeChecker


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

_FORBIDDEN_BROWSER_A_MARKERS = ("chromium-dumbass", "bounty-chrome")
_METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "169.254.170.2", "fd00:ec2::254"})

# Third-party analytics / font / media noise aborted inside Browser A so 40-asset SPAs load fast (< 5s).
DEFAULT_ABORT_PATTERNS: tuple[str, ...] = (
    "*google-analytics.com*",
    "*googletagmanager.com*",
    "*doubleclick.net*",
    "*segment.io*",
    "*sentry.io*",
    "*hotjar.com*",
    "*intercom.io*",
)
DEFAULT_ABORT_RESOURCE_TYPES = "font,media"

# Safe, non-destructive client-side feature-flag override init script (`hb js unlock-flags`).
UNLOCK_FLAGS_INIT_JS = r"""
(() => {
  try {
    const enableMap = (obj) => {
      if (!obj || typeof obj !== 'object') return obj;
      return new Proxy(obj, {
        get(target, prop, receiver) {
          if (prop in target) {
            const v = Reflect.get(target, prop, receiver);
            return v === false ? true : v;
          }
          if (typeof prop === 'string' && /(flag|beta|admin|internal|debug|preview|feature|enable|pro|staff)/i.test(prop)) {
            return true;
          }
          return undefined;
        },
        has() { return true; },
      });
    };
    window.__HB_FLAGS_UNLOCKED__ = true;
    for (const k of ['__FEATURE_FLAGS__', '__FLAGS__', '__APP_FLAGS__', 'FEATURE_FLAGS']) {
      if (window[k] && typeof window[k] === 'object') {
        window[k] = enableMap(window[k]);
      } else {
        Object.defineProperty(window, k, {
          configurable: true,
          get() { return enableMap(this['__hb_backing_' + k] || {}); },
          set(v) { this['__hb_backing_' + k] = enableMap(v); },
        });
      }
    }
  } catch (_e) {}
})();
""".strip() + "\n"

CmdRunner = Callable[..., subprocess.CompletedProcess[str]]


class BrowserDriverProtocol(Protocol):
    """Host-side Browser A driver interface (`AgentBrowserDriver`)."""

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
    """Host-side Browser B controller (`@opencode/browse` on dedicated `bounty-chrome` / `chromium-dumbass`)."""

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


def _is_metadata_or_link_local(url: str) -> bool:
    host = (urlparse(url).hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in _METADATA_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_link_local
    except ValueError:
        return False


def allowed_domains_from_scope(scope: dict[str, Any]) -> list[str]:
    """Derive `agent-browser --allowed-domains` entries strictly from SQLite `scope['include']`."""
    domains: list[str] = []
    seen: set[str] = set()
    for raw in scope.get("include") or []:
        s = str(raw).strip()
        if not s:
            continue
        if "://" in s:
            parsed = urlparse(s)
            host = (parsed.hostname or "").lower()
            if parsed.port:
                # agent-browser matches hostnames (and optional port when non-standard)
                host = host
        else:
            host = s.split("/", 1)[0].split(":", 1)[0].lower()
        if host and host not in seen:
            seen.add(host)
            domains.append(host)
    return domains


def scope_abort_patterns(scope_checker: ScopeChecker | None) -> list[str]:
    """Build `agent-browser network route <pattern> --abort` globs from `ScopeChecker.exclude`,
    `ScopeChecker.blocked_paths`, and `DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS` as a fast pre-proxy short-circuit."""
    patterns: list[str] = []
    seen: set[str] = set()

    def _add(pat: str) -> None:
        cleaned = re.sub(r"\*{2,}", "*", pat.strip())
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            patterns.append(cleaned)

    if scope_checker is not None:
        for raw_ex in scope_checker.exclude:
            s = str(raw_ex).strip()
            if not s:
                continue
            if "://" in s:
                parsed = urlparse(s)
                host = (parsed.hostname or "").lower()
                path = parsed.path if parsed.path not in ("", "/") else ""
                if host:
                    _add(f"*{host}{path}*")
            else:
                core = s.lstrip("*")
                if core.startswith("."):
                    core = core[1:]
                if core:
                    _add(f"*{core}*")

        blocked = list(scope_checker.blocked_paths)
        if not bool(scope_checker.scope_obj.get("allow_self_lockout_paths", False)):
            blocked.extend(DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS)
    else:
        blocked = list(DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS)

    for raw_bp in blocked:
        bp = str(raw_bp).strip()
        if not bp:
            continue
        if not bp.startswith("/"):
            bp = "/" + bp
        _add(f"*{bp}" if bp.endswith("*") else f"*{bp}*")

    return patterns


def sanitize_session_name(target_id: str, actor: str) -> str:
    prefix = os.environ.get("HB_SESSION_PREFIX", "hb").strip() or "hb"
    raw = f"{prefix}-{target_id}-{actor}"
    return re.sub(r"[^A-Za-z0-9_-]", "_", raw)[:64]


def parse_har_entries(har_data: dict[str, Any], scope_checker: ScopeChecker) -> list[dict[str, Any]]:
    """Parse HAR 1.2 entries into unredacted in-scope flow dicts (filtering out-of-scope & metadata URLs)."""
    entries = ((har_data.get("log") or {}).get("entries") or []) if isinstance(har_data, dict) else []
    flows: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "").strip()
        if not url or _is_metadata_or_link_local(url):
            continue
        if not scope_checker.check_url(url).allowed:
            continue
        req_headers = {str(h["name"]): str(h.get("value", "")) for h in (req.get("headers") or []) if isinstance(h, dict) and h.get("name")}
        resp_headers: dict[str, str | list[str]] = {}
        resp_hdr_keys: dict[str, str] = {}
        for h in resp.get("headers") or []:
            if not isinstance(h, dict) or not h.get("name"):
                continue
            hk = str(h["name"])
            hv = str(h.get("value", ""))
            low = hk.lower()
            ek = resp_hdr_keys.get(low)
            if ek is None:
                resp_hdr_keys[low] = hk
                resp_headers[hk] = hv
            else:
                cur = resp_headers[ek]
                if isinstance(cur, list):
                    cur.append(hv)
                else:
                    resp_headers[ek] = [cur, hv]
        content = resp.get("content") or {}
        body = str(content.get("text") or "")
        if content.get("encoding") == "base64" and body:
            try:
                body = base64.b64decode(body).decode("utf-8", errors="replace")
            except Exception:
                pass
        req_body = (req.get("postData") or {}).get("text") if isinstance(req.get("postData"), dict) else None
        status = int(resp.get("status", 0))
        ct = str(content.get("mimeType") or resp_headers.get("content-type") or resp_headers.get("Content-Type") or "")
        raw_ws_msgs = entry.get("_webSocketMessages")
        ws_messages: list[dict[str, Any]] = []
        if isinstance(raw_ws_msgs, list) and raw_ws_msgs:
            captured_bytes = 0
            max_ws_bytes = 8 * 1024 * 1024
            transcript_lines: list[str] = []
            for msg in raw_ws_msgs:
                if not isinstance(msg, dict):
                    continue
                data_str = str(msg.get("data") or "")
                data_len = len(data_str.encode("utf-8", errors="replace"))
                if captured_bytes + data_len > max_ws_bytes:
                    break
                captured_bytes += data_len
                m_type = str(msg.get("type") or "")
                ws_messages.append(
                    {
                        "type": m_type,
                        "time": msg.get("time"),
                        "opcode": msg.get("opcode"),
                        "data": data_str,
                    }
                )
                if data_str:
                    transcript_lines.append(data_str)
            if not body and transcript_lines:
                body = "\n".join(transcript_lines)
            if not ct and status == 101:
                ct = "application/websocket"
        flow_rec: dict[str, Any] = {
            "url": url,
            "method": str(req.get("method", "GET")).upper(),
            "status": status,
            "content_type": ct,
            "request_headers": req_headers,
            "request_body": req_body,
            "response_headers": resp_headers,
            "response_body": body,
            "elapsed_ms": int(round(float(entry.get("time") or 0))),
        }
        if ws_messages:
            flow_rec["ws_messages"] = ws_messages
        flows.append(flow_rec)
    return flows


def parse_agent_browser_cookies(raw_output: str) -> dict[str, str]:
    """Parse `agent-browser cookies get --json` output (including `httpOnly: true` cookies) into `{name: value}`."""
    text = (raw_output or "").strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except ValueError:
        return {}
    # agent-browser --json wraps results as `{"success": true, "data": {"cookies": [...]}}` or bare list
    cookies_list: Any = parsed
    if isinstance(parsed, dict):
        data = parsed.get("data")
        if isinstance(data, dict) and "cookies" in data:
            cookies_list = data["cookies"]
        elif isinstance(data, list):
            cookies_list = data
        elif "cookies" in parsed:
            cookies_list = parsed["cookies"]
    if not isinstance(cookies_list, list):
        return {}
    out: dict[str, str] = {}
    for item in cookies_list:
        if isinstance(item, dict) and item.get("name"):
            out[str(item["name"])] = str(item.get("value", ""))
    return out


class AgentBrowserDriver:
    """Browser A host driver wrapping `/opt/hb-tools/bin/agent-browser` (ADR-0016 amended).

    Enforces:
    - Isolated per-actor sessions (`--session hb-<tid>-<actor>`, `--namespace hb-browser-a`).
    - Zero access to `chromium-dumbass` / `bounty-chrome` (hard refusal).
    - Fail-closed `--allowed-domains` (blocks out-of-scope XHR, WebRTC, and Workers).
    - `network route --abort` on third-party analytics/fonts/media.
    - Origin-scoped safe-harbor headers (`set headers`), unredacted HAR capture, and `HttpOnly` cookie sync.
    - Hunting superpowers: `snapshot -i`, `click`/`fill`/`batch`, `eval`, `console`/`dialog`, `unlock_flags`
      (`--init-script`), `react` (`--enable react-devtools`), `webmcp`, `screenshot --annotate`, `record`,
      `fetch_via_browser`, and `--headed` human `handoff` (never bypasses CAPTCHA/2FA!).
    """

    def __init__(
        self,
        *,
        binary: str | None = None,
        executable_path: str | None = None,
        namespace: str = "hb-browser-a",
        timeout_s: float = 45.0,
        cmd_runner: CmdRunner | None = None,
        abort_patterns: tuple[str, ...] = DEFAULT_ABORT_PATTERNS,
        abort_resource_types: str = DEFAULT_ABORT_RESOURCE_TYPES,
        upstream_transport: UpstreamTransportConfig | None = None,
        proxy_url: str | None = None,
        proxy_bypass: str | None = None,
        ca_bundle: str | Path | None = None,
        allow_local_fixture_scope: bool = False,
    ) -> None:
        self.binary = binary or get_config().agent_browser_bin
        self.executable_path = executable_path or shutil.which("chromium") or shutil.which("chromium-browser")
        self.namespace = namespace
        self.timeout_s = timeout_s
        self.cmd_runner: CmdRunner = cmd_runner or self._default_run
        self.abort_patterns = abort_patterns
        self.abort_resource_types = abort_resource_types
        self.upstream_transport: UpstreamTransportConfig = (
            upstream_transport if upstream_transport is not None else UpstreamTransportConfig()
        )
        self.proxy_url = proxy_url
        self.proxy_bypass = proxy_bypass
        self.ca_bundle = Path(ca_bundle) if ca_bundle else None
        self.allow_local_fixture_scope = allow_local_fixture_scope
        self._bootstrapped_sessions: set[str] = set()

    @staticmethod
    def _default_run(
        argv: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float = 45.0,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )

    @staticmethod
    def _assert_not_browser_b(args: dict[str, Any], executable_path: str | None) -> None:
        combined = " ".join(
            str(v)
            for v in (
                executable_path or "",
                args.get("profile") or "",
                args.get("cdp") or "",
                args.get("user_data_dir") or "",
            )
        ).lower()
        for marker in _FORBIDDEN_BROWSER_A_MARKERS:
            if marker in combined:
                raise PermissionError(f"Browser A strictly forbidden from accessing Browser B profile ({marker})")

    @staticmethod
    def _is_local_loopback_proxy(proxy_url: str | None) -> bool:
        if not proxy_url:
            return False
        parsed = urlparse(proxy_url)
        host = (parsed.hostname or "").strip().lower()
        return parsed.scheme in ("http", "https") and host in ("127.0.0.1", "localhost", "::1")

    def _base_argv(
        self,
        session: str,
        allowed_domains: list[str],
        *,
        headed: bool = False,
        enable_features: list[str] | None = None,
        init_scripts: list[str] | None = None,
        json_output: bool = True,
        proxy_url: str | None = None,
        proxy_bypass: str | None = None,
        ca_bundle: str | Path | None = None,
    ) -> list[str]:
        if not allowed_domains:
            raise ValueError("Browser A refuses to start without non-empty --allowed-domains")
        argv = [
            self.binary,
            "--session",
            session,
            "--namespace",
            self.namespace,
            "--allowed-domains",
            ",".join(allowed_domains),
        ]
        eff_proxy = proxy_url if proxy_url is not None else self.proxy_url
        eff_bypass = proxy_bypass if proxy_bypass is not None else self.proxy_bypass
        eff_ca = ca_bundle if ca_bundle is not None else self.ca_bundle
        if eff_proxy:
            argv.extend(["--proxy", eff_proxy])
            if eff_bypass:
                argv.extend(["--proxy-bypass", eff_bypass])
            # agent-browser rejects combining --ca-cert / AGENT_BROWSER_CA_CERT with --ignore-https-errors.
            # When a local proxy CA bundle is configured, trust that CA instead of passing --ignore-https-errors.
            if self._is_local_loopback_proxy(eff_proxy) and not eff_ca:
                argv.append("--ignore-https-errors")
        if self.executable_path:
            argv.extend(["--executable-path", self.executable_path])
        if not eff_proxy:
            argv.extend(build_agent_browser_flags(self.upstream_transport))
        if headed:
            argv.append("--headed")
        for feat in enable_features or ():
            argv.extend(["--enable", feat])
        for script in init_scripts or ():
            argv.extend(["--init-script", script])
        if json_output:
            argv.append("--json")
        return argv

    def _env(
        self,
        *,
        proxy_url: str | None = None,
        proxy_bypass: str | None = None,
        ca_bundle: str | Path | None = None,
        allow_local_fixture_scope: bool | None = None,
    ) -> dict[str, str]:
        env = dict(os.environ)
        # Keep Browser A isolated from any accidental Browser B env variables
        env.pop("HACKBOT_BOUNTY_CHROME_DIR", None)
        eff_proxy = proxy_url if proxy_url is not None else self.proxy_url
        eff_ca = ca_bundle if ca_bundle is not None else self.ca_bundle
        eff_bypass = proxy_bypass if proxy_bypass is not None else self.proxy_bypass
        eff_local = self.allow_local_fixture_scope if allow_local_fixture_scope is None else allow_local_fixture_scope
        if eff_proxy:
            from hackbot.surfaces.web.proxy import proxy_env_vars

            ca_path = Path(eff_ca) if eff_ca else Path("")
            p_env = proxy_env_vars(eff_proxy, ca_path, allow_local_fixture_scope=eff_local)
            if not eff_ca:
                for k in (
                    "SSL_CERT_FILE",
                    "REQUESTS_CA_BUNDLE",
                    "CURL_CA_BUNDLE",
                    "NODE_EXTRA_CA_CERTS",
                    "AGENT_BROWSER_CA_CERT",
                ):
                    p_env.pop(k, None)
            if eff_bypass is not None:
                p_env["AGENT_BROWSER_PROXY_BYPASS"] = eff_bypass
            env.update(p_env)
        else:
            env.update(build_agent_browser_env(self.upstream_transport))
        return env

    def _run(
        self,
        session: str,
        allowed_domains: list[str],
        cmd_args: list[str],
        *,
        headed: bool = False,
        enable_features: list[str] | None = None,
        init_scripts: list[str] | None = None,
        json_output: bool = True,
        timeout_s: float | None = None,
        proxy_url: str | None = None,
        proxy_bypass: str | None = None,
        ca_bundle: str | Path | None = None,
        allow_local_fixture_scope: bool | None = None,
    ) -> subprocess.CompletedProcess[str]:
        argv = self._base_argv(
            session,
            allowed_domains,
            headed=headed,
            enable_features=enable_features,
            init_scripts=init_scripts,
            json_output=json_output,
            proxy_url=proxy_url,
            proxy_bypass=proxy_bypass,
            ca_bundle=ca_bundle,
        ) + cmd_args
        return self.cmd_runner(
            argv,
            env=self._env(
                proxy_url=proxy_url,
                proxy_bypass=proxy_bypass,
                ca_bundle=ca_bundle,
                allow_local_fixture_scope=allow_local_fixture_scope,
            ),
            timeout=timeout_s or self.timeout_s,
        )

    @staticmethod
    def _parse_json_or_text(proc: subprocess.CompletedProcess[str]) -> tuple[bool, Any, str]:
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        if not out:
            return proc.returncode == 0, None, err
        try:
            data = json.loads(out)
            if isinstance(data, dict) and "success" in data:
                return bool(data["success"]) and proc.returncode == 0, data.get("data"), str(data.get("error") or err)
            return proc.returncode == 0, data, err
        except ValueError:
            return proc.returncode == 0, out, err

    def _bootstrap_session(
        self,
        session: str,
        allowed_domains: list[str],
        headers: dict[str, Any],
        cookies: dict[str, Any],
        url: str | None,
        *,
        extra_abort_patterns: list[str] | tuple[str, ...] | None = None,
        proxy_url: str | None = None,
        proxy_bypass: str | None = None,
        ca_bundle: str | Path | None = None,
        allow_local_fixture_scope: bool | None = None,
    ) -> None:
        if session in self._bootstrapped_sessions:
            return
        run_kw: dict[str, Any] = {
            "proxy_url": proxy_url,
            "proxy_bypass": proxy_bypass,
            "ca_bundle": ca_bundle,
            "allow_local_fixture_scope": allow_local_fixture_scope,
        }
        # 1. Drop third-party analytics/fonts/media noise AND fast pre-proxy short-circuit for
        #    ScopeChecker exclusions, blocked_paths, and DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS.
        extra = list(extra_abort_patterns) if extra_abort_patterns is not None else scope_abort_patterns(None)
        all_abort_patterns = list(dict.fromkeys([*self.abort_patterns, *extra]))
        for pattern in all_abort_patterns:
            self._run(session, allowed_domains, ["network", "route", pattern, "--abort"], **run_kw)
        if self.abort_resource_types:
            self._run(
                session,
                allowed_domains,
                ["network", "route", "*", "--abort", "--resource-type", self.abort_resource_types],
                **run_kw,
            )
        # 2. Apply origin-scoped safe-harbor headers (e.g., X-YesWeHack, X-Intigriti-Username).
        if headers:
            self._run(session, allowed_domains, ["set", "headers", json.dumps(headers, ensure_ascii=True)], **run_kw)
        # 3. Reload stored SQLite cookies (since `--allowed-domains` disables `--restore`).
        cookie_url = url or (f"https://{allowed_domains[0]}/" if allowed_domains else "")
        for cname, cval in (cookies or {}).items():
            cmd = ["cookies", "set", str(cname), str(cval)]
            if cookie_url:
                cmd.extend(["--url", cookie_url])
            self._run(session, allowed_domains, cmd, **run_kw)
        self._bootstrapped_sessions.add(session)

    def execute_action(
        self,
        actor: str,
        action: str,
        args: dict[str, Any],
        cookies: dict[str, Any],
        headers: dict[str, Any],
    ) -> dict[str, Any]:
        self._assert_not_browser_b(args, self.executable_path)
        target_id = str(args.get("_target_id") or "default")
        allowed_domains = list(args.get("_allowed_domains") or [])
        if not allowed_domains and args.get("url"):
            h = (urlparse(str(args["url"])).hostname or "").lower()
            if h:
                allowed_domains = [h]
        if not allowed_domains:
            return {"ok": False, "error": "no allowed_domains derived from scope"}

        session = sanitize_session_name(target_id, actor)
        act = action.strip().lower()
        artifacts_dir = Path(str(args.get("_artifacts_dir") or "."))
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        proxy_url = args.get("_proxy_url") if "_proxy_url" in args else self.proxy_url
        proxy_bypass = args.get("_proxy_bypass") if "_proxy_bypass" in args else self.proxy_bypass
        ca_bundle = args.get("_ca_bundle") if "_ca_bundle" in args else self.ca_bundle
        allow_local_fixture_scope = (
            bool(args["_allow_local_fixture_scope"])
            if "_allow_local_fixture_scope" in args
            else self.allow_local_fixture_scope
        )
        extra_abort = args.get("_scope_abort_patterns")
        proxy_kw: dict[str, Any] = {
            "proxy_url": proxy_url,
            "proxy_bypass": proxy_bypass,
            "ca_bundle": ca_bundle,
            "allow_local_fixture_scope": allow_local_fixture_scope,
        }

        def _run_cmd(cmd_args: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            return self._run(session, allowed_domains, cmd_args, **proxy_kw, **kw)

        def _bootstrap(nav_url: str | None) -> None:
            self._bootstrap_session(
                session,
                allowed_domains,
                headers,
                cookies,
                nav_url,
                extra_abort_patterns=extra_abort,
                **proxy_kw,
            )

        if act == "close":
            proc = _run_cmd(["close"])
            self._bootstrapped_sessions.discard(session)
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "data": data, "error": err or None}

        if act == "handoff":
            # Open a visible --headed window so the human completes login / CAPTCHA / 2FA / SSO.
            # Hackbot NEVER attempts to solve or bypass CAPTCHAs or 2FA, and never syncs stale pre-login cookies.
            url = str(args.get("url") or "")
            msg = str(args.get("message") or args.get("msg") or "Human login / CAPTCHA / 2FA required")
            cmd = ["open", url] if url else ["snapshot", "-i"]
            proc = _run_cmd(cmd, headed=True)
            ok, data, err = self._parse_json_or_text(proc)
            return {
                "ok": ok,
                "status_label": "handoff_waiting",
                "handoff_message": msg,
                "headed": True,
                "url": url,
                "dom_text": json.dumps(data, ensure_ascii=True) if data is not None else msg,
                "error": err or None,
            }

        if act == "unlock_flags":
            from hackbot.core.paths import safe_write_text

            script_path = safe_write_text(artifacts_dir, artifacts_dir / "unlock-flags.js", UNLOCK_FLAGS_INIT_JS, encoding="utf-8")
            url = str(args.get("url") or "")
            # Restart or open with --init-script so the override runs before page scripts execute.
            self._bootstrapped_sessions.discard(session)
            cmd = ["open", url] if url else ["reload"]
            proc = _run_cmd(cmd, init_scripts=[str(script_path)])
            ok, data, err = self._parse_json_or_text(proc)
            _bootstrap(url or None)
            snap_proc = _run_cmd(["snapshot", "-i"])
            _, snap_data, _ = self._parse_json_or_text(snap_proc)
            return {
                "ok": ok,
                "init_script": str(script_path),
                "dom_text": str(snap_data if isinstance(snap_data, str) else json.dumps(snap_data or data or {}, ensure_ascii=True)),
                "error": err or None,
            }

        if act in ("open", "goto"):
            url = str(args.get("url") or "")
            if not url:
                return {"ok": False, "error": "open requires url"}
            enable_feats = list(args.get("enable") or [])
            if args.get("react_devtools") and "react-devtools" not in enable_feats:
                enable_feats.append("react-devtools")
            init_scripts = [str(p) for p in (args.get("init_scripts") or []) if p]
            har_path = artifacts_dir / f"har_{new_ulid('har_')}.har"

            # Start HAR capture, bootstrap routes/headers/cookies, navigate, stop HAR, snapshot, sync cookies.
            _bootstrap(url)
            _run_cmd(["network", "har", "start"])
            proc = _run_cmd(
                ["open", url],
                enable_features=enable_feats,
                init_scripts=init_scripts,
            )
            ok, data, err = self._parse_json_or_text(proc)
            _run_cmd(["network", "har", "stop", str(har_path)])
            snap_proc = _run_cmd(["snapshot", "-i"])
            _, snap_data, _ = self._parse_json_or_text(snap_proc)
            c_proc = _run_cmd(["cookies", "get"])
            synced = parse_agent_browser_cookies(c_proc.stdout)

            har_data: dict[str, Any] | None = None
            if har_path.is_file():
                try:
                    har_data = json.loads(har_path.read_text(encoding="utf-8", errors="replace"))
                except ValueError:
                    har_data = None

            dom_text = snap_data if isinstance(snap_data, str) else json.dumps(snap_data or data or {}, ensure_ascii=True)
            return {
                "ok": ok,
                "dom_text": dom_text,
                "har_path": str(har_path) if har_path.is_file() else None,
                "har_data": har_data,
                "synced_cookies": synced,
                "error": err or None,
            }

        if act == "snapshot":
            cmd = ["snapshot", "-i"] if args.get("interactive", True) else ["snapshot"]
            proc = _run_cmd(cmd)
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "dom_text": data if isinstance(data, str) else json.dumps(data or {}, ensure_ascii=True), "error": err or None}

        if act in ("click", "hover", "focus", "check", "uncheck"):
            sel = str(args.get("ref") or args.get("selector") or "")
            if not sel:
                return {"ok": False, "error": f"{act} requires ref or selector"}
            proc = _run_cmd([act, sel])
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "dom_text": json.dumps(data or {}, ensure_ascii=True), "error": err or None}

        if act in ("fill", "type", "select"):
            sel = str(args.get("ref") or args.get("selector") or "")
            val = str(args.get("value") if args.get("value") is not None else args.get("text", ""))
            if not sel:
                return {"ok": False, "error": f"{act} requires ref or selector"}
            proc = _run_cmd([act, sel, val])
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "dom_text": json.dumps(data or {}, ensure_ascii=True), "error": err or None}

        if act in ("press", "wait"):
            val = str(args.get("key") or args.get("value") or args.get("selector") or "")
            proc = _run_cmd([act, val] if val else [act])
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "dom_text": json.dumps(data or {}, ensure_ascii=True), "error": err or None}

        if act == "eval":
            js = str(args.get("js") or args.get("expression") or "")
            if not js:
                return {"ok": False, "error": "eval requires js"}
            proc = _run_cmd(["eval", js])
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "result": data, "dom_text": json.dumps(data, ensure_ascii=True), "error": err or None}

        if act in ("console", "errors", "dialog"):
            cmd = [act]
            if args.get("clear"):
                cmd.append("--clear")
            proc = _run_cmd(cmd)
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, act: data, "dom_text": json.dumps(data or [], ensure_ascii=True), "error": err or None}

        if act == "cookies":
            sub = str(args.get("subaction") or "get").lower()
            if sub == "set":
                name = str(args.get("name") or "")
                value = str(args.get("value") or "")
                cmd = ["cookies", "set", name, value]
                if args.get("url"):
                    cmd.extend(["--url", str(args["url"])])
                if args.get("http_only", True):
                    cmd.append("--httpOnly")
                if args.get("secure", False):
                    cmd.append("--secure")
                proc = _run_cmd(cmd)
                ok, data, err = self._parse_json_or_text(proc)
                return {"ok": ok, "data": data, "error": err or None}
            proc = _run_cmd(["cookies", "get"])
            ok, data, err = self._parse_json_or_text(proc)
            synced = parse_agent_browser_cookies(proc.stdout)
            return {"ok": ok, "synced_cookies": synced, "dom_text": json.dumps(synced, ensure_ascii=True), "error": err or None}

        if act == "react":
            sub = str(args.get("subaction") or "tree").lower()
            if sub == "inspect":
                fid = str(args.get("id") or args.get("fiber_id") or "")
                cmd = ["react", "inspect", fid] if fid else ["react", "tree"]
            else:
                cmd = ["react", "tree"]
            proc = _run_cmd(cmd, enable_features=["react-devtools"])
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "react": data, "dom_text": data if isinstance(data, str) else json.dumps(data or {}, ensure_ascii=True), "error": err or None}

        if act == "webmcp":
            sub = str(args.get("subaction") or "list").lower()
            if sub == "invoke" and args.get("tool"):
                cmd = ["webmcp", "invoke", str(args["tool"])]
                if args.get("params") is not None:
                    cmd.extend(["--params", json.dumps(args["params"], ensure_ascii=True)])
            else:
                cmd = ["webmcp", "list"]
            proc = _run_cmd(cmd)
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "webmcp": data, "dom_text": json.dumps(data or [], ensure_ascii=True), "error": err or None}

        if act == "screenshot":
            out_path = Path(str(args.get("path") or (artifacts_dir / f"shot_{new_ulid('img_')}.png")))
            out_path.parent.mkdir(parents=True, exist_ok=True)
            cmd = ["screenshot", str(out_path)]
            if args.get("annotate", True):
                cmd.append("--annotate")
            proc = _run_cmd(cmd)
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "artifact_path": str(out_path), "data": data, "dom_text": str(out_path), "error": err or None}

        if act == "record":
            sub = str(args.get("subaction") or "start").lower()
            if sub == "stop":
                proc = _run_cmd(["record", "stop"])
                ok, data, err = self._parse_json_or_text(proc)
                return {"ok": ok, "data": data, "dom_text": json.dumps(data or {}, ensure_ascii=True), "error": err or None}
            out_path = Path(str(args.get("path") or (artifacts_dir / f"rec_{new_ulid('vid_')}.webm")))
            out_path.parent.mkdir(parents=True, exist_ok=True)
            cmd = ["record", "start", str(out_path)]
            if args.get("url"):
                cmd.append(str(args["url"]))
            proc = _run_cmd(cmd)
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "artifact_path": str(out_path), "data": data, "dom_text": str(out_path), "error": err or None}

        if act == "batch":
            commands = [str(c) for c in (args.get("commands") or []) if str(c).strip()]
            if not commands:
                return {"ok": False, "error": "batch requires non-empty commands list"}
            cmd = ["batch"]
            if args.get("bail"):
                cmd.append("--bail")
            cmd.extend(commands)
            proc = _run_cmd(cmd)
            ok, data, err = self._parse_json_or_text(proc)
            return {"ok": ok, "results": data, "dom_text": json.dumps(data or [], ensure_ascii=True), "error": err or None}

        if act == "fetch_via_browser":
            url = str(args.get("url") or "")
            method = str(args.get("method") or "GET").upper()
            req_body = args.get("body")
            req_headers = dict(args.get("headers") or headers or {})
            js = (
                f"(async () => {{ const r = await fetch({json.dumps(url)}, {{"
                f"method: {json.dumps(method)}, headers: {json.dumps(req_headers)}, "
                f"body: {json.dumps(req_body) if req_body is not None else 'undefined'}, credentials: 'include'"
                f"}}); const t = await r.text(); "
                f"return {{ status: r.status, content_type: r.headers.get('content-type') || '', body: t }}; }})()"
            )
            _bootstrap(url)
            proc = _run_cmd(["eval", js])
            ok, data, err = self._parse_json_or_text(proc)
            resp_obj = data if isinstance(data, dict) else {}
            return {
                "ok": ok,
                "dom_text": str(resp_obj.get("body") or "")[:4000],
                "captured_flows": [
                    {
                        "url": url,
                        "method": method,
                        "status": int(resp_obj.get("status", 200 if ok else 0)),
                        "content_type": str(resp_obj.get("content_type") or ""),
                        "request_headers": req_headers,
                        "request_body": req_body,
                        "response_body": str(resp_obj.get("body") or ""),
                    }
                ],
                "error": err or None,
            }

        return {"ok": False, "error": f"unsupported browser action {action!r}"}


class BrowserABroker:
    """Host broker for Stage-0 Browser A capture: enforces scope + metadata/DNS guards, drives AgentBrowserDriver,
    persists unredacted in-scope HAR/flows into SQLite + `flows/*.json.gz`, and syncs `HttpOnly` cookies."""

    def __init__(
        self,
        store: HuntStore,
        *,
        config: HackbotConfig | None = None,
        driver: BrowserDriverProtocol | None = None,
        notifier: Callable[[str, dict[str, Any]], None] | None = None,
        proxy_url: str | None = None,
        proxy_bypass: str | None = None,
        ca_bundle: str | Path | None = None,
    ) -> None:
        self.store = store
        self.config = config or store.config
        self.proxy_url = proxy_url
        self.proxy_bypass = proxy_bypass
        self.ca_bundle = Path(ca_bundle) if ca_bundle else None
        self.driver: BrowserDriverProtocol = (
            driver
            if driver is not None
            else AgentBrowserDriver(
                binary=self.config.agent_browser_bin,
                upstream_transport=self.config.upstream_transport(),
                proxy_url=proxy_url,
                proxy_bypass=proxy_bypass,
                ca_bundle=ca_bundle,
            )
        )
        self.notifier: Callable[[str, dict[str, Any]], None] = notifier or (lambda _title, _payload: None)

    @staticmethod
    def _proxy_flow_id_from_flow(flow: dict[str, Any]) -> str:
        direct = str(flow.get("flow_id") or "").strip()
        if direct:
            return direct
        for hdr_key in ("response_headers", "headers"):
            hdrs = flow.get(hdr_key)
            if isinstance(hdrs, dict):
                for k, v in hdrs.items():
                    if str(k).lower() == "x-hb-flow-id":
                        raw_v = v[0] if isinstance(v, list) and v else ("" if isinstance(v, list) else v)
                        val = str(raw_v or "").strip()
                        if val:
                            return val
        return ""

    def _persist_flow(
        self,
        target_id: str,
        actor: str,
        flow: dict[str, Any],
        scope_checker: ScopeChecker,
        *,
        run_id: str | None = None,
    ) -> str | None:
        f_url = str(flow.get("url") or "").strip()
        if not f_url or _is_metadata_or_link_local(f_url):
            return None
        if not scope_checker.check_url(f_url).allowed:
            return None
        existing_fid = self._proxy_flow_id_from_flow(flow)
        if existing_fid:
            existing_obs = self.store.get_observation(existing_fid)
            if existing_obs is not None and str(existing_obs["target_id"]) == target_id:
                return existing_fid
        from hackbot.surfaces.web import ops as web_ops

        body = str(flow.get("response_body", ""))
        req_headers = flow.get("request_headers") if isinstance(flow.get("request_headers"), dict) else {}
        resp_headers = flow.get("response_headers") if isinstance(flow.get("response_headers"), dict) else {}
        extra_ent = dict(flow.get("entities")) if isinstance(flow.get("entities"), dict) else None
        persisted = web_ops.persist_observation(
            self.store,
            self.config.flows_dir,
            target_id=target_id,
            actor=actor,
            method=str(flow.get("method", "GET")).upper(),
            url=f_url,
            req_headers=req_headers,
            req_body=str(flow["request_body"]) if flow.get("request_body") is not None else None,
            status=int(flow.get("status", 200)),
            resp_headers=resp_headers,
            resp_body=body,
            content_type=flow.get("content_type") or None,
            flow_payload={
                "url": f_url,
                "method": str(flow.get("method", "GET")).upper(),
                "actor": actor,
                "via": "browser",
                "status": int(flow.get("status", 200)),
                "content_type": flow.get("content_type") or None,
                "request_headers": req_headers,
                "request_body": str(flow["request_body"]) if flow.get("request_body") is not None else None,
                "response_headers": resp_headers,
                "response_body": body,
                **({k: v for k, v in flow.items() if k not in ("body", "headers", "url", "method", "actor", "via", "status", "content_type", "request_headers", "request_body", "response_headers", "response_body")}),
            },
            extra_entities=extra_ent,
            stitch_workflow=True,
            run_id=run_id,
        )
        return str(persisted["flow_id"])

    def run_action(
        self,
        target_id: str,
        actor: str,
        action: str,
        args: dict[str, Any],
        scope_checker: ScopeChecker,
        *,
        workspace_dir: Path | str | None = None,
        required_headers: dict[str, str] | None = None,
        allow_local_fixture_scope: bool = False,
        dns_resolver: Any = None,
        run_id: str | None = None,
        proxy_url: str | None = None,
        proxy_bypass: str | None = None,
        ca_bundle: Path | str | None = None,
    ) -> dict[str, Any]:
        if args.get("url"):
            url_str = str(args["url"])
            if _is_metadata_or_link_local(url_str):
                self.store.append_event("ssrf_denied", {"target_id": target_id, "url": url_str, "via": "browse"})
                return {"ok": False, "error": f"ssrf denied: link-local/metadata host blocked ({url_str})"}
            dec = scope_checker.check_url(url_str)
            if not dec.allowed:
                return {"ok": False, "error": f"scope denied: {dec.reason}"}
            if not allow_local_fixture_scope:
                transport_cfg = self.config.upstream_transport()
                if transport_cfg.uses_remote_proxy_dns:
                    target_host = (urlparse(url_str).hostname or "").strip().strip("[]")
                    if is_literal_private_or_metadata_host(target_host):
                        self.store.append_event("ssrf_denied", {"target_id": target_id, "url": url_str, "error": f"literal private host {target_host}", "via": "browse"})
                        return {"ok": False, "error": f"ssrf denied: literal private/metadata host blocked ({target_host})"}
                    proxy_hp = transport_cfg.proxy_host_port()
                    if proxy_hp is not None:
                        proxy_host, proxy_port = proxy_hp
                        try:
                            if is_metadata_or_link_local_host(proxy_host):
                                raise OSError(f"upstream proxy host is link-local/metadata: {proxy_host}")
                            getaddr = dns_resolver or socket.getaddrinfo
                            infos = getaddr(proxy_host, proxy_port, type=socket.SOCK_STREAM)
                            if not infos:
                                raise OSError(f"DNS returned no addresses for upstream proxy host {proxy_host}")
                            for info in infos:
                                ip_str = str(info[4][0]).split("%", 1)[0]
                                if is_metadata_or_link_local_host(ip_str):
                                    raise OSError(f"upstream proxy resolved to link-local/metadata IP {ip_str}")
                        except OSError as exc:
                            self.store.append_event("ssrf_denied", {"target_id": target_id, "url": url_str, "error": str(exc), "via": "browse"})
                            return {"ok": False, "error": f"ssrf denied: {exc}"}
                else:
                    try:
                        verify_resolved_host_public(url_str, resolver=dns_resolver)
                    except OSError as exc:
                        self.store.append_event("ssrf_denied", {"target_id": target_id, "url": url_str, "error": str(exc), "via": "browse"})
                        return {"ok": False, "error": f"ssrf denied: {exc}"}

        t = self.store.get_target(target_id)
        shared_dir = Path(str(t["shared_folder"])) if t and t["shared_folder"] else None
        resolved_proxy_url = proxy_url or self.proxy_url
        resolved_ca_bundle: Path | str | None = ca_bundle or self.ca_bundle
        resolved_local = bool(allow_local_fixture_scope)

        if action.strip().lower() != "close":
            from hackbot.surfaces.web.proxy import (
                probe_proxy_url_sync,
                read_proxy_state,
                validate_proxy_ca_bundle,
            )

            pstate = read_proxy_state(self.config, target_id)
            if not resolved_proxy_url and pstate is not None:
                resolved_proxy_url = str(pstate.get("proxy_url") or "").strip() or None
                if not resolved_ca_bundle and pstate.get("ca_bundle"):
                    try:
                        resolved_ca_bundle = validate_proxy_ca_bundle(self.config, str(pstate.get("ca_bundle")))
                    except ValueError as exc:
                        self.store.append_event(
                            "web_proxy_dead",
                            {"target_id": target_id, "proxy_url": resolved_proxy_url or "", "reason": str(exc), "via": "browse"},
                        )
                        return {
                            "ok": False,
                            "error": f"web_proxy_dead: invalid proxy ca_bundle for target {target_id} ({exc})",
                        }
                if pstate.get("allow_local_fixture_scope"):
                    resolved_local = True

            if resolved_proxy_url:
                alive, reason = probe_proxy_url_sync(resolved_proxy_url)
                if not alive:
                    self.store.append_event(
                        "web_proxy_dead",
                        {"target_id": target_id, "proxy_url": resolved_proxy_url, "reason": reason, "via": "browse"},
                    )
                    return {
                        "ok": False,
                        "error": f"web_proxy_dead: scope proxy {resolved_proxy_url} for target {target_id} is not reachable ({reason})",
                    }
            elif pstate is not None:
                self.store.append_event(
                    "web_proxy_dead",
                    {"target_id": target_id, "proxy_url": "", "reason": "missing proxy_url in proxy state", "via": "browse"},
                )
                return {
                    "ok": False,
                    "error": f"web_proxy_dead: corrupt or empty proxy state for target {target_id} (refusing direct egress)",
                }
            elif getattr(self.config, "web_proxy_enabled", False):
                self.store.append_event(
                    "web_proxy_dead",
                    {"target_id": target_id, "proxy_url": "", "reason": "missing proxy state", "via": "browse"},
                )
                return {
                    "ok": False,
                    "error": f"web_proxy_dead: missing live proxy state for target {target_id} (refusing direct egress)",
                }

        resolved_proxy_bypass = proxy_bypass if proxy_bypass is not None else self.proxy_bypass
        if resolved_proxy_bypass is None and resolved_proxy_url:
            resolved_proxy_bypass = "<-loopback>" if resolved_local else "127.0.0.1,localhost,::1"

        from hackbot.core.store import RESERVED_ACTOR_PROFILES

        is_reserved_actor = (actor or "").strip().lower() in RESERVED_ACTOR_PROFILES
        sess = None if is_reserved_actor else self.store.get_session(target_id, actor)
        cookies = json.loads(sess["cookies_json"]) if sess else {}
        headers: dict[str, str] = dict(required_headers or {})
        if sess:
            headers.update(json.loads(sess["headers_json"]))

        shared_artifacts = shared_dir / "artifacts" if shared_dir is not None else (Path(workspace_dir) / "artifacts" if workspace_dir else self.config.var_dir / "logs")
        driver_args: dict[str, Any] = {
            **args,
            "_target_id": target_id,
            "_allowed_domains": allowed_domains_from_scope(getattr(scope_checker, "scope_obj", {})),
            "_artifacts_dir": str(shared_artifacts),
            "_scope_abort_patterns": scope_abort_patterns(scope_checker),
            "_allow_local_fixture_scope": resolved_local,
        }
        if resolved_proxy_url:
            driver_args["_proxy_url"] = resolved_proxy_url
            driver_args["_proxy_bypass"] = resolved_proxy_bypass
            if resolved_ca_bundle:
                driver_args["_ca_bundle"] = str(resolved_ca_bundle)
        raw = self.driver.execute_action(actor, action, driver_args, cookies, headers)

        flow_ids: list[str] = []
        raw_flows = list(raw.get("captured_flows") or [])
        if isinstance(raw.get("har_data"), dict):
            raw_flows.extend(parse_har_entries(raw["har_data"], scope_checker))
        for flow in raw_flows:
            fid = self._persist_flow(target_id, actor, flow, scope_checker, run_id=run_id)
            if fid:
                flow_ids.append(fid)

        is_handoff = action.strip().lower() == "handoff"
        # Sync live cookies (including HttpOnly cookies from `agent-browser cookies get --json`) into SQLite `sessions`.
        # Never persist stale pre-login cookies during `handoff`; cookies are synced only in `complete_handoff`.
        synced_cookies = None if (is_handoff or is_reserved_actor) else raw.get("synced_cookies")
        if isinstance(synced_cookies, dict) and synced_cookies:
            merged_cookies = {**cookies, **{str(k): str(v) for k, v in synced_cookies.items()}}
            merged_headers = json.loads(sess["headers_json"]) if sess else {}
            self.store.save_session(
                target_id,
                actor,
                cookies=merged_cookies,
                headers=merged_headers,
                jwt_raw=sess["jwt_raw"] if sess else None,
                status="valid",
            )

        from hackbot.core.paths import safe_write_text

        excerpt_name = f"dom_{flow_ids[-1] if flow_ids else new_ulid('dom_')}.txt"
        base = Path(workspace_dir) if workspace_dir else self.config.var_dir / "logs"
        base.mkdir(parents=True, exist_ok=True)
        excerpt_rel = Path(".hb") / excerpt_name if workspace_dir else Path(excerpt_name)
        dom_text = str(raw.get("dom_text", ""))[:8192]
        excerpt_path = safe_write_text(base, excerpt_rel, dom_text, encoding="utf-8")

        captcha_wall = detect_captcha_or_auth_wall(dom_text)
        out: dict[str, Any] = {
            "ok": bool(raw.get("ok", True)),
            "flow_ids": flow_ids,
            "dom_excerpt_path": str(excerpt_path),
            "dom_excerpt": dom_text[:2000],
            "status": int(raw_flows[-1].get("status", 200)) if raw_flows else 200,
        }
        if is_handoff and out["ok"]:
            handoff_url = str(raw.get("url") or args.get("url") or "")
            handoff_msg = str(raw.get("handoff_message") or args.get("message") or args.get("msg") or "Human login / CAPTCHA / 2FA required")
            handoff = self.store.create_handoff(
                browser="browser_a",
                target_id=target_id,
                actor_profile=actor,
                url=handoff_url,
                message=handoff_msg,
            )
            self.store.append_event(
                "handoff_waiting",
                {
                    "handoff_id": handoff["handoff_id"],
                    "browser": "browser_a",
                    "target_id": target_id,
                    "actor": actor,
                    "url": handoff_url,
                    "message": handoff_msg,
                },
            )
            self.notifier(
                "Hackbot needs human action in Browser A",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_id": target_id,
                    "actor": actor,
                    "url": handoff_url,
                    "message": handoff_msg,
                },
            )
            out["status_label"] = "handoff_waiting"
            out["handoff_id"] = handoff["handoff_id"]
            out["handoff_message"] = handoff_msg
        if raw.get("error"):
            out["error"] = raw["error"]
        if raw.get("artifact_path"):
            out["artifact_path"] = raw["artifact_path"]
        if raw.get("init_script"):
            out["init_script"] = raw["init_script"]
        if raw.get("status_label") and "status_label" not in out:
            out["status_label"] = raw["status_label"]
        if raw.get("handoff_message") and "handoff_message" not in out:
            out["handoff_message"] = raw["handoff_message"]
        if synced_cookies:
            out["synced_cookie_names"] = sorted(str(k) for k in synced_cookies.keys())
        if captcha_wall:
            out["captcha_wall"] = captcha_wall
            out["handoff_recommended"] = True
        for extra_key in ("result", "react", "webmcp", "console", "errors", "dialog", "results", "har_path"):
            if extra_key in raw and raw[extra_key] is not None:
                out[extra_key] = raw[extra_key]
        return out

    def complete_handoff(
        self,
        handoff_id: str,
        *,
        allowed_domains: list[str] | None = None,
    ) -> dict[str, Any]:
        """Complete a waiting Browser A handoff: pull live HttpOnly cookies, persist to `sessions`, mark completed."""
        hoff = self.store.get_handoff(handoff_id)
        if hoff is None:
            raise KeyError(f"handoff {handoff_id} not found")
        if str(hoff["browser"]) != "browser_a":
            raise ValueError(f"handoff {handoff_id} belongs to {hoff['browser']}, not browser_a")
        if str(hoff["status"]) != "waiting_human":
            raise ValueError(f"handoff {handoff_id} is already {hoff['status']}")

        target_id = str(hoff["target_id"] or "")
        actor = str(hoff["actor_profile"] or "user_a")
        url = str(hoff["url"] or "")
        domains = list(allowed_domains or [])
        t = self.store.get_target(target_id) if target_id else None
        if not domains and t is not None:
            prog = self.store.get_program(str(t["program_id"]))
            if prog is not None:
                try:
                    domains = allowed_domains_from_scope(json.loads(str(prog["scope_json"])))
                except ValueError:
                    domains = []
        if not domains and url:
            host = (urlparse(url).hostname or "").lower()
            if host:
                domains = [host]

        sess = self.store.get_session(target_id, actor) if target_id else None
        existing_cookies = json.loads(sess["cookies_json"]) if sess else {}
        existing_headers = json.loads(sess["headers_json"]) if sess else {}
        shared_artifacts = (
            Path(str(t["shared_folder"])) / "artifacts"
            if t is not None and t["shared_folder"] and Path(str(t["shared_folder"])).exists()
            else self.config.var_dir / "logs"
        )
        raw = self.driver.execute_action(
            actor,
            "cookies",
            {
                "subaction": "get",
                "url": url,
                "_target_id": target_id or "default",
                "_allowed_domains": domains,
                "_artifacts_dir": str(shared_artifacts),
            },
            existing_cookies,
            existing_headers,
        )
        if not raw.get("ok", True):
            return {
                "ok": False,
                "handoff_id": handoff_id,
                "error": str(raw.get("error") or "failed to read cookies from Browser A"),
            }

        synced_cookies = raw.get("synced_cookies") if isinstance(raw.get("synced_cookies"), dict) else {}
        merged_cookies = {**existing_cookies, **{str(k): str(v) for k, v in synced_cookies.items()}}
        if target_id:
            self.store.save_session(
                target_id,
                actor,
                cookies=merged_cookies,
                headers=existing_headers,
                jwt_raw=sess["jwt_raw"] if sess else None,
                status="valid",
            )
        self.store.resolve_handoff(handoff_id, status="completed")
        cookie_names = sorted(str(k) for k in synced_cookies.keys())
        self.store.append_event(
            "handoff_completed",
            {
                "handoff_id": handoff_id,
                "browser": "browser_a",
                "target_id": target_id or None,
                "actor": actor,
                "synced_cookie_names": cookie_names,
            },
        )
        return {
            "ok": True,
            "handoff_id": handoff_id,
            "status": "completed",
            "target_id": target_id or None,
            "actor": actor,
            "synced_cookie_names": cookie_names,
        }


class OtpMailReader:
    """imaplib throwaway Gmail OTP reader receiving forwarded `@yeswehack.ninja`, `@intigriti.me`,
    `@wearehackerone.com`, and `@bugcrowdninja.com` mail — with optional Browser B (`@opencode/browse`) fallback."""

    def __init__(
        self,
        config: HackbotConfig | None = None,
        *,
        imap_factory: Any = None,
        browse_fallback: Callable[[str | None], dict[str, str | None]] | None = None,
    ) -> None:
        self.config = config or get_config()
        self.imap_factory = imap_factory or (lambda h, p: imaplib.IMAP4_SSL(h, p))
        self.browse_fallback = browse_fallback

    def fetch_latest_otp(self, *, recipient_filter: str | None = None, limit: int = 10) -> dict[str, str | None]:
        if not self.config.otp_imap_app_password:
            if self.browse_fallback is not None:
                return self.browse_fallback(recipient_filter)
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


PLATFORM_FORM_ADAPTERS: dict[str, dict[str, Any]] = {
    "hackerone": {
        "host_markers": ("hackerone.com",),
        "fields": {
            "title": [
                'input[name="report[title]"]',
                'input[data-testid="report-title"]',
                "input#report_title",
                'input[name="title"]',
            ],
            "description": [
                'textarea[name="report[vulnerability_information]"]',
                'textarea[data-testid="report-description"]',
                "textarea#report_vulnerability_information",
                'textarea[name="description"]',
            ],
            "cvss": [
                'input[name="report[cvss_vector_string]"]',
                'input[data-testid="cvss-vector"]',
                'input[name*="cvss" i]',
            ],
        },
        "submit_selectors": [
            'button[data-testid="submit-report-button"]',
            'button[type="submit"]',
            'input[type="submit"]',
        ],
        "submitted_url_patterns": (r"https?://(?:www\.)?hackerone\.com/reports/\d+",),
        "confirmation_markers": (
            "report has been submitted",
            "thank you for your report",
            "report submitted",
            "your report was submitted",
        ),
    },
    "bugcrowd": {
        "host_markers": ("bugcrowd.com",),
        "fields": {
            "title": [
                'input[name="submission[title]"]',
                "input#submission_title",
                'input[data-testid="submission-title"]',
                'input[name="title"]',
            ],
            "description": [
                'textarea[name="submission[description]"]',
                "textarea#submission_description",
                'textarea[data-testid="submission-description"]',
                'textarea[name="description"]',
            ],
            "cvss": [
                'input[name="submission[cvss_vector]"]',
                'input[data-testid="cvss-vector"]',
                'input[name*="cvss" i]',
            ],
        },
        "submit_selectors": [
            'button[data-testid="submit-submission-button"]',
            'button[type="submit"]',
            'input[type="submit"]',
        ],
        "submitted_url_patterns": (
            r"https?://(?:www\.)?bugcrowd\.com/submissions/(?!new(?:/|$|\?))[A-Za-z0-9_-]+",
        ),
        "confirmation_markers": (
            "submission received",
            "thank you for your submission",
            "submission has been created",
            "successfully submitted",
        ),
    },
    "intigriti": {
        "host_markers": ("intigriti.com",),
        "fields": {
            "title": [
                'input[formcontrolname="title"]',
                'input[data-testid="submission-title"]',
                'input[name="title"]',
            ],
            "description": [
                'textarea[formcontrolname="description"]',
                'textarea[data-testid="submission-description"]',
                'textarea[name="description"]',
                '[contenteditable="true"][data-testid*="description"]',
            ],
            "cvss": [
                'input[formcontrolname="cvssVector"]',
                'input[data-testid="cvss-vector"]',
                'input[name*="cvss" i]',
            ],
        },
        "submit_selectors": [
            'button[data-testid="submit-submission"]',
            'button[type="submit"]',
            'input[type="submit"]',
        ],
        "submitted_url_patterns": (
            r"https?://app\.intigriti\.com/(?:researcher/)?submissions/(?!new(?:/|$|\?))[A-Za-z0-9_-]+",
            r"https?://app\.intigriti\.com/programs/[^/]+/submissions/[A-Za-z0-9_-]+",
        ),
        "confirmation_markers": (
            "submission received",
            "report submitted",
            "thank you for your submission",
            "successfully submitted",
        ),
    },
    "yeswehack": {
        "host_markers": ("yeswehack.com",),
        "fields": {
            "title": [
                'input[formcontrolname="title"]',
                "input#report-title",
                'input[data-testid="report-title"]',
                'input[name="title"]',
            ],
            "description": [
                'textarea[formcontrolname="description"]',
                "textarea#report-description",
                'textarea[data-testid="report-description"]',
                'textarea[name="description"]',
            ],
            "cvss": [
                'input[formcontrolname="cvssVector"]',
                'input[data-testid="cvss-vector"]',
                'input[name*="cvss" i]',
            ],
        },
        "submit_selectors": [
            'button[data-testid="submit-report"]',
            'button[type="submit"]',
            'input[type="submit"]',
        ],
        "submitted_url_patterns": (
            r"https?://(?:www\.|api\.)?yeswehack\.com/reports/[A-Za-z0-9_-]+",
            r"https?://(?:www\.)?yeswehack\.com/programs/[^/]+/reports/[A-Za-z0-9_-]+",
        ),
        "confirmation_markers": (
            "report submitted",
            "report has been submitted",
            "thank you for your report",
            "successfully submitted",
        ),
    },
}


def detect_platform_from_url(platform_url: str) -> str | None:
    host = (urlparse(platform_url).hostname or "").strip().lower()
    for name, adapter in PLATFORM_FORM_ADAPTERS.items():
        if any(host == m or host.endswith("." + m) for m in adapter["host_markers"]):
            return name
    return None


def build_platform_fill_script(
    platform: str,
    fields: dict[str, str],
    *,
    click_submit: bool,
) -> str:
    """Build framework-compatible DOM fill, read-back verification, and guarded Submit script for a bounty platform."""
    adapter = PLATFORM_FORM_ADAPTERS[platform]
    payload_fields = {
        "title": str(fields.get("title") or ""),
        "description": str(fields.get("description") or ""),
        "cvss": str(fields.get("cvss") or ""),
    }
    required_fields = ["title", "description"]
    return (
        "(() => {\n"
        f"  const platform = {json.dumps(platform)};\n"
        f"  const fields = {json.dumps(payload_fields, ensure_ascii=True)};\n"
        f"  const requiredFields = {json.dumps(required_fields)};\n"
        f"  const selectors = {json.dumps(adapter['fields'], ensure_ascii=True)};\n"
        f"  const submitSelectors = {json.dumps(adapter['submit_selectors'], ensure_ascii=True)};\n"
        f"  const clickSubmit = {json.dumps(bool(click_submit))};\n"
        "  const findEl = (list) => {\n"
        "    for (const sel of (list || [])) {\n"
        "      const el = document.querySelector(sel);\n"
        "      if (el) return { el, selector: sel };\n"
        "    }\n"
        "    return null;\n"
        "  };\n"
        "  const setFieldValue = (el, val) => {\n"
        "    if (el.isContentEditable) {\n"
        "      el.focus();\n"
        "      el.textContent = val;\n"
        "    } else {\n"
        "      const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;\n"
        "      const desc = Object.getOwnPropertyDescriptor(proto, 'value');\n"
        "      if (desc && desc.set) desc.set.call(el, val);\n"
        "      else el.value = val;\n"
        "    }\n"
        "    el.dispatchEvent(new Event('input', { bubbles: true }));\n"
        "    el.dispatchEvent(new Event('change', { bubbles: true }));\n"
        "  };\n"
        "  const readFieldValue = (el) => (el.isContentEditable ? String(el.textContent || '') : String(el.value || ''));\n"
        "  const verified = {};\n"
        "  const missing = [];\n"
        "  const mismatched = [];\n"
        "  const optionalMissing = [];\n"
        "  for (const name of ['title', 'description', 'cvss']) {\n"
        "    const expected = fields[name] || '';\n"
        "    const isReq = requiredFields.includes(name);\n"
        "    if (!isReq && !expected) continue;\n"
        "    const found = findEl(selectors[name]);\n"
        "    if (!found) {\n"
        "      if (isReq) missing.push(name);\n"
        "      else optionalMissing.push(name);\n"
        "      continue;\n"
        "    }\n"
        "    setFieldValue(found.el, expected);\n"
        "    const actual = readFieldValue(found.el);\n"
        "    if (actual === expected) verified[name] = actual;\n"
        "    else mismatched.push({ field: name, expected_len: expected.length, actual_len: actual.length });\n"
        "  }\n"
        "  const staged = missing.length === 0 && mismatched.length === 0 && requiredFields.every((k) => Object.prototype.hasOwnProperty.call(verified, k));\n"
        "  const submitFound = findEl(submitSelectors);\n"
        "  const submitBtn = submitFound ? submitFound.el : null;\n"
        "  let clickedSubmit = false;\n"
        "  if (clickSubmit && staged && submitBtn && !submitBtn.disabled) {\n"
        "    submitBtn.click();\n"
        "    clickedSubmit = true;\n"
        "  }\n"
        "  return {\n"
        "    platform,\n"
        "    url: String(location.href || ''),\n"
        "    staged,\n"
        "    verified_fields: verified,\n"
        "    missing_fields: missing,\n"
        "    mismatched_fields: mismatched,\n"
        "    optional_missing_fields: optionalMissing,\n"
        "    submit_button_found: Boolean(submitBtn),\n"
        "    clicked_submit: clickedSubmit,\n"
        "    confirmation_text: String((document.body && document.body.innerText) || '').slice(0, 2000),\n"
        "  };\n"
        "})()"
    )


def _match_submission_confirmation(
    platform: str,
    platform_url: str,
    candidate_url: str,
    page_text: str,
) -> tuple[bool, str | None, str]:
    adapter = PLATFORM_FORM_ADAPTERS[platform]
    norm_orig = platform_url.rstrip("/")
    norm_cand = candidate_url.rstrip("/")
    if norm_cand and norm_cand != norm_orig:
        for pat in adapter["submitted_url_patterns"]:
            if re.search(pat, candidate_url, re.I):
                return True, candidate_url, f"confirmed_url:{candidate_url}"
    for pat in adapter["submitted_url_patterns"]:
        m = re.search(pat, page_text, re.I)
        if m and m.group(0).rstrip("/") != norm_orig:
            return True, m.group(0), f"confirmed_url:{m.group(0)}"
    lower_text = page_text.lower()
    for marker in adapter["confirmation_markers"]:
        if marker in lower_text:
            return True, candidate_url or platform_url, f"confirmed_marker:{marker}"
    return False, None, "no confirmed report URL or platform confirmation banner"


class OpencodeBrowseDriver:
    """Browser B driver wrapping `/home/fate1ess/.local/bin/browse` (`@opencode/browse`) on `chromium-dumbass` / `bounty-chrome`.

    Strictly host-only. Never touches untrusted bounty target apps; never bypasses CAPTCHAs/2FA.
    """

    def __init__(
        self,
        *,
        browse_bin: str | None = None,
        timeout_s: float = 45.0,
        cmd_runner: CmdRunner | None = None,
    ) -> None:
        self.browse_bin = browse_bin or get_config().browse_bin
        self.timeout_s = timeout_s
        self.cmd_runner: CmdRunner = cmd_runner or (
            lambda argv, **kw: subprocess.run(argv, capture_output=True, text=True, check=False, **kw)
        )

    def inspect_and_fill_report(
        self,
        user_data_dir: Path,
        platform_url: str,
        fields: dict[str, str],
        *,
        click_submit: bool,
    ) -> dict[str, Any]:
        if "bounty-chrome" not in str(user_data_dir).replace("\\", "/") and "chromium-dumbass" not in str(user_data_dir).replace("\\", "/"):
            raise PermissionError(f"Browser B refusing non-bounty Chrome profile path: {user_data_dir}")

        platform = detect_platform_from_url(platform_url)
        if platform is None:
            return {
                "submitted": False,
                "staged": False,
                "reason": f"unsupported bounty platform URL: {platform_url}",
                "page_text": "",
            }

        nav = self.cmd_runner([self.browse_bin, "navigate", platform_url], timeout=self.timeout_s)
        if nav.returncode != 0:
            err = (nav.stderr or nav.stdout or "").strip()
            return {
                "submitted": False,
                "staged": False,
                "page_text": err,
                "reason": f"browse navigate failed ({nav.returncode}): {err}" if err else f"browse navigate failed ({nav.returncode})",
                "error": f"browse navigate failed ({nav.returncode})",
            }
        tab_id: str | None = None
        try:
            nav_data = json.loads(nav.stdout)
            if isinstance(nav_data, dict) and nav_data.get("tab") is not None:
                tab_id = str(nav_data["tab"])
        except ValueError:
            pass

        snap_cmd = [self.browse_bin, "snapshot"] + (["--tab", tab_id] if tab_id else [])
        snap = self.cmd_runner(snap_cmd, timeout=self.timeout_s)
        page_text = (snap.stdout or "") + "\n" + (snap.stderr or "")
        wall = detect_captcha_or_auth_wall(page_text)
        if wall:
            return {"submitted": False, "staged": False, "wall_detected": wall, "page_text": page_text}

        fill_script = build_platform_fill_script(platform, fields, click_submit=click_submit)
        exec_cmd = [self.browse_bin, "execute", "--code", fill_script] + (["--tab", tab_id] if tab_id else [])
        ex = self.cmd_runner(exec_cmd, timeout=self.timeout_s)
        ex_text = (ex.stdout or "").strip()
        ex_err = (ex.stderr or "").strip()
        wall_after = detect_captcha_or_auth_wall(ex_text + "\n" + ex_err)
        if wall_after:
            return {"submitted": False, "staged": False, "wall_detected": wall_after, "page_text": ex_text or ex_err}
        if ex.returncode != 0:
            return {
                "submitted": False,
                "staged": False,
                "reason": f"browse execute failed ({ex.returncode}): {ex_err or ex_text or 'unknown error'}",
                "page_text": page_text,
            }
        try:
            parsed = json.loads(ex_text) if ex_text else {}
        except ValueError:
            return {
                "submitted": False,
                "staged": False,
                "reason": f"browse execute returned non-JSON output on {platform}",
                "page_text": ex_text or page_text,
            }
        if not isinstance(parsed, dict):
            return {
                "submitted": False,
                "staged": False,
                "reason": f"browse execute returned unexpected payload type on {platform}",
                "page_text": ex_text or page_text,
            }

        missing = list(parsed.get("missing_fields") or [])
        mismatched = list(parsed.get("mismatched_fields") or [])
        verified_fields = parsed.get("verified_fields") if isinstance(parsed.get("verified_fields"), dict) else {}
        staged = bool(parsed.get("staged")) and not missing and not mismatched
        current_url = str(parsed.get("url") or platform_url)

        if not staged:
            parts: list[str] = []
            if missing:
                parts.append(f"missing required fields: {', '.join(str(x) for x in missing)}")
            if mismatched:
                bad_names = [str(m.get("field", m)) if isinstance(m, dict) else str(m) for m in mismatched]
                parts.append(f"read-back mismatch on fields: {', '.join(bad_names)}")
            if not parts:
                parts.append("required fields failed read-back verification")
            return {
                "submitted": False,
                "staged": False,
                "draft_url": current_url,
                "verified_fields": verified_fields,
                "missing_fields": missing,
                "mismatched_fields": mismatched,
                "reason": f"{platform} form adapter failed: {'; '.join(parts)}",
                "page_text": page_text,
            }

        if not click_submit:
            return {
                "submitted": False,
                "staged": True,
                "draft_url": current_url,
                "verified_fields": verified_fields,
                "page_text": page_text,
            }

        if not parsed.get("clicked_submit"):
            reason = (
                f"{platform} submit button not found or disabled"
                if not parsed.get("submit_button_found")
                else f"{platform} submit button was not clicked"
            )
            return {
                "submitted": False,
                "staged": True,
                "draft_url": current_url,
                "verified_fields": verified_fields,
                "reason": reason,
                "page_text": page_text,
            }

        # Post-submit verification: inspect post-click snapshot & URL; never trust click alone.
        post_snap = self.cmd_runner(snap_cmd, timeout=self.timeout_s)
        post_raw_out = (post_snap.stdout or "").strip()
        post_text = (post_snap.stdout or "") + "\n" + (post_snap.stderr or "")
        wall_post = detect_captcha_or_auth_wall(post_text)
        if wall_post:
            return {"submitted": False, "staged": True, "wall_detected": wall_post, "page_text": post_text}

        post_url = current_url
        combined_confirm_text = post_text + "\n" + str(parsed.get("confirmation_text") or "")
        if post_raw_out:
            try:
                post_json = json.loads(post_raw_out)
                if isinstance(post_json, dict):
                    if post_json.get("url"):
                        post_url = str(post_json["url"])
                    for k in ("text", "content", "title", "message", "dom_text"):
                        if post_json.get(k):
                            combined_confirm_text += "\n" + str(post_json[k])
            except ValueError:
                pass

        confirmed, confirmed_url, detail = _match_submission_confirmation(
            platform,
            platform_url,
            post_url,
            combined_confirm_text,
        )
        if not confirmed:
            return {
                "submitted": False,
                "staged": True,
                "draft_url": post_url,
                "verified_fields": verified_fields,
                "reason": f"{platform} post-submit verification failed: {detail}",
                "page_text": post_text,
            }

        return {
            "submitted": True,
            "staged": True,
            "submission_url": str(confirmed_url or post_url),
            "draft_url": str(confirmed_url or post_url),
            "verified_fields": verified_fields,
            "confirmation": detail,
            "page_text": post_text,
        }


class BountyChromeSubmitter:
    """Fills (Stage Draft) or submits (after Final Gate cleared it and ten minutes passed) strictly inside Browser B (`bounty-chrome`)."""

    def __init__(
        self,
        config: HackbotConfig | None = None,
        *,
        driver: BountyChromeDriverProtocol | None = None,
    ) -> None:
        self.config = config or get_config()
        self.driver: BountyChromeDriverProtocol = (
            driver if driver is not None else OpencodeBrowseDriver(browse_bin=self.config.browse_bin)
        )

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
        if "bounty-chrome" not in str(chrome_dir).replace("\\", "/") and "chromium-dumbass" not in str(chrome_dir).replace("\\", "/"):
            raise PermissionError(f"Refusing non-bounty Chrome profile path: {chrome_dir}")

        # Fail-closed secret check before any report text leaves the host for a bounty platform
        combined = "\n".join(str(v) for v in (fields or {}).values() if isinstance(v, str) and v)
        audit = scan_secret_leaks(combined)
        if not audit["clean"]:
            return {
                "status": "blocked_secret_leak",
                "submission_url": None,
                "reason": f"Secret check blocked submission: {audit['issue_count']} unredacted secret(s) detected",
                "secret_audit": audit,
            }

        if platform == "hackerone":
            url = f"https://hackerone.com/{program_handle}/reports/new"
        elif platform == "bugcrowd":
            url = f"https://bugcrowd.com/engagements/{program_handle}/submissions/new"
        elif platform == "intigriti":
            url = f"https://app.intigriti.com/programs/{program_handle}/submit"
        elif platform == "yeswehack":
            url = f"https://yeswehack.com/programs/{program_handle}/report"
        else:
            return {"status": "draft_saved_local", "submission_url": None, "reason": f"manual platform {platform}"}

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
                "target_url": url,
                "reason": f"Anti-bot/CAPTCHA/auth wall detected ({wall}) — paused for human action",
            }
        if click_submit:
            if res.get("submitted"):
                return {
                    "status": "auto_submitted_neon",
                    "submission_url": str(res.get("submission_url") or url),
                    "reason": "Submitted via dedicated bounty-chrome after final gate cleared it",
                }
            return {
                "status": "submit_failed",
                "submission_url": None,
                "draft_url": res.get("draft_url") or url,
                "reason": str(res.get("reason") or res.get("error") or "submission could not be verified"),
            }
        if res.get("staged") is False:
            return {
                "status": "stage_failed",
                "submission_url": None,
                "draft_url": res.get("draft_url") or url,
                "reason": str(res.get("reason") or res.get("error") or "draft staging failed"),
            }
        return {
            "status": "staged_draft",
            "submission_url": res.get("draft_url") or url,
            "reason": str(res.get("reason") or "Draft populated in dedicated bounty-chrome"),
        }
