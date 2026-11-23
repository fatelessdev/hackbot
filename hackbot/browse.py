"""Dual-Paired Browser Controller for Hackbot (v4.1).

Architecture:
    * **Browser A (`hunt-browser`, agent-accessible via ``hb.sock``):**
      Playwright Chromium launched on the host with BOTH mandatory egress locks:
        1. ``proxy=gateway.proxy_settings_for(target_id, run_id)``
        2. ``--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"``
      Exposes ``execute``, ``snapshot``, ``network``, ``console``, ``recording``,
      ``screenshot_diff``, ``webmcp``, ``unlock_flags``, and ``close``.
      Hooks ``gateway.scope.panic`` so ``hb panic`` tears down every context immediately.

    * **Browser B (Host Chrome, STRICTLY ``operator_only=True``):**
      Never exposed to sandboxed Droid agents.
        1. ``otp.read`` (``hb otp read --actor ... --from-domain ...``): reads
           isolated bounty Gmail tab over local CDP without ever recording
           ``mail.google.com`` flows into ``observations``.
        2. ``browse.handoff`` (Brake 3): opens packed submission draft URL +
           bundle directory in Host Chrome for human-only final submit.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Sequence
from urllib.parse import urlparse

from .store import CallerContext, NotFound
from .util import new_id, now_iso, sha256_bytes

HOST_RESOLVER_RULE = "MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
BROWSER_A_ARGS: tuple[str, ...] = (
    f"--host-resolver-rules={HOST_RESOLVER_RULE}",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-sync",
    "--no-first-run",
    "--metrics-recording-only",
)

DEFAULT_HOST_CHROME_CDP = "http://127.0.0.1:9222"
MAX_RING_ENTRIES = 400

_OTP_CODE_RE = re.compile(r"(?<!\d)(\d{6,8})(?!\d)")
_VERIFY_URL_RE = re.compile(r"https?://[^\s\"'<>]{10,500}(?:verify|confirm|activate|token|magic|auth|login)[^\s\"'<>]*", re.IGNORECASE)

_UNLOCK_FLAGS_JS = r"""() => {
  const out = { flags: {}, routes: [], sources: [] };
  const flagKeyRe = /(flag|feature|enable|beta|preview|admin|internal|gate|experiment|toggle|perm|role)/i;
  const routeRe = /\/(?:api|v[0-9]+|admin|internal|graphql|beta|debug|settings|org|billing)[A-Za-z0-9_./:-]{1,120}/g;

  try {
    for (let i = 0; i < window.localStorage.length; i++) {
      const k = window.localStorage.key(i);
      const v = window.localStorage.getItem(k);
      if (k && flagKeyRe.test(k)) {
        out.flags["localStorage:" + k] = (v || "").slice(0, 300);
        out.sources.push("localStorage:" + k);
      }
    }
  } catch (e) {}

  for (const name of ["__NEXT_DATA__", "__NUXT__", "__INITIAL_STATE__", "__PRELOADED_STATE__", "__APP_CONFIG__", "ENV", "CONFIG", "__FEATURES__"]) {
    try {
      const val = window[name];
      if (val && typeof val === "object") {
        const s = JSON.stringify(val);
        out.sources.push("window." + name);
        const matches = s.match(routeRe) || [];
        for (const m of matches) out.routes.push(m);
        const kv = Object.entries(val).filter(([k]) => flagKeyRe.test(k)).slice(0, 60);
        for (const [k, v] of kv) out.flags[name + "." + k] = v;
      }
    } catch (e) {}
  }

  try {
    const scripts = Array.from(document.querySelectorAll("script[src]")).map(s => s.getAttribute("src")).filter(Boolean);
    out.script_srcs = scripts.slice(0, 120);
  } catch (e) {
    out.script_srcs = [];
  }

  out.routes = Array.from(new Set(out.routes)).slice(0, 200);
  return out;
}"""

_WEBMCP_INSPECT_JS = r"""() => {
  const res = {
    url: window.location.href,
    has_model_context: Boolean(navigator && navigator.modelContext),
    model_context_keys: [],
    declarative_tools: [],
    meta_links: [],
  };
  try {
    if (navigator && navigator.modelContext) {
      res.model_context_keys = Object.keys(navigator.modelContext);
      if (typeof navigator.modelContext.getTools === "function") {
        res.tools = navigator.modelContext.getTools();
      }
    }
  } catch (e) {
    res.model_context_error = String(e);
  }
  try {
    document.querySelectorAll("form[toolname], [toolname], [data-webmcp-tool]").forEach(el => {
      res.declarative_tools.push({
        tag: el.tagName.toLowerCase(),
        toolname: el.getAttribute("toolname") || el.getAttribute("data-webmcp-tool"),
        description: el.getAttribute("tooldescription") || el.getAttribute("aria-label") || "",
        action: el.getAttribute("action") || "",
      });
    });
    document.querySelectorAll("link[rel*='mcp'], link[rel*='manifest'], link[rel*='describedby']").forEach(el => {
      res.meta_links.push({ rel: el.getAttribute("rel"), href: el.getAttribute("href") });
    });
  } catch (e) {}
  return res;
}"""

_DOM_SNAPSHOT_JS = r"""() => {
  const interactive = [];
  const sel = "a[href], button, input, select, textarea, [role='button'], [role='link'], [onclick]";
  document.querySelectorAll(sel).forEach((el, idx) => {
    if (interactive.length >= 150) return;
    const rect = el.getBoundingClientRect();
    interactive.push({
      idx,
      tag: el.tagName.toLowerCase(),
      type: el.getAttribute("type") || undefined,
      name: el.getAttribute("name") || undefined,
      id: el.id || undefined,
      role: el.getAttribute("role") || undefined,
      href: el.getAttribute("href") || undefined,
      text: (el.innerText || el.value || el.getAttribute("aria-label") || "").trim().slice(0, 120),
      visible: rect.width > 0 && rect.height > 0,
    });
  });
  return {
    url: window.location.href,
    title: document.title,
    text_excerpt: (document.body ? document.body.innerText : "").slice(0, 4000),
    interactive,
  };
}"""


# --------------------------------------------------------------------------- Browser A session state
@dataclass
class _BrowserSession:
    key: tuple[str, str]  # (target_id, actor_profile)
    target_id: str
    actor_profile: str
    run_id: str | None
    context: Any
    page: Any
    network_log: Deque[dict[str, Any]] = field(default_factory=lambda: collections.deque(maxlen=MAX_RING_ENTRIES))
    console_log: Deque[dict[str, Any]] = field(default_factory=lambda: collections.deque(maxlen=MAX_RING_ENTRIES))
    tracing_active: bool = False
    created_at: str = field(default_factory=now_iso)


class BrowserAManager:
    """Host-side Playwright manager for Browser A (scoped strictly through Gateway proxy)."""

    def __init__(self, gateway: Any) -> None:
        self.gateway = gateway
        self._pw: Any = None
        self._browser: Any = None
        self._sessions: dict[tuple[str, str], _BrowserSession] = {}
        self._lock = asyncio.Lock()
        self.gateway.scope.panic.on_panic(self._on_panic)

    def _on_panic(self, reason: str) -> None:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.close_all())
        except RuntimeError:
            pass

    async def _ensure_browser(self) -> Any:
        if self._browser is not None:
            return self._browser
        try:
            from playwright.async_api import async_playwright  # type: ignore
        except ImportError as exc:
            from .gateway import E_NOT_CONFIGURED, RpcError

            raise RpcError(
                E_NOT_CONFIGURED,
                f"playwright is not installed (pip install -e '.[browser]' && playwright install chromium): {exc}",
                "not_configured",
            ) from exc

        self._pw = await async_playwright().start()
        headless = os.environ.get("HACKBOT_BROWSER_HEADLESS", "1").strip().lower() not in ("0", "false", "no")
        self._browser = await self._pw.chromium.launch(headless=headless, args=list(BROWSER_A_ARGS))
        return self._browser

    async def get_session(self, target_id: str, actor_profile: str, run_id: str | None = None) -> _BrowserSession:
        actor = actor_profile or "anon"
        key = (target_id, actor)
        async with self._lock:
            existing = self._sessions.get(key)
            if existing is not None:
                return existing

            browser = await self._ensure_browser()
            proxy = self.gateway.proxy_settings_for(target_id, run_id)
            target = self.gateway._require_target(target_id)
            extra_headers = dict(self.gateway.store.get_required_headers(target["program_id"]))

            sess_row = self.gateway.store.get_session(target_id, actor) if actor != "anon" else None
            if sess_row:
                extra_headers.update(sess_row.get("headers_json") or {})
                if sess_row.get("jwt_raw") and not any(k.lower() == "authorization" for k in extra_headers):
                    extra_headers["Authorization"] = f"Bearer {sess_row['jwt_raw']}"

            ctx = await browser.new_context(
                proxy=proxy,
                ignore_https_errors=False,
                extra_http_headers=extra_headers or None,
                java_script_enabled=True,
            )
            page = await ctx.new_page()
            bs = _BrowserSession(key=key, target_id=target_id, actor_profile=actor, run_id=run_id, context=ctx, page=page)

            def _on_resp(resp: Any) -> None:
                try:
                    req = resp.request
                    bs.network_log.append(
                        {
                            "ts": now_iso(),
                            "method": req.method,
                            "url": resp.url,
                            "status": resp.status,
                            "resource_type": req.resource_type,
                        }
                    )
                except Exception:
                    pass

            def _on_console(msg: Any) -> None:
                try:
                    bs.console_log.append({"ts": now_iso(), "type": msg.type, "text": str(msg.text)[:1000]})
                except Exception:
                    pass

            page.on("response", _on_resp)
            page.on("console", _on_console)
            self._sessions[key] = bs
            return bs

    async def _hydrate_cookies_for_url(self, bs: _BrowserSession, url: str) -> None:
        if bs.actor_profile == "anon":
            return
        sess_row = self.gateway.store.get_session(bs.target_id, bs.actor_profile)
        if not sess_row:
            return
        raw_cookies = sess_row.get("cookies_json") or {}
        if not raw_cookies:
            return
        parsed = urlparse(url)
        if not parsed.hostname:
            return
        pw_cookies = [
            {"name": str(k), "value": str(v), "url": f"{parsed.scheme}://{parsed.netloc}/"}
            for k, v in raw_cookies.items()
            if k and v is not None
        ]
        if pw_cookies:
            with contextlib.suppress(Exception):
                await bs.context.add_cookies(pw_cookies)

    async def _sync_cookies_back(self, bs: _BrowserSession) -> None:
        if bs.actor_profile == "anon":
            return
        try:
            jar = {c["name"]: c["value"] for c in await bs.context.cookies()}
        except Exception:
            return
        if jar:
            self.gateway.store.upsert_session(bs.target_id, bs.actor_profile, cookies=jar, merge=True)

    async def close_session(self, target_id: str, actor_profile: str | None = None) -> int:
        closed = 0
        async with self._lock:
            keys = [k for k in self._sessions if k[0] == target_id and (actor_profile is None or k[1] == actor_profile)]
            for k in keys:
                bs = self._sessions.pop(k)
                with contextlib.suppress(Exception):
                    await bs.context.close()
                closed += 1
        return closed

    async def close_all(self) -> int:
        closed = 0
        async with self._lock:
            for bs in list(self._sessions.values()):
                with contextlib.suppress(Exception):
                    await bs.context.close()
                closed += 1
            self._sessions.clear()
            if self._browser is not None:
                with contextlib.suppress(Exception):
                    await self._browser.close()
                self._browser = None
            if self._pw is not None:
                with contextlib.suppress(Exception):
                    await self._pw.stop()
                self._pw = None
        return closed


# --------------------------------------------------------------------------- Browser B (Host Chrome, operator-only)
def _extract_otp_from_text(text: str) -> dict[str, str | None]:
    code_m = _OTP_CODE_RE.search(text or "")
    url_m = _VERIFY_URL_RE.search(text or "")
    return {
        "code": code_m.group(1) if code_m else None,
        "verify_url": url_m.group(0) if url_m else None,
    }


async def read_otp_from_host_chrome(
    *,
    actor: str,
    from_domain: str,
    cdp_url: str | None = None,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Operator-only Browser B OTP reader over local Host Chrome CDP.

    NEVER writes ``mail.google.com`` flows into ``observations`` and NEVER returns
    Gmail cookies/session tokens.
    """
    endpoint = (cdp_url or os.environ.get("HACKBOT_HOST_CHROME_CDP") or DEFAULT_HOST_CHROME_CDP).rstrip("/")
    parsed = urlparse(endpoint)
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Host Chrome CDP must be loopback-only, got {endpoint!r}")

    try:
        from playwright.async_api import async_playwright  # type: ignore
    except ImportError as exc:
        raise RuntimeError(f"playwright required for Host Chrome CDP OTP reader: {exc}") from exc

    domain_l = from_domain.strip().lower()
    deadline = asyncio.get_running_loop().time() + float(timeout_s)

    async with async_playwright() as pw:
        browser = await pw.chromium.connect_over_cdp(endpoint)
        try:
            mail_page = None
            for ctx in browser.contexts:
                for pg in ctx.pages:
                    if "mail.google.com" in (pg.url or "").lower():
                        mail_page = pg
                        break
                if mail_page is not None:
                    break
            if mail_page is None:
                raise RuntimeError(
                    "No isolated bounty Gmail tab (mail.google.com) open in Host Chrome CDP. "
                    "Open the bounty Gmail profile in Host Chrome with --remote-debugging-port=9222."
                )

            while asyncio.get_running_loop().time() < deadline:
                snippet = await mail_page.evaluate(
                    """(dom) => {
                      const rows = Array.from(document.querySelectorAll("tr.zA, div[role='main']"));
                      for (const r of rows) {
                        const txt = (r.innerText || "");
                        if (!dom || txt.toLowerCase().includes(dom)) {
                          return txt.slice(0, 6000);
                        }
                      }
                      return (document.body ? document.body.innerText : "").slice(0, 6000);
                    }""",
                    domain_l,
                )
                extracted = _extract_otp_from_text(str(snippet or ""))
                if extracted["code"] or extracted["verify_url"]:
                    return {
                        "actor": actor,
                        "from_domain": domain_l,
                        "code": extracted["code"],
                        "verify_url": extracted["verify_url"],
                        "observed_at": now_iso(),
                        "logged_to_observations": False,
                    }
                await asyncio.sleep(1.5)
        finally:
            with contextlib.suppress(Exception):
                await browser.close()

    return {
        "actor": actor,
        "from_domain": domain_l,
        "code": None,
        "verify_url": None,
        "timeout": True,
        "logged_to_observations": False,
    }


def _platform_submit_url(platform: str, handle: str) -> str:
    plat = (platform or "").lower()
    if plat == "hackerone":
        return f"https://hackerone.com/{handle}/reports/new"
    if plat == "bugcrowd":
        return f"https://bugcrowd.com/engagements/{handle}/submissions/new"
    return ""


def open_handoff_in_host_browser(url: str, bundle_dir: str, *, open_browser: bool = True) -> bool:
    """Open the human submission draft URL in Host Chrome (never submits)."""
    if not open_browser or not url:
        return False
    if sys.platform.startswith("linux"):
        for cmd in (["google-chrome", url], ["chromium", url], ["xdg-open", url]):
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except FileNotFoundError:
                continue
    return bool(webbrowser.open(url, new=2))


# --------------------------------------------------------------------------- Gateway RPC registration
def register(gateway: Any) -> None:
    """Register ``browse.*`` and ``otp.read`` RPC handlers on :class:`hackbot.gateway.Gateway`."""
    from .gateway import E_DENIED, E_INTERNAL, E_PARAMS, RpcError

    mgr = BrowserAManager(gateway)
    gateway._browser_a = mgr  # keep lifecycle handle on gateway

    async def _preflight_url(url: str, target_id: str) -> None:
        target = gateway._require_target(target_id)
        decision = await gateway.scope.preflight(url, target_id=target_id, program_id=target["program_id"], method="GET")
        if not decision.allowed:
            gateway._deny(decision, target_id=target_id, host=urlparse(url).hostname, port=urlparse(url).port, detail="browse.preflight")
            raise RpcError(E_DENIED, f"[{decision.hook}] {decision.reason}", "scope_denied", hook=decision.hook)

    async def m_execute(p: dict[str, Any], c: CallerContext) -> Any:
        tid = gateway._target_of(p, c)
        actor = str(p.get("actor_profile") or p.get("actor") or "anon")
        bs = await mgr.get_session(tid, actor, c.run_id)
        action = str(p.get("action") or ("goto" if p.get("url") else "eval")).lower()
        timeout_ms = int(float(p.get("timeout_s") or 30.0) * 1000)

        if action == "goto":
            url = str(p.get("url") or "").strip()
            if not url:
                raise RpcError(E_PARAMS, "url required for action=goto", "invalid_params")
            await _preflight_url(url, tid)
            await mgr._hydrate_cookies_for_url(bs, url)
            resp = await bs.page.goto(url, wait_until=str(p.get("wait_until") or "domcontentloaded"), timeout=timeout_ms)
            await mgr._sync_cookies_back(bs)
            return {
                "target_id": tid,
                "actor": actor,
                "url": bs.page.url,
                "title": await bs.page.title(),
                "status": resp.status if resp else None,
            }
        if action == "click":
            sel = str(p.get("selector") or "")
            if not sel:
                raise RpcError(E_PARAMS, "selector required for action=click", "invalid_params")
            await bs.page.click(sel, timeout=timeout_ms)
            await mgr._sync_cookies_back(bs)
            return {"clicked": sel, "url": bs.page.url}
        if action == "fill":
            sel = str(p.get("selector") or "")
            val = str(p.get("value") or "")
            if not sel:
                raise RpcError(E_PARAMS, "selector required for action=fill", "invalid_params")
            await bs.page.fill(sel, val, timeout=timeout_ms)
            return {"filled": sel, "url": bs.page.url}
        if action == "wait":
            sel = p.get("selector")
            if sel:
                await bs.page.wait_for_selector(str(sel), timeout=timeout_ms)
            else:
                await bs.page.wait_for_timeout(int(p.get("ms") or 1000))
            return {"url": bs.page.url}
        if action == "eval":
            expr = str(p.get("script") or p.get("expression") or "")
            if not expr:
                raise RpcError(E_PARAMS, "script required for action=eval", "invalid_params")
            res = await bs.page.evaluate(expr)
            await mgr._sync_cookies_back(bs)
            return {"url": bs.page.url, "result": res}
        raise RpcError(E_PARAMS, f"unsupported browse action {action!r}", "invalid_params")

    async def m_snapshot(p: dict[str, Any], c: CallerContext) -> Any:
        tid = gateway._target_of(p, c)
        actor = str(p.get("actor_profile") or p.get("actor") or "anon")
        bs = await mgr.get_session(tid, actor, c.run_id)
        if p.get("url"):
            await _preflight_url(str(p["url"]), tid)
            await mgr._hydrate_cookies_for_url(bs, str(p["url"]))
            await bs.page.goto(str(p["url"]), wait_until="domcontentloaded", timeout=30_000)
        dom = await bs.page.evaluate(_DOM_SNAPSHOT_JS)
        ax = None
        if bool(p.get("accessibility", True)):
            with contextlib.suppress(Exception):
                ax = await bs.page.accessibility.snapshot()
        return {"target_id": tid, "actor": actor, "dom": dom, "accessibility": ax}

    async def m_network(p: dict[str, Any], c: CallerContext) -> Any:
        tid = gateway._target_of(p, c)
        actor = str(p.get("actor_profile") or p.get("actor") or "anon")
        bs = await mgr.get_session(tid, actor, c.run_id)
        limit = int(p.get("limit") or 100)
        items = list(bs.network_log)[-limit:]
        return {"target_id": tid, "actor": actor, "count": len(items), "entries": items}

    async def m_console(p: dict[str, Any], c: CallerContext) -> Any:
        tid = gateway._target_of(p, c)
        actor = str(p.get("actor_profile") or p.get("actor") or "anon")
        bs = await mgr.get_session(tid, actor, c.run_id)
        limit = int(p.get("limit") or 100)
        items = list(bs.console_log)[-limit:]
        return {"target_id": tid, "actor": actor, "count": len(items), "entries": items}

    async def m_recording(p: dict[str, Any], c: CallerContext) -> Any:
        tid = gateway._target_of(p, c)
        actor = str(p.get("actor_profile") or p.get("actor") or "anon")
        bs = await mgr.get_session(tid, actor, c.run_id)
        op = str(p.get("op") or "start").lower()
        if op == "start":
            if not bs.tracing_active:
                await bs.context.tracing.start(screenshots=True, snapshots=True, sources=False)
                bs.tracing_active = True
            return {"target_id": tid, "actor": actor, "tracing": True}
        if op == "stop":
            if not bs.tracing_active:
                return {"target_id": tid, "actor": actor, "tracing": False, "artifact_ref": None}
            rid = new_id("trace")
            path, rel = gateway._artifact_path(tid, rid, ".zip")
            await bs.context.tracing.stop(path=str(path))
            bs.tracing_active = False
            if os.name == "posix":
                with contextlib.suppress(OSError):
                    os.chmod(path, 0o600)
            return {"target_id": tid, "actor": actor, "tracing": False, "artifact_ref": rel, "sha256": sha256_bytes(path.read_bytes())}
        raise RpcError(E_PARAMS, "recording op must be 'start' or 'stop'", "invalid_params")

    async def m_screenshot_diff(p: dict[str, Any], c: CallerContext) -> Any:
        tid = gateway._target_of(p, c)
        actor = str(p.get("actor_profile") or p.get("actor") or "anon")
        bs = await mgr.get_session(tid, actor, c.run_id)
        sid = new_id("shot")
        path, rel = gateway._artifact_path(tid, sid, ".png")
        raw = await bs.page.screenshot(full_page=bool(p.get("full_page", False)))
        gateway._write_private(path, raw)
        curr_sha = sha256_bytes(raw)

        baseline_ref = p.get("baseline_ref")
        changed: bool | None = None
        baseline_sha: str | None = None
        byte_delta: int | None = None
        if baseline_ref:
            bpath = Path(gateway.config.artifacts_dir) / str(baseline_ref)
            if not bpath.is_file():
                raise NotFound(f"baseline screenshot {baseline_ref}")
            braw = bpath.read_bytes()
            baseline_sha = sha256_bytes(braw)
            changed = curr_sha != baseline_sha
            byte_delta = len(raw) - len(braw)

        return {
            "target_id": tid,
            "actor": actor,
            "url": bs.page.url,
            "artifact_ref": rel,
            "sha256": curr_sha,
            "bytes": len(raw),
            "baseline_ref": baseline_ref,
            "baseline_sha256": baseline_sha,
            "changed": changed,
            "byte_delta": byte_delta,
        }

    async def m_webmcp(p: dict[str, Any], c: CallerContext) -> Any:
        tid = gateway._target_of(p, c)
        actor = str(p.get("actor_profile") or p.get("actor") or "anon")
        bs = await mgr.get_session(tid, actor, c.run_id)
        if p.get("url"):
            await _preflight_url(str(p["url"]), tid)
            await mgr._hydrate_cookies_for_url(bs, str(p["url"]))
            await bs.page.goto(str(p["url"]), wait_until="domcontentloaded", timeout=30_000)
        info = await bs.page.evaluate(_WEBMCP_INSPECT_JS)
        return {"target_id": tid, "actor": actor, "webmcp": info}

    async def m_unlock_flags(p: dict[str, Any], c: CallerContext) -> Any:
        tid = gateway._target_of(p, c)
        actor = str(p.get("actor_profile") or p.get("actor") or "anon")
        bs = await mgr.get_session(tid, actor, c.run_id)
        if p.get("url"):
            await _preflight_url(str(p["url"]), tid)
            await mgr._hydrate_cookies_for_url(bs, str(p["url"]))
            await bs.page.goto(str(p["url"]), wait_until="domcontentloaded", timeout=30_000)
        data = await bs.page.evaluate(_UNLOCK_FLAGS_JS)
        flag_names = sorted((data.get("flags") or {}).keys())
        routes = sorted(set(data.get("routes") or []))
        if flag_names or routes:
            blob_sha = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
            gateway.store.upsert_js_artifact(
                tid,
                bs.page.url or "about:blank",
                blob_sha,
                extracted_routes=routes,
                permissions=flag_names,
            )
            gateway.store.add_fact(
                tid,
                "feature_flags",
                f"Browser A unlock-flags on {bs.page.url}: {len(flag_names)} flags, {len(routes)} gated routes",
            )
        return {"target_id": tid, "actor": actor, "url": bs.page.url, "unlocked": data}

    async def m_close(p: dict[str, Any], c: CallerContext) -> Any:
        if p.get("all") and c.operator:
            return {"closed": await mgr.close_all()}
        tid = gateway._target_of(p, c)
        return {"closed": await mgr.close_session(tid, p.get("actor_profile") or p.get("actor"))}

    # Browser B (Host Chrome) — STRICTLY operator_only=True!
    async def m_otp_read(p: dict[str, Any], c: CallerContext) -> Any:
        actor = str(p.get("actor") or "").strip()
        from_domain = str(p.get("from_domain") or "").strip()
        if not actor or not from_domain:
            raise RpcError(E_PARAMS, "actor and from_domain required", "invalid_params")
        try:
            return await read_otp_from_host_chrome(
                actor=actor,
                from_domain=from_domain,
                cdp_url=p.get("cdp_url"),
                timeout_s=float(p.get("timeout_s") or 20.0),
            )
        except Exception as exc:
            raise RpcError(E_INTERNAL, str(exc), "otp_read_failed") from exc

    async def m_handoff(p: dict[str, Any], c: CallerContext) -> Any:
        """Brake 3: pack claim (if needed) and open submission draft in Host Chrome for human-only final submit."""
        claim_id = str(p.get("claim_id") or "").strip()
        if not claim_id:
            raise RpcError(E_PARAMS, "claim_id required", "invalid_params")
        claim = gateway.store.get_claim(claim_id)
        if claim is None:
            raise NotFound(f"claim {claim_id}")
        if claim.get("human_status") == "rejected":
            raise RpcError(E_DENIED, f"claim {claim_id} was rejected by human; handoff refused", "claim_rejected")

        bundle_dir = claim.get("bundle_dir")
        bundle_sha = claim.get("bundle_sha256")
        if not bundle_dir or not Path(bundle_dir).is_dir():
            from .pack import pack_claim

            packed = await asyncio.to_thread(pack_claim, gateway.store, gateway.config, claim_id, None)
            bundle_dir = packed.bundle_dir
            bundle_sha = packed.bundle_sha256

        target = gateway.store.get_target(claim["target_id"]) or {}
        prog = gateway.store.get_program(target.get("program_id") or "") or {}
        submit_url = str(p.get("url") or _platform_submit_url(prog.get("platform", ""), prog.get("handle", "")))
        opened = open_handoff_in_host_browser(submit_url, bundle_dir, open_browser=bool(p.get("open_browser", True)))
        dec = gateway.store.record_decision(
            "BRAKE3_HANDOFF",
            "operator",
            "handoff_opened",
            target_id=claim["target_id"],
            reason=f"claim={claim_id} sha256={bundle_sha} url={submit_url}",
        )
        return {
            "claim_id": claim_id,
            "platform": prog.get("platform"),
            "handle": prog.get("handle"),
            "submission_url": submit_url,
            "bundle_dir": bundle_dir,
            "bundle_sha256": bundle_sha,
            "opened_in_host_browser": opened,
            "decision_id": dec["decision_id"],
            "human_action_required": True,
            "auto_submit": False,
        }

    gateway.register_method("browse.execute", m_execute)
    gateway.register_method("browse.snapshot", m_snapshot)
    gateway.register_method("browse.network", m_network)
    gateway.register_method("browse.console", m_console)
    gateway.register_method("browse.recording", m_recording)
    gateway.register_method("browse.screenshot_diff", m_screenshot_diff)
    gateway.register_method("browse.webmcp", m_webmcp)
    gateway.register_method("browse.unlock_flags", m_unlock_flags)
    gateway.register_method("browse.close", m_close)
    # Operator-only Browser B methods (never exposed to sandboxed Droid agents)
    gateway.register_method("otp.read", m_otp_read, operator_only=True)
    gateway.register_method("browse.handoff", m_handoff, operator_only=True)


# --------------------------------------------------------------------------- CLI entries (hb browse ... / hb otp read ...)
def otp_cli(argv: Sequence[str], client: Any) -> Any:
    p = argparse.ArgumentParser(prog="hb otp read")
    p.add_argument("--actor", required=True)
    p.add_argument("--from-domain", required=True)
    p.add_argument("--cdp-url", default=None)
    p.add_argument("--timeout", type=float, default=20.0)
    args = p.parse_args(list(argv))
    return client.call(
        "otp.read",
        actor=args.actor,
        from_domain=args.from_domain,
        cdp_url=args.cdp_url,
        timeout_s=args.timeout,
    )


def cli(argv: Sequence[str], client: Any) -> Any:
    p = argparse.ArgumentParser(prog="hb browse")
    sub = p.add_subparsers(dest="sub", required=True)

    x = sub.add_parser("execute")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default="anon")
    x.add_argument("--action", default="goto", choices=("goto", "click", "fill", "wait", "eval"))
    x.add_argument("--url", default=None)
    x.add_argument("--selector", default=None)
    x.add_argument("--value", default=None)
    x.add_argument("--script", default=None)
    x.add_argument("--timeout", type=float, default=30.0)

    x = sub.add_parser("snapshot")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default="anon")
    x.add_argument("--url", default=None)
    x.add_argument("--no-ax", action="store_true")

    x = sub.add_parser("network")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default="anon")
    x.add_argument("--limit", type=int, default=100)

    x = sub.add_parser("console")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default="anon")
    x.add_argument("--limit", type=int, default=100)

    x = sub.add_parser("recording")
    x.add_argument("op", choices=("start", "stop"))
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default="anon")

    x = sub.add_parser("screenshot-diff")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default="anon")
    x.add_argument("--baseline", default=None)
    x.add_argument("--full-page", action="store_true")

    x = sub.add_parser("webmcp")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default="anon")
    x.add_argument("--url", default=None)

    x = sub.add_parser("unlock-flags")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default="anon")
    x.add_argument("--url", default=None)

    x = sub.add_parser("close")
    x.add_argument("--target", default=None)
    x.add_argument("--actor", default=None)
    x.add_argument("--all", action="store_true")

    x = sub.add_parser("handoff")
    x.add_argument("claim_id")
    x.add_argument("--url", default=None)
    x.add_argument("--no-open", action="store_true")

    args = p.parse_args(list(argv))
    if args.sub == "execute":
        return client.call(
            "browse.execute",
            target_id=args.target,
            actor_profile=args.actor,
            action=args.action,
            url=args.url,
            selector=args.selector,
            value=args.value,
            script=args.script,
            timeout_s=args.timeout,
        )
    if args.sub == "snapshot":
        return client.call(
            "browse.snapshot",
            target_id=args.target,
            actor_profile=args.actor,
            url=args.url,
            accessibility=not args.no_ax,
        )
    if args.sub == "network":
        return client.call("browse.network", target_id=args.target, actor_profile=args.actor, limit=args.limit)
    if args.sub == "console":
        return client.call("browse.console", target_id=args.target, actor_profile=args.actor, limit=args.limit)
    if args.sub == "recording":
        return client.call("browse.recording", op=args.op, target_id=args.target, actor_profile=args.actor)
    if args.sub == "screenshot-diff":
        return client.call(
            "browse.screenshot_diff",
            target_id=args.target,
            actor_profile=args.actor,
            baseline_ref=args.baseline,
            full_page=args.full_page,
        )
    if args.sub == "webmcp":
        return client.call("browse.webmcp", target_id=args.target, actor_profile=args.actor, url=args.url)
    if args.sub == "unlock-flags":
        return client.call("browse.unlock_flags", target_id=args.target, actor_profile=args.actor, url=args.url)
    if args.sub == "close":
        return client.call("browse.close", target_id=args.target, actor_profile=args.actor, all=args.all)
    if args.sub == "handoff":
        return client.call("browse.handoff", claim_id=args.claim_id, url=args.url, open_browser=not args.no_open)
    raise ValueError(f"unknown browse subcommand {args.sub!r}")


__all__ = [
    "BROWSER_A_ARGS",
    "HOST_RESOLVER_RULE",
    "BrowserAManager",
    "read_otp_from_host_chrome",
    "open_handoff_in_host_browser",
    "register",
    "cli",
    "otp_cli",
]
