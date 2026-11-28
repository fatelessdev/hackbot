---
name: "bb-web-spa-xss"
description: "Activate when auditing decompiled JS/React bundles, postMessage, DOM sinks, dark-launch feature flags, or WebMCP."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-spa-xss` — Decompiled SPA, DOM-XSS & Dark-Launch Micro-Skill

1. **Offline Decompiled Code Audit (`0 RPS`):** Use `Read`/`Grep` and `ast-grep` (`sg`) on `<shared>/js/` (or `site-repo/src/`) to locate:
   - Hidden `/api/internal/*`, `/beta/*`, `/v1/*` routes and client-only permission gates (`if (user.role === 'admin')`).
   - DOM sinks: `dangerouslySetInnerHTML`, `innerHTML`, `eval`, `document.write`, `location.href =`, `window.open`.
   - `window.addEventListener('message', ...)` handlers missing strict `event.origin === ...` checks.
2. **Dark-Launch Flag Unlocking:** Run `hb_browse(unlock_flags)` (`--init-script`) to flip LaunchDarkly/Statsig/Unleash/`__NEXT_DATA__` flags and reveal hidden beta UI/API endpoints; inspect live component props/state via `hb_browse(react)`.
3. **WebMCP Surface:** Check `hb_browse(webmcp)` for page-declared `navigator.modelContext` tools exposing privileged actions or unsafe parameters.
4. **Proof Bar:** Prove XSS with real Chromium execution (`hb_browse(dialog)` / `console` / `screenshot`, NEVER reflection alone or self-XSS!), showing attacker-reachable cross-user/cross-origin impact + negative control.
