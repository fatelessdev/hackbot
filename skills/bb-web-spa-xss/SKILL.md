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
2. **Dark-Launch Flag Unlocking:** Inspect `window.__FEATURE_FLAGS__` / LaunchDarkly / `__NEXT_DATA__` in `shared/js/` and test hidden beta endpoints or load pages with `source <shared>/proxy.env && agent-browser open <url>` (injecting flag overrides via `agent-browser eval`) to reveal hidden beta UI/API endpoints.
3. **WebMCP Surface:** Check `navigator.modelContext` via `agent-browser eval` for page-declared tools exposing privileged actions or unsafe parameters.
4. **Proof Bar:** Prove XSS with real Chromium execution (`source <shared>/proxy.env && agent-browser open <url>` + `agent-browser console` / `errors` / `screenshot`, NEVER reflection alone or self-XSS!), showing attacker-reachable cross-user/cross-origin impact + negative control `flow_id`.
