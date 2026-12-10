---
name: "bb-web-spa-xss"
description: "Activate when auditing decompiled SPA bundles, CSPT, prototype pollution, postMessage, Vue/Angular/Svelte/Next/Nuxt/SvelteKit sinks, feature flags, or WebMCP."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-spa-xss` — Decompiled SPA, DOM-XSS, CSPT & Prototype Pollution

1. **Offline Decompiled Audit (`0 RPS`):** Inspect `<shared>/attack-targets.md`, `<shared>/site-repo/ui/event-listeners.json`, and `<shared>/site-repo/src/` (`.js`/`.ts`/`.vue`/`.svelte`):
   - **CSPT:** Trace dynamic `fetch`/`axios`/XHR URLs (`../` traversal into internal APIs or privileged endpoints).
   - **Prototype Pollution:** Audit `__proto__`/`constructor.prototype`, dynamic `a[b][c] = v`, and deep-merge helpers (`_.merge`, `deepmerge`, `extend(true, ...)`).
   - **`postMessage` Receivers:** Check `event-listeners.json` for `addEventListener('message', ...)` / `onmessage` lacking strict `event.origin ===` validation.
   - **Framework & DOM Sinks:** React `dangerouslySetInnerHTML`, Vue `v-html`, Angular `bypassSecurityTrust*`, Svelte `{@html}`, `innerHTML`, `eval`, `location.href`/`window.open`.
   - **Manifests & Hidden Routes:** Review routes parsed from Next.js (`__NEXT_DATA__`, `_buildManifest.js`, `_ssgManifest.js`), Nuxt (`__NUXT__`), and SvelteKit manifests plus client-only role gates.
2. **Dark-Launch Flags & WebMCP:** Inspect `site-repo/ui/feature-flags.json` / `__FEATURE_FLAGS__` / `navigator.modelContext` via `agent-browser --proxy "$HB_PROXY_URL" eval` to unlock hidden beta UI/API endpoints.
3. **Proof Bar:** Prove XSS/CSPT/pollution with real Chromium execution (`agent-browser --proxy "$HB_PROXY_URL" open <url>` + `console`/`errors`/`screenshot`, NEVER reflection alone or self-XSS), showing cross-user/cross-origin impact + negative control `flow_id`.
