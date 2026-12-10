---
name: "bb-web-races-ssrf"
description: "Activate when target has coupons/credits/invites/quotas (race) or webhooks/URL-fetchers/PDF-export/imports (SSRF/OOB)."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-races-ssrf` — TOCTOU Races & Blind SSRF/OOB Micro-Skill

1. **TOCTOU / Limit-Bypass & Multi-Endpoint Races (`hb race`):**
   - Single-endpoint: `hb race "<url>" -X POST --actor user_a --count 8 --body '...'` (default `--sync auto` packs final HTTP/2 `END_STREAM` frames into one packet, falling back to HTTP/1.1 `last_byte` or `--sync gather` for Chrome TLS).
   - Multi-endpoint state-transition burst (one 15s cooldown): pass repeatable `--req '{"url":"...","method":"POST","body":{...}}'` or `--plan-file plan.json` (`2..10` items). Confirm real multi-redemption or state corruption via read-back `flow_id` (not just two `200`s!).
2. **Blind SSRF / Webhook / PDF / Import (`hb oob`):**
   - Run `hb oob new --label <tag>` to allocate a unique canary backed by the host `interactsh-client` daemon (never probe your own canary or bypass the proxy via curl flags or direct socket/TLS tools; proxy blocks external hosts), inject it into webhook/URL/PDF/XML/header inputs, then run `hb oob poll <probe_id>`.
   - Test DNS-rebinding/allowlist bypasses (e.g., chaining an allowed-host Open Redirect); **never** target `169.254.169.254` directly from Host Gateway (blocked by design — prove SSRF safely via `hb oob` + response/header exfil!).
3. **Impact Gate:** Bare DNS ping alone is Low/Info; demonstrate HTTP response read, internal port/service differential, credential header leak, or server-side HTML/JS execution for Medium/High+.
