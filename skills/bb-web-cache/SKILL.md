---
name: "bb-web-cache"
description: "Activate when observed headers confirm a caching layer (CF-Cache-Status, X-Cache, Age, Surrogate-Control, CDN-Cache-Control)."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-cache` — Web Cache Poisoning & Deception Micro-Skill

1. **Passive Signals First (`0 RPS`):** Inspect `hb obs list` / `X-HB-Signals` for `CACHE_HIT_AUTHENTICATED`, `UNKEYED_HEADER_REFLECTED:<hdr>`, and `CACHE_DECEPTION_CANDIDATE`, plus `CF-Cache-Status`, `X-Cache`, `X-Cache-Hits`, `Age`, `Vary`, and `Cache-Control`.
2. **Cache-Buster Isolation (Mandatory):** Always isolate active probes with a unique query token (`hbcb=<token>`) so shared user caches on the target edge are never impacted. Never target out-of-scope third-party CDN domains.
3. **Unkeyed-Header Probe:** Run `hb sweep "<url>" --mode cache-poison --actor unauth` (<= 20 reqs, 2-baseline stability check + curated forwarding/override headers + clean follow-up verification on the same `hbcb=<token>`). Check `incomplete`/`stopped_reason` before treating empty results as negative.
4. **Path-Normalization Deception:** Run `hb sweep "<url>" --mode cache-deception --actor user_a` on authenticated profile/settings/API endpoints to test `/hb.css`, `;hb.css`, `%2fhb.css`, and `/%2e%2e/static/hb.css` with `unauth` cross-actor read-back.
5. **Proof Bar:** Cite both the seeding `flow_id` and the clean/`unauth` read-back `flow_id` on the identical `hbcb=<token>` URL (showing stored unkeyed reflection or cross-actor private data/canary leak), plus a negative control `flow_id`.
