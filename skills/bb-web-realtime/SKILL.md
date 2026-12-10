---
name: "bb-web-realtime"
description: "Activate when target exposes HTTP 101 WebSocket upgrades, text/event-stream SSE endpoints, or ws:// / wss:// routes."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-realtime` — WebSocket & SSE Micro-Skill

1. **CSWSH (Cross-Site WebSocket Hijacking):** Test authenticated `ws://`/`wss://` handshakes through `$HB_PROXY_URL` with `X-HB-Actor: user_a` and a cross-origin `Origin: https://evil.example` header; check for `101` + `CSWSH_ORIGIN_ACCEPTED` and verify sensitive data or state-changing actions succeed without per-message CSRF tokens.
2. **GraphQL Subscription AuthZ:** Inspect `graphql-ws` / `graphql-transport-ws` `connection_init` and `subscribe` frames in captured flows/HAR; replay `user_a`'s subscription IDs or `orgId`/`channelId` variables as `user_b` (or unauthenticated) to test cross-tenant event streaming.
3. **WebSocket Message Tampering:** After handshake, swap object/tenant identifiers (`id`, `orgId`, `room`, `channel`, `userId`) or privileged action types in JSON frames as `user_b` and watch for `user_a` canary read-back (`CANARY_LEAK`) or unauthorized state changes.
4. **SSE Cross-Tenant Leakage:** Stream `text/event-stream` endpoints via `curl -N` or `httpx` through `$HB_PROXY_URL`; test stream/job/conversation IDs, `Last-Event-ID` replay, and actor swaps (`user_b`/`unauth`) for cross-tenant AI/notification bleed.
5. **Proof Bar:** Cite exact `X-HB-Flow-Id` records (handshake + captured frames/SSE transcript + negative control) showing `user_a` canary leakage or confirmed cross-tenant impact.
