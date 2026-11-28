---
name: "bb-web-chain"
description: "Stateless Pass B Chainer & Sibling-Endpoint Sweeper: combine Settled Target Ledger primitives into High/Critical chains and sweep guard-holds siblings."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-chain` — Cross-Primitive Chaining & Variant Sweeping

You run in a fresh context over `<notes>/settled-ledger.md` (`proved` findings + verified real `primitive_summary` entries + `VERIFIED(flow_id)` parked notes + `var/twins/` routes/GraphQL/flags). Do not re-test hallucinated drops.

## 1. Cross-Primitive Chaining (`chain_of`)
Look for complementary pairs where Primitive A's output satisfies Primitive B's missing precondition:
- Open Redirect (`bar`) + OAuth `redirect_uri` lax prefix/path → **OAuth Token Theft (High/Crit)**.
- Login CSRF (`drop-list`) + Self-XSS (`drop-list`) → **Stored Account Takeover**.
- UUID/ID leak / GraphQL introspection (`bar`) + non-enumerable BOLA (`unproved`) → **Cross-Tenant Exfil**.
- Permissive CORS + subdomain/sibling XSS → **Cross-Origin Session/Token Read**.
- Open Redirect on `*.trusted.com` + allowlisted URL-parser SSRF (`unproved`) → **Full SSRF (`hb_oob_canary`)**.
- Admin-only Stored XSS (`policy`) + CSRF/BFLA on admin endpoint → **Privilege Escalation**.

## 2. `guard-holds` Sibling & Version Sweeping
Every `guard-holds` entry proves an **inline** check rather than global middleware. Use `hb sweep` and proxy `curl` (`source <shared>/proxy.env`) to test every sibling path where a developer likely forgot that check:
- API version drift (`v2` guarded → check `v1`, `beta`, `internal`, `mobile` routes in `var/twins/`).
- Alternate verbs & entrypoints (`GET` guarded → check `POST`/`PATCH`, `/export`, `/bulk`, `/batch`, `/preview`, `/webhook`, GraphQL mutations, and nested resolvers).
- Workflow transitions (`hb sweep <workflow_id> --mode workflow` Step-Skip / Replay-After-Revoke).

## 3. Proof & Filing
- Actively prove every hypothesized chain live through `source <shared>/proxy.env` (`curl`/`python3`/`agent-browser`) and `hb sweep` / `hb race` / `hb oob`.
- File **only** genuinely distinct new chains or newly broken sibling endpoints (`chain_of: [id1, id2]`) via `hb candidate add` + `hb verdict <N>` with full `flow_id`s, negative control, and draft `report-<N>.md` (routed to `final_gate`). Never re-file duplicates.
