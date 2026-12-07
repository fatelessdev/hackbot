---
name: "bb-web-chain"
description: "Activate when chaining discovered leaks, tokens, roles, or primitives into deeper multi-step impact, or sweeping guard-holds sibling endpoints."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-chain` — Cross-Primitive Chaining & Variant Sweeping

Use inline during `web_deep` (over `<shared>/primitives.md`, current findings, leaked credentials/tokens/IDs, and `hb evidence-index`) or in a fresh `chainer` pass over `<notes>/settled-ledger.md`. Never re-test hallucinated drops.

## 1. Cross-Primitive Chaining (`chain_of`)
Look for complementary pairs where Primitive A's output satisfies Primitive B's missing precondition (and repeat step-by-step whenever a break yields a new credential, token, role, or internal endpoint):
- Open Redirect (`bar`) + OAuth `redirect_uri` lax prefix/path → **OAuth Token Theft (High/Crit)**.
- Login CSRF (`drop-list`) + Self-XSS (`drop-list`) → **Stored Account Takeover**.
- UUID/ID leak / GraphQL introspection (`bar`) + non-enumerable BOLA (`unproved`) → **Cross-Tenant Exfil**.
- Permissive CORS + subdomain/sibling XSS → **Cross-Origin Session/Token Read**.
- Open Redirect on `*.trusted.com` + allowlisted URL-parser SSRF (`unproved`) → **Full SSRF (`hb oob`)**.
- Admin-only Stored XSS (`policy`) + CSRF/BFLA on admin endpoint → **Privilege Escalation**.
- Unchecked input, missing binding, or parser/validator differential on a benign action → immediately test the same gap across **privileged roles, restricted actions, and sensitive state transitions**.

## 2. `guard-holds` Sibling & Version Sweeping
Every `guard-holds` entry proves an **inline** check rather than global middleware. Stop brute-forcing a static `401`/`403` gate once structural checks fail (`hb fact add ruled_out "..."`), and instead use `hb sweep` (auto-diffing `unauth` + all valid named actors), `hb probe`, and `hb req` to test every sibling path where a developer likely forgot that check:
- API version drift (`v2` guarded → check `v1`, `beta`, `internal`, `mobile` routes via `hb evidence-index routes`).
- Alternate verbs & entrypoints (`GET` guarded → check `POST`/`PATCH`, `/export`, `/bulk`, `/batch`, `/preview`, `/webhook`, GraphQL mutations, and nested resolvers).
- Workflow transitions (`hb sweep <workflow_id> --mode workflow` Step-Skip / Replay-After-Revoke).

## 3. Proof & Filing
- Actively prove every hypothesized chain live through `hb req`, `curl`/`python3`/`agent-browser --proxy "$HB_PROXY_URL"`, `hb probe`, `hb sweep`, `hb race`, and `hb oob`.
- File **only** genuinely distinct new chains or newly broken sibling endpoints (`chain_of: [id1, id2]`) via `hb candidate add` + `hb verdict <N>` with full `flow_id`s, negative control, and linted draft `report-<N>.md` (routed to `final_gate`). Never re-file duplicates.
