---
name: "bb-web-graphql"
description: "Activate when target exposes /graphql, GraphQL AST ops in dossier, or Apollo/Relay client queries."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-graphql` — GraphQL API Attack Micro-Skill

1. **Schema Recovery (Introspection Off):** Read recovered queries, mutations, fragments, and input types from `<shared>/site-repo/api/graphql-schema.graphql` (`hb evidence-index graphql_ops`) and decompiled `<shared>/js/` (`0 RPS`). Do not stop just because `__schema` returns `403`.
2. **Nested Resolver & Edge AuthZ:** Top-level queries often check tenant/role while nested fields (`org { billing { invoices { ... } } }`, `node(id:)`, `edges`) omit checks. Run `hb sweep <url> --mode fk-graft` or send auto-proxied `curl`/`python3` requests testing GraphQL `variables` (`id`, `orgId`, `projectId`, `userId`) with `user_a` canary read-back.
3. **Undocumented Mutation Inputs:** Check decompiled client types for extra fields (`role`, `isAdmin`, `orgId`, `priceOverride`, `status`) accepted by mutations even when omitted in UI requests.
4. **Alias / Batching & Directive Bypasses:** Test batched array queries or aliased mutations (`m1: redeem(...) m2: redeem(...)`) for rate-limit, OTP, or coupon/credit bypasses (keep batch `<= 10` per request).
5. **Proof Bar:** Attach exact GraphQL request/response `flow_id`s (attacker + negative control) showing leaked canary or confirmed cross-tenant state change (reject `errors[]` with HTTP `200 OK`!).
