---
name: "bb-web-hunt"
description: "Core live Web/SPA/API hunting workflow: gateway-only tools, canary proof bar, negative controls, deferred tool routing, and safe-harbor seatbelts."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-hunt` — Live Web / SPA / API Hunting Core

You are hunting real, high-impact Web, SPA, and API bugs inside `hackbot-airgap`. All target traffic flows strictly through Hackbot's gateway (`/run/hackbot/hb.sock`); direct sockets fail in `bwrap`.

## 1. Read Before Probing (Tier-0 Auto-Artifacts)
Host Stage 0 already ran recon (`subfinder`, `pd-httpx`, `katana`, passive `gau`, curated `well-known`), Browser A capture, `.js.map`/`wakaru`/`jsluice`/GraphQL-AST decompilation, and `soft404` calibration. Read `<shared>/surface-dossier.md`, `hb_state(scope)`, `hb_state(obj_list)`, and `unknowns[]` before sending requests. Never waste turns re-running recon unless you uncover a brand-new host or lazy JS chunk.

## 2. Tool Routing (Tier 1 Always Ready → Tier 2 Deferred via `ToolSearch`)
- **Always ready (`tools.*` in Script Mode / direct):** `hb_http` (returns `flow_id`, `status`, `elapsed_ms`, `preview`, `body_file`, `auto_ids[]`, `signals[]`), `hb_browse` (`agent-browser`: `@eN` `snapshot`, `click`/`fill`/`batch`, `eval`, `react`, `webmcp`, `unlock_flags`, `screenshot`, `record`, `handoff`), `hb_state`, `hb_finding`.
- **Load on demand via `ToolSearch` (exact names):**
  - `hb_sweep_authz_fk_workflow` — multi-actor `authz_matrix`, body/GraphQL `fk_graft` + canary read-back, `workflow` Step-Skip/Replay, `error_precedence`.
  - `hb_race_burst` — single-shot `<= 10` HTTP/2 TOCTOU burst (coupons, invites, credits, OAuth code reuse).
  - `hb_oob_canary` — `interactsh` blind SSRF/XSS/XXE canary allocate & poll.
  - `hb_recon_js_subdomains` — on-demand extra subdomain/chunk mirror & decompile.
- **Offline analysis (`0 RPS`):** Use `Read`/`Grep`/`Glob` and `ast-grep`/`rg` on `<shared>/js/` (or `site-repo/`) and `body_file`. Load matching `bb-web-*` micro-skills when GraphQL, OAuth/SSO, React/SPA, races/SSRF, or JWT/Protobuf appear.

## 3. High-EV Seams & Proof Bar (No Slop)
1. **Multi-tenant AuthZ & FK-Grafting:** Seed disposable `user_a`/`user_b` objects with unique canaries (`hb_state`). Test `POST`/`PATCH`/`PUT`/`DELETE`/GraphQL bodies (`org_id`, `project_id`, `attachment_ids`, `template_id`), not just `GET /items/{id}`.
2. **Never trust bare `200 OK`:** Confirm real state mutation via `user_a` read-back (`CANARY_LEAK` signal); ignore `EMPTY_200_NOOP`.
3. **Timing & Error-Precedence:** Use `elapsed_ms` for 4-request surgical blind time-based SQLi/cmd-injection proofs; distinguish WAF `403` vs. auth `401` vs. lookup `404` vs. validator `400`.
4. **Human Login / CAPTCHA:** Call `hb_browse(handoff, actor, msg)` when login/CAPTCHA/2FA/SSO blocks you. Never attempt to bypass CAPTCHAs or 2FA.
5. **Seatbelts (`<= 0.8 RPS/host`):** No brute-force loops. Never touch `/logout*`, `/delete-account*`, `/revoke-all*`, third-party CDNs, or real victims. On `session_expired` or WAF freeze, pause that host and audit local JS/HAR offline.

## 4. Inline Proof & Filing
- Every finding needs immutable gateway evidence (`proof_flows` / `oob_hits` / `screenshot` / XSS `dialog`) **plus** a **negative control** proving data/action is unauthorized (not public or self-owned).
- File via `hb_finding(candidate_add)` (or `hb candidate add <file.md>`). Park real `$0`/Low primitives and inline `guard-holds` notes in `<shared>/primitives.md` as 1-line `VERIFIED(flow_id)` entries for the Chainer. Record unrecovered/gated areas in `unknowns[]`.
