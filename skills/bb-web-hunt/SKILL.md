---
name: "bb-web-hunt"
description: "Core live Web/SPA/API testing workflow: transparent scope proxy, real hb CLI tools, canary proof bar, negative controls, and immediate filing."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-hunt` — Live Web / SPA / API Core

All live HTTP/HTTPS/browser traffic routes through Hackbot's local transparent scope proxy (`HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE`/`HB_PROXY_URL` are auto-exported in every shell command). Never call retired `hb fetch`/`hb browse`/`hb recon`.

## 1. Read Before Probing (Stage-0 Auto-Artifacts)
Host Stage 0 already collected scoped routes, JS bundles/sourcemaps, GraphQL ops, and session metadata into `<shared>/surface-dossier.md` and `<shared>/js/`. Read `<shared>/surface-dossier.md`, `hb scope`, `hb session list`, and `hb obj list` first.

## 2. Actual Tools, Native CodeMode & CLI Commands
- **Native HTTP & Browser (auto-proxied):** Run `curl`, `python3` (`httpx`/`requests`), or `agent-browser --proxy "$HB_PROXY_URL"` directly — proxy env is pre-set in every shell command. Register as many distinct named test principals as the target needs via `hb session set <actor> --cookies-json '{"session":"..."}'` (e.g. `user_a`, `user_b`, `user_c`, `staff`, `org_b`; check via `hb session check`), then pass `-H "X-HB-Actor: <actor>"` or `-H "X-HB-Actor: unauth"` (zero shared cookie jar; never bypass the proxy on failure). Every proxy response includes `X-HB-Flow-Id: flow_...` persisted in SQLite (`hb obs list`, `hb obs get <flow_id>`).
- **Native Droid CodeMode (`Script`) & Gateway CLI (`hb`):**
  - Core tools (always loaded in `Script`): `tools.hb_state` (`status`, `scope`, `obs_get`, `obs_list`, `fact_*`, `obj_*`, `session_set`, `session_check`, `session_list`, `evidence_index`) and `tools.hb_finding` (`candidate_*`, `verdict_set`). (`Script` uses Web globals like `atob`/`TextEncoder`, no Node `Buffer` — use `hb jwt` or `python3` for base64/binary.)
  - Deferred tools (load via `ToolSearch` or run `hb` CLI): `hb_sweep_authz_fk_workflow` (`hb sweep`), `hb_race_burst` (`hb race`), `hb_oob_canary` (`hb oob`), `hb_js_decompile` (`hb js mirror|decompile|extract`).
  - Offline CLIs: `hb jwt inspect --actor user_a` (only when `hb session list` shows `auth_kind: jwt`), `hb jwt tamper --actor user_a --mode alg_none --claims-json '{"role":"admin"}'`, `hb proto decode <flow_id|path>`.
  - Store helper files/scripts in `<notes folder>/scratch/` for Read/Write tools (shell `/tmp` persists per role in `<notes>/.tmp`); never inspect `var/flows/`, `var/twins/`, or `/opt/hb-tools/bin/hb`.
- **Offline analysis (`0 RPS`):** Use `Read`/`Grep`/`Glob` and `rg`/`ast-grep` on `<shared>/js/` (or `<shared>/site-repo/`). Load matching `bb-web-*` micro-skills when GraphQL, OAuth/SSO, React/SPA, races/SSRF, or JWT/Protobuf appear.

## 3. High-Value Seams, Active Chaining & Proof Bar
1. **Multi-tenant AuthZ & FK-Grafting:** Register every distinct tenant/role via `hb session set <actor>` and seed disposable objects (`hb obj add`) early so `hb sweep --mode authz-matrix` auto-diffs `unauth` + all registered principals and `fk-graft` tests body/GraphQL IDs (`org_id`, `project_id`, `noteId`, `attachment_ids`) with canary read-back (`CANARY_LEAK`), ignoring `EMPTY_200_NOOP`.
2. **JWT & Auth Checks:** Whenever `surface-dossier.md` or `hb session list` shows a JWT session, immediately run `hb jwt tamper --actor user_a --mode alg_none --claims-json '{"role":"admin"}'` and test against every privileged/admin route with a strict negative control.
3. **Active Chaining & Anti-Fixation Discipline (Never Stop at Step 1 or Spiral on 1 Gate):** Treat every discovered leak, token, cookie, secret, role, ID, or sub-bar anomaly as an input to the next break — immediately cross-product unchecked/unbound fields or parser differentials across privileged classes/roles and load `bb-web-chain`. Read discovered `2xx` bodies and docs before blind route spraying; if a static `401`/`403` gate does not budge after ~10 distinct structural probes, log it via `hb fact add` and hunt for the workflow/trust seam that produces or bypasses that privilege.
4. **Seatbelts:** Never touch third-party CDNs or CAPTCHA bypasses; respect the target's configured RPS and scope policy. On `429`/WAF freeze, pause that host and audit local JS offline.

## 4. Immediate Inline Filing (Never Batch Until the End)
- Every finding needs recorded proxy/gateway `flow_id`s (or `oob_hit_id`/screenshot) **plus** a **negative control** `flow_id`.
- **File EACH proved finding immediately** before starting the next seam: `hb candidate add --title "..." --at "METHOD /path" --version live --story "..."` (or `hb candidate add <file.md>`), then `hb verdict <N> <notes>/verdict-<N>.md`. Park real sub-bar primitives in `<shared>/primitives.md` as 1-line `VERIFIED(flow_id)` notes and revisit them to chain higher impact.
