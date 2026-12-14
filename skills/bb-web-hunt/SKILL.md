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
Host Stage 0 already collected scoped routes, captured HTML doc/entry pages (`<shared>/site-repo/pages/`), forms (`<shared>/site-repo/api/forms.json`), JS bundles/sourcemaps, GraphQL ops, deterministic `parser-diff` leads, and session metadata into `<shared>/surface-dossier.md` and `<shared>/js/`. Read `<shared>/surface-dossier.md`, `hb scope`, `hb session list`, and `hb obj list` first.

## 2. Actual Tools, Native CodeMode & CLI Commands
- **Seamless Scoped HTTP, Authenticated Crawling & Browser (auto-proxied):** Prefer `hb req <METHOD> <URL> [--actor A] [--json '...' | --form '...' | --stdin] [--csrf-from /path]` or native `curl`/`python3`/`agent-browser --proxy "$HB_PROXY_URL"` (when scripting in Python/curl, always log `X-HB-Flow-Id` and check `X-HB-Signals` / `X-HB-Delta` headers so you never discard newly leaked lines/links; pass payloads containing quotes via `--stdin` or `--body-file`; `curl` has `globoff` enabled in sandbox). Register named accounts via `hb session import <actor> --from-flow <flow_id>` or `hb session set <actor> --cookies-stdin` (zero-argv; never pass raw cookies on CLI argv), then immediately run **`hb crawl --actor user_a`** to map all logged-in pages, HTML `<form>` inputs (`<shared>/site-repo/api/forms.json`), and learned OpenAPI schemas (`<shared>/site-repo/api/openapi-inferred.json`) in 1 call. Inspect flows via `hb obs list [--path P --status 2xx --actor A --body-grep 'a|b' --header-grep 'x' --summary]` and `hb obs get <id1> [id2 ...] [--brief | --body]`.
- **Scoped Parameter Mining, Sweeps & `Script` Batching:**
  - `hb probe <url> --actor user_a --mine-params both|form|all` (target-vocab-first, 2-baseline stability-gated param discovery — check `incomplete`/`stopped_reason` before treating empty results as negative), `--paths a,b,c` (soft-404 collapse), `--mutations-json '[...]'`, or `--header-name X --values a,b`.
  - All Hackbot gateway ops run cleanly via `hb` CLI inside `Execute`/`Script`: `hb status`, `hb scope`, `hb obs list|get|jwt|diff`, `hb fact`, `hb obj`, `hb session`, `hb evidence-index`, `hb candidate`, `hb verdict`. (`hb obs diff <flow_a> <flow_b>` diffs masked JSON arrays/trees, HTML blocks, and headers; `Script` provides standard `atob`, `btoa`, `TextEncoder`, `TextDecoder`, `URLSearchParams`; no `Buffer`.)
  - Active testing CLIs: `hb sweep --mode authz-matrix|fk-graft|autorize|parser-diff|workflow|cache-poison|cache-deception [--actors ...] [--resume]` (`authz-matrix`/`fk-graft`/`parser-diff` auto-sweep observed endpoints/forms when URL is omitted), `hb race`, `hb desync`, `hb oob new|list|poll [--wait 10]`, `hb js mirror|decompile|extract`.
  - Offline CLIs: `hb jwt inspect|tamper --actor user_a`, `hb proto decode <flow_id|path>`, `hb cvss <vector>`, `hb report lint <file.md>`.
  - Store helper files/scripts in `<notes folder>/scratch/` for Read/Write tools (shell `/tmp` persists per role in `<notes>/.tmp`); never inspect `var/flows/`, `var/twins/`, or `/opt/hb-tools/bin/hb`.
- **Offline analysis (`0 RPS`):** Use `Read`/`Grep`/`Glob` and `rg`/`ast-grep` on `<shared>/js/` and `<shared>/site-repo/` (`api/forms.json`, `api/openapi-inferred.json`). Load matching `bb-web-*` micro-skills when GraphQL, OAuth/SSO, React/SPA, races/SSRF, JWT/Protobuf, or target caching layers (`bb-web-cache`) appear.

## 3. High-Value Seams, Active Chaining & Proof Bar
1. **Multi-tenant AuthZ & FK-Grafting:** Register every distinct tenant/role via `hb session import`/`set` and seed disposable objects (`hb obj add`) early so `hb sweep --mode authz-matrix` auto-diffs `unauth` + all valid named principals and `fk-graft` tests body/GraphQL IDs with canary read-back (`CANARY_LEAK`), ignoring `EMPTY_200_NOOP`.
2. **JWT & Auth Checks:** Whenever `surface-dossier.md` or `hb session list` shows a JWT session, immediately run `hb jwt tamper --actor user_a --mode alg_none --claims-json '{"role":"admin"}'` and test against every privileged/admin route with a strict negative control.
3. **Active Chaining & Dead-End Notebook (Never Spiral on 1 Gate):** Treat every discovered leak, token, cookie, secret, role, ID, or sub-bar anomaly as an input to the next break — immediately cross-product unchecked/unbound fields or parser differentials across privileged classes/roles and load `bb-web-chain`. Never generalize CSRF, authz, or ignored-field negatives across distinct route prefixes or request encodings (`form-urlencoded` vs `application/json` vs `multipart`). Read discovered `2xx` bodies and docs before route probing; once a static `401`/`403` gate holds after structural checks, record it via `hb fact add ruled_out "<mechanism> — <why>" --flow <flow_id>` (or `hb fact add gate "..."`; survives compaction) and pivot to a different seam.
4. **Seatbelts:** Never touch out-of-scope third-party CDN hosts or CAPTCHA bypasses; when testing an in-scope target's own edge cache (`bb-web-cache`), always isolate probes with a unique cache-buster (`hbcb=<token>`) via `hb sweep --mode cache-poison|cache-deception` so shared user caches are never affected. Respect the target's configured RPS and scope policy; on `429`/WAF freeze, pause that host and audit local JS offline.

## 4. Immediate Inline Filing (Never Batch Until the End)
- Every finding needs recorded proxy/gateway `flow_id`s (or `oob_hit_id`/screenshot) **plus** a **negative control** `flow_id`.
- **File EACH proved finding immediately** before starting the next seam: write `<notes>/report-<slug>.md`, run `hb report lint <notes>/report-<slug>.md`, then `hb candidate add <file.md>` + `hb verdict <N> <notes>/verdict-<N>.md --report <notes>/report-<slug>.md` (passes your draft directly to `final_gate`). Park real sub-bar primitives in `<shared>/primitives.md` as 1-line `VERIFIED(flow_id)` notes and revisit them to chain higher impact.
