# Tool Delivery & Progressive Skill Architecture (Single-Source `hb` CLI + `WebScopeProxy`)

> **Applies to:** Template 0 and all active in-repo variants (`src/hackbot/variants/`).  
> **Single-Source Rule (Turn 63):** Separate Droid TypeScript tool wrappers were retired after 10-run telemetry (`5,958` calls) proved `97.3%` `hb` CLI usage vs. `0.0%` deferred wrapper usage. All Hackbot primitives are delivered through **one** surface-filtered `hb` CLI inside `Execute`/`Script` + transparent `WebScopeProxy` env vars (`HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE`/`HB_PROXY_URL`).  
> **Primary-Source Droid Mechanics Used:**
> - `droid/src/agent/requestAssembly.ts` (`CACHE_PIN_BLOCK_ID` prompt-cache prefix pinning)
> - `droid/src/skills/skillListingRenderer.ts:9,28-35` (**Skill trigger budget:** `1.5%` working token limit, rendered as 1-line `name: <front-loaded trigger>` until invoked via `Skill` tool)
> - `droid/src/sandbox/hackbotAirgapPolicy.ts` (Minimal host-safety exclusions only; full standard coding/CLI/script/search tools kept)

---

## 1. The 4-Tier Tool Placement Decision Tree

Every Hackbot capability is assigned to **one exact delivery tier** based on call frequency, context cost, and trust boundary:

| Tier | Delivery Mechanism | Prompt Token Cost (Turn 1) | When to Use This Tier |
|---|---|---:|---|
| **Tier 0 — Host Automatic (Invisible)** | Runs deterministically on host (`stage0.py`, `site_repo.py`, passive `WebScopeProxy` hooks) — **0 tools exposed to LLM** | **0 tokens** | Deterministic steps needed on ~100% of targets whose results belong in `surface-dossier.md`, `site-repo/`, `auto-signals.json`, or `X-HB-Flow-Id`/`X-HB-Delta` headers. |
| **Tier 1 — Transparent Native Execution (`WebScopeProxy`)** | Native `curl`, `python3`, `agent-browser --proxy "$HB_PROXY_URL"` inside `bwrap` (`HTTP_PROXY`/`SSL_CERT_FILE`/`HB_PROXY_URL` auto-exported by Droid `HbSandbox`) | **0 extra schemas** | Live HTTP, GraphQL, WebSockets, multi-step scripts, and Browser A DOM/React testing with automatic scope/SSRF/rate/header/session/flow enforcement. |
| **Tier 2 — Single-Source `hb` CLI (`Execute` / `Script`)** | Surface-filtered `/opt/hb-tools/bin/hb` over `/run/hackbot/hb.sock` (`HB_CAP_TOKEN` + `HB_SURFACE`) + local offline tools (`rg`, `ast-grep`) | **0 extra schemas** | Structured state (`hb status`, `hb obs`, `hb fact`, `hb obj`, `hb session`, `hb evidence-index`), filing (`hb candidate`, `hb verdict`, `hb cvss`, `hb report lint`), and specialized primitives (`hb req`, `hb crawl`, `hb probe`, `hb sweep`, `hb race`, `hb desync`, `hb oob`, `hb js`, `hb jwt`, `hb proto`). |
| **Tier 3 — Host-Only (Unreachable by Agents)** | Host Python daemon only — never mounted or exposed in `bwrap` | **0 tokens** | Privileged / human-session operations: Browser B (`@opencode/browse` on `chromium-dumbass`), `OtpMailReader`, `bounty-targets-data` intake sync, 10-min auto-submit filer, `hb orchestrator`, `hb hq`. |

---

## 1.5 Exact Tier-0 Scope & Input Dataflow

No LLM gives Tier 0 its scope. The deterministic chain runs straight from Operator onboarding through SQLite:
1. **Operator Onboarding:** `hb intake sync` → `hb intake search` → `hb hq add-web --from-catalog <platform>:<slug>` (or explicit `--include` / `--exclude` / `--header`).
2. **SQLite `programs` + `targets` (`status='queued'`):** Stores approved `scope_json`, `required_headers_json`, and `policy_text` (checked by the Anti-AI ToS classifier before 1 active packet fires).
3. **Host `WebSurfaceDriver.prepare(target)` & `stage0.py`:**
   - Wildcard entries (`*.target.com`) → `subfinder` + passive `gau` → filtered through `ScopeChecker`.
   - Concrete hosts/URLs → `pd-httpx` → `.well-known`/`robots.txt`/OpenAPI, `soft404`, HTML forms, and `agent-browser` SPA capture.
   - Captured `.js`, `.js.map`, and `.wasm` assets → `.js.map` unpack + `wakaru` + `jsluice` + offline GraphQL AST + conditional `wasm-decompile` → materialized into `<shared>/site-repo/` + `surface-dossier.md` + `auto-signals.json` at `0` LLM tokens.

---

## 2. Exact Per-Tool Placement Matrix

| Tool / Primitive | Tier | Entrypoint | Why This Exact Placement |
|---|---|---|---|
| **`subfinder`, passive `gau`, `.well-known`/OpenAPI, HTML forms, Browser A SPA capture** | **Tier 0 (Host Auto)** | `stage0.py` / `hb stage0` | Runs deterministically from SQLite scope at `0` LLM tokens before Turn 1. |
| **`.js.map` unpack, `wakaru`, `jsluice`, Offline GraphQL AST, conditional `wasm-decompile`** | **Tier 0 (Host Auto)** | `site_repo.py` / `hb js` | Materializes `<shared>/site-repo/` automatically; `hb js` re-runs on demand for lazy chunks. |
| **`soft404`, Passive Created-ID Indexer, Auto-Signals, `X-HB-Delta`, `X-HB-Note`, Passive Workflow Stitching** | **Tier 0 (Host Auto)** | `WebScopeProxy` | 100% invisible on every request/response persisted by `WebScopeProxy`. Zero agent discipline required. |
| **Live HTTP / GraphQL / WebSockets & Browser A (`agent-browser`)** | **Tier 1 (Transparent Proxy)** | `curl`, `python3`, `agent-browser --proxy "$HB_PROXY_URL"` | Native scripting/browser ergonomics with physical scope/SSRF/rate/session/flow enforcement. |
| **Target State, Scope, Observations, Canaries & Sessions** | **Tier 2 (`hb` CLI)** | `hb status\|scope\|obs\|fact\|obj\|session\|evidence-index` | Single-source JSON CLI over `AF_UNIX` capability socket (`session import/set` hunter-only; read-only on judges). |
| **Candidate, Verdict, CVSS & Report Lint** | **Tier 2 (`hb` CLI)** | `hb candidate`, `hb verdict`, `hb cvss`, `hb report lint` | File-based Markdown/YAML inputs eliminate bash-escaping corruption and enforce authoritative scoring/linting. |
| **Multi-Actor Sweeps, Workflows, Races, Desync & OOB Canaries** | **Tier 2 (`hb` CLI)** | `hb sweep`, `hb probe`, `hb crawl`, `hb req`, `hb race`, `hb desync`, `hb oob` | Host-mediated `curl_cffi` (DNS-pinned Chrome TLS), bounded HTTP/2 race bursts (`<= 10`), bounded HTTP/1.1 & HTTP/2 framing diagnostics (`<= 2` probes), and encrypted `interactsh` OOB canaries. |
| **Offline Code/Body Inspection, JWT/JOSE & Protobuf** | **Tier 2 (Local CLI)** | `Read`/`Grep`/`Glob`, `rg`, `ast-grep`, `hb jwt`, `hb proto` | Zero extra tool schemas; niche crypto/protocol CLIs taught on demand in `bb-web-jwt-proto`. |
| **Browser B (`@opencode/browse`), `OtpMailReader`, Catalog Sync, Auto-Submit** | **Tier 3 (Host-Only)** | Host Python daemon | Hard security isolation — untrusted agents never touch operator bounty accounts, email, or filing controls. |

---

## 3. Uniform Non-Crippling Tool Policy (`restrictToolIds`)

Every Hackbot role receives the **full standard coding/CLI/file/search/script/structured-output toolset** (`BASE_CLI_TOOLS` in `src/hackbot/core/config.py`: `read-cli`, `edit-cli`, `create-cli`, `apply-patch-cli`, `grep_tool_cli`, `glob-search-cli`, `ls-cli`, `execute-cli`, `script-cli`, `wait-for-script-cli`, `skill`, `todo_write`, `structured-output-cli`, `tool-search-cli`, plus `web_search` on live roles):
- **Zero per-role tool crippling:** Judges (`verifier`, `jury`, `final_gate`) and offline analysts (`web_broad`) keep full file/search/execute/script capabilities; `bwrap` (`allowNetwork=False`) physically enforces offline isolation.
- **Minimal meaningful exclusions only:** `hackbot-airgap` excludes only host-breaking tools (`ask-user`, `fetch-url`, `search_sessions_cli`, `automation-*`, MCP).

---

## 4. Progressive Skill Matrix (`skills/bb-web-*/SKILL.md`)

Droid renders allowed skills as 1-line `name: <trigger>` entries in `<system-reminder>` (`description <= 200` chars) and loads the full `SKILL.md` only when invoked via `Skill`.

| Skill Name | Size Cap | Loaded When? | Roles Allowed | Focus |
|---|---:|---|---|---|
| **`bb-web-hunt`** *(Core)* | `<= 55` lines | Start of any live Web/API hunt | `cartographer`, `web_broad`, `web_deep` | Transparent `WebScopeProxy`, single-source `hb` CLI workflow (`parser-diff`, `authz-matrix`, `fk-graft`), multi-actor verification, immediate filing |
| **`bb-web-verify`** *(Core)* | `<= 55` lines | Verification & filing gates (inlined on `final_gate`) | `verifier`, `final_gate` | Triager kill checklist, `Judged by its Patch`, negative control proof (`hb oracle replay`), bot-CSRF state readback bar, authoritative `hb cvss`, `hb report lint` |
| **`bb-web-chain`** *(Core)* | `<= 55` lines | Chaining leaks/tokens/primitives or sweeping guard-holds | `web_deep`, `chainer` | `primitives.md`, Settled Target Ledger, `--chain-of`, sibling-endpoint/router/encoding sweeps |
| **`bb-web-graphql`** *(Micro)* | `<= 30` lines | `/graphql`, GraphQL AST ops, or Apollo/Relay clients | `web_broad`, `web_deep`, `chainer` | Offline GraphQL schema, `hb sweep fk-graft` on GraphQL variables, batching/alias & nested authz gaps |
| **`bb-web-oauth`** *(Micro)* | `<= 30` lines | OAuth2/OIDC/SSO/SAML, `.well-known/openid-configuration`, magic links | `web_deep`, `chainer` | `redirect_uri` chains, `state`/PKCE fixation, code/token reuse (`hb race`), cross-tenant SSO linking |
| **`bb-web-spa-xss`** *(Micro)* | `<= 30` lines | Decompiled JS/React bundles, `postMessage`, DOM sinks, feature flags | `web_broad`, `web_deep`, `chainer` | `ast-grep` on `site-repo/`, `agent-browser --proxy "$HB_PROXY_URL"`, `postMessage` origin bypass, client-only gates |
| **`bb-web-races-ssrf`** *(Micro)* | `<= 30` lines | Coupons/credits/invites/quotas or webhooks/URL-fetchers/PDF-exports | `web_deep`, `chainer` | `hb race` (`<= 10` HTTP/2 burst) and `hb oob` (`interactsh` allocate/poll) + impact-gating bare DNS pings |
| **`bb-web-jwt-proto`** *(Micro)* | `<= 30` lines | JWT/JWE tokens, gRPC-Web/Protobuf bodies, `.wasm` client crypto | `web_broad`, `web_deep`, `chainer` | `hb jwt inspect\|tamper` (`alg:none`, RS256→HS256, `kid`, `jku`), `hb proto decode`, `wasm-decompile` |
| **`bb-web-cache`** *(Micro)* | `<= 30` lines | Headers confirm a caching layer (`CF-Cache-Status`, `X-Cache`, `Age`, `Surrogate-Control`) | `web_deep` | `hb sweep --mode cache-poison` (clean follow-up must replay the canary or HIT), cache-deception path probes, `X-HB-Signals` cache signals |
| **`bb-web-realtime`** *(Micro)* | `<= 30` lines | HTTP `101` WebSocket upgrades, `text/event-stream` SSE, `ws://`/`wss://` routes | `web_deep` | WebSocket/SSE relayed through `WebScopeProxy` (frames + transcript in the flow, `ws_frames`), passive realtime signals, HAR capture |
| **`bb-web-desync`** *(Micro)* | `<= 30` lines | Reverse-proxy/CDN headers (`Via`, `CF-Ray`, `X-Amz-Cf-Id`, `X-Varnish`, `nginx`/`haproxy`/`envoy`) | `web_deep` | Bounded host-layer `hb desync` (`cl-te`, `te-cl`, `h2-cl`, `h2-te`) timing diagnostics with immutable `control_flow_id`/`probe_flow_id` evidence |

---

## External Check (Pass / Fail Criterion)

1. **Zero Drift & Budget Gate (`tests/test_spec_parity.py`):**
   - **PASS:** (a) All `skills/bb-web-*/SKILL.md` parse cleanly with `description <= 200` chars and `<= 55` (core) / `<= 30` (micro) lines; (b) `0` stale references to retired Droid `hb_*` wrappers or git worktrees survive across active specs or skills; (c) Turn-1 skill reminder footprint stays `< 1,000` tokens with `0` extra tool schemas.
   - **FAIL:** Any skill exceeding budget, any reintroduced dual wrapper surface, or any stale spec reference.
