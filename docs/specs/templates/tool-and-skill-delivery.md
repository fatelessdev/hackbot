# Tool Delivery & Progressive Skill Architecture (Droid-Native Placement Matrix)

> **Applies to:** Template 0 (all 7 variants — Variant 01 maps Tier 1 & Tier 2 onto `hb` CLI subcommands inside `Execute`; Variants 02–07 bind Tier 1 & Tier 2 natively into Droid's `ToolRegistry` + `Script` CodeMode + `ToolSearch`).  
> **Primary-Source Droid Mechanics Used:**
> - `droid/src/agent/requestAssembly.ts` (`CACHE_PIN_BLOCK_ID` prompt-cache prefix pinning)
> - `droid/src/agent/deferredTools.ts` (`ToolSearch` append-only deferred tools — ~2 tokens/tool until loaded, never invalidates Anthropic prompt cache)
> - `droid/src/repl/bridge.ts:249` (**1-turn binding law:** calling `tools.ToolSearch` in Script #1 makes the tool callable in Script #2 — therefore *every-turn* tools MUST NOT be deferred!)
> - `droid/src/skills/skillListingRenderer.ts:9,28-35` (**Skill trigger budget:** `1.5%` working token limit, rendered as 1-line `name: <front-loaded trigger>` until invoked via `Skill` tool)
> - `droid/src/sandbox/hackbotAirgapPolicy.ts:211` (Per-role `restrictToolIds` allowlist enforcement)

---

## 1. The 5-Tier Tool Placement Decision Tree

Every single Hackbot tool is assigned to **one exact delivery tier** based on call frequency, context cost, security boundary, and whether an LLM even needs to think about invoking it:

| Tier | Delivery Mechanism in Droid | Prompt Token Cost (Turn 1) | When to Use This Tier |
|---|---|---:|---|
| **Tier 0 — Host Automatic (Invisible)** | Runs deterministically on host (Stage 0 / passive gateway hook) — **0 tools exposed to LLM** | **0 tokens** | Deterministic steps needed on ~100% of targets whose results belong in `surface-dossier.md`, `site-repo/`, or response `signals[]`. Never waste LLM turns or tool slots on mechanical setup! |
| **Tier 1 — Always-Loaded Core Droid Tool (`deferred: false`)** | Registered in Droid `ToolRegistry`, cache-pinned via `CACHE_PIN_BLOCK_ID`, bound directly as `tools.hb_*` in `Script` CodeMode | **~150 tokens/tool** (~600 total) | Tools called on **nearly every turn** that benefit hugely from typed JS inputs/outputs, zero bash quoting, zero `bwrap`+Python fork overhead, and `image()` inspection. |
| **Tier 2 — Deferred Native Droid Tool (`deferred: true`)** | Listed by name only in `<system-reminder>`, loaded on demand via `ToolSearch` (append-only, cache-safe; 1-turn load lag) | **~2 tokens/tool** (~10 total) | **Situational live-target tools** used on ~10–40% of targets/turns that need structured params + gateway mediation (races, OOB, multi-actor sweeps, on-demand extra recon). |
| **Tier 3 — Offline CLI in `Execute` + Native File Tools** | Existing Droid `Read`/`Grep`/`Glob` + `Execute` (`bwrap`) taught ONLY inside the matching on-demand micro-skill | **0 tool tokens** | Local offline file inspection (`rg`, `ast-grep`) and niche offline crypto/protocol helpers (`hb jwt`, `hb proto`) used on `< 20%` of targets. Never wrap `rg`/`ast-grep` as custom tools! |
| **Tier 4 — Host-Only (Unreachable by Agents)** | Host Python daemon only — never mounted or exposed in `bwrap` or `ToolRegistry` | **0 tokens** | Privileged / human-session operations: Browser B (`@opencode/browse` on `chromium-dumbass`), `OtpMailReader`, `bounty-targets-data` intake sync, 10-min auto-submit filer. |

---

## 1.5 Exact Tier-0 Scope & Input Dataflow (Who Gives Tier 0 Its Scope & Links?)

No LLM gives Tier 0 its scope. The deterministic chain runs straight from Operator onboarding through SQLite:
1. **Operator Onboarding (Human picks the target once):**
   - Catalog target: `hb intake sync` → `hb intake search` → `hb hq add-web --from-catalog yeswehack:<slug>` (pulls `scope_in_json`, `scope_out_json`, exclusions automatically from `arkadiyt/bounty-targets-data`).
   - Private invite: `hb hq add-web --platform intigriti --include "*.target.com" --include "https://app.target.com" --exclude "status.target.com" --header "X-Intigriti-Username:..."`.
2. **SQLite `programs` + `targets` (`status='queued'`):** Stores approved `scope_in_json`, `scope_out_json`, `required_headers_json`, and `policy_text` (checked by the Anti-AI ToS classifier before 1 packet fires).
3. **Host `WebSurfaceDriver.prepare(target)` reads SQLite directly:**
   - Wildcard entries (`*.target.com`) → seed `subfinder` + passive `gau` → filter every discovered host through `ScopeChecker` (out-of-scope subdomains dropped immediately).
   - Concrete hosts/URLs (`https://app.target.com` + in-scope `subfinder`/`gau` hits) → feed `pd-httpx` → live base URLs feed `well-known`, `soft404`, `katana`, and `agent-browser` (pausing with `--headed` `handoff` if login/CAPTCHA is required).
   - Every `.js`, `.js.map`, and `.wasm` URL captured by `katana` / `agent-browser` HAR → feeds `.js.map` unpack + `wakaru` + `jsluice` + offline GraphQL AST + conditional `wasm-decompile` → materializes `shared/js/` (or `site-repo/`), `var/twins/<program>/`, and `evidence-index.json` + `unknowns[]` before any hunter turn starts.

---

## 1.6 How Models Know *When* and *How* to Use Each Tool Tier (Verified Against `droid/src/agent/deferredTools.ts:96-101,373`)

Reading Droid's actual source code exposed a critical contract:
- **Tier 1 (`deferred: false` — `hb_state`, `hb_finding`):** Droid automatically sends the **full tool name, full `description`, and full JSON/TypeScript parameter schema** on Turn 1 (both Direct mode and `Script` mode's `declare const tools`). The model sees *what* they do and *how* to call them immediately without needing a skill to explain basic syntax.
- **Tier 2 (`deferred: true` — behind `ToolSearch`):** Before loading, Droid lists deferred tools in `<system-reminder>` by **EXACT NAME ONLY — zero description!** And `deferredTools.ts:373` states: *"keywords match words in those names, not capabilities."* Once `ToolSearch` loads a tool, Droid immediately injects its full TypeScript declaration & description via `buildDeferredScriptToolReminder` (`bridge.ts:181`). Therefore, Hackbot enforces **three discovery rules** for Tier 2:
  1. **Self-describing, keyword-rich names** (never cryptic abbreviations):
     - `hb_sweep_authz_fk_workflow` *(not `hb_sweep`)*
     - `hb_race_burst` *(not `hb_race`)*
     - `hb_oob_canary` *(not `hb_oob`)*
     - `hb_js_decompile` *(not `hb_js`)*
  2. **Compact routing table in `bb-web-hunt` (loaded Turn 1):** Explicitly maps intent → exact deferred tool name (`authz/FK-graft/workflow -> hb_sweep_authz_fk_workflow`, `race/TOCTOU -> hb_race_burst`, `blind SSRF/XSS/XXE -> hb_oob_canary`, `lazy JS/WASM chunk -> hb_js_decompile`).
  3. **Micro-skill triggers (`bb-web-races-ssrf`, `bb-web-graphql`, etc.):** Each 1-line `<system-reminder>` trigger activates on stack cues and names the exact Tier-2 tool to load.
- **Tier 3 (`Execute` native HTTP/Browser + offline CLIs — `curl`, `python3`, `agent-browser --proxy "$HB_PROXY_URL"`, `rg`, `ast-grep`, `hb jwt`, `hb proto`):** Droid auto-exports `HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE`/`HB_PROXY_URL` inside `bwrap` (`WebScopeProxy`) so native HTTP and Browser A need zero custom RPC wrappers; `hb jwt` and `hb proto` are taught explicitly inside the 30-line `bb-web-jwt-proto` micro-skill (0 tokens until JWT/Protobuf appears in traffic!).

---

## 2. Exact Per-Tool Placement Matrix (Every Tool Accounted For)

| Tool / Primitive | Primary Tier | Secondary / On-Demand Fallback | Why This Exact Placement (No Waste, No Friction) |
|---|---|---|---|
| **`subfinder`, passive `gau`, curated `.well-known`/OpenAPI, Browser A SPA capture** | **Tier 0 (Host Auto — `stage0.py`)** | `hb stage0` | Stage 0 runs deterministically from SQLite `scope_in_json` at 0 LLM tokens before Turn 1. Retired `_op_recon` / `hb_recon_js_subdomains` removed. |
| **`.js.map` unpack, `wakaru`, `jsluice`, Offline GraphQL AST, conditional `wasm-decompile`** | **Tier 0 (Host Auto — `stage0.py`)** | **Tier 2 (`hb_js_decompile`, deferred)** | Stage 0 mirrors + decompiles + indexes bundles into `shared/js/` (or `site-repo/`) with `evidence-index.json` + `unknowns[]`. `hb_js_decompile` re-runs on demand if a new lazy chunk appears mid-hunt. |
| **`soft404` calibration, Passive Created-ID Indexer, Gateway Auto-Signals, `elapsed_ms`, Passive Workflow Stitching** | **Tier 0 (Host Auto — `WebScopeProxy`)** | — | 100% invisible on every request/response persisted by `WebScopeProxy` (`signals[]`, `auto_ids[]`, `elapsed_ms`, `X-HB-Flow-Id`). Zero agent discipline required! |
| **Live HTTP / GraphQL / WebSockets (`curl`, `python3` `httpx`/`requests`/`curl_cffi`) & Browser A (`agent-browser --proxy "$HB_PROXY_URL"`)** | **Tier 3 (Native `Execute` through transparent `WebScopeProxy`)** | — | Auto-exported `HTTP_PROXY`/`SSL_CERT_FILE`/`HB_PROXY_URL` via v8 Droid `HbSandbox`. Zero wrapper RPC friction, native scripting/browser ergonomics, full scope/rate/header/flow guarantees. Retired `hb_http` & `hb_browse` deleted! |
| **Target State, Scope, Observations, Canaries & Sessions (`status`, `scope`, `obs_get`, `obs_list`, `fact_*`, `obj_*`, `session_set`, `session_check`, `session_list`, `evidence_index`)** | **Tier 1 (`hb_state`, always)** | `hb obs`/`hb fact`/`hb obj`/`hb session`/`hb scope` CLI | Lightweight read/write state, actor session binding, & recorded-flow reader called across all roles (`session_set` hunter-only; read-only ops everywhere). |
| **Candidate & Verdict Submission (`candidate_add`, `candidate_amend`, `verdict_set`)** | **Tier 1 (`hb_finding`, always)** | File-based `hb candidate add <file.md>` (Variant 01) | Eliminates bash escaping corruptions; schema-validated inputs + `StructuredOutput` on judges. |
| **Multi-Actor Sweeps (`authz_matrix`, `fk_graft`, `workflow` Add-On A, `error_precedence`)** | **Tier 2 (`hb_sweep_authz_fk_workflow`, deferred)** | `hb sweep` CLI | Called selectively once workflows & `actor_objects` exist; self-describing name + `bb-web-hunt` routing cue → 1 `ToolSearch` load unlocks full typed schema. |
| **Bounded HTTP/2 Race Burst (`<= 10` reqs, `< 25 ms`)** | **Tier 2 (`hb_race_burst`, deferred)** | `hb race` CLI | Situational (coupons, invites, credits, OAuth code reuse, role limits — ~15–25% of targets). Self-describing name + `bb-web-races-ssrf` trigger. |
| **OOB Canaries (`interactsh-client`: allocate & poll)** | **Tier 2 (`hb_oob_canary`, deferred)** | `hb oob` CLI | Situational (webhooks, URL fetchers, PDF/HTML renderers, XML/blind XSS — ~20–30% of targets). Self-describing name + `bb-web-races-ssrf` trigger. |
| **Offline Code / Body Inspection (`rg`, `ast-grep` `sg`)** | **Tier 3 (Native `Read`/`Grep`/`Glob` + `Execute`)** | — | Droid ALREADY has world-class `Read`/`Grep`/`Glob`/`Execute` tools; `ast-grep` runs cleanly inside `bwrap` on `shared/js/` / `site-repo/` with 0 extra tool schemas. |
| **JWT / JOSE Tamper (`pyjwt`+`cryptography`) & Protobuf Decode (`blackboxprotobuf`)** | **Tier 3 (`hb jwt` / `hb proto` CLI inside `Execute`)** | Taught ONLY in `bb-web-jwt-proto` micro-skill | Niche (`< 20%` of targets) and 100% offline; keeping them as CLI subcommands inside a 30-line micro-skill costs **0 tool tokens** when unused and **0 `ToolSearch` lag** when the micro-skill loads! |
| **Browser B (`@opencode/browse`), `OtpMailReader`, `bounty-targets-data` sync, 10-min Filer** | **Tier 4 (Host-Only)** | — | Hard security isolation — untrusted hunting agents must NEVER touch operator bounty accounts, Gmail, or filing controls. |

---

## 3. Uniform Non-Crippling Tool Policy (`restrictToolIds` — Updated v8)

Every Hackbot role receives the **full standard coding/CLI/file/search/script/structured-output toolset** (`BASE_CLI_TOOLS` in `src/hackbot/core/config.py`: `read-cli`, `edit-cli`, `create-cli`, `apply-patch-cli`, `grep_tool_cli`, `glob-search-cli`, `ls-cli`, `execute-cli`, `script-cli`, `wait-for-script-cli`, `skill`, `todo_write`, `structured-output-cli`, `tool-search-cli`, plus `web_search` on live roles) **plus**, on web/mobile roles (`enable_native_web_tools=True`), the **6 live native Droid CodeMode `hb_*` tools**:

- **No per-role tool crippling:** Judges (`verifier`, `jury`, `final_gate`) and offline analysts (`web_broad` in Variant 06) keep full `Execute`/`Read`/`Edit`/`Create`/`Grep`/`Glob`/`LS` access plus offline native CodeMode tools (`hb-state`, `hb-finding`, `hb-js-decompile`).
- **Live web roles (`cartographer`, `web_deep`, `verifier`, `chainer`, live `web_broad`):** Receive all 6 native CodeMode tools (`hb-state`, `hb-finding`, `hb-js-decompile`, `hb-sweep-authz-fk-workflow`, `hb-race-burst`, `hb-oob-canary`) alongside native auto-proxied `curl`/`python3`/`agent-browser --proxy "$HB_PROXY_URL"` via `WebScopeProxy`.
- **Minimal meaningful exclusions only:** `hackbot-airgap` keeps out the 4 host-breaking tools (`ask-user`, `fetch-url`, `search_sessions_cli`, `automation-*` + MCP); `bwrap` (`allowNetwork=False`) physically enforces offline roles (`final_gate`, `jury`, Variant 06 `web_broad`, code `prover`/`checker`) with `web_search` and live-network `hb-*` tools (`hb-sweep-authz-fk-workflow`, `hb-race-burst`, `hb-oob-canary`) omitted only for offline roles. `code`/`web3` roles and Variant 01 CLI control pass `enable_native_web_tools=False` so web tools never pollute their context.

---

## 4. Progressive Skill Matrix (Core vs. On-Demand Micro-Skills vs. Rely on Model Priors)

Droid renders every allowed skill as a 1-line `name: <trigger>` in `<system-reminder>` and injects the full `SKILL.md` **only** when the agent calls `Skill({ skill: "..." })`.

### Golden Rule of What Goes IN vs. STAYS OUT of Skills
- **STAYS OUT (Rely on Frontier Model Priors!):** Textbook OWASP Top 10 definitions, how HTTP/cookies/CORS/SQL/XSS/OAuth work in general, generic "be thorough" pep talks. (Frontier models already know this better than any 400-line prompt — writing it bloats context and degrades reasoning.)
- **GOES IN (What Models Cannot Know Without Us):**
  1. Exact **local Hackbot workflow & proof bar** (canary read-back, negative control, `flow_id`/`oob_hit_id`, `EMPTY_200_NOOP`, `elapsed_ms`, `unknowns[]`, when to call `hb browse handoff`).
  2. **Non-obvious high-payout modern checklists** (error-precedence differentials, nested GraphQL/JSON FK-grafting, dark-launch feature-flag unlocking, HTTP-200 silent no-ops, OAuth `redirect_uri` + Open Redirect chaining).
  3. **Exact trigger-to-tool routing** (e.g., *"when you see a JWT, run `hb jwt inspect`"* or *"when you see a multi-step checkout/invite, load `hb_sweep_authz_fk_workflow` and run `workflow`"*).
  4. **Triager rejection discipline** (`Judged by its Patch`, observed-impact CVSS 3.1, platform N/A exclusions).

### Complete Skill Catalog (`allowedSkills` Per Role)

| Skill Name | Size Cap | Loaded When? (Exact 1-Line Trigger in `<system-reminder>`) | Roles Allowed | Tools It Teaches / Pairs With |
|---|---:|---|---|---|
| **`bb-web-hunt`** *(Core)* | `<= 55` lines | Always activated at start of any live Web/API hunt (`cartographer`, `web_broad`, `web_deep`) | `cartographer`, `web_broad`, `web_deep` | Transparent `WebScopeProxy` (`curl`/`python3`/`agent-browser`), `hb_state`, `hb_finding`, `hb_sweep_authz_fk_workflow`, `hb_race_burst`, `hb_oob_canary`, `hb_js_decompile`, `elapsed_ms`, `unknowns[]` |
| **`bb-web-verify`** *(Core)* | `<= 55` lines | Always activated on verification & filing gates | `verifier`, `final_gate` | Triager Kill Checklist, `Judged by its Patch`, negative control proof, observed-impact CVSS 3.1, `primitive_summary` (`NULL` on fake drops), `StructuredOutput` |
| **`bb-web-chain`** *(Core)* | `<= 55` lines | *"Activate when chaining discovered leaks, tokens, roles, or primitives into deeper multi-step impact, or sweeping guard-holds sibling endpoints."* | `web_deep`, `chainer` | Inline `<shared>/primitives.md` + Settled Target Ledger (`primitive_summary != NULL`), `--chain-of`, `guard-holds` sibling-endpoint sweep (`v1`/`v2`/GraphQL/batch/export/mobile) |
| **`bb-web-graphql`** *(Micro)* | `<= 30` lines | *"Activate when target exposes `/graphql`, GraphQL AST ops in dossier, or Apollo/Relay client queries."* | `web_broad`, `web_deep`, `chainer` | Offline GraphQL AST schema, `hb_sweep_authz_fk_workflow(fk_graft)` on GraphQL variables, batching/alias rate-bypass, nested authz gaps |
| **`bb-web-oauth`** *(Micro)* | `<= 30` lines | *"Activate when target uses OAuth2/OIDC/SSO/SAML, `/.well-known/openid-configuration`, or magic-link/invite auth."* | `web_deep`, `chainer` | `redirect_uri` lax prefix + Open Redirect chain, `state`/PKCE fixation, token/code reuse (`hb_race_burst`), cross-tenant SSO email linking |
| **`bb-web-spa-xss`** *(Micro)* | `<= 30` lines | *"Activate when auditing decompiled JS/React bundles, `postMessage`, DOM sinks, dark-launch feature flags, or WebMCP."* | `web_broad`, `web_deep`, `chainer` | `ast-grep` on decompiled JS, `agent-browser --proxy "$HB_PROXY_URL"` (`eval`, `react`, `console`, `screenshot`, `webmcp`), `postMessage` origin bypass, client-only permission gates |
| **`bb-web-races-ssrf`** *(Micro)* | `<= 30` lines | *"Activate when target has coupons/credits/invites/quotas (race) or webhooks/URL-fetchers/PDF-export/imports (SSRF/OOB)."* | `web_deep`, `chainer` | Triggers `ToolSearch` for `hb_race_burst` (`<= 10` HTTP/2 burst) and `hb_oob_canary` (`interactsh` allocate/poll) + impact-gating bare DNS pings |
| **`bb-web-jwt-proto`** *(Micro)* | `<= 30` lines | *"Activate when traffic carries JWT/JWE tokens, gRPC-Web/Protobuf bodies, or `.wasm` client auth/crypto modules."* | `web_broad`, `web_deep`, `chainer` | Teaches Tier-3 offline CLIs `hb jwt inspect\|tamper` (`alg:none`, RS256→HS256, `kid`, `jku`), `hb proto decode`, and reading `wasm-decompile` output |

**Measured Turn-1 Skill Reminder Footprint for `web_deep`:** `6` lines (`1` core + `5` micro-skills) = **794 chars (~198 tokens)**!
**Measured Turn-1 Tool Schema Footprint for `web_deep`:** `2` core `hb_*` tools (`hb_state`, `hb_finding`) + `4` deferred names (~15 tokens) — well under `1,000` tokens total, 100% prompt-cache pinned!

---

## External Check (Pass / Fail Criterion)

Verify this placement matrix empirically before locking Ultimate v8 (measured directly from Droid session telemetry / request logs on the 8-target local Docker benchmark):
1. **Context Footprint Check:** Total Turn-1 Hackbot tool + skill overhead on `web_deep` MUST measure **`<= 1,000` tokens**, with **0** Anthropic prompt-cache prefix invalidations when loading deferred tools (`ToolSearch`) or activating micro-skills (`Skill`).
2. **Activation & Routing Precision Check:**
   - On Lab 3 (OAuth), Lab 4 (Webpack SPA), Lab 5 (TOCTOU Race), and Lab 6 (Blind SSRF + JWT), `web_deep` / `web_broad` activates the matching micro-skill (`bb-web-oauth`, `bb-web-spa-xss`, `bb-web-races-ssrf`, `bb-web-jwt-proto`) and loads the matching deferred tool (`hb_race_burst`, `hb_oob_canary`, `hb_sweep_authz_fk_workflow`, `hb_js_decompile`) in **`>= 80%`** of runs without manual prompting.
   - Stage 0 (`stage0.py`) discovers and decompiles Lab 4's Webpack bundle solely from SQLite `scope_in_json` (`0` LLM tokens, `0` probes outside scope).
   - On targets *without* races, OOB, GraphQL, or JWT/Protobuf, **0** unnecessary `ToolSearch` or micro-skill activations fire.
   - Role isolation check: offline roles (`final_gate`, `jury`, Variant 06 offline `web_broad`) receive only offline `hb-state`, `hb-finding`, `hb-js-decompile` and have **0** access to live-network `hb-race-burst`, `hb-oob-canary`, `hb-sweep-authz-fk-workflow`, or `web_search` (`restrictToolIds` rejects any call).
- **FAIL:** Any core tool placed in Tier 2 causing `> 1` wasted `ToolSearch` turn on every target, any micro-skill failing to trigger on its matching lab (`< 50%` activation → rewrite its 1-line front-loaded trigger!), or Turn-1 tool+skill overhead exceeding `1,500` tokens.
