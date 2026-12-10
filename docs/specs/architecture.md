# Hackbot Master Architecture — v8 (Web / API / Mobile-Ready + Preserved Code Engine)

> **Status:** **Hackbot v8 (Locked Architecture).** Modularizes Hackbot into a surface-agnostic kernel plus strictly isolated `SurfaceDriver` plugins (`surfaces/code/`, `surfaces/web/`, `surfaces/mobile/`). Preserves the complete v7.2 raw-codebase engine (`surfaces/code/`) untouched while shifting primary active development to **live Web, SPA, and API bug bounty hunting** (YesWeHack, Intigriti, HackerOne, Bugcrowd) on a 3-stage stateful pipeline, and fully specifies the **Mobile/APK** surface (`surfaces/mobile/`) for clean Phase 2 plug-in.
> **Decisions:** `ADR-0014` through `ADR-0017` in [`adrs.md`](adrs.md). Full historical audit: [`../plans/architecture-audit-and-web-pivot.md`](../plans/architecture-audit-and-web-pivot.md).
> **Target Runtime:** Barebones Arch Linux (Ryzen 5 5600H, 16 GB RAM + 16 GB swap, btrfs `/home`, **\$0 cloud spend until Bounty #1**), `/run/hackbot/hb.sock` (`0600`), Zeron `daemon-v2`, Zeron Desktop (`zgx`) & Mobile App.
> **Prompts:** [`prompts-web.md`](prompts-web.md) (`web`), [`prompts-mobile.md`](prompts-mobile.md) (`mobile`, Phase 2), [`prompts.md`](prompts.md) (`code`/`web3`, preserved).

---

## 1. System Topology & Strict Modular Separation (`ADR-0014`)

Hackbot is **one modularized monorepo** with a hard architectural wall between the **Surface-Agnostic Kernel** and **Surface Drivers**:

```mermaid
flowchart TB
    OP["Operator: Zeron Desktop (zgx), Mobile App, Discord"] --> HQ["Hackbot HQ (Luau Plugin + hb hq)"]
    CAT["arkadiyt/bounty-targets-data (GitHub JSONs, $0)\nYesWeHack | Intigriti | H1 | Bugcrowd"] -->|"hb intake sync"| CTRL
    HQ --> CTRL["Shared Kernel (0 surface imports)\ncore/ | gateway/server.py | runtime/orchestrator.py | gate.py"]
    CTRL --> DB[("SQLite WAL v8 + facts_fts + sidecars")]
    CTRL --> REG{"SurfaceDriver Registry"}
    REG -->|"surface_type = web (PRIMARY)"| SWEB["surfaces/web/\n3-Stage Stateful Pipeline\nPlaywright Browser A | curl_cffi | FK-Graft | race | oob | js"]
    REG -->|"surface_type = mobile (SPEC NOW / PHASE 2)"| SMOB["surfaces/mobile/\njadx Unpack -> Manifest/DeepLink/WebView/Endpoints\nHands API endpoints straight into surfaces/web/"]
    REG -->|"surface_type = code | web3 (FROZEN v7.2)"| SCODE["surfaces/code/\n4-Stage Blind Code Pipeline\nworkcopy | buildrunner | seeds | coverage"]
    SWEB & SMOB & SCODE -->|"AF_UNIX /run/hackbot/hb.sock\n+ HB_CAP_TOKEN + HB_SURFACE"| GW["hackbot.gateway (Host Trust Boundary)"]
    GW -->|"Browser A (agent-browser, isolated sessions)"| BA["Isolated Chromium: hb-user-a / hb-user-b / hb-admin\n--allowed-domains + --headers | unredacted HAR + HttpOnly cookies"]
    GW -->|"Active HTTP / FK-Graft / Race"| NET["Host curl_cffi (Chrome TLS, DNS pin, SSRF/WAF guard)"]
    GW -->|"OOB Canaries"| OOB["Host interactsh-client (free oast.* / configurable)"]
    HQ -->|"Cleared report + 10m window\n(or human click)"| BB["Browser B (@opencode/browse -> chromium-dumbass)\nHost-Only Report Filing + Email OTP + Human Handoff"]
```

### 1.1 Four Mechanical Walls Against Agent Confusion
Agents never see tools, skills, or instructions belonging to another surface:
1. **Surface-Filtered `hb` CLI & Uniform Tool Policy:** Every `HB_CAP_TOKEN` resolves to `(run_id, target_id, surface_type, role)` on the host, and `HB_SURFACE` is exported into `bwrap`. A `web` agent running `hb --help` never sees `hb build`, `hb static`, `hb prior`, or `work_path`; a `code` agent never sees `hb sweep`, `hb race`, `hb oob`, `hb js`, `hb jwt`, or `hb proto`. Every Droid role receives the full standard coding/CLI/file/search/script/structured-output toolset (`BASE_CLI_TOOLS`) while `hackbot-airgap` excludes only host-breaking tools (`ask-user`, `fetch-url`, `search_sessions_cli`, `automation-*`, MCP) and `bwrap` (`allowNetwork=True/False`) enforces network boundaries physically.
2. **Surface-Prefixed `allowedSkills` (Native Progressive Disclosure):**
   - `web`: core `bb-web-hunt`, `bb-web-verify`, `bb-web-chain` (`<= 55` lines each) + tiny on-demand micro-skills (`bb-web-graphql`, `bb-web-oauth`, `bb-web-spa-xss`, `bb-web-races-ssrf`, `<= 30` lines each) loaded natively via Daemon's `skill` tool only when the target uses that stack.
   - `mobile` (Phase 2): `bb-mobile-apk` + `bb-web-*`.
   - `code`/`web3` (frozen v7.2): `bb-code-scout`, `bb-code-prove`, `bb-code-check`, `bb-domain-web3`.
3. **Separate Runtime Prompts:** `prompts-web.md`, `prompts-mobile.md`, and `prompts.md` (code).
4. **Surface-Neutral `daemon-v2/profile.ts`:** Contains only generic Workstream mechanics (`SpawnAgent`, `SendMessage`, `ListAgents`, `ArchiveAgent`, Droid loops, no SE/PR/Ledger prose). Zero hardcoded `cargo`, `repro_cmd`, `git`, or `hb claim` instructions live inside Daemon.

### 1.2 Architectural Boundary Test (Zero Drift Guarantee)
`tests/test_architecture_boundaries.py` parses every `.py` file under `src/hackbot/` with Python `ast` and fails CI if:
- `core/`, `gateway/`, or `runtime/` directly imports `surfaces.code`, `surfaces.web`, or `surfaces.mobile` (must route through `surfaces.registry`).
- `surfaces/code/` imports `surfaces/web/` or `surfaces/mobile/`.
- `surfaces/web/` imports `surfaces/code/`.

---

## 2. Live Web / SPA / API Pipeline (Cartographer → Focused Frontier Hunt → Cross-Family Gate, `ADR-0015`)

Why `web` uses a **warm-dossier, focused-specialist pipeline** instead of `v7.2`'s 16-subagent Flash swarm + 4-stage blind code pipeline:
- **Live web is rate-limited (`<= 0.8 RPS/host`), not token-limited:** 16 subagents cannot send requests faster; they just fight over the rate limiter, collide on shared sessions, and shatter multi-step workflow context (the exact root cause of `r1`'s `M2`/`M9`/`M11` misses).
- **Discovery is Frontier-limited, not janitor-limited:** Using Opus 4.8 and Neon *only* to reject Flash slop misses the deep business-logic, OAuth, GraphQL, and chaining bugs that actually pay bounties. Giving Opus 4.8 a warm, pre-mapped dossier lets it spend 100% of its tokens on high-IQ attacks with zero recon waste.
- **Stateful live servers + cross-family independence:** You cannot `cp --reflink` a live SaaS server; hunters prove inline with unforgeable gateway `flow_id`s and Gateway Auto-Signals (`CANARY_LEAK`, `EMPTY_200_NOOP`), and **no model ever final-gates its own work** (Flash leads → Opus Verifier/Chainer → Neon; Opus Deep Hunter/Chainer leads → Fresh Neon Gate).

```mermaid
flowchart TD
    ADD["Target onboarded (hb intake sync / hb hq add-web)\nAnti-AI ToS check + Scope Hash + Optional Human Login Handoff"] --> S0["Stage 0: Deterministic Host Setup + 1 Fast Cartographer\n(DeepSeek/MiMo, scriptMode=on, ~10-15 min, 0 Frontier quota)\nMaps hosts/JS/GraphQL, logs in user_a/user_b, seeds actor_objects\nWrites <=250-line warm surface-dossier.md"]
    S0 --> PA["Stage 1 — Plane A: Fast Broad & Offline JS/SPA Specialist\n(DeepSeek/MiMo, scriptMode=on, 0 RPS on mirrored JS)\nDOM-XSS, postMessage, flag unlocking, broad sweeps"]
    S0 --> PB["Stage 1 — Plane B: Opus 4.8 Deep Logic, Auth & Chain Hunter\n(Direct mode inside bwrap; reads warm surface-dossier.md Turn 1!)\nAuth/OAuth/SSO, billing/invites/FK-graft, GraphQL, races, live chains"]
    PA -->|"Markdown file candidate\nhb candidate add cand.md\n+ VERIFIED(flow_id) primitives"| P2A["Stage 2 — Pass A: Opus 4.8 Adversarial Verifier\n(Fresh chat inside bwrap; skeptical triager)\nAudits raw gateway flows/OOB/signals + policy + CVSS\nStamps primitive_summary (real) or NULL (fake)"]
    PB -->|"Proved finding + Draft Report\n(gateway flow_ids/OOB/artifacts)"| S3["Stage 3: Neon Final Filing Gate (Fresh chat per finding)\n100% cross-family check (Google audits Anthropic/DeepSeek)\nPolicy/exclusions/CVSS sanity -> --file approve | hold"]
    P2A -->|"Proved + Draft Report"| S3
    P2A -->|"Real failed/unproved primitives"| LEDGER[("Settled Target Ledger")]
    PB -->|"Parked VERIFIED primitives + guard-holds"| LEDGER
    S3 -->|"SUBMIT_APPROVED -> HQ + 10m timer\nHOLD -> Operator review"| HQ["Hackbot HQ / Browser B Filing"]
    LEDGER -->|"Stage 1 + Pass A settled AND >=2 primitives or >=1 guard-holds"| P2B["Stage 2 — Pass B: Opus 4.8 Fresh Chainer\n(Fresh stateless chat, attacker mode)\nChains proved + real failed/parked primitives\nSweeps guard-holds sibling endpoints"]
    P2B -->|"New chain/variant proved"| S3
    P2B -->|"0 chains found AND >= 3 real primitives?"| NEON_IDEATE["Optional 1-Turn Read-Only Neon Chain Ideation\n(<= 3 concrete chain hypotheses -> Opus 4.8 tests live)"]
    NEON_IDEATE -->|"Opus proves"| S3
    NEON_IDEATE -->|"None proved"| DONE["Target Done"]
    P2B -->|"Done"| DONE
```

### 2.1 Stage 0 — Deterministic Host Setup + 1 Fast Cartographer (`cartographer`)
- **Model & Mode:** Fast cheap model (DeepSeek V4.1 Flash / MiMo V2.6 Flash) with **`scriptMode: "on"`** (CodeMode). **Zero** Opus/Neon quota spent here.
- **Job (~10–15 min):** Deterministic host Stage 0 (`stage0.py`, `0` LLM tokens) runs passive `subfinder`/`gau`, curated `.well-known`/OpenAPI probes, Browser A (`agent-browser`) SPA load, JS/sourcemap mirror + `wakaru`/`jsluice`/GraphQL extraction, and `soft404` calibration. The Cartographer walks primary user journeys through `WebScopeProxy`, seeds `user_a`/`user_b` `actor_objects` with unique canaries, runs baseline `authz-matrix` / `fk-graft`, files any obvious instant hits, and writes ONE concise **`shared/surface-dossier.md` (`<= 250` lines)** summarizing auth architecture, roles, API domains, GraphQL ops, JS flags/sinks, object IDs, and odd observations.

### 2.2 Stage 1 — Focused Depth Specialists (Max 2–3 Non-Overlapping Planes)
Instead of a 16-agent swarm fighting over `0.8 RPS`, Stage 1 launches **2 focused specialists** (plus at most 1 extra specialist on huge multi-host targets) directly on the warm `surface-dossier.md`:
- **Plane A — Fast Broad & Offline JS/SPA Specialist (`web_broad`, `scriptMode: "on"`):** Audits mirrored JS offline (`0 RPS`), unlocks feature flags, tests DOM-XSS/`postMessage`/CORS/open-redirects/secondary endpoints, proves inline via gateway `flow_id`s, and parks 1-line `VERIFIED(flow_id)` primitives in `shared/primitives.md`.
- **Plane B — Opus 4.8 Deep Logic, Auth & Chain Hunter (`web_deep`, Direct mode inside `bwrap`):** Starts on Turn 1 with the warm dossier, live sessions, and seeded `actor_objects`. Hunts the 3–5 highest-EV seams (Auth/OAuth/SSO/Session transitions, multi-tenant business logic/billing/invites/FK-grafting, GraphQL nesting/batching, races, blind SSRF, and cross-primitive chains). Because it writes a verified report with gateway `flow_id`s/`oob_hit_id`s, its proved findings go straight to **Stage 3 (Neon Fresh Final Gate)** — preserving strict cross-family separation (Google audits Anthropic!).
- **Universal Rules:** File candidates cleanly via Markdown/YAML-frontmatter files (`hb candidate add scratch/cand-1.md`, zero shell-quoting corruption). Mid-run drops stay hidden from hunters (`after-r1` §1). Gateway returns compact 8-line response cards (`body_file` on disk) + automatic `signals[]` (`CANARY_LEAK`, `EMPTY_200_NOOP`, `CORS_REFLECTS_ORIGIN`, etc.).

### 2.3 Stage 2 — Pass A (Opus 4.8 Adversarial Verifier) & Pass B (Opus 4.8 Fresh Chainer)
- **Pass A (`verifier`, Opus 4.8 fresh chat inside `bwrap`):** Skeptical triager auditing all Stage 0 / Plane A (`Flash`) candidates (never self-verifying Plane B). Checks unforgeable gateway `flow_id`s/`oob_hit_id`s/screenshots, negative controls, `Judged by its Patch`, policy exclusions, and observed-impact CVSS 3.1 (replaying at most once if safe/idempotent). Stamps nullable 1-line `verdicts.primitive_summary` on real failed/sub-bar/`guard-holds`/`duplicate`/`unproved` leads (`NULL` on hallucinated drops).
- **Pass B (`chainer`, Opus 4.8 fresh stateless chat inside `bwrap`):** Runs once Stage 1 + Pass A settle **only if** the Settled Target Ledger (`<= 150` lines) has `>= 2` real primitives or `>= 1` `guard-holds` pattern (skipped on dry targets to save quota). Chains proved + real failed/parked primitives (`--chain-of`) and sweeps `guard-holds` sibling endpoints (`v1`/`v2`/`mobile`/GraphQL/batch/export).
- **Optional 1-Turn Read-Only Neon Ideation:** Triggered *only* if Pass B finds `0` chains despite `>= 3` real primitives; Neon suggests up to 3 concrete hypotheses from the ledger (no live probing), and Opus 4.8 proves them inside `bwrap` before Stage 3.

### 2.4 Stage 3 — Neon Final Filing Gate (Fresh Chat Per Finding)
- Runs as a **fresh Antigravity session per proved candidate** (100% cross-family check across every single Plane A, Plane B, and Pass B finding; prevents cumulative safety-filter trips and cross-candidate bias).
- Audits the draft report, raw gateway flow excerpts, OOB/screenshot proofs, program policy/exclusions, `Judged by its Patch`, and CVSS band.
- Records final redacted report via `hb verdict <N> scratch/verdict-<N>.md` (`--file approve` → `SUBMIT_APPROVED` or `--file hold` → `HOLD`).
- Lands in **Hackbot HQ** + Discord. Human click wins immediately; if `auto_submit` is ON in HQ and 10 minutes pass without Operator reply (on H1/Bugcrowd/Intigriti/YesWeHack), Browser B (`@opencode/browse` on `chromium-dumbass`) files it, pausing immediately (`captcha_paused`) on any CAPTCHA/2FA/login wall.

---

## 3. Browser Isolation, `$0` Home-IP Rate Policy & Web Offensive Primitives (`ADR-0016`)

### 3.1 Strict Two-Browser Isolation (Verified Against Real Host Binaries)
Primary-source audit of `/home/fate1ess/.local/bin/browse` (`v0.1.5`) confirmed that `browse network` unconditionally replaces all cookies, `Authorization`, and tokens with `[redacted]` and omits `.js`/HTML bodies, while `browse tabs --allowedOrigins` guards top-level navigations only. Conversely, auditing Droid's bundled **`agent-browser`** (`/home/fate1ess/Projects/daemon/droid/src/generated/agent-browser/agent-browser`) verified that it natively provides unredacted HAR capture, `HttpOnly` cookie export, origin-scoped `--headers`, `--allowed-domains` (with WebRTC & Worker fail-closed containment), `--init-script`, React fiber inspection, WebMCP discovery, annotated screenshots, and video recording. Therefore:

| Browser | Runtime Driver | Profiles & Credentials | Exact Capabilities & Guardrails |
|---|---|---|---|
| **Browser A (Untrusted Target Testing)** | **Droid `agent-browser` (Stage 0 host capture + live native execution through `WebScopeProxy`)** (staged to `/opt/hb-tools/bin/agent-browser`) | Isolated per-actor sessions (`--session hb-<tid>-<actor>`). **Zero** personal/bounty/Gmail logins. | • Host Stage-0 (`stage0.py`) captures unredacted HAR/DOM/JS artifacts via `BrowserABroker`, and live web agents run `agent-browser --proxy "$HB_PROXY_URL"` directly through `WebScopeProxy` (`HTTP_PROXY`/`SSL_CERT_FILE` auto-exported by v8 Droid).<br>• `WebScopeProxy` enforces fail-closed `ScopeChecker`, DNS/RFC1918/metadata (`169.254.169.254`) guards, safe-harbor `required_headers_json`, optional `X-HB-Actor` session injection, `<= 0.8 RPS/host` + WAF freeze, and immutable `X-HB-Flow-Id` recording into SQLite `observations` + `flows/*.json.gz`.<br>• Supports `snapshot -i` (`@eN` refs), `click`/`fill`/`type`/`press`/`select`/`upload`/`batch`, `eval`, `console`, `errors`, `screenshot`, `record`, React inspection, and `--headed` human login/CAPTCHA/2FA/SSO handoff (never bypasses CAPTCHAs or 2FA!). |
| **Browser B (Platform Filing & Email OTP Only)** | **Host `/home/fate1ess/.local/bin/browse`** (`@opencode/browse`) — **host-only**, never reachable by hunting agents | Dedicated operator bounty/email profile (`chromium-dumbass` / `bounty-chrome`). | • Used exclusively by `BountyChromeSubmitter` (staging/submitting cleared reports via `browse`, halting immediately on CAPTCHA/2FA via `handoff` → `captcha_paused`) and host-side OTP extraction (`OtpMailReader` `imaplib` primary + `browse` Gmail fallback). |

### 3.2 `$0` Home-IP Rate & Transparent Proxy Policy
Until Bounty #1 funds a `\$5/mo` Mullvad VPN, all live web traffic flows natively through the per-target transparent local **`WebScopeProxy`** (`surfaces/web/proxy.py`, bridged into an unshared network namespace via `HbSandbox.proxySocketPath`/`proxyCaFile`):
1. **Native HTTP & Browser Traffic (`curl`, `python3`, `agent-browser --proxy "$HB_PROXY_URL"`):** Live web sandboxes run inside `bwrap --unshare-all` without `--share-net` and without host resolver files (`$HOME` secrets hidden), with `proxySocketPath` (host-owned `<var_dir>/proxies/<target_id>.sock`, `0600`, strictly outside `work/<tid>/shared`) read-only bind-mounted (`--ro-bind`) into the namespace and bridged by an in-sandbox loopback listener (`gateway/proxy_bridge.py`) that exports `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `HB_PROXY_URL`. Any direct TCP/UDP/DNS/TLS socket bypassing the proxy fails in the kernel (`ENETUNREACH`/`ECONNREFUSED`). `WebScopeProxy` splits HTTPS `CONNECT` into a host-level `ScopeChecker.check_host(host)` + DNS SSRF pre-check before TLS MITM and enforces full `ScopeChecker.check_url(full_url)` (including path prefixes, path exclusions, and `/logout*` self-lockout paths), **`<= 0.8 RPS/host`** pacing, safe-harbor header injection, optional `-H 'X-HB-Actor: <actor>'` session injection, passive `auto_ids` + workflow stitching, and immutable `X-HB-Flow-Id` headers on every decrypted request.
2. **Specialized Gateway Engines (`hb sweep`, `hb oob`, `hb js`, `hb jwt`, `hb proto`):** Run over `/run/hackbot/hb.sock` with Chrome TLS (`curl_cffi` + DNS IP pinning), `401` `session_expired` circuit breaker, 60s single-endpoint `429` cooldown, and 15-min WAF freeze. Retired legacy RPC wrappers (`hb fetch`, `hb replay`, `hb browse`, `hb recon`, `hb js unlock-flags`) are deleted.
3. **Bounded Race Primitive (`hb race`):** Single-shot synchronized burst (**max `10` concurrent requests** in `_ASYNC_OPS` over **one shared HTTP/2 `CurlAsyncSession`** via `asyncio.gather`, `< 25 ms` spread, minimum `15s` cooldown per host) — enables TOCTOU/coupon/invite/OAuth-code-reuse proofs.

### 3.3 Complete Web Offensive Toolkit (All Worthwhile Dropped `v1–v5.1` Primitives Restored)
1. **Multi-Actor AuthZ Matrix & Body/GraphQL FK-Grafting (`hb sweep`):**
   - `hb sweep authz-matrix <url> [--method M] [--body-file F]`: dynamically diffs `unauth` plus all registered named target actor sessions (e.g. `user_a`, `user_b`, `user_c`, `staff`, `admin`) with volatile-field masking (`timestamp`, `request_id`, `csrf`) and `soft404` baseline detection.
   - `hb sweep fk-graft <flow_id> --from-actor user_a --as-actor user_b`: takes a **captured valid** `POST`/`PUT`/`PATCH`/`DELETE`/GraphQL request of `user_b`, grafts `user_a`'s `entity_type`-matched IDs from `actor_objects` into URL params, JSON body fields, and GraphQL variables (`*_id`, `org_id`, `project_id`, `attachment_ids`, `template_id`), and automatically performs **canary read-back** under `user_a` to detect real cross-tenant mutation (eliminating HTTP-200 silent no-op false positives!).
   - `hb sweep id-swap`: preserves URL-template swaps alongside full body/GraphQL grafting.
2. **Out-Of-Band Canary Service (`hb oob`):**
   - Host-managed `interactsh-client` binary (`/opt/hb-tools/bin/interactsh-client`) connecting to ProjectDiscovery's free public servers (`oast.pro`/`oast.live`/`oast.fun`, end-to-end RSA/AES encrypted locally, **`$0`**), overridable via `HACKBOT_OOB_SERVER` in `~/.config/hackbot/env`.
   - `hb oob new [--label ssrf-webhook]` allocates a unique canary tied to `(target_id, run_id)`; `hb oob poll <probe_id>` returns verified DNS/HTTP/SMTP interaction records (source IP, raw headers, body excerpt) as unforgeable proof objects. Impact-gated: bare DNS ping alone does not justify High/Critical without demonstrated SSRF/RCE/exfil impact.
3. **Offline Website Decompilation, JS/WASM/GraphQL Intelligence & Flag Unlocker (`hb js`, `hb jwt`, `hb proto` — 0 extra live traffic!):**
   - `hb js mirror`: downloads discovered in-scope `.js`, `.js.map`, and `.wasm` URLs via host `curl_cffi` / `agent-browser` HAR into `shared/js/`.
   - `hb js decompile`: unpacks exposed `.js.map` source maps (~40 LOC Python) directly into original `.ts`/`.tsx`/`.vue` files, runs **`wakaru` (`@wakaru/cli`)** to unbundle and unminify Webpack/Vite/Next.js/Rollup chunks into readable per-module files, and conditionally runs **`wasm-decompile` (`wabt`)** if `.wasm` binaries are observed.
   - `hb js extract`: runs **`jsluice`** (tree-sitter AST URL/param/secret extractor), **`ast-grep` (`sg`)** + `rg`, and an **offline GraphQL AST reconstructor** (recovers real queries/mutations/input fields from decompiled JS & HARs even when `__schema` introspection is disabled!) into `var/twins/<program_id>/{routes,graphql_ops,flags,sinks}.txt`.
   - Dark-launch flag overrides: agents inject flag overrides (`LaunchDarkly`, `Statsig`, `Unleash`, `__NEXT_DATA__`, `localStorage`) directly via `agent-browser --proxy "$HB_PROXY_URL"` (`--init-script` / `eval`) to expose unreleased beta UI/endpoints.
   - `hb jwt inspect|tamper` (`pyjwt` + `cryptography` in `.venv`) & `hb proto decode` (`blackboxprotobuf` in `.venv`): offline JWT/JOSE analysis (`alg:none`, RS256→HS256, `kid` injection, `jku`/`x5u` SSRF) and raw gRPC-Web/Protobuf decoding without `.proto` files.
4. **Bounded Race Engine (`hb race`):** synchronized concurrent burst (`<= 10` requests, diffing statuses/body hashes/state transitions) for TOCTOU, double-spend, coupon/invite reuse, and role-limit bypasses.
5. **Error-Precedence & `soft404` Calibration (`hb probe-gate` / `hb sweep soft404`):** determines whether `400`/`401`/`403`/`404` originates at WAF/CDN, auth middleware, object lookup, or input validator so hunters target real authorization boundaries instead of WAF walls.
6. **Deterministic Host Stage 0 Recon (`surfaces/web/stage0.py`, `hb stage0`):** runs `subfinder`, passive archive mining via **`gau`** (Wayback/CommonCrawl/OTX — **0 packets sent to target**), curated `.well-known`/OpenAPI metadata probes (`soft404`-filtered at `<= 0.8 RPS` — replaces `ffuf` safely), and Browser A (`agent-browser`) SPA/HAR/JS capture automatically at `0` LLM tokens before any agent turn starts.
7. **Explicitly Kept Dropped (Anti-Bloat / Anti-Duplicate — full replacement matrix in [`templates/core-foundation.md`](templates/core-foundation.md#b-explicitly-cut--kept-dropped-honest-tool-by-tool-replacement-audit)):** `nuclei` (both sprays AND surgical), `webcrack` (redundant with `wakaru`), `rea-agents` (demoted to Phase-2 optional for Mobile/Electron/Native; its summary-first index, explicit `unknowns[]`, and structural AST diff patterns are adopted natively), `ffuf`, `sqlmap` (replaced by surgical LLM probes + `elapsed_ms` on response cards), `dalfox` (replaced by offline JS sink analysis + `agent-browser` real DOM execution), `caido`, `burp`, `fiddler`, `mitmproxy`.

---

## 3.4 Modular Templates, Separated Add-Ons & Unified In-Repo A/B Scaffolding Variants (`ADR-0018`)

To avoid guessing which agent scaffolding extracts maximum intelligence from frontier models, v8 cleanly separates:
- **Common Templates (`docs/specs/templates/`):** [`core-foundation.md`](templates/core-foundation.md) (**Template 0**, shared by all active variants, including `WebScopeProxy`, single-source `hb` CLI, Stage 0, and conditional `site-repo/` decompilation) and [`conversational-pipeline.md`](templates/conversational-pipeline.md) (**Template 1**, partially inherited for `PreCompact`, Settled Ledger, and detached fresh `final_gate`).
- **Pluggable Add-On Modules (`docs/specs/addons/`):** Independent host/offline modules that plug into ANY variant — [Workflow State-Machine Breaker](addons/workflow-state-breaker.md), [Hot-Drop / Diff-First Watcher via Local Droid Listener](addons/hot-drop-diff-watcher.md), and [Offline Failure Ratchet](addons/failure-ratchet.md).
- **Active Scaffolding Variants (`src/hackbot/variants/`, `docs/specs/variants/`):** Built on top of Template 0 inside one unified in-repo package selectable at runtime via `--variant` / `HACKBOT_WEB_VARIANT` (`var-04-solo`, `var-08-relay`, spec-ready `var-03-mission`) and benchmarked head-to-head on Hard BB Arena CTF targets to lock **Ultimate v8** (`01`, `02`, `05`, `06`, `07` retired/removed).

---

## 4. Intake: Zero-Auth Catalog Sync, Local Diff Ledger & Anti-AI Guard (`ADR-0017`)

- **Primary Catalog Source (`$0`, Zero Auth):** `hb intake sync` fetches the hourly JSON dumps directly from `https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/{yeswehack,intigriti,hackerone,bugcrowd}_data.json` into `data/catalog/`, persisting untruncated `policy_text`, `policy_length`, `url`, `anti_ai_status`, and `anti_ai_hits` on disk, recording per-`(platform, handle)` change history (`first_seen_at`, `last_scope_change_at`, `last_bounty_change_at`, `prev_max_bounty`, `prev_scope_hash`) in `data/catalog/ledger.json`, computing `freshness_tier` (`hot` / `fresh` / `normal` / `stale`) and `ev_score` (`0.0`–`10.0`), and automatically rescoring queued unpinned catalog targets.
- **Offline Search, Inspection, Rescoring & Instant Onboarding:**
  - `hb intake search [--platform yeswehack|intigriti|hackerone|bugcrowd] [--query "..."] [--bounty-only] [--min-bounty N] [--min-ev N] [--freshness hot|fresh|normal|stale] [--anti-ai allowed|restricted|unknown|prohibited]` searches the local catalog offline, ranked by `anti_ai_status` tier (`allowed` → `restricted` → `unknown` → `prohibited`) and `ev_score` descending, surfacing `url`, `anti_ai_hits`, `policy_present`, `verification_required`, full payout (`offers_bounty`, `min_bounty`, `max_bounty`, `bounty_currency`), competition, ledger timestamps, and `ev_breakdown` metadata on every row.
  - `hb intake show <handle> [--platform yeswehack|intigriti|hackerone|bugcrowd]` (host-only, offline) returns the full catalog entry including `url`, `anti_ai_status`, `anti_ai_hits`, `in_scope`, `out_of_scope`, and untruncated `policy_text`.
  - `hb intake rescore` refreshes `ev_score` and `freshness_tier` for `queued` unpinned catalog targets in SQLite without touching active (`scouting`/`verifying`/`chaining`) or non-prohibited operator-pinned targets.
  - `hb hq add-web --from-catalog <handle> [--platform ...] [-H "Key: Value" ...] [--policy-file <path>] [--ev-score N] [--freshness-tier hot|fresh|normal|stale]` imports scope/exclusions and catalog-derived `ev_score`/`freshness_tier` automatically (`--ev-score`, `--freshness-tier`, or manual onboarding pins the target against automatic rescoring), classifies full policy text (refusing `prohibited` programs unconditionally with matched terms and program `url`), and returns `url`, `anti_ai_hits`, `ev_score`, `freshness_tier`, `ev_pinned`, and a non-suppressing `warnings` list (matching `hb hq add`, with zero legacy `warning` key); manual `hb hq add-web --platform ... --handle ... --url ...` handles private invites.
- **Fail-Closed Anti-AI / ToS Guard:** Deterministically scans full untruncated imported policy notes (`--policy-file` / `--policy-text` / catalog `policy_text`) for explicit bans on autonomous/AI/automated scanning (`prohibited` refused unconditionally at onboarding; `search_catalog` ranks `allowed` → `restricted` → `unknown` → `prohibited`; rescoring fail-closes with `paused`, `ev_score=0.0`, and an operator review event if a queued program flips to `prohibited` on a later sync). Runtime packet paths (`ScopeChecker`, `stage0.py`, `WebScopeProxy`, `GatewayHandler._preflight`) and target startup (`hq.set_hunting`, `Orchestrator.start_targets`, `start_web_target`) fail closed on `prohibited` and `unknown` non-fixture targets, pausing activation or returning `anti_ai_denied` + audit events before any active packet leaves the host. Operators unlock verified `unknown` targets via `hb hq verify-policy <target_id> --status allowed|restricted [--policy-file <path>]`, and `restricted` targets attach a mandatory `policy` Fact to the Target Brief on startup.
- **Platform Researcher Aliases:** Enforces real platform aliases (`@yeswehack.ninja`, `@intigriti.me`, `@wearehackerone.com`, `@bugcrowdninja.com`) whenever `auto_signup_allowed = 1` (`max 2` test accounts/target).
- **Deferred to Phase 2:** Direct authenticated YesWeHack / Intigriti API token polling (for private invites & live policy text), continuous 5-minute JS/API deploy-diff watchers, cross-program Variant Sweeper, and HuntDeck Docker.

---

## 5. Mobile / APK Surface Specification (`surfaces/mobile/` — Spec Now, Build Phase 2, `ADR-0017`)

Designed now inside the same `SurfaceDriver` contract so Phase 2 drops in with **zero refactoring** of the kernel or web engine:

- **Onboarding:** `hb hq add-apk --program <id> --apk /path/to/app.apk [--include-api "*.target.com"]` registers a `surface_type = "mobile"` target under the same `program_id` as its companion web/API program.
- **Stage 0 Deterministic Unpack (`surfaces/mobile/apk_extract.py`):**
  1. Runs sandboxed `jadx` (`heavy_compute` semaphore, `bwrap --unshare-all`) unpacking Java/Kotlin source + resources into `<work>/<target_id>/apk-src/` (read-only for hunters).
  2. Parses `AndroidManifest.xml` and decompiled sources into `var/twins/<program_id>/mobile/`:
     - Exported `Activity`, `Service`, `BroadcastReceiver`, `ContentProvider` components (with permission requirements).
     - Deep-link / App-Link URI schemes (`android:scheme`, `android:host`, `pathPrefix`) and Intent extras.
     - `WebView` configurations (`setJavaScriptEnabled`, `addJavascriptInterface`, `setAllowFileAccess`, `shouldOverrideUrlLoading`).
     - Hardcoded API base URLs, mobile-only REST/GraphQL endpoints, staging/internal hosts, OAuth client secrets/redirect URIs, Firebase/S3 URLs, and certificate-pinning config.
  3. **Direct Web/API Handoff:** Every in-scope backend API URL discovered inside the APK is merged directly into `var/twins/<program_id>/routes.txt` and `hosts.txt`, immediately unlocking the full `surfaces/web/` toolkit (auto-proxied `curl`/`python3` through `WebScopeProxy`, `hb sweep fk-graft`, `hb race`, `hb oob`) against mobile-only endpoints (which routinely lack the authz checks enforced on the web frontend!).
- **Pipeline:** Reuses the exact **3-stage pipeline** (`Interactive Mobile+API Hunter Workstream` with `bb-mobile-apk` + `bb-web-hunt` → `Opus 4.8 Verifier + Fresh Pass B Chainer` → `Neon Final Gate`).
- **Dynamic Tier (Phase 2+):** Optional host-mediated `adb` / `frida` hooks for SSL unpinning, Intent fuzzing, and runtime token capture when a physical Android device or emulator is attached.

---

## 6. Preserved Raw-Codebase Surface (`surfaces/code/` — Frozen v7.2)

Everything built and battle-tested through `v7.2` + `r1` (`workcopy.py`, `buildrunner.py`, `buildjobs.py`, `seeds.py`, `cache.py`, `coverage.py`, `submodules.py`, 4-role `Scout → A2 → A3 → A4` pipeline, blind `hb prior`, `hb build`, `hb static`) moves cleanly into `src/hackbot/surfaces/code/` behind `CodeSurfaceDriver` with **100% test preservation** (`tests/code/*`) and zero regressions. Universal `r1` harness fixes (`--story-file`, `amend`, hide mid-run drops, delete `hb ask`, local `create-listener`/Droid loops, fresh Neon chat, `VERIFIED` notes) benefit `surfaces/code/` automatically through the shared kernel.

---

## External Check (Pass / Fail Criterion)

Before running any live paid YesWeHack/Intigriti hunt, the architecture is verified externally on the **8-target local Docker benchmark** (6 seeded Web/API labs including a minified Webpack SPA + 2 hardened decoys, 30 min/target) against **bare Opus 4.8**:
- **PASS:** `tests/test_architecture_boundaries.py` + 100% of `tests/code/*` pass; Browser A (`agent-browser`) blocks out-of-scope XHR/WebRTC/`169.254.169.254` and syncs unredacted HAR + `HttpOnly` cookies; winning variant proves **>= 5/6** real bugs with immutable gateway artifacts (matching or beating bare Opus at lower Frontier spend) and **0/2** decoy FPs approved.
- **FAIL:** Any code-engine regression, out-of-scope leak, `>= 1` decoy FP approved, or failure to match bare Opus recall blocks live launch.
