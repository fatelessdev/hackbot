# Template 0: Core Shared Foundation (Inherited by ALL 7 Variants)

> **Inheritance:** **100% shared by Variants 01–07.** Build this foundation ONCE on the base branch; every scaffolding variant branches/worktrees directly off Template 0 so we test scaffolding differences cleanly without duplicating core plumbing.

---

## 1. Modular Kernel & Containment (`ADR-0014`)
- **Surface-Agnostic Kernel (`src/hackbot/{core,gateway,runtime}/`):** `0` direct imports from `surfaces/*` (enforced by `tests/test_architecture_boundaries.py`).
- **Frozen Code Surface (`src/hackbot/surfaces/code/`):** All v7.2 raw-codebase code (`workcopy.py`, `buildrunner.py`, `seeds.py`, `coverage.py`, `prompts.md`) preserved with 100% passing `tests/code/*`.
- **4 Anti-Confusion Walls:** `HB_SURFACE`-filtered `hb --help` & `ROLE_OPS`, surface-prefixed skills (`bb-scout`/`bb-prove`/`bb-check`/`bb-domain-web3`, `bb-web-*`, `bb-mobile-apk`), separate prompt files (`prompts.md`, `prompts-web.md`, `prompts-mobile.md`), and **100% surface-agnostic `daemon-v2/profile.ts`** (pure Workstream coordination + headless harness mechanics only — zero hardcoded surface rules in the compiled binary!).
- **Airgap Trust Boundary:** Every hunting agent's arbitrary `Execute` runs inside `bwrap --unshare-all` with **zero network**, zero `$HOME`, read-only `/opt/hb-tools`, and `AF_UNIX` `/run/hackbot/hb.sock` + per-run `HB_CAP_TOKEN`.

---

## 2. Strict Two-Browser Isolation (`ADR-0016` — Amended)
- **Browser A (Untrusted Target Testing) = Host-Mediated Droid `agent-browser`** (`/home/fate1ess/Projects/daemon/droid/src/generated/agent-browser/agent-browser` staged to `/opt/hb-tools/bin/agent-browser` on host):
  - Isolated per-actor sessions (`--session hb-<tid>-<actor>`) — zero personal/bounty/Gmail logins.
  - `--allowed-domains` restricts navigations AND page-initiated sub-requests, disables `RTCPeerConnection` (WebRTC leak), and wraps Dedicated/Shared Workers fail-closed; host gateway additionally validates DNS/RFC1918/metadata (`169.254.169.254`) blocks and drops third-party analytics/fonts/media via `network route --abort`.
  - `--headers <json>` injects mandatory safe-harbor headers (`X-YesWeHack`, `X-Intigriti-Username`) scoped strictly to in-scope origins with **zero MITM certs** and authentic Chromium TLS.
  - `network har start --content text` / `network request <id>` captures **unredacted** JSON/GraphQL/HTML/JS bodies into `observations` + `flows/*.json.gz`; `cookies get --json` syncs live `HttpOnly` cookies into SQLite `sessions` (and gateway reloads them via `cookies set` across isolated `--allowed-domains` sessions since `--allowed-domains` disables `--restore`).
  - Native hunting superpowers out of the box: `snapshot -i` (~200–400 tokens `@eN` refs), `screenshot --annotate`, `record start demo.webm` (video PoCs), `--init-script <path>` (powers `hb js unlock-flags`!), `--enable react-devtools` (`react tree` / `react inspect`), `webmcp list`, `batch '[...]'`, and `--headed` visible window for **human login/CAPTCHA/2FA/SSO handoff** (never bypasses CAPTCHAs or 2FA!).
- **Browser B (Platform Filing & OTP Email Only) = Host `/home/fate1ess/.local/bin/browse` (`@opencode/browse`):**
  - Strictly host-only against `chromium-dumbass` / `bounty-chrome` for `BountyChromeSubmitter` (`YesWeHack`, `Intigriti`, `HackerOne`, `Bugcrowd`, pausing `captcha_paused` on any CAPTCHA/2FA) and `OtpMailReader` (`imaplib` primary + `browse` Gmail fallback). Hunting agents never touch Browser B.

---

## 3. `$0` Home-IP 3-Tier Rate Policy
1. **Browser A Page Loads & Static Assets:** In-scope `GET`/`HEAD` static subresources (`.js`/`.mjs`/`.css`/`.map`/images/fonts) use a dedicated **`8.0 RPS` / burst `20` bucket** in `WebScopeProxy` (still obeying `waf_frozen` and `endpoint_rate_limited`, avoiding SPA hydration stalls); third-party analytics/fonts/heavy media are aborted via `network route --abort`.
2. **Scripted Active Probes (`hb fetch`/`replay`/`sweep`/`recon`):** No-VPN default **`<= 2.0 RPS/host`** (`<= 5.0 RPS` global; proportional burst `max(1.0, min(6.0, eff_rps * 2.5))`; `<= 10.0 RPS` under `HACKBOT_VPN_MODE=1`), `curl_cffi` Chrome TLS (`--via-browser` fallback when `cf_clearance` binds to Arch Chromium 158), DNS pinning (`CurlOpt.RESOLVE`), per-hop redirect SSRF/scope checks, cross-host credential stripping, protected self-lockout paths (`/logout*`, `/delete-account*`, `/revoke-all*`), `>= 3` consecutive `401`/login-redirect `session_expired` circuit breaker, **60s / `Retry-After` path-only cooldown + AIMD host RPS halving (`2.0 → 1.0 → 0.5 RPS`)** on plain app `429` (recovering `+0.1×` per 60s of clean traffic), and **15-min host freeze** on WAF `403`/`503`/challenge signatures or `>= 4` distinct `429` paths in 60s.
3. **Bounded Race Primitive (`hb race`):** Single-shot synchronized burst (`<= 10` requests in `_ASYNC_OPS` over one shared HTTP/2 `CurlAsyncSession` via `asyncio.gather`, `< 25 ms` spread, `>= 15s` cooldown/host).

---

## 4. Complete Pruned Web & Offline Reverse-Engineering Toolkit (Zero Bloat, Anti-Sycophancy Verified)

Every tool below earns its place on real YesWeHack/Intigriti live Web/API targets at `\$0` spend and 16 GB RAM:

### A. Installed / Core Host Binaries & Libraries
| Tool / Library | Where It Lives | Live Traffic? | Exact Job (Why Necessary) |
|---|---|---|---|
| **`agent-browser`** | Bundled in `daemon/droid` → host `/opt/hb-tools/bin/` | In-scope Browser A only | Real SPA driving, unredacted HAR + `HttpOnly` cookies, origin `--headers`, `--allowed-domains`, `--init-script` flag unlocks, `react inspect`, `webmcp`, video PoC, `--headed` handoff. |
| **`@opencode/browse`** | `/home/fate1ess/.local/bin/browse` (existing) | Filing/OTP only | Browser B on `chromium-dumbass` for platform submission + OTP fallback. |
| **`curl_cffi`** | `.venv` (existing, `0.17.0`) | `<= 2.0 RPS` (no-VPN default) | BoringSSL Chrome TLS impersonation, DNS pinning, HTTP/2 `hb race`. |
| **`interactsh-client`** | Install to `/opt/hb-tools/bin/` (`go install`) | OOB canary only (`\$0` `oast.*`) | Blind SSRF, webhook SSRF, blind XSS, async XXE — literally invisible without OOB! |
| **`subfinder`, `pd-httpx`, `katana`** | `/opt/hb-tools/bin/` (existing) | Rate-capped recon | Sandboxed host/endpoint discovery (`-rlm`, `-deny` private CIDRs, non-headless `katana`). |
| **`.js.map` Source-Map Unpacker** | Built into `surfaces/web/js_intel.py` (~40 LOC Python) | **0 RPS (offline)** | Unpacks exposed source maps directly into original `.ts`/`.tsx`/`.vue` source files! |
| **`wakaru` (`@wakaru/cli`)** | Install globally via `bun`/`npm` → `/opt/hb-tools/bin/` | **0 RPS (offline)** | Unbundles minified Webpack/Vite/Next.js/Rollup chunks into readable per-module `.js` files (90% of modern SaaS targets ship minified SPAs). |
| **`jsluice`** | Install to `/opt/hb-tools/bin/` (`go install`) | **0 RPS (offline)** | Tree-sitter AST extraction of hidden URLs, API paths, query params, secrets, and object keys from JS bundles (far cleaner than regex). |
| **`rg` + `ast-grep` (`sg`)** | `/usr/bin/rg` (existing) + install `ast-grep` (`pacman`/`cargo`) | **0 RPS (offline)** | Fast regex + structural AST search over decompiled JS/TS (`postMessage`, `dangerouslySetInnerHTML`, auth wrappers, GraphQL ops). |
| **JWT / JOSE Analyzer (`pyjwt` + `cryptography`)** | `.venv` → `hb jwt inspect\|tamper` | **0 RPS (offline)** | Deterministically checks/crafts `alg:none`, RS256→HS256, `kid` injection, `jku`/`x5u` SSRF, claim tampering, and weak-secret checks. |
| **Offline GraphQL AST Reconstructor** | Built into `surfaces/web/js_intel.py` | **0 RPS (offline)** | Recovers real GraphQL queries/mutations/input fields from decompiled JS & HARs even when `__schema` introspection is disabled (~70% of real programs). |
| **Passive Archive Miner (`gau` / `waybackurls`)** | Install `gau` to `/opt/hb-tools/bin/` (`go install`) | **0 packets to target!** | Queries Wayback/CommonCrawl/OTX passively for forgotten `/api/v1/legacy` routes & parameters with zero WAF footprint. |
| **`blackboxprotobuf`** | `.venv` Python package → `hb proto decode` | **0 RPS (offline)** | Decodes gRPC-Web / raw Protobuf request & response bodies without needing `.proto` files. |
| **`wabt` (`wasm-decompile`)** | Arch `pacman -S wabt` (conditional — invoked *only* if `.wasm` observed) | **0 RPS (offline)** | Decompiles client-side WebAssembly modules (crypto/signing/anti-tamper logic). |

### B. Explicitly Cut / Kept Dropped (Honest Tool-by-Tool Replacement Audit)
| Dropped Tool | Status | Exact Hackbot Replacement (Zero Blind Gap) | Why Dropped |
|---|---|---|---|
| **`caido`, `burp`, `fiddler`, `mitmproxy`** | **STAY DROPPED** | Host Gateway (`curl_cffi` + SQLite `observations` + `flows/*.json.gz`) + `agent-browser` (HAR, `cookies get`, `--headers`) + `hb replay` + `hb sweep` + `hb race` + `hb jwt`/`proto`. | Human visual UIs + OpenSSL MITM breaks Chrome JA3/JA4 TLS; structured JSON `flow_id`s are strictly superior for AI agents. |
| **`ffuf`** | **STAY DROPPED** | `wakaru` + `.js.map` + `jsluice` + `katana` + passive `gau` (0 RPS!) + curated **`hb recon well-known`** (~25 high-signal paths like `/.well-known/openid-configuration`, `/openapi.json`, `/swagger.json`, `/graphql`, `/robots.txt`, `soft404`-filtered at `<= 2.0 RPS`). | 10k-wordlist sprays burn residential ISP IP reputation / trigger instant Cloudflare bans. *(Post-Bounty #1 on Mullvad VPN, bounded fuzzing can be re-evaluated.)* |
| **`sqlmap`** | **STAY DROPPED** | Frontier LLM crafting 5–10 surgical error/boolean/time probes via `hb fetch`/`replay` (powered by **`elapsed_ms`** on every response card!). | Fires 500–3,000 noisy WAF-tripping requests; bounty programs forbid table dumping anyway — a 4-request boolean/timing/`@@version` PoC proves Critical SQLi cleanly. |
| **`dalfox`** | **STAY DROPPED** | `ast-grep` + `jsluice` over decompiled `wakaru` JS (finds real DOM-XSS sinks at 0 RPS) + context-aware LLM payloads + **`agent-browser` real Chromium `dialog`/`console` proof**. | Sprays 50–300 WAF-tripping `<script>` payloads per param; context-aware LLM probing + real Chromium DOM verification is quieter and higher precision. |
| **`nuclei` (sprays & surgical)** | **STAY DROPPED** | Offline Website Decompilation + `hb sweep` / `hb race` / `hb oob` / `hb jwt`. | Public CVE templates have ~95% duplicate rates against VPS scanner farms + residential IP noise. |
| **`webcrack`** | **CUT** | **`wakaru`** (single unbundler + unminifier). | Redundant overlap with `wakaru`. |
| **`rea-agents`** | **DEMOTED (Phase-2 Optional)** | Lightweight web toolkit above + **3 REA design patterns implemented natively** in `implementation.md §3.4`: (1) summary-first retained evidence index, (2) explicit `unknowns[]` coverage tracking, (3) structural AST diffing. | Too heavy/multi-domain (Ghidra/Hopper/IDA/TShark) for core Web v8; kept optional for Phase-2 Mobile/Electron/Native only. |

### C. Core Web Primitives (`surfaces/web/`)
- `hb sweep authz-matrix` (multi-actor diff + volatile-field masking + HTTP-200 silent-noop check)
- `hb sweep fk-graft` (POST/PATCH/PUT/DELETE/GraphQL body foreign-key grafting + automatic `user_a` canary read-back)
- `hb sweep soft404` & error-precedence gate diagnosis (WAF vs. auth middleware vs. object lookup vs. schema validator)
- `hb race`, `hb oob`, `hb js mirror|decompile|extract|unlock-flags`, `hb jwt inspect|tamper`, `hb proto decode`, `hb recon` (incl. passive `gau` + curated `well-known`)
- Compact 8-line response cards including **`elapsed_ms`**, `body_file`, `auto_ids[]`, and `signals[]`.

### D. Known Tradeoffs (`$0` Home-IP Phase → Post-Bounty #1 Unlocks)
- **Curated `hb recon well-known` (~25 paths) vs. `ffuf` / `arjun`:** Deliberate `$0` home-IP tradeoff. Our offline/passive stack (`wakaru` + `.js.map` + `jsluice` + `katana` + `gau` + ~25 `well-known` paths) catches ~80–90% of real endpoints with **zero Cloudflare/Akamai residential IP bans**, **but** will deliberately miss non-standard unreferenced server-only paths (e.g., `/admin-v2`, `/debug_trace`, `/backup.zip`) and unreferenced query/JSON parameters (`?debug=1`, `?isAdmin=true`) that never appear in JS, HTML, HAR, or Wayback archives.
  - **Planned Unlock (Post-Bounty #1, `vpn_mode=True` on `\$5/mo` Mullvad VPN):** Enable bounded `ffuf` (curated 1,000-word API/admin wordlist, `<= 5 RPS`) and `arjun` (hidden parameter discovery) gated strictly behind `HACKBOT_VPN_MODE=1`.
- **Surgical LLM SQLi (`elapsed_ms`) vs. `sqlmap`:** Trades automated blind binary-search extraction speed for stealth, zero WAF bans, and strict compliance with bounty rules forbidding user-table dumping.
- **No `rea-agents` in Core Web v8:** Keeps core web install lean; `rea-agents` unlocks cleanly in Phase 2 when hunting Mobile/Electron/Native binaries.

---

## 5. Intake, Anti-AI, Ergonomic ACI, Daemon Delta & 9 Resilience Fixes
- **Intake:** `hb intake sync|search` from `arkadiyt/bounty-targets-data` (6h staleness check, `\$0`, zero API keys) + `hb hq add-web` + Anti-AI ToS classifier + platform researcher aliases (`@yeswehack.ninja`, `@intigriti.me`, `@wearehackerone.com`, `@bugcrowdninja.com`) + `"yeswehack"` in `gate.PLATFORMS`.
- **Ergonomic ACI:** File-based `hb candidate add <file.md>` & `hb verdict <N> <file.md>`, `--body-file`/`--json-stdin`, compact 8-line response cards + disk-backed `body_file`, Gateway Auto-Signals (`CANARY_LEAK:<actor>:<canary>`, `EMPTY_200_NOOP`, `SAME_BODY_AS_OWNER`, `CORS_REFLECTS_ORIGIN_WITH_CREDS`, `COOKIE_MISSING_FLAGS`, `GRAPHQL_INTROSPECTION_OPEN`, `OPEN_REDIRECT_EXTERNAL`), passive created-ID indexer, hide mid-run drops from hunters, remove `hb ask`/`hb answer`.
- **SQLite Schema v8:** `yeswehack`, `mobile`, `chaining`, web roles, durable `runs` turn-sync columns (`sent_after_ts`, `last_seen_turn_ts`, `queued_row_id`, `queued_at`, `nudge_count`, `retry_count`), `proof_artifacts_json`, `primitive_summary`, `origin_tag`, `oob_probes`/`oob_hits`, `workflows` (for Add-On A), and `attack_graph` tables (used when Variant 7 is active).
- **Daemon/Droid Shared Patches:**
  1. **100% Surface-Agnostic `droid/src/services/mission-v2/profile.ts`** (pure universal Workstream coordination & headless harness mechanics only — strips all code-repo assumptions from base/lead/agent prompts so Skills + Tools + Opening Prompts differentiate `code`, `web3`, `web`, `mobile`, and future surfaces with zero `droid.exe` rebuilds).
  2. **Local `create-listener` & offline `SpawnAgent({ listenerId })`** (~80 LOC in `listeners.ts` + `spawn-agent.ts:507-524`: store the 4 listener files under local `work/<tid>/listeners/<slug>/` and validate local listeners offline instead of cloud `SpaceSyncService`, driven by Droid's already-offline local `CreateAutomation`/`Loop`).
  3. Wire `HookEventName.PreCompact` in `hackbotAirgap.ts` (and forward `hbPreCompactHook` to Workstream children in `spawn-agent.ts:403-407`) + put `surface` inside `HbSandbox` (automatic `HB_SURFACE` inheritance to children) + support `orchestratorCompactionTokenLimit` (~70k for Workstream leads) + unlock `'tool-search-cli'` & `'structured-output-cli'` in `AIRGAP_BASE_TOOL_IDS` ceiling + default `droid_shield_enabled=False` in airgap sessions.
- **All 9 Orchestration Resilience Fixes (`implementation.md §3.7`):** `droid_shield_enabled=False`, SQLite turn-sync durability, non-blocking `flush()`, per-`run_id` host `.hb-token`, no-downgrade Frontier model lock, lazy stage-gated spawning, priority verification queue + caps (`max_candidates_per_target=25`, `max_hunt_minutes=240`), transient `429`/`502`/`503`/`529` backoff + 0-tool-call `safety_refusal` classification, `hackbot-control.slice` (`OOMScoreAdjust=-200`) + `lead_quiet_seconds=180` + paused-skip + `"yeswehack"`.
- **Native Progressive Skills & Tool Placement:** Full 5-tier placement of every tool (Host Auto vs. Always-Loaded vs. Deferred `ToolSearch` vs. Offline CLI + Micro-Skill vs. Host-Only), per-role `restrictToolIds`, and slim `<= 55`-line core + `<= 30`-line micro-skill catalog are specified in **[`tool-and-skill-delivery.md`](tool-and-skill-delivery.md)**.

---

## External Check (Pass / Fail Criterion for Template 0)

Before spawning ANY variant worktree, Template 0 alone MUST pass:
1. **Boundary & Regression Gate:** `tests/test_architecture_boundaries.py`, `tests/runtime/test_orchestrator_resilience.py` (all 6 fault-injection tests), and 100% of existing `tests/code/*` & `tests/core/*` pass (`0` regressions).
2. **Browser A & Containment Gate (Loopback Fixture):** `agent-browser` blocks out-of-scope XHR, WebRTC, and `169.254.169.254` redirect; injects `X-YesWeHack` on in-scope requests; captures unredacted HAR bodies + `HttpOnly` cookies into SQLite `sessions`; triggers `unlock-flags` via `--init-script`; completes a 40-asset SPA load in `< 5s` (dedicated static-asset bucket, no active-probe stall); never touches `chromium-dumbass`.
3. **Offline Toolkit Smoke Gate:** `.js.map` unpacker + `wakaru` + `jsluice` + `ast-grep` + offline GraphQL extractor + `hb jwt` + `blackboxprotobuf` + `interactsh-client` all execute cleanly on local test fixtures (`exit 0`, `< 1.5 GB` peak RAM).
- **FAIL:** Any leak of out-of-scope/private traffic, missing `HttpOnly` cookie sync, `KeyError` in HQ, or regression in `tests/code/*` blocks all variant benchmarking until fixed.
