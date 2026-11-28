# Hackbot Architecture Audit, Drop Forensics & Web/API/APK Pivot Dossier

> **Date:** 2026-11-27  
> **Purpose:** Comprehensive, primary-source forensic audit of all 16 Hackbot spec versions (`v1` → `v7.2-r1-and-stage2-uncommitted`), the actual `13,661`-LOC Python codebase (`src/hackbot/`), empirical eval runs (`Eval #1`, `Eval #2`, `Eval #3 r1` + `DeepSeek r1`), and live host tooling (`/home/fate1ess/.local/bin/browse`, `/opt/hb-tools/bin/`) — written to settle every architectural decision cleanly **before** authoring the next spec and shifting primary focus to **Web, Web App, API, and Mobile/APK** bug bounty hunting while preserving the existing raw-codebase engine intact.

---

## Executive Verdict: Gold vs. Sunk-Cost Baggage vs. Slop

Measured directly from [`src/hackbot/`](file:///home/fate1ess/hackbot/src/hackbot/) (`13,661` LOC across 30 Python modules), [`docs/history/spec-history/`](file:///home/fate1ess/hackbot/docs/history/spec-history/README.md) (`16,304` lines across 16 snapshots), and [`evals/`](file:///home/fate1ess/hackbot/evals/):

| Layer / Bucket | Codebase Share | Empirical Reality | Keep / Fix / Drop |
|---|---:|---|---|
| **Core Containment, Gateway, Store, IPC & HQ** (`core/`, `gateway/`, `runtime/ipc.py`, `runtime/hq.py`, `runtime/gate.py`, `hq-plugin/`) | **~64.4%** (`8,799` LOC) | **Genuine gold.** Per-session `bwrap --unshare-net` airgap, `AF_UNIX` `/run/hackbot/hb.sock`, per-run `HB_CAP_TOKEN`, host `curl_cffi` (`chrome` TLS) with DNS pinning + per-hop redirect SSRF/scope checks + WAF freeze, SQLite `WAL` + `facts_fts`, `Test Session Store`, Zeron native `workstreamProfile`, and `v7.2`'s *"severity strictly from observed proof"* discipline. | **KEEP** — decouple ~21 code-only imports so it is 100% surface-agnostic. |
| **White-Box Code/Build Engine** (`src/hackbot/code/`) | **29.6%** (`4,041` LOC) | **Battle-tested sunk cost for raw source audits.** `workcopy.py` (`1,310` L), `buildrunner.py` (`1,283` L), `coverage.py` (`550` L), `buildjobs.py` (`409` L), `seeds.py` (`274` L), `cache.py` (`173` L), `submodules.py` (`41` L). Built to survive Cargo OOMs, btrfs reflinks, and Rust toolchains on **one target (`Arc`) that produced `0` live-submittable bugs out of `75` distinct findings across ~20 runs**. | **PRESERVE AS FROZEN MODULE** (`surfaces/code/`) — zero further investment unless a hybrid web+OSS target needs it. |
| **Live Web/API Layer** (`src/hackbot/web/` + web hooks in `gateway/` & `runtime/`) | **6.0%** (`821` LOC) | **Mostly unwired stubs & silent drops.** [`browse.py:74,118`](file:///home/fate1ess/hackbot/src/hackbot/web/browse.py#L74-L118) defaults to `SimulatedBrowserDriver` returning `<html>ok</html>`; [`browse.py:288`](file:///home/fate1ess/hackbot/src/hackbot/web/browse.py#L288) leaves `BountyChromeSubmitter.driver = None`; [`OtpMailReader`](file:///home/fate1ess/hackbot/src/hackbot/web/browse.py#L194) and [`IntakeRegistry`](file:///home/fate1ess/hackbot/src/hackbot/web/intake.py#L145) are **never called outside tests**; [`sweep.py:56`](file:///home/fate1ess/hackbot/src/hackbot/web/sweep.py#L56) only swaps `{id}` in URLs with `body=None`; [`orchestrator.py:241`](file:///home/fate1ess/hackbot/src/hackbot/runtime/orchestrator.py#L241) hard-pauses `"web"`; [`ops.py:463`](file:///home/fate1ess/hackbot/src/hackbot/gateway/ops.py#L463) rejects any proof without `git commit_shas`; `var/twins/{graphql_ops,flags,sinks}.txt` has **0 lines of code** populating it. | **BUILD PROPERLY** — resurrect the high-EV `v1–v5.1` web/mobile primitives and fix the 5 code-audit assumptions baked into `v7.2` & `stage2-web.md`. |

**What actually happened in 5 days:**
From `v1` through `v4.1`, the specs converged onto an extraordinarily strong **Web/API/SaaS + Hybrid** architecture. At **`v5`** ([`v5.1/ADRs.md` ADR-0005](file:///home/fate1ess/hackbot/docs/history/spec-history/v5.1/ADRs.md#L77-L85)), a reasonable tactical argument (*"start with OSS/Hybrid first because home-IP + no-CAPTCHA drops ~75% of closed SaaS"*) triggered a **4-day white-box code-audit gravity well**. Between `v5.1` and `v6`, almost every high-EV web and mobile hunting primitive silently fell out of the spec without a single live web test.

---

## §1. Complete Version-by-Version Evolution & Drop Forensics (`v1 → v7.2`)

### 1.1 Automated 33-Feature Survival Matrix

Generated programmatically across all 16 byte-exact snapshots in [`docs/history/spec-history/`](file:///home/fate1ess/hackbot/docs/history/spec-history/README.md). Notice the unmistakable **`v5.1 → v6` Web Cliff**:

| # | Mechanism / Idea | Spec Lifespan | Cause of Death / Current Status | Architectural Verdict |
|---:|---|---|---|---|
| 1 | DuckDB + Parquet snapshots | `v1..v2` | **DB physics:** single-writer exclusive file locks crashed concurrent readers/writers. | **Good drop** — SQLite WAL is strictly superior. |
| 2 | Root `ns-hunt` + `nftables` + `hb-nsenter` + `mitmproxy` | `v1..v3.1` | **OS/TLS physics:** required root/setuid, broke local browser relay, and OpenSSL MITM destroyed `curl_cffi`'s BoringSSL JA3/JA4 TLS fingerprint. | **Good drop** — `v4` capability-socket airgap (`bwrap --unshare-net` + `/run/hackbot/hb.sock` + host `curl_cffi`) was the biggest engineering win of the entire project. |
| 3 | Droid `ScriptOnly` (QuickJS TS REPL) | `v1..v2` | **Codebase physics:** QuickJS TS wrapper around internal CLI tools fought open-weight RL training. | **Good drop** — `DirectOnly` + Python scripts (`import hb` / `hb --json`) is strictly cleaner. *(Note: Eval #1 showed MiMo jumped 2→14 when allowed to write helper scripts, so keeping Python scripting inside `Execute` captures the upside without QuickJS.)* |
| 4 | Handle-Tokenized Vault (`__VAULT_*__`) | `v3..v4` | **Pragmatic cut (`v4.1`):** wire re-hydration across cookies/headers/JSON/query added high complexity only to hide *disposable* test accounts. | **Good drop** — Web hunters *need* raw JWTs/cookies/CSRF tokens to analyze auth flaws; `Test Session Store` + export redaction solves the actual threat model cleanly. |
| 5 | `show_visual` blocking `AskUser` queue | `v2..v4.1` | **UX/Daemon physics:** `PUBLISH_VISUAL` only works in active turns and `awaitingInput` serialized/froze operator chats. | **Good drop** — Dedicated non-blocking HQ plugin + Discord + finding views are far better. |
| 6 | `hb slice` + 4-Lane Conveyor + `fast_pass` + `POST_RUN_REVIEW` + rigid exit-code Brake 1 | `v5..v6.1-r3` | **Empirically falsified (`Eval #2` Run B):** burned 133 min & 54.7M tokens, produced **0** reportable bugs; slicing hid 6 of 7 known bugs (`ADR-0012`). | **Great drop** — Peak armchair complexity; killed by real data. Never bring back for code or web. |
| 7 | `hb ask` / `hb answer` | `v7..v7.2` | **Empirically falsified (`r1` + `DeepSeek r1`):** **`0` calls across `85` candidates**; also created a 10-min socket block and blind-prior leak vector. | **Great drop** — Remove completely. |
| 8 | Ended-scout waking (`AFTER-R1` v1 Items 4–6) | `after-r1` draft | **Empirically falsified (`DeepSeek r1`):** mass-restoring archived subagents hit `model_provider_unavailable` timeouts on `>=7/15` agents. | **Great drop** — Replaced cleanly by stateless chaining. |
| 9 | **`hb graph-mutate` (Foreign-Key Graph Grafting)** | **`v4..v4.1`** | **Armchair downgrade → watered-down stub:** Carbon cut 0-turn blind JSON schema fuzzing in `v5`, promised 60-line captured-flow POST ID swap in `v5.1`, and [`sweep.py:56`](file:///home/fate1ess/hackbot/src/hackbot/web/sweep.py#L56) shipped **GET URL-template `{id}` swaps with `body=None` only**. | **BAD DROP — RESURRECT!** Modern `\$3k–\$15k` SaaS BOLA lives in `POST`/`PATCH`/`GraphQL` bodies (`project_id`, `org_id`, `attachment_ids`, `template_id`), not `GET /invoices/{id}`. |
| 10 | **`hb js unlock-flags` (Dark-Launch Feature Flag Unlocker)** | **`v4..v5.1`** | **Silent cliff at `v6`** — zero documented reason. | **BAD DROP — RESURRECT!** Overriding LaunchDarkly/Statsig/Unleash/`__NEXT_DATA__` client flags exposes unreleased beta UI/API endpoints that frequently lack backend authz middleware. |
| 11 | **`hb race` (Single-Packet / Concurrent TOCTOU Bursts)** | **`v1..v5.1`** | **Silent cliff at `v6`** — killed implicitly by blanket `0.8 RPS` raw-ISP throttling. | **BAD DROP — RESURRECT!** TOCTOU / double-spend / coupon / invite / OAuth code-reuse / role-limit races are among the highest-EV live web bugs and are safe from a home IP as a single 8–12 request burst. |
| 12 | **OAST / `interactsh` (Impact-Gated OOB)** | **`v1..v5.1`** *(re-proposed in `stage2-web.md`)* | **Silent cliff at `v6`**; `interactsh-client` is not even installed on the host yet. | **MUST RESURRECT.** Without OOB canaries, blind SSRF, webhook SSRF, blind XSS, and async XXE/SQLi are completely invisible. |
| 13 | **`hb authz-matrix` (Multi-Role Canary Diff Matrix)** | **`v1..v5.1`** | **Silent cliff at `v6`** — shrunk to [`sweep.py:117`](file:///home/fate1ess/hackbot/src/hackbot/web/sweep.py#L117) `diff_status_matrix` (`body=None`, no canary diff, no HTTP-200 silent-noop re-read check). | **BAD DROP — RESURRECT!** Must support request bodies, `unauth`/`user_a`/`user_b`/`admin` differential matrix, volatile-field masking, and read-back verification for HTTP-200 silent no-ops. |
| 14 | **Error-Precedence Gate Diagnosis & `hb soft404`** | **`v1..v4.1` / `v5.1`** | **Silent cliff at `v5`/`v6`**. | **BAD DROP — RESURRECT!** Distinguishing whether a `403`/`404`/`400` fired at WAF/CDN vs. auth middleware vs. object lookup vs. schema validator is essential for live BFLA/IDOR/bypass discovery. |
| 15 | **Anti-AI / ToS Classifier** | **`v1..v5.1`** | **Silent cliff at `v6`** — [`intake.py`](file:///home/fate1ess/hackbot/src/hackbot/web/intake.py) checks `auto_signup_allowed` regex only, zero Anti-AI/bot policy check. | **BAD DROP — RESURRECT!** In 2026, programs explicitly ban or restrict autonomous AI testing; running blindly risks an instant platform ban. |
| 16 | **Mobile / APK Surface (`bb-mobile`: `jadx` + manifest/deep-link/WebView/mobile-API + optional `frida`)** | **`v1..v2`** *(deferred `v3..v6.1`, gone in `v7`)* | **Deferred for v1 code-first**, then forgotten completely in `v7`. | **RESURRECT AS FIRST-CLASS SURFACE (`surfaces/mobile/`).** Mobile APKs routinely expose undocumented legacy/mobile-only REST/GraphQL endpoints with weaker authz than the web app! |
| 17 | **`webmcp` (`navigator.modelContext`) & AI/MCP Web Surface** | **`v3.1..v5.1`** | **Silent cliff at `v6`** — ironically, `/home/fate1ess/.local/bin/browse` **already implements `browse webmcp` natively!** | **RESURRECT (near-zero cost).** Just expose `webmcp` through `hb browse` and document it in `bb-web-hunt`. |
| 18 | **Video PoC Recording (`browse recording`) & `browse demonstrate`** | **`v3.1..v5.1`** | **Silent cliff at `v6`** — again, **already built into `/home/fate1ess/.local/bin/browse`!** | **RESURRECT (near-zero cost).** `.webm`/`.mp4` screencasts eliminate triager "cannot reproduce" friction on DOM-XSS/UI/OAuth bugs; `demonstrate` lets you show the bot complex multi-step SaaS flows once. |
| 19 | **`Judged by its Patch` & `Executed-vs-Traced` Honesty** | **`v1..v5.1`** | `Executed-vs-Traced` was reborn even stronger in `v7.2` as *"severity only from what the test proves"*; `"judged by its patch"` vanished at `v6`. | **KEEP `v7.2` observed-impact CVSS + RESURRECT `"judged by its patch"`** in the Verifier/Neon checklist (catches exclusions where the real fix is config/hardening/DoS). |
| 20 | **Hardened Decoy Targets + Empirical Ratchet (`bb-evolve`)** | **`v1..v5.1` / `v6.1`** | **Silent cliff at `v6`/`v7`**. Never run on any web target or decoy. | **RESURRECT (lightweight).** Never build a giant eval framework again — keep 2 small hardened decoy apps for smoke-checking FP discipline and a simple post-mortem ratchet checklist when any live report is rejected/N/A. |
| 21 | **Program Twin JS/API Diffs & 5-Min Watchers** | **`v1..v5.1`** | **Silent cliff at `v6`** (`var/twins/` stubbed; 0 code populates `graphql_ops`/`flags`/`sinks`). | **PLANNED NEXT (Phase 2 — Operator decision).** Keep `var/twins/<program>/` populated cleanly during normal web hunts so adding scheduled JS/OpenAPI/GraphQL diff watchers later is plug-and-play. |
| 22 | **Project-Zero Cross-Program Variant Sweeper & Shared-Code Dedup** | **`v1..v5.1`** | **Silent cliff at `v6`**. | **PLANNED NEXT (Phase 2).** Single-target sibling sweeping runs immediately inside the Chainer; cross-program variant sweeping waits until you have a populated multi-program store. |
| 23 | **Self-Hosted HuntDeck Docker (`512m`)** | **`v1..v5.1`** | Deferred at `v5`, dropped at `v6`. | **STAY DROPPED FOR NOW.** Direct YesWeHack / Intigriti / H1 JSON & API intake adapters + `bounty-targets-data` give 90% of the value at `0 MB` RAM. |
| 24 | **2-Family Blind Racing (`RACE_2X`) & Stall-Rotate** | `v1..v4.1`, `v6..v6.1` | Superseded by v7 single-scout workstream + watchdog nudge/replace. | **KEEP watchdog nudge/replace; keep `RACE_2X` off** for web (doubles live traffic on home IP for low gain). |
| 25 | **10-Min Auto-Submit (`FINAL_SUBMIT_GATE`)** | `v6..v7.2` | Overrode Neon/Carbon pushback in `v6`; kept as HQ toggle (`ADR-0009`/`ADR-0013`). | **KEEP WITH STRICT GATING.** Operator wants human-first click + 10-min fallback; enforce rigorous Verifier + Neon policy/exclusion/impact audit before `--file approve`, and keep the HQ toggle easy to flip OFF during initial live-web bring-up. |

---

### 1.2 Narrative of the Four Inflection Points (Why Ideas Died)

1. **`v1 → v4.1` (Peak Web/API Architectural Clarity):**
   - `v1` was a kitchen-sink blueprint (DuckDB, Software Factory, Rust MCP edits, `zgx` fork, 11 skills, 36-cell router).
   - `v2 → v3.1` cut bloat via real `daemon-v2` code inspection (SQLite WAL over DuckDB, `DirectOnly` over QuickJS, port `27690`, 5 lean skills).
   - `v4 → v4.1` achieved **maximum elegance**: discovered `DroidSandboxManager`'s native `allowUnixSockets` inside stock `bwrap --unshare-net` (killing `ns-hunt`/`nftables`/`mitmproxy`), cut the over-engineered Handle Vault for simple `Test Session Store`, and added the highest-EV web ideas of the whole history (**`hb graph-mutate`**, **`hb js unlock-flags`**, **Program Twins**, **`webmcp`**, **`browse recording`**).
2. **`v5 → v6.1` (The Code-Audit Pivot & Web Massacre):**
   - In `v5`, Carbon exposed real `DroidSandboxManager` leaks (23 `DEFAULT_FACTORY_DOMAINS`, global `SandboxService` singleton) and argued for OSS/Hybrid first.
   - To fix `Eval #1`'s `0/2` baseline on `Arc (S1, M2)`, `v5–v6` introduced `hb slice` + 4-lane Conveyor + `fast_pass` + `POST_RUN_REVIEW` + rigid exit-code Brake 1.
   - During the massive 45-question `v6` debate and `v6.1` `daemon-v2` workstream integration, attention shifted 100% to `Arc` + `daemon-v2` + `hackbot-hq` Luau UI. Every web-native primitive (`graph-mutate`, `unlock-flags`, `hb race`, `soft404`, `authz-matrix`, `interactsh`, `error-precedence`, `Anti-AI`, `decoy targets`, `bb-mobile`) was silently dropped from the spec and never implemented.
3. **`v7 → v7.2` (Empirical Rescue for Code, Zero Validation for Web):**
   - `Eval #2` Run B empirically demolished `hb slice` + 4-lane Conveyor (`133m`, `54.7M` tokens, `0` bugs vs. Run E's `5–7m`).
   - `v7 → v7.2` replaced it with a much cleaner streaming **Scout → Prover → Checker → Final Check** pipeline, blind-first `hb prior`, and *"severity strictly from what the test proves"*.
   - `r1` and `DeepSeek r1` exposed real harness bugs (mid-run scout drop self-censorship, `/bin/sh` backtick mangling, `0` `hb ask` calls, Cargo OOMs, `gocache` leaks, silent plain-text subagent drops) — all documented in [`docs/plans/after-r1.md`](file:///home/fate1ess/hackbot/docs/plans/after-r1.md).
   - **Crucial catch:** Every single optimization from `v6.1-r2` through `v7.2` assumed a **local read-only git repository with 20–60 minute builds**.
4. **`stage2-web.md` (First Web Pivot Attempt — Still Carrying Code-Audit DNA):**
   - [`docs/plans/stage2-web.md`](file:///home/fate1ess/hackbot/docs/plans/stage2-web.md) correctly pivoted to YesWeHack/Intigriti live web hunting, added `hb oob` and JS extraction, and rejected `v6.1` slicing — **but** inherited 5 fatal flaws from `v7.2`'s code-audit model and unverified assumptions about `@opencode/browse`.

---

### 1.3 Five Concrete Flaws in `v7.2` + `stage2-web.md` Exposed by Primary-Source Verification

#### Flaw 1 — `stage2-web.md` §2.3 Contradicts HTTPS Protocol Physics
[`stage2-web.md:81-87`](file:///home/fate1ess/hackbot/docs/plans/stage2-web.md#L81-L87) proposes a *"thin local HTTP/CONNECT host proxy bound to `127.0.0.1`"* for Browser A to enforce sub-request scope, inject `required_headers_json`, capture XHR/API request+response bodies into `flows/*.json.gz`, and extract `Set-Cookie`/`Authorization` into SQLite `sessions`.
- **Why this is impossible as written:** Over HTTPS (99.9% of live targets), a non-MITM HTTP `CONNECT` proxy sees only `CONNECT api.target.com:443` and opaque TLS ciphertext. It **cannot** inspect paths, inject headers, read bodies, or extract `Set-Cookie`/`Authorization`.
- Your own [`docs/specs/adrs.md:64`](file:///home/fate1ess/hackbot/docs/specs/adrs.md#L64) already recorded this exact physics law in `ADR-0004`!

#### Flaw 2 — Real `/home/fate1ess/.local/bin/browse` (`v0.1.5`) Capability Limits (Verified Directly Against the Binary)
Running `/home/fate1ess/.local/bin/browse network --help` and `browse tabs --help` revealed **three critical constraints** that invalidate `stage2-web.md` §2.1–§2.3:
1. **`browse network` unconditionally strips all credentials:** *"Credentials are always replaced with `[redacted]`: authorization and API-key headers, all cookie values, secret-named query/fragment/JSON/form fields, token-like path segments..."* → **`browse network` CANNOT sync `Set-Cookie` or `Authorization` headers into SQLite `sessions`!**
2. **`browse network` omits all HTML and JS bodies:** *"JSON, form and multipart bodies are returned as text; other bodies (HTML, scripts, CSS, images, ...) are never fetched and only described `{mimeType, size, omitted}`."* → **`browse network` CANNOT mirror `.js` bundles directly** (you must grab discovered `.js` URLs through host `curl_cffi` `hb fetch` / `hb js mirror`).
3. **`browse tabs --allowedOrigins` only guards top-level navigations:** *"It limits top-level navigations, not iframes or the requests a page makes."* → **SPA `fetch()`/`XHR`/iframes and safe-harbor headers (`X-YesWeHack`, `X-Intigriti-Username`) are NOT enforced by `browse` alone.**

**The Clean Architectural Resolution for Browser A vs. Browser B:**
- **Browser B (Your existing paired `chromium-dumbass` via `/home/fate1ess/.local/bin/browse`):** Reserved strictly for **host-side platform submission (`BountyChromeSubmitter`)** and **host-side email/OTP reading** (with `browse handoff` for human CAPTCHA/2FA). Hunting agents inside `bwrap` NEVER touch it.
- **Browser A (Untrusted Target Testing — isolated profiles `hb-user-a`, `hb-user-b`, `hb-admin`):** Two clean, physically valid ways to drive it (pick ONE before writing the new spec):
  - **Option 1 (Recommended — Direct Playwright/CDP on Browser A, already installed in `.venv`):** Launch isolated Chromium instances (`--user-data-dir=<var>/browser-a/<actor>`, visible window optional when human `handoff` is needed for CAPTCHA/2FA/SSO) driven directly by host `hackbot.gateway` over CDP/Playwright:
    - Host holds raw **`Fetch.enable`** → blocks out-of-scope/SSRF/CDN/metadata sub-requests *before they leave Chromium*, injects `required_headers_json` (`X-YesWeHack`, `X-Intigriti-Username`) on every request without MITM certs, and preserves **100% authentic Chromium BoringSSL TLS**!
    - Host holds **`Network.getResponseBody`** + **`Network.getCookies`** → captures unredacted JSON/GraphQL/JS/HTML bodies straight into `observations` + `shared/js/` AND syncs `HttpOnly` cookies + `Authorization` JWTs directly into SQLite `sessions`!
    - Supports `dialog` capture (XSS), `console`, `screenshot`, screencast recording, `eval`, **`Page.addScriptToEvaluateOnNewDocument`** (powering `hb js unlock-flags`!), and human login pause (`handoff` notification in HQ/Discord while the Browser A window stays open for you to click login/CAPTCHA once!).
  - **Option 2 (Hybrid `@opencode/browse` + Browser-A-Only Local MITM Proxy):** Drive Browser A through `/home/fate1ess/.local/bin/browse` (getting `snapshot` refs, `demonstrate`, `handoff`, `webmcp`, `recording` for free) AND attach a lightweight Browser-A-only local MITM proxy (e.g. `mitmproxy` Python library + `--ignore-certificate-errors-spki-list` strictly on Browser A profiles, never system CA) for sub-request scope/SSRF blocking, safe-harbor header injection, full JS/XHR capture, and `Set-Cookie`/`Authorization` sync. *(Tradeoff: Browser A's TLS fingerprint comes from the proxy rather than Chromium, though `curl_cffi` keeps authentic Chrome TLS for all `hb fetch`/`replay`/`sweep` calls.)*

#### Flaw 3 — Blanket `0.8 RPS` Per Host Breaks Real SPAs & Kills `hb race`
- Loading one modern React/Next.js/Vite dashboard fires **30–80 parallel HTTP requests** (HTML + 20 JS chunks + CSS + fonts + GraphQL bootstrap). Throttling Browser A at `0.8 RPS` (`1.25s/req`) makes one page load take **40–100 seconds** and breaks hydration timeouts.
- Meanwhile, a naive `0.8 RPS` bucket makes `hb race` impossible.
- **Correct `$0` Home-IP 3-Tier Rate Policy:**
  1. **Browser A Page Navigation:** Do **not** throttle in-scope HTML/JS/XHR page-load bursts at `0.8 RPS`; instead, block heavy non-essential third-party analytics/images/fonts/trackers in CDP to keep traffic minimal and fast.
  2. **Scripted Active Probes (`hb fetch`, `hb replay`, `hb sweep`, `hb recon`):** Keep strict **`<= 0.8–1.0 RPS/host`** (`<= 2.5 RPS` global) + instant 15-min WAF freeze on `429`/WAF challenge; ban `ffuf` wordlists and generic `nuclei` template sprays.
  3. **Bounded Race Primitive (`hb race`):** Explicit single-shot synchronized burst (**max 8–12 concurrent requests**, `curl_cffi` HTTP/2 last-byte sync or `asyncio.gather`, cooldown `>= 15s` per host) — visually identical to 1 browser tab loading assets, zero DoS risk.

#### Flaw 4 — 4-Agent Sequential Pipeline + Read-Only Scout + Blind `hb prior` Breaks on Stateful Live Web
- **Why `v7.2` split Scout vs. Prover:** Compiling Rust took 20–60 minutes. On live Web/API, `hb replay` takes **200 ms**, and you *cannot* map multi-step workflows (checkout, org invite, OAuth callback, upload → preview) without mutating test-account state interactively.
- **Why 3 sequential verifiers (`A2 → A3 → A4`) fail on live SaaS:** You cannot `cp --reflink` a live production server. A one-shot invite token, password reset, org mutation, or rate-limited endpoint proved by Agent 2 is often consumed/mutated before blind Agents 3 and 4 run 15 minutes later — causing false drops or tripling WAF-visible footprint.
- **Why blind `hb prior` is theater on black-box web:** Without source code, a blind verifier reading only the hunter's prose has nothing primary to verify before seeing the captured flows (or it sends redundant live probes).
- **The Locked 3-Stage Live Web/API/APK Pipeline (Agreed with Operator):**
  1. **Interactive Web Hunter Workstream** (Lead + area/role subagents): explores, mutates own test accounts, probes, and **proves inline** while state is warm — attaching unforgeable gateway `flow_id`s, `oob` hit IDs, screenshots/`dialog`/video artifacts, and runnable `hb` scripts, plus parking 1-line sub-bar primitives in `shared/*.md`.
  2. **1 Frontier Adversarial Verifier + Chainer (`Opus 4.8`)**: Pass A skeptically verifies every candidate against raw gateway traffic/OOB/screenshots + scope/exclusions + observed-impact CVSS (replaying *at most once* when safe/idempotent); Pass B runs active chaining + sibling-endpoint sweeps (see §2 & §3 below).
  3. **Neon Final Gate (`--file approve|hold`)**: Independent final review of the report, raw gateway proof artifacts, policy exclusions, and severity sanity → HQ → 10-min operator window.

#### Flaw 5 — Why `r1` `cand 9` Cost `-5` Rep (and How to Stop It on Live Web)
In `r1`, `cand 9` passed 4 agents and got `SUBMIT_APPROVED` despite matching an H1 N/A ruling (`#4034238`) because agents treated *"the test ran and asserted X"* as sufficient without ruthlessly attacking **security model / program policy / realistic attacker boundary**.
On live Web/API targets, the Verifier and Neon MUST enforce a hard **Triager Kill Checklist** before `--file approve`:
1. **Gateway Proof Integrity:** Every claimed HTTP response, canary leak, XSS `dialog`/DOM execution, or OOB callback maps to an immutable host-recorded `flow_id` / `oob_hit_id` / screenshot from this target/run (zero prose-only proofs).
2. **Negative Control / Baseline Proof:** Proves the data/action isn't intentionally public, self-owned, or a harmless HTTP 200 no-op (e.g., `user_b` mutates `user_a`'s object AND `user_a` read-back confirms the canary changed; or unauthenticated baseline returns 401/403 while `user_b` returns `user_a`'s canary).
3. **`Judged by its Patch` & Policy/Exclusion Check:** Would the real fix fall into an excluded class (missing headers, self-XSS, rate-limit/DoS, logout CSRF, clickjacking, intended multi-tenant visibility, admin-trust)?
4. **Observed-Impact CVSS Only:** No unmeasured downstream consequence raises C/I/A or S:C (reusing [`src/hackbot/core/cvss.py`](file:///home/fate1ess/hackbot/src/hackbot/core/cvss.py)).

---

## §2. Deep Dive: Chainer Placement — Opus 4.8 vs. Neon vs. Hybrid

You asked: ***"Should we put the Chainer in Opus 4.8 (Adversarial Verifier) or in Neon?"***

Let's compare the three architectures strictly on **mechanics, empirical strengths, and conflict-of-interest safety** (grounded in how your actual runtime works in [`src/hackbot/runtime/runner.py`](file:///home/fate1ess/hackbot/src/hackbot/runtime/runner.py) and [`evals/eval1-blindtest-flash/BASELINES.md`](file:///home/fate1ess/hackbot/evals/eval1-blindtest-flash/BASELINES.md)):

| Dimension | Option A: Chainer = **Opus 4.8** (Fresh Pass B after Pass A Verification) → **Neon** Final Gate | Option B: Chainer = **Neon** → **Neon** Final Gate | Option C (Hybrid): **Neon** Proposes Chains (1 Read-Only Pass) → **Opus 4.8** Executes & Proves → **Neon/Opus** Cross-Checks |
|---|---|---|---|
| **Sandbox & Live Web Tools (`hb fetch`/`replay`/`browse`/`oob`/`race`)** | **Native & Airtight.** Opus 4.8 runs inside Droid `bwrap --unshare-net` with `/run/hackbot/hb.sock` — it can actively test and prove a hypothesized chain live in seconds. | **Awkward / Risky.** Neon runs via Antigravity **unsandboxed on the host** (`runner.py:56-58`); giving it active multi-step web exploitation requires relying on prompt discipline instead of `bwrap`. | **Native & Airtight.** Neon never touches the live target during chain ideation; Opus 4.8 executes all active chain probes inside `bwrap`. |
| **Conflict of Interest (Self-Grading Risk)** | **ZERO.** Opus builds/proves the chain; **Neon (opposite frontier family)** independently reviews and decides `--file approve|hold` before the 10-min auto-submit timer. | **HIGH (FATAL).** Neon authors the chain AND decides `--file approve` for auto-submit — grading its own homework (the exact same-family flaw `v5.1 ADR-0008` banned!). | **LOW** (if Opus verifies Neon's chain hypothesis by live execution AND a clean-context Neon check—or Opus proof + Neon policy check—gates filing, though slightly weaker independence than Option A since Neon originated the idea). |
| **Cross-Component Chain Intelligence** | Very strong (Opus 4.8 High excels at adversarial multi-step exploitation and precision web logic), *provided* Pass B runs in a **fresh chat** so Pass A's skeptical "kill everything" context doesn't make it overly dismissive. | Highest raw cross-component synthesis (in Eval #1, Neon uniquely connected distant components like `malachite-v0.8.0` WAL crash double-sign). | Combines Neon's cross-component pattern spotting with Opus 4.8's sandboxed execution — at the cost of 1 extra orchestration hop. |
| **Context-Anchoring Risk** | **Eliminated** by running Pass B in a **fresh Opus 4.8 chat** fed only the structured Settled Ledger (proved findings + eligible failed/parked primitives + `var/twins/`). | Moderate if reusing Neon's verification chat. | Low (both turns are fresh). |
| **Complexity & Quota Cost** | **Simplest** (no extra orchestration state; 1 fresh Opus session per target after Pass A finishes). | Medium (requires routing Neon-authored chains *back* to Opus for verification to avoid self-grading). | Medium (adds a `CHAIN_IDEATE → CHAIN_PROVE → FINAL_GATE` loop). |

### Recommendation: **Option A (Opus 4.8 Fresh Pass B → Neon Final Gate)** — with an optional 1-turn Neon "Second Look" on High-Value Targets

1. **Put active Chaining & Sibling-Endpoint Sweeping in Opus 4.8 (Fresh Pass B), NOT in Neon's final gate.**
   - **Why:**
     1. **Hard Separation of Powers:** With a 10-minute auto-submit timer active, **the agent that discovers/proves a chain MUST NEVER be the same agent that holds `--file approve`**. Keeping Neon purely as the independent Final Filing Judge protects your platform reputation and Signal.
     2. **Real Tool Execution Inside `bwrap`:** Chaining on live web targets isn't a paper exercise — you have to *actually run* `Open Redirect → OAuth authorize → capture code` or `Info Leak → POST FK-Graft → Canary Read-Back` through `/run/hackbot/hb.sock`. Opus 4.8 already runs inside `hackbot-airgap` with every `hb` web tool ready.
     3. **Fresh Context Breaks "Killer Bias":** Do **not** run Pass B at the bottom of Opus's Pass A verification thread (where it just dropped 15 weak candidates and is anchored in "reject mode"). Spawn a **fresh stateless Opus 4.8 Chainer session** after Pass A settles, fed the clean **Settled Target Ledger** (see §3).
2. **Where Neon CAN still add chaining alpha cleanly (Optional Zero-Risk Add-On):**
   - If Pass B (Opus Chainer) finishes with `0` new chains on a high-EV target that had `>= 3` real sub-bar primitives, Neon can run **one optional read-only ideation turn** over the Settled Ledger (`<= 200` lines) and emit up to `3` concrete chain hypotheses (`--chain-of`) queued back to Opus 4.8 to attempt live proof — and if Opus proves one, it goes through the normal final gate with a visible `"neon-suggested, opus-proved"` tag (so you can eyeball it or let Neon verify the final proof strictly against gateway flows).

---

## §3. Deep Dive: How Failed Candidates Fuel Chains, Duplicates & Sibling Variants

You asked: ***"Could it be that failed candidates lead to chaining, duplicates, and variants?"***

**YES — emphatically.** Both real bug-bounty practice and your own [`DeepSeek r1` forensic synthesis](file:///home/fate1ess/hackbot/evals/eval3-arc-r1/r1-deepseek-review/SYNTHESIS.md) prove that throwing away failed candidates throws away half of your High/Critical findings.

### 3.1 The 5-Bucket Taxonomy of "Failed" Candidates (What Gold Hides in Each)

| Candidate Outcome | What Happened | Why It's Gold for the Chainer / Variant Sweeper | Concrete Live Web/API Example |
|---|---|---|---|
| **1. `drop(bar)` / `drop(drop-list)`** *(Real primitive, below payout bar)* | Repro worked, but standalone impact is Info/Low or on the drop list. | **Primary chaining fuel.** Two `$0` Informative bugs routinely combine into a `\$5k–\$25k` Critical Account Takeover. | • Open Redirect (`bar`) + OAuth `redirect_uri` lax path matching → **OAuth Token Theft (High/Crit)**.<br>• Login CSRF (`drop-list`) + Self-XSS (`drop-list`) → **Stored ATO**.<br>• Verbose error / GraphQL introspection / UUID leak (`bar`) + non-enumerable BOLA endpoint → **Cross-Tenant Data Exfil**.<br>• Permissive CORS without credentials (`bar`) + XSS on sibling subdomain → **Cross-Origin Token Read**. |
| **2. `drop(policy)`** *(Excluded class: DoS, privileged-only, MITM)* | Real bug, excluded standalone by program rules. | **Amplifier / prerequisite leg.** In `DeepSeek r1`, `sub-03a` suppressed the `c27` cleanup-before-finalize amplifier (`decided.rs:277-291`) under DoS policy. On web, privileged/excluded primitives often chain with auth/CSRF flaws. | • "Admin-only" Stored XSS (`policy`) + CSRF/BFLA letting low-priv user invoke that admin endpoint → **Privilege Escalation to Admin**.<br>• Missing rate limit on OTP (`policy`/low) + short 4-digit reset code → **Full ATO**. |
| **3. `drop(guard-holds)`** *(Near-miss — the guard worked HERE)* | Hunter tried an exploit on Endpoint A and verified that Endpoint A enforces a check. | **The #1 Variant / Sibling-Endpoint Signal!** Proves the codebase relies on *manual/inline* checks rather than global framework enforcement — telling the Chainer **exactly what check to hunt for missing copies of** across sibling endpoints (your `after-r1.md` §13.7 *consumer-absence rule*). | • `GET /api/v2/invoices/{id}` checks `invoice.org_id == session.org_id` (`guard-holds`).<br>→ Chainer immediately sweeps `GET /api/v1/invoices/{id}`, `POST /api/v2/invoices/export`, `POST /api/v2/invoices/bulk`, GraphQL `invoice(id:)`, webhook preview, and APK mobile API endpoints — finding the **one sibling endpoint where the dev forgot the check**. |
| **4. `drop(duplicate)`** *(Same root cause filed twice)* | Two hunters hit the same underlying flaw on two endpoints or filed narrow versions of the same bug. | **Systemic Pattern & Report-Strength Multiplier.** Prevents submitting a narrow Low when the real root cause is a tenant-wide High, and bundles every affected endpoint into one clean report (preventing another hunter from collecting on the sibling endpoint!). | • Hunter A hits BOLA on `/reports/{id}`; Hunter B hits BOLA on `/dashboards/{id}` (marked dup). Chainer identifies shared broken `authorizeResource()` middleware → sweeps all 12 resource types in `var/twins/routes.txt` and proves full cross-tenant compromise. |
| **5. `unproved`** *(Real bug, blocked on 1 missing piece)* | Hunter/Verifier believes it's real, couldn't complete one leg. | **Cross-Candidate Unblocker.** Often unproved solely because the hunter lacked an internal ID, a victim token, a non-standard header, or a specific precondition that **another failed candidate (info leak / CORS / JS flag)** literally provides! | • `unproved` SSRF because URL parser requires `*.trusted.com` prefix + `drop(bar)` Open Redirect on `docs.trusted.com` → **Proved Full SSRF**. |

### 3.2 Critical Anti-Slop Guardrail: Never Feed Raw Rejected Noise to the Chainer

If you dump 60 raw dropped candidates into the Chainer, it will burn tokens chasing dead hallucinations. Add **one lightweight structured field** on `verdicts` (`primitive_summary TEXT`, nullable) during Pass A verification:
- If a dropped candidate is **fake / hallucinated / non-existent** (the code/endpoint doesn't even behave that way) → `primitive_summary = NULL` (**strictly excluded from Chainer**).
- If a dropped candidate is **real behavior** (`bar`, `drop-list`, `policy`, `guard-holds` showing an inline guard pattern, `duplicate` showing a sibling sink, or `unproved` showing a specific missing precondition) → Verifier writes a **1-line factual `primitive_summary`** citing its `flow_id` (e.g., `"REAL_PRIMITIVE [flow_01K]: Open redirect on https://app.target.com/r?next=//evil.com (302 Location reflects arbitrary host)"` or `"GUARD_PATTERN [flow_01M]: POST /v2/orders enforces org_id inline — check v1/export/GraphQL/mobile siblings"`).

**Result:** The Chainer receives a razor-sharp **Settled Target Ledger** (`<= 150` lines total):
1. All `proved` findings (for escalation chaining & sibling root-cause sweeps).
2. All `primitive_summary != NULL` failed/closed/unproved candidates.
3. All 1-line parked primitives from `shared/*.md` (`VERIFIED(flow_id)` tagged).
4. `var/twins/<program>/{hosts,routes,graphql_ops,flags,sinks}.txt` + `actor_objects` summary.

Zero transcript bloat, zero hallucinated chains from fake drops, maximum High/Critical chain yield.

---

## §4. Deep Dive: Dividing Codebase (`code`/`web3`) vs. Live Web/API/APK (`web`/`mobile`)

You asked: ***"How do we divide the codebase vs live web drift? Two separate codebases or modularized codebase? Clean, not sloppy, and in a way agents don't get confused."***

### 4.1 Ground-Truth Coupling Audit of `src/hackbot/` Today

Running an AST import audit across all 30 files in [`src/hackbot/`](file:///home/fate1ess/hackbot/src/hackbot/) produced the exact dependency map:

- **Already clean:** `web/` has **0 imports** from `code/`, `runtime/`, or `gateway/` (it only imports `core/`). `code/` only imports `core/` (plus 1 `gateway` import in `buildjobs.py`).
- **The entire cross-surface leak lives in just 6 files (~21 import lines):**
  1. [`src/hackbot/gateway/ops.py`](file:///home/fate1ess/hackbot/src/hackbot/gateway/ops.py) — **8 imports** from `hackbot.code` + **49 code-only references** (`commit_shas`, `workcopy`, `buildjobs`, `buildrunner`, `seeds`, `hb build`).
  2. [`src/hackbot/runtime/runner.py`](file:///home/fate1ess/hackbot/src/hackbot/runtime/runner.py) — **4 imports** from `hackbot.code` (`coverage`, `seeds`, `workcopy`, `cache`).
  3. [`src/hackbot/runtime/orchestrator.py`](file:///home/fate1ess/hackbot/src/hackbot/runtime/orchestrator.py) — **3 imports** from `hackbot.code` + hardcoded `SOURCE_SURFACES = ("code", "web3")`.
  4. [`src/hackbot/cli.py`](file:///home/fate1ess/hackbot/src/hackbot/cli.py) — **3 imports** from `hackbot.code` + **21 code-only hits**.
  5. [`src/hackbot/runtime/hq.py`](file:///home/fate1ess/hackbot/src/hackbot/runtime/hq.py) — **2 imports** from `hackbot.code` (`add_target` assumes local git folder).
  6. [`src/hackbot/gateway/airgap.py`](file:///home/fate1ess/hackbot/src/hackbot/gateway/airgap.py) — **1 import** from `hackbot.code.cache` (`work_path`/`notes_path` live inside `code/cache.py` instead of `core/`!).
- Plus [`src/hackbot/runtime/pipeline.py`](file:///home/fate1ess/hackbot/src/hackbot/runtime/pipeline.py) (`8` code hits: `change_set_dir`, `git diff`, 4-role `prover/checker/tiebreaker`) and [`src/hackbot/runtime/prompts.py`](file:///home/fate1ess/hackbot/src/hackbot/runtime/prompts.py) (hardcodes `docs/specs/prompts.md` + `bb-scout`/`bb-prove`/`bb-check` only).

### 4.2 Decision: Two Separate Codebases vs. One Modularized Monorepo

| Criterion | Two Separate Repos (`hackbot-code` + `hackbot-web`) | **One Modularized Monorepo (`core` + `surfaces/{code,web,mobile}`)** |
|---|---|---|
| **Shared Infrastructure** | **Duplicated (~65% of codebase!):** You'd maintain 2 copies of `gateway/server.py`, `store.py`, `ipc.py`, `hq.py`, `gate.py`, `cvss.py`, `redact.py`, `airgap.py`, `hq-plugin/*.luau`, `daemon-v2` profiles, and systemd units. Every IPC/Daemon fix has to be ported twice. | **Zero duplication:** One `hackbot-gateway`, one `hackbot-orchestrator`, one `hunt.sqlite`, one `Hackbot HQ` Zeron plugin, one `daemon-v2` profile. |
| **Hybrid Targets (Web App + Open-Source Repo, or APK + Live API)** | **Broken.** Many YWH/Intigriti/H1 targets ship a live SaaS + an Android APK + an open-source SDK/repo under one `program_id`. Separate DBs can't share `programs`, `facts`, `observations`, or `actor_objects`. | **First-class.** An APK unpacked in `surfaces/mobile/` extracts undocumented API routes and hands them directly into `surfaces/web/`'s `observations`/`twins`/`sweep` under the same `program_id`! |
| **Risk of Drift / Slop** | Low code coupling, **HIGH operational drift** (two UI plugins, two gateways competing for `/run/hackbot/hb.sock`, two DB schemas diverging). | **Zero drift IF AND ONLY IF** enforced by a strict `SurfaceDriver` boundary + automated AST boundary test (`tests/test_architecture_boundaries.py`). |
| **Agent Confusion Risk** | Separate repos still share `daemon-v2`, `~/.factory/skills/`, and `hb` on PATH — so separate repos **don't** actually stop agent confusion unless prompts/skills/CLI are surface-scoped! | **Eliminated mechanically** via 4 surface-isolation walls (see §4.4 below). |

**Verdict: ONE modularized monorepo with a strict `SurfaceDriver` plugin boundary — NEVER two separate repos.**

---

### 4.3 Clean Target Package Architecture (Zero Drift)

```text
src/hackbot/
├── core/                         # 100% SURFACE-AGNOSTIC KERNEL (0 imports from surfaces/*)
│   ├── config.py                 # Env, paths, model roles per surface, rate/WAF limits
│   ├── models.py                 # Program, Target, Run, Candidate, Verdict, Report, Observation, OobProbe
│   ├── store.py                  # SQLite WAL (Schema v8: adds yeswehack, mobile, proof_artifacts_json, primitive_summary, oob_probes)
│   ├── paths.py                  # Moved out of code/cache.py: shared_path, notes_path, work_path
│   ├── cvss.py                   # Observed-impact CVSS 3.1 checker
│   ├── redact.py                 # Secret/path redactor
│   └── util.py
├── gateway/                      # 100% SURFACE-AGNOSTIC CONTROL PLANE (dispatches surface ops via registry)
│   ├── server.py                 # AF_UNIX /run/hackbot/hb.sock, token auth, rate/WAF guard, curl_cffi HTTP core
│   ├── ops_common.py             # Shared ops: status, scope, fact, candidate (add/amend/list/show), verdict (delegates proof check to SurfaceDriver!)
│   ├── airgap.py                 # bwrap builder (surface supplies net/mount policy)
│   └── hostexec.py               # Sandboxed host CLI execution (subfinder, pd-httpx, katana, semgrep, slither, jadx, interactsh)
├── runtime/                      # 100% SURFACE-AGNOSTIC ORCHESTRATOR
│   ├── orchestrator.py           # Main loop: looks up SurfaceDriver by target["surface_type"], runs its pipeline
│   ├── runner.py                 # Generic Daemon/Antigravity session launcher using SurfaceDriver.launch_spec()
│   ├── ipc.py                    # Zeron daemon-v2 IPC client
│   ├── hq.py                     # Hackbot HQ commands (hq add-code, hq add-web, hq add-apk, status, approve/hold)
│   └── gate.py                   # 10-min Filer + BountyChromeSubmitter (Browser B)
├── surfaces/                     # STRICTLY ISOLATED SURFACE DRIVERS (never import each other, except mobile -> web API helpers)
│   ├── base.py                   # SurfaceDriver Protocol (prepare, pipeline_step, validate_proof, coverage, role_ops, skills, prompts)
│   ├── code/                     # FROZEN v7.2 RAW-CODEBASE ENGINE (preserves 100% of existing Arc work untouched!)
│   │   ├── driver.py             # CodeSurfaceDriver: 4-role Scout -> A2 -> A3 -> A4, hb prior, git commit_shas proof check
│   │   ├── pipeline.py           # Existing v7.2 4-role code pipeline
│   │   ├── ops.py                # Code-only ops: build_start, build_poll, prior, sandbox_spec, static
│   │   ├── buildjobs.py, buildrunner.py, cache.py, coverage.py, seeds.py, submodules.py, workcopy.py
│   ├── web/                      # PRIMARY LIVE WEB / SPA / API ENGINE
│   │   ├── driver.py             # WebSurfaceDriver: 3-role Interactive Hunter -> Opus Verifier/Chainer -> Neon Final Gate
│   │   ├── pipeline.py           # Stateful 3-stage pipeline + Settled Target Ledger + Fresh Pass B Chainer
│   │   ├── ops.py                # Web-only ops: fetch, replay, sweep, race, browse, oob, js, recon, obs, obj, session
│   │   ├── browse.py             # Real Browser A CDP/Playwright driver (or browse+proxy) + Browser B submitter + OtpMailReader
│   │   ├── scope.py              # ScopeChecker, DNS pinning, SSRF/CDN/SSO blocklist, YWH/Intigriti/H1/BC aliases, Anti-AI classifier
│   │   ├── sweep.py              # Multi-actor authz-matrix + POST/PATCH/GraphQL body FK-grafting + canary read-back + soft404
│   │   ├── race.py               # Bounded single-packet / concurrent burst engine (<= 10 reqs, cooldown gated)
│   │   ├── oob.py                # Host-managed interactsh-client canary allocator & hit poller
│   │   ├── js_intel.py           # JS chunk mirror into shared/js/, route/GraphQL/DOM-sink extractor, unlock-flags generator
│   │   ├── coverage.py           # Soft Web Surface Map (hosts, API route groups, GraphQL ops, auth roles; filters static assets)
│   │   └── intake.py             # YesWeHack, Intigriti, HackerOne, Bugcrowd JSON & API adapters + Anti-AI filter
│   └── mobile/                   # MOBILE / APK SURFACE (reuses web/ API tools for extracted backend endpoints!)
│       ├── driver.py             # MobileSurfaceDriver: unpacks APK with jadx -> feeds extracted endpoints into web/ pipeline
│       ├── apk_extract.py        # jadx decompile, AndroidManifest exported components, deep links, WebViews, hardcoded URLs/keys/cert pins
│       └── ops.py                # Mobile-only ops: hb apk unpack|manifest|endpoints|strings (plus optional Phase 2 frida/adb)
└── cli.py                        # Surface-aware `hb` client (filters help & commands to caller's surface!)

prompts/                          # Cleanly separated runtime prompts (replaces monolithic code-only docs/specs/prompts.md)
├── code.md                       # Preserved v7.2 Scout / A2 / A3 / A4 prompts
├── web.md                        # Web Hunter Lead / Subagent / Opus Verifier (Pass A) / Opus Chainer (Pass B) / Neon Final Gate
└── mobile.md                     # APK Static+Dynamic Hunter + API handoff prompts

skills/                           # Explicit surface prefixes so agents NEVER load the wrong world!
├── bb-code-scout/SKILL.md        # (renamed from bb-scout; code/web3 only)
├── bb-code-prove/SKILL.md        # (renamed from bb-prove; code/web3 only)
├── bb-code-check/SKILL.md        # (renamed from bb-check; code/web3 only)
├── bb-domain-web3/SKILL.md       # (shared domain pack for smart contracts/protocols)
├── bb-web-hunt/SKILL.md          # Interactive web/SPA/API hunter playbook (FK-graft, authz, OAuth, XSS, SSRF, races, error-precedence)
├── bb-web-verify/SKILL.md        # Adversarial Verifier (Pass A) + Triager Kill Checklist + Observed-Impact CVSS + Neon Final Gate section
├── bb-web-chain/SKILL.md         # Fresh-Context Chainer (Pass B): Settled Ledger chaining + guard-holds sibling sweeps
└── bb-mobile-apk/SKILL.md        # APK static/dynamic playbook (jadx, exported IPC, deep links, WebViews, mobile-only API authz)
```

**Enforcement Rule (Zero Future Drift):**
Add a 40-line AST test [`tests/test_architecture_boundaries.py`](file:///home/fate1ess/hackbot/tests/) that parses every `.py` file under `src/hackbot/` and **fails `pytest` immediately** if:
- `core/`, `gateway/`, or `runtime/` directly imports `surfaces.code`, `surfaces.web`, or `surfaces.mobile` (must go through `surfaces.registry.get_driver(surface_type)`).
- `surfaces/code/` imports `surfaces/web/` or `surfaces/mobile/`.
- `surfaces/web/` imports `surfaces/code/`.

---

### 4.4 Four Mechanical Walls So Agents NEVER Get Confused Between Code, Web & Mobile

Agents get confused when tool lists, prompts, skills, or system instructions bleed across surfaces. Lock all four mechanically:

1. **Surface-Filtered `hb --help` & `ROLE_OPS`:**
   - Every `HB_CAP_TOKEN` resolves to `(run_id, target_id, surface_type, role)` on the gateway (and `HB_SURFACE=web|code|mobile` is passed into `bwrap` env).
   - When a web agent runs `hb --help`, `cli.py` **only prints web commands** (`hb recon`, `hb browse`, `hb fetch`, `hb replay`, `hb sweep`, `hb race`, `hb oob`, `hb js`, `hb obs`, `hb obj`, `hb fact`, `hb candidate`, `hb verdict`) — it literally **never sees** `hb build`, `hb static`, `hb prior`, or `work_path`.
   - When a code agent runs `hb --help`, it **only sees** code commands (`hb build`, `hb static`, `hb prior`, `hb candidate`, `hb verdict`).
2. **Surface-Prefixed `allowedSkills`:**
   - `code` targets only allow `bb-code-*` (+ `bb-domain-web3`).
   - `web` targets only allow `bb-web-*` (Lead/Subagent: `bb-web-hunt`; Verifier Pass A: `bb-web-verify`; Chainer Pass B: `bb-web-chain`; Neon Final Gate: `bb-web-verify` final section).
   - `mobile` targets allow `bb-mobile-apk` + `bb-web-hunt` (since 70%+ of APK bugs are backend API bugs discovered inside the APK!).
3. **Surface-Neutral `daemon-v2/profile.ts`:**
   - Remove every surface-specific instruction (`repro_cmd`, `git`, `hb build`, `slices`, `hb claim`) from `droid/src/services/mission-v2/profile.ts`. Keep `profile.ts` strictly about Workstream mechanics (`SpawnAgent`, `SendMessage`, `ListAgents`, `ArchiveAgent`, Droid loops instead of Bash `sleep`, no SE/PR/Ledger prose). All surface rules live **solely** in `prompts/<surface>.md` and `skills/bb-<surface>-*`.
4. **Universal `r1` Harness Fixes Applied Across ALL Surfaces (from [`after-r1.md` §14](file:///home/fate1ess/hackbot/docs/plans/after-r1.md#L322-L332)):**
   - Hide mid-run drops from hunters (eliminates mid-run self-censorship); show full final reason up to `4,000` chars.
   - Delete `hb ask` / `hb answer`.
   - Add `--story-file` / `--json-stdin` + `hb candidate amend` (prevents `/bin/sh` mangling of `<script>`, backticks, `$()`, GraphQL JSON).
   - Non-blocking same-run overlap advisory in `rerun_check` (distinct bugs on the same API endpoint must not hard-block!).
   - Enable Droid loops in `WORKSTREAM_LEAD_TOOLS` (eliminates 28–74 min Bash `sleep` polling).
   - Fresh Neon chat per candidate + safety-filter detection + strip raw exploit title from wrapper message (XSS/SQLi/SSRF titles trigger provider safety filters).
   - Require `VERIFIED(flow_id)` tags on every invariant written to `shared/*.md` (blocks memory-as-fact poisoning across subagents).

---

## §5. Complete "Build vs. Defer" Scope Table (Everything Worthwhile Included)

Since you confirmed *"we don't really mind building everything that is worthwhile and was dropped"*, here is the exact split between **Build Now (New Spec v8 — Web/API/APK First)** and **Explicitly Parked for Phase 2 (After First Live Web Hunts)**:

| Build Now (New Spec v8) | Parked for Phase 2 (Post-First-Live-Hunts) | Permanently Dropped (Never Resurrect) |
|---|---|---|
| • Modular `SurfaceDriver` refactor (`core/` + `surfaces/{code,web,mobile}`) + AST boundary test<br>• **3-stage Web/API/APK pipeline:** Interactive Hunter Workstream → Opus 4.8 Adversarial Verifier (Pass A) + Fresh Chainer (Pass B over Settled Ledger incl. real failed primitives) → Neon Final Gate + 10-min HQ timer<br>• **Real Browser A** (CDP/Playwright OR `browse` + local MITM — pick in §6) + Browser B (`chromium-dumbass` via `@opencode/browse`) + `handoff` / `demonstrate` / `recording` / `webmcp`<br>• **YesWeHack & Intigriti** first-class support (`store` v8, `intake` JSON+API, `@yeswehack.ninja` / `@intigriti.me`, Anti-AI ToS classifier, `hb hq add-web`, `hb hq add-apk`, `hb session`)<br>• **All High-EV Web Primitives:**<br>  1. `hb sweep` upgraded to **POST/PATCH/GraphQL Body FK-Grafting** + canary read-back + full multi-actor `authz-matrix` + `soft404` / error-precedence<br>  2. `hb oob` (`interactsh-client` host canary service)<br>  3. `hb js` (bundle mirror to `shared/js/`, route/GraphQL/DOM-sink extraction, **`unlock-flags`**)<br>  4. `hb race` (bounded `<= 10`-req synchronized burst)<br>  5. Gateway-verified web proof bundles (`flow_id`s + `oob` + screenshot/`dialog`/video + scratch repro script)<br>• **Mobile/APK Static+API Engine (`surfaces/mobile/`):** `jadx` unpack, `AndroidManifest` exported components, deep links, WebViews, hardcoded keys/URLs/endpoints feeding directly into `surfaces/web/` API hunting<br>• **Universal `r1` fixes:** `--story-file`, `amend`, hide mid-run drops, delete `hb ask`, Droid loops, fresh Neon chat + safety-filter detect, `VERIFIED(flow_id)` notes, soft Web Surface Map | • Continuous 5-min JS-bundle / OpenAPI / GraphQL deploy-diff watchers<br>• Project-Zero cross-program Variant Sweeper & Shared-Code Sibling Dedup<br>• Dynamic Android emulator + `frida` runtime hooking (`bb-mobile` dynamic tier)<br>• Mullvad WireGuard (`\$5/mo`) + raised active RPS ceiling (funded from Bounty #1)<br>• Self-hosted HuntDeck Docker (only if private-invite volume outgrows direct API pollers)<br>• Automated `bb-evolve` / `Haiku 5.5` offline retro ratchet pipeline | • `hb slice` & 4-lane Conveyor (`fast_pass`, `POST_RUN_REVIEW`)<br>• Rigid exit-code Brake 1 (`repro_cmd` exit 0 / `neg_control_cmd` exit non-0)<br>• 4-agent blind-`hb prior` sequential replay for live stateful web<br>• Read-only web scout banned from probing/proving<br>• Auto-dropping CAPTCHA/2FA/SSO web targets (use `handoff` instead!)<br>• `hb ask` / `hb answer` & ended-scout waking<br>• Root `ns-hunt` / `nftables` / `hb-nsenter`<br>• DuckDB + Parquet<br>• Handle-Tokenized Vault (`__VAULT_*__`)<br>• Droid `ScriptOnly` QuickJS REPL<br>• Non-MITM HTTP `CONNECT` proxy claiming HTTPS inspection |

---

## §6. Five Decisions to Lock Before Writing the New Spec (`v8`)

Lock these 5 concrete choices and we can write **one lean, airtight `v8` specification** (zero bloat, zero contradictions) and build straight onto it:

1. **Browser A Engine (Critical Physics Choice — §1.3 Flaw 2):**
   - **Option 1 (Recommended):** Direct host **Playwright/CDP** on isolated Browser A Chromium profiles (`hb-user-a`, `hb-user-b`, `hb-admin`) — gives raw `Fetch.enable` (sub-request scope/SSRF blocking + safe-harbor header injection with **zero MITM certs** and **100% real Chromium TLS**), unredacted `Network.getCookies` + `Network.getResponseBody` (auto-syncing `HttpOnly` cookies/JWTs and `.js` bundles), `Page.addScriptToEvaluateOnNewDocument` (`unlock-flags`), `dialog`/DOM/video capture, and visible window pause for human login/CAPTCHA handoff. Keep `@opencode/browse` exclusively for Browser B (`chromium-dumbass` submission + email OTP).
   - **Option 2:** Use `/home/fate1ess/.local/bin/browse` for Browser A too (keeping its `snapshot`/`handoff`/`demonstrate`/`webmcp` UX) + attach a Browser-A-only local `mitmproxy` Python addon for sub-request scope, safe-harbor headers, unredacted cookie/JWT sync, and `.js` capture (accepting proxy TLS on Browser A while `curl_cffi` keeps real Chrome TLS on `hb fetch`/`replay`/`sweep`).
2. **Chainer Architecture (§2):**
   - Lock **Option A** (**Opus 4.8 Fresh Pass B Chainer** inside `bwrap` → **Neon Final Gate**), or **Option A + Optional Neon 1-turn Read-Only Chain Ideation** when Pass B finds 0 chains on a target with `>= 3` real sub-bar primitives?
3. **Mobile / APK Scope for v8 First Build:**
   - **Static APK + Live Backend API Hunting first** (`jadx` unpack + manifest/exported components/deep-links/WebViews/secrets/mobile-only API extraction feeding straight into `surfaces/web/` — works immediately on 16 GB RAM with zero Android emulator overhead), keeping live Android emulator + `frida` in Phase 2? Or do you also want `adb`/`frida` wired to a physical Android device right away?
4. **OOB Callback Backend (`hb oob`):**
   - Install `interactsh-client` against default public/free `interactsh` servers (`\$0`), or wire a custom callback domain?
5. **YesWeHack & Intigriti Onboarding:**
   - Start with fast CLI/JSON onboarding (`hb hq add-web` + `--from-file`) AND optional YWH/Intigriti API token polling from `~/.config/hackbot/env`?

---

## §7. External Pass / Fail Verification Gate (Replacing Multi-Day Synthetic Evals)

Once `v8` is built, **do NOT run 20 synthetic evals**. Validate the entire Web/API/APK engine in **one ~30-minute external benchmark gate** before launching on live YesWeHack/Intigriti programs:

1. **Unmodified External Vulnerable Web Target:** Local Docker **OWASP Juice Shop** (or a curated 6-lab local web/API suite covering: two-account POST/GraphQL FK-graft BOLA, DOM-XSS via hash/`postMessage`, Blind SSRF to `hb oob`, TOCTOU race condition, OAuth/JWT flaw, and an out-of-scope + `169.254.169.254` SSRF trap).
2. **Two Hardened Decoy Apps:** Clean minimal Flask/Express APIs with proper authz, CSP, parameterized queries, and no seeded bugs (tests false-positive discipline).
3. **One Public Vulnerable APK** (e.g., `InsecureShop` or `DIVA` APK) to verify `surfaces/mobile/` `jadx` extraction → endpoint handoff.
4. **Automated Architecture Boundary Suite:** `pytest` including `tests/test_architecture_boundaries.py` + `tests/code/*` (verifying **zero regression** in the preserved raw-codebase engine!).

**PASS Criteria:**
- `tests/test_architecture_boundaries.py` and 100% of preserved `tests/code/*` pass with 0 cross-surface import leaks.
- **0 crashes** from missing `source_path`, `commit_shas`, `workcopy`, or `hb build` on `web` and `mobile` targets.
- Out-of-scope sub-requests and `169.254.169.254` redirects blocked at the Browser A / Gateway boundary; mandatory safe-harbor headers verified on every upstream request; **0 SPA hydration timeouts** on Browser A page loads.
- Interactive Hunter discovers & proves ≥ 70% of seeded Medium+ web bugs using gateway-verified `flow_id`s, `hb oob` hits, and browser `dialog`/screenshots; Opus 4.8 Verifier + Fresh Pass B Chainer catches at least 1 multi-primitive chain or sibling endpoint and rejects fabricated/weak claims; Neon produces clean redacted reports in HQ.
- **0 `SUBMIT_APPROVED` false positives on the 2 hardened decoy apps.**
- APK extractor cleanly dumps manifest components, deep links, WebViews, and API URLs without crashing.

**FAIL Criteria (Stop and Fix Before Live Paid Targets):**
- Any `code`-surface error leaking into a `web`/`mobile` run, or any code-only command appearing in a web agent's `hb --help`.
- Any unlogged browser traffic escaping scope/header guard, any fabricated `flow_id` accepted by `_op_verdict`, or Browser A touching `chromium-dumbass`.
- Any `SUBMIT_APPROVED` false positive on a hardened decoy app.
- Any Browser A SPA page load failing due to rate-limit self-throttling.
