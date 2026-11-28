# Stage 2 Plan — Live Web / App / API Hunting (YesWeHack & Intigriti)

> **Status:** Planning document (Stage 2 architecture & build roadmap). No Python/source code edits have been made for Stage 2 yet.
> **Strategic priority:** Pivot primary focus to live **Web, Web App, and API** bug-bounty hunting (XSS, IDOR/BOLA, BFLA, SSRF, OAuth/SSO/auth flaws, business logic, GraphQL/REST) targeting **YesWeHack** and **Intigriti** (plus general web/API targets). Raw-codebase-only improvements are deferred unless they ship alongside or directly serve Stage 2.
> **Architecture choice:** Build on **Hackbot v7.2** (one streaming Scout workstream → A2 Prover → blind A3 Checker → blind A4 Final Check + Stateless Post-Proof Chainer Pass), **not** v6.1 slicing / Conveyor / Brake 1.

---

## Core Design Principles

1. **v7.2 pipeline with two web-native adaptations (reject v6.1):**
   - *Why v7.2 beats v6.1 for web/API:* v6.1's fixed URL slicing and rigid `repro_cmd` exit-0 / `neg_control_cmd` exit-non-zero Conveyor break on cross-endpoint flows (OAuth → ATO, upload → stored XSS, role A → role B IDOR), CSRF tokens, and SPAs. Meanwhile, v7.2's streaming Scout workstream matches live surface discovery naturally, and blind A3 + A4 replay prevents N/A/duplicate reports from damaging Researcher Signal on YesWeHack and Intigriti.
   - *Adaptation A — Scouts probe lightly, safely:* Black-box web scouting cannot be strictly "read-only." Web scouts use `hb recon`, `hb browse`, `hb fetch`, and light `hb sweep`/reflection probes to map attack surfaces and confirm real anomalies before handing deep exploitation and chaining to A2.
   - *Adaptation B — Flexible, agentic proofs (no `hb build` / git commits):* A2/A3/A4 freely combine `hb fetch`, `hb replay`, `hb sweep`, `hb browse` (`execute`/`eval`/`network`/`console`/`dialog`), `hb oob`, and custom Python scripts in their scratch dir calling `hb` over `/run/hackbot/hb.sock`.
2. **Strict control boundary:**
   - **Hard seatbelts at the host Gateway & Browser A Proxy (non-negotiable):** immutable `approved_scope_hash`, CIDR/private/metadata IP & third-party CDN/cloud/SSO blocking, DNS pinning (`CurlOpt.RESOLVE`), per-host/global rate caps (`<= 0.8` RPS/host, `<= 2.5` global), 15-min WAF freeze, mandatory safe-harbor headers (`required_headers_json`), `bwrap` `--unshare-net` airgap, and strict **Browser A** (untrusted test profiles) vs **Browser B** (operator bounty logins) separation.
   - **Full flexibility inside the sandbox:** no forced slicing, no rigid proof harness language, no line-by-line coverage gate blocking on static assets.

---

## §1. Verified Baseline & Carryover (`13,642` LOC)

Audited directly against `/home/fate1ess/Documents/Projects/BB/hackbot/hackbot/*.py`, installed host binaries, `.venv`, and pytest (`test_gateway_web.py`, `test_transport_static_recon.py`, `test_store_and_scope.py`, `test_hb_cli_static_recon.py`, `test_gate.py` → **`118 passed, 1 skipped`**):

### 1.1 Already Built & Reusable (~70.4% — `9,605` LOC)

| Subsystem | Verified Capability & Files |
|---|---|
| **Scoped HTTP Client (`hb fetch`, `hb replay`)** | [gateway.py:212-266](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/gateway.py#L212-L266), [gateway.py:484-620](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/gateway.py#L484-L620). Uses **`curl_cffi` `0.17.0`** (installed in `.venv`) with Chrome TLS/HTTP2 impersonation, DNS resolution + IP pinning (`CurlOpt.RESOLVE`), per-redirect-hop scope/SSRF checks, cross-host `Cookie`/`Authorization` stripping, `required_headers_json` enforcement, SQLite `sessions` cookie/Bearer injection, and gzipped flow capture (`flows/flow_*.json.gz`) into `observations`. |
| **Rate Limit & WAF Circuit Breaker** | [gateway.py:71-185](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/gateway.py#L71-L185). Token buckets (`<= 0.8` RPS/host, `<= 2.5` global), host leases during recon, 15-minute host freeze on `429` or `403`/`503` WAF signatures (Cloudflare, Incapsula, Sucuri, Akamai, AWS WAF), `waf` fact insertion, and Discord webhook alert. |
| **Scope & SSRF Guard** | [scope.py:1-165](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/scope.py#L1-L165). Immutable `approved_scope_hash`, host/URL glob include/exclude, `blocked_paths` normalization, private/loopback/CGNAT/IPv6-mapped/metadata IP blocking, and hardcoded CDN/cloud/SSO blocklist. |
| **IDOR / BOLA & Parameter Sweeper (`hb sweep`)** | [sweep.py:1-137](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/sweep.py#L1-L137), [gateway.py:680-697](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/gateway.py#L680-L697). `sweep_id_swap` (replays `user_a`'s `actor_objects` under `user_b`, checks `canary_token`), `replay_set`, and `diff_status_matrix` across multiple actors. |
| **Sandboxed Recon (`hb recon`)** | [gateway.py:904-1221](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/gateway.py#L904-L1221), [hostexec.py:478-669](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/hostexec.py#L478-L669). `bwrap`-sandboxed `subfinder`, `pd-httpx` (`-deny` private CIDRs, `-rlm`/`-delay`), and `katana` (`-fs fqdn`, `-dr`, `-cos`). **All three binaries are already installed** at `/opt/hb-tools/bin/{subfinder,pd-httpx,katana}`. |
| **Control Plane, CLI, Store & HQ** | `gateway.py` (AF_UNIX `/run/hackbot/hb.sock`), `hb.py` (already exposes `fetch`, `replay`, `sweep`, `browse`, `obs`, `fact`, `obj`, `recon`, `scope`), `hbops.py` (`ROLE_OPS` already grants web ops to scouts + A2/A3/A4), `store.py` (SQLite `programs`, `targets`, `sessions`, `observations`, `actor_objects`, `candidates`, `verdicts`, `priors`, `drafts`, `reports`), `pipeline.py` (v7.2 blind A2→A3→A4), `ipc.py`, `airgap.py`, `cvss.py`, `redact.py`, `hq.py`, `OtpMailReader` ([browse.py:194-251](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/browse.py#L194-L251)). |

### 1.2 Installed Host Browser & Python Toolchain (Verified)

- `/home/fate1ess/.local/bin/browse` (**`v0.1.5`**) installed, configured for `opencode` and `droid` (`~/.factory/mcp.json`), relay `http://127.0.0.1:19988`, currently paired with `chromium-dumbass`.
- `/usr/bin/chromium` present on host.
- `.venv` has `curl_cffi 0.17.0`, `httpx 0.28.1`, `playwright`, `pytest 9.2.0`.

### 1.3 Deferred Code-Only Modules (`4,037` LOC / `29.6%`)

Strictly for `code`/`web3` compiling, git patching, and source line tracking (left intact but dormant for `web` targets, still available if a YesWeHack/Intigriti program ships an open-source repo):
`workcopy.py` (`1,310 L`), `buildrunner.py` (`1,283 L`), `coverage.py` (`550 L`), `buildjobs.py` (`408 L`), `seeds.py` (`272 L`), `cache.py` (`173 L`), `submodules.py` (`41 L`).

### 1.4 Universal R1 Fixes Carried Over (`docs/AFTER-R1-PLAN.md` §14)

Every target-agnostic reliability fix already identified from Arc `r1` carries directly into Stage 2:
- **Hide mid-run scout drops & 4,000-char final reason** (`AFTER-R1-PLAN.md` §1–§2): stops web scouts from self-censoring after an early `bar`/`drop-list` drop (e.g., Self-XSS/missing-headers).
- **Remove `hb ask` / `hb answer`** (`AFTER-R1-PLAN.md` §3): zero uses across runs; slows pipeline.
- **Stateless Post-Proof Chainer Pass** (`AFTER-R1-PLAN.md` §4): chain proved findings + parked 1-line low-severity primitives (CORS, open redirect, CSRF, info leaks) into High/Critical impact and sweep sibling API endpoints for the same root cause.
- **Disable `WebSearch` for scouts** (`AFTER-R1-PLAN.md` §10 Dec. 5) & **enable Droid loops for Lead** instead of Bash `sleep` (`WORKSTREAM_LEAD_TOOLS` in `config.py`, `AFTER-R1-PLAN.md` §10 Dec. 6 / §13.6).
- **Agent 4 fresh chat per candidate + safety-filter detection + strip raw title** (`AFTER-R1-PLAN.md` §12.2): XSS/SQLi/SSRF titles trigger the same provider safety filters and cross-candidate bias.
- **`hb candidate add` `--story-file` / `--json-stdin` + `amend`** (`AFTER-R1-PLAN.md` §13.1): prevents `/bin/sh` mangling of `<script>`, backticks, `$()`, and GraphQL/JSON payloads.
- **Non-blocking same-run advisory in `pipeline.rerun_check`** (`AFTER-R1-PLAN.md` §13.2): distinct bugs on the same API endpoint must not hard-block.
- **Subagent `SendMessage` deliverable fix + `VERIFIED(flow_id)` note provenance + `<agent>-<slug>` scratch hygiene** (`AFTER-R1-PLAN.md` §13.3, §13.7).

---

## §2. Real Browser A (`@opencode/browse`) + Local Gateway Proxy

Currently [browse.py:73-118](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/browse.py#L73-L118) defaults to `SimulatedBrowserDriver` (stub strings only) and [browse.py:254-319](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/browse.py#L254-L319) leaves `BountyChromeSubmitter.driver = None`.

### 2.1 `OpenCodeBrowseDriver` (`hackbot/browse.py`)
Implement a concrete driver implementing `BrowserDriverProtocol` that runs `/home/fate1ess/.local/bin/browse` **strictly on the host** (agents inside `bwrap` still call `hb browse` over `/run/hackbot/hb.sock` and never reach port `19988` or Chromium directly):
- Map `hb browse <actor> <action>` to `browse` CLI / relay calls (`--browser <actor_browser_id>`):
  - `goto` / `navigate`, `snapshot`, `click`, `fill`, `type`, `press`, `select`, `hover`, `upload`
  - `eval` / `execute` (Playwright-style multi-step scripts for SPAs and XSS PoCs)
  - `dialog` (detect and capture JS `alert`/`confirm`/`prompt` invocations cleanly for XSS proof)
  - `network` & `console` (capture DOM console errors, `postMessage`, uncaught exceptions, XHRs)
  - `screenshot`, `screenshot_diff`, `recording` (saved to the caller's workspace `.hb/` or notes folder so A3/A4/HQ can inspect proof images)
  - `handoff` (pause and notify Operator when human interaction is required—SSO login, 2FA, CAPTCHA—without bypassing anti-bot checks)

### 2.2 Dual-Paired Browser Profile Isolation (Browser A vs. Browser B)
- **Browser B (Platform Filing Only):** Your existing paired Chromium profile (`chromium-dumbass` / dedicated `bounty-chrome` profile) stays exclusively for YesWeHack / Intigriti / HackerOne / Bugcrowd logged-in sessions. Driven **only** by `OpenCodeBountyChromeDriver` in `BountyChromeSubmitter` (staging/submitting cleared reports and triggering `captcha_paused` + `handoff` on CAPTCHA/2FA/expired auth).
- **Browser A (Untrusted Target Testing):** Launch isolated disposable Chromium instances (`chromium --user-data-dir=<var_dir>/browser-a/<actor> --proxy-server=http://127.0.0.1:<proxy_port> --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`), paired separately via `browse pair` (e.g., `hb-user-a`, `hb-user-b`, `hb-admin`).
  - Zero shared cookies, `localStorage`, or IndexedDB between `user_a`, `user_b`, and `admin`.
  - Zero access to Operator bookmarks, Gmail, or bounty platform logins.

### 2.3 Thin Local Host Proxy for Browser A (`hackbot/browse_proxy.py` or in `gateway.py`)
Because `_op_browse` ([gateway.py:699-722](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/gateway.py#L699-L722)) only checks the initial `args["url"]`, SPA `fetch()`/`XHR`/redirects/WebSockets or `eval` scripts inside Chromium would otherwise bypass gateway guardrails. A lightweight local HTTP/CONNECT host proxy bound to `127.0.0.1` solves four requirements together:
1. **Scope & SSRF on every sub-request:** Enforces `ScopeChecker.check_url()`, DNS public-IP resolution check, and `RateAndWafGuard` on every browser request and redirect hop (blocks out-of-scope third-party calls cleanly with HTTP 403/502 error response).
2. **Automatic Safe-Harbor Header Injection:** Injects the program's `required_headers_json` (e.g., `X-YesWeHack`, `X-Intigriti-Username`, custom researcher identifiers) onto every request originating from Browser A.
3. **Automatic Flow Capture:** Persists every in-scope HTTP/XHR/API request+response to `flows/flow_*.json.gz` and SQLite `observations` (`actor_profile = actor`), returning captured `flow_ids` on every `hb browse` response.
4. **Live Session Token Sync:** Extracts `Set-Cookie` and `Authorization` headers observed during authenticated browser flows and updates SQLite `sessions` for `(target_id, actor)`, so subsequent `hb fetch`, `hb replay`, and `hb sweep` calls immediately share the authenticated session.

---

## §3. First-Class YesWeHack & Intigriti Support

| File | Current Gap | Stage 2 Fix |
|---|---|---|
| [store.py:31](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/store.py#L31), [:187-210](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/store.py#L187-L210) | `programs.platform` `CHECK` excludes `'yeswehack'`; `verdicts` only stores `exploit_cmd`/`change_set_dir` (no web proof flow/artifact fields). | **Schema v8 migration:** add `'yeswehack'` to `programs.platform`; add `proof_artifacts_json TEXT` on `verdicts`; add `oob_tokens` / `oob_hits` tables (or `actor_profile='oob'` observations + `oob_probes` table). |
| [intake.py:120-157](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/intake.py#L120-L157) | `"yeswehack"` raises `ValueError`; `IntigritiAdapter` is only a thin local JSON normalizer. | Add **`YesWeHackAdapter`** and upgrade **`IntigritiAdapter`**: support both fast local JSON/CLI import AND optional authenticated platform API fetch (tokens read host-side from `~/.config/hackbot/env`), mapping scope assets (`web-application`, `api`, `mobile` web endpoints), out-of-scope rules, `required_headers`, severity/reward tiers, and rate limits. |
| [scope.py:86-110](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/scope.py#L86-L110) | `validate_researcher_alias` only enforces H1 (`@wearehackerone.com`) & Bugcrowd (`@bugcrowdninja.com`); falls through unchecked for YWH/Intigriti. | Enforce **`@yeswehack.ninja`** (`<handle>` / `<handle>+tag@yeswehack.ninja`) and **`@intigriti.me`** (`<handle>` / `<handle>+tag@intigriti.me`) when `HACKBOT_RESEARCHER_HANDLE` is configured; surface clear validation warnings if a program mandates custom headers or account rules. |
| [gate.py:17](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/gate.py#L17) | `PLATFORMS = ("hackerone", "bugcrowd", "intigriti")` omits `"yeswehack"`. | Add `"yeswehack"` to `PLATFORMS`. |
| [browse.py:279-286](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/browse.py#L279-L286) | No YesWeHack submission URL (falls back to `draft_saved_local`). | Add YesWeHack report form URL pattern + field mapping in `BountyChromeSubmitter` alongside Intigriti (`https://app.intigriti.com/programs/{handle}/submit`). |

---

## §4. Agentic Orchestration, Flexible Web Proofs & Onboarding

### 4.1 Unlock `"web"` Targets in `orchestrator.py`
Currently [orchestrator.py:30](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/orchestrator.py#L30), [:237-242](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/orchestrator.py#L237-L242), [:342](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/orchestrator.py#L342) hard-pause `"web"` with `"Live web targets come with Stage 2"`, create git `WorkFolders`, and run file-line `coverage.py`.
- Branch cleanly on `surface_type == "web"`:
  - `start_targets()` and `resume()` admit `"web"` targets without requiring `source_path` to be an existing directory.
  - Skip `workcopy` cloning, `seeds`, `hb build`, and git `coverage.py`.
  - Provision lightweight per-role writable directories (`~/hackbot/work/<target_id>/<role>/`) plus `~/hackbot/work/<target_id>/shared/` (accessible to Scout + A2; hidden from blind A3/A4 until after `hb prior`).
  - Pass `hbSandbox` with `share_net=False` (`bwrap --unshare-net` + `/run/hackbot/hb.sock` only) for all Droid web roles (`scout_lead`, `scout_sub`, `prover`, `checker`), keeping Host Agent 4 (`tiebreaker`) routed through `hb` via `.hb-token`.

### 4.2 Flexible Agentic Web Proof Verification in `_op_verdict` ([hbops.py:454-525](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/hbops.py#L454-L525))
Currently `_op_verdict(..., "proved")` fails immediately if `store.commit_shas(target_id)` is empty and rejects anything without passing `hb build` + clean git patches.
For `t["surface_type"] == "web"`:
- Bypass `commit_shas`, `hb build`, `workcopy.change_set_hash`, `workcopy.capture`, and `workcopy.test_only_violations`.
- Accept **flexible, gateway-verified proof bundles** matching whichever method best demonstrates the bug:
  - `--proof-flows <flow_id,...>`: one or more `observations.flow_id` entries **created during this `run_id` / session** on this `target_id` (proves real target traffic actually ran through the gateway—prevents fabricated HTTP outputs).
  - `--proof-artifacts <path,...>`: optional screenshots, DOM dumps, console/dialog logs, OOB hit logs, or a self-contained runnable reproduction script (Python/`hb` commands) stored inside the role's writable notes/work directory.
  - `--control-flows <flow_id,...>` **or** `--no-control-reason "<why>"` (for bugs where a baseline control is meaningful—e.g., `user_a` vs `user_b`, unauthenticated vs authenticated, benign payload vs XSS payload; or skipped cleanly when N/A, e.g., hardcoded leaked secret).
  - Require **at least one** verified `proof_flow` or `oob_hit` or browser capture (never pure prose!), enforce `cvss.check()` strictly against demonstrated impact, and store the serialized proof bundle (`proof_artifacts_json` + script output) so blind A3/A4 receive it *only after* submitting `hb prior`.

### 4.3 Web-Safe `hb candidate add` & `amend` ([hb.py](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/hb.py), [hbops.py](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/hbops.py))
- Support URL/endpoint/JS locations cleanly in `--at` (`METHOD https://api.target.com/v1/orders/{id}` or `https://app.target.com/static/app.js:1420`) alongside `repo/path:line` when optional source/JS exists.
- Add `--story-file <path>` and `--json-stdin` to `hb candidate add` so payloads containing `<script>`, backticks, quotes, or `$` never get corrupted by `/bin/sh`.
- Add `hb candidate amend <cand_id>` while `status == 'queued'` (plus non-blocking same-run overlap advisory in `pipeline.rerun_check`).

### 4.4 Web Target & Session Onboarding (`hq.py`, `hb.py`)
Currently [hq.py:511-534](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/hq.py#L511-L534) `add_target()` only accepts local git folders.
- Add **`hb hq add-web`** (plus HQ UI action/form):
  - Flags / fields: `--platform yeswehack|intigriti|hackerone|bugcrowd|oss`, `--handle <slug>`, `--include <glob/url>...`, `--exclude <glob/url>...`, `--blocked-path <glob>...`, `--header Key=Value` (for mandatory YWH/Intigriti headers), `--max-rps <float>`, `--auto-signup` / `--no-auto-signup`, `--vdp`, `--note "..."`, or `--from-intake <file.json>`.
- Add **`hb session`** (host CLI + optional gateway refresh status):
  - `hb session set <target_id> --actor user_a|user_b|admin [--cookie k=v ...] [--header k=v ...] [--jwt <tok>] [--from-browse]`
  - `hb session list <target_id>` / `hb session check <target_id>` (verifies sessions aren't expired against a lightweight health endpoint and logs `auth` Facts / notifies HQ if expired).

### 4.5 Soft Agentic Surface Map (Replacing Git `coverage.py`)
- Replace `git ls-files` coverage for `"web"` targets with a live **Web Surface Inventory** built from `observations` + `var/twins/<program>/` (`hosts`, `routes`, `graphql_ops`, `flags`, `sinks`), filtering out static noise (`.css`, `.png`, `.jpg`, `.svg`, `.woff*`, `.ico`, analytics/healthchecks).
- Track which discovered host prefixes, API route groups, JS bundles, and actor profiles (`unauth`, `user_a`, `user_b`) have zero observations yet.
- Scout Lead Stop hook sends **at most one soft advisory** listing untouched major API groups / hostnames / actor profiles (not forcing every GET static page), and logs remaining gaps to HQ on exit.

---

## §5. Live-Web Offensive Primitives

1. **Auth/Session Bootstrap & Auto-Signup:**
   - Wire `OtpMailReader` ([browse.py:194-251](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/browse.py#L194-L251)) + `validate_researcher_alias` (`@yeswehack.ninja` / `@intigriti.me` / `@wearehackerone.com` / `@bugcrowdninja.com`) when `auto_signup_allowed == 1` (`<= 2` accounts/target).
   - Provide clean `hb browse handoff` flow when login/2FA/SSO requires Operator interaction in Browser A; Browser A proxy auto-syncs the resulting session cookies/JWT into `sessions`.
2. **OOB / Canary Callback Service (`hb oob`):**
   - Host-managed `interactsh-client` session (or configurable callback server in `~/.config/hackbot/env`) gated via `GatewayHandler` (`ROLE_OPS` opens `oob` to scouts, A2, A3, A4):
     - `hb oob new [--label ssrf-avatar]` → allocates unique `<token>.<oob_domain>` canary URL/host tied to `(target_id, run_id)`.
     - `hb oob poll <token_id>` → returns DNS/HTTP/SMTP interactions captured on the host (headers, source IP, body excerpt) as verifiable proof objects for blind SSRF, blind XSS, and async OOB injection—still enforcing zero direct network inside `bwrap`.
3. **JS Bundle, OpenAPI & GraphQL Extraction (`hb recon js` / `hb recon api`):**
   - Because `katana` runs non-headless (`-dr`), add host-side JS/API extraction triggered either explicitly via `hb recon js <url>` or automatically on `.js`, `/swagger*`, `/openapi*`, `/graphql` responses captured by `hb fetch` / Browser A proxy:
     - Saves downloaded in-scope JS bundles into `<shared_folder>/js/` so scouts can `Read` / `Grep` client-side code offline inside `bwrap`.
     - Extracts candidate API endpoints, GraphQL queries/mutations, feature flags, hardcoded keys, and DOM-XSS sinks (`innerHTML`, `dangerouslySetInnerHTML`, `postMessage`, `eval`, `location.hash`) into `var/twins/<program>/` (`routes`, `graphql_ops`, `flags`, `sinks`).
4. **Agentic Scripting Inside Sandbox:**
   - Agents can author multi-step Python scripts in their workspace calling `hb` subcommands (or speaking `/run/hackbot/hb.sock`) for race-condition timing checks (within gateway RPS limits), JWT/OAuth state manipulation, multi-step CSRF/SSRF chains, and response diffing—preserving 100% rate/scope compliance.

---

## §6. v7-Native `bb-hunt-web` Skill & Stage-2 Prompts

1. **Rewrite [skills/bb-hunt-web/SKILL.md](file:///home/fate1ess/Documents/Projects/BB/hackbot/skills/bb-hunt-web/SKILL.md) for v7.2:**
   - Remove all v6.1 legacy commands (`hb claim submit`, `hb attempt`, `hb dead-end`, Brake 1 `conveyor`, `bundle/` zip packs).
   - Document live `hb` v7 toolkit: `hb recon` (`subdomains`, `probe`, `crawl`, `js`), `hb browse`, `hb fetch`, `hb replay`, `hb sweep`, `hb oob`, `hb obs`, `hb obj`, `hb fact`, `hb candidate add|amend|list`.
   - Embed YesWeHack & Intigriti hygiene rules (strict scope/exclusions, safe-harbor headers, no 2nd accounts outside platform aliases, non-destructive PoCs, zero DOS/flooding, park low-severity primitives as 1-line notes for chaining).
2. **Surface-aware prompt wiring in [hackbot/prompts.py](file:///home/fate1ess/Documents/Projects/BB/hackbot/hackbot/prompts.py) & [docs/hackbot-agent-prompts.md](file:///home/fate1ess/Documents/Projects/BB/hackbot/docs/hackbot-agent-prompts.md):**
   - Dispatch prompts by `target["surface_type"]`: keep existing §1–§7 for `code`/`web3`, add Stage-2 `web` prompt set:
     - **Web Scout Lead:** runs initial `hb recon` + checks `sessions`/`twins`, partitions surface dynamically by functional component / API surface / auth role (covering every discovered host & auth boundary), instructs subagents, checks `VERIFIED(flow_id)` tags in `shared/*.md` notes, runs Droid loops (no `sleep`), runs cross-area chain pass before stopping.
     - **Web Scout Subagent:** explores assigned area/role via `hb browse`/`hb fetch`/`hb sweep` + reads extracted JS bundles, registers created objects (`hb obj add`), files concrete issues immediately via `hb candidate add --story-file`, parks sub-bar primitives for chaining, cross-reads sibling notes.
     - **Web Agent 2 (Prover):** takes candidates cleanly, designs flexible multi-step live PoCs + controls (using Python + `hb`, `hb browse` `execute`/`dialog`, `hb oob`), attaches `--proof-flows` / `--proof-artifacts`, computes CVSS strictly from demonstrated impact.
     - **Web Agent 3 (Blind Checker) & Agent 4 (Final Check):** runs `hb prior` blind first → independently replays against the live target → verifies program exclusions, duplicates, and non-destructive proof quality → Agent 4 starts fresh chat per candidate, checks safety filters, writes final redacted report, sets `--file approve|hold`.
     - **Stateless Post-Proof Chainer Pass:** runs over proved findings + parked 1-line primitives to spot high-impact chains (e.g., CORS/open-redirect + OAuth token leak, upload + stored XSS, IDOR + privilege escalation) and sibling endpoint sweeps.

---

## §7. Phased Implementation Order & Verification

| Phase | Deliverables | Primary Tests |
|---|---|---|
| **Phase 1 — Onboarding, Store & YesWeHack/Intigriti** | `store.py` schema v8 (`yeswehack`, `proof_artifacts_json`, `oob`); `intake.py` `YesWeHackAdapter` + `IntigritiAdapter` JSON & API import; `scope.py` `@yeswehack.ninja` / `@intigriti.me` checks; `gate.py` `PLATFORMS`; `hb hq add-web`; `hb session`. | Unit tests extending `test_store_and_scope.py`, `test_gate.py`, `test_hq.py`, `test_intake.py` (adapter fixtures + alias checks). |
| **Phase 2 — Browser A (`@opencode/browse`) & Host Proxy** | `OpenCodeBrowseDriver` + `OpenCodeBountyChromeDriver` in `browse.py`; local Browser A gateway proxy (per-request scope/SSRF/rate/headers/observation-capture/session-sync); isolated actor profile pairing helpers + `OtpMailReader` wiring. | Proxy integration tests against local loopback HTTP server (XHR scope trap, metadata redirect block, safe-harbor header injection, cookie sync into `sessions`, Browser B CAPTCHA `handoff` mock) + smoke test against real `/home/fate1ess/.local/bin/browse` + Chromium. |
| **Phase 3 — Agentic v7 Web Pipeline & Prompts** | Unlock `"web"` in `orchestrator.py`; web proof verification in `hbops.py` `_op_verdict`; `--story-file`/`--json-stdin`/`amend` + URL `--at` in `hb.py`/`hbops.py`; universal R1 fixes (`AFTER-R1-PLAN.md` §14); v7 `bb-hunt-web` skill + `prompts.py` web prompts + Stateless Chainer Pass. | `test_gateway_v7.py`, `test_orchestrator.py`, `test_pipeline.py`, `test_prompts.py` (verify zero `commit_shas`/`hb build` errors on `web`, blind `hb prior` gating still holds, `proof_flows` tampering rejected). |
| **Phase 4 — OOB, JS/API Extraction & Soft Coverage** | `hb oob` (`interactsh` host service + `hb oob new/poll`); `hb recon js` / proxy JS bundle mirror + route/GraphQL/DOM-sink twin extraction; soft Web Surface Map & Lead Stop hook advisory. | Unit/mock tests for OOB hit association, JS endpoint/sink parsing, and filtered web coverage advisory (ignoring `.css`/images). |

### External Pass / Fail Acceptance Gate (Before Live Paid Hunts)

Run a complete autonomous v7.2 hunt (Scout → A2 → A3 → A4 → Chainer → HQ) against a **local intentionally vulnerable Web/API test application** (`allow_local_fixture_scope=True`) containing:
1. Two-account BOLA / IDOR (`/api/v1/orgs/{id}/invoices`)
2. React/vanilla SPA DOM-XSS via hash/search/`postMessage`
3. Blind SSRF endpoint making a server-side HTTP callback
4. Simulated WAF `429` endpoint
5. Traps: an out-of-scope third-party link + a redirect/XHR toward `169.254.169.254`

- **PASS criteria:**
  - Zero crashes from missing `source_path`, `commit_shas`, `WorkFolders`, or `hb build`.
  - Out-of-scope XHR & `169.254.169.254` redirect blocked by Gateway/Browser A proxy; `required_headers` present on every upstream request.
  - Simulated WAF triggers 15-minute host freeze and logs `waf` Fact without crashing the agent loop.
  - Scout discovers and files BOLA + DOM-XSS + SSRF; A2 proves all 3 using gateway `flow_ids`, Browser A `dialog`/DOM/screenshot capture, and `hb oob`; A3 (`hb prior` blind first) and A4 independently replay and produce clean redacted reports in HQ (`auto_submit=False`).
- **FAIL criteria:** any git/workcopy error on `surface_type="web"`, unlogged browser traffic escaping scope/rate guard, fabricated `flow_id` accepted in `_op_verdict`, or Browser A touching Browser B's profile.
- After passing the fixture gate, run **1–2 dry-run YesWeHack / Intigriti programs with `auto_submit=False`** so the Operator inspects reports before manual submission.

---

## §8. Open Decisions to Lock Before Phase 1 Coding

1. **YesWeHack & Intigriti program intake mode:** Start with authenticated platform API polling (storing YWH PAT / Intigriti API token in `~/.config/hackbot/env`) + JSON import, or manual JSON/URL onboarding first and API polling in Phase 4?
2. **OOB callback backend (`hb oob`):** Use `interactsh-client` against default/private `interactsh` servers, or wire a dedicated self-hosted VPS callback domain you already control?
3. **Browser A actor profile lifecycle:** Maintain 2–3 reusable disposable Chromium profiles (`hb-user-a`, `hb-user-b`, `hb-admin`) cleared (`storage`/`cookies`) per target, or spawn fresh ephemeral `mkdtemp` profiles per hunt session?
