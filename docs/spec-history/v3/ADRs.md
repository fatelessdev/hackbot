# Hackbot Architecture Decision Records

Recorded strictly for decisions that are hard to reverse, surprising without context, and the result of genuine trade-offs (per `domain-modeling/ADR-FORMAT.md`).

---

## ADR-0001: Linux-Native Single-Host Execution Floor (16 GB Arch + 8 GB `zram`) and Residential-IP Hygiene

**Status:** accepted

We will run the entire stack—Daemon/Zeron (`zgx`), Droid, `opencode browse` (Chrome/Chromium), self-hosted HuntDeck (Docker, capped at `mem_limit: 512m`), the single `hackbot` background service, the fail-closed `netns` Gateway, `hunt.sqlite`, and the curated security CLI toolchain—natively on barebones Arch Linux (Ryzen 5 5600H, 16 GB RAM + **8 GB `zram`** compressed RAM swap ahead of 16 GB SSD swap, GTX 1650, plugged in 24/7, \$0 cloud spend) instead of Windows + WSL2. Realistic steady-state baseline with Chrome (2 tabs) open is **~5.0–7.1 GB**, leaving ~8.5–10.5 GB free physical RAM. To fit comfortably inside 16 GB RAM and protect a single residential IP from Cloudflare/Akamai blacklisting or cross-account attribution, noisy `ffuf` brute-forcing and generic `nuclei` sprays are banned on live targets, active probing runs low-RPS (< 1–2 RPS per host, jittered) with `curl_cffi` browser TLS JA3/JA4 impersonation, `ast-grep`/`ripgrep` (< 100 MB) stay in `light_io`, and heavy `semgrep` / `cargo test` / Docker repros run strictly 1-at-a-time under `heavy_compute` (`MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%`). Mobile (`jadx`/`frida`) and Native Binary RCE (`ghidra`/`afl++`/`gdb`/`rea-agents`) toolchains are deferred to v2 extension packs.

**Considered Options:**
- **Windows-native Droid + WSL2 CLI toolbox:** Loses Droid's Linux `bwrap` + `seccomp` filesystem sandbox, loses `ns-hunt` `netns`/`nftables` containment, adds cross-OS socket/Chrome bridge friction, and risks Defender quarantining PoCs.
- **Unthrottled `ffuf`/`nuclei` + `semgrep` inside 4 parallel `light_io` slots without `zram`:** Exhausts 16 GB RAM (each `semgrep` OCaml/Python worker spikes 1.5–2 GB) and burns home residential IP reputation within minutes.
- **Remote Linux VPS:** Violates the \$0 cloud-spend constraint.

**Consequences:**
- Zero swap thrashing on 16 GB physical RAM, clean residential-IP longevity, and full kernel filesystem + network namespace enforcement.
- Heavy static builds and `semgrep` scans serialize cleanly in `heavy_compute`.

---

## ADR-0002: Single `hackbot` Service, Single SQLite `WAL` Store (`hunt.sqlite`), and Auto-Rendered `target_facts` Brief

**Status:** accepted

We will build **one cohesive Python background service (`hackbot`, under `systemd --user`)** backed by **one SQLite database in `WAL` mode (`hunt.sqlite`: `pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` with FTS5 and JSONB)** holding both pipeline state and forensic HTTP/JS/hypothesis/dead-end/telemetry records, plus a structured **`target_facts`** table auto-rendered by `hackbot` as a compact (<= 50-line), dated, commit- and hash-cited **Target Brief** header into every run's opening prompt. HuntDeck's local HTTP API (`/api/v1/disclosed`, `/api/v1/match`) is queried live over localhost rather than copied locally.

**Considered Options:**
- **DuckDB + Parquet snapshots:** Rejected after concurrency audit—DuckDB holds a strict single-process write lock (failing even read-only cross-process connections while a writer is open), so `mitmproxy`, `hackbot.orchestrator`, CLI `hb` calls, and Droid hooks would crash on locks or thrash SSD I/O / read stale Parquet snapshots on every HTTP request.
- **Split SQLite (`huntd`) + DuckDB (`huntcore`) + copied `disclosed_index`:** Creates redundant stores with sync complexity and stale HuntDeck copies.
- **Standalone Markdown wiki files (`wiki/*.md`) edited manually by agents:** Creates dual-source-of-truth drift against DB rows (`dead_ends`, `js_artifacts`) and context rot.
- **Porting Droid Software Factory (`store.ts`, 5,874 lines) or Missions 1.0:** PR/merge semantics and rigid upfront plans fit poorly with emergent bug discovery.

**Consequences:**
- Native lock-free concurrent readers + fast transactional & analytical writes across `mitmproxy`, `hackbot`, `hb`, and Droid hooks with zero Parquet export pipeline.
- Single source of truth for durable target history without manual Markdown file curation.

---

## ADR-0003: Three Codebase-Verified Droid Primitives, `DirectOnly` + `hb` CLI, and Hackbot HQ on Daemon Port `27690`

**Status:** accepted

Modifications to `daemon-v2` stay limited to **three surgical Droid primitives** aligned with the actual codebase:
1. **Per-Session `allowedSkills`:** Add optional `allowedSkills?: ReadonlySet<string>` to `resolveEffectiveSkills` (`droid/src/skills/resolveEffectiveSkills.ts:43`), stored per session in `SessionStore` via `initializeSession` and threaded through every per-session caller (never global `SettingsService`).
2. **Dual Spawning Path (Conveyor RPC vs. Workstream `SpawnAgent`):** Because `SpawnAgent` (`droid/src/tools/executors/client/mission-v2/spawn-agent.ts:319,408`) enforces `allowedKinds: [MissionV2SessionKind.Orchestrator]`, `hackbot.orchestrator` spawns Conveyor **Blind Falsifiers** directly via Daemon Engine RPC (`create_chat` / `initializeSession`) in an isolated temp directory (`/tmp/hb-falsify-<claim_id>`) containing only the sanitized Evidence Bundle and `allowedSkills: ["bb-falsify"]`. Inside Workstreams, extend `spawn-agent.ts` with `model?`, `reasoningEffort?`, `allowedSkills?`, `isolation?: "shared" | "worktree" | "clean-clone"` (invoking worktree creation before `core.initializeSession()`, fixing `spawn-agent.ts:210-212`), `toolExecutionMode?`, and `detachSpace?: boolean` (skipping `prepareMissionSession`/`spaceId`, using an isolated `cwd`, and applying `denyRead` on parent session transcripts), plus harness `maxDelegationDepth` & `allowedTools` (`subagent-recursion.md`).
3. **Local Arch Linux Wiring:** Existing local SQLite `context-store` (Shared Folders), `Ledger`, filesystem-only `bwrap` sandbox (SRT network proxy disabled), and Hackbot `PreToolUse` / `PostToolUse` / `Stop` Hooks.

Hunting sessions run in standard **`DirectOnly`** execution mode driving a fat JSON **`hb` CLI** and direct Python scripts (`python3 probe.py` using `import hb`) via `Execute`. Operator UX uses a **pinned "Hackbot HQ" chat** connecting over Daemon Engine IPC (`ZERON_IPC_PORT`, defaulting to **`27690`** per `apps/zgx/src/daemon_identity.rs:35`, configurable to `27654` for upstream Zeron, authenticated via `~/.daemon/ipc-token`), rendering **read-only `show_visual` visual cards** inside an active HQ turn paired with **native `AskUser` 1-click decision pills (`respond_to_input`)** and chat slash commands (`/stage`, `/reject`, `/more-proof`, `/promote`, `/panic`, `/status`).

**Considered Options:**
- **Droid `ScriptOnly` Code Mode for `hb`:** Rejected—code audit (`toolExecutionMode.ts`, `bindings.ts`) showed Droid `ScriptOnly` spawns a sandboxed QuickJS TypeScript REPL wrapping internal tools (`tools.Read`, `tools.Execute`), not a Python runtime, forcing TS wrappers around `hb` CLI calls on open-weight models RL-trained on direct `Execute`/`Read`/`Grep`.
- **Action-dispatch buttons inside `show_visual` pushed by `hackbot` on an idle chat:** Rejected—`PUBLISH_VISUAL` rejects calls without an active agent run (`crates/engine/src/rpc.rs:6758-6760`) and `show_visual` runs inside an airgapped Luau sandbox with zero I/O or external callback channel (`crates/visual/src/lib.rs:146-215`).
- **Custom `apps/zgx/plugins-builtin/hackbot/` sidebar plugin + Rust Zeron MCP edits:** Deferred as optional v2 polish.

**Consequences:**
- Every integration point compiles cleanly against real `daemon-v2` APIs with zero broken UI buttons, zero QuickJS tax, and zero plugin fork maintenance.

---

## ADR-0004: Universal `Gemini 4 Neon` Executive Gate (Two-Part Supervision) and Two Runtime Model Tiers

**Status:** accepted

Obvious hard exclusions (Anti-AI ToS, out-of-scope assets, credit-card/SMS/manual enterprise onboarding, CAPTCHA/anti-bot gates, stale barren surfaces, \$0 VDPs in `bounty_ev` mode) drop **deterministically in Python** (< 50 ms, 0 frontier tokens). Every substantive non-submission decision routes to **`Gemini 4 Neon` (`agy` via Daemon IPC)**—with **`Opus 4.8` dispatched via Zeron's Droid harness (`custom:claude-plan-opus-4-8`, NOT Claude Code CLI, utilizing its verified `CLAUDE_CODE_ENTRYPOINT=daemon` normal-rate relay and built-in `isUsingOverage` guard)** strictly as fallback / optional 3rd-family Jury seat:
- **Intake & Scope Sign-Off / Routing:** `Neon` signs clean **Approved Scope**, picks `FAST_STRIKE` / `CONVEYOR_1X` / `RACE_2X` / `DEEP_HUNT` / `DROP`, and never bothers the human except for genuine high-risk legal ambiguity.
- **Part A — Automatic 0-Claim Exit Audit:** Whenever any fresh or high-EV Conveyor Run finishes with 0 Claims, `hackbot` automatically sends a <= 40-line Exit Digest (`target_facts` + probed boundaries + top anomalous 403/500/size-delta `flow_id`s + `dead_ends`) to `Neon` before archiving, catching silent workhorse misses without relying on open-weight metacognition.
- **Part B — Typed Mid-Run `hb ask-neon`:** Replaces free-form chat lifelines with 3 evidence-gated intents (`--intent pivot`, `--intent promote`, `--intent policy` requiring `flow_id` or `file:line` citations and returning machine-actionable directives).

Offline tooling (`Haiku 5.5` transcript mining, Matt Pocock `retro`, `eval-hillclimb` calibration) remains **outside live hunting**, leaving exactly **two runtime model tiers** (`workhorse_pool` + `Neon`/Zeron-Droid `Opus 4.8` fallback). **Final Submission** is unconditionally human-only, and zero routine human setup/involvement is required.

**Considered Options:**
- **Synchronous `Neon` calls on every trivial HuntDeck filter + free-form `PreToolUse` `AskUser` lifeline:** Wastes frontier latency on obvious noise, encourages vague worker questions, and still misses silent false negatives where weak models exit early thinking nothing is wrong.
- **Cutting `Neon` out of Conveyor completely:** Sacrifices frontier architectural judgment during Conveyor runs.

**Consequences:**
- Combines zero-token deterministic filtering, proactive silent-miss detection (`Exit Audit`), structured evidence-backed supervision, and zero human interruption until Final Submission.

---

## ADR-0005: Realistic 2026 Freshness Decay, Surgical Low-RPS Fast-Strike, Direct 5-Min Watchers, and Accurate H1 `signal_bootstrap`

**Status:** accepted

We reject 2024-era `< 30 day` freshness assumptions: low-friction public web surfaces decay in **6–48 hours** under competing bots, and > 14-day assets with 0–1 resolved and no fresh diff are dropped. HuntDeck polling is supplemented by **direct 5-minute CT-log, JS-manifest `ETag`, and GitHub commit watchers** on top pinned targets. **Surgical Fast-Strike** launches immediately on 0–48h drops using low-RPS (< 1–2 RPS) semantic extraction (JS/sourcemap/OpenAPI/GraphQL/RSC + `ast-grep` sink deltas + autonomous non-CAPTCHA self-signup differential probes)—never noisy sprays. Intake supports two **Campaign Modes**:
1. **`signal_bootstrap` (active first until HackerOne Signal >= 3.0):** Governed by HackerOne's real Signal formula `Signal = (7*Resolved + 0*Informative + (-5)*N/A) / (Resolved + Informative + N/A)`. Because `Duplicate` is excluded from Signal while **`Informative` (0) and `N/A` (-5) tank it**, `signal_bootstrap` targets responsive programs/VDPs (> 90% response efficiency, < 3-day triage), **bans Low/Informational/accepted-risk noise**, enforces deterministic **Medium+ security impact** adjudicated by `Neon` (and `Opus 4.8` for high-scrutiny ambiguity), and prioritizes `< 72h` commit/JS-diff regressions so 3 clean `Resolved` reports land 3-for-3 cleanly.
2. **`bounty_ev` (active once Signal >= 3.0 unlocked):** Drops VDPs/\$0 programs and optimizes strictly for unique payout.

**Considered Options:**
- **Unfiltered Day-1 Fast-Strike scanner sprays on random VDPs:** Risks `Informative` / `N/A` closures that mathematically crater new-account Signal.
- **Banning Fast-Strike altogether:** Misses semantic 0–48h JS/commit/API regressions that don't require cloud proxy clusters to beat.

**Consequences:**
- Safe, predictable path through 3-for-3 H1 Signal >= 3.0 into high-paying gated programs.

---

## ADR-0006: Split Containment (`ns-hunt` Network vs. `bwrap` Filesystem-Only), Handle-Tokenized Vault, and Automated Non-CAPTCHA Auth

**Status:** accepted

Code audit of `DroidSandboxManager.ts:775-818`, `proxyEnv.ts:14-30`, and `env.ts:54` showed Droid's SRT `--unshare-net` proxy strips `HTTP_PROXY`/`HTTPS_PROXY` and tunnels traffic via UNIX socket back to the host `droid daemon` process, completely bypassing per-command `netns` isolation and clashing with `mitmproxy` CAs. Therefore, containment splits cleanly at the OS seam:
- **Network Layer (`ns-hunt` persistent Linux `netns` + `nftables` → `mitmproxy`):** Every hunting worker command and `opencode browse` instance runs inside `ns-hunt` where `nftables` forces all egress through `mitmproxy` (with `mitmproxy`'s CA installed in the system trust store so `addFactoryChildCaBundleToEnv` inherits trust cleanly), blocking out-of-scope hosts, RFC1918/metadata IPs, SNI/Host mismatches (421), and non-safe bursts while impersonating Chromium TLS via `curl_cffi`.
- **Filesystem Layer (Droid `bwrap`, SRT `--unshare-net` proxy disabled):** Enforces read-only OS root, isolated per-agent worktree/scratch dir, and `denyRead` on Vault keys, `~/.factory` credentials, raw DB write paths, and sibling transcripts.
- **Handle-Tokenized Zero-Secret Vault:** Replaces blind auth stripping (which breaks CSRF, rotating SPA tokens, and JWT/OAuth probing) with deterministic handles (`__VAULT_BEARER_USER_A__`, `__VAULT_CSRF_USER_A__`) re-hydrated by the Gateway in headers, cookies, JSON bodies, or query params, plus `hb vault inspect <handle>` returning decoded non-secret JWT claims/expiry with signatures redacted.
- **Zero Human Setup Policy:** Targets gated by CAPTCHA/anti-bot checks, credit cards, SMS, or manual enterprise onboarding are **auto-dropped** cleanly (zero CAPTCHA solving or bypass). Free, non-CAPTCHA self-serve SaaS targets automate `user_a`/`user_b` signup and email-OTP extraction via `opencode browse` CDP reading a browser-logged-in Gmail tab (**isolated dedicated bounty Gmail profile strongly recommended** over personal primary email).

**Considered Options:**
- **Nesting Droid SRT `--unshare-net` proxy inside child `netns`:** Leaks traffic through host `droid daemon` and breaks MITM interception.
- **Blind auth stripping + manual 3-tab browser role recording:** Breaks stateful CSRF/JWT tests and violates the user's zero-manual-setup constraint.

**Consequences:**
- Kernel-enforced fail-closed egress + isolated filesystem + working CSRF/JWT/OAuth differential replay + zero routine human setup.

---

## ADR-0007: `hb sweep` + Atomic Hypothesis Runs (`Stop` Hook) and Five Narrowed v1 Runtime Skills

**Status:** accepted

To guarantee open-weight rigor on classic high-yield bug classes without inducing "Checkbox Theater" (weak models firing 14 dummy `GET /` probes to satisfy a monolithic 14-row `Stop` hook), coverage splits into:
1. **Layer A (`hb sweep`, 0 LLM turns):** Deterministically executes all mechanizable classic probes (`hb authz-matrix`, verb/content-type override, `soft404`, CORS, sourcemap/JS/RSC route extraction, `ast-grep` sink/middleware deltas) and populates concrete rows in `hypotheses`.
2. **Atomic Hypothesis Conveyor Runs (`Stop` Hook Enforced):** Each Conveyor Run is assigned **1–3 endpoint- or commit-scoped Hypotheses** with explicit **Pre-Committed Bars**. The `Stop` hook requires every assigned Hypothesis to close as `claim_submitted` or verified `dead_end` backed by an endpoint-matched `proof_flow_id` or pinned `file:line` trace.
3. **Layer B — Five Razor-Sharp v1 Runtime Skills (Matt Pocock `writing-for-agents` style):** `bb-recon`, `bb-web-authz` (multi-tenant AuthZ, logic/races, OAuth/JWT, injection/SSRF/cloud-metadata, AI/MCP confused-deputy, Tight Loops & Low→High Chain Pass), `bb-client-browser` (`opencode browse` CDP, DOM/CSPT/postMessage, extensions/Electron), `bb-whitebox-diff` (git/AST diffs, crypto/protocol invariants, local harnesses, MCP source, plus Droid `deep-security-review` `security-review-guidelines` hook), and `bb-falsify` (**Blind Falsifier ONLY**). Mobile (`bb-mobile`: `jadx`/`frida`) and Native Binary RCE (`bb-native-rce`: `ghidra`/`afl++`/`gdb`/`rea-agents`) are cleanly deferred to v2 plugin packs so v1 focuses 100% on the highest solo-laptop EV surfaces.

**Considered Options:**
- **14-row per-asset manual `Stop`-hook Checklist + 9 runtime skills across 6 domains (including Mobile & Native RCE) on Day 1:** Triggers dummy `GET /` checkbox compliance and spreads 16 GB Arch tooling too thin across six incompatible stacks before finding Bug #1.

**Consequences:**
- Every Conveyor Run attacks concrete boundaries with minimal context bloat and verifiable exit proofs.

---

## ADR-0008: Three-Brake Anti-Slop Verification Pipeline (Brake 2 Rejection Splits Instead of Killing) & Calibration LAST

**Status:** accepted

Following Matt Pocock's `software-factory` law (*"accelerators without brakes make a slop cannon"*), every Claim passes three sequential brakes:
1. **Brake 1 — Mechanical Gate (0 tokens):** Verifies live Approved Scope, SHA-256 hashes, real Gateway `flow_id`s, verbatim pinned code citations, pristine-copy mutation diff, assigned Hypothesis closure, Negative Control presence, non-bare OAST impact proof, and live HuntDeck + GHSA duplicate pre-check.
2. **Brake 2 — Detached Opposite-Family Blind Falsifier (+ `Neon` / Zeron-Droid `Opus 4.8` Jury):** Because any Claim reaching Brake 2 has *already* proven real wire/code artifacts at Brake 1, a Blind Falsifier `REJECT` (often caused by consumed one-shot state, idempotency, or model asymmetry) **NEVER transitions directly to `DEAD_END`**. Every Brake 2 `REJECT` automatically becomes a **Split**, granting 1 Hunter rebuttal turn or escalating directly to **`Neon`** (plus optional Zeron-Droid **`Opus 4.8`** Jury) preserving dissent verbatim.
3. **Brake 3 — Zero-Debug Hackbot HQ Review Card (`show_visual` + Native `AskUser` Pills / Slash Commands):** Operator clicks `Stage Draft` (`opencode browse` stages draft; human clicks Submit), `Request More Proof`, or `Reject with Reason` (feeding offline `Haiku 5.5` + Matt Pocock `retro` Ratchets).

Empirical benchmark calibration (`Haiku 5.5` transcript mining + Matt Pocock `retro` + Droid `eval-hillclimb` on `blindtest-flash/` + curated real targets + hardened non-vulnerable decoys) executes **last** as Phase 4 on the finished end-to-end harness.

**Considered Options:**
- **Allowing `workhorse_pool[1]` Falsifiers to unilaterally bury Brake-1-verified Claims in `DEAD_END`:** Silently drops valid one-shot race, state-mutation, and subtle white-box bugs.
- **Benchmarking models early:** Measures a synthetic toy rather than the finished `hb` + Hook + Gateway pipeline.

**Consequences:**
- Eliminates both hallucinated slop (via Brake 1 + clean-room repro) and false-negative silent kills (via Split-on-Reject), while locking model rankings from end-to-end reality last.
