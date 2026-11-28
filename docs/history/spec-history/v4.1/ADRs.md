# Hackbot Architecture Decision Records

Recorded strictly for decisions that are hard to reverse, surprising without context, and the result of genuine trade-offs (per `domain-modeling/ADR-FORMAT.md`).

---

## ADR-0001: Linux-Native Single-Host Execution Floor (16 GB Arch + 8 GB `zram`) and Residential-IP Hygiene

**Status:** accepted

We will run the entire stack—Daemon/Zeron (`zgx`), Droid, `opencode browse` (Chrome/Chromium), self-hosted HuntDeck (Docker, capped at `mem_limit: 512m` and scoped to **HackerOne + Bugcrowd**), the single `hackbot` user background service (`systemd --user`), the host capability-socket `curl_cffi` Gateway, `hunt.sqlite`, and the curated security CLI toolchain—natively on barebones Arch Linux (Ryzen 5 5600H, 16 GB RAM + **8 GB `zram`** compressed RAM swap ahead of 16 GB SSD swap, GTX 1650, plugged in 24/7, \$0 cloud spend) instead of Windows + WSL2. Realistic steady-state baseline with Chrome open is **~5.0–7.1 GB**, leaving ~8.5–10.5 GB free physical RAM. To fit comfortably inside 16 GB RAM and protect a single residential IP from Cloudflare/Akamai blacklisting or cross-account attribution, noisy `ffuf` brute-forcing and generic `nuclei` sprays are banned on live targets, active probing runs low-RPS (< 1–2 RPS per host, jittered) via native `curl_cffi` Chromium TLS JA3/JA4 impersonation, `ast-grep`/`ripgrep` (< 100 MB) stay in `light_io`, and heavy `semgrep` / `cargo test` / Docker repros run strictly 1-at-a-time under `heavy_compute` (`MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%`). Mobile (`jadx`/`frida`) and Native Binary RCE (`ghidra`/`afl++`/`gdb`/`rea-agents`) toolchains are deferred to v2 extension packs.

**Considered Options:**
- **Windows-native Droid + WSL2 CLI toolbox:** Loses Droid's native Linux `bwrap --unshare-net` + `seccomp` sandbox, adds cross-OS socket/Chrome bridge friction, and risks Defender quarantining PoCs.
- **Unthrottled `ffuf`/`nuclei` + `semgrep` inside 4 parallel `light_io` slots without `zram`:** Exhausts 16 GB RAM (each `semgrep` OCaml/Python worker spikes 1.5–2 GB) and burns home residential IP reputation within minutes.
- **Remote Linux VPS:** Violates the \$0 cloud-spend constraint.

**Consequences:**
- Zero swap thrashing on 16 GB physical RAM, clean residential-IP longevity, unprivileged kernel sandbox containment with zero root daemons, and heavy static builds/scans serialized cleanly in `heavy_compute`.

---

## ADR-0002: Single `hackbot` Service, `hb.sock`-Mediated SQLite `WAL` (`hunt.sqlite` + Program Twins), and Auto-Rendered `target_facts` Brief

**Status:** accepted

We will build **one cohesive Python user service (`hackbot`, managed by `systemd --user`)** backed by **one SQLite database in `WAL` mode (`hunt.sqlite`: `pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` with FTS5 and JSONB)** holding pipeline state, forensic HTTP/JS/hypothesis/dead-end/telemetry records, and persistent **Program Twin** tables (`client_symbols`, `endpoint_graph`, `actor_objects`), plus a structured **`target_facts`** table auto-rendered by `hackbot` as a compact (<= 50-line), dated, commit- and hash-cited **Target Brief** header into every run's opening prompt. HuntDeck's local HTTP API (`/api/v1/disclosed`, `/api/v1/match`) is queried live over localhost rather than copied locally. To satisfy SQLite `WAL` `-shm` mmap semantics while preventing Brake-1 tampering, `hunt.sqlite`, `hunt.sqlite-wal`, and `hunt.sqlite-shm` live in an isolated host directory (`0600`) hidden (`denyRead` + `denyWrite`) from `bwrap`; only one UNIX domain socket (`/run/hackbot/hb.sock`) is bind-mounted into `bwrap`, so `hackbot.gateway` and `hackbot.orchestrator` share host-side SQLite `WAL` concurrency cleanly while agent `hb` CLI / `import hb` calls transact over `hb.sock` with server-enforced `run_id`/`target_id` scoping and read-only `observations`.

**Considered Options:**
- **DuckDB + Parquet snapshots:** Rejected after concurrency audit—DuckDB holds a strict single-process write lock (failing even read-only cross-process connections while a writer is open), so host writers, CLI `hb` calls, and Droid hooks would crash on locks or thrash SSD I/O / read stale Parquet snapshots on every HTTP request.
- **Direct cross-process agent reads of `hunt.sqlite` inside `bwrap`:** Rejected—SQLite `WAL` requires read/write mmap on `hunt.sqlite-shm` even for `SELECT`, and direct file access would let a sandboxed model run `sqlite3` to forge `observations` (`flow_id`s) or close `hypotheses`.
- **Split SQLite (`huntd`) + DuckDB (`huntcore`) + copied `disclosed_index`:** Creates redundant stores with sync complexity and stale HuntDeck copies.
- **Standalone Markdown wiki files (`wiki/*.md`) edited manually by agents:** Creates dual-source-of-truth drift against DB rows (`dead_ends`, `js_artifacts`) and context rot.
- **Porting Droid Software Factory (`store.ts`, 5,874 lines) or Missions 1.0:** PR/merge semantics and rigid upfront plans fit poorly with emergent bug discovery.

**Consequences:**
- Native lock-free concurrent host writes across `hackbot.gateway` and `hackbot.orchestrator` with zero root/setuid split, zero Parquet export pipeline, and tamper-proof Brake-1 provenance over `/run/hackbot/hb.sock`.
- Single source of truth for durable target history and persistent Program Twins without manual Markdown file curation.

---

## ADR-0003: Two Codebase-Verified Droid Primitives, `DirectOnly` + `hb` CLI, and Hackbot HQ on Daemon Port `27690`

**Status:** accepted

Because `DroidSandboxManager.ts:1320-1333` **already natively supports** `allowedDomains: []` and `allowUnixSockets: ["/run/hackbot/hb.sock"]` inside stock `bwrap --unshare-net`, `daemon-v2` modifications drop from three to just **two surgical Droid primitives**:
1. **Per-Session `allowedSkills`:** Add optional `allowedSkills?: ReadonlySet<string>` to `resolveEffectiveSkills` (`droid/src/skills/resolveEffectiveSkills.ts:43`), stored per session in `SessionStore` via `initializeSession` and threaded through every per-session caller (never global `SettingsService`).
2. **Dual Spawning Path (Conveyor RPC vs. Workstream `SpawnAgent`):** Because `SpawnAgent` (`droid/src/tools/executors/client/mission-v2/spawn-agent.ts:319,408`) enforces `allowedKinds: [MissionV2SessionKind.Orchestrator]`, `hackbot.orchestrator` spawns Conveyor **Blind Falsifiers** directly via Daemon Engine RPC (`create_chat` / `initializeSession`) in an isolated temp directory (`/tmp/hb-falsify-<claim_id>`) containing only the sanitized Evidence Bundle and `allowedSkills: ["bb-falsify"]`. Inside Workstreams, extend `spawn-agent.ts` with `model?`, `reasoningEffort?`, `allowedSkills?`, `isolation?: "shared" | "worktree" | "clean-clone"` (invoking worktree creation before `core.initializeSession()`, fixing `spawn-agent.ts:210-212`), `toolExecutionMode?`, and `detachSpace?: boolean` (guarding `prepareMissionSession`/`getMissionV2SpaceId` at `spawn-agent.ts:197-202` and omitting `spaceId` in `upsertMissionV2SessionTag` at line `232` since tags are never updated post-spawn, using an isolated `cwd`, and applying `denyRead` on parent transcripts), plus harness `maxDelegationDepth` & `allowedTools` (`subagent-recursion.md`).

All other Arch Linux wiring uses **stock existing Droid capabilities** with zero custom sandbox fork: local SQLite `context-store` (Shared Folders), `Ledger`, Hackbot `PreToolUse` / `PostToolUse` / `Stop` Hooks, stock `bwrap --unshare-net` configured with `allowedDomains: []` + `allowUnixSockets: ["/run/hackbot/hb.sock"]`, and `droidShieldEnabled: false` (`execute-cli.ts:784`, `command-hooks.ts:448-497`) on unattended hunting sessions so synthetic canary payloads never pause runs on secret-scanner confirmation prompts. Hunting sessions run in standard **`DirectOnly`** execution mode driving a pure JSON (`--json`) **`hb` CLI** (avoiding `Execute` interactive-prompt kill triggers at `execute-cli.ts:416, 1156`) and direct Python scripts (`python3 probe.py` using `import hb` over `/run/hackbot/hb.sock`) via `Execute`. Operator UX uses a **pinned "Hackbot HQ" chat** connecting over Daemon Engine IPC (`ZERON_IPC_PORT`, defaulting to **`27690`** per `apps/zgx/src/daemon_identity.rs:35`, configurable to `27654` for upstream Zeron, authenticated via `~/.daemon/ipc-token`), rendering **read-only `show_visual` visual cards** inside an active HQ turn paired with **native `AskUser` 1-click decision pills (`respond_to_input`)** and chat slash commands (`/stage`, `/reject`, `/more-proof`, `/promote`, `/panic`, `/status`). When Finding #1 sits in `AskUser` (`awaitingInput`), `hackbot.orchestrator` checks `get_chat` (`pendingInput`) and serializes subsequent findings via its review queue or `QueueMessage` with `holdForTurnEnd: true` (`crates/rpc/src/lib.rs:132`).

**Considered Options:**
- **Patching `DroidSandboxManager.ts` to strip `--unshare-net` and prefix `hb-nsenter` (`ns-hunt`):** Rejected as unnecessary rebase debt once code audit (`DroidSandboxManager.ts:1324-1328`) confirmed `allowUnixSockets` + `allowedDomains: []` works natively out of the box!
- **Droid `ScriptOnly` Code Mode for `hb`:** Rejected—code audit (`toolExecutionMode.ts`, `bindings.ts`) showed Droid `ScriptOnly` spawns a sandboxed QuickJS TypeScript REPL wrapping internal tools (`tools.Read`, `tools.Execute`), not a Python runtime, forcing TS wrappers around `hb` CLI calls on open-weight models RL-trained on direct `Execute`/`Read`/`Grep`.
- **Action-dispatch buttons inside `show_visual` pushed by `hackbot` on an idle chat:** Rejected—`PUBLISH_VISUAL` rejects calls without an active agent run (`crates/engine/src/rpc.rs:6758-6760`) and `show_visual` runs inside an airgapped Luau sandbox with zero I/O or external callback channel (`crates/visual/src/lib.rs:146-215`).
- **Custom `apps/zgx/plugins-builtin/hackbot/` sidebar plugin + Rust Zeron MCP edits:** Deferred as optional v2 polish.

**Consequences:**
- Minimal two-primitive diff against upstream `daemon-v2`, zero custom sandbox fork, zero broken UI buttons, zero QuickJS tax, tamper-proof `hb.sock` mediation, and zero stalled headless runs.

---

## ADR-0004: Universal `Gemini 4 Neon` Executive Gate (Two-Part Supervision) and Two Runtime Model Tiers

**Status:** accepted

Obvious hard exclusions (Anti-AI ToS, out-of-scope assets, credit-card/SMS/manual enterprise onboarding, CAPTCHA/anti-bot gates, stale barren surfaces, \$0 VDPs in `bounty_ev` mode) drop **deterministically in Python** (< 50 ms, 0 frontier tokens). Every substantive non-submission decision routes to **`Gemini 4 Neon` (`agy` via Daemon IPC)**—with **`Opus 4.8` dispatched via Zeron's Droid harness (`custom:claude-plan-opus-4-8`, NOT Claude Code CLI, utilizing its verified `CLAUDE_CODE_ENTRYPOINT=daemon` normal-rate relay and built-in `isUsingOverage` guard)** strictly as fallback / optional 3rd-family Jury seat:
- **Intake & Scope Sign-Off / Routing:** `Neon` signs clean **Approved Scope**, picks `FAST_STRIKE` / `CONVEYOR_1X` / `RACE_2X` / `DEEP_HUNT` / `DROP`, and never bothers the human except for genuine high-risk legal ambiguity.
- **Part A — Automatic 0-Claim Exit Audit:** Whenever any fresh or high-EV Conveyor Run finishes with 0 Claims, `hackbot` automatically sends a <= 40-line Exit Digest (`target_facts` + probed boundaries + top anomalous 403/500/size-delta `flow_id`s + `dead_ends`) to `Neon` before archiving, catching silent workhorse misses without relying on open-weight metacognition.
- **Part B — Typed Mid-Run `hb ask-neon`:** Replaces free-form chat lifelines with 3 evidence-gated intents (`--intent pivot`, `--intent promote`, `--intent policy` requiring `flow_id` or `file:line` citations and returning machine-actionable directives).

Offline tooling (`Haiku 5.5` transcript mining, Matt Pocock `retro`, `eval-hillclimb` calibration) remains **outside live hunting**, leaving exactly **two runtime model tiers** (`workhorse_pool` + `Neon`/Zeron-Droid `Opus 4.8` fallback). **Final Submission** is unconditionally human-only, and zero routine human setup/involvement is required.

- **Preserved Future Upgrade — Domain-Specialist Model Routing Table (Phase 4 / v2):** Rather than guessing per-domain model assignments upfront on Day 1, `SpawnAgent`'s per-agent `model?` override and `hunt.sqlite`'s `model_telemetry(model_id, domain, task_kind, outcome)` table preserve the exact data-driven hook needed to populate a static **Domain-Specialist Model Routing Table** (`(domain_skill, task_kind) -> primary_model, fallback_model`) once Phase 4 calibration measures real domain winners.

**Considered Options:**
- **Synchronous `Neon` calls on every trivial HuntDeck filter + free-form `PreToolUse` `AskUser` lifeline:** Wastes frontier latency on obvious noise, encourages vague worker questions, and still misses silent false negatives where weak models exit early thinking nothing is wrong.
- **Cutting `Neon` out of Conveyor completely:** Sacrifices frontier architectural judgment during Conveyor runs.

**Consequences:**
- Combines zero-token deterministic filtering, proactive silent-miss detection (`Exit Audit`), structured evidence-backed supervision, and zero human interruption until Final Submission.

---

## ADR-0005: Realistic 2026 Freshness Decay, Program Twin AST Set-Diffs, H1 + Bugcrowd Scope, and Accurate H1 `signal_bootstrap`

**Status:** accepted

We reject 2024-era `< 30 day` freshness assumptions: low-friction public web surfaces decay in **6–48 hours** under competing bots, and > 14-day assets with 0–1 resolved and no fresh diff are dropped. HuntDeck (`mem_limit: 512m`) is **scoped strictly to HackerOne + Bugcrowd** (plus private invites & pinned programs), supplemented by **direct 5-minute CT-log, JS-manifest `ETag`, and GitHub security-commit watchers** feeding persistent **Program Twin** tables (`client_symbols`, `endpoint_graph`) in `hunt.sqlite`. When a new bundle or commit lands, `hackbot` computes the exact AST set-difference (`new_symbols EXCEPT client_symbols`) and triggers **Surgical Fast-Strike** (< 1–2 RPS semantic probing + **`hb js unlock-flags`** to expose gated unreleased beta APIs early)—never noisy sprays. Intake supports two **Campaign Modes**:
1. **`signal_bootstrap` (active first until HackerOne Signal >= 3.0):** Governed by HackerOne's real Signal formula `Signal = (7*Resolved + 0*Informative + (-5)*N/A) / (Resolved + Informative + N/A)`. Because `Duplicate` is excluded from Signal while **`Informative` (0) and `N/A` (-5) tank it**, `signal_bootstrap` targets responsive programs/VDPs (> 90% response efficiency, < 3-day triage), **bans Low/Informational/accepted-risk noise**, enforces deterministic **Medium+ security impact** adjudicated by `Neon` (and `Opus 4.8` for high-scrutiny ambiguity), and prioritizes `< 72h` commit/JS-diff regressions so 3 clean `Resolved` reports land 3-for-3 cleanly.
2. **`bounty_ev` (active once Signal >= 3.0 unlocked):** Drops VDPs/\$0 programs and optimizes strictly for unique payout.

**Considered Options:**
- **Watching all 5+ platforms as ephemeral one-off crawls:** Spreads a 16 GB laptop thin across shallow runs without compounding Program Twin AST memory.
- **Unfiltered Day-1 Fast-Strike scanner sprays on random VDPs:** Risks `Informative` / `N/A` closures that mathematically crater new-account Signal.

**Consequences:**
- Compounding structural memory across pinned HackerOne + Bugcrowd targets with < 60-second diff-to-probe reaction and a predictable Signal >= 3.0 path.

---

## ADR-0006: Pure Capability-Socket Airgap (`bwrap --unshare-net` + `/run/hackbot/hb.sock` + Native `curl_cffi`), Test Session Store, and Dual-Paired `opencode browse`

**Status:** accepted

Rather than managing root network namespaces or patching SRT, code verification (`DroidSandboxManager.ts:1320-1333`) established that Droid natively supports **`allowedDomains: []` + `allowUnixSockets: ["/run/hackbot/hb.sock"]` inside stock unprivileged `bwrap --unshare-net`**. Containment cleanly separates into an airgapped sandbox and a native host Gateway:
- **Zero-Network Agent Sandbox (`bwrap --unshare-net` + `/run/hackbot/hb.sock`):** Hunting worker commands run with **zero external network interface** (`allowedDomains: []`) and `denyRead`/`denyWrite` on `~/.daemon/ipc-token`, `~/.factory` credentials, `0600` `hunt.sqlite*` files, Host Chrome relay, and sibling transcripts. Only `/run/hackbot/hb.sock` is bind-mounted into `bwrap`, while `droid daemon` stays on host `init_net` for LLM API calls. Any rogue `curl` or raw socket inside `bwrap` fails at the kernel with `ENETUNREACH`.
- **Host Capability-Socket Gateway (`hackbot.gateway` w/ `curl_cffi` `chrome131`):** Every active HTTP call (`hb fetch`, `hb authz-matrix`, `hb graph-mutate`, `hb replay`, `hb race`, `import hb`) travels over `/run/hackbot/hb.sock` to `hackbot.gateway` on the host, which enforces `Approved Scope`, denies RFC1918/metadata/SNI mismatches, enforces < 1–2 RPS jittered rate & WAF 429 breakers, optionally attaches stored disposable test-account headers (`--actor user_a`), dials upstream **natively using `curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (authentic BoringSSL JA3/JA4 + HTTP/2 frame order with zero OpenSSL re-termination and zero system CA pollution), and writes `observations` directly to `hunt.sqlite` (`WAL`).
- **Test Session Store (Disposable Test Accounts) + Host-Only Personal Secrets:** Disposable hunting test-account cookies, headers, and raw JWTs (`user_a`, `user_b`, `admin`) live in `hunt.sqlite`'s `sessions` table (`hb session list|get|set`) so agents can inspect tokens directly for JWT/OAuth/CSRF analysis without handle-substitution complexity, while `hb pack` scrubs sensitive tokens and local paths on report export. Real personal/platform secrets (Host Chrome Gmail/H1/Bugcrowd logins, `~/.daemon/ipc-token`, `~/.factory`) never enter `bwrap` or `hunt.sqlite`.
- **Dual-Paired `opencode browse` (`@opencode/browse`) Relay (Both on Host, Physically Separated by Profile & Proxy):**
  - **Browser A (`hunt-browser`):** Dedicated hunting Chromium profile launched on the host with `--proxy-server=http://127.0.0.1:<local_gate_port> --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"` pointed at `hackbot.gateway`'s local scope-enforcing proxy (zero DNS leaks, localhost relay reachable natively with no cross-netns socket bridge). Agents access Browser A strictly via `hb browse` over `/run/hackbot/hb.sock` (`execute`, `snapshot`, `network`, `console`, CDP screencast `recording`, `screenshot_diff`, and `webmcp`).
  - **Browser B (Host Chrome):** Never exposed to hunting agents directly. Used solely by host-side `hackbot.orchestrator` for (1) **`hb otp read --actor <actor> --from-domain <in-scope-domain>`** reading the already-logged-in Gmail tab (**isolated dedicated bounty Gmail profile strongly recommended** over personal primary mail) to extract only the scoped OTP/URL without exposing Gmail to hunting traffic or `hunt.sqlite`, and (2) Brake 3 **`Stage Draft` + `browse handoff`** opening ready platform drafts straight to the operator for manual **Submit**.
- **Zero Human Setup Policy:** Targets gated by CAPTCHA/anti-bot checks, credit cards, SMS, or manual enterprise onboarding are **auto-dropped** cleanly (zero CAPTCHA solving or bypass).

**Considered Options:**
- **Opaque handle-substitution credential vaults (wire handle re-hydration):** Rejected—parsing and re-hydrating substituted handles across headers, cookies, JSON bodies, and query parameters adds high implementation and debugging complexity solely to hide disposable test accounts; keeping real personal/platform logins outside `bwrap` and scrubbing exports in `hb pack` achieves the real security boundary cleanly.
- **Root `ns-hunt` Linux `netns` + `nftables` + `/usr/local/libexec/hb-nsenter` (`setuid`/`cap_sys_admin`) + `mitmproxy` (`10.200.1.1:8080`) + `DroidSandboxManager.ts` `--unshare-net` stripping:** Rejected—completely redundant once `/run/hackbot/hb.sock` mediates all agent I/O, requires root/`setuid` setup, breaks local Chromium relay loopback without cross-netns bridges, and creates a protocol physics mismatch because `mitmproxy`'s OpenSSL upstream TLS re-originates `curl_cffi`'s BoringSSL JA3/JA4 ClientHello!
- **Blind auth stripping + manual 3-tab browser role recording:** Breaks stateful CSRF/JWT tests and violates the zero-manual-setup constraint.

**Consequences:**
- Kernel-enforced zero-network `bwrap` airgap with zero root/setuid daemons, zero Droid sandbox forks, authentic Chromium TLS JA3/JA4 on every probe, zero `*.google.com` hole, and full `opencode browse` capabilities.

---

## ADR-0007: `hb sweep` + `hb graph-mutate`, Atomic Hypothesis Runs, Five v1 Skills, and S1/M2-Gated Experiments

**Status:** accepted

To guarantee open-weight rigor on classic high-yield bug classes while targeting non-duplicate 2026 multi-tenant flaws without "Checkbox Theater":
1. **Layer A (`hb sweep` + `hb graph-mutate` + `hb js unlock-flags`, 0 LLM turns):** Deterministically executes mechanizable classic probes (`hb authz-matrix`, verb/content-type override, `soft404`, CORS, sourcemap/JS/RSC extraction, `webmcp` schema dump, `ast-grep` sink deltas), unlocks dark-launch feature-flagged routes via Browser A (`Page.addScriptToEvaluateOnNewDocument`), indexes typed entity IDs into **`actor_objects`**, and runs **Cross-Endpoint Foreign-Key Graph Grafting (`hb graph-mutate`)**—grafting `UserA`'s `entity_type`-matched IDs into `UserB`'s legitimate write/export/webhook/clone mutations (`*_id`, `template_id`, `filter_project_id`, `attachment_ids`) verified by **Exfiltration** and **Cross-Tenant Mutation Oracles**, populating concrete rows into `hypotheses`.
2. **Atomic Hypothesis Conveyor Runs (`Stop` Hook Enforced):** Each Conveyor Run is assigned **1–3 endpoint- or commit-scoped Hypotheses** with explicit **Pre-Committed Bars**. The `Stop` hook requires every assigned Hypothesis to close as `claim_submitted` or verified `dead_end` backed by an endpoint-matched `proof_flow_id` or pinned `file:line` trace. Multi-turn Conveyor exploration stays the default baseline.
3. **Empirically Gated Optimizations (`blindtest-flash/` Arc `S1` & `M2` A/B Required):** Two speed/precision upgrades—**(A) `Neon` Up-Front Target Security Invariants** (emitting 8–12 domain invariants once after `Surface Map`/`code map`) and **(B) Stateless Flash Micro-Calls** (running Flash as single-turn JSON mutation selectors, spawning full multi-turn Droid sessions only on anomalies)—must prove equal-or-higher recall on `blindtest-flash/` (`Arc S1` & `M2`) before replacing multi-turn Conveyor runs.
4. **Layer B — Five Razor-Sharp v1 Runtime Skills (Matt Pocock `writing-for-agents` style):** `bb-recon`, `bb-web-authz`, `bb-client-browser`, `bb-whitebox-diff` (w/ `security-review-guidelines` hook for Droid `deep-security-review`), and `bb-falsify` (**Blind Falsifier ONLY**). Mobile (`bb-mobile`: `jadx`/`frida`) and Native Binary RCE (`bb-native-rce`: `ghidra`/`afl++`/`gdb`/`rea-agents`) remain cleanly deferred to v2 packs.

**Considered Options:**
- **14-row per-asset manual `Stop`-hook Checklist + GET-only IDOR replays + immediately downgrading all multi-turn Conveyor runs to stateless micro-calls without benchmark proof:** Triggers dummy `GET /` checkbox compliance, misses `$3k–$15k` nested foreign-key writes, and risks silent recall regression on multi-step bugs.

**Consequences:**
- Immediate `$3k–$15k` Foreign-Key Grafting + dark-launch surface coverage while protecting Conveyor recall via strict `S1`/`M2` gating.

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
