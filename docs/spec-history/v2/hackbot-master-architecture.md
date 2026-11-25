# Hackbot — Clean-Slate Master Architecture Blueprint (v2 Simplified)

> [!IMPORTANT]
> **Design Scope & Posture:** Clean-slate, maximally simplified Linux-native architecture (**barebones Arch Linux**, Ryzen 5 5600H 6c/12t, 16 GB RAM + 16 GB swap, GTX 1650, plugged in 24/7, **\$0 cloud spend**). Built around **4 irreducible primitives** (*Sense → Contain & Act → Think & Prove → Decide & Submit*), **1 cohesive Python background service (`hackbot`)**, **1 database (`hunt.duckdb`) + live local HuntDeck API**, **3 surgical Droid upgrades** (zero Rust MCP blockers, zero custom `zgx` sidebar plugin fork), **1 unified `Gemini 4 Neon` Executive Gate** (everything except Final Submission), **2 runtime model tiers**, **9 lean Matt-Pocock-style runtime skills**, and **final-stage empirical benchmark calibration**.

---

## 0. Four Irreducible Primitives & Design Laws

Stripped of accidental complexity, an unmatched autonomous bug-bounty researcher reduces to four irreducible primitives:

1. **SENSE (2026 Freshness + Fast-Strike):** Catch surface changes within minutes (HuntDeck launches/scope adds/reopenings/private invites + GitHub security commits + live prod JS/API diffs + Project-Zero Variant Sweeps), strike low-hanging fruit in the first 15–30 minutes, and support a **`signal_bootstrap`** mode to clear 3-for-3 HackerOne Signal ≥ 3.0 before shifting to pure **`bounty_ev`**.
2. **CONTAIN & ACT (Irreducible Wire Floor + Code Mode):** Route every active packet (`opencode browse` CDP + CLIs + Python PoCs) through one minimal root-owned Linux `netns`/`nftables` `mitmproxy` **Gateway** + **Zero-Secret Vault** (agents never see raw credentials) + `hunt.duckdb`, driven by Droid's native `ScriptOnly` Code Mode + `hb` SDK (zero 200-tool MCP bloat).
3. **THINK & PROVE (Dual-Layer Coverage + 3 Brakes):** Enforce 100% classic-bug rigor via surface-specific DuckDB **Coverage Matrices** + Droid `Stop` Hooks (neutralizing open-weight thoroughness gaps), hunt novel/chainable bugs via **9 lean Matt-Pocock-style skills**, build **Tight 2-second red/green Loops** first, and pass every Claim through **Brake 1 (Mechanical Gate)** → **Brake 2 (Detached Opposite-Family Blind Falsifier + `Neon`)**.
4. **DECIDE & SUBMIT (`Neon` Executive Gate → Human Submit):** One frontier brain (**`Gemini 4 Neon` via `agy`**, with **`Opus 4.8` via Zeron/Droid** as fallback) owns *every* non-submission decision (scope sign-off, drop/1x/2x-race/promote routing, worker doubts, ToS edge cases), escalating to you ONLY for physical login/2FA or high-risk legal ambiguity. **Final Submission** is unconditionally human-only via zero-debug `show_visual` **Review Cards** in your pinned **Hackbot HQ** chat inside Zeron (`zgx`).

---

## 1. End-to-End System Topology (Arch Linux, 16 GB RAM, \$0 Cloud)

```mermaid
flowchart TB
    subgraph UI["Operator Surface — Zeron (zgx) on Arch Linux Desktop"]
        HQ["Pinned 'Hackbot HQ' Chat\nshow_visual Review Cards | Status | /panic | /promote"]
        WS["Normal Droid Workstreams Sidebar\n(Promoted Deep Hunts w/ Ledger Only)"]
    end

    subgraph Intake["Sense — Freshness & Intake (0 LLM Tokens)"]
        HD["Self-Hosted HuntDeck (Docker)\nH1 / Bugcrowd / Intigriti / YesWeHack / Private Invites\nLive /api/v1/disclosed | /api/v1/match | Webhooks"]
        WATCH["Local High-Alpha Watchers\nAnti-AI ToS | Shared-Code Dedup | 2026 Decay Filter\nGit Security Commits | Live JS/OpenAPI Diffs | Variant Sweeper"]
    end

    subgraph Core["Single Background Service: hackbot (systemd --user)"]
        ORCH["hackbot.orchestrator\nEvent Loop | Campaign Mode (signal_bootstrap / bounty_ev)\nSemaphores: light_io(4) / browser(2) / heavy(1) + cgroup cap"]
        DB[("ONE hunt.duckdb\nPipeline State + HTTP Flows + JS Routes\nCoverage Matrix + Dead Ends + Telemetry\n(Parquet Snapshots for Read-Only Agents)")]
        WIKI[("Dated Target Wiki\nindex.md + repo@sha history")]
        MECH["Brake 1: Mechanical Gate (0 Tokens)\nScope | SHA-256 | Flow-ID | Cite Check\nPristine Diff | Neg-Control | Live HuntDeck+GHSA Dup"]
    end

    subgraph Exec["Think, Prove & Decide — Droid Daemon + Zeron Engine"]
        NEON["Executive Gate & Frontier Brain\nGemini 4 Neon (agy via Zeron IPC)\nFallback / 3rd Juror: Opus 4.8 (via Zeron/Droid, NOT Claude CLI)"]
        CONV["Conveyor Runs (Stateless Fresh Context)\nFast-Strike -> Map -> Sweep -> Hunt -> Chain\nworkhorse_pool (1x or 2-Family Blind Race)\nScriptOnly + allowedSkills (3-4) + Hooks + bwrap/seccomp"]
        DEEP["Promoted Deep Hunt (Live Droid Workstream + Ledger)\nDisjoint Specialist Squad (1-3 Agents)\nUpgraded SpawnAgent: model / allowedSkills / worktree / detachSpace"]
        BLIND["Brake 2: Detached Blind Falsifier\nOpposite Family (detachSpace: true)\nallowedSkills: ['bb-falsify'] ONLY"]
    end

    subgraph Wire["Contain & Act — Root-Owned Linux netns + nftables"]
        GW["Fail-Closed mitmproxy Gateway (~450 LOC)\nApproved Scope | Metadata/RFC1918 Deny\nMethod/RPS/Daily Caps | WAF Circuit Breaker"]
        VAULT["Zero-Secret Auth Vault\nWire-Injected Cookies / Bearer / X-Bug-Bounty"]
        BROWSE["opencode browse (CDP)\nShared Chromium Profile via Gateway + Session Keeper"]
        CLI["Curated Linux CLI Toolbox + Impact-Gated interactsh\nhb SDK | subfinder | httpx | katana | nuclei\nsemgrep | ast-grep | jadx | frida | gdb | rea CLI"]
    end

    HD --> WATCH --> ORCH
    ORCH <--> DB & WIKI
    ORCH <-->|"1-Page Fact Packets &\nAll Non-Submit Decisions"| NEON
    NEON -.->|"Physical Login/2FA or\nHigh-Risk Ambiguity Only"| HQ
    ORCH -->|"Fast-Strike / 1x / 2x Race"| CONV
    ORCH -->|"Neon Orders Promote\nor /promote"| DEEP
    CONV -.->|"hb ask-neon (PreToolUse)"| NEON
    CONV & DEEP -->|"hb claim submit"| MECH
    MECH -->|"Pass"| BLIND
    BLIND <-->|"High/Crit or Split"| NEON
    BLIND -->|"Verified Finding\nshow_visual Review Card"| HQ
    WS <--> DEEP
    CONV & DEEP & BLIND -->|"hb Code Mode"| CLI & BROWSE
    CLI & BROWSE -->|"Forced via nftables"| GW
    VAULT --> GW
    GW --> DB
```

### 1.1 Hardware Tuning for Barebones Arch Linux (16 GB RAM / Ryzen 5 5600H / 16 GB Swap)

Steady-state baseline (Arch + Zeron `zgx` + Droid daemon + HuntDeck Docker + `hackbot` + Gateway) sits around **3.0–3.8 GB**, leaving **~12 GB headroom**. `hackbot` enforces three resource-class semaphores backed by `systemd --user` cgroup v2 controls:

| Resource Class | Workloads | Concurrency Cap | `systemd` Cgroup Guard |
| :--- | :--- | :---: | :--- |
| **`light_io`** | Intake, HTTP/API/JS recon, `hb authz-matrix`, LLM API turns | **3–4 concurrent** | Negligible RAM (~150 MB each); async I/O bound |
| **`browser`** | Authenticated SPA/GraphQL/RSC tabs inside **one shared** `opencode browse` Chromium instance | **2 concurrent tabs** | Shared browser process (~1.5–2 GB total) with isolated contexts |
| **`heavy_compute`** | Rust/Go builds (`cargo test`), Docker repros, `jadx`/`ghidra`, `afl++`/fuzzers | **Strictly 1 concurrent** | `MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%` — zero swap thrashing |

---

## 2. Layer 2 — Simplified Platform Architecture (`hackbot` + 3 Surgical Droid Primitives)

### 2.1 What `hackbot` Actually Is (Background Service + Pinned Zeron `zgx` Chat)

- **`hackbot` is ONE cohesive Python background service** running 24/7 under `systemd --user` on Arch Linux (`hackbot.gateway`, `hackbot.vault`, `hackbot.intake`, `hackbot.orchestrator`, `hackbot.gate`, `hackbot.hb`).
- **One database (`hunt.duckdb`):** Because `hackbot` owns both orchestration and traffic ingestion in one service, ONE DuckDB file holds both transactional tables (`programs`, `targets`, `runs`, `claims`) and forensic analytics (`observations`, `denials`, `js_artifacts`, `coverage_items`, `hypotheses`, `dead_ends`, `model_telemetry`), exporting Parquet snapshots for lock-free read-only agent queries. HuntDeck's `/api/v1/disclosed` and `/api/v1/match` are queried live over localhost HTTP—zero duplicate disclosed table!
- **Operator interface inside Zeron (`zgx`):** Instead of building and maintaining a standalone `apps/zgx/plugins-builtin/hackbot/` sidebar plugin in v1, `hackbot` communicates inside **one pinned "Hackbot HQ" chat in Zeron (`zgx`)** using Zeron's native **`show_visual`** interactive GPUI cards (zero-debug Review Cards, live status dashboard, `/panic`, `/promote`, `/status`) plus native desktop notifications. Promoted Deep Hunts appear naturally in Zeron's existing **Workstreams** sidebar.
- **No Rust Zeron MCP blocker:** Because `hackbot` speaks directly to Droid daemon RPC and Zeron Engine IPC in Python `asyncio`, concurrent fan-in (`wait_any`), 2-family racing, and non-blocking `Droid ↔ agy Neon` calls (`hb ask-neon` → `hackbot` → `agy` → Droid `SendMessage`) work natively without waiting on Rust edits to `crates/mcp/src/tools.rs`.

### 2.2 The Three Irreducible Droid Primitives (`daemon-v2/droid`)

Keep `daemon-v2` modifications strictly to the **3 general-purpose Droid primitives** that cannot be replicated cleanly outside Droid:

1. **Canonical `allowedSkills` Allowlist (`resolveEffectiveSkills.ts`, ~30 lines):**
   - Adds optional `allowedSkills?: ReadonlySet<string>` to skill resolution (sourced from session tag, preset, or `SpawnAgent`).
   - Isolates Hackbot sessions to 3–4 role-appropriate skills (or 1 skill for Blind Falsifiers) while keeping your regular coding skills 100% untouched.
2. **Per-Agent Overrides on `SpawnAgent` (`spawn-agent.ts`):**
   - Extends `SpawnAgentInput` with `model?`, `reasoningEffort?`, `allowedSkills?`, `isolation?: "shared" | "worktree" | "clean-clone"`, `toolExecutionMode?: "direct-only" | "script-only"`, and **`detachSpace?: boolean`** (omits `spaceId` and Shared Folder guidance so Droid can run genuinely blind verifiers with zero transcript leakage), plus session-level harness `maxDelegationDepth` and `allowedTools` (honoring Matt Pocock's `subagent-recursion.md`).
3. **Local Arch Linux Wiring (Existing Droid Code Unlocked):**
   - Enables Droid's already-implemented local SQLite `context-store` (Shared Folders), `Ledger` (`ledger/progress.json`), `ScriptOnly` Code Mode (`tools.<Name>()`), Linux kernel `bwrap` + embedded `seccomp` sandbox (`DroidSandboxManager.ts`), and composable Hackbot Hooks:
     - **`PreToolUse`:** Intercepts `AskUser` in Conveyor Runs → routes to `Neon` (`hb ask-neon`); blocks raw Vault reads and non-Gateway network calls.
     - **`PostToolUse`:** Tracks stall signatures (repeated failing commands, zero new DuckDB flows across N turns) → triggers `Stall-Rotate`.
     - **`Stop`:** Blocks Hunter exit while assigned **Coverage Matrix** rows lack a `flow_id` or `N/A + proof`.

### 2.3 Two Runtime Model Tiers & Universal `Neon` Executive Gate

Offline engineering tools (**`Haiku 5.5`**, Matt Pocock's `retro`, and `eval-hillclimb` calibration) stay **outside** the live hunting runtime. Live hunting runs on just **two runtime tiers** (governing **both** Conveyor Mode and Workstream/Deep Hunt Mode):

1. **Tier 1 — `workhorse_pool`** *(ranked empirically LAST on the finished system; candidates: `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, all vision-capable)*:
   - Default runs execute on `workhorse_pool[0]`.
   - **Stall-Rotate:** On stagnation or high-ceiling Dead End, `hackbot` rotates to `workhorse_pool[1]` (fresh context or Zeron mid-chat switch).
   - **2-Family Blind Racing (peak windows only):** Runs `workhorse_pool[0]` and `workhorse_pool[1]` in parallel, blind to each other, merging unique hypotheses.
   - **Opposite-Family Blind Falsification:** Brake 2 *always* picks a strictly different model family from the Hunter (`workhorse_pool[1]` when `#1` hunted; `workhorse_pool[2]` when `#1` and `#2` raced).
2. **Tier 2 — `Executive Gate / Frontier Brain`**:
   - **Primary:** **`Gemini 4 Neon` via `agy` over Zeron IPC**.
   - **Fallback / Optional 3rd-Family Diversity Juror:** **`Opus 4.8` dispatched through Zeron's Droid harness (`custom:claude-plan-opus-4-8`, NOT the `claude-code` CLI harness)**—used only if `agy` is unavailable or a High/Critical Jury needs a 3rd independent family. *(Opus 5.5 and GLM dropped; no 1h cache tracking.)*

#### How the Universal `Neon` Executive Gate Works
**Every non-submission decision** in the entire system goes to `Gemini 4 Neon` as a compact 1-page structured fact packet (HuntDeck metadata, scope diff, `"Before you test"` headers, static AST/route/smell signals, Coverage/Primitive counts, or worker question):
- **Trivial / Clear / Safe** (clean standard HuntDeck scope with explicit denies intact, clear Anti-AI pass, routine technical doubt, routing/promotion decision) → **`Neon` approves and proceeds autonomously without waking you.**
- **Physical Human-Only Blocker or High-Risk Ambiguity** (login/2FA/CAPTCHA/paid-account needed, genuinely ambiguous wildcard legal scope, aggressive mutation beyond safe own-tenant envelope) → **`Neon` posts a 3-line executive brief in Hackbot HQ asking you.**
- **Absolute Invariant:** **Final Submission** to any platform NEVER passes through `Neon` autonomously—it always requires your explicit review and submit click.

### 2.4 Dual Execution Modes & Workstream Delegation Mechanics

```mermaid
stateDiagram-v2
    [*] --> INTAKE: HuntDeck Webhook / Git / JS / Variant Signal
    INTAKE --> REJECTED: Hard Filter (Anti-AI / Stale / Mode Mismatch)
    INTAKE --> NEON_TRIAGE: Candidate Fact Packet
    NEON_TRIAGE --> REJECTED: Neon Orders DROP
    NEON_TRIAGE --> HUMAN_ESCALATE: Physical Blocker / Legal Ambiguity
    HUMAN_ESCALATE --> FAST_STRIKE: Operator Resolves
    NEON_TRIAGE --> FAST_STRIKE: Neon Signs Scope & Dispatches (0-48h Drop)
    NEON_TRIAGE --> CONVEYOR: Friction-Gated / Moderate EV
    NEON_TRIAGE --> DEEP_HUNT: Neon Directly Promotes Rich Surface
    FAST_STRIKE --> MECHANICAL_GATE: Low-Hanging Fruit Found (15-30 min)
    FAST_STRIKE --> CONVEYOR: No Instant Hit -> Full Map + Coverage Sweep
    CONVEYOR --> NEON_CHECKPOINT: Surface Map + Coverage Digest (or High-Ceiling Dead End)
    NEON_CHECKPOINT --> DEEP_HUNT: Neon Orders PROMOTE_WORKSTREAM
    NEON_CHECKPOINT --> CONVEYOR: Neon Orders CONTINUE / RACE_2X / ROTATE_MODEL
    NEON_CHECKPOINT --> DEAD_END: Neon Confirms Dead End
    CONVEYOR --> CHAIN_PASS: Valid Low/Info Primitive Found
    CHAIN_PASS --> MECHANICAL_GATE: Finalized Claim
    CONVEYOR --> MECHANICAL_GATE: Claim Submitted
    DEEP_HUNT --> MECHANICAL_GATE: Workstream + Ledger Submits Claim
    MECHANICAL_GATE --> CONVEYOR: Brake 1 Fail (Auto-Feedback, Max 2 Retries)
    MECHANICAL_GATE --> BLIND_FALSIFY: Brake 1 Pass (0 Tokens)
    BLIND_FALSIFY --> DEAD_END: Falsifier Kills
    BLIND_FALSIFY --> CONVEYOR: NEEDS_PROOF (1 Specific Ask, Max 1 Retry)
    BLIND_FALSIFY --> NEON_ADJUDICATE: High/Critical OR Split
    NEON_ADJUDICATE --> DEAD_END: Neon/Jury Rejects
    NEON_ADJUDICATE --> REVIEW_CARD: Verified Finding
    BLIND_FALSIFY --> REVIEW_CARD: Clean Low/Med Pass
    REVIEW_CARD --> [*]: Human Reviews in Hackbot HQ & Submits (or Rejects)
```

- **Conveyor Mode (Default):** Disposable, fresh-context Droid Runs (`Fast-Strike → Map → Sweep → Hunt → Chain`) running silently in the background. Any worker doubt hits `Neon` via `hb ask-neon` (`PreToolUse` `AskUser` intercept). Dead Ends auto-archive with zero sidebar clutter.
- **Workstream Mode (`Deep Hunt` — Live Droid Workstream + Ledger):** Activated by `Neon` (or manual `/promote`) for **any** Target—whale OR normal-EV—whose surface merits multi-agent depth. `hackbot` calls `launch_workstream` and pre-seeds the Shared Folder with the Target's **Dated Target Wiki**, Surface Map, Coverage Matrix, and Dead Ends (**zero repeated work**).
  - **Exact Workstream Model Delegation (Never Blindly All 3 at Once):**
    - **Lead** (`workhorse_pool[0]` backed by `Neon`, or `Neon` directly on top whales): Decomposes the target into **1–3 disjoint attack surfaces** (e.g., Agent 1 = Auth/SSO, Agent 2 = Multi-Tenant API/Logic, Agent 3 = White-Box Source/Crypto) so agents never collide.
    - **Specialist Agents:** Run on `workhorse_pool[0]` inside isolated `worktree` checkouts with surface-specific `allowedSkills`.
    - **`workhorse_pool[1]`:** Spawned ONLY for a targeted **2-family blind race** on a single crown-jewel boundary, **Stall-Rotate** when Agent 1 stalls, or **Detached Blind Falsification** (`detachSpace: true`).
    - **`workhorse_pool[2]`:** Used ONLY as an independent Blind Falsifier when `#1` and `#2` both raced on the target, or as a 3rd-family Jury seat.
- **Dated, Commit-Cited Target Wiki (`chief-of-staff` pattern):** `wiki/index.md` + `wiki/programs/<handle>.md` + `wiki/targets/<id>.md`. Writes **history, not the present** (every claim dated and pinned to `repo@sha` or JS bundle hash; superseded claims appended, never overwritten). Every fresh Run queries `index.md` first and ingests durable learnings on exit.

---

## 3. Layer 3 — 2026 Freshness, Code Mode (`hb`), Checklists & 9 Lean Skills

### 3.1 Campaign Modes & 2026 Freshness Decay Rules

1. **Campaign Mode Toggle (Config in `hackbot`):**
   - **`signal_bootstrap` (ACTIVE FIRST until HackerOne Signal ≥ 3.0):** Explicitly permits fast-triaging, low-competition HackerOne **VDPs and low-bar programs** (> 90% response efficiency, < 3-day triage, fresh assets) to land **3 clean, indisputable, zero-duplicate valid reports (3-for-3)** and unlock Signal-3.0-gated high-paying bounties.
   - **`bounty_ev` (DEFAULT ONCE Signal ≥ 3.0 unlocked):** Hard-drops VDPs/\$0 classes and optimizes strictly for `P(unique) × Payout`.
2. **2026 Freshness Decay & Allocation Matrix (Zero `< 30d` Illusion):**
   - **True Fresh (0–48 hours, peak < 6h):** New public launches, scope adds, reopenings, bounty raises, **private invites**, **Git security-path commits/releases**, **live prod JS chunk/route diffs**. Immediately triggers the **15–30 min Fast-Strike Lane** to grab low-hanging fruits before rival bots finish!
   - **Friction-Protected Fresh (2–14 days ONLY IF behind a barrier):** Private invites, authenticated multi-role SaaS/tenant apps (2+ accounts/org setup like BOJA), or complex white-box repos (> 20k LOC Rust/Go/C++).
   - **DROP Completely (0 hunt tokens):** Anti-AI ToS, unbypassable SMS/paid wall, low-friction public web **> 48–72h old** with no code/JS diff, any asset **> 14d old with 0–1 resolved & no fresh diff** (barren/dead trap), or crowded mature programs (> 2,000 reports/90d) lacking a fresh diff.
   - **1 Workhorse vs. 2-Family Blind Race:** Run **1 workhorse** on moderate-EV friction-gated or small-diff targets; run **2 different model families in parallel (blind race)** ONLY on peak windows (**< 24–48h fresh launch/scope-add/private invite**, **< 24h security commit on ≥ \$5k repo**, **≥ \$10k rich boundary**, or explicit `Neon` order).
3. **Self-Hosted HuntDeck (Docker) + 5 High-Alpha Local Watchers:**
   - HuntDeck covers H1, Bugcrowd, Intigriti, YesWeHack, Independent programs, private invites, `HuntScore`, `"Before you test"` header extraction, live `/api/v1/disclosed`, and `/api/v1/match`.
   - Five lightweight wrappers in `hackbot.intake`: (1) Anti-AI/ToS classifier, (2) Shared-code sibling dedup detector, (3) 2026 decay-aware per-asset freshness scorer, (4) GitHub security-path commit + live JS bundle/OpenAPI/GraphQL/RSC diff watchers, and (5) Project-Zero Variant Sweeper (turning every verified Finding/disclosure/GHSA into a cross-target pattern sweep).

### 3.2 Containment Floor, `opencode browse` Reuse & `hb` Code-Mode SDK

- **Fail-Closed Linux `netns`/`nftables` `mitmproxy` Gateway (~450 LOC):** Enforces Approved Scope (explicit-deny wins), blocks RFC1918/link-local/cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), rejects SNI/Host mismatches (421), enforces method allowlists, per-host RPS + daily budgets, and automatic WAF/429 circuit breakers.
- **Zero-Secret Vault:** Gateway-UID-only store injecting test-account cookies, Bearer/OAuth tokens, and mandatory HuntDeck headers (`X-Bug-Bounty`) onto outbound wire traffic; stripped before writing to `hunt.duckdb`. Agents never see raw secrets.
- **Safe Default Active Envelope:** Non-destructive discovery + multi-account AuthZ differential matrix + safe canary mutations **strictly on operator-owned test accounts/tenants**. Zero touching other users' data, zero DoS/volumetric brute-force.
- **`opencode browse` (CDP) + Session Keeper:** Routes your existing Chromium CDP relay through the Gateway (shared browser, max 2 tabs). Every click populates `hunt.duckdb` + JS Bundle Archive. Session Keeper pings `Neon`/you only when a real login/2FA expires.
- **Impact-Gated `interactsh` OAST:** Blind SSRF/XXE/XSS/webhook proofs only; bare DNS/HTTP pings without demonstrated security impact auto-reject at Brake 1.
- **Curated Linux CLI Toolbox (Zero 200-Tool MCP Bloat):** `subfinder`, `httpx`, `katana`, `nuclei`, `ffuf`, `ripgrep`, `semgrep`, `ast-grep`, `webcrack`/`jsluice`, `jadx`, `frida`, `gdb`/`pwndbg`, `ghidra` headless, `rea-agents` CLI fallback (`npx -y rea-agents@... --json`), `docker`.
- **`hb` Code-Mode CLI / Python SDK (via Droid `ScriptOnly`):**
  - `hb scope show` / `hb budget` / `hb wiki query|ingest`
  - `hb fetch` / `hb authz-matrix` / `hb replay` / `hb soft404` / `hb race` (logical vault actors: `admin`, `user_a`, `user_b`, `unauth`)
  - `hb sql "..."` / `hb delta` / `hb dead-ends` (lock-free DuckDB Parquet snapshots)
  - `hb js map|diff` / `hb code map` / `hb bin unpack`
  - `hb coverage list|close` / `hb hyp new` / `hb claim submit` / `hb dup-check` (queries live HuntDeck + GHSA)
  - `hb ask-neon` / `hb pack <finding_id>`

### 3.3 Dual-Layer Coverage Engine + Nine Lean Matt-Pocock-Style Runtime Skills

#### Layer A — Deterministic Fast-Strike + Surface-Specific Coverage Matrix (`Stop` Hook Enforced)

| Surface Type | Deterministic Automated Pre-Pass (0 LLM Turns / Fast-Strike) | Mandatory Model-Verified Coverage Rows (`Stop` Hook Enforced) |
| :--- | :--- | :--- |
| **Web / REST / GraphQL / gRPC** | `hb authz-matrix` (Admin/UserA/UserB/Unauth + canary diff), verb/content-type override, `soft404`, CORS/exposure probes, `nuclei` high-signal CVE/misconfig pass | Direct & nested IDOR/BOLA, BFLA role/tenant confusion, mass assignment, HTTP-200 silent-noop re-read, SQLi/NoSQLi/SSTI/SSRF/XXE, TOCTOU/race bursts, OAuth/SSO/SAML/JWT confusion, cache deception/smuggling |
| **SPA / Client JS / Extension** | `hb js map` (sourcemaps, hidden routes, `requiredPermissions`, GraphQL/RSC ops, feature flags, leaked internal URLs) | DOM XSS / prototype pollution / sanitizer bypass, `postMessage`/origin flaws, CSWSH, OAuth token leak via referrer/redirect, Electron preload/IPC, extension message-passing escalation |
| **White-Box Source / Protocol** | `semgrep` + `ast-grep` route/auth-middleware/sink map, lockfile CVE check, vendor security-comment grep | Auth/KMS/signing trust boundaries, state-machine/restart/partial-delivery invariants, parser differentials, path traversal/deserialization, crypto misuse |
| **Cloud / IAM / Multi-Tenant / AI-MCP** | IAM/policy parser, K8s/CI static audit, MCP tool-schema dump | Tenant isolation breaks, SSRF-to-metadata/internal-service impact, IAM/KMS cross-account trust, CI/CD injection, **MCP / AI-agent confused-deputy tool escalation** |
| **Mobile (Android APK / iOS IPA)** | `jadx` manifest/exported components/deep-links/WebView/hardcoded internal-URL extractor | Exported Activities/Receivers/Providers/Services, deep-link/Intent redirection, WebView JS-bridge & file access, local token/backup leaks, leftover internal/mobile-only APIs |
| **Native Binary / Browser / RCE** | `rea-agents` CLI / `checksec` / symbol & IPC extractor | Fuzzing harness generation on untrusted parsers, memory corruption (UAF/OOB/int overflow), IPC/deserialization breaks, sandbox escapes |

#### Layer B — Nine Lean Runtime Skills (Strict Matt Pocock `writing-for-agents` Craft)

Tiny root `AGENTS.md` (< 40 lines, leading words `tight`, `red`, `blind`, `canary`, `patch-judged`, `executed-vs-traced`, `fresh`, positive framing, harness-enforced bounds per `subagent-recursion.md`). Any Conveyor Hunter loads **3–4 skills** via `allowedSkills`; a Blind Falsifier loads **1 skill**:

| # | Skill | Visible To (`allowedSkills`) | Core Mission & Disclosed `references/` |
| :---: | :--- | :--- | :--- |
| **1** | `bb-recon` | Mapper / Hunter / Lead | Auth/role mapping, error-precedence gate diagnosis, silent-404 walls, JS/API/code boundary graphing, writing Hypotheses with Pre-Committed Bars. *(Disclosed: `error-precedence.md`, `js-rsc-mining.md`, `auth-taxonomy.md`.)* |
| **2** | `bb-exploit-proof` | Hunter / Chainer / Lead | **Tight 2-second red-capable loop FIRST** (`diagnosing-bugs`), mandatory **Low→High Chain Pass**, exhausting `$0` local verification (Docker, CUSE stubs, local emulators), single-variable **Negative Controls**, zero-secret canary proof. |
| **3** | `bb-falsify` | **Blind Falsifier ONLY** | Clean-room reproduction from scratch, pristine-copy `diff` mutation check (`diagnosing-bugs` Phase 5), live HuntDeck/GHSA/vendor-comment duplicate sweep, **"judged by its patch"** kill test, Executed-vs-Traced honesty & CVSS/CWE precision. |
| **4** | `bb-web-logic` | Web Hunter / Lead | Multi-tenant AuthZ, second-order IDOR, state-machine/race chains, OAuth/SSO/SAML/JWT/webhook flaws, parser/cache/smuggling. *(Disclosed: `authz-patterns.md`, `oauth-sso.md`, `races-state.md`, `cache-smuggling.md`, `injection-ssrf.md`.)* |
| **5** | `bb-client-browser` | Client Hunter / Lead | SPA/sourcemap/RSC mining, `opencode browse` CDP workflows, DOM XSS/CSWSH/`postMessage`, Electron & browser extensions. *(Disclosed: `dom-postmessage.md`, `electron-ext.md`, `browse-cdp.md`.)* |
| **6** | `bb-whitebox-protocol` | Source Hunter / Lead | Rust/Go/TS/Python/C++ AST/taint hunting, KMS/crypto/consensus/distributed invariants, OSS CVEs, plus `security-review-guidelines` hook for Droid's `deep-security-review`. *(Disclosed: `crypto-kms.md`, `distributed-invariants.md`, `lang-sinks.md`, `dsr-bounty-hook.md`.)* |
| **7** | `bb-cloud-ai-mcp` | Cloud/AI Hunter / Lead | Cloud IAM/KMS/K8s/CI-CD, SaaS connectors, **MCP/agentic confused-deputy tool escalation**. *(Disclosed: `aws-gcp-iam.md`, `cicd-supply-chain.md`, `mcp-agentic.md`.)* |
| **8** | `bb-mobile` | Mobile Hunter / Lead | Android APK & iOS IPA (`jadx`, `frida`, deep links, Intent redirect, WebViews, mobile-only internal APIs). *(Disclosed: `android-ipc-webview.md`, `ios-keychain-urls.md`, `frida-cli.md`.)* |
| **9** | `bb-native-rce` | Native Hunter / Lead | Binary triage, fuzzing harnesses, crash minimization, memory corruption & browser/IPC sandbox escapes via CLI-only `rea-agents`/Ghidra/GDB. *(Disclosed: `rea-cli.md`, `fuzzing-harnesses.md`, `browser-ipc.md`.)* |

*(Offline build/evolution workflow—completely outside live hunting—uses Matt Pocock's own `retro` + `writing-for-agents` + Droid `eval-hillclimb` driven by `Haiku 5.5` to audit transcripts, lint the Target Wiki, and Ratchet checks/skills.)*

---

## 4. Three-Brake Anti-Slop Verification Contract

1. **Brake 1 — Mechanical Gate (0 Tokens, Pure Python/SQL):** Live Approved Scope match; SHA-256 hashes & zero leaked secrets/paths; real Gateway `flow_id` linkage; verbatim `file:line` & snippet match at pinned git SHA + clean-tree/pristine-copy diff hash; closed Coverage Matrix; distinct Negative Control artifact; non-bare OAST impact proof; live HuntDeck `/api/v1/disclosed` + GHSA + Target Wiki duplicate pre-check.
2. **Brake 2 — Detached Opposite-Family Blind Falsifier (+ `Neon` / Zeron-Droid `Opus 4.8` Jury):** Clean workspace (`detachSpace: true`), `allowedSkills: ["bb-falsify"]` ONLY, zero Hunter prose or Space access. Re-executes Tight Loop & Negative Control from scratch, runs pristine-copy mutation diff, checks vendor docs/comments, and grades **"judged by its patch"**. Outputs `PASS` / `REJECT(reason)` / `NEEDS_PROOF(1 ask, max 1 retry)`. High/Critical Claims and splits escalate to **`Gemini 4 Neon`** (with Zeron-Droid **`Opus 4.8`** as optional 3rd-family juror preserving dissent verbatim).
3. **Brake 3 — Zero-Debug `show_visual` Review Card in Hackbot HQ:** `hb pack` builds the verified submission body, Impact slice, Executed-vs-Traced Honesty Table, declared unverified-legs & challenge-response summary, SHA-256 attachment manifest, and form card. Operator clicks `Stage Draft` (via `opencode browse`—human clicks Submit!), `Request More Proof`, or `Reject with Reason` (logged for offline `Haiku 5.5` Retro + Ratchet).

---

## 5. Throttle-First Rollout Order (Benchmark Calibration LAST)

1. **Stage 1 — Arch Linux Floor & Single `hackbot` Package:** `netns`/`nftables` Gateway, Zero-Secret Vault, `hunt.duckdb`, `hb` SDK, `opencode browse` routing, self-hosted HuntDeck Docker + 5 watchers, and the 3 surgical Droid primitives (`allowedSkills`, upgraded `SpawnAgent`, local Linux `context-store`/Ledger/Hooks/`bwrap`+`seccomp`).
2. **Stage 2 — End-to-End Live Workflow (`signal_bootstrap` Mode, Throttled):** Wire `Neon` Executive Gate (w/ Zeron-Droid `Opus 4.8` fallback), pinned **Hackbot HQ** `show_visual` cards, Coverage Matrices, and the 9 lean runtime skills. Run manually first, then turn on **1 automated trigger at a time** (max 1 active target, max 2 rework retries) to farm 3-for-3 HackerOne Signal ≥ 3.0 and validate zero-debug UX live.
3. **Stage 3 — Full `bounty_ev` Velocity:** Once Signal ≥ 3.0 is unlocked and Brakes 1 & 2 prove near-zero slop live, flip Campaign Mode to `bounty_ev`, enable Fast-Strike + Git/JS-diff/Variant watchers + 2-family blind racing on < 48h launches, and open Arch 16 GB semaphore caps (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`).
4. **Stage 4 (LAST) — Offline Empirical Benchmark Calibration & Continuous Ratchet:** Now that the real end-to-end system exists, run offline **`Haiku 5.5`** transcript mining + Matt Pocock `retro` + Droid `eval-hillclimb` shootout (`blindtest-flash/` Arc S1/M2 + 6–10 curated real targets + 3–4 non-vulnerable decoys) across `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, `Opus 4.8`, and `Gemini 4 Neon` to lock optimal `workhorse_pool` rankings from measured end-to-end data and maintain a permanent regression gate.