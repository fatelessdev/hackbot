# Hackbot — Clean-Slate Master Architecture Blueprint

> [!IMPORTANT]
> **Design Scope & Posture:** Clean-slate Linux-native architecture (**barebones Arch Linux**, Ryzen 5 5600H 6c/12t, 16 GB RAM + 16 GB swap, GTX 1650, plugged in 24/7, **\$0 cloud spend**). Ignores legacy `BB` workflow clutter and anchors directly on first-principles bug-bounty economics, **Daemon + Droid + Zeron** platform upgrades (unconstrained by artificial maintenance minimalism), **self-hosted HuntDeck**, Cloudflare-style **Code Mode** (Droid `ScriptOnly` + `hb`), and **Matt Pocock's latest skill-engineering & factory laws** (`writing-for-agents`, `chief-of-staff`, `software-factory`, `diagnosing-bugs`, `subagent-recursion.md`, `domain-modeling`). Layer 1 (model selection) is decoupled from architecture and calibrated empirically last via benchmark shootout.

---

## 0. First-Principles Design Laws

Everything in this architecture obeys six non-negotiable laws distilled from elite bug-bounty economics and frontier harness engineering:

1. **Duplicate Timing Beats Raw Cleverness:** On public programs, obvious High bugs die within 48 hours. Maximum expected value comes from **continuous freshness capture** (HuntDeck launches/scope additions/reopenings/private invites + GitHub security-path commits + live JS/OpenAPI diffs + Project-Zero Variant Sweeps), paired with strict kill timers and automatic promotion when a surface reveals whale-tier depth.
2. **Accelerators Without Brakes Make a Slop Cannon (Matt Pocock `software-factory`):** Every automated trigger is balanced by **three sequential brakes**: (1) zero-token **Mechanical Gate**, (2) detached cross-family **Blind Falsifier** (escalating to `Gemini 4 Neon` + heterogeneous **Jury**), and (3) **Zero-Debug Human Review Card** whose rejections permanently **Ratchet** earlier checks.
3. **Zero Prose Guardrails — Put Bounds in the Harness (`subagent-recursion.md`):** Never burn prompt tokens telling an agent *"don't touch out-of-scope hosts / don't recurse / don't read Hunter notes / don't skip checks."* Enforce network containment in Linux `netns` + `nftables` + `bwrap`/`seccomp`, skill boundaries in `allowedSkills`, blind isolation in `detachSpace: true`, checklist completion in Droid `Stop` Hooks, and recursion/retry caps in `huntd`.
4. **Fresh Context Windows + Sparse Context Pointers (`chief-of-staff`):** Never fork bloated transcripts across agents or relay megabytes of prose. Every Conveyor Run, Blind Falsification, Rework, and Retro starts in a **fresh context window** fed a ≤150-token pointer envelope (`target_id`, DuckDB IDs, `wiki/index.md` path, pinned `repo@sha`, `Pre-Committed Bar`).
5. **Code Mode + Dual-Layer Coverage Over Tool Bloat:** Frontier and open-weight models write 15-line Python/Script pipelines vastly better than navigating 200-tool MCP schemas. Keep worker tool surfaces minimal (Droid `ScriptOnly` + `hb` SDK), mechanize every deterministic check in Python/CLIs, enforce high-yield classic bug coverage via DuckDB **Coverage Matrices** + `Stop` Hooks (specifically neutralizing fast open-weight model thoroughness gaps), and reserve **11 razor-sharp skills + deep disclosed `references/`** for elite non-obvious vulnerability craft.
6. **Zero Human Debugging:** The human operator never opens Caido/Burp, greps proxy logs, slices submission markdown by hand, or answers mid-run worker doubts (`Neon` shields the human via the **Advisor Gate**). The human touches exactly two gates—**Approved Scope** on brand-new programs and **Final Submission Review** on verified **Findings**—plus rare login/2FA refreshes.

---

## 1. End-to-End System Topology (Arch Linux, 16 GB RAM, \$0 Cloud)

```mermaid
flowchart TB
    subgraph Human["Operator Surface — Daemon GPUI (Arch Linux Desktop)"]
        ZGX["Daemon zgx Hackbot Plugin\nScope Approval | Review Cards | Live Hunts | Panic Switch"]
        WSUI["Workstreams + Ledger UI\n(Promoted Deep Hunts Only)"]
    end

    subgraph IntakePlane["Intake & Freshness Plane (0 LLM Tokens)"]
        HD["Self-Hosted HuntDeck (Docker)\nH1 / Bugcrowd / Intigriti / YesWeHack / Private Invites\nHuntScore | Scope & Policy Diffs | 11k+ Disclosed | Webhooks"]
        EXT["5 High-Alpha Intake Extensions\n1. Anti-AI ToS Filter  2. Shared-Code Dedup\n3. Per-Asset Freshness 4. Git + JS/OpenAPI Diffs\n5. Project-Zero Variant Sweeper"]
    end

    subgraph ControlPlane["Control & Knowledge Plane (huntd + systemd --user)"]
        HUNTD["huntd Orchestrator & FSM\nSQLite Transactional Queue | 3-Pool Router\n5 Deterministic Promotion Triggers\nResource Semaphores: light_io(4) / browser(2) / heavy(1)"]
        WIKI[("Dated Target Wiki\nindex.md + repo@sha history\nIngest / Query / Lint")]
        DUCK[("DuckDB Forensic Lake\nHTTP Flows | JS AST/Routes\nCoverage Matrix | Dead Ends\nDisclosed Corpus | Telemetry")]
        MECH["Brake 1: Mechanical Gate\nScope | SHA-256 | Flow-ID\nCite Check | Pristine Diff\nNeg-Control | Dup Pre-Check"]
    end

    subgraph ExecPlane["Agent Execution Plane (Droid Daemon + Zeron Engine)"]
        CONV["Conveyor Mode\nStateless Fresh-Context Droid Runs\n(ScriptOnly + allowedSkills + Hooks + bwrap/seccomp)"]
        DEEP["Deep Hunt Mode\nPromoted Live Droid Workstream + Ledger\n(chief-of-staff Lead + Multi-Agent Squad)"]
        BLIND["Brake 2: Blind Falsifier / Jury\nDetached Clean Run (detachSpace: true / Zeron MCP)\nOpposite Family + Gemini 4 Neon"]
        NEON["Frontier Brain & Advisor Gate\nGemini 4 Neon (agy via Zeron MCP)\nOptional 3rd-Family Juror: Opus 4.8 (Droid)"]
        RETRO["Self-Evolution Loop\nHaiku 5.5: 1-in-5 Retros | Wiki Lint | Eval-Hillclimb"]
    end

    subgraph NetPlane["Containment & Wire Floor (Root-Owned Linux netns + nftables)"]
        GW["Fail-Closed mitmproxy Gateway\nApproved Scope | CIDR/Metadata Deny\nMethod/RPS/Daily Caps | WAF Circuit Breaker"]
        VAULT["Zero-Secret Auth Vault\nWire-Injected Cookies / Bearer / X-Bug-Bounty\n(Agents Never Read Raw Secrets)"]
        BROWSE["opencode browse (CDP)\nShared Chromium Profile via Gateway\n+ Session Keeper"]
        OAST["Impact-Gated OAST\ninteractsh Client (Bare Pings Auto-Rejected)"]
        TOOLS["Curated Linux CLI Toolbox\nhb SDK | subfinder | httpx | katana | nuclei\nsemgrep | ast-grep | jadx | frida | gdb | rea CLI"]
    end

    HD --> EXT --> HUNTD
    ZGX <--> HUNTD
    WSUI <--> DEEP
    HUNTD <--> WIKI & DUCK
    HUNTD -->|"Stateless Runs"| CONV
    HUNTD -->|"5 Deterministic Triggers\nor 1-Click Promote"| DEEP
    CONV -.->|"ask_advisor Intercept"| NEON
    CONV & DEEP -->|"hb claim submit"| MECH
    MECH -->|"Pass"| BLIND
    BLIND <--> NEON
    BLIND -->|"Verified Finding"| ZGX
    ZGX -.->|"Approve / Reject / Feedback"| RETRO
    RETRO --> WIKI & HUNTD
    CONV & DEEP & BLIND -->|"hb Code Mode"| TOOLS & BROWSE
    TOOLS & BROWSE -->|"Forced via nftables"| GW
    VAULT --> GW
    GW --> DUCK
    TOOLS -.-> OAST
```

### 1.1 Hardware Tuning for Barebones Arch Linux (16 GB RAM / Ryzen 5 5600H / 16 GB Swap)

Because physical RAM is 16 GB and local builds/containers can spike memory fast, `huntd` never uses a single flat concurrency number. It enforces **three independent resource-class semaphores** backed by `systemd --user` cgroup v2 controls:

| Resource Class | Workloads | Concurrency Cap | `systemd` Cgroup / Memory Guard |
| :--- | :--- | :---: | :--- |
| **`light_io`** | HuntDeck intake, HTTP/API/JS recon, `hb authz-matrix`, LLM API turns, Wiki lint | **3–4 concurrent** | Negligible RAM (~150 MB each); async I/O bound |
| **`browser`** | Active authenticated SPA/GraphQL/RSC tabs inside **one shared** `opencode browse` Chromium instance | **2 concurrent tabs** | Single browser process (~1.5–2 GB total) with isolated browser contexts |
| **`heavy_compute`** | Rust/Go builds (`cargo test`), Docker repro containers, `jadx`/`ghidra`, `afl++`/fuzzers, Android emulators | **Strictly 1 concurrent** | `MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%` — guarantees desktop and Daemon never swap-thrash |

*Estimated steady-state base footprint:* Arch Linux + Zeron GPUI + Droid daemon + HuntDeck (Docker/SQLite) + `mitmproxy` Gateway + DuckDB ≈ **3.0–3.8 GB**, leaving **~12 GB headroom** for active hunts and 1 heavy build/container without hitting swap.

---

## 2. Layer 2 — Daemon / Droid / Zeron Platform Upgrades & Protocols

Rather than building a disconnected 4th mode or rewriting `daemon-v2`, we introduce **five clean, general-purpose platform upgrades** into Daemon, Droid, and Zeron—each solving a concrete verified gap in the codebase while permanently leveling up the entire harness.

### 2.1 Droid Runtime Upgrades (`daemon-v2/droid`)

1. **Canonical Skill Allowlist (`resolveEffectiveSkills.ts`):**
   - Extend `ResolveEffectiveSkillsParams` with an optional `allowedSkills?: ReadonlySet<string>` (resolvable from session tag, Workstream preset, or `SpawnAgent` input).
   - Applied *after* cross-bucket priority resolution so Hackbot sessions see **only** their role's exact allowlisted skills (4–6 skills max per agent), while your regular coding sessions remain 100% untouched.
   - Zero prose bans needed: if a Hunter does not have `bb-falsify` or packaging skills in `allowedSkills`, it literally cannot invoke them.
2. **Upgraded `SpawnAgent` (`droid/src/tools/executors/client/mission-v2/spawn-agent.ts`):**
   - Today `SpawnAgent` forces every child agent in a Workstream onto one `agentModel`, one shared `cwd`, one skill pool, and one shared Space. Extend `SpawnAgentInput` with optional per-agent overrides:
     - `model?: string` and `reasoningEffort?: string` (enables heterogeneous squads & 2-family blind racing inside one Workstream).
     - `allowedSkills?: string[]` (role-specific skill isolation per child).
     - `isolation?: "shared" | "worktree" | "clean-clone"` (gives builders isolated git checkouts without colliding edits).
     - `toolExecutionMode?: "direct-only" | "script-only"` (enables Droid's native `Script` Code Mode per worker).
     - **`detachSpace?: boolean`** — omits `spaceId` from the spawned session tag and suppresses `describeAvailableFolder` in `guidance.ts`, giving Droid **native, zero-leak blind verification** even when spawning Droid-on-Droid verifiers!
   - Also expose `maxDelegationDepth` and `allowedTools` mechanically on session initialization (honoring Matt Pocock's `subagent-recursion.md`: harness stops loops, never skill prose).
3. **Linux Airgap Unlock for Local Context Store, Listeners, Ledger & `Script` Code Mode:**
   - Wire Droid's already-implemented local SQLite Context API (`daemon-core/src/context-store/`), `shared-session-delivery.ts` (`deliverToSessionId: "current"`), and `ScriptOnly` mode (`toolExecutionMode.ts`) cleanly on Linux so Workstream Shared Folders, Listeners, Ledger (`ledger/progress.json`), and programmatic `tools.<Name>()` Code Mode work 100% locally with zero cloud calls.
4. **Deterministic Hook & Linux Kernel Sandbox Profiles (`HookService.ts`, `commandPolicy.ts`, `DroidSandboxManager.ts`):**
   - Ship a composable **Hackbot Security Profile** activating:
     - **Linux `bwrap` + embedded `seccomp` + SRT network policy** (`DroidSandboxManager.ts`) confining every agent process to its Target workspace + Gateway proxy socket.
     - **`PreToolUse` Hooks:** (a) Intercept `AskUser` inside Conveyor Runs and route it to the **Neon Advisor Gate** (`hb ask-advisor`); (b) block raw credential reads (`~/.huntbot/vault/` is unreadable by the agent UID anyway, defense-in-depth); (c) block direct non-Gateway network calls.
     - **`PostToolUse` Hooks:** Track stall signatures (identical failing commands, zero new DuckDB observations across N turns) to trigger **Stall-Rotate** deterministically.
     - **`Stop` Hooks:** Block a Hunter Run from exiting as "done" while assigned **Coverage Matrix** items lack a recorded `flow_id` or `N/A + proof` (or while an unsubmitted Claim fails basic schema integrity).
5. **Adapted `deep-security-review` + Native `eval-hillclimb`:**
   - Drop a `security-review-guidelines` skill into the Hackbot pack so Droid's built-in 3,021-line `deep-security-review` engine automatically obeys bug-bounty rules when invoked inside promoted Deep Hunts (respecting Approved Scope, HuntDeck duplicate pre-checks, "judged by its patch" filtering, and EV kill timers rather than unlimited-budget academic audits).
   - Use Droid's native `dataset-create` + `eval-hillclimb` + `experiment-ledger` to run our benchmark calibration shootout and continuous skill regression evals.

### 2.2 Zeron Engine & MCP Async Actor Bus (`crates/mcp/src/tools.rs`)

Today Zeron MCP (`docs/mcp.md`) is pull/poll-oriented (`wait_for_turn` blocks on one chat at a time) and lacks child→parent push-wake. Add **three clean primitives** to turn Zeron MCP into a true cross-harness async actor bus (critical for seamless `Droid ↔ agy Gemini 4 Neon` orchestration):

1. **`notify_parent({ event, payload })`:** Available when `ZERON_CHAT_ID` has a `parent_chat_id`. Pushes a typed ≤150-token pointer envelope back to the parent chat (waking an idle parent or steering a running parent via `send_message(mode: "auto")`), preserving the 1-level delegation safety cap while giving *every* harness (`agy`, `claude-code`, `codex`, `acp.daemon-droid`) Droid's push-wake superpower.
2. **`wait_any({ chatIds, timeoutSecs })`:** Edge-triggered fan-in over multiple concurrent chats (`create_chats` batch), returning immediately as soon as *any* child settles, awaits input, or errors—eliminating serial polling bottlenecks during 2-Family Blind Racing and 3-Model Jury panels.
3. **Mid-Run Provider/Model Switch RPC Trigger (`setChatConfig` + Stall-Rotate hook):** Exposes Zeron's already-implemented cross-provider chat switching (`docs/mcp.md:386`) cleanly to `huntd` so stalled Runs can seamlessly rotate to `workhorse_pool[1]` or escalate to `agy` (`Gemini 4 Neon`).

### 2.3 Clean-Slate `huntd` Control Plane & State Machine

`huntd` is a lightweight local daemon (managed by `systemd --user`) owning the bug-bounty state machine, SQLite transactional queue, DuckDB forensic lake ingestion, Dated Target Wiki index, resource semaphores, and Droid/Zeron dispatch.

```mermaid
stateDiagram-v2
    [*] --> INTAKE: HuntDeck Webhook / Git / JS / Variant Signal
    INTAKE --> REJECTED: Anti-AI ToS / VDP / Excluded / Low EV
    INTAKE --> SCOPE_PENDING: Qualified Target (EV >= Threshold)
    SCOPE_PENDING --> CONVEYOR_MAP: Human Gate #1 — Operator Signs Approved Scope
    CONVEYOR_MAP --> CONVEYOR_SWEEP: Surface Map + Target Wiki Seeded
    CONVEYOR_SWEEP --> CONVEYOR_HUNT: Mechanized Probes + Coverage Matrix Generated
    CONVEYOR_HUNT --> DEEP_HUNT: Any of 5 Deterministic Promotion Triggers (or 1-Click)
    CONVEYOR_HUNT --> SANITY_ROTATE: High-Ceiling Dead-End on Pool[0]
    SANITY_ROTATE --> DEAD_END: Pool[1] Confirms Dead-End
    SANITY_ROTATE --> DEEP_HUNT: Pool[1] Uncovers Boundary / Primitive
    CONVEYOR_HUNT --> CHAIN_PASS: Valid Low/Info Primitive Found
    CHAIN_PASS --> MECHANICAL_GATE: Chained or Finalized Claim Submitted
    CONVEYOR_HUNT --> MECHANICAL_GATE: Claim + Tight Loop + Neg-Control Submitted
    DEEP_HUNT --> MECHANICAL_GATE: Workstream + Ledger Submits Claim
    CONVEYOR_HUNT --> DEAD_END: Kill-Timer / Budget Exhausted
    MECHANICAL_GATE --> CONVEYOR_HUNT: Brake 1 Fail (Auto-Feedback, Max 2 Retries)
    MECHANICAL_GATE --> BLIND_FALSIFY: Brake 1 Pass (0 Tokens, 100% Deterministic)
    BLIND_FALSIFY --> DEAD_END: Falsifier Kills (Dup / Patch-Excluded / Unreproducible)
    BLIND_FALSIFY --> CONVEYOR_HUNT: NEEDS_PROOF (1 Specific Ask, Max 1 Retry)
    BLIND_FALSIFY --> JURY_NEON: High/Critical OR Falsifier Split
    JURY_NEON --> DEAD_END: Jury/Neon Rejects
    JURY_NEON --> REVIEW_CARD: Verified Finding
    BLIND_FALSIFY --> REVIEW_CARD: Low/Med Clean Pass
    REVIEW_CARD --> [*]: Human Gate #2 — Operator Submits or Rejects
    REVIEW_CARD --> RETRO_RATCHET: Every Rejection + 1-in-5 Completed Hunts
```

#### Dual Execution Modes — Exact Mechanics & Who Promotes

| Dimension | **Conveyor Mode** (Default for ALL Qualified Targets) | **Deep Hunt Mode** (Promoted Live Workstream + Ledger) |
| :--- | :--- | :--- |
| **Applies to** | Every qualified Target (EV velocity default, 2–4h budget) | **Any** Target—whale OR normal-EV—that crosses a Promotion Trigger |
| **Who decides start/promotion** | `huntd` after Human Gate #1 (Approved Scope) | **100% deterministic `huntd` policy evaluator** (or manual 1-click promote in UI)—never LLM whim |
| **Execution shape** | Stateless, fresh-context disposable Droid **Runs** (`Map → Sweep → Hunt → Chain`); silent in background, auto-archived on Dead End | Live Droid **Workstream** with **Ledger** ON (`chief-of-staff` Lead + 2–4 specialist Agents via upgraded `SpawnAgent`), pinned in Daemon sidebar |
| **Questions / Blockers** | Intercepted by **Neon Advisor Gate** (`hb ask-advisor` → `agy` Gemini 4 Neon); only human-only gates reach operator | Subagents ask their Workstream **Lead** via `SendMessage`; Lead escalates to `Neon` or operator via Ledger |
| **Handoff continuity** | Writes Surface Map, Coverage Matrix, Dead Ends, and Dated Wiki entries to DuckDB + `wiki/` | `huntd` calls `launch_workstream` and pre-loads the Shared Folder with the exact Wiki, Surface Map, Coverage Matrix, and Dead Ends (**zero repeated work**) |
| **Verification finish line** | `hb claim submit` → **Mechanical Gate → Blind Falsifier (→ Jury/Neon) → Review Card** | Identical finish line (`hb claim submit` → **Mechanical Gate → Blind Falsifier (→ Jury/Neon) → Review Card**) |

#### Five Deterministic Promotion Triggers (+ High-Ceiling Anti-Miss Safeguard)

`huntd` evaluates these five rules automatically after Intake, Surface Mapping, Coverage Sweep, or any Claim/Dead-End event:

1. **High-Ceiling Rich Boundary:** Payout ceiling ≥ \$10,000 **AND** (white-box source repository in scope **OR** complex multi-tenant/protocol/auth boundary flagged by static detectors + Surface Map).
2. **Multi-Primitive Chain Density:** ≥ 2 valid Low/Medium primitives or auth anomalies uncovered on the same Target.
3. **First-Mover Monopoly Window:** Brand-new Program or Asset (< 72 hours old per HuntDeck/Git) with 0 resolved reports **AND** non-trivial custom API/code surface (even if normal-EV ceiling—first-mover uniqueness pays best!).
4. **High-Leverage Structural Smell:** Static AST/route detectors + Surface Mapper identify custom implementations of notoriously defect-prone security boundaries: custom crypto/KMS/signing, custom auth/JWT/SSO/session broker, custom parser/sandbox/WASM/template/PDF/SSR renderer, or custom MCP/AI tool-permission bridge.
5. **Variant-Hit Multiplier (or Manual Override):** A verified finding on Asset A has sibling assets/repos in Approved Scope sharing the same codebase/framework, **OR** the operator clicks **"Promote to Deep Hunt"** in the Daemon UI.

> [!TIP]
> **Anti-Miss Safeguard on High-Ceiling Targets:** If `workhorse_pool[0]` finishes a Conveyor Hunt on any Target with payout ceiling ≥ \$10,000 (or < 72h freshness) reporting "Dead End / nothing found," `huntd` **refuses to close it immediately**—it automatically dispatches a fresh-context **Sanity Rotate Run on `workhorse_pool[1]`** (opposite model family) before allowing the Target to terminate. No single model's blind spot can silently drop a whale.

### 2.4 Pointer-Only Inter-Agent Envelope & Dated Target Wiki

- **Pointer Envelope (≤150 tokens):** Every worker completion, escalation, or Claim emits a compact JSON event via `hb emit` (`event`, `target_id`, `run_id`, `artifact_ids`, `wiki_pages_touched`, `precommitted_bar`, `tokens_used`, `requests_used`). Analytical state lives in DuckDB and the **Target Wiki**, never pasted back and forth in chat prose.
- **Dated, Commit-Cited Target Wiki (Matt Pocock `chief-of-staff` pattern):**
  - Layout: `wiki/index.md` + `wiki/programs/<handle>.md` + `wiki/targets/<target_id>.md` + `wiki/patterns/<pattern>.md`.
  - **Write history, not the present:** Every claim is dated (`2026-11-23`) and pinned to a git SHA, JS bundle hash, or HuntDeck sync timestamp. Superseding facts append a new dated line and mark the prior line superseded—never silently overwriting history.
  - **Three operations:** **Ingest** (after every Run/Retro), **Query** (every fresh Run reads `index.md` + linked target pages before acting), and **Lint** (scheduled `Haiku 5.5` pass flagging contradictions, stale claims, and orphan pages).

### 2.5 Three-Pool Dynamic Model Router & Neon Advisor Gate (v1 Active) + Four-Gear Telemetry Router (v2 Evolution)

#### Active v1: Three-Pool Dynamic Router (Governs BOTH Conveyor Mode & Deep Hunt Mode)

Models are **never hardcoded** into skills or workflows. All routing reads three clean pools in `huntd`'s config, populated **empirically last** after running the calibration benchmark:

1. **`workhorse_pool`** — Ranked fast, vision-capable daily drivers (initial benchmark candidates: `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, ranked `#1 / #2 / #3` strictly by benchmark evidence):
   - **Default Execution:** Conveyor Runs and Workstream specialist Agents start on `workhorse_pool[0]`.
   - **Guaranteed Cross-Family Blind Falsification:** Brake 2 *always* picks the highest-ranked model in `workhorse_pool` from a **strictly different model family** than the Hunter (`workhorse_pool[1]` when `#1` hunted).
   - **Deterministic Stall-Rotate:** When `PostToolUse` Hooks detect stagnation (repeated failing calls, zero new DuckDB observations over N turns) or a high-ceiling Dead End, `huntd` rotates to `workhorse_pool[1]` (fresh Run in Conveyor, or Zeron native mid-chat provider switch in a Workstream).
   - **2-Family Blind Portfolio Racing (Top-10% Ultra-Fresh Targets Only):** On targets < 72h old or high-EV launches, `huntd` dispatches `workhorse_pool[0]` and `workhorse_pool[1]` **in parallel, completely blind to each other**, on the same trust boundary and merges their unique hypotheses—exploiting uncorrelated blind spots between model families for pennies.
2. **`frontier_brain`** — **`Gemini 4 Neon` via `agy` over Zeron MCP** (sole primary frontier brain; **`Opus 4.8` in Droid** strictly as optional 3rd-family diversity juror or `agy` fallback; Opus 5.5 and GLM dropped; no 1h cache tracking):
   - **Conveyor Advisor Gate (`hb ask-advisor`):** In Conveyor Mode (where no Workstream Lead exists), Droid's `PreToolUse` Hook intercepts any worker `AskUser` or explicit `hb ask-advisor` call and dispatches a structured query to **`Gemini 4 Neon` via `agy` (Zeron MCP)**. `Neon` answers technical doubts, proposes alternative attack/repro paths, rules a hypothesis Dead End, or triggers Deep Hunt promotion—**shielding the human operator from 90%+ of interruptions**. `Neon` only forwards to the human for the 4 human-only gates: (1) brand-new Approved Scope, (2) Final Submission, (3) Login/2FA/CAPTCHA provisioning, (4) explicit `REQUIRES_HUMAN` legal/policy ambiguity.
   - **High/Critical Blind Falsification, Jury Tie-Breaker & Final Report Polish:** Every High/Critical Claim and every split Blind Falsifier escalates directly to `Gemini 4 Neon` (with `Opus 4.8` optionally joining for a true 3-family heterogeneous Jury).
   - **Deep Hunt Lead / Architect:** Leads or advises escalated Deep Hunts and complex multi-bug chains.
3. **`cheap_utility_model`** — **`Haiku 5.5` (medium reasoning):**
   - Historical transcript mining, scheduled 1-in-5 Retros (`bb-evolve`), Target Wiki linting, and automated benchmark transcript grading.

#### Empirical Calibration Pipeline (Run After Plumbing, Before Live Unattended Scaling)

1. **Historical Transcript Audit:** `Haiku 5.5` mines past hunt transcripts to catalog actual failure modes, turn waste, and behavioral quirks.
2. **Local Benchmark Suite (Droid `dataset-create` + `eval-hillclimb`):**
   - Clean quarantined clones from `blindtest-flash/` (Arc S1 + M2)
   - **6–10 curated real-world benchmark targets** spanning Web/AuthZ, SPA/Client JS, White-Box OSS CVE, and Cloud/MCP
   - **3–4 non-vulnerable decoy targets** (mandatory to measure **false-positive discipline** and prevent optimizing for hallucinating models!)
3. **Model Shootout & Scoring:** Run `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, `Opus 4.8`, and `Gemini 4 Neon` across the suite; `Haiku 5.5` grades transcripts on **unique discovery rate, coverage completeness, false-positive rejection rate, refusal rate, tool-loop endurance, and cost/latency** to lock the initial `workhorse_pool` ranking. Re-run as a regression gate whenever skills or models change.

#### Documented v2 Evolution: Four-Gear Telemetry Bandit Router

Because DuckDB logs `(model_id, model_family, domain, task_type, tokens, duration_sec, outcome: unique | dup | fp | dead_end)` on every Run from Day 1, once **100+ real outcomes** accrue across domains, the router can optionally activate **Gear 1 contextual weighting**: automatically preferring the empirically winning model family per `(domain, task_type)` while preserving Stall-Rotate (Gear 2), 2-Family Blind Racing (Gear 3), and continuous Bayesian outcome updates (Gear 4) whenever new models release.

### 2.6 Daemon UI Surface (`apps/zgx/plugins-builtin/hackbot/` + `show_visual`)

Following `daemon-v2/docs/adr/0005`, ship a thin built-in `zgx` Luau plugin backed by `huntd`'s read-only status/DuckDB views (plus rich inline `show_visual` GPUI cards):

1. **Scope Approval Queue (Human Gate #1):** Shows qualified Targets with HuntScore, HuntDeck `"Before you test"` headers, Anti-AI clearance, explicit in-scope/out-of-scope diff, and **1-Click Approve Scope / Reject**.
2. **Finding Review Inbox (Human Gate #2 — 100% Zero-Debug):** Self-contained **Review Cards** showing:
   - Verified Claim, Severity, CVSS vector, CWE, Asset, and **"Judged by its Patch"** policy verdict
   - **Executed-vs-Traced Honesty Table**, **Negative Control** result, pristine-tree diff badge, and clean-room repro exit summary
   - **Duplicate Clearance** (HuntDeck `/api/v1/disclosed` + GHSA + vendor-doc grep results)
   - **Blind Falsifier & Neon/Jury Verdicts** (with any dissent rendered verbatim)
   - **1-Click Actions:** `Stage Platform Draft` (via `opencode browse`), `Request More Proof` (routes specific ask back into a single fresh retry Run), or `Reject with Reason` (mandatory reason tag → immediately queues a `Retro` + `Ratchet`!)
3. **Live Operations & Global Panic Bar:** Active Conveyor Runs, Promoted Deep Hunts (click-through to Workstream + Ledger), 1-Click **"Promote to Deep Hunt"**, `light_io`/`browser`/`heavy_compute` semaphore meters, Gateway denial/WAF breaker counters, and a **Global Panic Kill Switch** (immediately tears down all active Gateway sockets and pauses `huntd` dispatch).

---

## 3. Layer 3 — Clean-Slate Security Stack, Code Mode (`hb`), Checklists & Skills

### 3.1 Self-Hosted HuntDeck + Five High-Alpha Intake Extensions

**Self-Hosted HuntDeck (Docker on Arch Linux)** eliminates platform-scraping maintenance across HackerOne, Bugcrowd, Intigriti, YesWeHack, Independent programs, and private invites, providing local unauthenticated `/api/v1/*` + `/api/v2/*` APIs, `HuntScore`, `ETag`/`304` + `since=` deltas, webhooks, 11k+ disclosed reports (`/api/v1/disclosed`), bulk scope matching (`POST /api/v1/match`), and `"Before you test"` operational constraints.

`huntd`'s Intake wraps HuntDeck cleanly (never forking HuntDeck) with **five high-alpha extensions**:

| Extension | Signal / Input | Why It Creates Unfair Bounty Alpha |
| :--- | :--- | :--- |
| **1. Anti-AI / ToS Classifier** | HuntDeck policy text + `"Before you test"` rules | Deterministically kills programs banning LLMs/bots/automation before a single active packet fires (zero ToS violations, zero wasted runs). |
| **2. Shared-Code & Sibling Dedup Detector** | Vendor org metadata, app marketplace listings, shared JS/asset hashes | Detects shared-code product suites (like BOJA's exporter family) so a known issue on App A prevents duplicate work on App B. |
| **3. Per-Asset Freshness Scorer** | Per-asset `created_at` + per-asset resolved count + scope diff history | Separates brand-new virgin assets (< 30d, 0–1 resolved) inside mature programs from heavily picked-over legacy hosts. |
| **4. Code, JS & API Freshness Watchers** | In-scope GitHub repos (releases + PRs touching `auth/`, `acl/`, `crypto/`, `parser/`, `webhook/`, `mcp/`, lockfiles) + approved web targets (**JS bundle chunk/AST/route diffs**, OpenAPI/GraphQL/RSC schema diffs) | Catches day-0 code regressions and newly shipped prod endpoints hours or days before public announcements or scope updates. |
| **5. Project-Zero Variant Sweeper** | Every newly verified local Finding + HuntDeck `/api/v1/disclosed` + GHSA feed | Extracts the root-cause signature (Semgrep/AST/route/header pattern) and automatically sweeps all other Approved Scope repos/assets for the same flaw. |

### 3.2 Clean-Slate Execution Floor (`huntcore`) & `hb` Code-Mode SDK

#### Containment, Wire Injection & Tooling Floor
- **Root-Owned Linux `netns` + `nftables` Gateway:** A clean, minimal (~500-line) `mitmproxy` 12.x gateway in an isolated network namespace. Every hook fails closed: enforces signed `Approved Scope` (explicit-deny beats wildcard), blocks RFC1918/link-local/cloud-metadata IPs (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), verifies SNI == Host (421 on mismatch), enforces per-program method allowlists, per-host RPS token buckets, daily request budgets, and automatic WAF/429 quarantine circuit breakers.
- **Zero-Secret Vault:** Owned by the Gateway UID (unreadable by agent processes). Agents send logical profile names (e.g., `actor="user_b"`, `actor="admin"`); the Gateway injects real session cookies, Bearer/OAuth tokens, and mandatory HuntDeck `"Before you test"` headers (`X-Bug-Bounty`, researcher email) onto the wire and strips/redacts them before writing logs to DuckDB.
- **Safe Default Active Testing Envelope:** Non-destructive discovery + multi-account AuthZ/BOLA/BFLA differential matrix + safe canary mutations **strictly on operator-owned test accounts/tenants**. Zero touching other users' data, zero DoS/volumetric brute-force, zero destructive billing/delete actions.
- **Authenticated Browser Reuse (`opencode browse` CDP):** Routes the operator's existing `opencode browse` Chromium instance through the Gateway (shared process, up to 2 active contexts). Every click/SPA route automatically populates the DuckDB Traffic Lake and JS Bundle Archive. A lightweight **Session Keeper** polls a cheap auth-check endpoint and notifies the operator *only* when a test login/2FA expires.
- **Impact-Gated OAST (`interactsh`):** Available for blind SSRF/XXE/XSS/webhook proofs, paired with a hard Mechanical Gate rule rejecting bare DNS/HTTP pings without demonstrated security impact.
- **Curated Linux CLI Toolbox (Zero MCP Bloat):** `subfinder`, `httpx`, `katana`, `nuclei`, `ffuf`, `ripgrep`, `semgrep`, `ast-grep`, `webcrack`/`jsluice`, `jadx`, `frida`, `gdb`/`pwndbg`, `ghidra` headless, `rea-agents` CLI fallback (`npx -y rea-agents@... --json`), `interactsh-client`, `docker` — **never** attached as 200-tool MCP servers!

#### `hb` Code-Mode CLI + Python SDK (Driven via Droid `ScriptOnly` Mode)

Agents see only ~6–8 native primitives (or Droid's `Script` REPL `tools.<Name>()`), writing concise scripts against **`hb`**:

| Surface | Verbs / API | What It Mechanizes |
| :--- | :--- | :--- |
| **Scope & Wiki** | `hb scope show`, `hb budget`, `hb wiki query/ingest` | Live read-only Approved Scope, remaining time/request budgets, and Dated Target Wiki access. |
| **Traffic & AuthZ** | `hb fetch`, `hb authz-matrix`, `hb replay`, `hb soft404`, `hb race` | Gateway-routed requests using logical vault actors (`admin`, `user_a`, `user_b`, `unauth`), automatic canary planting, volatile-field masking, HTTP-200 silent-noop re-reads, and single-packet/concurrent race bursts. |
| **Forensic SQL** | `hb sql "..."`, `hb delta`, `hb dead-ends` | Lock-free SQL over DuckDB Parquet snapshots (`observations`, `denials`, `js_routes`, `coverage_items`, `dead_ends`, `disclosed`). |
| **Surface Extraction** | `hb js map/diff`, `hb code map`, `hb bin unpack` | Extracts SPA routes, GraphQL/RSC ops, feature flags, permission strings, repo route/sink maps (`semgrep`/`ast-grep`), and mobile/binary artifacts (`jadx`/`rea-agents` CLI). |
| **Coverage & Claims** | `hb coverage list/close`, `hb hyp new`, `hb claim submit`, `hb dup-check` | Manages DuckDB Coverage Matrix items, records falsifiable Hypotheses + Pre-Committed Bars, runs automated duplicate/advisory checks, and seals hash-pinned Evidence Bundles. |
| **Advisor & Packaging** | `hb ask-advisor`, `hb pack <finding_id>` | Routes Conveyor doubts to `Gemini 4 Neon` (`agy`); deterministically builds verified submission drafts, Executed-vs-Traced tables, SHA-256 manifests, and clean upload folders. |

### 3.3 Dual-Layer Coverage Engine (Built for Open-Weight Workhorses + Elite Novelty)

To neutralize open-weight model thoroughness gaps on classic bugs *without* violating `writing-for-agents` context-load discipline:

#### Layer A — Deterministic Scans + Surface-Specific Coverage Matrix (Enforced by Droid `Stop` Hook)

When `Surface Map` finishes, `hb` instantiates a typed **Coverage Matrix** in DuckDB matched to the Asset type, executes the deterministic column automatically in Python/CLIs (0 LLM turns), and requires the Hunter Run to close every remaining semantic row with a `flow_id` or `N/A + proof` before Droid's `Stop` Hook lets the session exit:

| Surface Type | Deterministic Automated Pre-Pass (0 LLM Turns) | Mandatory Model-Verified Coverage Rows (`Stop` Hook Enforced) |
| :--- | :--- | :--- |
| **Web / REST / GraphQL / gRPC API** | `hb authz-matrix` (Admin/UserA/UserB/Unauth + canary diff), verb/content-type override, `soft404` baseline, CORS/header probes, `nuclei` CVE/exposure pass | Direct & indirect IDOR/BOLA (nested/batch/export/file IDs), BFLA role/tenant confusion, mass assignment, HTTP-200 silent-noop re-read, SQLi/NoSQLi/SSTI/SSRF/XXE, race conditions (TOCTOU/double-spend/coupon/invite), OAuth/SSO/SAML/JWT state & claim confusion, HTTP smuggling & cache deception/poisoning |
| **SPA / Client JS / Browser / Extension** | `hb js map` (sourcemaps, hidden routes, `requiredPermissions`, GraphQL ops, RSC payloads, feature flags, secret/internal-URL grep) | DOM XSS / prototype pollution / sanitizer bypass, `postMessage` & origin validation flaws, CSWSH, OAuth token leak via referrer/redirect/window.opener, Electron `nodeIntegration`/preload/IPC abuse, extension content-script/message-passing privilege escalation |
| **White-Box Source / Protocol / OSS** | `semgrep` + `ast-grep` route/auth-middleware/sink map, lockfile CVE check, vendor-comment/TODO/security-warning grep | Auth/key/KMS trust-boundary breaks, state-machine/restart/crash/partial-delivery invariants, parser differentials, path traversal/archive slip/deserialization, crypto misuse (nonce reuse, weak verification, attestation binding) |
| **Cloud / IAM / Multi-Tenant / AI-MCP** | IAM/policy parser, K8s/CI workflow static audit, MCP tool-schema dump | Tenant isolation breaks, SSRF-to-metadata/internal-service impact proof, IAM/KMS cross-account trust confusion, CI/CD injection & token exfil, **MCP / AI-agent confused-deputy & indirect prompt-to-tool privilege escalation** |
| **Mobile (Android APK / iOS IPA)** | `jadx` manifest/exported components/deep-links/WebView/hardcoded internal-URL extractor | Exported Activities/Receivers/Providers/Services, deep-link & Intent redirection, WebView JS-bridge & file-access abuse, local token/Keychain/backup leaks, mobile-only undocumented API authz gaps |
| **Native Binary / Browser Engine / RCE** | `rea-agents` CLI / `checksec` / symbol & IPC-surface extractor | Fuzzing harness generation on untrusted input parsers, memory corruption (UAF/OOB/integer overflow), IPC/deserialization boundary breaks, sandbox escapes |

#### Layer B — Eleven Matt-Pocock-Style Core Skills (+ Deep Disclosed `references/`)

Every skill follows Matt Pocock's `writing-for-agents`, `SKILL-MECHANICS.md`, `chief-of-staff`, `software-factory`, `diagnosing-bugs`, and `subagent-recursion.md` rigorously:
- **Tiny root `AGENTS.md` (< 45 lines):** Only universal invariants, leading words (`tight`, `red`, `blind`, `canary`, `patch-judged`, `executed-vs-traced`, `fresh`), and 1-line `hb --help` pointer (environment as single source of truth).
- **Front-loaded, 1-branch-per-trigger skill descriptions** (model-invoked only where agents must reach them; user-invoked with `disable-model-invocation: true` where human-triggered).
- **Positive framing** (zero negation lists); **disclosed `references/` trees** holding deep sub-domain playbooks (0 tokens until triggered).
- **Role-scoped `allowedSkills` enforcement:** Any single agent sees only **4–6 skills**. Hunters never load `bb-falsify` or packaging skills (eliminating premature completion across a real context boundary).

| # | Skill Name | Visible To (`allowedSkills`) | Core Mission & Disclosed `references/` |
| :---: | :--- | :--- | :--- |
| **1** | `bb-triage` | Intake / Lead | EV math (`P(unique) × P(accepted\|unique) × payout − time`), 6 binary hard filters, duplicate-risk & codebase-sharing heuristics, `"judged by its patch"` exclusion filter. |
| **2** | `bb-recon` | Mapper / Hunter / Lead | Auth/session/role architecture mapping, error-precedence gate diagnosis, silent-404 walls, JS/API/code boundary graphing, writing falsifiable Hypotheses with Pre-Committed Bars. *(Disclosed: `error-precedence.md`, `js-rsc-mining.md`, `auth-taxonomy.md`.)* |
| **3** | `bb-web-logic` | Hunter / Lead | Elite Web/SaaS AuthZ & business-logic mental models: multi-tenant isolation, second-order IDOR, state-machine/race exploitation, OAuth/SAML/JWT/webhook flaws, parser/cache/smuggling chains. *(Disclosed: `authz-patterns.md`, `oauth-sso.md`, `races-state.md`, `cache-smuggling.md`, `injection-ssrf.md`.)* |
| **4** | `bb-client-browser` | Hunter / Lead | SPA/bundle/sourcemap/RSC exploitation, `opencode browse` CDP workflows, DOM/XSS/CSWSH/`postMessage` chains, Electron & browser extensions. *(Disclosed: `dom-postmessage.md`, `electron-ext.md`, `browse-cdp.md`.)* |
| **5** | `bb-whitebox-protocol` | Hunter / Lead | Source/AST/taint hunting across Rust/Go/TS/Python/C++, KMS/crypto/signer/consensus/distributed-state invariants, OSS CVE hunting, plus the **`security-review-guidelines`** hook adapting Droid's `deep-security-review`. *(Disclosed: `crypto-kms.md`, `distributed-invariants.md`, `lang-sinks.md`, `dsr-bounty-hook.md`.)* |
| **6** | `bb-cloud-ai-mcp` | Hunter / Lead | Cloud IAM/KMS/K8s/CI-CD boundaries, multi-tenant SaaS connectors, **MCP & agentic confused-deputy / tool-escalation** chains. *(Disclosed: `aws-gcp-iam.md`, `cicd-supply-chain.md`, `mcp-agentic.md`.)* |
| **7** | `bb-mobile` | Hunter / Lead | Android APK & iOS IPA static+dynamic pipelines (`jadx`, `frida`, deep links, Intent redirection, WebViews, mobile-only APIs). *(Disclosed: `android-ipc-webview.md`, `ios-keychain-urls.md`, `frida-cli.md`.)* |
| **8** | `bb-native-rce` | Hunter / Lead | Binary triage, fuzzing harness generation, crash minimization, memory corruption & browser-engine/IPC/sandbox escapes via CLI-only `rea-agents`/Ghidra/GDB. *(Disclosed: `rea-cli.md`, `fuzzing-harnesses.md`, `browser-ipc.md`.)* |
| **9** | `bb-exploit-proof` | Hunter / Chainer / Lead | **Tight 2-second red-capable loop FIRST** (`diagnosing-bugs`), mandatory **Low→High Chain Pass**, exhausting local `$0` verification (Docker, CUSE stubs, local emulators) before declaring any leg code-traced, designing single-variable **Negative Controls**, zero-secret canary proof. |
| **10** | `bb-falsify` | **Blind Falsifier / Jury ONLY** | Clean-room reproduction from scratch, pristine-copy `diff` mutation check (`diagnosing-bugs` Phase 5), exhaustive duplicate/advisory/vendor-comment sweep, **"judged by its patch"** kill test, Executed-vs-Traced honesty & adjacent-boundary verification, CVSS/CWE precision, verbatim dissent recording. |
| **11** | `bb-evolve` | **Retro / Utility ONLY** | Scheduled 1-in-5 hunt Retro + every human rejection post-mortem. **Always loads `writing-for-agents` upfront** (`lazy-load-writing-for-agents.md`). Updates Dated Target Wiki, proposes `Ratchet` checks for Mechanical Gate/Coverage Matrix, and records versioned `skillsHistory` diffs. |

---

## 4. Three-Brake Anti-Slop Verification Contract

No Claim ever reaches the operator without clearing all three brakes in order:

### Brake 1 — Mechanical Gate (Pure Python / SQL, 0 LLM Tokens, 0 Hallucination)
1. **Live Approved Scope Check:** Every host/repo/asset in the Claim matches the latest signed `Approved Scope`.
2. **Evidence & Wire Integrity:** Every file in the Evidence Bundle exists, is non-empty, carries a verified SHA-256, contains zero leaked secrets/local paths, and every HTTP claim links to real Gateway `flow_id`s in DuckDB (making fabricated HTTP responses impossible).
3. **Verbatim Code & Clean-Tree Provenance:** Every `file:line` range and quoted code snippet is verified verbatim against the pinned git commit SHA, alongside recorded `git status --porcelain` + diff hash against a pristine checkout (preventing dirty-tree contamination or silently unapplied test mutations).
4. **Coverage & Negative-Control Presence:** Assigned Coverage Matrix items are closed; a distinct **Negative Control** artifact exists and returned the expected opposite outcome; OAST claims demonstrate concrete impact beyond a bare DNS/HTTP ping.
5. **Automated Duplicate Pre-Check:** Queries self-hosted HuntDeck `/api/v1/disclosed`, GitHub Security Advisories (GHSA), program Known Issues, and Target Wiki dead-ends/sibling-code records before spending a single Blind Falsifier token.

### Brake 2 — Detached Cross-Family Blind Falsifier (+ Neon / Heterogeneous Jury)
- Spawned in a **clean detached environment** (`detachSpace: true` or standalone Zeron MCP chat) on an **opposite model family** from the Hunter, receiving **only** the Claim statement, Pre-Committed Bar, repro command/bundle, and pinned clean target/repo—**zero Hunter chat history, zero persuasion prose, zero Space access**.
- Executes the **Tight Loop** and **Negative Control** from scratch, checks **pristine-copy diff** (proving the red flips cleanly on the exact defect), audits vendor docs/comments for known-behavior warnings, and grades **"judged by its patch"** (would the real code fix fall inside an excluded category?).
- Outputs strict structured verdict: `PASS`, `REJECT(reason)`, or `NEEDS_PROOF(1 specific missing leg — max 1 retry)`.
- Any **High/Critical** Claim—or any split between Falsifiers—automatically escalates to **`Gemini 4 Neon` (`agy` via Zeron MCP)** (and optionally `Opus 4.8` in Droid for a 3-family heterogeneous **Jury** where disagreement escalates to deeper proof and dissent is preserved verbatim).

### Brake 3 — Zero-Debug Human Review Card + Automatic Ratchet
- `hb pack` deterministically assembles the final submission body, separate Impact slice, Executed-vs-Traced Honesty Table, declared verification-limits ledger (plain list of any environment-unexecuted legs + prepared triager challenge-responses), SHA-256 attachment manifest, and platform form card.
- Surfaces in Daemon's `zgx` Hackbot Review Inbox: operator clicks **Stage Draft** (stages via `opencode browse`—human still clicks Submit!), **Request More Proof**, or **Reject with Reason**.
- Every human rejection and every post-submission outcome (Paid / Duplicate / Informative / N/A) feeds **`bb-evolve`**, permanently tightening the Mechanical Gate, Coverage Matrix, Target Wiki, or skills (**Ratchet**) and adding new benchmark cases to `eval-hillclimb`.

---

## 5. Throttle-First Rollout Strategy (Preventing a Slop Cannon)

Following Matt Pocock's `software-factory` discipline, **never turn all triggers to max concurrency on Day 1**:
1. **Stage 1 (Plumbing & Harness):** Build Arch Linux floor, `huntcore` Gateway/Vault/DuckDB/`hb`, Droid/Zeron upgrades, and `huntd` state machine with **0 automated triggers** (manual single-target dispatch only).
2. **Stage 2 (Benchmark Calibration):** Run `Haiku 5.5` transcript mining + `eval-hillclimb` shootout (`blindtest-flash/` + curated real targets + decoys) to lock `workhorse_pool` rankings and verify near-0% false-positive rate on decoys.
3. **Stage 3 (Throttled Live Launch):** Enable **1 Intake trigger at a time** (HuntDeck new-scope webhooks first, capped at 1 active target, max 2 rework retries, 100% human review on both gates).
4. **Stage 4 (Full Velocity):** Once Brake 1 + Brake 2 earn empirical trust on live hunts, enable GitHub security-commit diffs, JS/OpenAPI diffs, Project-Zero Variant Sweeps, 2-Family Blind Racing on < 72h launches, and full Arch 16 GB semaphore caps (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`).