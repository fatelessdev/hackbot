# Hackbot — Clean-Slate Master Architecture Blueprint (v4.1 Final — Frozen)

> [!IMPORTANT]
> **Design Scope & Posture (v4.1 Final):** Clean-slate, codebase-verified Linux-native architecture (**barebones Arch Linux**, Ryzen 5 5600H 6c/12t, 16 GB RAM + **8 GB `zram`** + 16 GB swap, GTX 1650, plugged in 24/7, **\$0 cloud spend**). Built around **4 irreducible primitives** (*Sense → Contain & Act → Think & Prove → Decide & Submit*), **1 Python user service (`hackbot`)**, **1 SQLite `WAL` database (`hunt.sqlite` + Program Twins + `target_facts` Brief) + live HuntDeck API (HackerOne + Bugcrowd)**, **only 2 surgical Droid primitives** on Daemon IPC port **`27690`** (zero sandbox fork!), **pure capability-socket airgap (`bwrap --unshare-net` + `allowUnixSockets: ["/run/hackbot/hb.sock"]` + native `curl_cffi` `chrome131` Gateway)**, a simple **Test Session Store** (disposable test accounts + `hb pack` export redaction; personal Host Chrome/IPC logins stay strictly outside `bwrap`), **Foreign-Key Graph Grafting (`hb graph-mutate`) + Dark-Launch Flag Unlocker (`hb js unlock-flags`)**, **2-part `Gemini 4 Neon` supervision (`Exit Audit` + typed `hb ask-neon`)**, **2 runtime model tiers**, **5 razor-sharp v1 skills** (Mobile & Native RCE deferred to v2), **Brake 2 Split-on-Reject**, and **`S1`/`M2`-gated optimizations + final-stage calibration**. Zero human debugging; zero routine manual setup; final submission strictly human-only.

---

## 0. Four Irreducible Primitives & Design Laws

Stripped of accidental complexity and verified against `daemon-v2`, an unmatched solo-laptop bug-bounty researcher reduces to four irreducible primitives:

1. **SENSE (2026 Freshness, Program Twins & Surgical Fast-Strike):** Scope HuntDeck to **HackerOne + Bugcrowd**, pair with **direct 5-minute CT-log, JS-manifest `ETag`, and GitHub security-commit watchers** feeding persistent **Program Twins** (`client_symbols`, `endpoint_graph`) for exact AST set-diffs within 60 seconds, drop hard blockers deterministically (Anti-AI ToS, payment/SMS/manual enterprise onboarding, CAPTCHA/anti-bot gates, stale low-friction web), run a **low-RPS surgical Fast-Strike** (plus `hb js unlock-flags`) on 0–48h drops, and bootstrap 3 clean `Resolved` HackerOne reports in **`signal_bootstrap`** mode before switching to pure **`bounty_ev`**.
2. **CONTAIN & ACT (Pure Capability-Socket Airgap + Test Session Store + Dual-Paired `browse`):** Agent processes run inside stock unprivileged Droid **`bwrap --unshare-net`** (`allowedDomains: []`, **`allowUnixSockets: ["/run/hackbot/hb.sock"]`**, `denyRead`/`denyWrite` on `~/.daemon/ipc-token`, `0600` **`hunt.sqlite*`**, `~/.factory` auth, sibling transcripts)—eliminating root daemons, firewall rules, and custom `DroidSandboxManager.ts` patches! Every active HTTP call routes over `hb.sock` to host **`hackbot.gateway`**, which enforces `Approved Scope`, optionally attaches stored disposable test-account headers (`--actor user_a`), dials upstream natively via **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (true BoringSSL JA3/JA4), and logs to `hunt.sqlite` (`WAL`). Driven in **`DirectOnly`** via pure-JSON **`hb` CLI** + `import hb`; Browser A (`--proxy-server` + `--host-resolver-rules`) runs `hb browse` (`execute`, `snapshot`, `network`, `console`, `recording`, `screenshot_diff`, `webmcp`) while Browser B (Host Chrome) handles host-only `hb otp read` & Brake 3 `browse handoff`.
3. **THINK & PROVE (`hb sweep` + `hb graph-mutate` + Atomic Hypotheses + 5 Skills + Split-Safe Brakes):** Run deterministic classic checks (`hb sweep`), Foreign-Key Graph Grafting (`hb graph-mutate` w/ Exfil/Mutation Oracles), and dark-launch unlocker (`hb js unlock-flags`), execute **Atomic Hypothesis Runs** (1–3 scoped hypotheses closed via `Stop` hook; `Neon` invariants & stateless Flash micro-calls gated behind `S1`/`M2` A/B proof), drive deep exploits using **5 lean v1 skills** (`bb-recon`, `bb-web-authz`, `bb-client-browser`, `bb-whitebox-diff`, `bb-falsify`) with Tight 2-sec Loops + Negative Controls + Chain Passes, and pass Claims through **Brake 1 (Mechanical Gate)** → **Brake 2 (Detached Blind Falsifier — where `REJECT` splits for rebuttal/`Neon` rather than silently killing real bugs)**.
4. **DECIDE & SUBMIT (Two-Part `Neon` Supervision → Hackbot HQ `AskUser` Pills):** Deterministic Python handles obvious rejections (< 50 ms). **`Gemini 4 Neon` (`agy` via Daemon IPC)**—with **`Opus 4.8` via Zeron's Droid harness (`custom:claude-plan-opus-4-8`)** strictly as fallback / optional 3rd juror—owns scope sign-off, Target routing/promotion, automatic **0-claim `Exit Audits`**, and typed mid-run **`hb ask-neon`** calls, escalating to you only for genuine high-risk legal ambiguity. Verified Findings surface in your pinned **Hackbot HQ** chat via read-only `show_visual` cards paired with native **`AskUser` (`respond_to_input`)** 1-click pills and slash commands (**Final Submission** stays unconditionally human-only).

---

## 1. End-to-End System Topology (Arch Linux, 16 GB RAM + 8 GB `zram`, \$0 Cloud)

```mermaid
flowchart TB
    subgraph UI["Operator Surface — Daemon / Zeron zgx Port 27690 & Host Chrome"]
        HQ["Pinned 'Hackbot HQ' Chat\nActive-Turn show_visual + AskUser respond_to_input Pills\nSerialized Queue on awaitingInput | /stage /reject /panic"]
        HOSTCH["Host Chrome (Browser B, Strictly Host-Only)\nHost-Only hb otp read & Stage Draft browse handoff"]
        WS["Droid Workstreams Sidebar\nPromoted Deep Hunts with Ledger Only"]
    end

    subgraph Intake["Sense — HackerOne + Bugcrowd Freshness & Deterministic Filter (0 Tokens)"]
        HD["Self-Hosted HuntDeck Docker (mem_limit 512m)\nHackerOne + Bugcrowd + Private Invites\nLive /api/v1/disclosed and /api/v1/match"]
        WATCH["Program Twin Watchers + Hard Pre-Filter\nDirect 5-min CT / JS-ETag / Git AST Set-Diffs\nDrop Anti-AI / Card / SMS / CAPTCHA / Stale / Variant Sweep"]
    end

    subgraph Core["Single User Service: hackbot (systemd --user)"]
        ORCH["hackbot.orchestrator\nAsync Event Loop | signal_bootstrap and bounty_ev\nSemaphores: light_io(3-4) / browser(2) / heavy(1) + cgroup"]
        DB[("ONE hunt.sqlite WAL (0600 Host-Owned)\nHidden from bwrap | Mediated via /run/hackbot/hb.sock\nProgram Twins + actor_objects + target_facts Brief")]
        MECH["Brake 1: Mechanical Gate (0 Tokens)\nScope | SHA-256 | Flow-ID | Cite Check\nPristine Diff | Neg-Control | Live HuntDeck+GHSA Dup"]
    end

    subgraph Exec["Think, Prove & Decide — Stock Droid Daemon (init_net) + Daemon IPC"]
        NEON["Executive Gate & Frontier Brain\nGemini 4 Neon via agy over Daemon IPC\nFallback / 3rd Juror: Opus 4.8 (custom:claude-plan-opus-4-8)"]
        CONV["Conveyor Runs (Fresh Context, DirectOnly + pure-JSON hb CLI)\nStock bwrap --unshare-net + allowUnixSockets: /run/hackbot/hb.sock\ndroidShieldEnabled: false | workhorse_pool (1x or 2x Race)"]
        DEEP["Promoted Deep Hunt (Workstream + Ledger)\nDisjoint Surfaces (1-3 Specialists)\nUpgraded SpawnAgent (worktree / detachSpace)"]
        BLIND["Brake 2: Detached Blind Falsifier\nDaemon RPC Isolated Session (allowedSkills: bb-falsify)\nREJECT on Brake-1 Claim = Split / Rebuttal"]
    end

    subgraph HostGate["Host Egress Gateway & Capabilities (Behind /run/hackbot/hb.sock)"]
        GW["Host hackbot.gateway (curl_cffi chrome131)\nApproved Scope | RFC1918 / Metadata / SNI Deny\n< 1-2 RPS Jittered | WAF 429 Circuit Breaker"]
        SESS["Test Session Store & Host OTP Helper\nDisposable user_a / user_b / admin Cookies & JWTs\nHost-Only hb otp read (No Agent Gmail Access)"]
        BROWSE["opencode browse Relay — Browser A (hunt-browser)\n--proxy-server + --host-resolver-rules=~NOTFOUND\nhb browse: execute | snapshot | recording | webmcp | unlock-flags"]
        CLI["v1 Tools & Suites (hb.sock -> Host / Local Sandbox)\nhb sweep | hb graph-mutate | ast-grep | ripgrep\njsluice | semgrep (heavy_compute) | interactsh"]
    end

    HD --> WATCH --> ORCH
    ORCH <--> DB
    ORCH <-->|"Routing, Scope, 0-Claim Exit Audit"| NEON
    NEON -.->|"High-Risk Legal Ambiguity Only"| HQ
    ORCH -->|"Surgical Fast-Strike / 1x / 2x Race"| CONV
    ORCH -->|"Neon Orders Promote or /promote"| DEEP
    CONV -.->|"hb ask-neon --intent pivot|promote|policy"| NEON
    CONV & DEEP -->|"hb claim submit (hb.sock)"| MECH
    MECH -->|"Pass"| BLIND
    BLIND -->|"Clean Low/Med Pass"| HQ
    BLIND -->|"REJECT = Split / High/Crit"| NEON
    NEON -->|"Adjudicated Verified Finding"| HQ
    HQ -->|"Stage Draft -> browse handoff"| HOSTCH
    SESS -.->|"Host-Mediated hb otp read (Scoped OTP Only)"| HOSTCH
    WS <--> DEEP
    CONV & DEEP & BLIND -->|"Zero-Net bwrap + hb.sock UDS Only"| CLI
    CLI <-->|"/run/hackbot/hb.sock"| ORCH
    CLI <-->|"hb fetch / authz-matrix / graph-mutate"| GW
    CLI <-->|"hb browse (hb.sock)"| BROWSE
    BROWSE -->|"Local Scope Proxy"| GW
    SESS --> GW
    GW -->|"Direct Host SQLite WAL Writes"| DB
```

### 1.1 Realistic Arch Linux 16 GB RAM Budget & `zram` Guardrails

Real measured memory on barebones Arch Linux with graphical desktop + Daemon/Zeron `zgx` (`~1.0–1.2 GB`) + `droid daemon` (`~0.8–1.2 GB`) + self-hosted HuntDeck Docker capped at `mem_limit: 512m` + `opencode browse` Chromium 2 tabs (`~1.5–2.2 GB`) + `hackbot` (`~0.4–0.6 GB`) yields a **true active baseline of ~4.8–6.8 GB**, leaving **~9–11 GB physical headroom**.

To prevent swap thrashing or OOM kills:
- **Mandatory 8 GB `zram`:** Configure `systemd-zram-generator` (`zstd` or `lz4` compression, higher priority than the 16 GB SSD swap partition).
- **Three Resource-Class Semaphores + `systemd` cgroup v2 Caps:**

| Resource Class | Workloads | Concurrency Cap | Memory & CPU Guard |
| :--- | :--- | :---: | :--- |
| **`light_io`** | Intake, Program Twin AST diffs, `hb sweep`, `hb graph-mutate`, `ast-grep`, `ripgrep`, LLM turns | **3–4 concurrent** | Lightweight (< 150 MB each); `semgrep` **excluded** |
| **`browser`** | Authenticated SPA/GraphQL/RSC, `hb js unlock-flags` & self-signup in Browser A (`hunt-browser`) | **2 concurrent tabs** | Shared browser process; idle tabs reaped |
| **`heavy_compute`** | **`semgrep`** (1.5–2 GB OCaml/Python spikes), `cargo test`, `pytest`, Docker local repros | **Strictly 1 concurrent** | `systemd` slice: `MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%` |

---

## 2. Layer 2 — Codebase-Verified Platform Architecture (`hackbot` + 2 Droid Primitives)

### 2.1 Single Service (`hackbot`), `hb.sock`-Mediated SQLite `WAL` (`hunt.sqlite`), Daemon Port `27690`, and Hackbot HQ

- **One Python Package (`hackbot`, managed by `systemd --user`):** Cohesive modules (`gateway`, `store`, `intake`, `orchestrator`, `gate`, `pack`, `hb`) running cleanly in user space with zero root or `setuid` helpers.
- **One SQLite `WAL` Database (`hunt.sqlite`) Behind `/run/hackbot/hb.sock`:** Holds pipeline state, forensic flow ledger, and persistent **Program Twin** tables (`pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` with FTS5 + JSONB). Because SQLite `WAL` requires mmap read/write access on `hunt.sqlite-shm` even for `SELECT` and raw DB visibility would allow agents to forge `flow_id`s, `hunt.sqlite*` files sit in an isolated host directory (`0600`) hidden (`denyRead` + `denyWrite`) inside `bwrap`. Host-side `hackbot.gateway` and `hackbot.orchestrator` share lock-free SQLite `WAL` concurrency natively, while sandboxed agent `hb` CLI / `import hb` calls mediate through **one bind-mounted UNIX domain socket (`/run/hackbot/hb.sock`)**, enforcing `run_id`/`target_id` scoping and read-only `observations`. Live HuntDeck HTTP API (`/api/v1/disclosed`, `/api/v1/match`) serves duplicate & scope queries directly.
- **Target Brief (`target_facts` SQLite Table):** Structured `target_facts` rows (`hb fact add`) replace standalone editable Markdown wiki files. `hackbot` auto-renders a compact (<= 50-line), dated, commit- and `flow_id`-cited **Target Brief** at the top of every new run's prompt—eliminating dual-source-of-truth drift.
- **Daemon Engine IPC (`ZERON_IPC_PORT`, default `27690`):** Codebase audit (`apps/zgx/src/daemon_identity.rs:24-35, 67-78`) shows packaged Daemon moves off upstream Zeron's `27654` to **`ENGINE_PORT = 27690`** and data dir **`~/.daemon`**, authenticated with the rotatable `~/.daemon/ipc-token`. `hackbot` reads `ZERON_IPC_PORT` (defaulting to `27690`, configurable if running upstream Zeron on `27654`).
- **Hackbot HQ UX & Serialized Finding Queue:** Codebase audit (`crates/engine/src/rpc.rs:6758-6760`, `crates/visual/src/lib.rs:146-215`, `apps/zgx/src/chat.rs:5825-5943`) showed `PUBLISH_VISUAL` rejects calls outside an active chat run and `show_visual` runs in an airgapped Luau sandbox, while verifying `show_visual` renders inline while blocked on `AskUser` (`awaitingInput`). Therefore, `hackbot` dispatches an HQ turn rendering a **read-only `show_visual` Review Card** paired with **native `AskUser` 1-click pills** (`respond_to_input`: `Stage Draft`, `Request More Proof`, `Reject`) plus slash commands (`/stage <claim_id>`, `/reject <claim_id> <reason>`, `/more-proof <claim_id>`, `/promote <target_id>`, `/panic`, `/status`). When Finding #1 sits in `awaitingInput`, `hackbot.orchestrator` checks `get_chat` (`pendingInput`) and serializes Finding #2 via its review queue or `QueueMessage` with `holdForTurnEnd: true` (`crates/rpc/src/lib.rs:132`).

### 2.2 Two Codebase-Accurate `daemon-v2` Droid Primitives (Zero Custom Sandbox Fork)

Verified in `droid/src/sandbox/DroidSandboxManager.ts:1320-1333`, Droid **already natively supports** `allowedDomains: []` + `allowUnixSockets: ["/run/hackbot/hb.sock"]` inside stock `bwrap --unshare-net`. Therefore `daemon-v2` changes shrink to **two clean primitives**:

1. **Per-Session `allowedSkills` Allowlist (`resolveEffectiveSkills.ts` + `SessionStore`):**
   - Add optional `allowedSkills?: ReadonlySet<string>` to `ResolveEffectiveSkillsParams` (`droid/src/skills/resolveEffectiveSkills.ts:43-168`). Store `allowedSkills?: string[]` per session in `SessionStore` via `initializeSession` and pass it at every per-session call site (`SkillsService`, `SessionService`, `buildSystemMessageBlocks.ts`, `LIST_SKILLS`), leaving regular coding chats untouched.
2. **Dual Spawning Path (Conveyor Daemon RPC vs. Workstream `SpawnAgent`):**
   - **Conveyor Blind Falsifiers (`hackbot.orchestrator` → Daemon RPC):** Because `SpawnAgent` (`droid/src/tools/executors/client/mission-v2/spawn-agent.ts:319,408`) enforces `allowedKinds: [MissionV2SessionKind.Orchestrator]`, `hackbot.orchestrator` spawns Conveyor Blind Falsifiers directly via Daemon RPC (`create_chat` / `initializeSession`) in `/tmp/hb-falsify-<claim_id>` containing *only* the sanitized Evidence Bundle, with `allowedSkills: ["bb-falsify"]`.
   - **Workstream Deep Hunts (`spawn-agent.ts`):** Extend `SpawnAgentInput` with `model?`, `reasoningEffort?`, `allowedSkills?`, `isolation?: "shared" | "worktree" | "clean-clone"` (invoking worktree creation *before* `core.initializeSession()`, fixing `spawn-agent.ts:210-212`), and **`detachSpace?: boolean`**. Because `spaceId` is stamped once at spawn (`spawn-agent.ts:197-232`) and never updated afterward, `detachSpace: true` must guard `prepareMissionSession`/`getMissionV2SpaceId` (lines `198–202`) and omit `spaceId` from `upsertMissionV2SessionTag` (line `232`), using an isolated `cwd` and applying `denyRead` on parent transcripts, plus harness `maxDelegationDepth` and `allowedTools` (`subagent-recursion.md`).
- **Stock Arch Linux Droid Wiring:** Configure stock `bwrap --unshare-net` with `allowedDomains: []`, `allowUnixSockets: ["/run/hackbot/hb.sock"]`, and FS `denyRead`/`denyWrite` on `~/.daemon/ipc-token`, `~/.factory` auth, `0600` `hunt.sqlite*` files, Host Chrome relay, and sibling transcripts (`droid daemon` stays on host `init_net`). Run hunting sessions in **`DirectOnly`** (`Execute`, `Read`, `Grep`, `Glob`) driving the pure-JSON (`--json`) **`hb` CLI** and `import hb` (avoiding `Execute` prompt kills at `execute-cli.ts:416, 1156`), set `droidShieldEnabled: false` (`execute-cli.ts:784`, `command-hooks.ts:448-497`), and attach `context-store`, `Ledger`, and Hackbot Hooks:
  - **`PreToolUse`:** Blocks raw Host Chrome relay / `~/.daemon/ipc-token` access, rejects `AskUser` in Conveyor runs except via typed `hb ask-neon`, and validates scope/canary prerequisites.
  - **`PostToolUse`:** Tracks stall signatures (repeated identical errors or zero new `observations` flow IDs across N turns) → triggers `Stall-Rotate`.
  - **`Stop`:** Blocks Hunter exit while any *assigned* `hypotheses` row for that run remains `open` (must close as `claim_submitted` or verified `dead_end` with an endpoint-matched `proof_flow_id` or pinned `file:line`).

### 2.3 Two Runtime Model Tiers & Two-Part `Neon` Supervision Protocol

Offline engineering tools (**`Haiku 5.5`**, Matt Pocock `retro`, `eval-hillclimb`) live strictly **outside** live hunting. Live runtime runs on **two tiers**:

1. **Tier 1 — `workhorse_pool`** *(ranked empirically LAST in Phase 4; vision-capable candidates: `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`)*:
   - Default runs execute on `pool[0]`.
   - **Stall-Rotate:** On `PostToolUse` stagnation or `Neon` `Exit Audit` escalation, rotates to `pool[1]` (fresh context or Zeron mid-chat model switch).
   - **2-Family Blind Racing (peak windows only):** Dispatches `pool[0]` and `pool[1]` in parallel, blind to each other, merging distinct Hypotheses.
   - **Opposite-Family Blind Falsification:** Brake 2 *always* uses a strictly different model family (`pool[1]` when `pool[0]` hunted; `pool[2]` when `#1` and `#2` raced).
2. **Tier 2 — `Executive Gate / Frontier Brain`:**
   - **Primary:** **`Gemini 4 Neon` via `agy` over Daemon IPC**.
   - **Fallback / Optional 3rd Juror:** **`Opus 4.8` dispatched via Zeron's Droid harness (`custom:claude-plan-opus-4-8`, NOT Claude Code CLI)**—utilizing Droid's already-verified `CLAUDE_CODE_ENTRYPOINT=daemon` relay (normal quota drain rate, guarded cleanly by Droid's `isUsingOverage` limit).

> [!NOTE]
> **Preserved Future Upgrade — Domain-Specialist Model Routing Table (Phase 4 / v2):** Rather than hardcoding untested specialist picks on Day 1, `SpawnAgent`'s existing per-agent `model?` parameter and `hunt.sqlite`'s `model_telemetry` table preserve the exact hook to populate a static **Domain-Specialist Model Routing Table** (`(domain_skill, task_kind) -> primary_model, fallback_model`) once Phase 4 calibration measures real domain winners.

#### Two-Part Worker ↔ `Neon` Supervision Protocol (No Prose Ping-Pong, No Silent False Negatives)
Deterministic Python filters obvious exclusions first (Anti-AI ToS, out-of-scope, credit-card/SMS/manual enterprise onboarding, CAPTCHA/anti-bot gates, stale barren assets, \$0 VDPs in `bounty_ev` mode). `Neon` owns every remaining non-submission judgment:
- **Intake Scope & Routing:** Signs unambiguous HuntDeck scopes, assigns `FAST_STRIKE` / `CONVEYOR_1X` / `RACE_2X` / `DEEP_HUNT` / `DROP`, and escalates to you ONLY on genuine high-risk legal ambiguity.
- **Part A — Automatic 0-Claim `Exit Audit` (Catches Silent Flash Misses):** Whenever a Conveyor Run ends with **0 Claims** on a fresh or high-EV target, `hackbot` automatically sends a <= 40-line **Exit Digest** (`target_facts` Brief + probed boundaries + top anomalous 403/500/size-delta `flow_id`s + `dead_ends`) to `Neon` before archiving. `Neon` replies `ARCHIVE`, `DISPATCH_HYPOTHESIS(boundary)`, or `PROMOTE_WORKSTREAM`.
- **Part B — Typed Mid-Run `hb ask-neon` (3 Evidence-Gated Intents):** Replaces open-ended worker chats; `hb` rejects calls missing concrete `flow_id` or `file:line` citations:
  1. `--intent pivot --flows <ids> --hyp <id>` — After >= 2 empirical probes contradict expected behavior → returns `TRY_ANGLE(exact_probe)` or `DROP_HYPOTHESIS(reason)`.
  2. `--intent promote --flows <ids> --primitive <summary>` — Early chainable primitive or richer surface discovered → returns `KEEP_CONVEYOR` or `PROMOTE_WORKSTREAM(disjoint_split)`.
  3. `--intent policy --action <planned_probe>` — Gray-zone boundary/mutation check → returns `ALLOW(constraints)` or `DENY`.

### 2.4 Dual Execution Modes, Workstream Delegation & `stateDiagram-v2`

```mermaid
stateDiagram-v2
    [*] --> INTAKE: HuntDeck / CT / JS-ETag / Git Commit Signal
    INTAKE --> REJECTED: Deterministic Filter - ToS / Card / SMS / CAPTCHA / Stale
    INTAKE --> NEON_TRIAGE: Qualified Candidate Packet
    NEON_TRIAGE --> REJECTED: Neon Orders DROP
    NEON_TRIAGE --> HUMAN_ESCALATE: High-Risk Legal Ambiguity Only
    HUMAN_ESCALATE --> FAST_STRIKE: Operator Clarifies
    NEON_TRIAGE --> FAST_STRIKE: 0-48h Fresh Signal
    NEON_TRIAGE --> CONVEYOR: Friction-Gated Surface
    NEON_TRIAGE --> DEEP_HUNT: Direct Promote Rich Surface
    FAST_STRIKE --> MECHANICAL_GATE: Easy Hit Claimed
    FAST_STRIKE --> SWEEP_QUEUE: No Instant Hit
    SWEEP_QUEUE --> CONVEYOR: Mechanical Sweep Populates Atomic Hypotheses
    CONVEYOR --> CHAIN_PASS: Valid Low/Info Primitive
    CHAIN_PASS --> MECHANICAL_GATE: Chained Claim
    CONVEYOR --> MECHANICAL_GATE: Claim Submitted
    CONVEYOR --> EXIT_AUDIT: Zero Claims on Fresh/High-EV Target
    EXIT_AUDIT --> DEAD_END: Neon Confirms Archive
    EXIT_AUDIT --> CONVEYOR: Neon Queues Follow-Up Hypothesis or Rotate
    EXIT_AUDIT --> DEEP_HUNT: Neon Orders Promote
    DEEP_HUNT --> MECHANICAL_GATE: Workstream + Ledger Submits Claim
    MECHANICAL_GATE --> CONVEYOR: Brake 1 Fail - Auto Feedback Max 2
    MECHANICAL_GATE --> BLIND_FALSIFY: Brake 1 Pass - Zero Tokens
    BLIND_FALSIFY --> REVIEW_CARD: Clean Low/Med Pass
    BLIND_FALSIFY --> NEON_SPLIT_ADJUDICATE: Brake 2 Reject Split OR High/Crit
    NEON_SPLIT_ADJUDICATE --> CONVEYOR: 1 Hunter Rebuttal Turn - Consumed State
    NEON_SPLIT_ADJUDICATE --> DEAD_END: Neon/Jury Confirms Rejection
    NEON_SPLIT_ADJUDICATE --> REVIEW_CARD: Neon/Jury Upholds Claim
    REVIEW_CARD --> [*]: HQ AskUser Pills or Slash Cmd -> Human Submit
```

- **Conveyor Mode (Default):** Runs `Fast-Strike → hb sweep → Atomic Hypothesis Runs (1–3 assigned hypotheses) → Chain Pass → Exit Audit`. Silently archives on `Dead End` without sidebar clutter.
- **Workstream Mode (`Deep Hunt`):** Activated by `Neon` (or `/promote`) for **any** worthy target (whale OR normal-EV). `hackbot` calls `launch_workstream` pre-seeding Shared Folders with the `target_facts` Brief, Surface Map, open `hypotheses`, and `dead_ends` (**zero repeated work**):
  - **Disjoint Specialist Delegation (Never Blindly All 3 on One Surface):** **Lead** (`pool[0]` + `Neon`) decomposes into 1–3 strictly disjoint surfaces (e.g., Auth/SSO vs. Multi-Tenant API/Logic vs. White-Box Source/MCP); Specialists run on `pool[0]` in `worktree` checkouts; `pool[1]` spins up *only* for targeted 2-family racing, `Stall-Rotate`, or Detached Blind Falsification; `pool[2]` serves *only* as independent Falsifier/Jury when `#1` and `#2` both raced.

---

## 3. Layer 3 — 2026 Freshness, Program Twins, Capability-Socket Airgap, `hb graph-mutate` & 5 Skills

### 3.1 Accurate `signal_bootstrap` vs. `bounty_ev` & Program Twin Watchers (H1 + Bugcrowd)

HackerOne's Signal formula averages reputation points across non-duplicate, non-self-closed scored reports:

$$\text{Signal} = \frac{7 \times \text{Resolved} + 0 \times \text{Informative} + (-5) \times \text{N/A}}{\text{Resolved} + \text{Informative} + \text{N/A}}$$

- **`signal_bootstrap` (ACTIVE FIRST until H1 Signal >= 3.0):** Crucially, **`Duplicate` is excluded from Signal** (wasting time without lowering Signal), whereas **`Informative` (`0` in denominator) and `N/A` (`-5`) tank new accounts**. Therefore, `signal_bootstrap` admits responsive programs and VDPs (> 90% response efficiency, < 3-day triage), **strictly bans Low/Informational/accepted-risk noise**, requires deterministic **Medium+ security impact** adjudicated by `Neon` (and `Opus 4.8` on edge cases), and prioritizes `< 72h` commit/JS-diff regressions and authenticated AuthZ flaws so 3 clean `Resolved` reports clear Signal >= 3.0 fast.
- **`bounty_ev` (DEFAULT ONCE Signal >= 3.0):** Drops VDPs/\$0 classes and optimizes strictly for `P(unique) × Payout`.
- **HackerOne + Bugcrowd Program Twins & 5-Min Watchers:** Self-hosted HuntDeck Docker (`mem_limit: 512m`) is scoped strictly to **HackerOne + Bugcrowd** (plus private invites & pinned programs). `hackbot.intake` pairs it with **direct 5-minute CT-log, JS-bundle `ETag`, and GitHub security-path commit watchers** feeding persistent **Program Twin** tables (`client_symbols`, `endpoint_graph`) in `hunt.sqlite`. Every JS deploy or commit computes the exact AST set-difference (`new_symbols EXCEPT client_symbols`) and triggers probes within 60 seconds—while filtering Anti-AI ToS, Shared-Code Siblings, stale > 48–72h low-friction web, and barren > 14d 0-resolved assets, plus Project-Zero Variant Sweeps. 2-Family Blind Racing fires strictly on `< 48h` drops, `< 24h` >= \$5k commits, >= \$10k rich boundaries, or `Neon` order.

### 3.2 Pure Capability-Socket Airgap (`bwrap --unshare-net` + `/run/hackbot/hb.sock`), Test Session Store & Dual-Paired `browse`

- **Pure Capability-Socket Airgap (Zero Root Daemons, Zero `DroidSandboxManager.ts` Fork):** Audited `DroidSandboxManager.ts:1320-1333` natively configures **`bwrap --unshare-net`** with **`allowedDomains: []`** + **`allowUnixSockets: ["/run/hackbot/hb.sock"]`**:
  - **Zero-Network Sandbox (`bwrap --unshare-net`):** Agent `Execute` commands run with zero network interface (any rogue `curl`/socket hits `ENETUNREACH` at the kernel) and `denyRead`/`denyWrite` on `~/.daemon/ipc-token`, `~/.factory` auth, `0600` **`hunt.sqlite*`** files (preventing `WAL` `-shm` mmap failures or direct `sqlite3` forging), Host Chrome relay, and sibling transcripts. `droid daemon` remains on host `init_net` for LLM API calls.
  - **Host `hackbot.gateway` (`curl_cffi` `chrome131` Native Egress):** All active HTTP calls (`hb fetch`, `hb authz-matrix`, `hb graph-mutate`, `hb replay`, `hb race`, `import hb`) traverse `/run/hackbot/hb.sock` to `hackbot.gateway` on the host, which enforces `Approved Scope`, denies RFC1918/metadata/SNI mismatches, enforces **< 1–2 RPS per host** jittered caps + WAF/429 breakers, optionally attaches stored disposable test-account headers (`--actor user_a`), dials upstream **natively with `curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (authentic Chromium BoringSSL JA3/JA4 + HTTP/2 frame order, zero system CA hacks), and logs `observations` directly into `hunt.sqlite`. (Noisy `ffuf` and generic `nuclei` sprays remain banned.)
- **Simple Test Session Store (`sessions` Table + `hb pack` Redaction Scrub):** Stores disposable hunting test-account cookies, headers, and JWTs (`user_a`, `user_b`, `admin`) via `hb session list|get|set` so hunting agents can inspect tokens directly for JWT/OAuth/CSRF analysis without handle-substitution middleware. `hb pack` automatically scrubs sensitive test tokens and local paths on report export, while real personal/platform logins (Host Chrome Gmail/HackerOne/Bugcrowd, `~/.daemon/ipc-token`, `~/.factory`) stay strictly outside `bwrap` and `hunt.sqlite`.
- **Zero-Human-Setup Auth & Dual-Paired `opencode browse` (`@opencode/browse`) Relay:**
  - **Auto-Drop:** Any target requiring CAPTCHAs/anti-bot solving, credit cards, SMS verification, or manual enterprise-sales onboarding cleanly drops in `Intake` (zero CAPTCHA bypass, zero manual setup pings).
  - **Browser A (`hunt-browser` on Host):** Dedicated hunting Chromium profile launched with `--proxy-server=http://127.0.0.1:<local_gate_port> --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"` pointed at `hackbot.gateway`'s local scope-enforcing proxy (zero DNS leaks, native localhost relay with max 2 tabs). Agents drive it strictly via `hb browse` over `hb.sock`, unlocking Playwright-style JS `execute`, compact `snapshot` refs, `network`, `console`, CDP screencast `recording` (automatic video PoCs), `screenshot_diff`, **`webmcp`** (`navigator.modelContext` AI-app auditing), and **`hb js unlock-flags`** dark-launch exposure.
  - **Browser B (Host Chrome):** Never exposed to agents directly. Host-side `hackbot.orchestrator` uses it solely for (1) **`hb otp read --actor <actor> --from-domain <in-scope-domain>`** reading the already-logged-in Gmail tab (**isolated dedicated bounty Gmail profile strongly recommended** over personal primary mail) and returning **only** the scoped OTP/URL over `hb.sock` (zero Gmail rows in `hunt.sqlite`), and (2) Brake 3 **`Stage Draft` + `browse handoff`** opening ready submission tabs to the operator.
- **Curated v1 Linux CLI Toolbox + `DirectOnly` Pure-JSON `hb` CLI:** `httpx`, `katana`, surgical `nuclei` (CVEs/exposures only), `subfinder`, `ripgrep`, `ast-grep`, `webcrack`/`jsluice`, `semgrep` (`heavy_compute` only), `interactsh` (impact-gated at Brake 1), `docker`. Driven directly via **`DirectOnly`** `Execute` (`hb <cmd> --json` or `python3` scripts with `import hb` over `/run/hackbot/hb.sock`, zero interactive prompts):
  - `hb scope show` / `hb budget` / `hb fact add|list` / `hb dup-check`
  - `hb fetch` / `hb authz-matrix` / `hb graph-mutate` / `hb replay` / `hb soft404` / `hb race` / `hb browse <verb>` / `hb session list|get|set` / `hb otp read`
  - `hb js map|diff|unlock-flags` / `hb code map` / `hb sweep` / `hb hyp new|close` / `hb claim submit` / `hb pack <finding_id>`
  - `hb ask-neon --intent pivot|promote|policy ...`

### 3.3 `hb sweep` + `hb graph-mutate`, Atomic Hypothesis Runs, Five Skills & `S1`/`M2` Experiment Gates

#### Layer A — Deterministic `hb sweep` + Foreign-Key Graph Grafting (0 LLM Turns) + Atomic Hypothesis Runs (`Stop` Hook)
To guarantee classic coverage while attacking \$3k–\$15k 2026 BOLA/tenant-isolation gaps without "checkbox theater", Layer A populates concrete `(endpoint/commit, boundary, anomaly)` rows into `hypotheses`:
- **Foreign-Key Graph Grafting (`hb graph-mutate` via `actor_objects`):** Automatically indexes created/observed entity IDs (`uuid`, `ulid`, `int_id`, `gid://`, `slug`) by `(actor, entity_type, field_name, value, parent_org_id, read_verify_flow_id)` and grafts `UserA`'s `entity_type`-matched IDs into `UserB`'s legitimate nested write/export/webhook/clone mutations (`*_id`, `template_id`, `filter_project_id`, `attachment_ids`), verified by deterministic **Exfiltration** and **Cross-Tenant Mutation Oracles**.
- **Dark-Launch Flag Unlocker (`hb js unlock-flags`):** Extracts boolean/enum feature-flag checks (LaunchDarkly / Statsig / Unleash / `__NEXT_DATA__` / `localStorage`) from JS AST diffs and injects overrides via Browser A (`Page.addScriptToEvaluateOnNewDocument`) to expose unreleased beta endpoints early.
- **Atomic Closure (`Stop` Hook):** Each Conveyor Run owns **1–3 assigned Hypotheses**; `Stop` blocks exit until each closes with an endpoint-matched `proof_flow_id` or pinned `file:line` trace. Multi-turn Conveyor runs remain the default baseline; **Experiment A (`Neon` Up-Front Target Security Invariants)** and **Experiment B (Stateless Flash Micro-Calls Fast-Path)** are strictly gated behind empirical A/B proof on `blindtest-flash/` (`Arc S1` & `M2`) before replacing any multi-turn Conveyor loop.

| v1 Surface | Deterministic `hb sweep` / Grafting (0 LLM Turns) | Targeted LLM Hunting & Verification Focus |
| :--- | :--- | :--- |
| **Web / API / AuthZ / AI-MCP** | Multi-actor `hb authz-matrix`, **`hb graph-mutate` (`actor_objects` + Exfil/Mutation Oracles)**, verb/CT overrides, `soft404`, CORS, MCP tool-schema dump | Nested BOLA/IDOR, BFLA tenant isolation, mass assignment, HTTP-200 silent no-ops, SQLi/SSTI/SSRF/cloud-metadata, TOCTOU races, OAuth/SSO/SAML/JWT confusion (inspecting disposable test-account JWTs/cookies directly via `hb session`), MCP confused-deputy escalation |
| **Client SPA / Browser / Ext** | Program Twin AST set-diffs, **`hb js unlock-flags`**, `hb js map|diff` (sourcemaps, hidden routes, RSC actions, GraphQL ops, leaked URLs), `webmcp` `navigator.modelContext` dump | DOM XSS, prototype pollution, CSPT, `postMessage`/origin bypass, CSWSH, OAuth redirect leaks, unreleased beta APIs, Electron/WebMCP/extension escalation |
| **White-Box Source / Protocol / MCP** | `ast-grep` route/middleware/sink deltas (< 100 MB), lockfile CVEs, vendor security comments (`FIXME`/`XSS`/`CVE`), plus `heavy_compute` `semgrep` | Auth/KMS/signing trust boundaries, state-machine/restart/rollback invariants, parser differentials, deserialization, local 2-sec `cargo test`/`pytest`/Docker harnesses |

#### Layer B — Five Lean v1 Runtime Skills (`writing-for-agents` Style)
Root `AGENTS.md` (< 40 lines, leading words `tight`, `red`, `blind`, `canary`, `patch-judged`, `executed-vs-traced`, positive framing, harness-enforced bounds per `subagent-recursion.md`) pairs with a concise shared `references/exploit-proof.md` (**Tight 2-sec Loop FIRST**, single-variable **Negative Control**, mandatory **Low→High Chain Pass**, zero prose recursion guards). Each Conveyor Hunter loads **3–4 skills** via `allowedSkills`; each Blind Falsifier loads **1**:

| # | Skill | Visible To (`allowedSkills`) | Core Mission & Disclosed `references/` |
| :---: | :--- | :--- | :--- |
| **1** | `bb-recon` | Mapper / Hunter / Lead | Role/tenant graphing, error-precedence gate diagnosis, silent-404 walls, Program Twin AST/JS/RSC/OpenAPI mapping, authoring endpoint-scoped Hypotheses with Pre-Committed Bars. |
| **2** | `bb-web-authz` | Web/AuthZ/API/AI Hunter / Lead | Multi-tenant IDOR/BOLA/BFLA, `hb graph-mutate` FK chains, mass assignment, state/race chains, OAuth/SSO/SAML/JWT/CSRF (w/ disposable Test Session Store actors), injection/SSRF/cloud-metadata, cache/smuggling, AI/MCP tool escalation. |
| **3** | `bb-client-browser` | Client/Browser/Ext Hunter / Lead | Mediated `hb browse` (`execute`, `snapshot`, `recording`, `screenshot_diff`, `webmcp`, `unlock-flags`) + `hb otp read` for non-CAPTCHA self-signup, sourcemap/RSC/JS diffs, DOM XSS, CSPT, `postMessage`, CSWSH, Electron/extension IPC. |
| **4** | `bb-whitebox-diff` | Source/Protocol/MCP Hunter / Lead | Git commit & `ast-grep` sink deltas, Rust/Go/TS/Python/C++ auth/KMS/crypto/parser/distributed invariants, local Docker/`cargo test`/`pytest` repros, MCP source, plus `security-review-guidelines` hook for Droid `deep-security-review`. |
| **5** | `bb-falsify` | **Blind Falsifier ONLY** | Clean-room repro in detached dir, pristine-copy mutation diff, live HuntDeck/GHSA/vendor-comment duplicate sweep, **"judged by its patch"** kill test, Executed-vs-Traced & CVSS/CWE precision. |

*(Mobile [`bb-mobile`: `jadx`/`frida`] and Native Binary RCE [`bb-native-rce`: `ghidra`/`afl++`/`gdb`/`rea-agents`] remain cleanly outside v1 and plug in as self-contained v2 Extension Packs once v1 bounty EV is proven.)*

---

## 4. Three-Brake Anti-Slop Verification Contract

1. **Brake 1 — Mechanical Gate (0 Tokens, Pure Python/SQLite):** Verifies live Approved Scope; SHA-256 hashes & zero leaked credentials/paths; real `hunt.sqlite` `flow_id`s (tamper-proof behind `/run/hackbot/hb.sock`); verbatim `file:line` & snippet match at pinned git SHA + clean-tree/pristine-copy diff hash; assigned `hypotheses` closed with endpoint-matched proof; distinct Negative Control artifact; non-bare OAST impact proof; live HuntDeck `/api/v1/disclosed` + GHSA + `target_facts` duplicate pre-check.
2. **Brake 2 — Detached Opposite-Family Blind Falsifier (Rejection Splits, Never Silently Kills):** Spawned directly by `hackbot.orchestrator` via Daemon RPC (or Workstream `detachSpace: true`) in an isolated temp directory containing only the Evidence Bundle (`allowedSkills: ["bb-falsify"]`). Re-runs Tight Loop & Negative Control from scratch (using `browse recording` screencast video PoCs where UI-driven), runs pristine-copy diff, checks vendor docs/comments, and grades **"judged by its patch"**.
   - **Clean Low/Med `PASS`:** Advances straight to Hackbot HQ.
   - **High/Critical `PASS`:** Escalates to **`Neon`** (+ optional Zeron-Droid **`Opus 4.8`** 3rd-family Jury).
   - **Any `REJECT` on a Brake-1-Verified Claim = Automatic Split (NEVER direct `DEAD_END`):** Grants **1 Hunter rebuttal turn** (e.g., to fix one-shot consumed tokens/nonces) or escalates straight to **`Neon`** adjudication so a weaker `pool[1]` Falsifier or consumed state never buries a real bug.
3. **Brake 3 — Zero-Debug Hackbot HQ Review Card (`show_visual` + Native `AskUser` Pills + Host `browse handoff`):** `hb pack` builds the verified submission body, Impact slice, Executed-vs-Traced Honesty Table, optional `browse recording` screencast PoC / SHA-256 attachment manifest, and Review Card metadata. `hackbot` triggers an HQ turn (serializing arrivals via review queue or `QueueMessage(holdForTurnEnd: true)` when HQ is already `awaitingInput`) rendering a read-only `show_visual` visual summary + native `AskUser` (`respond_to_input`) pills (`Stage Draft` → host-side `hackbot` pre-fills Host Chrome and calls **`browse handoff`** so the human clicks Submit!, `Request More Proof`, `Reject with Reason` → logged for offline `Haiku 5.5` + Matt Pocock `retro` Ratchets) alongside `/stage`, `/reject`, `/more-proof` slash commands.

---

## 5. Throttle-First Rollout Order (`S1`/`M2` Gates & Calibration LAST)

1. **Stage 1 — Arch Floor (`zram` + Capability-Socket Airgap), `hackbot` (`hunt.sqlite` WAL) & 2 Droid Primitives:** Stock `bwrap --unshare-net` (`allowedDomains: []` + `allowUnixSockets: ["/run/hackbot/hb.sock"]`), host `hackbot.gateway` (`curl_cffi` `chrome131`), `0600` `hunt.sqlite` (`WAL` + Program Twins + `actor_objects` + `target_facts` + `sessions`), Test Session Store (`sessions` table + `hb pack` scrub), pure-JSON `hb` CLI (`DirectOnly`), dual-paired `opencode browse` (Browser A `--proxy-server` + `--host-resolver-rules` via `hb browse`; Host Chrome via `hb otp read` & `browse handoff`), HuntDeck Docker (`512m`, HackerOne + Bugcrowd) + 5-min watchers, and the 2 `daemon-v2` primitives (per-session `allowedSkills`, RPC/Workstream spawning w/ `spawn-agent.ts:197-232` guard + `droidShieldEnabled: false`).
2. **Stage 2 — Two-Part `Neon` Supervision, `hb sweep`, `hb graph-mutate`, 5 Skills & Hackbot HQ (`signal_bootstrap`):** Wire deterministic pre-filter, `Neon` Executive Gate + 0-claim `Exit Audit` + typed `hb ask-neon` (w/ Zeron-Droid `Opus 4.8` fallback), HQ serialized review queue (`holdForTurnEnd: true`) + active-turn read-only `show_visual` + `AskUser` pills, `hb sweep`/`hb graph-mutate`/`hb js unlock-flags`/Atomic Hypothesis `Stop` Hook, and the 5 v1 skills. Enable **1 automated trigger at a time** to clear 3-for-3 HackerOne `Resolved` reports (Signal >= 3.0).
3. **Stage 3 — `S1`/`M2` Experiment A/B & Full `bounty_ev` Velocity:** Validate Experiment A (`Neon` up-front Security Invariants) & Experiment B (Stateless Flash Micro-Calls) on `blindtest-flash/` (`Arc S1` & `M2`) to confirm recall & usage before enabling universally; flip Campaign Mode to `bounty_ev`, activate Variant Sweeps + 2-family blind racing on < 48h drops, and open full 16 GB + 8 GB `zram` semaphores (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`).
4. **Stage 4 (LAST) — Offline Empirical Benchmark Calibration & Continuous Ratchet:** Run offline **`Haiku 5.5`** transcript mining + Matt Pocock `retro` + Droid `eval-hillclimb` shootout (`blindtest-flash/` Arc `S1`/`M2` + 6–10 curated real targets + 3–4 non-vulnerable decoys) across `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, `Opus 4.8`, and `Gemini 4 Neon` to rank `workhorse_pool` from measured reality, optionally populate the Phase 4 / v2 Domain-Specialist Model Routing Table from `model_telemetry` winners, and lock a permanent regression gate.
