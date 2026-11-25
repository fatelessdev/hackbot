# Hackbot — Clean-Slate Master Architecture Blueprint (v3 Hardened)

> [!IMPORTANT]
> **Design Scope & Posture (v3):** Clean-slate, codebase-verified Linux-native architecture (**barebones Arch Linux**, Ryzen 5 5600H 6c/12t, 16 GB RAM + **8 GB `zram`** + 16 GB swap, GTX 1650, plugged in 24/7, **\$0 cloud spend**). Built around **4 irreducible primitives** (*Sense → Contain & Act → Think & Prove → Decide & Submit*), **1 Python background service (`hackbot`)**, **1 SQLite `WAL` database (`hunt.sqlite`) + `target_facts` Brief + live local HuntDeck API**, **3 codebase-accurate Droid primitives** on Daemon IPC port **`27690`**, **split `ns-hunt` network vs. `bwrap` filesystem containment**, a **Handle-Tokenized Zero-Secret Vault**, **2-part `Gemini 4 Neon` supervision (`Exit Audit` + typed `hb ask-neon`)**, **2 runtime model tiers**, **5 razor-sharp v1 skills** (Mobile & Native RCE cleanly deferred to v2 packs), **Brake 2 Split-on-Reject**, and **final-stage empirical benchmark calibration**. Zero human debugging; zero routine manual setup; final submission strictly human-only.

---

## 0. Four Irreducible Primitives & Design Laws

Stripped of accidental complexity and verified against `daemon-v2`, an unmatched solo-laptop bug-bounty researcher reduces to four irreducible primitives:

1. **SENSE (2026 Freshness + Surgical Fast-Strike):** Catch high-signal changes within minutes (self-hosted HuntDeck + direct 5-minute CT-log, JS-manifest `ETag`, and GitHub security-commit watchers + Project-Zero Variant Sweeps), drop hard blockers deterministically (Anti-AI ToS, payment/SMS/manual enterprise onboarding, CAPTCHA/anti-bot gates, stale low-friction web), run a **low-RPS surgical Fast-Strike** on 0–48h drops, and bootstrap 3 clean `Resolved` HackerOne reports in **`signal_bootstrap`** mode before switching to pure **`bounty_ev`**.
2. **CONTAIN & ACT (Split `ns-hunt` Network + `bwrap` FS + `/run/hackbot/hb.sock` + Dual-Paired `browse`):** `DroidSandboxManager` strips SRT `--unshare-net` and prefixes `/usr/local/libexec/hb-nsenter` (`ns-hunt` `netns`/`nftables` → `mitmproxy` at `10.200.1.1:8080` w/ system-trusted CA + `curl_cffi` TLS impersonation), while `bwrap` enforces FS-only isolation (`denyRead`/`denyWrite` on `huntgate` `0600` **`hunt.sqlite*`** files, exposing only `/run/hackbot/hb.sock`). Agents use **`DirectOnly`** + pure-JSON **`hb` CLI** + `import hb` and mediated `hb browse` (`execute`, `snapshot`, `network`, `console`, `recording`, `screenshot_diff`, `webmcp`) inside `ns-hunt`, while host-side `hackbot.vault` handles Gmail OTPs (`hb vault read-otp`) and `Stage Draft` (`browse handoff`) via the host Chrome outside `ns-hunt`.
3. **THINK & PROVE (`hb sweep` + Atomic Hypotheses + 5 Skills + Split-Safe Brakes):** Run mechanizable classic checks deterministically (`hb sweep`), execute **Atomic Hypothesis Runs** (1–3 scoped hypotheses closed per run via `Stop` hook), drive deep exploits using **5 lean v1 skills** (`bb-recon`, `bb-web-authz`, `bb-client-browser`, `bb-whitebox-diff`, `bb-falsify`) with Tight 2-second red/green Loops + Negative Controls + Chain Passes, and pass Claims through **Brake 1 (Mechanical Gate)** → **Brake 2 (Detached Blind Falsifier — where `REJECT` splits for rebuttal/`Neon` rather than silently killing real bugs)**.
4. **DECIDE & SUBMIT (Two-Part `Neon` Supervision → Hackbot HQ `AskUser` Pills):** Deterministic Python handles obvious rejections (< 50 ms). **`Gemini 4 Neon` (`agy` via Daemon IPC)**—with **`Opus 4.8` via Zeron's Droid harness (`custom:claude-plan-opus-4-8`)** strictly as fallback / optional 3rd juror—owns scope sign-off, Target routing/promotion, automatic **0-claim `Exit Audits`**, and typed mid-run **`hb ask-neon`** calls, escalating to you only for genuine high-risk legal ambiguity. Verified Findings surface in your pinned **Hackbot HQ** chat via read-only `show_visual` cards paired with native **`AskUser` (`respond_to_input`)** 1-click pills and slash commands (**Final Submission** stays unconditionally human-only).

---

## 1. End-to-End System Topology (Arch Linux, 16 GB RAM + 8 GB `zram`, \$0 Cloud)

```mermaid
flowchart TB
    subgraph UI["Operator Surface — Daemon / Zeron zgx Port 27690 & Host Chrome"]
        HQ["Pinned 'Hackbot HQ' Chat\nActive-Turn show_visual + AskUser respond_to_input Pills\nSerialized Queue on awaitingInput | /stage /reject /panic"]
        HOSTCH["Host Chrome (init_net, Outside ns-hunt)\nHost-Only Vault OTP Read & Stage Draft browse handoff"]
        WS["Droid Workstreams Sidebar\nPromoted Deep Hunts with Ledger Only"]
    end

    subgraph Intake["Sense — Freshness & Deterministic Pre-Filter (0 Tokens)"]
        HD["Self-Hosted HuntDeck Docker (mem_limit 512m)\nH1 / Bugcrowd / Intigriti / YesWeHack / Invites\nLive /api/v1/disclosed and /api/v1/match"]
        WATCH["Local Watchers + Hard Pre-Filter\nDirect 5-min CT / JS-ETag / Git Security Commits\nDrop Anti-AI / Card / SMS / CAPTCHA / Stale / Variant Sweep"]
    end

    subgraph Core["Single Background Service: hackbot (huntgate UID, systemd --user)"]
        ORCH["hackbot.orchestrator\nAsync Event Loop | signal_bootstrap and bounty_ev\nSemaphores: light_io(3-4) / browser(2) / heavy(1) + cgroup"]
        DB[("ONE hunt.sqlite WAL (huntgate 0600)\nHidden from bwrap | Mediated via /run/hackbot/hb.sock\nFTS5 + JSONB + target_facts Brief")]
        MECH["Brake 1: Mechanical Gate (0 Tokens)\nScope | SHA-256 | Flow-ID | Cite Check\nPristine Diff | Neg-Control | Live HuntDeck+GHSA Dup"]
    end

    subgraph Exec["Think, Prove & Decide — Droid Daemon (init_net) + Daemon IPC"]
        NEON["Executive Gate & Frontier Brain\nGemini 4 Neon via agy over Daemon IPC\nFallback / 3rd Juror: Opus 4.8 (custom:claude-plan-opus-4-8)"]
        CONV["Conveyor Runs (Fresh Context, DirectOnly + hb CLI)\nnetworkNamespace: ns-hunt via hb-nsenter + bwrap FS-Only\ndroidShieldEnabled: false | workhorse_pool (1x or 2x Race)"]
        DEEP["Promoted Deep Hunt (Workstream + Ledger)\nDisjoint Surfaces (1-3 Specialists)\nUpgraded SpawnAgent (worktree / detachSpace)"]
        BLIND["Brake 2: Detached Blind Falsifier\nDaemon RPC Isolated Session (allowedSkills: bb-falsify)\nREJECT on Brake-1 Claim = Split / Rebuttal"]
    end

    subgraph Wire["Contain & Act — Persistent ns-hunt NetNS + nftables"]
        GW["Fail-Closed mitmproxy Gateway (10.200.1.1:8080)\nSystem-Trusted CA | curl_cffi TLS Impersonation\n< 1-2 RPS | Scope / RFC1918 / WAF Breaker"]
        VAULT["Handle-Tokenized Zero-Secret Vault\nWire Re-Hydration (__VAULT_*__) | hb vault inspect\nHost-Only hb vault read-otp (No Gmail inside ns-hunt)"]
        BROWSE["opencode browse Relay — Browser A (hunt-ns in ns-hunt)\nhb browse: execute | snapshot | recording | webmcp\nNon-CAPTCHA Free SaaS Signup via Approved Scope"]
        CLI["Curated v1 Linux Toolbox + impact-gated interactsh\nhb CLI (hb.sock) | httpx | katana | ast-grep | ripgrep\njsluice | semgrep (heavy_compute) | docker"]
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
    VAULT -.->|"Host-Mediated read-otp (Scoped OTP Only)"| HOSTCH
    WS <--> DEEP
    CONV & DEEP & BLIND -->|"DirectOnly Execute + hb CLI (hb.sock)"| CLI
    CLI <-->|"hb.sock UDS"| ORCH
    CONV & DEEP & BLIND -->|"hb browse (hb.sock)"| BROWSE
    CLI & BROWSE -->|"Forced via ns-hunt nftables"| GW
    VAULT --> GW
    GW -->|"Host SQLite WAL Writes"| DB
```

### 1.1 Realistic Arch Linux 16 GB RAM Budget & `zram` Guardrails

Real measured memory on barebones Arch Linux with graphical desktop + Daemon/Zeron `zgx` (`~1.0–1.2 GB`) + `droid daemon` (`~0.8–1.2 GB`) + self-hosted HuntDeck Docker capped at `mem_limit: 512m` + `opencode browse` Chromium 2 tabs (`~1.5–2.2 GB`) + `hackbot` / `mitmproxy` (`~0.5–0.7 GB`) yields a **true active baseline of ~5.0–7.1 GB**, leaving **~8.5–10.5 GB physical headroom**.

To prevent swap thrashing or OOM kills:
- **Mandatory 8 GB `zram`:** Configure `systemd-zram-generator` (`zstd` or `lz4` compression, higher priority than the 16 GB SSD swap partition).
- **Three Resource-Class Semaphores + `systemd` cgroup v2 Caps:**

| Resource Class | Workloads | Concurrency Cap | Memory & CPU Guard |
| :--- | :--- | :---: | :--- |
| **`light_io`** | Intake, JS/OpenAPI parsing, `hb sweep`, `ast-grep`, `ripgrep`, LLM turns | **3–4 concurrent** | Lightweight (< 150 MB each); `semgrep` **excluded** |
| **`browser`** | Authenticated SPA/GraphQL/RSC & self-signup flows in **one shared** `opencode browse` Chromium | **2 concurrent tabs** | Shared browser process; idle tabs reaped |
| **`heavy_compute`** | **`semgrep`** (1.5–2 GB OCaml/Python spikes), `cargo test`, `pytest`, Docker local repros | **Strictly 1 concurrent** | `systemd` slice: `MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%` |

---

## 2. Layer 2 — Codebase-Verified Platform Architecture (`hackbot` + 3 Droid Primitives)

### 2.1 Single Service (`hackbot`), `hb.sock`-Mediated SQLite `WAL` (`hunt.sqlite`), Daemon Port `27690`, and Hackbot HQ

- **One Python Package (`hackbot`, managed by `systemd --user` under `huntgate` UID):** Cohesive modules (`gateway`, `vault`, `store`, `intake`, `orchestrator`, `gate`, `pack`, `hb`).
- **One SQLite `WAL` Database (`hunt.sqlite`) Behind `/run/hackbot/hb.sock`:** Replaces multi-DB setups cleanly (`pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` with FTS5 + JSONB). Because SQLite `WAL` requires mmap read/write access on `hunt.sqlite-shm` even for `SELECT` and raw DB visibility would allow agents to forge `flow_id`s, `hunt.sqlite*` files remain `huntgate`-owned (`0600`) and hidden (`denyRead` + `denyWrite`) inside `bwrap`. `mitmproxy` and `hackbot` transact directly on the host with lock-free WAL concurrency, while sandboxed agent `hb` CLI / `import hb` calls mediate through **one bind-mounted UNIX domain socket (`/run/hackbot/hb.sock`)**, enforcing `run_id`/`target_id` scoping and read-only `observations`. Live HuntDeck HTTP API (`/api/v1/disclosed`, `/api/v1/match`) serves duplicate & scope queries directly.
- **Target Brief (`target_facts` SQLite Table):** Structured `target_facts` rows (`hb fact add`) replace standalone editable Markdown wiki files. `hackbot` auto-renders a compact (<= 50-line), dated, commit- and `flow_id`-cited **Target Brief** at the top of every new run's prompt—eliminating dual-source-of-truth drift.
- **Daemon Engine IPC (`ZERON_IPC_PORT`, default `27690`):** Codebase audit (`apps/zgx/src/daemon_identity.rs:24-35, 67-78`) shows packaged Daemon moves off upstream Zeron's `27654` to **`ENGINE_PORT = 27690`** and data dir **`~/.daemon`**, authenticated with the rotatable `~/.daemon/ipc-token`. `hackbot` reads `ZERON_IPC_PORT` (defaulting to `27690`, configurable if running upstream Zeron on `27654`).
- **Hackbot HQ UX & Serialized Finding Queue:** Codebase audit (`crates/engine/src/rpc.rs:6758-6760`, `crates/visual/src/lib.rs:146-215`, `apps/zgx/src/chat.rs:5825-5943`) showed two hard limits of upstream Zeron visuals—`PUBLISH_VISUAL` rejects calls outside an active chat run, and `show_visual` runs in an airgapped Luau sandbox—while verifying that `show_visual` renders cleanly inline while a turn is blocked on `AskUser` (`awaitingInput`). Therefore, `hackbot` dispatches an HQ turn rendering a **read-only `show_visual` Review Card** immediately paired with **native `AskUser` 1-click option pills** (`respond_to_input`: `Stage Draft`, `Request More Proof`, `Reject`) plus slash commands (`/stage <claim_id>`, `/reject <claim_id> <reason>`, `/more-proof <claim_id>`, `/promote <target_id>`, `/panic`, `/status`). If a second Finding arrives while Finding #1 sits in `awaitingInput`, `hackbot.orchestrator` checks `get_chat` (`pendingInput`) and serializes Finding #2 in its review queue (or `QueueMessage` with `holdForTurnEnd: true` per `crates/rpc/src/lib.rs:132`) rather than steering an `awaitingInput` turn with `mode: "auto"`.

### 2.2 Three Codebase-Accurate `daemon-v2` Droid Primitives

Keep `daemon-v2` changes strictly to three surgical primitives matching actual `daemon-v2` internals:

1. **Per-Session `allowedSkills` Allowlist (`resolveEffectiveSkills.ts` + `SessionStore`):**
   - Add optional `allowedSkills?: ReadonlySet<string>` to `ResolveEffectiveSkillsParams` (`droid/src/skills/resolveEffectiveSkills.ts:43-168`). Because `resolveEffectiveSkills` is pure and shared globally, store `allowedSkills?: string[]` per session in `SessionStore` via `initializeSession` and pass it at every per-session call site (`SkillsService`, `SessionService`, `buildSystemMessageBlocks.ts`, `LIST_SKILLS`), leaving regular coding chats untouched.
2. **Dual Spawning Path (Conveyor Daemon RPC vs. Workstream `SpawnAgent`):**
   - **Conveyor Blind Falsifiers (`hackbot.orchestrator` → Daemon RPC):** Because `SpawnAgent` (`droid/src/tools/executors/client/mission-v2/spawn-agent.ts:319,408`) enforces `allowedKinds: [MissionV2SessionKind.Orchestrator]`, regular Conveyor Runs cannot invoke `SpawnAgent`. Instead, `hackbot.orchestrator` spawns Conveyor Blind Falsifiers directly via Daemon RPC (`create_chat` / `initializeSession`) in an isolated temp workspace (`/tmp/hb-falsify-<claim_id>`) containing *only* the sanitized Evidence Bundle, with `allowedSkills: ["bb-falsify"]`.
   - **Workstream Deep Hunts (`spawn-agent.ts`):** Extend `SpawnAgentInput` with `model?`, `reasoningEffort?`, `allowedSkills?`, `isolation?: "shared" | "worktree" | "clean-clone"` (invoking worktree creation *before* `core.initializeSession()`, fixing `spawn-agent.ts:210-212`), and **`detachSpace?: boolean`**. Because `spaceId` is stamped once at spawn (`spawn-agent.ts:197-232`) and never updated afterward, `detachSpace: true` must guard `prepareMissionSession`/`getMissionV2SpaceId` (lines `198–202`) and omit `spaceId` from `upsertMissionV2SessionTag` (line `232`), using an isolated `cwd` and applying `denyRead` on parent transcripts, plus session-level harness `maxDelegationDepth` and `allowedTools` (`subagent-recursion.md`).
3. **Local Arch Linux Wiring & `DroidSandboxManager.ts` `networkNamespace` Patch:**
   - **Per-Session `networkNamespace?: string` (`"ns-hunt"`) in `DroidSandboxManager.ts` (~25 lines):** Upstream SRT (`DroidSandboxManager.ts:757-818, 1309-1366`, `execute-cli.ts:547-561, 801-814`) has no config boolean to omit `--unshare-net` while keeping `bwrap`, while `droid daemon` must stay on host `init_net` for LLM API calls. When `networkNamespace` is set on `SandboxConfig`: (a) `wrapCommand(command)` runs `srtManager.wrapWithSandbox(command)`, **strips `--unshare-net`** from the emitted `bwrap` argument list, and prefixes `nsenter --net=/run/netns/ns-hunt --` via minimal `cap_sys_admin` helper `/usr/local/libexec/hb-nsenter`; (b) `getProxyEnv()` returns `{ HTTP_PROXY: "http://10.200.1.1:8080", HTTPS_PROXY: "http://10.200.1.1:8080" }` instead of SRT's host loopback proxy ports; and (c) `bwrap` enforces FS-only isolation (`denyRead`/`denyWrite` on Vault keys, `~/.factory` auth, `huntgate` `0600` `hunt.sqlite*` files, and sibling transcripts, exposing only `/run/hackbot/hb.sock`).
   - **Headless Safety Flags & Pure-JSON Tooling:** Run hunting sessions in **`DirectOnly`** mode (`Execute`, `Read`, `Grep`, `Glob`) driving the pure-JSON (`--json`) **`hb` CLI** and direct Python (`import hb`), avoiding `Execute`'s interactive prompt detector (`execute-cli.ts:416, 1156`: `Password:`, `[y/N]`, `> `). Set `droidShieldEnabled: false` (`execute-cli.ts:784`, `command-hooks.ts:448-497`) for unattended hunting sessions so synthetic canary payloads never pause runs on secret-scanner confirmation prompts. Enable SQLite `context-store`, `Ledger`, and Hackbot Hooks:
     - **`PreToolUse`:** Blocks raw Vault/host-relay access, rejects `AskUser` in Conveyor runs except via typed `hb ask-neon`, and validates scope/canary prerequisites.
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

## 3. Layer 3 — 2026 Freshness, Split Containment, `hb sweep` & 5 Lean v1 Skills

### 3.1 Accurate `signal_bootstrap` vs. `bounty_ev` & 2026 Freshness Watchers

HackerOne's Signal formula averages reputation points across non-duplicate, non-self-closed scored reports:

$$\text{Signal} = \frac{7 \times \text{Resolved} + 0 \times \text{Informative} + (-5) \times \text{N/A}}{\text{Resolved} + \text{Informative} + \text{N/A}}$$

- **`signal_bootstrap` (ACTIVE FIRST until H1 Signal >= 3.0):** Crucially, **`Duplicate` is excluded from Signal** (wasting time without lowering Signal), whereas **`Informative` (`0` in denominator) and `N/A` (`-5`) tank new accounts**. Therefore, `signal_bootstrap` admits responsive programs and VDPs (> 90% response efficiency, < 3-day triage), **strictly bans Low/Informational/accepted-risk noise**, requires deterministic **Medium+ security impact** adjudicated by `Neon` (and `Opus 4.8` on edge cases), and prioritizes `< 72h` commit/JS-diff regressions and authenticated AuthZ flaws so 3 clean `Resolved` reports clear Signal >= 3.0 fast.
- **`bounty_ev` (DEFAULT ONCE Signal >= 3.0):** Drops VDPs/\$0 classes and optimizes strictly for `P(unique) × Payout`.
- **2026 Freshness & Direct 5-Min Watchers:** Self-hosted HuntDeck Docker (`mem_limit: 512m`) provides multi-platform delta/invite/header/disclosed coverage, while `hackbot.intake` runs **direct 5-minute CT-log, JS-bundle `ETag`, and GitHub security-path commit watchers** on your top 30 pinned programs (never waiting 30–60 minutes on upstream polling), plus Anti-AI ToS, Shared-Code Sibling Dedup, and Project-Zero Variant Sweeps. Low-friction public web > 48–72h without diffs and barren > 14d 0-resolved assets auto-drop. 2-Family Blind Racing fires strictly on `< 48h` drops, `< 24h` >= \$5k commits, >= \$10k rich boundaries, or explicit `Neon` order.

### 3.2 Split Containment (`ns-hunt` vs. `bwrap`), `/run/hackbot/hb.sock`, Handle-Tokenized Vault & Dual-Paired `opencode browse`

- **Resolved Sandbox Collision (`DroidSandboxManager.ts` `networkNamespace: "ns-hunt"`):** Audited `DroidSandboxManager.ts:757-818, 1309-1366`, `proxyEnv.ts:14-30`, `env.ts:54`, and `execute-cli.ts:547-561, 801-814` showed upstream SRT has no flag to omit `--unshare-net` while keeping `bwrap`, and strips `HTTP_PROXY`/`HTTPS_PROXY` to bridge over host `droid daemon` (which must stay on `init_net` for LLM API calls). Therefore:
  - **Network (`ns-hunt` + `/usr/local/libexec/hb-nsenter`):** Setting `networkNamespace: "ns-hunt"` causes `DroidSandboxManager.wrapCommand` to strip `--unshare-net` from SRT's `bwrap` args and prefix `nsenter --net=/run/netns/ns-hunt --`, while `getProxyEnv()` points at `mitmproxy` (`http://10.200.1.1:8080`, CA in Arch's system trust store so `addFactoryChildCaBundleToEnv` trusts it cleanly). Fails closed on out-of-scope hosts, SNI mismatches (`421`), RFC1918/metadata IPs, and unsafe bursts.
  - **Filesystem (Droid `bwrap`) & `/run/hackbot/hb.sock` UDS:** Read-only OS root, isolated scratch/worktree, `denyRead`/`denyWrite` on Vault keys, `~/.factory` auth, **`huntgate` `0600` `hunt.sqlite*` files**, and sibling transcripts. Only `/run/hackbot/hb.sock` is bind-mounted into `bwrap`, preventing `WAL` `-shm` mmap failures or direct `sqlite3` tampering with `observations` / `hypotheses`.
- **Residential IP Hygiene (\$0 Cloud):** Ban `ffuf` and noisy `nuclei` template sprays on live targets. All active probes use **`curl_cffi`** impersonating Chromium's exact TLS JA3/JA4 fingerprint, jittered at **< 1–2 RPS per host** with automatic WAF/429 circuit breakers.
- **Handle-Tokenized Zero-Secret Vault (`__VAULT_*__` + `hb vault inspect`):** Maps live secrets to deterministic handles (`__VAULT_BEARER_USER_A__`, `__VAULT_CSRF_USER_A__`) re-hydrated by the Gateway in outbound headers, cookies, JSON bodies, or query params. Agents run `hb vault inspect <handle>` to read parsed **non-secret metadata** (decoded JWT header/claims with signature redacted, cookie flags, expiry) without ever touching raw secrets.
- **Zero-Human-Setup Auth & Dual-Paired `opencode browse` (`@opencode/browse`) Relay:**
  - **Auto-Drop:** Any target requiring CAPTCHAs/anti-bot solving, credit cards, SMS verification, or manual enterprise-sales onboarding cleanly drops in `Intake` (zero CAPTCHA bypass, zero manual setup pings).
  - **Browser A (`hunt-ns` Chromium inside `ns-hunt`):** Agents drive target browsers exclusively via `hb browse` (mediated over `/run/hackbot/hb.sock`, max 2 tabs, forced through `mitmproxy` on `Approved Scope` only), unlocking Playwright-style JS `execute`, compact `snapshot` refs, `network`, `console`, CDP screencast `recording` (automatic video PoCs), `screenshot_diff`, and **`webmcp`** (`navigator.modelContext` AI-app tool auditing).
  - **Browser B (Host Chrome on `init_net`, outside `ns-hunt`):** Never exposed to agents directly. Host-side `hackbot.vault` uses it solely for (1) **`hb vault read-otp --actor <actor> --from-domain <in-scope-domain>`** reading the already-logged-in Gmail tab (**isolated dedicated bounty Gmail profile strongly recommended** over personal primary mail) and returning **only** the scoped OTP/verification URL over `hb.sock` (zero `*.google.com` allowlist hole in `ns-hunt`, zero Gmail rows logged in `hunt.sqlite`), and (2) Brake 3 **`Stage Draft` + `browse handoff`** opening ready submission tabs to the operator.
- **Curated v1 Linux CLI Toolbox + `DirectOnly` Pure-JSON `hb` CLI:** `httpx`, `katana`, surgical `nuclei` (CVEs/exposures only), `subfinder`, `ripgrep`, `ast-grep`, `webcrack`/`jsluice`, `semgrep` (`heavy_compute` only), `interactsh` (impact-gated at Brake 1), `docker`. Driven directly via **`DirectOnly`** `Execute` (`hb <cmd> --json` or `python3` scripts with `import hb` over `/run/hackbot/hb.sock`, zero interactive prompts):
  - `hb scope show` / `hb budget` / `hb fact add|list` / `hb dup-check`
  - `hb fetch` / `hb authz-matrix` / `hb replay` / `hb soft404` / `hb race` / `hb browse <verb>` / `hb vault inspect|read-otp`
  - `hb js map|diff` / `hb code map` / `hb sweep` / `hb hyp new|close` / `hb claim submit` / `hb pack <finding_id>`
  - `hb ask-neon --intent pivot|promote|policy ...`

### 3.3 `hb sweep` + Atomic Hypothesis Runs & Five Razor-Sharp v1 Skills

#### Layer A — Deterministic `hb sweep` (0 LLM Turns) + Atomic Hypothesis Runs (`Stop` Hook)
Rather than forcing Flash models through a 14-row `Stop`-hook checklist (which invites dummy `GET /` "checkbox theater"), `hb sweep` deterministically executes mechanizable probes first and writes concrete `(endpoint/commit, boundary, anomaly)` rows into `hypotheses`. Each Conveyor LLM Run owns **1–3 assigned Hypotheses**; the `Stop` hook blocks exit until every *assigned* Hypothesis closes with a verified `proof_flow_id` (matching the target endpoint) or pinned `file:line` trace.

| v1 Surface | Deterministic `hb sweep` (0 LLM Turns) | Targeted LLM Hunting & Verification Focus |
| :--- | :--- | :--- |
| **Web / API / AuthZ / AI-MCP** | Multi-actor `hb authz-matrix` (`UserA`/`UserB`/`Unauth`), verb & content-type overrides, `soft404`, CORS/exposed-config checks, MCP tool-schema dump | Nested IDOR/BOLA, BFLA tenant isolation, mass assignment, HTTP-200 silent no-ops, SQLi/SSTI/SSRF/cloud-metadata, TOCTOU races, OAuth/SSO/SAML/JWT confusion (via `hb vault inspect`), MCP confused-deputy escalation |
| **Client SPA / Browser / Ext** | `hb js map|diff` (sourcemaps, hidden routes, RSC actions, GraphQL ops, feature flags, extension manifests, leaked internal URLs) + `webmcp` `navigator.modelContext` schema dump | DOM XSS, prototype pollution, CSPT, `postMessage`/origin bypass, CSWSH, OAuth redirect token leaks, Electron preload/IPC, WebMCP / extension privilege escalation |
| **White-Box Source / Protocol / MCP** | `ast-grep` route/middleware/sink deltas (< 100 MB), lockfile CVEs, vendor security comments (`FIXME`/`XSS`/`CVE`), plus `heavy_compute` `semgrep` | Auth/KMS/signing trust boundaries, state-machine/restart/rollback invariants, parser differentials, deserialization, local 2-sec `cargo test`/`pytest`/Docker harnesses |

#### Layer B — Five Lean v1 Runtime Skills (`writing-for-agents` Style)
Root `AGENTS.md` (< 40 lines, leading words `tight`, `red`, `blind`, `canary`, `patch-judged`, `executed-vs-traced`, positive framing, harness-enforced bounds per `subagent-recursion.md`) pairs with a concise shared `references/exploit-proof.md` (**Tight 2-sec Loop FIRST**, single-variable **Negative Control**, mandatory **Low→High Chain Pass**, zero prose recursion guards). Each Conveyor Hunter loads **3–4 skills** via `allowedSkills`; each Blind Falsifier loads **1**:

| # | Skill | Visible To (`allowedSkills`) | Core Mission & Disclosed `references/` |
| :---: | :--- | :--- | :--- |
| **1** | `bb-recon` | Mapper / Hunter / Lead | Role/tenant graphing, error-precedence gate diagnosis, silent-404 walls, JS/RSC/OpenAPI/code mapping, authoring endpoint-scoped Hypotheses with Pre-Committed Bars. |
| **2** | `bb-web-authz` | Web/AuthZ/API/AI Hunter / Lead | Multi-tenant IDOR/BOLA/BFLA, mass assignment, state/race chains, OAuth/SSO/SAML/JWT/CSRF (w/ Vault handles), injection/SSRF/cloud-metadata, cache/smuggling, AI/MCP tool escalation. |
| **3** | `bb-client-browser` | Client/Browser/Ext Hunter / Lead | Mediated `hb browse` (`execute`, `snapshot`, `recording`, `screenshot_diff`, `webmcp`) + `hb vault read-otp` for non-CAPTCHA self-signup, sourcemap/RSC/JS diffs, DOM XSS, CSPT, `postMessage`, CSWSH, Electron/extension IPC. |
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

## 5. Throttle-First Rollout Order (Benchmark Calibration LAST)

1. **Stage 1 — Arch Floor (`zram` + `hb-nsenter` Containment + `hb.sock`), `hackbot` & 3 Droid Primitives:** `ns-hunt` `netns`/`nftables` Gateway (`10.200.1.1:8080`, `curl_cffi`, system-trusted CA), `huntgate` `0600` `hunt.sqlite` (`WAL` + `target_facts`) behind `/run/hackbot/hb.sock`, Handle-Tokenized Vault, pure-JSON `hb` CLI (`DirectOnly`), dual-paired `opencode browse` (`hunt-ns` via `hb browse` + Host Chrome via `hb vault read-otp` & `browse handoff`), HuntDeck Docker (`512m`) + 5-min watchers, and the 3 `daemon-v2` primitives (per-session `allowedSkills`, RPC/Workstream spawning w/ `spawn-agent.ts:197-232` guard + `droidShieldEnabled: false`, `DroidSandboxManager.ts` `networkNamespace: "ns-hunt"` + Hooks).
2. **Stage 2 — Two-Part `Neon` Supervision, `hb sweep`, 5 Lean Skills & Hackbot HQ (`signal_bootstrap`):** Wire deterministic pre-filter, `Neon` Executive Gate + 0-claim `Exit Audit` + typed `hb ask-neon` (w/ Zeron-Droid `Opus 4.8` fallback), HQ serialized review queue (`holdForTurnEnd: true`) + active-turn read-only `show_visual` + `AskUser` pills, `hb sweep` + Atomic Hypothesis `Stop` Hook, and the 5 v1 skills. Enable **1 automated trigger at a time** to clear 3-for-3 HackerOne `Resolved` reports (Signal >= 3.0).
3. **Stage 3 — Full `bounty_ev` Velocity:** Flip Campaign Mode to `bounty_ev`, activate all live watchers + Project-Zero Variant Sweeper + 2-family blind racing on < 48h drops, and open full 16 GB + 8 GB `zram` semaphores (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`).
4. **Stage 4 (LAST) — Offline Empirical Benchmark Calibration & Continuous Ratchet:** Now that the finished end-to-end harness exists, run offline **`Haiku 5.5`** transcript mining + Matt Pocock `retro` + Droid `eval-hillclimb` shootout (`blindtest-flash/` Arc S1/M2 + 6–10 curated real targets + 3–4 non-vulnerable decoys) across `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, `Opus 4.8`, and `Gemini 4 Neon` to rank `workhorse_pool` from measured reality and lock a permanent regression gate.
