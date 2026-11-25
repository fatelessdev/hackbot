# Hackbot — Clean-Slate Master Architecture Blueprint (v5 Final — Frozen)

> [!IMPORTANT]
> **Design Scope & Posture (v5 Final):** Clean-slate, codebase-verified architecture (**~90% built and verified first on Windows, then switched to barebones Arch Linux before Phase 3 live hunting** on Ryzen 5 5600H 6c/12t, 16 GB RAM + **8 GB `zram`** + 16 GB swap, GTX 1650, plugged in 24/7, **\$0** cloud spend). Built around **4 irreducible primitives** (*Sense → Contain & Act → Think & Prove → Decide & Submit*), **1 Python user service (`hackbot`)**, **pure-Python `intake.py` (`0 MB` Docker in Phases 1–2; optional HuntDeck Docker deferred to Phase 3+) prioritizing Open-Source / Hybrid HackerOne + Bugcrowd targets**, **1 lean 6-table SQLite `WAL` database (`hunt.sqlite`) + `var/logs/events.jsonl` + flat `var/twins/<program>/*.txt` manifests**, **kept Droid Workstreams (`Ledger` + `Shared Folders` + `SpawnAgent`) requiring only 1 tiny Rust fix in `workstream_launch.rs:94-113`** alongside **Role-Agnostic Conveyor RPC runs first**, **cross-platform `HB_URL` (`http://127.0.0.1:27777` Win / `unix:///run/hackbot/hb.sock` Arch) + per-run `HB_CAP_TOKEN`**, **direct 15-line `bwrap --unshare-net` Arch worker wrapper** (bypassing Droid's 23-domain `DEFAULT_FACTORY_DOMAINS` & global `SandboxService` singleton leaks), **model-agnostic `hb slice` (micro-scope trust-boundary/destructive-state slicing + comment-skeptic & bidirectional lens) validated on `Arc (S1, M2)` in Phase 1 on Windows**, **single-step frontier Clean-Room Falsifier (`Neon` / `Opus 4.8`)**, **Read-Only GFM Finding Chats**, **trusted agent-driven Host Chrome CDP `Stage Draft` (`browse handoff`) + `hb otp read`**, and **Phase 4 Eval #2 inside real Hackbot before building model specialization**. Zero human debugging; zero routine manual setup; final submission strictly human-only.

---

## 0. Four Irreducible Primitives & Design Laws

Stripped of bloat and verified directly against `daemon-v2` and real blind-eval evidence, an unmatched solo-laptop bug-bounty researcher reduces to four irreducible primitives:

1. **SENSE (Open-Source / Hybrid H1+Bugcrowd First, `intake.py` & Flat `var/twins/`):** Prioritize **Open-Source / Source-Available / Hybrid HackerOne + Bugcrowd programs** (zero CAPTCHAs, zero residential-IP WAF bans, fast local Tight Loops, clean root-cause proofs). Run **pure-Python `intake.py`** in Phases 1–2 (`bounty-targets-data` deltas, public H1/Bugcrowd feeds, GHSA, and 5-minute CT/JS-`ETag`/Git watchers; optional HuntDeck Docker deferred to Phase 3+), store sorted flat text **Program Twins** under `var/twins/<program>/*.txt` for exact minifier-immune line diffs (`new_lines - old_lines`), drop hard blockers deterministically, fire low-RPS surgical Fast-Strikes (< 1–2 RPS + `hb js unlock-flags`) on 0–48h drops, and bootstrap 3 clean `Resolved` reports in **`signal_bootstrap`** before switching to pure **`bounty_ev`**.
2. **CONTAIN & ACT (Cross-Platform `HB_URL` + `HB_CAP_TOKEN`, Direct `bwrap`, Test Session Store & Host Chrome CDP):** Workers talk to `hackbot.gateway` over **`HB_URL`** (`http://127.0.0.1:27777` on Windows; `unix:///run/hackbot/hb.sock` on Arch) using a per-run **`HB_CAP_TOKEN`** bearer header (solving single-UID `SO_PEERCRED` sharing). On Arch Linux, Hackbot wraps workers directly in a **15-line `bwrap --unshare-net` launcher** (scrubbing proxy envs, hiding `0600` `hunt.sqlite*`, `~/.daemon/ipc-token`, `~/.factory`, Host Chrome CDP, and sibling transcripts)—eliminating Droid's 23-domain `DEFAULT_FACTORY_DOMAINS` + proxy hang and `SandboxService` global singleton contamination. Host `hackbot.gateway` enforces `Approved Scope`, attaches stored `sessions` actors (`--actor user_a`), dials upstream natively via **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (with Browser A fallback on `cf_clearance` drift), and writes `observations` directly to host `hunt.sqlite` (`WAL`). Driven in `DirectOnly` (internal `*-cli` `restrictToolIds`) via pure-JSON `hb` CLI & `import hb`; Browser A (`hunt-browser` w/ `--proxy-server` + `--host-resolver-rules`) runs `hb browse`, while **Browser B (Host Chrome via CDP, trusted host helper ONLY — never hunting agents)** runs host-side `Stage Draft` (`browse handoff`) and `hb otp read` (with optional `imaplib` headless option).
3. **THINK & PROVE (`hb slice` + `hb sweep` + LLM `hb replay --set` + Role-Agnostic First):** Run deterministic `hb sweep` (`hb authz-matrix`, `soft404`, CORS, `hb js unlock-flags`, `ast-grep` sink deltas) indexing lightweight IDs in `observations.entities_json`, let hunting agents execute semantic Foreign-Key Grafting via `hb replay --actor user_b --set ...`, partition targets with **`hb slice`** (**500–2,500 LOC / 3–10 file** trust-boundary & destructive-state slices enforcing bidirectional checks, bug-bounty rules, upstream-pin guardrails, comment-skeptic falsification, and executable Tight Loops), run **Role-Agnostic `workhorse_pool`** across Conveyor RPC runs and promoted **Workstream Deep Hunts** (`Ledger` + `Shared Folders` + `SpawnAgent` w/ `workstream_launch.rs` fix), and pass **Brake 1 (Mechanical Gate)** → **Brake 2 (Single-Step Frontier Clean-Room Falsifier)** with at most 1 optional `NEEDS_CLARIFICATION` turn.
4. **DECIDE & SUBMIT (Frontier Front + Back → Read-Only Finding Chats → Eval #2 LAST):** `Gemini 4 Neon` (`agy`, with `Opus 4.8` via Zeron's Droid harness `custom:claude-plan-opus-4-8` fallback) focuses on up-front scope sign-off, target routing/promotion, `hb slice` creation, and back-end Clean-Room Falsification (escalating to human only for genuine legal ambiguity). Verified Findings open dedicated non-blocking **Read-Only GFM Finding Chats**; `/stage <claim_id>` launches the trusted host agent driving Host Chrome via CDP (`browse handoff`) for human-only Submit. **Eval #2 runs in Phase 4 inside the finished Hackbot** before enabling model-role specialization.

---

## 1. End-to-End System Topology (Windows 90% Dev → Barebones Arch Linux 16 GB + 8 GB `zram`)

```mermaid
flowchart TB
    subgraph UI["Operator Surface — Zeron zgx Port 27690 and Host Chrome CDP"]
        FCHAT["Read-Only GFM Finding Chats\nOne Clean Chat per Finding: Impact, Table, Links\nNon-Blocking /stage /reject /promote /panic /status"]
        HOSTCH["Host Chrome (Browser B, Trusted Host Agent ONLY)\nAdaptive Stage Draft via CDP (browse handoff)\nHost-Only hb otp read (Zero Hunting Agent Access)"]
        WS["Droid Workstreams Sidebar\nKept for Promoted Deep Hunts (Ledger and Shared Folders)"]
    end

    subgraph Intake["Sense — Pure-Python intake.py and Flat Program Twins (0 MB Docker in P1-P2)"]
        POLLER["intake.py Poller + Direct 5-Min Watchers\nbounty-targets-data + H1/Bugcrowd + GHSA + CT/JS/Git\nOSS/Hybrid Priority; Optional HuntDeck Docker in P3+"]
        TWIN["Disk Program Twins and Hard Pre-Filter\nvar/twins/program/*.txt Line Set-Diffs\nDrop Anti-AI / Card / SMS / CAPTCHA / Stale"]
    end

    subgraph Core["Single User Service: hackbot (Win Dev -> Arch systemd --user)"]
        ORCH["hackbot.orchestrator\nAsync Loop + External Stall Monitor + Semaphores\nlight_io(3-4) / browser(2) / heavy_compute(1)"]
        DB[("6-Table hunt.sqlite WAL (0600 Host-Owned)\ntargets, sessions, observations, facts, hypotheses, claims\nPlus var/logs/events.jsonl (No Raw AST Bloat)")]
        MECH["Brake 1: Mechanical Gate (0 Tokens)\nScope, SHA-256, Flow-ID, Code Cite, Clean Diff\nNeg-Control, Non-Bare OAST, Live Dup Pre-Check"]
    end

    subgraph Exec["Think, Prove and Decide — Cross-Platform Workers and Frontier Brain"]
        NEON["Executive Gate and Slicer\nGemini 4 Neon via agy (+ Opus 4.8 Fallback)\nScope, Routing, Up-Front hb slice Invariants"]
        CONV["Conveyor RPC Runs (Role-Agnostic in P1-P3)\nDirectOnly (Internal *-cli IDs) + Pure-JSON hb CLI\nWin: 127.0.0.1:27777 | Arch: 15-Line bwrap --unshare-net"]
        DEEP["Promoted Deep Hunt (Kept Workstream + Ledger)\nDisjoint Surfaces (1-3 Specialists via SpawnAgent)\nPatched workstream_launch.rs (Autonomy + DROID_SESSION_OPTION)"]
        BLIND["Brake 2: Single-Step Frontier Clean-Room Falsifier\nNeon / Opus 4.8 in /tmp/hb-falsify-id (bb-falsify)\nRead/Replay HB_CAP_TOKEN -> STAGE, REJECT, or 1 Clarify"]
    end

    subgraph HostGate["Host Egress Gateway and Capabilities (Behind HB_URL + HB_CAP_TOKEN)"]
        GW["Host hackbot.gateway (curl_cffi chrome131)\nApproved Scope, RFC1918/Metadata Deny, < 1-2 RPS\nCross-Platform: 127.0.0.1:27777 Win | hb.sock Arch"]
        SESS["Test Session Store (sessions Table)\nDisposable user_a / user_b / admin Cookies and JWTs\nhb pack Scrubs Sensitive Tokens and Paths on Export"]
        BROWSE["opencode browse Relay — Browser A (hunt-browser)\n--proxy-server + --host-resolver-rules=~NOTFOUND\nhb browse: execute, snapshot, recording, webmcp, unlock-flags"]
        CLI["v1 Tools and Engines (via HB_URL + HB_CAP_TOKEN)\nhb slice | hb sweep | hb replay --set | ast-grep\nripgrep | webcrack | jsluice | semgrep (heavy) | interactsh"]
    end

    POLLER --> TWIN --> ORCH
    ORCH <--> DB
    ORCH <-->|"Scope Sign-Off, Routing, Up-Front hb slice"| NEON
    NEON -.->|"High-Risk Legal Ambiguity Only"| FCHAT
    ORCH -->|"Surgical Fast-Strike / Conveyor Slice Runs"| CONV
    ORCH -->|"Neon Orders Promote or /promote"| DEEP
    CONV & DEEP -->|"hb claim submit (HB_URL)"| MECH
    MECH -->|"Pass"| BLIND
    BLIND -.->|"1 Optional NEEDS_CLARIFICATION Turn"| CONV
    BLIND -->|"STAGE"| FCHAT
    FCHAT -->|"/stage -> Trusted Host Helper Agent"| HOSTCH
    HOSTCH -.->|"Host-Mediated hb otp read (Optional imaplib Alt)"| SESS
    WS <--> DEEP
    CONV & DEEP & BLIND -->|"HB_URL + Per-Run HB_CAP_TOKEN"| CLI
    CLI <-->|"Bearer HB_CAP_TOKEN"| ORCH
    CLI <-->|"hb fetch / authz-matrix / replay"| GW
    CLI <-->|"hb browse"| BROWSE
    BROWSE -->|"Local Scope Proxy"| GW
    SESS --> GW
    GW -->|"Direct Host SQLite WAL Writes"| DB
```

### 1.1 Realistic Laptop RAM Budget, `zram` & Arch Linux Checklist

Running **pure-Python `intake.py`** (no HuntDeck Docker daemon) keeps Phases 1–2 light on Windows (`~5.5–7.5 GB` active baseline) and even leaner on barebones Arch Linux with Daemon/Zeron `zgx` (`~1.0–1.2 GB`) + `droid daemon` (`~0.8–1.2 GB`) + `opencode browse` Chromium (`~1.5–2.2 GB`) + `hackbot` (`~0.3–0.5 GB`), yielding **~4.3–6.3 GB** baseline and **~9.5–11.5 GB** free physical RAM. Optional HuntDeck Docker (`mem_limit: 512m`) adds only ~`0.7–1.0 GB` later in Phase 3+ if private-invite scraping requires it.

Arch Linux operational guardrails before Phase 3 cutover:
- **Mandatory 8 GB `zram`:** `systemd-zram-generator` (`zstd`, higher priority than 16 GB swap).
- **Arch Binary Prerequisites verified in `daemon-v2`:** Export **`DROID_EXECUTABLE`** inside `systemd --user` (`apps/zgx/src/daemon_identity.rs:88-90` returns `None` for `packaged_droid` when `not(windows)`), and install **`lsof`** (`pacman -S lsof`, called by `crates/harness/src/droid/daemon_process.rs:46`).
- **Three Resource-Class Semaphores + `systemd` cgroup v2 Caps:**

| Resource Class | Workloads | Concurrency Cap | Memory & CPU Guard |
| :--- | :--- | :---: | :--- |
| **`light_io`** | Intake, `var/twins/` line diffs, `hb slice` AST extraction, `hb sweep`, `ast-grep`, `ripgrep`, LLM turns | **3–4 concurrent** | Lightweight (< 150 MB each); `semgrep` **excluded** |
| **`browser`** | Browser A `hunt-browser` tabs, `hb js unlock-flags`, non-CAPTCHA self-signup | **2 concurrent tabs** | Shared browser process; idle tabs reaped |
| **`heavy_compute`** | **`semgrep`** (1.5–2 GB OCaml/Python spikes), `cargo test`, `go test`, `pytest`, Docker local repros | **Strictly 1 concurrent** | Arch `systemd` slice: `MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%` |

---

## 2. Layer 2 — Codebase-Verified Platform Architecture (`hackbot` + Minimal `daemon-v2` Fix)

### 2.1 Single `hackbot` Service, 6-Table `hunt.sqlite` `WAL`, Flat `var/twins/` & `HB_URL` Auth

- **One Python Package (`hackbot`):** Clean modules (`gateway`, `store`, `intake`, `slicer`, `orchestrator`, `gate`, `pack`, `hb`) built and tested ~90% on Windows before moving seamlessly to Arch Linux (`systemd --user`).
- **6-Table SQLite `WAL` Database (`hunt.sqlite`) + `events.jsonl` + Flat `var/twins/`:**
  - `hunt.sqlite` (`pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` w/ FTS5 + JSONB) collapses 16 bloated tables into **6 tables**: `targets`, `sessions`, `observations` (referencing `var/flows/<id>.json` + lightweight `entities_json`), `facts` (FTS5 auto-rendered as every run's `<= 50`-line Target Brief), `hypotheses` (absorbing `dead_ends` via `status IN ('queued','running','claimed','dead_end','blocked')` + `slice_spec_json`), and `claims`.
  - Append-only **`var/logs/events.jsonl`** records `model_telemetry`, `executive_decisions`, `denials`, and run durations/tokens without lock contention.
  - Persistent disk-backed **`var/twins/<program>/` manifests** (`routes.txt`, `graphql_ops.txt`, `flags.txt`, `sinks.txt`) replace raw SQLite AST tables, computing exact line diffs (`new_lines - old_lines`) immune to JS minifier symbol renaming.
- **Cross-Platform `HB_URL` + Per-Run `HB_CAP_TOKEN`:** Listeners switch cleanly via 4 lines of `httpx`: **`http://127.0.0.1:27777`** on Windows (Phases 1–2) and **`unix:///run/hackbot/hb.sock`** on Arch (Phase 3+). Every run carries a random **`HB_CAP_TOKEN`** bearer secret solving single-UID `SO_PEERCRED` collisions across concurrent Hunters and Clean-Room Falsifiers (Falsifiers receive a strictly read/replay-only token scoped to `<claim_id>`). Host `0600` `hunt.sqlite*` files stay invisible inside Arch `bwrap` (`WAL` `-shm` mmap stays cleanly host-side).
- **Daemon Engine IPC (`ZERON_IPC_PORT`, default `27690`) & Read-Only GFM Finding Chats:** `apps/zgx/src/daemon_identity.rs:24-35, 67-78` puts packaged Daemon on **`ENGINE_PORT = 27690`** and `~/.daemon/ipc-token` (Windows: `%LOCALAPPDATA%\Daemon`). Whenever Brake 2 returns `STAGE`, `hackbot` opens one clean, **dedicated non-blocking Read-Only Zeron chat** (`[FINDING][HIGH] <program>: <title>`) containing crisp GFM Markdown, CVSS/CWE, Executed-vs-Traced honesty table, duplicate clearance, patch judgment, and clickable `file://` links to `submission.md` + Evidence Bundle. Zero interactive UI freezes; operator types `/stage <claim_id>` (triggering Host Chrome CDP `Stage Draft`), `/reject <claim_id> <reason>`, `/more-proof <claim_id>`, `/promote <target_id>`, `/panic`, or `/status` in a control chat without blocking queues.

### 2.2 Codebase-Verified `daemon-v2` Status: Primitives Ready + Keep Workstreams (`workstream_launch.rs` Fix)

Direct inspection of `daemon-v2` confirmed three critical codebase truths:
1. **TypeScript Primitives ALREADY Implemented:**
   - Per-session `allowedSkills?: ReadonlySet<string>` already exists in `droid/src/skills/resolveEffectiveSkills.ts:43-64` and session init paths.
   - Workstream `AgentLaunchOptions` (`model`, `reasoningEffort`, `allowedSkills`, `allowedTools`, `toolExecutionMode`, `droidShieldEnabled`, `isolation`, `detachSpace`, `maxDelegationDepth`) already exists in `droid/src/tools/executors/client/mission-v2/spawn-agent.ts:96-395`.
   - RPC `DROID_SESSION_OPTION` pass-through already exists in `crates/harness/src/droid/session.rs:553-561`.
2. **Keep Droid Workstreams (`Deep Hunt`) via ONE Small Rust Patch:**
   - Routine Conveyor scans (`Fast-Strike`, `hb sweep`, focused `hb slice`) run via `create_chat` + `DROID_SESSION_OPTION`.
   - Whenever `Neon` or `/promote` promotes a rich surface to **Deep Hunt**, Hackbot **keeps full Droid Workstreams** (`Ledger` + `Shared Folders` + `SpawnAgent` multi-agent coordination across Lead and 1–3 disjoint Specialists).
   - **Targeted Patch Required (`crates/harness/src/droid/workstream_launch.rs:94-113`):** Currently `launch_workstream` pulls `autonomyLevel` from global `daemon.get_default_settings` (defaulting to `Autonomy::Off`) rather than `launch.config` and omits `DROID_SESSION_OPTION`. Patching those lines makes Workstream Launches inherit per-run autonomy, `allowedSkills`, `droidShieldEnabled: false`, and `restrictToolIds` cleanly!
3. **Internal `*-cli` `restrictToolIds` & Zero Hook-Fork Overhead:**
   - Verified in `droid/src/exec/streamingJsonRpcExecRunner.ts:3618`, passing `restrictToolIds: []` fails **open (unrestricted!)**, and allowlists match internal `tool.id`s (`read-cli`, `execute-cli`, `grep_tool_cli`, `glob-search-cli`, `ls-cli`, `create-cli`, `edit-cli`) verified in `@factory/droid-core/tools/definitions/cli/*` — NEVER pass `[]` or display names, and omit `task-cli` when subagent delegation is disallowed.
   - Keep sessions in **`DirectOnly`** with `droidShieldEnabled: false` and `--json` `hb` CLI outputs (avoiding `execute-cli.ts` prompt hangs). Replace per-tool `PostToolUse` hook forks with external stall monitoring in `hackbot.orchestrator`, and let the `Stop` hook accept `claimed`, `dead_end`, or honest `blocked` (`hb hyp close --status blocked --reason ...`).

### 2.3 Two Clean Runtime Tiers — Role-Agnostic First (Phases 1–3) → Eval #2 & Specialization LAST (Phase 4)

Offline tooling (**`Haiku 5.5`**, Matt Pocock `retro`, `eval-hillclimb`) stays outside live hunting. Live runtime runs on two clean tiers:

1. **Tier 1 — `workhorse_pool` (Strictly Role-Agnostic in Phases 1–3):**
   - Candidate workhorse models (`DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo-V2.6-Flash`) run **interchangeably with ZERO hardcoded model roles** (`scout`/`prover`/`drop`) during Phases 1–3! We build and test the complete role-agnostic Hackbot (`hb slice`, bug-bounty rules, comment-skeptic/bidirectional lens, executable Tight Loops) first, **without biasing v1 to an unguided static eval**.
   - **External Stall-Rotate & Peak 2x Blind Race:** If `hackbot.orchestrator` observes turn/flow stagnation externally, it rotates to another family in `workhorse_pool`. On `< 48h` drops or `Neon` escalation, two distinct families can run disjoint/parallel `hb slice` passes blind to each other.
2. **Tier 2 — `Executive Gate / Frontier Brain` (`Neon` primary; `Opus 4.8` fallback):**
   - **`Gemini 4 Neon` (`agy` via Daemon IPC)** + **`Opus 4.8` via Zeron's Droid harness (`custom:claude-plan-opus-4-8`, NOT Claude Code CLI, using its verified `CLAUDE_CODE_ENTRYPOINT=daemon` relay and `isUsingOverage` guard)** handle scope sign-off, Target routing/promotion, **Up-Front `hb slice` & Security Invariant creation**, and **Back-End Clean-Room Falsification** (`Opus 4.8` mandatory for High/Critical).
   - **Phase 4 Specialization Hook:** Once Eval #2 runs inside finished Hackbot, `var/logs/events.jsonl` model telemetry populates role assignments and the **Domain-Specialist Model Routing Table** (`SpawnAgent` per-agent `model?` override) from real full-system measurements!

### 2.4 Dual Execution Modes, Kept Workstreams & `stateDiagram-v2`

```mermaid
stateDiagram-v2
    [*] --> INTAKE: "intake.py / CT / JS-ETag / Git Commit Signal"
    INTAKE --> REJECTED: "Deterministic Filter - ToS / Card / SMS / CAPTCHA / Stale"
    INTAKE --> NEON_TRIAGE: "Qualified Candidate Packet (OSS / Hybrid Priority)"
    NEON_TRIAGE --> REJECTED: "Neon Orders DROP"
    NEON_TRIAGE --> HUMAN_ESCALATE: "High-Risk Legal Ambiguity Only"
    HUMAN_ESCALATE --> FAST_STRIKE: "Operator Clarifies"
    NEON_TRIAGE --> FAST_STRIKE: "0-48h Fresh Signal"
    NEON_TRIAGE --> CONVEYOR: "Friction-Gated or Rich Surface"
    NEON_TRIAGE --> DEEP_HUNT: "Direct Promote Workstream"
    FAST_STRIKE --> MECHANICAL_GATE: "Easy Hit Claimed"
    FAST_STRIKE --> SWEEP_SLICE: "No Instant Hit"
    SWEEP_SLICE --> CONVEYOR: "hb sweep + Neon hb slice Populate Hypotheses"
    CONVEYOR --> CHAIN_PASS: "Valid Low/Info Primitive"
    CHAIN_PASS --> MECHANICAL_GATE: "Chained Claim"
    CONVEYOR --> MECHANICAL_GATE: "Claim Submitted"
    CONVEYOR --> DEAD_END: "All Hypotheses closed dead_end or blocked"
    CONVEYOR --> DEEP_HUNT: "Neon Orders Promote or /promote"
    DEEP_HUNT --> MECHANICAL_GATE: "Workstream + Ledger + Shared Folders Submits Claim"
    MECHANICAL_GATE --> CONVEYOR: "Brake 1 Fail - Auto Feedback Max 2"
    MECHANICAL_GATE --> CLEAN_ROOM_FALSIFY: "Brake 1 Pass (0 Tokens)"
    CLEAN_ROOM_FALSIFY --> NEEDS_CLARIFICATION: "1 Optional Question to Hunter (State/Nonce)"
    NEEDS_CLARIFICATION --> CLEAN_ROOM_FALSIFY: "Hunter Re-Verifies or Refreshes"
    CLEAN_ROOM_FALSIFY --> DEAD_END: "REJECT (Logged as Ratchet Note)"
    CLEAN_ROOM_FALSIFY --> FINDING_CHAT: "STAGE (Verified Finding)"
    FINDING_CHAT --> [*]: "/stage -> Trusted Host CDP browse handoff -> Human Submit"
```

---

## 3. Layer 3 — OSS/Hybrid Freshness, Direct `bwrap` Airgap, Host Chrome CDP, `hb slice`, `hb replay --set` & 5 Skills

### 3.1 Accurate `signal_bootstrap` vs. `bounty_ev` & Pure-Python `intake.py`

$$\text{Signal} = \frac{7 \times \text{Resolved} + 0 \times \text{Informative} + (-5) \times \text{N/A}}{\text{Resolved} + \text{Informative} + \text{N/A}}$$

- **`signal_bootstrap` (ACTIVE FIRST until H1 Signal >= 3.0):** Because `Duplicate` is excluded from Signal while **`Informative` (`0`) and `N/A` (`-5`) tank it**, `signal_bootstrap` prioritizes **Open-Source / Hybrid HackerOne + Bugcrowd programs** (> 90% response efficiency, < 3-day triage, zero CAPTCHAs/IP walls), enforces deterministic **Medium+ security impact** verified by executable local/live tests + `file:line` patches, and bans Low/Info/accepted-risk noise until 3 clean `Resolved` reports clear Signal >= 3.0.
- **`bounty_ev` (DEFAULT ONCE Signal >= 3.0):** Drops \$0/VDP classes and optimizes strictly for unique bounty EV + Project-Zero Variant Sweeps.
- **Pure-Python `intake.py` & Flat `var/twins/` Manifests:** Replaces 512 MB Day-1 HuntDeck Docker with direct pollers (`bounty-targets-data`, H1/Bugcrowd public scopes, GHSA, 5-min CT/JS-`ETag`/Git watchers) diffing sorted `var/twins/<program>/*.txt` manifests (`routes.txt`, `graphql_ops.txt`, `flags.txt`, `sinks.txt`) within 60 seconds (`0 MB` Docker RAM). Optional HuntDeck Docker remains available in Phase 3+ if private-invite scraping warrants it.

### 3.2 Direct `bwrap` Airgap (Fixing Droid P0 Leaks), `HB_URL`/`HB_CAP_TOKEN`, Test Session Store & Dual-Paired Host Chrome CDP

- **Why Direct `bwrap` Replaces Droid `DroidSandboxManager` on Arch:** Verified in `daemon-v2`, `DroidSandboxManager.ts:70-97, 1279-1286` unconditionally injects **23** `DEFAULT_FACTORY_DOMAINS` (`*.factory.ai`, `*.workos.com`), `getProxyEnv()` (`lines 803-817`) injects `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` triggering 60s `DOMAIN_PROMPT_TIMEOUT_MS` hangs (`SandboxPermissionPrompt.ts:673`), and `SandboxService` (`entrypoints/daemon/run.ts:628-638`) is a process-wide singleton that would break normal `zgx` coding sessions. Therefore:
  - **Windows Dev (Phases 1–2):** Workers talk to `hackbot.gateway` on **`http://127.0.0.1:27777`** with bearer **`HB_CAP_TOKEN`**.
  - **Arch Linux Live (Phase 3+):** Hackbot wraps each worker inside a direct **15-line `bwrap --unshare-net` launcher** (clears proxy env vars, bind-mounts `/run/hackbot/hb.sock` + worker `cwd`, hides `0600` `hunt.sqlite*`, `~/.daemon/ipc-token`, `~/.factory`, Host Chrome CDP profile/socket, and sibling transcripts)—guaranteeing instant kernel `ENETUNREACH` on rogue `curl`/sockets with zero global `zgx` interference!
- **Host `hackbot.gateway` (`curl_cffi` `chrome131` + Browser A `cf_clearance` Fallback):** Enforces `Approved Scope`, blocks RFC1918/metadata/SNI mismatches, enforces **< 1–2 RPS** jittered caps + WAF/429 breakers, optionally injects `sessions` actor headers (`--actor user_a`), dials upstream natively with **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (routing `cf_clearance`-protected fetches through Browser A `hb browse execute` if rolling Arch Chromium drifts past `131`), and writes `observations` (with `entities_json`) into `hunt.sqlite`.
- **Simple Test Session Store + Dual-Paired Agent-Driven Chrome via CDP (`@opencode/browse`):**
  - Disposable test accounts (`user_a`, `user_b`, `admin`) live in SQLite `sessions` (`hb session list|get|set`) and are scrubbed on export by `hb pack`.
  - **Browser A (`hunt-browser`):** Host Chromium profile launched with `--proxy-server=http://127.0.0.1:<local_gate_port> --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, driven by hunting agents strictly via `hb browse` (`execute`, `snapshot`, `network`, `console`, `recording`, `screenshot_diff`, `webmcp`, `hb js unlock-flags`).
  - **Browser B (Host Chrome via CDP — Trusted Host Helper Agent ONLY, NEVER Hunting Agents):** Hunting agents have zero access to Host Chrome. A **trusted host-side helper agent driving Host Chrome adaptively via CDP (`@opencode/browse`)** handles: (1) Brake 3 **`Stage Draft` + `browse handoff`** (adaptively filling dynamic H1/Bugcrowd forms after `/stage`, leaving final **Submit** human-only), and (2) host-only **`hb otp read --actor <actor> --from-domain <domain>`** (isolated dedicated bounty Gmail profile recommended; an optional lightweight `imaplib` reader supports headless 3 AM signups without replacing CDP). CAPTCHA, credit-card, SMS, and manual-sales targets auto-drop cleanly.
- **Pure-JSON `--json` `hb` CLI (DirectOnly):** `hb scope show`, `hb budget`, `hb fact add|list`, `hb dup-check`, `hb slice build|list`, `hb fetch`, `hb authz-matrix`, `hb replay --actor user_b --set ...`, `hb soft404`, `hb race`, `hb browse <verb>`, `hb session list|get|set`, `hb otp read`, `hb js map|diff|unlock-flags`, `hb sweep`, `hb hyp new|close`, `hb claim submit`, `hb pack <finding_id>`.

### 3.3 `hb slice` (Boundary & Destructive-State Slicing), LLM `hb replay --set` & 5 Lean v1 Skills

To avoid wide-context skimming (the root cause of `0/2` on `Arc S1/M2` across all 5 unguided High models), discovery combines deterministic sweeps with **`hb slice`**:
1. **`hb slice` (Model-Agnostic Micro-Scope Adversarial Slicer):** Extracts **500–2,500 LOC (3–10 file)** slices around two high-yield axes before workhorses launch:
   - **Trust-Boundary Crossings:** Every RPC, protobuf, HTTP handler, `postMessage`, or MCP entry point crossing an untrusted boundary, with explicit **bidirectional checks** (test *both* read/decrypt *and* write/wrap/attest flows!).
   - **Destructive State-Mutation Backward Slices:** `ast-grep`/call-graph extraction backward from state wipes, lock resets, key wraps, or skip checks (`wal_reset`, `reset_*`, `GenerateDataKey`, `unsafe`) **including internal error/fault/retry/restart paths** (`Decision::Failure -> Msg::RestartHeight`), stripping or flagging `"safe because..."` comments as **Comment-Skeptic hypotheses to falsify**.
   - **Bug-Bounty Rules + Upstream-Pin Guardrails:** Explicit instructions to skip vendor-documented risks, pure DoS, and already-patched upstream comparison trees (`malachite-v0.8.0` vs pinned `malachite`), and **run real local/live Tight Loops** (`cargo test`, `go test`, `pytest`, Docker, or live `hb replay`).
2. **`hb sweep` + LLM-Driven `hb replay --set`:** Zero-turn `hb sweep` executes captured-flow role swaps (`hb authz-matrix`), `soft404`, CORS, `hb js unlock-flags`, and sink deltas while indexing lightweight resource IDs in `observations.entities_json`. Hunting agents then execute semantic Foreign-Key Grafting using `hb replay <flow_id> --actor user_b --set json.path=val` without broken 0-turn JSON payload guessing.
3. **Five Lean v1 Runtime Skills (`writing-for-agents` Style):** `bb-recon`, `bb-web-authz`, `bb-client-browser`, **`bb-whitebox`** (enforcing `hb slice`, bidirectional dataflow, comment-skeptic lens, upstream-pin guardrails, and local executable tests over blind version-diff chasing), and **`bb-falsify`** (Mobile `bb-mobile` and Native RCE `bb-native-rce` remain deferred to v2 packs).

---

## 4. Three-Brake Anti-Slop Verification Contract

1. **Brake 1 — Mechanical Gate (0 Tokens, Pure Python/SQLite):** Verifies live Approved Scope; SHA-256 hashes & clean credential/path redaction; real `observations.flow_id`s; verbatim `file:line` citations at pinned commit SHAs; clean-tree diff provenance; assigned `hypotheses` closure; distinct Negative Control execution; non-bare OAST impact proof; and live H1/Bugcrowd/GHSA/`facts` duplicate clearance.
2. **Brake 2 — Single-Step Frontier Clean-Room Falsifier (`Neon`, or `Opus 4.8` on High/Critical):** Because Brake 1 passes only ~1–5 genuine candidates/day, we spawn **one** detached frontier verifier (`/tmp/hb-falsify-<claim_id>`, `allowedSkills: ["bb-falsify"]`, read/replay-only `HB_CAP_TOKEN` strictly scoped to `<claim_id>`). It directly executes `repro_cmd` and the Negative Control, verifies upstream/vendor doc exclusions and *"judged by its patch"*, and outputs `STAGE`, `REJECT(ratchet_note)`, or at most one optional **`NEEDS_CLARIFICATION(question)`** turn back to the hunting session for unambiguous one-shot state/nonce reproduction before issuing final `STAGE` or `REJECT`.
3. **Brake 3 — Read-Only GFM Finding Chat & Trusted Host Chrome CDP `Stage Draft`:** `hb pack` generates verified `submission.md` + Proof Bundle (`browse recording` video when UI-driven) and opens one dedicated non-blocking Zeron chat (`[FINDING][HIGH] ...`). Operator runs `/stage <claim_id>` → trusted host helper drives Host Chrome via CDP (`@opencode/browse` + `browse handoff`) so human inspects and clicks **Submit** (or `/reject <claim_id> <reason>` feeding offline `Haiku 5.5` + `retro` Ratchets).

---

## 5. Build, Gate & Calibration Roadmap (Role-Agnostic First → Eval #2 LAST)

1. **Phase 1 — Windows Cross-Platform Core & `Arc (S1, M2)` Recall Gate (No Intake Poll Needed Yet):** Build `hackbot` Python package on Windows (`gateway` on `http://127.0.0.1:27777` + `HB_CAP_TOKEN` + `curl_cffi`, 6-table `hunt.sqlite` `WAL` + `events.jsonl` + flat `var/twins/`), `hb` CLI, Mechanical Gate, **`hb slice`**, **`bb-whitebox`**, and **`hb.orchestrator` RPC loop (`DirectOnly` w/ internal `*-cli` `restrictToolIds` and `workhorse_pool` strictly role-agnostic)**; **prove blinded recall on `Arc (S1, M2)` cleanly on Windows before building live web/intake wrappers**.
2. **Phase 2 — Role-Agnostic Full Pipeline, Kept Workstreams, Browser A + Trusted Host Chrome CDP & Finding Chats:** Add `intake.py` (`bounty-targets-data` + H1/Bugcrowd/GHSA + 5-min watchers prioritizing OSS/Hybrid programs), `hb sweep` + `hb authz-matrix` + `hb js unlock-flags` + `hb replay --set` (`observations.entities_json`), Browser A (`hunt-browser` via `hb browse`), trusted host-side Host Chrome CDP (`Stage Draft` `browse handoff` + `hb otp read` / optional `imaplib`), single-step frontier Clean-Room Falsifier (`Neon` / `Opus 4.8`), Read-Only GFM Finding Chats, and **kept Droid Workstreams (`Ledger` + `Shared Folders` + `SpawnAgent`) with the 1 tiny Rust patch in `crates/harness/src/droid/workstream_launch.rs:94-113`**. Full Windows E2E dry run!
3. **Phase 3 — Barebones Arch Linux Cutover & Throttled Live Hunting (`signal_bootstrap` → `bounty_ev`):** Install Arch Linux + `8 GB zram` + `systemd` `heavy_compute` slice + export `DROID_EXECUTABLE` + install `lsof` + enable direct 15-line `bwrap --unshare-net` wrapper over `unix:///run/hackbot/hb.sock`; verify kernel `ENETUNREACH` airgap with zero `zgx` coding-chat spillover; clear 3 clean `Resolved` OSS/Hybrid H1 reports (`signal_bootstrap`, Signal >= 3.0), then flip to `bounty_ev` (adding optional HuntDeck Docker only if private-invite scraping warrants).
4. **Phase 4 (LAST) — Full-Harness Eval #2 & Data-Driven Model Specialization:** Run **`eval-hillclimb` + `Haiku 5.5` transcript mining + Matt Pocock `retro` inside the complete finished Hackbot** across `DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo-V2.6-Flash`, `Opus 4.8`, and `Gemini 4 Neon` on `Arc (S1, M2)` + curated real targets + **3–4 hardened non-vulnerable decoys** (`0` decoy FPs allowed) to finally lock specialized role assignments, populate the Domain-Specialist Model Routing Table (`SpawnAgent` `model?`), and enforce permanent Ratchets.
