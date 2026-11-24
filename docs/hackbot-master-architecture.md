# Hackbot — Clean-Slate Master Architecture Blueprint (v5.1 Final — Frozen)

> [!IMPORTANT]
> **Design Scope & Posture (v5.1 Final):** Clean-slate, codebase-verified architecture (**~90% built and verified first on Windows, then cut over to barebones Arch Linux before Phase 3 live hunting** on Ryzen 5 5600H 6c/12t, 16 GB RAM + **8 GB `zram`** + 16 GB swap, GTX 1650, plugged in 24/7, **\$0** cloud spend). Built around **4 irreducible primitives** (*Sense → Contain & Act → Think & Prove → Decide & Submit*), **1 Python user service (`hackbot`)**, **pure-Python `intake.py` (`0 MB` Docker in Phases 1–2; HuntDeck Docker `512m` returning in Phase 3 for private invites & full disclosed-report dedup) prioritizing Open-Source / Hybrid HackerOne + Bugcrowd targets**, **1 lean 7-table SQLite `WAL` database (`hunt.sqlite`: `targets`, `runs`, `sessions`, `observations`, `facts`, `hypotheses`, `claims`) + `var/logs/events.jsonl` + flat `var/twins/<program>/*.txt` manifests**, **kept Droid Workstreams (`Ledger` + `Shared Folders` + `SpawnAgent` via 1 small Rust patch in `workstream_launch.rs:94-113`)**, **cross-platform `HB_URL` (`http://127.0.0.1:27777` Win / `unix:///run/hackbot/hb.sock` Arch) + `HB_CAP_TOKEN` (validated O(1) via `runs.cap_token_hash`)**, **direct 15-line `bwrap --unshare-net` Arch worker wrapper**, **model-agnostic `hb slice` (validated on `Arc (S1, M2)` in Phase 1 on Windows)**, **`hb sweep` deterministic captured-flow ID swap + LLM `hb replay --set`**, **lightweight automatic `Post-Run Neon Review` (triggered when 0 claims pass Brake 1)**, **opposite-frontier-family 1-step Clean-Room Falsifier (`Opus 4.8` on High/Critical AND `Neon`-authored claims; `Neon` on workhorse Low/Med)**, **Read-Only GFM Finding Chats**, **trusted host-side Host Chrome CDP `Stage Draft` (`browse handoff`) + `hb otp read`**, and **full basic Hackbot built first → Single-Model Conveyor Eval #2 vs. Eval #1 comparison → Phase 4 model specialization**. Zero human debugging; zero routine manual setup; final submission strictly human-only.

---

## 0. Four Irreducible Primitives & Design Laws

Stripped of bloat and verified directly against `daemon-v2`, Eval #1, and v5.1 regression audits, an unmatched solo-laptop bug-bounty researcher reduces to four irreducible primitives:

1. **SENSE (Open-Source / Hybrid First, `intake.py` First → HuntDeck Phase 3, Flat `var/twins/`):** Prioritize **Open-Source / Source-Available / Hybrid HackerOne + Bugcrowd programs** (zero CAPTCHAs, zero residential-IP WAF bans, fast local Tight Loops, clean root-cause proofs). Run **pure-Python `intake.py`** in Phases 1–2 (`bounty-targets-data` deltas, public H1/Bugcrowd feeds, GHSA, and 5-minute CT/JS-`ETag`/Git watchers; `0 MB` Docker RAM on Windows), and bring back **self-hosted HuntDeck Docker (`512m`) in Phase 3** when private invites and full historical disclosed-report dedup are needed. Store sorted flat text **Program Twins** under `var/twins/<program>/*.txt` for exact minifier-immune line diffs (`new_lines - old_lines`), drop hard blockers deterministically, fire low-RPS surgical Fast-Strikes (< 1–2 RPS + `hb js unlock-flags`) on 0–48h drops, and bootstrap 3 clean `Resolved` reports in **`signal_bootstrap`** before switching to **`bounty_ev`**.
2. **CONTAIN & ACT (Cross-Platform `HB_URL` + `runs.cap_token_hash`, Direct `bwrap`, Test Session Store & Host Chrome CDP):** Workers talk to `hackbot.gateway` over **`HB_URL`** (`http://127.0.0.1:27777` on Windows; `unix:///run/hackbot/hb.sock` on Arch) using per-run **`HB_CAP_TOKEN`** bearer headers verified in O(1) against **`runs.cap_token_hash`** (solving single-UID `SO_PEERCRED` sharing and enabling reboot recovery). On Arch, Hackbot wraps workers directly in a **15-line `bwrap --unshare-net` launcher** (scrubbing proxy envs, hiding `0600` `hunt.sqlite*`, `~/.daemon/ipc-token`, `~/.factory`, Host Chrome CDP, and sibling transcripts)—eliminating Droid's 23-domain `DEFAULT_FACTORY_DOMAINS` + 60s SRT hang and `SandboxService` global singleton leak. Host `hackbot.gateway` enforces `Approved Scope`, attaches `sessions` actors (`--actor user_a`), dials upstream natively via **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (with Browser A fallback on `cf_clearance` drift), and writes `observations` directly to host `hunt.sqlite` (`WAL`). Driven in `DirectOnly` (internal `*-cli` `restrictToolIds`) via pure-JSON `hb` CLI & `import hb`; Browser A (`hunt-browser` w/ `--proxy-server` + `--host-resolver-rules`) runs `hb browse`, while **Browser B (Host Chrome via CDP, trusted host helper ONLY — never hunting agents)** runs adaptive `Stage Draft` (`browse handoff`) and `hb otp read` (with optional `imaplib` headless option).
3. **THINK & PROVE (`hb slice` + Hybrid FK Grafting + Kept Workstreams + `Post-Run Neon Review`):** Run deterministic `hb sweep` (`hb authz-matrix`, a lean ~60-line **deterministic captured-flow ID swap** across `UserA`/`UserB` valid captured writes via `observations.entities_json`, `soft404`, CORS, `hb js unlock-flags`, `ast-grep` sink deltas), plus LLM-driven **`hb replay --actor user_b --set ...`** for complex nested mutations. Partition targets with **`hb slice`** (**500–2,500 LOC / 3–10 file** trust-boundary & destructive-state slices enforcing bidirectional checks, bug-bounty rules, upstream-pin guardrails, comment-skeptic falsification, and executable Tight Loops). Build the **full basic role-agnostic Hackbot first** (with zero per-model role config) across Conveyor RPC runs and **kept Droid Workstream Deep Hunts** (`Ledger` + `Shared Folders` + `SpawnAgent` w/ `workstream_launch.rs` fix), adding automatic **`Post-Run Neon Review`** whenever a fresh/high-EV Conveyor run ends with **0 claims passing Brake 1** so `Neon` can promote to Workstreams (`PROMOTE_WORKSTREAM`) or queue a targeted follow-up slice (`DISPATCH_SLICE`).
4. **DECIDE & SUBMIT (Opposite-Family Clean-Room Falsifier → Read-Only Finding Chats → Single-Model Conveyor Eval #2 LAST):** `Gemini 4 Neon` (`agy`) and **`Opus 4.8` (`custom:claude-plan-opus-4-8`)** enforce **opposite frontier family** in Brake 2 (`Opus 4.8` falsifies High/Critical claims AND any `Neon`-authored claim; `Neon` falsifies workhorse Low/Medium claims), outputting `STAGE`, `REJECT(ratchet_note)`, or at most one optional `NEEDS_CLARIFICATION(question)` turn. Verified Findings open dedicated non-blocking **Read-Only GFM Finding Chats**; `/stage <claim_id>` triggers trusted host Chrome CDP (`browse handoff`) for human-only Submit. **Eval #2** tests each candidate model **one at a time solo in Conveyor mode** inside the complete Hackbot setup and compares directly side-by-side against **Eval #1** before deciding per-model roles in Phase 4.

---

## 1. End-to-End System Topology (Windows 90% Dev → Barebones Arch Linux 16 GB + 8 GB `zram`)

```mermaid
flowchart TB
    subgraph UI["Operator Surface — Zeron zgx Port 27690 and Host Chrome CDP"]
        FCHAT["Read-Only GFM Finding Chats\nOne Clean Chat per Finding: Impact, Table, Links\nNon-Blocking /stage /reject /promote /panic /status"]
        HOSTCH["Host Chrome (Browser B, Trusted Host Agent ONLY)\nAdaptive Stage Draft via CDP (browse handoff)\nHost-Only hb otp read (Zero Hunting Agent Access)"]
        WS["Droid Workstreams Sidebar\nKept for Promoted Deep Hunts (Ledger and Shared Folders)"]
    end

    subgraph Intake["Sense — Pure-Python intake.py (P1-P2) and HuntDeck Docker (P3+)"]
        POLLER["intake.py Poller + Direct 5-Min Watchers\nbounty-targets-data + H1/Bugcrowd + GHSA + CT/JS/Git\nOSS/Hybrid Priority; HuntDeck Docker (512m) Returns in P3"]
        TWIN["Disk Program Twins and Hard Pre-Filter\nvar/twins/program/*.txt Line Set-Diffs\nDrop Anti-AI / Card / SMS / CAPTCHA / Stale"]
    end

    subgraph Core["Single User Service: hackbot (Win Dev -> Arch systemd --user)"]
        ORCH["hackbot.orchestrator\nAsync Loop + External Stall Monitor + Semaphores\nlight_io(3-4) / browser(2) / heavy_compute(1)"]
        DB[("7-Table hunt.sqlite WAL (0600 Host-Owned)\ntargets, runs, sessions, observations, facts, hypotheses, claims\nPlus var/logs/events.jsonl (Crash-Safe Token Auth in runs)")]
        MECH["Brake 1: Mechanical Gate (0 Tokens)\nScope, SHA-256, Flow-ID, Code Cite, Clean Diff\nNeg-Control, Non-Bare OAST, Live Dup Pre-Check"]
    end

    subgraph Exec["Think, Prove and Decide — Cross-Platform Workers and Frontier Brain"]
        NEON["Executive Gate, Slicer and Post-Run Review\nGemini 4 Neon via agy (+ Opus 4.8 Opposite Family)\nScope, Routing, hb slice, Post-Run Review (0 Brake-1 Pass)"]
        CONV["Conveyor RPC Runs (Full Hackbot, Solo Model Eval Ready)\nDirectOnly (Internal *-cli IDs) + Pure-JSON hb CLI\nWin: 127.0.0.1:27777 | Arch: 15-Line bwrap --unshare-net"]
        DEEP["Promoted Deep Hunt (Kept Workstream + Ledger)\nDisjoint Surfaces (1-3 Specialists via SpawnAgent)\nPatched workstream_launch.rs (Autonomy + DROID_SESSION_OPTION)"]
        BLIND["Brake 2: Opposite-Family Clean-Room Falsifier\nOpus 4.8 (High/Crit or Neon-Authored) / Neon (Low/Med)\nRead/Replay HB_CAP_TOKEN -> STAGE, REJECT, or 1 Clarify"]
    end

    subgraph HostGate["Host Egress Gateway and Capabilities (Behind HB_URL + HB_CAP_TOKEN)"]
        GW["Host hackbot.gateway (curl_cffi chrome131)\nApproved Scope, RFC1918/Metadata Deny, < 1-2 RPS\nCross-Platform: 127.0.0.1:27777 Win | hb.sock Arch"]
        SESS["Test Session Store (sessions Table)\nDisposable user_a / user_b / admin Cookies and JWTs\nhb pack Scrubs Sensitive Tokens and Paths on Export"]
        BROWSE["opencode browse Relay — Browser A (hunt-browser)\n--proxy-server + --host-resolver-rules=~NOTFOUND\nhb browse: execute, snapshot, recording, webmcp, unlock-flags"]
        CLI["v1 Tools and Engines (via HB_URL + HB_CAP_TOKEN)\nhb slice | hb sweep (ID Swap) | hb replay --set\nast-grep | ripgrep | jsluice | semgrep (heavy) | interactsh"]
    end

    POLLER --> TWIN --> ORCH
    ORCH <--> DB
    ORCH <-->|"Scope, Routing, hb slice, Post-Run Review (0 Brake-1 Pass)"| NEON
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
    CLI <-->|"Bearer HB_CAP_TOKEN (runs.cap_token_hash)"| ORCH
    CLI <-->|"hb fetch / authz-matrix / replay"| GW
    CLI <-->|"hb browse"| BROWSE
    BROWSE -->|"Local Scope Proxy"| GW
    SESS --> GW
    GW -->|"Direct Host SQLite WAL Writes"| DB
```

### 1.1 Realistic Laptop RAM Budget, `zram` & Arch Linux Checklist

Running **pure-Python `intake.py`** (no HuntDeck Docker daemon) keeps Phases 1–2 lean on Windows (`~5.5–7.5 GB` active baseline) and ~4.3–6.3 GB on Arch Linux; bringing **self-hosted HuntDeck Docker (`mem_limit: 512m`) back in Phase 3** yields **~4.8–6.8 GB** active baseline with Daemon/Zeron `zgx` (`~1.0–1.2 GB`) + `droid daemon` (`~0.8–1.2 GB`) + `opencode browse` Chromium (`~1.5–2.2 GB`) + `hackbot` (`~0.3–0.5 GB`) + HuntDeck (`512m`), still leaving **~9–11 GB** free physical RAM.

Arch Linux operational guardrails before Phase 3 cutover:
- **Mandatory 8 GB `zram`:** `systemd-zram-generator` (`zstd`, higher priority than 16 GB swap).
- **Arch Binary Prerequisites verified in `daemon-v2`:** Export **`DROID_EXECUTABLE`** inside `systemd --user` (`apps/zgx/src/daemon_identity.rs:88-90` returns `None` for `packaged_droid` when `not(windows)`), and install **`lsof`** (`pacman -S lsof`, called by `crates/harness/src/droid/daemon_process.rs:46`).
- **Three Resource-Class Semaphores + `systemd` cgroup v2 Caps:**

| Resource Class | Workloads | Concurrency Cap | Memory & CPU Guard |
| :--- | :--- | :---: | :--- |
| **`light_io`** | Intake, `var/twins/` line diffs, `hb slice` extraction, `hb sweep` (captured-flow ID swap), `ast-grep`, `ripgrep`, LLM turns | **3–4 concurrent** | Lightweight (< 150 MB each); `semgrep` **excluded** |
| **`browser`** | Browser A `hunt-browser` tabs, `hb js unlock-flags`, non-CAPTCHA self-signup | **2 concurrent tabs** | Shared browser process; idle tabs reaped |
| **`heavy_compute`** | **`semgrep`** (1.5–2 GB OCaml/Python spikes), `cargo test`, `go test`, `pytest`, Docker local repros | **Strictly 1 concurrent** | Arch `systemd` slice: `MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%` |

---

## 2. Layer 2 — Codebase-Verified Platform Architecture (`hackbot` + Minimal `daemon-v2` Fix)

### 2.1 Single `hackbot` Service, 7-Table `hunt.sqlite` `WAL`, Flat `var/twins/` & `HB_URL` Auth

- **One Python Package (`hackbot`):** Clean modules (`gateway`, `store`, `intake`, `slicer`, `orchestrator`, `gate`, `pack`, `hb`) built and tested ~90% on Windows before moving seamlessly to Arch Linux (`systemd --user`).
- **Lean 7-Table SQLite `WAL` Database (`hunt.sqlite`) + `events.jsonl` + Flat `var/twins/`:**
  - `hunt.sqlite` (`pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` w/ FTS5 + JSONB) keeps **7 canonical tables**: `targets`, **`runs`** (storing `cap_token_hash`, `token_scope [hunter|falsifier]`, `scoped_claim_id`, `chat_id`, `status` for O(1) crash-safe `HB_CAP_TOKEN` auth and reboot recovery), `sessions`, `observations` (referencing `var/flows/<id>.json` + lightweight `entities_json`), `facts` (FTS5 auto-rendered as every run's `<= 50`-line Target Brief), `hypotheses` (absorbing `dead_ends` via `status IN ('queued','running','claimed','dead_end','blocked')` + `slice_spec_json` + `blocker_reason`), and `claims`.
  - Append-only **`var/logs/events.jsonl`** records `model_telemetry`, `executive_decisions`, `denials`, and run metrics without lock contention.
  - Persistent disk-backed **`var/twins/<program>/` manifests** (`routes.txt`, `graphql_ops.txt`, `flags.txt`, `sinks.txt`) compute exact line diffs (`new_lines - old_lines`) immune to JS minifier symbol churn without multi-GB SQLite AST bloat.
- **Cross-Platform `HB_URL` + Per-Run `HB_CAP_TOKEN`:** Listeners switch cleanly via `httpx`: **`http://127.0.0.1:27777`** on Windows (Phases 1–2) and **`unix:///run/hackbot/hb.sock`** on Arch (Phase 3+). Every run presents **`HB_CAP_TOKEN`**, validated in O(1) against **`runs.cap_token_hash`** (Falsifiers receive a strictly read/replay-only token scoped to `runs.scoped_claim_id`). Host `0600` `hunt.sqlite*` files stay invisible inside Arch `bwrap`.
- **Daemon Engine IPC (`ZERON_IPC_PORT`, default `27690`) & Read-Only GFM Finding Chats:** `apps/zgx/src/daemon_identity.rs:24-35, 67-78` puts packaged Daemon on **`ENGINE_PORT = 27690`** and `~/.daemon/ipc-token` (Windows: `%LOCALAPPDATA%\Daemon`). Whenever Brake 2 returns `STAGE`, `hackbot` opens one dedicated **non-blocking Read-Only Zeron chat** (`[FINDING][HIGH] <program>: <title>`) containing crisp GFM Markdown, CVSS/CWE, Executed-vs-Traced honesty table, duplicate clearance, patch judgment, and clickable `file://` links to `submission.md` + Evidence Bundle. Zero UI deadlocks; operator uses `/stage <claim_id>`, `/reject <claim_id> <reason>`, `/more-proof <claim_id>`, `/promote <target_id>`, `/panic`, or `/status`.

### 2.2 Codebase-Verified `daemon-v2` Status: Primitives Ready + Keep Workstreams (`workstream_launch.rs` Fix)

Direct inspection of `daemon-v2` confirmed:
1. **TypeScript Primitives ALREADY Implemented:** `resolveEffectiveSkills.ts:43-64` (`allowedSkills`), `spawn-agent.ts:96-395` (`AgentLaunchOptions`), and `crates/harness/src/droid/session.rs:553-561` (`DROID_SESSION_OPTION`).
2. **Keep Droid Workstreams (`Deep Hunt`) via ONE Small Rust Patch:** Routine Conveyor scans run via `create_chat` + `DROID_SESSION_OPTION`. Whenever `Neon` (directly or via **Post-Run Neon Review**) or `/promote` promotes a rich target to **Deep Hunt**, Hackbot keeps full Droid Workstreams (`Ledger` + `Shared Folders` + `SpawnAgent` multi-agent live collaboration across Lead and 1–3 disjoint Specialists). Patch `crates/harness/src/droid/workstream_launch.rs:94-113` so `launch_workstream` honors per-chat autonomy from `launch.config` (instead of defaulting globally to `Autonomy::Off`) and forwards `DROID_SESSION_OPTION` (`allowedSkills`, `droidShieldEnabled: false`, explicit internal `*-cli` `restrictToolIds`).
3. **Internal `*-cli` Tool IDs & Low-Overhead Monitoring:** `droid/src/exec/streamingJsonRpcExecRunner.ts:3618` treats `restrictToolIds: []` as **unrestricted (fail-open)**. Restricted sessions pass explicit internal IDs verified in `@factory/droid-core/tools/definitions/cli/*` (`read-cli`, `execute-cli`, `grep_tool_cli`, `glob-search-cli`, `ls-cli`, `create-cli`, `edit-cli`; omitting `task-cli` when subagent delegation is disallowed). Keep `DirectOnly` + `droidShieldEnabled: false` + pure-JSON `--json` `hb` CLI outputs (`execute-cli.ts:416, 784-790, 1156-1165`). Monitor turn/flow stalls externally in `hackbot.orchestrator` instead of forking `PostToolUse` hooks on every `Read`/`Grep`; allow `hb hyp close --status blocked --reason ...` in `Stop`.

### 2.3 Full Basic Hackbot First (Role-Agnostic) → `Post-Run Neon Review` → Single-Model Conveyor Eval #2 LAST

Offline tooling (**`Haiku 5.5`**, Matt Pocock `retro`, `eval-hillclimb`) stays outside live hunting. Live runtime separates clean responsibilities:

1. **Tier 1 — `workhorse_pool` (Built Fully Role-Agnostic First; No Per-Model Role Config Before Eval #2):**
   - Build the entire Hackbot stack (all 5 skills, all tools, `hb slice`, `hb sweep`, `hb replay --set`, Brake 1, Conveyor mode, Workstreams) **without hardcoding model roles** (`scout`/`prover`/model drops). Every candidate model (`DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo-V2.6-Flash`) runs identically inside Conveyor mode with external orchestrator stall monitoring.
   - **Single-Model Conveyor Eval #2 (Phase 4):** Test **each candidate model one at a time solo in Conveyor mode** inside the full Hackbot setup (zero multi-model role mixing, zero per-model role config) across `Arc (S1, M2)` + curated real targets + hardened decoys, and **compare Eval #2 directly side-by-side against Eval #1** (raw unguided model vs. full Hackbot harness). **Only after** that comparison do we assign permanent roles and populate the Domain-Specialist Model Routing Table (`SpawnAgent` `model?`).
2. **Tier 2 — `Executive Gate / Frontier Brain` (`Neon` + Opposite-Family `Opus 4.8`):**
   - **`Gemini 4 Neon` (`agy` via Daemon IPC)** + **`Opus 4.8` via Zeron's Droid harness (`custom:claude-plan-opus-4-8`, NOT Claude Code CLI, using its verified `CLAUDE_CODE_ENTRYPOINT=daemon` relay and `isUsingOverage` guard)** handle:
     - Up-front scope sign-off, Target routing/promotion, and **`hb slice`** generation;
     - Automatic **`Post-Run Neon Review` (`POST_RUN_REVIEW`)** whenever a fresh or high-EV Conveyor run ends with **0 claims passing Brake 1** (sending a `<= 40`-line digest to return `PROMOTE_WORKSTREAM`, `DISPATCH_SLICE`, or `ARCHIVE`);
     - **Opposite-Frontier-Family Clean-Room Falsification** (`Opus 4.8` for High/Critical AND any `Neon`-authored claim; `Neon` for workhorse Low/Medium claims).

### 2.4 Dual Execution Modes, Kept Workstreams, `Post-Run Neon Review` & `stateDiagram-v2`

```mermaid
stateDiagram-v2
    [*] --> INTAKE: "intake.py (P1-P2) / HuntDeck P3+ / CT / JS / Git Signal"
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
    SWEEP_SLICE --> CONVEYOR: "hb sweep (ID Swap) + Neon hb slice Populate Hypotheses"
    CONVEYOR --> CHAIN_PASS: "Valid Low/Info Primitive"
    CHAIN_PASS --> MECHANICAL_GATE: "Chained Claim"
    CONVEYOR --> MECHANICAL_GATE: "Claim Submitted"
    CONVEYOR --> POST_RUN_REVIEW: "0 Claims Pass Brake 1 (Fresh / High-Value)"
    POST_RUN_REVIEW --> DEEP_HUNT: "Neon Orders Promote Workstream"
    POST_RUN_REVIEW --> CONVEYOR: "Neon Queues 1 Follow-Up Slice"
    POST_RUN_REVIEW --> DEAD_END: "Neon Confirms Archive"
    DEEP_HUNT --> MECHANICAL_GATE: "Workstream + Ledger + Shared Folders Submits Claim"
    MECHANICAL_GATE --> CONVEYOR: "Brake 1 Fail - Auto Feedback Max 2"
    MECHANICAL_GATE --> CLEAN_ROOM_FALSIFY: "Brake 1 Pass (0 Tokens)"
    CLEAN_ROOM_FALSIFY --> NEEDS_CLARIFICATION: "1 Optional Question to Hunter (State/Nonce)"
    NEEDS_CLARIFICATION --> CLEAN_ROOM_FALSIFY: "Hunter Re-Verifies or Refreshes"
    CLEAN_ROOM_FALSIFY --> DEAD_END: "REJECT (Logged as Ratchet Note)"
    CLEAN_ROOM_FALSIFY --> FINDING_CHAT: "STAGE (Opposite-Family Verified Finding)"
    FINDING_CHAT --> [*]: "/stage -> Trusted Host CDP browse handoff -> Human Submit"
```

---

## 3. Layer 3 — OSS/Hybrid Freshness, Direct `bwrap`, Host Chrome CDP, `hb slice`, Hybrid FK Grafting & 5 Skills

### 3.1 Accurate `signal_bootstrap` vs. `bounty_ev`, `intake.py` First & HuntDeck Phase 3

$$\text{Signal} = \frac{7 \times \text{Resolved} + 0 \times \text{Informative} + (-5) \times \text{N/A}}{\text{Resolved} + \text{Informative} + \text{N/A}}$$

- **`signal_bootstrap` (ACTIVE FIRST until H1 Signal >= 3.0):** Prioritizes **Open-Source / Hybrid HackerOne + Bugcrowd programs** (> 90% response efficiency, < 3-day triage, zero CAPTCHAs/IP blocks), enforces deterministic **Medium+ security impact** verified by local/live Tight Loops + `file:line` patches, and bans Low/Info/accepted-risk noise until 3 clean `Resolved` reports clear Signal >= 3.0.
- **`bounty_ev` (DEFAULT ONCE Signal >= 3.0):** Drops \$0/VDP targets and optimizes for unique payout + Project-Zero Variant Sweeps.
- **Pure-Python `intake.py` (Phases 1–2) → HuntDeck Docker `512m` Returning (Phase 3):** Phases 1–2 run `intake.py` (`bounty-targets-data`, public H1/Bugcrowd scopes, GHSA, 5-min CT/JS-`ETag`/Git watchers; `0 MB` Docker RAM) diffing sorted `var/twins/<program>/*.txt` manifests within 60 seconds. **In Phase 3 on Arch Linux, self-hosted HuntDeck Docker (`mem_limit: 512m`) returns** to enable private-invite tracking and full historical `/api/v1/disclosed` duplicate matching.

### 3.2 Direct `bwrap` Airgap (Fixing Droid P0 Leaks), `HB_URL`/`HB_CAP_TOKEN`, Test Session Store & Host Chrome CDP

- **Why Direct `bwrap` Replaces Droid `DroidSandboxManager` on Arch:** Verified in `daemon-v2`, `DroidSandboxManager.ts:70-97, 1279-1286` unconditionally injects **23** `DEFAULT_FACTORY_DOMAINS` (`*.factory.ai`, `*.workos.com`), `getProxyEnv()` (`lines 803-817`) injects `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` triggering 60s `DOMAIN_PROMPT_TIMEOUT_MS` hangs (`SandboxPermissionPrompt.ts:673`), and `SandboxService` (`entrypoints/daemon/run.ts:628-638`) is a process-wide singleton breaking normal `zgx` coding sessions. Therefore:
  - **Windows Dev (Phases 1–2):** Workers talk to `hackbot.gateway` on **`http://127.0.0.1:27777`** with bearer **`HB_CAP_TOKEN`**.
  - **Arch Linux Live (Phase 3+):** Hackbot wraps each worker inside a direct **15-line `bwrap --unshare-net` launcher** (clears proxy env vars, mounts `/run/hackbot/hb.sock` + worker `cwd`, hides `0600` `hunt.sqlite*`, `~/.daemon/ipc-token`, `~/.factory`, Host Chrome CDP socket/profile, and sibling transcripts)—guaranteeing instant kernel `ENETUNREACH` with zero global `zgx` impact.
- **Host `hackbot.gateway` (`curl_cffi` `chrome131` + Browser A `cf_clearance` Fallback):** Validates `HB_CAP_TOKEN` against `runs.cap_token_hash`, enforces `Approved Scope`, blocks RFC1918/metadata/SNI mismatches, enforces **< 1–2 RPS** jittered caps + WAF/429 breakers, optionally injects `sessions` actor headers (`--actor user_a`), dials upstream natively via `curl_cffi` `chrome131` (delegating `cf_clearance`-drifted sites to Browser A `hb browse execute`), extracts lightweight IDs into `observations.entities_json`, and writes to `hunt.sqlite`.
- **Simple Test Session Store + Dual-Paired Agent-Driven Chrome via CDP (`@opencode/browse`):**
  - Disposable test accounts (`user_a`, `user_b`, `admin`) live in `sessions` (`hb session list|get|set`) and are scrubbed on export by `hb pack`.
  - **Browser A (`hunt-browser`):** Dedicated hunting Chromium (`--proxy-server` + `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`), driven by hunting agents via `hb browse`.
  - **Browser B (Host Chrome via CDP — Trusted Host Helper Agent ONLY, NEVER Hunting Agents):** Only the trusted host helper agent drives Host Chrome adaptively via CDP (`@opencode/browse`) for Brake 3 **`Stage Draft` + `browse handoff`** (human clicks **Submit**) and host-only **`hb otp read`** (dedicated bounty Gmail profile recommended; optional headless `imaplib` remains available without replacing CDP). CAPTCHA/card/SMS/manual-sales targets auto-drop cleanly.
- **Pure-JSON `--json` `hb` CLI (`DirectOnly`):** `hb scope show`, `hb budget`, `hb fact add|list`, `hb dup-check`, `hb slice build|list`, `hb sweep`, `hb fetch`, `hb authz-matrix`, `hb replay --actor user_b --set ...`, `hb soft404`, `hb race`, `hb browse <verb>`, `hb session list|get|set`, `hb otp read`, `hb js map|diff|unlock-flags`, `hb hyp new|close`, `hb claim submit`, `hb pack <finding_id>`.

### 3.3 `hb slice`, Hybrid Foreign-Key Grafting (`hb sweep` ID Swap + LLM `hb replay --set`) & 5 Lean v1 Skills

1. **`hb slice` (Model-Agnostic Micro-Scope Adversarial Slicer):** Extracts **500–2,500 LOC (3–10 file)** slices around **(a) Trust-Boundary Crossings** (bidirectional dataflow checks on read/decrypt AND write/wrap/attest) and **(b) Destructive State-Mutation Backward Slices** (from wipes/resets/key-wraps backward across *all* callers including internal fault/restart paths like `Decision::Failure -> Msg::RestartHeight`), stripping or flagging `"safe because..."` comments as **Comment-Skeptic hypotheses to falsify**, embedding bug-bounty rules + upstream-pin guardrails (`malachite-v0.8.0` vs pinned `malachite`), and requiring runnable **Tight Loops**.
2. **Hybrid Foreign-Key Grafting (`hb sweep` Captured-Flow ID Swap + LLM `hb replay --set`):** Drops the multi-month 0-turn JSON schema-guessing generator while keeping **both** pragmatic layers cleanly:
   - **Deterministic `hb sweep` Captured-Flow ID Swap (~60 lines, 0 LLM turns):** Replays captured multi-actor flows (`hb authz-matrix`, `soft404`, CORS, `hb js unlock-flags`) AND automatically swaps `UserA`'s recorded IDs from `observations.entities_json` into `UserB`'s **already-valid** captured write requests whenever field names and types match cleanly—sweeping dozens of endpoints before any agent starts.
   - **LLM-Driven `hb replay <flow_id> --actor user_b --set json.path=val`:** On complex nested write/clone/webhook/export payloads where field names differ or multi-step state matters, hunting agents inspect `observations.entities_json` and execute surgical FK substitutions.
3. **Five Lean v1 Runtime Skills (`writing-for-agents` Style):** `bb-recon`, `bb-web-authz`, `bb-client-browser`, **`bb-whitebox`** (enforcing `hb slice`, bidirectional dataflow, comment-skeptic lens, upstream-pin guardrails, and executable local tests over version-diff chasing), and **`bb-falsify`** (Mobile & Native RCE deferred to v2).

---

## 4. Three-Brake Anti-Slop Verification Contract

1. **Brake 1 — Mechanical Gate (0 Tokens, Pure Python/SQLite):** Verifies live Approved Scope; SHA-256 hashes & credential/path redaction; real `observations.flow_id`s; verbatim `file:line` citations at pinned commit SHAs; clean-tree diff provenance; assigned `hypotheses` closure; distinct Negative Control execution; non-bare OAST impact proof; and live H1/Bugcrowd/GHSA/`facts` (plus Phase 3 HuntDeck `/api/v1/disclosed`) duplicate clearance.
2. **Brake 2 — Single-Step Opposite-Frontier-Family Clean-Room Falsifier:** Brake 1 passes only ~1–5 real candidates/day. Spawn **1 Clean-Room Falsifier** (`/tmp/hb-falsify-<claim_id>`, `allowedSkills: ["bb-falsify"]`, read/replay-only `HB_CAP_TOKEN` scoped strictly to `<claim_id>`) using **opposite frontier family**: **`Opus 4.8` (`custom:claude-plan-opus-4-8`)** verifies **all High/Critical claims AND any claim directly authored by `Neon`**; **`Gemini 4 Neon`** verifies workhorse Low/Medium claims. Directly runs `repro_cmd` and the Negative Control, verifies upstream/vendor doc exclusions and *"judged by its patch"*, and outputs `STAGE`, `REJECT(ratchet_note)`, or at most one optional **`NEEDS_CLARIFICATION(question)`** turn back to the hunter.
3. **Brake 3 — Read-Only GFM Finding Chat & Trusted Host Chrome CDP `Stage Draft`:** `hb pack` writes verified `submission.md` + Proof Bundle and opens one dedicated non-blocking Zeron chat (`[FINDING][HIGH] ...`). Operator runs `/stage <claim_id>` → trusted host helper drives Host Chrome via CDP (`@opencode/browse` + `browse handoff`) so human inspects and clicks **Submit** (or `/reject <claim_id> <reason>` feeding offline `Haiku 5.5` + `retro` Ratchets).

---

## 5. Build, Gate & Evaluation Roadmap (Full Hackbot First → Single-Model Eval #2 vs. Eval #1 LAST)

1. **Phase 1 — Windows Cross-Platform Core, `hb slice` & `Arc (S1, M2)` Blind Recall Gate:** Build `hackbot` Python core on Windows (`gateway` on `http://127.0.0.1:27777` + `HB_CAP_TOKEN`, **7-table** `hunt.sqlite` `WAL` w/ `runs` + `events.jsonl` + flat `var/twins/`), `hb` CLI, Mechanical Gate, **`hb slice`**, **`bb-whitebox`**, and Conveyor RPC runner (`DirectOnly`, explicit `*-cli` `restrictToolIds`, `droidShieldEnabled: false`); **verify blinded recall on `Arc (S1, M2)` on Windows before building live web/intake layers**.
2. **Phase 2 — Full Role-Agnostic Pipeline (`Post-Run Neon Review`, `hb sweep` ID Swap, Kept Workstreams, CDP `Stage Draft`, Finding Chats):** Add pure-Python `intake.py` (OSS/Hybrid H1+Bugcrowd priority + 5-min watchers), `hb sweep` (**deterministic captured-flow ID swap** + `hb authz-matrix` + `hb js unlock-flags`) + `hb replay --set` (`entities_json`), external stall monitor, Browser A (`hunt-browser` via `hb browse`), trusted Host Chrome CDP (`Stage Draft` `browse handoff` + `hb otp read` w/ optional headless `imaplib`), automatic **`Post-Run Neon Review` (0 Brake-1-passing claims)**, opposite-family 1-step Clean-Room Falsifier (`Opus 4.8` / `Neon`), Read-Only GFM Finding Chats, and **1 tiny Rust patch in `crates/harness/src/droid/workstream_launch.rs:94-113` keeping Droid Workstreams (`Deep Hunt`)**.
3. **Phase 3 — Barebones Arch Cutover, HuntDeck Docker (`512m`) & Throttled Live Hunting (`signal_bootstrap` → `bounty_ev`):** Install Arch Linux + **8 GB `zram`** + `systemd` `heavy_compute` slice + export `DROID_EXECUTABLE` + install `lsof` + switch `HB_URL` to `unix:///run/hackbot/hb.sock` w/ direct **15-line `bwrap --unshare-net`** launcher + bring back **HuntDeck Docker (`512m`)** for private invites & full `/api/v1/disclosed` dedup; clear 3 clean `Resolved` OSS/Hybrid H1 reports (`signal_bootstrap`, Signal >= 3.0), then flip to `bounty_ev`.
4. **Phase 4 (LAST) — Single-Model Conveyor Eval #2 vs. Eval #1 Comparison & Model Specialization:** Run **`eval-hillclimb` + `Haiku 5.5` transcript mining + Matt Pocock `retro` inside the complete finished Hackbot setup (all 5 skills, all tools, `hb slice`, `hb sweep`, `hb replay --set`, Brake 1, Conveyor mode)** testing **each candidate model ONE AT A TIME solo in Conveyor mode with zero per-model role config** across `Arc (S1, M2)` + curated real targets + **3–4 hardened decoys** (`0` decoy FPs allowed). **Compare Eval #2 directly side-by-side against Eval #1** first, then finalize per-model role assignments (`scout`/`prover`/specialist/drop) and populate the Domain-Specialist Model Routing Table (`SpawnAgent` `model?`) + permanent Ratchets.
