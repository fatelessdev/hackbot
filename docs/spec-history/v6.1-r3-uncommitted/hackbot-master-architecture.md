# Hackbot Master Architecture — v6 Final

> **Status:** **Hackbot v6 Final** (Frozen Specification — Unanimous 3-Way Consensus: Operator + `neon-v6` + `carbon-v6`)  
> **Target Runtime:** Barebones Arch Linux (`16 GB` RAM + the distro's own swap settings), `/run/hackbot/hb.sock` (`0600`), Zeron `daemon-v2`, Zeron Desktop (`zgx`) & Mobile App  
> **Terminology Policy:** Unified direct bug-bounty and security-testing prompts shared identically across `Opus 4.8` (clean Droid relay execution) and the Chinese models (`glm-5.3`, `DeepSeek`, `Muse`, `MiMo`), adjusted only if a live run actually hits a safety classifier.

---

## 1. System Topology & Control Flow

Hackbot separates **orchestration & privileged host I/O** (trusted host Python control plane + `hackbot.gateway`) from **sandboxes where model agents reason and verify** (`daemon-v2` sessions under `sandboxProfile: "hackbot-airgap"`). All out-of-sandbox network, browser, storage, and drafting operations traverse `/run/hackbot/hb.sock` under per-run capability tokens (`runs.cap_token_hash`).

```mermaid
flowchart TB
    OP["Operator: Zeron Desktop (zgx), Mobile App, Discord"] --> HQ["Hackbot HQ: SidebarSectionChange + Phase 3 hackbot-hq Plugin"]
    HQ --> CTRL["Host Control Plane (IntakeAdapter, Scheduler, Watchdog)"]
    INTAKE["Intake Feeds (H1, Bugcrowd, Intigriti, Web3, OSS)"] --> CTRL
    CTRL --> DB[("SQLite 9 Tables + facts_fts + 3 Flat Sidecars")]
    CTRL -->|"Pointer Envelope + Target Brief (<= 50 lines)"| DAEMON["Zeron daemon-v2 (workstream_launch.rs + sandboxProfile: hackbot-airgap)"]
    DAEMON -->|"bwrap --unshare-all + Default-Deny restrictToolIds"| AGENT["Model Session (Hunter / Deep Swarm / Clean-Room Falsifier)"]
    AGENT -->|"AF_UNIX /run/hackbot/hb.sock + HB_CAP_TOKEN"| GW["hackbot.gateway (Scope + <= 0.8 RPS + WAF Freeze)"]
    GW -->|"hb slice v2 / hb sweep / hb replay"| TGT_CODE["SurfaceRunner Phase 1: Code, OSS & Web3 (cargo, go, pytest, forge)"]
    GW -->|"hb browse actor (Host CDP Fetch.enable)"| BROWSER["Host @opencode/browse (Phase 2 Multi-Actor SaaS)"]
    AGENT -->|"Claim + Evidence Bundle"| B1["Brake 1: Mechanical Gate (gate.py - Repro + Neg Control)"]
    B1 -->|"Pass + bundle_sha256"| B2["Brake 2: Opposite-Family Clean-Room Falsifier (Opus 4.8 / Neon)"]
    B2 -->|"STAGE / 1x NEEDS_CLARIFICATION"| HQ
    HQ -->|"Human Click OR 10m Neon FINAL_SUBMIT_GATE"| CHROME["Dedicated Host Bounty Chrome (bounty-chrome CDP Fill / Submit)"]
```

### 4-Lane Execution & Escalation State Machine (Every IF / THEN Gate)

```mermaid
flowchart TD
    S0["Stage 0 Prep (Deterministic): intake, scope, hb slice v2, hb sweep"] -->|"New target ready"| CHK_FRESH{"Fresh 0-48h High-EV Drop?"}
    CHK_FRESH -->|"Yes (> 3 slices)"| PAR["T+0 3-Way Split: deep_swarm (1-2 hardest) + fast_pass (quick) + Conveyor (other slices)"]
    PAR -->|"fast_pass sets fast_pass_done=1 & returns slice"| CONV["Conveyor Thoroughly Re-Checks ALL Non-Swarm Slices (incl. fast_pass_done=1)"]
    CHK_FRESH -->|"Standard target (or <= 3 slices)"| FP["Run fast_pass AI Pass (5-10m TTL; Never Closes Slice)"]
    FP -->|"Catches Bug"| FP_HIT["Push to 3 Brakes + Lock dedup_fingerprint + Run 1x <= 3m Twin Check"]
    FP -->|"Sets fast_pass_done=1 (miss or hit)"| CONV
    FP_HIT --> CONV
    CONV --> REV_CHK{"Conveyor Done: 0 Claims Passed Brake 1?"}
    CONV --> REV_CHK{"Conveyor Done: 0 Claims Passed Brake 1?"}
    REV_CHK -->|"Yes (Fresh / High-EV)"| NEON_REV["POST_RUN_REVIEW (Neon via agy) Reads All Traces"]
    NEON_REV -->|"PROMOTE_WORKSTREAM"| SWARM["deep_swarm Lead + <= 3 Subagents (Inherits Brief, Claims, Dead-Ends, Observations)"]
    NEON_REV -->|"DISPATCH_SLICE"| CONV_1["Queue 1 Sharper Slice for Targeted Conveyor Follow-Up"]
    NEON_REV -->|"ARCHIVE"| DONE["Park Target"]
    REV_CHK -->|"Claims Found & Chainable Low/Med?"| CHAIN{"Optional Paid Chain Escalation?"}
    CHAIN -->|"Yes"| SWARM
    CHAIN -->|"No"| DONE
```

### Claim Verification Lifecycle (The 3 Brakes + 10-Min `FINAL_SUBMIT_GATE`)

```mermaid
stateDiagram-v2
    [*] --> QueuedHypothesis: Intake / slice / sweep / post_run_review
    QueuedHypothesis --> RunningHunter: Pointer Envelope + hunter token
    RunningHunter --> DeadEnd: Attempt hashes exhausted / no repro
    RunningHunter --> ClaimSubmitted: Precommitted bar met + Bundle sealed
    ClaimSubmitted --> Brake1Failed: gate.py failure (repro, neg_control, scope, dedup)
    Brake1Failed --> RunningHunter: Return actionable failure note
    ClaimSubmitted --> Brake2BlindReview: scope=falsifier locked to scoped_claim_id
    Brake2BlindReview --> NeedsClarification: <= 1 bounded clarification_q
    NeedsClarification --> Brake2BlindReview: clarification_a attached
    Brake2BlindReview --> RejectedByFalsifier: REJECT + ratchet_note
    Brake2BlindReview --> StagedForHuman: STAGE -> Hackbot HQ + Start 10m Timer
    StagedForHuman --> SubmittedManual: Operator replies < 10m -> Fill & User Clicks
    StagedForHuman --> HumanDismissed: Operator declines / holds
    StagedForHuman --> NeonFinalGate: No Operator Reply at 10m -> Neon FINAL_SUBMIT_GATE
    NeonFinalGate --> StagedForHuman: HOLD or REJECT (two models split, ADR-0009)
    NeonFinalGate --> CaptchaPaused: CAPTCHA / 2FA / Login Expired -> Ping Phone
    NeonFinalGate --> AutoSubmittedNeon: SUBMIT_APPROVED -> Fill & Submit in bounty-chrome
```

---

## 2. Arch-Native Runtime, Intake & Campaign Modes

- **Barebones Arch Linux Production Target:** `hackbot.gateway` listens exclusively on `0600` `AF_UNIX` socket `/run/hackbot/hb.sock`. Zero Windows daemon or loopback TCP plumbing is carried in production modules. Before formatting and switching to Arch, fast non-destructive offline checks (`pytest`, `daemon-v2` Rust/TypeScript builds & checks, and one offline `hb slice` dry-run on `Arc (S1, M2)`) validate core logic on Windows without touching host runtime assumptions.
- **Arch Service Environment:**
  - `apps/zgx/src/daemon_identity.rs:35, 88-90` defines `ENGINE_PORT = 27690` and returns `None` for `packaged_droid` outside Windows, so systemd/launcher units MUST export `DROID_EXECUTABLE`.
  - `crates/harness/src/droid/daemon_process.rs:46` invokes `lsof -ti tcp:{port} -sTCP:LISTEN`, making `lsof` a required Arch host package alongside `bubblewrap` (`bwrap`).
- **Pluggable `IntakeAdapter`:** Normalizes `hackerone`, `bugcrowd`, `intigriti`, `web3` (Immunefi/contracts), and `oss` program feeds into `programs` and `targets` directly in Python/SQLite—zero Docker container stacks needed.
- **Two-Stage `campaign_mode` & Signal 3.0 Protection:**
  - **`signal_bootstrap`:** Filters `programs.signal_gated = 0` while platform Signal calculates, targeting 3 fast-triaging mid-tier or freshly updated `\$0` VDPs with strict Medium+ authorization or data-integrity impact.
  - **`bounty_ev`:** Ranks paid targets (`hackerone`, `bugcrowd`, `intigriti`, `web3`) by `freshness_tier`, `shared_code_family` twin leverage, and payout responsiveness. Its bar is the program's own minimum severity, Low+ by default: a valid Low is resolved and paid (Operator, 2026-11-25); the 3 Brakes still require real proof and impact. Medium+ stays for `signal_bootstrap` only.

$$\text{Signal} = \frac{7 \times \text{Resolved} + 0 \times \text{Informative} + (-5) \times \text{N/A}}{\text{Resolved} + \text{Informative} + \text{N/A}}$$

  Note: `Duplicate` is excluded from Signal computation while still consuming triage and trial capacity. Because `N/A` heavily penalizes Signal (`-5`), **both** `signal_bootstrap` VDPs and paid targets flow through identical 3-Brake gating.

---

## 3. Shared `SurfaceRunner` Across Phases 1 & 2

- **Phase 1 — White-Box Code, OSS & Web3 (`code`, `web3`):** Runs offline test, replay, and symbolic/unit harness commands (`cargo test`, `go test`, `pytest`, `forge test`) inside `bwrap` workspaces: hunters on `code`/`web3` have internet for dependencies and tools and fill their program's cache at `/opt/hb-cache`; Brake 1 runs offline on that cache through a throwaway overlay; host tools are read-only at `/opt/hb-tools`; nothing of the Operator's home is mounted (`hackbot-implementation-spec.md` §3.7, ADR-0011).
- **Phase 2 — Live Multi-Account Web SaaS (`web`):** Drives live multi-actor browser and HTTP workflows (`user_a`, `user_b`, `admin`) over `hb browse`, `hb sweep`, and `hb replay --set` through `hackbot.gateway`.
- **Single Core Contract:** Both `code`/`web3` and `web` targets share one `programs`/`targets`/`runs` lifecycle, one `9+3` SQLite data model, one Gateway policy boundary, and one non-exempt 3-Brake pipeline.

---

## 4. Per-Session Sandbox (`daemon-v2` 1:1 Specification)

To isolate autonomous security sessions cleanly without impairing normal software engineering in `zgx` (Option A, `0` extra RAM), `daemon-v2` implements an opt-in session profile:

1. **Per-Session `"hackbot-airgap"` Overlays (`run.ts:628-638` bypass):** Because `droid/src/entrypoints/daemon/run.ts:628-638` initializes `SandboxService` process-wide from global settings, sessions flagged `sandboxProfile: "hackbot-airgap"` apply session-scoped `denyRead` (`~/.daemon` including `ipc-token`, `~/.local/share/hackbot` including `bounty-chrome` & `hunt.sqlite*`, `~/hackbot/var`, `~/.factory`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config`, credential dotfiles, and unrelated runs' directories) and `denyWrite` (everything outside the run's assigned workspace) directly to in-process `Read`, `Grep`, `Glob`, and `Edit` executors.
2. **Default-Deny Positive Tool Allowlist (`restrictToolIds`) & `mcpServers: {}`:** `streamingJsonRpcExecRunner.ts:3605-3640` fails open when both `disabledToolIds` and `restrictToolIds` are empty (`line 3618`), and `resolveToolSelection.ts:539-548` enforces `restrictToolIds` as a **pure intersection**. Hackbot forces `mcpServers: {}` and populates `restrictToolIds` cleanly in 3 conditional tiers from verified `@factory/droid-core` IDs:
   - *Base CLI (12 IDs):* `["read-cli", "edit-cli", "create-cli", "apply-patch-cli", "grep_tool_cli", "glob-search-cli", "ls-cli", "execute-cli", "script-cli", "wait-for-script-cli", "skill", "todo_write"]` (`readCli.ts:19`, `editCli.ts:23`, `createCli.ts:16`, `applyPatchCli.ts:17`, `grepSearchCli.ts:11`, `globSearchCli.ts:33`, `lsCli.ts:15`, `constants.ts:55, 75-92`, `skillCli.ts:15`, `todoWrite.ts:22`).
   - *Subagent tier (`runs.allow_subagents = 1`):* appends `["task-cli", "task-output-cli", "task-stop-cli"]` (`taskCli.ts:116`, `taskOutputCli.ts:29`, `taskStopCli.ts:16`).
   - *Workstream (`mission-v2`) tier:* appends `["spawn-agent", "send-message", "list-agents", "interrupt-agent", "create-listener", "archive-agent", "rename-agent"]` (`spawnAgent.ts:15`, `sendMessage.ts:11`, `listAgents.ts:11`, `interruptAgent.ts:14`, `createListener.ts:14`, `archiveAgent.ts:11`, `renameAgent.ts:11`) on Workstream Leads, and `["send-message"]` on Workstream child workers.
   - Excluded by omission: `search_sessions_cli` (`sandboxPreCheck.ts:1110`), automation tools, `propose-workstream`, and interactive `ask-user`.
3. **Hardened Bubblewrap (`Execute` Isolation):** Every spawned command runs inside:
   - `bwrap --unshare-all --die-with-parent --new-session --clearenv --proc /proc --dev /dev --tmpfs /tmp`
   - Neutral read-only toolchain/package cache mounts (`--ro-bind ~/.rustup /opt/hb-cache/rustup --ro-bind ~/.cargo /opt/hb-cache/cargo --ro-bind ~/go/pkg/mod /opt/hb-cache/gomod --ro-bind ~/.foundry /opt/hb-cache/foundry`), `--bind <run_cwd>`, and `--bind /run/hackbot/hb.sock /run/hackbot/hb.sock` (read-write bind is mandatory because Linux `connect()` on `AF_UNIX` requires `W_OK` on the socket inode—read-only bind fails with `EROFS`).
   - Strict environment allowlist passing **only** `PATH`, `HOME=/tmp`, `HB_SOCKET=/run/hackbot/hb.sock`, `HB_CAP_TOKEN`, `RUSTUP_HOME=/opt/hb-cache/rustup`, `CARGO_HOME=/opt/hb-cache/cargo`, `CARGO_NET_OFFLINE=true`, `GOMODCACHE=/opt/hb-cache/gomod`, `GOCACHE=/tmp/go-cache`, `GOPROXY=off`, `FOUNDRY_DIR=/opt/hb-cache/foundry`, and `FOUNDRY_OFFLINE=true` (preventing broken `HOME=/tmp` lookups and hiding the host username).
4. **Workstream Launch & Proxy Hygiene:** Extend `crates/harness/src/droid/workstream_launch.rs:94-113` so launched sessions honor explicit `autonomyLevel`, `DROID_SESSION_OPTION`, `modelId`, `reasoningEffort`, `scriptMode`, and `allowSubagentsInScripts` instead of falling back to global `Off`. Configure `DroidSandboxManager.ts:70-97, 803-817, 1279-1286` and `SandboxPermissionPrompt.ts:673` cleanly so headless runs never stall 60s waiting on interactive domain prompts.

---

## 5. Hybrid Browser A Broker, Raw-ISP Seatbelts, OTP & Dedicated Bounty Chrome

- **Hybrid Browser A Broker (`hb browse <actor> <cmd...>`):**
  - Instead of tunneling raw `CONNECT` traffic (`gateway.py:1049-1078`) or exposing Chromium DevTools port `9222` inside `bwrap` (which breaks under `--unshare-all` and exposes `Network.getAllCookies` / `Fetch.disable`), sandboxed workers invoke `hb browse <actor> <cmd...>` over `/run/hackbot/hb.sock`.
  - Host `hackbot.gateway` translates actions onto `@opencode/browse` via host Chromium CDP while keeping **exclusive host ownership of `Fetch.enable` and `Network.getResponseBody`**, capturing decrypted HTTPS request/response payloads straight into `observations` and gzipped flow files.
- **Raw-ISP Seatbelts & Auto-Signup (`hackbot.gateway`):**
  - Validated per-run `HB_CAP_TOKEN` mapped to `runs.cap_token_hash` (`hunter` vs. `falsifier` locked to `scoped_claim_id`).
  - Scope gate checking immutable `programs.approved_scope_hash`, required safe-harbor headers, and hardcoded wildcard blocks for CDNs, cloud metadata/control planes, and third-party SSO providers.
  - Rate caps: `<= 0.8 RPS` per host (`max_rps`), `<= 2.5 RPS` global across all concurrent runs; automatic 15-minute host freeze on HTTP `429` or WAF challenge signatures + instant Discord ping.
  - Auto-signup gated by `programs.auto_signup_allowed` with a hard ceiling of **`max 2` test accounts per target** using your **real** researcher handle alias (`<handle>+usera@bugcrowdninja.com` / `@wearehackerone.com`, never creating second/throwaway Bugcrowd or H1 accounts). Mullvad WireGuard (`\$5/mo`) is budgeted directly from Bounty #1.
- **OTP & Two-Browser Isolation:**
  - **`imaplib` Throwaway OTP Inbox + 1-Filter Forward:** Fetches verification links/codes from a dedicated throwaway OTP Gmail (`hackbot-otp@gmail.com` via App Password, `<= 40` lines). A single filter on your personal Gmail forwards **only** `to:(*@bugcrowdninja.com OR *@wearehackerone.com)` emails into `hackbot-otp@gmail.com` — keeping personal Gmail completely isolated while preserving real platform attribution and safe harbor (CDP Gmail stays optional backup).
  - **Test Browser vs. `bounty-chrome`:** Untrusted site testing uses ephemeral Browser A sessions (`hb browse`, zero H1/Bugcrowd logins). Dedicated **`bounty-chrome` (`~/.local/share/hackbot/bounty-chrome`)** holds ONLY your real H1, Bugcrowd, and Intigriti sessions for Brake 3 drafting & `FINAL_SUBMIT_GATE` submission — never touching personal Chrome.

---

## 6. Structured Slicing, Orchestration & Memory (`9+3`)

- **Context Slicing (`hb slice v2`) & Swarms (`hb sweep`, `hb replay --set`):**
  - Implements a 2-Tier `hb slice v2` pipeline: Tier 1 generates a concise repo-owner architecture brief banning shallow config-toggle filler (such as `0.0.0.0:10340` defaults), and Tier 2 builds `500–2,500`-LOC trust-boundary slices carrying cross-crate `consumer_stubs`, `var/twins/<program>/{routes,graphql_ops,flags,sinks}.txt`, `var/patterns/*.yaml`, `comment_skeptic_targets`, `upstream_pin_exclusions`, a Trace-the-Consumer pre-PoC filter, deterministic `tight_loop_cmd`, and both `glm-5.3` `2/2` (`Arc (S1, M2)`) mandatory invariant questions (*Selector Provenance* and *Guard-Clearance Contradiction*).
  - `hb sweep` executes systematic multi-actor checks (`user_a`/`user_b`/`admin`, including `sweep_id_swap` driven by `actor_objects`) and `hb replay --set` tests batch inputs deterministically through Gateway seatbelts.
- **Watchdog, 4-Lane Scheduling, `POST_RUN_REVIEW` & Trace-Inheriting `deep_swarm`:**
  - **Watchdog:** Monitors `runs.last_progress_at` and `loop_strike_count`; intervenes on stalls or repetitive loops, triggering **2-Family Racing / Stall-Rotation** to a distinct model family when progress halts, plus clean retry/backoff + Discord notice if `agy` exhausts Google quota.
  - **`fast_pass` -> `conveyor` Scheduling (Deep Coverage on Every Slice):** Every target runs deterministic `Stage 0` (`intake`, `scope`, `hb slice v2`, `hb sweep`) plus an immediate `T+0` `fast_pass` AI sweep (~5–10 min TTL) for low-hanging fruit. **`fast_pass` NEVER marks a `hyp_id` as exhausted (`dead_end`)** — whether it finds a bug or misses, it sets `fast_pass_done = 1`, records exact `claims.dedup_fingerprint` + tested `attempt_hashes_json`, and leaves the slice `'queued'` (after `1` bounded `<= 3`-min Twin sibling check on a hit). On fresh `0–48h` high-EV drops (`> 3` slices), `deep_swarm` takes `1–2` hardest cross-crate slices at `T+0` **alongside** `fast_pass` and `conveyor` (never replacing `conveyor`); on standard targets, `conveyor` starts right after `fast_pass`. In all modes, **`conveyor` thoroughly inspects ALL non-swarm slices — including every `fast_pass_done = 1` slice** — so deeper bugs in the same slice are never skipped.
  - **`POST_RUN_REVIEW`:** Automatically triggers `Neon` via `agy` whenever a fresh or high-EV Conveyor run ends with **`0` claims passing Brake 1**, returning `PROMOTE_WORKSTREAM` (escalate to `deep_swarm`), `DISPATCH_SLICE` (queue **1 sharper newly discovered slice** for 1 targeted Conveyor follow-up pass), or `ARCHIVE`.
  - **`deep_swarm` (Never Starts From Scratch, Never Replaces Conveyor):** Every Lead+Subagent (`<= 3` subagents) team inherits the live `<= 50`-line Target Brief, existing `claims`, `dead_end` hashes, and `observations`/`hb slice`/`var/twins/` traces. Triggered at `T+0` on `1–2` hardest slices of top `0–48h` paid drops alongside `conveyor`, by `POST_RUN_REVIEW` (`PROMOTE_WORKSTREAM`), or optionally on chainable Low/Med finds; bounded by a configurable `deep_swarm` semaphore (initial default `1`, yielding automatically on `heavy_compute` builds, benchmarked live on Arch before scaling up).
- **Canonical `9+3` Data Layer & `Pointer Envelope`:**
  - **9 SQLite Tables:** `programs`, `targets`, `runs`, `sessions`, `observations`, `actor_objects`, `facts` (+ `facts_fts`), `hypotheses`, `claims` (enforcing `claims.dedup_fingerprint UNIQUE` and `hypotheses.attempt_hashes_json`).
  - **3 Flat Sidecars:** `var/logs/events.jsonl`, `var/twins/<program>/*.txt`, `var/patterns/*.yaml`.
  - **Target Brief:** FTS5 query compiling active `facts` into a compact `<= 50`-line brief inside every `Pointer Envelope` dispatch.

---

## 7. Hardened 3 Brakes, `Hackbot HQ` & 4-Phase Rollout

- **Brake 1 (`gate.py`):** Deterministic non-AI Python runner re-executing `repro_cmd` and paired `neg_control_cmd` with **zero exemptions** across `code`, `web`, and `web3`; verifies scope hash, `dedup_fingerprint` uniqueness, `bundle_sha256`, and `precommitted_bar`. Each command runs through `/bin/sh -c` in its own fresh, airgapped bwrap copy of the target's clean source plus the sealed `./bundle` (never the hunter's workspace); a claim passes only if `repro_cmd` exits 0 and `neg_control_cmd` exits non-zero. A command is stopped only when it shows no progress (no output and under 0.2 CPU-seconds) for an idle window (180 s on `code`/`web3`, 60 s on `web`) or passes a last-resort ceiling (60 min, 5 min on `web`), all settings; a stopped command fails the claim. `hb claim submit` refuses empty, identical, or run-folder-path commands at once.
- **Brake 2 (Clean-Room Blind Falsifier — Judge Matrix Deferred to Eval #2):** Structural invariant locked now: **`falsifier_family != builder_family`** via configurable routing map in `config.py` (with `claims.authored_by IN ('workhorse','neon','opus')`). Exact per-severity and per-bug-type judge assignments wait until after **Phase 4 Solo-Conveyor Eval #2**. Runs operate under `token_scope = "falsifier"` isolated strictly to `scoped_claim_id` and sealed bundle files, emitting `STAGE`, `REJECT` (+ `ratchet_note`), or at most `1` bounded `NEEDS_CLARIFICATION` question (`clarification_q` -> `clarification_a`). Confirmed in `docs/claude-plan-relay.md:33, 59-63`, Droid strips Claude Code's system prompt with `--tools ""`, so `Opus 4.8` uses the exact same direct bug-bounty / security-testing prompts as the Chinese models without speculative classifier-fallback machinery (prone to change only if a live run actually hits a safety classifier).
- **Brake 3 (`10-Min Human-First -> Neon FINAL_SUBMIT_GATE -> bounty-chrome Auto-Submit`):** Posts verified candidates to `finding_chat_id` under `"Hackbot HQ"` + Discord and starts a 10-minute `auto_submit_after` timer. If Operator responds within 10 minutes, their action wins; if silent at 10 minutes, **`Neon` (`FINAL_SUBMIT_GATE`)** runs a final policy/scope/dedup/writeup audit (`SUBMIT_APPROVED | HOLD | REJECT`). On `SUBMIT_APPROVED` (honoring Operator override), Hackbot opens the real platform form inside **`bounty-chrome`**, fills fields, and submits (`human_status = 'auto_submitted_neon'`, recording `submission_url`); any CAPTCHA, anti-bot check, 2FA, or expired login immediately pauses (`human_status = 'captcha_paused'`) and alerts phone/Discord with the filled draft open.
- **`Hackbot HQ` UI Layer:**
  - **Phase 1:** Native `SidebarSectionChange` registering `"Hackbot HQ"` across Desktop `zgx` and Zeron Mobile App (+ Discord webhook notifications).
  - **Phase 3 Lean UI-Only `hackbot-hq` User Plugin (`~150–180` lines):** Standalone Zeron user plugin at **`~/.daemon/plugins/hackbot-hq`** (`ZERON_DATA_DIR/plugins/hackbot-hq`, per `apps/zgx/src/daemon_identity.rs:76` and `crates/engine/src/plugins/mod.rs:497`), containing ONLY `zeron-plugin.json`, `init.luau`, and `zeron.luau` (`apps/zgx/docs/plugins.md:3, 14, 38-71`), created/ed25519-signed via Zeron's `create_plugin` MCP tool (`"commands": ["hb"]` + `["pages.add", "navigate", "sessions.read", "commands"]`). Design rule: **take visual inspiration from clean Mission Control dashboards, do NOT copy blindly** — every panel renders live `hb` state (`targets`, runs, RPS/WAF, `claims`, `Stage Draft` / `auto_submitted_neon`). Custom `service.luau` rotation is dropped because Zeron's built-in `apps/zgx/plugins-dev/account-rotate/service.luau:1-61` handles idle `claude-code` rotation and `agy` manages Google natively.

### Single-Sprint Code Build & 4-Stage Arch Verification Order

Multi-agent builders can implement **Phases 1–3 code (including UI-only `hackbot-hq`) in one fast Windows build sprint** (+ 10s offline checks), while using Stages 1 -> 2 -> 3 -> 4 strictly as the **Arch bring-up, VDP calibration, RAM benchmark, and Solo Eval #2 verification order**:

1. **Stage 1 (Phase 1 Scope) — Core Arch Gateway, `daemon-v2` Airgap, `9+3` Store & White-Box (`code`/`web3`):** Build Gateway (`hb.sock`), `sandboxProfile: "hackbot-airgap"`, `workstream_launch.rs` fixes, `IntakeAdapter`, `hb slice v2`, 3-Brake pipeline (`gate.py`, clean-room Falsifier, 10-min `FINAL_SUBMIT_GATE`), Watchdog + `POST_RUN_REVIEW`, and native `SidebarSectionChange` `"Hackbot HQ"` + Discord alerts; run 10s offline Windows sanity checks (`pytest`, Rust/TS checks, 1 `hb slice` dry-run on `Arc (S1, M2)`), then verify live on Arch.
2. **Stage 2 (Phase 2 Scope) — Live Multi-Actor Web SaaS (`web`) & Initial 3-VDP Calibration:** Activate Hybrid Browser A `@opencode/browse` broker (`hb browse` with host `Fetch.enable`), `hb sweep` (`sweep_id_swap`), `hb replay --set`, `imaplib` throwaway OTP reader + H1/Bugcrowd alias filter, `bounty-chrome` CDP autofill/submit, and execute initial 3 fast-triaging `\$0` VDPs under `signal_bootstrap` alongside `bounty_ev` scoring.
3. **Stage 3 (Phase 3 Scope) — `hackbot-hq` UI Plugin & Arch Concurrency Tuning:** Activate `hackbot-hq` (`init.luau` Mission Control alongside Zeron's built-in `account-rotate`), and run live Arch RAM and swap benchmarks to calibrate the `deep_swarm` semaphore upward.
4. **Stage 4 (Phase 4 Scope) — Solo-Conveyor Eval #2 (`scriptMode` ON & OFF) & Role Lock:** Benchmark role-agnostic single-model Conveyor runs (`glm-5.3`, `DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo V2.6 Flash`, `Opus 4.8`, `Neon`) with `scriptMode` ON and OFF (plus `allowSubagentsInScripts`) against Eval #1 (`Arc (S1, M2)` + companion cases), then lock permanent per-model hunter AND Brake-2 severity/bug-type judge roles from data, and fund Mullvad (`\$5/mo`) from Bounty #1.

---

## 8. Decision Boundary Matrix (Locked vs. Later vs. Post-Eval #2)

| Decision Area | Locked Now (`v6 Final`) | Deferred Until Later (`Arch` / Bounty #1) | Deferred Until After Eval #2 |
| :--- | :--- | :--- | :--- |
| **Runtime & Isolation** | Arch `/run/hackbot/hb.sock`, Option A `"hackbot-airgap"`, hardened `bwrap --unshare-all`, 3-tier `restrictToolIds` | Live RAM and swap benchmark tuning `deep_swarm` concurrency above `1` | `scriptMode` ON/OFF & `allowSubagentsInScripts` defaults per model |
| **Traffic, Browser & Auth** | `Browser A` vs `bounty-chrome`, `0.8 RPS/host`, 15m WAF freeze, real alias + throwaway OTP Gmail filter | Buy Mullvad VPN (`\$5/mo`) from Bounty #1 & raise RPS limit | — |
| **Workflow & Hunting** | 4-Lane pipeline (`fast_pass` -> `conveyor` -> trace-inheriting `deep_swarm`), `hb slice v2`, `IntakeAdapter` | Add more bounty platforms beyond H1, Bugcrowd, Intigriti, Web3/OSS | Exact model assignments for `fast_pass`, `conveyor`, `deep_swarm` Lead/Subagents |
| **3 Brakes & Verification** | Deterministic Brake 1 (`gate.py`), structural `falsifier_family != builder_family`, 10m Neon `FINAL_SUBMIT_GATE` + CAPTCHA pause | First 3 `\$0` VDP calibration reports (`signal_bootstrap` -> `bounty_ev`) | Exact Brake-2 judge model per severity (`Low/Med` vs `High/Crit`) and bug class (`code` vs `web` vs `web3`) |
| **Hackbot HQ UI & Quota** | `SidebarSectionChange` + Discord + UI-only `hackbot-hq` (`~150–180` lines, inspiration-not-clone) + built-in Zeron `account-rotate` | — | — |
