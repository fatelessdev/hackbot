# Hackbot v6 Final — Build & Continuation Handoff

> **Status:** **Hackbot v6 Final** (4/4 Unanimous Consensus — Operator + `neon-v6` + `carbon-v6` + Coordinator)  
> **Purpose:** Completely self-contained continuation brief so any new agent or fresh session can immediately execute the **Windows Build Sprint** -> **Arch Cutover & Calibration** -> **Phase 4 Solo-Conveyor Eval #2** without relying on conversation memory.  
> **Companion Specs (read all 4 alongside this file):**  
> `GLOSSARY.md` · `ADRs.md` · `hackbot-master-architecture.md` · `hackbot-implementation-spec.md`

---

## 1. Current Workspace State (Before Starting Code Edits)

- **`C:\Users\dashi\Documents\BB\hackbot\docs\`**: Holds the frozen, verified **Hackbot v6 Final** specs (`GLOSSARY.md`, `ADRs.md`, `hackbot-master-architecture.md`, `hackbot-implementation-spec.md`, `BUILD-HANDOFF.md`).
- **`C:\Users\dashi\Documents\BB\hackbot\hackbot\*.py` & `README.md` / `pyproject.toml`**: Contains an **earlier untested prototype** (`gateway.py:1049-1078` HTTP `CONNECT` proxy, `gate.py:49-120` outdated routing, etc.). Replace cleanly in Phase 1 per the `v6 Final` specification—**zero legacy schema migration code**.
- **`C:\Users\dashi\Documents\BB\blindtest-flash\BASELINES.md`**: Holds Baseline Eval #1 data on `Arc (S1, M2)` (`glm-5.3` `2/2`, `DeepSeek`, `Muse`, `MiMo`, `Opus`, `Neon`). Used in Phase 4 to compare Solo-Conveyor Eval #2 against Eval #1.
- **`C:\Users\dashi\Documents\daemon-v2\`**: Sits on branch `daemon/droid` with **16 pre-existing uncommitted files** (including `docs/claude-plan-relay.md` and `factory-deviations.md` deviations `225–228`). Preserve pre-existing changes while adding the `v6 Final` runtime/sandbox changes.

---

## 2. Locked Operator Choices & Explicit Overrides (Persisted Complete)

1. **Arch-Native Runtime + Windows Build Sprint:**
   - Write ALL production code cleanly for **barebones Arch Linux** (`/run/hackbot/hb.sock` `0600` `AF_UNIX`, hardened `bwrap`). Drop Windows daemon/loopback plumbing from runtime modules.
   - Multi-agent builders implement **Phases 1–3 code (including UI-only `hackbot-hq`) in one fast Windows build sprint**, validated via quick 10-second offline Windows checks (`pytest` unit suite, Cargo `check`, TypeScript `tsc --noEmit`, 1 offline `hb slice` dry-run on `Arc (S1, M2)`).
   - Keep **Stages 1 -> 2 -> 3 -> 4** strictly as the live Arch turn-on, VDP calibration, RAM benchmark, and Eval #2 testing order.
2. **Both Surfaces Included:** White-box Code/OSS/Web3 (`code`, `web3`, offline `cargo`/`go`/`pytest`/`forge test`) AND Live Multi-Account Web SaaS (`web`) under shared `SurfaceRunner`, `9+3` store, Gateway, and 3 Brakes.
3. **Pluggable `IntakeAdapter`:** Supports `hackerone`, `bugcrowd`, `intigriti`, `web3`, and `oss` natively in Python/SQLite (zero containerized dashboards; scalable to add platforms later). Runs `signal_bootstrap` (`programs.signal_gated = 0`, first 3 fast-triaging `\$0` VDPs with strict Medium+ impact) while H1 Signal calculates, then shifts priority to `bounty_ev`.
4. **Option A Per-Session Sandbox Inside `daemon-v2`:**
   - Leaves everyday `zgx` software engineering sessions 100% unrestricted (`0` extra RAM).
   - Opt-in `sandboxProfile: "hackbot-airgap"` secures in-process tools (`denyRead` on `~/.daemon` w/ `ipc-token`, `~/.local/share/hackbot`, `~/hackbot/var`, `~/.factory`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config`, credential dotfiles, unrelated runs; `denyWrite` outside run `cwd`; `mcpServers: {}`), enforces 3-tier `restrictToolIds` intersection, and runs `Execute` inside `bwrap --unshare-all --die-with-parent --new-session --clearenv --proc /proc --dev /dev --tmpfs /tmp` with `--bind /run/hackbot/hb.sock /run/hackbot/hb.sock` and neutral `/opt/hb-cache/*` toolchain mounts.
5. **Email, Platform Handles & Two-Browser Isolation:**
   - **Test Browser (`Browser A`):** Ephemeral `@opencode/browse` driven by host `browse.py` behind `hb browse actor` (host owns CDP `Fetch.enable` / `Network.getResponseBody`, zero H1/Bugcrowd logins, port `9222` never exposed into `bwrap`).
   - **Dedicated `bounty-chrome` (`~/.local/share/hackbot/bounty-chrome`):** Clean Chrome profile where Operator logs into **real** HackerOne, Bugcrowd, and Intigriti accounts ONCE — zero personal Gmail, zero banking, zero untrusted target testing. **NEVER touch real personal Chrome via CDP.**
   - **Throwaway OTP Inbox + Single Gmail Filter (No Second Bugcrowd/H1 Account):** Operator never creates a throwaway/second Bugcrowd or H1 researcher account. Auto-signup (`max 2` test accounts/target, `auto_signup_allowed = 1` default unless policy bans) uses real handle aliases (`<handle>+usera@bugcrowdninja.com` / `@wearehackerone.com`). Personal Gmail forwards **only** `to:(*@bugcrowdninja.com OR *@wearehackerone.com)` -> one dedicated throwaway OTP Gmail (`hackbot-otp@gmail.com` + App Password read by `imaplib`; CDP Gmail optional fallback).
6. **Raw Home-ISP Seatbelts Until Bounty #1:** `<= 0.8 RPS/host`, `<= 2.5 RPS` global, automatic 15-minute host freeze on `429`/WAF challenge + Discord ping, hardcoded CDN/cloud/SSO blocklist. Mullvad WireGuard (`\$5/mo`) is funded from Bounty #1 (raises `max_rps` ceiling up to `<= 10.0` in DDL cleanly).
7. **`T+0` `deep_swarm` Concurrency:** Allowed immediately at `T+0` on top fresh `0–48h` paid targets under configurable `deep_swarm` semaphore (initial default `1`, `<= 3` subagents, auto-yielding on `heavy_compute` builds), explicitly slated to benchmark live RAM + swap on Arch Linux before scaling upward.
8. **`Opus 4.8` & Unified Direct Prompts:** Operator trust override — `Opus 4.8` runs directly via Droid relay (`docs/claude-plan-relay.md:33, 59-63`, stripping Claude Code system prompt with `--tools ""`) using the **exact same direct bug-bounty / security-testing prompts as the Chinese models** (`glm-5.3`, `DeepSeek`, `Muse`, `MiMo`); omit speculative classifier-fallback machinery unless a live run actually triggers a classifier.
9. **Brake 3 `10-Min Human-First -> Neon FINAL_SUBMIT_GATE -> bounty-chrome Auto-Submit`:** Operator trust override — after passing Brakes 1 & 2, findings ping `Hackbot HQ` & Discord and start a 10-minute timer (`claims.auto_submit_after`). If silent at 10 minutes, `Neon` (`FINAL_SUBMIT_GATE`) runs a final policy/scope/dedup/writeup audit (`SUBMIT_APPROVED | HOLD | REJECT`). `SUBMIT_APPROVED` opens `bounty-chrome`, fills & submits the form (`human_status = 'auto_submitted_neon'`, storing `submission_url`), and sends confirmation. **Never bypass CAPTCHAs, anti-bot gates, 2FA, or expired logins** (`human_status = 'captcha_paused'` + immediate phone/Discord ping).
10. **Hackbot HQ & Existing Zeron Quota Handling:**
    - Phase 1: Native `SidebarSectionChange` grouping `"Hackbot HQ"` across Desktop `zgx` & Zeron Mobile App + Discord webhook alerts.
    - Phase 3: Lean UI-only `~/.daemon/plugins/hackbot-hq` (`~150–180` lines: `zeron-plugin.json`, `init.luau`, `zeron.luau`, `create_plugin` signed, `"commands": ["hb"]`, `["pages.add", "navigate", "sessions.read", "commands"]`). **Design rule: take inspiration from clean Mission Control dashboards, do NOT copy blindly.** Drop custom rotation because `apps/zgx/plugins-dev/account-rotate/service.luau:1-61` handles `claude-code` idle rotation and `agy` manages its own Google accounts (`watchdog.py` handles quota retry/backoff + Discord notice).
    - Subscription pools available: `3` Claude Pro subs, `2–3` Google Pro (`agy`) subs, `1` OpenCode Go pool (`zgx`/`opencode`).

---

## 3. Decision Boundary Matrix (Locked Now vs. Later vs. Post-Eval #2)

| Decision Area | Locked Now (`v6 Final`) | Deferred Until Later (`Arch` / Bounty #1) | Deferred Until After Eval #2 |
| :--- | :--- | :--- | :--- |
| **Runtime & Isolation** | Arch `/run/hackbot/hb.sock`, Option A `"hackbot-airgap"`, hardened `bwrap`, 3-tier `restrictToolIds` | Live RAM and swap benchmark tuning `deep_swarm` semaphore | `scriptMode` ON/OFF & `allowSubagentsInScripts` defaults per model |
| **Traffic, Browser & Auth** | `Browser A` vs `bounty-chrome`, `0.8 RPS/host`, 15m WAF freeze, real alias + throwaway OTP filter | Buy Mullvad VPN (`\$5/mo`) from Bounty #1 & raise RPS limit | — |
| **Workflow & Hunting** | 4-Lane pipeline (`fast_pass` -> `conveyor` -> trace-inheriting `deep_swarm`), `hb slice v2`, `IntakeAdapter` | Add extra bounty platforms beyond H1, Bugcrowd, Intigriti, Web3/OSS | Exact model assignments for `fast_pass`, `conveyor`, `deep_swarm` Lead/Subagents |
| **3 Brakes & Verification** | Deterministic Brake 1 (`gate.py`), structural `falsifier_family != builder_family`, 10m Neon `FINAL_SUBMIT_GATE` + CAPTCHA pause | First 3 `\$0` VDP calibration reports (`signal_bootstrap` -> `bounty_ev`) | Exact Brake-2 judge model per severity & bug class (`code`/`web`/`web3`) |
| **Hackbot HQ UI & Quota** | `SidebarSectionChange` + Discord + UI-only `hackbot-hq` (inspiration-not-clone) + Zeron `account-rotate` | — | — |

---

## 4. Complete 4-Lane Pipeline & IF/THEN Routing Summary

1. **`Stage 0` (Deterministic, 0 AI):** `intake.py` -> `scope.py` -> `slicer.py` (`hb slice v2` 2-Tier brief + `500–2,500`-LOC slices + `var/twins/` + `var/patterns/`) -> deterministic `hb sweep` (web).
2. **`fast_pass` (Fast AI Agent, ~5–10m TTL at `T+0` — Never Closes a Slice):** Scoops up low-hanging fruit. Whether `fast_pass` catches a bug or misses:
   - Never marks a `hyp_id` as `dead_end` — writes tested `attempt_hashes_json`, sets `fast_pass_done = 1`, and returns `status = 'queued'` so **`conveyor` ALWAYS re-inspects that slice deeply afterward** (one `hyp_id` can yield multiple distinct `claims.dedup_fingerprint` findings).
   - If `fast_pass` catches a bug: enters Brakes 1–3 asynchronously without stopping hunting, writes `dedup_fingerprint` + `facts`, runs `1` bounded `<= 3`-min Twin sibling check (`var/twins/`), and returns the slice (`fast_pass_done = 1`) for `conveyor` to check for deeper bugs. If Brake 1/2 rejects the claim, the rejection/ratchet note writes to `facts` for `conveyor`.
3. **`conveyor` (Solo Slice Hunter — Thorough Coverage Across ALL Non-Swarm Slices):**
   - Fresh `0–48h` drops (`> 3` slices): runs **alongside** `fast_pass` and `deep_swarm` on disjoint `hyp_id` slices, and ALSO picks up `fast_pass_done = 1` slices once `fast_pass` finishes them.
   - Standard targets (or `<= 3` slices): runs **sequentially right after `fast_pass`** across **all** slices, inheriting all saved `facts`, `observations`, `claims`, and `attempt_hashes_json`.
4. **`deep_swarm` (Lead + `<= 3` Subagents — Never Starts From Scratch, Never Replaces Conveyor):**
   - Always inherits `<= 50`-line Target Brief, existing `claims`, `dead_end` + `attempt_hashes_json`, and `observations`/`hb slice`/`var/twins/` traces.
   - Launched ONLY via: (a) `T+0` parallel on `1–2` hardest slices of top `0–48h` paid drops **alongside** `fast_pass` and `conveyor` (never replacing `conveyor`; gated by `deep_swarm` semaphore), (b) `POST_RUN_REVIEW` when a fresh/high-EV Conveyor run ends with **`0` claims passing Brake 1** (`PROMOTE_WORKSTREAM` -> `deep_swarm`; `DISPATCH_SLICE` -> queue **1 sharper slice** for 1 targeted Conveyor follow-up; `ARCHIVE`), or (c) optional paid Low/Med chain escalation.

---

## 5. Verified `daemon-v2` & Codebase Anchors

- `crates/harness/src/droid/workstream_launch.rs:94-113` — override `autonomyLevel`, forward `DROID_SESSION_OPTION`, `modelId`, `reasoningEffort`, `scriptMode`, `allowSubagentsInScripts`, `sandboxProfile`, `restrictToolIds`, `mcpServers`.
- `droid/src/entrypoints/daemon/run.ts:628-638` — process-wide `SandboxService` singleton; keep global settings untouched for `zgx`, enforce `"hackbot-airgap"` per-session.
- `droid/src/sandbox/DroidSandboxManager.ts:70-97, 803-817, 1279-1286` & `SandboxPermissionPrompt.ts:673` — avoid 60s `DOMAIN_PROMPT_TIMEOUT_MS` headless hang.
- `droid/src/exec/streamingJsonRpcExecRunner.ts:3605-3640` (`line 3618` fail-open) & `droid/src/commands/resolveToolSelection.ts:539-548` (pure intersection `restrictToolIds`):
  - Tier 1 (Base CLI 12 IDs): `read-cli` (`readCli.ts:19`), `edit-cli` (`editCli.ts:23`), `create-cli` (`createCli.ts:16`), `apply-patch-cli` (`applyPatchCli.ts:17`), `grep_tool_cli` (`grepSearchCli.ts:11`), `glob-search-cli` (`globSearchCli.ts:33`), `ls-cli` (`lsCli.ts:15`), `execute-cli` (`constants.ts:55`), `script-cli`, `wait-for-script-cli`, `skill` (`skillCli.ts:15`), `todo_write` (`todoWrite.ts:22`).
  - Tier 2 (Subagent): `task-cli` (`taskCli.ts:116`), `task-output-cli` (`taskOutputCli.ts:29`), `task-stop-cli` (`taskStopCli.ts:16`).
  - Tier 3 (`mission-v2` Workstream): Leads get `spawn-agent` (`spawnAgent.ts:15`), `send-message` (`sendMessage.ts:11`), `list-agents` (`listAgents.ts:11`), `interrupt-agent` (`interruptAgent.ts:14`), `create-listener` (`createListener.ts:14`), `archive-agent` (`archiveAgent.ts:11`), `rename-agent` (`renameAgent.ts:11`); child workers get `send-message`.
  - Blocked (`sandboxPreCheck.ts:1086-1125`): `search_sessions_cli` (`line 1110`), automation tools, `propose-workstream`, `ask-user`.
- `apps/zgx/src/daemon_identity.rs:35, 76, 88-90` (`ENGINE_PORT = 27690`, Linux `ZERON_DATA_DIR = ~/.daemon`, `packaged_droid` `None` outside Windows -> export `DROID_EXECUTABLE`) & `crates/harness/src/droid/daemon_process.rs:46` (`lsof`).
- `crates/engine/src/plugins/mod.rs:497`, `apps/zgx/docs/plugins.md:3, 14, 38-71, 459-526`, `apps/zgx/plugins-dev/account-rotate/service.luau:1-61`.
- `docs/claude-plan-relay.md:33, 59-63` & `hackbot/ipc.py:54` (`acp.daemon-droid`).

---

## Where It Stands on Arch (2026-11-25)

| Stage | Done | Left |
|---|---|---|
| **1. Core, airgap, source code** | Daemon and Hackbot built and installed; gateway, sandbox, offline toolchains (Foundry proven offline in Brake 1); unattended loop; Brakes 1 and 2, Neon's final look and `POST_RUN_REVIEW` each run live on made-up code; stall rotation; resource pools; Neon's audit fixed (ADR-0010) | The smoke hunt on `Arc (S1, M2)`; Discord alerts (no webhook set) |
| **2. Live web, filing** | Sweep, replay, scope, rate limits, recon tested offline; OpenCode Browse connected for filing | Intake command; Browser A's real driver; OTP; test sessions; the filing agent (ADR-0009); the loop refuses web targets; first 3 VDPs |
| **3. Hackbot HQ, memory** | The page, side tab, sidebar count, auto-submit switch; the Workstream pieces of V6.1 section 3.3 (H tile, composer link, Profile tab); Zeron `account-rotate` | One swarm measured 2026-11-25 (lead and 3 agents on DeepSeek, three Rust builds at once in the airgap, 12 minutes): Droid 1.2 GB at most, builds 9.0 GB, at worst 3.3 GB RAM free, swap up from 2.0 to 6.9 GB, full memory stall 6% at worst, no guard stop. Each build stopped at its last crate (files left out of the copy), so final linking was not measured. `deep_swarm_max` stays 1: the builds cost the memory, nothing limits how many run, and two swarms were not tried. Beyond the spec: a chip on solo hunters' chats |
| **4. Eval #2** | Candidate models reachable from Droid | The whole evaluation (Operator: later), then lock the roles |

`POST_RUN_REVIEW` as built: once per whole target (every slice looked at, nothing running), at most twice; only places that exist in the code are hunted; a parked target stays in Hackbot HQ and Start brings it back. A target the Operator adds counts as high-EV (`hq.OPERATOR_EV`). Skill edits since 396ed7f were reviewed by Neon xhigh and Carbon high (2026-11-25): the hunt skills' `--title/--summary` approved by both; `bb-final-submit-gate` changed as both asked.

---

## 6. Single-Sprint Windows Build & Arch Cutover Runbook

1. **Windows Build Sprint (`Phases 1–3` Code Together):**
   - Patch `daemon-v2` (`"hackbot-airgap"`, 3-tier `restrictToolIds`, `bwrap --unshare-all` w/ `--bind /run/hackbot/hb.sock` & `/opt/hb-cache/*`, `workstream_launch.rs`, `SidebarSectionChange` `"Hackbot HQ"`), verify `cargo check` & `tsc --noEmit`.
   - Build all modules in `hackbot/hackbot/` (`config.py` .. `hb.py`, `9+3` DDL, `§2.1` IF/THEN scheduler, `hb slice v2`, Hybrid Browser A `@opencode/browse`, `imaplib` OTP, `bounty-chrome` CDP fill & `FINAL_SUBMIT_GATE` submit, `gate.py`), verify `pytest` unit suite + 1 offline `hb slice` dry-run on `Arc (S1, M2)`.
   - Create & sign UI-only `~/.daemon/plugins/hackbot-hq` (`zeron-plugin.json`, `init.luau`, `zeron.luau`) via Zeron `create_plugin` MCP tool (taking inspiration from Mission Control without copying blindly).
2. **Arch Bring-Up (`Stages 1 -> 2 -> 3 -> 4`):**
   - Install `lsof`, `bubblewrap`; export `DROID_EXECUTABLE`; create `hackbot-otp@gmail.com` + App Password + 1-filter forward; log into real H1/Bugcrowd/Intigriti once in `~/.local/share/hackbot/bounty-chrome`; start `hackbot.gateway` on `0600` `/run/hackbot/hb.sock`.
   - Stage 1: Verify Arch sandbox (`EROFS`/`/proc/$PPID`/secret blocks), `gate.py`, and code/`Arc (S1, M2)` pipeline.
   - Stage 2: Verify `hb browse`, `hb sweep`, alias OTP, `bounty-chrome` autofill/submit, and land first 3 `\$0` VDPs (`signal_bootstrap` -> `bounty_ev`).
   - Stage 3: Verify `hackbot-hq` Mission Control UI + built-in `account-rotate`, benchmark real Arch RAM and swap headroom, and tune `deep_swarm` concurrency upward.
   - Stage 4: Run **Solo-Conveyor Eval #2** (`glm-5.3`, `DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo V2.6 Flash`, `Opus 4.8`, `Neon`; `scriptMode` ON & OFF + `allowSubagentsInScripts`) -> lock hunter roles AND Brake-2 severity/bug-type judge roles from real measurements -> fund Mullvad (`\$5/mo`) from Bounty #1.

---

## 7. Approaches Rejected in Design (Do Not Re-Introduce)

- Global daemon sandboxing (breaks everyday `zgx` coding sessions) or wrapping the outer daemon process instead of per-session `"hackbot-airgap"`.
- Windows runtime daemon hosting or loopback proxy fallback modules inside `hackbot`.
- Raw Chromium DevTools access from inside `bwrap`, HTTP `CONNECT` proxy wrappers that blind HTTPS inspection, TLS-intercepting proxy CAs, or remote-debugging personal Chrome.
- Exposing `/run/hackbot/hb.sock` with `--ro-bind` (`EROFS`) or mounting offline pkg caches under `/home/<user>` with `HOME=/tmp`.
- Creating second/throwaway Bugcrowd or HackerOne researcher accounts (breaks ToS and `@bugcrowdninja.com` / `@wearehackerone.com` attribution).
- Bypassing negative-control verification on code/Web3 targets, bypassing CAPTCHAs/2FA prompts, duplicating Zeron's built-in `account-rotate` service inside `hackbot-hq`, or adding speculative `Opus 4.8` classifier-fallback code before encountering any live block.
