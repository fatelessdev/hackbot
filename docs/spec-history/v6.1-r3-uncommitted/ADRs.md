# Hackbot Architecture Decision Records — v6 Final

> **Status:** **Hackbot v6 Final** (Frozen Specification — Unanimous 3-Way Consensus: Operator + `neon-v6` + `carbon-v6`)  
> **Terminology Policy:** Unified direct bug-bounty and security-testing prompts shared identically across `Opus 4.8` and the Chinese models (`glm-5.3`, `DeepSeek`, `Muse`, `MiMo`), adjusted only if a live run actually hits a safety classifier.

---

## ADR-0001: Arch-Native Gateway (`AF_UNIX`), Pluggable `IntakeAdapter`, and Unified `SurfaceRunner` (Code in Phase 1, Live SaaS in Phase 2)

- **Status:** Accepted (`v6 Final`)
- **Context:**
  - Production execution targets a barebones Arch Linux laptop (`16 GB` RAM) with direct raw home ISP connectivity until initial bounties fund dedicated VPN infrastructure.
  - Platform signal metrics on HackerOne are currently recalculating, creating temporary visibility constraints on signal-gated paid programs, while public non-gated VDPs, Intigriti, Bugcrowd, Web3/Immunefi, and OSS repositories remain immediately accessible.
  - External Docker-heavy intake stacks add operational fragility without a working container deployment on host.
- **Decision:**
  1. Target **Arch Linux directly** in production: `hackbot.gateway` binds exclusively to `0600` `AF_UNIX` socket `/run/hackbot/hb.sock`, eliminating Windows daemon and loopback TCP plumbing from production code while running fast non-destructive offline validation on Windows (`pytest`, Rust/TypeScript build/type checks, and one offline `hb slice` dry-run on `Arc (S1, M2)`) before OS cutover.
  2. Build a pluggable **`IntakeAdapter`** (`hackerone`, `bugcrowd`, `intigriti`, `web3`, `oss`) backed natively in Python/SQLite—zero Docker intake dashboards required. Add a `campaign_mode` switch (`signal_bootstrap` filters `programs.signal_gated = 0` and prioritizes fast-triaging mid-tier or freshly modified `\$0` VDPs with strict Medium+ authorization/integrity impact for initial 3-VDP calibration before shifting priority to `bounty_ev`).
  3. Unify target execution behind **`SurfaceRunner`**: **Phase 1** delivers white-box OSS/Services/Web3 (`code` / `web3`), and **Phase 2** adds live multi-account web SaaS (`web`) atop the identical Gateway, storage schema, and 3-Brake verification pipeline. Multi-agent builders may implement Phases 1–3 code (including the `hackbot-hq` plugin) in one fast Windows build sprint (+ 10s offline checks), while keeping Phases 1 -> 2 -> 3 -> 4 as the staged Arch activation, VDP calibration, RAM benchmark, and Solo Eval #2 order.
- **Consequences:**
  - Single deployment path on Arch with minimal memory overhead (`0` Docker sidecars) and smooth cross-platform expansion (`Intigriti`, `Bugcrowd`, `HackerOne`, `Web3`).
  - Switching between initial signal-building VDPs and paid expected-value hunting requires only SQLite filter/scoring updates, not architectural rewrites.

---

## ADR-0002: Canonical 9 SQLite Tables + 3 Flat Sidecars, `Pointer Envelope`, and `<= 50`-Line `facts_fts` Target Brief

- **Status:** Accepted (`v6 Final`)
- **Context:**
  - Overly sparse schemas omitted first-class `programs` metadata (`signal_gated`, `auto_signup_allowed`, `max_rps`, `approved_scope_hash`) and multi-actor entity tracking (`actor_objects`), while bloated schemas duplicated telemetry across overlapping tables.
  - Injecting verbose request/response histories into agent prompts wastes context budget and induces tool loops.
- **Decision:**
  1. Standardize cleanly on **9 canonical SQLite tables** (`programs`, `targets`, `runs`, `sessions`, `observations`, `actor_objects`, `facts` + `facts_fts`, `hypotheses`, `claims`) plus **3 flat sidecars** (`var/logs/events.jsonl`, `var/twins/<program>/{routes,graphql_ops,flags,sinks}.txt`, `var/patterns/*.yaml`), rewriting clean from zero without backward-compatibility migration debt.
  2. Dispatch work via compact **`Pointer Envelope`** payloads referencing exact `hyp_ids`, `slice_spec_json`, CLI `hb` handles, `var/twins/` paths, and an auto-compiled **`<= 50`-line Target Brief** queried from `facts_fts`.
  3. Enforce `hypotheses.attempt_hashes_json` and unique `claims.dedup_fingerprint` so neither models nor restarts replay identical dead-end probes.
- **Consequences:**
  - Strict separation between structured relational state (SQLite), searchable short summaries (`facts_fts`), and bulk traces/artifacts (`var/` sidecars and flow files).

---

## ADR-0003: Per-Session `sandboxProfile: "hackbot-airgap"` Inside `daemon-v2`, Hardened `bwrap`, `workstream_launch.rs` Fixes, and Arch Startup Environment

- **Status:** Accepted (`v6 Final`); amended by ADR-0011 (2026-11-25): hunters on `code`/`web3` targets now have the network; the rest of the airgap stands.
- **Context:**
  - Wrapping the outer `droid daemon` process fails for both architectural and isolation reasons: in-process file tools (`Read`, `Grep`, `Glob`, `Edit`) execute inside the long-lived daemon process, whereas `Execute` spawns subprocesses. Meanwhile, `droid/src/entrypoints/daemon/run.ts:628-638` initializes `SandboxService` once process-wide from global settings—applying global restrictions would break normal `zgx` software engineering sessions.
  - Furthermore, `streamingJsonRpcExecRunner.ts:3605-3640` fails open when both `disabledToolIds` and `restrictToolIds` are empty (`line 3618`), and a minimal denylist leaves `search_sessions_cli`, `automation-*-cli`, and `ask-user` exposed.
  - `crates/harness/src/droid/workstream_launch.rs:94-113` reads global `daemon.get_default_settings` (`Off` fallback) and omits per-run `DROID_SESSION_OPTION`, `modelId`, and `reasoningEffort` overrides.
  - On non-Windows hosts (`apps/zgx/src/daemon_identity.rs:35, 88-90`), `ENGINE_PORT` is `27690` and `packaged_droid` returns `None`; `crates/harness/src/droid/daemon_process.rs:46` relies on `lsof`.
- **Decision:**
  1. Implement Option A in `daemon-v2`: an opt-in per-session **`sandboxProfile: "hackbot-airgap"`** (~40 lines, zero extra RAM, leaving normal `zgx` sessions untouched):
     - **In-process tools:** Enforce per-session `denyRead` over `~/.daemon` (`ipc-token`), `~/.local/share/hackbot` (`bounty-chrome`, `hunt.sqlite*`), `~/hackbot/var`, `~/.factory`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config`, credential dotfiles, and other runs' directories; enforce `denyWrite` outside the active run workspace.
     - **Default-Deny Positive Tool Allowlist (`restrictToolIds`) & Zero External MCP:** Because `resolveToolSelection.ts:539-548` applies `restrictToolIds` as a pure intersection, set `mcpServers: {}` and populate 3 conditional tiers from verified `@factory/droid-core` definitions: (a) **Base CLI (12 IDs):** `["read-cli", "edit-cli", "create-cli", "apply-patch-cli", "grep_tool_cli", "glob-search-cli", "ls-cli", "execute-cli", "script-cli", "wait-for-script-cli", "skill", "todo_write"]` (`applyPatchCli.ts:17`, `createCli.ts:16`, `globSearchCli.ts:33`, `grepSearchCli.ts:11`, `readCli.ts:19`, `editCli.ts:23`, `lsCli.ts:15`, `skillCli.ts:15`, `todoWrite.ts:22`, `constants.ts:55, 75-92`), (b) **Subagent tier (`allow_subagents`):** append `["task-cli", "task-output-cli", "task-stop-cli"]` (`taskCli.ts:116`, `taskOutputCli.ts:29`, `taskStopCli.ts:16`), and (c) **Workstream (`mission-v2`) tier:** append `["spawn-agent", "send-message", "list-agents", "interrupt-agent", "create-listener", "archive-agent", "rename-agent"]` (`spawnAgent.ts:15`, `sendMessage.ts:11`, `listAgents.ts:11`, `interruptAgent.ts:14`, `createListener.ts:14`, `archiveAgent.ts:11`, `renameAgent.ts:11`) on Workstream Leads and `["send-message"]` on Workstream child workers. Excludes `search_sessions_cli` (`sandboxPreCheck.ts:1110`), automation tools, `propose-workstream`, and `ask-user`.
     - **Subprocess Isolation (`Execute`):** Wrap command execution inside hardened bubblewrap (`bwrap --unshare-all --die-with-parent --new-session --clearenv --proc /proc --dev /dev --tmpfs /tmp`), hiding `/proc/$PPID`, host secrets, and direct network interfaces while exposing `--bind /run/hackbot/hb.sock /run/hackbot/hb.sock` (required because Linux `connect()` on `AF_UNIX` needs `W_OK` on the socket inode—read-only bind fails with `EROFS`), `--bind <run_cwd>`, and neutral `/opt/hb-cache/{rustup,cargo,gomod,foundry}` toolchain caches.
  2. Extend `workstream_launch.rs:94-113` so launched sessions accept explicit `autonomyLevel`, `DROID_SESSION_OPTION`, `modelId`, `reasoningEffort`, and per-run `scriptMode` / `allowSubagentsInScripts` switches.
  3. On Arch Linux runtime, install `lsof` (`daemon_process.rs:46`) and explicitly export `DROID_EXECUTABLE` in the service unit (`daemon_identity.rs:88-90`), connecting `droid` clients over `ENGINE_PORT = 27690`.
- **Consequences:**
  - Full defense-in-depth against accidental credential reads, unintended raw-ISP requests outside rate/scope policy, cross-run contamination, and clean-room verifier peeks—without degrading agent speed on authorized workspaces.

---

## ADR-0004: Hybrid Browser A Broker (`hb browse`), Raw-ISP Seatbelts, Dedicated Host Bounty Chrome, and `imaplib` OTP

- **Status:** Accepted (`v6 Final`); amended by ADR-0011 (2026-11-25): `web` hunters stay offline and source hunters get a hosts file for a program's live hosts, so live traffic still only goes through the gateway.
- **Context:**
  - Tunneling browser traffic purely through HTTP `CONNECT` inside a proxy (`gateway.py:1049-1078`) cannot inspect encrypted HTTPS request/response payloads without complex MITM cert injection.
  - Meanwhile, Chromium inside `bwrap` cannot reach direct network targets cleanly if network namespaces are unshared, and exposing raw Chromium DevTools (`9222`) into `bwrap` would allow arbitrary cookie dumps or network interception tampering (`Network.getAllCookies` / `Fetch.disable`).
  - Raw home-ISP IP reputation requires strict traffic pacing until a dedicated `\$5/mo` Mullvad VPN is funded from initial bounties.
- **Decision:**
  1. Adopt the **Hybrid Browser A Broker**: agents inside `bwrap` call `hb browse <actor> <cmd...>` over `/run/hackbot/hb.sock`; host `hackbot.gateway` drives `@opencode/browse` via CDP while holding **exclusive host ownership of `Fetch.enable` and `Network.getResponseBody`**. All HTTP/GraphQL transactions are captured directly on the host into `observations` and flow archives without ever exposing raw port `9222` to sandboxed workers.
  2. Enforce host-side raw-ISP seatbelts in `hackbot.gateway`:
     - Capability token verification (`runs.cap_token_hash`, `hunter` vs. `falsifier` + `scoped_claim_id`).
     - Cryptographic `approved_scope_hash` matching plus hardcoded CDN, cloud metadata/control-plane, and third-party SSO blocklists.
     - Per-host rate limit `<= 0.8 RPS`, global limit `<= 2.5 RPS`, automatic 15-minute host freeze on HTTP `429`/WAF block signatures, and immediate Discord webhook notification.
     - Auto-signup gated by `programs.auto_signup_allowed` (`max 2` test accounts per target) using your **real** platform handle alias (`<handle>+usera@bugcrowdninja.com` / `@wearehackerone.com`, strictly forbidding second/throwaway Bugcrowd or H1 accounts to preserve safe harbor and ToS compliance). Mullvad WireGuard (`\$5/mo`) is budgeted directly from Bounty #1.
  3. Use **`imaplib`** against a dedicated throwaway OTP Gmail (`hackbot-otp@gmail.com` + App Password) fed by **one personal-Gmail auto-forward rule** matching ONLY `to:(*@bugcrowdninja.com OR *@wearehackerone.com)` (with CDP Gmail as optional backup). Run Brake 3 form pre-fill and `FINAL_SUBMIT_GATE` submission strictly inside the **dedicated non-personal Host Bounty Chrome profile** (`~/.local/share/hackbot/bounty-chrome` holding real H1/Bugcrowd/Intigriti logins ONLY, never touching personal Chrome).
- **Consequences:**
  - Complete HTTPS request/response observability for multi-account browser flows, zero raw CDP escape risk inside `bwrap`, and safe IP stewardship prior to Mullvad VPN adoption.

---

## ADR-0005: Structured Context Slicing (`hb slice v2`), Parameter Sweep (`hb sweep`), and Program Twins

- **Status:** Accepted (`v6 Final`)
- **Context:**
  - Baseline Eval #1 demonstrated that structured invariant and boundary extraction (`glm-5.3` `2/2` on `Arc (S1, M2)`) solves complex authorization and accounting defects in minutes, whereas unfocused repository scans burn tokens and miss multi-file interactions.
- **Decision:**
  1. Implement **`hb slice v2`**: 2-Tier scope (1 repo-owner brief banning shallow config-toggle filler such as `0.0.0.0:10340` + `500–2,500`-LOC trust-boundary slices carrying cross-crate `consumer_stubs`) combined with `var/twins/<program>/` (`routes.txt`, `graphql_ops.txt`, `flags.txt`, `sinks.txt`), `var/patterns/*.yaml`, `comment_skeptic_targets` (`comment_claims_to_falsify`), `upstream_pin_exclusions` (`upstream_pins`), Trace-the-Consumer pre-PoC filtering, deterministic `tight_loop_cmd`, and both `glm-5.3` mandatory invariant questions (*Selector Provenance* on write/wrap/init and *Guard-Clearance Contradiction* on error/retry/restart).
  2. Pair `hb slice v2` with deterministic multi-actor **`hb sweep`** (including `sweep_id_swap` using `actor_objects`) and batch **`hb replay --set`** for `web` targets.
- **Consequences:**
  - Small models and fast models receive surgical, self-contained authorization problems rather than raw multi-megabyte directories.

---

## ADR-0006: `Neon` Strategic Oversight (`agy`), Watchdog Loop Breaker, 2-Family Racing, and Benchmark-Driven `deep_swarm`

- **Status:** Accepted (`v6 Final`)
- **Context:**
  - Invoking heavy reasoning mid-loop from worker prompts hurts throughput and burns quota unnecessarily. Separate secondary reasoning providers with shared pools add complexity without measurable benefit over `Neon` via `agy`.
  - Launching `T+0` immediate deep investigations (`MiMo` / swarm workers) provides strong speed on fresh targets, while Arch memory safety (`16 GB` RAM) warrants empirical measurement under real load.
- **Decision:**
  1. Trigger **`POST_RUN_REVIEW`** automatically cleanly to **`Neon` via `agy`** whenever a fresh or high-EV Conveyor run completes with **`0` claims passing Brake 1**, returning `PROMOTE_WORKSTREAM`, `DISPATCH_SLICE` (queue **1 sharper newly discovered slice** for 1 targeted Conveyor follow-up pass), or `ARCHIVE` (retiring worker-initiated ask-neon RPCs and redundant secondary overseers).
  2. Run a host **Watchdog** monitoring `runs.last_progress_at` and `loop_strike_count` to catch stalled or looping agents, auto-nudge once, and trigger **2-Family Racing / Stall-Rotation** across distinct model families when runs stagnate (plus clean backoff/retry + Discord alert if `agy` hits Google quota limits).
  3. Run a deterministic **4-Lane Pipeline** (`Stage 0` prep -> `fast_pass` AI sweep at `T+0` -> `conveyor` Solo Hunter -> trace-inheriting `deep_swarm`): `fast_pass` **never marks a slice `dead_end`** or closes it (even when finding a bug or missing) — it sets `fast_pass_done = 1`, records exact `claims.dedup_fingerprint` + `attempt_hashes_json`, and returns slices to `queued` so `conveyor` thoroughly re-inspects every slice `fast_pass` touched. On fresh `0–48h` high-EV drops (`> 3` slices), `deep_swarm` takes the `1–2` hardest cross-crate slices **alongside** `fast_pass` and `conveyor` (never replacing `conveyor`), while standard targets run `fast_pass` -> thorough `conveyor` across all slices -> `deep_swarm` via `POST_RUN_REVIEW` or chain escalation; `deep_swarm` (`<= 3` subagents, semaphore default `1`, tuned live on Arch) always inherits all `facts`, `claims`, and `dead_end` traces.
- **Consequences:**
  - High responsiveness on freshly launched targets paired with deterministic protection against stalls, loops, and RAM thrashing.

---

## ADR-0007: Hardened 3-Brake Pipeline (Zero Exemptions, Opposite-Family Blind Falsifier, Clean `Opus 4.8` & Unified Prompts)

- **Status:** Accepted (`v6 Final`)
- **Context:**
  - Permitting exemptions from negative-control verification invites false positives on refactored or misconfigured targets.
  - Conversely, blocking every ambiguity without structured clarification wastes valid borderline investigations, while adversarial phrasing inside prompts degrades clarity across security-audit models.
- **Decision:**
  1. **Brake 1 (`gate.py`)**: Deterministic non-AI Python runner enforcing `repro_cmd` AND paired `neg_control_cmd` with **zero exemptions** across every `surface_type` (`code`, `web`, `web3`), verifying `approved_scope_hash`, `dedup_fingerprint` uniqueness, `bundle_sha256`, and `precommitted_bar`.
  2. **Brake 2 (Clean-Room Blind Falsifier — Judge Matrix Deferred to Eval #2)**: Lock **only** the structural rule now: **`falsifier_family != builder_family`** driven by a configurable routing map in `config.py` (with `claims.authored_by IN ('workhorse','neon','opus')` and a provisional opposite-family default during Phases 1–3). Exact per-severity and per-bug-type judge assignments wait until after **Solo-Conveyor Eval #2**. Runs stay isolated via `token_scope = "falsifier"` + `scoped_claim_id` over sealed bundle artifacts only and support up to **`1` structured `NEEDS_CLARIFICATION` round-trip** (`clarification_q` -> `clarification_a`) before final `STAGE` or `REJECT` (+ `ratchet_note`).
  3. **Unified Direct Prompts Across All Models & Clean `Opus 4.8` Execution**: Confirmed in `docs/claude-plan-relay.md:33, 59-63`, Droid strips Claude Code's default system prompt with `--tools ""`, so `Opus 4.8` uses the exact same direct bug-bounty / security-testing prompts as the Chinese models (`glm-5.3`, `DeepSeek`, `Muse`, `MiMo`) without speculative classifier-fallback machinery — prompt wording or model routing changes only if live execution actually triggers a classifier.
  4. **Brake 3 (`10-Min Human-First -> Neon FINAL_SUBMIT_GATE -> bounty-chrome Auto-Submit`)**: Passed claims ping `Hackbot HQ` (`finding_chat_id`) & Discord and start a 10-minute `auto_submit_after` timer. Operator replies within 10 minutes execute immediately; after 10 minutes with no reply, **`Neon` (`FINAL_SUBMIT_GATE`)** runs a final policy/scope/dedup/writeup audit (`SUBMIT_APPROVED | HOLD | REJECT`). On `SUBMIT_APPROVED` (honoring Operator's direct trust override), Hackbot opens the real platform tab inside dedicated **`bounty-chrome`** (never personal Chrome), fills required fields, clicks Submit (`human_status = 'auto_submitted_neon'`, storing `submission_url`), and sends confirmation; any CAPTCHA, anti-bot, 2FA, or expired login immediately pauses (`human_status = 'captcha_paused'`) and alerts phone/Discord with the filled draft open.
- **Consequences:**
  - High signal-to-noise ratio protects HackerOne/Intigriti/Bugcrowd reputation and Signal metrics from day-one VDPs onward.

---

## ADR-0008: `Hackbot HQ` (`SidebarSectionChange` + Phase 3 Plugin + Claude Switcher) & Phase 4 Solo-Conveyor Eval #2

- **Status:** Accepted (`v6 Final`)
- **Context:**
  - High-volume bounty automation easily clutters Zeron coding threads, whereas heavy modal queues block asynchronous work. Multiple Claude Pro subscriptions also benefit from idle rotation without interrupting active turns.
  - Per-model role specialization prior to testing models inside the real built `hackbot` toolset risks locking in biases measured on bare evaluation prompts (`BASELINES.md`) instead of real gateway/slice workflows.
- **Decision:**
  1. **Phase 1 Native Cockpit**: Emit native `SidebarSectionChange` grouping per-program campaign and finding threads cleanly under `"Hackbot HQ"`, syncing identically across Desktop `zgx` and the Zeron Mobile App (+ Discord webhook alerts for critical events).
  2. **Phase 3 Lean UI-Only `hackbot-hq` User Plugin (`~150–180` lines)**: Build a standalone UI-only Mission Control plugin at **`~/.daemon/plugins/hackbot-hq`** (`ZERON_DATA_DIR/plugins/hackbot-hq`, per `apps/zgx/src/daemon_identity.rs:76` and `crates/engine/src/plugins/mod.rs:497`), containing ONLY `zeron-plugin.json`, `init.luau`, and `zeron.luau` (`apps/zgx/docs/plugins.md:3, 14, 38-71`), created/ed25519-signed via Zeron's `create_plugin` MCP tool (`"commands": ["hb"]` + `["pages.add", "navigate", "sessions.read", "commands"]`). Design rule: **take visual/layout inspiration from clean Mission Control dashboards, do NOT copy blindly** — every panel maps strictly to live `hb` state (`targets`, runs, RPS/WAF, `claims`, `Stage Draft` / `auto_submitted_neon`). Drop custom `service.luau` account rotation completely because Zeron's built-in `apps/zgx/plugins-dev/account-rotate/service.luau:1-61` (`usage.threshold` + `zeron.switch_account({ when_idle = true })`, `apps/zgx/docs/plugins.md:459-526`) already handles `claude-code` rotation and `agy` manages its own Google accounts (`watchdog.py` handles quota backoff/Discord notices).
  3. **Single-Sprint Windows Code Build -> Staged Arch Activation + Phase 4 Solo-Conveyor Eval #2**: Multi-agent builders may implement Phases 1–3 code (including `hackbot-hq`) in one fast Windows build sprint (+ 10s offline checks) while keeping `scriptMode` and `allowSubagentsInScripts` configurable per run, then activate and verify Phases 1 -> 2 -> 3 -> 4 cleanly on Arch. Phase 4 runs **Solo-Conveyor Eval #2** (`glm-5.3`, `DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo V2.6 Flash`, `Opus 4.8`, `Neon` with both `scriptMode` ON and OFF on the full `hackbot` skills/tools/`Conveyor` stack against `Arc (S1, M2)` and companion targets), compares against Eval #1 baselines, and finalizes permanent per-model production roles from data.
- **Consequences:**
  - Clean UI ergonomics on desktop and mobile, reliable idle subscription management, and evidence-backed model assignments before sustained paid hunting.

---

## ADR-0009: Neon's Final Look, What Happens When It Disagrees, and Who Files (2026-11-25)

- **Status:** Accepted (Operator). Changes ADR-0007's Brake 3 where they differ.
- **Context:** ADR-0007 ran `FINAL_SUBMIT_GATE` only after ten silent minutes, and closed a finding Neon held or rejected (`held` / `dismissed`). Hackbot HQ's agreed design shows a disagreement to the Operator instead, and a finding that reproduced in the sandbox shouldn't disappear on one model's word.
- **Decision:**
  1. **Every agreed finding gets Neon's look**, whatever its severity, as soon as Brake 2 stages it, not at ten minutes.
  2. **If Neon holds or rejects, the finding stays the Operator's.** It stays `pending` with Neon's note and shows as "two models split". Nothing is closed, and no fact is written, until the Operator decides.
  3. **Auto-submit** is a switch in Hackbot HQ, off until the Operator turns it on (on for this machine since 2026-11-25). On, a finding Neon approved is filed once `auto_submit_after` passes with no Operator answer, only on HackerOne, Bugcrowd or Intigriti. Pause, Hold or the switch stops it. Filing is tried once, and "filed" is said only when the platform took it.
  4. **An agent files it, not a script.** An agent drives the Operator's browser profile, signed in to HackerOne, Bugcrowd and Intigriti, through OpenCode Browse (`@opencode/browse`, CDP) and fills each platform's form itself, so a changed form doesn't break it. This is v5.1's locked decision ("Host Chrome via CDP, not brittle form scripts", `BB/HANDOFF.md` section 2) restated, and replaces the scripted fill of spec section 2.1. **Not built yet: Stage 2.**
- **Still holds for that agent:** only the dedicated `bounty-chrome` profile; a CAPTCHA, anti-bot check, 2FA or expired login stops it at once (`captcha_paused`) and is never worked around.
- **To settle in Stage 2 (proposed, not decided):** it gets one finding's saved report and one program's form and no hunt tools; it can't leave the platform's site; its "filed" counts only after Hackbot itself reads the new report's address.

---

## ADR-0010: Where the Build Differs From the Specs (audited 2026-11-25)

- **Status:** Record. Every doc in `docs/` and `BB/HANDOFF.md` read in full and checked against the code by Claude, then audited by Neon (xhigh, `BB/spec-audit/out-neon/audit.md`: "NOT 1:1"). Each of Neon's findings was checked against the code; what was real was fixed back to the spec unless a reason below keeps it.
- **Matches exactly:** the 9 tables' DDL; the Pointer Envelope, `POST_RUN_REVIEW`, `CLEAN_ROOM_FALSIFY` and `FINAL_SUBMIT_GATE` contracts (ADR-0009 for the last); Brake 1's bwrap line and its environment allowlist; the airgap tool tiers; V6.1 section 3's Daemon items (Daemon's deviations are rows 229 to 240 of `factory-deviations.md`).

### Fixed after the audit (each pinned by `tests/test_spec_audit.py`, failing before and passing after)

Brake 1: offline Foundry got no compilers (`~/.svm` now at `/tmp/.svm`, also in the hunters' sandbox, Daemon row 240); a real short-lived token that reaches the target and nothing else; the control in its own copy. (This line also said "shell operators"; that was wrong. How Brake 1 runs commands is now in the specs themselves, per ADR-0011.) Brake 2: a reviewer could read any traffic and see who built a claim; a reviewer outside Droid ran outside the sandbox; its packet lacked scope, policy and pins; its own severity, CVSS and proof note were dropped. Scheduler: the resource pools and `kill_at` were unused, a promotion stayed a swarm forever, a stuck lead with working agents was killed, a hunter could share its reviewer's family, rotation could loop forever. Gateway: the memory slice, replay bodies, header spoofing, redirect bookkeeping, WAF false positives, global rate drained by host refusals, recon past exclusions, budget and global rate, DNS rebinding and CGNAT, blocking the event loop. Twins and patterns now reach each run's folder and the brief; `shared_code_family` keys them; GraphQL and flag twins; the slicer finds functions in every language it reads, by their own lines. Smaller: `fast-pass-done` for quick passes only, Approve & copy copies Neon's report, every text file in a bundle is redacted, a second clarification question, an answered question getting its review, quoted env values, reconnects, `LIKE` wildcards, the page's CAPTCHA, hold and pause states, a way to try again, and the revoked ADR-0007 filing path removed.

Found preparing Eval #2 on Arc (pinned by `tests/test_slicer_reach.py`): Stage 0 counted only snake_case checks and state changes, so no Go file (and no camelCase code) became a slice, and Arc's signer got none; a target folder holding several repositories now gives each its turn, as one hunter per repository first found S1 and M2; the patterns' own `surfaces`, `id` and `title` are read, so web patterns no longer score source code. These are general fixes, not tuned to Arc: no weight was changed. The hunt skills never said how Brake 1 judges a claim (`repro_cmd` exits 0, `neg_control_cmd` non-zero, spec 3.2's `verified_repro_diff`); Muse's first claim failed for that alone. All five now say so, with the runner traps (`should_panic`, `pytest.raises`, `vm.expectRevert`, bare `hb fetch` exiting 0 on a 403); Neon and Carbon approved it in the second round (`BB/spec-audit/out-*/skills-4.md`). Agreed by Neon, Carbon and Claude (`BB/spec-audit/DEPS-CONSENSUS*.md`); the rest of that plan is ADR-0011.

### Kept differences, and why

| Spec | Built | Why | By |
|---|---|---|---|
| Hackbot HQ plugin of 150 to 180 lines, 3 files, 4 permissions; `Stage Draft` (ADR-0008, spec 5) | Six Luau files plus `panel.tabs`, `clipboard`; Approve & copy, Hold, Not a bug; a sidebar count | The redesign the Operator asked for, agreed with Neon (`docs/ui-proposal/AGREED.md`) | Operator, Neon |
| A single host runtime | `hb orchestrator` (its own service) steered by `hb hq` through `var/hq.json`; a heartbeat in `var/hq_heartbeat.json`; Neon's reports in `var/claims/<id>/final_report.json` | The Stage 1 brief asked for an `hb orchestrator`; the page needs settings it can change and a sign of life | Operator |
| 8 GB zram in the installer | The distribution's own swap | Pond's own settings stay untouched | Operator |
| Roles open until Eval #2 | DeepSeek V4.1 Flash hunts, Muse 1.3 reviews (`~/.config/hackbot/env`) | Changeable at any time | Operator |
| Brake 3 | ADR-0009 | | Operator |
| A clarification answered by host or builder (spec 3.5) | The Operator answers it in Hackbot HQ | The builder's run has ended and its token is revoked by then; agreed in the HQ design | Operator, Neon |
| `finding_chat_id` | The Brake 2 reviewer's chat | It holds the reasoning the Operator reads | Claude |
| `agy` run directly | Through Daemon (`antigravity`), supervised, every request refused; any reviewer outside Droid gets the evidence in its message and nothing else | Only Droid runs inside Hackbot's sandbox | Claude |
| `polished_markdown_path` | `polished_markdown`, text, saved by the host | Neon has no tools | Claude, with ADR-0009 |
| `POST_RUN_REVIEW` after a Conveyor run | Once the whole target is done, at most twice; proposed places must exist; a parked target stays in sight | One slice ending empty says little about the target | Claude |
| `max_heavy_compute = 1` and the fresh-drop three-lane start | Pools enforced; a swarm holds the build slot, so on source targets the three lanes take turns | Measured: one swarm's builds took 9 of 16 GB (BUILD-HANDOFF) | Claude, Operator ("one swarm is fine") |
| Brake 2 copies the builder's ratings | The reviewer's own severity and CVSS replace them; its proof note is kept | bb-falsify step 5 asks it to recompute them | Claude |
| Brake 1 checks impact against `precommitted_bar` | Brake 1 is mechanical; impact is judged by Brake 2 and Neon | No program can measure impact; ADR-0007 calls Brake 1 non-AI | Claude |
| `hb slice v2` from ASTs | Regular expressions over 20 languages, function by function; Trace-the-Consumer is named as the question to answer before a PoC | Offline, no parser for each language; a static index can't confirm a path | Claude |
| 9 tables exactly | `claims` also has `title`, `summary`, `submit_note` | Plain words for Hackbot HQ, and why a filing stopped | Claude |
| Twins: routes, graphql_ops, flags, sinks | Also `hosts.txt` from recon | Recon finds hosts; the web skill reads them | Claude |
| Stall rotation | Nudged once at 5 quiet minutes, replaced at 15 by a family Brake 2 can still judge; a quiet reviewer pauses reviews, never swapped; a slice no family can take is handed on or left for the Operator | Never switch a reviewer quietly (governance rule) | Claude |
| A stopped claim returns to its hunter | Its reason becomes a fact and the slice is hunted again, once; after two, it stays closed | Nobody to return it to once the run has ended | Claude |
| Live web targets | The loop refuses them until Stage 2 | Browser A and its sessions aren't built | Claude |
| `scriptMode` decided by Eval #2 | `HACKBOT_SCRIPT_MODE` (default off) until Eval #2 locks it | The eval runs each model with it on and off | Claude |
| Not in any spec | `hb hq ask`, operator notes and forgetting them, a dismissal's reason kept as a fact, `~/.config/hackbot/env` read by the host's `hb`, `hb` as a zipapp for the sandbox, recon tools inside their own bwrap, size and output caps, a slice blocked after two runs without a claim or dead end, plain words for common CWEs | Each supports a spec'd behaviour or the page | Claude |

### Not built

| Spec | State |
|---|---|
| Intake for HackerOne, Bugcrowd, Intigriti, Web3 (`IntakeAdapter`) | Code and tests exist; nothing calls it, so only local folders can be added |
| `hb browse` (Browser A) | Only `SimulatedBrowserDriver` |
| OTP reader; test sessions and their expiry; at most 2 test accounts a target | The reader is never called; signup belongs with Browser A. The researcher handle now comes from `HACKBOT_RESEARCHER_HANDLE`, never an agent |
| Filing (ADR-0009) | The OpenCode Browse agent; the browser is connected |
| `deep_swarm` at most 3 subagents | Told to the lead; nothing counts them |
| Low/Med chain escalation (optional) | Not built |
| Discord alerts | The code works; no webhook is set |
| Memory cap | The gateway and loop are in `hackbot-heavy.slice`; agents and their builds run under Daemon, outside it |
| DNS pinning | Only on the `curl_cffi` transport; the `httpx` fallback (used only when `curl_cffi` is missing) resolves twice |

## ADR-0011: Source Hunters Get the Network; One Cache per Program; How Brake 1 Runs (2026-11-25)

- **Status:** Accepted. Agreed by the Operator, Neon (xhigh), Carbon (high) and Claude (Opus 5.5) over six rounds (`BB/spec-audit/DEPS-*.md`; final `DEPS-CONSENSUS-v3.1.md`, both `CONSENSUS: SIGN`).
- **Why:** In Eval #2's smoke hunt on Arc, hunters couldn't build the target (its crates were never in the offline cache) and wrote Python models of the Rust code instead; Brake 1 ran commands without a shell, from the hunter's own folder, with a fixed 120-second limit. Four rounds of setup machinery followed, all to keep hunters offline. The Operator's yardstick ended it: performance and autonomy first; a protection stays only if it guards against platform bans, credential theft or a false report, at the cost it really has. Cutting hunters' network on vendor source code guarded against none of those.
- **Decision:** `hackbot-implementation-spec.md` §3.7 and §4.4; Brake 1's rules in `hackbot-master-architecture.md` and `GLOSSARY.md`. Hunters on `code`/`web3` targets get normal internet and a writable cache per program; `web` hunters, Brake 1 and Brake 2 stay offline; live targets only through the gateway; agents never see the Operator's home; a program's live hosts resolve nowhere in source hunters' sandboxes. Daemon carries this as the `hbSandbox` session setting (`factory-deviations.md` row 241). Dropped: target setup before hunting, a registry proxy, a setup token, a build gate.
- **Changes:** ADR-0003 (the hunter airgap: source hunters now have the network) and ADR-0004's raw-ISP seatbelts (they now rest on the gateway, `web` hunters staying offline, and the hosts file).
- **Deferred:** reusing a warm build across runs (an overlay or `sccache`), decided from Arc's measured build times.
