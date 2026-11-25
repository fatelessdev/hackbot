# Hackbot Architecture Decision Records (v5 Final)

Recorded strictly for decisions that are hard to reverse, surprising without context, and the result of genuine trade-offs (per `domain-modeling/ADR-FORMAT.md`).

---

## ADR-0001: Windows-90%-Dev → Arch-Linux-10%-Live Floor (16 GB + 8 GB `zram`, Pure-Python `intake.py`)

**Status:** accepted

We will build and validate ~90% of `hackbot` (`gateway`, `store`, `intake.py`, `slicer`, `orchestrator`, `gate`, `pack`, `hb`) first on Windows (using `http://127.0.0.1:27777` + local test runners), pass our `Arc (S1, M2)` blind recall gate locally on Windows, and switch to barebones Arch Linux (Ryzen 5 5600H 6c/12t, 16 GB RAM + **8 GB `zram`** ahead of 16 GB swap, GTX 1650, plugged in 24/7, **\$0** cloud spend) before Phase 3 live hunting. In Phases 1–2 we run **pure-Python `intake.py`** (`0 MB` Docker daemon RAM on both Windows and Arch, deferring self-hosted HuntDeck Docker strictly to Phase 3+ if private-invite scraping requires it). On Arch Linux, steady-state baseline with Chrome open stays **~4.3–6.3 GB**, leaving ~9.5–11.5 GB physical headroom. To protect a single residential IP and 16 GB RAM, noisy `ffuf` brute-forcing and generic `nuclei` sprays are banned on live targets, active probing runs < 1–2 RPS per host (jittered) via `curl_cffi` Chromium TLS impersonation, `ast-grep`/`ripgrep` (< 100 MB) stay in `light_io` (`3–4`), `browser` caps at `2` tabs, and heavy `semgrep` / `cargo test` / Docker repros run strictly 1-at-a-time under `heavy_compute` (`MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%`). On Arch Linux, `systemd --user` exports **`DROID_EXECUTABLE`** (because `apps/zgx/src/daemon_identity.rs:88-90` returns `None` for `packaged_droid` when `not(windows)`) and installs **`lsof`** (`pacman -S lsof`, invoked by `crates/harness/src/droid/daemon_process.rs:46`). Mobile (`jadx`/`frida`) and Native Binary RCE (`ghidra`/`afl++`/`gdb`/`rea-agents`) toolchains stay deferred to v2 packs.

**Considered Options:**
- **Running Docker HuntDeck (`512m`) + full WSL2 from Day 1 on Windows:** Burns 2–4 GB RAM on Windows and ~1 GB on Arch solely to fetch public HackerOne/Bugcrowd scopes.
- **Unthrottled `ffuf`/`nuclei` + parallel `semgrep` or remote VPS:** Exhausts 16 GB RAM, blacklists residential IP, or violates \$0 cloud spend.

**Consequences:**
- Fast Windows iteration with local test harnesses, clean `S1`/`M2` validation before Arch migration, zero Docker overhead in Phases 1–2, and deterministic `systemd` resource safety in Phase 3+.

---

## ADR-0002: Single `hackbot` Service, Cross-Platform `HB_URL` + `HB_CAP_TOKEN`, 6-Table `hunt.sqlite` `WAL`, and Flat `var/twins/`

**Status:** accepted

We will build **one cohesive Python user service (`hackbot`)** backed by **one 6-table SQLite database in `WAL` mode (`hunt.sqlite`: `pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` with FTS5 and JSONB)**, an append-only **`var/logs/events.jsonl`** audit log (`model_telemetry`, `executive_decisions`, `denials`, run metrics), and disk-backed flat text **Program Twin** manifests (**`var/twins/<program>/` containing `routes.txt`, `graphql_ops.txt`, `flags.txt`, `sinks.txt`** diffed by exact line set-difference `new_lines - old_lines`). Collapsing 16 SQLite tables down to **6 canonical tables** (`targets`, `sessions`, `observations` [w/ `entities_json`], `facts`, `hypotheses` [absorbing `dead_ends` + `slice_spec_json`], `claims`) removes dual sync tables and avoids multi-GB SQLite AST bloat from raw minified JS symbol identifiers. Because all local processes run under one user UID (making UNIX `SO_PEERCRED` unable to distinguish concurrent Hunter A, Hunter B, and the Clean-Room Falsifier), every run authenticates against `hackbot.gateway` using a unified **`HB_URL`** (**`http://127.0.0.1:27777`** on Windows; **`unix:///run/hackbot/hb.sock`** on Arch) and a random per-run **`HB_CAP_TOKEN`** bearer header (where a Clean-Room Falsifier's token is read/replay-only and scoped strictly to `<claim_id>`). On Arch, `hunt.sqlite*` lives in a host `0600` directory hidden (`--tmpfs` / omitted bind) from `bwrap`, while host writers share `WAL` concurrency cleanly.

**Considered Options:**
- **16-table SQLite schema + raw-AST SQLite tables (`client_symbols`, `endpoint_graph`) + unauthenticated UNIX socket:** Bloats SQLite with minifier churn (`e.t` -> `r.n`), doubles schema/ORM boilerplate, breaks cross-platform Windows development, and fails to isolate concurrent runs under a single Linux UID.
- **Standalone Markdown wiki files (`wiki/*.md`) edited manually by agents or single-writer analytical columnar stores:** Causes dual-source drift (`facts` FTS5 auto-renders the `<= 50`-line Target Brief cleanly) or single-process write lock failures under concurrent host writers.

**Consequences:**
- Minimal 6-table relational core, immune-to-minifier disk manifests, cryptographic per-run isolation across OSes, and zero manual Target Brief curation.

---

## ADR-0003: Keep Droid Workstreams (`workstream_launch.rs` Fix), Internal `*-cli` `restrictToolIds`, and Read-Only GFM Finding Chats

**Status:** accepted

Codebase verification against `daemon-v2` established that both original ADR-0003 TypeScript primitives—per-session `allowedSkills?: ReadonlySet<string>` in `droid/src/skills/resolveEffectiveSkills.ts:43-64`, Workstream `AgentLaunchOptions` (`model`, `reasoningEffort`, `allowedSkills`, `allowedTools`, `toolExecutionMode`, `droidShieldEnabled`, `isolation`, `detachSpace`, `maxDelegationDepth`) in `droid/src/tools/executors/client/mission-v2/spawn-agent.ts:96-395`, and RPC `DROID_SESSION_OPTION` pass-through in `crates/harness/src/droid/session.rs:553-561`—are **already implemented**. Therefore:
1. **Keep Both Execution Paths (`Conveyor` RPC + Kept `Deep Hunt` Workstreams):** Routine `Fast-Strike`, `hb sweep`, and `hb slice` runs execute as lightweight Daemon RPC sessions (`create_chat` + `DROID_SESSION_OPTION`). Whenever `Neon` (or `/promote`) promotes a rich Target to **Deep Hunt**, we **keep full Droid Workstream multi-agent coordination** (`Ledger` + `Shared Folders` + Lead + `SpawnAgent` specialists). To make Workstreams honor per-run autonomy and `DROID_SESSION_OPTION`, apply **one tiny targeted Rust fix** in `crates/harness/src/droid/workstream_launch.rs:94-113` so `launch_workstream` reads `autonomyLevel` from `launch.config` (instead of defaulting globally to `Autonomy::Off`) and forwards `DROID_SESSION_OPTION` (`allowedSkills`, `droidShieldEnabled: false`, `restrictToolIds`).
2. **Enforce Internal `*-cli` Tool IDs & Low-Overhead Monitoring:** Because `droid/src/exec/streamingJsonRpcExecRunner.ts:3618` treats `restrictToolIds: []` as **unrestricted (fail-open)** and protocol allowlists match internal `tool.id`s rather than LLM names, every restricted run must explicitly specify exact internal IDs verified in `@factory/droid-core/tools/definitions/cli/*` (such as `read-cli`, `execute-cli`, `grep_tool_cli`, `glob-search-cli`, `ls-cli`, `create-cli`, `edit-cli`—never `[]`, and omitting `task-cli` when subagent delegation is disallowed). Hunting runs stay in `DirectOnly` with `droidShieldEnabled: false` and pure-JSON `--json` `hb` CLI outputs (avoiding `execute-cli.ts` interactive-prompt kills). Monitor turn/request stalls externally in `hackbot.orchestrator` instead of spawning `PostToolUse` hook subprocesses on every `Read`/`Grep`.
3. **Read-Only GFM Markdown Finding Chats (Daemon Port `27690`):** Instead of blocking an HQ chat, each verified Finding opens one clean, non-blocking read-only Zeron chat (`[FINDING][HIGH] <program>: <title>`) on Engine IPC (`ZERON_IPC_PORT` default `27690`, `~/.daemon/ipc-token`) containing crisp GFM Markdown, CVSS/CWE, Executed-vs-Traced honesty table, and clickable `file://` links to `submission.md` + Evidence Bundle, controlled via non-blocking commands (`/stage <claim_id>`, `/reject <claim_id> <reason>`, `/more-proof <claim_id>`, `/promote <target_id>`, `/panic`, `/status`).

**Considered Options:**
- **Eliminating Droid Workstreams completely:** Unnecessarily gives up multi-agent `Ledger` + `Shared Folders` Lead/Specialist collaboration on Deep Hunts when `allowedSkills` and `spawn-agent.ts` are already built and `workstream_launch.rs:94-113` only needs a small targeted patch.
- **Custom Luau `show_visual` visual cards + blocking `AskUser` review queues (`respond_to_input`):** Freezes operator control chats while awaiting human button input, forces queue serialization logic for simultaneous findings, and requires generating custom Luau visual layouts.
- **Passing `[]` or LLM display names (`Read`, `Execute`) in `restrictToolIds`:** Silently fails open (`streamingJsonRpcExecRunner.ts:3618`) or drops tools.

**Consequences:**
- Minimal one-file Rust patch in `daemon-v2` unlocks both fast RPC Conveyor runs and full Workstream multi-agent Deep Hunts with accurate tool restriction, zero hook-fork overhead, and zero HQ chat deadlocks.

---

## ADR-0004: Frontier Up-Front Supervision (`Neon` / `Opus 4.8`) and Role-Agnostic Hackbot FIRST → Eval #2 → Specialized Routing LAST

**Status:** accepted

Obvious exclusions (anti-AI ToS, out-of-scope assets, credit-card/SMS/manual enterprise onboarding, CAPTCHA/anti-bot gates, stale barren surfaces, \$0 VDPs in `bounty_ev` mode) drop **deterministically in `intake.py`** (< 50 ms, 0 frontier tokens). **`Gemini 4 Neon` (`agy`)**—with **`Opus 4.8` via Zeron's Droid harness (`custom:claude-plan-opus-4-8`)** as fallback / High-Critical Clean-Room Falsifier—focuses 100% of its live token budget where recall and precision actually live:
1. **Up-Front Scope Sign-Off, Routing & Adversarial Slice Generation (`hb slice`):** `Neon` signs unambiguous scopes, routes `FAST_STRIKE` / `CONVEYOR` / `DEEP_HUNT` / `DROP`, and generates focused `hb slice` prompts and security invariants *before* workhorses touch complex targets (escalating to the human only for genuine high-risk legal ambiguity).
2. **Back-End Clean-Room Falsification:** Runs once per verified Brake-1 candidate (~1–5/day) rather than wasting tokens on post-run 0-claim exit summaries (which never even fire when shallow findings suppress the 0-claim trigger) or mid-run advisory CLI hooks that open-weight models rarely call.

Crucially, **Phases 1–3 build a completely Role-Agnostic Hackbot FIRST**: every workhorse model in `workhorse_pool` (`DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo-V2.6-Flash`) is kept **interchangeable** with **zero hardcoded model roles** (`scout`, `prover`, `drop` rules) inferred from our unguided static blind eval. **Eval #2 runs in Phase 4 inside the complete Hackbot harness** (with `hb slice`, bug-bounty rules, comment-skeptic/bidirectional framing, and real Tight-Loop tools active) across candidate models + curated real targets + hardened decoys; **only then** do we populate model-role specialization and the **Domain-Specialist Model Routing Table** via `SpawnAgent`'s `model?` override and `var/logs/events.jsonl` telemetry. **Final Submission** remains unconditionally human-only.

**Considered Options:**
- **Baking `Muse = scout`, `DeepSeek = prover`, and dropping `MiMo` on Day 1 from unguided static eval scores:** Risks overfitting the architecture to a zero-tool, zero-bounty-rules static benchmark before testing how models actually behave inside Hackbot's real slicing and testing loop.
- **Zero-claim post-run exit reviews and mid-run worker advisory CLIs:** Ineffective when shallow claims mask deep misses (`0/2` models exited with `3–8` noisy claims) and ignores up-front attention density.

**Consequences:**
- Scientific Phase 4 specialization grounded in full-harness end-to-end metrics, paired with high-leverage up-front `hb slice` frontier guidance.

---

## ADR-0005: Open-Source / Hybrid Target Priority, Flat `var/twins/` Line Diffs, Pure-Python `intake.py`, and Accurate H1 `signal_bootstrap`

**Status:** accepted

Because a single residential IP (< 1–2 RPS) with strict zero-CAPTCHA / zero-SMS / zero-card rules faces signup walls across ~75% of closed black-box SaaS programs, v1 explicitly prioritizes **Open-Source / Source-Available / Hybrid HackerOne + Bugcrowd targets** (protocols, OSS SaaS backends, AI/MCP servers, SDKs, browser extensions, and live client bundles). Open-source / hybrid targets impose zero CAPTCHAs, avoid home-IP WAF blocks during investigation, support rapid local container/unit **Tight Loops** (`cargo test`, `go test`, `pytest`, Docker), and produce deterministic `file:line` root-cause proofs that minimize `Informative` / `N/A` triage risk during **`signal_bootstrap`** (targeting HackerOne Signal >= 3.0 cleanly):

$$\text{Signal} = \frac{7 \times \text{Resolved} + 0 \times \text{Informative} + (-5) \times \text{N/A}}{\text{Resolved} + \text{Informative} + \text{N/A}}$$

In Phases 1–2, pure-Python **`intake.py`** tracks `bounty-targets-data`, public H1/Bugcrowd scopes, GHSA advisories, and direct 5-minute CT/JS-`ETag`/Git watchers (`0 MB` Docker RAM), storing canonical Program Twin manifests under `var/twins/<program>/*.txt` for exact line set-diffs (`new_lines - old_lines`) and Surgical Fast-Strike (< 1–2 RPS + `hb js unlock-flags`) on 0–48h drops and fresh code/JS changes. HuntDeck Docker (`512m`) remains deferred to Phase 3+ only if private-invite scraping demands it.

**Considered Options:**
- **Chasing heavily WAF/CAPTCHA-gated black-box SaaS first with Day-1 Docker HuntDeck:** Auto-drops most targets on auth walls, wastes RAM on Docker, and jeopardizes clean 3-for-3 `Resolved` signal bootstrap.

**Consequences:**
- High signal velocity toward H1 Signal >= 3.0, rapid local Tight Loops on hybrid/OSS targets, zero Docker footprint in Phases 1–2, and minifier-immune Program Twin line diffs.

---

## ADR-0006: Direct `bwrap --unshare-net` Worker Wrapper (Fixing Droid's 23-Domain/Singleton Leaks), Test Session Store, and Agent-Driven Host Chrome CDP (`@opencode/browse`)

**Status:** accepted

Codebase verification uncovered **two P0 containment defects** if relying on Droid's built-in `DroidSandboxManager`:
1. `DroidSandboxManager.ts:70-97, 1279-1286` unconditionally prepend **23** `DEFAULT_FACTORY_DOMAINS` (`*.factory.ai`, `*.workos.com`) even when `allowedDomains: []`, causing `getProxyEnv()` (`lines 803-817`) to inject `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` inside `bwrap`—so rogue `curl` hits SRT's local proxy and blocks for 60s on `DOMAIN_PROMPT_TIMEOUT_MS` (`SandboxPermissionPrompt.ts:673`) instead of failing immediately at the kernel.
2. `SandboxService` initializes **once process-wide** in `droid daemon` from global settings (`droid/src/entrypoints/daemon/run.ts:628-638`), meaning strict Hackbot network lockdown would break normal `zgx` coding chats!

Therefore, on barebones Arch Linux (Phases 3+), Hackbot wraps worker processes/commands directly in a clean **15-line `bwrap --unshare-net` launcher** (scrubbing `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`, bind-mounting only `/run/hackbot/hb.sock` + worker `cwd`, hiding host `0600` `hunt.sqlite*`, `~/.daemon/ipc-token`, `~/.factory`, Host Chrome CDP socket/profile, and sibling transcripts)—guaranteeing immediate kernel `ENETUNREACH` while leaving normal `zgx` coding sessions completely untouched. On Windows (Phases 1–2), workers transact with host `hackbot.gateway` over `HB_URL=http://127.0.0.1:27777` + `HB_CAP_TOKEN`. Host `hackbot.gateway` dials upstream via **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (with Browser A `hb browse execute` fallback whenever rolling Arch Chromium drifts past `chrome131` TLS/UA matching `cf_clearance` cookies).

**Test Session Store & Dual-Paired Agent-Driven Chrome via CDP (`@opencode/browse`):**
- Disposable hunting test-account cookies, headers, and raw JWTs (`user_a`, `user_b`, `admin`) live in `hunt.sqlite` `sessions`, scrubbed by `hb pack` on export.
- **Browser A (`hunt-browser`):** Dedicated hunting Chromium profile with `--proxy-server=http://127.0.0.1:<local_gate_port> --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, driven by hunting agents via `hb browse` (`execute`, `snapshot`, `network`, `console`, `recording`, `screenshot_diff`, `webmcp`, `hb js unlock-flags`).
- **Browser B (Host Chrome via CDP — Trusted Host Helper Agent ONLY):** Hunting agents **never** touch Host Chrome directly. Instead, a **trusted host-side helper agent driving the operator's Host Chrome window adaptively via CDP (`@opencode/browse`)** handles (1) Brake 3 **`Stage Draft` + `browse handoff`** (adaptively filling dynamic HackerOne/Bugcrowd React forms, assets, and CWE pickers in Host Chrome and handing control cleanly to the human to click **Submit**), and (2) scoped host-side **`hb otp read`** retrieval (isolated dedicated bounty Gmail profile recommended; an optional lightweight `imaplib` reader remains an additive headless option for unattended 3 AM signups without replacing CDP). CAPTCHA, credit-card, SMS, and manual enterprise onboarding walls auto-drop cleanly.

**Considered Options:**
- **Using Droid's `DroidSandboxManager` `allowedDomains: []` globally:** Leaks 23 `DEFAULT_FACTORY_DOMAINS` + SRT proxy env vars, causes 60s hangs, and breaks normal `zgx` chats via the `SandboxService` singleton.
- **Rigid static DOM/selector scripts for H1/Bugcrowd forms or sacrificing CDP draft staging altogether:** Static selector scripts break on dynamic forms, whereas a trusted host agent driving Host Chrome via CDP adapts naturally while preserving human-only final submit.

**Consequences:**
- Kernel-airtight `ENETUNREACH` airgap on Arch with zero global `zgx` side effects, seamless Windows loopback development, and adaptive agent-driven Host Chrome CDP staging with strict isolation from untrusted hunting sessions.

---

## ADR-0007: Model-Agnostic `hb slice` + Comment-Skeptic Lens, LLM-Driven `hb replay --set`, and Five Lean v1 Skills

**Status:** accepted

As our unguided static `Arc (S1, M2)` blind eval proved (5/5 High models scored `0/2` when handed ~1,200 files without focused slicing, bug-bounty eligibility rules, or executable test loops), broad-context repo dumps invite satisficing, trusting developer `"safe because..."` comments, unidirectional checks, and upstream version-diff noise. v5 fixes this **model-agnostically** for every worker in `workhorse_pool`:
1. **`hb slice` (Model-Agnostic Micro-Scope Adversarial Slicer):** Deterministic extractors (`ast-grep` / call-graph / boundary filters) + `Neon` partition targets into **500–2,500 LOC (3–10 file)** slices focused around (a) **Trust-Boundary Crossings** (enforcing bidirectional checks on both read/decrypt AND write/wrap/attest flows), and (b) **Destructive State Transitions** (slicing backward from state resets/wipes/key-wraps including internal error/fault/restart callers). Every slice embeds an explicit **Comment-Skeptic instruction** (treat confident safety comments as hostile hypotheses to falsify), **bug-bounty scope/impact criteria** (skip vendor-documented risks, pure DoS, and already-patched upstream trees via upstream-pin guardrails), and requires running **local/live Tight Loops**.
2. **Deterministic `hb sweep` + LLM-Driven Foreign-Key Grafting (`hb replay --actor user_b --set ...`):** Zero-turn `hb sweep` handles captured-flow role swaps (`hb authz-matrix`), `soft404`, CORS, `hb js unlock-flags`, and sink deltas while indexing lightweight typed IDs in `observations.entities_json`. Instead of a fragile 0-turn JSON schema fuzzer guessing multi-field create/clone bodies into `400 Bad Request` walls, hunting agents inspect real captured Browser A flows and execute semantic Foreign-Key Grafting via **`hb replay <flow_id> --actor user_b --set json.path=val`**.
3. **Atomic Hypotheses + 5 Lean v1 Skills:** Runs execute assigned slices/hypotheses (`hypotheses` table); `Stop` hook enforces closure as `claimed`, `dead_end`, or honest `blocked` (`hb hyp close --status blocked --reason ...`). Five lean skills (`writing-for-agents` style) power every run: `bb-recon`, `bb-web-authz`, `bb-client-browser`, **`bb-whitebox`** (enforcing `hb slice`, bidirectional dataflow, comment-skeptic lens, upstream-pin guardrails, and executable local tests rather than raw version-diff chasing), and **`bb-falsify`**.

**Considered Options:**
- **Dumping whole repositories into wide-context `workhorse_pool` runs or building a 0-turn JSON payload mutator:** Produces `0/2` wide-context skimming and `400 Bad Request` blind fuzzing waste.

**Consequences:**
- Dramatically higher signal density across *all* candidate models equally before any Phase 4 specialization, plus surgical high-EV Foreign-Key Grafting with minimal code.

---

## ADR-0008: Single-Step Frontier Clean-Room Falsifier (`Neon` / `Opus 4.8`), Phase 1 Windows `S1`/`M2` Recall Gate, and Phase 4 Full-Harness Eval #2

**Status:** accepted

Every Claim passes three clean brakes:
1. **Brake 1 — Mechanical Gate (0 tokens):** Verifies live Approved Scope, SHA-256 hashes, real `observations.flow_id`s, verbatim code citations at pinned commit SHAs, clean-tree diff provenance, Negative Control presence, non-bare OAST impact proof, and live duplicate pre-check.
2. **Brake 2 — Single-Step Frontier Clean-Room Falsifier (`Neon`, or `Opus 4.8` on High/Critical):** Because Brake 1 passes only **~1–5 real claims/day**, we collapse the 5-state weak-falsifier/split/rebuttal/jury courtroom into **one detached frontier run** (`/tmp/hb-falsify-<claim_id>`, `allowedSkills: ["bb-falsify"]`, read/replay-only `HB_CAP_TOKEN` scoped to `<claim_id>`). It directly executes `repro_cmd` and the Negative Control, verifies upstream/doc duplicate clearance and *"judged by its patch"*, and outputs `STAGE`, `REJECT(ratchet_note)`, or at most one optional **`NEEDS_CLARIFICATION(question)`** turn back to the hunter when one-shot state/setup details need clarity.
3. **Brake 3 — Read-Only GFM Finding Chat + Trusted Host Chrome CDP Staging:** Opens one dedicated non-blocking Zeron chat per Finding with `submission.md` + Evidence Bundle links; human types `/stage <claim_id>` to trigger trusted Host Chrome CDP `Stage Draft` (`browse handoff`) and clicks **Submit** manually, or `/reject <claim_id> <reason>` feeding offline `Haiku 5.5` + Matt Pocock `retro` Ratchets.

Crucially, **validation splits cleanly into two phases**:
- **Phase 1 Windows Recall Gate (`Arc S1, M2`):** Before writing live web wrappers or Intake pollers, verify that the basic role-agnostic Hackbot (`hb slice` + `bb-whitebox` + executable test tools) rediscovers `S1`/`M2` blindly on Windows.
- **Phase 4 Eval #2 & Specialization (LAST):** Once the entire role-agnostic Hackbot runs end-to-end, benchmark all candidate models (`DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo-V2.6-Flash`, `Opus 4.8`, `Gemini 4 Neon`) across `blindtest-flash/` (`S1`, `M2`) + curated real targets + **3–4 hardened non-vulnerable decoys** (`eval-hillclimb` + `Haiku 5.5` + `retro`) to build specialized model roles and the **Domain-Specialist Model Routing Table** from real end-to-end telemetry.

**Considered Options:**
- **Running a weak `workhorse_pool[1]` Brake 2 Falsifier wrapped in a 5-state appeal courtroom:** Complex state machine compensating for a weak reviewer on ~1–5 claims/day.
- **Deferring `S1`/`M2` testing until Phase 4 OR specializing model roles before Eval #2:** Either discovers discovery flaws too late or locks in premature model stereotypes from today's unguided static eval.

**Consequences:**
- Accurate frontier verification with zero appellate bloat, early Phase 1 confidence on `S1`/`M2` recall, and strictly data-driven Phase 4 specialization after Eval #2.
