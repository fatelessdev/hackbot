# Hackbot Architecture Decision Records (v5.1 Final)

Recorded strictly for decisions that are hard to reverse, surprising without context, and the result of genuine trade-offs (per `domain-modeling/ADR-FORMAT.md`).

---

## ADR-0001: Windows-90%-Dev → Arch-Linux-10%-Live Floor (16 GB + 8 GB `zram`, Pure-Python `intake.py` First → HuntDeck Phase 3)

**Status:** accepted

We will build and validate ~90% of `hackbot` (`gateway`, `store`, `intake.py`, `slicer`, `orchestrator`, `gate`, `pack`, `hb`) first on Windows (using `http://127.0.0.1:27777` + local test runners), pass our `Arc (S1, M2)` blind recall gate locally on Windows, and switch to barebones Arch Linux (Ryzen 5 5600H 6c/12t, 16 GB RAM + **8 GB `zram`** ahead of 16 GB swap, GTX 1650, plugged in 24/7, **\$0** cloud spend) before Phase 3 live hunting. In Phases 1–2 we run **pure-Python `intake.py`** (`0 MB` Docker daemon RAM while building on Windows), and bring back **self-hosted HuntDeck Docker (`mem_limit: 512m`) in Phase 3** once live private invites and full historical disclosed-report duplicate search are needed. On Arch Linux, steady-state baseline stays **~4.8–6.8 GB** (with HuntDeck capped at `512m`), leaving ~9–11 GB physical headroom. To protect a single residential IP and 16 GB RAM, noisy `ffuf` brute-forcing and generic `nuclei` sprays are banned on live targets, active probing runs < 1–2 RPS per host (jittered) via `curl_cffi` Chromium TLS impersonation, `ast-grep`/`ripgrep` (< 100 MB) stay in `light_io` (`3–4`), `browser` caps at `2` tabs, and heavy `semgrep` / `cargo test` / Docker repros run strictly 1-at-a-time under `heavy_compute` (`MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%`). On Arch Linux, `systemd --user` exports **`DROID_EXECUTABLE`** (`apps/zgx/src/daemon_identity.rs:88-90` returns `None` for `packaged_droid` when `not(windows)`) and installs **`lsof`** (`pacman -S lsof`, invoked by `crates/harness/src/droid/daemon_process.rs:46`). Mobile (`jadx`/`frida`) and Native Binary RCE (`ghidra`/`afl++`/`gdb`/`rea-agents`) toolchains stay deferred to v2 packs.

**Considered Options:**
- **Running Docker HuntDeck (`512m`) on Windows from Day 1:** Burns 2–4 GB WSL2 RAM on a 16 GB Windows laptop before intake/private-invite features are even needed.
- **Unthrottled `ffuf`/`nuclei` + parallel `semgrep` or remote VPS:** Exhausts 16 GB RAM, blacklists residential IP, or violates \$0 cloud spend.

**Consequences:**
- Fast Windows iteration with local test harnesses, clean `S1`/`M2` validation before Arch migration, zero Docker overhead in Phases 1–2, full HuntDeck private-invite/disclosed index when needed in Phase 3, and deterministic `systemd` resource safety.

---

## ADR-0002: Single `hackbot` Service, Cross-Platform `HB_URL` + `HB_CAP_TOKEN`, 7-Table `hunt.sqlite` `WAL`, and Flat `var/twins/`

**Status:** accepted

We will build **one cohesive Python user service (`hackbot`)** backed by **one lean 7-table SQLite database in `WAL` mode (`hunt.sqlite`: `pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` with FTS5 and JSONB)**, an append-only **`var/logs/events.jsonl`** audit log (`model_telemetry`, `executive_decisions`, `denials`, run metrics), and disk-backed flat text **Program Twin** manifests (**`var/twins/<program>/` containing `routes.txt`, `graphql_ops.txt`, `flags.txt`, `sinks.txt`** diffed by exact line set-difference `new_lines - old_lines`). Collapsing 16 tables down to **7 canonical tables** (`targets`, **`runs`**, `sessions`, `observations` [w/ `entities_json`], `facts`, `hypotheses` [absorbing `dead_ends` + `slice_spec_json`], `claims`) removes bloated raw-AST/duplicate tables while **preserving `runs`** (`cap_token_hash`, `token_scope [hunter|falsifier]`, `scoped_claim_id`, `chat_id`, `status`) so `hackbot.gateway` performs crash-safe O(1) `HB_CAP_TOKEN` authorization and clean reboot recovery of active chats. Because all local processes run under one user UID (making UNIX `SO_PEERCRED` unable to distinguish concurrent Hunter A, Hunter B, and the Clean-Room Falsifier), every run authenticates against `hackbot.gateway` using unified **`HB_URL`** (**`http://127.0.0.1:27777`** on Windows; **`unix:///run/hackbot/hb.sock`** on Arch) + **`HB_CAP_TOKEN`** bearer header. On Arch, `hunt.sqlite*` lives in a host `0600` directory hidden from `bwrap`, while host writers share `WAL` concurrency cleanly.

**Considered Options:**
- **Eliminating the `runs` table completely (moving active run state only into `events.jsonl`):** Breaks O(1) crash-safe `HB_CAP_TOKEN` lookup in `hackbot.gateway` and complicates reboot recovery of live sessions.
- **16-table schema with raw-AST SQLite tables (`client_symbols`, `endpoint_graph`) or unauthenticated UNIX socket:** Bloats SQLite with minifier churn (`e.t` -> `r.n`), breaks Windows loopback dev, and cannot isolate concurrent single-UID processes.
- **Standalone editable Markdown wiki files (`wiki/*.md`) or single-writer analytical columnar stores:** Causes dual-source drift or concurrent-writer lock failures.

**Consequences:**
- Clean 7-table relational core with fast O(1) token auth and crash recovery, minifier-immune disk manifests, cryptographic per-run isolation across OSes, and zero manual Target Brief curation.

---

## ADR-0003: Keep Droid Workstreams (`workstream_launch.rs` Fix), Internal `*-cli` `restrictToolIds`, and Read-Only GFM Finding Chats

**Status:** accepted

Codebase verification against `daemon-v2` established that per-session `allowedSkills?: ReadonlySet<string>` (`droid/src/skills/resolveEffectiveSkills.ts:43-64`), Workstream `AgentLaunchOptions` (`droid/src/tools/executors/client/mission-v2/spawn-agent.ts:96-395`), and RPC `DROID_SESSION_OPTION` pass-through (`crates/harness/src/droid/session.rs:553-561`) are **already implemented**. Therefore:
1. **Keep Both Execution Paths (`Conveyor` RPC + Kept `Deep Hunt` Workstreams):** Routine `Fast-Strike`, `hb sweep`, and `hb slice` runs execute as lightweight Daemon RPC sessions (`create_chat` + `DROID_SESSION_OPTION`). Whenever `Neon` (directly or via **Post-Run Neon Review**) or `/promote` promotes a rich Target to **Deep Hunt**, we **keep full Droid Workstream multi-agent coordination** (`Ledger` + `Shared Folders` + Lead + `SpawnAgent` specialists communicating live across surfaces). Apply **one small targeted Rust fix** in `crates/harness/src/droid/workstream_launch.rs:94-113` so `launch_workstream` reads `autonomyLevel` from `launch.config` (instead of defaulting globally to `Autonomy::Off`) and forwards `DROID_SESSION_OPTION` (`allowedSkills`, `droidShieldEnabled: false`, `restrictToolIds`).
2. **Enforce Internal `*-cli` Tool IDs & Low-Overhead Monitoring:** Because `droid/src/exec/streamingJsonRpcExecRunner.ts:3618` treats `restrictToolIds: []` as **unrestricted (fail-open)** and allowlists match internal `tool.id`s rather than LLM names, restricted runs must pass exact internal IDs verified in `@factory/droid-core/tools/definitions/cli/*` (`read-cli`, `execute-cli`, `grep_tool_cli`, `glob-search-cli`, `ls-cli`, `create-cli`, `edit-cli`—never `[]`, omitting `task-cli` when subagents are disallowed). Hunting runs stay in `DirectOnly` with `droidShieldEnabled: false` and pure-JSON `--json` `hb` CLI outputs (`execute-cli.ts:416, 784-790, 1156-1165`). Monitor stalls externally in `hackbot.orchestrator` instead of per-tool `PostToolUse` hook forks.
3. **Read-Only GFM Markdown Finding Chats (Daemon Port `27690`):** Each verified Finding opens one dedicated, non-blocking read-only Zeron chat (`[FINDING][HIGH] <program>: <title>`) on Engine IPC (`ZERON_IPC_PORT` default `27690`, `~/.daemon/ipc-token`) containing crisp GFM Markdown, CVSS/CWE, Executed-vs-Traced table, and clickable `file://` links to `submission.md` + Evidence Bundle, controlled via non-blocking `/stage <claim_id>`, `/reject <claim_id> <reason>`, `/more-proof <claim_id>`, `/promote <target_id>`, `/panic`, and `/status` commands.

**Considered Options:**
- **Eliminating Droid Workstreams completely:** Sacrifices live multi-agent collaboration (`Ledger` + `Shared Folders` + mid-hunt cross-surface chaining) when `allowedSkills` and `spawn-agent.ts` are already built and `workstream_launch.rs:94-113` needs ~15 lines of Rust.
- **Custom Luau `show_visual` visual cards + blocking `AskUser` review queues (`respond_to_input`):** Freezes operator control chats while pending human button clicks and adds UI state-machine complexity.

**Consequences:**
- Minimal one-file Rust patch unlocks both disposable Conveyor runs and live collaborative Workstream Deep Hunts with accurate tool restriction and zero HQ chat freezes.

---

## ADR-0004: Frontier Supervision (`hb slice` + `Post-Run Neon Review`) and Role-Agnostic First → Single-Model Conveyor Eval #2 → Specialized Routing LAST

**Status:** accepted

Obvious exclusions (anti-AI ToS, out-of-scope assets, credit-card/SMS/manual enterprise onboarding, CAPTCHA/anti-bot gates, stale barren surfaces, \$0 VDPs in `bounty_ev` mode) drop **deterministically in `intake.py`** (< 50 ms, 0 frontier tokens). **`Gemini 4 Neon` (`agy`)**—paired with **`Opus 4.8` (`custom:claude-plan-opus-4-8`)** under opposite-frontier-family pairing—owns three high-leverage judgment points:
1. **Up-Front Scope Sign-Off, Routing & Adversarial Slice Generation (`hb slice`):** Signs unambiguous scopes, picks `FAST_STRIKE` / `CONVEYOR` / `DEEP_HUNT` / `DROP`, and builds focused `hb slice` prompts/invariants *before* workhorses touch complex targets (escalating to the human only for genuine high-risk legal ambiguity).
2. **Automatic Lightweight `Post-Run Neon Review` (Triggered When 0 Claims Pass Brake 1):** Even when shallow noisy findings do not get past **Brake 1**, a fresh/high-value Conveyor run that ends with **0 claims passing Brake 1** automatically sends a compact `<= 40`-line digest (`facts` Brief + probed boundaries + top anomalous 403/500/size-delta `observations.flow_id`s + `dead_ends`/`blocked`) to `Neon`. `Neon` replies `PROMOTE_WORKSTREAM` (launching a **Deep Hunt** Workstream), `DISPATCH_SLICE` (queuing one follow-up slice), or `ARCHIVE`. Replaces both blind 0-raw-claim audits and noisy mid-run worker advisory CLIs without leaving Conveyor blind to Workstream promotion.
3. **Opposite-Family Clean-Room Falsification:** Runs once per verified Brake-1 candidate (~1–5/day).

**Role-Agnostic Build FIRST → Single-Model Conveyor Eval #2 vs. Eval #1 Comparison LAST:**
Phases 1–3 build the **complete role-agnostic Hackbot FIRST** (all 5 skills, `hb slice`, `hb sweep`, `hb replay --set`, Brake 1, Conveyor mode, Workstreams — everything **except** per-model role specialization). In Phase 4, **Eval #2** tests **each candidate model ONE AT A TIME solo in Conveyor mode** inside the finished Hackbot harness (zero multi-model role mixing, zero per-model role config) and **compares Eval #2 directly side-by-side against Eval #1** (raw unguided model vs. full Hackbot harness). **Only after** that comparison do we decide which model owns which role (`scout`, `prover`, specialist, or drop) and populate the **Domain-Specialist Model Routing Table** (`SpawnAgent` `model?`). **Final Submission** stays unconditionally human-only.

**Considered Options:**
- **Dropping post-run review altogether:** Once Brake 1 filters out shallow noise, Conveyor runs ending with 0 valid findings would never trigger automatic Workstream promotion on rich targets.
- **Hardcoding `Muse = scout`, `DeepSeek = prover`, or dropping `MiMo` before Eval #2:** Confuses unguided static-skim quirks with real performance inside full Hackbot (`hb slice` + skills + runnable tests).

**Consequences:**
- Reliable automatic Workstream promotion rescue when 0 claims pass Brake 1, plus rigorous apples-to-apples **Eval #2 vs. Eval #1** evidence before committing to model-role specialization.

---

## ADR-0005: Open-Source / Hybrid Priority, Flat `var/twins/`, Pure-Python `intake.py` First (HuntDeck Phase 3), and H1 `signal_bootstrap`

**Status:** accepted

Because one residential IP (< 1–2 RPS) with zero CAPTCHA / SMS / card bypass drops ~75% of closed black-box SaaS signups, v1 prioritizes **Open-Source / Source-Available / Hybrid HackerOne + Bugcrowd targets** (protocols, OSS SaaS backends, AI/MCP servers, SDKs, browser extensions, live client bundles). OSS / hybrid targets provide zero CAPTCHAs, avoid home-IP WAF bans, support local container/unit **Tight Loops** (`cargo test`, `go test`, `pytest`, Docker), and deliver deterministic `file:line` root-cause proofs clearing **`signal_bootstrap`** (`Signal >= 3.0`) cleanly:

$$\text{Signal} = \frac{7 \times \text{Resolved} + 0 \times \text{Informative} + (-5) \times \text{N/A}}{\text{Resolved} + \text{Informative} + \text{N/A}}$$

In Phases 1–2, pure-Python **`intake.py`** tracks `bounty-targets-data`, public H1/Bugcrowd scopes, GHSA, and 5-minute CT/JS-`ETag`/Git watchers (`0 MB` Docker RAM), storing flat `var/twins/<program>/*.txt` manifests for minifier-immune line diffs (`new_lines - old_lines`). In **Phase 3 on Arch Linux**, self-hosted **HuntDeck Docker (`mem_limit: 512m`) returns** to provide private-invite sync and full historical `/api/v1/disclosed` duplicate matching ahead of `bounty_ev`.

**Considered Options:**
- **Running HuntDeck Docker (`512m`) during Phase 1 Windows dev OR dropping HuntDeck permanently in Phase 3+:** Either wastes WSL2 RAM on Windows too early, or loses private-invite ingestion and full historical disclosure search during live hunting.

**Consequences:**
- Zero Windows Docker bloat in Phases 1–2, full private-invite and disclosure search in Phase 3+, and reliable path to H1 Signal >= 3.0.

---

## ADR-0006: Direct `bwrap --unshare-net` Worker Wrapper (Fixing Droid's 23-Domain/Singleton Leaks), Test Session Store, and Agent-Driven Host Chrome CDP

**Status:** accepted

Codebase verification uncovered **two P0 containment defects** in Droid's built-in `DroidSandboxManager`:
1. `DroidSandboxManager.ts:70-97, 1279-1286` unconditionally prepend **23** `DEFAULT_FACTORY_DOMAINS` (`*.factory.ai`, `*.workos.com`) even when `allowedDomains: []`, causing `getProxyEnv()` (`lines 803-817`) to inject `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` inside `bwrap`—so rogue `curl` blocks 60s on `DOMAIN_PROMPT_TIMEOUT_MS` (`SandboxPermissionPrompt.ts:673`) instead of failing immediately at the kernel.
2. `SandboxService` initializes **once process-wide** in `droid daemon` (`droid/src/entrypoints/daemon/run.ts:628-638`), so strict global lockdown breaks normal `zgx` coding sessions.

On Arch Linux (Phase 3+), Hackbot wraps workers directly in a **15-line `bwrap --unshare-net` launcher** (scrubbing proxy env vars, bind-mounting only `/run/hackbot/hb.sock` + worker `cwd`, hiding host `0600` `hunt.sqlite*`, `~/.daemon/ipc-token`, `~/.factory`, Host Chrome CDP socket/profile, and sibling transcripts)—guaranteeing instant kernel `ENETUNREACH` while leaving `zgx` coding sessions untouched. On Windows (Phases 1–2), workers use `HB_URL=http://127.0.0.1:27777` + `HB_CAP_TOKEN` (validated O(1) via `runs.cap_token_hash`). Host `hackbot.gateway` dials upstream via **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (with Browser A `hb browse execute` fallback when rolling Arch Chromium drifts past `131` for `cf_clearance`).

**Test Session Store & Dual-Paired Agent-Driven Chrome via CDP (`@opencode/browse`):**
- Disposable hunting accounts (`user_a`, `user_b`, `admin`) live in `hunt.sqlite` `sessions`, scrubbed by `hb pack` on export.
- **Browser A (`hunt-browser`):** Dedicated hunting Chromium profile with `--proxy-server=http://127.0.0.1:<local_gate_port> --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`, driven by hunting agents via `hb browse`.
- **Browser B (Host Chrome via CDP — Trusted Host Helper Agent ONLY, NEVER Hunting Agents):** Hunting agents **never** touch Host Chrome. Instead, a **trusted host-side helper agent driving Host Chrome adaptively via CDP (`@opencode/browse`)** handles Brake 3 **`Stage Draft` + `browse handoff`** (adaptively filling dynamic H1/Bugcrowd React forms in Host Chrome while human clicks **Submit**) and scoped host-only **`hb otp read`** (dedicated bounty Gmail profile recommended; optional headless `imaplib` remains available without replacing CDP). CAPTCHA/card/SMS/manual-sales walls auto-drop cleanly.

**Considered Options:**
- **Using Droid's `DroidSandboxManager` globally:** Leaks 23 default domains + SRT proxy env vars and breaks normal `zgx` chats.
- **Rigid static DOM/selector scripts on H1/Bugcrowd or sacrificing CDP draft staging:** Static scripts break on dynamic React forms, whereas an agent driving Host Chrome via CDP adapts reliably while keeping Submit human-only.

**Consequences:**
- Kernel `ENETUNREACH` airgap with zero `zgx` interference, seamless Windows dev, O(1) token auth in `runs`, and adaptive agent-driven Host Chrome CDP staging isolated strictly from hunting agents.

---

## ADR-0007: `hb slice` (Boundary/Destructive-State + Comment-Skeptic), Hybrid FK Grafting (`hb sweep` Captured-Flow ID Swap + LLM `hb replay --set`), and 5 Lean Skills

**Status:** accepted

To fix the `0/2` unguided static eval failure across *every* model equally without brittle full-repo dumps or bloated schema fuzzers:
1. **`hb slice` (Micro-Scope Adversarial Slicer):** Deterministic extractors (`ast-grep` / call-graph / boundary filters) + `Neon` partition targets into **500–2,500 LOC (3–10 file)** slices around **(a) Trust-Boundary Crossings** (enforcing bidirectional checks on read/decrypt AND write/wrap flows) and **(b) Destructive State Transitions** (backward-slicing state resets/key-wraps including internal fault/restart callers like `Decision::Failure -> Msg::RestartHeight`). Embeds **Comment-Skeptic falsification** of developer `"safe because..."` assumptions, bug-bounty rules, upstream-pin guardrails, and executable Tight Loops.
2. **Hybrid Foreign-Key Grafting (`hb sweep` Captured-Flow ID Swap + LLM `hb replay --set`):** Instead of building a multi-month 0-turn JSON schema-guessing fuzzer (which floods `400 Bad Request`), keep **both** the high-ROI halves cleanly:
   - **Deterministic `hb sweep` Captured-Flow ID Swap (~60 lines):** Replays captured multi-actor flows (`hb authz-matrix`, `soft404`, CORS, `hb js unlock-flags`) AND swaps `UserA`'s recorded IDs (`observations.entities_json`) into `UserB`'s **already-valid** captured write flows whenever field names/types match—sweeping dozens of endpoints at 0 LLM tokens.
   - **LLM-Driven `hb replay <flow_id> --actor user_b --set json.path=val`:** On complex nested webhooks/clones/exports where field names differ or multi-field state matters, hunting agents inspect `observations.entities_json` + captured flows and target nested references surgically.
3. **Atomic Hypotheses + 5 Lean v1 Skills:** `Stop` accepts `claimed`, `dead_end`, or honest `blocked` (`hb hyp close --status blocked --reason ...`). Five lean skills (`bb-recon`, `bb-web-authz`, `bb-client-browser`, **`bb-whitebox`**, **`bb-falsify`**) power all runs equally during Phases 1–3 (`bb-mobile` & `bb-native-rce` deferred to v2).

**Considered Options:**
- **Eliminating *all* deterministic cross-tenant ID swaps when cutting the 0-turn JSON schema fuzzer:** Throws away free 0-token coverage over already-captured valid write requests where matching `entities_json` IDs can be swapped cleanly in ~60 lines.

**Consequences:**
- Zero-token captured-flow ID swap breadth + LLM semantic grafting depth + high-attention `hb slice` code coverage across every model equally.

---

## ADR-0008: Opposite-Family 1-Step Clean-Room Falsifier, Phase 1 Windows `Arc S1/M2` Gate, and Single-Model Conveyor Eval #2 LAST

**Status:** accepted

Every Claim passes three clean brakes:
1. **Brake 1 — Mechanical Gate (0 tokens):** Verifies live Approved Scope, SHA-256 hashes, real `observations.flow_id`s, verbatim code citations at pinned commit SHAs, clean-tree diff provenance, Negative Control presence, non-bare OAST impact proof, and live duplicate pre-check (using `intake.py` feeds + GHSA in Phases 1–2, plus HuntDeck `/api/v1/disclosed` in Phase 3+).
2. **Brake 2 — Single-Step Opposite-Frontier-Family Clean-Room Falsifier:** Because Brake 1 passes only ~1–5 real claims/day, we spawn **1 Clean-Room Falsifier** (`/tmp/hb-falsify-<claim_id>`, `allowedSkills: ["bb-falsify"]`, read/replay-only `HB_CAP_TOKEN` scoped to `<claim_id>`) enforcing **opposite frontier family**: **`Opus 4.8`** (`custom:claude-plan-opus-4-8`) verifies **all High/Critical claims AND any claim directly authored by `Neon`** (eliminating same-family blind spots if `Neon` designed or authored the slice); **`Gemini 4 Neon`** verifies workhorse Low/Medium claims. Directly runs `repro_cmd` and the Negative Control, verifies upstream/doc exclusions and *"judged by its patch"*, and outputs `STAGE`, `REJECT(ratchet_note)`, or at most one optional **`NEEDS_CLARIFICATION(question)`** turn back to the hunter.
3. **Brake 3 — Read-Only GFM Finding Chat + Trusted Host Chrome CDP Staging:** Dedicated non-blocking Zeron chat per Finding; human `/stage <claim_id>` runs trusted Host Chrome CDP `Stage Draft` (`browse handoff`) and human clicks **Submit**; `/reject <claim_id> <reason>` feeds `Haiku 5.5` + Matt Pocock `retro` Ratchets.

**Two-Stage Empirical Validation (`Arc S1/M2` Phase 1 Check → Single-Model Conveyor Eval #2 LAST):**
- **Phase 1 Windows Gate (`Arc S1, M2`):** Before writing web/intake automation, verify the role-agnostic `hb slice` + `bb-whitebox` + Tight-Loop core rediscovers `S1`/`M2` blindly on Windows.
- **Phase 4 Single-Model Conveyor Eval #2 (LAST):** With the **entire basic Hackbot built (all skills, tools, `hb slice`, `hb sweep`, `hb replay --set`, Brake 1, Conveyor mode — everything except per-model role config)**, run **each candidate model one at a time solo in Conveyor mode** across `Arc (S1, M2)` + curated real targets + **3–4 hardened decoys** (`0` decoy FPs allowed) and **compare Eval #2 directly side-by-side against Eval #1**. Only after that comparison do we decide per-model roles and populate the **Domain-Specialist Model Routing Table**.

**Considered Options:**
- **Allowing `Neon` to clean-room falsify High/Critical or `Neon`-authored slices itself, OR mixing models prematurely in Eval #2:** Creates shared frontier blind spots in Brake 2 and confounds single-model vs. multi-model attribution in Eval #2.

**Consequences:**
- Independent opposite-family verification on every critical or `Neon`-touched claim, clean baseline check in Phase 1, and statistically clean Eval #2 vs. Eval #1 model attribution before specialization.
