# Hackbot Architecture Decision Records

Recorded strictly for decisions that are hard to reverse, surprising without context, and the result of genuine trade-offs (per `domain-modeling/ADR-FORMAT.md`).

---

## ADR-0001: Linux-Native Single-Host Execution Floor (16 GB Arch Linux)

**Status:** accepted

We will run the entire stack—Zeron (`zgx`), Droid, `opencode browse` (Chrome/Chromium), self-hosted HuntDeck (Docker), the single `hackbot` background service, the fail-closed `netns` Gateway, `hunt.duckdb`, and the curated security CLI toolchain—natively on barebones Arch Linux (Ryzen 5 5600H, 16 GB RAM + 16 GB swap, GTX 1650, plugged in 24/7) instead of Windows + WSL2.

**Considered Options:**
- **Windows-native Droid + WSL2 CLI toolbox:** Avoids OS migration, but loses Droid's Linux-gated kernel sandbox (`DroidSandboxManager` `bwrap` + embedded `seccomp`), loses true `netns`/`nftables` containment for agent commands, incurs cross-OS socket/filesystem/Chrome bridge friction, and risks Windows Defender quarantining PoCs and wordlists.
- **Remote Linux VPS:** Violates the \$0 cloud-spend constraint.

**Consequences:**
- Unlocks kernel-enforced `bwrap`/`seccomp` sandboxing, real `netns`/`nftables` fail-closed egress, native Docker repro containers, CUSE kernel stubs, `systemd` cgroup memory limits, and every Linux security binary (`subfinder`, `httpx`, `katana`, `nuclei`, `ffuf`, `jadx`, `frida`, `gdb`, `ghidra`, `interactsh`).
- Because physical RAM is 16 GB, `hackbot` enforces three resource-class semaphores (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`) with `systemd` `MemoryHigh=6G` / `MemoryMax=8G` on heavy builds and containers so the machine never swap-thrashes.

---

## ADR-0002: Single `hackbot` Background Service and Single `hunt.duckdb` Store Over Multi-DB / Software Factory Complexity

**Status:** accepted

We will build **one cohesive Python background service (`hackbot`, managed by `systemd --user`)** owning **one `hunt.duckdb` database** (both pipeline state and forensic HTTP/JS/coverage/dead-end analytics, exporting Parquet snapshots for read-only agent queries) plus the Markdown **Target Wiki**, while querying self-hosted HuntDeck's local HTTP API directly for live scope matching and disclosed-report checks. We will **not** split SQLite (`huntd`) from DuckDB (`huntcore`), will **not** duplicate HuntDeck's disclosed corpus into DuckDB, and will **not** port Droid's PR-centric Software Factory store (`store.ts`, 5,874 lines).

**Considered Options:**
- **Split SQLite (`huntd`) + DuckDB (`huntcore`) + copied `disclosed_index`:** Creates 5 state stores on a single laptop with dual-write sync complexity and stale copies of HuntDeck data.
- **Port and generalize Droid Software Factory:** Requires emulating a 15-route Firestore-style batch store and bending PR/merge verbs into bug-bounty states.
- **Missions 1.0 (`MissionRunner`):** Assumes a fixed upfront feature plan; incompatible with emergent vulnerability discovery.

**Consequences:**
- Collapses five stores down to one `hunt.duckdb` + live HuntDeck API + Markdown Target Wiki, with one single writer eliminating DuckDB lock contention cleanly.
- Keeps Software Factory untouched for future software-engineering work in `daemon-v2`.

---

## ADR-0003: Surgical Three-Primitive Droid Upgrade and Pinned "Hackbot HQ" Chat Over Custom `zgx` Plugin & Rust MCP Forks

**Status:** accepted

We will limit `daemon-v2` modifications to **three irreducible, high-ROI Droid primitives**—(1) `allowedSkills` in `resolveEffectiveSkills.ts`, (2) per-agent `SpawnAgent` overrides (`model`, `allowedSkills`, `isolation: "worktree" | "clean-clone"`, `toolExecutionMode: "script-only"`, `detachSpace: true`, plus harness `maxDelegationDepth`), and (3) local Arch Linux wiring for Droid's existing `context-store`, `Ledger`, `ScriptOnly` Code Mode, `bwrap`/`seccomp` sandbox, and Hackbot Hooks. Operator interaction runs inside a **pinned "Hackbot HQ" chat in Zeron (`zgx`)** using Zeron's already-built `show_visual` interactive cards and desktop notifications rather than a custom `apps/zgx/plugins-builtin/hackbot/` sidebar plugin, and cross-harness async orchestration (`Droid ↔ agy Neon`) runs through `hackbot`'s Python `asyncio` bridge (`hb ask-neon`) rather than blocking on Rust changes to `crates/mcp/src/tools.rs`.

**Considered Options:**
- **Build a custom `apps/zgx/plugins-builtin/hackbot/` Luau sidebar plugin + Rust Zeron MCP `notify_parent`/`wait_any`:** Adds substantial UI and Rust plumbing even though the unified `Neon` Executive Gate reduces human interaction to a handful of verified Review Cards per week and Python `asyncio` already handles concurrent fan-in cleanly.

**Consequences:**
- Native Zeron (`zgx`) interactive GPUI cards with zero custom plugin maintenance and zero Rust MCP blockers in v1.
- A standalone `zgx` sidebar plugin and Rust Zeron MCP push-wake remain clean, optional v2 enhancements if finding volume ever demands them.

---

## ADR-0004: Universal `Gemini 4 Neon` Executive Gate (Everything Except Final Submission) & Two Runtime Model Tiers

**Status:** accepted

Every non-submission decision that would otherwise require human review or brittle hardcoded rules—**Approved Scope sign-off**, **Target triage & promotion (`DROP` / `FAST_STRIKE` / `CONVEYOR_1X` / `RACE_2X` / `PROMOTE_WORKSTREAM`)**, Conveyor worker doubts, Workstream escalations, and ToS edge cases—routes to **`Gemini 4 Neon` (`agy` via Zeron IPC)** first (with **`Opus 4.8` dispatched via Zeron's Droid harness, NOT Claude Code CLI**, strictly as fallback / optional 3rd-family diversity juror). If `Neon` reviews an item and deems it clean, clear, and safe, it signs off and continues autonomously without waking the operator; it escalates to the human only for physical blockers (login/2FA/CAPTCHA/paid accounts) or genuine high-risk ambiguity. **Final Submission** to any platform is unconditionally human-only. Offline engineering tools (`Haiku 5.5` transcript mining, Matt Pocock `retro`, and `eval-hillclimb` calibration) stay **outside** the live hunting runtime, leaving exactly **two runtime model tiers** (`workhorse_pool` + `Neon`/Zeron-Droid `Opus 4.8` fallback).

**Considered Options:**
- **Hardcoded 5-trigger promotion engine + mandatory human click on every new program scope + 3 runtime model pools:** Brittle numeric thresholds misfire on edge cases, interrupt the human on routine scopes, and wire an offline utility model into live runtime routing.

**Consequences:**
- Dramatically fewer human interruptions while making sharper contextual promotion calls than rigid `if/else` rules.
- `hackbot` still computes deterministic factual packets (HuntDeck stats, static AST/route smells, primitive counts) so `Neon` decides on verified facts rather than guesswork.

---

## ADR-0005: Realistic 2026 Freshness Decay, Fast-Strike Low-Hanging-Fruit Lane, and HackerOne Signal Bootstrap Mode

**Status:** accepted

We reject 2024-era `< 30 day` freshness assumptions. In 2026, low-friction public web assets decay within **6–48 hours** under competing AI bots, and a 30-day-old asset with 0–1 resolved reports is treated as barren unless a fresh commit/JS diff lands. Intake supports two explicit **Campaign Modes**: (1) **`signal_bootstrap`** (active first to farm **3 clean, indisputable, zero-duplicate valid HackerOne reports**—explicitly allowing responsive, low-competition VDPs and low-bar programs—to unlock Signal ≥ 3.0 gated bounties), and (2) **`bounty_ev`** (active once Signal ≥ 3.0 is secured, dropping \$0 programs and optimizing strictly for unique payout). Every 0–48h drop immediately enters a 15–30 minute **Fast-Strike Lane** to capture low-hanging fruit before deeper multi-hour or multi-day analysis runs.

**Considered Options:**
- **Permanent VDP ban from Day 1:** Permanently locks the operator out of Signal-3.0-gated high-paying HackerOne programs (such as Arc BBP).
- **Deep-only hunting without Fast-Strike:** Loses easy day-0 wins (missing auth, exposed endpoints, simple IDORs) to faster commodity scanners in hour 1.

**Consequences:**
- Maximizes both immediate Signal unlock and long-term bounty EV across fast low-hanging fruit and deep friction-protected/white-box surfaces.

---

## ADR-0006: Clean-Slate NetNS Gateway with Zero-Secret Wire Injection and `opencode browse` CDP Reuse

**Status:** accepted

We will replace legacy `BB`/`mitm-gate` workspace clutter from scratch with a minimal (~450-line) root-owned Linux `netns` + `nftables` `mitmproxy` Gateway paired with a Gateway-owned **Zero-Secret Vault** (injecting test-account cookies, tokens, and HuntDeck `"Before you test"` headers on the wire so agent processes never read raw secrets), unified HTTP capture into `hunt.duckdb`, impact-gated `interactsh` OAST, and the operator's existing **`opencode browse` (CDP)** routed through the Gateway.

**Considered Options:**
- **Droid SRT Sandbox alone (no MITM proxy):** Cannot hide credentials from agent transcripts, cannot capture unified browser+CLI traffic for automatic `hb authz-matrix` replay, and cannot enforce per-host RPS/daily/WAF circuit breakers.
- **Caido headless daemon:** Adds human debugging UI the operator explicitly refuses to use while lacking zero-secret wire injection and fail-closed method/budget breakers.

**Consequences:**
- Forms the single irreducible safety and telemetry floor making 24/7 autonomous hunting legally safe, leak-proof, and anti-fabrication verifiable.

---

## ADR-0007: Dual-Layer Coverage — Harness-Enforced Surface Checklists Plus Nine Matt-Pocock-Style Runtime Skills

**Status:** accepted

To guarantee 100% rigor on classic high-yield bug classes (IDOR, BOLA, BFLA, XSS, SQLi, SSRF, mobile exported components/internal links) when driven by fast Chinese open-weight workhorses—while obeying Matt Pocock's `writing-for-agents` context-load discipline—we combine (1) a **Mechanized Surface Coverage Matrix** in `hunt.duckdb` enforced by a Droid `Stop` Hook before run exit, and (2) **9 lean runtime skills** (3 pipeline: `bb-recon`, `bb-exploit-proof`, `bb-falsify`; 6 domain specialists: `bb-web-logic`, `bb-client-browser`, `bb-whitebox-protocol`, `bb-cloud-ai-mcp`, `bb-mobile`, `bb-native-rce`) with deep disclosed `references/`. Any single Conveyor Hunter loads only **3–4 skills** via `allowedSkills`; a Blind Falsifier loads **1 skill** (`bb-falsify`). Offline Retros reuse Matt Pocock's existing `retro` + `writing-for-agents` skills directly outside live hunting. All recursion/tool/retry bounds are harness-enforced (`subagent-recursion.md`), never prose.

**Considered Options:**
- **35–40 flat skills:** Bloats always-loaded context with textbook no-ops and degrades routing precision.
- **11 custom runtime skills including custom triage/retro skills:** Duplicates `Neon`'s executive role and reinvents Matt Pocock's `retro`.

**Consequences:**
- Minimal context load per agent, zero role leakage across Hunter/Falsifier boundaries, and mechanical enforcement of classic bug coverage.

---

## ADR-0008: Three-Brake Anti-Slop Verification Pipeline & Final-Stage Benchmark Calibration

**Status:** accepted

Following Matt Pocock's `software-factory` law (*"accelerators without brakes make a slop cannon"*), every Claim must clear three sequential brakes: (1) zero-token **Mechanical Gate** (live Approved Scope, SHA-256 hashes, real Gateway `flow_id`s, verbatim pinned code citations, pristine-copy mutation diff, closed Coverage Matrix, Negative Control presence, and live HuntDeck + GHSA duplicate pre-check), (2) detached opposite-family **Blind Falsifier** (escalating High/Critical Claims and splits to `Neon` + optional Zeron-Droid `Opus 4.8` Jury), and (3) a zero-debug interactive **Review Card** in **Hackbot HQ** (human clicks Stage Draft / Reject / Submit). Empirical model calibration (`Haiku 5.5` transcript mining + Droid `eval-hillclimb` shootout on `blindtest-flash/` + curated real targets + non-vulnerable decoys) runs as the **final stage** once the real end-to-end system is built, rather than prematurely on a half-built skeleton.

**Considered Options:**
- **Calibrate models before building the full workflow:** Benchmarks an unrealistic toy prompt instead of the real `hb` + Coverage Matrix + Hook + Gateway pipeline.

**Consequences:**
- Model rankings (`workhorse_pool` order) reflect true end-to-end performance on the finished harness, with zero-FP proof on hardened decoys before opening full 24/7 concurrency.