# Hackbot Architecture Decision Records

Recorded strictly for decisions that are hard to reverse, surprising without context, and the result of genuine trade-offs (per `domain-modeling/ADR-FORMAT.md`).

---

## ADR-0001: Linux-Native Single-Host Execution Floor

**Status:** accepted

We will run the entire stack—Zeron, Daemon, Droid, `opencode browse` (Chrome/Chromium), self-hosted HuntDeck (Docker), `huntd`, the fail-closed `netns` Gateway, DuckDB, and the full security CLI toolchain—natively on barebones Arch Linux (Ryzen 5 5600H, 16 GB RAM + 16 GB swap, GTX 1650, plugged in 24/7) instead of Windows + WSL2.

**Considered Options:**
- **Windows-native Droid + WSL2 CLI toolbox:** Avoids OS migration, but sacrifices Droid's Linux-gated kernel sandbox (`DroidSandboxManager` `bwrap` + embedded `seccomp`), forfeits true `netns`/`nftables` containment for agent commands, incurs cross-OS socket/filesystem/Chrome bridge friction, and risks Windows Defender quarantining PoCs and wordlists.
- **Remote Linux VPS:** Strong isolation, but violates the \$0 cloud-spend constraint.

**Consequences:**
- Unlocks kernel-enforced `bwrap`/`seccomp` sandboxing, real `netns`/`nftables` fail-closed egress, native Docker repro containers, CUSE kernel stubs, `systemd` cgroup memory limits, and every Linux security binary (`subfinder`, `httpx`, `katana`, `nuclei`, `ffuf`, `jadx`, `frida`, `gdb`, `ghidra`, `interactsh`).
- Because physical RAM is 16 GB, `huntd` must enforce resource-class semaphores (`light_io`, `browser`, `heavy_compute`) and `systemd` `MemoryHigh`/`MemoryMax` caps on heavy builds/containers to prevent swap thrashing.

---

## ADR-0002: Clean-Slate `huntd` Control Plane Over Porting Software Factory's PR Store

**Status:** accepted

We will build a clean, bug-bounty-native control plane (`huntd`, backed by SQLite for transactional state/queues and DuckDB for forensic HTTP/JS/duplicate analytics) rather than porting and generalizing Droid's Software Factory backend store (`droid/packages/software-factory-db/src/store.ts`, 5,874 lines).

**Considered Options:**
- **Port and generalize Software Factory locally:** Would reuse Factory's worker pool and inbox UI, but requires emulating a 15-route Firestore-shaped transactional batch API and warping PR-centric entities (`Change → PR → Steward → autoMerge`) into bug-bounty workflows (scope approvals, kill timers, parallel hypotheses, mechanical gates, detached blind falsifiers, and post-submission triage tracking).
- **Missions 1.0 (`MissionRunner`):** Assumes a known upfront feature/milestone plan; incompatible with emergent vulnerability discovery.

**Consequences:**
- Zero PR impedance mismatch and zero Firestore emulation baggage, while directly adopting Software Factory's strongest patterns: concurrency-capped pools with orphan recovery, durable lock-safe per-stage memory, versioned `skillsHistory`, and Matt Pocock's `software-factory` Task/Trigger/Run/Runner + three-brake model.
- Software Factory remains untouched for future general software-engineering work in `daemon-v2`.

---

## ADR-0003: Dual Execution Modes — Disposable Conveyor Runs Plus Deterministically Promoted Live Workstream + Ledger

**Status:** accepted

All qualified Targets enter the 24/7 **Conveyor** as stateless, fresh-context disposable Droid Runs driven by `huntd`. Any Target—whether a high-ceiling whale or a normal-EV target—is promoted into a live Droid **Workstream** with **Ledger** enabled strictly via five deterministic `huntd` **Promotion Triggers** (backed by a high-ceiling 2nd-family anti-miss safeguard) or a manual operator click, never via unverified LLM whim. Both modes converge on the exact same Mechanical Gate → Blind Falsifier → Review Card pipeline.

**Considered Options:**
- **Workstreams for every target:** Clutters the Daemon sidebar with dozens of dead-end sessions, accumulates megabyte orchestrator prose transcripts, and adds Ledger ceremony to 90% of targets that die in under 2 hours.
- **Conveyor-only (no Workstreams):** Cannot support multi-day, multi-surface hunts where 2–4 specialist agents need live 2-way `SendMessage` collaboration, shared Target Wiki evolution, and optional human mid-flight steering.

**Consequences:**
- Conveyor Runs never wait for a human and auto-archive cleanly on Dead End; promoted Deep Hunts inherit the Target's Dated Target Wiki, Surface Map, Coverage Matrix, and Dead Ends so zero work is repeated.
- Requires upgrading `SpawnAgent` in Droid with per-agent `model`, `reasoningEffort`, `allowedSkills`, `worktree`, `toolExecutionMode`, and `detachSpace` overrides, plus adding `notify_parent` and `wait_any` to Zeron MCP.

---

## ADR-0004: Self-Hosted HuntDeck Plus Five High-Alpha Local Extensions for Intake

**Status:** accepted

We will self-host open-source HuntDeck locally in Docker as our primary multi-platform Program, Scope-Diff, Disclosed-Report, and Webhook Intake Engine (covering HackerOne, Bugcrowd, Intigriti, YesWeHack, Independent programs, and private invites without Cloudflare bot gates), and layer five focused extensions around it without forking HuntDeck's core: (1) Anti-AI/Anti-Automation ToS classifier, (2) Codebase-sharing & sibling-app dedup detector, (3) Per-asset freshness/resolved-count scorer, (4) GitHub security-path commit/release + live JS bundle/OpenAPI/GraphQL diff watchers, and (5) a Project-Zero-style Variant Sweeper.

**Considered Options:**
- **Custom scrapers for H1/Bugcrowd/Intigriti/YesWeHack:** High ongoing scraper breakage and maintenance cost for commodity functionality HuntDeck already solves.
- **Public `huntdeck.io`:** Cloudflare-challenged for scripts, public-only (no private invites), and webhooks disabled.

**Consequences:**
- Eliminates almost all platform-scraping maintenance while automatically capturing `"Before you test"` mandatory headers and keeping an 11k+ cross-platform disclosed index fresh.
- HuntDeck scope syncs **never** auto-authorize outbound active traffic; brand-new Programs remain gated behind the human Approved Scope signature.

---

## ADR-0005: Clean-Slate NetNS Gateway with Zero-Secret Wire Injection and `opencode browse` CDP Reuse

**Status:** accepted

We will replace the legacy `BB`/`mitm-gate` workspace sprawl from scratch with one cohesive Linux package (`huntcore` + `hb` Code-Mode SDK): a minimal root-owned `netns` `mitmproxy` Gateway enforcing fail-closed scope/CIDR/method/rate/WAF circuit breakers, a **Zero-Secret Vault** injecting test-account cookies, tokens, and mandatory bounty headers on the wire, a DuckDB forensic traffic/evidence lake, impact-gated OAST (`interactsh`), and the operator's existing `opencode browse` (CDP) routed through the Gateway instead of building a second Playwright browser layer.

**Considered Options:**
- **Caido headless daemon + Droid SRT Sandbox:** Strong human debugging UI (which the operator explicitly never wants to touch), but lacks fail-closed method/budget circuit breakers and zero-secret wire credential injection.
- **Droid SRT Sandbox alone (no MITM proxy):** Loses unified cross-tool HTTP capture into DuckDB, loses differential replay of captured browser flows, and exposes raw credentials to agent processes.

**Consequences:**
- Agent processes and transcripts never contain raw test-account cookies or API keys, eliminating accidental credential leaks in PoCs or reports.
- Every browser flow executed via `opencode browse` automatically lands in DuckDB for `hb authz-matrix` multi-account replay and JS bundle extraction.

---

## ADR-0006: Dual-Layer Coverage — Harness-Enforced Surface Checklists Plus Eleven Matt-Pocock-Style Core Skills

**Status:** accepted

Because fast Chinese open-weight workhorse models (`DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`) can skip systematic "boring" checks when prompted purely open-endedly—while 35–40 flat textbook skills violate `writing-for-agents` context-load discipline—we split hunting guidance into two layers:
1. A **Mechanized Surface Coverage Matrix** (deterministic `hb`/CLI scans + per-surface DuckDB checklists for Web/API, SPA/Client, Source Repo, Cloud/MCP, Mobile, and Native, enforced by a Droid `Stop` Hook before run exit).
2. **Eleven razor-sharp core skills** (5 pipeline + 6 elite security domains) with deep disclosed `references/` trees, written strictly in Matt Pocock's `writing-for-agents` + `chief-of-staff` + `diagnosing-bugs` idiom, isolated via canonical `allowedSkills` in `resolveEffectiveSkills.ts`, with all recursion/tool/retry bounds enforced mechanically in the harness (per `subagent-recursion.md`), never prose.

**Considered Options:**
- **35–40 flat domain/bug-class skills:** High always-loaded context load, routing misfires, and redundant textbook no-ops.
- **Minimal skills without checklists:** High miss rate on classic high-yield bug bounties (IDOR, BFLA, XSS, SQLi, SSRF, mobile exported components) when driven by fast open-weight workhorses.

**Consequences:**
- Any single worker sees only 4–6 role-appropriate skills (Hunters never see Falsifier or packaging skills; Blind Falsifiers never see Hunter notes), guaranteeing both 100% classic-bug coverage rigor and elite non-obvious attack depth.

---

## ADR-0007: Three-Pool Dynamic Model Router with Gemini 4 Neon Advisor Gate

**Status:** accepted

Rather than maintaining an unrealistic 36-cell `(domain × phase)` model lookup table on Day 1—or locking models by guesswork—active v1 routing uses **three simple config pools** governing **both** Conveyor Mode and Deep Hunt Mode, calibrated empirically *after* plumbing via a `Haiku 5.5` historical transcript audit and a Droid `eval-hillclimb` benchmark shootout (`blindtest-flash/` + curated real targets + non-vulnerable decoys):
1. **`workhorse_pool`** (ranked fast daily drivers: Stall-Rotate on stagnation, 2-Family Blind Racing on top-10% ultra-fresh targets, and guaranteed opposite-family Blind Falsification).
2. **`frontier_brain`** (**Gemini 4 Neon via `agy` over Zeron MCP** as the sole primary frontier brain—High/Critical Blind Falsification, Jury tie-breaker, Deep Hunt architect, and **Conveyor Advisor Gate** intercepting worker doubts before anything interrupts the human; `Opus 4.8` in Droid strictly an optional 3rd-family diversity juror or `agy` fallback; Opus 5.5 and GLM dropped; no 1h cache policy).
3. **`cheap_utility_model`** (`Haiku 5.5` med for transcript mining, 1-in-5 Retros, Wiki linting, and eval grading).

DuckDB silently logs `(model, domain, task_type, outcome)` on every run so a **Four-Gear Telemetry Bandit Router** (documented as v2 evolution in the architecture) can activate cleanly once 100+ real outcomes accrue.

**Considered Options:**
- **Static abstract role slots:** Fails to recover when a model stalls and cannot exploit uncorrelated blind spots via 2-family blind racing.
- **Immediate 36-cell contextual bandit:** Insufficient calibration data upfront and unnecessary configuration complexity.

**Consequences:**
- Workers in the headless Conveyor never spam the human with technical doubts; `Neon` resolves technical/architectural questions and only passes genuine human-only gates (scope approval, final submission, login/2FA, legal ambiguity).

---

## ADR-0008: Three-Brake Anti-Slop Verification Pipeline and Zero-Debug Human Review

**Status:** accepted

Following Matt Pocock's `software-factory` law (*"accelerators without brakes make a slop cannon"*), no Claim can reach the human operator without passing three sequential brakes: (1) a zero-token **Mechanical Gate** (live scope, SHA-256 hashes, `flow_id` linkage, verbatim pinned code citations, pristine-copy mutation-diff check, Coverage Matrix closure, Negative Control presence, and HuntDeck + GHSA duplicate pre-check), (2) a detached, cross-family **Blind Falsifier** (and heterogeneous **Jury** + `Neon` on High/Critical or splits, with zero access to Hunter prose or Space transcripts), and (3) a self-contained **Zero-Debug Review Card** in the Daemon `zgx` Hackbot Plugin (with 1-click Draft Staging, Request More Proof, or Reject-with-Reason feeding automatic 1-in-5 `Retro` and `Ratchet` cycles).

**Considered Options:**
- **Same-workstream reviewer sharing the Space:** Empirically leaks Hunter reasoning and produces sycophantic confirmation bias.
- **Human debugging raw proxy logs / Caido:** Violates the operator's hard zero-debug UX constraint.

**Consequences:**
- Guarantees the human only spends attention on submission-ready, independently reproduced, duplicate-checked findings—and every rejection permanently hardens the system's brakes.