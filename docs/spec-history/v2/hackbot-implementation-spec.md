# Hackbot — Implementation Specification (v2 Simplified)

*(Structured strictly per Matt Pocock's `to-spec` template: Problem Statement, Solution, Extensive User Stories, Implementation Decisions with clean contracts/schemas and zero brittle code paths, Testing Decisions at highest seams, Out of Scope, and Phased Build Roadmap with Benchmark Calibration LAST.)*

---

## Problem Statement

As a solo security researcher operating on a single local Arch Linux laptop (Ryzen 5 5600H, 16 GB RAM, \$0 cloud spend) with Zeron (`zgx`) and Droid, ad-hoc bug hunting fails in five concrete ways:
1. **2026 Duplicate Decay & Signal Gating:** On low-friction public web assets, rival AI bots sweep obvious bugs within 6–48 hours—and high-paying HackerOne programs gate submission behind Signal ≥ 3.0 (requiring 3 clean valid reports first).
2. **Orchestrator Prose Tax & Over-Complicated Plumbing:** Driving hunts through bloated chat threads wastes hundreds of turns on mechanical checks and leaks Hunter bias into Reviewers, while over-engineered multi-DB/plugin stacks waste weeks before finding a single bug.
3. **Open-Weight Coverage Gaps vs. Context Bloat:** Fast Chinese open-weight workhorses skip classic high-yield bugs when prompted open-endedly, yet loading 35–40 verbose skills or 200-tool MCP servers ruins routing and attention.
4. **Three Droid Isolation Gaps:** Droid currently lacks canonical `allowedSkills`, per-agent `SpawnAgent` overrides (`model`, `allowedSkills`, `worktree`, `ScriptOnly`, `detachSpace`), and local Linux wiring for its existing Context Store, Ledger, Hooks, and kernel `bwrap`/`seccomp` sandbox.
5. **Operator Attention Drain:** Routine scope checks, mid-run worker doubts, platform scraping, proxy debugging, and manual report assembly pull operator attention away from final finding review.

---

## Solution

Build one clean, Linux-native background Python service (`hackbot`, under `systemd --user`) backed by **one `hunt.duckdb` database**, **self-hosted HuntDeck (Docker)**, and **three surgical Droid primitives**, presenting a zero-debug operator experience inside **one pinned "Hackbot HQ" chat in Zeron (`zgx`)** using native `show_visual` interactive cards:
- **2026 Freshness + Fast-Strike + `signal_bootstrap` / `bounty_ev` Campaign Modes:** Catch 0–48h drops and code/JS diffs within minutes, run a 15–30 min Fast-Strike sweep for low-hanging fruits, farm 3-for-3 HackerOne Signal ≥ 3.0 first, then switch to pure unique-payout EV.
- **Universal `Gemini 4 Neon` Executive Gate** (`agy` via Zeron IPC; **`Opus 4.8` via Zeron's Droid harness, NOT Claude Code CLI**, as fallback / optional 3rd juror): Handles *every* non-submission decision—scope sign-off, drop/1x/2x-race/promotion calls, and worker doubts—escalating to the human only for physical blockers (login/2FA/CAPTCHA) or high-risk legal ambiguity. **Final Submission** is unconditionally human-only.
- **Irreducible Wire Floor:** Root-owned Linux `netns`/`nftables` `mitmproxy` Gateway (~450 LOC) + **Zero-Secret Vault** + existing **`opencode browse` (CDP)** + impact-gated `interactsh` + thin **`hb` Code-Mode SDK** (via Droid `ScriptOnly`).
- **Dual-Layer Coverage + 3 Brakes:** Mechanized Surface Coverage Matrices enforced by Droid `Stop` Hooks + **9 lean Matt-Pocock-style runtime skills** (3–4 per Hunter, 1 per Blind Falsifier) + Zero-Token Mechanical Gate + Detached Opposite-Family Blind Falsifier + Zero-Debug `show_visual` Review Cards. Offline `Haiku 5.5` transcript mining, Matt Pocock `retro`, and Droid `eval-hillclimb` benchmark calibration run **outside live hunting** and execute as the **final stage** on the finished system.

---

## User Stories

### Intake, 2026 Freshness, Signal Bootstrap & Fast-Strike
1. As an operator, I want self-hosted HuntDeck (Docker) to continuously sync HackerOne, Bugcrowd, Intigriti, YesWeHack, Independent programs, and my private invites locally without Cloudflare gates, so that I never maintain platform scrapers.
2. As an operator, I want a `signal_bootstrap` Campaign Mode active initially that admits fast-triaging, low-competition HackerOne VDPs and low-bar programs (> 90% response efficiency, < 3-day triage) until I land 3 clean valid reports (Signal ≥ 3.0), so that I unlock Signal-gated high-paying bounties without risking N/A or duplicate penalties.
3. As an operator, I want a `bounty_ev` Campaign Mode (default once Signal ≥ 3.0 is met) that drops VDPs/\$0 classes and optimizes strictly for `P(unique) × Payout`.
4. As an operator, I want realistic 2026 freshness decay filtering that prioritizes 0–48h drops (and 2–14d friction-gated authenticated/private/white-box surfaces) while dropping low-friction public web assets > 48–72h old and barren > 14d 0-resolved assets with no new diffs, so that compute never burns on picked-over surfaces.
5. As an operator, I want an Anti-AI / Anti-Automation ToS classifier inspecting HuntDeck policies and `"Before you test"` rules to drop anti-bot programs before any active packet fires, so that zero testing violates program ToS.
6. As an operator, I want a shared-code sibling detector flagging multi-listing vendor suites, so that a known issue in one app prevents duplicate effort on sibling apps.
7. As an operator, I want local watchers monitoring in-scope GitHub repos for releases and security-path commits (`auth/`, `acl/`, `crypto/`, `parser/`, `webhook/`, `mcp/`, lockfiles) and approved web targets for live JS chunk/route/OpenAPI/GraphQL/RSC diffs, so that 0-hour regressions enter hunting immediately.
8. As an operator, I want a Project-Zero Variant Sweeper scanning approved repos and assets whenever a real local Finding, HuntDeck disclosure, or GHSA advisory lands, so that one discovered pattern multiplies into multiple reports.
9. As an operator, I want every 0–48h drop to immediately run a 15–30 minute **Fast-Strike Lane** (mechanical pre-pass + rapid classic low-hanging-fruit sweep) before slower deep analysis, so that easy high-signal bugs are captured ahead of rival bots.

### Universal `Neon` Executive Gate & Two Runtime Model Tiers
10. As an operator, I want every non-submission decision—**Approved Scope sign-off**, **Target triage/drop/1x/2x-race/promotion**, Conveyor worker doubts (`hb ask-neon`), Workstream escalations, and policy edge cases—routed to `Gemini 4 Neon` (`agy` via Zeron IPC) first, so that trivial/clear decisions proceed autonomously without interrupting me.
11. As an operator, I want `Neon` to escalate to me in Hackbot HQ *only* for physical human-only blockers (login/2FA/CAPTCHA/paid account setup) or genuinely ambiguous high-risk legal scope, while keeping **Final Submission** unconditionally human-only.
12. As an operator, I want `Opus 4.8` configured strictly as a fallback / optional 3rd-family diversity juror dispatched **through Zeron's Droid harness (`custom:claude-plan-opus-4-8`, NOT Claude Code CLI)**, so that moderation-clean fallback works seamlessly if `agy` is unavailable or a High/Critical Jury splits.
13. As an operator, I want live hunting limited to just two runtime tiers (`workhorse_pool` + `Neon`/Zeron-Droid `Opus 4.8` fallback) with `Haiku 5.5` kept completely outside live hunting (offline workflow/eval tooling only), so that runtime routing stays dead simple.
14. As an operator, I want 2-family blind portfolio racing (`workhorse_pool[0]` + `workhorse_pool[1]` in parallel, blind to each other) triggered strictly on peak windows (< 24–48h fresh drops, < 24h high-payout security commits, ≥ \$10k rich boundaries, or explicit `Neon` order), so that 2× spend hits maximum-EV surfaces.

### Containment, Zero-Secret Vault, `opencode browse` & `hb` Code Mode
15. As an operator, I want all active hunting traffic forced through one minimal root-owned Linux `netns` + `nftables` fail-closed `mitmproxy` Gateway blocking out-of-scope hosts, SNI/Host mismatches, metadata/RFC1918 IPs, forbidden methods, and WAF/429 bursts, so that 24/7 autonomy is legally safe.
16. As an operator, I want a Gateway-owned Zero-Secret Vault injecting test-account cookies, Bearer tokens, API keys, and mandatory HuntDeck headers (`X-Bug-Bounty`) onto outbound wire traffic and redacting them before logging, so that agent processes and transcripts never see or leak raw secrets.
17. As an operator, I want automated active testing restricted by default to read-only discovery, multi-account differential authz probing, and non-destructive canary mutations strictly on my own test accounts/tenants, so that third-party user data is never touched.
18. As an operator, I want my existing `opencode browse` (CDP) Chromium relay routed through the Gateway with a Session Keeper checking auth canaries, so that authenticated SPA flows populate `hunt.duckdb` automatically and only expired logins/2FAs surface to me.
19. As an operator, I want impact-gated `interactsh` OAST integrated into `hb`, with bare DNS/HTTP callbacks auto-rejected at Brake 1 unless paired with concrete security impact.
20. As a hunting agent, I want one thin `hb` CLI/Python SDK driven through Droid's native `ScriptOnly` Code Mode (instead of 200 MCP tool schemas) reading lock-free DuckDB Parquet snapshots and querying live local HuntDeck APIs.

### Three Surgical Droid Primitives & Zero-Plugin Zeron (`zgx`) UX
21. As an operator, I want canonical `allowedSkills` filtering in Droid's skill resolution, so that Hackbot sessions load only their 1–4 role skills and my regular coding skills remain untouched.
22. As a Workstream Lead, I want `SpawnAgent` to accept per-agent `model`, `reasoningEffort`, `allowedSkills`, `isolation` (`worktree` / `clean-clone`), `toolExecutionMode` (`script-only`), and `detachSpace: true` (plus harness-enforced `maxDelegationDepth`), so that Deep Hunts delegate disjoint surfaces cleanly and run truly blind Droid verifiers without Space leakage.
23. As an operator, I want Droid's existing local SQLite `context-store`, `Ledger`, `ScriptOnly` mode, Linux `bwrap`/`seccomp` OS sandbox, and Hackbot `PreToolUse`/`PostToolUse`/`Stop` Hooks wired natively on Arch Linux.
24. As an operator who never wants to debug or maintain a custom sidebar plugin fork, I want the background `hackbot` service to surface interactive `show_visual` Review Cards, live status dashboards, rare human escalations, and `/panic` / `/promote` / `/status` controls inside one pinned **Hackbot HQ** chat in Zeron (`zgx`).

### Conveyor, Deep Hunt Delegation & 16 GB Arch Resource Safety
25. As an operator, I want Conveyor Runs to execute as disposable, fresh-context Droid sessions that auto-archive silently on Dead End, while `Neon`-promoted Deep Hunts (for whales OR normal-EV targets that earn it) launch a live Droid Workstream + Ledger pre-seeded with the Target Wiki, Surface Map, Coverage Matrix, and Dead Ends (zero repeated work).
26. As an operator, I want Deep Hunt Workstreams to assign 1–3 specialist Agents to strictly disjoint attack surfaces (`workhorse_pool[0]`), reserving `workhorse_pool[1]` for crown-jewel 2-family racing / Stall-Rotate / Blind Falsification and `workhorse_pool[2]` for independent Falsification/Jury when `#1` and `#2` both raced.
27. As an operator on barebones Arch Linux (Ryzen 5 5600H, 16 GB RAM + 16 GB swap, GTX 1650), I want `hackbot` to enforce resource-class semaphores (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`) and `systemd` cgroup caps (`MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%`) on heavy builds/containers, so that my machine never swap-thrashes.

### Dual-Layer Coverage, 9 Lean Skills, 3 Brakes & Final-Stage Calibration
28. As a hunting agent, I want `hb` to instantiate a surface-matched Coverage Matrix in `hunt.duckdb`, run deterministic checks automatically, and let a Droid `Stop` Hook enforce closure of classic high-yield checks (IDOR, BFLA, XSS, SQLi, SSRF, races, mobile exported components/internal links) before exit.
29. As a hunting agent, I want 9 lean Matt-Pocock-style runtime skills (3 pipeline + 6 domain specialists) with deep disclosed `references/`, tight 2-second red/green repro loops, mandatory Low→High Chain Passes, Dated Commit-Cited Target Wiki memory, and zero prose recursion guards.
30. As an operator, I want every Claim gated by Brake 1 (zero-token Mechanical Gate checking live Approved Scope, SHA-256, Gateway `flow_id`s, verbatim pinned code cites, pristine-copy mutation diffs, closed Coverage Matrix, Negative Control, and live HuntDeck + GHSA duplicate pre-check) before any verifier token is spent.
31. As an operator, I want every mechanically valid Claim tested by Brake 2 (detached opposite-family Blind Falsifier with `allowedSkills: ["bb-falsify"]` ONLY, escalating High/Critical Claims and splits to `Neon` + optional Zeron-Droid `Opus 4.8` Jury preserving dissent verbatim).
32. As an operator, I want every verified Finding surfaced as a self-contained zero-debug `show_visual` Review Card in Hackbot HQ (`Stage Draft` via `opencode browse`, `Request More Proof`, or `Reject with Reason`), with **Final Submission** strictly manual.
33. As an operator, I want empirical benchmark calibration (`Haiku 5.5` transcript mining + offline Matt Pocock `retro` + Droid `eval-hillclimb` shootout on `blindtest-flash/` + curated real targets + non-vulnerable decoys) executed as the **final stage** on the finished system to lock `workhorse_pool` rankings from real data and ratchet future changes.

---

## Implementation Decisions

### 1. Modules & Single-Package Ownership Boundaries
- **`hackbot` (ONE Python package under `systemd --user` on Arch Linux):**
  - `hackbot.gateway` + `hackbot.vault`: Minimal (~450 LOC) root/dedicated-UID `netns` + `nftables` `mitmproxy` 12.x Gateway + Zero-Secret wire-injection Vault + Global Panic socket teardown.
  - `hackbot.store`: Single writer to **`hunt.duckdb`** (transactional + forensic tables) exporting lock-free Parquet snapshots + Dated Target Wiki helper (`wiki/index.md`).
  - `hackbot.intake`: Self-hosted HuntDeck Docker webhook/delta consumer + live `/api/v1/disclosed` & `/api/v1/match` client + 5 local extensions (Anti-AI ToS, Shared-Code Dedup, 2026 Decay/Campaign-Mode filter, GitHub security-commit + live JS/OpenAPI/RSC diff watchers, Project-Zero Variant Sweeper).
  - `hackbot.orchestrator`: Async event loop (`asyncio`) managing resource semaphores (`light_io`, `browser`, `heavy_compute` + `systemd` cgroup launch), `Neon` Executive Gate (w/ Zeron-Droid `Opus 4.8` fallback), Conveyor Runs (`Fast-Strike` / `1x` / `2x` race), Promoted Workstreams (`launch_workstream`), `hb ask-neon` async bridge, and posting `show_visual` Review Cards into pinned **Hackbot HQ** in Zeron (`zgx`).
  - `hackbot.gate` + `hackbot.pack`: Zero-token Mechanical Gate library + deterministic submission packager (`hb pack`).
  - `hackbot.hb`: Unified CLI + Python Code-Mode SDK invoked via Droid `ScriptOnly`.
- **`daemon-v2` (Exactly 3 Surgical Droid Primitives):**
  1. `allowedSkills` allowlist in canonical skill resolution.
  2. Extended `SpawnAgent` (`model`, `reasoningEffort`, `allowedSkills`, `isolation`, `toolExecutionMode`, `detachSpace`) + harness `maxDelegationDepth` & `allowedTools`.
  3. Local Arch Linux wiring for existing `context-store`, `Ledger`, `ScriptOnly`, `bwrap`/`seccomp` sandbox, and Hackbot `PreToolUse`/`PostToolUse`/`Stop` Hook profile.
- **`hackbot-skills` (9 Lean Runtime Skills):** `bb-recon`, `bb-exploit-proof`, `bb-falsify`, plus the 6 domain specialists (`bb-web-logic`, `bb-client-browser`, `bb-whitebox-protocol` w/ `security-review-guidelines` hook, `bb-cloud-ai-mcp`, `bb-mobile`, `bb-native-rce`), each with disclosed `references/`. Offline evolution reuses Matt Pocock's `retro` + `writing-for-agents` + Droid `eval-hillclimb` directly outside live hunting.

### 2. Single Unified `hunt.duckdb` Schema (Single Writer + Parquet Snapshots)
- **Pipeline Tables:**
  - `programs(program_id, platform, handle, huntdeck_etag, anti_ai_verdict, shared_code_family, required_headers_json, payout_ceiling_usd, approved_scope_hash, approved_by [neon|operator], status, updated_at)`
  - `targets(target_id, program_id, campaign_mode [signal_bootstrap|bounty_ev], freshness_tier [zero_hour|friction_2_14d|diff_0h], exec_mode [fast_strike|conveyor_1x|conveyor_2x|deep_hunt], workstream_session_id, status, ev_score, structural_flags_json, budget_reqs, spent_reqs, kill_at, pool_rotation_count)`
  - `runs(run_id, target_id, task_kind [fast_strike|map|sweep|hunt|chain|falsify|jury|variant], resource_class [light_io|browser|heavy_compute], harness, model_id, model_family, chat_id, status, stall_strikes, retry_count, started_at, ended_at)`
  - `claims(claim_id, target_id, hyp_id, builder_run_id, builder_family, severity_est, cvss_vector, cwe, root_cause_hash, precommitted_bar, repro_cmd, bundle_dir, bundle_sha256, mech_gate_status, mech_gate_json, falsifier_verdict, jury_json, human_status, human_reason, created_at)`
  - `executive_decisions(decision_id, target_id, kind [scope_signoff|triage_dispatch|promotion|advisor_doubt], decided_by [neon|opus48_fallback|operator], action, reason, created_at)`
- **Forensic Analytics Tables (No Duplicate `disclosed_index` — Live HuntDeck HTTP API Used Directly):**
  - `observations(flow_id, ts, program_id, target_id, actor_profile, host, url_hash, method, path_shape, status, content_type, body_hash, body_len, body_ref, scope_status, unreliable)`
  - `denials(denial_id, ts, target_id, host, port, hook, reason, detail)`
  - `js_artifacts(artifact_id, target_id, url, bundle_sha256, extracted_routes_json, permissions_json, graphql_ops_json, first_seen, last_seen)`
  - `coverage_items(item_id, target_id, surface_type, asset_key, check_code, execution_mode [mechanical|semantic], status [open|passed_clean|candidate|na], proof_flow_id, notes, updated_at)`
  - `hypotheses(hyp_id, target_id, domain_skill, boundary, title, precommitted_bar, status, created_by_model)`
  - `dead_ends(dead_end_id, target_id, signature_hash, surface_class, boundary, proof_flow_id, conditions_tested, created_at)`
  - `model_telemetry(run_id, model_id, model_family, domain, task_kind, tokens_in, tokens_out, duration_sec, outcome [unique|dup|fp|dead_end|stall|refusal], recorded_at)`

### 3. Core Contracts (Pointer Envelope & Universal Executive Gate)
```json
// Worker -> hackbot Pointer Envelope (<=150 tokens)
{
  "event": "CLAIM_SUBMITTED | RUN_DONE | STALL_DETECTED | EXECUTIVE_QUERY",
  "target_id": "tgt_01J...",
  "run_id": "run_01J...",
  "artifact_refs": { "claim_id": "clm_01J...", "wiki_pages": ["wiki/targets/tgt_01J.md"] },
  "summary": "One factual line naming concrete outcome or blocker.",
  "metrics": { "tokens": 31200, "requests": 38, "coverage_closed": "14/14" }
}
```

```json
// Universal Executive Gate Request (hackbot -> Gemini 4 Neon via agy; fallback: Opus 4.8 via Zeron/Droid)
{
  "kind": "SCOPE_SIGNOFF | TRIAGE_DISPATCH | CHECKPOINT_PROMOTE | WORKER_DOUBT",
  "target_id": "tgt_01J...",
  "campaign_mode": "signal_bootstrap | bounty_ev",
  "fact_packet": { "huntdeck_summary": {}, "freshness_age_hours": 1.4, "static_smells": [], "primitives": [], "question": "..." },
  "allowed_actions": [
    "APPROVE_SCOPE_AND_FAST_STRIKE",
    "DISPATCH_CONVEYOR_1X",
    "DISPATCH_RACE_2X",
    "PROMOTE_WORKSTREAM_LEDGER",
    "ANSWER_AND_CONTINUE",
    "ROTATE_MODEL",
    "DROP_OR_DEAD_END",
    "ESCALATE_HUMAN"
  ]
}
```

### 4. Security & Privacy Boundaries
- **Privilege Separation:** Gateway + Zero-Secret Vault + `hunt.duckdb` writer run under dedicated `huntgate` UID inside the gateway network namespace. Agent processes run under the unprivileged agent UID inside `bwrap` + `seccomp` with zero read access to the Vault, live `hunt.duckdb`, or scope signing state.
- **No Auto-Submit Invariant:** No component possesses code paths to submit reports externally; `hb pack` strips all local paths/secrets and only stages drafts via `opencode browse` after operator click in Hackbot HQ.

---

## Testing Decisions

Tests assert **external behavior at the highest seams** rather than internal helpers:

1. **Gateway & Zero-Secret Seam (`hackbot.gateway` / `vault`):** Drive real HTTP/TLS/CONNECT traffic through the Linux `netns`/`nftables` Gateway verifying: out-of-scope host denied with zero upstream SYN; SNI/Host mismatch returns 421; metadata/RFC1918 IPs blocked; Vault injects auth & `"Before you test"` headers on the wire while agent reads zero secrets; WAF 429 burst trips quarantine; `/panic` tears down active sockets immediately.
2. **Mechanical Gate & Stop-Hook Seam (`hackbot.gate` + Droid Hooks):** Feed synthetic invalid Claims verifying deterministic rejection for: unapproved asset, missing `flow_id`, mismatched `file:line` citation, dirty git tree / unapplied mutation diff, missing Negative Control, bare OAST ping without impact, unclosed Coverage Matrix rows (blocked by `Stop` Hook), and live HuntDeck `/api/v1/disclosed` or GHSA duplicate hit.
3. **Three Droid Primitives Seam (`daemon-v2`):**
   - `allowedSkills` isolates Hackbot skills from non-Hackbot sessions across Skill tool, reminders, and slash commands.
   - `SpawnAgent({ detachSpace: true, model, allowedSkills, isolation: "worktree" })` launches a child with zero access to Shared Folder documents or transcripts.
   - Conveyor `PreToolUse` Hook routes worker `AskUser` through `hb ask-neon` to `Neon` (mock) and only reaches Hackbot HQ on `ESCALATE_HUMAN`.
4. **Orchestrator, Campaign Mode & Arch 16 GB Semaphore Seam (`hackbot.orchestrator`):** Simulate HuntDeck webhooks in both `signal_bootstrap` and `bounty_ev` modes, 2026 freshness decay cutoffs (0–48h Fast-Strike vs > 48h low-friction drop vs > 14d barren drop), `Neon` → Zeron-Droid `Opus 4.8` fallback on `agy` failure, `Neon` promotion to live Workstream + Ledger with pre-seeded Wiki/Dead Ends, and strict serialization of `heavy_compute` jobs under `systemd` `MemoryMax=8G`.
5. **Final-Stage Benchmark & Decoy Seam (Offline `eval-hillclimb` + `Haiku 5.5`):** Run on the finished end-to-end system against `blindtest-flash/` (Arc S1 + M2) + 6–10 curated real vulnerable targets + **3–4 hardened non-vulnerable decoys** (any Finding on a decoy fails the gate) to lock `workhorse_pool` rankings empirically.

---

## Out of Scope

- **No code edits or implementation in this pass** (spec and architecture deliverables only).
- **No cloud VPS or paid sandbox infrastructure** (100% local Arch Linux, \$0 cloud spend).
- **No autonomous final submission** to any bug bounty platform (unconditionally human-only).
- **No autonomous CAPTCHA solving, SMS bypass, or paid test-account signup** (escalated by `Neon` to human once; Vault + Session Keeper reuse sessions).
- **No custom `apps/zgx/plugins-builtin/hackbot/` sidebar plugin in v1** (pinned Hackbot HQ chat + native `show_visual` cards suffices; optional v2 upgrade).
- **No Rust Zeron MCP `notify_parent`/`wait_any` edits in v1** (`hackbot`'s Python `asyncio` bridge handles async fan-in natively).
- **No porting Droid Software Factory's `store.ts`** and **no separate SQLite DB or duplicated HuntDeck `disclosed_index`**.
- **No runtime `Haiku 5.5` pool** (`Haiku 5.5` + Matt Pocock `retro` remain strictly offline dev/calibration tooling).
- **No human proxy-debugging UI (Caido/Burp)** and **no Day-1 36-cell bandit routing** (telemetry is logged for optional v2 activation).

---

## Further Notes — Throttle-First Phased Build Roadmap (Calibration LAST)

| Phase | Scope | Exit Gate |
| :--- | :--- | :--- |
| **Phase 1 — Arch Floor, `hackbot` Package & 3 Droid Primitives** | `netns`/`nftables` Gateway + Zero-Secret Vault + single `hunt.duckdb` + `hb` SDK + `opencode browse` routing + self-hosted HuntDeck Docker + 5 Intake wrappers + the 3 Droid primitives (`allowedSkills`, upgraded `SpawnAgent`, local Linux `context-store`/Ledger/Hooks/`bwrap`+`seccomp`) | All Gateway, Vault, Mechanical Gate, HuntDeck API, and 3 Droid primitive integration tests pass |
| **Phase 2 — `Neon` Executive Gate, Coverage Matrix, 9 Skills & Hackbot HQ** | Wire `Neon` Executive Gate (w/ Zeron-Droid `Opus 4.8` fallback), pinned **Hackbot HQ** `show_visual` Review Cards + `/panic`/`/promote`, 16 GB Arch resource semaphores, Dated Target Wiki, Surface Coverage Matrices, and the 9 Matt-Pocock-style runtime skills | Full end-to-end dry run (Fast-Strike → Conveyor → Mechanical Gate → Detached Blind Falsifier → Hackbot HQ Review Card, plus `Neon` promotion → Deep Hunt Workstream + Ledger) |
| **Phase 3 — Throttled Live Launch (`signal_bootstrap` → `bounty_ev`)** | Start in `signal_bootstrap` mode with 1 automated trigger at a time (max 1 active target, max 2 rework retries) to farm 3-for-3 HackerOne Signal ≥ 3.0; once unlocked and Brakes 1–2 prove near-zero slop, flip to `bounty_ev` and open full 16 GB Arch semaphores (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`) + 2-family racing on < 48h drops | Signal ≥ 3.0 unlocked cleanly; verified zero-debug bounty submissions; stable < 12 GB RAM ceiling on Arch |
| **Phase 4 (LAST) — Offline Empirical Benchmark Calibration & Continuous Ratchet** | Run offline `Haiku 5.5` transcript mining + Matt Pocock `retro` + Droid `eval-hillclimb` shootout (`blindtest-flash/` Arc S1/M2 + 6–10 curated real targets + 3–4 hardened decoys) across `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, `Opus 4.8`, and `Gemini 4 Neon` | `workhorse_pool` ranked strictly from measured end-to-end data; 0 false positives on decoys; permanent regression gate active for future skill/model upgrades |