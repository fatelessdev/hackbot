# Hackbot — Implementation Specification

*(Structured strictly per Matt Pocock's `to-spec` template: Problem Statement, Solution, Extensive User Stories, Implementation Decisions with contracts/schemas and zero brittle code paths, Testing Decisions at highest seams, Out of Scope, and Phased Build Plan.)*

---

## Problem Statement

As a solo security researcher operating on a single local Arch Linux laptop (\$0 cloud budget) with Daemon, Droid, and Zeron, manual and ad-hoc agentic bug hunting fails in five concrete ways:
1. **Duplicate Timing Loss:** Manually picking targets means finding real bugs weeks after day-0 researchers already claimed them.
2. **Orchestrator Prose Tax & Context Rot:** Driving hunts through one long chat thread burns hundreds of turns on deterministic plumbing (hashing, citation checking, duplicate lookups, form slicing) while leaking Hunter assumptions into Reviewers.
3. **Open-Weight Thoroughness vs. Context Bloat:** Fast open-weight workhorse models skip systematic coverage of classic high-yield bugs when left open-ended, yet loading 35–40 verbose skills or 200-tool MCP servers destroys attention and routing accuracy.
4. **Harness & Isolation Gaps:** Droid Workstreams currently lock all child agents to one model, one skill pool, one working directory, and one shared Space (breaking blind verification), while Zeron MCP blocks serially on `wait_for_turn` without child→parent push-wake.
5. **Operator Attention Drain:** Managing scrapers, debugging broken proxy logs, answering routine mid-run worker doubts, and assembling submission bundles steals time from reviewing genuinely unique, submission-ready findings.

---

## Solution

Build a clean-slate, Linux-native autonomous bug-bounty research OS combining:
- **Self-hosted HuntDeck + 5 local Intake extensions** for continuous, low-competition freshness discovery.
- **A bug-bounty-native `huntd` control plane** (SQLite transactional queue + DuckDB forensic lake + Dated Target Wiki + 16 GB Arch resource semaphores) driving **disposable Conveyor Runs** by default and deterministically promoting high-potential targets into **live Droid Workstreams with Ledger**.
- **First-class Daemon, Droid, and Zeron platform upgrades** (`allowedSkills`, per-agent `SpawnAgent` overrides with `detachSpace` and `worktree`, local airgap `context-store`/`ScriptOnly`/Listeners, Zeron MCP `notify_parent` + `wait_any`, Hook + Linux `bwrap`/`seccomp` profiles, and a native `zgx` Hackbot Plugin).
- **A minimal `netns` fail-closed Gateway with Zero-Secret wire credential injection**, reusing `opencode browse` (CDP), exposed to agents through one thin **`hb` Code-Mode CLI/Python SDK**.
- **Dual-layer coverage** (mechanized surface checklists enforced by Droid `Stop` Hooks + 11 Matt-Pocock-style sharp skills with disclosed `references/`), a **Three-Pool Dynamic Model Router** with a **Gemini 4 Neon Advisor Gate**, and a **Three-Brake Anti-Slop Verification Pipeline** producing zero-debug **Review Cards**, calibrated empirically last via Droid `eval-hillclimb`.

---

## User Stories

### Intake, Freshness & Scope Safety
1. As an operator, I want self-hosted HuntDeck to continuously sync HackerOne, Bugcrowd, Intigriti, YesWeHack, Independent programs, and my private invites locally without Cloudflare gates, so that I stop maintaining brittle platform scrapers.
2. As an operator, I want HuntDeck scope/policy/bounty-change webhooks and delta feeds ingested automatically into `huntd`, so that new assets and reopenings enter triage within minutes.
3. As an operator, I want an Anti-AI / Anti-Automation ToS classifier to inspect every Program's policy and `"Before you test"` block and auto-reject programs forbidding bots or LLMs, so that zero active traffic violates program rules.
4. As an operator, I want a codebase-sharing detector to flag sibling apps sharing a vendor codebase, so that a known issue in one listing does not cause wasted hunting on another.
5. As an operator, I want per-asset freshness and resolved-count scoring (not just program age), so that virgin assets added to mature programs rank ahead of crowded legacy assets.
6. As an operator, I want automated watchers monitoring in-scope GitHub repositories for new releases and security-path commits (`auth/`, `acl/`, `crypto/`, `parser/`, `webhook/`, `mcp/`, lockfiles), so that fresh regressions are hunted before crowds see them.
7. As an operator, I want an automated watcher diffing live JS bundle chunks, extracted routes, OpenAPI specs, and GraphQL/RSC schemas on already-approved Targets, so that newly deployed endpoints trigger immediate hunting.
8. As an operator, I want a Project-Zero Variant Sweeper that extracts the root-cause signature from every verified local Finding, HuntDeck disclosed report, or GHSA advisory and sweeps my approved assets/repos for matching patterns, so that one discovery multiplies into multiple bounties.
9. As an operator, I want brand-new Programs to pause at a single Scope Approval Queue card showing exact in-scope/out-of-scope rules and mandatory `"Before you test"` headers before any active packet leaves my laptop, so that legal scope safety remains strictly human-signed.
10. As an operator, I want already-approved Programs whose assets receive fresh commits or JS diffs to re-enter hunting automatically without pinging me for re-approval (unless new hosts are added), so that freshness velocity stays near-instant.

### Containment, Zero-Secret Vault & Code Mode (`hb`)
11. As an operator, I want all active hunting traffic forced through a root-owned Linux `netns` + `nftables` fail-closed Gateway, so that a buggy script or runaway agent can never reach out-of-scope hosts or cloud metadata IPs.
12. As an operator, I want the Gateway to fail closed on SNI/Host mismatches, forbidden HTTP methods, private/link-local IPs, per-host RPS limits, daily request budgets, and automatic WAF/429 circuit breakers, so that autonomous loops never DoS a target or trigger IP bans.
13. As an operator, I want a Zero-Secret Vault owned by the Gateway to inject test-account cookies, Bearer tokens, API keys, and mandatory bounty headers (`X-Bug-Bounty`) onto outbound wire traffic, so that agent processes and transcripts never see or leak raw credentials.
14. As an operator, I want all automated active testing restricted by default to read-only discovery, multi-account differential authz probing, and non-destructive canary mutations strictly on my own test accounts/tenants, so that third-party user data is never touched.
15. As an operator, I want my existing `opencode browse` (CDP) Chromium session routed through the Gateway with a Session Keeper checking auth canaries, so that authenticated SPA flows automatically populate the DuckDB Traffic Lake and I am pinged only when a login/2FA expires.
16. As an operator, I want impact-gated OAST (`interactsh`) integrated into `hb`, with bare DNS/HTTP callbacks automatically rejected unless paired with demonstrated security impact, so that zero low-value blind-ping noise reaches review.
17. As a hunting agent, I want one thin `hb` CLI/Python SDK invoked via Droid's native `ScriptOnly` Code Mode (instead of 200 MCP tool schemas), so that I can compose multi-step authz matrices, DuckDB queries, JS/code maps, and repro loops cleanly without context bloat.
18. As a hunting agent, I want lock-free SQL read access to DuckDB Parquet snapshots (`observations`, `js_routes`, `coverage_items`, `dead_ends`, `disclosed`), so that I can query thousands of captured flows without contending with the single writer.

### Daemon, Droid & Zeron Platform Upgrades
19. As an operator, I want a canonical `allowedSkills` filter in Droid's skill resolution, so that Hackbot sessions load only bug-bounty skills and my normal coding skills stay completely untouched.
20. As a Workstream Lead, I want `SpawnAgent` to accept per-agent `model`, `reasoningEffort`, `allowedSkills`, `isolation` (`worktree` / `clean-clone`), `toolExecutionMode` (`script-only`), and `detachSpace: true`, so that one Workstream can run heterogeneous specialists and truly blind verifiers cleanly.
21. As an operator, I want Droid's local SQLite Context Store, Listeners, Ledger, `deliverToSessionId`, and `ScriptOnly` Code Mode unlocked locally on Arch Linux, so that Shared Folders, Progress views, and Code Mode work with zero cloud dependency.
22. As an operator, I want Droid's Linux kernel sandbox (`bwrap` + embedded `seccomp` + SRT) and deterministic `PreToolUse`/`PostToolUse`/`Stop` Hook profiles enabled for Hackbot sessions, so that filesystem/network containment, Advisor Gate intercepts, stall detection, and Coverage Matrix enforcement are mechanical rather than prompt-based.
23. As an agent or control plane, I want Zeron MCP to expose `notify_parent` push-wake and `wait_any` multi-chat fan-in with typed ≤150-token pointer envelopes, so that cross-harness orchestration (`Droid ↔ agy Gemini 4 Neon`) is non-blocking and free of prose relay bloat.
24. As an operator, I want a built-in Daemon `zgx` Hackbot Plugin rendering the Scope Approval Queue, Finding Review Inbox, Live Hunts (with 1-click Promote), Arch resource-semaphore gauges, Gateway health, and a Global Panic Switch, so that I operate the entire system from one native desktop UI without touching terminals or debugging tools.

### Conveyor, Deep Hunt Promotion & Hardware Safety
25. As an operator, I want every qualified Target to start in the 24/7 Conveyor as disposable, fresh-context Droid Runs that auto-archive silently on Dead End, so that my Workstreams sidebar stays uncluttered.
26. As an operator, I want `huntd` to evaluate five deterministic Promotion Triggers (high ceiling + rich boundary, ≥2 chainable primitives, <72h monopoly window with 0 resolved, structural security smells, or sibling-asset variant hit) and automatically promote qualifying normal-EV or whale Targets into a live Droid Workstream + Ledger pre-seeded with the Target Wiki, Surface Map, Coverage Matrix, and Dead Ends, so that promising surfaces get multi-agent depth with zero repeated work.
27. As an operator, I want any high-ceiling or <72h Target where `workhorse_pool[0]` reports Dead End to automatically receive a fresh-context sanity pass on `workhorse_pool[1]`, so that one model's blind spot never misses a whale.
28. As an operator on a 16 GB RAM / Ryzen 5 5600H Arch laptop, I want `huntd` to enforce resource-class semaphores (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`) and `systemd` cgroup caps (`MemoryHigh=6G`, `MemoryMax=8G`) on heavy builds/containers, so that 24/7 autonomous operation never swap-thrashes my desktop.

### Dual-Layer Coverage, Multi-Domain Skills & Chaining
29. As a hunting agent, I want `hb` to auto-generate a surface-matched Coverage Matrix in DuckDB, run deterministic probes automatically, and let a Droid `Stop` Hook enforce closure of remaining high-yield classic checks (IDOR, BFLA, XSS, SQLi, SSRF, races, mobile exported components/internal links), so that fast open-weight models never skip obvious bounty classes.
30. As a hunting agent, I want 11 razor-sharp Matt-Pocock-style core skills (5 pipeline + all 6 elite domains: Web/AuthZ, Client/Browser, White-Box/Protocol/CVE, Cloud/IAM/AI-MCP, Mobile, Native/RCE) with deep disclosed `references/`, strict Hunter vs. Falsifier `allowedSkills` isolation, and zero prose recursion guards, so that I load only the exact craft needed for the active surface.
31. As a hunting agent, I want a mandatory bounded Low→High Chain Pass before closing any valid Low or Informational primitive, so that chainable bugs are escalated into High/Critical impact before submission or dismissal.
32. As a hunting agent, I want to construct a Tight Loop (fast, deterministic pass/fail probe) before deep code theorizing and exhaust local `$0` verification options (Docker, CUSE stubs, local emulators) before marking any leg code-traced, so that Claims rest on observed execution.
33. As an operator, I want a Dated, Commit-Cited Target Wiki (`index.md` + ingest/query/lint) shared across Conveyor Runs and promoted Deep Hunts, so that durable program learnings survive compaction without rotting into stale present-tense claims.

### Dynamic Routing, Advisor Gate, Verification & Self-Evolution
34. As a Conveyor worker encountering a technical doubt, ambiguity, or dead end, I want my `AskUser` / `hb ask-advisor` call intercepted and routed to `Gemini 4 Neon` (`agy` via Zeron MCP) first, so that `Neon` resolves technical questions immediately and only forwards genuine human-only gates to the operator.
35. As an operator, I want a Three-Pool Dynamic Model Router (`workhorse_pool`, `frontier_brain` = `Gemini 4 Neon` with optional `Opus 4.8` diversity juror, `cheap_utility_model` = `Haiku 5.5`) governing both Conveyor and Deep Hunt modes with Stall-Rotate and 2-Family Blind Racing on top-10% ultra-fresh targets, so that I get maximum discovery resilience without maintaining a 36-cell routing table.
36. As an operator, I want every Claim blocked by a zero-token Mechanical Gate checking Approved Scope, SHA-256 hashes, real Gateway `flow_id`s, verbatim pinned code citations, pristine-copy mutation diffs, Coverage Matrix closure, Negative Control presence, and HuntDeck + GHSA duplicate clearance before waking any Verifier, so that hallucinated or duplicate claims cost zero verifier tokens.
37. As an operator, I want every mechanically valid Claim evaluated by a detached, opposite-family Blind Falsifier (escalating High/Critical Claims and splits to `Gemini 4 Neon` and optional 3-family Jury) with zero access to Hunter prose or Space transcripts, so that confirmation bias is structurally impossible.
38. As an operator who never wants to debug, I want every verified Finding presented as a self-contained Review Card (Claim, CVSS/CWE, Patch Judgment, Executed-vs-Traced Honesty Table, Negative Control, Duplicate Clearance, Verifier/Jury dissent, and 1-Click Stage Draft / Request More Proof / Reject with Reason), so that I can decide in minutes and click Submit myself.
39. As an operator, I want every human rejection plus 1-in-5 completed hunts to trigger a `Haiku 5.5` Retro (`bb-evolve`, always loading `writing-for-agents`) that updates the Target Wiki and proposes concrete Ratchets to Mechanical Gate checks, Coverage Matrices, or versioned skills (`skillsHistory`), so that the system permanently improves from every mistake.
40. As an operator, I want model-to-pool rankings locked strictly *after* plumbing via a `Haiku 5.5` historical transcript audit and a Droid `eval-hillclimb` benchmark shootout (`blindtest-flash/` + curated real targets + non-vulnerable decoys), and re-run as a regression gate whenever skills or models change, so that routing reflects measured performance rather than guesswork.

---

## Implementation Decisions

### 1. System Modules & Ownership Boundaries

- **`huntcore` (Python package on Arch Linux):** Owns the fail-closed `netns` `mitmproxy` Gateway, Zero-Secret Auth Vault (separate UID ACL), DuckDB single-writer Ingester + Parquet snapshot exporter, Mechanical Gate library, Deterministic Packager, and the unified `hb` CLI + Python SDK.
- **`huntd` (Local Async Daemon under `systemd --user`):** Owns the SQLite transactional pipeline store, HuntDeck webhook/delta consumer + 5 Intake extensions, Target Wiki index manager, 3-Pool Dynamic Router (plus DuckDB telemetry logging for v2 4-Gear evolution), 5 Deterministic Promotion Triggers, resource-class semaphores (`light_io`, `browser`, `heavy_compute`) with cgroup launcher, and Droid/Zeron RPC orchestration client.
- **`daemon-v2` Droid & Zeron Core Extensions:**
  - Canonical `allowedSkills` filter inside Droid's single skill resolution join.
  - Extended `SpawnAgent` contract (`model`, `reasoningEffort`, `allowedSkills`, `isolation`, `toolExecutionMode`, `detachSpace`) and session-level harness recursion/tool caps.
  - Local airgap enablement for Droid's SQLite Context Store, Listeners, Ledger, `deliverToSessionId`, and `ScriptOnly` mode on Linux.
  - Composable Hackbot Hook (`PreToolUse`, `PostToolUse`, `Stop`) + `CommandPolicy` + Linux `bwrap`/`seccomp` SRT Sandbox profile.
  - Zeron MCP `notify_parent` and `wait_any` tools with typed pointer-envelope framing.
  - Built-in Daemon `zgx` Hackbot Plugin (`Scope Approval`, `Review Inbox`, `Live Hunts`, `Panic Switch`) + inline `show_visual` Review Cards.
- **`hackbot-skills` (Isolated Skill Pack):** 11 Matt-Pocock-style core skills + disclosed `references/` trees + `security-review-guidelines` hook for `deep-security-review`, versioned via `skillsHistory` snapshots.

### 2. Core Data Schemas & Contracts

#### SQLite Transactional State (`huntd` — Multi-Worker Queue & State Machine)
- `programs(program_id, platform, handle, huntdeck_etag, anti_ai_verdict, shared_code_family, required_headers_json, payout_ceiling_usd, approved_scope_hash, status, updated_at)`
- `targets(target_id, program_id, mode [conveyor|deep_hunt], workstream_session_id, status, freshness_ts, ev_score, structural_flags_json, budget_reqs, spent_reqs, kill_at, pool_rotation_count)`
- `runs(run_id, target_id, task_kind [triage|map|sweep|hunt|chain|falsify|jury|retro|variant], resource_class [light_io|browser|heavy_compute], harness, model_id, model_family, chat_id, status, stall_strikes, retry_count, started_at, ended_at)`
- `claims(claim_id, target_id, hyp_id, builder_run_id, builder_family, severity_est, cvss_vector, cwe, root_cause_hash, precommitted_bar, repro_cmd, bundle_dir, bundle_sha256, mech_gate_status, mech_gate_json, falsifier_verdict, jury_json, human_status, human_reason, created_at)`
- `promotion_events(event_id, target_id, trigger_code, evidence_json, promoted_by [huntd|operator], created_at)`

#### DuckDB Forensic Analytics Lake (`huntcore` — Single Writer, Parquet Snapshots for Agents)
- `observations(flow_id, ts, program_id, target_id, actor_profile, host, url_hash, method, path_shape, status, content_type, body_hash, body_len, body_ref, scope_status, unreliable)`
- `denials(denial_id, ts, target_id, host, port, hook, reason, detail)`
- `js_artifacts(artifact_id, target_id, url, bundle_sha256, extracted_routes_json, permissions_json, graphql_ops_json, first_seen, last_seen)`
- `coverage_items(item_id, target_id, surface_type, asset_key, check_code, execution_mode [mechanical|semantic], status [open|passed_clean|candidate|na], proof_flow_id, notes, updated_at)`
- `hypotheses(hyp_id, target_id, domain_skill, boundary, title, precommitted_bar, status, created_by_model)`
- `dead_ends(dead_end_id, target_id, signature_hash, surface_class, boundary, proof_flow_id, conditions_tested, created_at)`
- `disclosed_index(report_id, platform, program_handle, asset, cwe, severity, title, disclosed_at, source [huntdeck|ghsa])`
- `model_telemetry(run_id, model_id, model_family, domain, task_kind, tokens_in, tokens_out, duration_sec, outcome [unique|dup|fp|dead_end|stall|refusal], recorded_at)`

#### Pointer Envelope & Advisor Gate Contracts
```json
// Worker -> huntd / Parent Pointer Envelope (<=150 tokens)
{
  "event": "CLAIM_SUBMITTED | RUN_DONE | STALL_DETECTED | PROMOTION_SIGNAL | ADVISOR_QUERY",
  "target_id": "tgt_01J...",
  "run_id": "run_01J...",
  "artifact_refs": { "claim_id": "clm_01J...", "wiki_pages": ["wiki/targets/tgt_01J.md"] },
  "summary": "One factual line with concrete outcome or blocker.",
  "metrics": { "tokens": 38400, "requests": 42, "coverage_closed": "14/14" }
}
```

```json
// Advisor Gate Request (Conveyor PreToolUse intercept -> Gemini 4 Neon via agy)
{
  "target_id": "tgt_01J...",
  "run_id": "run_01J...",
  "question": "Exact technical doubt or decision needed",
  "wiki_index_ref": "wiki/index.md",
  "evidence_refs": ["flow_id:8821", "repo@abc1234:auth.go:40-78"],
  "allowed_resolutions": ["ANSWER_AND_CONTINUE", "SWITCH_APPROACH", "MARK_DEAD_END", "PROMOTE_DEEP_HUNT", "REQUIRES_HUMAN"]
}
```

### 3. Security & Privacy Boundaries
- **Privilege Separation:** The Gateway + Zero-Secret Vault + DuckDB Writer run under a dedicated system/root-owned `huntgate` UID inside the gateway network namespace. Agent processes run under the unprivileged operator/agent UID inside `bwrap` + `seccomp` with zero filesystem read permission to the Vault, raw live DuckDB file, or Approved Scope signing keys.
- **Zero-Debug Packaging Contract:** `hb pack` strips all local paths, hostnames, internal IDs, and Vault actor names, hashes the exact submission body and every attachment, verifies zero secret regex matches, and stages drafts via `opencode browse` only after explicit operator click.
- **No Auto-Submit Invariant:** Neither `huntd`, `hb`, `opencode browse`, nor any skill possesses credentials or code paths to click final platform submission buttons.

---

## Testing Decisions

Tests verify **external behavior at the highest possible seams** rather than internal helper functions:

1. **Gateway Fail-Closed Seam (`huntcore`):** End-to-end tests driving real HTTP/TLS/CONNECT traffic through the Linux `netns` + `nftables` Gateway asserting: out-of-scope host denied with zero upstream SYN; SNI/Host mismatch returns 421; metadata/RFC1918 IPs blocked; Zero-Secret Vault injects headers on the wire while agent process receives zero raw tokens; WAF 429 burst trips quarantine breaker; Global Panic tears down live sockets immediately.
2. **Mechanical Gate & Anti-Slop Seam (`huntcore` + Droid Hooks):** Feed synthetic invalid Claims into Brake 1 asserting deterministic rejection for: unapproved asset, missing `flow_id`, eyeballed/mismatched `file:line` citation, dirty git tree / unapplied mutation diff, missing Negative Control, bare OAST ping without impact, open Coverage Matrix rows (blocked by Droid `Stop` Hook), and known HuntDeck/GHSA duplicate match.
3. **Daemon/Droid/Zeron Protocol Seam (`daemon-v2`):**
   - Integration test verifying `allowedSkills` isolates Hackbot skills from non-Hackbot sessions across Skill tool, reminders, and slash commands.
   - Integration test verifying `SpawnAgent({ detachSpace: true, model, allowedSkills, isolation: "worktree" })` launches a child with zero access to the parent Workstream's Shared Folder or transcripts.
   - Zeron MCP unit/integration tests (`zeron-mcp`) verifying `notify_parent` wakes an idle parent chat and `wait_any` settles immediately on the first completed child in a concurrent batch.
   - Conveyor `PreToolUse` Hook test verifying worker `AskUser` routes to the Advisor Gate (`agy` mock) and only surfaces to the user on `REQUIRES_HUMAN`.
4. **Control Plane & Resource Semaphore Seam (`huntd`):** Simulate HuntDeck webhook bursts, crash/orphan worker recovery, all 5 Promotion Triggers (asserting deterministic `launch_workstream` with seeded Wiki/Dead Ends and zero duplicated work), high-ceiling `workhorse_pool[1]` anti-miss rotation, and concurrent `heavy_compute` tasks confirming strict serialization under `systemd` cgroup memory caps.
5. **Empirical Benchmark & Decoy Regression Seam (`eval-hillclimb`):**
   - **Positive Ground Truth:** `blindtest-flash/` (clean quarantined Arc S1 + M2 repos) + 6–10 curated real-world vulnerable targets across Domains 1–4.
   - **Negative Decoys:** 3–4 hardened, non-vulnerable targets where **any** surfaced Finding counts as a test failure—proving the 3-Brake pipeline achieves near-zero slop before widening concurrency.

---

## Out of Scope

- **No code edits or implementation in this pass** (spec and architecture deliverables only).
- **No cloud VPS or paid hosted sandbox infrastructure** (100% local Arch Linux, \$0 cloud spend).
- **No autonomous final submission** to HackerOne, Bugcrowd, Intigriti, or YesWeHack (human clicks Submit).
- **No autonomous CAPTCHA solving, SMS verification, or test-account signup** (human provisions test accounts once; Vault + Session Keeper reuse them).
- **No porting or generalizing Droid's Software Factory store** (`store.ts` stays untouched).
- **No Wave 1 Mobile/Native binary watcher implementation** (Domains 5–6 skills and CLI hooks are designed cleanly in the architecture for Wave 2 plug-in; Wave 1 calibrates and ships Domains 1–4 first).
- **No Day-1 36-cell contextual bandit routing** (3-Pool Dynamic Router ships in v1; 4-Gear Telemetry Bandit activates in v2 after 100+ real hunt outcomes).
- **No human proxy-debugging UI (Caido/Burp integration)** in the daily workflow.

---

## Further Notes — Throttle-First Phased Build Roadmap

When you approve this spec and move into implementation, execute in five tight, gate-verified phases:

| Phase | Scope | Exit Gate |
| :--- | :--- | :--- |
| **Phase 1 — Linux Floor & `huntcore`** | Arch Linux `netns`/`nftables` Gateway + Zero-Secret Vault + DuckDB Forensic Lake + `hb` SDK + `opencode browse` routing + self-hosted HuntDeck Docker + 5 Intake extensions | All Gateway fail-closed, Zero-Secret, Mechanical Gate, and HuntDeck webhook integration tests pass |
| **Phase 2 — Daemon / Droid / Zeron Upgrades** | `allowedSkills`, upgraded `SpawnAgent` (`model`/`allowedSkills`/`worktree`/`ScriptOnly`/`detachSpace`), local Linux `context-store`/Listeners/Ledger, Hackbot Hook + Linux `bwrap`/`seccomp` profile, Zeron MCP `notify_parent` + `wait_any` | All Droid & Zeron integration tests pass; verified blind isolation (`detachSpace: true`) and cross-harness `Droid ↔ agy Neon` push-wake |
| **Phase 3 — `huntd`, Coverage Matrix, 11 Skills & `zgx` Plugin** | `huntd` SQLite FSM + 5 Promotion Triggers + 16 GB Arch semaphores + Neon Advisor Gate + Dated Target Wiki + Surface Coverage Matrices + 11 Matt-Pocock-style skills + Daemon `zgx` Hackbot Plugin (Zero-Debug Review Cards + Panic Switch) | Full end-to-end dry run (Conveyor → Mechanical Gate → Detached Blind Falsifier → Review Card, plus Promotion → Deep Hunt Workstream + Ledger) |
| **Phase 4 — Empirical Model Calibration** | `Haiku 5.5` historical transcript mining + Droid `eval-hillclimb` benchmark shootout (`blindtest-flash/` + curated real targets + non-vulnerable decoys) across `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, `Opus 4.8`, and `Gemini 4 Neon` | `workhorse_pool` ranked strictly from measured data; 0 false positives on decoys; Arc S1/M2 blind rediscovery verified |
| **Phase 5 — Throttled Live Ramp** | Enable 1 automated Intake trigger at a time (max 1 active target, max 2 rework retries, 100% human review on both gates); run 1-in-5 Retros & Ratchets; widen to full 16 GB Arch semaphore limits (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`) once live precision proves out | Verified live bounty submissions with near-zero human debugging and stable < 12 GB RAM ceiling on Arch |