# Variant 07: Hypothesis-Graph & Evidence-Ledger Micro-Sprints (Stateless Graph Scaffolding)

> **Git Branch / Worktree:** `exp/v8-var-07-graph`  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **0% Template 1** (**Completely replaces** Template 1's long conversational sessions, `PreCompact`, and fixed stages with a SQLite `AttackGraph` + stateless wall-clock-bounded subsystem sprints; retains ONLY Template 0's Fresh Neon Final Gate & separation-of-powers invariant!)

---

## 1. Exact Delta Over Shared Templates
Eliminates long 60–120 minute chat threads (which suffer context rot, tunnel vision, and compaction loss) by making a **persistent SQLite AttackGraph + Evidence/Unknowns Ledger** the brain of the hunt:

1. **Central SQLite State (Strict REA Separation: Observations vs. Inferences vs. Unknowns):**
   - `assets` (hosts, routes, GraphQL ops, decompiled modules, roles, `actor_objects`)
   - `evidence` (immutable facts ONLY: `flow_id`, `oob_hit_id`, `har_ref`, `src_line`, `screenshot`)
   - `unknowns` (explicit unanswered security questions)
   - `hypotheses` (subsystem-scoped attack hypotheses with `priority_score`, `model_tier: flash|opus`, `needs[]`, `status`)
   - `primitives` (confirmed standalone behaviors — even `\$0` Info/Low — tagged with `gives[]` so SQLite mechanically spots `primitive.gives <-> hypothesis.needs` chain matches!)
2. **Stateless Micro-Sprint Loop (Host Deterministic Scheduler):**
   - **Sprint 0 (0 tokens):** Template 0 deterministic recon + offline JS decompilation → seeds `assets` + initial `unknowns`.
   - **Loop until 4-hour wall-clock budget (`max_hunt_minutes = 240`) or graph genuinely exhausted (no artificial turn cap or sprint-count cap):**
     - **Ranker:** Reads compact Graph Summary (`<= 120` lines) → selects next highest-EV subsystem/chain hypothesis (sliced by **feature/subsystem**, e.g. *"OAuth callback & state flow"*, NEVER by single URL!).
     - **Fresh Stateless Sprint Worker (bounded by the shared 4h wall-clock, zero arbitrary turn cap):** Starts with ONLY its ~2k-token assigned hypothesis + linked `evidence`, `primitives`, `ruled_out`, and `site-repo` slices (Droid's `CACHE_PIN_BLOCK_ID` keeps system prompt + native `hb_*` tools cached across sprints!). Routes breadth sweeps to **Flash** and complex auth/chain sprints to **Opus 4.8**.
     - **Write-Back (`StructuredOutput`):** Returns `{ outcome: PROVED|FALSIFIED|PARTIAL_PRIMITIVE|BLOCKED_NEEDING, new_evidence[], new_hypotheses[] (max 3), new_unknowns[] }`, then **session closes immediately** (zero compaction ever needed!).
     - **Verification:** Any `PROVED` outcome runs straight through Tier-1 Cheap Jury → (Opus Evidence Sprint if split) → **Fresh Neon Final Gate**.

## 2. Hypothesis Being Tested in A/B Benchmark
*Does keeping every model turn inside a clean 2k–20k token attention window via stateless subsystem micro-sprints beat long conversational sessions on chain discovery, crash resilience, and token efficiency?*

## 3. Known Trade-Offs vs. Other Variants
- **Pro:** Zero context rot, zero compaction amnesia, 100% crash/reboot-proof (lose at most 1 3-min sprint), automatic Flash-vs-Opus routing per hypothesis, mechanical chain matching.
- **Con:** Small per-sprint cold-start overhead (mitigated by prompt caching); if hypotheses are sliced too narrowly, loses big-picture app feel (prevented by subsystem-level slicing rule).

---

## External Check (Pass / Fail Criterion)
Run `exp/v8-var-07-graph` on the 8-target Docker benchmark (including 1 deliberate mid-hunt `SIGTERM` crash-and-resume test) vs. Variant 02 and Variant 04:
- **PASS:** `>= 5/6` real bugs proved (including Lab 3 multi-step OAuth chain matched via `primitives.gives <-> hypotheses.needs`), `0/2` decoy FPs, **0** sessions ever hitting compaction, lossless resume after mid-hunt `SIGTERM`, and `<= 1.15x` Variant 02's total token spend.
- **FAIL:** Over-fragments into redundant sprints (`> 2x` token spend), misses cross-subsystem workflows that Variant 04 catches, or fails to resume cleanly from SQLite after `SIGTERM`.
