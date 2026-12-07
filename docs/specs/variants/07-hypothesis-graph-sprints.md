# Variant 07: Hypothesis-Graph & Evidence-Ledger Micro-Sprints (Stateless Graph Scaffolding)

> **Status (Turn 42 — DROPPED / Retired):** Retired after empirical BB Arena benchmarking showed it lost cleanly to unified Solo (`var-04-solo`) even after fixing the Turn 41 `110k` rotation bug (0/4 on Tarnbuckle vs Solo's 2/4), due to `chain-synthesis` sprint starvation, 20–30% context re-reading tax on every rotation, and mid-probe cutoffs. Worktree `/home/fate1ess/hackbot-worktrees/var-07-graph`, branch `exp/v8-var-07-graph`, and dead graph-rotation code in `orchestrator.py` have been deleted; see [`README.md`](README.md#dropped--retired-variants--why).
> **Historical Branch / Worktree:** `exp/v8-var-07-graph` *(deleted)*  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **0% Template 1** (**Completely replaces** Template 1's long conversational sessions, `PreCompact`, and fixed stages with a SQLite `AttackGraph` + stateless wall-clock-bounded subsystem sprints; retains ONLY Template 0's Fresh Neon Final Gate & separation-of-powers invariant!)

---

## 1. Exact Delta Over Shared Templates
Eliminates long 60–120 minute chat threads (which suffer context rot, tunnel vision, and compaction loss) by making a **persistent SQLite AttackGraph + Evidence/Unknowns Ledger** the brain of the hunt:

1. **Central SQLite State (Live Host-Synced + Live `hb_state` Graph Ops):**
   - `ag_assets` (seeded by Stage 0 + continuously synced from live 2xx `observations`)
   - `ag_evidence` (immutable facts + `ruled_out` negative knowledge saved on ALL outcomes, plus live `hb fact add` projection)
   - `ag_unknowns` (open questions; `auth` unknowns auto-resolve the instant `hb session set` runs)
   - `ag_hypotheses` (subsystem-scoped hypotheses with `priority`, `model_tier: flash|opus`, `needs[]`, `ruled_out[]`, `status`)
   - `ag_primitives` (`kind` category + `gives_json` array; updated live via `hb_state` / `hb fact add` and sprint outcomes; SQLite mechanically matches `gives <-> needs` and queues `priority=0.95` `chain-synthesis` nodes live whenever `>= 1` primitive coexists with another primitive or an open wall/unknown — never waiting for hunters to stop!)
2. **Event-Driven Stateless Sprint Loop (Host Deterministic Scheduler, Zero Turn Caps, Zero Template-1 Dead Code):**
   - **Sprint 0 (0 tokens):** Template 0 deterministic Stage-0 recon + `site_repo` offline JS decompilation → seeds `ag_assets`, `ag_unknowns`, and subsystem hypotheses.
   - **Behavioral Sprint Boundaries (replaces arbitrary turn/time caps):**
     1. **Outcome completion:** Strict single-node prompt contract overrides multi-seam / "never stop" policies; sprint closes immediately upon `PROVED`, `FALSIFIED`, `PARTIAL_PRIMITIVE`, or `BLOCKED_NEEDING`.
     2. **Fixation circuit-breaker (`watchdog.py` + `orchestrator.py`):** Steer #1 nudges; steer #2 forces a checkpoint-close steer; steer #3 cleanly interrupts and rotates to the next highest-priority node.
     3. **Pre-compaction handoff:** Approaching Droid context compaction (~110k tokens) triggers a checkpoint-close steer so sprints rotate cleanly with **0 compactions**.
   - **Verification:** Proved candidates route directly to independent **Fresh Neon Final Gate** (zero dead `verifier` / `cartographer` / `chainer` Template-1 scaffolding).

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
