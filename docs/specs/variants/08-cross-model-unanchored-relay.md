# Variant 08: Cross-Model Unanchored Relay (Fresh-Eyes Multi-Wave Hunter)

> **Module Path:** `src/hackbot/variants/relay.py` (selectable via `--variant var-08-relay` / `--variant relay`)  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **Partial Template 1** (keeps `WebScopeProxy`, single-source `hb` CLI, conditional `site-repo/`, `PreCompact`, Stop #1 coverage hook, watchdog, and detached fresh `final_gate` per candidate)

---

## 1. Why Variant 08 Exists (Empirical Gen 6 Diagnosis)
Across 10 archived Gen 4–6 BB Arena CTF runs of `var-04-solo`, three structural failure modes capped Hard-lab recall:
1. **Single-thread cognitive lock-in & premature false closure:** Once a single session formed a false mental model (Opus 4.8 locking into write-only `C:N` on Thornquist after overwriting its own `index.json` 1s after cracking Rung 1 at `4.5m`; Haiku 5.5 logging a premature `L416` `ruled_out` on Tarnbuckle that poisoned 25m; DeepSeek Flash R2 hammering `/custody/deposits` 381× despite 5 watchdog steers), nudges inside the *same* transcript failed to break anchoring.
2. **Model-family blind-spot complementarity:** DeepSeek V4.1 Flash cleared Tarnbuckle `4/4` where Haiku 5.5 got `0/4`, while Opus 4.8 cracked Thornquist Rung 1 in `4.5m` (`4×` faster than Flash) and Haiku 5.5 was `10×` cheaper and stricter as `final_gate`.
3. **Unused budget on early stops:** Single-session runs routinely stopped `20–35m` early at `0/4` or `1/4` believing the target was exhausted.

Variant 08 attacks all three directly with **zero Workstream coordination chatter** and **zero concurrent server-state clobbering**.

---

## 2. Exact Delta Over Template 0 (`src/hackbot/variants/relay.py`)
1. **Step 0 — Shared 0-Token Deterministic Recon + Conditional `site-repo/`:**
   - Identical to Template 0 / `var-04-solo`: runs `collect_live_stage0()` (when live), writes `<= 200`-line `<shared>/surface-dossier.md` + `<shared>/auto-signals.json`, materializes `<shared>/site-repo/`, and runs 0-RPS offline `web_broad` ONLY when `should_run_offline_decompile(repo_meta)` is true.
2. **Wave 1 — Primary Unbroken Hunter (`web_deep`, Model A):**
   - Runs identically to `var-04-solo` using `WebScopeProxy`, single-source `hb` CLI, `Script` CodeMode, `PreCompact`, watchdog, and Stop #1 coverage hook.
   - **Smart Adaptive Handoff (Never kills productive streaks!):**
     - **Natural handoff:** If Wave 1 finishes cleanly (`status == "done"`) and remaining wall-clock budget `>= relay_min_wave2_minutes` (default `12m`), immediately launch Wave 2.
     - **Stall-only soft/hard handoff:** If Wave 1 is still running past `relay_wave1_soft_share` (`0.60` of target budget) **AND** has produced **0 new candidates in the last `relay_stall_window_minutes` (`20m`)**, send ONE graceful wrap-up nudge; if still stalled past `relay_wave1_hard_share` (`0.68`) with `0` recent candidates, interrupt Wave 1 cleanly and start Wave 2. *(A productive wave actively filing bugs keeps running uninterrupted!)*
3. **Strict Unanchored Handoff Artifact (`<shared>/relay-handoff-w<N>.md`) — Core Invariant:**
   - Compiled deterministically from SQLite + `<shared>/primitives.md` before Wave 2 starts:
     - **Included (verified ground truth ONLY):** observed in-scope hosts & normalized endpoints (with sample status & `flow_id`), registered named actor sessions (excluding ephemeral `auth_*`), harvested `actor_objects`, already-filed candidates (`cand_id`, title, status, locations, proof `flow_id`s so Wave 2 never duplicates), verified `VERIFIED(flow_...)` lines from `primitives.md`, and exact remaining wall-clock budget.
     - **Mechanically excluded (zero cognitive contamination):** **0 `facts` of kind `ruled_out` or `gate`**, **0 Wave 1 transcripts/prose/speculation**. Wave 1's loose scratch files in `notes/web_deep/` (preserving `report-*.md`, `verdict-*.md`, and `.tmp/`) are archived into `.wave1-archive/` so Wave 2 starts with a clean desk.
   - Uses run-scoped `coverage.state_path(cfg.var_dir, target_id, run_id=<run_id>)` so Wave 2 automatically starts with a fresh independent stop state without inheriting Wave 1's stop history.
4. **Wave 2 — Fresh Unanchored Cross-Model Hunter (`web_deep`, Model B != Model A):**
   - Launched via `orch.new_run(target_id, "web_deep", model_override=wave2_model)` with a **different model family** than Wave 1:
     - Testing mode (`HACKBOT_PROD_MODELS=0`): Wave 1 = `custom:opencode-go-deepseek-v4.1-flash`, Wave 2 = `custom:claude-plan-haiku-5-5` (overrideable via `HACKBOT_RELAY_WAVE1` / `HACKBOT_RELAY_WAVE2`).
     - Prod mode (`HACKBOT_PROD_MODELS=1`): Wave 1 = `custom:opencode-go-deepseek-v4.1-flash`, Wave 2 = `custom:claude-plan-opus-4-8` (overrideable via `HACKBOT_RELAY_WAVE1` / `HACKBOT_RELAY_WAVE2`).
   - Brief explicitly instructs Wave 2 to question every prior assumption, re-verify any seemingly closed seam from live wire evidence, and chase remaining rungs/chains with fresh eyes.
5. **Detached Fresh `final_gate` per Candidate:**
   - Identical to Template 0 (`dispatch_fresh_final_gate`), using pre-assembled redacted `evidence-<N>.json`, running asynchronously while Wave 1 and Wave 2 hunt.

---

## 3. Hypothesis Being Tested in A/B Benchmark
*Does an unanchored 2-wave cross-model relay (sharing only verified SQLite ground truth while stripping all `ruled_out` guesses and narrative) break `var-04-solo`'s Hard-lab ceiling (Thornquist `1/4`, Tarnblisset `1/4`) while matching `4/4` on Tarnbuckle and avoiding Workstream coordination/state-clobbering overhead?*

---

## External Check (Pass / Fail Criterion)
1. **Deterministic Unit & Invariant Gate (`tests/web/test_variant_08_relay.py`):**
   - **PASS:** Proves (a) 0-token Step 0 + conditional `site-repo/`; (b) natural Wave 1 → Wave 2 handoff when remaining budget `>= relay_min_wave2_minutes` and clean `done` when budget exhausted; (c) productive Wave 1 is NOT interrupted at soft/hard share, while stalled or watchdog-fixated Wave 1 receives a mid-turn `steer` and rotates via `draining` → `archived` → `running`; (d) Wave 2 receives **0** Wave 1 `ruled_out`/`gate`/`unknown` facts across `hb fact list`, `hb fact brief`, `compile_target_brief`, and `compact_brief` while retaining `policy`/`waf` facts; (e) scratch files move outside `notes/web_deep/` into `<shared>/wave-archives/wave-<N>/` and `primitives.md` on disk keeps only `VERIFIED(flow_...)` lines; (f) Wave 2 uses a strictly different model family preserved across `Orchestrator.replace`; (g) `coverage` Stop #1 counter resets cleanly for Wave 2; (h) errored waves pause the target explicitly; (i) SQLite `relay_state` table (schema v9, zero `relay-state.json`) supports lossless restart/resume; (j) `tests/test_architecture_boundaries.py` passes with `0` violations.
   - **FAIL:** Any `ruled_out`/`gate` fact leaking into Wave 2's handoff brief, Wave 2 reusing Wave 1's model when cross-family defaults exist, productive Wave 1 interrupted mid-streak, or any failing test.
2. **Paired Hard-Lab A/B Gate (vs. `var-04-solo` and `var-03-mission` on Thornquist, Tarnbuckle, Tarnblisset with identical `final_gate` model & budget):**
   - **PASS:** Strictly higher total flags/real bugs proved than `var-04-solo` across the Hard suite (`0` decoy FPs) with `<= 1.35x` total spend.
   - **FAIL:** Equal or lower total recall than `var-04-solo` across the paired Hard labs.
