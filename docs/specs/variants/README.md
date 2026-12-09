# Hackbot v8 Scaffolding Variants (3-Contender Git-Worktree A/B Suite)

> **Build & Test Strategy:** Build **[Template 0 (`core-foundation.md`)](../templates/core-foundation.md)** ONCE on `exp/v8-template-0`. Benchmark ONLY the **3 active distinct discovery topologies** (`03`, `04`, `08`) in isolated git worktrees/branches head-to-head on identical BB Arena CTF Hard labs (with identical `final_gate` model, RPS, and wall-clock budget) and merge the empirically winning architecture into **Ultimate v8**.  
> **Pluggable Add-Ons** (Workflow Breaker, Hot-Drop Watcher, Failure Ratchet) stay strictly separated in [`../addons/`](../addons/README.md) and attach independently to ANY variant.

---

## Active Variant Roster (`03`, `04`, `08`)

| Variant | Branch / Worktree | Status | Inherits Template 0? | Exact Scaffolding Delta |
|---|---|---|---|---|
| **[03: Droid-Native Mission Lead](03-droid-native-mission-lead.md)** | `exp/v8-var-03-mission` | Spec ready *(next contender)* | **100%** | **Droid Missions 2.0 Workstream Lead** (`workstreamProfile="hackbot-hq"`, `SpawnAgent` heterogeneous subagents, `SendMessage`, `InterruptAgent`, `max_agents <= 4`, tenant-partitioned actors) + detached fresh `final_gate` |
| **[04: Single-Frontier Minimalist](04-single-frontier-minimalist.md)** | `exp/v8-var-04-solo` (`/home/fate1ess/hackbot-worktrees/var-04-solo`) | **Active baseline** | **100%** | 0-token Step 0 + conditional 0-RPS `site-repo/` → **1 unbroken `web_deep` CodeMode session** → detached fresh `final_gate` |
| **[08: Cross-Model Unanchored Relay](08-cross-model-unanchored-relay.md)** | `exp/v8-var-08-relay` (`/home/fate1ess/hackbot-worktrees/var-08-relay`) | **Active new contender** | **100%** | 0-token Step 0 + conditional `site-repo/` → **Wave 1 (`Model A`)** → **strict unanchored SQLite-only handoff** (0 `ruled_out` facts, 0 narrative) → **Wave 2 (`Model B != Model A`)** → detached fresh `final_gate` |

---

## Retired / Removed Variants (Deleted in Turn 57 — Zero Dead Files)

- **Variant 01 (Evolved CLI Harness):** Superseded — Template 0 already ships the 6 native `hb_*` Droid tools + `WebScopeProxy`, and live Gen 4–6 error rates are `< 0.5%`.
- **Variant 02 (Native Droid CodeMode on Template 1):** Superseded — all 6 native `hb_*` tools live in Template 0 (inherited by `03`, `04`, `08`), leaving only Template 1's fixed multi-stage handoff overhead.
- **Variant 05 (Adversarial 2-Tier Jury):** Removed from discovery variants — adds `+0` discovery recall; fresh Haiku 5.5 `final_gate` already runs at `12.5k–24.6k` credits with `0` errors (`9–18×` cheaper and stricter than Opus `final_gate`).
- **Variant 06 (Decompile-First "Web-as-a-Repo"):** Absorbed into Template 0 (`surfaces/web/site_repo.py` + `should_run_offline_decompile()`) in Turn 36/37; inherited automatically by all active variants.
- **Variant 07 (Hypothesis-Graph Micro-Sprints):** Retired & deleted in Turn 42 (`origin/exp/v8-var-07-graph` deleted Turn 57) after empirically losing to `var-04-solo` due to chain-synthesis starvation, 20–30% rotation re-read tax, and mid-probe cutoffs.

---

## Paired A/B Benchmarking Protocol

1. **Shared Base:** All active worktrees branch from the same verified `exp/v8-template-0` commit (`WebScopeProxy`, 6 native `hb_*` tools, Stage 0, conditional `site-repo/`, `agent-browser` Browser A, Add-On A Workflow Breaker, watchdog, Stop #1 coverage hook, unified redaction, fresh isolated `final_gate`).
2. **Apples-to-Apples Control:** Pin identical `final_gate` model (e.g. `claude-plan-haiku-5-5`), identical `--rps`, and identical `--max-minutes` across `{var-04-solo, var-08-relay, var-03-mission}` on the same Hard BB Arena CTF suite (**Thornquist**, **Tarnbuckle**, **Tarnblisset**, **Gablewrick**).
3. **Scorecard Recorded per Variant:** `Flags Captured (/4)`, `Time to Each Flag`, `Verified Real Bugs`, `False Positives / Bad Holds`, `Total Credits & Tokens`, `Unused Wall-Clock Minutes`, `Harness Errors`.

---

## External Check (Pass / Fail Criterion for Variant Selection)

- **PASS (Winning Ultimate v8 Formula):** Strictly beats `var-04-solo` on Hard-suite total flags/real bugs proved with **0** decoy FPs, **0** out-of-scope/RFC1918 leaks, and `<= 1.5x` total spend.
- **FAIL:** Any variant scoring `<= var-04-solo` on Hard-suite recall or shipping `>= 1` decoy FP is retired; only the empirically winning architecture merges into Ultimate v8.
