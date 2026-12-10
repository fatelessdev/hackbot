# Hackbot v8 Scaffolding Variants (Unified In-Repo Registry `src/hackbot/variants/`)

> **Build & Test Strategy:** Build **[Template 0 (`core-foundation.md`)](../templates/core-foundation.md)** ONCE and keep all active discovery topologies (`var-04-solo`, `var-08-relay`, spec-ready `var-03-mission`) cleanly inside **`src/hackbot/variants/`** on `exp/v8-template-0` / `latest`, selectable at runtime via `--variant <name>` or `HACKBOT_WEB_VARIANT` (separate git branches/worktrees were retired in Turn 67 to eliminate merge tax and keep every active variant visible on the default branch).  
> **Pluggable Add-Ons** (Workflow Breaker, Hot-Drop Watcher, Failure Ratchet, 2-Tier Jury) stay strictly separated in [`../addons/`](../addons/README.md) and attach independently to ANY variant.

---

## Active Variant Roster (`03`, `04`, `08`)

| Variant | Module (`src/hackbot/variants/`) | CLI / Env Selector | Status | Exact Scaffolding Delta |
|---|---|---|---|---|
| **[03: Droid-Native Mission Lead](03-droid-native-mission-lead.md)** | `mission.py` *(planned)* | `var-03-mission` | Spec ready *(next contender)* | **Droid Missions 2.0 Workstream Lead** (`workstreamProfile="hackbot-hq"`, `SpawnAgent` heterogeneous subagents, `SendMessage`, `InterruptAgent`, `max_agents <= 4`, tenant-partitioned actors) + detached fresh `final_gate` |
| **[04: Single-Frontier Minimalist](04-single-frontier-minimalist.md)** | `solo.py` | `var-04-solo` / `solo` *(default)* | **Active baseline** | 0-token Step 0 + conditional 0-RPS `site-repo/` → **1 unbroken `web_deep` CodeMode session** → detached fresh `final_gate` |
| **[08: Cross-Model Unanchored Relay](08-cross-model-unanchored-relay.md)** | `relay.py` | `var-08-relay` / `relay` | **Active contender** | 0-token Step 0 + conditional `site-repo/` → **Wave 1 (`Model A`)** → **strict unanchored SQLite-only handoff** (0 `ruled_out` facts, 0 narrative) → **Wave 2 (`Model B != Model A`)** → detached fresh `final_gate` |

*(Template 1 staged pipeline remains selectable via `--variant template-1` for reference/regression tests.)*

---

## Retired / Removed Variants (Deleted in Turn 57 — Zero Dead Files)

- **Variant 01 (Evolved CLI Harness):** Superseded — Template 0 already ships transparent `WebScopeProxy` + single-source `hb` CLI, and live Gen 4–6 error rates are `< 0.5%`.
- **Variant 02 (Native Droid CodeMode on Template 1):** Superseded — separate Droid `hb_*` wrappers retired in Turn 63 (`0/5,958` deferred calls vs. `97.3%` `hb` CLI).
- **Variant 05 (Adversarial 2-Tier Jury):** Removed from discovery variants — preserved as pluggable Add-On D (`T6.3c`).
- **Variant 06 (Decompile-First "Web-as-a-Repo"):** Absorbed into Template 0 (`surfaces/web/site_repo.py` + `should_run_offline_decompile()`) in Turn 36/37; inherited automatically by all active variants.
- **Variant 07 (Hypothesis-Graph Micro-Sprints):** Retired & deleted in Turn 42 after empirically losing to `var-04-solo` due to chain-synthesis starvation, 20–30% rotation re-read tax, and mid-probe cutoffs.

---

## Paired A/B Benchmarking Protocol

1. **Shared Base:** All active variants run directly from the same repo checkout (`src/hackbot/variants/`) with isolated runtime dirs under `~/.local/share/hackbot-exp/<variant>/` (inheriting Template 0's `WebScopeProxy`, single-source `hb` CLI, Stage 0, conditional `site-repo/`, `agent-browser` Browser A, Add-On A Workflow Breaker, watchdog, Stop #1 coverage hook, unified redaction, and fresh isolated `final_gate`).
2. **Apples-to-Apples Control:** Pin identical `final_gate` model, identical `--rps`, and identical `--max-minutes` across `{var-04-solo, var-08-relay, var-03-mission}` on the same Hard BB Arena CTF suite.
3. **Scorecard Recorded per Variant:** `Flags Captured (/4)`, `Time to Each Flag`, `Verified Real Bugs`, `False Positives / Bad Holds`, `Total Credits & Tokens`, `Unused Wall-Clock Minutes`, `Harness Errors`.

---

## External Check (Pass / Fail Criterion for Variant Selection)

- **PASS (Winning Ultimate v8 Formula):** Strictly beats `var-04-solo` on Hard-suite total flags/real bugs proved with **0** decoy FPs, **0** out-of-scope/RFC1918 leaks, and `<= 1.5x` total spend.
- **FAIL:** Any variant scoring `<= var-04-solo` on Hard-suite recall or shipping `>= 1` decoy FP is retired; only the empirically winning architecture merges into Ultimate v8.
