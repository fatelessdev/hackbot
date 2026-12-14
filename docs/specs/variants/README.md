# Hackbot v8 Web Pipeline & Variant Specifications

> **Build Strategy:** Build **[Template 0 (`core-foundation.md`)](../templates/core-foundation.md)** ONCE and run the single active **`var-04-solo`** web pipeline directly inside **`src/hackbot/surfaces/web/pipeline.py`**. Retired variants (`template-1`, `var-08-relay`), all relay/wave plumbing (`relay_state`, `wave`, `wave_epoch`), and the `src/hackbot/variants/` registry package have been deleted outright (zero shims, zero runtime variant switchers).  
> **Pluggable Add-Ons** (Workflow Breaker, Hot-Drop Watcher, Failure Ratchet, 2-Tier Jury) stay strictly separated in [`../addons/`](../addons/README.md).

---

## Active Pipeline & Spec-Only Contenders

| Variant | Location | Status | Exact Scaffolding |
|---|---|---|---|
| **[04: Single-Frontier Minimalist](04-single-frontier-minimalist.md)** | `src/hackbot/surfaces/web/pipeline.py` | **Active production web pipeline** | 0-token Step 0 + conditional 0-RPS `site-repo/` → **1 unbroken `web_deep` CodeMode session** → detached fresh `final_gate` |
| **[03: Droid-Native Mission Lead](03-droid-native-mission-lead.md)** | *(spec only)* | Spec ready *(unimplemented future contender)* | **Droid Missions 2.0 Workstream Lead** (`workstreamProfile="hackbot-hq"`, `SpawnAgent` heterogeneous subagents, `max_agents <= 4`, tenant-partitioned actors) + detached fresh `final_gate` |

---

## Retired / Removed Variants (Zero Dead Files)

- **Template 1 (Multi-Stage `cartographer` → `web_broad`/`web_deep` → `chainer`):** Retired & deleted — superseded by direct `var-04-solo` in `src/hackbot/surfaces/web/pipeline.py`.
- **Variant 08 (Cross-Model Unanchored Relay, `var-08-relay`):** Retired & deleted along with `relay_state`, `wave`/`wave_epoch`, `VARIANT_REGISTRY`, and `src/hackbot/variants/`.
- **Variant 01 (Evolved CLI Harness):** Superseded — Template 0 already ships transparent `WebScopeProxy` + single-source `hb` CLI, and live Gen 4–6 error rates are `< 0.5%`.
- **Variant 02 (Native Droid CodeMode on Template 1):** Superseded — separate Droid `hb_*` wrappers retired in Turn 63 (`0/5,958` deferred calls vs. `97.3%` `hb` CLI).
- **Variant 05 (Adversarial 2-Tier Jury):** Removed from discovery variants — preserved as pluggable Add-On D (`T6.3c`).
- **Variant 06 (Decompile-First "Web-as-a-Repo"):** Absorbed into Template 0 (`surfaces/web/site_repo.py` + `should_run_offline_decompile()`) in Turn 36/37; inherited automatically.
- **Variant 07 (Hypothesis-Graph Micro-Sprints):** Retired & deleted in Turn 42 after empirically losing to `var-04-solo` due to chain-synthesis starvation, 20–30% rotation re-read tax, and mid-probe cutoffs.

---

## External Check (Pass / Fail Criterion)

- **PASS:** `src/hackbot/variants/` does not exist; `start_web_target` and `dispatch_web_target` in `src/hackbot/surfaces/web/pipeline.py` run the direct `var-04-solo` workflow with zero references to `template-1`, `var-08-relay`, `relay_state`, `wave_epoch`, or `VARIANT_REGISTRY` in `src/hackbot/`; `tests/test_architecture_boundaries.py` and `tests/test_spec_parity.py` pass.
- **FAIL:** Any dead variant registry, `--variant` flag, `relay_state` table, or `wave_epoch` plumbing remains in `src/hackbot/`.
