# Pluggable Add-On Modules (Independent of Scaffolding Variant)

> **Architectural Rule:** These four modules are **NOT** agent scaffolding topologies (unlike `variants/`). They are **host-side / offline / verification pluggable capabilities** that attach cleanly onto *whichever* scaffolding variant wins our A/B benchmark — or can be toggled ON/OFF during A/B runs to measure their individual marginal ROI!

| Add-On | File | Where It Plugs In | Live Traffic / Token Cost |
|---|---|---|---|
| **Add-On A — Workflow State-Machine Breaker** | [`workflow-state-breaker.md`](workflow-state-breaker.md) | Host Gateway (`surfaces/web/workflow.py`) + Stage 0 / Sprint 0 | Low (`<= 0.8 RPS` bounded mutations); **0 LLM tokens** |
| **Add-On B — Hot-Drop / Diff-First Watcher** | [`hot-drop-diff-watcher.md`](hot-drop-diff-watcher.md) | Local Droid Listener (`work/<tid>/listeners/`) + `var/twins/` | `< 0.5 RPS` periodic manifest poll; **0 LLM tokens until new code deploys** |
| **Add-On C — Offline Failure Ratchet** | [`failure-ratchet.md`](failure-ratchet.md) | Offline post-mortem CLI (`hb ratchet`) after lab miss or live rejection | **0 live target traffic**; small offline fast-model pass |
| **Add-On D — Adversarial 2-Tier Verification Jury** *(from retired Variant 05)* | Tracked in [`../tasks.md`](../tasks.md) (`T6.3c`) | Stage-2 verification filter (`surfaces/web/jury.py`) ahead of `final_gate` | **0 live traffic**; cheap 3-model Flash filter → Frontier escalation only on splits (`>= 50%` Frontier savings) |

---

## External Check (Pass / Fail Criterion for Pluggable Add-Ons)

Each add-on MUST pass an **ablation test** (enabled vs. disabled on the same winning base variant):
- **PASS:** Enabling the add-on either catches **>= 1** seeded lab bug that the base variant missed (Add-On A), detects a simulated JS/API deploy diff within 1 poll cycle with **0** false wakes on minified variable renames (Add-On B), or eliminates a repeated false-positive/miss class on re-run without hurting recall on other labs (Add-On C).
- **FAIL:** Any add-on that produces false-positive noise or zero measurable delta in ablation stays disabled by default.
