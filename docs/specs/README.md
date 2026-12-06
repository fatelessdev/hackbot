# Hackbot v8 Specification Suite (Modular Templates + Separated Add-Ons + Git-Worktree A/B Variants)

> **Status:** Active v8 Specification (2026-11-27)  
> **Build Strategy:** Build **Template 0 (Shared Foundation)** ONCE, then benchmark the **7 True Scaffolding Variants** side-by-side in separate **git worktrees/branches** against the same 8-target local Docker benchmark + bare Opus 4.8 control, and merge the empirically winning combination into **Ultimate v8**.

---

## Directory Map

### 1. Core Specs (System Contracts & Frozen Code Engine)
- [`architecture.md`](architecture.md) — Modular `SurfaceDriver` monorepo (`core/` + `gateway/` + `runtime/` + `surfaces/{code,web,mobile}`), 4 anti-confusion walls, `agent-browser` Browser A vs. `@opencode/browse` Browser B, pruned Web/Decompilation toolkit, Phase-2 Mobile/APK spec, frozen v7.2 Code engine.
- [`implementation.md`](implementation.md) — Exact package map, `SurfaceDriver` protocol, SQLite Schema v8, CLI/RPC/Native-Tool contracts, exact tool install manifest, all 9 §3.7 orchestration resilience fixes, `daemon-v2` delta (100% surface-agnostic `profile.ts`, local `create-listener`, `PreCompact`, `StructuredOutput`, optional 8 native `hb_*` tools), phased worktree build order.
- [`adrs.md`](adrs.md) — Architecture Decision Records (`ADR-0001` through `ADR-0018`).
- [`decision-log.md`](decision-log.md) — Chronological turn-by-turn decision log (Droid audit → REA audit → pruned toolkit → finalized modular spec & skills).
- [`tasks.md`](tasks.md) — Checkable, dependency-ordered engineering ticket backlog (`M0` Droid fixes → `M1` skills → `M2–M4` Template 0 → `M5` 8-target Docker benchmark → `M6` worktree A/B variants → Ultimate v8).
- [`glossary.md`](glossary.md) — Canonical v8 terminology.
- [`prompts-web.md`](prompts-web.md) — Live Web / SPA / API runtime prompts.
- [`prompts-mobile.md`](prompts-mobile.md) — Mobile / APK Phase-2 runtime prompts.
- [`prompts.md`](prompts.md) — **UNTOUCHED** v7.2 raw-codebase prompts (loaded directly by existing `src/hackbot/runtime/prompts.py` & `pytest`).

### 2. Common Templates (`templates/` — Shared Across Variants, Zero Duplication)
- [`templates/core-foundation.md`](templates/core-foundation.md) — **Template 0 (Shared by ALL 7 Variants):** Host Gateway, SQLite v8, `agent-browser` Browser A, `@opencode/browse` Browser B, 3-Tier `\$0` Rate Policy, Pruned Web + Offline Decompilation Toolkit, Zero-Auth Intake + Anti-AI, Local `create-listener`, 9 Resilience Fixes, Slim Progressive Skills.
- [`templates/tool-and-skill-delivery.md`](templates/tool-and-skill-delivery.md) — **Tool & Skill Delivery Matrix (Shared across Variants):** Exact 5-tier placement of every tool (Host Automatic vs. Always-Loaded Core vs. Deferred `ToolSearch` vs. Offline CLI + Micro-Skill vs. Host-Only), per-role `restrictToolIds`, and progressive skill catalog (`<= 1,000` Turn-1 tokens).
- [`templates/tool-schemas.md`](templates/tool-schemas.md) — **Copy-Paste Ready Native `hb_*` Droid Tool Schemas:** Exact TypeScript/Zod `createTool({...})` definitions & descriptions for all 8 tools (`4` core + `4` self-describing deferred).
- [`templates/conversational-pipeline.md`](templates/conversational-pipeline.md) — **Template 1 (Shared by Variants 1, 2, 5 in full; Variants 3, 4, 6 in part; replaced by Variant 7):** Warm-Dossier session lifecycle, `PreCompact` state snapshot, Settled Target Ledger, Fresh Opus Chainer, Fresh Neon Final Gate + 10-min auto-submit.

### 3. Separated Pluggable Add-On Modules (`addons/` — Plug Into ANY Variant)
- [`addons/README.md`](addons/README.md) — How pluggable add-ons attach independently of scaffolding choice.
- [`addons/workflow-state-breaker.md`](addons/workflow-state-breaker.md) — **Add-On A:** Automatic Workflow State-Machine Breaker (Step-Skip, Out-of-Order, Replay-After-Revoke, Mid-Flow Actor Swap).
- [`addons/hot-drop-diff-watcher.md`](addons/hot-drop-diff-watcher.md) — **Add-On B:** Hot-Drop / Diff-First Continuous Watcher (Local Droid Listener + AST JS/Route Diffing).
- [`addons/failure-ratchet.md`](addons/failure-ratchet.md) — **Add-On C:** Offline Transcript/Rejection Failure Ratchet (deterministic Auto-Signal / micro-skill / regression test upgrades).

### 4. True Scaffolding Variants (`variants/` — Tested in Separate Git Branches / Worktrees)
- [`variants/README.md`](variants/README.md) — 7-Variant Comparison Matrix, exact Template 0 / Template 1 Inheritance Map, and Git Worktree A/B Protocol.
- [`variants/01-evolved-cli-harness.md`](variants/01-evolved-cli-harness.md) — Evolved `hb` CLI Harness (Template 0 + Template 1).
- [`variants/02-native-droid-codemode.md`](variants/02-native-droid-codemode.md) — Native Droid CodeMode (`8` typed `hb_*` tools + `ToolSearch` + `PreCompact` + `StructuredOutput`; Template 0 + Template 1).
- [`variants/03-droid-native-mission-lead.md`](variants/03-droid-native-mission-lead.md) — Opus 4.8 Droid Mission Lead + Thin Host Gate (Template 0 + partial Template 1).
- [`variants/04-single-frontier-minimalist.md`](variants/04-single-frontier-minimalist.md) — 0-Token Deterministic Recon + 1 Unbroken Opus Session (Template 0 + partial Template 1).
- [`variants/05-adversarial-2tier-jury.md`](variants/05-adversarial-2tier-jury.md) — 2-Tier Flash→Opus-Split Jury + Single Fresh Neon Gate (Template 0 + Template 1).
- [`variants/06-decompile-first-web-as-repo.md`](variants/06-decompile-first-web-as-repo.md) — Decompile-First "Web-as-a-Repo" *(promoted into Template 0 `surfaces/web/site_repo.py` in Turn 36; conditional 0-RPS pass inherited by both `var-04-solo` and `var-07-graph`; standalone worktree retired)*.
- [`variants/07-hypothesis-graph-sprints.md`](variants/07-hypothesis-graph-sprints.md) — SQLite AttackGraph + Evidence/Unknowns Stateless 15-Turn Micro-Sprints (Template 0 ONLY; replaces Template 1).

---

## External Check (Pass / Fail Criterion for Spec Completeness & A/B Selection)

1. **Structural Spec Verification:** Every locked decision (`SurfaceDriver`, 9 resilience fixes, `agent-browser` Browser A, `@opencode/browse` Browser B, pruned toolkit with `nuclei` dropped, local `create-listener`, 2-tier jury → single Neon gate, separated `templates/` + `addons/` + `variants/`) has exactly **one** canonical home with zero contradictions across files, and `docs/specs/prompts.md` remains untouched so existing `pytest` stays green.
2. **Empirical Selection Gate (Before Live Paid Hunts):** Run all selected variant git worktrees + **bare Opus 4.8 control** on the **8-target local Docker benchmark** (6 seeded Web/API labs incl. minified Webpack SPA + 2 hardened decoys, 30 min/target):
   - **PASS:** Ultimate v8 proves **>= 5/6** real bugs with unforgeable gateway artifacts (matching or beating bare Opus at lower Frontier spend), approves **0/2** decoy findings (`0%` N/A rate), leaks **0** out-of-scope/RFC1918 traffic, and hits **0** shell-quoting or turn-sync harness errors.
   - **FAIL:** Any variant or add-on that scores worse than bare Opus, approves **>= 1** decoy, or adds complexity without measurable yield/cost improvement is dropped before live YesWeHack/Intigriti hunting.
