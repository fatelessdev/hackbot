# Hackbot v8 Specification Suite (Modular Templates + Separated Add-Ons + Unified In-Repo Variants)

> **Status:** Active v8 Specification (2026-12-10)  
> **Build Strategy:** Build **Template 0 (Shared Foundation)** ONCE, keep all active scaffolding variants (`var-04-solo`, `var-08-relay`, optional `var-03-mission`) cleanly in-repo under **`src/hackbot/variants/`** selectable via `--variant` / `HACKBOT_WEB_VARIANT`, benchmark them side-by-side on BB Arena CTF (`evals/bbarena-ctf/`), and promote the empirically winning combination to **Ultimate v8**.

---

## Directory Map

### 1. Core Specs (System Contracts & Frozen Code Engine)
- [`architecture.md`](architecture.md) — Modular `SurfaceDriver` monorepo (`core/` + `gateway/` + `runtime/` + `surfaces/{code,web,mobile}` + `variants/`), 4 anti-confusion walls, `agent-browser` Browser A vs. `@opencode/browse` Browser B, pruned Web/Decompilation toolkit, Phase-2 Mobile/APK spec, frozen v7.2 Code engine.
- [`implementation.md`](implementation.md) — Exact package map, `SurfaceDriver` protocol, SQLite Schema v8, single-source `hb` CLI/RPC contracts, exact tool install manifest, all 9 §3.7 orchestration resilience fixes, `daemon-v2` delta (100% surface-agnostic `profile.ts`, local `create-listener`, `PreCompact`, `StructuredOutput`), unified build order.
- [`adrs.md`](adrs.md) — Architecture Decision Records (`ADR-0001` through `ADR-0018`).
- [`decision-log.md`](decision-log.md) — Chronological turn-by-turn decision log (Droid audit → REA audit → pruned toolkit → single-source `hb` CLI → unified in-repo variants).
- [`build-reconciliation-log.md`](build-reconciliation-log.md) — Historical spec-to-build reconciliation ledger.
- [`tasks.md`](tasks.md) — Checkable, dependency-ordered engineering ticket backlog (`M0` Droid fixes → `M1` skills → `M2–M4` Template 0 → `M6` in-repo A/B variants, Add-Ons B/C/D & Deferred Backlog → Ultimate v8).
- [`glossary.md`](glossary.md) — Canonical v8 terminology.
- [`prompts-web.md`](prompts-web.md) — Live Web / SPA / API runtime prompts.
- [`prompts-mobile.md`](prompts-mobile.md) — Mobile / APK Phase-2 runtime prompts.
- [`prompts.md`](prompts.md) — **UNTOUCHED** v7.2 raw-codebase prompts (loaded directly by existing `src/hackbot/runtime/prompts.py` & `pytest`).

### 2. Common Templates (`templates/` — Shared Across Variants, Zero Duplication)
- [`templates/core-foundation.md`](templates/core-foundation.md) — **Template 0 (Shared by ALL Active Variants):** Host Gateway, SQLite v8, transparent `WebScopeProxy`, `agent-browser` Browser A, `@opencode/browse` Browser B, 3-Tier `\$0` Rate Policy, Pruned Web + Offline Decompilation Toolkit (`site-repo/`), Zero-Auth Intake + Anti-AI, Local `create-listener`, 9 Resilience Fixes, Slim Progressive Skills.
- [`templates/tool-and-skill-delivery.md`](templates/tool-and-skill-delivery.md) — **Tool & Skill Delivery Matrix (Shared across Variants):** Placement of every single-source `hb` CLI primitive, transparent `WebScopeProxy` native execution, and progressive skill (native Droid tool wrappers retired in Turn 63).
- [`templates/conversational-pipeline.md`](templates/conversational-pipeline.md) — **Template 1 (Staged Reference Pipeline; partially inherited by active variants):** Warm-Dossier session lifecycle, `PreCompact` state snapshot, Settled Target Ledger, Fresh Opus Chainer, Fresh Neon Final Gate + 10-min auto-submit.

### 3. Separated Pluggable Add-On Modules (`addons/` — Plug Into ANY Variant)
- [`addons/README.md`](addons/README.md) — How pluggable add-ons attach independently of scaffolding choice.
- [`addons/workflow-state-breaker.md`](addons/workflow-state-breaker.md) — **Add-On A:** Automatic Workflow State-Machine Breaker (Step-Skip, Out-of-Order, Replay-After-Revoke, Mid-Flow Actor Swap).
- [`addons/hot-drop-diff-watcher.md`](addons/hot-drop-diff-watcher.md) — **Add-On B:** Hot-Drop / Diff-First Continuous Watcher (Local Droid Listener + AST JS/Route Diffing).
- [`addons/failure-ratchet.md`](addons/failure-ratchet.md) — **Add-On C:** Offline Transcript/Rejection Failure Ratchet (deterministic Auto-Signal / micro-skill / regression test upgrades).

### 4. Active Scaffolding Variants (`variants/` — Runtime-Selectable In-Repo Package `src/hackbot/variants/`)
- [`variants/README.md`](variants/README.md) — Active 3-Contender Comparison Matrix (`03`, `04`, `08`), retired-variant record (`01`/`02`/`05`/`06`/`07`), and paired BB Arena CTF A/B Protocol.
- [`variants/03-droid-native-mission-lead.md`](variants/03-droid-native-mission-lead.md) — Droid-Native Mission Lead (`workstreamProfile="hackbot-hq"`, `SpawnAgent` heterogeneous subagents, `max_agents <= 4`) + detached fresh `final_gate`.
- [`variants/04-single-frontier-minimalist.md`](variants/04-single-frontier-minimalist.md) — Single-Frontier Minimalist (`var-04-solo`, active baseline in `src/hackbot/variants/solo.py`: 0-token Step 0 + conditional `site-repo/` → 1 unbroken `web_deep` CodeMode session → detached fresh `final_gate`).
- [`variants/08-cross-model-unanchored-relay.md`](variants/08-cross-model-unanchored-relay.md) — Cross-Model Unanchored Relay (`var-08-relay`, active contender in `src/hackbot/variants/relay.py`: Wave 1 `Model A` → strict unanchored SQLite-only handoff stripping `ruled_out` facts/narrative → Wave 2 `Model B != Model A` → detached fresh `final_gate`).

---

## External Check (Pass / Fail Criterion for Spec Completeness & A/B Selection)

1. **Structural Spec Verification:** Every locked decision (`SurfaceDriver`, 9 resilience fixes, `agent-browser` Browser A, `@opencode/browse` Browser B, pruned toolkit with `nuclei` dropped, single-source `hb` CLI, unified in-repo `src/hackbot/variants/`, separated `templates/` + `addons/` + `variants/`) has exactly **one** canonical home with zero contradictions across files, `tests/test_spec_parity.py` passes with `0` stale refs, and `docs/specs/prompts.md` remains untouched so existing `pytest` stays green.
2. **Empirical Selection Gate (Before Live Paid Hunts):** Run active variants (`--variant var-04-solo`, `--variant var-08-relay`, optional `var-03-mission`) on BB Arena CTF (`evals/bbarena-ctf/`):
   - **PASS:** Ultimate v8 improves real-flag recall over the `var-04-solo` baseline with unforgeable gateway artifacts, approves **0** false positives, leaks **0** out-of-scope/RFC1918 traffic, and hits **0** shell-quoting or turn-sync harness errors.
   - **FAIL:** Any variant or add-on that lowers recall, approves false positives, or adds complexity without measurable yield/cost improvement stays disabled before live YesWeHack/Intigriti hunting.
