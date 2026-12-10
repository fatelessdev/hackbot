# Hackbot Documentation

- [`specs/`](specs/README.md): Active **Hackbot v8** specifications (Core Specs + Shared Templates + Pluggable Add-Ons + In-Repo Variants)
  - [`specs/README.md`](specs/README.md) — Master v8 spec index, layout map, and external pass/fail benchmark gate
  - [`specs/architecture.md`](specs/architecture.md) — Modular `SurfaceDriver` topology, Transparent Web Scope Proxy, `agent-browser` Browser A vs. `@opencode/browse` Browser B, Web + Offline Decompilation toolkit, Mobile/APK Phase-2 spec, preserved v7.2 Code engine
  - [`specs/implementation.md`](specs/implementation.md) — Package map, `SurfaceDriver` protocol, SQLite Schema v8, single-source `hb` CLI/RPC contracts, 9 §3.7 resilience fixes, `daemon-v2` delta, unified in-repo variant build order
  - [`specs/adrs.md`](specs/adrs.md) — Architecture Decision Records (`ADR-0001` through `ADR-0018`)
  - [`specs/decision-log.md`](specs/decision-log.md) — Chronological turn-by-turn decision log
  - [`specs/build-reconciliation-log.md`](specs/build-reconciliation-log.md) — Spec-to-build reconciliation ledger
  - [`specs/tasks.md`](specs/tasks.md) — Checkable engineering ticket backlog (`M0` → `M6`)
  - [`specs/glossary.md`](specs/glossary.md) — Canonical v8 terminology
  - [`specs/prompts-web.md`](specs/prompts-web.md) — Live Web / SPA / API runtime prompts
  - [`specs/prompts-mobile.md`](specs/prompts-mobile.md) — Mobile / APK Phase-2 runtime prompts
  - [`specs/prompts.md`](specs/prompts.md) — Preserved v7.2 raw-codebase runtime prompts (`code`/`web3`)
  - [`specs/templates/`](specs/templates/core-foundation.md) — Shared templates (`core-foundation.md`, `conversational-pipeline.md`, `tool-and-skill-delivery.md`)
  - [`specs/addons/`](specs/addons/README.md) — Pluggable add-on modules (`workflow-state-breaker`, `hot-drop-diff-watcher`, `failure-ratchet`)
  - [`specs/variants/`](specs/variants/README.md) — Active in-repo scaffolding variants (`03`, `04`, `08`)
- [`research/`](research/): Empirical run audits and cross-run `final_gate` diagnostics
