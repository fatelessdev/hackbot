# Hackbot spec history (v1 → today)

Every folder is a byte-exact copy of the spec documents as they stood at that version. Nothing here was rewritten or reconstructed by hand.

| Folder | Version | Source | How it was verified |
|---|---|---|---|
| `v1` | v1 | Antigravity session `b501e571`, `scratch/version-history/v1` (state at transcript step 195) | Identical to replaying every `write_file`/`edit_file` in `transcript_full.jsonl` up to step 195 |
| `v2` | v2 Simplified | same, step 235 | same replay check |
| `v3` | v3 Hardened | same, step 320 | same replay check |
| `v3.1` | v3.1 (title still says v3 Hardened) | same, step 395 | same replay check |
| `v4` | v4 Final, Frozen | same, step 470 | same replay check |
| `v4.1` | v4.1 Final, Frozen | git `105e517` (2026-11-23, first Phase 1 build) | Identical to the Antigravity snapshot and the replay at step 540 |
| `v5` | v5 Final, Frozen | Antigravity `scratch/version-history/v5` (step 990) | same replay check (never committed to git) |
| `v5.1` | v5.1 Final, Frozen | git `3a6d32d` (2026-11-24) | Identical to the Antigravity snapshot and the replay around steps 1042–1254 |
| `v6` | v6 Final | git `1607e11` | Identical to the Antigravity brain files and the final replay state |
| `v6.1` | v6 Final + V6.1 Delta Spec | git `396ed7f` (2026-11-24) | V6.1-DELTA-SPEC.md identical to the Antigravity brain copy; the other docs are unchanged from v6 |
| `v6.1-r1-hq` | v6.1 + Hackbot HQ, the unattended loop, Neon's final look (Claude Code session) | git `6e9094c` (2026-11-25 10:43) | git |
| `v6.1-r2-audit-fixes` | v6.1 + fixes from Neon's audit, ADR-0010 (Claude Code session) | git `a37229a` (2026-11-25 12:05) | git |
| `v6.1-r3-uncommitted` | the working tree on 2026-11-25 before the Scout/Prover redesign (Eval #2 edits: slicer fixes, Low+ bar, script mode, `hq add --whole`, Brake 1 and sandbox fixes) | `docs/` working tree, uncommitted | copied as is |
| `v7` | v7 (one scout, then prover, checker and tie-breaker, ADR-0012) | git `e04308d` (2026-11-26) | git |
| `v7.2` | v7.2 (blind-first agents 3 and 4, severity from the test, agent 4 replaces final look, ADR-0013) | git `d4b3863` (2026-11-26) | git |
| `v7.2-r1-and-stage2-uncommitted` | v7.2 + Arc r1 post-mortem plans (`AFTER-R1-PLAN.md`) and Stage-2 live Web/API YesWeHack/Intigriti plan (`STAGE2-WEB-PLAN.md`) | `docs/` working tree, uncommitted (2026-11-27) | copied as is |

The Antigravity transcript names no other spec versions, and neither do the Claude Code sessions in `~/.claude/projects/-home-fate1ess-Documents-hackbot-arch-transfer/`. Mentions of "v5.2", "v5.3" and "v7/v8" in the transcript refer to eval report files, not to the spec.

Each folder has `GLOSSARY.md`, `ADRs.md`, `hackbot-master-architecture.md` and `hackbot-implementation-spec.md`. From v6 on there is also `BUILD-HANDOFF.md`, from v6.1 on `V6.1-DELTA-SPEC.md`, from r1 on `ui-proposal/`, from v7 on `hackbot-agent-prompts.md` (no `ui-proposal/`, `BUILD-HANDOFF.md`, or `V6.1-DELTA-SPEC.md`), and `v7.2-r1-and-stage2-uncommitted` also includes `AFTER-R1-PLAN.md` and `STAGE2-WEB-PLAN.md`.
