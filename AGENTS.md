# Hackbot — Engineering & Agent Constitution

Hackbot is an autonomous bug-bounty research and verification engine running natively on Arch Linux under Zeron `daemon-v2` and our rebuilt Factory Droid (`/home/fate1ess/Projects/daemon/droid`, installed at `/home/fate1ess/.local/bin/droid`).

---

## 1. Be Ambitious (Mandatory Working Protocol)

Adapted from a prompt shared by Felix Rieseberg (Anthropic):

> I want a deeper version of this task, not a bigger one. Before starting it: (1) say what a top professional in this field would do here that I'm not asking for; (2) name the rawest material they would start from instead of what has already been digested for me; (3) name the specific methods and tools they would use; (4) say what, other than you or me, would show the result is right. Then do the task using exactly that.

Apply this on every non-trivial task:
- **Deeper, not bigger:** Keep the user's goal and scope. Depth means better primary sources, sharper methods, and real external verification — never side quests or bloat.
- **Name the field first**, then concretely answer all four questions:
  1. **What a top professional would do that wasn't asked for** (the 2–3 expert moves: reproducing before fixing, checking base rates, auditing downstream seams, stating the decision served).
  2. **The rawest material** (exact primary files, logs, SQLite DBs, transcripts, compiled binaries — never summaries).
  3. **Specific methods and tools** (named commands, libraries, wire checks, AST audits, test suites).
  4. **External check & pass/fail criterion** (objective proof outside you and the user: tests, live wire checks, behavioral oracles, measurements).
- **Execute directly** following those four answers and report exact pass/fail evidence.

---

## 2. NO FALLBACKS, NO BACKWARD COMPATIBILITY

- Hackbot is a single-operator v8 system. **Replace old code paths outright; never keep legacy paths, compatibility toggles, dual env flags, or fallback files beside the new design.**
- When a capability moves into Droid (e.g., `HbSandbox` auto-exporting `HTTP_PROXY`/`SSL_CERT_FILE`), **delete** the old workaround (e.g., `proxy.env`, legacy schema-stripping flags) everywhere in `src/`, `skills/`, `docs/specs/`, and `tests/`.
- When a CLI op, RPC handler, or tool wrapper is retired, delete its handlers, builders, config knobs, skill mentions, and dead tests completely — zero shims, zero dead toggles.

---

## 3. Droid-First Architecture, Spec ↔ Code 1:1 Parity & Decision Continuity

1. **Read Project Decisions & Droid Source First:**
   - Before designing or editing, read [`docs/specs/decision-log.md`](docs/specs/decision-log.md) and inspect `/home/fate1ess/Projects/daemon/droid` so established architectural decisions are never forgotten or contradicted.
2. **Build Into Droid, Not Around Droid:**
   - Droid already provides the native agent harness (tool registry, `hackbot-airgap` `bwrap` env/mounts, progressive `Skill` loading, `PreCompact`/`Stop` hooks, Missions 2.0 workstreams, `StructuredOutput`).
   - Whenever a new feature or harness capability belongs inside Droid (e.g., native tool composition, sandbox env injection, hooks, workstream mechanics), **build it directly into `/home/fate1ess/Projects/daemon/droid`**, rebuild with `/usr/bin/bun scripts/build.ts` (Bun 1.4.5), and atomically install to `$(readlink -f /home/fate1ess/.local/opt/daemon/current/bin/droid)` — rather than bolting external wrapper CLIs or shell workarounds onto Hackbot.
   - Live web hunting runs one direct `var-04-solo` pipeline in `src/hackbot/surfaces/web/pipeline.py` (0-token Step 0 + conditional offline `site-repo/` decompile → single unbroken `web_deep` hunter → detached fresh `final_gate` per candidate) — retired `template-1`, `var-08-relay`, and `src/hackbot/variants/` are deleted.
3. **Spec ↔ Code 1:1 Parity, Full-Stack Ripple Propagation & Decision Logging:**
   - Every architectural, behavioral, tool, CLI op, RPC schema, env var, or flag change MUST be logged in [`docs/specs/decision-log.md`](docs/specs/decision-log.md) (with its External Check) **and** propagated to **every affected consumer in the same change** — grep across `src/`, `skills/`, `docs/specs/` (living specs and affected templates/variants), `tests/`, `evals/`, and `/home/fate1ess/Projects/daemon/droid`, and update all of them at once (plus rebuild `/opt/hb-tools/bin/hb` / `droid` when changed). Code, skills, prompts, tests, and specs stay strictly 1:1 with zero drift.
4. **Clean Layout, Modularity, Zero Slop:**
   - Keep folders, filenames, markdown titles, and Python/TypeScript modules cleanly structured with sharp boundaries (enforced by `tests/test_architecture_boundaries.py`).
   - Keep `skills/bb-web-*/SKILL.md` within Droid's budgets (`description <= 200` chars; core skills `<= 55` lines; micro-skills `<= 30` lines).
   - Never touch frozen `docs/specs/prompts.md` or v7 code skills (`bb-scout`, `bb-prove`, `bb-check`, `bb-domain-web3`), and never commit to `main` or `hackbot-hq` unless explicitly asked.
5. **Never Sandbag the Agent:**
   - Safety guardrails exist strictly to protect host secrets (`$HOME` hidden in `bwrap`), enforce target scope/rate/SSRF/safe-harbor rules (`WebScopeProxy`), prevent headless hangs (`ask-user`), and preserve blind verification (`search_sessions_cli`).
   - Never cripple frontier models with needless per-role tool restrictions, redundant wrapper schemas, or manual shell friction. Give every role the full standard coding/CLI/file/search/script toolset and let `bwrap` (`allowNetwork=True/False`) enforce network boundaries physically.

---

## 4. Boy-Scout Issue Surfacing (Report Adjacent Problems at the End)

- While executing Task A, if you spot a separate bug, broken script, dead file, disorganized folder, unclear title, **outdated spec for an already-implemented feature**, or **a prior tool/CLI/contract change that missed updating a skill, spec, or consumer**, **do not silently ignore it and do not derail Task A**.
- Surface every observed adjacent issue concisely in a final **"Observed Adjacent Issues"** section at the end of your reply so the operator can decide whether to fix it next.

---

## 5. Post-Eval Forensic Audit Protocol & Real-World Generalizability Rule

- After **every** completed eval run, follow [`docs/specs/eval-audit-protocol.md`](docs/specs/eval-audit-protocol.md) without shortcuts: check/promote archive generation, spawn 4 parallel **Claude Haiku 5.5 (`high`)** subagent chats over raw transcripts/SQLite/logs (`summaries/part1..4_*.md` + `00_consolidated_audit.md`), cross-check every finding against `src/hackbot/` and SQLite, and report all 6 mandatory sections (Preflight, Multi-Run Differential + Timeline, Previous-Turn Fix-by-Fix Survival Audit, Verified P0–P3 Bugs with `file:line`, 10-Min Time Decomposition, and Observed Adjacent Issues).
- **Strict Real-World Generalizability Filter:** Never overfit or hill-climb on CTF labs (some labs are intentionally near-impossible). Only ship fixes that genuinely improve real-world bug bounties (safety, correctness, signal precision, multi-hour hunt resilience, credential hygiene) — explicitly reject any tweak that only helps a specific CTF puzzle or degrades performance on hardened real targets.

---

## Quick Verification Reference

- **Hackbot tests:** `/home/fate1ess/hackbot/.venv/bin/python -m pytest -q`.
- **Boundary & spec-parity invariants:** `tests/test_architecture_boundaries.py`, `tests/test_spec_parity.py`.
- **Sandbox CLI zipapp:** Rebuild `/opt/hb-tools/bin/hb` via `scripts/build-hb-zipapp.sh` whenever `src/hackbot/` changes.
- **Droid binary:** Test with `/usr/bin/bun test`, build with `/usr/bin/bun scripts/build.ts` (Bun 1.4.5), atomically install to `$(readlink -f /home/fate1ess/.local/opt/daemon/current/bin/droid)`, and verify Zeron's persistent `droid daemon` is not still running a `(deleted)` inode (`readlink /proc/$(pgrep -f 'droid daemon')/exe`) — restart it when idle so the new binary takes effect.
- **Default models:** Testing runs use DeepSeek V4.1 Flash (`max` reasoning); `HACKBOT_PROD_MODELS=1` unlocks Opus 4.8 + Gemini 4 Neon.
