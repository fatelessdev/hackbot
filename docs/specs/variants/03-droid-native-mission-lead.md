# Variant 03: Droid-Native Mission Lead (Opus Workstream Lead + Thin Host Policy Gate)

> **Git Branch / Worktree:** `exp/v8-var-03-mission`  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **Partial Template 1** (keeps `PreCompact`, Settled Ledger, and Host-Owned Fresh Neon Final Gate; **replaces** Python `orchestrator.py`'s fixed Stage 0/1 transitions with Droid's native Missions 2.0 Lead!)

---

## 1. Exact Delta Over Shared Templates
Instead of driving stages from a 600-line Python polling loop, Variant 03 uses **Droid's native Missions 2.0 Workstream engine** (`SpawnAgent` already supports per-child `model`, `reasoningEffort`, `allowedSkills`, `allowedTools`, `toolExecutionMode`!):

- **Inside Droid Workstream (Autonomous Discovery & Chaining — Full Workstream Feature Utilization):**
  - **Opus 4.8 Workstream Lead** (`workstreamProfile="hackbot-hq"` — 100% generic surface-agnostic profile, hard cap `max_agents = 4` in `spawn-agent.ts`, `orchestratorCompactionTokenLimit` ~70k tokens so the Lead compacts early and stays sharp while `readHackbotLeadRosterReminder` automatically restores its live child roster!) owns the target live.
  - Dynamically spawns heterogeneous Flash/Opus workers (`Cartographer`, `JS/SPA Sweeper`, subsystem specialists) via `SpawnAgent` with per-child `model`, `reasoningEffort`, `toolExecutionMode` (`script_only` vs `direct_only`), `allowedSkills`, `allowedTools` (`restrictToolIds`), `maxDelegationDepth: 0`, and inherited `hbSandbox.surface` + `hbPreCompactHook`.
  - Uses full Workstream orchestration: bidirectional `SendMessage` (hub-and-spoke: children report to Lead via `SendMessage` and share state via SQLite `hb_state`), `InterruptAgent` to stop dead ends mid-turn, automatic `reportMissionAgentTurnOutcome` failed-turn notices for zero-poll child recovery, Droid's offline `Loop` as watchdog, and local `CreateListener` + `SpawnAgent({ listenerId, listenerItem })` for Add-On B hot-drop diff reactions.
  - Uses Variant 02's 8 native `hb_*` tools (or Variant 01 CLI).
- **Outside Droid — Thin Host Policy Daemon (~150 LOC):**
  - Strictly owns what an LLM must NEVER control: Host Gateway (`/run/hackbot/hb.sock`), SQLite WAL, **independent Verification (Opus Verifier or Tier-1 Jury)**, **independent Fresh Neon Final Gate**, HQ UI sync, and the 10-min auto-submit timer. *(Never lets the Opus Lead prompt or grade its own Verifier/Final Gate!)*

## 2. Hypothesis Being Tested in A/B Benchmark
*Does live bidirectional Opus↔Flash steering inside Droid Missions 2.0 find deeper real-time chains (and simplify Python orchestration) enough to justify keeping Opus 4.8 alive as coordinator?*

## 3. Known Trade-Offs vs. Other Variants
- **Pro:** Deletes ~400 LOC of fragile Python turn-sync code; real-time mid-hunt redirection instead of waiting for Stage 0→1→2 handoffs; native Zeron Workstream UI timeline.
- **Con:** Higher Opus token burn on coordination turns (`ListAgents`/`SendMessage`); crash/reboot recovery is less deterministic than a pure SQLite state machine.

---

## External Check (Pass / Fail Criterion)
Run `exp/v8-var-03-mission` on the 8-target Docker benchmark vs. Variant 02:
- **PASS:** `>= 5/6` real bugs proved (especially multi-step Lab 3 OAuth chain + Lab 4 SPA flag chain), `0/2` decoy FPs, stays within `max_agents <= 4`, cleanly recovers from 1 simulated orchestrator restart, and does not exceed `1.3x` Variant 02's Frontier token spend.
- **FAIL:** Exceeds `1.5x` Frontier token spend on coordination chatter, loses track of workers on restart, or scores worse than Variant 02.
