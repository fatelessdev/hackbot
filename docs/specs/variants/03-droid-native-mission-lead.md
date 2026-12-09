# Variant 03: Droid-Native Mission Lead (Workstream Lead + Thin Host Policy Gate)

> **Git Branch / Worktree:** `exp/v8-var-03-mission` *(unbuilt — Droid Workstream primitives already built in Template 0 & `daemon/droid`)*  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **Partial Template 1** (keeps `PreCompact`, Stop #1 coverage hook, `WebScopeProxy`, Settled Target Ledger, and Host-Owned Fresh `final_gate`; **replaces** fixed Python stage handoffs with Droid's native Missions 2.0 Workstream Lead!)

---

## 1. Exact Delta Over Shared Templates
Instead of one monolithic hunter thread (`var-04-solo`) or a rigid Python stage pipeline (Template 1), Variant 03 uses **Droid's native Missions 2.0 Workstream engine** (already implemented in `daemon/droid/src/services/mission-v2/` + `src/hackbot/runtime/ipc.py:launch_workstream()`):

- **Inside Droid Workstream (Autonomous Parallel Discovery & Chaining):**
  - **Workstream Lead** (`workstreamProfile="hackbot-hq"`, generic surface-agnostic `profile.ts`, `orchestratorCompactionTokenLimit` ~70k tokens so the Lead compacts early while `readHackbotLeadRosterReminder` restores its live child roster, `AIRGAP_LEAD_TOOL_IDS`: `spawn-agent`, `send-message`, `list-agents`, `interrupt-agent`, `archive-agent`, `rename-agent`, plus local `droid loop`) owns target strategy live.
  - **Heterogeneous Subagents (`max_agents <= 4`, `maxDelegationDepth: 0`):** Dynamically spawns specialized workers via `SpawnAgent` with per-child `model`, `reasoningEffort`, `toolExecutionMode`, `allowedSkills`, and `allowedTools` (`restrictToolIds`). Every child automatically inherits `hbSandbox` (`allowNetwork: true`, `proxyUrl`, `proxyCaFile`, `surface: "web"`, `socketPath`) and `hbPreCompactHook` (`hackbotAirgap.ts:91-95`), so all children share `WebScopeProxy` (`bwrap --unshare-all --share-net` hiding `$HOME`), the same SQLite target state, and Template 0's **6 native `hb_*` tools** (`hb_state`, `hb_finding`, `hb_sweep_authz_fk_workflow`, `hb_race_burst`, `hb_oob_canary`, `hb_js_decompile`) plus native `curl`/`python3`/`agent-browser`.
  - **Anti-Anchoring / Multi-Hypothesis Advantage:** Unlike `var-04-solo` (where one transcript gets locked into premature `ruled_out` closures or single-endpoint fixation), the Lead can spawn **unanchored fresh subsystem or cross-model workers** (e.g., Opus Lead + DeepSeek Flash / Haiku / Opus specialists attacking orthogonal hosts/workflows concurrently) and `InterruptAgent` dead ends mid-turn.
  - **Shared Proxy Rate-Limit Discipline:** All workers traverse the single per-target `WebScopeProxy`, so global/per-host `<= 0.8 RPS` (or configured eval/VPN RPS) and `RateAndWafGuard` are physically enforced across concurrent workers with zero duplicate-traffic race bugs.
- **Outside Droid — Detached Host Policy & Verification Gate:**
  - Strictly owns what an LLM must NEVER control: Host Gateway (`HB_SOCKET`), `WebScopeProxy`, SQLite WAL, **independent fresh `final_gate` per candidate** (with pre-assembled redacted `evidence-<N>.json`, completely detached so the Lead can never `SendMessage` or `InterruptAgent` its judge), HQ UI sync, and the 10-min auto-submit timer.

## 2. Hypothesis Being Tested in A/B Benchmark
*Does live Workstream Lead orchestration with heterogeneous / unanchored specialist workers break `var-04-solo`'s empirical single-thread tunnel-vision ceiling on Hard multi-rung targets (e.g., Thornquist `1/4`, Tarnblisset `1/4`)?*

## 3. Known Trade-Offs vs. `var-04-solo`
- **Pro:** Directly targets `var-04-solo`'s #1 empirically observed failure mode (single-transcript cognitive lock-in & premature closure); enables cross-model complementarity (e.g., Opus reasoning + DeepSeek adversarial breadth) and parallel subsystem exploration; leverages Droid Workstream + Zeron UI already built for `code`/`web3`.
- **Con:** Coordination token overhead (`ListAgents`/`SendMessage`), shared-state coordination risk if workers mutate the same server-side tenant object simultaneously (needs actor/tenant partitioning per worker), and higher credit burn if Lead uses Opus for chatter.

---

## External Check (Pass / Fail Criterion)
Run `exp/v8-var-03-mission` head-to-head against `exp/v8-var-04-solo` on Hard BB Arena CTF targets (Thornquist, Tarnbuckle, Tarnblisset, Gablewrick) with identical RPS and wall-clock budgets:
- **PASS:** Strictly higher total flags/real bugs proved than `var-04-solo` (specifically breaking `>= 2/4` on Thornquist or Tarnblisset while maintaining `4/4` on Tarnbuckle), `0` decoy FPs, `max_agents <= 4`, `0` cross-worker tenant state collisions, and `<= 1.5x` total Frontier spend.
- **FAIL:** Same or lower recall than `var-04-solo`, `> 2x` spend on coordination chatter, or workers clobbering each other's target state.
