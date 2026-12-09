# Variant 04: Single-Frontier Minimalist (0-Token Recon + 1 Unbroken Hunter)

> **Git Branch / Worktree:** `exp/v8-var-04-solo` (`/home/fate1ess/hackbot-worktrees/var-04-solo`)  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **Partial Template 1** (keeps `WebScopeProxy`, 6 native `hb_*` tools, conditional `site-repo/`, `PreCompact`, Stop #1 coverage hook, watchdog, and detached fresh `final_gate` per candidate; **eliminates** `cartographer` and separate `verifier`/`chainer` stages)

---

## 1. Exact Delta Over Shared Templates (`surfaces/web/solo.py`)
Takes `eval1-blindtest-flash/BASELINES.md` to its cleanest extreme — **zero multi-agent hunting coordination tax**:

1. **Step 0 — 0-Token Deterministic Host Recon + Conditional `site-repo/` Decompile (`surfaces/web/{stage0,site_repo}.py`):**
   - Runs scope/Anti-AI check, `subfinder`/`gau`, curated `.well-known` + `robots.txt`/entrypage HTML discovery, `agent-browser` SPA load, `.js.map` + `wakaru` + `jsluice` + offline GraphQL extraction → writes `surface-dossier.md` (`<= 200` lines), `auto-signals.json`, and `<shared>/site-repo/`.
   - **Conditional 0-RPS offline `web_broad` pre-pass (`should_run_offline_decompile()`):** Runs ONLY when heavy client code exists (`sourcemap_files > 0` or `wasm_files > 0` or `graphql_ops > 0` or `total_src_bytes >= 50 KB`), writing a strictly factual, unranked code/doc inventory to `<shared>/attack-targets.md`; skipped completely (`0` tokens / `0s`) on SSR/API-only or `< 50 KB` JS targets.
2. **Step 1 — ONE Unbroken Hunter (`web_deep`, `WebScopeProxy` + 6 Native `hb_*` CodeMode Tools):**
   - Starts warm on Turn 1 reading `surface-dossier.md` + `auto-signals.json`.
   - Uses native `curl`/`python3`/`agent-browser` transparently through `WebScopeProxy` (`bwrap --unshare-all --share-net` hiding `$HOME`) alongside Template 0's **6 native `hb_*` tools** (`hb_state`, `hb_finding`, `hb_sweep_authz_fk_workflow`, `hb_race_burst`, `hb_oob_canary`, `hb_js_decompile`) and `hb` CLI (`hb req`, `hb crawl`, `hb probe`, `hb sweep`, `hb race`, `hb oob`, `hb jwt`, `hb cvss`, `hb report lint`).
   - Explores complex stateful flows, chains primitives organically in one unbroken session, and files each proved bug immediately via `hb candidate add` + `hb verdict --report`.
   - `PreCompact` + `hb compact-brief` preserve durable SQLite state across compactions; `watchdog.py` steers fixation/404-spray/stalls; `coverage.py` provides the Stop #1 safety net.
3. **Step 2 — Detached Fresh `final_gate` per Candidate (`StructuredOutput` + Redacted `evidence-<N>.json`):**
   - Every candidate gets its own fresh isolated `final_gate` session auditing pre-assembled redacted `evidence-<N>.json`, authoritative `hb cvss`, and `hb report lint`. Supports at most **1** `needs_repro` bounce back to `web_deep` (`solo_max_bounces=1`).

## 2. Hypothesis Being Tested in A/B Benchmark
*On rate-limited live web targets, does a single unbroken CodeMode hunter fed by 0-token deterministic recon + conditional offline `site-repo/` decompile beat multi-agent (`var-03-mission`) and multi-wave relay (`var-08-relay`) topologies?*

## 3. Empirical Status & Known Trade-Offs
- **Proven baseline:** Cleared Ferrymoor `4/4` (Medium) and Tarnbuckle `4/4` (Hard) with DeepSeek V4.1 Flash; simplest codebase (`252` LOC in `solo.py`) with `< 0.5%` tool errors.
- **Observed Gen 6 ceiling:** Single-transcript cognitive lock-in & premature `ruled_out` closures capped Hard runs (Thornquist `1/4` Flash / `0/4` Opus, Tarnbuckle `0/4` Haiku, Tarnblisset `1/4` Flash) with `20–35m` unused budget — the exact ceiling Variant 03 and Variant 08 test against.

---

## External Check (Pass / Fail Criterion)
Run `exp/v8-var-04-solo` head-to-head against `exp/v8-var-03-mission` and `exp/v8-var-08-relay` on Hard BB Arena CTF targets (Thornquist, Tarnbuckle, Tarnblisset, Gablewrick) with identical `final_gate` model, RPS, and wall-clock budget:
- **PASS:** Matches or beats `var-03-mission` and `var-08-relay` on total flags/real bugs proved with `0` decoy FPs and strictly lower total token spend.
- **FAIL:** Outperformed by `var-03-mission` or `var-08-relay` on Hard multi-rung recall → promote the winning topology to Ultimate v8.
