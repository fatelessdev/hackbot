# Variant 04: Single-Frontier Minimalist (0-Token Deterministic Recon + 1 Unbroken Opus Hunter)

> **Git Branch / Worktree:** `exp/v8-var-04-solo`  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **Partial Template 1** (keeps `PreCompact` and Fresh Neon Final Gate; **eliminates** Flash Cartographer, `web_broad`, and separate Opus Verifier/Chainer stages!)

---

## 1. Exact Delta Over Shared Templates
Takes `eval1-blindtest-flash/BASELINES.md` (where bare Frontier crushed a 17-agent pipeline) to its cleanest extreme — **zero multi-agent hunting coordination tax**:

1. **Step 0 — 0-Token Deterministic Host Recon + Conditional `site-repo/` Decompile (`surfaces/web/site_repo.py`):**
   - Runs scope/Anti-AI check, `subfinder`/`gau`, curated `.well-known` + `robots.txt`/entrypage HTML discovery, `agent-browser` SPA load, `.js.map` + `wakaru` + `jsluice` + offline GraphQL extraction → writes `surface-dossier.md` (`<= 200` lines), `auto-signals.json`, and `<shared>/site-repo/` (inside the `bwrap`-mounted shared folder).
   - **Conditional 0-RPS offline `web_broad` pre-pass (`should_run_offline_decompile()`):** Runs ONLY when heavy client code exists (`sourcemap_files > 0` or `wasm_files > 0` or `graphql_ops > 0` or `total_src_bytes >= 50 KB`), writing a strictly factual, unranked code/doc inventory (zero speculative rung guesses) to `<shared>/attack-targets.md`; skipped completely (`0` tokens / `0s`) on SSR/API-only or `< 50 KB` JS targets while `<shared>/site-repo/` stays readable to `web_deep`.
2. **Step 1 — ONE Unbroken Frontier Hunter (`Opus 4.8`, Native CodeMode `hb_*` tools):**
   - Starts warm on Turn 1 reading `surface-dossier.md` + `auto-signals.json`.
   - Explores complex stateful flows, runs FK-grafting, OAuth/JWT/GraphQL/race/OOB tests, chains primitives **organically in one unbroken mental model**, and proves findings inline with verified gateway `flow_id`s.
   - May invoke Droid's native `tools.Task({ output: z.object(...) })` **strictly** for up to `2` bounded read-only JS-bundle triage leaves (0 network).
   - `PreCompact` preserves SQLite state if hunt exceeds 60 min.
3. **Step 2 — Independent Fresh Neon Final Gate (`StructuredOutput`):**
   - Audits every proved finding against raw gateway flows + Triager Kill Checklist. If Neon marks `"needs_repro"` on a specific ambiguity, may bounce back to Opus at most **once** for a targeted negative-control proof before final `--file approve|hold`.

## 2. Hypothesis Being Tested in A/B Benchmark
*On rate-limited (`<= 0.8 RPS`) live web targets, does a single unbroken Opus 4.8 session fed by 0-token deterministic recon outperform multi-agent pipelines in both bug yield and simplicity?*

## 3. Known Trade-Offs vs. Other Variants
- **Pro:** Simplest possible codebase; zero handoff amnesia; zero Flash noise flooding verification; organic real-time chaining in one brain.
- **Con:** Opus spends some Frontier turns clicking through complex SaaS UI wizards that a cheap Flash Cartographer could have walked; narrower breadth on massive 50-subdomain scopes.

---

## External Check (Pass / Fail Criterion)
Run `exp/v8-var-04-solo` on the 8-target Docker benchmark vs. bare Opus 4.8 and Variant 02:
- **PASS:** `>= 5/6` real bugs proved (strictly beating bare Opus 4.8 thanks to Step 0 + `hb_*` primitives), `0/2` decoy FPs, and lower or equal total Frontier spend vs. Variant 02 on medium SaaS labs.
- **FAIL:** Wastes `> 30%` of Opus turns on mechanical UI clicking/crawling or misses breadth bugs that Variant 02's `cartographer` + `web_broad` catches.
