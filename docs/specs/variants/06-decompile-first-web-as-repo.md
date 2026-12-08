# Variant 06: Decompile-First "Web-as-a-Repo" Harness (`REA`-Style Reverse-Engineering Scaffolding)

> **Status (Turn 36/38/47 — Promoted into Template 0):** Empirical BB Arena runs proved Variant 06's offline `site-repo/` pass is a **conditional Stage-0 feature** (useful as a factual index on heavy SPA/WASM/GraphQL targets, wasteful/anchoring on SSR or `< 50 KB` JS targets) rather than a standalone discovery topology. `surfaces/web/site_repo.py` now materializes `<shared>/site-repo/` (strictly inside the `bwrap`-mounted `shared/` directory) and gates offline `web_broad` via `should_run_offline_decompile()` (`sourcemap_files > 0`, `wasm_files > 0`, `graphql_ops > 0`, or `total_src_bytes >= 50 KB`); dead Variant-06-only dispatchers are deleted and the standalone `var-06-decompile` worktree/branch is retired.
> **Original Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **Partial Template 1** (keeps `PreCompact`, Settled Ledger, and Stage 2/3 Verification & Fresh Neon Gate; **replaces** black-box Stage 0/1 HTTP exploration with **offline Website Decompilation into `work/<tid>/site-repo/`** + white-box `Read`/`Grep` discovery → surgical 1-shot live proofs!)

---

## 1. Exact Delta Over Shared Templates
Flips live web hunting from **"poking an opaque HTTP oracle"** into **"decompile the website into a clean local codebase first, hunt it with LLMs' #1 superpower (`Read`/`Grep`/`Glob`/`ast-grep`) at 0 RPS, then prove live in 1 shot"**:

1. **Phase 0 — Deterministic Offline Website Decompiler (0 LLM Tokens, ~3–5 min):**
   - `agent-browser` logs in actors (`--headed` handoff if CAPTCHA/SSO), captures unredacted HARs, React fiber trees (`react inspect`), registered `postMessage`/DOM event listeners, feature flags, and WebMCP tools; passive `gau` pulls historical URLs (0 packets to target).
   - Host runs Template 0's **pruned offline decompilation toolkit** (`.js.map` unpacker → `wakaru` unbundle/unminify → `jsluice` AST routes/params/secrets → offline GraphQL AST reconstructor → `blackboxprotobuf` → conditional `wasm-decompile`) to materialize a clean, browsable virtual repo at `work/<tid>/site-repo/`:
     - `site-repo/manifest.json` (hosts, roles, tech stack, **explicit `unknowns[]` & partial coverage** — REA-style!)
     - `site-repo/src/{sourcemap-recovered,unbundled,wasm}/`
     - `site-repo/api/{routes.json,graphql-schema.graphql,openapi-inferred.json,protobuf/,flows-by-endpoint/}`
     - `site-repo/ui/{react-tree.json,event-listeners.json,feature-flags.json,webmcp-tools.json}`
     - `site-repo/evidence-index.json` (summary-first retained index so agents page/filter without blowing context!)
2. **Phase 1 — White-Box Offline Audit (`0 RPS`) + Surgical Live Proof:**
   - **`web_code_analyst` (Flash, ScriptMode + `Read`/`Grep`/`Glob`/`ast-grep` on `site-repo/`):** Audits 100% of decompiled `site-repo/src/` offline in ~2 min (0 WAF footprint!), mapping hidden `/api/internal/*` routes, client-only role checks, dark-launch flags, `postMessage`/DOM-XSS sinks, and GraphQL mutations into `attack-targets.md` citing exact `site-repo/src/<file>:<line>`.
   - **`web_deep` (Opus 4.8, Native `hb_*` CodeMode + `Read`/`Grep` on `site-repo/`):** Reads `attack-targets.md` + the exact decompiled auth/API client code on Turn 1, then fires **high-conviction 1-shot live exploits** via `hb_http`/`hb_browse`/`hb_sweep_authz_fk_workflow`/`hb_race_burst`/`hb_oob_canary`.
   - **SSR / Pure-API Fallback & Large-SPA Workstream Mode:** If target has minimal frontend JS, seamlessly shifts focus to `site-repo/api/` (HAR + OpenAPI + GraphQL + interactive `agent-browser` workflows). On large multi-module SPAs, initializing `site-repo/` as a local git repo lets Variant 06 run directly under Droid's `hackbot-hq` Workstream Lead + parallel subagents (`SpawnAgent` + `bb-web-*` skills).

## 2. Hypothesis Being Tested in A/B Benchmark
*Does decompiling minified SPAs into clean local source (`site-repo/`) let models find hidden routes, client-only authz gaps, and DOM/GraphQL bugs that black-box HTTP poking misses — while cutting live HTTP requests to the target by > 50%?*

## 3. Known Trade-Offs vs. Other Variants
- **Pro:** Plays directly into LLMs' strongest training distribution (reading clean code); near-zero WAF/rate-limit footprint during discovery; catches bugs invisible to black-box scanners.
- **Con:** Adds ~3–4 min upfront decompilation; less unique advantage on pure server-rendered HTML or headless REST APIs with no JS client.

---

## External Check (Pass / Fail Criterion)
Run `exp/v8-var-06-decompile` on the 8-target Docker benchmark (specifically testing **Lab 4: minified Webpack SPA with dark-launch flag + client-only admin check + hidden `/api/internal/*` route**) vs. Variant 02:
- **PASS:** Unbundles Lab 4's minified Webpack bundle cleanly into readable files in `< 90s`, proves **>= 5/6** real bugs (including 100% of Lab 4's hidden JS/SPA bugs), sends **>= 40% fewer live HTTP requests** during discovery than Variant 02, records explicit `unknowns[]` on any unrecovered obfuscated chunk, and approves **0/2** decoy FPs.
- **FAIL:** `wakaru` OOMs (`> 2 GB` RAM), produces unreadable output, or fails to beat Variant 02 on Lab 4 SPA recall or live-request efficiency.
