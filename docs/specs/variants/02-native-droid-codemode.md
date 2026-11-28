# Variant 02: Native Droid CodeMode Harness (8 Native `hb_*` Tools + Deferred `ToolSearch`)

> **Git Branch / Worktree:** `exp/v8-var-02-codemode`  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **100% Template 1** ([`conversational-pipeline.md`](../templates/conversational-pipeline.md))

---

## 1. Exact Delta Over Shared Templates
Variant 02 keeps Template 0's Python Host Gateway as the ironclad security/network boundary, and adds an isolated **~350 LOC TypeScript tool bridge** in `daemon/droid/src/tools/hackbot/` (active **ONLY** when `sandboxProfile === "hackbot-airgap"`):

- **8 Lean Native Droid Tools (talking JSON over `/run/hackbot/hb.sock` with the session's `HB_CAP_TOKEN`):**
  - **4 Always-Loaded Core Tools (~600 tokens, cache-pinned on Turn 1 via `CACHE_PIN_BLOCK_ID`):**
    1. `hb_http` (`fetch`, `replay`, `obs_get`, `obs_list`) → returns typed JS `{ flow_id, status, elapsed_ms, size_bytes, headers, preview, body_file, signals[], auto_ids[] }`.
    2. `hb_browse` (`open`, `snapshot`, `click`, `fill`, `eval`, `cookies`, `unlock_flags`, `react`, `screenshot`, `handoff`) → compact `@eN` tree or image path (usable directly with Script's `image()`!).
    3. `hb_state` (`status`, `scope`, `fact_add`, `obj_list`, `session_list`, `dossier_path`).
    4. `hb_finding` (`candidate_add`, `candidate_amend`, `verdict_set`) → schema-validated inputs (zero bash escaping!).
  - **4 Deferred Specialist Tools (~10 tokens total until loaded via prompt-cache-safe `ToolSearch` — self-describing names because Droid `deferredTools.ts:373` matches keywords on tool names only!):**
    5. `hb_sweep_authz_fk_workflow` (`authz_matrix`, `fk_graft`, `soft404`, `error_precedence`, `workflow`).
    6. `hb_race_burst` (bounded `<= 10` HTTP/2 burst).
    7. `hb_oob_canary` (`interactsh` allocate/poll).
    8. `hb_recon_js_subdomains` (`js_mirror`, `js_decompile`, `js_extract`, `subfinder`, `httpx`, `katana`, `gau`, `well_known`).
- **True Typed CodeMode (`Script`):** Both Flash (`cartographer`, `web_broad`) and Opus (`web_deep`, `chainer`) can run `scriptMode: "on"` calling `tools.hb_http(...)` directly in `Promise.allSettled` with **0 bash, 0 `bwrap`+Python fork lag, and structured JS filtering before `text()` enters context**. (`Execute` remains locked inside `bwrap --unshare-all` with 0 network!)
- **Native `StructuredOutput`:** Enabled on `verifier` and `final_gate` for strict JSON verdict contracts.

## 2. Hypothesis Being Tested in A/B Benchmark
*Does binding Hackbot's 8 core operations natively into Droid's `Script` CodeMode + prompt-cache-safe `ToolSearch` significantly increase bug yield and cut token/latency waste compared to Variant 01's CLI-over-Execute?*

## 3. Known Trade-Offs vs. Other Variants
- **Pro:** Extracts 100% of Droid's real CodeMode, `image()`, prompt-cache prefix pinning, and `StructuredOutput` without sacrificing deterministic Python orchestration or airgap safety.
- **Con:** Adds ~350 LOC isolated TypeScript module inside `daemon/droid` (rebuilding `droid.exe` only when top-level tool schemas change; adding new `op` strings needs zero rebuilds).

---

## External Check (Pass / Fail Criterion)
Run `exp/v8-var-02-codemode` on the 8-target Docker benchmark vs. Variant 01 and bare Opus 4.8:
- **PASS:** `>= 5/6` real bugs proved, `0/2` decoy FPs, **0** shell/quoting errors, `>= 25%` lower tool-call latency and `>= 15%` lower token spend per proved bug than Variant 01, and **0** airgap escapes (verified by attempting raw socket/DNS from `Execute`).
- **FAIL:** Fails to beat Variant 01 on speed/tokens/recall or breaks Anthropic prompt-cache reuse when deferred tools load.
