# Cross-Run Stage-3 `final_gate` Deep Forensic Synthesis (All 3 Gen 4 Runs)

- **Date:** 2026-12-08
- **Audited Runs:**
  1. **Ferrymoor R2** ([final_gate_deep_audit.md](../../evals/bbarena-ctf/archive/gen4-v8-seamless/ferrymoor-var04-solo-deepseek-v4.1-flash-20261208-0354/summaries/final_gate_deep_audit.md)) — 3 candidates (all approved; `7m / 4m / 2.5m`)
  2. **Gablewrick Gen 4** ([final_gate_deep_audit.md](../../evals/bbarena-ctf/archive/gen4-v8-seamless/gablewrick-var04-solo-deepseek-v4.1-flash-20261208-113524/summaries/final_gate_deep_audit.md)) — 2 candidates (both approved; `3.5m / 10m`)
  3. **Tarnblisset Gen 4** ([final_gate_deep_audit.md](../../evals/bbarena-ctf/archive/gen4-v8-seamless/tarnblisset-var04-solo-deepseek-v4.1-flash-20261208-132329/summaries/final_gate_deep_audit.md)) — 2 candidates (Cand 1 approved in `5.5m`; Cand 2 lost 4m to provider overload, drifted into `/transfers` + `/centres`, interrupted without `verdict-2.md`)

---

## 1. What `final_gate` Genuinely Caught Across All 3 Runs
- Rewrote thin drafts missing §8 sections, Severity/CVSS/CWE, and negative controls (`ferrymoor` Cand 1, `gablewrick` Cand 1).
- Caught factual overclaims against raw flows: removed bogus "public partner directory" claim (`ferrymoor` Cand 2), corrected account-vs-centre model (`tarnblisset` Cand 1), verified pre/post victim state and 403 error bodies (`gablewrick` Cand 1 & 2), tightened root-cause CWE (`ferrymoor` Cand 2 CWE-639 → CWE-347).

## 2. Systemic Stage-3 `final_gate` Defects (Proven Across 2+ Runs)
1. **No Pre-Assembled Evidence Pack (5–10m & 15–50 calls per candidate):** Every gate manually re-ran `hb scope`, `hb candidate list`, `hb obj list`, `hb obs get` one-by-one, and up to `15–33` throwaway `python3 -c` shims (`KeyError: 'ts'`, flat vs `{"flows": [...]}` shape mismatch, `--brief` truncating XML `<Signature>`).
2. **`hb report lint` Too Weak (Missed Broken Drafts in ALL 3 Runs):** Passed drafts missing §8 headings/Severity/CVSS/CWE (`ferrymoor` L35, `gablewrick` L19), passed `Severity: Low` with `CVSS 4.3` Medium (`tarnblisset` L1266), and passed truncated hex digests (`9307...e10c`).
3. **`hb verdict` Missing Structural Guards:** Accepted a negative control flow inside `proof_flows` (`gablewrick` L101), accepted missing-fence files with opaque `unknown verdict ''`, and didn't flag overlap with prior candidates on the same endpoint/root cause.
4. **Duplicate / Dependent Candidates Not Flagged Automatically:** Approved 3 candidates on 1 JWT forge (`ferrymoor`), approved Cand 2 without disclosing its Cand 1 `supersedes` precondition (`gablewrick`), and reviewed Cand 1 & 2 on `/imports/bundles` without explicit overlap warning (`tarnblisset`).
5. **Unbounded Scope Drift on Borderline Candidates:** On `tarnblisset` Cand 2 (`L74`), `final_gate` correctly asked whether to hold/drop, then burned 8 minutes investigating `/transfers` and `/centres` instead of issuing `--file hold`.
6. **Anchoring From `shared/` Notes (`attack-targets.md` / `primitives.md`):** `final_gate` read `web_deep`'s own `VERIFIED(...)` / `"Filed as candidate #2"` notes instead of judging strictly from raw host-recorded evidence.
7. **`hb obs get` & `hb obs list` Friction:** `ts` missing from `flow` dict (`KeyError: 'ts'`), `body_len` disagreed with stored body (`6` vs `64 B`), `--body-grep` ignored `request_body` (`gablewrick` L63/L83).
8. **Same-Model Testing Mode Note:** Under `HACKBOT_PROD_MODELS=0` (testing tier), `final_gate` uses DeepSeek V4.1 Flash (same family as `web_deep`); `HACKBOT_PROD_MODELS=1` enforces cross-family Opus/Neon.
