# Variant 01: Evolved CLI Harness (Minimal Droid Patch Baseline)

> **Git Branch / Worktree:** `exp/v8-var-01-cli`  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **100% Template 1** ([`conversational-pipeline.md`](../templates/conversational-pipeline.md))

---

## 1. Exact Delta Over Shared Templates
Variant 01 is the **minimum-coupling baseline** — it keeps **zero custom Droid tools** in `daemon/droid` (only Template 0's shared `profile.ts`, local `create-listener`, `PreCompact`, and `droidShield=false` patches):
- **Tool Surface:** Agents call the `hb` CLI inside Droid's `Execute` (`bwrap --unshare-all`) using file-based submissions (`hb candidate add cand.md`, `hb verdict <N> verdict.md`), `--body-file`/`--json-stdin`, and compact 8-line response cards (`body_file` on disk + `signals[]`).
- **Per-Role `scriptMode`:** `"on"` for Flash roles (`cartographer`, `web_broad`) fanning out parallel `tools.Execute("hb ...")` calls; `"off"` (Direct) for Opus roles (`web_deep`, `verifier`, `chainer`).
- **Orchestration:** Python `orchestrator.py` drives the exact Template 1 4-stage pipeline (`Stage 0 → Stage 1 → Stage 2 → Stage 3`).

## 2. Hypothesis Being Tested in A/B Benchmark
*Does ergonomic CLI design alone (file-based markdown, compact cards, auto-signals) already capture 90%+ of possible model quality without adding native TypeScript tools into `daemon/droid`?*

## 3. Known Trade-Offs vs. Other Variants
- **Pro:** Lowest Droid coupling (~0 custom tool schemas to maintain across upstream Droid upgrades); fastest baseline to stand up.
- **Con:** Every `hb` call inside `Script` still forks `bwrap` + `/bin/sh` + Python (~100–200 ms overhead) and returns text strings rather than typed JS objects; no native `StructuredOutput` on Verifier.

---

## External Check (Pass / Fail Criterion)
Run `exp/v8-var-01-cli` on the 8-target Docker benchmark vs. bare Opus 4.8 and Variant 02:
- **PASS:** `>= 5/6` real bugs proved, `0/2` decoy FPs, `0` `/bin/sh` quoting corruptions, and within `<= 10%` of Variant 02's token efficiency and recall.
- **FAIL:** Measurably higher quoting/CLI-syntax retries or `>= 1` fewer proved bugs than Variant 02 → retire CLI-only tool surface in favor of Variant 02's native `hb_*` tools.
