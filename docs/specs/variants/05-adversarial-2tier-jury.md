# Variant 05: Adversarial 2-Tier Jury & Evidence Factory (Adapted from Droid's `deep-security-review`)

> **Git Branch / Worktree:** `exp/v8-var-05-jury`  
> **Template Inheritance:** **100% Template 0** ([`core-foundation.md`](../templates/core-foundation.md)) + **100% Template 1** ([`conversational-pipeline.md`](../templates/conversational-pipeline.md)) — **specifically overrides Stage 2 Verification** (keeping `nuclei` DROPPED per Template 0!).

---

## 1. Exact Delta Over Shared Templates
Adapts the empirically proven verification core of Droid's `builtin-skills/deep-security-review/SKILL.md` (dropping its static-repo / unlimited-budget / "report known duplicates" rules) into a **cost-optimized 2-Tier Jury → Single Fresh Neon Gate**:

1. **Discovery (Stage 0 + Stage 1):** Uses Template 1 (`cartographer` + `web_broad` + `web_deep`) with Variant 02's native `hb_*` CodeMode tools and Template 0's offline Website Decompilation toolkit.
2. **Stage 2 — Tier-1 Low-Context 3-Model Cheap Jury (Cuts Frontier Verification Spend ~70%):**
   - Strips out all hunter narrative/persuasion prose. Feeds **ONLY** the raw ground-truth Evidence Packet (~150 lines: gateway `flow_id` request/response pairs, negative control, `oob_hit`, screenshot, program scope/exclusions) in parallel to **3 fresh, cheap/fast models** (e.g., Gemini Flash + DeepSeek Flash + a 3rd fast family) with `StructuredOutput` (`severity`, `recommendation: APPROVE | ESCALATE | DROP`, `false_positive_risk`, `rationale`). Zero tool loops (~2s parallel, pennies!).
   - **Deterministic Consolidation:**
     - **Majority `DROP` (`>= 2/3`) AND zero `>= HIGH` votes:** Demote to Settled Primitive Ledger (if real behavior → still feeds Chainer!) with **0 Frontier tokens spent**.
     - **Split verdict OR any `ESCALATE` OR any `>= HIGH` dissent:** **Never add a 4th vote!** Dispatch **1 targeted Live Evidence Escalation Pass** (fresh sandboxed **Opus 4.8** runs a concrete disproof / negative-control / escalation test via `hb_*` tools to settle the split with hard proof).
     - **Unanimous Tier-1 `APPROVE` OR post-escalation verified proof:** Advances to Stage 3.
3. **Stage 3 — Single Independent Final Check, Approval & Submit Gate (Fresh Gemini 4 Neon):**
   - Reviews the stripped proof + Tier-1 jury vote table/dissent + any Opus escalation proof + program exclusions + observed-impact CVSS 3.1 → writes `provenance.json` → `--file approve|hold` → HQ + 10-min auto-submit via Browser B. *(No redundant 3-model Frontier jury — Neon is the single clean Final Gate!)*

## 2. Hypothesis Being Tested in A/B Benchmark
*Does a cheap 3-model low-context Tier-1 Jury + Opus Escalate-on-Doubt → Single Fresh Neon Gate achieve `0/2` decoy FPs and `0` false drops of real High bugs at `~70%` lower Frontier verification cost than a single Opus Verifier?*

## 3. Known Trade-Offs vs. Other Variants
- **Pro:** Eliminates confirmation-bias anchoring (`r1` `cand 9`), cuts Frontier verification cost drastically, and protects subtle High bugs via escalate-on-doubt.
- **Con:** Must prove empirically that cheap Flash jurors never unanimously `DROP` a subtle High/Critical lab bug before Opus/Neon see it.

---

## External Check (Pass / Fail Criterion)
Run `exp/v8-var-05-jury` on the 8-target Docker benchmark (plus 10 synthetic mixed real/junk candidates) vs. Template 1's single Opus Verifier:
- **PASS:** **0/2** decoy FPs approved, **0%** false-drop rate on all seeded Medium+/High lab bugs (every real subtle bug either passes Tier-1 or triggers Escalate-on-Doubt), and **>= 50%** reduction in Frontier verification tokens vs. Variant 02.
- **FAIL:** Tier-1 cheap jury unanimously drops **>= 1** real Medium+ lab bug, or approves **>= 1** decoy.
