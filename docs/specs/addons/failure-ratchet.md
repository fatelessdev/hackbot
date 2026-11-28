# Add-On C: Offline Failure Ratchet (Post-Mortem Learning Loop)

> **Type:** Offline Pluggable Maintenance Module (NOT a scaffolding topology — upgrades Gateway Auto-Signals, micro-skills, and local benchmark regressions for ANY of Variants 01–07).

---

## 1. Problem It Solves
Without structured feedback, an autonomous hunter makes the same false-positive or blind-spot mistake on Target #50 that it made on Target #1. Conversely, blindly dumping long LLM reflections into prompts bloats context and degrades model intelligence.

---

## 2. Mechanism (Strict Anti-Bloat Rules)
Triggered **strictly offline** (never during live hunts) via `hb ratchet <target_id> --outcome <missed_lab|duplicate|informative|na> --reason "<triager note>"`:
1. Runs a compact fast-model post-mortem over the finding's `provenance.json`, `flow_id`s, and the triager/benchmark note (never feeding 200k-line raw transcripts!).
2. Emits **at most ONE concrete, human-approved artifact** (ranked by preference):
   - **Priority 1 — Deterministic Gateway Auto-Signal or Guard** (e.g., a new false-positive detector or response anomaly tag in `surfaces/web/ops.py` — `0` prompt tokens!).
   - **Priority 2 — 1–2 Line Micro-Skill Rule** in `skills/bb-web-*/SKILL.md` (enforces the strict `<= 55`/`<= 30`-line cap: if a skill is full, an obsolete line MUST be pruned before adding a new one!).
   - **Priority 3 — Local Benchmark Regression Case** added to the 8-target Docker lab/decoy suite so the miss/FP can never silently return.
3. Operator approves any edit before it lands (never self-modifies live skills autonomously without review).

---

## External Check (Pass / Fail Criterion)
Seed 1 deliberate false-positive trap (e.g., an HTTP-200 silent no-op that slips through an unpatched detector) and run `hb ratchet`:
- **PASS:** Produces a clean deterministic guard or `<= 2`-line skill diff (keeping skill line count `<=` cap) + 1 regression test that fails before the fix and passes after, with **0** regression on the existing 6-lab benchmark.
- **FAIL:** Bloats any skill past its line cap, adds vague prose ("be more careful"), or breaks recall on any existing lab.
