# Template 1: Conversational Warm-Dossier Pipeline (Shared by Variants 01–06; Replaced by Variant 07)

> **Inheritance Map (Explicit — Zero Ambiguity):**
> - **Inherited in FULL by:** **Variant 01** (CLI), **Variant 02** (Native CodeMode), **Variant 05** (overrides Stage 2 verification with 2-Tier Jury).
> - **Inherited in PART by:**
>   - **Variant 03 (Mission Lead):** Keeps `PreCompact`, Settled Ledger, and Host-Owned Fresh Neon Final Gate; **replaces** fixed Python Stage 0/1 transitions with a live Opus 4.8 Droid Workstream Lead (`SpawnAgent`/`SendMessage`/`Loop`).
>   - **Variant 04 (Single-Frontier Minimalist):** Keeps `PreCompact` and Fresh Neon Final Gate; **replaces** Stage 0 Flash Cartographer + `web_broad` + Stage 2 Opus Verifier/Chainer with 0-token Python recon → 1 unbroken Opus 4.8 session.
>   - **Variant 06 (Decompile-First "Web-as-a-Repo"):** Keeps Stage 1→2→3 structure, `PreCompact`, Settled Ledger, and Fresh Neon Gate; **replaces** raw Stage 0 recon with full offline Website Decompilation (`work/<tid>/site-repo/`) + white-box `Read`/`Grep` discovery.
> - **NOT Inherited (Completely Replaced) by:** **Variant 07 (Hypothesis-Graph Micro-Sprints)** — replaces long conversational sessions, `PreCompact`, and linear stages with a SQLite `AttackGraph` + stateless wall-clock-bounded subsystem sprints (inheriting **only** Template 0 + the Fresh Neon Final Filing Gate invariant).

---

## 1. Shared Multi-Stage Flow (`Stage 0 → Stage 1 → Stage 2 → Stage 3`)

```text
Stage 0: Deterministic Recon + Cartographer (Flash, scriptMode="on", ~10-15 min, 0 Frontier quota)
 ├── Host runs scope/Anti-AI check, subfinder/pd-httpx/katana, passive `gau`, `agent-browser` login (human `handoff` if CAPTCHA/SSO)
 ├── Cartographer walks key user workflows, seeds `actor_objects` canaries (`user_a`/`user_b`), runs baseline `soft404` & `authz-matrix`
 └── Writes `shared/surface-dossier.md` (<= 250 lines)

Stage 1: Focused Specialists on Warm Dossier (Max 2-3 non-overlapping planes, NOT 16 subagents!)
 ├── Plane A (`web_broad`, Flash, scriptMode="on"): offline JS/SPA/DOM-XSS/`postMessage`/flag-unlocking/secondary sweeps;
 │   proves inline via verified gateway `flow_id`s; parks 1-line `VERIFIED(flow_id)` primitives in `shared/primitives.md`
 └── Plane B (`web_deep`, Opus 4.8): starts on Turn 1 reading `surface-dossier.md`; hunts Auth/OAuth/JWT/SSO,
     multi-tenant billing/invites/FK-grafting, GraphQL, TOCTOU races, blind SSRF (`hb oob`), and live chains

Stage 2: Verification & Stateless Chaining
 ├── Pass A (`verifier`, Fresh Opus 4.8): audits Stage 0 / Plane A leads (never self-audits Plane B);
 │   enforces Triager Kill Checklist (gateway proof integrity, negative control, `Judged by its Patch`, observed-impact CVSS 3.1);
 │   stamps nullable 1-line `verdicts.primitive_summary` on real failed/sub-bar/`guard-holds`/`duplicate`/`unproved` leads (`NULL` on hallucinations)
 └── Pass B (`chainer`, Fresh Opus 4.8): runs ONLY if Settled Target Ledger (<= 150 lines) has >= 2 real primitives or >= 1 `guard-holds` pattern;
     chains proved + parked/failed primitives (`--chain-of`) and sweeps sibling endpoints (`v1`/`v2`/GraphQL/batch/export/mobile);
     optional 1-turn read-only Neon ideation if 0 chains on >= 3 primitives -> Opus proves inside `bwrap`

Stage 3: Single Independent Final Check, Approval & Submit Gate (Fresh Gemini 4 Neon per Finding)
 ├── 100% cross-family check across every Plane A, Plane B, and Pass B proved finding (zero self-grading!)
 ├── Enforces policy/exclusions, `Judged by its Patch`, raw gateway proof match, observed-impact CVSS 3.1
 └── `--file approve` -> HQ + Discord -> human click OR 10-min auto-submit via Browser B (`@opencode/browse`)
```

---

## 2. Shared Long-Session Continuity (`PreCompact` Hook)
Because Template 1 uses conversational sessions lasting 30–120 minutes, every Template 1 variant wires Droid's native `HookEventName.PreCompact` (`hackbotAirgap.ts`):
- Right before Droid summarizes/compacts context, Hackbot runs `hb compact-brief` and injects a **<= 40-line ground-truth snapshot** from SQLite:
  - Seeded `actor_objects` canaries & active actor session status
  - Proved `flow_id`s, `oob_hit_id`s, and filed candidates (status masked as `"being judged"` for hunters)
  - Parked `VERIFIED(flow_id)` primitives & active WAF/path cooldowns
  - Untouched host/route clusters from `coverage.py`
- Result: Zero compaction amnesia on long hunts.

---

## 3. Shared Anti-Slop & Separation-of-Powers Invariants
1. **No Self-Grading:** No model family may both originate/prove a finding and hold `--file approve` ahead of the 10-min auto-submit timer. Every proved finding ends at **Fresh Gemini 4 Neon** (one fresh chat per finding, scoped `work/<tid>/final_gate/<run_id>/.hb-token`).
2. **Gateway-Verified Proofs Only:** Pure prose claims are mechanically rejected by `WebSurfaceDriver.validate_proof`; every proved finding requires SQLite-verified `flow_id`s / `oob_hit_id`s / screenshots + a negative control (or explicit `--no-control-reason`).
3. **Mid-Run Drop Masking:** Hunters never see mid-run verifier drops (`after-r1` §1–§2) so they never self-censor real leads.
4. **Hard Caps:** `max_candidates_per_target = 25`, `max_hunt_minutes = 240` (4h wall-clock via `HACKBOT_MAX_HUNT_MINUTES`), soft Web Coverage advisory fires at most once.

---

## External Check (Pass / Fail Criterion for Template 1)

1. **End-to-End Pipeline Unit & Integration Gate (`tests/web/test_pipeline_web.py`):**
   - Fabricated `flow_id` or missing negative control is rejected mechanically (`exit != 0`).
   - `verdicts.primitive_summary IS NULL` drops are excluded from `settled-ledger.md`; non-null real primitives and `guard-holds` patterns populate the ledger cleanly (`<= 150` lines).
   - Plane B (Opus `web_deep`) proved candidates skip Opus Pass A (no same-family self-verification) and route directly to Fresh Neon Stage 3.
   - Triggering a simulated compaction invokes the `PreCompact` hook and preserves all `actor_objects` and `flow_id`s in the post-compaction context.
- **PASS:** 100% of pipeline invariants and cross-family routing assertions pass.
- **FAIL:** Any self-grading path, hallucinated-drop leak into Chainer, or lost state across compaction blocks promotion.
