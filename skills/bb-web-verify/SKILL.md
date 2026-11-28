---
name: "bb-web-verify"
description: "Adversarial verification & Final Filing Gate for live Web/SPA/API findings: Triager Kill Checklist, Judged-by-Patch, observed-impact CVSS, primitive_summary."
version: "8.0.0"
compatibility: "hackbot-v8"
enabled: true
---

# `bb-web-verify` — Adversarial Verification & Final Gate

Protect researcher Signal and Reputation. Treat every hunter claim as guilty until raw host-recorded gateway evidence proves it beyond doubt.

## 1. Triager Kill Checklist (Reject Unless ALL 5 Pass)
1. **Gateway Proof Integrity:** Every claimed HTTP status, leaked value, XSS `dialog`/DOM execution, or OOB callback maps to an immutable host-recorded `flow_id`, `oob_hit_id`, or screenshot for this target (`hb_http(obs_get)` / `Read(body_file)`). Reject prose-only claims.
2. **Negative Control:** Evidence proves the resource/action is not intentionally public, self-owned, or a harmless `EMPTY_200_NOOP` (e.g., `user_a` read-back proves `user_b`'s mutation persisted; unauth/baseline returns `401`/`403`).
3. **Scope, Exclusions & `Judged by its Patch`:** Check `hb_state(scope)`. Ask: *what is the real fix?* Drop if the fix is an excluded class (missing headers/CSP/HSTS, self-XSS, clickjacking, logout CSRF, email enumeration, rate-limit/DoS, admin-trust, intended multi-tenant visibility).
4. **Observed-Impact CVSS 3.1 Only:** Score `C`/`I`/`A`/`S:C` strictly from what the proof directly demonstrated — never from hypothetical downstream impact (e.g., bare OOB DNS ping alone is NOT High SSRF without internal data/action proof). Reflect real `AV`/`AC`/`PR`/`UI`.
5. **Re-Probe Discipline (Pass A Only):** Replay **at most once** only when safe and idempotent; never break one-shot tokens or trigger WAF freezes. (`final_gate` is strictly read-only.)

## 2. Verdicts & `primitive_summary` Discipline (Pass A)
Submit via `hb_finding(verdict_set)` / `StructuredOutput`:
- **`proved`:** Attach clean redacted report (`report-<N>.md`, zero `/home/...` paths, zero raw cookies/JWTs/PII) with verified `proof_flows`, `control_flows`, `severity`, `cvss`, and `cwe`.
- **`drop` / `unproved`:**
  - If the behavior is **real** (sub-bar `bar`/`drop-list`, excluded `policy`, inline `guard-holds` showing manual authz check, `duplicate` sibling sink, or `unproved` missing 1 precondition) → write a factual 1-line `primitive_summary` citing `flow_id` (fuels Pass B Chainer!).
  - If **hallucinated / fake / nonexistent** → leave `primitive_summary = null` so fake noise NEVER reaches Pass B!

## 3. Final Filing Gate (`final_gate` — Fresh Neon Per Finding)
1. Audit raw evidence independently — do not trust upstream prose.
2. Confirm strict redaction (zero local paths, zero live tokens/emails) and triager-ready reproduction steps.
3. Decide:
   - `file: approve` **only** if you would stake your own researcher reputation on filing as-is before the 10-minute auto-submit timer.
   - `file: hold` (with exact `hold_reason`) for any policy ambiguity, possible duplicate, or borderline impact.
   - `drop` with concrete rule and evidence if invalid.
