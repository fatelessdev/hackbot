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
1. **Gateway Proof Integrity:** Every claimed HTTP status, leaked value, browser execution, or OOB callback maps to an immutable host-recorded `flow_id`, `oob_hit_id`, or staged screenshot (`hb obs get <flow_id>` returns full headers + body with secrets auto-redacted; use `Read` for staged artifacts — never inspect `var/flows/`, `var/twins/`, or `/opt/hb-tools/bin/hb`). Reject prose-only claims.
2. **Negative Control:** Evidence proves the resource/action is not intentionally public, self-owned, or a silent `EMPTY_200_NOOP` (`is_silent_noop` filters empty/zero/false-flag `200`s; use `hb obs diff <before_flow> <after_flow>` to verify real state transitions and confirm unauth/baseline returns `401`/`403`).
3. **Scope, Exclusions & `Judged by its Patch`:** Check `hb scope`. Ask: *what is the real fix?* Drop if the fix is an excluded class (missing headers/CSP/HSTS, self-XSS, clickjacking, logout CSRF, email enumeration, rate-limit/DoS, admin-trust, intended multi-tenant visibility).
4. **Observed-Impact CVSS 3.1 Only:** Score `C`/`I`/`A`/`S:C` strictly from what the proof directly demonstrated — never from hypothetical downstream impact (e.g., bare OOB DNS ping alone is NOT High SSRF without internal data/action proof). Reflect real `AV`/`AC`/`PR`/`UI`.
5. **Re-Probe & Scratch Discipline:** Pass A replays **at most once** only when safe/idempotent (`final_gate` is strictly read-only). Put temp notes/scripts inside `<notes folder>/scratch/` for Read/Write tools (shell `/tmp` maps to `<notes>/.tmp`).

## 2. Verdicts & `primitive_summary` Discipline (Pass A)
Submit via `hb verdict <N> <notes>/verdict-<N>.md`:
- **`proved`:** Attach clean redacted report (`report-<N>.md`, zero `/home/...` paths, zero raw cookies/JWTs/PII) with verified `proof_flows`, `control_flows`, `severity`, `cvss`, and `cwe`.
- **`drop` / `unproved`:**
  - If the behavior is **real** (sub-bar `bar`/`drop-list`, excluded `policy`, inline `guard-holds` showing manual authz check, `duplicate` sibling sink, or `unproved` missing 1 precondition) → write a factual 1-line `primitive_summary` citing `flow_id` (fuels Pass B Chainer!).
  - If **hallucinated / fake / nonexistent** → leave `primitive_summary = null` so fake noise NEVER reaches Pass B!

## 3. Final Filing Gate (`final_gate` — Fresh Neon Per Finding)
1. Start by reading the pre-assembled `evidence-<N>.json` (contains raw `proof_flows`, `control_flows`, `related_entity_flows`, `value_lineage`, `jwt_inspections`, `cvss_metrics_to_verify`, `draft_lint`, and `overlapping_candidates` for duplicate/chain/object overlap). Use `hb obs jwt <flow_id> [--pubkey-flow <id>]` for host-side sealed-token JWT header/claims/signature verification on redacted flows, `hb obs diff <flow_a> <flow_b>` for structural JSON/HTML/header diffs, `hb obs get <id1> <id2>` only for extra flows, plus `hb scope` and `hb cvss <vector>` (`hb cvss` is authoritative — copy its exact score verbatim and bind every non-None `C`/`I`/`A`/`S:C` metric to an observed `flow_id`). Do not anchor on hunter prose (`shared/attack-targets.md` or `shared/primitives.md`).
2. Stay focused (`<= 12` tool calls): verify the specific candidate's proof, control, scope, and CVSS. If impact or policy is borderline or you start chasing unrelated routes, file `--file hold --hold-reason "..."` instead of running an open-ended hunt.
3. Run `hb report lint report-<N>.md` to confirm strict redaction (zero local paths, zero pseudo-headers, zero live tokens/emails, zero truncated hashes), valid CVSS/Severity match, and triager-ready §8 reproduction steps.
4. Write `verdict-<N>.md` (fenced `---` YAML frontmatter or bare `key: value` lines: `verdict`, `proof_flows`, `control_flows`, `severity`, `cvss`, `cwe`, `reason`), then run `hb verdict <N> verdict-<N>.md`:
   - `--report report-<N>.md --file approve` **only** if you would stake your own reputation on filing as-is before the 10-minute auto-submit timer.
   - `--report report-<N>.md --file hold --hold-reason "..."` for any policy ambiguity, possible duplicate/root-cause overlap, or borderline impact.
   - `hb verdict <N> drop --rule <rule> --reason "..."` (or `unproved --reason "..."`) if invalid or unproven.
