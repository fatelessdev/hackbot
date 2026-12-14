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
  - If **hallucinated / fake / nonexistent** → leave `primitive_summary = null` so fake noise never reaches Pass B!

## 3. Final Filing Gate (`final_gate` — Fresh Neon Per Finding)
1. Start by inspecting `evidence-<N>.json` (contains `proof_flows`, `control_flows`, `related_entity_flows`, `cited_extra_flows`, `value_lineage`, `jwt_inspections`, `cvss_metrics_to_verify`, `draft_lint`, and `overlapping_candidates`). Use `hb obs jwt <flow_id>`, `hb obs diff <flow_a> <flow_b>`, `hb obs get <id1> ...`, `hb obs list` (run `obs list` before declaring any claim unbacked), `hb oracle replay <flow_id> [--actor ... | --idempotency]` (`<= 5` missing-control replays), `hb scope`, and `hb cvss <vector>` (copy exact score verbatim; bind every non-None `C`/`I`/`A`/`S:C` metric to an observed `flow_id`). Do not anchor on hunter prose (`shared/attack-targets.md` or `shared/primitives.md`).
2. **Server-side bot/async writes (CSRF / stored XSS):** A server-side review bot runs outside `WebScopeProxy`, so its own POST is uncaptured; corroborated before/after state-readback `flow_id`s plus a benign-page negative control satisfy proof without a proxy-recorded bot POST.
3. Stay focused (`<= 12` tool calls): if borderline, under-evidenced, or overlapping a prior root cause, file `--file hold --hold-reason "..."` (`--duplicate-of <N>` for overlaps) rather than running an open-ended hunt.
4. Run `hb report lint report-<N>.md` cleanly, write `verdict-<N>.md` (`verdict:` must be `proved|drop|unproved` — holding uses `verdict: proved` + `--file hold`), then run `hb verdict <N> verdict-<N>.md`:
   - `--report report-<N>.md --file approve` **only** if you would stake your own reputation on filing as-is before the 10-minute auto-submit timer.
   - `--report report-<N>.md --file hold --hold-reason "..." [--duplicate-of <N>]` for policy ambiguity, root-cause overlap, or borderline impact.
   - `hb verdict <N> drop --rule <rule> [--duplicate-of <N>] --reason "..."` (or `unproved --reason "..."`) if invalid or unproven.
