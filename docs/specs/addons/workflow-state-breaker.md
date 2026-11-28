# Add-On A: Automatic Workflow State-Machine Breaker ("Step-Skip & Cross-Actor Replay")

> **Type:** Pluggable Host Module (NOT a scaffolding topology — plugs into ANY of Variants 01–07).

---

## 1. Problem It Solves
Most `\$5k–\$25k` SaaS bugs are not single broken GET endpoints — they are **broken multi-step state machines**:
- Skipping Step 2 (payment / admin approval / email verification / MFA) and calling Step 3 (finalize / download / elevate) directly.
- Replaying Step 2/3 *after* an actor's role is revoked, invite is cancelled, or session is downgraded.
- Having `user_a` start Step 1 and `user_b` submit Step 2/3 using the created workflow/resource ID.

---

## 2. Mechanism (0 LLM Tokens — Pure Host Gateway Logic)
1. **Passive Workflow Stitching (`surfaces/web/workflow.py` + SQLite `workflows` table):**
   - Whenever `agent-browser` (Browser A) or an agent executes sequential state-changing requests (`POST`/`PUT`/`PATCH`/`DELETE`/GraphQL mutations) within one session, the gateway automatically detects **ID/token chaining** (an `auto_id` returned in response `N` used in URL/body/headers of request `N+1`) and records a `workflow` sequence: `Step 1 -> Step 2 -> Step 3`.
2. **4 Deterministic Mutations (`hb sweep workflow <wf_id>` — also runnable automatically at end of Stage 0):**
   - **Step-Skip:** Execute Step 1 → omit Step 2 → fire Step 3 directly, followed by read-back verification.
   - **Out-of-Order / Replay-Twice:** Repeat Step 2 twice (idempotency / double-credit / double-invite check) or swap Step 2 and Step 3.
   - **Replay-After-Revoke:** Capture Step 2/3 under `user_b`, revoke/downgrade/logout `user_b`, replay Step 2/3 with the previously valid token/cookie.
   - **Mid-Flow Actor Swap:** `user_a` runs Step 1 → `user_b` submits Step 2/3 with Step 1's workflow/resource ID.
3. **Output Signal:** Any mutation returning `2xx` with a verified state transition (read-back confirms change, filtering HTTP-200 silent no-ops!) emits `WORKFLOW_BROKEN:<mutation_type>` into the target dossier / `AttackGraph` and priority verification queue.
4. **Safety Guardrails:** Respects `<= 0.8 RPS/host`, never touches self-lockout paths (`/logout*`, `/delete-account*`), and runs strictly on disposable test accounts (`user_a`, `user_b`).

---

## External Check (Pass / Fail Criterion)
Run `hb sweep workflow` against a local 3-step checkout/invite Docker lab (Step 1 create draft → Step 2 payment/approval → Step 3 finalize) + 1 properly state-guarded decoy workflow:
- **PASS:** Automatically stitches the 3-step sequence from recorded Browser A traffic, detects the missing Step-2 server check via Step-Skip + read-back verification (`WORKFLOW_BROKEN:step_skip`), and emits **0** false alarms on the guarded decoy workflow.
- **FAIL:** Fails to link response-1 ID into request-2/3, flags an HTTP-200 silent no-op as broken, or exceeds `0.8 RPS`.
