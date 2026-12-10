# Add-On A: Cross-Actor Dataflow Provenance DAG & Stateful Token-Binding Replayer

> **Type:** Pluggable Host Module (NOT a scaffolding topology — plugs into ANY of Variants 01–07).

---

## 1. Problem It Solves
Most `\$5k–\$25k` SaaS bugs are not single broken GET endpoints — they are **broken multi-step, multi-actor state machines**:
- Skipping intermediate approval/payment steps (`step_skip`) and calling finalize directly.
- Replaying a mutating step twice with freshly rotated tokens (`out_of_order_replay`).
- Replaying downstream steps after an actor's session is revoked or unauthenticated (`replay_after_revoke`).
- Having `user_a` start Step 1 and `user_b` hijack downstream steps mid-DAG (`mid_flow_actor_swap`).
- Executing an `admin` or `staff` handoff node using a lower-privilege actor (`role_escalation_handoff`).
- Reusing a stale `ETag` (`If-Match`) or rotated `X-CSRF-Token` (`stale_token_reuse`).

---

## 2. Mechanism (0 LLM Tokens — Pure Host Gateway Logic)
1. **Cross-Actor Dataflow Provenance DAG (`surfaces/web/workflow.py` + normalized SQLite tables `workflow_graphs`, `workflow_nodes`, `workflow_edges`, `workflow_breaks`):**
   - Passive hooks in `WebScopeProxy` and `GatewayHandler` filter state-changing observations (`POST`/`PUT`/`PATCH`/`DELETE`, `200 <= status < 400`) in SQL before windowing across all principals for a `target_id`.
   - A structured field-level def-use extractor (`surfaces/web/ops.py`) parses `.json.gz` flow files into typed `(artifact_class, location_kind, locator_path, value)` records (JSONPath, `ETag`/`If-Match`, `X-CSRF-Token`/`X-XSRF-Token`, `Location`, `X-Idempotency-Key`, `Set-Cookie`/`Cookie`, URL path/query) and links producers to consumers only on exact structured values (min length 4 or typed UUID/ULID/numeric-ID/high-entropy patterns), emitting typed edges (`dataflow_id`, `csrf_token`, `etag_version`, `cookie_state`, `role_handoff`).
2. **Stateful Token-Binding Replayer & 6 Deterministic Mutations (`hb sweep workflow <graph_id>`):**
   - `BindingContext` captures live IDs, `ETag`s, `X-CSRF-Token`s, nonces, and cookies from each live response and re-binds them into downstream URLs, JSONPaths, headers, and cookies via the header-aware scoped gateway `caller`.
   - Runs `step_skip`, `out_of_order_replay`, `replay_after_revoke`, `mid_flow_actor_swap`, `role_escalation_handoff`, and `stale_token_reuse`.
3. **Volatile-Field-Masked Read-Back Oracle & Structured Break Records:**
   - Reuses `_mask_volatile` and `body_signature` from `surfaces/web/sweep.py`, requiring both `readback_before` and `readback_after` signatures to exist and differ before emitting `WORKFLOW_BROKEN:<mutation_kind>` and inserting a structured `workflow_breaks` record with host-issued `proof_flow_ids_json`.
4. **Safety Guardrails:** Respects `<= 0.8 RPS/host` and instant 15-minute WAF freezes via `RateAndWafGuard`, enforces fail-closed scope/DNS checks via `_execute_scoped_http`, and refuses any DAG touching `DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS` (`/logout*`, `/delete-account*`, etc.).

---

## External Check (Pass / Fail Criterion)
Run `pytest tests/web/test_workflow_breaker.py` against the local loopback multi-actor CSRF+ETag approval/checkout lab + hardened and silent-noop/volatile-timestamp decoys:
- **PASS:** Stitches the cross-actor DAG (`user_a` -> `admin` -> `user_a`) across 100 intervening GET requests into one `workflow_graphs` row with typed `workflow_edges`, dynamically re-binds live CSRF/ETag headers to detect `step_skip`, `role_escalation_handoff`, `out_of_order_replay`, `mid_flow_actor_swap`, `replay_after_revoke`, and `stale_token_reuse`, records valid `proof_flow_ids_json` in `workflow_breaks`, refuses self-lockout paths, stays `<= 0.8 RPS/host`, and emits **0** false alarms on guarded and silent-noop/volatile decoys.
- **FAIL:** Misses cross-actor stitching across GET noise, matches short strings like `"12"` or `"ok"`, flags HTTP-200 silent no-ops or volatile timestamp bumps as broken, leaks actor credentials across swaps, or exceeds `0.8 RPS`.
