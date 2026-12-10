# Add-On B: "Hot-Drop / Diff-First" Continuous Watcher (Powered by Local Droid Listeners)

> **Type:** Pluggable Host + Local-Listener Module (NOT a scaffolding topology — feeds targeted Delta Hunts into ANY of Variants 01–07).

---

## 1. Problem It Solves
Hunting a 3-year-old bounty target cold means competing against 1,000 humans who already combed every existing endpoint (= high duplicate rate). Top bounty hunters earn the majority of their payouts by auditing **newly deployed code within 15 minutes of release**, when zero other hunters have inspected it.

---

## 2. Mechanism (0 LLM Tokens Until New Code Deploys!)
1. **Local Droid `create-listener` (`daemon/droid` ~60 LOC patch in `listeners.ts`):**
   - Replaces cloud `SpaceSyncService` storage with local disk `work/<tid>/listeners/<slug>/` holding the exact 4 standard Droid listener files (`listener.json`, `poll.py`, `triage.md`, `state/cursor.json`), scheduled via Droid's already-offline local `CreateAutomation` / `Loop`.
2. **0-LLM-Token Periodic Semantic Diff (`poll.py`):**
   - Runs every 2–6 hours at `< 0.5 RPS` across the Operator's watchlist (10–20 YesWeHack/Intigriti targets).
   - Fetches entry HTML + JS chunk manifest + `/openapi*` / GraphQL schema (when enabled) + `var/twins/<program_id>/` snapshot.
   - Runs **structural AST diffing** (`wakaru` + `jsluice` + `ast-grep` route/mutation/flag set diff — **ignoring minified variable renames** and cache-busting chunk hashes when AST routes/flags are unchanged!).
3. **Delta-Only Wake:**
   - **99% of ticks:** No semantic change → `0` LLM tokens spent, cursor updated silently.
   - **Semantic change detected** (new JS route, new API endpoint, new GraphQL mutation, new feature flag, or newly exposed `.js.map`): Wakes the active Hackbot variant in **Delta Mode** focused strictly on the newly deployed diff!

---

## External Check (Pass / Fail Criterion)
Test against a local mock target serving two consecutive builds: Build 1 → Build 1b (re-minified with changed chunk hashes & renamed local variables, identical routes) → Build 2 (adds 1 new `/api/v2/admin/export` route and 1 new feature flag):
- **PASS:** Local Droid listener runs completely offline (zero cloud API calls), stays **silent (`0` LLM wakes)** on Build 1 → Build 1b (no false wake on hash/variable churn), and triggers **1 focused Delta Wake** naming `/api/v2/admin/export` + the new flag on Build 1b → Build 2 within 1 poll cycle.
- **FAIL:** Any cloud `SpaceSyncService` error, false wake on pure minification hash changes, or missed new route.
