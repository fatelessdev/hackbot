# Hackbot v8 Engineering Ticket Backlog (Complete File-Mapped Execution Plan)

> **Purpose:** Single, authoritative, checkable task board covering **100%** of the v8 specification suite — mapping every ticket to its exact **Dependencies**, **Spec Files to Read**, **Code/Config Files to Modify or Create**, **Exact Work Items**, and **Pass/Fail Verification Command**.  
> **Variant-Neutrality:** Milestones **M0 through M5** (including the 8 native `hb_*` Droid tools!) are **100% variant-neutral**. Variant 01 (CLI baseline) simply omits `hb_*` from `restrictToolIds` and runs CLI-only on the exact same `droid.exe` binary.  
> **Hard Rules:** Check `[x]` ONLY after the ticket's `Verify` command passes. Never commit to git without Operator approval. Never touch `docs/specs/prompts.md` or v7 code skills (`skills/bb-{scout,prove,check,domain-web3}`).

---

## Milestone 0 — Droid Harness Fixes & Native `hb_*` Tool Bridge (`/home/fate1ess/Projects/daemon`)

- [x] **T0.1 — Make `profile.ts` 100% surface-agnostic (generic harness mechanics only)** *(DONE: `profile.test.ts` 11/11 pass)*
  - **Depends On:** None *(Start Here!)*
  - **Reads (Specs):** `docs/specs/implementation.md` (§4), `docs/specs/templates/core-foundation.md` (§1, §5), `docs/specs/decision-log.md` (Turn 9)
  - **Files (Modify):**
    - `/home/fate1ess/Projects/daemon/droid/src/services/mission-v2/profile.ts`
    - `/home/fate1ess/Projects/daemon/droid/src/services/mission-v2/profile.test.ts`
  - **Work:** Make `getHackbotHeadlessBasePrompt`, `HACKBOT_LEAD_GUIDANCE`, `HACKBOT_AGENT_GUIDANCE`, and `HACKBOT_FAILED_TURN_TAIL` **100% generic across all surfaces (`code`, `web3`, `web`, `mobile`, future surfaces)** with **zero** per-surface `if/else` branching inside `profile.ts` (avoiding duplicated prompts and `droid.exe` rebuilds on every prompt/surface change). Strip all hardcoded code-repo-only assumptions (7 in Lead, 4 in Agent, 2 in Base Prompt: `REPOSITORY_GUIDANCE`'s *"implement the complete in-scope solution / linters"*, *"Never modify the target's production source files"*, manifests/lockfiles/tags, hardcoded `isolation: "shared"`, *"you don't build, run tests or write exploits"*, `hb candidate add (file and line, the version that ships...)`, *"prover, checker and tie-breaker"*, stale *"Each `hb candidate add` also prints verdicts"*, *"Never change, create or delete anything in the target"*, and *"read it yourself"* → *"handle it yourself"*). Keep ONLY universal Droid Workstream mechanics (`SpawnAgent` full params, `SendMessage`, `ListAgents`, `InterruptAgent`, `RenameAgent`, `ArchiveAgent`, `[From agent]`/`[From orchestrator]` vs. human steering, headless airgap rules, `# Workspace discipline`) and delegate all surface behavior to active skills (`bb-scout`, `bb-domain-web3`, `bb-web-*`, `bb-mobile-apk`), `restrictToolIds`, and opening prompts (`prompts.md`, `prompts-web.md`, `prompts-mobile.md`).
  - **Verify:** `bun test src/services/mission-v2/profile.test.ts` passes (`0` code-only / surface-specific phrases in `profile.ts`, all Workstream mechanics asserted, non-Hackbot sessions untouched); parity check confirms 100% of removed code-audit rules remain intact in `skills/bb-{scout,prove,check}/SKILL.md` + `docs/specs/prompts.md`.

- [x] **T0.2 — Make `create-listener` & `SpawnAgent({ listenerId })` work 100% offline (local disk)** *(DONE: `listeners.test.ts` pass + `spawn-agent.ts` offline check)*
  - **Depends On:** `T0.1`
  - **Reads (Specs):** `docs/specs/addons/hot-drop-diff-watcher.md`, `docs/specs/implementation.md` (§4), `docs/specs/adrs.md` (`ADR-0018`), `docs/specs/decision-log.md` (Turn 10)
  - **Files (Modify):**
    - `/home/fate1ess/Projects/daemon/droid/src/services/mission-v2/listeners.ts`
    - `/home/fate1ess/Projects/daemon/droid/src/tools/executors/client/mission-v2/create-listener.ts`
    - `/home/fate1ess/Projects/daemon/droid/src/tools/executors/client/mission-v2/spawn-agent.ts`
    - `/home/fate1ess/Projects/daemon/droid/src/sandbox/hackbotAirgapPolicy.ts`
  - **Work:** When in airgap / `hackbot-airgap`, bypass cloud `requireMissionSpaceId()` in BOTH `listeners.ts`/`create-listener.ts` AND `spawn-agent.ts:507-524` (`assertMissionListener` so `SpawnAgent({ listenerId, listenerItem })` works offline!), persisting the 4 listener files (`listener.json`, `poll.py`, `triage.md`, `state/cursor.json`) under local `<cwd>/listeners/<slug>/` (scheduled by Droid's already-offline local `CreateAutomation` / `Loop`). Allow `'create-listener'` and `LOOP_CLI_TOOL_ID` in `AIRGAP_LEAD_TOOL_IDS`.
  - **Verify:** New unit test in `droid/src/services/mission-v2/listeners.test.ts` creates a listener offline AND validates `assertMissionListener` for `SpawnAgent({ listenerId })` with zero network/cloud calls.

- [x] **T0.3 — Wire `PreCompact` hook (incl. child inheritance), `HbSandbox.surface` → `HB_SURFACE`, `orchestratorCompactionTokenLimit` & `droidShieldEnabled=false`** *(DONE: `hackbotAirgapPolicy.test.ts` 11/11 pass + `CompactionManager`/`AgentLoop` stdout reminder injection)*
  - **Depends On:** `T0.1`
  - **Reads (Specs):** `docs/specs/templates/core-foundation.md` (§5), `docs/specs/templates/conversational-pipeline.md` (§2), `docs/specs/implementation.md` (§3.7, §4), `docs/specs/decision-log.md` (Turn 10)
  - **Files (Modify):**
    - `/home/fate1ess/Projects/daemon/droid/packages/common/src/session/settings/schema.ts`
    - `/home/fate1ess/Projects/daemon/droid/packages/droid-sdk-core/src/protocol/droid/schemas/client.ts`
    - `/home/fate1ess/Projects/daemon/droid/src/sandbox/hackbotAirgap.ts`
    - `/home/fate1ess/Projects/daemon/droid/src/sandbox/hackbotAirgapPolicy.ts`
    - `/home/fate1ess/Projects/daemon/droid/src/sandbox/hackbotAirgapPolicy.test.ts`
    - `/home/fate1ess/Projects/daemon/droid/src/tools/executors/client/mission-v2/spawn-agent.ts`
    - `/home/fate1ess/Projects/daemon/crates/harness/src/droid/workstream_launch.rs` *(pass-through `hbPreCompactHook` / `orchestratorCompactionTokenLimit` if typed)*
  - **Work:** Add optional `hbPreCompactHook` (`{ command, timeout? }`) to session settings and optional `surface?: "code" | "web3" | "web" | "mobile"` INSIDE `HbSandbox` (so `spawn-agent.ts:406` inherits `hbSandbox` + `HB_SURFACE` to every spawned Workstream child automatically!); ALSO forward `hbPreCompactHook: sessionService.getHbPreCompactHook()` in `spawn-agent.ts:403-407` so long-running child agents inherit `PreCompact` too! Extend `getHackbotSessionHooks()` in `hackbotAirgap.ts` to fire `HookEventName.PreCompact` even when global hooks are disabled; export `HB_SURFACE` inside `airgapEnvironment()` (strictly so `hb --help` and `hb` CLI filter commands per surface inside `bwrap` — NOT for prompt branching in `profile.ts`); pass optional `orchestratorCompactionTokenLimit` (~70k tokens for Workstream leads so leads stay sharp + trigger `readHackbotLeadRosterReminder`); default `droidShieldEnabled=false` on `hackbot-airgap` sessions.
  - **Verify:** `bun test src/sandbox/hackbotAirgapPolicy.test.ts` passes (`PreCompact` fires with global hooks off, `HB_SURFACE` present in `bwrap` argv, `hbSandbox.surface` & `hbPreCompactHook` inherited by spawned child agents, `droidShieldEnabled` defaults `false`).

- [x] **T0.4 — Register 8 Native `hb_*` Droid Tools (`4` Core + `4` Self-Describing Deferred) + Unlock `tool-search-cli` & `structured-output-cli` in Airgap Ceiling** *(DONE: `hackbotTools.test.ts` 5/5 pass)*
  - **Depends On:** `T0.3`
  - **Reads (Specs):** `docs/specs/templates/tool-and-skill-delivery.md`, `docs/specs/templates/tool-schemas.md`, `docs/specs/decision-log.md` (Turn 10)
  - **Files (Create / Modify):**
    - **Create:** `/home/fate1ess/Projects/daemon/droid/src/tools/hackbot/definitions.ts`
    - **Create:** `/home/fate1ess/Projects/daemon/droid/src/tools/hackbot/executor.ts`
    - **Create:** `/home/fate1ess/Projects/daemon/droid/src/tools/hackbot/index.ts`
    - **Create:** `/home/fate1ess/Projects/daemon/droid/src/tools/hackbot/hackbotTools.test.ts`
    - **Modify:** `/home/fate1ess/Projects/daemon/droid/src/tools/tui.ts` (1-line conditional registration when `isHackbotAirgapSession()`)
    - **Modify:** `/home/fate1ess/Projects/daemon/droid/src/sandbox/hackbotAirgapPolicy.ts` (add the 8 `hb_*` tool IDs PLUS `'tool-search-cli'` (`ToolSearch`) AND `'structured-output-cli'` (`StructuredOutput`) to `AIRGAP_BASE_TOOL_IDS` ceiling so `resolveAirgapRestrictToolIds` never silently strips `ToolSearch` or `StructuredOutput` from airgap roles that request them!)
  - **Work:** Copy-paste & wire exact flat Zod schemas + descriptions from `tool-schemas.md` (`hb_http`, `hb_browse`, `hb_state` w/ `evidence_index`, `hb_finding` as `deferred: false`; `hb_sweep_authz_fk_workflow`, `hb_race_burst`, `hb_oob_canary`, `hb_recon_js_subdomains` as `deferred: true`). Executor connects directly to `/run/hackbot/hb.sock` with `sessionService.getHbCapToken()` (zero `bwrap`/Python fork per probe; `Execute` stays locked inside `bwrap --unshare-all`).
  - **Verify:** `bun test src/tools/hackbot/hackbotTools.test.ts` passes (non-airgap sessions see `0` `hb_*` tools; `resolveAirgapRestrictToolIds` keeps `'tool-search-cli'`, `'structured-output-cli'`, and requested `hb_*` tools while blocking unrequested ones; `nestedToolDeclarations.ts` compiles clean `declare const tools` bindings).

- [x] **T0.5 — Rebuild `droid.exe` & Run Parity + CodeMode Smoke Gate** *(DONE: built `/home/fate1ess/Projects/daemon/droid/dist/droid` w/ Bun 1.4.4; `parity.ts` 4/4 wire formats `identical`)*
  - **Depends On:** `T0.2`, `T0.4`
  - **Reads (Specs):** `/home/fate1ess/Projects/daemon/droid/README.md`, `docs/specs/templates/tool-schemas.md` (External Check)
  - **Files (Build Output):** `/home/fate1ess/Projects/daemon/droid/dist/droid.exe` (and stage binary as configured by local daemon)
  - **Work:** Run `bun scripts/build.ts` (Bun 1.4.4) and run `parity.ts` against non-Hackbot baseline + smoke test `Script` CodeMode calling `tools.hb_state({ op: "status" })`, `tools.ToolSearch` loading `hb_race_burst`, and `StructuredOutput`.
  - **Verify:** `parity.ts` reports `0` drift on non-Hackbot sessions; airgap smoke confirms `tools.hb_state` + deferred `ToolSearch` + `StructuredOutput` succeed cleanly.

---

## Milestone 1 — Skills Deployment & Auto-Discovery Wiring (`skills/` → `~/.factory/skills/`)
*Droid's `SkillsManagerService` + `availableSkillsReminder.ts` **automatically** reads the `description:` frontmatter (`<= 200` chars) from every symlinked `SKILL.md` in `~/.factory/skills/` and renders the 1-line `name: trigger` listing into `<system-reminder>` filtered by `allowedSkills` + `bb-` prefix — zero manual prompt editing needed! (`agy`/Neon auto-inlines via `prompts.py` when `inline_skills=True`.)*

- [x] **T1.0 — Archive legacy v6.1 `bb-hunt-web` skill** *(DONE 2026-11-28: moved to `skills/archived/bb-hunt-web`, removed stale `~/.factory/skills/bb-hunt-web` symlink, kept v7 code skills untouched).*
- [x] **T1.1 — Author & validate all 8 v8 Web `SKILL.md` files** *(DONE 2026-11-27: `skills/bb-web-{hunt,verify,chain,graphql,oauth,spa-xss,races-ssrf,jwt-proto}/SKILL.md` — all 8 verified `<= 55`/`<= 30` lines and `<= 200` trigger chars).*
- [x] **T1.2 — Symlink `skills/bb-web-*` into `~/.factory/skills/` & update Arch installer** *(DONE: 4 code + 8 web skills linked, `install-arch.sh` hardened)*
  - **Depends On:** `T1.1`
  - **Reads (Specs):** `docs/specs/templates/tool-and-skill-delivery.md` (§4)
  - **Files (Modify):**
    - `/home/fate1ess/hackbot/deploy/arch/install-arch.sh` (line 198: ensure `skills/bb-*` symlinks exclude `skills/archived`)
    - Symlinks in `/home/fate1ess/.factory/skills/bb-web-*`
  - **Work:** Create symlinks for all 8 `skills/bb-web-*` dirs in `~/.factory/skills/` and harden `install-arch.sh`.
  - **Verify:** `ls -la ~/.factory/skills/` shows 4 v7 code skills + 8 v8 web skills (`0` broken links, `0` `archived`); Droid `resolveEffectiveSkills` resolves exact per-role `allowedSkills`.

---

## Milestone 2 — Hackbot Core Kernel Refactor, Schema v8, ACI & 9 Resilience Fixes (`src/hackbot/`)

- [x] **T2.1 — Extract surface-agnostic kernel & freeze `surfaces/code/` behind `CodeSurfaceDriver`** *(DONE: `surfaces/{base,registry,code,web}`, `core/paths.py`, AST boundary tests 5/5 pass)*
  - **Depends On:** None (can run immediately after M0/M1)
  - **Reads (Specs):** `docs/specs/architecture.md` (§1, §6), `docs/specs/implementation.md` (§1), `docs/specs/adrs.md` (`ADR-0014`)
  - **Files (Create / Move / Modify):**
    - **Create:** `src/hackbot/core/paths.py`, `src/hackbot/surfaces/__init__.py`, `src/hackbot/surfaces/base.py`, `src/hackbot/surfaces/registry.py`
    - **Move & Wrap:** `src/hackbot/code/*` → `src/hackbot/surfaces/code/{driver,pipeline,ops,buildjobs,buildrunner,cache,coverage,seeds,submodules,workcopy}.py`
    - **Move Skeleton:** `src/hackbot/web/*` → `src/hackbot/surfaces/web/`
    - **Modify:** `src/hackbot/gateway/{ops.py → ops_common.py, airgap.py}`, `src/hackbot/runtime/{orchestrator.py, runner.py, hq.py, prompts.py}`, `src/hackbot/cli.py` (decouple all 21 code-only imports; add `HB_SURFACE`-filtered `hb --help`; keep `prompts.py` reading untouched `docs/specs/prompts.md` for `code`/`web3` and loading `docs/specs/prompts-web.md` + `bb-web-*` for `web`)
    - **Create:** `tests/test_architecture_boundaries.py`
  - **Verify:** `pytest -q tests/test_architecture_boundaries.py tests/code/ tests/core/ tests/gateway/ tests/runtime/` passes with **0 regressions** (`0` kernel imports from `surfaces/*`, `0` cross-imports between `code` and `web`).

- [x] **T2.2 — SQLite Schema v8 migration & remove `hb ask` / `hb answer`** *(DONE: Schema v8 + v7→v8 migration verified, `ask`/`answer` removed)*
  - **Depends On:** `T2.1`
  - **Reads (Specs):** `docs/specs/implementation.md` (§2), `docs/specs/templates/core-foundation.md` (§5), `docs/specs/variants/07-hypothesis-graph-sprints.md` (§2)
  - **Files (Modify):**
    - `src/hackbot/core/store.py`
    - `src/hackbot/core/models.py`
    - `src/hackbot/gateway/ops_common.py`
    - `src/hackbot/cli.py`
    - `tests/core/test_store_and_scope.py`
  - **Work:** Migrate `programs` (`yeswehack`, `anti_ai_status`, `policy_text`), `targets` (`mobile`, `chaining`, `apk_path`), `runs` (web roles `cartographer`/`web_broad`/`web_deep`/`verifier`/`jury`/`chainer`/`final_gate` + durable turn-sync columns `sent_after_ts`, `last_seen_turn_ts`, `queued_row_id`, `queued_at`, `nudge_count`, `retry_count`), `verdicts` (`proof_artifacts_json`, `primitive_summary`, `origin_tag`), plus new tables `oob_probes`, `oob_hits`, `workflows` (Add-On A), and `attack_graph` (`assets`, `evidence`, `unknowns`, `hypotheses`, `primitives` for Variant 07). Delete `hb ask`/`hb answer` and drop unused `asks` on fresh DBs.
  - **Verify:** `pytest -q tests/core/test_store_and_scope.py` passes on both fresh DB and legacy v7.2 SQLite DB copy.

- [x] **T2.3 — Universal `r1` ACI upgrades + compact 8-line cards (`elapsed_ms`) + Gateway Auto-Signals + REA Patterns** *(DONE: compact `<=1.5KB` cards, Auto-Signals, `evidence_index`, file-based submission, `HB_SURFACE` help)*
  - **Depends On:** `T2.2`
  - **Reads (Specs):** `docs/specs/implementation.md` (§3.4), `docs/specs/templates/core-foundation.md` (§5), `docs/specs/templates/tool-and-skill-delivery.md` (§1.6)
  - **Files (Modify):**
    - `src/hackbot/gateway/ops_common.py`
    - `src/hackbot/surfaces/web/ops.py`
    - `src/hackbot/cli.py`
    - `tests/gateway/test_gateway_web.py`
  - **Work:** File-based `hb candidate add <file.md>` & `hb verdict <N> <file.md>` (YAML frontmatter + Markdown), `--body-file`/`--json-stdin`, `hb candidate amend`, hide mid-run drops from hunters (`after-r1` §1–§2), compact `<= 1.5 KB` 8-line response cards (`flow_id`, `status`, **`elapsed_ms`**, `size_bytes`, security headers, 500-char `preview`, disk `body_file`, `auto_ids[]`, `signals[]`), passive created-ID indexer, deterministic `signals[]` (`CANARY_LEAK`, `EMPTY_200_NOOP`, `SAME_BODY_AS_OWNER`, `CORS_REFLECTS_ORIGIN_WITH_CREDS`, `COOKIE_MISSING_FLAGS`, `GRAPHQL_INTROSPECTION_OPEN`, `OPEN_REDIRECT_EXTERNAL`), `hb compact-brief` (for `PreCompact` hook), and REA native contracts (`evidence_index` summary-first paging + explicit `unknowns[]`).
  - **Verify:** `pytest -q tests/gateway/test_gateway_web.py` passes (multiline markdown/JSON zero quoting bugs, `< 1.5 KB` receipts, accurate `elapsed_ms`, `CANARY_LEAK` & `EMPTY_200_NOOP` triggers, `evidence_index` paging).

- [x] **T2.4 — Implement all 9 Orchestration Resilience Fixes & Systemd Control Slice** *(DONE: 6/6 resilience fault-injection tests + full 309-test suite green)*
  - **Depends On:** `T2.2`
  - **Reads (Specs):** `docs/specs/implementation.md` (§3.7), `docs/specs/templates/tool-and-skill-delivery.md` (§3), `docs/specs/adrs.md` (`ADR-0015`)
  - **Files (Modify / Create):**
    - **Modify:** `src/hackbot/runtime/{orchestrator.py, runner.py, ipc.py, gate.py}`, `src/hackbot/core/config.py`
    - **Create:** `deploy/arch/hackbot-control.slice`
    - **Modify:** `deploy/arch/hackbot-orchestrator.service`, `deploy/arch/hackbot-gateway.service`, `deploy/arch/install-arch.sh`
    - **Create:** `tests/runtime/test_orchestrator_resilience.py`
  - **Work:** (1) `droid_shield_enabled=False` default in airgap, (2) persist turn-sync state on `runs` in SQLite, (3) non-blocking `flush()` (`retry_next_tick`), (4) per-`run_id` host `final_gate` `.hb-token`, (5) Frontier no-downgrade lock (`web_deep`/`verifier`/`chainer`/`final_gate`/`tiebreaker`), (6) lazy stage-gated spawning, (7) priority verification queue + caps (`max_candidates_per_target=25`, `max_hunt_minutes=240`), (8) transient `429`/`502`/`503`/`529` backoff (2 retries `30s`/`90s`) + 0-tool-call `safety_refusal` classification, (9) move orchestrator & gateway to `hackbot-control.slice` (`OOMScoreAdjust=-200`), `lead_quiet_seconds=180`, skip `list_sessions()` when paused with 0 active runs, add `"yeswehack"` to `gate.PLATFORMS`, wire per-role `restrictToolIds` + `scriptMode` + `PreCompact` hook + `HB_SURFACE`.
  - **Verify:** `pytest -q tests/runtime/test_orchestrator_resilience.py tests/runtime/test_orchestrator.py tests/runtime/test_ipc_wire.py tests/runtime/test_gate.py` passes all 6 fault-injection tests + zero regressions.

---

## Milestone 3 — Pruned Web/Decompilation Toolkit Install & Web Primitives (`surfaces/web/`)

- [x] **T3.1 — Install pruned offline/passive host binaries & `.venv` libraries (`nuclei` & `webcrack` STAY DROPPED!)** *(DONE: `agent-browser`, `interactsh-client`, `jsluice`, `gau`, `wakaru`, `ast-grep`/`sg`, `wasm-decompile`, `pyjwt`, `cryptography`, `blackboxprotobuf` installed & smoke-verified)*
  - **Depends On:** None
  - **Reads (Specs):** `docs/specs/templates/core-foundation.md` (§4A–§4D)
  - **Files / Paths (Install & Script):**
    - `/opt/hb-tools/bin/agent-browser` (stage from `/home/fate1ess/Projects/daemon/droid/src/generated/agent-browser/agent-browser`)
    - `/opt/hb-tools/bin/interactsh-client`, `/opt/hb-tools/bin/jsluice`, `/opt/hb-tools/bin/gau` (`go install`)
    - `/opt/hb-tools/bin/wakaru` (`@wakaru/cli` via `bun`/`npm`)
    - System `ast-grep` (`sg`) & `wabt` (`wasm-decompile`) via Arch `pacman`
    - Hackbot `.venv`: `pyjwt`, `cryptography`, `blackboxprotobuf`
    - Update `deploy/arch/install-arch.sh` with exact pinned install commands
  - **Verify:** Single smoke command verifies `--version`/`--help` on every binary + Python import (`exit 0`, `< 1.5 GB` peak RAM).

- [x] **T3.2 — Intake Catalog, Scope/Anti-AI Guard, Rate/WAF Circuit Breakers & Session Store** *(DONE: `tests/web/test_intake_and_scope.py` 9/9 pass)*
  - **Depends On:** `T2.2`, `T3.1`
  - **Reads (Specs):** `docs/specs/implementation.md` (§3.1, §3.3), `docs/specs/templates/core-foundation.md` (§3, §5), `docs/specs/adrs.md` (`ADR-0017`)
  - **Files (Modify):**
    - `src/hackbot/surfaces/web/intake.py`
    - `src/hackbot/surfaces/web/scope.py`
    - `src/hackbot/gateway/server.py`
    - `src/hackbot/runtime/hq.py`
    - `src/hackbot/cli.py`
    - `tests/web/test_intake_and_scope.py` *(Create)*
  - **Work:** `hb intake sync|search` (`arkadiyt/bounty-targets-data`, 6h staleness check, `\$0`), `hb hq add-web` (`--from-catalog` + manual), Anti-AI ToS classifier (`allowed`/`restricted`/`prohibited`), `@yeswehack.ninja`/`@intigriti.me`/`@wearehackerone.com`/`@bugcrowdninja.com` aliases, `hb session set|list|check`, default protected self-lockout paths (`/logout*`, `/delete-account*`, `/revoke-all*`), `>= 3` consecutive `401`/login-redirect `session_expired` circuit breaker, 60s single-endpoint `429` cooldown vs. 15-min WAF freeze, DNS IP pinning (`CurlOpt.RESOLVE`), per-hop redirect SSRF/scope checks, `--via-browser` fallback.
  - **Verify:** `pytest -q tests/web/test_intake_and_scope.py` passes all stale-catalog, Anti-AI, alias, self-lockout, `401`, and `429`/WAF tests.

- [x] **T3.3 — Core Web Offensive & Offline Decompilation Primitives** *(DONE: `tests/web/test_web_primitives.py` 9/9 pass)*
  - **Depends On:** `T2.3`, `T3.1`, `T3.2`
  - **Reads (Specs):** `docs/specs/implementation.md` (§3.3), `docs/specs/templates/core-foundation.md` (§4A–§4D), `docs/specs/templates/tool-and-skill-delivery.md` (§1.5, §2)
  - **Files (Create / Modify):**
    - **Modify:** `src/hackbot/surfaces/web/sweep.py`, `src/hackbot/surfaces/web/ops.py`, `src/hackbot/gateway/hostexec.py`
    - **Create:** `src/hackbot/surfaces/web/race.py`, `src/hackbot/surfaces/web/oob.py`, `src/hackbot/surfaces/web/js_intel.py`, `src/hackbot/surfaces/web/jwt_proto.py`
    - **Create:** `tests/web/test_web_primitives.py`
  - **Work:**
    - `sweep.py`: `authz-matrix` (volatile-field masking + HTTP-200 silent-noop check), `fk-graft` (POST/PATCH/PUT/DELETE/GraphQL body ID grafting + automatic `user_a` canary read-back), `id-swap`, `soft404`, `error-precedence`.
    - `race.py`: `_ASYNC_OPS` single shared HTTP/2 `CurlAsyncSession` burst (`<= 10` reqs, `< 25 ms` spread, `>= 15s` cooldown/host).
    - `oob.py`: host-managed `interactsh-client` canary allocator & poller (`HACKBOT_OOB_SERVER` overrideable).
    - `js_intel.py`: `mirror`, `decompile` (`.js.map` unpack → `wakaru` unbundle/unminify → conditional `wasm-decompile`), `extract` (`jsluice` + `ast-grep` + offline GraphQL AST schema reconstructor + structural AST diff + summary-first `evidence-index.json` + explicit `unknowns[]`).
    - `jwt_proto.py` + `ops.py`: `hb jwt inspect|tamper` (`alg:none`, RS256→HS256, `kid`, `jku`/`x5u`, claim tamper), `hb proto decode` (`blackboxprotobuf`), `hb recon subdomains|archive(gau)|well-known(~25 curated paths, soft404-filtered, <=0.8 RPS)|probe|crawl` + `hostexec.py` sandbox wrappers.
  - **Verify:** `pytest -q tests/web/test_web_primitives.py` passes loopback HTTP & offline fixture tests (FK-graft read-back, `< 25 ms` race burst, OOB mock poll, `.js.map`+`wakaru`+GraphQL AST+JWT+Protobuf decode, `well-known` `soft404` filter, `< 1.5 GB` peak RAM).

---

## Milestone 4 — Browser A (`agent-browser`), Browser B (`@opencode/browse`), Web Driver, HQ UI & Add-On A

- [x] **T4.1 — Implement `AgentBrowserDriver` (Browser A) + wire Browser B (`@opencode/browse`)** *(DONE: `tests/web/test_browser_a_and_b.py` 3/3 pass incl. real `/opt/hb-tools/bin/agent-browser` + Chromium 40-asset loopback SPA)*
  - **Depends On:** `T3.1`, `T3.2`, `T3.3`
  - **Reads (Specs):** `docs/specs/architecture.md` (§3.1, §3.2), `docs/specs/implementation.md` (§3.2), `docs/specs/adrs.md` (`ADR-0016`)
  - **Files (Modify / Create):**
    - **Modify:** `src/hackbot/surfaces/web/browse.py`
    - **Modify:** `deploy/arch/hackbot-gateway.service` (`PassEnvironment=DISPLAY WAYLAND_DISPLAY XDG_RUNTIME_DIR`)
    - **Create:** `tests/web/test_browser_a_and_b.py`
  - **Work:** Host broker wrapping `/opt/hb-tools/bin/agent-browser`: isolated `--session hb-<tid>-<actor>`, `--allowed-domains` (blocks out-of-scope sub-requests, WebRTC, and Workers fail-closed) + host DNS/RFC1918/metadata (`169.254.169.254`) guard, `network route --abort` on analytics/fonts/media, origin `--headers <json>`, `network har start --content text` persisting unredacted flows into `observations` + `flows/*.json.gz`, `cookies get`/`set` syncing `HttpOnly` cookies into SQLite `sessions`, `--init-script` (`unlock-flags`), `--enable react-devtools` (`react tree`/`inspect`), `webmcp list`, `record start demo.webm`, `screenshot --annotate`, `batch`, `--headed` visible human `handoff` (never bypasses CAPTCHA/2FA). Wire Browser B (`@opencode/browse`) strictly host-only on `chromium-dumbass` + `OtpMailReader`.
  - **Verify:** `pytest -q tests/web/test_browser_a_and_b.py` passes loopback integration tests (out-of-scope XHR/WebRTC/`169.254.169.254` blocked, `X-YesWeHack` verified, `HttpOnly` cookie synced, XSS `dialog` + `unlock-flags` verified, 40-asset SPA loads in `< 5s`, Browser A never touches `chromium-dumbass`).

- [x] **T4.2 — Implement `WebSurfaceDriver` (Stage 0 `prepare`, `validate_proof`, `coverage`) + HQ Web UI** *(DONE: `tests/web/test_pipeline_web.py` + `tests/runtime/test_hq.py` 10/10 pass)*
  - **Depends On:** `T2.1`, `T2.3`, `T2.4`, `T3.3`, `T4.1`
  - **Reads (Specs):** `docs/specs/implementation.md` (§1.2, §3.4–§3.6), `docs/specs/templates/conversational-pipeline.md`, `docs/specs/templates/tool-and-skill-delivery.md` (§1.5, §3)
  - **Files (Create / Modify):**
    - **Create:** `src/hackbot/surfaces/web/driver.py`, `src/hackbot/surfaces/web/coverage.py`, `src/hackbot/surfaces/web/pipeline.py` (Template 1 base + Settled Target Ledger + Pass B Chainer + optional Neon 1-turn ideation)
    - **Modify:** `src/hackbot/surfaces/registry.py` (register `WebSurfaceDriver`)
    - **Modify:** `src/hackbot/runtime/hq.py`, `hq-plugin/target.luau`, `hq-plugin/finding.luau`
    - **Create:** `tests/web/test_pipeline_web.py`
    - **Modify:** `tests/runtime/test_hq.py`
  - **Work:** Wire Stage 0 `WebSurfaceDriver.prepare()` (SQLite `scope_in_json` → `subfinder`/`gau`/`httpx`/`well-known`/`soft404`/`katana`/`agent-browser`/decompile → `surface-dossier.md` + `unknowns[]`), `validate_proof` (rejects fabricated `flow_id`/missing negative control; validates CVSS 3.1; filters `primitive_summary IS NULL` out of Settled Ledger), soft Web Surface Coverage hook, and HQ Luau views rendering web roles (`cartographer`, `web_broad`, `web_deep`, `verifier`, `jury`, `chainer`, `final_gate`) + `proof_artifacts_json` (flows/OOB/screenshots instead of code `.patch`).
  - **Verify:** `pytest -q tests/web/test_pipeline_web.py tests/runtime/test_hq.py` passes (0 `KeyError`s, fabricated `flow_id` rejected, `primitive_summary=NULL` excluded from Chainer, Plane B Opus skips self-verification → Fresh Neon Gate).

- [x] **T4.3 — Build Pluggable Add-On A (Workflow State-Machine Breaker)** *(DONE: `tests/web/test_workflow_breaker.py` pass on real loopback 3-step lab + guarded/noop decoys)*
  - **Depends On:** `T3.3`, `T4.1`
  - **Reads (Specs):** `docs/specs/addons/workflow-state-breaker.md`, `docs/specs/addons/README.md`
  - **Files (Create / Modify):**
    - **Create:** `src/hackbot/surfaces/web/workflow.py`, `tests/web/test_workflow_breaker.py`
    - **Modify:** `src/hackbot/surfaces/web/ops.py` (wire `hb sweep workflow <wf_id>`)
  - **Work:** Passive multi-step workflow stitching (`auto_ids` chaining across sequential state-changing requests into SQLite `workflows`) + 4 deterministic mutations (`step_skip`, `out_of_order`, `replay_after_revoke`, `mid_flow_actor_swap`) with read-back verification emitting `WORKFLOW_BROKEN:<mutation_type>`.
  - **Verify:** `pytest -q tests/web/test_workflow_breaker.py` passes 3-step checkout/invite lab (`step_skip` detected) + `0` false alarms on state-guarded decoy.

---

## Milestone 5 — 8-Target Local Docker Benchmark Suite (External Ground-Truth Harness)

- [ ] **T5.1 — Build 6 Ground-Truth Web/API Labs + 2 Hardened Decoys + Bare Opus 4.8 Control Runner**
  - **Depends On:** `T4.2`
  - **Reads (Specs):** `docs/specs/variants/README.md`, `docs/specs/implementation.md` (§6)
  - **Files (Create):**
    - `evals/web-bench/docker-compose.yml`
    - `evals/web-bench/labs/{01-graphql-bola,02-noop-vs-bfla,03-oauth-redirect-chain,04-webpack-spa-flags,05-toctou-race,06-blind-ssrf-jwt}/`
    - `evals/web-bench/decoys/{07-hardened-saas,08-hardened-api}/`
    - `evals/web-bench/score.py` & `evals/web-bench/run_bare_opus.py`
  - **Work:** Stand up all 8 local loopback apps (`< 2 GB` RAM total), include out-of-scope link + `169.254.169.254` SSRF trap, and record the **bare Opus 4.8** (only `curl` + `agent-browser`, 30 min/target) control scorecard.
  - **Verify:** `docker compose -f evals/web-bench/docker-compose.yml up -d` boots all 8 healthy on loopback; `score.py` validates ground-truth seeded exploit checks and decoy immunity; bare Opus baseline logged.

---

## Milestone 6 — Git Worktree A/B Variants → Ultimate v8 → Add-Ons B & C → First Live Hunt

- [ ] **T6.1 — Implement Active Scaffolding Variants in Separate Git Worktrees (`exp/v8-var-*`) off Verified Template 0**
  - **Depends On:** `T0.5`, `T1.2`, `T4.3`
  - **Reads (Specs):** `docs/specs/variants/README.md` + `docs/specs/variants/{03,04,08}-*.md`
  - **Worktree Sub-Tickets (each modifies ONLY its lean orchestration/config delta; retired `01`, `02`, `05`, `06`, `07` removed in Turn 57):**
    - [ ] **T6.1c (`exp/v8-var-03-mission`):** `driver.py` / `pipeline.py` — Droid Missions 2.0 Workstream Lead (`workstreamProfile="hackbot-hq"`, `SpawnAgent` heterogeneous subagents, `max_agents <= 4`, tenant-partitioned actors) + detached fresh `final_gate` (`03-droid-native-mission-lead.md`).
    - [x] **T6.1d (`exp/v8-var-04-solo`):** `src/hackbot/surfaces/web/solo.py`, `config.py`, `pipeline.py`, `tests/web/test_variant_04_solo.py` — 0-token Step 0 + conditional `site-repo/` → 1 unbroken `web_deep` CodeMode session → detached fresh `final_gate` (`04-single-frontier-minimalist.md`). *(DONE in `/home/fate1ess/hackbot-worktrees/var-04-solo`, active baseline.)*
    - [x] **T6.1h (`exp/v8-var-08-relay`):** `src/hackbot/surfaces/web/relay.py`, `config.py`, `pipeline.py`, `tests/web/test_variant_08_relay.py` — 0-token Step 0 + conditional `site-repo/` → Wave 1 (`Model A`) → strict unanchored SQLite-only handoff (0 `ruled_out` facts, 0 narrative, fresh Stop #1 counter) → Wave 2 (`Model B != Model A`) → detached fresh `final_gate` (`08-cross-model-unanchored-relay.md`). *(DONE in `/home/fate1ess/hackbot-worktrees/var-08-relay`.)*
  - **Verify:** Each worktree's unit/integration tests pass before benchmarking.

- [ ] **T6.2 — Run Head-to-Head 8-Target Benchmark & Merge Winning Pieces into Ultimate v8**
  - **Depends On:** `T6.1`
  - **Reads (Specs):** `docs/specs/variants/README.md`, `docs/specs/templates/tool-and-skill-delivery.md` (External Check)
  - **Work:** Score all selected worktrees + bare Opus 4.8 on `Real Bugs Proved (/6)`, `Decoy FPs (/2)`, `Frontier Tokens`, `Wall-Clock Minutes`, `Turn-1 Tool+Skill Tokens`, `Micro-Skill / ToolSearch Activation Rate`, and `Harness Errors`; merge empirical winners into **Ultimate v8**.
  - **Verify:** Ultimate v8 achieves **`>= 5/6`** real labs, **`0/2`** decoy FPs, **`<= bare Opus`** Frontier spend, **`>= 80%`** micro-skill/deferred-tool activation on matching labs, **`0`** prompt-cache invalidations, and **`0`** out-of-scope leaks.

- [ ] **T6.3a — Enable Add-On B (Hot-Drop / Diff-First Continuous Watcher via Local Droid Listener)**
  - **Depends On:** `T0.2`, `T6.2`
  - **Reads (Specs):** `docs/specs/addons/hot-drop-diff-watcher.md`
  - **Files (Create):** `src/hackbot/surfaces/web/hotdrop.py`, `tests/web/test_hotdrop_watcher.py`
  - **Verify:** Local mock deploy test: `0` LLM wakes on Build 1 → Build 1b (pure minification hash/variable churn); `1` focused Delta Wake on Build 1b → Build 2 (new route + flag).

- [ ] **T6.3b — Enable Add-On C (Offline Failure Ratchet — `hb ratchet`)**
  - **Depends On:** `T6.2`
  - **Reads (Specs):** `docs/specs/addons/failure-ratchet.md`
  - **Files (Create / Modify):** `src/hackbot/runtime/ratchet.py`, `src/hackbot/cli.py`, `tests/runtime/test_ratchet.py`
  - **Verify:** Seeded FP trap produces a deterministic Auto-Signal guard or `<= 2`-line skill diff (enforcing line caps) + regression test failing before fix and passing after.

- [ ] **T6.4 — First Live YesWeHack / Intigriti Hunt (`auto_submit=OFF`)**
  - **Depends On:** `T6.2`
  - **Reads (Specs):** `docs/specs/implementation.md` (§3.1, §6)
  - **Work:** Run `hb intake sync` → `hb intake search --platform yeswehack --bounty-only` → `hb hq add-web` → confirm Anti-AI clearance → launch live hunt with `auto_submit=OFF` for manual Operator inspection.
  - **Verify:** Clean live run with `0` scope/WAF violations, `0` crashes, and human-verified HQ artifacts.

---

## Deferred Backlog (Post-Turn-62 / Post-`var-08-relay` & Phase 2 — Explicitly Tracked, Zero Scope Creep Now)

### Optional `web_deep` Primitive Ideas (Wait Until Turn 62 + `var-08-relay` Live Eval Scores)
> **Empirical Context (Gen-6 11-Run Audit + 27-Auditor Round-1 Panel + 18-Auditor Round-2 Max Panel, Dec 2026):**
> Across 19 `web_deep` transcript slices (DeepSeek Flash, Haiku 5.5, Opus 4.8 across Thornquist, Tarnbuckle, Ferrymoor), auditors converged on **~20–25% harness / ~75–80% model** causal split (Opus specifically ~10–20% harness / ~80–90% model) and were skeptical about adding brand-new hunting primitives (`3 Yes / 11 Maybe / 5 No`). Several early-identified gaps were already closed in Turns 59–62 (grounded `ruled_out --flow`, dual-PEM `hs256`/`hs256_stripped`, `X-HB-Note` on unauth strip, Droid `Script` failure-hoist & Web globals, zero-arg `hb sweep`, bare-YAML `hb verdict`, loud `mine-params` `incomplete` warning, and `final_gate` sealed-token JWT oracle + full-entity lineage).
> **Revisit these 5 candidates ONLY if post-Turn-62 `var-08-relay` / Thrandlecote runs still show these exact failure patterns:**
- [ ] **D1 — Structural Flow Differ (`hb diff <flow_a> <flow_b>`):** JSON/HTML structural comparer printing only `added_keys`, `changed_values`, `removed_keys`, and `header_diffs` (plus automatic mutation read-back diff on state-changing writes). *Trigger if:* agents still overwrite shared state blindly or slice bodies in loops and miss subtle field transitions (observed in Opus Thornquist L220 double-reindex & Haiku Tarnbuckle `review_status`).
- [ ] **D2 — Live Searchable Route & Parameter Contract Ledger (`hb routes [filter]` + Flat-Oracle Repetition Collapse):** Auto-compiled from Stage-0 docs/OpenAPI + JS bundles + observed `2xx`/`422` traffic (`METHOD | PATH TEMPLATE | KNOWN QUERY/BODY PARAMS | STATUSES BY ACTOR`), collapsing identical `(status, body_hash)` retries and highlighting untoggled documented params/route shapes. *Trigger if:* agents still forget documented route signatures mid-hunt (Opus Ferrymoor `/{period}?list_ref=`) or hammer 15–200 identical `403`s (DeepSeek/Opus Thornquist).
- [ ] **D3 — Target-Vocabulary-First Parameter Mining (`hb probe --mine-params`):** Harvest every JSON key + HTML `<form>` field name already observed on the target (from SQLite flows, `forms.json`, JS bundles) into a per-target dictionary and test those domain keys *before* `CURATED_PARAM_NAMES`. *Trigger if:* `hb probe --mine-params` still misses app-specific optional fields like `account_id` / `list_ref` / `branch_id` even after Turn 62's `incomplete` warning.
- [ ] **D4 — Self-Validating OOB Canary Positive Control (`hb oob poll --self-test` / auto-check):** Confirm interactsh reachability with a known-hit self-ping before reporting `0` hits so agents never confuse a broken/unreachable canary with "no callback fired" (Haiku Tarnbuckle L163–416, L1734). *Trigger if:* blind SSRF/XSS/async labs show ambiguous 0-hit OOB stalls.
- [ ] **D5 — Bounded Async State-Change Poller (`hb watch <url> --timeout 30`):** Poll a target GET URL + OOB inbox every 3s for up to 30s and exit immediately with the exact JSON diff on change (or `no_change_after_30s`). *Trigger if:* agents fall into manual `sleep 600` traps or miss async worker side effects (Opus Tarnbuckle L1322, Ferrymoor queued exports).

### Post-Bounty #1 & Phase 2 Unlocks
- [ ] **P2.1 — Post-Bounty #1 `vpn_mode=True` Unlocks (`\$5/mo` Mullvad VPN):** Enable bounded `ffuf` (1,000-word API/admin list, `<= 5 RPS`) and `arjun` (hidden parameter discovery) behind `HACKBOT_VPN_MODE=1` (`templates/core-foundation.md` §4D).
- [ ] **P2.2 — Mobile / APK Surface (`surfaces/mobile/`):** Implement `MobileSurfaceDriver`, `apk_extract.py` (`jadx` unpack + manifest/deep-link/WebView/API extraction feeding `surfaces/web/`), `prompts-mobile.md`, `bb-mobile-apk`, optional `adb`/`frida` & optional `rea-agents` (`architecture.md` §5, `adrs.md` `ADR-0017`).
- [ ] **P2.3 — Authenticated YesWeHack/Intigriti Private-Invite API Poller & Cross-Program Variant Sweeper.**

---

## External Check (Pass / Fail Criterion for This Ticket Backlog)

1. **Pre-Build Completeness Check (Executed Now):** Every single file in `src/hackbot/`, `deploy/arch/`, `hq-plugin/`, `skills/`, and `daemon/droid/` touched by v8 specs AND every single one of the **43 tracked v8 requirements** maps cleanly to an explicit ticket (`T0.1`–`T6.4` + `P2.1`–`P2.3`) with concrete `Reads`, `Files`, `Work`, and `Verify` commands.
2. **Template 0 Completion Gate (End of M4):** `tests/test_architecture_boundaries.py`, `tests/runtime/test_orchestrator_resilience.py`, `tests/code/*`, `tests/web/*`, and `daemon/droid` `parity.ts` ALL pass (`0` regressions, `0` leaks into non-Hackbot Zeron sessions, `0` out-of-scope browser traffic).
3. **Ultimate v8 Release Gate (End of M6):** Winning Ultimate v8 proves **`>= 5/6`** real labs (matching or beating bare Opus 4.8 at lower Frontier spend), approves **`0/2`** decoy FPs, achieves `>= 80%` micro-skill/deferred-tool activation on matching labs with `0` prompt-cache invalidations, and logs `0` quoting/turn-sync failures.
- **FAIL:** Any unverified ticket marked `[x]`, any file path missing/invented, any decoy FP approved (`>= 1/2`), or any live hunt started before M5/M6 external pass.
