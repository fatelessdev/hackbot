# Hackbot — Implementation Specification (v4.1 Final — Frozen)

*(Structured strictly per Matt Pocock's `to-spec` template: Problem Statement, Solution, Extensive User Stories, Implementation Decisions with concrete SQLite/JSON contracts and zero brittle code paths, Testing Decisions at highest seams, Out of Scope, and Phased Build Roadmap with `S1`/`M2` Experiment Gates and Calibration LAST.)*

---

## Problem Statement

As a solo security researcher operating on a single local Arch Linux laptop (Ryzen 5 5600H, 16 GB RAM + 8 GB `zram` + 16 GB swap, GTX 1650, \$0 cloud spend) with Daemon/Zeron (`zgx`) and Droid, ad-hoc bug hunting fails in five concrete ways:
1. **2026 Duplicate Decay & Signal Accuracy:** Rival clusters sweep top-level IDORs and low-friction public surfaces rapidly—so noisy sprays from one residential IP risk WAF bans, shallow ephemeral passes miss `\$3k–\$15k` nested foreign-key bugs, and `Informative` or `Not Applicable` closures tank HackerOne Signal below 3.0.
2. **Codebase & Containment Friction:** Mismatching real `daemon-v2` internals (Daemon port `27690` vs `27654`, airgapped `show_visual` callbacks, `mitmproxy` OpenSSL TLS re-termination vs `curl_cffi`, or WAL `-shm` file locks across processes) breaks containment and stability before hunting starts.
3. **Weak-Model Coverage Gaps vs. Checkbox Theater:** Open-weight Flash models skip classic checks when unguided, yet forcing 14-row `Stop` hooks induces dummy `GET /` checkbox theater while bloated skills ruin routing.
4. **Silent False Negatives & Imperfect Supervision:** Weak workhorses quietly exit with 0 Claims when stumped, naive blind-falsifier kills bury genuine one-shot/race bugs, and naive auth stripping breaks CSRF/JWT/OAuth testing.
5. **Operator Setup & Attention Drain:** Routine scope checks, platform polling, proxy debugging, manual multi-account setup, and manual report assembly pull the operator away from final finding review.

---

## Solution

Build **one clean Linux-native Python user service (`hackbot`, under `systemd --user`)** backed by **one SQLite `WAL` database (`hunt.sqlite`)** + **Program Twin** & structured **`target_facts` Briefs**, **self-hosted HuntDeck Docker (`mem_limit: 512m`, scoped strictly to HackerOne + Bugcrowd)**, **5-minute direct watchers**, and **only two surgical `daemon-v2` Droid primitives** on Daemon Engine IPC port **`27690`** (zero sandbox fork!), presenting a zero-debug UX in **Hackbot HQ** via active-turn read-only `show_visual` cards paired with native **`AskUser` (`respond_to_input`)** pills and slash commands:
- **2026 Freshness, Program Twins, Direct Watchers & `signal_bootstrap` → `bounty_ev`:** Maintain compounding Program Twins (`client_symbols`, `endpoint_graph`) on HackerOne + Bugcrowd; fire low-RPS surgical Fast-Strikes (< 1–2 RPS) on exact AST set-diffs & CT/JS/Git changes; clear 3 clean `Resolved` H1 reports in `signal_bootstrap` (banning Low/Info/accepted-risk noise since `Duplicate` is excluded from Signal while `Informative`/`N/A` tank it), then switch to `bounty_ev`.
- **Two-Part `Gemini 4 Neon` Supervision** (`agy` over Daemon IPC; **`Opus 4.8` via Zeron's Droid harness `custom:claude-plan-opus-4-8`**, using its verified `CLAUDE_CODE_ENTRYPOINT=daemon` relay as fallback / optional 3rd juror): Deterministic Python drops obvious exclusions (< 50 ms); `Neon` handles scope sign-off, routing/promotion, **Part A automatic 0-Claim `Exit Audits`**, and **Part B typed evidence-gated `hb ask-neon`** calls—escalating to you only for genuine high-risk legal ambiguity (**Final Submission** stays strictly human-only).
- **Pure Capability-Socket Airgap, Test Session Store & Dual-Paired `opencode browse`:** Using stock Droid **`bwrap --unshare-net`** (`allowedDomains: []` + **`allowUnixSockets: ["/run/hackbot/hb.sock"]`**, natively supported at `DroidSandboxManager.ts:1320-1333`), zero network exists inside the agent sandbox (`hunt.sqlite*` hidden `0600` on host). Host `hackbot.gateway` dials upstream natively with **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** and attaches disposable test-account credentials (`sessions` table for `user_a`/`user_b`/`admin`; agents inspect test tokens directly while `hb pack` scrubs sensitive tokens on report export, and real Host Chrome Gmail/H1/Bugcrowd/`~/.daemon/ipc-token` credentials stay strictly outside `bwrap`). Browser A (`hunt-browser` w/ `--proxy-server` + `--host-resolver-rules`) runs `hb browse` (`execute`, `snapshot`, `network`, `console`, `recording`, `screenshot_diff`, `webmcp`, `hb js unlock-flags`); Host Chrome (Browser B, never exposed to agents) lets host-side `hackbot.orchestrator` run `hb otp read` & Brake 3 `browse handoff`. CAPTCHA, credit-card, SMS, and manual enterprise-onboarding walls auto-drop cleanly.
- **`hb sweep` + `hb graph-mutate`, Atomic Hypotheses, 5 Skills & Split-Safe Brakes:** Deterministic `hb sweep`, `hb js unlock-flags`, and Foreign-Key Graph Grafting (`hb graph-mutate` via `actor_objects` + Exfil/Mutation Oracles) populate `hypotheses`; `DirectOnly` Conveyor runs close **1–3 assigned Hypotheses** (`Stop`-hook enforced) across **5 v1 skills** (`bb-recon`, `bb-web-authz`, `bb-client-browser`, `bb-whitebox-diff`, `bb-falsify`; Mobile & Native RCE deferred to v2). `Neon` up-front invariants and stateless Flash micro-calls remain explicitly **`S1`/`M2`-gated experiments** before overriding multi-turn Conveyor exploration. Brake 1 precedes Brake 2 Detached Blind Falsifier—where any `REJECT` on a Brake-1 Claim routes to Split/Rebuttal instead of a silent kill. Offline `Haiku 5.5` + `eval-hillclimb` calibration runs **last** in Phase 4.

---

## User Stories

### Intake, Program Twins, HackerOne + Bugcrowd Scope & Fast-Strike
1. As an operator, I want self-hosted HuntDeck (Docker, capped at `512m` RAM) scoped strictly to **HackerOne + Bugcrowd** (plus private invites & pinned programs) without Cloudflare gates, supplemented by direct 5-minute CT-log, JS-manifest `ETag`, and GitHub security-commit watchers.
2. As an operator, I want persistent **Program Twin** storage (`client_symbols`, `endpoint_graph`) in `hunt.sqlite` computing exact AST set-differences (`new_symbols EXCEPT client_symbols`) when new bundles or commits land, triggering probes within 60 seconds.
3. As an operator, I want a `signal_bootstrap` Campaign Mode targeting responsive HackerOne programs/VDPs (> 90% response efficiency, < 3-day triage) with deterministic Medium+ impact and `< 72h` diff regressions—explicitly banning Low/Info/accepted-risk noise—so I clear 3 clean `Resolved` reports (Signal >= 3.0) before `bounty_ev` drops \$0 VDPs.
4. As an operator, I want deterministic Intake pre-filtering (< 50 ms, 0 LLM tokens) to drop Anti-AI ToS, out-of-scope assets, credit-card/SMS/manual enterprise-sales onboarding walls, CAPTCHA/anti-bot gates, stale low-friction web > 48–72h without diffs, and barren > 14d 0-resolved assets.
5. As an operator, I want a shared-code sibling detector and Project-Zero Variant Sweeper in `hackbot.intake` scanning approved repos and JS bundles whenever a Finding, HuntDeck disclosure, or GHSA advisory lands.
6. As an operator, I want every 0–48h drop to enter a low-RPS surgical **Fast-Strike Lane** (Program Twin AST diff, `hb js unlock-flags`, `hb graph-mutate`, automated non-CAPTCHA self-signup `hb authz-matrix`) without firing noisy `ffuf` or generic `nuclei` sprays from my home IP.

### Universal `Neon` Supervision, Automatic `Exit Audit` & Two Runtime Tiers
7. As an operator, I want `Gemini 4 Neon` (`agy` via Daemon IPC) to sign unambiguous **Approved Scope** entries, choose Target routing (`FAST_STRIKE`, `CONVEYOR_1X`, `RACE_2X`, `DEEP_HUNT`, `DROP`), and escalate to me *only* for genuine high-risk legal ambiguity, keeping **Final Submission** unconditionally human-only.
8. As an operator, I want `hackbot` to run an automatic **Part A `Exit Audit`** whenever a Conveyor Run ends with 0 Claims on a fresh or high-EV Target—sending a <= 40-line Exit Digest (`target_facts`, probed boundaries, top anomalous `flow_id`s, `dead_ends`) to `Neon` before archiving.
9. As a Conveyor worker, I want a **Part B typed `hb ask-neon`** CLI supporting three evidence-gated intents (`--intent pivot --flows ... --hyp ...`, `--intent promote --flows ... --primitive ...`, `--intent policy --action ...`) rejecting calls lacking real `flow_id` or `file:line` citations.
10. As an operator, I want `Opus 4.8` configured strictly as a fallback / optional 3rd-family juror via Zeron's Droid harness (`custom:claude-plan-opus-4-8`, NOT Claude Code CLI, using its verified `CLAUDE_CODE_ENTRYPOINT=daemon` relay and `isUsingOverage` guard), with `Haiku 5.5` kept completely offline outside live hunting.
11. As an operator, I want 2-family blind racing (`pool[0]` + `pool[1]` in parallel) triggered strictly on peak windows (< 48h drops, < 24h >= \$5k commits, >= \$10k rich boundaries, or `Neon` order).

### Pure Capability-Socket Airgap, Test Session Store & Dual-Paired `opencode browse`
12. As an operator, I want stock Droid **`bwrap --unshare-net`** configured natively via `DroidSandboxManager.ts:1320-1333` (`allowedDomains: []`, **`allowUnixSockets: ["/run/hackbot/hb.sock"]`**) so agent shells have zero network interfaces (`ENETUNREACH` on rogue outbound sockets) while `droid daemon` stays on host `init_net`—eliminating root daemons, `nftables`, `netns`, and custom sandbox patches.
13. As an operator, I want host **`hackbot.gateway`** (behind `/run/hackbot/hb.sock`) to enforce `Approved Scope`, block RFC1918/metadata/SNI mismatches and WAF 429 bursts, dial upstream natively via **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (authentic BoringSSL JA3/JA4), and write `observations` into host `0600` **`hunt.sqlite*`** files hidden (`denyRead` + `denyWrite`) from `bwrap`.
14. As a hunting agent, I want a simple **Test Session Store** (`sessions` table managed via `hb session list|get|set`) holding disposable `user_a`/`user_b`/`admin` cookies, headers, and JWTs that I can inspect directly for JWT/OAuth/CSRF analysis, while `hb pack` redacts sensitive tokens and local paths on export and personal Host Chrome / IPC credentials remain strictly outside `bwrap`.
15. As an operator wanting zero routine setup and airtight isolation, I want **Dual-Paired `opencode browse`** separation: Browser A (`hunt-browser` launched on host with `--proxy-server=http://127.0.0.1:<local_gate_port> --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`) accessed by agents strictly via `hb browse` over `hb.sock` (`execute`, `snapshot`, `network`, `console`, `recording`, `screenshot_diff`, `webmcp`, `hb js unlock-flags`), while Browser B (Host Chrome, never exposed to agents) lets host-side `hackbot.orchestrator` execute `hb otp read --actor <actor> --from-domain <domain>` on the Gmail tab (isolated bounty Gmail profile recommended) and Brake 3 `browse handoff`, auto-dropping CAPTCHA/card/SMS/manual-sales walls.
16. As an operator, I want impact-gated `interactsh` OAST integrated into `hb`, with bare DNS/HTTP callbacks lacking concrete security impact auto-rejected at Brake 1.
17. As a hunting agent, I want standard **`DirectOnly`** execution driving a pure-JSON (`--json`) **`hb` CLI** and Python scripts (`import hb` over `/run/hackbot/hb.sock`) with zero QuickJS wrapper errors and zero `Execute` interactive-prompt kill triggers.

### Two Clean `daemon-v2` Primitives, Hackbot HQ UX & 16 GB Arch Resources
18. As an operator, I want per-session `allowedSkills` persisted in `SessionStore` and passed into per-session callers of `resolveEffectiveSkills`, isolating Hackbot sessions to 1–4 skills without modifying regular coding sessions.
19. As an operator, I want Conveyor **Blind Falsifiers** spawned by `hackbot.orchestrator` via Daemon RPC (`create_chat`/`initializeSession`) on port **`27690`** (`~/.daemon/ipc-token`) in `/tmp/hb-falsify-<claim_id>`, while Workstream `SpawnAgent` (`spawn-agent.ts`) invokes worktree creation before `core.initializeSession()`, honors `detachSpace: true` (`spawn-agent.ts:197-232` tag guard omitting `spaceId` + isolated `cwd` + `denyRead`), sets `droidShieldEnabled: false`, and enforces `maxDelegationDepth` & `allowedTools`.
20. As an operator inside Zeron (`zgx`) who never wants to debug HTTP logs, I want **Hackbot HQ** notifications to trigger an HQ turn rendering **read-only `show_visual` Review Cards** paired with **native `AskUser` pills (`respond_to_input`)** and `/stage` / `/reject` / `/more-proof` / `/promote` / `/panic` / `/status` slash commands, serializing arrivals via review queue or `QueueMessage(holdForTurnEnd: true)` when already `awaitingInput`, and calling host `browse handoff` on `Stage Draft`.
21. As an operator, I want Conveyor Runs to archive cleanly via `Exit Audit` / `Dead End` without sidebar clutter, while `Neon`-promoted Deep Hunts launch a Droid **Workstream + Ledger** pre-seeded with `target_facts`, `hypotheses`, and `dead_ends`, delegating 1–3 specialists on disjoint surfaces.
22. As an operator on Arch Linux (16 GB RAM + **8 GB `zram`** + 16 GB swap), I want `hackbot` to enforce `light_io` (3–4), `browser` (2 tabs), and `heavy_compute` (strictly 1, holding `semgrep`, `cargo test`, `pytest`, Docker repros under `systemd` `MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%`).

### Foreign-Key Grafting, Atomic Hypotheses, `S1`/`M2` Gates, 5 v1 Skills & Calibration LAST
23. As a hunting agent, I want `hb` to auto-render a <= 50-line dated, commit- and `flow_id`-cited **`target_facts` Brief** at session start (writable via `hb fact add`).
24. As a hunting agent, I want `hb sweep`, `hb js unlock-flags`, and **Cross-Endpoint Foreign-Key Graph Grafting (`hb graph-mutate`)** via `actor_objects` (verified by **Exfiltration** and **Cross-Tenant Mutation Oracles**) to populate concrete endpoint/commit-scoped rows in `hypotheses` (1–3 per Run, `Stop`-hook enforced), catching `$3k–$15k` nested write BOLA bugs.
25. As a hunting agent, I want **5 lean Matt-Pocock-style v1 runtime skills** (`bb-recon`, `bb-web-authz`, `bb-client-browser`, `bb-whitebox-diff` w/ `security-review-guidelines` hook for `deep-security-review`, and `bb-falsify`) with Mobile & Native RCE deferred to v2 packs.
26. As an operator fearing regressions from premature shortcuts, I want multi-turn Conveyor exploration preserved as the default baseline until **`Neon` up-front Security Invariants** and **stateless Flash micro-calls** prove zero recall loss in A/B validation on `blindtest-flash/` (`Arc S1` & `M2`).
27. As an operator, I want Brake 1 followed by Brake 2 (where any `REJECT` on a Brake-1 Claim routes to Split/Rebuttal/`Neon` rather than `DEAD_END`), and Phase 4 **Final-Stage Calibration** (`Haiku 5.5` + `retro` + `eval-hillclimb` on `blindtest-flash/` `S1`/`M2` + curated real targets + **3–4 hardened decoys**) executed last.

---

## Implementation Decisions

### 1. Modules & Ownership Boundaries
- **`hackbot` (ONE Python package under `systemd --user` on Arch Linux — zero root daemons):**
  - `hackbot.gateway`: Host-side capability-socket Gateway behind `/run/hackbot/hb.sock` dialing upstream natively via **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (authentic Chromium TLS JA3/JA4), enforcing `Approved Scope`, RFC1918/metadata/SNI blocks, < 1–2 RPS jittered rate/WAF breakers, `/panic` socket teardown, disposable test-account `sessions` actor injection (`--actor user_a`), Browser A (`hunt-browser` host proxy w/ `--proxy-server` + `--host-resolver-rules`) `hb browse` mediation (`execute`, `snapshot`, `network`, `console`, `recording`, `screenshot_diff`, `webmcp`, `unlock-flags`), and host-only Browser B OTP extraction (`hb otp read --from-domain ...`) via `hackbot.orchestrator`.
  - `hackbot.store`: Single SQLite `WAL` store (**`hunt.sqlite`**: `pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` w/ FTS5 + JSONB) stored in a host `0600` directory hidden from `bwrap`, exposing `/run/hackbot/hb.sock` with server-enforced `run_id` scoping and read-only `observations`, plus **Program Twin** & **`target_facts` Brief** renderer (<= 50 lines).
  - `hackbot.intake`: Self-hosted HuntDeck (`512m` cap, **HackerOne + Bugcrowd**) delta/webhook + live `/api/v1/disclosed` & `/api/v1/match` client + direct 5-minute CT/JS-`ETag`/GitHub watchers updating Program Twin AST diffs + deterministic hard pre-filter + Shared-Code Dedup + Project-Zero Variant Sweeper.
  - `hackbot.orchestrator`: Async event loop (`asyncio`) talking to Daemon Engine IPC (`ZERON_IPC_PORT`, default **`27690`**, configurable fallback `27654` for upstream Zeron, via `~/.daemon/ipc-token`), driving semaphores (`light_io`, `browser`, `heavy_compute` + `systemd` cgroup slice), `Neon` Executive Gate (w/ Zeron-Droid `Opus 4.8` fallback), 0-Claim `Exit Audits`, typed `hb ask-neon` bridge, RPC spawning for Conveyor Falsifiers (`/tmp/hb-falsify-<claim_id>`), `launch_workstream` for Deep Hunts, Hackbot HQ turns (active-turn read-only `show_visual` + `AskUser` `respond_to_input` + serialized queue / `QueueMessage(holdForTurnEnd: true)` when `awaitingInput`), and Brake 3 `Stage Draft` + host `browse handoff`.
  - `hackbot.gate` + `hackbot.pack`: Zero-token Mechanical Gate library + `hb sweep` / `hb graph-mutate` / `hb js unlock-flags` deterministic engines + submission packager (`hb pack`).
  - `hackbot.hb`: Unified pure-JSON (`--json`) CLI & importable Python helper (`import hb` over `/run/hackbot/hb.sock`) invoked in **`DirectOnly`** mode via `Execute`.
- **`daemon-v2` (Exactly 2 Surgical Primitives + Stock `bwrap --unshare-net`):**
  1. Per-session `allowedSkills` persisted in `SessionStore` via `initializeSession` and threaded through `resolveEffectiveSkills.ts:43` consumers.
  2. Dual spawning: RPC `create_chat`/`initializeSession` for standalone Conveyor sessions (since `SpawnAgent` at `spawn-agent.ts:319,408` enforces `Orchestrator`-only), plus Workstream `spawn-agent.ts` extended with `model`, `reasoningEffort`, `allowedSkills`, `isolation` (creating git worktrees *before* `core.initializeSession()`, fixing `spawn-agent.ts:210-212`), `detachSpace` (guarding `prepareMissionSession`/`getMissionV2SpaceId` at `spawn-agent.ts:197-202` and omitting `spaceId` in `upsertMissionV2SessionTag` at line `232`, plus isolated `cwd` and `denyRead` on parent transcripts), `droidShieldEnabled: false`, and harness `maxDelegationDepth`/`allowedTools`.
  *(Zero `DroidSandboxManager.ts` fork: `DroidSandboxManager.ts:1320-1333` natively configures `bwrap --unshare-net` with `allowedDomains: []` + `allowUnixSockets: ["/run/hackbot/hb.sock"]`, plus stock `context-store`, `Ledger`, and `PreToolUse`/`PostToolUse`/`Stop` Hooks.)*
- **`hackbot-skills` (5 Lean v1 Runtime Skills):** `bb-recon`, `bb-web-authz`, `bb-client-browser`, `bb-whitebox-diff` (w/ `security-review-guidelines` hook), and `bb-falsify`. Offline improvement uses Matt Pocock `retro` + `writing-for-agents` + Droid `eval-hillclimb`. *(Mobile `bb-mobile` and Native RCE `bb-native-rce` deferred cleanly to v2 packs.)*

### 2. Unified `hunt.sqlite` (`WAL` + FTS5 + JSONB) Schema
- **Pipeline Tables:**
  - `programs(program_id, platform [hackerone|bugcrowd], handle, huntdeck_etag, anti_ai_verdict, auth_gate_type [none|email_otp|blocked_captcha_sms_card], shared_code_family, required_headers_json, payout_ceiling_usd, approved_scope_hash, approved_by [neon|operator], status, updated_at)`
  - `targets(target_id, program_id, campaign_mode [signal_bootstrap|bounty_ev], freshness_tier [zero_hour|friction_2_14d|diff_0h], exec_mode [fast_strike|conveyor_1x|conveyor_2x|deep_hunt], workstream_session_id, status, ev_score, structural_flags_json, budget_reqs, spent_reqs, kill_at, pool_rotation_count)`
  - `runs(run_id, target_id, task_kind [fast_strike|map|sweep|graph_mutate|hunt|chain|rebuttal|falsify|jury|variant], resource_class [light_io|browser|heavy_compute], harness, model_id, model_family, chat_id, assigned_hyp_ids_json, status, stall_strikes, retry_count, started_at, ended_at)`
  - `claims(claim_id, target_id, hyp_id, builder_run_id, builder_family, severity_est, cvss_vector, cwe, root_cause_hash, precommitted_bar, repro_cmd, bundle_dir, bundle_sha256, mech_gate_status, mech_gate_json, falsifier_verdict [pass|reject_split|needs_proof], rebuttal_count, jury_json, human_status, human_reason, created_at)`
  - `executive_decisions(decision_id, target_id, run_id, kind [scope_signoff|triage_dispatch|promotion|exit_audit|ask_neon_pivot|ask_neon_promote|ask_neon_policy|brake2_split|upfront_invariants], decided_by [neon|opus48_fallback|operator], action, reason, flow_refs_json, created_at)`
- **Forensic, Hypothesis, Program Twin & Memory Tables (No Duplicate `disclosed_index` — Live HuntDeck API Used Directly):**
  - `observations(flow_id, ts, program_id, target_id, actor_profile, host, url_hash, method, path_shape, status, content_type, body_hash, body_len, body_ref, scope_status, unreliable)`
  - `denials(denial_id, ts, target_id, host, port, hook, reason, detail)`
  - `js_artifacts(artifact_id, target_id, url, bundle_sha256, extracted_routes_json, permissions_json, graphql_ops_json, first_seen, last_seen)`
  - `client_symbols(symbol_id, program_id, bundle_sha, kind [route|graphql_op|zod_schema|feature_flag|perm_guard], symbol_name, ast_hash, raw_ast, first_seen, last_seen)` *(Persistent Program Twin AST index for exact cross-deploy set-diffing)*
  - `endpoint_graph(endpoint_id, program_id, method, path_shape, auth_scheme, required_roles_json, input_schema_json, foreign_key_fields_json, updated_at)` *(Persistent Program Twin endpoint & parameter schema map)*
  - `actor_objects(obj_id, target_id, actor, entity_type, field_name, value, parent_org_id, read_verify_flow_id, canary_token, created_at)` *(Typed entity index powering `hb graph-mutate` Foreign-Key Grafting + Exfil/Mutation Oracles)*
  - `sessions(session_id, target_id, actor_profile, cookies_json, headers_json, jwt_raw, expires_at, updated_at)` *(Disposable hunting test-account store; real Host Chrome/IPC credentials never enter SQLite)*
  - `target_facts(fact_id, program_id, target_id, commit_sha, fact_kind [policy|waf|patched|sibling|architecture|auth], summary, proof_flow_id, superseded_by, created_at)` *(FTS5 indexed; auto-rendered into every run's `<= 50`-line Target Brief header)*
  - `hypotheses(hyp_id, target_id, source [hb_sweep|graph_mutate|unlock_flags|program_twin_diff|recon|watcher|neon_audit], domain_skill, endpoint_or_commit, boundary, title, precommitted_bar, assigned_run_id, status [open|claim_submitted|dead_end], proof_flow_id, code_ref, created_by_model)`
  - `dead_ends(dead_end_id, target_id, signature_hash, surface_class, boundary, proof_flow_id, conditions_tested, created_at)`
  - `model_telemetry(run_id, model_id, model_family, domain, task_kind, tokens_in, tokens_out, duration_sec, outcome [unique|dup|fp|dead_end|stall|refusal], recorded_at)` *(Feeds Phase 4 `workhorse_pool` ranking and optional Phase 4 / v2 Domain-Specialist Model Routing Table via `SpawnAgent`'s per-agent `model?` parameter)*

### 3. Core Contracts (Pointer Envelope, Executive Gate / `Exit Audit`, and Typed `hb ask-neon`)
```json
// Worker -> hackbot Pointer Envelope (<= 150 tokens)
{
  "event": "CLAIM_SUBMITTED | RUN_DONE | STALL_DETECTED",
  "target_id": "tgt_01J...",
  "run_id": "run_01J...",
  "artifact_refs": { "claim_id": "clm_01J...", "closed_hyp_ids": ["hyp_01J..."] },
  "summary": "One factual line naming concrete outcome or blocker.",
  "metrics": { "tokens": 28400, "requests": 24, "hypotheses_closed": "2/2" }
}
```

```json
// hackbot -> Neon Executive Gate & Part A Automatic 0-Claim Exit Audit
{
  "kind": "SCOPE_SIGNOFF | TRIAGE_DISPATCH | EXIT_AUDIT | BRAKE2_SPLIT_ADJUDICATE",
  "target_id": "tgt_01J...",
  "campaign_mode": "signal_bootstrap | bounty_ev",
  "fact_packet": {
    "target_brief_lines": ["..."],
    "freshness_age_hours": 1.4,
    "probed_boundaries": ["/api/v2/orgs/{id}/members"],
    "anomalous_flows": [{ "flow_id": "flw_991", "status": 403, "len": 412, "note": "verbose role field leak" }],
    "dead_ends_summary": [],
    "brake2_dissent": null
  },
  "allowed_actions": [
    "APPROVE_SCOPE_AND_FAST_STRIKE",
    "DISPATCH_CONVEYOR_1X",
    "DISPATCH_RACE_2X",
    "DISPATCH_HYPOTHESIS",
    "PROMOTE_WORKSTREAM",
    "ROTATE_MODEL",
    "CONFIRM_ARCHIVE",
    "UPHOLD_CLAIM",
    "REQUEST_HUNTER_REBUTTAL",
    "CONFIRM_REJECT",
    "ESCALATE_HUMAN"
  ]
}
```

```json
// Part B Typed Worker Mid-Run CLI -> hackbot -> Neon (CLI rejects missing flow_ids / code_refs)
// Command: hb ask-neon --intent pivot --flows flw_101,flw_104 --hyp hyp_01J...
{
  "kind": "WORKER_ASK_NEON",
  "intent": "pivot | promote | policy",
  "target_id": "tgt_01J...",
  "run_id": "run_01J...",
  "hyp_id": "hyp_01J...",
  "evidence": { "flow_ids": ["flw_101", "flw_104"], "code_refs": ["src/auth/rbac.go:88"], "planned_action": null },
  "allowed_verdicts": [
    "TRY_ANGLE(probe_spec)",
    "DROP_HYPOTHESIS(reason)",
    "KEEP_CONVEYOR",
    "PROMOTE_WORKSTREAM(disjoint_split)",
    "ALLOW(constraints)",
    "DENY(reason)"
  ]
}
```

### 4. Security & Privacy Boundaries
- **Pure Capability-Socket Airgap & UDS Mediation:** Stock `bwrap --unshare-net` (`allowedDomains: []`, `allowUnixSockets: ["/run/hackbot/hb.sock"]`) eliminates all direct sandbox egress while enforcing `denyRead` + `denyWrite` on `~/.daemon/ipc-token`, `~/.factory` secrets, raw `0600` `hunt.sqlite*` files, Host Chrome relay, and sibling transcripts. Disposable test-account credentials (`user_a`/`user_b`/`admin`) live in SQLite `sessions` while real personal/platform secrets stay strictly outside `bwrap`. Host `hackbot.gateway` performs all real upstream I/O via `curl_cffi` `chrome131`, preventing `sqlite3` `observations` forgery and rogue outbound packets.
- **Email Isolation & CAPTCHA Policy:** CAPTCHA/anti-bot bypass is never implemented or attempted; CAPTCHA/card/SMS/manual-sales targets auto-drop. Non-CAPTCHA free SaaS self-signup via `hb browse` drives Browser A (`hunt-browser`, `--proxy-server` + `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`) and delegates email-OTP extraction to host-side `hackbot.orchestrator` (`hb otp read --from-domain ...`) reading Host Chrome's Gmail tab—with **a dedicated isolated bounty Gmail profile strongly recommended** over personal primary email and zero Gmail logs in `hunt.sqlite`.
- **No Auto-Submit Invariant:** `hb pack` strips local paths/secrets and triggers `Stage Draft` (`browse handoff`) in Host Chrome only after explicit HQ `AskUser` approval or `/stage` command; external final submit stays human-only.

### 5. Verified Phase 1 `daemon-v2` Implementation Gotchas
1. **Hackbot HQ Serialized Finding Queue (`apps/zgx/src/chat.rs:5825-5943`, `crates/rpc/src/lib.rs:132`, `ask-user.ts:74`):** `show_visual` renders inline outside folded work groups while blocked on `AskUser` (`awaitingInput`). If Finding #2 arrives while Finding #1 sits in `awaitingInput`, `hackbot.orchestrator` checks `get_chat` (`pendingInput`) and serializes Finding #2 in its review queue (or `QueueMessage` with `holdForTurnEnd: true`) rather than steering the blocked turn with `mode: "auto"`.
2. **Droid-Shield Secret Scanner (`execute-cli.ts:784`, `command-hooks.ts:448-497`):** Disable `droidShieldEnabled: false` for unattended Hackbot sessions (or avoid `git commit` inside PoC scratch trees) so synthetic canary JWTs/tokens never stall headless runs on a Droid-Shield confirmation dialog.
3. **`Execute` Interactive Prompt Guard (`execute-cli.ts:416, 1156`):** Droid kills commands whose stdout ends with interactive prompt patterns (`Password:`, `[y/N]`, `> `); every `hb` subcommand must emit pure JSON (`--json`).
4. **`SpawnAgent` Tag Timing (`spawn-agent.ts:197-232`):** Because `spaceId` is stamped once before `core.initializeSession()` and never updated after spawn, `detachSpace: true` must guard `prepareMissionSession`/`getMissionV2SpaceId` (lines `198–202`) and omit `spaceId` from `upsertMissionV2SessionTag` (line `232`).

---

## Testing Decisions

Tests verify external behavior at the highest architectural seams:

1. **Capability-Socket Airgap, `curl_cffi` `chrome131`, Test Session Store & Dual-Paired `browse` Seam (`hackbot.gateway` / `orchestrator`):** Execute inside stock `bwrap --unshare-net` (`allowedDomains: []`, `allowUnixSockets: ["/run/hackbot/hb.sock"]`) verifying: rogue `curl`/socket hits `ENETUNREACH`; `droid daemon` stays on `init_net`; `hackbot.gateway` enforces `Approved Scope` pre-connect, rejects RFC1918/metadata/SNI mismatches (`421`), impersonates Chromium TLS via `curl_cffi` `chrome131`, injects `sessions` actor headers (`--actor user_a`) while `hb pack` scrubs sensitive tokens and local paths on export, `bwrap` `denyRead` blocks `~/.daemon/ipc-token`, `~/.factory`, and Host Chrome relay directly, Browser A (`--proxy-server` + `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`) blocks unapproved DNS/hosts, and host-side `hb otp read` extracts an in-scope OTP/URL with zero `mail.google.com` flows in `observations`.
2. **SQLite `WAL` via `hb.sock`, Program Twins, `hb graph-mutate` & Atomic `Stop`-Hook Seam (`hackbot.store` / `gate` + Hooks):** Stress-test host `hackbot.gateway` + `hackbot.orchestrator` concurrent WAL writes alongside parallel agent `hb.sock` calls with zero `SQLITE_BUSY`; verify `bwrap` blocks direct `open()` / `sqlite3` access to `hunt.sqlite*`; verify Program Twin AST set-diffs detect newly added symbols, `hb js unlock-flags` exposes gated frontend routes, and `hb graph-mutate` catches synthetic foreign-key BOLA via Exfiltration/Mutation Oracles; verify Brake 1 rejects missing `flow_id`, mismatched `file:line`, dirty git diffs, open assigned `hypotheses`, missing Negative Control, bare OAST callbacks, and live HuntDeck/GHSA duplicates.
3. **Verified `daemon-v2` Primitives & Hackbot HQ UX Seam:**
   - Per-session `allowedSkills` isolates hunting runs without affecting regular coding sessions.
   - `hackbot.orchestrator` spawns a detached Conveyor Blind Falsifier via Daemon RPC (`create_chat`) on port **`27690`** (authenticated by mock `~/.daemon/ipc-token`) in `/tmp/hb-falsify-<id>` with `allowedSkills: ["bb-falsify"]` and `droidShieldEnabled: false`; Workstream `SpawnAgent({ isolation: "worktree", detachSpace: true })` creates an isolated git worktree, guards `spawn-agent.ts:198-202`, and omits `spaceId` at line `232`.
   - Hackbot HQ renders active-turn read-only `show_visual` + native `AskUser` `respond_to_input` pills (`Stage Draft` triggers host-side `browse handoff`; `Reject with Reason` records decision), and a second Finding arriving during `awaitingInput` queues via review queue / `QueueMessage(holdForTurnEnd: true)`.
4. **Two-Part `Neon` Supervision, Brake 2 Split & Arch 16 GB + `zram` Seam:** Verify deterministic Intake drops Anti-AI/card/SMS/CAPTCHA/stale targets without calling `Neon`; simulate 0-claim Conveyor Run triggering `Exit Audit`; verify `hb ask-neon` rejects calls missing `flow_id`/`code_ref`; verify Brake 2 `REJECT` routes to `NEON_SPLIT_ADJUDICATE` / `rebuttal` instead of `DEAD_END`; verify `heavy_compute` serializes `semgrep` & `cargo test` under `MemoryMax=8G`.
5. **`S1`/`M2` Experiment A/B Gate & Phase 4 Calibration Seam (LAST):** Run offline `Haiku 5.5` + Matt Pocock `retro` + Droid `eval-hillclimb` against `blindtest-flash/` (`Arc S1` & `M2`) to gate Experiment A (`Neon` up-front invariants) and Experiment B (stateless Flash micro-calls) for zero recall loss, then benchmark 6–10 curated real targets + **3–4 hardened non-vulnerable decoys** (0 decoy FPs allowed) to lock `workhorse_pool`.

---

## Out of Scope

- **No code edits or implementation in this pass** (v4.1 Final specification and architecture deliverables only).
- **Mobile (`bb-mobile`: `jadx`, `frida`) & Native Binary RCE (`bb-native-rce`: `ghidra`, `afl++`, `gdb`, `rea-agents`) deferred to v2 extension packs** (v1 focuses 100% on Web/API/AuthZ/AI-MCP, Client/SPA/Extensions, and White-Box Source/Protocol Diffs on **HackerOne + Bugcrowd**).
- **No CAPTCHA solving or anti-bot bypassing**, and **no manual browser role-recording prompts** (CAPTCHA, credit-card, SMS, and manual enterprise-onboarding walls auto-drop cleanly; free non-CAPTCHA self-signup automates via dual-paired `opencode browse` + `hb otp read`).
- **No opaque handle-substitution credential vault (wire handle re-hydration)** (replaced by simple disposable `sessions` table + `hb pack` export redaction; personal Gmail/H1/Bugcrowd/IPC secrets never enter `bwrap`).
- **No Day-1 guessed Domain-Specialist Model Routing Table** (preserved as a Phase 4 / v2 data-driven upgrade populated from `model_telemetry` winners and dispatched via `SpawnAgent`'s per-agent `model?`).
- **Eliminated `ns-hunt` `netns` / `nftables` / `hb-nsenter` / root `systemd` / `DroidSandboxManager.ts` `--unshare-net` stripping / CLI `mitmproxy` TLS re-termination** (replaced by stock `bwrap --unshare-net` + native `allowUnixSockets: ["/run/hackbot/hb.sock"]` + host `curl_cffi` Gateway).
- **No direct agent filesystem access to `hunt.sqlite*` or Host Chrome relay** (`hb.sock` UDS mediates everything cleanly).
- **No DuckDB or Parquet snapshot export pipeline**, and **no standalone editable Markdown `wiki/*.md` files**.
- **No Droid `ScriptOnly` QuickJS wrapper** (replaced by `DirectOnly` + pure-JSON `hb` CLI + Python `import hb`).
- **No clickable action callbacks inside `show_visual`** (read-only visual cards paired with `AskUser` `respond_to_input` pills and slash commands).
- **No custom `apps/zgx/plugins-builtin/hackbot/` sidebar plugin or Rust Zeron MCP `notify_parent`/`wait_any` changes in v1**.
- **No runtime `Haiku 5.5` pool**, **no human proxy-debugging UI (Caido/Burp)**, **no Day-1 36-cell bandit**, **no cloud VPS**, and **no autonomous external report submission**.

---

## Further Notes — Throttle-First Phased Build Roadmap (`S1`/`M2` Gates & Calibration LAST)

| Phase | Scope | Exit Gate |
| :--- | :--- | :--- |
| **Phase 1 — Arch `zram` Floor, Capability-Socket Airgap, `hb.sock` WAL & 2 Droid Primitives** | Configure 8 GB `zram` + stock `bwrap --unshare-net` (`allowUnixSockets: ["/run/hackbot/hb.sock"]`) + host `hackbot.gateway` (`curl_cffi` `chrome131`) + Test Session Store (`sessions` table + `hb pack` redaction) + `0600` `hunt.sqlite` (`WAL` + Program Twins + `actor_objects` + `target_facts` + `sessions`) behind `hb.sock` + pure-JSON `hb` CLI (`DirectOnly`) + dual-paired `opencode browse` (Browser A `--proxy-server` + `--host-resolver-rules`; Host Chrome `hb otp read` & `browse handoff`) + HuntDeck Docker (`512m`, H1 + Bugcrowd) + 5-min watchers + **2** `daemon-v2` primitives on port `27690` (`allowedSkills`, RPC/Workstream w/ `spawn-agent.ts:197-232` guard + `droidShieldEnabled: false`) | Capability-socket airgap (`ENETUNREACH` inside `bwrap`), `curl_cffi` TLS, `hb.sock` WAL tamper-resistance, Mechanical Gate, Test Session Store/`hb otp read`, and 2 Droid primitive seam tests pass |
| **Phase 2 — Two-Part `Neon` Gate, `hb sweep`, `hb graph-mutate`, 5 v1 Skills & Hackbot HQ** | Wire deterministic pre-filter + `Neon` Gate + `Exit Audit` + typed `hb ask-neon` + Zeron-Droid `Opus 4.8` fallback + Hackbot HQ serialized queue (`holdForTurnEnd: true`) + active-turn `show_visual` + `AskUser` `respond_to_input` pills + Host Chrome `browse handoff` + Arch semaphores (`semgrep` in `heavy_compute`) + `hb sweep`/`hb graph-mutate`/`hb js unlock-flags`/Atomic Hypotheses + 5 v1 skills (w/ `browse recording` & `webmcp`) + Brake 2 Split-on-Reject | Full dry run passes: Fast-Strike → `hb sweep` + `hb graph-mutate` → Atomic Hypotheses (`Stop`-hook gated) → Brake 1 → Brake 2 (`REJECT` → Split rehearsal) → Hackbot HQ card + `AskUser` `browse handoff` stage, plus `Neon` Deep Hunt promotion |
| **Phase 3 — `S1`/`M2` Experiment Validation & Throttled Live Launch (`signal_bootstrap` → `bounty_ev`)** | Test Experiment A (`Neon` up-front invariants) & Experiment B (stateless Flash micro-calls) via A/B against `blindtest-flash/` (`Arc S1` & `M2`) to confirm zero recall loss & real usage; launch `signal_bootstrap` (1 trigger at a time, H1 + Bugcrowd, Medium+ impact) to clear 3 `Resolved` reports (Signal >= 3.0), then flip to `bounty_ev` + 2-family racing | `S1`/`M2` A/B recall verified; Signal >= 3.0 unlocked cleanly with zero `Informative`/`N/A` hits; stable < 12 GB RAM ceiling |
| **Phase 4 (LAST) — Offline Empirical Benchmark Calibration & Continuous Ratchet** | Run offline `Haiku 5.5` transcript mining + Matt Pocock `retro` + Droid `eval-hillclimb` shootout (`blindtest-flash/` Arc `S1`/`M2` + 6–10 curated real targets + 3–4 hardened decoys) across `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, `Opus 4.8`, and `Gemini 4 Neon`, and optionally populate the Phase 4 / v2 Domain-Specialist Model Routing Table from measured `model_telemetry` winners | `workhorse_pool` ranked from real end-to-end data; 0 false positives on hardened decoys; permanent Ratchet regression gate active |
