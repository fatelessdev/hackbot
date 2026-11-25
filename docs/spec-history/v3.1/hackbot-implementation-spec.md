# Hackbot — Implementation Specification (v3 Hardened)

*(Structured strictly per Matt Pocock's `to-spec` template: Problem Statement, Solution, Extensive User Stories, Implementation Decisions with concrete SQLite/JSON contracts and zero brittle code paths, Testing Decisions at highest seams, Out of Scope, and Phased Build Roadmap with Benchmark Calibration LAST.)*

---

## Problem Statement

As a solo security researcher operating on a single local Arch Linux laptop (Ryzen 5 5600H, 16 GB RAM + 8 GB `zram` + 16 GB swap, GTX 1650, \$0 cloud spend) with Daemon/Zeron (`zgx`) and Droid, ad-hoc bug hunting fails in five concrete ways:
1. **2026 Duplicate Decay & Signal Accuracy:** Rival clusters sweep unauthenticated low-friction bugs rapidly—so noisy sprays on a single residential IP risk Cloudflare/WAF bans, while landing `Informative` or `Not Applicable` closures on stale targets tanks HackerOne Signal below 3.0 and locks out gated high-paying bounties.
2. **Codebase & Containment Friction:** Assumptions that mismatch real `daemon-v2` internals (such as `27654` vs. Daemon port `27690`, airgapped `show_visual` callbacks, SRT `--unshare-net` bypassing child `netns`, or single-writer locks across processes) break live runs before hunting even begins.
3. **Weak-Model Coverage Gaps vs. Checkbox Theater:** Fast open-weight workhorses skip classic AuthZ/injection/diff bugs when unguided, yet blocking `Stop` hooks on generic 14-row checklists causes "checkbox theater" (dummy `GET /` requests) while bloated skill sets wreck routing.
4. **Silent False Negatives & Imperfect Supervision:** Weak workhorses quietly exit with 0 Claims when stumped, while naive blind-falsifier kills bury genuine one-shot/race bugs, and naive auth stripping breaks CSRF/JWT/OAuth testing.
5. **Operator Setup & Attention Drain:** Routine scope checks, platform polling, proxy debugging, manual multi-account setup (where non-CAPTCHA self-signup works), and manual report packaging pull the operator away from final finding review.

---

## Solution

Build **one clean Linux-native Python background service (`hackbot`, under `systemd --user`)** backed by **one SQLite `WAL` database (`hunt.sqlite`)** + structured **`target_facts` Briefs**, **self-hosted HuntDeck Docker (`mem_limit: 512m`)**, **5-minute direct watchers**, and **three verified `daemon-v2` Droid primitives** on Daemon Engine IPC port **`27690`**, presenting a zero-debug UX in **Hackbot HQ** via active-turn read-only `show_visual` cards paired with native **`AskUser` (`respond_to_input`)** pills and slash commands:
- **2026 Freshness, Direct Watchers & `signal_bootstrap` → `bounty_ev`:** Catch fresh drops, CT/JS-`ETag` changes, and Git commits fast; run a surgical low-RPS Fast-Strike (< 1–2 RPS w/ `curl_cffi`); land 3 clean `Resolved` HackerOne reports in `signal_bootstrap` (banning Low/Info/accepted-risk noise since `Duplicate` is excluded from Signal while `Informative`/`N/A` tank it), then switch to `bounty_ev`.
- **Two-Part `Gemini 4 Neon` Supervision** (`agy` over Daemon IPC; **`Opus 4.8` via Zeron's Droid harness `custom:claude-plan-opus-4-8`**, utilizing its verified `CLAUDE_CODE_ENTRYPOINT=daemon` relay as fallback / optional 3rd juror): Deterministic Python drops obvious exclusions (< 50 ms); `Neon` handles scope sign-off, routing/promotion, **Part A automatic 0-Claim `Exit Audits`**, and **Part B typed evidence-gated `hb ask-neon`** calls—escalating to you only for genuine high-risk legal ambiguity (**Final Submission** stays strictly human-only).
- **Split Containment, `/run/hackbot/hb.sock`, Handle-Tokenized Vault & Dual-Paired `opencode browse` Relay:** `DroidSandboxManager.ts` adds `networkNamespace: "ns-hunt"`—stripping SRT `--unshare-net`, injecting `10.200.1.1:8080` proxy env, and prefixing `/usr/local/libexec/hb-nsenter` (`mitmproxy` + system-trusted CA + `curl_cffi`), while `bwrap` enforces FS-only isolation (`hunt.sqlite*` owned `0600` by `huntgate` and hidden behind `/run/hackbot/hb.sock`). Handle-tokenized injection (`__VAULT_*__`) + `hb vault inspect` preserve stateful CSRF/JWT/OAuth testing without leaking secrets. Browser A (`hunt-ns` Chromium inside `ns-hunt`) provides agent `hb browse` (`execute`, `snapshot`, `network`, `console`, `recording`, `screenshot_diff`, `webmcp`); Host Chrome on `init_net` (never exposed to agents) lets host-side `hackbot.vault` extract scoped OTPs (`hb vault read-otp`) and trigger Brake 3 `browse handoff` cleanly without opening a `*.google.com` hole in `ns-hunt`. CAPTCHA, credit-card, SMS, and manual enterprise-onboarding walls auto-drop cleanly.
- **`hb sweep` + Atomic Hypotheses + 5 Lean v1 Skills + Split-Safe Brakes:** Deterministic `hb sweep` populates endpoint/commit-scoped `hypotheses`; `DirectOnly` sessions execute **1–3 assigned Hypotheses** (`Stop`-hook enforced) with **5 v1 skills** (`bb-recon`, `bb-web-authz`, `bb-client-browser`, `bb-whitebox-diff`, `bb-falsify`; Mobile & Native RCE deferred to v2). Brake 1 Mechanical Gate precedes Brake 2 Detached Blind Falsifier—where any `REJECT` on a Brake-1-verified Claim triggers a Split/Rebuttal instead of a silent kill. Offline `Haiku 5.5` + `eval-hillclimb` calibration executes **last** as Phase 4.

---

## User Stories

### Intake, 2026 Freshness, Signal Bootstrap & Fast-Strike
1. As an operator, I want self-hosted HuntDeck (Docker, capped at `512m` RAM) to sync HackerOne, Bugcrowd, Intigriti, YesWeHack, Independent programs, and private invites locally without Cloudflare gates, supplemented by direct 5-minute CT-log, JS-manifest `ETag`, and GitHub security-commit watchers on my top pinned programs.
2. As an operator, I want a `signal_bootstrap` Campaign Mode initially targeting responsive HackerOne programs and VDPs (> 90% response efficiency, < 3-day triage) with deterministic Medium+ security impact and `< 72h` diff regressions—explicitly banning Low/Info/accepted-risk noise—so I clear 3 clean `Resolved` reports (Signal >= 3.0) without `Informative`/`N/A` drag or wasted duplicate effort.
3. As an operator, I want a `bounty_ev` Campaign Mode (activated once Signal >= 3.0 is met) that drops \$0 VDPs and optimizes strictly for `P(unique) × Payout`.
4. As an operator, I want deterministic Intake pre-filtering (< 50 ms, 0 LLM tokens) to drop Anti-AI ToS programs, out-of-scope assets, credit-card/SMS/manual enterprise-sales onboarding walls, CAPTCHA/anti-bot gates, low-friction public web > 48–72h without diffs, and barren > 14d 0-resolved assets immediately.
5. As an operator, I want a shared-code sibling detector and Project-Zero Variant Sweeper in `hackbot.intake` so a valid Finding, HuntDeck disclosure, or GHSA advisory scans all approved repos and JS bundles for matching patterns without wasting work on already-disclosed vendor siblings.
6. As an operator, I want every 0–48h drop to enter a low-RPS surgical **Fast-Strike Lane** (JS/sourcemap/OpenAPI/RSC extraction, `ast-grep` security sink deltas, automated non-CAPTCHA self-signup `hb authz-matrix`) immediately ahead of slower exploration, without firing noisy `ffuf` or generic `nuclei` template sprays from my home IP.

### Universal `Neon` Supervision, Automatic `Exit Audit` & Two Runtime Tiers
7. As an operator, I want `Gemini 4 Neon` (`agy` via Daemon IPC) to sign unambiguous **Approved Scope** entries, choose Target dispatch/promotion (`FAST_STRIKE`, `CONVEYOR_1X`, `RACE_2X`, `DEEP_HUNT`, `DROP`), and escalate to me *only* for genuine high-risk legal ambiguity, keeping **Final Submission** unconditionally human-only.
8. As an operator, I want `hackbot` to run an automatic **Part A `Exit Audit`** whenever a Conveyor Run ends with 0 Claims on a fresh or high-EV Target—sending a <= 40-line Exit Digest (`target_facts`, probed boundaries, top anomalous `flow_id`s, `dead_ends`) to `Neon` before archiving so silent Flash misses are caught automatically.
9. As a Conveyor worker, I want a **Part B typed `hb ask-neon`** CLI supporting three evidence-gated intents (`--intent pivot --flows ... --hyp ...`, `--intent promote --flows ... --primitive ...`, `--intent policy --action ...`) rejecting calls without real `flow_id` or `file:line` citations, so `Neon` returns machine-actionable directives instead of vague chat prose.
10. As an operator, I want `Opus 4.8` configured strictly as a fallback / optional 3rd-family diversity juror dispatched through Zeron's Droid harness (`custom:claude-plan-opus-4-8`, NOT Claude Code CLI), using its verified `CLAUDE_CODE_ENTRYPOINT=daemon` normal-rate relay and `isUsingOverage` guard, with `Haiku 5.5` kept completely offline outside live hunting.
11. As an operator, I want 2-family blind portfolio racing (`pool[0]` + `pool[1]` in parallel, blind to each other) triggered strictly on peak windows (< 48h drops, < 24h >= \$5k commits, >= \$10k rich boundaries, or `Neon` order).

### Split Containment, Handle-Tokenized Vault, Dual-Paired `opencode browse` & `hb.sock`
12. As an operator, I want `DroidSandboxManager.ts` configured with per-session `networkNamespace: "ns-hunt"`—stripping SRT `--unshare-net`, injecting `10.200.1.1:8080` proxy env, and prefixing `/usr/local/libexec/hb-nsenter`—so ALL active traffic flows through `mitmproxy` (CA in Arch system trust store so `addFactoryChildCaBundleToEnv` trusts it), blocking out-of-scope hosts, SNI mismatches (421), metadata/RFC1918 IPs, unsafe bursts, and WAF 429s while `curl_cffi` matches Chromium TLS JA3/JA4 and `droid daemon` stays on host `init_net`.
13. As an operator, I want Droid's `bwrap` + `seccomp` sandbox strictly limited to **filesystem isolation** while keeping `hunt.sqlite`, `hunt.sqlite-wal`, and `hunt.sqlite-shm` owned by `huntgate` (`0600`) and hidden (`denyRead` + `denyWrite`) inside `bwrap`, exposing only `/run/hackbot/hb.sock` so agents cannot forge `observations` or mutate `hypotheses` directly via `sqlite3`.
14. As a hunting agent, I want a **Handle-Tokenized Zero-Secret Vault** mapping live credentials to opaque handles (`__VAULT_BEARER_USER_A__`, `__VAULT_CSRF_USER_A__`) re-hydrated by the Gateway in headers, cookies, JSON bodies, or query params, plus `hb vault inspect <handle>` returning decoded non-secret JWT claims/expiry with redacted signatures, so CSRF, rotating SPAs, and JWT/OAuth attacks work cleanly without secret leaks.
15. As an operator wanting zero routine setup and airtight containment, I want **Dual-Paired `opencode browse` (`@opencode/browse`)** separation: Browser A (`hunt-ns` Chromium inside `ns-hunt`) exposed strictly to agents as `hb browse` (`execute`, `snapshot`, `network`, `console`, `recording` screencast PoCs, `screenshot_diff`, `webmcp` `navigator.modelContext` auditing), while Host Chrome on `init_net` (never exposed to agents) lets host-side `hackbot.vault` execute `hb vault read-otp --actor <actor> --from-domain <domain>` against the logged-in Gmail tab (isolated bounty Gmail profile recommended) with zero `*.google.com` hole in `ns-hunt`, auto-dropping CAPTCHA, credit-card, SMS, and manual-sales gates.
16. As an operator, I want impact-gated `interactsh` OAST integrated into `hb`, with bare DNS/HTTP callbacks lacking concrete security impact auto-rejected at Brake 1.
17. As a hunting agent, I want standard **`DirectOnly`** tool execution driving a pure-JSON (`--json`) **`hb` CLI** and direct Python scripts (`import hb` over `/run/hackbot/hb.sock`), querying and reporting state safely with zero QuickJS wrapper errors and zero `Execute` interactive-prompt kill triggers.

### Verified `daemon-v2` Primitives, Hackbot HQ UX & 16 GB Arch Resources
18. As an operator, I want per-session `allowedSkills` persisted in `SessionStore` and passed into every per-session caller of `resolveEffectiveSkills`, isolating Hackbot sessions to 1–4 role skills without touching regular coding sessions.
19. As an operator, I want Conveyor **Blind Falsifiers** spawned by `hackbot.orchestrator` via Daemon Engine RPC (`create_chat`/`initializeSession`) on port **`27690`** (authenticated via `~/.daemon/ipc-token`) inside an empty temp dir (`/tmp/hb-falsify-<claim_id>`) containing only the sanitized Evidence Bundle, while Workstream `SpawnAgent` (`spawn-agent.ts`) invokes worktree creation before `core.initializeSession()`, honors `detachSpace: true` (`spawn-agent.ts:197-232` tag guard omitting `spaceId` + isolated `cwd` + `denyRead`), sets `droidShieldEnabled: false`, and enforces `maxDelegationDepth` & `allowedTools`.
20. As an operator inside Zeron (`zgx`) who never wants to debug HTTP logs or lose buttons in an airgapped sandbox, I want **Hackbot HQ** notifications to trigger an HQ agent turn rendering **read-only `show_visual` Review Cards** immediately paired with **native `AskUser` 1-click decision pills (`respond_to_input`)** and `/stage` / `/reject` / `/more-proof` / `/promote` / `/panic` / `/status` slash commands, serializing new arrivals via review queue or `QueueMessage(holdForTurnEnd: true)` when already `awaitingInput`, and triggering host-side `browse handoff` on `Stage Draft`.
21. As an operator, I want Conveyor Runs to archive cleanly via `Exit Audit` / `Dead End` without sidebar clutter, while `Neon`-promoted Deep Hunts launch a live Droid **Workstream + Ledger** pre-seeded with `target_facts`, `hypotheses`, and `dead_ends`, delegating 1–3 specialists across strictly disjoint surfaces.
22. As an operator on Arch Linux (16 GB RAM + **8 GB `zram`** + 16 GB swap), I want `hackbot` to enforce `light_io` (3–4, including `ast-grep`/`ripgrep`), `browser` (2 shared tabs), and `heavy_compute` (strictly 1, holding `semgrep`, `cargo test`, `pytest`, Docker repros under `systemd` `MemoryHigh=6G`, `MemoryMax=8G`, `CPUQuota=75%`), preventing OOM kills or swap thrashing.

### `hb sweep`, Atomic Hypotheses, 5 v1 Skills, Split-Safe Brakes & Calibration LAST
23. As a hunting agent, I want `hb` to auto-render a <= 50-line dated, commit- and `flow_id`-cited **`target_facts` Brief** at session start (writable via `hb fact add`), eliminating standalone Markdown wiki drift.
24. As a hunting agent, I want Layer A (`hb sweep`, 0 LLM turns) to populate concrete anomaly rows into `hypotheses` and assign **1–3 endpoint- or commit-scoped Hypotheses** per Conveyor Run, with Droid's `Stop` Hook requiring endpoint-matched `proof_flow_id` or `file:line` closure rather than generic 14-row checkbox theater.
25. As a hunting agent, I want **5 lean Matt-Pocock-style v1 runtime skills** (`bb-recon`, `bb-web-authz`, `bb-client-browser`, `bb-whitebox-diff` w/ `security-review-guidelines` hook for `deep-security-review`, and `bb-falsify`) plus Tight 2-second Loop + Negative Control + Low→High Chain Pass discipline—cleanly deferring Mobile & Native RCE to v2 extension packs.
26. As an operator, I want every Claim checked by **Brake 1** (zero-token Mechanical Gate: Approved Scope, SHA-256, `hunt.sqlite` `flow_id`s, pinned code citations, pristine-copy diff, assigned Hypothesis closure, Negative Control, non-bare OAST proof, live HuntDeck + GHSA dup check) and **Brake 2** (Detached Opposite-Family Blind Falsifier), where **any `REJECT` on a Brake-1-passing Claim routes to a Split / 1-turn Rebuttal / `Neon` adjudication** instead of silently dying in `dead_ends`.
27. As an operator, I want Phase 4 **Final-Stage Calibration** (`Haiku 5.5` transcript mining + Matt Pocock `retro` + Droid `eval-hillclimb` on `blindtest-flash/` + curated real targets + **3–4 hardened non-vulnerable decoys**) executed last on the finished pipeline to rank `workhorse_pool` empirically with zero decoy false positives.

---

## Implementation Decisions

### 1. Modules & Ownership Boundaries
- **`hackbot` (ONE Python package under `systemd --user` on Arch Linux, `huntgate` UID):**
  - `hackbot.gateway` + `hackbot.vault`: Persistent `ns-hunt` `netns`/`nftables` `mitmproxy` 12.x Gateway (`10.200.1.1:8080`, ~450 LOC) with system-trusted CA, `curl_cffi` TLS impersonation, < 1–2 RPS jittered rate/WAF breakers, `/panic` socket teardown, Handle-Tokenized Vault (`__VAULT_*__` wire re-hydration + non-secret JWT/cookie `inspect`), `hb.sock` UDS mediation for `hb browse` (`hunt-ns` Chromium inside `ns-hunt`), and host-side `hackbot.vault` OTP extraction (`hb vault read-otp --from-domain ...`) via Host Chrome outside `ns-hunt`.
  - `hackbot.store`: Single SQLite `WAL` store (**`hunt.sqlite`**: `pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma busy_timeout=5000;` w/ FTS5 + JSONB) owned `0600` by `huntgate`, hidden from `bwrap`, and exposed cleanly to sandboxed agents via `/run/hackbot/hb.sock` with server-enforced `run_id` scoping and read-only `observations`, plus structured **`target_facts` Brief** renderer (<= 50 lines).
  - `hackbot.intake`: Self-hosted HuntDeck (`512m` cap) delta/webhook + live `/api/v1/disclosed` & `/api/v1/match` client + direct 5-minute CT/JS-`ETag`/GitHub watchers + deterministic hard pre-filter + Shared-Code Dedup + Project-Zero Variant Sweeper.
  - `hackbot.orchestrator`: Async event loop (`asyncio`) talking to Daemon Engine IPC (`ZERON_IPC_PORT`, default **`27690`**, configurable fallback `27654` for upstream Zeron, via `~/.daemon/ipc-token`), driving semaphores (`light_io`, `browser`, `heavy_compute` + `systemd` cgroup slice), `Neon` Executive Gate (w/ Zeron-Droid `Opus 4.8` fallback), 0-Claim `Exit Audits`, typed `hb ask-neon` bridge, RPC spawning for Conveyor Falsifiers (`/tmp/hb-falsify-<claim_id>`), `launch_workstream` for Deep Hunts, Hackbot HQ turns (active-turn read-only `show_visual` + `AskUser` `respond_to_input` + serialized queue / `QueueMessage(holdForTurnEnd: true)` when `awaitingInput`), and Brake 3 `Stage Draft` + host `browse handoff`.
  - `hackbot.gate` + `hackbot.pack`: Zero-token Mechanical Gate library + `hb sweep` deterministic probe runner + deterministic submission packager (`hb pack`).
  - `hackbot.hb`: Unified pure-JSON (`--json`) CLI & importable Python helper (`import hb` over `/run/hackbot/hb.sock`) invoked in **`DirectOnly`** mode via `Execute`.
- **`daemon-v2` (3 Surgical Primitives):**
  1. Per-session `allowedSkills` persisted in `SessionStore` via `initializeSession` and threaded through `resolveEffectiveSkills.ts:43` consumers.
  2. Dual spawning: RPC `create_chat`/`initializeSession` for standalone Conveyor sessions (since `SpawnAgent` at `spawn-agent.ts:319,408` enforces `Orchestrator`-only), plus Workstream `spawn-agent.ts` extended with `model`, `reasoningEffort`, `allowedSkills`, `isolation` (creating git worktrees *before* `core.initializeSession()`, fixing `spawn-agent.ts:210-212`), `detachSpace` (guarding `prepareMissionSession`/`getMissionV2SpaceId` at `spawn-agent.ts:197-202` and omitting `spaceId` in `upsertMissionV2SessionTag` at line `232`, plus isolated `cwd` and `denyRead` on parent transcripts), `droidShieldEnabled: false`, and harness `maxDelegationDepth`/`allowedTools`.
  3. Local Arch Linux wiring for `context-store`, `Ledger`, per-session `networkNamespace?: string` (`"ns-hunt"`) in `DroidSandboxManager.ts` (stripping `--unshare-net`, prefixing `/usr/local/libexec/hb-nsenter`, returning `10.200.1.1:8080` in `getProxyEnv()`), FS-only `bwrap`, and Hackbot `PreToolUse`/`PostToolUse`/`Stop` Hooks.
- **`hackbot-skills` (5 Lean v1 Runtime Skills):** `bb-recon`, `bb-web-authz`, `bb-client-browser`, `bb-whitebox-diff` (w/ `security-review-guidelines` hook), and `bb-falsify`. Offline improvement uses Matt Pocock `retro` + `writing-for-agents` + Droid `eval-hillclimb`. *(Mobile `bb-mobile` and Native RCE `bb-native-rce` deferred cleanly to v2 packs.)*

### 2. Unified `hunt.sqlite` (`WAL` + FTS5 + JSONB) Schema
- **Pipeline Tables:**
  - `programs(program_id, platform, handle, huntdeck_etag, anti_ai_verdict, auth_gate_type [none|email_otp|blocked_captcha_sms_card], shared_code_family, required_headers_json, payout_ceiling_usd, approved_scope_hash, approved_by [neon|operator], status, updated_at)`
  - `targets(target_id, program_id, campaign_mode [signal_bootstrap|bounty_ev], freshness_tier [zero_hour|friction_2_14d|diff_0h], exec_mode [fast_strike|conveyor_1x|conveyor_2x|deep_hunt], workstream_session_id, status, ev_score, structural_flags_json, budget_reqs, spent_reqs, kill_at, pool_rotation_count)`
  - `runs(run_id, target_id, task_kind [fast_strike|map|sweep|hunt|chain|rebuttal|falsify|jury|variant], resource_class [light_io|browser|heavy_compute], harness, model_id, model_family, chat_id, assigned_hyp_ids_json, status, stall_strikes, retry_count, started_at, ended_at)`
  - `claims(claim_id, target_id, hyp_id, builder_run_id, builder_family, severity_est, cvss_vector, cwe, root_cause_hash, precommitted_bar, repro_cmd, bundle_dir, bundle_sha256, mech_gate_status, mech_gate_json, falsifier_verdict [pass|reject_split|needs_proof], rebuttal_count, jury_json, human_status, human_reason, created_at)`
  - `executive_decisions(decision_id, target_id, run_id, kind [scope_signoff|triage_dispatch|promotion|exit_audit|ask_neon_pivot|ask_neon_promote|ask_neon_policy|brake2_split], decided_by [neon|opus48_fallback|operator], action, reason, flow_refs_json, created_at)`
- **Forensic, Hypothesis & Memory Tables (No Duplicate `disclosed_index` — Live HuntDeck API Used Directly):**
  - `observations(flow_id, ts, program_id, target_id, actor_profile, host, url_hash, method, path_shape, status, content_type, body_hash, body_len, body_ref, scope_status, unreliable)`
  - `denials(denial_id, ts, target_id, host, port, hook, reason, detail)`
  - `js_artifacts(artifact_id, target_id, url, bundle_sha256, extracted_routes_json, permissions_json, graphql_ops_json, first_seen, last_seen)`
  - `target_facts(fact_id, program_id, target_id, commit_sha, fact_kind [policy|waf|patched|sibling|architecture|auth], summary, proof_flow_id, superseded_by, created_at)` *(FTS5 indexed; auto-rendered into every run's `<= 50`-line Target Brief header)*
  - `hypotheses(hyp_id, target_id, source [hb_sweep|recon|watcher|neon_audit], domain_skill, endpoint_or_commit, boundary, title, precommitted_bar, assigned_run_id, status [open|claim_submitted|dead_end], proof_flow_id, code_ref, created_by_model)`
  - `dead_ends(dead_end_id, target_id, signature_hash, surface_class, boundary, proof_flow_id, conditions_tested, created_at)`
  - `model_telemetry(run_id, model_id, model_family, domain, task_kind, tokens_in, tokens_out, duration_sec, outcome [unique|dup|fp|dead_end|stall|refusal], recorded_at)`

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
- **Split OS Containment & UDS Mediation:** `hackbot.gateway`, Vault, `mitmproxy`, and `hunt.sqlite` (`hunt.sqlite`, `-wal`, `-shm`, owned `0600`) run under dedicated `huntgate` UID outside `bwrap`. Hunting agents run inside FS-only `bwrap` + `hb-nsenter` (`networkNamespace: "ns-hunt"`, stripping SRT `--unshare-net`), with `denyRead` + `denyWrite` on Vault keys, `~/.factory` secrets, raw `hunt.sqlite*` files, Host Chrome relay, and sibling transcripts; only `/run/hackbot/hb.sock` is bind-mounted into `bwrap`, preventing `sqlite3` `observations` forgery.
- **Email Isolation & CAPTCHA Policy:** CAPTCHA/anti-bot bypass is never implemented or attempted; CAPTCHA/card/SMS/manual-sales targets auto-drop. Non-CAPTCHA free SaaS self-signup via `hb browse` runs Browser A (`hunt-ns`) in `ns-hunt` and delegates email-OTP extraction to host-side `hackbot.vault` (`hb vault read-otp --from-domain ...`) reading the host browser's Gmail tab—with **a dedicated isolated bounty Gmail profile strongly recommended** over personal primary email, zero `*.google.com` allowlist hole in `ns-hunt`, and zero Gmail logs in `hunt.sqlite`.
- **No Auto-Submit Invariant:** `hb pack` strips local paths/secrets and triggers `Stage Draft` (`browse handoff`) in Host Chrome only after explicit HQ `AskUser` approval or `/stage` command; external final submit stays human-only.

### 5. Verified Phase 1 `daemon-v2` Implementation Gotchas
1. **Hackbot HQ Serialized Finding Queue (`apps/zgx/src/chat.rs:5825-5943`, `crates/rpc/src/lib.rs:132`, `ask-user.ts:74`):** `show_visual` renders inline outside folded work groups while blocked on `AskUser` (`awaitingInput`). If Finding #2 arrives while Finding #1 sits in `awaitingInput`, `hackbot.orchestrator` checks `get_chat` (`pendingInput`) and serializes Finding #2 in its review queue (or `QueueMessage` with `holdForTurnEnd: true`) rather than steering the blocked turn with `mode: "auto"`.
2. **Droid-Shield Secret Scanner (`execute-cli.ts:784`, `command-hooks.ts:448-497`):** Disable `droidShieldEnabled: false` for unattended Hackbot sessions (or avoid `git commit` inside PoC scratch trees) so synthetic canary JWTs/tokens never stall headless runs on a Droid-Shield confirmation dialog.
3. **`Execute` Interactive Prompt Guard (`execute-cli.ts:416, 1156`):** Droid kills commands whose stdout ends with interactive prompt patterns (`Password:`, `[y/N]`, `> `); every `hb` subcommand must emit pure JSON (`--json`).
4. **`SpawnAgent` Tag Timing (`spawn-agent.ts:197-232`):** Because `spaceId` is stamped once before `core.initializeSession()` and never updated after spawn, `detachSpace: true` must guard `prepareMissionSession`/`getMissionV2SpaceId` (lines `198–202`) and omit `spaceId` from `upsertMissionV2SessionTag` (line `232`).

---

## Testing Decisions

Tests verify external behavior at the highest architectural seams:

1. **Split Containment (`hb-nsenter`), `curl_cffi`, Handle-Vault & Dual-Paired `browse` Seam (`hackbot.gateway` / `vault`):** Drive live HTTP/TLS/CONNECT traffic inside `ns-hunt` with `networkNamespace: "ns-hunt"` active verifying: `droid daemon` stays on `init_net`, `--unshare-net` is stripped, SRT does *not* bypass `ns-hunt` (`10.200.1.1:8080`), out-of-scope hosts drop pre-SYN, SNI/Host mismatches return `421`, RFC1918/metadata IPs fail closed, `addFactoryChildCaBundleToEnv` trusts system `mitmproxy` CA, `__VAULT_BEARER_USER_A__` / `__VAULT_CSRF_USER_A__` handles re-hydrate cleanly while `hb vault inspect` redacts signatures, agents inside `bwrap` cannot reach Host Chrome relay directly, and host-side `hb vault read-otp` extracts an in-scope OTP/URL with zero `mail.google.com` flows logged in `observations`.
2. **SQLite `WAL` via `hb.sock`, Tamper Prevention & Atomic `Stop`-Hook Seam (`hackbot.store` / `gate` + Hooks):** Stress-test host `mitmproxy` concurrent WAL writes + parallel agent `hb` UDS calls over `/run/hackbot/hb.sock` with zero `SQLITE_BUSY` errors; verify `bwrap` blocks direct `open()` / `sqlite3` reads or writes against `hunt.sqlite`, `-wal`, and `-shm`; verify Brake 1 rejects missing `flow_id`, mismatched `file:line`, dirty git diffs, open assigned `hypotheses` (blocking dummy `GET /` closure in `Stop` Hook), missing Negative Control, bare OAST callbacks, and live HuntDeck/GHSA duplicates.
3. **Verified `daemon-v2` Primitives & Hackbot HQ UX Seam:**
   - Per-session `allowedSkills` isolates hunting runs without affecting regular coding sessions.
   - `hackbot.orchestrator` spawns a detached Conveyor Blind Falsifier via Daemon RPC (`create_chat`) on port **`27690`** (authenticated by mock `~/.daemon/ipc-token`) in `/tmp/hb-falsify-<id>` with `allowedSkills: ["bb-falsify"]` and `droidShieldEnabled: false`; Workstream `SpawnAgent({ isolation: "worktree", detachSpace: true })` creates an isolated git worktree, guards `spawn-agent.ts:198-202`, and omits `spaceId` at line `232`.
   - Hackbot HQ renders active-turn read-only `show_visual` + native `AskUser` `respond_to_input` pills (`Stage Draft` triggers host-side `browse handoff`; `Reject with Reason` records decision), and a second Finding arriving during `awaitingInput` queues via review queue / `QueueMessage(holdForTurnEnd: true)` rather than clobbering the active prompt.
4. **Two-Part `Neon` Supervision, Brake 2 Split & Arch 16 GB + `zram` Seam:** Verify deterministic Intake drops Anti-AI/card/SMS/CAPTCHA/stale targets without calling `Neon`; simulate a 0-claim Conveyor Run triggering automatic `Exit Audit`; verify `hb ask-neon` rejects calls missing `flow_id`/`code_ref`; verify Brake 2 `REJECT` on a Brake-1-passing Claim transitions to `NEON_SPLIT_ADJUDICATE` / `rebuttal` rather than `DEAD_END`; verify `heavy_compute` serializes `semgrep` & `cargo test` under `MemoryMax=8G`.
5. **Final-Stage Offline Benchmark & Decoy Seam (Phase 4 LAST):** Run `Haiku 5.5` + Matt Pocock `retro` + Droid `eval-hillclimb` across the finished end-to-end pipeline against `blindtest-flash/` (Arc S1/M2) + 6–10 curated real targets + **3–4 hardened non-vulnerable decoys** (any Claim passing Brakes 1–2 on a decoy fails the release gate).

---

## Out of Scope

- **No code edits or implementation in this pass** (v3.1 specification and architecture deliverables only).
- **Mobile (`bb-mobile`: `jadx`, `frida`) & Native Binary RCE (`bb-native-rce`: `ghidra`, `afl++`, `gdb`, `rea-agents`) deferred to v2 extension packs** (v1 focuses 100% on Web/API/AuthZ/AI-MCP, Client/SPA/Extensions, and White-Box Source/Protocol Diffs).
- **No CAPTCHA solving or anti-bot bypassing**, and **no manual browser role-recording prompts** (CAPTCHA, credit-card, SMS, and manual enterprise-onboarding walls auto-drop cleanly; free non-CAPTCHA self-signup automates via dual-paired `opencode browse` + `hb vault read-otp`).
- **No `*.google.com` allowlist hole inside `ns-hunt`** and **no direct agent filesystem access to `hunt.sqlite*` or Host Chrome relay** (`hb.sock` UDS mediates everything cleanly).
- **No DuckDB or Parquet snapshot export pipeline** (replaced by single `huntgate`-owned SQLite `WAL` `hunt.sqlite` behind `/run/hackbot/hb.sock` + `target_facts` Brief).
- **No standalone editable Markdown `wiki/*.md` files** (replaced by SQLite `target_facts` auto-rendered Briefs).
- **No Droid `ScriptOnly` QuickJS wrapper** (replaced by `DirectOnly` + pure-JSON `hb` CLI + Python `import hb` scripts).
- **No clickable action callbacks inside `show_visual`** (read-only visual cards paired with native `AskUser` `respond_to_input` pills and slash commands).
- **No custom `apps/zgx/plugins-builtin/hackbot/` sidebar plugin or Rust Zeron MCP `notify_parent`/`wait_any` changes in v1**.
- **No runtime `Haiku 5.5` pool**, **no human proxy-debugging UI (Caido/Burp)**, **no Day-1 36-cell bandit**, **no cloud VPS**, and **no autonomous external report submission**.

---

## Further Notes — Throttle-First Phased Build Roadmap (Benchmark Calibration LAST)

| Phase | Scope | Exit Gate |
| :--- | :--- | :--- |
| **Phase 1 — Arch `zram` Floor, Split `hb-nsenter` Containment, `hb.sock` WAL & 3 Droid Primitives** | Configure 8 GB `zram` + `ns-hunt` NetNS/Gateway (`10.200.1.1:8080`, `curl_cffi`, system-trusted CA) + Handle-Tokenized Vault (`__VAULT_*__`, `hb vault inspect`) + `huntgate` `0600` `hunt.sqlite` (`WAL` + `target_facts`) behind `/run/hackbot/hb.sock` + pure-JSON `hb` CLI (`DirectOnly`) + dual-paired `opencode browse` (`hunt-ns` via `hb browse` + Host Chrome via `hb vault read-otp` & `browse handoff`) + HuntDeck Docker (`512m`) + direct 5-min watchers + 3 `daemon-v2` primitives on port `27690` (`networkNamespace` `hb-nsenter`, `spawn-agent.ts:197-232` guard, `droidShieldEnabled: false`) | Containment (`droid daemon` on `init_net`), `hb.sock` WAL concurrency & tamper-resistance, Mechanical Gate, Vault handle/`read-otp`, and all 3 Droid primitive seam tests pass |
| **Phase 2 — Two-Part `Neon` Gate, `hb sweep`, 5 v1 Skills & Hackbot HQ** | Wire deterministic pre-filter + `Neon` Gate + `Exit Audit` + typed `hb ask-neon` + Zeron-Droid `Opus 4.8` fallback + Hackbot HQ serialized queue (`holdForTurnEnd: true`) + active-turn `show_visual` + `AskUser` `respond_to_input` pills + Host Chrome `browse handoff` + Arch semaphores (`semgrep` in `heavy_compute`) + `hb sweep`/Atomic Hypotheses + 5 v1 skills (w/ `browse recording` & `webmcp`) + Brake 2 Split-on-Reject | Full dry run passes: Surgical Fast-Strike → `hb sweep` → Atomic Hypotheses (`Stop`-hook gated) → Brake 1 → Brake 2 (including `REJECT` → Split rehearsal) → Hackbot HQ card + `AskUser` `browse handoff` stage, plus `Neon` Deep Hunt promotion |
| **Phase 3 — Throttled Live Launch (`signal_bootstrap` → `bounty_ev`)** | Launch `signal_bootstrap` with 1 trigger at a time (responsive programs/VDPs, Medium+ deterministic impact, `< 72h` diff priority) to lock 3 clean `Resolved` reports (Signal >= 3.0); flip to `bounty_ev` and enable 2-family racing on < 48h drops + Variant Sweeper | Signal >= 3.0 unlocked cleanly with zero `Informative`/`N/A` hits; stable < 12 GB RAM ceiling under real load |
| **Phase 4 (LAST) — Offline Empirical Benchmark Calibration & Continuous Ratchet** | Run offline `Haiku 5.5` transcript mining + Matt Pocock `retro` + Droid `eval-hillclimb` shootout (`blindtest-flash/` Arc S1/M2 + 6–10 curated real targets + 3–4 hardened decoys) across `DeepSeek V4.1 Flash`, `MiMo V2.6 Flash`, `Muse Spark 1.3`, `Opus 4.8`, and `Gemini 4 Neon` | `workhorse_pool` ranked from real end-to-end data; 0 false positives on hardened decoys; permanent Ratchet regression gate active |
