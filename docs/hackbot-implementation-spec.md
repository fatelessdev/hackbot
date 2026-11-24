# Hackbot — Implementation Specification (v5.1 Final — Frozen)

*(Structured strictly per Matt Pocock's `to-spec` template: Problem Statement, Solution, Extensive User Stories, Implementation Decisions with concrete 7-table SQLite/JSON contracts and zero brittle code paths, Testing Decisions at highest seams, Out of Scope, and Phased Build Roadmap with Role-Agnostic Build First, Phase 1 `Arc S1/M2` Gate, and Single-Model Conveyor Eval #2 vs. Eval #1 Comparison LAST.)*

---

## Problem Statement

As a solo security researcher operating on one laptop (building ~90% first on Windows, then cutting over to barebones Arch Linux with Ryzen 5 5600H, 16 GB RAM + 8 GB `zram` + 16 GB swap, GTX 1650, \$0 cloud spend) with Daemon/Zeron (`zgx`) and Droid, ad-hoc and unguided hunting fail in five concrete ways:
1. **Wide-Context Skimming & Developer-Comment Anchoring:** As measured on our `Arc (S1, M2)` blind eval (`0/2` across 5 unguided High models), dumping ~1,200 files at once without focused slicing, bug-bounty rules, comment-skeptic framing, bidirectional dataflow checks, or local executable tests induces shallow config/version-diff reports while critical bugs (`S1`, `M2`) sit right beneath confident developer safety comments.
2. **2026 Signup Walls & HackerOne Signal Math:** ~75% of closed black-box SaaS targets erect CAPTCHAs, SMS/card gates, or WAF bans from one residential IP, while `Informative` (`0`) and `Not Applicable` (`-5`) closures mathematically tank HackerOne Signal below 3.0.
3. **Codebase Containment & Workstream Leaks:** Droid's built-in `DroidSandboxManager` `allowedDomains: []` still prepends 23 `DEFAULT_FACTORY_DOMAINS` + injects SRT proxies (`60s` hangs instead of kernel `ENETUNREACH`) and mutates the process-wide `SandboxService` singleton in `droid daemon`; meanwhile, `workstream_launch.rs` drops per-chat autonomy and `DROID_SESSION_OPTION`, and `restrictToolIds: []` fails open.
4. **Orchestration, Auth Recovery & Blind-Spot Risks:** Without a persisted `runs` SQLite table, `hackbot.gateway` lacks O(1) crash-safe `HB_CAP_TOKEN` validation/recovery; dropping all post-run checks when shallow noise fails Brake 1 leaves Conveyor blind to automatic Workstream promotion; dropping every deterministic captured-flow ID swap wastes free IDOR sweeps; and letting `Neon` verify its own or High/Critical claims invites same-family blind spots.
5. **Premature Specialization Risk:** Hardcoding permanent model roles (`scout`/`prover`/drops) from an unguided static eval locks stereotypes before testing candidate models one at a time inside the real finished Hackbot setup.

---

## Solution

Build **one cross-platform Python user service (`hackbot`)**—developed and validated ~90% on Windows (`HB_URL=http://127.0.0.1:27777`), then switched to barebones Arch Linux (`HB_URL=unix:///run/hackbot/hb.sock` + direct 15-line `bwrap --unshare-net` worker wrapper + `8 GB zram`) for Phase 3+ live hunting—paired with **1 tiny targeted Rust fix in `daemon-v2` (`workstream_launch.rs:94-113`)**:
- **OSS / Hybrid Priority, Pure-Python `intake.py` First (HuntDeck Returns Phase 3) & Flat `var/twins/`:** Run `intake.py` (`bounty-targets-data` deltas, public H1/Bugcrowd scopes, GHSA, 5-min CT/JS-`ETag`/Git watchers; `0 MB` Docker RAM in Phases 1–2), bringing **HuntDeck Docker (`512m`) back in Phase 3** when private invites and full `/api/v1/disclosed` dedup matter. Store sorted flat manifests in `var/twins/<program>/*.txt`, prioritize **OSS / Hybrid H1+Bugcrowd targets**, clear 3 clean `Resolved` reports in `signal_bootstrap` (Signal >= 3.0), then flip to `bounty_ev`.
- **`hb slice`, Hybrid FK Grafting (`hb sweep` Captured-Flow ID Swap + LLM `hb replay --set`), Kept Workstreams & `Post-Run Neon Review`:** Partition targets via **`hb slice`** (500–2,500 LOC / 3–10 file trust-boundary and destructive state-mutation slices with bidirectional checks, comment-skeptic falsification, bug-bounty rules, upstream-pin guardrails, and executable Tight Loops). Run `hb sweep` (`hb authz-matrix`, a lean ~60-line **deterministic captured-flow ID swap** swapping `UserA`'s `observations.entities_json` IDs into `UserB`'s already-valid captured writes when fields match cleanly at 0 LLM turns, `hb js unlock-flags`, `ast-grep` sink deltas) plus LLM-driven **`hb replay <flow_id> --actor user_b --set json.path=val`**. Whenever a fresh/high-value Conveyor run ends with **0 claims passing Brake 1**, trigger lightweight automatic **`Post-Run Neon Review`** (`PROMOTE_WORKSTREAM | DISPATCH_SLICE | ARCHIVE`) so rich targets promote cleanly into **kept Droid Workstreams (`Ledger` + `Shared Folders` + `SpawnAgent`)**.
- **Direct `bwrap` Airgap, `HB_URL` + `runs.cap_token_hash`, Test Session Store & Trusted Host Chrome CDP (`@opencode/browse`):** Fix Droid's 23-domain/singleton sandbox leak with a direct 15-line `bwrap --unshare-net` Arch launcher (Windows dev uses `127.0.0.1:27777` + `HB_CAP_TOKEN`). Host `hackbot.gateway` validates tokens in O(1) via `runs`, dials natively via `curl_cffi` `chrome131` (falling back to Browser A on `cf_clearance` drift), and logs to **7-table `hunt.sqlite` (`WAL`) + `var/logs/events.jsonl`**. Browser A (`hunt-browser`) isolates untrusted browsing; **Browser B (Host Chrome via CDP, trusted host helper ONLY — never hunting agents)** drives adaptive H1/Bugcrowd `Stage Draft` (`browse handoff`) and scoped `hb otp read` (with optional headless `imaplib`).
- **Opposite-Frontier-Family Clean-Room Falsifier → Read-Only GFM Finding Chats → Single-Model Conveyor Eval #2 LAST:** **`Opus 4.8`** falsifies High/Critical claims AND any `Neon`-authored claim; **`Neon`** falsifies workhorse Low/Medium claims (`STAGE`, `REJECT`, or 1 optional `NEEDS_CLARIFICATION`), opening dedicated non-blocking **Read-Only GFM Finding Chats**. Build the full basic Hackbot first (`Arc S1/M2` gate in Phase 1), then run **Eval #2 one candidate model at a time solo in Conveyor mode** and compare side-by-side against **Eval #1** before deciding per-model roles in Phase 4.

---

## User Stories

### OSS / Hybrid Intake, Flat Program Twins & Phase 3 HuntDeck
1. As an operator building ~90% on Windows first without Docker WSL2 overhead, I want pure-Python **`intake.py`** polling `bounty-targets-data`, public H1/Bugcrowd scopes, GHSA, and direct 5-min watchers (`0 MB` Docker RAM in Phases 1–2), and bringing back **self-hosted HuntDeck Docker (`512m`) in Phase 3** when private invites and full historical `/api/v1/disclosed` dedup are needed.
2. As an operator on one residential IP (< 1–2 RPS) with zero CAPTCHA/SMS/card bypass, I want **Open-Source / Source-Available / Hybrid H1+Bugcrowd programs** prioritized first so agents run fast local `cargo test` / `go test` / `pytest` / Docker Tight Loops and land 3 clean `Resolved` reports in `signal_bootstrap` (Signal >= 3.0) before `bounty_ev` drops \$0 programs.
3. As an operator, I want canonical sorted text manifests (**`var/twins/<program>/routes.txt`, `graphql_ops.txt`, `flags.txt`, `sinks.txt`**) diffed by exact line set-difference (`new_lines - old_lines`), avoiding SQLite AST bloat and JS minifier churn.
4. As an operator, I want deterministic Intake filtering (< 50 ms, 0 LLM turns) to drop anti-AI ToS, out-of-scope assets, CAPTCHA/card/SMS/manual-sales walls, and stale surfaces, plus Variant Sweeps across sibling repos.

### Cross-Platform `HB_URL`, `runs` Auth, Direct `bwrap` Airgap & Host Chrome CDP
5. As an operator building 90% on Windows and deploying to Arch Linux before Phase 3, I want `hackbot.gateway` reachable via **`HB_URL`** (`http://127.0.0.1:27777` Win; `unix:///run/hackbot/hb.sock` Arch) authenticated per run by **`HB_CAP_TOKEN`** resolved in O(1) via **`runs.cap_token_hash`** (restricting Falsifier tokens to `runs.scoped_claim_id` and recovering interrupted runs cleanly across restarts).
6. As an operator on Arch Linux, I want Hackbot workers wrapped directly in a **15-line `bwrap --unshare-net` launcher** (bypassing `DroidSandboxManager`'s 23 `DEFAULT_FACTORY_DOMAINS` + `HTTP_PROXY` 60s hangs and `SandboxService` singleton leak) so rogue `curl`/sockets fail immediately (`ENETUNREACH`), `0600` `hunt.sqlite*` / `~/.daemon/ipc-token` / `~/.factory` / sibling transcripts stay hidden, and regular `zgx` coding sessions work undisturbed.
7. As an operator, I want host `hackbot.gateway` to dial upstream natively via **`curl_cffi` `chrome131`** (routing `cf_clearance` drift through Browser A `hb browse execute`), enforce `< 1–2 RPS` jittered caps and WAF/429 breakers, inject disposable `sessions` actors (`user_a`/`user_b`/`admin`), and scrub exports via `hb pack`.
8. As an operator, I want **Browser A (`hunt-browser`)** isolated (`--proxy-server` + `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`) for agent `hb browse`, while **Browser B (Host Chrome via CDP `@opencode/browse`)** is driven **only by the trusted host helper agent** (zero hunting-agent access) for adaptive **`Stage Draft` (`browse handoff`)** and scoped **`hb otp read`** (with optional headless `imaplib`), keeping final **Submit** strictly human-only.

### `hb slice`, Hybrid FK Grafting, `Post-Run Neon Review`, Kept Workstreams & Solo-Conveyor Eval #2
9. As an operator, I want **`hb slice`** + `Neon` to partition complex targets into **500–2,500 LOC (3–10 file)** slices around trust boundaries (bidirectional dataflow checks) and destructive state transitions (backward-slicing internal fault/restart callers), embedding bug-bounty rules, comment-skeptic falsification, upstream-pin guardrails, and executable Tight Loops.
10. As an operator, I want `hb sweep` to run **captured-flow ID swaps (~60 lines at 0 LLM turns)** across matching `observations.entities_json` fields on already-valid `UserB` captured write flows (`hb authz-matrix`, `soft404`, CORS, `hb js unlock-flags`), while hunting agents use **`hb replay <flow_id> --actor user_b --set json.path=val`** on harder nested writes and close stuck slices cleanly via `hb hyp close --status blocked`.
11. As an operator, I want automatic **`Post-Run Neon Review`** whenever a fresh/high-value Conveyor run ends with **0 claims passing Brake 1** so `Neon` can order `PROMOTE_WORKSTREAM`, `DISPATCH_SLICE`, or `ARCHIVE`—driving our **kept Droid Workstreams (`Deep Hunt` w/ `Ledger` + `Shared Folders` + `SpawnAgent`)**, unlocked via `workstream_launch.rs:94-113` alongside exact internal `*-cli` `restrictToolIds` (never fail-open `[]`!), external stall monitoring, and Arch **`DROID_EXECUTABLE` + `lsof`**.
12. As an operator, I want Brake 1 followed by **1-Step Opposite-Frontier-Family Clean-Room Falsifier** (**`Opus 4.8`** verifying High/Critical claims AND any claim authored by `Neon`; **`Neon`** verifying workhorse Low/Medium claims), outputting `STAGE`, `REJECT(ratchet_note)`, or 1 optional `NEEDS_CLARIFICATION(question)` turn into non-blocking **Read-Only GFM Finding Chats** on port `27690`.
13. As an operator, I want the **full basic role-agnostic Hackbot built first** (`Arc S1/M2` gate in Phase 1 on Windows), then in Phase 4 run **Single-Model Conveyor Eval #2** (each candidate model run **one at a time solo in Conveyor mode** with all skills & tools active and zero per-model role config), **comparing Eval #2 directly against Eval #1** before assigning any model roles!

---

## Implementation Decisions

### 1. Modules & Ownership Boundaries
- **`hackbot` (ONE Cross-Platform Python Package — Windows Dev → Arch `systemd --user`):**
  - `hackbot.gateway`: Listens on `HB_URL` (`http://127.0.0.1:27777` Win; `unix:///run/hackbot/hb.sock` Arch), authenticates **`HB_CAP_TOKEN`** in O(1) via `runs.cap_token_hash` (enforcing read/replay-only `scoped_claim_id` isolation for Clean-Room Falsifiers), enforces `Approved Scope`, blocks RFC1918/metadata/SNI mismatches and WAF 429 bursts, dials via `curl_cffi` `chrome131` (Browser A fallback on `cf_clearance` drift), injects `sessions` actors, indexes `entities_json` on captured flows, and mediates Browser A (`hunt-browser`).
  - `hackbot.store`: Host-side **7-table `hunt.sqlite` (`WAL`)** + FTS5 + JSONB (`0600` host dir hidden from Arch `bwrap`), append-only **`var/logs/events.jsonl`**, auto-rendered `<= 50`-line `Target Brief`, and disk **`var/twins/<program>/*.txt`** line manifests.
  - `hackbot.intake`: Pure-Python `intake.py` poller (`bounty-targets-data`, public H1/Bugcrowd feeds, GHSA, 5-min CT/JS-`ETag`/Git watchers) in Phases 1–2 prioritizing OSS/Hybrid targets, adding self-hosted **HuntDeck Docker (`512m`) in Phase 3** (`/api/v1/disclosed`, `/api/v1/match`, private invites), computing `var/twins/` line diffs, filtering blockers (< 50 ms), and running Variant Sweeps.
  - `hackbot.slicer`: Deterministic + `Neon` **`hb slice`** extractor generating 500–2,500 LOC trust-boundary & destructive-state slices with bidirectional checks, comment-skeptic instructions, upstream-pin guardrails, bug-bounty rules, and Tight-Loop hints.
  - `hackbot.orchestrator`: Async loop on `ZERON_IPC_PORT` (`27690`, `~/.daemon/ipc-token`) managing semaphores (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`), external stall detection, direct 15-line `bwrap --unshare-net` launch on Arch, Conveyor RPC (`create_chat` + `DROID_SESSION_OPTION`), **Post-Run Neon Review** (`0` Brake-1-passing claims), **Kept Droid Workstream launches (`launch_workstream` w/ `Ledger` + `Shared Folders` + `SpawnAgent`)**, opposite-family 1-step Clean-Room Falsifier (`Opus 4.8` / `Neon`) + optional 1-turn `NEEDS_CLARIFICATION`, **Read-Only GFM Finding Chats**, and trusted Host Chrome CDP helpers (`Stage Draft` `browse handoff` + `hb otp read` / optional headless `imaplib`).
  - `hackbot.gate` + `hackbot.pack`: Zero-token Brake 1 Mechanical Gate, `hb sweep` (w/ ~60-line **captured-flow ID swap**, `hb authz-matrix`, `hb js unlock-flags`), and redacting `hb pack`.
  - `hackbot.hb`: Unified `--json` CLI & `import hb` client over `HB_URL` + `HB_CAP_TOKEN`, including `hb replay <flow_id> --actor user_b --set json.path=val` under `DirectOnly`.
- **`daemon-v2` (TypeScript Primitives ALREADY Present + ONE Small Rust Fix):**
  - Already implemented: `resolveEffectiveSkills.ts:43-64` (`allowedSkills`), `spawn-agent.ts:96-395` (`AgentLaunchOptions`), `crates/harness/src/droid/session.rs:553-561` (`DROID_SESSION_OPTION`).
  - **Only 1 Code Edit Required:** Patch `crates/harness/src/droid/workstream_launch.rs:94-113` so `launch_workstream` reads per-chat `autonomyLevel` from `launch.config` and forwards `DROID_SESSION_OPTION` (`allowedSkills`, `droidShieldEnabled: false`, explicit internal `*-cli` `restrictToolIds`).
- **`hackbot-skills` (5 Lean v1 Runtime Skills):** `bb-recon`, `bb-web-authz`, `bb-client-browser`, **`bb-whitebox`** (enforcing `hb slice`, bidirectional dataflow, comment-skeptic lens, upstream-pin guardrails, and executable local tests), and **`bb-falsify`**. (Mobile & Native RCE deferred to v2.)

### 2. Lean 7-Table `hunt.sqlite` (`WAL` + FTS5 + JSONB) + Sidecar Logs/Twins
- **7 Canonical SQLite Tables (`hunt.sqlite`):**
  1. `targets(target_id, platform [hackerone|bugcrowd|oss], handle, scope_json, scope_hash, campaign_mode [signal_bootstrap|bounty_ev], freshness_tier, exec_mode [fast_strike|conveyor|deep_hunt], workstream_session_id, approved_by, status, ev_score, budget_reqs, spent_reqs, kill_at, updated_at)`
  2. **`runs(run_id, target_id, task_kind, resource_class, harness, model_id, model_family, chat_id, assigned_hyp_ids_json, cap_token_hash, token_scope [hunter|falsifier], scoped_claim_id, status, stall_strikes, started_at, ended_at)`** *(O(1) crash-safe `HB_CAP_TOKEN` auth, strict Falsifier `<claim_id>` containment, and reboot chat recovery)*
  3. `sessions(session_id, target_id, actor_profile [user_a|user_b|admin], cookies_json, headers_json, jwt_raw, expires_at, updated_at)`
  4. `observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status, unreliable)` *(points to `var/flows/<flow_id>.json`; `entities_json` powers both `hb sweep`'s ~60-line deterministic ID swap and LLM `hb replay --set`)*
  5. `facts(fact_id, target_id, commit_sha, fact_kind [policy|waf|patched|sibling|architecture|auth], summary, proof_flow_id, superseded_by, created_at)` *(FTS5 indexed → auto-rendered `<= 50`-line Target Brief)*
  6. `hypotheses(hyp_id, target_id, source [slice|sweep|sweep_id_swap|twin_diff|recon|watcher|post_run_review], domain_skill, endpoint_or_commit, boundary, title, slice_spec_json, precommitted_bar, assigned_run_id, status [queued|running|claimed|dead_end|blocked], blocker_reason, proof_flow_id, code_ref, updated_at)`
  7. `claims(claim_id, target_id, hyp_id, builder_run_id, builder_family, authored_by [workhorse|neon], severity_est, cvss_vector, cwe, root_cause_hash, precommitted_bar, repro_cmd, neg_control_cmd, bundle_dir, bundle_sha256, mech_gate_status, mech_gate_json, falsifier_model, falsifier_verdict [pending|needs_clarification|stage|reject], clarification_q, clarification_a, ratchet_note, finding_chat_id, human_status, human_reason, created_at)`
- **Sidecar Files (`0` SQLite Bloat):**
  - `var/logs/events.jsonl` — append-only run metrics, `model_telemetry` (feeding Phase 4 Eval #2 vs. Eval #1 analysis), scope denials, and `Neon` routing decisions.
  - `var/twins/<program>/{routes,graphql_ops,flags,sinks}.txt` — sorted canonical flat manifests diffed cleanly by line subtraction (`new_lines - old_lines`).

### 3. Core Contracts (`Pointer Envelope`, `hb slice`, `POST_RUN_REVIEW`, and `Clean-Room Falsifier`)
```json
// Worker -> hackbot Pointer Envelope (<= 150 tokens)
{
  "event": "CLAIM_SUBMITTED | RUN_DONE | BLOCKED_HYPOTHESIS",
  "target_id": "tgt_01J...",
  "run_id": "run_01J...",
  "artifact_refs": { "claim_id": "clm_01J...", "closed_hyp_ids": ["hyp_01J..."] },
  "summary": "One factual line naming concrete outcome or honest blocker.",
  "metrics": { "tokens": 24100, "requests": 19, "hypotheses_closed": "2/2" }
}
```

```json
// hb slice Output Contract -> hypotheses.slice_spec_json
{
  "slice_id": "slc_01J...",
  "target_id": "tgt_01J...",
  "slice_kind": "trust_boundary | destructive_state",
  "files": ["internal/enclave/service/enclave/initrunner.go", "internal/enclave/provider/awskms/awskms.go"],
  "loc_count": 780,
  "bidirectional_checks": [
    "Trace attacker-controlled req.KmsKeyArns on BOTH ExistingKey (decrypt) AND GenerateNew (wrap/attest)"
  ],
  "comment_skeptic_targets": [
    { "ref": "enclave.go:149", "claim": "host and enclave share trust boundary", "falsify": "check host key-extraction via attacker KMS ARN" }
  ],
  "upstream_pin_exclusions": ["Do not report malachite-v0.8.0 issues fixed in pinned malachite unless active dependency"],
  "tight_loop_cmd": "go test ./internal/enclave/... -run TestInitialize..."
}
```

```json
// Automatic Lightweight Post-Run Neon Review (Triggered ONLY when 0 Claims Pass Brake 1)
{
  "kind": "POST_RUN_REVIEW",
  "target_id": "tgt_01J...",
  "run_id": "run_01J...",
  "brake1_passed_claims": 0,
  "rejected_noise_claims": 2,
  "fact_digest": {
    "target_brief_lines": ["..."],
    "probed_boundaries": ["/api/v2/orgs/{id}/webhooks"],
    "anomalous_flows": [{ "flow_id": "flw_991", "status": 403, "len": 412, "note": "verbose internal role leak" }],
    "dead_or_blocked": ["hyp_01J... (dead_end)"]
  },
  "allowed_actions": ["PROMOTE_WORKSTREAM", "DISPATCH_SLICE", "ARCHIVE"]
}
```

```json
// Brake 2 Opposite-Frontier-Family Clean-Room Falsifier Verdict
// Policy: verifier_model MUST be opus-4-8 if severity in (high, critical) OR authored_by == neon; else gemini-4-neon
{
  "kind": "CLEAN_ROOM_FALSIFY",
  "claim_id": "clm_01J...",
  "verifier_model": "opus-4-8 | gemini-4-neon",
  "verdict": "STAGE | REJECT | NEEDS_CLARIFICATION",
  "executed_repro": true,
  "executed_neg_control": true,
  "judged_by_patch": "Required minimum fix...",
  "question_for_hunter": null,
  "ratchet_note": null
}
```

### 4. Security & Privacy Boundaries
- **Cross-Platform Auth & Direct `bwrap` Airgap (`HB_URL` + `HB_CAP_TOKEN` + `runs`):** All agent HTTP, browser, and DB actions transact over `HB_URL` (`http://127.0.0.1:27777` Win; `unix:///run/hackbot/hb.sock` Arch) authenticated per run by `HB_CAP_TOKEN` (`runs.cap_token_hash`). On Arch, Hackbot's 15-line `bwrap --unshare-net` launcher strips `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`, mounts `/run/hackbot/hb.sock` + worker `cwd`, and hides host `0600` `hunt.sqlite*`, `~/.daemon/ipc-token`, `~/.factory`, Host Chrome CDP socket/profile, and sibling transcripts.
- **Trusted Host Chrome CDP Isolation:** Hunting agents access only Browser A (`hunt-browser` via `hb browse`); **never** Host Chrome. Only trusted host-side helper automation drives Browser B (Host Chrome via `@opencode/browse` CDP) for `/stage` `Stage Draft` (`browse handoff`) and scoped `hb otp read` (dedicated bounty Gmail profile recommended; optional headless `imaplib` supported). CAPTCHA/card/SMS/manual-sales targets auto-drop; external submit stays strictly human-only.

### 5. Verified `daemon-v2` Implementation Gotchas (Mandatory Constraints)
1. **Workstream Autonomy & Option Forwarding (`crates/harness/src/droid/workstream_launch.rs:94-113`):** Patch `launch_workstream` to read `autonomyLevel` from `launch.config` instead of global defaults and pass `DROID_SESSION_OPTION` (`allowedSkills`, `droidShieldEnabled`, `restrictToolIds`), unlocking kept Droid Workstreams cleanly alongside already-present `resolveEffectiveSkills.ts:43-64`, `spawn-agent.ts:96-395`, and `session.rs:553-561`.
2. **Droid `DroidSandboxManager` 23-Domain Leak & `SandboxService` Singleton (`DroidSandboxManager.ts:70-97, 803-817, 1279-1286`, `SandboxPermissionPrompt.ts:673`, `entrypoints/daemon/run.ts:628-638`):** Never enable strict `allowedDomains: []` globally in `droid daemon`; use Hackbot's direct 15-line `bwrap --unshare-net` launcher on Arch so rogue sockets fail immediately (`ENETUNREACH`) instead of hitting SRT's 23-domain proxy / 60s hang or breaking normal `zgx` chats.
3. **Internal `*-cli` `restrictToolIds` & Empty-List Fail-Open (`streamingJsonRpcExecRunner.ts:3618`, `@factory/droid-core/tools/definitions/cli/*`):** Passing `restrictToolIds: []` allows **ALL tools**. Always pass explicit internal IDs (`read-cli`, `execute-cli`, `grep_tool_cli`, `glob-search-cli`, `ls-cli`, `create-cli`, `edit-cli`; omit `task-cli` unless delegation is desired).
4. **Droid-Shield & Interactive Prompt Guard (`execute-cli.ts:416, 784-790, 1156-1165`):** Set `droidShieldEnabled: false` so canary payloads never stall on secret-scanner prompts, and ensure every `hb` command outputs pure JSON (`--json`).
5. **Arch Linux Cutover & `cf_clearance` (`apps/zgx/src/daemon_identity.rs:88-90`, `crates/harness/src/droid/daemon_process.rs:46`):** Export `DROID_EXECUTABLE` in `systemd --user`, install `lsof` (`pacman -S lsof`), and route `cf_clearance`-protected fetches through Browser A `hb browse execute` when rolling Arch Chromium drifts past `curl_cffi` `chrome131`.

---

## Testing Decisions

Tests verify external behavior at highest architectural seams:

1. **Cross-Platform `HB_URL`, `runs.cap_token_hash`, Direct `bwrap` Airgap & Gateway Seam (`gateway` / `store`):** Verify Windows (`http://127.0.0.1:27777`) and Arch (`unix:///run/hackbot/hb.sock` inside direct `bwrap --unshare-net`) enforce O(1) `HB_CAP_TOKEN` isolation via `runs` (Clean-Room Falsifier token rejected outside `scoped_claim_id`, active runs recovered on restart), rogue `curl`/socket hits immediate `ENETUNREACH` while regular `zgx` coding sessions remain online, `Approved Scope` + RFC1918/metadata/SNI (`421`) blocks work, `curl_cffi` `chrome131` (and Browser A fallback) works, **7-table** `hunt.sqlite` `WAL` + `events.jsonl` + flat `var/twins/*.txt` handle concurrent writes cleanly, and `hb pack` scrubs test credentials/paths.
2. **Windows Phase 1 `Arc (S1, M2)` Blind Recall Gate (`slicer` + Role-Agnostic Loop):** Before implementing live web/intake wrappers, run the role-agnostic Hackbot core (`hb slice` + `bb-whitebox` + executable Tight Loops) against blinded `.git`-free `Arc` copies on Windows and verify deterministic rediscovery of `S1`/`M2` (`>= 1/2`, target `2/2`) with zero upstream `malachite-v0.8.0` FPs.
3. **`hb sweep` Captured-Flow ID Swap, LLM `hb replay --set`, Kept Workstreams & Tool Isolation Seam:** Verify `hb sweep`'s ~60-line deterministic captured-flow ID swap flags cross-tenant write ID matches at 0 LLM turns while `hb replay --actor user_b --set` handles complex nested mutations; verify `Stop` accepts `claimed`, `dead_end`, or `blocked`; verify patched `workstream_launch.rs:94-113` launches `Deep Hunt` Workstreams (`Ledger` + `Shared Folders` + `SpawnAgent`) honoring per-chat autonomy, `allowedSkills`, `droidShieldEnabled: false`, and explicit `*-cli` `restrictToolIds`.
4. **Brake 1 → `Post-Run Neon Review` → Opposite-Family Clean-Room Falsifier → Finding Chat & Host Chrome CDP Seam:** Verify Brake 1 rejects unverified claims; verify 0 Brake-1-passing claims triggers `POST_RUN_REVIEW` (`PROMOTE_WORKSTREAM | DISPATCH_SLICE | ARCHIVE`); verify `Opus 4.8` runs on High/Critical and `Neon`-authored claims while `Neon` runs on workhorse Low/Medium claims with optional 1-turn `NEEDS_CLARIFICATION`; verify Read-Only GFM Finding Chat opens and `/stage` invokes trusted Host Chrome CDP `Stage Draft` (`browse handoff`) + `hb otp read` with zero hunting-agent access to Host Chrome.
5. **Phase 4 Single-Model Conveyor Eval #2 vs. Eval #1 Seam (LAST):** Test **each candidate model ONE AT A TIME solo in Conveyor mode** inside the finished Hackbot harness (all 5 skills, all tools, `hb slice`, `hb sweep`, `hb replay --set`, Brake 1, zero per-model role config) across `Arc (S1, M2)` + curated real targets + **3–4 hardened decoys** (`0` decoy FPs allowed), and compare **Eval #2 side-by-side against Eval #1** before locking model roles and specialized routing.

---

## Out of Scope

- **No code/deploy edits during this spec update** (specs only in artifacts and `BB/hackbot/docs/`; Phase 1 coding waits for explicit user start).
- **No premature per-model role config before Eval #2 vs. Eval #1 comparison** (build full role-agnostic Hackbot first across Phases 1–3; specialize in Phase 4 only after solo-model Conveyor Eval #2).
- **No Mobile (`bb-mobile`: `jadx`/`frida`) or Native Binary RCE (`bb-native-rce`: `ghidra`/`afl++`/`gdb`/`rea-agents`) in v1** (deferred cleanly to v2 extension packs).
- **No CAPTCHA bypass or manual browser setup prompts** (CAPTCHA/card/SMS/manual-sales targets auto-drop cleanly).
- **No Luau `show_visual` visual cards or blocking HQ `AskUser` review queues** (replaced by dedicated non-blocking Read-Only GFM Finding Chats).
- **No 0-turn JSON schema-guessing mutator engines, 5-state Brake 2 appeal courtrooms, or mid-run worker advisor CLIs** (replaced by ~60-line captured-flow ID swap + LLM `hb replay --set`, `Post-Run Neon Review` on 0 Brake-1 passes, and 1-step opposite-family Clean-Room Falsifier).
- **No 16-table SQLite schema, raw minified-JS AST DB tables, single-writer columnar analytical DBs, or standalone editable `wiki/*.md` files** (collapsed cleanly to 7 SQLite tables + `events.jsonl` + flat `var/twins/*.txt`).
- **No HuntDeck Docker (`512m`) during Phases 1–2 Windows development** (pure-Python `intake.py` first; HuntDeck Docker returns in Phase 3 for private invites & full `/api/v1/disclosed` dedup).
- **No global Droid `DroidSandboxManager` lockdown** (direct 15-line `bwrap --unshare-net` launcher on Arch protects normal `zgx` coding sessions).
- **No autonomous external report submission** (Human clicks **Submit** after Host Chrome CDP `Stage Draft`).

---

## Phased Build Roadmap (Full Hackbot First → Phase 1 `S1`/`M2` Gate → Phase 3 Arch + HuntDeck → Solo-Conveyor Eval #2 LAST)

| Phase | Scope | Exit Gate |
| :--- | :--- | :--- |
| **Phase 1 — Windows Cross-Platform Core, `hb slice` & `Arc (S1, M2)` Blind Recall Gate** | Update/implement `hackbot` Python core on Windows (`gateway` on `http://127.0.0.1:27777` + `HB_CAP_TOKEN`, **7-table** `hunt.sqlite` `WAL` w/ `runs` + `events.jsonl` + flat `var/twins/`), `hb` CLI, Mechanical Gate, **`hb slice`**, **`bb-whitebox`**, and role-agnostic Conveyor RPC runner (`DirectOnly`, explicit `*-cli` `restrictToolIds`, `droidShieldEnabled: false`) | Core unit/gateway seam tests pass; blinded Hackbot core rediscovers **`Arc (S1, M2)`** on Windows (`>= 1/2`, target `2/2`, `0` `v0.8.0` FPs) |
| **Phase 2 — Full Role-Agnostic Pipeline (`Post-Run Neon Review`, `hb sweep` ID Swap, Kept Workstreams, CDP `Stage Draft`)** | Add pure-Python `intake.py` (OSS/Hybrid H1+Bugcrowd priority + 5-min watchers), `hb sweep` (~60-line **captured-flow ID swap** + `hb authz-matrix` + `hb js unlock-flags`) + LLM `hb replay --set` (`entities_json`), external stall monitor, Browser A (`hunt-browser`), trusted Host Chrome CDP (`Stage Draft` `browse handoff` + `hb otp read` w/ optional headless `imaplib`), automatic **`Post-Run Neon Review` (0 Brake-1-passing claims)**, opposite-family 1-step Clean-Room Falsifier (`Opus 4.8` / `Neon` + max 1 `NEEDS_CLARIFICATION`), Read-Only GFM Finding Chats, and **1 small Rust patch in `workstream_launch.rs:94-113` keeping Droid Workstreams (`Deep Hunt`)** | Full Windows E2E rehearsal passes: `intake.py` → `hb slice` → `hb sweep` (ID swap) + `hb replay --set` → Brake 1 → `Post-Run Neon Review` & Deep Hunt Workstream → opposite-family Clean-Room Falsifier → Finding Chat → `/stage` Host Chrome CDP `browse handoff` |
| **Phase 3 — Barebones Arch Cutover, HuntDeck Docker (`512m`) & Throttled Live Hunting (`signal_bootstrap` → `bounty_ev`)** | Install barebones Arch Linux + **8 GB `zram`** + `systemd` `heavy_compute` slice + export `DROID_EXECUTABLE` + install `lsof` + switch `HB_URL` to `unix:///run/hackbot/hb.sock` w/ direct **15-line `bwrap --unshare-net`** launcher + bring back **HuntDeck Docker (`512m`)** for private invites & full `/api/v1/disclosed` dedup; clear 3 clean `Resolved` OSS/Hybrid H1 reports (`signal_bootstrap`, Signal >= 3.0), then flip to `bounty_ev` | Direct `bwrap` airgap + HuntDeck pass with `zgx` coding chats unaffected; H1 Signal >= 3.0 unlocked cleanly with zero `Informative`/`N/A` hits; RAM steady < 12 GB |
| **Phase 4 (LAST) — Single-Model Conveyor Eval #2 vs. Eval #1 Comparison & Model Specialization** | Run offline `eval-hillclimb` + `Haiku 5.5` transcript mining + Matt Pocock `retro` **inside the complete finished Hackbot** testing **each candidate model (`DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo-V2.6-Flash`) ONE AT A TIME solo in Conveyor mode** (with full skills/tools and zero per-model role config) across `Arc (S1, M2)` + curated real targets + **3–4 hardened decoys**; **compare Eval #2 directly against Eval #1** first, then finalize specialized roles (`scout`/`prover`/specialist/drop) & populate **Domain-Specialist Model Routing Table** (`SpawnAgent` `model?`) | Solo-Conveyor Eval #2 vs. Eval #1 complete; 0 decoy FPs; specialized routing & permanent Ratchets locked from measured apples-to-apples data |
