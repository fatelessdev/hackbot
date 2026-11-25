# Hackbot — Implementation Specification (v5 Final — Frozen)

*(Structured strictly per Matt Pocock's `to-spec` template: Problem Statement, Solution, Extensive User Stories, Implementation Decisions with concrete SQLite/JSON contracts and zero brittle code paths, Testing Decisions at highest seams, Out of Scope, and Phased Build Roadmap with Role-Agnostic First, Phase 1 `Arc S1/M2` Recall Gate, and Phase 4 Eval #2 Specialization LAST.)*

---

## Problem Statement

As a solo security researcher operating on one laptop (building ~90% first on Windows, then cutting over to barebones Arch Linux with Ryzen 5 5600H, 16 GB RAM + 8 GB `zram` + 16 GB swap, GTX 1650, \$0 cloud spend) with Daemon/Zeron (`zgx`) and Droid, ad-hoc and unguided hunting fail in five concrete ways:
1. **Wide-Context Skimming & Developer-Comment Anchoring:** As measured on our `Arc (S1, M2)` blind eval (`0/2` across 5 unguided High models), dumping ~1,200 files at once without focused slicing, explicit bug-bounty rules, comment-skeptic framing, bidirectional dataflow checks, or local executable test harnesses induces shallow config/version-diff reports while critical bugs (`S1`, `M2`) sit right beneath confident developer safety comments.
2. **2026 Signup Walls & HackerOne Signal Math:** ~75% of closed black-box SaaS targets erect CAPTCHAs, SMS/card gates, or WAF bans from one residential IP, while `Informative` (`0`) and `Not Applicable` (`-5`) closures mathematically tank HackerOne Signal below 3.0.
3. **Codebase Containment & Workstream Leaks:** Relying on Droid's built-in `DroidSandboxManager` `allowedDomains: []` still prepends 23 `DEFAULT_FACTORY_DOMAINS` + injects SRT proxies (`60s` hangs instead of kernel `ENETUNREACH`) and mutates the process-wide `SandboxService` singleton in `droid daemon`; meanwhile, `workstream_launch.rs` drops per-chat autonomy and `DROID_SESSION_OPTION`, and `restrictToolIds: []` fails open.
4. **Orchestration & Schema Bloat:** Maintaining a 16-table SQLite DB, Day-1 HuntDeck Docker (`512m`–`2 GB` WSL2 RAM), raw minified-JS AST DB tables, 0-turn JSON schema fuzzers, and a 5-state weak-falsifier appellate courtroom slows Phase 1 iteration without raising discovery recall.
5. **Premature Specialization Risk:** Hardcoding permanent model roles (`scout`/`prover`/drops) from an unguided, zero-tool static eval locks stereotypes before testing candidate models inside the real Hackbot harness.

---

## Solution

Build **one cross-platform Python user service (`hackbot`)**—developed and validated ~90% on Windows (`HB_URL=http://127.0.0.1:27777`), then switched seamlessly to barebones Arch Linux (`HB_URL=unix:///run/hackbot/hb.sock` + direct 15-line `bwrap --unshare-net` worker wrapper + `8 GB zram`) for Phase 3+ live hunting—paired with **1 tiny targeted Rust fix in `daemon-v2` (`workstream_launch.rs:94-113`)**:
- **Open-Source / Hybrid Priority, Pure-Python `intake.py` & Flat `var/twins/`:** Run lightweight `intake.py` (`bounty-targets-data` deltas, public H1/Bugcrowd scopes, GHSA, and 5-minute CT/JS-`ETag`/Git watchers; `0 MB` Docker RAM in Phases 1–2, deferring optional HuntDeck Docker to Phase 3+), store canonical disk manifests in `var/twins/<program>/*.txt` (immune to minifier symbol churn), prioritize **OSS / Hybrid HackerOne + Bugcrowd targets**, clear 3 clean `Resolved` reports in `signal_bootstrap` (Signal >= 3.0), then flip to `bounty_ev`.
- **Model-Agnostic `hb slice`, `hb sweep`, LLM `hb replay --set` & Role-Agnostic First:** Partition targets via **`hb slice`** (500–2,500 LOC / 3–10 file trust-boundary and destructive state-mutation slices with bidirectional checks, comment-skeptic falsification, bug-bounty rules, upstream-pin guardrails, and executable Tight Loops). Run `hb sweep` (`hb authz-matrix`, `hb js unlock-flags`, `ast-grep` sink deltas) indexing IDs into `observations.entities_json` so hunting agents execute semantic Foreign-Key Grafting via **`hb replay <flow_id> --actor user_b --set json.path=val`**. Keep `workhorse_pool` strictly **role-agnostic** in Phases 1–3, prove **`Arc (S1, M2)` recall in Phase 1 on Windows**, keep **Droid Workstreams (`Ledger` + `Shared Folders` + `SpawnAgent`)** for promoted Deep Hunts alongside Conveyor RPC runs, and run **Eval #2 inside finished Hackbot in Phase 4** before specializing model roles.
- **Direct `bwrap` Airgap, `HB_URL` + `HB_CAP_TOKEN`, Test Session Store & Trusted Host Chrome CDP (`@opencode/browse`):** Fix Droid's 23-domain/singleton sandbox leak by wrapping Arch worker processes directly in a 15-line `bwrap --unshare-net` launcher (Windows dev uses loopback `127.0.0.1:27777` + `HB_CAP_TOKEN`). Host `hackbot.gateway` enforces `Approved Scope`, attaches disposable `sessions` actors, dials natively via `curl_cffi` `chrome131` (falling back to Browser A `hb browse execute` on `cf_clearance` Chromium UA/JA4 drift), and logs to **6-table `hunt.sqlite` (`WAL`) + `var/logs/events.jsonl`**. Browser A (`hunt-browser`) isolates untrusted browsing; **Browser B (Host Chrome via CDP, trusted host helper agent ONLY — never hunting agents)** drives adaptive H1/Bugcrowd `Stage Draft` (`browse handoff`) and host-only `hb otp read` (with optional `imaplib` headless option).
- **Single-Step Frontier Clean-Room Falsifier → Read-Only GFM Finding Chats:** Collapse Brake 2 to **1 Clean-Room Falsifier** (`Gemini 4 Neon`, or `Opus 4.8` on High/Critical) outputting `STAGE`, `REJECT(ratchet_note)`, or at most one optional `NEEDS_CLARIFICATION(question)` turn. Surface verified Findings in dedicated non-blocking **Read-Only GFM Finding Chats** on Daemon port `27690`, preserving human-only final submission.

---

## User Stories

### OSS / Hybrid Intake, Flat Program Twins & Freshness
1. As an operator building ~90% on Windows first without wasting WSL2 RAM on Docker, I want pure-Python **`intake.py`** polling `bounty-targets-data`, public H1/Bugcrowd scopes, GHSA, and direct 5-minute CT/JS-`ETag`/Git watchers (`0 MB` Docker RAM in Phases 1–2; HuntDeck Docker optional in Phase 3+).
2. As an operator on one residential IP (< 1–2 RPS) with zero CAPTCHA solving, zero SMS, and zero card walls, I want **Open-Source / Source-Available / Hybrid H1+Bugcrowd programs** prioritized first so agents run fast local `cargo test` / `go test` / `pytest` / Docker Tight Loops and land 3 clean `Resolved` reports in `signal_bootstrap` (Signal >= 3.0) before `bounty_ev` drops \$0 programs.
3. As an operator, I want canonical sorted text manifests (**`var/twins/<program>/routes.txt`, `graphql_ops.txt`, `flags.txt`, `sinks.txt`**) diffed by exact line set-difference (`new_lines - old_lines`), avoiding SQLite AST table bloat and JS minifier churn.
4. As an operator, I want deterministic Intake filtering (< 50 ms, 0 LLM turns) to drop anti-AI ToS, out-of-scope assets, CAPTCHA/card/SMS/manual-sales walls, and stale low-friction surfaces, plus Variant Sweeps across sibling repos.

### Cross-Platform `HB_URL`, Direct `bwrap` Airgap & Dual-Paired Chrome CDP
5. As an operator building 90% on Windows and deploying to barebones Arch Linux before Phase 3, I want `hackbot.gateway` reachable via **`HB_URL`** (`http://127.0.0.1:27777` on Windows; `unix:///run/hackbot/hb.sock` on Arch) authenticated per run by **`HB_CAP_TOKEN`** bearer headers (where Clean-Room Falsifiers receive a strictly read/replay-only token scoped to `<claim_id>`).
6. As an operator on Arch Linux, I want Hackbot workers wrapped directly inside a **15-line `bwrap --unshare-net` launcher** (bypassing `DroidSandboxManager`'s 23 `DEFAULT_FACTORY_DOMAINS` + `HTTP_PROXY` 60s prompt hangs and `SandboxService`'s global singleton contamination) so rogue `curl`/sockets fail immediately with kernel `ENETUNREACH`, host `0600` `hunt.sqlite*` / `~/.daemon/ipc-token` / `~/.factory` / sibling transcripts remain hidden, and my normal `zgx` coding sessions work undisturbed.
7. As an operator, I want host `hackbot.gateway` to dial upstream natively via **`curl_cffi.requests.AsyncSession(impersonate="chrome131")`** (routing `cf_clearance`-protected fetches through Browser A `hb browse execute` if rolling Arch Chromium drifts), enforce `< 1–2 RPS` jittered caps and WAF/429 breakers, inject disposable `sessions` actors (`user_a`/`user_b`/`admin`), and scrub tokens/paths via `hb pack`.
8. As an operator, I want **Browser A (`hunt-browser`)** isolated (`--proxy-server` + `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`) for agent `hb browse` work (`execute`, `snapshot`, `network`, `console`, `recording`, `screenshot_diff`, `webmcp`, `hb js unlock-flags`), while **Browser B (Host Chrome via CDP `@opencode/browse`)** is driven **only by the trusted host helper agent** (zero hunting-agent access!) for adaptive **`Stage Draft` (`browse handoff`)** and scoped **`hb otp read`** (with optional `imaplib` headless option), leaving final **Submit** human-only.

### `hb slice`, Role-Agnostic First, Kept Workstreams & Lean Verification
9. As an operator, I want **`hb slice`** + `Neon` to partition complex targets into **500–2,500 LOC (3–10 file)** slices around trust boundaries (enforcing bidirectional checks) and destructive state transitions (backward-slicing including internal error/fault/restart callers), embedding bug-bounty rules, comment-skeptic falsification, upstream-pin guardrails, and executable Tight Loops.
10. As a hunting agent, I want `hb sweep` (`hb authz-matrix`, `soft404`, CORS, `hb js unlock-flags`, `ast-grep` sink deltas) indexing lightweight entity IDs in `observations.entities_json` so I perform smart Foreign-Key Grafting with **`hb replay <flow_id> --actor user_b --set json.path=val`**, and cleanly close stuck slices via `hb hyp close --status blocked --reason <blocker>` without forcing dummy requests.
11. As an operator, I want Hackbot built **100% role-agnostic first across Phases 1–3** (`workhorse_pool` interchangeable; zero premature specialization from the unguided static eval), validated blindly on **`Arc (S1, M2)` at the end of Phase 1 on Windows**, and only specialized **last in Phase 4** after **Eval #2** measures every candidate model inside the full working Hackbot!
12. As an operator, I want **both** disposable **Conveyor RPC** runs (Fast-Strike, `hb sweep`, `hb slice`) AND **kept Droid Workstreams (`Deep Hunt` with `Ledger` + `Shared Folders` + `SpawnAgent`)**, patched cleanly via `workstream_launch.rs:94-113`, enforcing exact internal `*-cli` `restrictToolIds` (never fail-open `[]`!), external orchestrator stall monitoring (zero `PostToolUse` fork lag on Windows), and **`DROID_EXECUTABLE` + `lsof`** documented for Arch cutover.
13. As an operator, I want Brake 1 followed by **1-Step Frontier Clean-Room Falsifier** (`Neon`, or `Opus 4.8` for High/Critical) outputting `STAGE`, `REJECT(ratchet_note)`, or at most 1 `NEEDS_CLARIFICATION(question)` turn, surfacing each verified Finding in its own **Read-Only GFM Finding Chat** on Daemon port `27690` (`/stage`, `/reject`, `/more-proof`, `/promote`, `/panic`, `/status`).

---

## Implementation Decisions

### 1. Modules & Ownership Boundaries
- **`hackbot` (ONE Cross-Platform Python Package — Windows Dev → Arch `systemd --user`):**
  - `hackbot.gateway`: Listens on `HB_URL` (`http://127.0.0.1:27777` Win; `unix:///run/hackbot/hb.sock` Arch), authenticates per-run **`HB_CAP_TOKEN`** bearer headers (enforcing read/replay-only Claim scoping for Clean-Room Falsifiers), enforces `Approved Scope`, blocks RFC1918/metadata/SNI mismatches and WAF 429 bursts, dials upstream via `curl_cffi` `chrome131` (delegating `cf_clearance`-drifted sites to Browser A `hb browse execute`), injects disposable `sessions` actors (`--actor user_a`), extracts `entities_json` on captured flows, and mediates Browser A (`hunt-browser`) calls.
  - `hackbot.store`: Host-side 6-table **`hunt.sqlite` (`WAL`)** + FTS5 + JSONB (`0600` host directory hidden from Arch `bwrap`), append-only **`var/logs/events.jsonl`**, auto-rendered `<= 50`-line `Target Brief`, and disk-backed **`var/twins/<program>/` line manifests**.
  - `hackbot.intake`: Pure-Python `intake.py` poller (`bounty-targets-data`, H1/Bugcrowd public feeds, GHSA, 5-min CT/JS-`ETag`/Git watchers) prioritizing OSS/Hybrid targets, computing `var/twins/` line diffs, deterministically filtering blockers (< 50 ms), and running Variant Sweeps. Optional HuntDeck Docker (`512m`) remains gated/deferred to Phase 3+.
  - `hackbot.slicer`: Deterministic + `Neon` **`hb slice`** extractor generating 500–2,500 LOC trust-boundary & destructive-state slices with bidirectional checks, comment-skeptic instructions, upstream-pin guardrails, bug-bounty rules, and Tight-Loop hints.
  - `hackbot.orchestrator`: Async event loop (`asyncio`) on `ZERON_IPC_PORT` (`27690`, `~/.daemon/ipc-token`), managing semaphores (`light_io: 3–4`, `browser: 2`, `heavy_compute: 1`), **external stall detection** (replacing per-tool `PostToolUse` subprocesses), direct 15-line `bwrap --unshare-net` launch on Arch, Conveyor RPC (`create_chat` + `DROID_SESSION_OPTION`), **Kept Droid Workstream launches (`launch_workstream` w/ `Ledger` + `Shared Folders` + `SpawnAgent`)**, single-step frontier Clean-Room Falsifier + optional 1-turn `NEEDS_CLARIFICATION`, **Read-Only GFM Finding Chats**, and trusted host-side Host Chrome CDP helpers (`Stage Draft` `browse handoff` + `hb otp read` / optional headless `imaplib`).
  - `hackbot.gate` + `hackbot.pack`: Zero-token Brake 1 Mechanical Gate, `hb sweep` / `hb authz-matrix` / `hb js unlock-flags`, redacting packager (`hb pack`).
  - `hackbot.hb`: Unified pure-JSON `--json` CLI and `import hb` client library over `HB_URL` + `HB_CAP_TOKEN`, including **`hb replay <flow_id> --actor user_b --set json.path=val`**, invoked under `DirectOnly`.
- **`daemon-v2` (TypeScript Primitives ALREADY Present + ONE Targeted Rust Fix):**
  - Already implemented: `resolveEffectiveSkills.ts:43-64` (`allowedSkills`), `spawn-agent.ts:96-395` (`AgentLaunchOptions`), `crates/harness/src/droid/session.rs:553-561` (`DROID_SESSION_OPTION`).
  - **Only 1 Code Edit Required:** Patch `crates/harness/src/droid/workstream_launch.rs:94-113` so `launch_workstream` reads per-chat `autonomyLevel` from `launch.config` (not global `daemon.get_default_settings`) and forwards `DROID_SESSION_OPTION` (`allowedSkills`, `droidShieldEnabled: false`, explicit internal `*-cli` `restrictToolIds`).
- **`hackbot-skills` (5 Lean v1 Runtime Skills):** `bb-recon`, `bb-web-authz`, `bb-client-browser`, **`bb-whitebox`** (enforcing `hb slice`, bidirectional dataflow, comment-skeptic lens, upstream-pin guardrails, and executable local tests over version-diff noise), and **`bb-falsify`**. (Mobile & Native RCE deferred to v2.)

### 2. Lean 6-Table `hunt.sqlite` (`WAL` + FTS5 + JSONB) + Sidecar Logs/Twins
- **6 Canonical SQLite Tables (`hunt.sqlite`):**
  1. `targets(target_id, platform [hackerone|bugcrowd|oss], handle, scope_json, scope_hash, campaign_mode [signal_bootstrap|bounty_ev], freshness_tier, exec_mode [fast_strike|conveyor|deep_hunt], workstream_session_id, approved_by, status, ev_score, budget_reqs, spent_reqs, kill_at, updated_at)`
  2. `sessions(session_id, target_id, actor_profile [user_a|user_b|admin], cookies_json, headers_json, jwt_raw, expires_at, updated_at)`
  3. `observations(flow_id, ts, target_id, actor_profile, host, method, path_shape, status, content_type, body_hash, body_len, flow_file_ref, entities_json, scope_status, unreliable)` *(points to `var/flows/<flow_id>.json`; `entities_json` feeds LLM `hb replay --set` FK grafting)*
  4. `facts(fact_id, target_id, commit_sha, fact_kind [policy|waf|patched|sibling|architecture|auth], summary, proof_flow_id, superseded_by, created_at)` *(FTS5 indexed → auto-rendered `<= 50`-line Target Brief)*
  5. `hypotheses(hyp_id, target_id, source [slice|sweep|twin_diff|recon|watcher], domain_skill, endpoint_or_commit, boundary, title, slice_spec_json, precommitted_bar, assigned_run_id, status [queued|running|claimed|dead_end|blocked], blocker_reason, proof_flow_id, code_ref, updated_at)`
  6. `claims(claim_id, target_id, hyp_id, builder_run_id, builder_family, severity_est, cvss_vector, cwe, root_cause_hash, precommitted_bar, repro_cmd, neg_control_cmd, bundle_dir, bundle_sha256, mech_gate_status, mech_gate_json, falsifier_model, falsifier_verdict [pending|needs_clarification|stage|reject], clarification_q, clarification_a, ratchet_note, finding_chat_id, human_status, human_reason, created_at)`
- **Sidecar Files (`0` SQLite Bloat):**
  - `var/logs/events.jsonl` — append-only run metrics, `model_telemetry` (feeding Phase 4 Eval #2 routing), scope denials, and `Neon` routing decisions.
  - `var/twins/<program>/{routes,graphql_ops,flags,sinks}.txt` — sorted canonical flat manifests diffed cleanly by line set subtraction (`new_lines - old_lines`).

### 3. Core Contracts (`Pointer Envelope`, `hb slice`, and `Clean-Room Falsifier`)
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
// Brake 2 Single-Step Frontier Clean-Room Falsifier Verdict
{
  "kind": "CLEAN_ROOM_FALSIFY",
  "claim_id": "clm_01J...",
  "verifier_model": "gemini-4-neon | opus-4-8",
  "verdict": "STAGE | REJECT | NEEDS_CLARIFICATION",
  "executed_repro": true,
  "executed_neg_control": true,
  "judged_by_patch": "Required minimum fix...",
  "question_for_hunter": null,
  "ratchet_note": null
}
```

### 4. Security & Privacy Boundaries
- **Cross-Platform Auth & Direct `bwrap` Airgap (`HB_URL` + `HB_CAP_TOKEN`):** All agent HTTP, browser, and DB actions transact over `HB_URL` (`http://127.0.0.1:27777` Win; `unix:///run/hackbot/hb.sock` Arch) authenticated per run by `HB_CAP_TOKEN`. On Arch, Hackbot's 15-line `bwrap --unshare-net` launcher strips `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`, mounts `/run/hackbot/hb.sock` + worker `cwd`, and hides host `0600` `hunt.sqlite*`, `~/.daemon/ipc-token`, `~/.factory`, Host Chrome CDP socket/profile, and sibling transcripts.
- **Trusted Host Chrome CDP Isolation:** Hunting agents access only Browser A (`hunt-browser` via `hb browse` behind gateway proxy); **never** Host Chrome. Only trusted host-side helper automation drives Browser B (Host Chrome via `@opencode/browse` CDP) for `/stage` `Stage Draft` (`browse handoff`) and scoped `hb otp read` (dedicated bounty Gmail profile recommended; optional headless `imaplib` supported). CAPTCHA/card/SMS/manual-sales targets auto-drop; external submit is strictly human-only.

### 5. Verified `daemon-v2` Implementation Gotchas (Mandatory Constraints)
1. **Workstream Autonomy & Option Forwarding (`crates/harness/src/droid/workstream_launch.rs:94-113`):** Patch `launch_workstream` to read `autonomyLevel` from `launch.config` instead of global defaults and pass `DROID_SESSION_OPTION` (`allowedSkills`, `droidShieldEnabled`, `restrictToolIds`), unlocking kept Droid Workstreams cleanly alongside already-present `resolveEffectiveSkills.ts:43-64`, `spawn-agent.ts:96-395`, and `session.rs:553-561`.
2. **Droid `DroidSandboxManager` 23-Domain Leak & `SandboxService` Singleton (`DroidSandboxManager.ts:70-97, 803-817, 1279-1286`, `SandboxPermissionPrompt.ts:673`, `entrypoints/daemon/run.ts:628-638`):** Never enable strict `allowedDomains: []` globally in `droid daemon`; use Hackbot's direct 15-line `bwrap --unshare-net` launcher on Arch so rogue sockets fail immediately (`ENETUNREACH`) instead of hitting SRT's 23-domain proxy / 60s hang or breaking normal `zgx` chats.
3. **Internal `*-cli` `restrictToolIds` & Empty-List Fail-Open (`streamingJsonRpcExecRunner.ts:3618`, `@factory/droid-core/tools/definitions/cli/*`):** Passing `restrictToolIds: []` allows **ALL tools**. Always pass explicit internal IDs (`read-cli`, `execute-cli`, `grep_tool_cli`, `glob-search-cli`, `ls-cli`, `create-cli`, `edit-cli`; omit `task-cli` unless delegation is desired).
4. **Droid-Shield & Interactive Prompt Guard (`execute-cli.ts:416, 784-790, 1156-1165`):** Set `droidShieldEnabled: false` so canary payloads never stall on secret-scanner prompts, and ensure every `hb` command outputs pure JSON (`--json`).
5. **Arch Linux Cutover & `cf_clearance` (`apps/zgx/src/daemon_identity.rs:88-90`, `crates/harness/src/droid/daemon_process.rs:46`):** Export `DROID_EXECUTABLE` in `systemd --user`, install `lsof` (`pacman -S lsof`), and route `cf_clearance`-protected fetches through Browser A `hb browse execute` when rolling Arch Chromium drifts past `curl_cffi` `chrome131`.

---

## Testing Decisions

Tests verify external behavior at highest architectural seams:

1. **Cross-Platform `HB_URL`, `HB_CAP_TOKEN`, Direct `bwrap` Airgap & Gateway Seam (`gateway` / `store`):** Verify Windows (`http://127.0.0.1:27777`) and Arch (`unix:///run/hackbot/hb.sock` inside direct `bwrap --unshare-net`) enforce `HB_CAP_TOKEN` isolation (Clean-Room Falsifier token rejected outside `<claim_id>`), rogue `curl`/socket hits immediate kernel `ENETUNREACH` (zero 60s SRT hang) while regular `zgx` coding sessions remain online, `Approved Scope` + RFC1918/metadata/SNI (`421`) blocks work, `curl_cffi` `chrome131` (and Browser A fallback) works, 6-table `hunt.sqlite` `WAL` + `events.jsonl` + flat `var/twins/*.txt` line diffs handle concurrent writes cleanly, and `hb pack` scrubs test credentials/paths.
2. **Windows Phase 1 `Arc (S1, M2)` Blind Recall Gate (`slicer` + Role-Agnostic Loop):** Before implementing live intake/browser wrappers, run basic role-agnostic Hackbot (`hb slice` + `bb-whitebox` + executable Tight Loops) against blinded `.git`-free `Arc` copies on Windows and verify deterministic rediscovery of `S1`/`M2` (`>= 1/2`, target `2/2`) with zero upstream `malachite-v0.8.0` FPs.
3. **`hb sweep`, LLM `hb replay --set`, `daemon-v2` Workstreams & Tool Isolation Seam:** Verify `hb authz-matrix` + `observations.entities_json` + `hb replay --actor user_b --set` reproduces cross-tenant FK mutation cleanly; verify `Stop` accepts `claimed`, `dead_end`, or `blocked` cleanly without dummy requests; verify patched `workstream_launch.rs:94-113` launches `Deep Hunt` Workstreams (`Ledger` + `Shared Folders` + `SpawnAgent`) with per-chat autonomy, `allowedSkills`, `droidShieldEnabled: false`, and explicit `*-cli` `restrictToolIds` (blocking undeclared `task-cli` calls).
4. **Brake 1 → 1-Step Clean-Room Falsifier → Finding Chat & Trusted Host Chrome CDP Seam:** Verify Brake 1 rejects missing `flow_id`, mismatched `file:line`, dirty diffs, missing Negative Control, bare OAST, or dup hits; verify Clean-Room Falsifier executes `repro_cmd` + Negative Control cleanly and supports `STAGE`, `REJECT(ratchet_note)`, and 1 optional `NEEDS_CLARIFICATION` turn; verify Read-Only GFM Finding Chat opens non-blockingly and `/stage` invokes trusted Host Chrome CDP `Stage Draft` (`browse handoff`) + `hb otp read` with zero hunting-agent access to Host Chrome.
5. **Phase 4 Eval #2 & Specialization Seam (LAST):** Run offline `eval-hillclimb` + `Haiku 5.5` + Matt Pocock `retro` inside the complete Hackbot across all candidate models (`Arc S1/M2` + curated real targets + **3–4 hardened decoys** with 0 decoy FPs) to validate specialized routing and permanent Ratchets.

---

## Out of Scope

- **No code edits to workspace repos or plugins in this spec pass** (v5 Final documentation freeze only).
- **No premature Day-1 model roles (`scout`/`prover`/model drops) or hardcoded Domain-Specialist routing before Eval #2** (build 100% role-agnostic Hackbot first across Phases 1–3; specialize in Phase 4 from full-harness telemetry).
- **No Mobile (`bb-mobile`: `jadx`/`frida`) or Native Binary RCE (`bb-native-rce`: `ghidra`/`afl++`/`gdb`/`rea-agents`) in v1** (deferred cleanly to v2 extension packs).
- **No CAPTCHA bypass or manual browser setup prompts** (CAPTCHA/card/SMS/manual-sales targets auto-drop cleanly).
- **No Luau `show_visual` visual cards or blocking HQ `AskUser` review queues** (replaced by dedicated non-blocking Read-Only GFM Finding Chats).
- **No post-run zero-claim exit digests, mid-run worker advisor CLIs, or 5-state Brake 2 appeal courtrooms** (replaced by up-front `hb slice` + 1-step frontier Clean-Room Falsifier).
- **No 16-table SQLite schema, raw minified-JS AST DB tables, 0-turn blind JSON schema fuzzers, single-writer analytical DBs, or standalone editable `wiki/*.md` files** (collapsed to 6 SQLite tables + `events.jsonl` + flat `var/twins/*.txt` + LLM `hb replay --set`).
- **No Day-1 HuntDeck Docker (`512m`) in Phases 1–2** (pure-Python `intake.py` first; Docker HuntDeck optional in Phase 3+ only if private-invite scraping demands it).
- **No global Droid `DroidSandboxManager` lockdown** (direct 15-line `bwrap --unshare-net` launcher on Arch protects normal `zgx` coding sessions).
- **No autonomous external report submission** (Human clicks **Submit** after Host Chrome CDP `Stage Draft`).

---

## Phased Build Roadmap (Role-Agnostic First → Windows `S1`/`M2` Gate → Arch Live → Eval #2 Specialization LAST)

| Phase | Scope | Exit Gate |
| :--- | :--- | :--- |
| **Phase 1 — Windows Cross-Platform Core, `hb slice` & `Arc (S1, M2)` Blind Recall Gate** | Build `hackbot` (`gateway` on `http://127.0.0.1:27777` + `HB_CAP_TOKEN` + `curl_cffi`, 6-table `hunt.sqlite` `WAL` + `events.jsonl` + flat `var/twins/`), `hb` CLI, Mechanical Gate, **`hb slice`**, **`bb-whitebox`**, and role-agnostic Conveyor RPC runner (`DirectOnly`, explicit `*-cli` `restrictToolIds`, `droidShieldEnabled: false`) | Core unit/gateway seam tests pass; blinded role-agnostic Hackbot rediscovers **`Arc (S1, M2)`** on Windows (`>= 1/2`, target `2/2`, `0` `v0.8.0` FPs) |
| **Phase 2 — Role-Agnostic Full Pipeline, Kept Workstreams, CDP `Stage Draft` & Finding Chats** | Add pure-Python `intake.py` (OSS/Hybrid H1+Bugcrowd priority + 5-min watchers), `hb sweep` + `hb authz-matrix` + `hb js unlock-flags` + `hb replay --set` (`entities_json`), external stall monitor, Browser A (`hunt-browser` via `hb browse`), trusted Host Chrome CDP (`Stage Draft` `browse handoff` + `hb otp read` w/ optional headless `imaplib`), 1-step frontier Clean-Room Falsifier (`Neon`/`Opus 4.8` + 1 optional `NEEDS_CLARIFICATION`), Read-Only GFM Finding Chats, and **1 small Rust patch to `workstream_launch.rs:94-113` keeping Droid Workstreams (`Deep Hunt`)** | Full Windows E2E rehearsal passes: `intake.py` → `hb slice` → `hb sweep` + `hb replay --set` → Brake 1 → 1-step Clean-Room Falsifier → Finding Chat → `/stage` Host Chrome CDP `browse handoff`, plus Workstream `Deep Hunt` multi-agent test |
| **Phase 3 — Barebones Arch Cutover & Throttled Live Hunting (`signal_bootstrap` → `bounty_ev`)** | Install barebones Arch Linux + **8 GB `zram`** + `systemd` `heavy_compute` slice + export `DROID_EXECUTABLE` + install `lsof` + switch `HB_URL` to `unix:///run/hackbot/hb.sock` w/ direct **15-line `bwrap --unshare-net`** launcher; verify kernel `ENETUNREACH` + Browser A `cf_clearance` handling; clear 3 clean `Resolved` OSS/Hybrid H1 reports (`signal_bootstrap`, Signal >= 3.0), then flip to `bounty_ev` (optional HuntDeck Docker `512m` only if needed) | Direct `bwrap` airgap passes with `zgx` coding chats unaffected; H1 Signal >= 3.0 unlocked cleanly with zero `Informative`/`N/A` hits; RAM steady < 12 GB |
| **Phase 4 (LAST) — Full-Harness Eval #2 & Data-Driven Model Specialization** | Run offline `eval-hillclimb` + `Haiku 5.5` + Matt Pocock `retro` **inside the finished role-agnostic Hackbot** across `DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo-V2.6-Flash`, `Opus 4.8`, and `Gemini 4 Neon` on `Arc (S1, M2)` + curated real targets + **3–4 hardened decoys**; mine `events.jsonl` telemetry to assign specialized worker roles and populate the **Domain-Specialist Model Routing Table** (`SpawnAgent` `model?`) | Full-harness Eval #2 complete; 0 decoy FPs; specialized routing & permanent Ratchet regression gate locked from measured reality |
