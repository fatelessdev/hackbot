# Hackbot Implementation Specification — v6 Final

> **Status:** **Hackbot v6 Final** (Frozen Specification — Unanimous 3-Way Consensus: Operator + `neon-v6` + `carbon-v6`)  
> **Target Runtime:** Barebones Arch Linux (`/run/hackbot/hb.sock`), Zeron `daemon-v2`, Zeron Desktop (`zgx`) & Mobile App  
> **Terminology Policy:** Unified direct bug-bounty and security-testing prompts shared identically across `Opus 4.8` (clean Droid relay execution) and the Chinese models (`glm-5.3`, `DeepSeek`, `Muse`, `MiMo`), adjusted only if a live run actually hits a safety classifier.

---

## 1. Python Module Map (Target v6 Package Layout)

All host orchestration resides under `hackbot/hackbot/`:

| Module | Responsibility |
| :--- | :--- |
| `config.py` | Arch paths (`/run/hackbot/hb.sock`, `~/hackbot/var/`, `~/.local/share/hackbot/bounty-chrome`), rate limits (`0.8 RPS/host`, `2.5 RPS` global), `deep_swarm` semaphore default (`1`, `<= 3` subagents), model registry, and `imaplib` settings. |
| `models.py` | Typed dataclasses & enums matching the 9 SQLite tables, `Pointer Envelope`, `hb slice v2`, `hb browse` broker messages, `POST_RUN_REVIEW`, and `CLEAN_ROOM_FALSIFY`. |
| `store.py` | SQLite WAL manager initializing the 9 canonical tables, `facts_fts` FTS5 index + triggers, `<= 50`-line Target Brief builder, and the 3 flat sidecar writers (`var/logs/events.jsonl`, `var/twins/`, `var/patterns/*.yaml`). |
| `intake.py` | Pluggable `IntakeAdapter` (`hackerone`, `bugcrowd`, `intigriti`, `web3`, `oss`), scope normalizer, and `campaign_mode` ranker (`signal_bootstrap` with `signal_gated = 0` for 3 fast-triaging `\$0` VDPs vs. `bounty_ev`). |
| `surface.py` | Unified `SurfaceRunner` abstraction dispatching Phase 1 `code`/`web3` offline harnesses (`cargo`, `go`, `pytest`, `forge test`) and Phase 2 `web` multi-actor workflows through shared Gateway/storage/Brakes. |
| `scope.py` | Cryptographic `approved_scope_hash` enforcement, required header injection, hardcoded CDN/cloud metadata/SSO wildcard exclusions, and `auto_signup_allowed` guard (`max 2` test accounts/target). |
| `gateway.py` | Trusted host daemon binding strictly to `0600` `AF_UNIX` socket `/run/hackbot/hb.sock`: per-run `cap_token_hash` verification (`hunter` vs. `falsifier` locked to `scoped_claim_id`), host/global token-bucket rate limiter, 15-minute WAF freeze + Discord alert, HTTP/GraphQL replay logging, and Hybrid Browser A RPC dispatch. |
| `browse.py` | Host-side `@opencode/browse` CDP controller owning exclusive `Fetch.enable` and `Network.getResponseBody` capture into `observations` + gzipped flow files, primary `imaplib` App Password OTP verification (+ CDP Gmail backup), and dedicated `bounty-chrome` CDP `Stage Draft` helper. |
| `slicer.py` | 2-Tier `hb slice v2` analyzer: builds repo-owner architecture brief (banning shallow config-toggle filler like `0.0.0.0:10340`) + `500–2,500`-LOC slices with `consumer_stubs`, `var/twins/` indexes, `var/patterns/*.yaml`, `comment_claims_to_falsify`, `upstream_pins`, Trace-the-Consumer filter, `tight_loop_cmd`, and both `glm-5.3` invariants (*Selector Provenance* + *Guard-Clearance Contradiction*). |
| `sweep.py` | `hb sweep` multi-actor verification engine (`user_a`/`user_b`/`admin`, `sweep_id_swap` using `actor_objects`) and `hb replay --set` batch runner routed strictly through `gateway.py`. |
| `ipc.py` | Live `daemon-v2` WebSocket JSON-RPC client (`acp.daemon-droid` harness, `ipc.py:54`) managing chat/workstream session lifecycle and `SidebarSectionChange` notifications. |
| `pack.py` | Secret-redacting evidence bundle sealer computing deterministic `bundle_sha256` manifests for Brake 1 & Clean-Room Brake 2 verification. |
| `util.py` | Shared ULID generators, SHA-256 content/scope/attempt-hash helpers, and deterministic path canonicalizers. |
| `runner.py` | `daemon-v2` Workstream / Conveyor session driver emitting `Pointer Envelope` dispatches, configuring `sandboxProfile: "hackbot-airgap"`, `scriptMode`, `allowSubagentsInScripts`, `modelId`, `reasoningEffort`, and native `SidebarSectionChange` (`"Hackbot HQ"`). |
| `watchdog.py` | Background supervisor monitoring `runs.last_progress_at` and `loop_strike_count`, triggering 2-Family Racing / Stall-Rotation, managing the `deep_swarm` semaphore (yielding on `heavy_compute`), scheduling automatic `POST_RUN_REVIEW` via `agy` (`Neon`) when `0` claims pass Brake 1, and emitting Discord notifications. |
| `gate.py` | Brake 1 deterministic mechanical verifier (`repro_cmd`, zero-exemption `neg_control_cmd`, scope check, `dedup_fingerprint`, `bundle_sha256`; Each command runs through `/bin/sh -c` in its own fresh, airgapped bwrap copy of the target's clean source plus the sealed `./bundle` (never the hunter's workspace); a claim passes only if `repro_cmd` exits 0 and `neg_control_cmd` exits non-zero. A command is stopped only when it shows no progress (no output and under 0.2 CPU-seconds) for an idle window (180 s on `code`/`web3`, 60 s on `web`) or passes a last-resort ceiling (60 min, 5 min on `web`), all settings; a stopped command fails the claim. `hb claim submit` refuses empty, identical, or run-folder-path commands at once.), Brake 2 isolated opposite-family Clean-Room Blind Falsifier runner, and Brake 3 `Stage Draft` gatekeeper. |
| `hb.py` | Unprivileged guest CLI inside `bwrap` (`hb slice`, `hb replay`, `hb sweep`, `hb browse`, `hb obs`, `hb claim`, `hb dead-end`) communicating solely via `HB_SOCKET` (`/run/hackbot/hb.sock`) + `HB_CAP_TOKEN`. |

---

## 2. Canonical 9+3 Data Store (Exact SQLite DDL & Sidecars)

### SQLite Schema (`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`)

```sql
-- 1. Authorized programs imported by IntakeAdapter
CREATE TABLE IF NOT EXISTS programs (
    program_id TEXT PRIMARY KEY,
    platform TEXT NOT NULL CHECK (platform IN ('hackerone','bugcrowd','intigriti','web3','oss')),
    handle TEXT NOT NULL,
    signal_gated INTEGER NOT NULL DEFAULT 0 CHECK (signal_gated IN (0,1)),
    auto_signup_allowed INTEGER NOT NULL DEFAULT 1 CHECK (auto_signup_allowed IN (0,1)),
    max_rps REAL NOT NULL DEFAULT 0.8 CHECK (max_rps > 0 AND max_rps <= 10.0),
    shared_code_family TEXT,
    required_headers_json TEXT NOT NULL DEFAULT '{}',
    scope_json TEXT NOT NULL,
    approved_scope_hash TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TEXT NOT NULL
);

-- 2. Scoped targets & active campaign execution state
CREATE TABLE IF NOT EXISTS targets (
    target_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    campaign_mode TEXT NOT NULL CHECK (campaign_mode IN ('signal_bootstrap','bounty_ev')),
    freshness_tier TEXT NOT NULL DEFAULT 'normal',
    surface_type TEXT NOT NULL CHECK (surface_type IN ('code','web','web3')),
    exec_mode TEXT NOT NULL CHECK (exec_mode IN ('fast_pass','fast_strike','conveyor','deep_hunt','deep_swarm')),
    workstream_session_id TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    ev_score REAL NOT NULL DEFAULT 0.0,
    budget_reqs INTEGER NOT NULL DEFAULT 5000,
    spent_reqs INTEGER NOT NULL DEFAULT 0,
    kill_at TEXT,
    updated_at TEXT NOT NULL
);

-- 3. Individual tracked agent invocations + capability token hashes
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    task_kind TEXT NOT NULL,
    resource_class TEXT NOT NULL CHECK (resource_class IN ('light_io','browser','heavy_compute','deep_swarm')),
    harness TEXT NOT NULL CHECK (harness IN ('acp.daemon-droid','agy','opencode')),
    model_id TEXT NOT NULL,
    model_family TEXT NOT NULL,
    chat_id TEXT,
    script_mode TEXT NOT NULL CHECK (script_mode IN ('on','off')),
    allow_subagents INTEGER NOT NULL DEFAULT 0 CHECK (allow_subagents IN (0,1)),
    assigned_hyp_ids_json TEXT NOT NULL DEFAULT '[]',
    cap_token_hash TEXT NOT NULL UNIQUE,
    token_scope TEXT NOT NULL CHECK (token_scope IN ('hunter','falsifier')),
    scoped_claim_id TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    last_progress_at TEXT NOT NULL,
    loop_strike_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

-- 4. Multi-actor authentication sessions (user_a, user_b, admin)
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    actor_profile TEXT NOT NULL CHECK (actor_profile IN ('user_a','user_b','admin')),
    cookies_json TEXT NOT NULL DEFAULT '{}',
    headers_json TEXT NOT NULL DEFAULT '{}',
    jwt_raw TEXT,
    expires_at TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE (target_id, actor_profile)
);

-- 5. Observed HTTP/GraphQL/UI transactions captured on host
CREATE TABLE IF NOT EXISTS observations (
    flow_id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    actor_profile TEXT NOT NULL,
    host TEXT NOT NULL,
    method TEXT NOT NULL,
    path_shape TEXT NOT NULL,
    status INTEGER NOT NULL,
    content_type TEXT,
    body_hash TEXT NOT NULL,
    body_len INTEGER NOT NULL,
    flow_file_ref TEXT NOT NULL,
    entities_json TEXT NOT NULL DEFAULT '{}',
    scope_status TEXT NOT NULL,
    unreliable INTEGER NOT NULL DEFAULT 0 CHECK (unreliable IN (0,1))
);

-- 6. Actor-owned identifiers for horizontal/vertical authorization checks
CREATE TABLE IF NOT EXISTS actor_objects (
    obj_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    actor TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    field_name TEXT NOT NULL,
    value TEXT NOT NULL,
    parent_org_id TEXT,
    read_verify_flow_id TEXT REFERENCES observations(flow_id),
    canary_token TEXT,
    created_at TEXT NOT NULL
);

-- 7. Append-only target knowledge + FTS5 brief engine
CREATE TABLE IF NOT EXISTS facts (
    fact_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    target_id TEXT REFERENCES targets(target_id),
    commit_sha TEXT,
    fact_kind TEXT NOT NULL CHECK (fact_kind IN ('policy','waf','patched','sibling','architecture','auth')),
    summary TEXT NOT NULL,
    proof_flow_id TEXT REFERENCES observations(flow_id),
    superseded_by TEXT REFERENCES facts(fact_id),
    created_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts USING fts5(
    fact_id UNINDEXED,
    program_id UNINDEXED,
    target_id UNINDEXED,
    fact_kind,
    summary,
    content='facts',
    content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS facts_ai AFTER INSERT ON facts BEGIN
    INSERT INTO facts_fts(rowid, fact_id, program_id, target_id, fact_kind, summary)
    VALUES (new.rowid, new.fact_id, new.program_id, new.target_id, new.fact_kind, new.summary);
END;

CREATE TRIGGER IF NOT EXISTS facts_ad AFTER DELETE ON facts BEGIN
    INSERT INTO facts_fts(facts_fts, rowid, fact_id, program_id, target_id, fact_kind, summary)
    VALUES ('delete', old.rowid, old.fact_id, old.program_id, old.target_id, old.fact_kind, old.summary);
END;

CREATE TRIGGER IF NOT EXISTS facts_au AFTER UPDATE ON facts BEGIN
    INSERT INTO facts_fts(facts_fts, rowid, fact_id, program_id, target_id, fact_kind, summary)
    VALUES ('delete', old.rowid, old.fact_id, old.program_id, old.target_id, old.fact_kind, old.summary);
    INSERT INTO facts_fts(rowid, fact_id, program_id, target_id, fact_kind, summary)
    VALUES (new.rowid, new.fact_id, new.program_id, new.target_id, new.fact_kind, new.summary);
END;

-- 8. Queued/active investigative hypotheses
CREATE TABLE IF NOT EXISTS hypotheses (
    hyp_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    source TEXT NOT NULL CHECK (source IN ('slice','sweep','sweep_id_swap','twin_diff','recon','watcher','post_run_review','pattern')),
    domain_skill TEXT NOT NULL,
    endpoint_or_commit TEXT NOT NULL,
    boundary TEXT NOT NULL,
    title TEXT NOT NULL,
    slice_spec_json TEXT NOT NULL,
    precommitted_bar TEXT NOT NULL,
    attempt_hashes_json TEXT NOT NULL DEFAULT '[]',
    fast_pass_done INTEGER NOT NULL DEFAULT 0 CHECK (fast_pass_done IN (0,1)),
    assigned_run_id TEXT REFERENCES runs(run_id),
    status TEXT NOT NULL CHECK (status IN ('queued','running','claimed','dead_end','blocked')),
    blocker_reason TEXT,
    proof_flow_id TEXT REFERENCES observations(flow_id),
    code_ref TEXT,
    updated_at TEXT NOT NULL
);

-- 9. Candidate findings verified by the 3-Brake pipeline
CREATE TABLE IF NOT EXISTS claims (
    claim_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    hyp_id TEXT NOT NULL REFERENCES hypotheses(hyp_id),
    builder_run_id TEXT NOT NULL REFERENCES runs(run_id),
    builder_family TEXT NOT NULL,
    authored_by TEXT NOT NULL CHECK (authored_by IN ('workhorse','neon','opus')),
    severity_est TEXT NOT NULL CHECK (severity_est IN ('low','medium','high','critical')),
    cvss_vector TEXT NOT NULL,
    cwe TEXT NOT NULL,
    root_cause_hash TEXT NOT NULL,
    dedup_fingerprint TEXT NOT NULL UNIQUE,
    precommitted_bar TEXT NOT NULL,
    repro_cmd TEXT NOT NULL,
    neg_control_cmd TEXT NOT NULL,
    bundle_dir TEXT NOT NULL,
    bundle_sha256 TEXT NOT NULL,
    mech_gate_status TEXT NOT NULL DEFAULT 'pending',
    mech_gate_json TEXT NOT NULL DEFAULT '{}',
    falsifier_model TEXT,
    falsifier_verdict TEXT NOT NULL DEFAULT 'pending'
        CHECK (falsifier_verdict IN ('pending','needs_clarification','stage','reject')),
    clarification_q TEXT,
    clarification_a TEXT,
    ratchet_note TEXT,
    finding_chat_id TEXT,
    auto_submit_after TEXT,
    neon_submit_gate_verdict TEXT
        CHECK (neon_submit_gate_verdict IS NULL OR neon_submit_gate_verdict IN ('submit_approved','hold','reject')),
    submission_url TEXT,
    human_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (human_status IN ('pending','approved','auto_submitted_neon','held','dismissed','captcha_paused')),
    human_reason TEXT,
    created_at TEXT NOT NULL
);
```

### 2.1 Exact Scheduler & Brake-3 IF/THEN State Machine Rules

1. **`Stage 0` -> `fast_pass` -> `conveyor` & `deep_swarm` (Deep Coverage on Every Slice):**
   - Every accepted target runs deterministic `Stage 0` (`intake`, `scope`, `hb slice v2`, `hb sweep`), queuing initial `hypotheses`.
   - **`fast_pass` Never Closes a Slice (`fast_pass_done = 1`):** Launches at `T+0` (~5–10 min TTL; fast model chosen after Eval #2) to grab quick wins, **never marking a `hyp_id` as `dead_end`**. Whether `fast_pass` catches a bug or misses, it records tested `attempt_hashes_json`, sets `fast_pass_done = 1`, and returns `status = 'queued'` so **`conveyor` STILL deeply inspects that same slice afterward** (a single `hyp_id` can yield multiple distinct `claims` with unique `dedup_fingerprint`s, skipping only exact claimed fingerprints and already-tested probe hashes).
   - **Fresh `0–48h` High-EV Paid Drops (`> 3` slices) Run All 3 Lanes Alongside Each Other:** `deep_swarm` takes the `1–2` hardest cross-crate slices (`assigned_hyp_ids_json` lock, bounded by `deep_swarm` semaphore default `1`, tuned live on Arch) **alongside** `fast_pass` (quick slices) and `conveyor` (remaining disjoint slices, then re-inspecting `fast_pass_done = 1` slices as they return to `queued`). `deep_swarm` **never replaces `conveyor`**. Standard targets (`or <= 3` slices) run `fast_pass` -> thorough `conveyor` across **all** slices -> `deep_swarm` only on escalation.
   - **IF `fast_pass` finds a candidate:** The candidate enters Brakes 1–3 asynchronously without stopping hunting, writes `dedup_fingerprint` + `facts`, runs **`1` bounded `<= 3`-min Twin sibling check** (`var/twins/`), and leaves the slice `'queued'` (`fast_pass_done = 1`) for `conveyor` to check for deeper bugs. If Brake 1/2 rejects the `fast_pass` claim, its failure/ratchet note writes to `facts` so `conveyor` fixes a true root cause or skips that exact dead end.
2. **`deep_swarm` (Never Starts From Scratch):**
   - Always receives Target Brief, prior `claims`, `dead_end` + `attempt_hashes_json`, and `observations`/`hb slice`/`var/twins/` traces.
   - Triggers strictly via: (1) `T+0` immediate parallel on `1–2` hardest slices of top `0–48h` paid drops alongside `fast_pass` & `conveyor`, (2) `POST_RUN_REVIEW` when a fresh/high-EV Conveyor run ends with **`0` claims passing Brake 1** (`PROMOTE_WORKSTREAM` -> `deep_swarm`; `DISPATCH_SLICE` -> **1 sharper slice** queued for 1 Conveyor pass; `ARCHIVE` -> park target), or (3) optional paid Low/Med chain escalation.
3. **Brake 3 (`10-Min Human-First -> Neon FINAL_SUBMIT_GATE -> Auto-Submit`)** (ADR-0009 is newer: Neon looks at once, a HOLD or REJECT stays with the Operator, an agent files through a browser MCP)**:**
   - Passed claim pings `Hackbot HQ` & Discord and sets `auto_submit_after = created_at + 10 min`.
   - Reply `< 10 min` -> apply Operator choice (`approved` / `held` / `dismissed`).
   - No reply at `10 min` -> run `Neon` `FINAL_SUBMIT_GATE` (`SUBMIT_APPROVED | HOLD | REJECT`). `SUBMIT_APPROVED` fills & submits the live form inside **`bounty-chrome`** (`human_status = 'auto_submitted_neon'`, persists `submission_url`, pings Discord/phone). CAPTCHA / 2FA / expired login -> immediate stop (`human_status = 'captcha_paused'`) + phone/Discord alert with draft open.

### 3 Flat Sidecars

1. `var/logs/events.jsonl`: Append-only structured Gateway logs (rate-limit throttles, 15-min WAF freezes, scope denials, token rejections, watchdog nudges, model fallbacks).
2. `var/twins/<program>/{routes,graphql_ops,flags,sinks}.txt`: Line-oriented sibling pattern indexes shared across targets/releases under the same `shared_code_family`.
3. `var/patterns/*.yaml`: Reusable defensive verification checks linking bug classes, precondition signatures, and standard negative controls.

---

## 3. Exact JSON Contracts

### 3.1 `Pointer Envelope` (Host -> Worker Session)

```json
{
  "run_id": "run_01J...",
  "target_id": "tgt_arc_s1",
  "surface_type": "code",
  "workspace_dir": "/home/operator/hackbot/work/run_01J",
  "script_mode": "on",
  "allow_subagents": false,
  "target_brief_lines": [
    "PROGRAM: arc-oss (signal_gated=0, surface=code, mode=conveyor)",
    "AUTH: capability check expected at handler entrypoints",
    "TWIN: var/twins/arc-oss/sinks.txt lists 14 state mutators"
  ],
  "assigned_hyp_ids": ["hyp_01J..."],
  "slice_spec": {
    "slice_id": "slice_arc_04",
    "entry_symbol": "transfer_balance",
    "files": ["src/ledger/transfer.rs#L40-L118"],
    "twins_ref": "var/twins/arc-oss/sinks.txt"
  },
  "hb_cli_examples": [
    "hb slice show slice_arc_04",
    "hb claim submit --hyp hyp_01J... --bundle ./bundle"
  ]
}
```

### 3.2 `hb slice v2` Artifact Schema

```json
{
  "slice_id": "slice_arc_04",
  "tier": 2,
  "surface_type": "code",
  "entry_points": ["src/ledger/transfer.rs::transfer_balance"],
  "auth_guards": ["require_signer", "check_account_owner"],
  "state_mutations": ["debit_sender", "credit_receiver"],
  "cross_crate_consumers": ["src/api/rpc_transfer.rs::handle_transfer"],
  "twin_matches": ["src/ledger/batch_transfer.rs::batch_debit"],
  "pattern_refs": ["var/patterns/state-invariant-gap.yaml"],
  "selector_provenance_q": "Where do selector/account keys originate before write/wrap/init mutations?",
  "guard_clearance_q": "Do any error, retry, or restart branches clear or skip the primary invariant guard?",
  "comment_claims_to_falsify": ["// caller already validated distinct IDs"],
  "upstream_pins": ["crates/core/Cargo.toml#pin-ledger-v2"],
  "trace_the_consumer_check": "Confirmed handle_transfer forwards unvalidated receiver_id into debit_sender",
  "tight_loop_cmd": "cargo test -p arc-ledger test_self_transfer -- --nocapture",
  "bounded_ranges": [
    {"path": "src/ledger/transfer.rs", "start_line": 40, "end_line": 118}
  ]
}
```

### 3.3 `hb browse` Host Broker RPC (`AF_UNIX /run/hackbot/hb.sock`)

```json
{
  "token": "<HB_CAP_TOKEN>",
  "op": "browse",
  "target_id": "tgt_acme_web",
  "actor": "user_a",
  "action": "goto",
  "args": {"url": "https://app.example.test/projects/123", "wait_until": "networkidle"},
  "response": {
    "ok": true,
    "flow_ids": ["flow_01J9A", "flow_01J9B"],
    "dom_excerpt_path": "/tmp/dom_flow_01J9B.txt",
    "status": 200
  }
}
```

*Note:* Host `browse.py` owns Chromium DevTools `Fetch.enable` and `Network.getResponseBody` exclusively; guest code inside `bwrap` never sees host CDP port `9222`.

### 3.4 `POST_RUN_REVIEW` Contract (`Neon` via `agy`)

```json
{
  "target_id": "tgt_arc_s1",
  "trigger": "zero_claims_passed_brake1",
  "completed_runs": ["run_01J..."],
  "claims_summary": [{"claim_id": "clm_...", "mech_gate_status": "fail", "falsifier_verdict": "pending"}],
  "dead_ends": [{"hyp_id": "hyp_...", "reason": "Guard enforced in middleware#L88"}],
  "new_facts": [{"fact_kind": "architecture", "summary": "Batch routes bypass v1 middleware"}],
  "proposed_hypotheses": [
    {
      "source": "post_run_review",
      "domain_skill": "authz-boundary",
      "endpoint_or_commit": "src/ledger/batch_transfer.rs",
      "boundary": "Missing duplicate-account check on batch_debit",
      "precommitted_bar": "Medium+ balance integrity mismatch with deterministic unit repro + negative control"
    }
  ],
  "target_action": "PROMOTE_WORKSTREAM"
}
```

*Valid `target_action` values:* `"PROMOTE_WORKSTREAM"`, `"DISPATCH_SLICE"`, `"ARCHIVE"`.

### 3.5 `CLEAN_ROOM_FALSIFY` Contract (Brake 2 — `Opus 4.8` / `Neon`)

```json
{
  "claim_id": "clm_01J...",
  "token_scope": "falsifier",
  "verdict": "NEEDS_CLARIFICATION",
  "clarification_q": "Confirm whether repro_cmd runs cleanly against default fixture state without pre-seeded cache.",
  "ratchet_note": null,
  "severity_est": "high",
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
  "verified_repro_diff": "exit_code=0 under repro_cmd; exit_code=1 under neg_control_cmd"
}
```

*Rules:* Lock structural opposite-family invariant **`falsifier_family != builder_family`** via a configurable routing map in `config.py` (with `claims.authored_by IN ('workhorse','neon','opus')` and a provisional opposite-family default in Phases 1–3; **`Opus 4.8`** via Droid relay per `docs/claude-plan-relay.md:33, 59-63` stub prompt + `--tools ""`, using the exact same direct bug-bounty / security-testing prompts as the Chinese models unless a live run hits a classifier). Exact per-severity and per-bug-type judge assignments wait until after **Phase 4 Solo-Conveyor Eval #2**. At most **`1`** `NEEDS_CLARIFICATION` cycle is permitted per `claim_id` (`clarification_q` filled once -> `clarification_a` provided by host/builder -> next pass MUST return `STAGE` or `REJECT`). Falsifier runs have `token_scope = "falsifier"` and `scoped_claim_id`, barring access to Hunter workspaces, SQLite logs, and other claims.

### 3.6 `FINAL_SUBMIT_GATE` Contract (`Neon` via `agy` at 10-Min Timeout)

```json
{
  "claim_id": "clm_01J...",
  "program_handle": "acme-cloud",
  "verdict": "SUBMIT_APPROVED",
  "policy_exclusion_check": "pass",
  "dedup_check": "clear",
  "polished_title": "Missing ownership verification on project transfer endpoint",
  "polished_markdown": "## Summary\n...",
  "target_browser_profile": "bounty-chrome",
  "hold_reason": null
}
```

*As built (2026-11-25):* Neon looks at **every** `stage` claim at once, through Daemon (`agy` is Daemon's `antigravity`; `config.daemon_route`), from its prompt alone and with every tool call refused; the host re-checks its answer and saves the report (`gate.py` `record_final_look`). `HOLD` and `REJECT` leave the claim `pending` with Neon's note ("two models split" in Hackbot HQ) instead of closing it. An approved claim is filed (`file_approved`) once `auto_submit_after` passes with no Operator answer, only while Hackbot HQ's auto-submit is on and hunting isn't paused, and only for a HackerOne, Bugcrowd or Intigriti program. The `bounty-chrome` driver isn't written yet (Stage 2): until it is, the claim stays the Operator's and says nothing was sent.

*Valid `verdict` values:* `"SUBMIT_APPROVED"`, `"HOLD"`, `"REJECT"`. Only `SUBMIT_APPROVED` submits in `bounty-chrome`; any CAPTCHA, anti-bot prompt, 2FA, or expired session sets `human_status = 'captcha_paused'` immediately without bypass attempts.

---

### 3.7 Sandboxes and the Program Cache (agreed 2026-11-25, ADR-0011)

Hunters build and test the real code. Each program has one cache, `~/hackbot/var/program-caches/<program_id>/`, holding what its runs download and build; it is deleted when the Operator is done with the target.

1. **Network by surface.** Hunters on `code` and `web3` targets run with normal internet (`bwrap --unshare-all --share-net`, no offline variables): they fetch dependencies and tools themselves, like any developer, into the program cache, which they mount writable at `/opt/hb-cache`. Hunters on `web` targets, Brake 1 and Brake 2 have no network and mount the cache read-only (Brake 1 through a throwaway overlay, so anything a command writes there is gone when it ends). Live targets are reached only through `hb` and the gateway.
2. **Nothing of the Operator's home.** Host tools (`hb`, Foundry, the rustup launcher and a read-only Rust base) are copied by the installer into `/opt/hb-tools`, mounted read-only; `~/.cargo`, `~/go`, `~/.foundry` and `~/.svm` are never mounted. `/etc` is narrowed to what libc, TLS and (with the network) name resolution need. `PATH` puts system and read-only tools first and the cache's writable `bin` folders last, so nothing a hunter installs can shadow `sh`, `cargo` or `hb`.
3. **Live hosts of a source program.** When a `code`/`web3` program also lists live hosts (`scope_json`, `var/twins/<program>/hosts.txt`), its runs get a hosts file pointing those names at `0.0.0.0`/`::` (keeping `localhost`), so a stray request fails at once; the gateway can't see traffic that bypasses it.
4. **Submodules** are filled once in the target's folder when it is added (every directory with `.gitmodules`; hooks and `ext::` transports off), so Brake 1's clean copy has them.
5. **Brake 1** runs off the orchestrator's tick in the build slot, one claim at a time each, from a clean copy of the target plus the sealed bundle, each command through `/bin/sh -c`, stopped only when it shows no progress or passes its ceiling; a stopped command fails the claim. The watchdog leaves Brake 1 alone and counts a hunter's build CPU as progress for up to an hour after its last turn.
6. **Swarm agents** inherit their lead's sandbox.

## 4. Verified `daemon-v2` 1:1 Implementation Requirements

1. **`crates/harness/src/droid/workstream_launch.rs:94-113`:**
   - Currently queries global `daemon.get_default_settings` (`Off` fallback) and forwards session metadata without per-run `DROID_SESSION_OPTION`, `modelId`, or `reasoningEffort`.
   - **Required change:** Accept explicit per-run parameters on launch: `autonomyLevel`, `sandboxProfile`, `modelId`, `reasoningEffort`, `scriptMode`, `allowSubagentsInScripts`, `DROID_SESSION_OPTION`, and `restrictToolIds` / `mcpServers`.
2. **Opt-In Per-Session `sandboxProfile: "hackbot-airgap"` (`droid/src/entrypoints/daemon/run.ts:628-638`):**
   - `run.ts:628-638` initializes `SandboxService` once process-wide. Do NOT restrict global settings (which breaks normal `zgx` coding).
   - Add per-session `"hackbot-airgap"` profile enforcement inside tool execution:
     - In-process `Read`/`Grep`/`Glob`/`Edit` enforce per-session `denyRead` (`~/.daemon` including `ipc-token`, `~/.local/share/hackbot` including `bounty-chrome` & `hunt.sqlite*`, `~/hackbot/var`, `~/.factory`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config`, credential dotfiles, unrelated run dirs) and `denyWrite` outside assigned workspace.
     - Force `mcpServers: {}`.
3. **Default-Deny 3-Tier Tool Allowlist (`streamingJsonRpcExecRunner.ts:3605-3640` & `resolveToolSelection.ts:539-548`):**
   - `streamingJsonRpcExecRunner.ts:3618` fails open when both `disabledToolIds` and `restrictToolIds` are empty, and `resolveToolSelection.ts:539-548` enforces `restrictToolIds` as a **pure intersection**.
   - Populate positive allowlist `restrictToolIds` cleanly in 3 conditional tiers:
     - *Base CLI (12 IDs, verified in `@factory/droid-core`):* `["read-cli", "edit-cli", "create-cli", "apply-patch-cli", "grep_tool_cli", "glob-search-cli", "ls-cli", "execute-cli", "script-cli", "wait-for-script-cli", "skill", "todo_write"]` (`readCli.ts:19`, `editCli.ts:23`, `createCli.ts:16`, `applyPatchCli.ts:17`, `grepSearchCli.ts:11`, `globSearchCli.ts:33`, `lsCli.ts:15`, `constants.ts:55, 75-92`, `skillCli.ts:15`, `todoWrite.ts:22`).
     - *Subagent tier (`allow_subagents == 1`):* append `["task-cli", "task-output-cli", "task-stop-cli"]` (`taskCli.ts:116`, `taskOutputCli.ts:29`, `taskStopCli.ts:16`).
     - *Workstream (`mission-v2`) tier:* append `["spawn-agent", "send-message", "list-agents", "interrupt-agent", "create-listener", "archive-agent", "rename-agent"]` (`spawnAgent.ts:15`, `sendMessage.ts:11`, `listAgents.ts:11`, `interruptAgent.ts:14`, `createListener.ts:14`, `archiveAgent.ts:11`, `renameAgent.ts:11`) on Workstream Leads, and `["send-message"]` on Workstream child workers.
     - Excluded: `search_sessions_cli` (`sandboxPreCheck.ts:1110`), automation tools, `propose-workstream`, `ask-user`.
4. **Hardened Bubblewrap (`Execute`) + Program Cache + SRT Non-Blocking Timeout:**
   - Wrap subprocess execution under `"hackbot-airgap"` with:
     `bwrap --unshare-all [--share-net for code/web3 hunters] --die-with-parent --new-session --clearenv --proc /proc --dev /dev --tmpfs /tmp`
     plus `--ro-bind <tools> /opt/hb-tools`, the program cache at `/opt/hb-cache` (writable with the network, read-only otherwise), `--symlink /opt/hb-cache/svm /tmp/.svm`, an optional `--ro-bind <hosts> /etc/hosts`, `--bind <run_cwd>`, and `--bind /run/hackbot/hb.sock` (§3.7, ADR-0011).
   - Export a strict env allowlist: `PATH` (tools first, cache `bin`s last), `HOME=/tmp`, `HB_SOCKET`, `HB_CAP_TOKEN`, the cache variables (`RUSTUP_HOME`, `CARGO_HOME`, `GOMODCACHE`, `GOBIN`, `GOCACHE`, `FOUNDRY_DIR`, `PIP_CACHE_DIR`, `UV_CACHE_DIR`, `NPM_CONFIG_CACHE`, `ZIG_GLOBAL_CACHE_DIR`, `GRADLE_USER_HOME`, `XDG_CACHE_HOME`, all under `/opt/hb-cache`), and, without the network, `CARGO_NET_OFFLINE=true`, `GOPROXY=off`, `FOUNDRY_OFFLINE=true`, `PIP_NO_INDEX=1`, `NPM_CONFIG_OFFLINE=true`.
   - Ensure `DroidSandboxManager.ts:70-97, 803-817, 1279-1286` and `SandboxPermissionPrompt.ts:673` never block headless daemon sessions on interactive `DOMAIN_PROMPT_TIMEOUT_MS` prompts.
5. **Native `SidebarSectionChange` + Arch Startup Environment:**
   - Emit native `SidebarSectionChange` placing all Hackbot target/finding threads under `"Hackbot HQ"`, preserving separation from coding sessions across both Desktop `zgx` and the Zeron Mobile App.
   - Arch systemd / startup unit MUST export `DROID_EXECUTABLE` (`apps/zgx/src/daemon_identity.rs:35, 88-90` sets `ENGINE_PORT = 27690` and returns `None` outside Windows) and Arch system packages MUST include `lsof` (`crates/harness/src/droid/daemon_process.rs:46`) and `bubblewrap`.

---

## 5. Phase 3 Lean UI-Only `hackbot-hq` Zeron User Plugin Spec

- **Design Rule:** *Take inspiration from clean Mission Control dashboards — do NOT copy blindly.* Build ONLY panels mapped to live `hb` operational state (zero decorative clutter or duplicate plugins).
- **Location & Manifest:** **`~/.daemon/plugins/hackbot-hq`** (`ZERON_DATA_DIR/plugins/hackbot-hq`, verified in `apps/zgx/src/daemon_identity.rs:76` and `crates/engine/src/plugins/mod.rs:497`), `~150–180` lines total across `zeron-plugin.json`, `init.luau` (entry file), and `zeron.luau` (`apps/zgx/docs/plugins.md:3, 14, 38-71`). Created and ed25519-signed via Zeron's `create_plugin` MCP tool with `"commands": ["hb"]` and ONLY `["pages.add", "navigate", "sessions.read", "commands"]`.
- **`init.luau` (`zeron.page` Mission Control):**
  - Renders live `targets` & `campaign_mode`, active `runs` (`fast_pass`, `conveyor`, `deep_swarm`, `script_mode`, loop/stall status), RPS & 15-min WAF cooldown banners, `claims` verdicts (`STAGE`, `10m timer`, `auto_submitted_neon`, `captcha_paused`), and `Approve` / `Hold` / `Stage Draft` actions.
- **No Custom Account Rotation Code (`service.luau` Dropped):**
  - Zeron already provides `apps/zgx/plugins-dev/account-rotate/service.luau:1-61` (`usage.threshold` at `10%` + `zeron.switch_account({ when_idle = true })`, `apps/zgx/docs/plugins.md:459-526`) for `"claude-code"`, while `agy` manages its own Google accounts (`watchdog.py` handles retry/backoff + Discord quota notices cleanly). Removing duplicate rotation code keeps `hackbot-hq` strictly focused on UI monitoring and control.

---

## 6. Verification Plan, Seams & Explicit Out of Scope

### Testing & Verification Seams

1. **Pre-Arch Windows 10-Second Offline Checks (Non-Destructive):**
   - `pytest` unit suite (9-table DDL, `facts_fts` triggers, `Pointer Envelope`, `scope.py` hash/blocklists, `dedup_fingerprint` collisions, `hb slice v2` AST tests, `gate.py` mock repro/neg-control parity).
   - `daemon-v2` Rust (`cargo check`) and TypeScript (`tsc --noEmit`) checks for `"hackbot-airgap"`, `restrictToolIds`, and `workstream_launch.rs`.
   - 1 offline `hb slice` dry-run against `Arc (S1, M2)`.
2. **Arch Live Integration Suite:**
   - Socket permissions (`0600` `/run/hackbot/hb.sock`), token scoping (`falsifier` denied other claims), hardened `bwrap` escape tests (confirming `/proc/$PPID`, `~/.ssh`, env secrets, raw DNS/TCP blocked), `<= 0.8 RPS/host` + `15-min` `429`/WAF freeze trigger, Hybrid Browser A `Fetch.enable` payload capture, `imaplib` OTP test, and `bounty-chrome` CDP `Stage Draft` verification.
3. **Arch Memory & Swap Benchmark:**
   - Benchmark live `16 GB` RAM and swap headroom under `deep_swarm = 1` (`<= 3` subagents) plus concurrent `heavy_compute` build yields; increase `deep_swarm` concurrency threshold only after empirical verification.
4. **Phase 4 Solo-Conveyor Eval #2 Matrix (Role-Agnostic Until Proven):**
   - Evaluate `glm-5.3`, `DeepSeek V4.1 Flash`, `Muse Spark 1.3`, `MiMo V2.6 Flash`, `Opus 4.8`, and `Neon` individually across the real `hackbot` Gateway, `hb slice v2`, skills, and `Conveyor` harness with **`scriptMode` `on` and `off`** (plus `allowSubagentsInScripts`) on `Arc (S1, M2)` and companion cases, then assign permanent production roles from measured precision/latency/token ratios.

### Explicit Out of Scope

- Windows production daemon hosting or loopback proxy fallback in runtime modules.
- Containerized third-party hunt dashboards or MITM TLS-intercepting HTTP proxies.
- Exposing raw Chromium DevTools ports inside sandboxed workers, opening personal Chrome via CDP, or creating second/throwaway Bugcrowd or HackerOne researcher accounts.
- Exemption flags bypassing paired negative-control verification on any target surface (`code`, `web`, or `web3`).
- Unverified or un-gated auto-submission bypassing Brake 1 (`gate.py`), Brake 2 (`falsifier_family != builder_family`), or Neon's 10-minute `FINAL_SUBMIT_GATE`, as well as bypassing CAPTCHAs, anti-bot challenges, or 2FA prompts (`captcha_paused` alerts human instead).
- Speculative model-specific classifier fallback routing prior to observing a real failure in live runs, or duplicating Zeron's built-in `account-rotate` plugin inside `hackbot-hq`.

---

## 7. Single-Sprint Code Build & 4-Stage Arch Verification Checklist

- **Windows Build Sprint (Phases 1–3 Code):** Multi-agent builders implement all Python host modules, `daemon-v2` `"hackbot-airgap"` / `workstream_launch.rs` diffs, and the lean UI-only `~/.daemon/plugins/hackbot-hq` Luau plugin (`zeron-plugin.json`, `init.luau`, `zeron.luau`) in one fast build sprint, validated via 10s offline Windows checks (`pytest`, Cargo/TypeScript checks, 1 `hb slice` dry-run on `Arc (S1, M2)`).
- **Stage 1 (Phase 1 Arch Bring-Up):** Verify `hackbot.gateway` (`hb.sock`), `9+3` SQLite store, `IntakeAdapter`, `SurfaceRunner` (`code`/`web3`), `daemon-v2` airgap, `hb slice v2`, 3-Brake pipeline (`gate.py`, clean-room Falsifier, 10-min `FINAL_SUBMIT_GATE`), Watchdog + `POST_RUN_REVIEW`, native `SidebarSectionChange` `"Hackbot HQ"`, and Discord alerts live on Arch.
- **Stage 2 (Phase 2 Arch Bring-Up):** Activate Hybrid Browser A `@opencode/browse` broker (`hb browse`), `hb sweep` (`sweep_id_swap`), `hb replay --set`, `imaplib` throwaway OTP reader + H1/Bugcrowd alias filter, `bounty-chrome` CDP autofill/submit, and live SaaS (`web`) runs starting with 3 fast-triaging `\$0` VDPs under `signal_bootstrap` -> `bounty_ev`.
- **Stage 3 (Phase 3 Arch Bring-Up):** Activate `hackbot-hq` user plugin (`~/.daemon/plugins/hackbot-hq` alongside built-in `account-rotate`) and run live Arch RAM and swap `deep_swarm` benchmarks to tune concurrency upward.
- **Stage 4 (Phase 4 Evaluation):** Run Solo-Conveyor Eval #2 (`scriptMode` ON & OFF across all candidate models) -> lock permanent hunter AND Brake-2 per-severity / per-bug-type judge roles -> fund Mullvad WireGuard (`\$5/mo`) from Bounty #1.
