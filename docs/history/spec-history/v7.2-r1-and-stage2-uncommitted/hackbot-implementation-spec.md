# Hackbot Implementation Specification — v7

> **Status:** **Hackbot v7.** Replaces v6.1's slicing, quick pass, Conveyor, deep swarm, post-run review and Brakes 1 and 2 with one scout and agents 2, 3 and 4 (ADR-0012, `hackbot-master-architecture.md` §1). **v7.2 (ADR-0013):** agents 3 and 4 judge blind first (`hb prior`), severity comes only from what the test proves, and agent 4 (Neon) replaces the separate final look and decides filing; the 10-minute auto-submit stays (ADR-0009). Sections marked *unchanged* carry over from v6.1 word for word except for renamed references; the full v6.1 text is in `docs/spec-history/v6.1-r3-uncommitted/`. Reviewed by Neon (`BB/spec-audit/out-neon/v7-review.md`); its Daemon findings (M1–M8) are folded in below.
> **Target Runtime:** Barebones Arch Linux (`/run/hackbot/hb.sock`), Zeron `daemon-v2`, Zeron Desktop (`zgx`) & Mobile App.
> **Prompts:** `hackbot-agent-prompts.md`. **Skills:** `skills/bb-scout`, `bb-domain-web3`, `bb-prove`, `bb-check`, `bb-hunt-web` (**v7.2:** `bb-final-submit-gate` removed) (Stage 2).

---

## 1. Python Module Map

All host code lives under `hackbot/hackbot/`. **v7** marks what changes.

| Module | Responsibility |
| :--- | :--- |
| `config.py` | Arch paths, rate limits (`0.8 RPS/host`, `2.5 RPS` global), the model and harness for each role (scout lead, scout subagents, agents 2, 3, 4; **v7.2:** the Operator picks them freely, no distinct-model check; defaults Muse, MiMo, DeepSeek, Opus 4.8 on Droid, Neon on `agy`), Neon's route, the build runner's memory reserve (default 3 GB) and swap caps, `imaplib` settings. **v7:** the `deep_swarm` semaphore, quick-pass and Conveyor settings are removed. |
| `models.py` | Typed dataclasses and enums for the tables in §2, the Pointer Envelope (§3.1), `hb candidate add` (§3.2), verdicts (§3.4), agent 4's filing decision (§3.9) and `hb browse` messages. **v7:** slice, `POST_RUN_REVIEW` and `CLEAN_ROOM_FALSIFY` types removed. |
| `store.py` | SQLite WAL store for §2, `facts_fts`, the `<= 50`-line target brief, the sidecars. |
| `intake.py` | **v7 (small):** `IntakeAdapter`, scope normalizer and `campaign_mode` ranker, writing the v7 `targets` columns (`exec_mode`, budgets and `kill_at` gone; `ev_score` kept for ranking). |
| `surface.py` | **v7:** every surface runs the same pipeline (§2.1); it picks the scout's tools and the coverage source by `surface_type` (files for `code`/`web3`; endpoints and pages for `web`, Stage 2, refused until then). |
| `scope.py` | *Unchanged:* `approved_scope_hash`, required headers, CDN/metadata/SSO blocklists, `auto_signup_allowed`. **v7:** also serves `hb scope` (the program's scope, exclusions, policy text and reporting bar) to every agent. |
| `gateway.py` | *Unchanged* socket, token check, rate limits, WAF freeze, replay logging and browser RPC. **v7:** token roles are `scout_lead`, `prover`, `checker`, `tiebreaker` (§2 `runs.role`); a scout subagent uses its lead's token and is told apart by the Daemon-set `HB_SESSION_ID`/`HB_SESSION_TITLE` (§4.4). Serves `hb candidate`, `hb verdict`, `hb ask`/`hb answer`, `hb scope`, and runs `hb build`'s builds itself (`build_start`/`build_poll`, `buildjobs.py`, §3.7) and each program's seed build (`seeds.py`); `build_start`, `build_poll` and `ask` are handled asynchronously so they don't block the event loop. |
| `browse.py` | *Unchanged* (Stage 2). |
| `coverage.py` | **v7, new (replaces `slicer.py`):** the scout lead's stop hook (§3.5): checks for working subagents, lists each repository's tracked text files, finds the lead's and subagents' transcripts, works out which line ranges `Read` actually returned, and builds the grouped unread list. |
| `workcopy.py` | **v7, new:** refreshes each role's fixed work folder from the target, applies saved change sets, captures per-repository change sets with a dry-run apply, the test-only check, and removes work folders when the target is done (§3.6). |
| `buildrunner.py` | **v7, new:** memory-aware admission for `hb build`, per-command memory record, memory and swap caps (§3.7). |
| `pipeline.py` | **v7, new (replaces the scheduler parts of `orchestrator.py` and `runner.py`):** the queue and the routing table (§2.1): sends each candidate to agent 2, each verdict to agent 3, everything but a same-reason double drop to agent 4 (**v7.2**); ends the run. |
| `orchestrator.py` | **v7:** the host service's main loop driving `pipeline.py`, `watchdog.py`, `gate.py` and `hq.py` (v6.1 lanes and Brake scheduling removed). On restart it gives each live long-lived session a fresh capability token (updating `runs.cap_token_hash`) before sending it anything. |
| `sweep.py` | *Unchanged* (Stage 2): `hb sweep`, `sweep_id_swap`, `hb replay --set`. |
| `ipc.py` | *Unchanged:* `daemon-v2` WebSocket JSON-RPC client. **v7:** also sends a message into a running or idle session (`QueueCommand`/`QueueMessage`: how candidates, verdicts and `hb ask` questions reach agents) and sets the scout lead's per-session stop hook and each session's `hbSandbox` (§4). |
| `runner.py` | **v7:** starts the scout lead's workstream and the long-lived agent 2, 3 and 4 sessions for a target with their prompts, skills, models, tool tiers, `hbSandbox` roots, the shared folder and each agent's own notes folder. |
| `watchdog.py` | **v7:** watches `runs.last_progress_at` only while an agent has a turn or a candidate in hand (an agent waiting for the queue is idle, not stuck); nudges once, then replaces a silent agent 2 or 3 with a model no other role on that candidate uses (a stuck agent 4 is never replaced: the target pauses, and "Try again" starts agent 4 afresh on its own model, since its verdict is final and it decides filing); counts build CPU and waiting for `hb build` admission as progress. `POST_RUN_REVIEW`, the swarm semaphore and loop strikes are removed. |
| `gate.py` | **v7:** Brake 1 removed. **v7.2:** only the packet context and filing (`file_approved`, ADR-0009); agent 4's filing decision is recorded by `hbops.record_filing` (§3.9). |
| `hq.py` | Hackbot HQ state: targets, scout progress and coverage gaps, the queue and every verdict, reports with Neon's verdict and the auto-submit timer, `UNPROVED` items, the auto-submit switch. |
| `pack.py` | **v7:** removed (no sealed bundles; change sets and outputs are stored per candidate by `workcopy.py` and the gateway). |
| `util.py`, `cache.py`, `submodules.py`, `hostexec.py` | *Unchanged.* **v7:** for agents 2, 3 and 4, `cache.py` sets `CARGO_TARGET_DIR=var/build-targets/<program>/<role>` and mounts the role's own copy of the program cache, `var/build-targets/<program>/<role>-cache`, at `/opt/hb-cache` (§3.7). |
| `hb.py` | Guest CLI inside `bwrap`: **v7** commands `hb candidate add|list|show`, `hb verdict`, `hb ask`, `hb answer`, `hb scope`, `hb build`, `hb fact brief`, `hb static`; Stage 2 `hb browse`, `hb replay`, `hb sweep`, `hb obs`. Removed: `hb slice`, `hb claim`, `hb dead-end`, `hb attempt`. Sends `HB_SESSION_ID`/`HB_SESSION_TITLE` from its environment with every call (never from flags). Socket time-out per call: `ask` 660 s, `static`/`recon` as v6.1, others 300 s. |

---

## 2. Data Store (SQLite DDL & Sidecars)

`programs`, `sessions`, `observations`, `actor_objects`, `facts` and `facts_fts` (with its triggers) are *unchanged* from v6.1. **v7** changes `targets` and `runs`, and replaces `hypotheses` and `claims` with `candidates`, `verdicts`, `reports` and `asks`.

```sql
-- 2. Targets (v7: exec_mode, budgets and kill_at removed; one scout per target)
CREATE TABLE IF NOT EXISTS targets (
    target_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    campaign_mode TEXT NOT NULL CHECK (campaign_mode IN ('signal_bootstrap','bounty_ev')),
    freshness_tier TEXT NOT NULL DEFAULT 'normal',
    ev_score REAL NOT NULL DEFAULT 0.0,
    surface_type TEXT NOT NULL CHECK (surface_type IN ('code','web','web3')),
    source_path TEXT NOT NULL,              -- the target folder, read-only for every role
    commit_shas_json TEXT NOT NULL DEFAULT '{}',  -- repo (relative path) -> HEAD when the run started
    shared_folder TEXT NOT NULL,            -- ~/hackbot/work/<target_id>/shared: the scout's notes; read-only for agent 2, unseen by agents 3 and 4
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','scouting','verifying','done','paused')),
    scout_ended_at TEXT,
    coverage_gaps_json TEXT,                -- what stayed unread at the second stop, with the scout's reasons
    updated_at TEXT NOT NULL
);

-- 3. One row per agent session (v7: role replaces token_scope/resource_class/assigned_hyp_ids)
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    role TEXT NOT NULL CHECK (role IN ('scout_lead','scout_sub','prover','checker','tiebreaker')),
    harness TEXT NOT NULL,
    model_id TEXT NOT NULL,
    model_family TEXT NOT NULL,             -- recorded for the eval; no rule depends on it
    chat_id TEXT,
    session_id TEXT,                        -- Droid session id (HB_SESSION_ID)
    session_title TEXT,
    parent_run_id TEXT REFERENCES runs(run_id),   -- scout subagents point to the lead
    script_mode TEXT NOT NULL CHECK (script_mode IN ('on','off')),
    cap_token_hash TEXT UNIQUE,             -- NULL for scout_sub: it uses its lead's token
    current_cand_id INTEGER,                -- the candidate agent 2, 3 or 4 holds now
    verdicts_seen_at TEXT,                  -- feedback cursor for hb candidate add
    status TEXT NOT NULL DEFAULT 'running',
    last_progress_at TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

-- 8. What scouts report
CREATE TABLE IF NOT EXISTS candidates (
    cand_id INTEGER PRIMARY KEY,            -- short numbers: "candidate 7"
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    reporter_run_id TEXT NOT NULL REFERENCES runs(run_id),  -- stamped by the gateway
    reporter_session_id TEXT NOT NULL,
    reporter_title TEXT NOT NULL,           -- the subagent's name, for hb ask
    title TEXT NOT NULL,
    locations_json TEXT NOT NULL,           -- ["repo/path.rs:120-140", ...]
    shipped_version TEXT NOT NULL,          -- commit, tag or pinned version the code is from
    repo_commits_json TEXT NOT NULL DEFAULT '{}',  -- host-stamped from targets.commit_shas_json
    attacker_story TEXT NOT NULL,
    already_checked TEXT NOT NULL DEFAULT '',
    new_evidence TEXT NOT NULL DEFAULT '',
    chain_of_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN (
        'queued','proving','checking','tiebreak',
        'closed','reported','unproved')),
    final_by TEXT CHECK (final_by IN ('checker','tiebreaker')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- 9. Every verdict of agents 2, 3 and 4
CREATE TABLE IF NOT EXISTS verdicts (
    verdict_id TEXT PRIMARY KEY,
    cand_id INTEGER NOT NULL REFERENCES candidates(cand_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    role TEXT NOT NULL CHECK (role IN ('prover','checker','tiebreaker')),
    verdict TEXT NOT NULL CHECK (verdict IN ('drop','proved','unproved')),
    reason TEXT NOT NULL,
    drop_rule TEXT CHECK (drop_rule IS NULL OR drop_rule IN
        ('bar','drop-list','scope','policy','fixed','intended','guard-holds','duplicate')),
    duplicate_of INTEGER REFERENCES candidates(cand_id),
    exploit_cmd TEXT,
    exploit_cwd TEXT,                       -- relative to the work folder
    control_cmd TEXT,
    control_cwd TEXT,
    exploit_output_path TEXT,
    control_output_path TEXT,
    change_set_dir TEXT,                    -- one patch per repository
    proof_author TEXT CHECK (proof_author IN ('prover','checker','tiebreaker')),
    severity TEXT CHECK (severity IN ('low','medium','high','critical')),
    cvss_vector TEXT,
    cwe TEXT,
    created_at TEXT NOT NULL
);

-- 10. Reports (v7.2: written by agent 4; `neon_verdict` holds its filing decision, ADR-0009/0013)
CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    cand_id INTEGER NOT NULL UNIQUE REFERENCES candidates(cand_id),
    written_by TEXT NOT NULL CHECK (written_by IN ('checker','tiebreaker')),
    self_proved INTEGER NOT NULL DEFAULT 0 CHECK (self_proved IN (0,1)),  -- agent 3 proved what agent 2 couldn't
    title TEXT NOT NULL,
    markdown TEXT NOT NULL,
    neon_verdict TEXT CHECK (neon_verdict IN ('SUBMIT_APPROVED','HOLD','REJECT')),
    neon_note TEXT,
    polished_title TEXT,
    polished_markdown TEXT,
    auto_submit_after TEXT,                 -- created_at + 10 min
    operator_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (operator_status IN ('pending','approved','auto_submitted_neon','held','dismissed','captcha_paused')),
    submission_url TEXT,
    submit_note TEXT,                       -- why a filing stopped
    operator_note TEXT,
    created_at TEXT NOT NULL
);

-- 11. Questions to the scout (hb ask)
CREATE TABLE IF NOT EXISTS asks (
    ask_id TEXT PRIMARY KEY,
    cand_id INTEGER NOT NULL REFERENCES candidates(cand_id),
    from_run_id TEXT NOT NULL REFERENCES runs(run_id),
    question TEXT NOT NULL,
    answer TEXT,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','answered','scout_ended','timed_out')),
    created_at TEXT NOT NULL,
    answered_at TEXT
);
```

`facts` keeps `fact_kind IN ('policy','waf','patched','sibling','architecture','auth')`; a closed candidate's reason is not copied into `facts` (it stays on the candidate, where reruns read it).

### 2.1 Pipeline rules (`pipeline.py`)

1. **Start.** Adding a target records each repository's `HEAD` in `targets.commit_shas_json`, fills submodules (ADR-0011), creates the shared folder, the role work folders and each agent's notes folder (`~/hackbot/work/<target_id>/notes/<role>/`, with `scratch/`), and starts the scout lead plus agents 2 and 3 for the target. Agent 4 starts the first time a candidate needs it.
2. **Queue.** Candidates are handled in the order they were added. Before handing a candidate to agent 2, 3 or 4, Hackbot refreshes that role's work folder (§3.6) and sets `runs.current_cand_id`. Agent 2 gets the next one as soon as it has recorded its verdict on the previous one; agent 3 gets each agent 2 verdict as soon as it is recorded; agent 4 gets each candidate routed to it. Each agent works on one candidate at a time; the three work on different candidates at once. If an agent's turn ends without `hb verdict` on its current candidate, Hackbot nudges it once with the exact `hb verdict` syntax before the watchdog may replace it (agent 4: pause the target, §1 of `watchdog.py` above).
3. **Routing after agent 3** (matching master architecture §1.2):
   - **v7.2:** both `drop` with the same rule, the same `duplicate_of`, and agent 3's `--same-reason yes` → `closed`.
   - Both `proved` → `tiebreak`, with agent 3's `--report` saved as a draft (`drafts`) that agent 4 gets in its own notes folder (`notes/tiebreaker/report-<N>.md`) once it has run `hb prior`.
   - Anything else → `tiebreak`.
4. **Agent 4** is final: `proved` → `reported` (agent 4's report, `self_proved = 1` when neither agent 2 nor 3 proved it), `unproved` → `unproved` (to HQ with what each agent tried), `drop` → `closed`.
5. **Blind first (v7.2).** Agents 3 and 4 get a fresh copy with no earlier proof, and `hb candidate show`/`list` hide earlier work on every candidate that hasn't gone past them (agent 3: `queued`, `proving`, `checking`; agent 4: those and `tiebreak`) until they record `hb prior <N> --stance real|drop|unsure --severity none|low|medium|high|critical --view "<≥40 chars, ≥8 distinct words>"` (`priors` table; `real` needs a severity). Recording it applies the latest proof's change set and shows the full history (each reading, verdict, model, commands, the redacted tail of each proof command's output, scout answers, the draft). `hb build` and `hb verdict` from agent 3 or 4 refuse without it. Earlier work never reaches them through files either: each agent writes notes, scratch files and reports only in its own notes folder, which no other agent's sandbox binds; agents 3 and 4 don't get the scout's shared folder (its notes can carry agent 2's verdicts, which `hb candidate add` feeds back to the scout); a `--report` file is deleted once the store holds it. Agent 4 runs on the host, so for it this is the prompt's rule, not the sandbox's.
6. **A report is required** for agent 3's `proved` (the draft) and agent 4's `proved`, which also needs `--file approve` or `--file hold --hold-reason "..."`. `hb verdict <N> proved` refuses a `--severity` outside its `--cvss` vector's CVSS 3.1 band (unless `--rubric "<program rule>"`) (the rubric must quote the rule; a 0.0 vector is refused either way), and output showing no test ran and passed: a zero count, all tests ignored or skipped, an empty suite, `[no test files]`, `--no-run`, or a known test runner (`cargo test`/`nextest`, `go test`, `forge test`, `pytest`, `jest`, `vitest`, `mocha`, `unittest`) that printed no count. Only what the command printed counts, not its header. The vector is stored normalized (base metrics in order). A drop can't be `--duplicate-of` itself, and agent 3's `same_reason` is stored as Hackbot judged it. A `--report` with nothing but headings is refused, and a report's title is its first line with text. `hb verdict <N> proved` from any role refuses: missing or identical `--exploit`/`--control` commands; commands with no passing `hb build` run for this candidate and role; a work folder changed since those runs; a change set that fails the dry-run apply or touches product code (§3.6, the refusal names the file and line).
7. **Filing.** A new report carries agent 4's decision (§3.9) and gets `auto_submit_after = created_at + 10 min`. `HOLD` leaves it `pending` with agent 4's reason. With HQ's auto-submit on and hunting not paused, a `SUBMIT_APPROVED` report with no Operator answer by `auto_submit_after`, on a HackerOne, Bugcrowd or Intigriti program, is filed (`file_approved`); until the filing agent exists (Stage 2) it stays `pending` and HQ says nothing was sent. `UNPROVED` candidates are never filed.
8. **Scout end.** The scout lead's session ends after the coverage hook lets it (§3.5). `hb ask` then answers at once that the scout has finished.
9. **Run end.** The target is `done` when the scout has ended and every candidate is `closed`, `reported` or `unproved`; agents 2, 3 and 4 are then ended and the work folders deleted.
10. **Reruns.** A rerun records the new `targets.commit_shas_json` and passes the earlier candidates, verdicts, reasons and their per-repository commits in the scout prompt. `hb candidate add` compares with earlier candidates on the same target whose locations overlap in file and line range: if one is `reported` and every repository holding those locations is on the same commit, it refuses; if one was `closed` and none of those files changed between its `repo_commits_json` and the current commit (`git diff <old>..<new> -- <file>`), it requires `--new-evidence "<what's new>"`; if any of those files changed, it accepts.

### Sidecars

1. `var/logs/events.jsonl`: gateway decisions, watchdog nudges, hook refusals, build admissions and memory peaks.
2. `var/twins/<program>/*.txt`, `var/patterns/*.yaml`: kept as reading aids for the scout (`hb fact brief` lists them); nothing depends on them.
3. **v7:** `var/build-profiles.json`: peak memory per (target, normalized command).
4. **v7:** `var/candidates/<cand_id>/`: per-role change sets (`<role>-patches/<repo>.patch`), build output, reports.

---

## 3. Contracts

### 3.1 Pointer Envelope (host → each agent's first message)

```json
{
  "run_id": "run_01J...",
  "role": "prover",
  "target_id": "tgt_arc",
  "surface_type": "code",
  "target_path": "/home/fate1ess/hackbot/targets/arc",
  "work_path": "/home/fate1ess/hackbot/work/tgt_arc-prover/target",
  "shared_folder": "/home/fate1ess/hackbot/work/tgt_arc/shared",
  "notes_folder": "/home/fate1ess/hackbot/work/tgt_arc/notes/prover",
  "script_mode": "off",
  "target_brief_lines": ["PROGRAM: arc-oss (oss, Low+)", "REPOS: arc-node@6e76402, arc-remote-signer@a95f05b, ..."],
  "earlier_run": {"commit_shas": {"arc-node": "6e76402"}, "candidates_path": "/home/fate1ess/hackbot/work/tgt_arc/shared/earlier-run.json"},
  "hb_cli_examples": ["hb scope", "hb candidate list", "cd arc-node && hb build -- cargo test -p arc-signer exploit_", "hb verdict 7 drop --rule guard-holds --reason \"...\""]
}
```

All paths are real host paths, bound at the same path inside bubblewrap, so file tools and commands agree. The scout gets `target_path` (read-only) and `shared_folder`; agents 2, 3 and 4 get `work_path` (refreshed for each candidate, same path every time), `target_path` (read-only, for comparison) and `notes_folder` (their own, writable; also the session's working folder). Agent 2 also gets `shared_folder`, read-only, for the scout's notes; agents 3 and 4 don't.

### 3.2 `hb candidate add`

```
hb candidate add --title "<one line>" \
  --at <repo/path:line[-line]> [--at ...] \
  --version "<commit, tag or pinned version>" \
  --story "<who the attacker is, what they control, what breaks>" \
  [--checked "<what you already checked>"] [--chain-of 3,5] [--new-evidence "<...>"]
```

Reply: the new candidate number, then one line per verdict on this agent's own earlier candidates since its last call (`candidate 3: dropped by agent 2 (config default: TLS is opt-in, docs/ops.md:40); agent 3 agrees`). `hb candidate list [--mine] [--status S]` shows all candidates with their verdicts and reasons; `hb candidate show N` shows one in full. The gateway stamps the reporter from the caller's token plus the Daemon-set `HB_SESSION_ID`/`HB_SESSION_TITLE`: a call on the lead's token from another session is a scout subagent, registered once as a `scout_sub` run under the lead. No flag can set the reporter. Each session keeps its own feedback cursor (`runs.verdicts_seen_at`).

### 3.3 `hb browse` host broker RPC

*Unchanged from v6.1* (Stage 2).

### 3.4 `hb verdict`

```
hb verdict <N> drop --rule <bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate> \
  --reason "<evidence, file:line>" [--duplicate-of M]
hb verdict <N> proved --exploit "<cmd>" --control "<cmd>" \
  --severity <low|medium|high|critical> --cvss <vector> --cwe <CWE-NNN> \
  --reason "<why this is real>" [--report <notes_folder>/report-<N>.md]
hb verdict <N> unproved --reason "<why it is real; what was tried; what blocked>"
```

`<N>` must be the caller's current candidate. For `proved`, Hackbot runs nothing itself: it checks that `--exploit` and `--control` are different commands whose latest `hb build` runs for this candidate and role exited 0 and match the work folder's current state (each `hb build` records a hash of the change set), then saves the per-repository change set (§3.6), the commands, their relative working folders and their captured output. On a mismatch it lists the recent passing `hb build` commands for this candidate so the agent can copy the exact string. Agent 3's and agent 4's `proved` also record whose proof it is (`proof_author`): rerunning the earlier proof or writing their own. `--report` must be in the caller's own `notes_folder` (`<notes_folder>/report-<N>.md`), never in the work folder and never in `/tmp`: each `Execute` gets its own empty `/tmp` that is gone when the command ends. Once the verdict is recorded the file is deleted; the store keeps it, redacted when it becomes a report.

### 3.5 Coverage hook (scout lead's stop hook)

- Set only on the scout lead's session, as a per-session Droid `Stop` hook (not subject to the global `hooksDisabled` setting or the folder-trust check, §4.1) running `hb coverage-hook` on the host, not in the sandbox. It answers `{"decision": "block", "reason": "<prompt §3 text>"}` or allows the stop.
- **Subagents first.** Droid runs `Stop` at the end of every turn. If any subagent of the lead is still working (Daemon's session state), or the turn was the lead answering an `hb ask`, the hook allows the turn to end without counting a stop and without ending the scout. The coverage check runs only when the lead stops with no subagent working.
- **Files that exist:** for every git repository under `targets.source_path` (any folder with `.git`, nested ones included), `git ls-files` at the recorded commit; submodule entries (mode `160000`) and binary files (git's own detection) are left out. A folder under the target that is in no repository is walked for its text files.
- **What was read:** every successful `Read` call (`tool_use` paired with its `tool_result`) in the lead's transcript and in every child transcript in Droid's sessions folder whose `session_start.callingSessionId`, or whose settings file's `missionId`, is the lead's session. A `Read` without `offset`/`limit` whose result is an outline (lines carrying non-consecutive `N→` numbers) counts nothing. For a real read, the range is `[start, start + returned_lines - 1]`, with `start` from `offset` (default 1; a negative offset counts back from the file's end) and `returned_lines` the lines actually returned (or the explicit `N→` numbers when `line_numbers` was on). Paths are made relative to the target folder. Reads inside a script (`script_mode: "on"`) aren't in the transcript one by one, so they don't count; whether scouts run with script mode on is decided from real runs, and with it on the scout prompt says to audit with direct `Read` calls.
- **List:** a folder with no line read is listed once as `dir/ (N files, M lines)`; other files are listed with their unread ranges. The list is cut at 400 lines with "and N more files under ...".
- **First counted stop with unread lines:** block, record the list. **Second counted stop, or nothing unread:** allow, set `targets.scout_ended_at`, and record what is still unread with the lead's last message (its reasons) in `targets.coverage_gaps_json` for HQ.

### 3.6 Work copies and change sets

- **Work folders:** agents 2, 3 and 4 each own one fixed folder per target, `~/hackbot/work/<target_id>-<role>/target`, bound at the same path in bubblewrap. Before each candidate, while the agent is idle, Hackbot replaces it: `rm -rf <folder> && cp -a --reflink=auto <source_path> <folder>`. `.git` comes along, so `git` works in the copy. Each role's Rust build output lives in `CARGO_TARGET_DIR=var/build-targets/<program>/<role>` (bound at the same path), outside the work folder and outside the program cache at `/opt/hb-cache`, so it stays warm across candidates, is never part of a change set, no two roles share one, and no role can read another's (§3.7).
- **Change set:** in each git repository of the work folder, `git add -A -N` then `git diff --binary <recorded commit>`, saved as `var/candidates/<cand_id>/<role>-patches/<repo>.patch` (one patch per repository, paths relative to it). New files are included; folders ignored by the repository's own `.gitignore` (`target/`, `node_modules/`, `.venv/`, ...) are not. Before accepting `proved`, Hackbot dry-runs `git apply --check` of each patch on a clean copy at the recorded commit. A target with no `.git` gets a baseline commit in a snapshot when it is added.
- **Applying:** before sending a candidate to agent 3 (or 4), Hackbot applies the proving agent's patches to that role's freshly refreshed folder with `git -C <repo> apply`.
- **Test-only check (host, on `hb verdict <N> proved`):** every changed or new file must be a test path (`tests/`, `test/`, `*_test.go`, `*.t.sol`, `test_*.py`, `*_test.py`, `*.test.ts`, `__tests__/`, `spec/`, ...); or, for a Rust source file, every added or changed line must sit inside a `#[cfg(test)]` item, judged on the whole file, not the diff hunk; or, for a manifest, only `[dev-dependencies]` or `[[test]]` blocks changed, with the matching `Cargo.lock` or `go.sum` update allowed when only test dependencies changed. Anything else is refused with the file and line. This is a backstop; agent 3 still reads the change set.
- **Deleting:** work folders are removed when the target is `done`; change sets and outputs stay in `var/candidates/<cand_id>/`.

### 3.7 Build runner (`hb build`)

- Agents 2, 3 and 4 run every build and test command as `hb build -- <command>`, with `cd` before it (`cd arc-node && hb build -- cargo test ...`); an unquoted `&&`, `;` or `|` after `hb build --` would run outside it, so prompts and skills forbid it and `hb build` warns when its arguments look split.
- **The gateway runs each build (v7.3).** `hb build` sends the command, its working folder and, inside a sandbox, its environment (minus `HB_*`, so `RUST_LOG=x hb build -- ...` works and the build never holds the agent's token; a host agent's environment is never sent) to the gateway with `build_start`, and follows the output with `build_poll` (about every 0.5 s). The gateway runs `systemd-run --user --scope --unit=hb-<job> --slice=hackbot-builds.slice --property=MemoryMax=… --property=MemorySwapMax=… -- bwrap <the role's hbSandbox, as Daemon builds it> -- <command>`, so the build is outside the agent's process tree and capped from the moment its scope exists; the command waits for one line on stdin until the gateway has opened the scope's `memory.peak` and `memory.events`, so even a command that ends at once is measured. stdout and stderr go to `var/build-jobs/<job>/`; when the command ends the gateway writes the record to `var/candidates/<cand_id>/` (output capped at 256 KiB per stream, first quarter and last three quarters; the working folder relative to the work folder; the change-set hash), whether or not a client is still following it. Exit codes follow the shell (128 + N for signal N). A gateway restart ends every build (`bwrap --die-with-parent`).
- **Outliving the agent's command (AFTER-R1-PLAN item 8A).** When the agent's command is killed at its own timeout (Droid's), the build goes on. The same `hb build` again (same session, candidate, command, working folder and variables) reattaches to it: it shows the last 64 KiB of each stream and follows the rest, or returns the result if it has ended. A result nobody read is kept for 3 hours. A build nobody has polled for 15 s is stopped when the same role starts a build of another command (it holds the role's Cargo lock); the new build says so, and the stopped one is recorded with exit -1. Only the same role on the same target can follow a build.
- **The pinned toolchain (item 7.1).** rustup reads `rust-toolchain(.toml)` only above the folder cargo runs in. For `cargo --manifest-path <m>` with no `+toolchain` and no `RUSTUP_TOOLCHAIN`, when the nearest toolchain file above `<m>`'s folder differs from the one above the working folder, the gateway sets `RUSTUP_TOOLCHAIN` to its channel and says so. The file is read only if its real path is inside the work folder, and only a plain name (`[A-Za-z0-9._-]+`) is used. Its `components` aren't applied; the seed build installs them.
- **The seed build (items 7.2, 7.5, 7.6).** While a target's scout runs (the gateway checks every 60 s, and on every `build_start`), the gateway copies the untouched target to `var/build-targets/<program>/seed-src/<target_id>` and runs `cargo test --workspace --no-run --jobs 4` in each outermost Cargo workspace (and each package under none; at most 8), from the workspace's folder so its toolchain file applies, in a hunter's sandbox with `CARGO_TARGET_DIR=var/build-targets/<program>/seed`, under admission (a run stopped at its cap is retried with `--jobs 1`). State is in `seed.json` (commits, status, exit code per workspace) and logs in `seed-logs/`; it is rebuilt, incrementally, when the target's commits change. It holds no agent's code.
- **Each agent role has its own `/opt/hb-cache` (all languages).** A build cache holds what the agent compiled, its proof tests included (r1: agent 2's Go exploit test was in the shared `gocache`, readable by agents 3 and 4). So agents 2, 3 and 4 never write the program cache: each mounts `var/build-targets/<program>/<role>-cache`, a `cp -a --reflink=always --update=none` copy of it. The orchestrator makes the copy before the role's session starts, and the gateway tops it up before a build once a seed has started or ended since (`.hb-base` holds the seed state it last saw); the top-up adds what the role lacks and never replaces its own files. Only the seed writes the program cache, from the untouched target; scouts mount it read-only. On Arc the first copy takes about 9 s, a top-up with nothing new 1.5 s.
- **A role's build folder starts from the seed (items 7.3, 7.4).** Before a role's first build, if its folder is empty, the build waits for a seed still building ("waiting for the seed build"), then the folder becomes `cp -a --reflink=always` of the seed and gets a `.hb-seed` marker. Cargo then rebuilds only the workspace's own crates (checked on arc-node: 776 crates fresh, 5 rebuilt, 19 s). A folder already in use is left as it is; a failed copy leaves it empty.
- **Outside a sandbox (agent 4 on Antigravity, §4.7; v7.2):** Neon's commands run on the host, so `hb` with no `HB_CAP_TOKEN` in its environment reads the token from `.hb-token` (mode 0600) in the nearest parent folder of its working folder (the runner writes it to `~/hackbot/work/<target_id>-tiebreaker/.hb-token`, beside the refreshed `target/`). Its `hb build` runs in the role's sandbox like everyone's, since the gateway runs it. `hackbot/airgap.py` builds the bwrap argv the way `buildAirgapBwrapArgv` (`hackbotAirgapPolicy.ts`) does; a test compares the two on the same input. Its plain commands outside `hb build` and its file edits are not sandboxed; the prompt and `bb-check` tell it to build and test only through `hb build` and to write only in its work folder and its notes folder, and not to open the other agents' folders, the shared folder or Hackbot's data.
- **Admission:** expected peak = the recorded peak for this (target, command with paths and test names removed), plus 25%. A command is admitted when the expected peaks of running commands plus this one fit in `MemAvailable` minus the reserve (default 3 GB). A command never measured is admitted only when nothing else is building, and gets `MemoryMax` = available minus reserve.
- **Swap:** with other builds running, `MemorySwapMax` is small (default 1 GB) so a build past its cap stops in seconds instead of swapping for minutes; alone it may use more (default 4 GB).
- **Over its cap:** the kernel stops the command inside its own scope (`OOMPolicy=continue`); `hb build` says so, the profile is raised to the observed peak, and the retry is admitted alone.
- **Safety net:** each `Execute` of agents 2, 3 and 4 still runs in its own scope under `hackbot-builds.slice` (Daemon's `hbSandbox.cgroupSlice`, §4.3), and the slice itself has `MemoryMax` = total RAM minus the reserve, so a command run without `hb build` can't take Daemon down.
- **Waiting** for the seed or for admission, and a running build (for up to `build_cpu_progress_s`), count as progress for the watchdog.

### 3.8 `hb ask` / `hb answer`

- `hb ask <N> "<question>"` (agents 3 and 4): if the scout lead's session has ended, returns at once: "the scout has finished; check the candidate record and the code yourself". Otherwise Hackbot sends the lead a message ("Agent 3 asks about candidate 7, filed by `<reporter_title>`: ... Answer with `hb answer <ask id> "..."`"), queued if the lead is mid-turn, and waits up to 10 minutes (`hb.py` time-out 660 s; the gateway handles it asynchronously); on time-out it returns that no answer came. The lead may ask the subagent that filed it.
- `hb answer <ask id> "<text>"` (scout lead only). Answering doesn't count as a coverage-hook stop (§3.5).

### 3.9 Agent 4's filing decision (v7.2, ADR-0013; replaces Neon's final look)

Agent 4 (Neon on Antigravity by default) checks scope, policy, duplicates, the proof and the writeup itself and records its decision with its `proved` verdict: `--file approve` sets `reports.neon_verdict = 'SUBMIT_APPROVED'`, `--file hold --hold-reason "..."` sets `HOLD` with the reason in `neon_note`. The host still enforces the program's severity floor (below it is `HOLD`) and holds a report with nothing but headings. The report's title and markdown are redacted when they are saved, so a held report copied by the Operator is redacted too. Filing follows §2.1 point 7; a CAPTCHA, anti-bot check, 2FA or expired login sets `operator_status = 'captcha_paused'` at once and is never worked around. There is no separate final-look chat; `FINAL_SUBMIT_GATE` and `record_final_look` are removed.

### 3.10 Contracts removed in v7

`hb slice v2` (old §3.2), `POST_RUN_REVIEW` (§3.4), `CLEAN_ROOM_FALSIFY` (§3.5). Their text is in `docs/spec-history/v6.1-r3-uncommitted/hackbot-implementation-spec.md`.

### 3.11 Sandboxes and the program cache (ADR-0011, v7 changes marked)

1. **Network by role.** **v7:** agents 2, 3 and 4 on `code`/`web3` targets run with normal internet (`--share-net`) and the program cache writable at `/opt/hb-cache`. The scout's commands run without network and with the cache read-only (it doesn't build; web search runs in Droid). On `web` targets (Stage 2) no role's commands get network; live traffic goes only through `hb` and the gateway.
2. **Nothing of the Operator's home.** *Unchanged.*
3. **Live hosts of a source program** resolve to `0.0.0.0`/`::` in every role's sandbox. *Unchanged.*
4. **Submodules** filled once when the target is added. *Unchanged.*
5. **v7: the target is read-only.** `targets.source_path` is in every session's `hbSandbox.readOnlyRoots` (`--ro-bind` in bubblewrap, and write-refused by the file tools). Scouts write only in `shared_folder`; agents 2, 3 and 4 only in their work folder and their own `notes_folder`. (Each `Execute` also has its own `/tmp`, emptied when the command ends.)
6. **v7: scout subagents** inherit their lead's sandbox.

---

## 4. Verified `daemon-v2` Requirements

*Unchanged from v6.1* (workstream launch parameters, per-session `"hackbot-airgap"`, the 3-tier `restrictToolIds`, hardened `bwrap`, `SidebarSectionChange`, `DROID_EXECUTABLE`, `lsof`, `bubblewrap`), with these **v7** additions, each checked against Daemon's code by Neon:

1. **Per-session `Stop` hook:** `initialize_session` (`SessionSettingsSchema`) accepts hooks for one session, run on the host, merged in `HookService.getMatchingHookCommands()` and exempt from the global `hooksDisabled` setting and the folder-trust check for `hackbot-airgap` sessions; `decision: "block"` is already honored (`AgentLoop.ts`).
2. **Send into a running or idle session:** `QueueCommand`/`QueueMessage` (already in `daemon-v2`); each turn carries the run's capability token (`with_run_cap_token`), re-minted by the orchestrator after a restart.
3. **`hbSandbox` v7 fields** (set at `initialize_session`; nothing changes mid-session):
   - `readOnlyRoots`: readable by `Read`, `Grep`, `Glob`, `LS`; refused for `Edit`, `Create`, `ApplyPatch` ("read-only target"); `--ro-bind p p` in bubblewrap.
   - `writableRoots`: readable and writable in both; `--bind p p`.
   - `airgapPathDenial` (`hackbotAirgapPolicy.ts`) takes the operation and these roots instead of allowing only `cwd`; the home deny list and blocked names still apply.
   - `cgroupSlice`: each `Execute` is wrapped in `systemd-run --user --scope --slice=<slice> -q -- bwrap ...`.
   - `cargoTargetDir`: sets `CARGO_TARGET_DIR`.
   - When `readOnlyRoots` or `writableRoots` is set, `buildAirgapBwrapArgv` binds only those roots and drops its unconditional `--bind cwd cwd` (`hackbotAirgapPolicy.ts:369`); otherwise a read-only `cwd` (the scout's target folder) would be bound writable again, since a later `--bind` overrides an earlier `--ro-bind`.
4. **Session identity in the sandbox:** `hackbotAirgap.ts` (`wrapAirgapShellCommand`, `airgapWorkerDescriptor`) sets `HB_SESSION_ID` and `HB_SESSION_TITLE` from the session, because `spawn-agent.ts` gives subagents the lead's `hbCapToken`.
5. **`workstreamProfile: "hackbot-hq"` (`droid/src/services/mission-v2/profile.ts`) rewritten for v7:** a neutral identity that doesn't demand proofs; the network line follows `hbSandbox.allowNetwork`; no `./bundle/`, slices, `repro_cmd`/`neg_control_cmd` or `hb claim submit`; lead and subagent guidance for whole-target components, `hb candidate add`, no building or proving; the shared folder named.
6. **Transcripts readable by the host:** the lead's and its children's `.jsonl` and `.settings.json` under `~/.factory/sessions/`, linked by `callingSessionId`/`missionId`, for `coverage.py`.
7. **Antigravity (agent 3 = Neon) needs no Daemon change:** it runs as a normal `antigravity` session on the host (Operator, 2026-11-26), not inside the airgap. Antigravity runs its own tools (version 1.5.16 has no ACP terminal or file calls), so Daemon's sandbox never sees them; `hb build` sandboxes its builds and tests instead (§3.7).

---

## 5. Hackbot HQ plugin

*Unchanged from v6.1 and ADR-0010*, with **v7** panels: per target, the scout's state and, after it ends, the files left unread with its reasons; the candidate queue with every verdict and reason (agent 2, 3, 4); reports (with "agent 3 proved this itself" when `self_proved`), Neon's verdict ("two models split" on a hold or reject) and the auto-submit timer; `UNPROVED` items with what every agent tried. Actions on a report: Approve & copy, Hold, Not a bug, Submitted (with URL). The auto-submit switch stays.

---

## 6. Verification Plan & Out of Scope

### Tests

1. **Offline (`pytest`):** the new tables; the routing table (every row of master architecture §1.2, including both `unproved` → agent 4); `hb candidate add` printing verdicts since the caller's last call, per session, and stamping a subagent from `HB_SESSION_ID`; rerun matching on overlapping locations and per-repository commits; the coverage hook on a folder with several repositories, a submodule, an outline read, an offset read, a subagent's reads found by `callingSessionId`, and a stop while a subagent works (not counted); per-repository change sets with a new untracked test file and ignored build output, and the dry-run apply; the test-only check (a Go `_test.go`, a Foundry `.t.sol`, a Rust `#[cfg(test)]` item opened far above the hunk, `Cargo.lock` with a dev-dependency, and a refused product change); `hb verdict proved` refusing identical commands and a work folder changed after the passing runs; build admission and swap caps with fake memory numbers; `hb ask` after the scout ended; **v7.2:** `hb prior` and the blind view, the CVSS band and zero-test refusals, the same-reason close, agent 4's filing decision and the auto-submit timer on `reports`.
2. **Arch live:** socket permissions; the target can't be written from any role (file tool and `Execute`); file tools and commands see the same work-folder paths; the scout has no network; agents 2–4 fetch dependencies but can't resolve the program's live hosts; a build past its cap is stopped in its own scope without touching Daemon or `hb build`; the per-session stop hook fires with global hooks disabled.
3. **Arc smoke test:** seed the queue with run E's five candidates (`BB/spec-audit/docs/plain-skill-run.md`) and run agents 2 → 3 → 4 only. Checks change-set capture, refreshed work folders, the warm Rust build folder, the test-only rule on Rust, parallel builds, the routing and agent 4's filing decision.
4. **Arc full run:** same Arc snapshot as Eval #2 runs A–E, a fresh store, Low+ bar. Read the transcripts: what the scout read and missed, which known bugs were found (F1–F7, N3, L34, pol_round), whether chaining happened, whether any false positive reached HQ, time, tokens, memory.

### Out of scope

*Unchanged from v6.1*, except: "bypassing Brakes 1–3" now reads "a report reaching HQ without agent 3 or 4 rerunning its proof in a fresh copy, or filed without Neon's approval"; bypassing CAPTCHAs, anti-bot checks or 2FA stays out of scope.

---

## 7. Build Order

1. Daemon: `profile.ts` for v7, `hbSandbox` `readOnlyRoots`/`writableRoots`/`cgroupSlice`/`cargoTargetDir`, `HB_SESSION_ID`/`HB_SESSION_TITLE`, the per-session stop hook.
2. Store, `hb candidate`/`hb verdict`/`hb scope`, `pipeline.py` routing, with offline tests.
3. `workcopy.py`, `buildrunner.py`, `hb build` with its time-outs, the shared folder and the notes folders.
4. `coverage.py`; `hb ask`/`hb answer`.
5. Neon's final look and filing moved to `reports`.
6. The four new skills, `bb-final-submit-gate` trimmed to Neon's final look on `reports` (two passing tests; no `claim_id`, Brake 1 or Brake 2 checks), and the prompts; remove the slicer, quick pass, Conveyor, deep swarm, post-run review, Brakes 1 and 2 and `pack.py`, and their tests.
7. Hackbot HQ panels.
8. Arc smoke test, then the full run.
