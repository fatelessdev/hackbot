# Changes planned after run r1 (Operator, 2026-11-26)

Agreed with the Operator while r1 runs. None of it is built yet. It is built after r1 finishes, on top of the
uncommitted v7.2 fixes. **r2 doesn't start until the Operator says so.**

## 1. Scouts only see final outcomes

**Status (2026-11-27, after DeepSeek r1 Haiku review): Un-held — build this.** Original `r1` put this on hold thinking DoS narrowing cost nothing, but the 17 Haiku 5.5 reviews of DeepSeek `r1` refuted that: exposing mid-run prover drops (`c1`/`c2`) in `hb candidate list` / `hb candidate add` (`hbops.py:247-266`) triggered `lead-deepseek` (`L7502-7524`) to broadcast a blanket DoS/availability ban across 9+ subagents, producing 0-candidate runs (`sub-03a`, `sub-02`, `sub-13`) and dropping `N5`, `N7`, `M29`, and even `c27`'s `decided.rs:277-291` cleanup-before-finalize amplifier.

**Problem.** The scout sees agent 2's mid-run drop verdicts in `hb candidate add` and `hb candidate list`, which causes the scout lead and subagents to self-censor DoS/policy primitives mid-run (as proved in DeepSeek `r1`: `c1`/`c2` drops triggered the lead's blanket availability ban). Removing `hb ask` (§3) already closes the agent 3/4 blind-prior leak vector; this change solves scout mid-run self-filtering.

**Change.** A scout (lead or subagent) never learns a candidate's outcome until the candidate is final (`closed`,
`reported` or `unproved`). Until then:
- `hb candidate list` and `hb candidate show`, run by a scout, show the candidate as "being judged", with no verdict,
  no reason and no stage;
- the feedback printed by `hb candidate add` has nothing about it.

Once a candidate is final, its outcome is fed back **once**, as one line per candidate (not one per verdict).

**Result.** Scouts run cleanly on the scouting floor without reacting to intermediate prover drops, and only receive final outcomes (with full reasons, §2) after settlement.

**Later, optional (only if the Operator asks):** the shared folder was hidden from agents 3 and 4 because the scout's
notes could carry agent 2's verdicts. With this change they can't, so the folder could be opened to agents 3 and 4 again.

## 2. Feedback carries the deciding agent's whole reason

**Measured in r1:** every verdict reason was longer than today's 240-character cut. Typical lengths are about 1,600
characters for agent 2, 1,850 for agent 3 and 1,700 for agent 4; the longest was 2,630. So the scout saw only the
setup, not the part that says why.

**Change.** For each final candidate, the feedback line carries the reason of the agent that decided it (the last one
that judged it). It is shown whole, with a 4,000-character cap as a safety net. The line also carries the outcome, the
drop rule, and for a duplicate the candidate it duplicates.

**Size.** At r1's lengths that's about 2,000 characters (500 tokens) per final candidate, and at most 1,000 tokens at
the cap. A woken scout that missed 10 outcomes gets about 5,000 tokens (10,000 at the cap).

## 3. Drop `hb ask` / `hb answer` entirely (instead of ended-scout waking)

**Status (2026-11-27, Operator decision after DeepSeek r1 review): Remove `hb ask` / `hb answer` completely.**

- **Why:** Across both runs (`85` candidates: `20` Original `r1` + `65` DeepSeek `r1`), `SELECT count(*) FROM asks = 0`. Agents 2–4 use stronger models than scouts, inspect code (or `web` `observations`/`actor_objects`) directly, and shouldn't rely on scout claims that have already contained false assertions (`sub-13`, `sub-01`).
- **Cleanup:** Remove `hb ask` / `hb answer` from `hb.py`, `hbops.py` (`ROLE_OPS`, `OP_TIMEOUT_S["ask"]`), `orchestrator.py` ask routing, `coverage.py` (`answering_ask`), and `docs/hackbot-agent-prompts.md` / `skills/bb-*`. Eliminates ended-scout `hb ask` waking, token re-activation for asks, the 10-minute synchronous socket block, and the blind-prior leak channel in one stroke.

## 4. Replace ended-scout waking (prev. Items 4–6) with a Stateless Post-Proof Chainer Pass

**Status (2026-11-27, Operator decision): Supersedes prev. Items 4, 5, and 6 (waking an ended scout + token re-activation + outcome wakes).**

- **Why ended-scout waking is dropped:** Reviving an hours-old scout lead and its archived subagents is fragile and redundant — every proved DeepSeek `r1` bug already spawned variant/duplicate clusters during scouting, and mass-restoring archived subagents after just 25–32 min already hit `model_provider_unavailable` timeouts on `>=7/15` subagents.
- **New design — one fresh, stateless Post-Proof Chainer pass:** Once the first proving wave settles (when `>=1` bug is `reported`, or at end-of-target before `done`), launch **one single strong-model session** (fresh context, no subagent swarm, no ended-scout token resurrection):
  1. **Inputs (already on disk):** every `reported` (proved) bug, every `closed` candidate (especially real primitives dropped on `bar`/`policy`), and all `notes/*.md` files (including each scout's excluded-class primitives section).
  2. **Job 1 — Cross-primitive chaining:** check whether any proved bug + dropped primitive, or pair of dropped primitives, combines into a higher-impact in-scope exploit across components/roles (`--chain-of`).
  3. **Job 2 — Sibling-pattern variant scan:** for each proved root-cause pattern, scan the target (`code`/`web3` repo or `web` `observations`/routes) for *separate* locations that need their own fix ("same mistake made separately elsewhere, not another trigger for the already-proved instance").
  4. **Routing:** any new candidate filed by the Chainer runs once through the normal A2 → A3 → A4 pipeline (read-only/one-pass cap; no wake loops). Running scouts do not need live proved-bug push interrupts either — scouts simply receive final outcomes on their next `hb candidate add` (Item 2).

## 5. ~~The woken scout's permissions~~ *(Removed — superseded by §3 & §4)*

No ended-scout token re-activation needed: `hb ask` is removed (§3) and post-proof chaining runs as its own scoped run (§4).

## 6. ~~How proved outcomes wake the scout~~ *(Replaced — see §4)*

Running scouts still receive final outcomes (drops, duplicates, `unproved`, `reported`) once finalized via `hb candidate add` with full deciding reasons (§1–§2), without live proved-bug interruptions or ended-scout wakes (§4).

## 7. Builds: the pinned toolchain, a shared seed, and other roles' build folders hidden

**Status (2026-11-26): built, all six parts, not committed.** `hackbot/buildjobs.py` (`pinned_toolchain`),
`hackbot/seeds.py`, `cache.role_sandbox` (`var/build-targets/<prg>/<role>`), spec §3.6–3.7, architecture §6.3–6.4,
glossary. Verified by tests (`tests/test_gateway_v7.py`): the toolchain rule (manifest above a pinned folder,
`+toolchain`, `RUSTUP_TOOLCHAIN`, a symlink out of the work folder, a channel that isn't a plain name); the seed is
built once per commit set, a role's first build waits for it and starts from a copy, a later build doesn't copy again;
which folders the seed builds; the role folder is outside the program cache; a real `hb build` through systemd-run and
bwrap builds in `var/build-targets/<prg>/prover`. The reuse on arc-node was checked before building (776 crates
fresh, 5 rebuilt, 19 s). Not yet seen live: the seed on the real Arc target, which the DeepSeek rerun shows first.

**Added 2026-11-26 (Operator): every build cache, not only Cargo's.** Found while staging the rerun: the program cache's
`gocache` (shared by every role, kept between runs) held r1 agent 2's compiled Go proof test
(`initialize_unauth_exploit_test.go`, its test names and assertion text), readable by any agent with `strings`. Each
agent role now mounts its own reflink copy of the program cache (`var/build-targets/<prg>/<role>-cache`), made before
its session starts and topped up after each seed; only the seed writes the program cache. One rule for every language,
no per-language code. Verified by test (a role's cache gets the program cache's downloads and the seed's builds, and
what the role compiles never reaches the program cache; the test fails without the change) and the full suite. Warming
Go, Foundry or npm in the seed is not built; those compile cold once per role.

**Observed live in the DeepSeek r1 rerun (2026-11-26/27):**
- `malachite/code` seed succeeded (`jobs=4`, `exit_code=0`), `.hb-seed` markers were created for all 3 roles, `c15` prover compiled `81` crates in `27 s` and checker verified in ~`3 min`, and per-role `/opt/hb-cache` (`<role>-cache`) prevented all cross-role Go/build leaks.
- `arc-node` workspace seed (`cargo test --workspace --no-run`) OOM-killed (`SIGKILL`, `killed_at_cap: true`, `exit_code: 101`) at both `--jobs 4` and `--jobs 1` inside heavy integration test crates (`arc-test-integration`, `arc-eth-engine` integration test, `arc-execution-e2e`), leaving `arc-evm` / `arc-execution-txpool` partially unseeded (`253–390` crates rebuilt on `c16`: `22m` prover, `66m` checker, `55m` tiebreaker) — tracked in item 12.3 below. Agent 3 also ran `sh -c 'cd malachite/code && cargo test ...'` on `c27`, bypassing `pinned_toolchain`'s `argv[0] == "cargo"` check.

**Found in r1.**
- Agent 3 ran `cargo --manifest-path arc-node/Cargo.toml` from the top of its copy. rustup looks for
  `rust-toolchain.toml` in the folder cargo runs from, so it built with stable 1.100 instead of arc-node's pinned 1.93.0,
  which agent 2 used.
- Each role's Cargo build folder (`program-caches/<prg>/targets/<role>`) starts empty, so agent 3 compiled arc-node's
  whole dependency tree from scratch (about 40 minutes at `-j 1`) after agent 2 had just done the same.
- The whole program cache is bound at `/opt/hb-cache`, `targets/` included, so every role can read (and, with the
  network, write) the other roles' build folders. Agent 2's compiled proof test (`deps/denylist_pending_tx_bypass-*`
  and its `.d` file naming the test's source) was readable by agent 3 before its prior. Agent 3's transcript in r1 never
  touched `/opt/hb-cache/targets`.

**Change.**
1. `hb build` applies the target's toolchain file for the folder the build is about: the nearest `rust-toolchain(.toml)`
   above the `--manifest-path` (or the cwd), by setting `RUSTUP_TOOLCHAIN`.
2. A seed build per program: Hackbot builds the untouched target once (`cargo test --no-run` for each Cargo workspace,
   pinned toolchain, under build admission), while the scout reads. It contains no agent's code.
3. A new or empty role build folder starts as a btrfs reflink copy of the seed (`cp -a --reflink=always`): instant, no
   extra disk until it diverges. Each role still has its own folder, so builds don't wait on Cargo's lock and nothing
   one agent compiled is visible to another. Dependencies are reused; only workspace crates rebuild (their fingerprints
   include the work copy's path). Check the reuse on arc-node before relying on it.
4. Role build folders move out of the program cache (for example `var/build-targets/<prg>/<role>`), so `/opt/hb-cache`
   no longer shows them. This is a Hackbot-only change: Daemon binds `cargoTargetDir` on its own.
5. The seed starts when the scout starts, and stays with the program, so a rerun of the same target starts with its
   dependencies built. When the target's commits change, the seed is rebuilt incrementally.
6. A role's first build of a workspace whose seed is still building waits for the seed rather than compiling the same
   dependencies beside it, then starts from the copy.

**Decided (Operator, 2026-11-26):** builds aren't made strictly one at a time. Admission already runs big builds alone
(never measured, or killed at the cap last time) and lets small measured ones share, so a 1-second test rerun doesn't
wait behind a 20-minute build. Sharing one build folder between roles was rejected: it would put agent 2's compiled
proof in agent 3's folder. The seed copy gives the shared dependency build without that.

## 8. A long build outliving the agent's command timeout

**Status (2026-11-26): option A built (the Operator's choice), not committed.** The gateway runs each build itself, in
the role's sandbox (`build_start`/`build_poll`, `hackbot/buildjobs.py`); `hb build` only follows it. The same
`hb build` again reattaches to a running build or returns an unread result (kept 3 hours). It matches on the exact
command, not on the admission key, since that key drops test-name filters and two filters would share a result. A
build nobody has followed for 15 s is stopped by the same role's next build of another command (it holds the Cargo
lock), and is recorded with exit -1. Verified by tests: a build whose client goes away keeps running, counts as progress,
is recorded, and the same `hb build` returns its result once; a detached build is stopped by the next one; the
real-sandbox build still records its memory peak (the command waits on stdin until the gateway watches its scope). The
skills were not changed (option B not taken). Verified live in the DeepSeek r1 rerun (2026-11-26/27): `0` `build_lost` kills across `67` builds (vs. `1` in original `r1`), including `66.1`-minute and `55.1`-minute builds on `c16` that outlived Droid's 15-minute timeout.

**Found in r1.** A command an agent runs is killed when it reaches the agent's own command timeout (Droid's), not
Hackbot's memory cap. Agent 3's first rerun of candidate 20's proof had a 900-second timeout and was killed at exactly
15 minutes (`build_lost` at 12:23:25 UTC). It retried with 1,800 seconds. Cargo keeps finished crates, so only the crate
in progress is lost, but a build longer than the timeout needs one try per timeout.

**Options, to choose between later.**
- `hb build` keeps the build running when the agent's command is killed, and the agent reattaches to it (or reads its
  result) with the next `hb build` of the same command.
- The bb-prove and bb-check skills tell agents to give a build a timeout as long as it needs.

The seed build (item 7) should make long builds rare, since dependencies are already built. Decide after seeing how often
it still happens.

## 10. The r1 review, and what follows from it (Operator, 2026-11-26)

### How the eval is scored

The eval measures finding bugs at the frozen snapshot. A later upstream fix or a later public issue never counts
against a finding. Only exclusions that don't depend on time apply: DoS, MITM or missing TLS, a trusted or privileged
actor, design or dev-only code, unreachable in Arc, plus Arc's own rulings. Those rulings are added to the program
notes after the evals, not before.

- **Strict bugs (submittable class):** N16, which r1 found and proved, and M2, which r1 missed. M1 is borderline.
  The strict set has only 2 bugs, too few to tell setups apart.
- **Availability bugs (secondary measure of reading quality, not a target):** 22 real ones. mimo-script found 14,
  neon 11, r1 7, hydrogen 6.
- K1–K3 were not raised in r1 (K2 skipped with a reason). c9 over-claimed.

Score the next runs on strict bugs first, and use the availability count only as a measure of how carefully the scout
reads.

### What the review found (7 Haiku reviewers, `~/hackbot/eval3/r1-review/reports/`)

Transcripts are in `~/hackbot/eval3/r1-review/*.txt`. The lead was Muse Spark 1.3; all subagents were MiMo V2.6 Flash.

1. **The code was on screen, but the scout didn't follow what it led to.** This is the main cause, and it is the cause
   of M2. The two halves of M2 were read about 4,000 transcript lines apart: the vote lookahead in `vote.rs` and the
   replay path in `entry.rs`/`wal_replay`. The scout never traced replayed votes through the lookahead check. The
   prompts asked for this check: bb-scout habit 4 names replay ("error, retry, fallback, restart, recovery, replay"),
   and habit 1 says not to trust comments. The model didn't apply them.
   - The same failure appears in about 20 other misses, none of them submittable on Arc:
     - misreads: M9 ("state machine guards it. OK" when the result is a stall), M22, M24 (a cap read in one function
       and assumed to cover the whole handler), M26, M13;
     - read but never analysed: M11, M12, M15, M19, M20, N5, N7;
     - never opened: N19 (quake).
   - These show M2 was not bad luck.
2. **DoS/MITM self-filtering in scouts cost nothing submittable.** M16 ("Minor DoS … Probably not worth reporting",
   `sub-malachite-core.txt:5419`), M33, M25, N13 and the N8 panic angle were dismissed on DoS, config or design
   grounds. All five are excluded on Arc. The MITM steering hid nothing, because cands 2, 3 and 12 were filed anyway.
   After seeing drops, the node scout stopped chasing DoS-class leads (L11307), and the EVM scout wrote "the honest
   outcome may be zero candidates". That scout still went on to file c20, the real bug. On Arc, not chasing DoS is
   fine; on a program that pays for DoS, its brief carries that policy.
3. **Zero notes were written.** Notes were optional ("keep any notes in …"), and Daemon's HQ agent prompt has no
   notes line at all.
4. **Lead process.**
   - The lead's area split left the WAL seam unowned.
   - Areas were uneven in size (can't be helped).
   - It sent unverified orders.
   - It spent 74 of 94 minutes asleep.
   - It archived agents before their coverage was done.
   - It gave `bb-domain-web3` only to the contracts agent.
   - The lead should not sleep: it should read subagent notes, look for chains and advise.
5. **Other findings.**
   - c20's window story was wrong: reth's pool maintenance never revalidates, so the bug is stronger than filed.
   - The checkers wrongly dropped c1 (N4) and c4 (an `assert_eq!` panic in the serving path).
   - WebSearch returned junk 11 times out of 12.
   - Line citations in candidates were often wrong.
   - The outline from a bare Read was inconsistent.
   - `scripts/register-validator.sh` has hardcoded keys, probably devnet. The node reviewer printed 14-character
     prefixes of them.

### Why Daemon's shared space was turned off (Antigravity session b501e571)

`~/Documents/hackbot-arch-transfer/antigravity-session/`

- The decision came from Opus's workstream overview (`scratch/opus-workstream-architecture-overview.md:172,659`).
  It cited `daemon/MEMORY.md:343`, which says Missions 2.0 shared spaces stay off because they need Factory's cloud.
- Antigravity repeated it at step 2171 ("a server-side shared context space … which doesn't exist under local
  hackbot-airgap"), and the Operator accepted it at step 2172.
- The note was stale. Deviation 79 (commit `e3b37bd8`, 2026-11-06) had already made shared spaces local
  (`~/.factory/context/context.db`).
- The r1 workstream did have a space (`e5982950…`), and all 7 transcripts were published to it. Agents couldn't use
  it, for two reasons:
  - The prompt block and notices were left out.
  - The sandbox denies file tools on `~/.factory`, and shell commands have no network to reach
    `127.0.0.1:37643`.
- The other concern was real. Every agent in a workstream can read the space and the transcripts, so a checker inside
  the workstream wouldn't be blind. It is already solved: agents 2–4 run outside the workstream.

### Decisions

1. **Notes are required, in Hackbot's plain per-target folder.** Daemon's shared space is not used, and neither is
   Ledger. Ledger is built for delivering software with a human: a promise agreed through AskUser, a plan, a
   validation strategy, a delivery review and `progress.json`. If a live Progress view is wanted later, Hackbot writes
   `progress.json` from its database.
   - Rename "shared folder" to "notes folder" in our prompts. The lead prompt (`profile.ts`) says "keep notes in the
     shared folder", and the name collides with Daemon's shared folder.
   - Fixed layout, kept current as the scout reads, so it survives compaction:
     - files read, with line ranges;
     - leads dismissed, with a one-line reason;
     - "check later" items (r1 left M3's `RestartHeight` check undone);
     - hand-offs to other areas;
     - **excluded-class primitives**: one line each, with file, line and what it gives an attacker;
     - possible chains.
2. **Scouts keep following the program's policy for candidates.** Anything in an excluded class (DoS, MITM,
   privileged role, config default) goes into the notes as a primitive, not as a candidate. The lead reads that section
   when it looks for chains. A primitive becomes a candidate only when it chains into something in scope or its impact
   goes beyond the excluded class. This keeps the chain opening without flooding agents 2–4. Revisit after the DeepSeek
   run.
3. **Agent 2 keeps read access to the scout's notes.** A capable model told to build its own proof shouldn't copy the
   scout; if it does, that is a bigger problem. Add one line to `bb-prove`: the scout's notes and story are claims to
   check in the code, not evidence. Agents 3 and 4 still never see the notes (`prompts.py:134`). `hb prior` hides agent
   2's work from agents 3 and 4; it was never meant to hide the scout's reasoning from agent 2.
4. **Verdicts and drop reasons are shared with scouts** (the Operator wants this). Whether they arrive only after
   scouting ends is item 1, now on hold.
5. **WebSearch is turned off for HQ** (the Operator's order), after the DeepSeek run so that run matches r1. Where it
   is referenced:
   - Hackbot: `hackbot/config.py:22` (move `web_search` into `EXCLUDED_TOOLS`),
     `tests/test_ipc_tokens_and_profile.py:135,142`, the skills `bb-scout:20`, `bb-check:18` and `bb-hunt-web` (repo
     and `~/.factory/skills`), `docs/GLOSSARY.md:49` and `docs/hackbot-master-architecture.md:112`.
   - Daemon: the `profile.ts:107` sandbox line, the zgx locale strings `en.json:695,744,746` and their test
     `page_tests_b22.rs:418`.
   - Agents 2 and 3 never called it in r1.
6. **Lead work loop & Droid loops.** While agents work, the lead reads their notes, chains findings and advises instead of blocking in Bash `sleep` (`74m` Muse, `28.3m` DeepSeek) — enable **Droid loops** in `WORKSTREAM_LEAD_TOOLS` (`hackbot/config.py`, which currently restricts tools via `restrictToolIds`) so the lead wakes itself up on a schedule cleanly. Enforce coverage-before-archive in code/hooks rather than prompts (`bb-scout/SKILL.md:75` already forbade early archiving and was violated on all 15 subagents).
7. **Make sure the split covers every seam between components** (r1 left the WAL seam unowned).

### DeepSeek r1 rerun results (2026-11-26/27)

- **Setup & tally:** DeepSeek V4.1 Flash (lead + 16 subagents), Muse Spark 1.3 (Agent 2), Opus 4.8 (Agent 3), Gemini 4 Neon High (Agent 4); same prompts, policy notes, and WebSearch as original `r1`. Scouting finished in `1h 31m` (`18:21Z–19:52Z`) with `65` candidates (`60` closed, `5` reported including `c64` operator-approved from Agent 3's draft), `0` `hb ask` calls, and `0` cross-run leaks.
- **Strict eval score (timing-independent): `3` (vs. `1` in original `r1`):**
  - **`c15`** — brand-new `malachite` peer-exchange address-stuffing bypass of `persistent_peers_only` (missed by all 17+ prior runs; fixed in `malachite v0.8.1` `f20bebd9`; proved Medium, `SUBMIT_APPROVED`).
  - **`c16`** — `N16` denylist enforced only in the mempool (proved Low, `HOLD` noting `c28`/`c31` and `"when integrated"`).
  - **`c27`** — `M3`/`RestartHeight` WAL wipe equivocation (proved Medium after Neon recalibrated down from Agent 2/3's High; `SUBMIT_APPROVED`, though Circle already ruled `RestartHeight` Informative `#3659874` on H1).
  - Plus `2` proved dev/ops tooling OS command injections (`c19` `quake` `infra-data.json` SSH, `HOLD`; `c64` `arc-check.sh` bash arithmetic, operator-approved `HOLD`). Live-submittable today: `0`. **0 KMS false positives** (`c6` dropped `bar`, avoiding original `r1`'s `c9` `-5` rep approval).
- **Availability (22 bugs):** `7/22` raised as candidates (`M14`/`c1`, `M25`/`c25`, `M26`-class/`c44`+`c65`, `N13`/`c45`, `N19`/`c21`, `N21`/`c41`, `M39`/`c2`+`c13`), plus **~8+ more documented in `shared/*.md` notes (`M12`, `M18`, `M19`, `M22`, `M23`, `M24`, `M30`, `M31`, `M33`, `M34`, `N5`, `N7`, `N8`)** and deliberately withheld under DoS policy (`mal-sync-engine.md`: *"NOT filed: prover drops DoS by policy; lead steered away"*).
- **Model vs. Setup verdict:**
  - *Model drove coverage, notes & non-obvious bugs:* on the exact same prompts, DeepSeek wrote **14 structured note files** (`SPLIT.md`, `LEAD-NOTES.md`, 10 area files, 2 scratch) vs. `0`, cut lead sleep from `74/94 min` (`79%`) to `28.3/90.7 min` (`31%`), audited `quake` & `scripts/`, found brand-new `c15`, and avoided KMS false positives.
  - *Setup/prompts drove DoS withholding:* DeepSeek's scouts found ~15+ availability bugs and withheld half in notes due to the lead brief's H1 policy + `hb candidate list` drop feedback (validating Decision 2's 1-line excluded-class primitives; item 1 ready for final decision).
  - *`M2` still missed:* DeepSeek's `core-consensus` subagent read `vote.rs` (`MAX_FUTURE_ROUND_LOOKAHEAD`) and `start_height.rs` / WAL replay, yet never joined them — confirming Decision 6 (lead questioning subagents on crash/replay seams).

## 11. Then

- Tests for each change.
- Docs updated: implementation spec, master architecture, agent prompts, glossary, and the bb-scout skill.
- Full test suite.
- Check r1's stored `hb ask` questions (the `asks` table) for answers that passed on an earlier verdict before the asking agent's prior.
- Report to the Operator, and wait for the word before starting r2.

## 12. New fixes found in the DeepSeek r1 rerun (2026-11-27)

1. **Reject unportable proof harnesses & empty change sets (`c64`, `hbops.py`, `bb-prove`, `bb-check`):**
   - Refuse `hb verdict ... proved` in `hbops.py` when `--exploit` or `--control` references `notes_folder` or paths outside `work_path`.
   - Make `_apply_earlier_proof()` report empty patch sets plainly (`"Agent N's change set was empty"`) instead of saying `"is now applied"`.
   - State explicitly in `bb-prove` and `bb-check` that bash/script proof harnesses belong under `work_path/tests/`.
2. **Agent 4 safety-filter blocks (`c64`, `orchestrator.py`, `pipeline.py`):**
   - Detect provider safety-filter replies immediately in `_turn_failed()` (currently they end with `status: "completed"` and waste a nudge before pausing).
   - Start a fresh Agent 4 chat per candidate to avoid cumulative security-context buildup and cross-candidate bias.
   - Stop inlining the scout's raw candidate title in `pipeline.candidate_message()`.
3. **`arc-node` seed OOM & `sh -c` toolchain unwrap (`seeds.py`, `buildjobs.py`):**
   - Avoid whole-workspace OOM kills in heavy integration test binaries (`arc-test-integration`, `arc-eth-engine` integration test, `arc-execution-e2e`) by seeding `--lib --bins` (or per-package / skipping integration-test crates) so `arc-evm` / `arc-execution-txpool` actually get seeded.
   - Handle or document `sh -c 'cd <dir> && cargo ...'` bypassing `pinned_toolchain`'s `argv[0] == "cargo"` check.

## 13. New fixes from the 17 Claude Haiku 5.5 (`high`) DeepSeek r1 scout reviews (2026-11-27)

Synthesized in `~/hackbot/eval3/r1-deepseek-review/SYNTHESIS.md` (`17/17` reports under `~/hackbot/eval3/r1-deepseek-review/reports/`):

1. **`hb candidate add` safe text input, `--at` validation & `amend` (`hb.py:665-676`, `hbops.py:292-343`):**
   - Forcing multi-paragraph stories/titles into quoted shell flags caused `/bin/sh` backtick execution in 5 candidates (`c2`, `c4`, `c35`, `c37` → duplicate `c39`, `c58`), and having no `amend`/`withdraw` froze bad line cites (`c6`, `c8`, `c24`, `c56`, `c59`, `c61`).
   - Add `--story-file` / `--json-stdin` to `hb candidate add`, validate `--at` paths and line ranges against `target_path` at add time, warn/reject on shell artifacts (`command not found`), and add `hb candidate amend <id>` while `status == 'queued'`.
2. **Fix `pipeline.rerun_check` same-run overlap block (`pipeline.py:281-317`):**
   - Today `rerun_check` checks *all* `closed`/`reported` candidates on the target (including same-run ones!) by raw line-range overlap. That hard-blocked `c52` against `c2` twice, pressured `sub-07` to inflate `c51`'s `--new-evidence` to `"without privilege"` (while its `--story` stated admin upgrade required), and still returned `feedback: []` for true same-run duplicates (`c3`/`c5`, `c4`/`c32`, `c37`/`c39`) when the first candidate was `queued`/`proving`.
   - Restrict hard `--new-evidence` refusals to *earlier runs*; turn same-run line-range overlap (across all statuses) into a non-blocking advisory naming the overlapping `cand_id` and title.
3. **Fix silent plain-text subagent deliverable drops (Daemon / subagent Stop hook):**
   - Plain assistant text from subagents was silently discarded across 7+ agents (`sub-01`, `03b`, `04`, `07`, `10`, `12`, `13`); only `SendMessage` reached `lead-deepseek` (learned by trial-and-error at `19:48Z`, wasting ~20 min).
   - Auto-deliver a subagent's final assistant text to the lead in Daemon, or enforce `SendMessage` in a subagent Stop hook plus explicit instructions in `docs/hackbot-agent-prompts.md` §2.
4. **Fix `coverage.py` noise, `offset 17` gaps, outline traps & early archiving (`coverage.py:248-286,452-500`, `hb.py:359-415`, Daemon):**
   - DeepSeek `r1`'s `coverage_gaps_json` hit the 400-line cap (`limit_lines=400`), flooded by `tests/`, in-file `#[cfg(test)]` tails (which misaligned with `sub-03a`'s reads), and `25,295` lines of Grafana JSON; `sub-14` burned 32 min reviving for `offset 17` license headers (`lines 1–16`); and all 15 agents were archived *before* `coverage_hook` ran (`counted_stops == 0`), triggering the 30-minute archive-restore outage cascade (`model_provider_unavailable`).
   - Exclude test directories, in-file `#[cfg(test)]` tails, lock/dashboard/docs globs, and `<=25`-line leading comment headers *before* `limit_lines=400`; fix Daemon's inconsistent >200-line bare `Read` outline behavior (return code up to cap or hard error — prompt warnings in `bb-scout/SKILL.md:19` failed 75+ times); block `ArchiveAgent` in code/hooks until `coverage_hook` has run cleanly.
5. **Align `/opt/hb-cache` sandbox policy (`airgap.py:104-109` vs `cache.py:129,137`):**
   - `cache.py:129` omits `/opt/hb-cache` from `readOnlyRoots` (so `Read`/`Grep` denied it in `sub-04`/`sub-09`), yet `airgap.py:106` mounts `cacheDir` `--ro-bind` at `/opt/hb-cache` in `bwrap`, letting agents bypass `Read` denials via `Execute` (`find /`, `sed`, `rg`) or hallucinate unpinned behavior (`reth 1.7`, `ed25519-consensus` small-order keys).
   - Unify the policy for scouts: either stop mounting `cacheDir` for read-only scouts, or explicitly add read-only pinned dependency sources to `readOnlyRoots`.
6. **Enable Droid loops instead of Bash `sleep` (`config.py` `WORKSTREAM_LEAD_TOOLS` + `bb-scout`):**
   - `WORKSTREAM_LEAD_TOOLS` omits Droid's loop/wakeup tool under `restrictToolIds`, forcing leads into fixed Bash `sleep` loops (`28.3m` DeepSeek, `74m` Muse). Add Droid's loop primitive for `scout_lead` and drop Bash `sleep` polling.
7. **General structural scout, seam & review-tooling fixes (target-agnostic across all bounties):**
   - **Flow-based seam ownership (never split an admission guard from non-normal callers):** Split areas along end-to-end data and trust flows rather than arbitrary directory boundaries. Any component owning an admission gate/filter must also own (or explicitly trace) all non-normal entry paths—retry, recovery, replay, batch, fallback, migration, and cache-fill—with a mandatory *"early-return/drop guard × caller runtime state"* check *(e.g. `r1` missed Malachite `M2` because `on_vote`, `wal_replay`, and `votekeeper` were split across 3 subagents and nobody joined them)*.
   - **Mandatory consumer-absence verification for security policies:** Whenever a policy or security guard (blocklist, allowlist, RBAC, tenant isolation, signature/CSRF check, rate limit) is enforced in one layer, require a target-wide search across all execution, persistence, API, and state-transition consumers to prove no execution path bypasses it *(e.g. `r1` took 14m to disprove a false execution-layer assumption and `sub-04` missed the missing consumer wiring right inside `node.rs`)*.
   - **100% top-level surface accounting & tooling noise control:** Require `SPLIT.md` to map every top-level folder/surface explicitly. Distinguish dead unit-test fixtures from shipped initialization/deployment artifacts (Terraform, Helm/k8s, Dockerfiles, installers, CI workflows, genesis/seed JSON/YAML) so shipped configs are never silently excluded *(e.g. `r1` orphaned `scripts/`, `arcup/`, 6 `.github/workflows/`, and wrongly excluded `assets/*/genesis.json` which hid `c17`/`c58`)*. Cap filing to one candidate per root-cause family per area (list all sibling sinks in `--at` rather than 4 duplicate candidates like quake `c20`/`c29`/`c46`/`c59`), and give core shipped runtime surfaces higher prover priority than dev/test tooling.
   - **Note provenance, sibling cross-reads & scratch hygiene:** Require `VERIFIED(file:line | flow_id)` vs `UNVERIFIED` tags on every invariant written to `notes/*.md`—ban `"do not re-derive"` claims backed only by memory or code comments *(e.g. `sub-13`'s false `"own votes never WAL'd"` note poisoned `c50`)*; require subagents to cross-read sibling notes before finishing; and namespace scratch files as `<agent>-<slug>.md` to avoid collisions *(like `c18.md`/`c34.md`)*.
   - **Offline transcript renderer:** Emit `compaction_state` rows (hidden in `sub-01` & `sub-03b`) and avoid silent mid-file cuts in forensic transcript dumps.

## 14. Stage 2 (`web` — live XSS/IDOR/BOLA/SSRF) carryover matrix

When Stage 2 (`web` mode in `docs/hackbot-master-architecture.md` §3.1) runs the Scout → Prover → Checker → Tiebreaker + Chainer pipeline against live sites/APIs via `hb browse`/`hb fetch`/`hb recon`/`hb sweep`:

| Applies directly to Stage 2 (`web`) | Adaptation for `web` (same bug class) | Code/build-only — drop for Stage 2 (`web`) |
|---|---|---|
| **§1 & §2** (hide mid-run drops; 4,000-char final reason): stops web scouts from self-censoring after an early `bar`/`drop-list` drop on Self-XSS/CSP/CSRF | **§10 Dec. 2** (excluded primitives in notes): park info-leaks/CSRF/missing-headers/rate-limit gaps as 1-line primitives in notes so §4's Chainer can combine them | **§7 & §12.3** (Rust/Go toolchain pin, workspace seeds, `cacheDir` reflinks) |
| **§3** (drop `hb ask` / `hb answer` completely) & **§4** (Stateless Post-Proof Chainer pass: chain proved IDOR/SSRF + dropped open-redirect/info-leak primitives, or scan sibling API endpoints) | **§12.1** (portable harnesses in `work_path/tests/`, reject empty proofs): web proofs via `hb replay`/`hb fetch` scripts must verify runnable scripts live in `work_path` | **§8A** (long `hb build` outliving Droid timeout — no compiles in `web`) |
| **§10 Dec. 5** (disable `WebSearch` for scouts) & **§12.2** (Agent 4 fresh chat per candidate + safety-filter detection + strip raw title: XSS/SQLi/SSRF titles trigger the same filter) | **§13.4** (`coverage.py` noise filter + archive gate): exclude `.js`/`.css`/font/image/healthcheck assets before endpoint coverage caps and still gate `ArchiveAgent` on coverage | **§13.4** >200-line `Read` outlines, `#[cfg(test)]` Rust tails, and `offset 17` license headers |
| **§13.1 & §13.2** (`--story-file`/stdin, `--at` endpoint validation, `amend`, same-run advisory in `rerun_check`): XSS `<script>`/backtick/`$` payloads & GraphQL JSON get mangled worse than Rust in `/bin/sh`; distinct bugs on the same endpoint shouldn't hard-block | **§13.7** (flow-based seam ownership, policy consumer-absence checks across REST/GraphQL/webhooks/mobile APIs, 100% route/subdomain mapping, one root-cause per candidate, `VERIFIED(flow_id)` tags, sibling cross-reads, `<agent>-<slug>` scratch) | **§13.5** (`/opt/hb-cache` dependency reads — no Cargo/gomod deps in `web`) |
| **§13.3 & §13.6** (subagent `SendMessage` delivery fix + **Droid loops** for lead + coverage/archive gate + transcript `compaction_state` fix) | — | — |
