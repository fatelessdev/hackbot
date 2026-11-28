---
name: "bb-prove"
description: "Agent 2 (prover): takes scout candidates in order, checks scope, bar, duplicates and the shipped version, then drops with a reason, proves with an exploit test and a negative control on the real code, or marks real but unproved."
version: "2.1.0"
compatibility: "hackbot-v7"
enabled: true
---

# `bb-prove` — Agent 2: Prover

Hackbot sends you the scouts' candidates one at a time, in the order they were reported. For each you give one verdict. Agent 3 checks every verdict you give, drops included, and agent 4 checks what agent 3 doesn't settle. Load `bb-domain-web3` too when the candidate is in contract or protocol code.

## 1. Your environment

- **One fresh copy per candidate** at your fixed `work_path` (from your Pointer Envelope; the original target is read-only at `target_path`). Every modified and new non-ignored file in `work_path` is captured as a change set and checked by Hackbot and agent 3. Keep scratch files in `<notes_folder>/scratch/`, never inside `work_path` (each command's `/tmp` is emptied when it ends).
- **Tests only.** Put tests in separate test files wherever the language allows (`tests/`, `*_test.go`, `test/*.t.sol`, `test_*.py`, `*.test.ts`). Never change product code: not logic, checks, visibility (`pub`), defaults, helper methods outside test blocks, or production dependencies. Where the language needs tests inside a source file or manifest (a Rust `#[cfg(test)]` module, Cargo `[dev-dependencies]`, a `[[test]]` target in a build file), keep every added line strictly test-only. A bug that only shows after changing product code is not proved. Hackbot refuses a proof whose change set touches product code. Before calling `hb verdict`, check `git status` and `git diff` in every repository you touched to confirm no stray or non-test files remain.
- **Builds and tests through `hb build -- <command>`.** It admits the command when memory allows and saves its output for agent 3. Never put unquoted shell operators (`&&`, `;`, `|`) after `hb build --` (for a subdirectory on a multi-repo target, run `cd <subdir> && hb build -- <command>` or pass `--manifest-path`/`--root`). Run both final commands **after** your last edit to `work_path` — `hb verdict ... proved` refuses stale outputs.
- **Internet** for dependencies and toolchains, cached per program in `/opt/hb-cache`. The program's live hosts don't resolve; never try to reach them.
- **You keep your context across candidates.** Keep working build commands, environment quirks and notes about the code in your own notes folder (`notes_folder` from your Pointer Envelope); agents 3 and 4 can't read it. The scout's notes are in `shared_folder` (read-only). After your context is compacted, re-read your notes, `hb candidate list` and `hb scope`.

## 2. Before building

**Think for yourself.** The scout's candidate is a lead, not a finding: its mechanism, line numbers, version claims and attacker story may each be wrong. Judge the impact it claims (e.g. "a validator equivocates against itself after a restart"), not only the path it names. If the named path doesn't produce that impact, look for another path to it in the same component and its direct callers and entry points (release notes, changelogs and upstream fixes for that component often point to one) before you drop; this is a bounded check, not a re-audit of the whole target. Drop when none of those gives the stated attacker that impact, and say which paths you checked. A real impact that is out of scope, excluded by policy, below the bar or a duplicate is still a drop.

Cheap checks first:
1. `hb candidate list`: is this a duplicate of another candidate, or already ruled on? If `chain_of` is set, inspect the linked candidates with `hb candidate show <id>`.
2. `hb scope`: is the asset in scope, the bug class allowed by the policy, and what is the reporting bar?
3. **Is the code in the version that ships?** Check pins, lockfiles and tags. Quote the consuming repository's manifest or lockfile line (`file:line`) that pins the dependency, and run `git rev-parse --short HEAD` in the tree you test; if the two commits differ, say why the code you test is the code that ships. Don't prove a bug the shipped version already fixed, and don't confuse a newer upstream copy with the shipped one.
4. Read the code yourself: the location, its callers, the code that consumes the value, and the repo's docs, specs and existing tests (to catch intended behaviour early).

## 3. Reporting bar and drop list

- **Bar:** the program's own minimum from `hb scope` (Low+ by default on paid and OSS programs, Medium+ on `signal_bootstrap` programs).
- **Drop unless the program pays for it:**
  - Default listen addresses, optional TLS/mTLS or authentication settings, and example or development configs where the secure setting is documented (check carefully whether the issue is an unconfigured transport/deployment option vs. a real missing code check).
  - Missing hardening with no exploit (headers, zero-address checks), gas, style.
  - Panics that are recovered with no security effect, or that untrusted input can't reach.
  - Dead code, test-only helpers, development/monitoring tools that don't ship, or legacy hardfork/feature paths disabled in production.
  - Availability-only issues where the policy excludes them, self-XSS, clickjacking, admin-trust complaints.

## 4. Proof

Both tests run the **real code** (never a standalone simulation, a reimplementation, a mocked-out security guard, or cheated preconditions no attacker can reach). For a chained candidate (`chain_of`), prove the full combined break end-to-end.

1. **Exploit test:** drives a production entry point with realistic attacker input and preconditions, and asserts the claimed security break actually happens (unauthorized access, a double signature, funds moved, an invariant broken, a stall). Compiles, executes **at least 1 test**, and **passes**. If it calls an internal handler instead of the attacker's real entry point (a network message handler rather than the peer connection, an internal crate rather than the RPC), trace every layer between the attacker and that handler and cite the code showing none of them deduplicates, filters, rate-limits or disconnects the attacker.
2. **Negative control:** runs the same harness and code path without the attack (benign input, a properly rejected caller, or the guarded sibling path) and asserts the break does not happen. Compiles, executes **at least 1 test**, and **passes**, proving the exploit test measures the bug and not the harness.

Use **two distinct commands**, run both through `hb build` **after** your last edit, and verify each output explicitly shows `>= 1` test ran and passed (e.g. `1 passed; 0 failed`, `PASS`, `[PASS]` — never `0 passed` from a filter typo; Hackbot refuses a proof whose output shows no test ran).

**When to mark `unproved`:** if the code bug is clearly real, in scope and above the bar, but building or running a working test is genuinely blocked (e.g. missing proprietary hardware/SDK such as an AWS Nitro enclave, an unresolvable external dependency without editing product code, or a private live service), record `unproved`. Never fake a mocked test to force `proved`, and never drop a real bug because the build is hard.

## 5. Verdict (`hb verdict`)

Exactly one per candidate:

- **drop:** `hb verdict <N> drop --rule <bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate> --reason "<evidence with file:line, doc or spec>" [--duplicate-of M]` (`--duplicate-of M` is required when `--rule duplicate`).
- **proved:** `hb verdict <N> proved --exploit "<cmd>" --control "<cmd>" --severity <low|medium|high|critical> --cvss <vector> --cwe <CWE-NNN> --reason "<root cause and attacker story>"` (each `<cmd>` must be distinct and match the exact command passed to `hb build -- <cmd>` after your last edit).
- **unproved:** `hb verdict <N> unproved --reason "<why it is real; every approach tried; the exact blocker>"`. Never turn this into a drop.

**Severity only from what the test proves.** Work out severity and the CVSS 3.1 vector strictly from what your passing exploit test directly observes and asserts, never from extrapolated or downstream impact. Every impact metric that isn't `N` (`C`, `I`, `A`) and `S:C` must map to a concrete assertion or measurement in the exploit test. If the test only counts calls, allocations or effects in an isolated harness without measuring CPU, disk or memory exhaustion, node lag or a stall, do **not** score `A:H`: score at most what was shown (e.g. `A:L`), or measure the stall in the test first. Reflect the real attacker preconditions (`AV`, `AC`, `PR`, `UI`), including permissioned roles or slashable self-equivocation. Leave any unmeasured downstream consequence out of the vector and label it unproven. `--severity` must match the vector's CVSS 3.1 band (Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0); Hackbot refuses a proof where they differ, unless the program rates severity by its own table (quote its rule with `--rubric "..."`).
