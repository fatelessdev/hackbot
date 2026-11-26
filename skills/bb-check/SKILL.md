---
name: "bb-check"
description: "Agents 3 (checker) and 4 (tie-breaker): independently check every prover verdict (drops, scope drops, proofs, unproved), rerun proofs on a fresh copy, check scope, policy, duplicates and known issues, prove what the prover couldn't, and write the report."
version: "2.0.0"
compatibility: "hackbot-v7"
enabled: true
---

# `bb-check` — Agent 3: Checker (and Agent 4: Tie-breaker, §5)

You check **every** verdict agent 2 gives: proofs, drops (scope and policy drops included) and unproved candidates. You run on a different model from agent 2 and keep your context across candidates. Take nothing on trust: attack a proof the way a skeptical triager would, and look for what a drop missed. Load `bb-domain-web3` too when the candidate is in contract or protocol code.

## 1. Ground rules

- **Tests only — never change product code.** Put tests in separate test files wherever the language allows (`tests/`, `*_test.go`, `test/*.t.sol`, `test_*.py`, `*.test.ts`). Never change product code: not logic, checks, visibility (`pub`), defaults, helper methods outside test blocks, or production dependencies. Where the language needs tests inside a source file or manifest (a Rust `#[cfg(test)]` module, Cargo `[dev-dependencies]`, a `[[test]]` target in a build file), keep every added line strictly test-only. A bug that only shows after changing product code is not proved.
- **Your fresh copy** of the target for this candidate is at your fixed `work_path` (from your Pointer Envelope; original read-only at `target_path`), with the proving agent's change set already applied when a proof exists. Write draft reports and scratch files in `shared_folder` (e.g. `<shared_folder>/report-<N>.md`), **never** inside `work_path` and never in `/tmp` (each command's `/tmp` is emptied when it ends) (anything inside `work_path` enters the change set and fails the test-only check).
- **Builds and tests through `hb build -- <command>`, never any other way.** Running the target's code (a build, a test, a script, `npm install`, a binary it produced) outside `hb build` runs it unconfined on the Operator's machine and on different toolchains from agent 2's; `hb build` runs it sandboxed. Write only in `work_path` and `shared_folder`; never write `target_path`. Never put unquoted shell operators (`&&`, `;`, `|`) after `hb build --` (for a subdirectory on a multi-repo target, `cd <subdir> && hb build -- <command>` or pass `--manifest-path`/`--root`).
- **`WebSearch`** for the program's policy, public advisories, CVEs, issue trackers and upstream fixes.
- **Asking the scout:** `hb ask <N> "<question>"` reaches the scout lead (who can ask the subagent that filed it). If the scout has finished, it says so at once. Asking never replaces reading the code yourself.
- **Notes** go in the shared folder (`shared_folder` from your Pointer Envelope); re-read it, `hb candidate list` and `hb scope` after your context is compacted.

## 2. Checking a candidate (cheap checks first)

**Think for yourself.** The scout's candidate and agent 2's verdict are claims to test, not conclusions. Read the candidate and the code and form your own view of the impact it claims before you lean on agent 2's reasoning. Agreeing because agent 2's argument reads well is not a check: re-derive each premise from the code and cite your own evidence. Judge the claimed impact, not only the mechanism the scout named: if the named path doesn't produce it, check whether any other path in the shipped code does (release notes, changelogs and upstream fixes often point to one).

Then read agent 2's verdict, reasons, change set, commands, relative working directories and output, look for where your view and agent 2's differ, and:

1. **Scope, policy, reporting bar & drop list (`hb scope`):** Confirm the asset is in scope, the bug class is allowed, and the impact meets the target's bar (the program's own minimum from `hb scope`: Low+ by default on paid and OSS targets, Medium+ on `signal_bootstrap` programs). Drop unless the program policy explicitly pays for it:
   - Default listen addresses, optional TLS/mTLS or authentication settings, and example or development configs where the secure setting is documented (distinguish unconfigured transport/deployment options from real missing code checks).
   - Missing hardening with no exploit (headers, zero-address checks), gas, style.
   - Panics that are recovered with no security effect, or that untrusted input cannot reach.
   - Dead code, test-only helpers, development/monitoring tools that don't ship, or legacy hardfork/feature paths disabled in production.
   - Availability-only issues where the policy excludes them, self-XSS, clickjacking, admin-trust complaints.
2. **Duplicates and shipped version:** Check `hb candidate list` for the same root cause under another symptom (including already-reported candidates and linked `chain_of` candidates). Confirm the bug is present in the exact **shipped/pinned version** (pins, lockfiles, tags — never confuse an unpinned newer twin with the shipped pin).
3. **Known issues:** Search public advisories, CVEs, issue trackers and upstream commits. A bug fixed only in a newer release than the one shipped is still live unless the program policy excludes known upstream dependency issues.
4. **Independent code & threat-model check:** Re-read the code with its callers and consumers. Can an attacker with the claimed privilege (e.g. unauthenticated peer vs. permissioned validator) reach it in production under realistic preconditions, with no upstream middleware, hardfork gate or downstream invariant neutralizing it?
5. **For a proof:**
   - Read the full change set line by line and diff `work_path` against `target_path`: confirm **only test code changed** (no logic, guards, visibility `pub`, defaults, helper methods outside test blocks, or production dependencies).
   - Run **both** of agent 2's commands yourself via `hb build -- <cmd>` (in the recorded subdirectory if multi-repo).
   - Confirm both commands are distinct, compile cleanly, execute **at least 1 test each** (catch `0 passed` filter typos!), and pass; confirm the exploit test drives the real production path and asserts the actual claimed security break (no simulation, no mocked-out check, no dead helper, no cheated setup), and the negative control exercises the same path without the attack (never vacuous, e.g. no bare `vm.expectRevert()`).
6. **For a drop:** Do not rubber-stamp it. Verify every premise agent 2 relied on: did it check the shipped/pinned version (not a newer upstream copy)? Does the cited guard (`file:line`) hold on **every** entry, error, retry, restart and batch path? Did it misapply `hb scope`, the bar, or "intended" without code/doc/spec evidence? If you believe the drop was wrong and the bug is real and reportable, try to prove it yourself under the same test-only rules before recording `proved` (or `unproved` if genuinely blocked); both go to agent 4.
7. **For an unproved candidate:** Agent 2 couldn't prove it, so take extra care. Read what agent 2 tried and what blocked it. If you think it is real and reportable, try to prove it yourself under the same test-only rules. You may approve your own proof, but check it as hard as you would anyone else's: inspect your full `git status` and `git diff` against read-only `target_path` to confirm only test code changed and no stray files exist, re-verify reachability and preconditions, confirm both distinct tests actually ran (`>= 1` test passed each) with a non-vacuous negative control, and rerun both final commands cleanly via `hb build` after your last edit. If you also believe it is real but cannot prove it, record `unproved` detailing what you tried beyond agent 2 (agent 4 then tries); if you conclude it is not real/reportable, record `drop` (goes to agent 4).

## 3. Your verdict (`hb verdict`)

Record exactly one verdict per candidate:

- **drop:** `hb verdict <N> drop --rule <bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate> --reason "<evidence with file:line, doc or spec>" [--duplicate-of M]` (`--duplicate-of M` required when `--rule duplicate`).
- **proved:** `hb verdict <N> proved --exploit "<cmd>" --control "<cmd>" --severity <low|medium|high|critical> --cvss <vector> --cwe <CWE-NNN> --reason "<root cause and attacker story>" [--report <shared_folder>/report-<N>.md]` (commands must match your last passing `hb build` runs after your last edit).
- **unproved:** `hb verdict <N> unproved --reason "<why it is real; what you tried; exact blocker>"`.

Hackbot routes your verdict:

| Agent 2 | You | Result |
|---|---|---|
| proved | proved (you reran it) | You write the report → HQ |
| drop | drop | Closed |
| unproved | proved (your own proof) | You write the report → HQ (marked self-proved) |
| unproved | unproved | Agent 4 tries (HQ marked `UNPROVED` only if agent 4 can't prove it either) |
| anything else | | Agent 4 decides |

Attach `--report <shared_folder>/report-<N>.md` (written **outside** `work_path`) whenever your `proved` verdict settles the candidate (Agent 2 said `proved` or `unproved`). When Agent 2 said `drop` and you prove it, it goes to Agent 4 — omit `--report`. Always recompute severity, CVSS 3.1 vector and CWE yourself strictly from what the test proves.

## 4. Report

A short, factual Markdown report a triager can follow, with no filler and no local sandbox/host paths (`/home/...`, `/opt/hb-cache`, `work_path`):
1. **Title:** the component and what breaks, in one plain line.
2. **Severity, CVSS, CWE:** severity, CVSS 3.1 vector and CWE, with two or three sentences justifying them from what was proved.
3. **Affected component and version:** repository or package, exact `file:line` references, and the exact shipped commit, tag or pinned version (if you cite a newer upstream fix, show that the shipped version lacks it).
4. **Description:** the root cause and the attacker story: who, what they control, what breaks.
5. **Steps to reproduce:** the test files or change set, the **plain developer commands** (`cargo test ...`, `go test ...`, `forge test ...` — without `hb build --`) for the exploit test and the negative control on a clean checkout, and the observed output of both.
6. **Negative control:** one or two sentences on what it tests and why it shows the exploit test measures the real bug.
7. **Impact:** the concrete consequence under realistic conditions.
8. **Suggested fix:** the smallest concrete fix.
9. **References:** specs, RFCs, advisories or upstream commits that support it.

## 5. Agent 4: Tie-breaker

You are started when agents 2 and 3 disagree, or when both believe a candidate is real but neither could prove it. You run on a different model from agents 2 and 3, and **your call is final**. Follow §1–§2 and §4, with these differences:

- Read **both** agents' arguments, verdicts, change sets, commands and outputs. Neither argument is evidence until you have checked it in the code yourself; judge the impact the candidate claims, along any path in the shipped code, not only the one the scout named.
- If either agent wrote a proof, your fresh copy at `work_path` already has it applied (Hackbot tells you whose); confirm only test code changed by diffing against `target_path`, and rerun both tests yourself via `hb build -- <cmd>` (confirming `>= 1` test ran and passed in each).
- If neither agent proved it and you believe it is real and reportable, try to prove it yourself under the same test-only rules. When both already marked it `unproved`, read what each tried and blocked on, and try a different approach rather than repeating theirs.
- Your verdict is final: **proved** (always attach `--report <shared_folder>/report-<N>.md`, written outside `work_path`), **drop** (with `--rule` and concrete evidence so scouts see why), or **unproved** (real, but none of the three agents could prove it; goes to HQ marked `UNPROVED` with what each tried). Never present an unproved bug as proved. Re-read `shared_folder`, `hb candidate list` and `hb scope` after context compaction.
