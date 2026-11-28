---
name: "bb-check"
description: "Agents 3 (checker) and 4 (final check): form your own reading first (hb prior), then check every earlier verdict (drops, scope drops, proofs, unproved), rerun proofs on a fresh copy, check scope, policy, duplicates and known issues, prove what others couldn't, score severity only from what the test proves, and write or edit the report; agent 4 decides filing."
version: "3.0.0"
compatibility: "hackbot-v7"
enabled: true
---

# `bb-check` — Agent 3: Checker (and Agent 4: Final check, §5)

You check **every** verdict agent 2 gives: proofs, drops (scope and policy drops included) and unproved candidates. You keep your context across candidates. Take nothing on trust, from the scout or from agent 2: attack a proof the way a skeptical triager would, and look for what a drop missed. Agent 4 checks your work the same way. Load `bb-domain-web3` too when the candidate is in contract or protocol code.

## 1. Ground rules

- **Tests only — never change product code.** Put tests in separate test files wherever the language allows (`tests/`, `*_test.go`, `test/*.t.sol`, `test_*.py`, `*.test.ts`). Never change product code: not logic, checks, visibility (`pub`), defaults, helper methods outside test blocks, or production dependencies. Where the language needs tests inside a source file or manifest (a Rust `#[cfg(test)]` module, Cargo `[dev-dependencies]`, a `[[test]]` target in a build file), keep every added line strictly test-only. A bug that only shows after changing product code is not proved.
- **Your fresh copy** of the target for this candidate is at your fixed `work_path` (from your Pointer Envelope; original read-only at `target_path`), with no earlier proof in it until you run `hb prior` (§2); then the earlier proof is applied. Write draft reports and scratch files in your own `notes_folder` (e.g. `<notes_folder>/report-<N>.md`), **never** inside `work_path` and never in `/tmp` (each command's `/tmp` is emptied when it ends) (anything inside `work_path` enters the change set and fails the test-only check).
- **Builds and tests through `hb build -- <command>`, never any other way.** Running the target's code (a build, a test, a script, `npm install`, a binary it produced) outside `hb build` runs it on different toolchains from agent 2's and, for an agent on the host (agent 4 by default), unconfined on the Operator's machine; `hb build` runs it sandboxed. Write only in `work_path` and `notes_folder`; never write `target_path`. Never put unquoted shell operators (`&&`, `;`, `|`) after `hb build --` (for a subdirectory on a multi-repo target, `cd <subdir> && hb build -- <command>` or pass `--manifest-path`/`--root`).
- **`WebSearch`** for the program's policy, public advisories, CVEs, issue trackers and upstream fixes.
- **Asking the scout:** `hb ask <N> "<question>"` reaches the scout lead (who can ask the subagent that filed it). If the scout has finished, it says so at once. Asking never replaces reading the code yourself.
- **Notes** go in your own notes folder (`notes_folder` from your Pointer Envelope); re-read it, `hb candidate list` and `hb scope` after your context is compacted. Don't open the other agents' folders, the scout's shared folder or Hackbot's data: they hold earlier verdicts, and you see those through `hb prior` only after your own reading.

## 2. Checking a candidate (cheap checks first)

**Your own reading first (`hb prior`).** When a candidate arrives, `hb candidate show <N>` shows only the scout's candidate, and `work_path` holds no earlier proof. The scout's candidate is a lead, not a finding. Do the cheap checks below (1–4) yourself, without building anything: scope, bar, duplicates, the shipped version, and whether the stated attacker reaches the impact the candidate claims. Judge the claimed impact, not only the mechanism the scout named: if the named path doesn't produce it, check other paths to it in the same component and its direct callers and entry points (release notes, changelogs and upstream fixes for that component often point to one); this is a bounded check, not a re-audit of the target. Then record your reading:

`hb prior <N> --stance real|drop|unsure --severity none|low|medium|high|critical --view "<reachability, the shipped version, the impact, with file:line>"`

**Then the earlier work.** `hb prior` answers with what the earlier agents did, in order (their own readings, verdicts, reasons, commands, outputs, the model behind each, the scout's answers, and for agent 4 agent 3's draft report), and applies the latest proof to `work_path`. `hb candidate show <N>` shows the same from then on. Look for where your reading and theirs differ and settle each difference in the code. Agreeing because an argument reads well is not a check: re-derive each premise and cite your own evidence. Your verdict's `--reason` says where and why you moved from your own reading.

1. **Scope, policy, reporting bar & drop list (`hb scope`):** Confirm the asset is in scope, the bug class is allowed, and the impact meets the target's bar (the program's own minimum from `hb scope`: Low+ by default on paid and OSS targets, Medium+ on `signal_bootstrap` programs). Drop unless the program policy explicitly pays for it:
   - Default listen addresses, optional TLS/mTLS or authentication settings, and example or development configs where the secure setting is documented (distinguish unconfigured transport/deployment options from real missing code checks).
   - Missing hardening with no exploit (headers, zero-address checks), gas, style.
   - Panics that are recovered with no security effect, or that untrusted input cannot reach.
   - Dead code, test-only helpers, development/monitoring tools that don't ship, or legacy hardfork/feature paths disabled in production.
   - Availability-only issues where the policy excludes them, self-XSS, clickjacking, admin-trust complaints.
2. **Duplicates and shipped version:** Check `hb candidate list` for the same root cause under another symptom (including already-reported candidates and linked `chain_of` candidates). Confirm the bug is present in the exact **shipped/pinned version** (pins, lockfiles, tags — never confuse an unpinned newer twin with the shipped pin). Quote the consuming repository's manifest or lockfile line, and check the commit of the tree that was tested (`git rev-parse --short HEAD`) against it; a mismatch an earlier agent didn't explain is a reason to doubt the proof.
3. **Known issues:** Search public advisories, CVEs, issue trackers and upstream commits. A bug fixed only in a newer release than the one shipped is still live unless the program policy excludes known upstream dependency issues.
4. **Independent code & threat-model check:** Re-read the code with its callers and consumers. Can an attacker with the claimed privilege (e.g. unauthenticated peer vs. permissioned validator) reach it in production under realistic preconditions, with no upstream middleware, hardfork gate or downstream invariant neutralizing it? When a test calls an internal handler rather than the attacker's real entry point, trace every layer in between (gossip, deduplication, peer scoring, rate limits, disconnects) and cite the code showing none of them stops the attacker.
5. **For a proof:**
   - Read the full change set line by line and diff `work_path` against `target_path`: confirm **only test code changed** (no logic, guards, visibility `pub`, defaults, helper methods outside test blocks, or production dependencies).
   - Run **both** of the proving agent's commands yourself via `hb build -- <cmd>` (in the recorded subdirectory if multi-repo).
   - Confirm both commands are distinct, compile cleanly, execute **at least 1 test each** (catch `0 passed` filter typos!), and pass; confirm the exploit test drives the real production path and asserts the actual claimed security break (no simulation, no mocked-out check, no dead helper, no cheated setup), and the negative control exercises the same path without the attack (never vacuous, e.g. no bare `vm.expectRevert()`).
6. **For a drop:** Do not rubber-stamp it. Verify every premise agent 2 relied on: did it check the shipped/pinned version (not a newer upstream copy)? Does the cited guard (`file:line`) hold on **every** entry, error, retry, restart and batch path? Did it misapply `hb scope`, the bar, or "intended" without code/doc/spec evidence? If you believe the drop was wrong and the bug is real and reportable, try to prove it yourself under the same test-only rules before recording `proved` (or `unproved` if genuinely blocked); both go to agent 4. When you drop it too, say with `--same-reason yes|no` whether your rule and reason are agent 2's (§3).
7. **For an unproved candidate:** Agent 2 couldn't prove it, so take extra care. Read what agent 2 tried and what blocked it. If you think it is real and reportable, try to prove it yourself under the same test-only rules. Check your own proof as hard as you would anyone else's: inspect your full `git status` and `git diff` against read-only `target_path` to confirm only test code changed and no stray files exist, re-verify reachability and preconditions, confirm both distinct tests actually ran (`>= 1` test passed each) with a non-vacuous negative control, and rerun both final commands cleanly via `hb build` after your last edit. If you also believe it is real but cannot prove it, record `unproved` detailing what you tried beyond agent 2; if you conclude it is not real/reportable, record `drop`. Either way it goes to agent 4.

## 3. Your verdict (`hb verdict`)

Record exactly one verdict per candidate:

- **drop:** `hb verdict <N> drop --rule <bar|drop-list|scope|policy|fixed|intended|guard-holds|duplicate> --reason "<evidence with file:line, doc or spec>" [--duplicate-of M] [--same-reason yes|no]` (`--duplicate-of M` required when `--rule duplicate`; agent 3 dropping what agent 2 dropped must pass `--same-reason`).
- **proved:** `hb verdict <N> proved --exploit "<cmd>" --control "<cmd>" --severity <low|medium|high|critical> --cvss <vector> --cwe <CWE-NNN> --reason "<root cause and attacker story>" [--report <notes_folder>/report-<N>.md]` (commands must match your last passing `hb build` runs after your last edit).
- **unproved:** `hb verdict <N> unproved --reason "<why it is real; what you tried; exact blocker>"`.

Hackbot routes agent 3's verdict:

| Agent 2 | Agent 3 | Result |
|---|---|---|
| drop | drop, same rule (same original for a duplicate) and `--same-reason yes` | Closed |
| drop | drop for a different reason (`--same-reason no`, or another rule) | Agent 4 |
| proved | proved (you reran it) | You write the draft report (`--report`) → agent 4 checks it and may change anything |
| anything else | | Agent 4 |

Say `--same-reason yes` only when, having read agent 2's reasons, yours are the same: the same rule and the same evidence. A drop for a different reason is a hidden disagreement and goes to agent 4.

**Severity only from what the test proves.** Work out severity, the CVSS 3.1 vector and the CWE yourself from what the passing exploit test directly observes and asserts; never copy an earlier agent's vector. No impact the test doesn't demonstrate may raise any metric (`C`, `I`, `A`, or `S:C`). An isolated harness counting calls or effects without measuring real resource exhaustion, sustained lag or a halt doesn't support `A:H`: either measure it in the test, or score only what was demonstrated and call the downstream impact unproven in the report. Reflect the real attacker preconditions (`AV`, `AC`, `PR`, `UI`). `--severity` must match the vector's CVSS 3.1 band (Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0); Hackbot refuses a proof where they differ, unless the program rates severity by its own table (quote its rule with `--rubric "..."`), and one whose output shows no test ran.

## 4. Report

A short, factual Markdown report a triager can follow, with no filler and no local sandbox/host paths (`/home/...`, `/opt/hb-cache`, `work_path`):
1. **Title:** the component and what breaks, in one plain line.
2. **Severity, CVSS, CWE:** severity, CVSS 3.1 vector and CWE. Justify every impact metric that isn't `N` (`C`, `I`, `A`), `S:C`, and the attacker preconditions (`AV`, `AC`, `PR`, `UI`) directly from what the passing exploit test observed and asserted; nothing unmeasured raises the score.
3. **Affected component and version:** repository or package, exact `file:line` references, and the exact shipped commit, tag or pinned version (if you cite a newer upstream fix, show that the shipped version lacks it).
4. **Description:** the root cause and the attacker story: who, what they control, what breaks.
5. **Steps to reproduce:** the test files or change set, the **plain developer commands** (`cargo test ...`, `go test ...`, `forge test ...` — without `hb build --`) for the exploit test and the negative control on a clean checkout, and the observed output of both.
6. **Negative control:** one or two sentences on what it tests and why it shows the exploit test measures the real bug.
7. **Impact:** in two parts: (a) **demonstrated by the test**, the exact observed effect and measurements; (b) **not demonstrated by the test**, any broader consequence (resource exhaustion, a stalled node, lost funds downstream) that wasn't measured, marked as such and left out of the CVSS vector.
8. **Suggested fix:** the smallest concrete fix.
9. **References:** specs, RFCs, advisories or upstream commits that support it.

## 5. Agent 4: Final check

You get every candidate agents 2 and 3 didn't settle between them: every proof, every unproved candidate, every disagreement, and drops they gave for different reasons. **Your verdict is final**, and when you prove a candidate you decide whether its report is filed. Follow §1–§4, with these differences:

- **Your own reading first**, exactly as in §2: `hb prior` before you look at anything agents 2 or 3 did. Then it shows you the scout's candidate, agent 2's work, agent 3's own reading and work, the scout's answers and, when both proved it, agent 3's draft report, in order. Neither agent's argument is evidence until you have checked it in the code yourself.
- If anyone proved it, your copy at `work_path` has the latest proof applied after `hb prior` (agent 3's if it proved it, else agent 2's); confirm only test code changed by diffing against `target_path`, and rerun both tests yourself via `hb build -- <cmd>` (confirming `>= 1` test ran and passed in each).
- If nobody proved it and you believe it is real and reportable, try to prove it yourself under the same test-only rules, with a different approach from the ones they tried.
- `hb candidate show` flags an `A:H` with no confidentiality or integrity impact, and a vector agent 3 copied byte for byte from agent 2: check those hardest. Your own severity and vector are the ones filed.
- **You run on the host.** Run the target's code only through `hb build -- <command>`: it sandboxes the command itself, on the same toolchains as agents 2 and 3. Anything else you run executes unconfined on the Operator's machine.
- **proved:** the report is yours. Edit agent 3's draft (Hackbot puts it at `<notes_folder>/report-<N>.md` after `hb prior`) or write it there yourself, and fix anything wrong in it: wording, severity, CVSS, CWE, version, steps. Attach it with `--report <notes_folder>/report-<N>.md`, and say whether it may be filed: `--file approve` when you would put your name to it as it stands, or `--file hold --hold-reason "<what the Operator should look at>"` (scope or policy doubts, a possible duplicate, a version you couldn't pin, anything a triager would bounce). Hackbot still holds a report below the target's bar, and files nothing before the Operator's ten minutes pass.
- **drop:** with `--rule` and concrete evidence so scouts see why. **unproved:** real, but none of the three agents could prove it; it goes to HQ marked `UNPROVED` with what each tried. Never present an unproved bug as proved.
- Re-read `notes_folder`, `hb candidate list` and `hb scope` after context compaction.
