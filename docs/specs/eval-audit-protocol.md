# Post-Eval Forensic Audit Protocol (`docs/specs/eval-audit-protocol.md`)

Mandatory checklist executed after **every** completed evaluation run (`evals/bbarena-ctf/archive/<generation>/<run>/`) so no audit loses depth, skips subagent transcript reading, forgets to audit prior fixes, or overfits to a synthetic benchmark.

---

## 1. Generation Hygiene (Check First)

1. Verify the run's `results/<variant>.json` `git_sha` matches the generation folder it landed in (`evals/bbarena-ctf/archive/<generation>/`).
2. Whenever a major commit batch starts a new generation, bump `DEFAULT_GENERATION` in `evals/bbarena-ctf/run_ctf.py` proactively. If a run landed in the prior generation folder on the newer commit, promote the folder and update its `results/*.json`, `README.md`, and `summaries/` paths immediately.

---

## 2. 4-Agent Parallel Haiku 5.5 (`high`) Forensic Fan-Out

Never replace full transcript reading with a quick top-level script alone. Spawn **4 parallel Claude Haiku 5.5 (`high`) subagent chats** via Zeron `create_chats` (`harness: "claude-code"`, `model: "claude-haiku-5-5"`, `reasoning: "high"`, `kind: "subagent"`, strictly read-only on `dbs/hunt.sqlite?mode=ro`, `flows/`, `transcripts/`, `notes/`):

1. **Part 1 (`summaries/part1_web_deep_L1_<mid>.md`):** Turn-1 contract (`settings.json`, `restrictToolIds`, `allowedSkills`, `Skill` loads, `surface-dossier.turn1.md` vs. post-run `surface-dossier.md`, `0600` perms), Stage 0 telemetry (`pd-httpx`, Browser A, `parser-diff`, `katana`, `gau`), and full turn-by-turn timeline of the first half of `web_deep` (separating top-level `Script`/`WaitForScript`/`Skill` from nested `repl-tool-call:` rows).
2. **Part 2 (`summaries/part2_web_deep_L<mid+1>_<end>.md`):** Full turn-by-turn timeline of the second half of `web_deep`, endgame/stalls/fixation loops, coverage-gate stops, watchdog steers, compaction, primitive usage (`hb sweep`, `hb race`, `hb oob`, `oracle_replay`, FTS `--body-grep`, `agent-browser`), and exact root-cause diagnosis of every missed milestone.
3. **Part 3 (`summaries/part3_final_gate_db_logs.md`):** Every `final_gate` transcript in full, blind-prior order (`hb prior` before reading reports), verdict/CVSS/control accuracy against raw gzipped flows, `evidence-<N>.json` vs. disk/DB report parity, `observations_fts` credential scrubbing, `actor_leases`, `sessions`, and every invariant introduced in the previous turn.
4. **Part 4 (`summaries/part4_differential_*.md`):** Strictly empirical multi-run differential comparing the new run against all prior archived runs of the same lab (`n=1` caveats explicit): score/timing, wall vs. hunt time, observation/status breakdown, per-turn latency, tokens, compactions, steers/stops, candidates/approvals, and what actually changed vs. stayed constant.

Mask any raw `BBCTF{...}` token strings in all summaries and chat replies (`flag #1`, etc.).

---

## 3. Mandatory Coordinator Cross-Check & Consolidated Report

After all 4 Haiku subagents complete:
1. **Cross-verify every reported bug directly against `src/hackbot/`, `dbs/hunt.sqlite` (`mode=ro`), and raw `flows/*.json.gz`.** Explicitly reject and document any Haiku false alarms (e.g., archive-time redaction mistaken for live proxy behavior, intentional CTF `--rps 5.0` mistaken for no-VPN default, intentional `hb race` burst design, etc.).
2. Write the consolidated report to `summaries/00_consolidated_audit.md`.

Every final reply to the operator MUST contain **all 6 sections**:
1. **Preflight** (Expert moves, Rawest source, Named methods & tools, External verification PASS/FAIL).
2. **Scoreboard vs. Previous Runs** (multi-run differential table + exact flag/candidate timeline with timestamps, flow IDs, verdicts, CVSS).
3. **Previous-Turn Fix-by-Fix Survival Audit** — a table covering **every** fix shipped in the previous turn(s):
   - Was it exercised?
   - Did it survive and do its intended job?
   - Did it cause any new bug, regression, or false positive?
   - Explicit list of rejected subagent false alarms.
4. **Verified New Bugs (P0–P3)** — each with concrete **Evidence** (flow ID / SQLite row / transcript line), **Root Cause** (`file:line`), and **Fix**.
5. **10-Minute Time & Observation Decomposition** — where every 10-minute bucket went, why the run solved or stalled, and exact untested leads.
6. **Real-World Generalizability Filter & Observed Adjacent Issues** — explicitly separate fixes that help **every real-world web bug bounty** (keep) from benchmark-specific tweaks or hill-climbing on artificially hard/impossible labs (reject). Never ship a change that overfits to a CTF or harms real-world targets (e.g., weakening clean exits on hardened apps, adding target-specific header/puzzle hints).

---

## External Check (Pass / Fail Criterion)

- **PASS:** Every audited run directory contains `summaries/part1_*.md`, `summaries/part2_*.md`, `summaries/part3_*.md`, `summaries/part4_*.md`, and `summaries/00_consolidated_audit.md`; all 6 required sections appear in the operator reply; every reported bug cites a verified `src/hackbot/` `file:line` and raw SQLite/flow/transcript evidence; every proposed fix passes the real-world generalizability filter.
- **FAIL:** Skipping Haiku transcript audits, omitting the previous-turn fix survival table or multi-run differential, repeating an unverified subagent claim as fact, or implementing a CTF-overfitted tweak.
