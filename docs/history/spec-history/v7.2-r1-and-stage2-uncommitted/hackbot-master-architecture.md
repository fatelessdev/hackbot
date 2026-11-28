# Hackbot Master Architecture — v7

> **Status:** **Hackbot v7.** Replaces v6.1's hunting and verification design (slicing, quick pass, Conveyor, deep swarm, post-run review, Brakes 1 and 2) with one whole-target scout and a prover, checker and final checker (ADR-0012). **v7.2:** agents 3 and 4 record their own reading before they see earlier work, severity comes only from what the test proves, and agent 4 replaces Neon's separate final look and decides filing; the 10-minute auto-submit (ADR-0009) stays. Everything else carries over from v6.1 unless a section says so. Reviewed by Neon (`BB/spec-audit/out-neon/v7-review.md`). Earlier versions: `docs/spec-history/`.
> **Target Runtime:** Barebones Arch Linux (about 15 GB RAM, 15 GB swap, 12 cores, btrfs `/home` on this machine), `/run/hackbot/hb.sock` (`0600`), Zeron `daemon-v2`, Zeron Desktop (`zgx`) & Mobile App.
> **Models (Operator, v7.2):** scout lead Muse Spark 1.3, scout subagents MiMo v2.6 Flash, agent 2 DeepSeek V4.1 Flash, agent 3 Opus 4.8 high (Claude plan, Droid), agent 4 Neon (Gemini 4 Neon through Antigravity). The Operator alone picks the models (`HACKBOT_<ROLE>` in `~/.config/hackbot/env`); Hackbot doesn't require them to differ.
> **Prompts:** the exact wording of every agent prompt, the coverage hook's message and the report format is in `hackbot-agent-prompts.md`.

---

## 1. System Topology & Control Flow

Hackbot separates **orchestration and privileged host I/O** (the trusted host Python control plane plus `hackbot.gateway`) from **the sandboxes where model agents work** (`daemon-v2` sessions under `sandboxProfile: "hackbot-airgap"`). Everything an agent does outside its sandbox (live-target traffic, browser, the store, builds' admission) goes through `/run/hackbot/hb.sock` under a per-run capability token (`runs.cap_token_hash`).

```mermaid
flowchart TB
    OP["Operator: Zeron Desktop (zgx), Mobile App, Discord"] --> HQ["Hackbot HQ"]
    HQ --> CTRL["Host control plane (intake, orchestrator, pipeline, watchdog, build runner)"]
    INTAKE["Intake (H1, Bugcrowd, Intigriti, Web3, OSS, local folders)"] --> CTRL
    CTRL --> DB[("SQLite store + facts_fts + sidecars")]
    CTRL -->|"Pointer Envelope"| DAEMON["Zeron daemon-v2 (sandboxProfile: hackbot-airgap)"]
    DAEMON --> SCOUT["Scout lead + scout subagents (one workstream, read-only target)"]
    SCOUT -->|"hb candidate add"| Q[("Candidate queue")]
    Q --> P["Agent 2: Prover (own work copy)"]
    P --> C["Agent 3: Checker (own work copy)"]
    C -->|"everything but a same-reason drop"| T["Agent 4: Final check"]
    T -->|"proved: its report and filing decision"| HQ
    C -.->|"hb ask (agents 3 and 4)"| SCOUT
    Q -.->|"verdicts printed back on hb candidate add"| SCOUT
    HQ -->|"agent 4 cleared it, 10 min without an Operator answer, auto-submit on"| PLATFORM["Bounty platform (filing agent, Stage 2)"]
    HQ -->|"Operator files"| PLATFORM
```

### 1.1 The hunting pipeline

```mermaid
flowchart TD
    ADD["Target added (local folder or intake)"] --> SCOUT["Scout lead starts; splits the target among subagents"]
    SCOUT -->|"each security problem, the moment it is seen"| CAND["hb candidate add -> queue"]
    SCOUT -->|"lead stops with no subagent working"| HOOK{"Coverage hook: unread files or lines?"}
    HOOK -->|"yes, first time"| BACK["Refuse once, send the grouped unread list"] --> SCOUT
    HOOK -->|"no, or second stop"| SDONE["Scout ends; what is still unread + reasons go to HQ"]
    CAND --> A2["Agent 2 takes the next candidate"]
    A2 -->|"drop + reason / proved / unproved"| A3["Agent 3 checks the verdict"]
    A3 --> ROUTE{"Routing table (§1.2)"}
    ROUTE -->|"both drop, same reason"| CLOSED["Closed (reason visible to the scout)"]
    ROUTE -->|"both proved"| DRAFT["Agent 3 writes a draft report"] --> A4["Agent 4 checks (final)"]
    ROUTE -->|"anything else"| A4
    A4 --> FIN{"Real?"}
    FIN -->|"real and proved"| REP4["Agent 4's report and filing decision -> HQ"]
    FIN -->|"real, nobody could prove it"| UNP["HQ, marked UNPROVED"]
    FIN -->|"not real"| CLOSED
    SDONE --> END{"Scout ended AND every candidate final?"}
    CLOSED --> END
    REP4 --> END
    UNP --> END
    END -->|"yes"| DONE["Run ends"]
```

Everything streams: agent 2 starts on the first candidate while the scout is still reading, and agents 2, 3 and 4 keep going after the scout stops. There are no batches, no lists handed over at the end, no slices and no promotion between modes.

### 1.2 Routing a candidate after agent 3

| Agent 2 said | Agent 3 says | Result |
|---|---|---|
| drop | drop for the same reason (same rule, same original for a duplicate, and agent 3's `--same-reason yes` after reading agent 2's reasons) | Closed |
| drop | drop for a different reason | Agent 4 |
| proved | proved (reran it and agrees) | Agent 3 writes a draft report; agent 4 checks the proof and the draft, may change anything in it, and decides |
| anything else | | Agent 4 |

**Blind first.** Agents 3 and 4 start each candidate from the scout's candidate alone, with no earlier proof in their copy. Each records its own reading (`hb prior`: real, drop or unsure, the most severity it could honestly be, and what it found) before building anything; only then does Hackbot show it the earlier work, in order (each agent's own reading, verdict, commands and output, the model behind it, the scout's answers, agent 3's draft), and apply the latest proof to its copy.

Agent 4's call is final: real and proved goes to HQ as agent 4's report with its filing decision (`--file approve`, or `hold` with a reason for the Operator); real but still unproved goes to HQ marked `UNPROVED` with what each agent tried; not real is closed. No candidate is shown in HQ as proved unless both its tests were run by an agent other than the scout, after the last change to the tests. A report agent 4 proved alone ("agent 4 proved this itself") may still be filed.

**Severity comes only from what the test proves.** Every impact metric of the CVSS vector maps to something the exploit test observed and asserted; an unmeasured downstream consequence is named in the report as not demonstrated and raises nothing. Hackbot refuses a proof whose severity doesn't match its vector's CVSS 3.1 band, or whose output shows no test ran, and flags for agent 4 an `A:H` with no confidentiality or integrity impact and a vector agent 3 copied from agent 2.

---

## 2. Arch-Native Runtime, Intake & Campaign Modes

Unchanged from v6.1:

- **Barebones Arch Linux Production Target:** `hackbot.gateway` listens only on the `0600` `AF_UNIX` socket `/run/hackbot/hb.sock`.
- **Arch Service Environment:** `apps/zgx/src/daemon_identity.rs:35, 88-90` returns `None` for `packaged_droid` outside Windows, so systemd/launcher units MUST export `DROID_EXECUTABLE`; `crates/harness/src/droid/daemon_process.rs:46` needs `lsof`; `bubblewrap` is required.
- **Pluggable `IntakeAdapter`:** normalizes `hackerone`, `bugcrowd`, `intigriti`, `web3` and `oss` program feeds into `programs` and `targets` (built, not yet called: only local folders can be added, ADR-0010).
- **Two-Stage `campaign_mode`:**
  - **`signal_bootstrap`:** `programs.signal_gated = 0`, fast-triaging `$0` VDPs, Medium+ bar.
  - **`bounty_ev`:** paid targets ranked by freshness, `shared_code_family` twin leverage and payout responsiveness. Its bar is the program's own minimum severity, Low+ by default.

$$\text{Signal} = \frac{7 \times \text{Resolved} + 0 \times \text{Informative} + (-5) \times \text{N/A}}{\text{Resolved} + \text{Informative} + \text{N/A}}$$

  `Duplicate` is excluded from Signal but still costs triage. Because `N/A` costs `-5`, both campaign modes go through the same verification pipeline (§1.1).

---

## 3. Surfaces

- **`code` and `web3` (now):** the pipeline in §1.1. The scout only reads. Agents 2, 3 and 4 build and run the real code (`cargo test`, `go test`, `pytest`, `forge test`, ...) in their work copies, with internet for dependencies and a per-program cache (§6.4, `hackbot-implementation-spec.md` §3.7, §3.11).
- **`web` (Stage 2, not built): the same pipeline.** A web scout lead splits the live site among subagents (by area, API, role) and they explore it through `hb browse` and `hb fetch` as the program's test accounts, reporting each security problem with `hb candidate add` without trying to exploit it. Agent 2 proves it with the two accounts (`hb sweep`, `hb replay --set`, an exploit request and a negative-control request); agents 3 and 4 check and replay it. What changes for `web`: the scout's tools, a coverage list of endpoints and pages (from recon and `observations`) instead of files, no work copies or builds, and the gateway's rate limits shared by every role. `bb-hunt-web` is rewritten for this at Stage 2.
- **One core:** every surface shares `programs`/`targets`/`runs`, the store, the gateway's policy boundary, agents 2, 3 and 4 and HQ.

---

## 4. Per-Session Sandbox (`daemon-v2`)

Unchanged from v6.1 except where marked **v7**.

1. **Per-session `"hackbot-airgap"` overlays (`run.ts:628-638` bypass):** session-scoped `denyRead` (`~/.daemon` including `ipc-token`, `~/.local/share/hackbot` including `bounty-chrome` and `hunt.sqlite*`, `~/hackbot/var`, `~/.factory`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config`, credential dotfiles, other runs' folders) and `denyWrite` on the in-process file tools.
2. **v7: real paths, read-only target.** The in-process file tools (`Read`, `Edit`, `Create`, `ApplyPatch`, `Grep`, `Glob`, `LS`) run in Droid's process on host paths, while `Execute` runs in bubblewrap; so every folder an agent uses is bound inside bubblewrap at its **own host path**, and the file tools and commands see the same paths. Each session gets `hbSandbox.readOnlyRoots` (readable by file tools, `--ro-bind` in bubblewrap) and `writableRoots` (writable in both); file tools refuse writes outside `writableRoots`.
   - Scout lead and subagents: target folder read-only; the target's shared folder writable; working directory the target folder.
   - Agents 2, 3 and 4: target folder read-only; their own work copy and their own notes folder writable; working directory the notes folder (§6.3). Agent 2 also reads the shared folder; agents 3 and 4 don't, so earlier verdicts reach them only through `hb prior`.
   Every prompt also says never to change product code (`hackbot-agent-prompts.md`).
3. **Default-deny tool allowlist (`restrictToolIds`) and `mcpServers: {}`:** the base tier includes `web_search` (not `fetch-url`); the workstream lead tier leaves out `create-listener` (`factory-deviations.md` row 232). **v7:** the scout lead gets the base and workstream lead tiers (no `task-cli` tier); scout subagents get the base tier plus `send-message`; agents 2, 3 and 4 get the base tier.
4. **Hardened bubblewrap (`Execute`):** `bwrap --unshare-all --die-with-parent --new-session --clearenv --proc /proc --dev /dev --tmpfs /tmp`, host tools read-only at `/opt/hb-tools`, the program cache at `/opt/hb-cache` (read-only for the scout, writable for agents 2, 3 and 4), `--bind /run/hackbot/hb.sock`, the strict environment allowlist (`hackbot-implementation-spec.md` §4). **v7 network:** the scout's commands run without network (it doesn't build; web search runs in Droid, outside the sandbox). Agents 2, 3 and 4 get normal internet (`--share-net`) for dependencies and tools, and the program's live hosts resolve nowhere (ADR-0011). **v7:** each `Execute` of agents 2, 3 and 4 runs in its own transient systemd scope (§6.4).
5. **Workstream launch and proxy hygiene:** `workstream_launch.rs:94-113` honors explicit `autonomyLevel`, `DROID_SESSION_OPTION`, `modelId`, `reasoningEffort`, `scriptMode` and `allowSubagentsInScripts`; headless runs never stall on interactive domain prompts.
6. **v7: Droid's own Hackbot instructions.** The `hackbot-hq` workstream profile (`droid/src/services/mission-v2/profile.ts`) still tells every session to prove with a reproduction and a negative control, that it has no network, to keep `./bundle/`, to split the target into slices and to submit with `hb claim submit`. It is rewritten for v7 so Droid's system prompt agrees with the prompts and skills (`hackbot-implementation-spec.md` §4).
7. **v7: Antigravity runs unsandboxed; its builds don't (agent 4 = Neon).** Antigravity runs its own commands and file edits in its own process (it never hands them to Daemon), so Daemon's sandbox can't reach them. Neon runs as a normal Antigravity session on the host (Operator, 2026-11-26): its file edits and plain commands are not confined, and the Operator trusts Neon not to run the target's code outside `hb build` or to write outside its work folder and its notes folder, or to open the other agents' folders, the shared folder or Hackbot's data. Every build and test it runs goes through `hb build`, which, called outside a sandbox, starts the command in the same bubblewrap and transient scope agent 2's commands get (its role's roots, network, hosts file, program cache, its own `CARGO_TARGET_DIR`), so the target's code runs confined and on the same toolchains as agent 2's proof (`hackbot-implementation-spec.md` §3.7). Its capability token comes from a file in its work folder's parent, since Daemon can't put one in Antigravity's environment. Its prompt says so: anything it runs outside `hb build` runs unconfined on the Operator's machine.

---

## 5. Browser, Raw-ISP Seatbelts, OTP & Bounty Chrome (Stage 2)

Unchanged from v6.1; none of it is built yet (ADR-0010), and it only matters for `web` targets and filing.

- **Hybrid Browser A broker (`hb browse <actor> <cmd...>`):** the host gateway drives `@opencode/browse` over CDP and keeps exclusive ownership of `Fetch.enable` and `Network.getResponseBody`; guests never see port `9222`.
- **Raw-ISP seatbelts:** per-run `HB_CAP_TOKEN`; scope gate on `programs.approved_scope_hash`, required headers, blocked CDNs, cloud metadata and third-party SSO; `<= 0.8 RPS` per host, `<= 2.5 RPS` global, shared by every role on a target; 15-minute host freeze on `429` or a WAF challenge; auto-signup only where allowed, at most 2 test accounts per target, on the Operator's real researcher alias.
- **OTP and two browsers:** `imaplib` throwaway OTP inbox fed by one forwarding filter; untrusted testing in ephemeral Browser A sessions; the dedicated `bounty-chrome` profile holds only the Operator's platform logins.

---

## 6. Hunting Pipeline, Memory & Supervision

### 6.1 Scout (agent 1)

- **One mode.** A target gets one scout: a workstream lead plus as many subagents as the lead judges the target needs. The lead first reads the manifests, lockfiles and tags so it knows what ships, then splits the work along the target's own components (packages, modules, services, contracts, repositories) and keeps talking with its subagents both ways. Subagents share the lead's folder (`isolation: "shared"`) and cannot spawn subagents.
- **Report, don't prove.** Every scout reports each security problem the moment it sees it, with `hb candidate add`, and keeps reading. It never compiles, runs tests or writes exploit code, and it applies no bounty bar and no drop list; its only floor is "a concrete security problem with an attacker path". `hb candidate add` stamps which agent filed it (§6.6).
- **Chaining is part of the job.** When anyone finds a bug or a partial primitive, the team tries to chain it with other candidates and sweeps other areas for the same pattern; a chain is its own candidate naming the ones it builds on. Before stopping, the lead runs a cross-area pass over all its subagents' findings for chains and for components that assume different things about each other.
- **Habits** (a checklist, not the whole audit): distrust comments that claim safety; check the code that actually ships and diff it against any newer upstream copy; who chooses each selector; does every path (errors, retries, restarts, recovery) keep the guard; follow each value to its consumer, and compare shared schemas between components.
- **Domain skills by progressive disclosure.** The core skill is lean; when the target or an area needs it, the agent loads a domain skill (`bb-domain-web3` now; others such as mobile later), and the lead tells subagents on such areas to load it. Agents 2, 3 and 4 load the same domain skills for proof patterns (§7.4).
- **Verdicts come back.** Each `hb candidate add` also prints the verdicts on that agent's own earlier candidates since its last call, so scouts learn without having to remember to check. `hb candidate list` shows everything.

### 6.2 Coverage hook (scout lead only)

Droid runs a session's `Stop` hook at the end of every turn, so the hook first checks whether any of the lead's subagents is still working; if one is, the lead is only waiting, and the hook lets the turn end without counting it. When the lead stops with no subagent working, the hook (`decision: "block"`) compares what was read with what exists:

- **What exists:** every text file git tracks, from `git ls-files` in each git repository under the target folder (a target folder may hold several repositories; submodules and binary files are left out; a folder that isn't a git repository is walked for text files).
- **What was read:** the line ranges the `Read` tool actually returned, across the transcripts of the lead and every one of its subagents. A `Read` without `offset`/`limit` on a file over 200 lines returns only an outline, which counts as nothing; `grep`, shell commands and scripts don't count.
- **First such stop with anything unread:** the hook refuses once and sends the unread list, grouped by folder where a whole folder is untouched, with the wording in `hackbot-agent-prompts.md` §3.
- **Second such stop:** the hook lets it end, and logs whatever is still unread together with the scout's reasons to HQ for transcript review. No budgets, coverage percentages, stall counters or language-specific rules.
- Agents 2, 3 and 4 have no coverage hook.

### 6.3 Work copies

- Agents 2, 3 and 4 each have one fixed work folder per target (`~/hackbot/work/<target_id>-<role>/target`). Before each candidate, Hackbot replaces it with a fresh copy of the target (`cp -a --reflink=auto`: instant and space-free on btrfs, a normal copy elsewhere); for agent 3 and agent 4 the gateway applies the earlier proving agent's change set once the agent has recorded its own reading (`hb prior`, §1.2). The path never changes, so build caches keyed on absolute paths keep working, and the agent's session never needs new settings.
- Each role keeps a warm Rust build folder (`CARGO_TARGET_DIR=var/build-targets/<program>/<role>`) outside the work copy and outside the program cache, so roles never share a build folder or see each other's. The same holds for every other language's caches: each role's `/opt/hb-cache` is its own reflink copy of the program cache, which only the seed writes. A role's folder starts as a copy of the program's seed build (§6.4), so even the first Rust candidate compiles only the target's own crates.
- When an agent records `proved`, Hackbot saves the change set of its work copy against the original, one patch per repository, new files included and ignored build output left out, and checks it applies to a clean copy. The original target is never touched.
- Change sets and test output stay with the candidate; work folders are deleted when the target is done.

### 6.4 Build runner (memory-aware, parallel when memory allows)

- Agents 2, 3 and 4 run every build and test command through `hb build`, and each of their commands runs in its own cgroup, so Hackbot records each command's peak memory per target and command.
- A new build starts only if the expected peaks of the running builds plus the new one fit in available memory, minus a reserve for Daemon and the agents (default 3 GB). A command Hackbot has never measured runs alone the first time; after that, small builds (a Go test, a Foundry test) run side by side and a large Rust link runs on its own.
- Each build gets a memory cap from its expected peak and a small swap cap when other builds run beside it, so a build that grows past its cap is stopped quickly inside its own cgroup instead of swapping for minutes or taking Daemon down; it is then retried alone.
- This applies across targets too: two targets hunted at once share the same runner.
- The gateway runs each build itself, in the role's sandbox, so it outlives the agent's command: when the agent's command times out, the same `hb build` again picks the build up, or returns its result.
- While the scout reads, Hackbot builds the untouched target once per program (the seed: `cargo test --no-run` in each Cargo workspace, on its pinned toolchain), and each role's first build starts from a copy of it. A `cargo --manifest-path` into a folder with its own `rust-toolchain.toml` gets that toolchain, as if cargo ran there.

### 6.5 Shared folder, memory across compaction, reruns

- **Shared folder:** one plain host folder per target (`~/hackbot/work/<target_id>/shared/`), writable for every role on that target. Scouts keep audit notes there; agents 2, 3 and 4 keep build steps, environment notes and scope notes, and re-read it, `hb candidate list` and `hb scope` after their context is compacted. They share files, never conversations. (Droid's workstream shared space can't be used: it lives under `~/.factory`, which the sandbox blocks, and agents 2–4 aren't in the scout's workstream.)
- **Long-lived agents:** one agent 2, one agent 3 and, from its first use, one agent 4 per target, each keeping its context across candidates.
- **Reruns** (new commits, or another model): a new scout gets the earlier run's candidates, verdicts and reasons, with the commit of each repository they were judged on. It skips candidates already proved on the same commits and re-checks a dropped one when its files changed since.

### 6.6 Supervision, identity and data

- **Watchdog:** watches `runs.last_progress_at` only while an agent has a turn or a candidate in hand (agents waiting for the queue are idle, not stuck); nudges a quiet agent once, then replaces agent 2 or 3 with the first replacement model no role on that target uses. A stuck agent 4 is never replaced (its verdict is final and it decides filing): the target pauses and "Try again" starts agent 4 afresh on its own model. Build CPU and waiting for build admission count as progress.
- **Who filed a candidate:** Droid gives scout subagents their lead's capability token, so Daemon also passes each session's id and title into the sandbox, and `hb` sends them with every call; that is how candidates, verdict feedback and `hb ask` reach the right subagent.
- **Restarts:** if the orchestrator restarts, it gives each live long-lived session a fresh token before sending it the next candidate.
- **Store:** `programs`, `targets`, `runs`, `sessions`, `observations`, `actor_objects`, `facts` (+ `facts_fts`), `candidates`, `verdicts`, `priors` (agents 3 and 4's own readings), `drafts` (agent 3's draft reports), `reports`, `asks` (`hackbot-implementation-spec.md` §2). Sidecars: `var/logs/events.jsonl`, `var/twins/<program>/*.txt`, `var/patterns/*.yaml`, `var/build-profiles.json`, `var/candidates/<cand_id>/`.
- **Target brief:** `facts` compiled into a `<= 50`-line brief in every Pointer Envelope.

---

## 7. Verification, Reports, Filing & Hackbot HQ

### 7.1 Agent 2 — Prover

Takes candidates one at a time in arrival order. Checks duplicates, the program's scope and bar (`hb scope`), and the code that actually ships, then gives exactly one verdict: **drop** (with the rule and evidence), **proved** (an exploit test on the real code plus a negative control, both passing, each running at least one test, run after the last edit; tests only, never product code), or **unproved** (what it tried and what blocked it; never turned into a drop).

### 7.2 Agent 3 — Checker

Checks **every** verdict of agent 2, including scope drops, after first recording its own reading (§1.2). It reads the program's scope and policy, checks duplicates, searches public advisories, issues and upstream fixes, re-reads the code itself, and for a proof reads the change set, confirms only test code changed, and reruns both tests in its own copy. For a wrong drop it tries to prove the bug. For a candidate agent 2 couldn't prove, it is told so and asked to take extra care, and may prove it itself. It works out severity, CVSS and CWE itself from what the test proves. When both proved it, it writes the draft report. It then follows the routing table (§1.2).

### 7.3 Agent 4 — Final check

Gets every candidate agents 2 and 3 didn't settle between them (§1.2). Records its own reading first, then reads every earlier agent's reading, arguments and evidence, repeats the scope, duplicate and known-issue checks, reruns any proof in its own copy, tries a different approach when nobody proved it, and makes the final call. When it proves a candidate, the report is its own (agent 3's draft, edited, or its own), with its own severity, CVSS and CWE, and it decides whether it may be filed. It runs on the host (Antigravity) and runs the target's code only through `hb build` (§4 item 7).

### 7.4 Skills

| Skill | Used by | From |
|---|---|---|
| `bb-scout` | Scout lead and subagents | `bb-hunt-code` (hunting habits), `bb-deep-swarm` (lead and subagent coordination, chaining) |
| `bb-domain-web3` (more domains later, e.g. mobile) | Scout, agents 2, 3 and 4, loaded only when the target or candidate needs it | `bb-hunt-web3` (bug classes, deployment wiring, Foundry proof notes) |
| `bb-prove` | Agent 2 | `bb-hunt-code` (bar, drop list, proof and negative-control rules) |
| `bb-check` | Agents 3 and 4 (with an agent 4 section, including the filing decision); self-contained, repeating agent 2's bar, drop list and test-only rule because agents 3 and 4 don't load `bb-prove` | `bb-falsify` (attack the proof), `bb-final-submit-gate` (scope, policy, duplicates, writing the report) |
| `bb-hunt-web` | Web scout and agents on `web` targets (Stage 2, rewritten then) | kept for now |

Deleted: `bb-fast-pass` and `bb-post-run-review` (no job left); `bb-hunt-code`, `bb-hunt-web3`, `bb-deep-swarm` and `bb-falsify` once their content has moved as above. v7.2: `bb-final-submit-gate` too, with the final look (§7.5).

### 7.5 Reports and filing (ADR-0009)

- When agents 2 and 3 both proved a candidate, agent 3 writes a draft report (format in `hackbot-agent-prompts.md` §7). Agent 4 writes the report that is filed: agent 3's draft, edited, or its own. Reports are written outside the work copy; either agent may ask the scout lead for context with `hb ask`, and the lead may ask the subagent that filed it. If the scout has ended, `hb ask` says so at once.
- Reports land in HQ and Discord with their proof (change set, commands, both outputs). `UNPROVED` candidates land in HQ marked as such, with what every agent tried; they are never filed automatically.
- **Agent 4's filing decision (v7.2, replaces Neon's separate final look):** with its `proved` verdict, agent 4 says `--file approve` or `--file hold --hold-reason "..."`. The host still holds a report below the target's bar. A held report stays with the Operator; nothing is closed on it.
- **Auto-submit:** a switch in HQ (on for this machine since 2026-11-25). With it on, a report agent 4 cleared is filed once 10 minutes pass with no answer from the Operator, only on HackerOne, Bugcrowd or Intigriti; Pause, Hold or the switch stops it. An agent files it through the `bounty-chrome` profile (not built yet: Stage 2; until then the report stays with the Operator and HQ says nothing was sent). A CAPTCHA, anti-bot check, 2FA or expired login stops it at once (`captcha_paused`) and is never worked around.
- **Hackbot HQ UI** (as built, ADR-0010): targets, the scout's progress and coverage gaps, the candidate queue with every verdict and reason, reports (with "agent 4 proved this itself" where it applies) and agent 4's filing decision, `UNPROVED` items. Native `SidebarSectionChange` + the `hackbot-hq` plugin + Discord.

---

## 8. Decision Boundary Matrix

| Area | Locked in v7 | Chosen later | Decided from real runs |
|---|---|---|---|
| Hunting | One scout (lead + subagents), streaming candidates, coverage hook refusing once, no slices or modes | — | Anything the transcripts show going wrong |
| Verification | Agents 2, 3, 4 as separate long-lived agents; agents 3 and 4 blind first; routing table §1.2 (only a same-reason drop skips agent 4); severity only from what the test proves; tests only, never product code; target read-only | — | — |
| Builds | Fixed work folder per role, refreshed per candidate; warm per-role Rust build folder; per-repository change sets with new files; memory-aware build runner | — | The memory reserve, caps and swap caps |
| Surfaces | `code` and `web3` now; `web` on the same pipeline at Stage 2 | `web` details at Stage 2 | — |
| Filing | Agent 4's report and filing decision; auto-submit after 10 minutes when on (ADR-0009) | — | — |
| Models | The Operator's assignment in the header; no distinct-model rule | — | Measured on the Arc runs |
| Runtime, sandbox, gateway, browser | As v6.1 and ADR-0011, with §4's v7 changes | — | — |
