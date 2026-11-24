# Hackbot Domain Glossary (v5.1 Final)

Canonical vocabulary for the autonomous bug-bounty research system built atop Daemon (Zeron / `zgx`) and Droid. Terms inherited from `daemon-v2/GLOSSARY.md` (**Daemon**, **Droid**, **Workstream**, **Lead**, **Agent**, **Listener**, **Shared folder**, **Ledger**, **Automation**) and Matt Pocock's `software-factory` (**Task**, **Trigger**, **Run**, **Runner**) keep their upstream meanings and are not redefined here.

## Language

### Targets, Freshness, and Scope

**Program**:
A bug-bounty or vulnerability-disclosure policy published by an organization on a platform or independently, defining eligible assets, payout bands, exclusions, and testing rules.
_Avoid_: engagement, campaign, vendor (when referring to the policy)

**Asset**:
A single attackable unit listed under a **Program**—in v1 focusing on open-source / hybrid web applications, APIs, client JavaScript/browser extensions, source repositories, and AI/MCP services (with mobile and native binary assets deferred to later extension packs).
_Avoid_: endpoint, target (unqualified)

**Target**:
A qualified **Program** or cohesive subset of its **Assets** admitted into the hunting pipeline with an active budget, kill timer, and status.
_Avoid_: ticket, project, repo

**Approved Scope**:
The signed allowlist and explicit-deny specification governing every active byte permitted to leave the machine for a **Target**, signed by the **Executive Gate** when clear and unambiguous or by the human operator on genuine high-risk legal ambiguity.
_Avoid_: raw scope, HuntDeck scope, CSV scope

**Freshness Signal**:
A newly observed change—a program launch, scope addition, reopening, bounty raise, private invite, security-relevant Git commit/release, or live JS/API route diff—creating a low-competition hunting window (0–48h for low-friction public surfaces; up to 2–14 days for friction-gated surfaces; 0h on fresh code/JS diffs).
_Avoid_: alert, notification, event

**Campaign Mode**:
The active acquisition objective governing **Intake** filtering—either **Signal Bootstrap** (prioritizing open-source / hybrid HackerOne and Bugcrowd programs and responsive VDPs with deterministic Medium-or-higher security impact and fresh diff regressions to avoid `Informative` or `Not Applicable` signal drag and duplicate waste until three clean `Resolved` reports reach Signal >= 3.0) or **Bounty EV** (dropping \$0 programs and optimizing strictly for unique payout).
_Avoid_: hunt mode, filter preset

**Intake**:
The subsystem powered by pure-Python **`intake.py`** in Phases 1–2 (`bounty-targets-data` GitHub deltas, public HackerOne/Bugcrowd feeds, GHSA, and direct 5-minute CT/JS-`ETag`/Git watchers) with self-hosted **HuntDeck Docker (`512m`) returning in Phase 3** when private-invite scraping and full historical disclosed-report duplicate matching are needed; deterministically drops hard exclusions (anti-AI ToS, out-of-scope targets, credit-card/SMS/manual enterprise onboarding walls, CAPTCHA/anti-bot gates, stale barren surfaces, and ineligible payouts) and passes qualified candidate packets to the **Executive Gate**.
_Avoid_: scraper, feed, poller

### Execution and Decision Control

**Executive Gate**:
The single frontier-model decision authority (`Gemini 4 Neon` via `agy`, with `Opus 4.8` via Zeron/Droid `custom:claude-plan-opus-4-8` as fallback) that owns scope sign-off, Target routing/promotion (`DROP`, **Fast-Strike Lane**, **Conveyor**, **Deep Hunt**), up-front **Adversarial Slice** & invariant generation (`hb slice`), automatic **Post-Run Neon Review**, and opposite-family **Clean-Room Falsifier** verification—approving clear items autonomously and escalating to the human only for genuine high-risk legal ambiguity (**Final Submission** stays unconditionally human-only).
_Avoid_: advisor gate, promotion engine, rule evaluator

**Post-Run Neon Review**:
The automatic, lightweight (`<= 40`-line) post-run review by `Neon` triggered whenever a **Conveyor** run finishes on a fresh or high-value **Target** with **0 Claims passing Brake 1** (NOT merely 0 raw unverified claims). Inspects the `facts` Brief, probed boundaries, top anomalous 403/500/size-delta `observations.flow_id`s, and `dead_ends`/`blocked` rows to return `PROMOTE_WORKSTREAM` (launching a **Deep Hunt**), `DISPATCH_SLICE` (queuing one targeted follow-up slice), or `ARCHIVE`.
_Avoid_: noisy post-mortem, manual rescue prompt

**Adversarial Slice**:
A focused **500–2,500 LOC (3–10 file)** micro-task (`hb slice`) isolated around a single trust-boundary crossing or destructive state-mutation backward path, constructed with bidirectional dataflow questions (checking both read/decrypt and write/wrap directions, plus internal fault/restart paths), an explicit comment-skeptic instruction to falsify developer `"safe because..."` assumptions, bug-bounty eligibility rules, upstream-pin guardrails, and executable **Tight Loops**. Built model-agnostically so Hackbot runs cleanly with any model in Phases 1–3 and can be benchmarked cleanly one model at a time in single-model Conveyor **Eval #2**.
_Avoid_: whole-repo dump, passive summary, checklist row

**Fast-Strike Lane**:
The rapid, low-rate surgical semantic sweep (manifest diffs, API diffs, commit diffs, and automated non-CAPTCHA self-signup authorization probes) executed immediately on 0–48h **Freshness Signals** to claim clear, high-signal vulnerabilities ahead of slower deep analysis without noisy scanner sprays.
_Avoid_: quick scan, spray pass, brute force

**Conveyor**:
The 24/7 autonomous pipeline of disposable, fresh-context Daemon RPC **Runs** (`Fast-Strike`, `Map`, `Sweep`, `Slice-Hunt`, `Chain`) executing atomic **Hypotheses** / **Adversarial Slices** with a role-agnostic **`workhorse_pool`** (or single model at a time during Phase 4 solo **Eval #2**) and concluding via `claimed`, `dead_end`, `blocked`, or **Post-Run Neon Review**.
_Avoid_: dark factory, background mode, batch mode

**Deep Hunt**:
A multi-day collaborative investigation running as a live Droid **Workstream** (`Ledger` + `Shared Folders` + `SpawnAgent` multi-agent coordination), activated by the **Executive Gate** (directly or via **Post-Run Neon Review**) or operator `/promote` for any **Target**—whale or normal-EV—whose rich surface warrants disjoint multi-agent coordination (Lead + 1–3 Specialists).
_Avoid_: whale mode, interactive mode, mission

**Finding Chat**:
A dedicated, non-blocking, read-only Zeron chat (`[FINDING][HIGH] <program>: <title>`) opened per verified **Finding**, presenting crisp GFM Markdown, CVSS/CWE, the Executed-vs-Traced honesty table, duplicate clearance, patch judgment, and clickable `file://` links to `submission.md` and the **Evidence Bundle**. Controlled via lightweight chat commands (`/stage <claim_id>`, `/reject <claim_id> <reason>`, `/more-proof <claim_id>`, `/promote <target_id>`, `/panic`, `/status`).
_Avoid_: modal popup, blocking visual dialog, notification spam

### Reconnaissance, Sweeping, and Hunting

**Surface Map**:
The structured inventory of a **Target**'s hosts, endpoints, auth models, trust boundaries, code entry points, and observed constraints.
_Avoid_: recon notes, dossier, scan dump

**Mechanical Sweep**:
A deterministic, zero-LLM-turn probing pass (`hb sweep`) executed before open-ended exploration to replay captured multi-actor flows (`hb authz-matrix`), run a lean (~60-line) deterministic **captured-flow ID swap** (substituting `UserA`'s recorded IDs from `observations.entities_json` into `UserB`'s already-valid captured write requests when field names/types match), test verb/content-type overrides, `soft404`, CORS, unlock dark-launch frontend flags (`hb js unlock-flags`), index lightweight entity IDs (`observations.entities_json`), and compute manifest/sink deltas directly into queued **Hypotheses**.
_Avoid_: blind crawl, checkbox matrix, JSON schema-guessing fuzzer

**Target Brief**:
The structured, dated, commit- and hash-cited history of durable **Target** facts (`facts` FTS5 SQLite table) automatically rendered into every run's `<= 50`-line opening context from one central store rather than manually edited prose files.
_Avoid_: scratchpad, target wiki, memory dump

**Dead End**:
A permanently recorded proof (`hypotheses.status = 'dead_end'`) or recorded blocker (`hypotheses.status = 'blocked'`) preventing duplicate future work without forcing dummy requests against unresponsive endpoints.
_Avoid_: closed ticket, failed run, skip note

**Hypothesis**:
A concrete, falsifiable, slice-, endpoint-, or commit-scoped security claim (`hypotheses` table with optional `slice_spec_json`) paired with a **Pre-Committed Bar** before testing and resolved before run exit (`claimed`, `dead_end`, or `blocked`).
_Avoid_: idea, lead, candidate, generic checklist row

**Pre-Committed Bar**:
The binary pass/fail acceptance criterion and severity ladder locked *before* executing an exploit or decisive experiment, preventing post-hoc rationalization.
_Avoid_: success metric, test expectation

**Tight Loop**:
A fast, deterministic, agent-runnable pass/fail command that goes red on the exact security defect being tested (local unit/integration container tests or live HTTP probes), constructed before deep theorizing.
_Avoid_: repro script (unqualified), harness

**Negative Control**:
A paired execution proving that changing only the security-relevant variable (such as removing the bypass or switching to a valid control key/role) causes the exploit to fail as expected.
_Avoid_: sanity check, baseline

**Chain Pass**:
A mandatory bounded attempt to combine a valid Low or Informational primitive with other observations on the same **Target** to achieve higher impact before closing it.
_Avoid_: escalation pass, second pass

**Variant Sweep**:
An automated search across all approved **Assets** and sibling repositories for the same root-cause pattern whenever a real defect or public disclosure lands.
_Avoid_: mass scan, template spray

**Program Twin**:
The persistent disk-backed canonical text inventory (`var/twins/<program>/` holding sorted `routes.txt`, `graphql_ops.txt`, `flags.txt`, `sinks.txt`) extracted via `webcrack` + `jsluice` + `ast-grep` across deployments and diffed via exact line set-difference (`new_lines - old_lines`)—immune to minifier symbol churn and zero SQLite AST bloat.
_Avoid_: static snapshot, raw SQLite AST dump

**Foreign-Key Grafting**:
The two-tier cross-tenant reference attack combining (1) `hb sweep`'s lean (~60-line) deterministic **captured-flow ID swap** on already-valid captured write flows where field names/types match cleanly at 0 LLM turns, and (2) LLM-driven semantic substitution using `observations.entities_json` + `hb replay <flow_id> --actor user_b --set json.path=val` on complex nested write, clone, webhook, or export payloads, verified by exfiltration and cross-tenant mutation checks.
_Avoid_: 0-turn JSON schema-guessing fuzzer, GET-only IDOR

### Containment, Verification, and Offline Evolution

**Gateway**:
The host-side capability-socket egress gateway (`hackbot.gateway`) reachable via cross-platform **`HB_URL`** (`http://127.0.0.1:27777` during Windows dev; `unix:///run/hackbot/hb.sock` on barebones Arch Linux) and authenticated per run via **`HB_CAP_TOKEN`** validated against the **`runs`** SQLite table (`cap_token_hash`). Enforces **Approved Scope**, native `curl_cffi` `chrome131` TLS fingerprinting, rate and WAF circuit breakers, and mediates every active probe for sandboxed agents (running inside a direct 15-line `bwrap --unshare-net` launcher on Arch).
_Avoid_: proxy (unqualified), firewall, global SRT bypass

**Test Session Store**:
The SQLite-backed store (`sessions` table) holding disposable test-account cookies, JWTs, and headers (`user_a`, `user_b`, `admin`) for active multi-actor probing, paired with `hb pack` export redaction. Personal Host Chrome logins (HackerOne, Bugcrowd, Gmail) and Daemon IPC tokens remain strictly outside the hunting sandbox; only trusted host-side helper actions (`hb otp read` and Brake 3 `Stage Draft` `browse handoff`) interact with Host Chrome via CDP (`@opencode/browse`).
_Avoid_: opaque token substitution, personal credentials in sandbox

**Claim**:
A candidate vulnerability submitted by a hunter (`claims` table) along with its **Tight Loop**, **Negative Control**, pinned provenance, and raw evidence artifacts, prior to independent verification.
_Avoid_: finding, bug, report

**Evidence Bundle**:
The immutable, hash-pinned directory of raw HTTP flow references (`var/flows/<id>.json`), pristine-tree git diffs, execution logs, and screenshots supporting a **Claim**.
_Avoid_: proof folder, attachments, upload zip

**Mechanical Gate**:
The first quality brake (Brake 1): zero-token deterministic checks verifying live **Approved Scope**, artifact hashes, real Gateway `flow_id`s, verbatim code citations, clean-tree provenance, assigned **Hypothesis** closure, **Negative Control** presence, non-bare OAST impact proof, and known-duplicate clearance against live feeds/GHSA (plus HuntDeck in Phase 3+).
_Avoid_: linter, pre-check, sanity script

**Clean-Room Falsifier**:
The second quality brake (Brake 2): a **single-step opposite-frontier-family verification Run** (**`Opus 4.8`** via Zeron's Droid harness `custom:claude-plan-opus-4-8` verifies **all High/Critical Claims AND any Claim directly authored by `Neon`**; **`Gemini 4 Neon`** verifies workhorse Low/Medium Claims) in an isolated temp workspace (`/tmp/hb-falsify-<claim_id>`) with read/replay-only `HB_CAP_TOKEN` scoped strictly to `<claim_id>` and `allowedSkills: ["bb-falsify"]`. Directly executes `repro_cmd` and the **Negative Control**, checks upstream/doc duplicates and *"judged by its patch"*, and outputs `STAGE`, `REJECT(ratchet_note)`, or at most one `NEEDS_CLARIFICATION(question)` turn back to the hunter.
_Avoid_: same-family verifier, multi-step courtroom, silent weak-model veto

**Finding**:
A **Claim** that has survived both the **Mechanical Gate** and **Clean-Room Falsifier** and surfaced in its own read-only **Finding Chat** awaiting human final submission review.
_Avoid_: claim, candidate, verified bug

**Ratchet**:
A permanent tightening of a **Mechanical Gate** check, **Mechanical Sweep** rule, **Adversarial Slice** extractor, or skill invariant derived from an offline post-mortem or human rejection so the same error cannot recur.
_Avoid_: hotfix, prompt tweak

## Relationships

- **Intake** (`intake.py` in Phases 1–2; adding self-hosted **HuntDeck Docker (`512m`) in Phase 3** for private invites and full historical disclosed-report duplicate matching) prioritizes open-source / hybrid HackerOne and Bugcrowd targets, consumes **Freshness Signals** and disk-backed **Program Twin** line diffs, drops deterministic blockers, and passes qualified candidate packets to the **Executive Gate**.
- The **Executive Gate** (`Neon` / `Opus 4.8` fallback) signs clean **Approved Scope** entries, partitions targets into focused **Adversarial Slices** (`hb slice`), conducts automatic **Post-Run Neon Reviews** when 0 claims pass **Brake 1**, and routes execution across disposable **Conveyor** RPC runs (built role-agnostically first with zero per-model role config) or live multi-agent Droid **Workstreams** (**Deep Hunt** with **Ledger** + **Shared Folders** + `SpawnAgent`) for rich surfaces.
- **Mechanical Sweeps** (`hb sweep` + `hb authz-matrix` + lean deterministic **captured-flow ID swap** + `hb js unlock-flags`), LLM-driven **Foreign-Key Grafting** (`hb replay --set` over `observations.entities_json`), **Adversarial Slices** (`hb slice`), and `facts` **Target Briefs** feed atomic **Hypotheses** stored in a lean **7-table** `hunt.sqlite` (`WAL`) database (`targets`, **`runs`**, `sessions`, `observations`, `facts`, `hypotheses`, `claims`) alongside `var/logs/events.jsonl`.
- Both **Conveyor** and **Deep Hunt** share the same `HB_URL` + `HB_CAP_TOKEN` (`runs.cap_token_hash`) **Gateway** (backed by direct `bwrap --unshare-net` on Arch), **Test Session Store**, and **Target Brief**, submitting **Claims** through **Mechanical Gate** (Brake 1) → single-step opposite-frontier-family **Clean-Room Falsifier** (Brake 2) → read-only GFM **Finding Chat** (Brake 3).
- Trusted host-side agent automation drives Host Chrome via CDP (`@opencode/browse`) solely for optional signup `hb otp read` and human-approved `/stage` (`Stage Draft` + `browse handoff`), completely isolated from untrusted hunting agents; **Final Submission** stays unconditionally human-only, while **Eval #2** tests each candidate model **one at a time solo in Conveyor mode** inside the full Hackbot setup and compares directly against **Eval #1** before assigning any model roles or specialized routing in Phase 4.
