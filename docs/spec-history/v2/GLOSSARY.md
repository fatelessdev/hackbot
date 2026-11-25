# Hackbot Domain Glossary

Canonical vocabulary for the autonomous bug-bounty research system built atop Daemon (Zeron / `zgx`) and Droid. Terms inherited from `daemon-v2/GLOSSARY.md` (**Daemon**, **Droid**, **Workstream**, **Lead**, **Agent**, **Listener**, **Shared folder**, **Ledger**, **Automation**) and Matt Pocock's `software-factory` (**Task**, **Trigger**, **Run**, **Runner**) keep their upstream meanings and are not redefined here.

## Language

### Targets, Freshness, and Scope

**Program**:
A bug-bounty or vulnerability-disclosure policy published by an organization on a platform or independently, defining eligible assets, payout bands, exclusions, and testing rules.
_Avoid_: engagement, campaign, vendor (when referring to the policy)

**Asset**:
A single attackable unit listed under a **Program** (a domain, wildcard, URL, API, source repository, mobile app, or binary).
_Avoid_: endpoint, target (unqualified)

**Target**:
A qualified **Program** or cohesive subset of its **Assets** admitted into the hunting pipeline with an active budget, kill timer, and status.
_Avoid_: ticket, project, repo

**Approved Scope**:
The signed allowlist and explicit-deny specification governing every active byte permitted to leave the machine for a **Target**, signed by the **Executive Gate** when clear and unambiguous or by the human operator on ambiguous/high-risk cases.
_Avoid_: raw scope, HuntDeck scope, CSV scope

**Freshness Signal**:
A newly observed change—a program launch, scope addition, reopening, bounty raise, private invite, security-relevant Git commit/release, or live JS/API schema diff—creating a low-competition hunting window (0–48h for low-friction public surfaces; up to 2–14 days for friction-gated surfaces; 0h on fresh code/JS diffs).
_Avoid_: alert, notification, event

**Campaign Mode**:
The active acquisition objective governing **Intake** filtering—either **Signal Bootstrap** (prioritizing fast, clean, zero-duplicate valid HackerOne reports, including responsive VDPs, until Signal ≥ 3.0 unlocks gated bounties) or **Bounty EV** (dropping \$0 programs and optimizing strictly for unique payout).
_Avoid_: hunt mode, filter preset

**Intake**:
The subsystem that ingests **Freshness Signals** from self-hosted HuntDeck and local code/JS/variant watchers, applies hard filters, and hands candidate packets to the **Executive Gate**.
_Avoid_: scraper, feed, poller

### Execution and Decision Control

**Executive Gate**:
The single frontier-model decision authority (`Gemini 4 Neon` via `agy`, with `Opus 4.8` via Zeron/Droid as fallback) that reviews every non-submission decision—scope sign-off, Target drop/dispatch/2-family-race/promotion calls, and worker doubts—approving trivial/clear items autonomously and escalating only physical human-only blockers or high-risk ambiguities to the operator.
_Avoid_: advisor gate, promotion engine, rule evaluator

**Fast-Strike Lane**:
The rapid first-hour mechanical and classic low-hanging-fruit sweep executed immediately on 0–48h **Freshness Signals** to claim easy, high-signal vulnerabilities before slower deep analysis begins.
_Avoid_: quick scan, spray pass

**Conveyor**:
The 24/7 autonomous pipeline of disposable, fresh-context Droid **Runs** (`Fast-Strike`, `Map`, `Sweep`, `Hunt`, `Chain`) terminating silently on **Dead Ends**.
_Avoid_: dark factory, background mode, batch mode

**Deep Hunt**:
A multi-day collaborative investigation running as a live Droid **Workstream** with **Ledger** enabled, activated by the **Executive Gate** (or operator click) for any **Target**—whale or normal-EV—whose surface warrants disjoint multi-agent coordination.
_Avoid_: whale mode, interactive mode, mission

**Hackbot HQ**:
The pinned chat inside Zeron (`zgx`) where the background `hackbot` service surfaces interactive **Review Cards**, live status dashboards, rare human escalations, and operator commands (`/panic`, `/promote`, `/status`).
_Avoid_: plugin tab, dashboard app

### Reconnaissance and Hunting

**Surface Map**:
The structured inventory of a **Target**'s hosts, endpoints, auth models, trust boundaries, code entry points, and observed constraints.
_Avoid_: recon notes, dossier, scan dump

**Coverage Matrix**:
The surface-specific checklist of high-yield vulnerability checks tracked per **Asset** or endpoint, split between mechanically executed probes and model-verified checks enforced before run exit.
_Avoid_: scan list, todo list, OWASP sheet

**Target Wiki**:
The dated, commit- and hash-cited historical record of durable learnings for a **Program** or **Target** (policy quirks, WAF rules, patched surfaces, shared-code siblings), maintained via ingest, query, and lint.
_Avoid_: scratchpad, memory dump, current-state doc

**Dead End**:
A permanently recorded proof that a specific boundary, **Hypothesis**, or **Target** yielded no exploitable defect under declared test conditions, preventing duplicate future work.
_Avoid_: closed ticket, failed run, skip note

**Hypothesis**:
A concrete, falsifiable security claim targeting a specific trust boundary or sink, paired with a **Pre-Committed Bar** before testing begins.
_Avoid_: idea, lead, candidate

**Pre-Committed Bar**:
The binary pass/fail acceptance criterion and severity ladder locked *before* executing an exploit or decisive experiment, preventing post-hoc rationalization.
_Avoid_: success metric, test expectation

**Tight Loop**:
A fast, deterministic, agent-runnable pass/fail command that goes red on the exact security defect being tested, constructed before deep theorizing.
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

### Containment, Verification, and Offline Evolution

**Gateway**:
The root-owned Linux network-namespace proxy sitting between all hunting tools and the internet, failing closed on any out-of-scope host, forbidden method, private/metadata IP, or exhausted rate/request budget.
_Avoid_: proxy (unqualified), firewall, mitm-gate

**Zero-Secret Vault**:
The **Gateway**-owned credential store that injects test-account cookies, tokens, and mandatory bounty headers onto outbound wire traffic so agent processes never read raw credentials.
_Avoid_: env file, secrets folder, cookie jar

**Claim**:
A candidate vulnerability submitted by a hunter along with its **Tight Loop**, **Negative Control**, pinned provenance, and raw evidence artifacts, prior to independent verification.
_Avoid_: finding, bug, report

**Evidence Bundle**:
The immutable, hash-pinned directory of raw HTTP flow references, pristine-tree git diffs, execution logs, and screenshots supporting a **Claim**.
_Avoid_: proof folder, attachments, upload zip

**Mechanical Gate**:
The first quality brake: zero-token deterministic checks verifying live **Approved Scope**, artifact hashes, verbatim code citations, clean-tree provenance, **Coverage Matrix** closure, **Negative Control** presence, and known-duplicate clearance against live HuntDeck and GHSA.
_Avoid_: linter, pre-check, sanity script

**Blind Falsifier**:
The second quality brake: an independent **Run** on an opposite model family in a detached workspace with zero access to hunter notes or transcripts, tasked with disproving a **Claim** from scratch and grading it by its patch.
_Avoid_: reviewer, second opinion, validator

**Jury**:
A heterogeneous multi-family panel of **Blind Falsifiers** (with the **Executive Gate** adjudicating) convened when a **Claim** is High/Critical or when initial falsification splits, preserving dissent verbatim rather than voting it away.
_Avoid_: council, committee

**Review Card**:
The self-contained, zero-debug interactive card posted to **Hackbot HQ** for a verified **Finding**, containing severity/CVSS/CWE, Executed-vs-Traced honesty table, duplicate clearance, patch judgment, and one-click staging or rejection actions.
_Avoid_: draft, summary message, ticket view

**Finding**:
A **Claim** that has survived both the **Mechanical Gate** and **Blind Falsifier** (and **Jury**, when triggered) and awaits human final submission review.
_Avoid_: claim, candidate, verified bug

**Ratchet**:
A permanent tightening of a **Mechanical Gate** check, **Coverage Matrix** item, or skill invariant derived from an offline post-mortem or human rejection so the same error cannot recur.
_Avoid_: hotfix, prompt tweak

## Relationships

- **Intake** consumes **Freshness Signals** according to the active **Campaign Mode** and passes structured candidate packets to the **Executive Gate**.
- The **Executive Gate** signs clear **Approved Scope** entries, resolves worker doubts, and routes each **Target** to `DROP`, **Fast-Strike Lane** / **Conveyor** (1x or 2-family blind race), or **Deep Hunt** (live Droid **Workstream** + **Ledger**)—escalating to the human only for physical blockers or genuine high-risk ambiguity.
- Both **Conveyor** and **Deep Hunt** share the same **Gateway**, **Zero-Secret Vault**, **Target Wiki**, **Coverage Matrix**, and runtime model tiers, and both submit **Claims** through the identical **Mechanical Gate** → **Blind Falsifier** (→ **Jury**) → **Review Card** pipeline.
- **Final Submission** of any **Finding** is unconditionally human-only; offline Retros and benchmark calibration live outside the live hunting runtime and feed **Ratchets** back into the system.