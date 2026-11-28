# Hackbot Domain Glossary

Canonical vocabulary for the autonomous bug-bounty research system built atop Daemon, Droid, and Zeron. Terms inherited from `daemon-v2/GLOSSARY.md` (**Daemon**, **Droid**, **Workstream**, **Lead**, **Agent**, **Listener**, **Shared folder**, **Ledger**, **Automation**) and Matt Pocock's `software-factory` (**Task**, **Trigger**, **Run**, **Runner**) keep their upstream meanings and are not redefined here.

## Language

### Targets and Scope

**Program**:
A bug-bounty or vulnerability-reward policy published by an organization on a platform or independently, defining eligible assets, payout bands, exclusions, and testing rules.
_Avoid_: engagement, campaign, vendor (when referring to the policy)

**Asset**:
A single attackable unit listed under a **Program** (a domain, wildcard, URL, API, source repository, mobile app, or binary).
_Avoid_: endpoint, target (unqualified)

**Target**:
A qualified **Program** or cohesive subset of its **Assets** admitted into the hunting pipeline with an active budget, kill timer, and status.
_Avoid_: ticket, project, repo

**Approved Scope**:
The operator-signed allowlist and explicit-deny specification governing every active byte permitted to leave the machine for a **Target**.
_Avoid_: raw scope, HuntDeck scope, CSV scope

**Freshness Signal**:
A newly observed change—a program launch, scope addition, reopening, bounty raise, announcement, security-relevant commit/release, or JS/API schema diff—that creates a low-competition hunting window.
_Avoid_: alert, notification, event

**Intake**:
The subsystem that ingests **Freshness Signals**, filters out ineligible or anti-automation **Programs**, estimates expected value, and queues **Targets**.
_Avoid_: scraper, feed, poller

### Execution Modes

**Conveyor**:
The 24/7 autonomous pipeline of disposable, fresh-context **Runs** optimized for fast expected-value velocity across qualified **Targets**, terminating silently on **Dead Ends**.
_Avoid_: dark factory, background mode, batch mode

**Deep Hunt**:
An escalated, multi-day collaborative investigation running as a live Droid **Workstream** with **Ledger** enabled, reserved for **Targets** (whale or normal-EV) whose surface earns live multi-agent coordination and optional human steering.
_Avoid_: whale mode, interactive mode, mission

**Promotion Trigger**:
A deterministic rule evaluated by the control plane against structured **Target** signals that upgrades a **Target** from the **Conveyor** into a **Deep Hunt** without relying on unverified model judgment.
_Avoid_: escalation heuristic, manual boost

**Advisor Gate**:
The frontier-model escalation intercept in the **Conveyor** that answers worker doubts, dead-end questions, and ambiguous calls before anything is allowed to interrupt the human operator.
_Avoid_: helper chat, fallback prompt, ask-user bypass

### Reconnaissance and Hunting

**Surface Map**:
The structured inventory of a **Target**'s hosts, endpoints, auth models, trust boundaries, code entry points, and observed constraints.
_Avoid_: recon notes, dossier, scan dump

**Coverage Matrix**:
The surface-specific checklist of high-yield vulnerability checks tracked per **Asset** or endpoint, split between mechanically executed probes and model-verified checks.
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

### Verification, Containment, and Learning

**Gateway**:
The root-owned network-namespace proxy sitting between all hunting tools and the internet, failing closed on any out-of-scope host, forbidden method, private/metadata IP, or exhausted rate/request budget.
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
The first quality brake: zero-token deterministic checks verifying live **Approved Scope**, artifact hashes, verbatim code citations, clean-tree provenance, **Coverage Matrix** closure, **Negative Control** presence, and known-duplicate clearance.
_Avoid_: linter, pre-check, sanity script

**Blind Falsifier**:
The second quality brake: an independent **Run** on an opposite model family in a detached workspace with zero access to hunter notes or transcripts, tasked with disproving a **Claim** from scratch and grading it by its patch.
_Avoid_: reviewer, second opinion, validator

**Jury**:
A heterogeneous multi-family panel of **Blind Falsifiers** convened when a **Claim** is High/Critical or when initial falsification splits, preserving dissent verbatim rather than voting it away.
_Avoid_: council, committee

**Review Card**:
The self-contained, zero-debug human decision summary surfaced for a verified **Finding**, containing severity/CVSS/CWE, Executed-vs-Traced honesty table, duplicate clearance, patch judgment, and one-click staging or rejection actions.
_Avoid_: draft, summary message, ticket view

**Finding**:
A **Claim** that has survived both the **Mechanical Gate** and **Blind Falsifier** (and **Jury**, when triggered) and is ready for human submission review.
_Avoid_: claim, candidate, verified bug

**Retro**:
A scheduled or triggered post-mortem run over completed hunts and human rejections that diagnoses harness/skill failures and proposes concrete updates to the **Target Wiki**, skills, or automated checks.
_Avoid_: summary, reflection

**Ratchet**:
A permanent tightening of a **Mechanical Gate** check, **Coverage Matrix** item, or skill invariant derived from a real failure or rejection so the same error cannot recur.
_Avoid_: hotfix, prompt tweak

## Relationships

- **Intake** consumes **Freshness Signals** and emits queued **Targets**; no active traffic leaves the **Gateway** until an operator signs **Approved Scope**.
- Every **Target** starts in the **Conveyor** (disposable **Runs** backed by the **Advisor Gate**); crossing any **Promotion Trigger** deterministically upgrades it into a **Deep Hunt** (live Droid **Workstream** + **Ledger**).
- Both the **Conveyor** and **Deep Hunt** share the same **Gateway**, **Zero-Secret Vault**, **Target Wiki**, **Coverage Matrix**, and dynamic model router, and both submit **Claims** through the identical **Mechanical Gate** → **Blind Falsifier** (→ **Jury**) → **Review Card** pipeline.
- Only a human operator submits a **Finding** externally; every human rejection or post-submission outcome feeds a **Retro** and **Ratchet** back into the system.