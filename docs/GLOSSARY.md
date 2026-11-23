# Hackbot Domain Glossary

Canonical vocabulary for the autonomous bug-bounty research system built atop Daemon (Zeron / `zgx`) and Droid. Terms inherited from `daemon-v2/GLOSSARY.md` (**Daemon**, **Droid**, **Workstream**, **Lead**, **Agent**, **Listener**, **Shared folder**, **Ledger**, **Automation**) and Matt Pocock's `software-factory` (**Task**, **Trigger**, **Run**, **Runner**) keep their upstream meanings and are not redefined here.

## Language

### Targets, Freshness, and Scope

**Program**:
A bug-bounty or vulnerability-disclosure policy published by an organization on a platform or independently, defining eligible assets, payout bands, exclusions, and testing rules.
_Avoid_: engagement, campaign, vendor (when referring to the policy)

**Asset**:
A single attackable unit listed under a **Program**—in v1 focusing on web applications, APIs, client JavaScript/browser extensions, source repositories, and AI/MCP services (with mobile and native binary assets deferred to later extension packs).
_Avoid_: endpoint, target (unqualified)

**Target**:
A qualified **Program** or cohesive subset of its **Assets** admitted into the hunting pipeline with an active budget, kill timer, and status.
_Avoid_: ticket, project, repo

**Approved Scope**:
The signed allowlist and explicit-deny specification governing every active byte permitted to leave the machine for a **Target**, signed by the **Executive Gate** when clear and unambiguous or by the human operator on genuine high-risk legal ambiguity.
_Avoid_: raw scope, HuntDeck scope, CSV scope

**Freshness Signal**:
A newly observed change—a program launch, scope addition, reopening, bounty raise, private invite, security-relevant Git commit/release, or live JS/API schema diff—creating a low-competition hunting window (0–48h for low-friction public surfaces; up to 2–14 days for friction-gated surfaces; 0h on fresh code/JS diffs).
_Avoid_: alert, notification, event

**Campaign Mode**:
The active acquisition objective governing **Intake** filtering—either **Signal Bootstrap** (targeting responsive programs and VDPs with deterministic Medium-or-higher security impact and fresh diff regressions to avoid `Informative` or `Not Applicable` signal drag and duplicate waste until three clean `Resolved` reports reach Signal ≥ 3.0) or **Bounty EV** (dropping \$0 programs and optimizing strictly for unique payout).
_Avoid_: hunt mode, filter preset

**Intake**:
The subsystem that ingests **Freshness Signals** from self-hosted HuntDeck and direct local watchers, deterministically drops hard exclusions (anti-AI ToS, out-of-scope targets, credit-card/SMS/manual enterprise onboarding walls, CAPTCHA/anti-bot gates, stale barren surfaces, and ineligible payouts), and passes qualified candidate packets to the **Executive Gate**.
_Avoid_: scraper, feed, poller

### Execution and Decision Control

**Executive Gate**:
The single frontier-model decision authority (`Gemini 4 Neon` via `agy`, with `Opus 4.8` via Zeron/Droid as fallback) that reviews every non-submission decision—scope sign-off, Target routing/promotion (`DROP`, **Fast-Strike Lane**, **Conveyor**, **Deep Hunt**), automatic **Exit Audits**, and typed worker doubts (`pivot`, `promote`, `policy`)—approving trivial/clear items autonomously and escalating to the human only for genuine high-risk legal ambiguity (**Final Submission** stays unconditionally human-only).
_Avoid_: advisor gate, promotion engine, rule evaluator

**Exit Audit**:
An automatic post-run review by the **Executive Gate** of a compact digest (facts, probed boundaries, top anomalous responses, and recorded dead ends) whenever a **Conveyor** run ends without claims on a fresh or high-value **Target**, catching silent false negatives without relying on workhorse self-awareness.
_Avoid_: post-mortem, summary log, auto-retry

**Fast-Strike Lane**:
The rapid, low-rate surgical semantic sweep (client bundle/API/commit diffs and automated non-CAPTCHA self-signup authorization probes) executed immediately on 0–48h **Freshness Signals** to claim clear, high-signal vulnerabilities ahead of slower deep analysis without noisy scanner sprays.
_Avoid_: quick scan, spray pass, brute force

**Conveyor**:
The 24/7 autonomous pipeline of disposable, fresh-context Droid **Runs** (`Fast-Strike`, `Map`, `Sweep`, `Hunt`, `Chain`) executing atomic **Hypotheses** and concluding via **Exit Audit** or **Dead End**.
_Avoid_: dark factory, background mode, batch mode

**Deep Hunt**:
A multi-day collaborative investigation running as a live Droid **Workstream** with **Ledger** enabled, activated by the **Executive Gate** (or operator command) for any **Target**—whale or normal-EV—whose surface warrants disjoint multi-agent coordination.
_Avoid_: whale mode, interactive mode, mission

**Hackbot HQ**:
The pinned chat inside Zeron surfacing read-only visual **Review Cards** paired with native one-click decision pills and slash commands, live status dashboards, rare legal ambiguity escalations, and operator controls.
_Avoid_: plugin tab, dashboard app, clickable visual iframe

### Reconnaissance, Sweeping, and Hunting

**Surface Map**:
The structured inventory of a **Target**'s hosts, endpoints, auth models, trust boundaries, code entry points, and observed constraints.
_Avoid_: recon notes, dossier, scan dump

**Mechanical Sweep**:
A deterministic, zero-LLM-turn probing pass executed before open-ended exploration to enumerate endpoints, multi-actor authorization differentials, schema artifacts, and code sinks directly into queued **Hypotheses**.
_Avoid_: blind crawl, checkbox matrix, LLM scan

**Target Brief**:
The structured, dated, commit- and hash-cited history of durable **Target** facts (policy quirks, WAF behavior, patched surfaces, shared-code siblings) automatically rendered into every run's opening context from one central store rather than manually edited prose files.
_Avoid_: scratchpad, target wiki, memory dump

**Dead End**:
A permanently recorded proof that a specific boundary, **Hypothesis**, or **Target** yielded no exploitable defect under declared test conditions, preventing duplicate future work.
_Avoid_: closed ticket, failed run, skip note

**Hypothesis**:
A concrete, falsifiable, endpoint- or commit-scoped security claim targeting a specific trust boundary or sink, paired with a **Pre-Committed Bar** before testing and resolved before run exit.
_Avoid_: idea, lead, candidate, generic checklist row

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

**Program Twin**:
The persistent structural inventory of a **Program**'s client symbols, schemas, feature flags, and endpoint or foreign-key relationships maintained across deployments to compute exact AST set-differences.
_Avoid_: static snapshot, one-off crawl

**Foreign-Key Grafting**:
The systematic substitution of one actor's typed resource identifiers into nested reference fields of another actor's legitimate write, clone, webhook, or export operations, verified by exfiltration and cross-tenant mutation oracles.
_Avoid_: blind parameter fuzzing, GET-only IDOR

### Containment, Verification, and Offline Evolution

**Gateway**:
The host-side capability-socket egress gateway enforcing **Approved Scope**, native browser-grade TLS fingerprinting, and rate and WAF circuit breakers for zero-network sandboxed agents.
_Avoid_: proxy (unqualified), firewall, mitm-gate, netns bridge

**Test Session Store**:
The SQLite-backed store (`sessions` table) holding disposable test-account cookies, JWTs, and headers (`user_a`, `user_b`, `admin`) for active multi-actor probing, paired with `hb pack` export redaction and host-only Browser B OTP retrieval (`hb otp read`) so personal Gmail, HackerOne, Bugcrowd, and Daemon IPC credentials remain strictly outside the sandbox.
_Avoid_: handle vault, opaque secret tokens, personal credentials in sandbox

**Claim**:
A candidate vulnerability submitted by a hunter along with its **Tight Loop**, **Negative Control**, pinned provenance, and raw evidence artifacts, prior to independent verification.
_Avoid_: finding, bug, report

**Evidence Bundle**:
The immutable, hash-pinned directory of raw HTTP flow references, pristine-tree git diffs, execution logs, and screenshots supporting a **Claim**.
_Avoid_: proof folder, attachments, upload zip

**Mechanical Gate**:
The first quality brake: zero-token deterministic checks verifying live **Approved Scope**, artifact hashes, verbatim code citations, clean-tree provenance, assigned **Hypothesis** closure, **Negative Control** presence, non-bare OAST impact proof, and known-duplicate clearance against live HuntDeck and GHSA.
_Avoid_: linter, pre-check, sanity script

**Blind Falsifier**:
The second quality brake: an independent **Run** on an opposite model family in a detached workspace with zero access to hunter notes or transcripts, tasked with disproving a **Claim** from scratch and grading it by its patch; any rejection of a **Mechanical Gate**-verified **Claim** triggers a rebuttal or **Executive Gate** / **Jury** split rather than silently burying the claim.
_Avoid_: reviewer, second opinion, validator, silent veto

**Jury**:
A heterogeneous multi-family panel of **Blind Falsifiers** (with the **Executive Gate** adjudicating) convened when a **Claim** is High/Critical or when initial falsification splits, preserving dissent verbatim rather than voting it away.
_Avoid_: council, committee

**Review Card**:
The self-contained, zero-debug visual summary plus native one-click decision controls posted to **Hackbot HQ** for a verified **Finding**, containing severity/CVSS/CWE, Executed-vs-Traced honesty table, duplicate clearance, patch judgment, and staging or rejection actions.
_Avoid_: draft, summary message, ticket view

**Finding**:
A **Claim** that has survived both the **Mechanical Gate** and **Blind Falsifier** (and **Jury**, when triggered) and awaits human final submission review.
_Avoid_: claim, candidate, verified bug

**Ratchet**:
A permanent tightening of a **Mechanical Gate** check, **Mechanical Sweep** rule, or skill invariant derived from an offline post-mortem or human rejection so the same error cannot recur.
_Avoid_: hotfix, prompt tweak

## Relationships

- **Intake** consumes **Freshness Signals** according to the active **Campaign Mode**, applies deterministic hard exclusions (Anti-AI ToS, payment/SMS/manual enterprise onboarding, CAPTCHA/anti-bot gates, stale low-friction surfaces), and passes qualified candidate packets to the **Executive Gate**.
- The **Executive Gate** signs clear **Approved Scope** entries, routes each **Target** (`DROP`, **Fast-Strike Lane**, **Conveyor** 1x or 2-family blind race, or **Deep Hunt** live Droid **Workstream** + **Ledger**), reviews typed worker doubts, and conducts automatic **Exit Audits** on zero-claim **Conveyor** runs—escalating to the human only for genuine high-risk legal ambiguity.
- **Mechanical Sweeps**, **Program Twin** AST diffs, and **Foreign-Key Grafting** generate concrete **Hypotheses** from endpoint, role-differential, client-bundle, and code-diff anomalies; every **Conveyor** run starts with a **Target Brief** and closes its assigned **Hypotheses** with verified evidence before exit.
- Both **Conveyor** and **Deep Hunt** share the same capability-socket **Gateway**, **Test Session Store**, **Target Brief**, and runtime model tiers, and submit **Claims** through the identical **Mechanical Gate** → **Blind Falsifier** (whose rejection splits for rebuttal or **Executive Gate**/**Jury** review rather than silently discarding verified evidence) → **Review Card** pipeline.
- **Final Submission** of any **Finding** is unconditionally human-only; offline Retros and benchmark calibration live outside the live hunting runtime and feed **Ratchets** back into the system.
