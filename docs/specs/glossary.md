# Hackbot Domain Glossary — v8

> **Status:** **Hackbot v8.** Canonical terminology for the modular multi-surface Hackbot architecture (`surfaces/web/` primary, `surfaces/mobile/` specified for Phase 2, `surfaces/code/` preserved from v7.2). Removed in v8: `hb ask` / `hb answer`. Earlier v6/v7 histories live in [`../history/spec-history/`](../history/spec-history/README.md).

---

## Core Architecture & Surfaces

- **Shared Kernel (`core/`, `gateway/`, `runtime/`):** The surface-agnostic host control plane, SQLite WAL store, `AF_UNIX` capability gateway, `bwrap` builder, Daemon IPC client, and Hackbot HQ. Strictly forbidden from directly importing any surface module (`tests/test_architecture_boundaries.py`).
- **`SurfaceDriver` (`surfaces/base.py`):** Narrow plugin protocol isolating all surface-specific preparation, pipelines, proof validation, gateway ops, coverage checks, prompts, and skills across `surfaces/code/`, `surfaces/web/`, and `surfaces/mobile/`.
- **Web Surface (`surfaces/web/`, Primary v8):** Live Web, SPA, and API bug bounty hunting using a 3-stage stateful pipeline (`Interactive Web Hunter Workstream` → `Opus 4.8 Verifier + Fresh Chainer` → `Neon Final Filing Gate`).
- **Mobile / APK Surface (`surfaces/mobile/`, Spec in v8 / Build Phase 2):** Static APK decompilation (`jadx`), manifest/deep-link/WebView/secret/endpoint extraction feeding discovered mobile-only backend APIs straight into `surfaces/web/` (plus optional Phase 2+ `adb`/`frida` dynamic hooking).
- **Code Surface (`surfaces/code/`, Preserved v7.2):** Frozen white-box `code`/`web3` engine (`Scout → Prover → Checker → Final Check`, blind `hb prior`, `workcopy`, `buildrunner`, `seeds`, `coverage`).

## Intake, Scope & Policy

- **Catalog Sync (`hb intake sync`):** Zero-auth, `\$0` sync of hourly program/scope JSON dumps from `arkadiyt/bounty-targets-data` (`yeswehack`, `intigriti`, `hackerone`, `bugcrowd`) into `var/catalog/` for instant offline search (`hb intake search`) and onboarding (`hb hq add-web --from-catalog`).
- **Program (`programs`):** Authorized program record tracking `platform` (`hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `web3`, `oss`), `anti_ai_status` (`allowed`, `restricted`, `prohibited`, `unknown`), `policy_text`, `auto_signup_allowed`, `max_rps`, `required_headers_json`, `scope_json`, and immutable `approved_scope_hash`.
- **Anti-AI / ToS Classifier:** Deterministic host pre-check scanning program policy text for explicit bans on autonomous/AI testing before any active packet fires.
- **Target (`targets`):** Concrete scope asset (`surface_type IN ('code','web','web3','mobile')`), `campaign_mode` (`signal_bootstrap` vs. `bounty_ev`), `shared_folder`, and lifecycle status (`queued`, `scouting`, `verifying`, `chaining`, `done`, `paused`).

## Live Web / API Pipeline Roles & Verification

- **Interactive Web Hunter Workstream (`scout_lead`, `scout_sub`):** Stage 1 multi-agent workstream split by functional area/auth role. Allowed to probe, mutate disposable test accounts, and **prove inline** via `hb browse`, `hb fetch`, `hb replay`, `hb sweep`, `hb race`, `hb oob`, and `hb js` while session/CSRF state is warm, filing gateway-backed candidates (`hb candidate add --story-file`) and parking 1-line `VERIFIED(flow_id)` sub-bar primitives in `shared/*.md`.
- **Adversarial Verifier — Pass A (`verifier`, Opus 4.8 in `bwrap`):** Stage 2 skeptical triager pass. Audits raw gateway-captured `flow_id`s, `oob_hit_id`s, browser screenshots/`dialog`s, negative controls, program policy/exclusions, `Judged by its Patch`, and observed-impact CVSS 3.1. Replays at most once when safe/idempotent. Stamps a 1-line factual `primitive_summary` on real-but-dropped/unproved candidates (and `NULL` on hallucinated claims).
- **Fresh Chainer — Pass B (`chainer`, fresh Opus 4.8 chat in `bwrap`):** Stage 2 attacker pass launched in a fresh context once Pass A settles. Reads the **Settled Target Ledger** to combine proved findings + real failed/parked primitives into High/Critical chains (`--chain-of`) and sweep sibling API endpoints wherever proved bugs or `guard-holds` near-misses show manual/inline checks.
- **Optional Neon Chain Ideation:** Single read-only turn on Neon triggered *only* if Pass B finds `0` new chains on a target with `>= 3` real primitives; emits up to `3` concrete chain hypotheses for Opus 4.8 to prove live in `bwrap`.
- **Settled Target Ledger (`notes/chainer/settled-ledger.md`):** Compact (`<= 150`-line) host-compiled summary of proved findings, real `primitive_summary != NULL` failed/unproved candidates, `VERIFIED(flow_id)` parked primitives, `var/twins/`, and `actor_objects` — excluding hallucinated drops.
- **Neon Final Filing Gate (`final_gate`, fresh Antigravity chat per finding):** Stage 3 independent filing judge. Checks report clarity, policy/exclusions, proof integrity, and severity sanity, recording `--file approve` (`SUBMIT_APPROVED`) or `--file hold --hold-reason "..."` (`HOLD`). Never grades its own unverified chains.
- **Gateway-Verified Web Proof (`verdicts.proof_artifacts_json`):** Unforgeable proof bundle linking host-recorded `observations.flow_id`s, `oob_hits.hit_id`s, browser screenshots/`dialog`/video captures, control flows (or `--no-control-reason`), and a scratch repro script. Pure prose proofs are refused.
- **`Judged by its Patch`:** Triage kill test asking whether the real engineering fix for a candidate would fall into an excluded category (headers, rate-limit/DoS, deployment config, self-XSS, admin-trust).

## Containment, Browsers & Offensive Primitives

- **Capability Gateway (`hackbot.gateway`):** Trusted host daemon on `0600` `AF_UNIX` `/run/hackbot/hb.sock` enforcing per-run `HB_CAP_TOKEN`, `HB_SURFACE`, scope/DNS-pinning/SSRF guards, 3-tier `$0` home-IP rate limits (`8.0 RPS` / burst `20` bucket for in-scope static/browser assets; `<= 2.0 RPS/host` active default with proportional burst and AIMD `429` step-down; single-shot `<= 10`-req `hb race` burst), and instant 15-min WAF freezes.
- **Browser A (Droid `agent-browser` through `WebScopeProxy`):** Isolated per-actor browser sessions (`--session hb-<tid>-<actor>`) driven directly via `agent-browser --proxy "$HB_PROXY_URL"` (plus host Stage-0 capture in `stage0.py`). Enforces `--allowed-domains` (sub-request, WebRTC, and Worker containment) + `WebScopeProxy` DNS/RFC1918/scope guard, origin-scoped safe-harbor headers, unredacted HAR capture + `cookies get` (`HttpOnly` sync into `sessions`), `--init-script`, `react inspect`, `webmcp`, `record start demo.webm`, and `--headed` visible-window human login/CAPTCHA handoff.
- **Browser B (`@opencode/browse` on `chromium-dumbass`):** Dedicated operator bounty/email Chromium profile driven strictly by host code (`BountyChromeSubmitter` + email OTP fallback) — never accessible to hunting agents. Halts immediately on CAPTCHA/2FA (`captcha_paused`).
- **Foreign-Key Graph Grafting (`hb sweep fk-graft`):** Grafts `user_a`'s typed `actor_objects` IDs into `user_b`'s **already-valid captured** `POST`/`PUT`/`PATCH`/`DELETE`/GraphQL request bodies and performs automatic `user_a` canary read-back to confirm real cross-tenant mutation.
- **AuthZ Matrix & `soft404` (`hb sweep authz-matrix`, `soft404`):** Differential response matrix across `unauth` plus all registered named target actor sessions with volatile-field masking and error-precedence gate diagnosis (WAF vs. auth vs. object lookup vs. validator).
- **Bounded Race Engine (`hb race`):** Single-shot synchronized concurrent burst (`<= 10` requests, `>= 15s` cooldown) for TOCTOU, coupon/invite reuse, and state-transition race bugs.
- **Out-Of-Band Canaries (`hb oob`):** Host-managed `interactsh-client` allocating unique free `oast.*` (or `HACKBOT_OOB_SERVER`) tripwire URLs (`oob_probes`) and polling end-to-end encrypted DNS/HTTP/SMTP callbacks (`oob_hits`) for blind SSRF, blind XSS, and async OOB injection.
- **JS Intelligence & Flag Unlocker (`hb js`):** Mirrors in-scope `.js` chunks into `shared/js/` (`mirror`), extracts routes/GraphQL ops/flags/DOM sinks into `var/twins/<twin_key(program_id)>/` (`extract`), and overrides client feature flags in Browser A (`unlock-flags`) to expose dark-launched beta APIs.
- **Test Session Store (`sessions`) & Actor Objects (`actor_objects`):** Disposable unbounded named multi-actor cookies/headers/JWTs (e.g. `user_a`, `user_b`, `user_c`, `staff`, `admin`) and typed object IDs + unique `canary_token`s created by each actor.
- **Hackbot HQ (`hackbot-hq`):** Zeron sidebar section + Luau Mission Control plugin (`hq-plugin/`) + Discord alerts showing targets, surface coverage, candidate queue, Settled Ledger/chains, reports, Neon's filing verdict, and the 10-min auto-submit toggle.
