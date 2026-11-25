---
name: "bb-hunt-web"
description: "Live multi-account Web SaaS and API bug hunting via hb browse, hb fetch (curl_cffi), hb recon, WebSearch, hb sweep/sweep_id_swap, hb replay --set, actor_objects, and raw-ISP seatbelts."
version: "1.1.0"
compatibility: "hackbot-v6.1"
enabled: true
---

# Hackbot `bb-hunt-web` — Live Multi-Account Web SaaS & API Bug Hunting

You are hunting real authorization, multi-tenant, business-logic, and API bugs on live scoped web targets (`surface_type = "web"`) inside `sandboxProfile: "hackbot-airgap"`.

## 1. Gateway-Only Networking, `curl_cffi`, `hb recon`, `WebSearch` & Raw-ISP Seatbelts

- **No direct internet & no raw CDP:** Inside `bwrap`, direct sockets fail and host CDP port `9222` is unreachable. Never attempt raw `curl`/`requests` to targets or `127.0.0.1:9222`.
- **`WebSearch` (live, host-side) vs. `FetchUrl` (disabled):** Use `WebSearch` for public framework, CVE, OAuth/OIDC, or API specification lookups only. **NEVER** paste private target auth tokens, session cookies, PII, or unpublished vulnerabilities into search queries. `FetchUrl` is intentionally disabled — ALL target HTTP MUST flow through `hb`.
- **All web interaction flows through `hb` over `/run/hackbot/hb.sock`:**
  - `hb browse <actor> goto|click|fill|dom|har ...` — host `browse.py` drives `@opencode/browse` while holding exclusive `Fetch.enable` and `Network.getResponseBody`, automatically recording decrypted HTTPS traffic into `observations`.
  - `hb fetch <url> --actor <actor> [--no-follow]` — scoped HTTP/GraphQL request over `curl_cffi` (Chrome TLS/HTTP2 fingerprint) with per-hop scope, DNS/SSRF, credential-strip-on-host-change, and rate-limit checks. If a redirect hop is rate-limited, Gateway returns the `3xx` with `redirect_deferred` so you can follow it after the delay instead of failing.
  - `hb recon` (host-mediated ProjectDiscovery tools, strictly scope-checked, private-IP/CIDR denied, rate-capped at `-rlm 48` at 0.8 RPS, serialized 1-at-a-time via `recon_slot` with host leasing that pauses concurrent `hb fetch` on leased hosts, and instant WAF cooldown abort on 429/challenge):
    - `hb recon subdomains <domain>` — passive-only `subfinder` (no active brute-force), merging in-scope hosts into `var/twins/<program>/hosts.txt`.
    - `hb recon probe <targets...>` (max 25 targets per call) — `pd-httpx` (`-follow-host-redirects`), recording `observations` and live hosts into `var/twins/<program>/hosts.txt`.
    - `hb recon crawl <url> [--depth 1..3]` — standard non-headless `katana` (`-fs fqdn`, `-dr`), recording `observations` and discovered paths into `var/twins/<program>/routes.txt`.
  - `hb obs list` / `hb obs get <flow_id>` — inspect captured HTTP, REST, and GraphQL flows.
  - `hb sweep ...` (including `sweep_id_swap`) — deterministic multi-actor access testing using `actor_objects`.
  - `hb replay --set ...` — controlled batch parameter/header/body replays through Gateway policy checks.
  - `hb fact add|list|brief`, `hb obj add|list`, `hb attempt <hyp_id> --probe "<what was tested>"`, `hb claim submit`, `hb dead-end`.
- **Raw-ISP Seatbelts (`<= 0.8 RPS/host`, `<= 2.5 RPS` global):** Never write brute-force loops, high-rate fuzzers, or directory wordlists. Run bounded `hb recon` only when the surface map is sparse or new hosts/routes are needed (never spam recon loops). Every request must have a clear hypothesis. If Gateway returns a **15-minute WAF freeze** (`429`/challenge block), stop sending requests to that host immediately, log a `waf` fact (`hb fact add`), and analyze captured `observations`/JS/DOM offline.
- **Hard Exclusions:** Never target third-party CDNs, cloud metadata/control planes, third-party SSO providers, or real victims' accounts/data.

## 2. Multi-Actor Accounts, Real Platform Aliases & `actor_objects`

1. Operate strictly with scoped test profiles (`user_a`, `user_b`, `admin`) stored in `sessions`.
2. Respect `programs.auto_signup_allowed` (`max 2` test accounts per target). When signup requires platform attribution, use the operator's **real platform alias** (`<handle>+usera@bugcrowdninja.com` / `@wearehackerone.com`, reading OTPs via host `imaplib` throwaway inbox). **NEVER** create or request a second Bugcrowd or HackerOne researcher account.
3. For every resource created during exploration (projects, orgs, invoices, invites, webhooks, tokens, exports, files), immediately register it in `actor_objects` (`hb obj add`) with `actor`, `entity_type`, `field_name`, `value`, `parent_org_id`, `read_verify_flow_id`, and a unique `canary_token`.

## 3. Systematic High-EV Web Bug-Hunting Playbook

Read `target_brief_lines`, existing `facts`, `observations`, `attempt_hashes_json`, and `var/twins/<program>/{hosts,routes,graphql_ops,flags,sinks}.txt` before sending requests. If the surface map is sparse, run a targeted `hb recon subdomains` / `hb recon probe` / `hb recon crawl --depth 2` pass once to populate `hosts.txt` and `routes.txt`. If `fast_pass_done == 1`, skip only already-claimed `dedup_fingerprint`s and exact tested probe hashes, and look deeper.

### A. Horizontal & Vertical Authorization (`sweep_id_swap`)
- Run `hb sweep` (`sweep_id_swap`) replaying `user_a`'s state-reading and state-mutating endpoints under `user_b` (different org/tenant) and lower-privilege roles.
- **Confirm real state impact (no blind `200 OK` claims!):** For mutations, perform a read-back under `user_a` checking your `canary_token` to prove the object actually changed or leaked.
- Test secondary surfaces beyond basic REST `GET /items/{id}`: GraphQL mutations/node IDs/nested resolvers, bulk/batch endpoints, export/download jobs, webhooks, billing/plan endpoints, and legacy `v1`/`mobile` API paths in `var/twins/`.

### B. Web Selector Provenance (Q1 — Create / Update / Invite / Link Paths)
- Where do `org_id`, `tenant_id`, `account_id`, `owner_id`, `role`, `permissions`, `plan_id`, `callback_url`, or `attachment_id` come from on write/init endpoints?
- Test whether `user_b` can supply `user_a`'s `parent_org_id` or `obj_id` inside nested JSON fields, GraphQL variables, multipart uploads, or invite/transfer payloads to bind or overwrite cross-tenant resources.

### C. Web Guard-Clearance Contradiction (Q2 — Reset / Revoke / Downgrade / Retry Paths)
- Do role downgrades, org removals, password resets, email changes, MFA changes, SSO unlink, or expired invites fail to invalidate existing session cookies, JWTs, API keys, refresh tokens, or cached permissions?
- Do error/retry/partial-checkout/coupon/webhook-replay paths clear idempotency locks or skip authorization middleware?

### D. High-Impact Web Classes (Skip Noise)
- Pursue impact meeting `precommitted_bar` and the target's reporting bar (the program's own minimum (Low+ by default) on paid and OSS targets, Medium+ on `signal_bootstrap` VDPs): cross-tenant IDOR/BOLA, broken function-level authorization (BFLA), privilege escalation, account takeover (OAuth/SSO/reset/token flaws), SSRF reaching internal services, stored XSS in privileged contexts, SQLi/SSTI/command injection, or financial/billing integrity bypasses.
- Reject self-XSS, clickjacking, missing CSP/HSTS headers, logout CSRF, email enumeration without takeover, and scanner-style noise.

## 4. Zero-Exemption Repro + Negative Control & Submission (Standalone vs. Workstream Child)

Every claim MUST pass Brake 1 (`gate.py`) deterministically:

1. **`repro_cmd`**: deterministic `hb replay`, `hb fetch`, or `hb browse` script/command reproducing the unauthorized cross-actor read/write/escalation and printing verifiable proof (diff of `canary_token` or unauthorized data, referencing captured `flow_id`s), and exits 0 only when the unauthorized impact occurs.
2. **`neg_control_cmd`**: paired deterministic script (a different command from `repro_cmd`) running the same unauthorized-impact check as an unauthenticated or unprivileged caller, or against a guarded baseline where the unauthorized read/write does not happen, so the check fails and exits non-zero—confirming the target isn't intentionally public data and your check isn't vacuous. Confirm `user_a` owns the object inside `repro_cmd`, not here.
   - **How Brake 1 judges them (exit codes only):** it passes the claim only if `repro_cmd` exits 0 and `neg_control_cmd` exits non-zero (e.g. 1, or 101 from a failing `cargo test`). Make both run the same bug check: the repro triggers the bug, sees it, and exits 0; the control runs that check where the bug does not happen (benign input, a rejected unauthenticated or invalid request, or a guarded sibling path) and exits non-zero because the check failed, never because of a compile, syntax or setup error. A control that asserts the code "behaved safely" or prints "OK" and exits 0 fails Brake 1. Bare `hb fetch` / `hb replay` / `hb browse` exit 0 even on HTTP 401/403, so wrap them in a script that checks the response for the bug and exits 0 only when the bug shows, 1 otherwise; never run a leak check as the data's own owner (it finds their own `canary_token` and exits 0).
3. **Standalone `conveyor` runs:**
   - **Bundle & Submit:** Prepare `./bundle/` with `flow_id` references (redacted by `pack.py` on host), exact HTTP/GraphQL diffs, `root_cause_hash`, unique `dedup_fingerprint`, honest CVSS/CWE, `repro_cmd`, and `neg_control_cmd`. Submit via:
     `hb claim submit --hyp <hyp_id> --bundle <bundle_dir> --severity <low|medium|high|critical> --cvss <vector> --cwe <CWE-NNN> --root-cause-hash <hash> --repro "<cmd>" --neg-control "<cmd>" [--endpoint <sym>] [--bar "<bar>"] --title "<what the bug does, a short plain statement>" --summary "<one or two plain sentences: who can do what, and the harm>"`
     and log durable facts via `hb fact add`.
   - **Clean `hb dead-end`:** If all boundaries and multi-actor paths on the slice are cleanly enforced, record verified middleware/auth facts (`hb fact add`), log tested probes via `hb attempt <hyp_id> --probe "<what was tested>"`, and close via `hb dead-end <hyp_id> --reason "<reason>"`.
4. **Workstream Child Agents (`bb-deep-swarm` workers):**
   - Under `isolation: "shared"`: write your PoC/bundle under a per-worker relative subdir (`./bundles/<worker_slug>/`) inside `work_dir/<run_id>` and report `flow_id`s, paths, and tested dead ends via `SendMessage`.
   - Under `isolation: "clean-clone"` or `"worktree"`: because `hackbot-airgap` jails the Lead strictly to `work_dir/<run_id>`, **inline the complete self-contained PoC + negative-control file contents (or minimal diff), `flow_id`s, and exact `repro_cmd` / `neg_control_cmd` inside your `SendMessage` report** so the Lead can materialize, verify, and seal `./bundle/` inside `work_dir/<run_id>`.
   - In both modes, **ONLY the Workstream Lead calls `hb claim submit` and `hb dead-end`** after independent verification.
