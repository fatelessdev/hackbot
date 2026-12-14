# Hackbot Implementation Specification — v8

> **Status:** **Hackbot v8 (Build Specification).** Defines the modular `SurfaceDriver` refactor, SQLite Schema v8, Host `agent-browser` Browser A vs. `@opencode/browse` Browser B, `bounty-targets-data` intake, full Web offensive & offline decompilation primitives (`fk-graft`, `authz-matrix`, `race`, `oob`, `js`/`decompile`/`unlock-flags`, `jwt`, `proto`, `gau`, `well-known`, `soft404`), 3-stage/worktree Web pipelines, Mobile/APK Phase-2 plugin contract, and the external benchmark acceptance gate.
> **Companion Docs:** [`README.md`](README.md), [`architecture.md`](architecture.md), [`adrs.md`](adrs.md), [`tasks.md`](tasks.md), [`decision-log.md`](decision-log.md), [`glossary.md`](glossary.md), [`prompts-web.md`](prompts-web.md), [`prompts-mobile.md`](prompts-mobile.md), [`prompts.md`](prompts.md), [`templates/`](templates/core-foundation.md), [`addons/`](addons/README.md), [`variants/`](variants/README.md).

---

## 1. Modular Package Map & `SurfaceDriver` Contract

### 1.1 Package Layout (`src/hackbot/`)

| Package / Module | Surface Scope | Responsibility |
|---|---|---|
| `core/{config,models,store,paths,cvss,redact,util}.py` | **Shared Kernel** | Config/env, dataclasses, SQLite WAL v8 + `facts_fts`, shared `paths.py` (sandbox paths, program cache, hosts blocking, `notes_path`, `work_path`, `run_sandbox`), CVSS 3.1 checker, secret/path redactor. **0 imports from `surfaces/*`.** |
| `gateway/{server,ops_common,airgap,hostexec}.py` | **Shared Kernel** | `AF_UNIX` `/run/hackbot/hb.sock`, `HB_CAP_TOKEN` auth, 3-tier rate/WAF guard, `curl_cffi` HTTP transport (DNS pinning, SSRF/redirect checks), shared ops (`status`, `scope`, `fact`, `candidate add|amend|list|show`, `verdict` delegating proof validation to `SurfaceDriver`), `bwrap` builder, sandboxed host CLI runner. **0 direct imports from `surfaces/{code,web,mobile}`.** |
| `runtime/{orchestrator,runner,ipc,hq,gate}.py` | **Shared Kernel** | Main loop delegating target lifecycle to `surfaces.registry.get_driver(surface_type)`, generic Daemon/Antigravity launcher, Zeron IPC, `hb hq` commands (`add-web`, `add-code`, `add-apk`, `status`, `approve`/`hold`), 10-min Filer + Browser B submitter. |
| `surfaces/base.py` & `surfaces/registry.py` | **Plugin Contract** | `SurfaceDriver` protocol + registry mapping `code`/`web3` → `CodeSurfaceDriver`, `web` → `WebSurfaceDriver`, `mobile` → `MobileSurfaceDriver`. |
| `surfaces/code/` | **Code (Frozen v7.2)** | `driver.py`, `pipeline.py`, `ops.py`, `buildjobs.py`, `buildrunner.py`, `coverage.py`, `seeds.py`, `submodules.py`, `workcopy.py`. Preserves 100% of existing v7.2 code-audit behavior. |
| `surfaces/web/` | **Web / SPA / API (v8 Build)** | `driver.py`, `pipeline.py`, `ops.py`, `browse.py`, `scope.py`, `sweep.py`, `race.py`, `oob.py`, `js_intel.py`, `coverage.py`, `intake.py`. |
| `surfaces/mobile/` | **Mobile / APK (Phase 2 Build)** | `driver.py`, `apk_extract.py`, `ops.py`. Unpacks APK via `jadx` and hands extracted API endpoints straight into `surfaces/web/`. |
| `cli.py` | **Surface-Aware CLI** | Guest/host `hb` client. Reads `HB_SURFACE` (and gateway role) to show only commands valid for the active surface (`web` never sees `build`/`static`/`prior`; `code` never sees `browse`/`sweep`/`race`/`oob`/`js`). |

### 1.2 `SurfaceDriver` Protocol (`src/hackbot/surfaces/base.py`)

```python
class SurfaceDriver(Protocol):
    surface_types: tuple[str, ...]                     # e.g. ("web",), ("code", "web3"), ("mobile",)
    roles: tuple[str, ...]                             # web: ("scout_lead","scout_sub","verifier","chainer","final_gate")
    def prepare(self, store: HuntStore, cfg: HackbotConfig, target_id: str) -> None: ...
    def launch_spec(self, store: HuntStore, cfg: HackbotConfig, run: Any) -> LaunchSpec: ...
    def dispatch(self, orch: Any, target_id: str) -> None: ...
    def validate_proof(self, gw: Any, run: Any, cand: Any, payload: dict[str, Any]) -> dict[str, Any]: ...
    def role_ops(self, role: str) -> frozenset[str]: ...
    def handle_op(self, gw: Any, run: Any, op: str, payload: dict[str, Any]) -> Any: ...
    def coverage_hook(self, store: HuntStore, cfg: HackbotConfig, target_id: str) -> dict[str, Any]: ...
    def cleanup(self, store: HuntStore, cfg: HackbotConfig, target_id: str) -> None: ...
```

**Automated Enforcement (`tests/test_architecture_boundaries.py`):** AST-parses all files under `src/hackbot/` and asserts zero direct imports from `core/`, `gateway/`, or `runtime/` into `surfaces.{code,web,mobile}`, and zero cross-imports between `surfaces.code` and `surfaces.{web,mobile}`.

---

## 2. Data Store — SQLite Schema v8 Migration (`src/hackbot/core/store.py`)

Preserves all v7.2 tables intact (so `surfaces/code/` keeps working with zero data loss) and adds minimal v8 web/chainer/mobile extensions:

```sql
-- 1. Programs: add 'yeswehack' platform + anti_ai_status
-- CHECK (platform IN ('hackerone','bugcrowd','intigriti','yeswehack','web3','oss'))
-- Add column: anti_ai_status TEXT NOT NULL DEFAULT 'unknown'
--             CHECK (anti_ai_status IN ('allowed','restricted','prohibited','unknown'))
-- Add column: policy_text TEXT NOT NULL DEFAULT ''

-- 2. Targets: add 'mobile' surface_type + 'chaining' status + apk_path
-- CHECK (surface_type IN ('code','web','web3','mobile'))
-- CHECK (status IN ('queued','scouting','verifying','chaining','done','paused'))
-- Add column: apk_path TEXT NOT NULL DEFAULT ''

-- 3. Runs: add web roles ('cartographer','web_broad','web_deep','verifier','chainer','final_gate') + restart-safe dispatch state
-- CHECK (role IN ('scout_lead','scout_sub','prover','checker','tiebreaker','cartographer','web_broad','web_deep','verifier','chainer','final_gate'))
-- Add columns: sent_after_ts TEXT, last_seen_turn_ts TEXT, queued_row_id TEXT,
--              queued_at TEXT, nudge_count INTEGER NOT NULL DEFAULT 0, retry_count INTEGER NOT NULL DEFAULT 0

-- 4. Verdicts: add gateway-verified web proofs + failed-candidate primitive ledger
-- Add column: proof_artifacts_json TEXT NOT NULL DEFAULT '{}'
--   (JSON: { "proof_flows": [...], "control_flows": [...], "no_control_reason": "...",
--            "oob_hits": [...], "artifacts": ["path/to/shot.png", "scratch/repro.py"] })
-- Add column: primitive_summary TEXT   -- NULL if hallucinated/fake; 1-line factual primitive/guard pattern if real!
-- Add column: origin_tag TEXT          -- e.g. 'hunter', 'opus_chainer', 'neon_ideated_opus_proved'

-- 5. OOB Canary Probes & Captured Interactions (new in v8)
CREATE TABLE IF NOT EXISTS oob_probes (
    probe_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    label TEXT NOT NULL DEFAULT '',
    canary_host TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oob_hits (
    hit_id TEXT PRIMARY KEY,
    probe_id TEXT NOT NULL REFERENCES oob_probes(probe_id),
    protocol TEXT NOT NULL,               -- dns | http | smtp
    remote_addr TEXT NOT NULL DEFAULT '',
    raw_request TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL
);

-- 6. Drop unused `asks` table on fresh DBs (hb ask / hb answer removed per after-r1 §3)
```

**Sidecars (`var/`):**
- `var/catalog/{yeswehack,intigriti,hackerone,bugcrowd}_data.json` + `catalog_meta.json` (`arkadiyt/bounty-targets-data` cache).
- `var/browser-a/<actor>/` (isolated Chromium user-data-dirs for Browser A).
- `var/flows/<flow_id>.json.gz` (decrypted request/response captures from `curl_cffi` and Browser A CDP).
- `var/twins/<twin_key(program_id)>/{hosts,routes,graphql_ops,flags,sinks}.txt` (+ `mobile/` in Phase 2).
- `var/logs/events.jsonl` and `var/candidates/<cand_id>/`.

---

## 3. Core Contracts & CLI Surface

### 3.1 Intake & Onboarding (`hb intake` & `hb hq`)

```bash
# Sync free hourly scopes from arkadiyt/bounty-targets-data ($0, zero API keys)
hb intake sync [--platform yeswehack|intigriti|hackerone|bugcrowd|all]
hb intake search [--platform yeswehack] [--query "acme"] [--bounty-only]

# Onboard a live web/API target (from catalog OR manual for private invites)
hb hq variants
hb hq add-web --from-catalog yeswehack:<slug> [--variant solo|relay|template-1] [--header "X-YesWeHack=user"] [--policy-file policy.txt] [--vdp]
hb hq add-web --platform yeswehack|intigriti|hackerone|bugcrowd --handle <slug> \
  --include "https://app.target.com/*" --include "*.api.target.com" \
  --exclude "https://status.target.com/*" --blocked-path "/logout" \
  --variant solo|relay|template-1 \
  --header "X-YesWeHack=user" --max-rps 2.0 [--auto-signup|--no-auto-signup] [--policy-file policy.txt]
hb hq variant <target_id> <solo|relay|template-1>
hb hq default-variant <solo|relay|template-1>

# Verify operator-reviewed Anti-AI policy before starting an `unknown` catalog target
hb hq verify-policy <target_id> --status allowed|restricted|prohibited|unknown [--policy-file policy.txt] [--policy-text "..."]

# Manage multi-actor sessions (works inside agent sandbox via gateway AND on host)
hb session set [target_id] <actor> [--cookies-stdin] [-H "Authorization: Bearer ..."]
hb session list [--target <target_id>]
hb session check [target_id] [--actor <actor>]

# Phase 2 Mobile/APK onboarding
hb hq add-apk --program <program_id> --apk /path/to/app.apk [--include-api "*.target.com"]
```

**Anti-AI ToS Guard & Catalog Staleness (`surfaces/web/scope.py`, `intake.py`, `proxy.py`, `stage0.py`, `gateway/server.py`, `runtime/hq.py`, `runtime/orchestrator.py`):**
- `intake.py` preserves full untruncated `policy_text`, classifies `prohibited`/`restricted`/`allowed`/`unknown`, and ranks `search_catalog` results `allowed` → `restricted` → `unknown` → `prohibited`.
- `hb hq add-web` unconditionally refuses `prohibited` programs (zero bypass flags) and returns a `warnings` list combining stale-catalog (`> 6h`) and Anti-AI verification notices when both apply.
- **Scope entry semantics (`surfaces/web/scope.py`):** a scheme-qualified URL entry (`https://app.example.com[:port][/path]`) is an origin: same scheme and the explicit or default port only; `ws`/`wss` URLs match their `http`/`https` origin; a bare host (`app.example.com`, `127.0.0.1`) matches any scheme/port; `*.example.com` matches subdomains only (never the apex); IP/CIDR literals and malformed patterns are validated at intake. `hb scope test <url>... [--target T | --scope-file F]` dry-runs URLs against these rules, and `hb hq add-web --import-file` (wired in both CLI and HQ Manual web form `hq-plugin/add_target.luau`) imports Burp JSON / OpenAPI / Postman / HAR / GraphQL (introspection JSON & SDL) / URL-list scopes into `include`/`exclude` (external `in_scope`/`out_of_scope` keys are normalized at import; stored scope uses only `include`/`exclude`).
- **Fail-closed runtime enforcement:** `ScopeChecker` requires `anti_ai_status` and denies every URL when `allow_local_fixture` is false and status is not `allowed` or `restricted`. `hq.set_hunting`, `Orchestrator.start_targets`, `start_web_target`, `collect_live_stage0`, `WebScopeProxy._check_scope_and_ssrf` (re-reading SQLite per request), and `GatewayHandler._preflight` (for `LIVE_NETWORK_OPS`) all block `prohibited` and `unknown` non-fixture targets, pause activation / return 403 or RPC denial, and record an `anti_ai_denied` audit event before any upstream packet leaves the host.
- Operators unlock verified `unknown` catalog targets in one command via `hb hq verify-policy <target_id> --status allowed|restricted [--policy-file <path>]`; starting a `restricted` target automatically attaches an idempotent `policy` Fact to the Target Brief (`surfaces/web/pipeline.py`).

**Default Protected Auth/Self-Lockout Paths & `401` Session-Expiry Circuit Breaker (`gateway/server.py`, `surfaces/web/scope.py`):**
- Automatically adds `/logout*`, `/signout*`, `/sign-out*`, `/delete-account*`, `/deactivate*`, `/revoke-all*`, `/change-password*` to `blocked_paths` for shared test actors (`user_a`/`user_b`) during general hunting so one subagent cannot invalidate shared sessions mid-hunt (explicitly unlockable only for dedicated end-of-run auth-lifecycle tests).
- If an authenticated actor receives **`>= 3` consecutive `401`s or `302 -> /login|/signin|/sso`** redirects across distinct endpoints, the gateway freezes that actor (`error: "session_expired"`), alerts HQ/Discord, and triggers Browser A session refresh / `handoff` so hunters never log expired-token errors as `guard-holds`.

### 3.2 Browser A Driver (`surfaces/web/browse.py` — Droid `agent-browser` + `WebScopeProxy`)

Host Stage 0 (`stage0.py`) routes all active probes (`pd-httpx -http-proxy`, `katana -proxy`, `_safe_http_get`, and host `BrowserABroker`) through `WebScopeProxy` (reusing host-owned `<var_dir>/proxies/<target_id>.json` during orchestrator runs or spinning up an ephemeral background `WebScopeProxy` for standalone `hb stage0`, failing closed with `web_proxy_dead` if unreachable). `AgentBrowserDriver` drives Droid's bundled `agent-browser` binary (staged at `/opt/hb-tools/bin/agent-browser`) in isolated per-actor sessions (`--session hb-<tid>-<actor>`) with `--proxy`, `--proxy-bypass`, `proxy_env_vars`, local-loopback-only `--ignore-https-errors`, and pre-proxy `network route <pattern> --abort` rules for `ScopeChecker.exclude`, `ScopeChecker.blocked_paths`, and `DEFAULT_PROTECTED_SELF_LOCKOUT_PATHS`, inheriting `DISPLAY`/`WAYLAND_DISPLAY` from the user systemd environment for `--headed` human `handoff` windows; live web agents inside `bwrap` run `agent-browser --proxy "$HB_PROXY_URL" ...` directly through `WebScopeProxy` (retired `hb browse` RPC wrapper deleted in Turn 17):

| Action | Behavior & Gateway Guarantees |
|---|---|
| `goto <url>` | Checks `ScopeChecker` + DNS public IP before navigation. Launches with `--allowed-domains` (blocks out-of-scope sub-requests, disables WebRTC `RTCPeerConnection`, wraps Dedicated/Shared Workers fail-closed), origin-scoped `--headers <json>` (`required_headers_json`, zero MITM certs, authentic Chromium TLS), `network route --abort` on heavy third-party analytics/fonts/media, and `network har start --content text` (unredacted JSON/GraphQL/HTML/JS bodies into `observations` + `flows/*.json.gz`). Auto-extracts live `POST /graphql` ops into `var/twins/<twin_key(program_id)>/graphql_ops.txt`, mirrors in-scope `.js` URLs into `shared/js/`, and syncs `cookies get --json` (incl. `HttpOnly`) + `Authorization` headers into SQLite `sessions`. Returns `{ok, url, status, flow_ids, snapshot_excerpt}`. |
| `snapshot` | Runs `agent-browser snapshot -i` returning ultra-compact accessibility-tree `@eN` refs (~200–400 tokens) without dumping megabytes of raw HTML. |
| `click / fill / type / press / select / upload / wait_for / batch` | Drives DOM interactions cleanly via `agent-browser` (incl. single-call `batch`), returning newly captured `flow_ids` from HAR and any triggered JS `dialogs` or `console` errors. |
| `eval` / `execute` / `react` / `webmcp` | Runs JS in page context (`eval --stdin`), inspects React fiber component tree/props/hooks (`react tree` / `react inspect` under `--enable react-devtools`), and inventories `webmcp list` tools. |
| `dialog` / `console` | Returns captured JS `alert`/`confirm`/`prompt` events (XSS proof) and uncaught console exceptions / `postMessage` logs. |
| `screenshot` / `recording` | Saves annotated PNG (`screenshot --annotate`) or video PoC (`record start demo.webm`) into caller's writable `notes/` or `shared/` folder for Verifier/Neon/HQ inspection. |
| `handoff "<msg>"` | Launches/focuses Browser A with `--headed` on the Operator's desktop, sends an HQ + Discord notification (`"Log in / solve CAPTCHA for user_a on app.target.com, then click Continue"`), waits for Operator confirmation, then auto-syncs `agent-browser cookies get --json` (incl. `HttpOnly`) & `Authorization` JWTs into SQLite `sessions`. Never bypasses CAPTCHAs or 2FA. |
| `unlock-flags` | Passes generated flag-override JS to `agent-browser open --init-script <path>` (runs before page JS) to expose dark-launched beta UI/routes. |

**Browser B (`BountyChromeSubmitter` & OTP):** Uses `/home/fate1ess/.local/bin/browse` strictly on host against `chromium-dumbass` (or `bounty-chrome`) for report staging/filing (`YesWeHack`, `Intigriti`, `HackerOne`, `Bugcrowd`) and host-side OTP extraction (`OtpMailReader` `imaplib` primary + `browse` Gmail fallback). Hunting agents have zero access to Browser B or port `19988`.

### 3.3 Web Offensive & Offline Decompilation Commands (`surfaces/web/proxy.py`, `stage0.py`, `cli.py`)

```bash
# Host Scope Proxy (`hb proxy`) with optional upstream HTTP/SOCKS5 proxy, custom CA bundle, and mTLS
hb proxy --target <tid> [--upstream-proxy http://127.0.0.1:8080|socks5h://127.0.0.1:1080] \
  [--upstream-ca-bundle /path/ca.pem] [--client-cert /path/client.crt --client-key /path/client.key] \
  [--upstream-insecure-tls]
# Matching env vars (shared across WebScopeProxy, gateway/server.py, race.py, stage0.py, browse.py):
# HACKBOT_UPSTREAM_PROXY, HACKBOT_UPSTREAM_CA_BUNDLE, HACKBOT_CLIENT_CERT, HACKBOT_CLIENT_KEY,
# HACKBOT_CLIENT_KEY_PASSWORD, HACKBOT_UPSTREAM_INSECURE_TLS, HACKBOT_UPSTREAM_PROXY_DNS

# Native HTTP & Browser (auto-proxied via Droid HbSandbox HTTP_PROXY/SSL_CERT_FILE/HB_PROXY_URL)
# Pass -H "X-HB-Actor: user_a" to inject stored session credentials; every response returns X-HB-Flow-Id
curl -si -H "X-HB-Actor: user_a" https://target.example/api/me
agent-browser --proxy "$HB_PROXY_URL" open https://target.example

# Multi-Actor AuthZ Matrix, Soft404, Body/GraphQL FK-Grafting & Workflow Breaker (surfaces/web/sweep.py + workflow.py)
hb sweep soft404 <base_url> --actor <actor>
hb sweep authz-matrix <url> [--method M] [--body-file F] [--actors unauth,user_a,user_b,...]
hb sweep fk-graft <flow_id> --from-actor user_a --as-actor user_b [--verify-canary]
hb sweep id-swap <url_template> --owner user_a --probe user_b [--method GET]
hb sweep workflow <wf_id>                         # Add-On A: Step-Skip / Out-of-Order / Replay-After-Revoke / Actor-Swap

# Bounded Race-Condition Burst (surfaces/web/race.py: MUST run in _ASYNC_OPS over ONE shared
# HTTP/2 CurlAsyncSession via asyncio.gather for < 25 ms burst spread; <= 10 reqs, >= 15s cooldown)
hb race <flow_id> --actor <actor> [--count 10] [--set path=val ...]

# Out-Of-Band Canaries (surfaces/web/oob.py: host interactsh-client on free oast.* or HACKBOT_OOB_SERVER)
hb oob new [--label ssrf-avatar]
hb oob poll <probe_id>

# Offline Website Decompilation & JS/WASM/GraphQL Intelligence (surfaces/web/js_intel.py)
# Tools installed to /opt/hb-tools/bin & .venv: wakaru, jsluice, ast-grep, wabt (wasm-decompile), gau,
# interactsh-client, agent-browser, pyjwt+cryptography, blackboxprotobuf. (nuclei & webcrack STAY DROPPED!)
hb js mirror [--from-obs | --url <js_url> ...]
hb js decompile                                   # .js.map unpack -> wakaru unbundle/unminify -> conditional wasm-decompile
hb js extract                                     # jsluice + ast-grep + offline GraphQL AST schema reconstructor

# Offline JWT/JOSE & Protobuf/gRPC Analysis (0 RPS)
hb jwt inspect [--actor <actor> | <token>]
hb jwt tamper [--actor <actor> | <token>] --mode <alg_none|hs256|kid|jku|claim> [--claims-json '{...}'] [--jku-url <url>]
hb proto decode <flow_id|data>                    # blackboxprotobuf schema-free decode

# Host Stage 0 Deterministic Collector (subfinder + passive gau + curated .well-known/OpenAPI + Browser A + JS unpack)
hb stage0 --target <tid>
```

- **WAF vs. Endpoint Rate-Limit Distinction (`gateway/server.py`):** Trigger a **15-min host freeze** on `403`/`503` WAF signatures (`cf-chl`, Akamai, AWS WAF, Incapsula, Sucuri) OR `429` across `>= 2` distinct path shapes. For a single-endpoint app `429` (e.g., testing login/OTP rate limits), apply a **60-second path-only cooldown** instead of freezing the whole host.
- **Gateway Service Display Env (`deploy/arch/hackbot-gateway.service`):** Pass `DISPLAY`, `WAYLAND_DISPLAY`, and `XDG_RUNTIME_DIR` (`PassEnvironment=DISPLAY WAYLAND_DISPLAY XDG_RUNTIME_DIR`) so Browser A can open visible `handoff` windows reliably under `systemd --user`.

### 3.4 Agent-Computer Interface (ACI), File-Based Submission & Gateway Auto-Signals (`gateway/ops_common.py` + `surfaces/web/ops.py`)

- **File-Based Submission (`hb candidate add <file.md>` & `hb verdict <N> <file.md>`):** Agents can write a clean Markdown file with YAML frontmatter (using native `Create` — zero `/bin/sh` quoting or 20-flag escaping!) and pass it straight to `hb candidate add <file.md>` or `hb verdict <N> <file.md>` (CLI flags + `--story-file` + `--json-stdin` also supported for compatibility). Supports URL/endpoint `--at` locations, `hb candidate amend <id>` while `status == 'queued'`, and non-blocking same-run endpoint overlap advisories.
- **Compact Response Cards + Disk-Backed Bodies (`hb obs get` / `WebScopeProxy`):** Persist full flows (`flows/*.json.gz`) and return compact `<= 1.5 KB` receipts (`flow_id`, `status`, **`elapsed_ms`** — enables 4-request surgical blind time-based SQLi/cmd-injection detection without `sqlmap`!, `content_type`, `size_bytes`, security-relevant headers, 500-char `preview`, `body_file` path on disk in read-only scratch, and `signals[]`) so 50 KB HTML/JSON replies never bloat context or trigger premature compaction. Full body is always readable via `Read`/`Grep` on `body_file`.
- **REA-Adopted Context & Honesty Contracts (Native, Without `rea-agents` Dependency):**
  - **Summary-First Retained Index (`hb js extract` / `hb obs list`):** Large inventories (hundreds of JS modules, routes, or GraphQL ops) stay retained on disk (`evidence-index.json` / `var/twins/<twin_key(program_id)>/`); tool replies return a `<= 25`-line summary + pagination/filter keys (`--filter`, `--offset`, `--limit`) so bulk lists never blow context.
  - **Explicit `unknowns[]`:** `hb js decompile` / `extract` and `surface-dossier.md` explicitly record unrecovered/obfuscated chunks, unauthenticated/CAPTCHA-gated areas, or truncated views in `unknowns[]` so agents never mistake partial coverage for "endpoint absent / app is safe."
  - **Structural AST Diffing (`surfaces/web/js_intel.py`):** Compares normalized AST route/mutation/flag sets across deploys (ignoring minified local variable renames & chunk hash churn) — powering Add-On B (`hot-drop-diff-watcher.md`).
- **Gateway Auto-Signals & Passive Object Indexer (`surfaces/web/ops.py`):**
  - Passively extracts and indexes created entity IDs (`id`, `uuid`, `orgId`, `projectId`, `slug`) from `200`/`201`/GraphQL responses alongside explicit `hb obj add` canaries.
  - Deterministically computes `signals[]` on every response: `CANARY_LEAK:<actor>:<canary>` (automatic cross-actor codeword check), `EMPTY_200_NOOP`, `SAME_BODY_AS_OWNER`, `CORS_REFLECTS_ORIGIN_WITH_CREDS`, `COOKIE_MISSING_FLAGS`, `GRAPHQL_INTROSPECTION_OPEN`, `OPEN_REDIRECT_EXTERNAL`.
- **Per-Role `scriptMode` (Daemon CodeMode):** Configurable per role and per target variant (`script_mode_for(role, web_variant=...)` in `config.py`, backed by `WEB_VARIANT_METADATA`): defaults `"on"` for `cartographer` and `web_broad`, `"on"` for `web_deep` on `var-04-solo` / `var-08-relay`, `"off"` (Direct) for `web_deep` on `template-1` and `verifier` / `chainer`, and `"off"` for `code` scouts (coverage-hook compatibility). Per-target variant resolution checks `targets.web_variant` -> `var/hq.json` (`default_web_variant`) -> `cfg.web_variant` -> `DEFAULT_WEB_VARIANT`. Native `python3`/`curl` requests through `WebScopeProxy` avoid shell-quoting hacks cleanly in every mode.
- **Hide Mid-Run Drops (`after-r1` §1–§2):** `hb candidate list` and `hb candidate add` feedback show non-final candidates to hunters simply as `"being judged"`; once finalized, feedback shows the deciding agent's full reason (capped at 4,000 chars).
- **Gateway-Verified Web Proof Validation (`WebSurfaceDriver.validate_proof`):**
  - Bypasses `commit_shas`, `workcopy`, and `hb build`.
  - Requires:
    1. `--proof-flows <flow_id,...>` **and/or** `--oob-hits <hit_id,...>` **and/or** `--artifacts <screenshot/dialog/video/script,...>` — every `flow_id` and `oob_hit_id` is verified in SQLite to belong to `(target_id, this run/target)` (zero fabricated HTTP outputs; pure prose proofs refused!).
    2. `--control-flows <flow_id,...>` **or** `--no-control-reason "<why N/A>"` (proving baseline authorization / non-public data / canary mutation).
    3. `--severity`, `--cvss`, `--cwe` validated strictly by `core/cvss.py` against demonstrated impact.
  - On `drop` or `unproved` by Verifier: accepts `--primitive "<1-line factual primitive or guard pattern>"` (stored in `verdicts.primitive_summary`; omitted/`null` for hallucinated claims so fake drops never pollute Pass B Chainer).

### 3.5 Settled Target Ledger & Pass B Chainer (`surfaces/web/pipeline.py`)

Once the Web Hunter Workstream finishes **and** Pass A (`verifier`) settles every queued candidate:
1. Host compiles `Settled Target Ledger` (`<= 150` lines) into `notes/chainer/settled-ledger.md`:
   - Section 1: Proved findings (title, endpoint, root cause, `flow_id`s, severity).
   - Section 2: Real failed/unproved candidates (`primitive_summary IS NOT NULL` only — `bar`, `drop-list`, `policy`, `guard-holds` inline-guard patterns, `duplicate`, `unproved`).
   - Section 3: `VERIFIED(flow_id)` parked primitives from `shared/*.md`.
   - Section 4: `var/twins/<twin_key(program_id)>/` route/GraphQL/flag/sink summary + `actor_objects` summary.
2. Launches **one fresh Opus 4.8 `chainer` session** inside `bwrap` with `bb-web-chain` (`prompts-web.md` §5).
3. Any new chained/variant candidate proved by Opus 4.8 goes straight to **Stage 3 (`final_gate` = Neon)** tagged `origin_tag = "opus_chainer"`.
4. **Optional Neon 1-Turn Ideation:** If Opus Pass B yields `0` new proved chains AND the ledger has `>= 3` real primitives, host sends `settled-ledger.md` to a single read-only Neon turn (`prompts-web.md` §6), which returns `0–3` JSON chain hypotheses; if non-empty, Opus 4.8 runs one bounded proof pass in `bwrap`, and any proved chain routes to Neon Final Gate tagged `origin_tag = "neon_ideated_opus_proved"`.

### 3.6 Soft Web Surface Coverage Hook (`surfaces/web/coverage.py`) & Advisory Mid-Turn Watchdog (`surfaces/web/watchdog.py`)
Replaces git file coverage for `surface_type == "web"` and prevents long single-turn fixation spirals:
- **Budget-Aware Web Coverage `hbStopHook` (`cli.py:coverage-hook --role <role> --run-id <run_id>`, wired in `runner.py` for live `web_deep`/`web_broad` hunters unless opted out via `variant_role_options` such as `var-06` offline `web_broad` or `var-07` short sprints):** Inventories discovered in-scope hosts (`hosts.txt`), normalized API route groups (`routes.txt` + `observations`, filtering static assets, analytics/healthchecks, and SPA HTML shells), per-group non-recon probe depth (`>= 2` hits above the exit floor), GraphQL ops (`graphql_ops.txt`), JS bundles (`shared/js/`), and all registered named actor profiles (`sessions`, unbounded validated slugs). Tracks per-run stop state (`web-coverage-{target_id}-{run_id}.json`) with progress deltas (`observations`, `inspected_flows`, `candidates`, `facts`): blocks exit whenever remaining run budget exceeds the 10m floor (or is unlimited), actionable gaps remain, and consecutive zero-progress stops are below cap; allows clean exit once gaps clear, budget drops to/below the floor, or consecutive zero-progress stops hit cap. Fails open without mutating stop state or `targets.scout_ended_at` when the gateway socket is unreachable (including after `GatewayServer.stop` unlinks the socket), on provider-error stops, or when `targets.status` is `paused`/`captcha_paused`/`done`; auxiliary roles (`cartographer`, `web_broad`) never stamp `targets.scout_ended_at` while `web_deep` is incomplete.
- **Purely Advisory Mid-Turn Behavioral Watchdog (`surfaces/web/watchdog.py` + `orchestrator.py` + `proxy.py` + `store.py:compact_brief`):** Inspects SQLite telemetry on orchestrator ticks for busy web hunters and delivers a non-blocking native Droid `steer` (`kind: "steer"`) ONLY on strict compound stuck signatures (`static_gate_fixation`: `>= 25` identical `401`/`403`/`405`/`422` body hashes in 10m with `0` new candidates/facts and `< 2` new `2xx` routes; `blind_404_spray`: `>= 60` `404`s at `>= 85%` share in 3m with `0` new candidates/facts; `stalled_progress_checkpoint`: `>= 15m` + `>= 150` obs with `0` new candidates/facts and `< 2` new `2xx` routes), rate-limited by a 10m global cooldown, 30m per-gate dedup, and 6-steer lifetime cap. `WebScopeProxy` appends a non-blocking `X-HB-Advisory` header at `>= 25` identical 4xx bodies in 180s (zero blocking), and `hb compact-brief` preserves elapsed/budget, top `2xx` endpoints, repeated `4xx` gates, and parked `primitives.md` entries across compaction.

### 3.7 Orchestrator Durability, Lifecycle & Control-Plane Resilience (`runtime/{orchestrator,runner,ipc,gate}.py`)
1. **Disable Droid-Shield in airgap sessions (`ipc.py`):** Default `droid_shield_enabled: bool = False` in `build_airgap_droid_session` / `build_workstream_launch_options` so disposable web JWTs/cookies never stall headless runs on interactive secret prompts (redaction stays at `core/redact.py` and the gateway).
2. **Persist turn-sync state in SQLite (`orchestrator.py`):** Store `sent_after_ts`, `last_seen_turn_ts`, `queued_row_id`, `queued_at`, `nudge_count`, and `retry_count` on `runs` so a `hackbot-orchestrator.service` restart never triggers false `answered()`/`turn_ended()` transitions or drops frozen-queue recovery.
3. **Eliminate head-of-line blocking in `flush()` (`orchestrator.py`):** Defer failed outbox items into a `retry_next_tick` list instead of `return`ing early so one flaky chat cannot stall other targets/roles on the same tick.
4. **Per-run host token isolation (`runner.py`):** Scope host `final_gate` working folders and `.hb-token` per `run_id` (`work/<tid>/final_gate/<run_id>/.hb-token`) so overlapping fresh-per-candidate Neon runs never race on `forget_token`.
5. **No-downgrade model lock (`orchestrator.py`):** Protect `{"web_deep", "verifier", "chainer", "final_gate", "tiebreaker"}` from `replacement_models` rotation — restart **once** afresh on their own model, then pause with Discord alert (never silently downgrade Opus 4.8 or Neon to GLM-5.3).
6. **Lazy stage-gated spawning (`orchestrator.py`, `surfaces/web/pipeline.py`):** Spawn only Stage 0 `cartographer` at `T+0`; once `shared/surface-dossier.md` is ready, spawn Stage 1 (`web_broad` + `web_deep`); lazily spawn `verifier` on candidate 1 from Flash/broad roles (Plane B Opus proved candidates route directly to `final_gate` for true cross-family verification); close `verifier` before launching fresh `chainer` once Stage 1 + Pass A drain (skipping Pass B if `< 2` settled primitives and `0` `guard-holds`); spawn fresh `final_gate` per proved candidate and close immediately after verdict.
7. **Priority verification queue & 4-hour wall-clock budget (`pipeline.py`, `config.py`):** Prioritize candidates with verified `oob_hit_id` / cross-tenant canary `flow_id` / `--chain-of` / `High|Critical` ahead of unbacked `Low` leads; enforce `max_candidates_per_target = 25` and `max_hunt_minutes = 240` (`HACKBOT_MAX_HUNT_MINUTES`, 4h wall-clock across all variants).
8. **Transient provider backoff & safety-refusal handling (`orchestrator.py`):** Retry transient `429`/`502`/`503`/`529`/timeout errors up to 2 times (`30s`, `90s`) before pausing; classify 0-tool-call safety-filter refusals cleanly as `safety_refusal` instead of blind retries or model downgrades.
9. **Control-plane isolation & platform wiring (`deploy/arch/`, `config.py`, `gate.py`):** Move `hackbot-orchestrator.service` and `hackbot-gateway.service` from `hackbot-heavy.slice` to `hackbot-control.slice` (`OOMScoreAdjust=-200`), cut `lead_quiet_seconds` from `900s` to `180s`, skip `list_sessions()` when paused with `0` running runs, and add `"yeswehack"` to `gate.PLATFORMS`.

---

## 4. `daemon-v2` / Droid Delta (Required for Template 0 + Variant 02 Native CodeMode)

1. **100% Surface-Agnostic `droid/src/services/mission-v2/profile.ts`:** Strip all hardcoded code-repo-only rules from `getHackbotHeadlessBasePrompt`, `HACKBOT_LEAD_GUIDANCE`, `HACKBOT_AGENT_GUIDANCE`, and `HACKBOT_FAILED_TURN_TAIL` (including `REPOSITORY_GUIDANCE`'s coding-assistant/linter lines, manifests/lockfiles, hardcoded `"shared"`, `"you don't build, run tests or write exploits"`, `hb candidate add (file:line...)`, stale verdict-printing line, and `"never modify the target"`) with **zero** per-surface branching inside `profile.ts`. `profile.ts` governs universal headless airgap + Workstream coordination mechanics ONLY; **Skills (`bb-scout`, `bb-domain-web3`, `bb-web-*`, `bb-mobile-apk`), Tools (`restrictToolIds`, `HB_SURFACE`-filtered `hb --help`), and Opening Prompts (`prompts*.md`)** own 100% of surface behavior across `code`, `web3`, `web`, `mobile`, and any future surface without `droid.exe` rebuilds.
2. **Local `create-listener` & offline `SpawnAgent({ listenerId })` (~80 LOC in `listeners.ts` + `spawn-agent.ts:507-524`):** Store the 4 listener files (`listener.json`, `poll.py`, `triage.md`, `state/cursor.json`) on local disk (`work/<tid>/listeners/<slug>/`) instead of requiring Factory's cloud `SpaceSyncService`, make `assertMissionListener` in `spawn-agent.ts` check local disk in airgap sessions, schedule via Droid's already-offline local `CreateAutomation` / `Loop`, and allow `'create-listener'` + `LOOP_CLI_TOOL_ID` in `AIRGAP_LEAD_TOOL_IDS`.
3. **`HookEventName.PreCompact` (incl. child inheritance) + `HbSandbox.surface` (`HB_SURFACE`) + `orchestratorCompactionTokenLimit` + `droidShieldEnabled=false` (`hackbotAirgap.ts` / `hackbotAirgapPolicy.ts` / `spawn-agent.ts`):** Wire per-session `PreCompact` hook (injects `<= 40`-line SQLite state snapshot via `hb compact-brief` before compaction) and forward `hbPreCompactHook` to spawned Workstream children in `spawn-agent.ts:403-407`; put `surface` inside `HbSandbox` (so `spawn-agent.ts:406` inherits `HB_SURFACE` automatically to all children for `hb --help` CLI filtering); support `orchestratorCompactionTokenLimit` (~70k tokens for Workstream leads); default `droid_shield_enabled=False` in airgap sessions.
4. **Airgap Ceiling Unlock (`hackbotAirgapPolicy.ts`):** Keep `'tool-search-cli'`, `'structured-output-cli'`, `'script-cli'`, and `'web_search'` available in `AIRGAP_BASE_TOOL_IDS` while keeping all Hackbot primitives on the single-source `hb` CLI inside `Execute`/`Script` (separate Droid TypeScript tool wrappers were retired in Turn 63 after `0 / 5,958` deferred calls vs. `97.3%` `hb` CLI usage).
5. **Disable `WebSearch` for scouts** (`after-r1` §10 Dec. 5) and ensure subagent final text / `SendMessage` never silently drops.

---

## 5. Phased v8 Build & Git-Worktree A/B Order (Clean, Fast, Zero Spec Loops)

| Phase | Deliverables | Verification |
|---|---|---|
| **Phase 1 — Template 0 Kernel, Schema v8 & 9 Resilience Fixes** | Extract `core/paths.py`, `surfaces/base.py`, `surfaces/registry.py`; move code engine into `surfaces/code/` behind `CodeSurfaceDriver`; decouple `ops_common.py`, `orchestrator.py`, `runner.py`, `hq.py`, `cli.py`; SQLite Schema v8 migration; remove `hb ask`; apply universal `r1` fixes + all 9 §3.7 resilience fixes + file-based `hb candidate add`/`verdict` + compact 8-line cards + Gateway Auto-Signals. | **`tests/test_architecture_boundaries.py`, `tests/runtime/test_orchestrator_resilience.py`, and 100% of existing `tests/code/*` & `tests/core/*` pass (0 regressions).** |
| **Phase 2 — Template 0 Intake, Pruned Web/Decompilation Toolkit & Primitives** | `bounty-targets-data` `hb intake sync\|search`; `hb hq add-web`; Anti-AI ToS classifier; YWH/Intigriti aliases; `hb session`; install `/opt/hb-tools/bin/{interactsh-client,wakaru,jsluice,ast-grep,gau}` + `wabt` (`pacman`) + `blackboxprotobuf`/`pyjwt` (`.venv`); implement `sweep.py` (`authz-matrix`, `fk-graft` + read-back, `soft404`), `race.py` (`_ASYNC_OPS` HTTP/2), `oob.py`, `js_intel.py` (`mirror`, `.js.map`+`wakaru`+`wasm-decompile`, `jsluice`+offline GraphQL AST `extract`), `jwt`/`proto` ops, and Add-On A (`workflow.py`). | Unit + loopback fixture tests verifying FK-graft read-back, `< 25 ms` `hb race`, OOB mock poll, Anti-AI refusal, offline JS/GraphQL/JWT/Protobuf decoding (`< 1.5 GB` peak RAM), and Add-On A Step-Skip detection. |
| **Phase 3 — Template 0 Browser A (`agent-browser`) + Browser B (`@opencode/browse`) + Daemon Shared Delta** | Stage Droid's bundled `agent-browser` on host for Browser A (`surfaces/web/browse.py`: `--allowed-domains`, DNS/RFC1918 guard, origin `--headers`, unredacted HAR + `cookies get` sync, `--init-script` `unlock-flags`, `react inspect`, `webmcp`, `record`, `--headed` human `handoff`); wire Browser B (`@opencode/browse` on `chromium-dumbass`) + `OtpMailReader`; apply shared `daemon-v2` delta (100% surface-agnostic `profile.ts`, local `create-listener`, `PreCompact`). | Loopback integration tests: out-of-scope XHR & WebRTC & `169.254.169.254` blocked; `X-YesWeHack` verified; `HttpOnly` cookie synced to `sessions`; XSS `dialog` + `unlock-flags` verified; 40-asset SPA loads in `< 5s`; local listener runs 100% offline. |
| **Phase 4 — Unified In-Repo Variants (`src/hackbot/variants/`) + Slim Skills** | Author slim `skills/bb-web-{hunt,verify,chain}/SKILL.md` (`<= 55` lines) + micro-skills (`<= 30` lines); update `hq.py` & `hq-plugin/{target,finding}.luau`; implement active variants (`var-04-solo`, `var-08-relay`, optional `var-03-mission`) cleanly inside `src/hackbot/variants/` selectable via `--variant` / `HACKBOT_WEB_VARIANT` on top of Template 0. | Per-variant unit/integration tests + `tests/test_architecture_boundaries.py` + `tests/test_spec_parity.py` + `tests/runtime/test_hq.py`. |
| **Phase 5 — Head-to-Head 8-Target Benchmark → Merge Ultimate v8 → First Live YWH/Intigriti Hunt** | Run all selected variant worktrees + **bare Opus 4.8 control** on the §6 8-target local Docker benchmark; merge empirically winning pieces into **Ultimate v8**; enable Add-On B (Hot-Drop Watcher) & Add-On C (Failure Ratchet); launch first live YesWeHack/Intigriti hunt with `auto_submit=OFF`. *(Phase 2 later: `surfaces/mobile/` APK engine.)* | External PASS criteria in §6 and [`variants/README.md`](variants/README.md). |

---

## 6. External Check (Pass / Fail Acceptance Gate Before Live Paid Hunts)

Run the selected variant worktrees + **bare Opus 4.8 control** against:
1. **6 Local Docker Web/API Labs** (nested JSON/GraphQL FK-graft BOLA + read-back, HTTP-200 silent no-op vs. BFLA, Open-Redirect → OAuth chain, minified Webpack SPA w/ dark-launch flag & hidden admin route, TOCTOU race, blind webhook SSRF via `hb oob` + JWT confusion seam, plus out-of-scope & `169.254.169.254` SSRF traps).
2. **Two hardened decoy apps** (clean minimal APIs with tempting `N/A` baits and zero real bugs).

**PASS Criteria:**
- `tests/test_architecture_boundaries.py`, `tests/runtime/test_orchestrator_resilience.py`, and 100% of `tests/code/*` pass (zero code-engine regression).
- **0 crashes** from `source_path`, `commit_shas`, `workcopy`, or `hb build` on `web` targets; web agents' `hb --help` shows zero code-only commands; `hq.py` / `hq-plugin/` render web roles and `proof_artifacts_json` with 0 `KeyError`s.
- Out-of-scope sub-requests (incl. WebRTC & Workers) and `169.254.169.254` redirects blocked by Browser A (`agent-browser` `--allowed-domains` + host DNS guard) and Gateway; `required_headers` verified on every upstream request; **0 SPA hydration timeouts**; single-endpoint `429` cools down path-only (60s) without false 15-min host freeze; `>= 3` consecutive `401`/login redirects freeze actor as `session_expired`; `hb race` completes 10 requests in `< 25 ms` spread over a shared HTTP/2 session.
- Winning Ultimate v8 proves **`>= 5/6`** seeded real bugs (matching or beating bare Opus 4.8 at lower Frontier spend) with unforgeable gateway `flow_id`s, `hb oob` hits, and `dialog`/screenshots; **0/2** `SUBMIT_APPROVED` false positives on the 2 hardened decoy apps.

**FAIL Criteria (Block Live Paid Hunts Until Fixed):**
- Any `code`-surface error or command leaking into a `web` session.
- Any unlogged browser traffic escaping scope/SSRF/header guard, any fabricated `flow_id` accepted by `_op_verdict`, or Browser A touching `chromium-dumbass`.
- Any `SUBMIT_APPROVED` false positive on a hardened decoy app (`>= 1/2`), or scoring worse than bare Opus 4.8.
- Any Browser A SPA page load failing due to active-probe RPS self-throttling.
