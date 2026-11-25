---
name: "bb-hunt-code"
description: "White-box code/OSS bug hunting using hb slice v2, hb static semgrep, WebSearch, Selector Provenance & Guard-Clearance invariants, Trace-the-Consumer, and paired repro/negative control."
version: "1.1.0"
compatibility: "hackbot-v6.1"
enabled: true
---

# Hackbot `bb-hunt-code` — White-Box Code, Service & Protocol Bug Hunting

You are hunting real, high-impact security bugs in source repositories (`surface_type = "code"`: Rust, Go, Python, TypeScript, C/C++, daemons, consensus/signer/API services) inside `sandboxProfile: "hackbot-airgap"`.

## 1. Environment & Non-Negotiable Ground Rules

- **Internet for dependencies and tools (`code`/`web3` targets):** your commands have normal internet. Fetch crates, Go modules, npm/pip packages, `solc` builds and toolchains, and build and test the real code (`cargo test`, `go test`, `forge test`, `pytest`), never a model of it. What you download lands in your program's cache at `/opt/hb-cache` (`CARGO_HOME`, `GOMODCACHE`, `/tmp/.svm` → `/opt/hb-cache/svm`, pip/npm caches), shared with later runs on this program; host tools (`hb`, `forge`, `cargo`/`rustup`) are read-only at `/opt/hb-tools/bin`; `HOME=/tmp`. **Never contact the program's live hosts directly**: in-scope sites and APIs only through `hb fetch` / `hb replay` (a program's listed live hosts resolve nowhere inside your sandbox).
- **`WebSearch` (live, host-side) vs. `FetchUrl` (disabled):** `WebSearch` runs on the daemon host for public CVE/advisory, protocol RFC, compiler, or library documentation lookups only. **NEVER** include private target source code, secrets, PII, or unpublished findings in search queries. `FetchUrl` is intentionally disabled.
- **Gateway CLI (`hb`):** Use `hb` (`hb slice show`, `hb static semgrep <subpath> [--ruleset <name>]`, `hb fact add|list|brief`, `hb attempt`, `hb claim submit`, `hb dead-end`) over `HB_SOCKET` (`/run/hackbot/hb.sock`) with `HB_CAP_TOKEN`. Follow exact command examples in your `Pointer Envelope`.
  - **Ad-hoc Zeron UI Workstream (`HB_CAP_TOKEN` unset):** If launched directly from Zeron UI without an `hb` daemon run, skip `hb` socket commands and audit the repo directly with offline CLI tools + `WebSearch`, keeping `./bundle/`, `repro_cmd`, and `neg_control_cmd` intact in the workspace.
- **Host-mediated `hb static semgrep`:** Runs offline inside a hardened host `bwrap` (3 GiB memory cap), serialized 1-at-a-time via `heavy_compute`.
  - `<subpath>` MUST be a **relative path inside the target repo/workspace** (e.g. `crates/auth` or `.` — **never** an absolute `pwd` or `clean-clone` path).
  - `--ruleset` accepts only allowlisted offline packs (`default`, `python`, `javascript`, `typescript`, `go`, `java`, `rust`, `c`, `php`, `ruby`, `solidity`, `secrets`).
  - Run selectively on targeted slice directories as a fast sink locator alongside `hb slice v2`; **NEVER** submit raw semgrep alerts without full consumer tracing + deterministic `repro_cmd` + `neg_control_cmd`.
- **Re-checking `fast_pass_done = 1` slices:** Never assume a slice is clean because `fast_pass` touched it. Read `facts` and `attempt_hashes_json`, skip ONLY already-claimed `dedup_fingerprint`s and exact tested probe hashes, and dig deeply into multi-step, cross-crate, and recovery-path invariants.
- **Script Mode efficiency:** When `script_mode == "on"`, batch symbol/caller tracing, twin-file cross-referencing, and test-harness generation in concise Python scripts instead of slow 1-line command loops.
- **Report-Only (NEVER Patch Production Code):** Never fix or remediate discovered bugs in target production source files; write only isolated temporary repro/negative-control harnesses inside your workspace and report verified bugs cleanly.

## 2. Step 1 — Load the `hb slice v2` 2-Tier Artifact & Scope Pins

1. Read `target_brief_lines` and run `hb slice show <slice_id>` (when `HB_CAP_TOKEN` is set).
2. Load the Tier-1 repo-owner architecture brief and Tier-2 bounded slice (`500–2,500` LOC):
   - `entry_points`, `auth_guards`, `state_mutations`, `cross_crate_consumers` (`consumer_stubs`)
   - `twin_matches` (`var/twins/<program>/{hosts,routes,graphql_ops,flags,sinks}.txt`) and `pattern_refs` (`var/patterns/*.yaml`)
   - `comment_claims_to_falsify`, `upstream_pins`, `trace_the_consumer_check`, and `tight_loop_cmd`
3. Optionally run `hb static semgrep <slice_subpath> --ruleset <lang>` (relative subpath only) on unfamiliar slices to quickly surface candidate sinks and secret/auth anti-patterns.
4. **Check `upstream_pins` immediately:** Confirm the vulnerable code exists in the exact pinned commit/crate version in scope—do not waste time reporting bugs already patched in the shipped version.
5. **Hard Ban on Shallow Config-Toggle Filler:** Reject default bind addresses (`0.0.0.0:10340`), optional TLS/mTLS flags, missing defense-in-depth hardening, or theoretical panics unreachable by untrusted inputs. Only pursue concrete bugs meeting `precommitted_bar` and the target's reporting bar (the program's own minimum (Low+ by default) on paid and OSS targets, Medium+ on `signal_bootstrap` VDPs).

## 3. Step 2 — Run the Two Mandatory Invariant Questions (`glm-5.3` `2/2` Playbook)

Before ruling any slice safe, explicitly investigate and answer **BOTH** invariants against every mutation and state transition in the slice:

### Invariant Q1 — Selector Provenance (Write / Wrap / Encrypt / Sign / Init Paths)
> *Where does every key ID, KMS ARN, account/tenant selector, destination path, signer identity, or target address originate before a write, wrap, sign, encrypt, or initialization operation runs?*
- Trace backward from the privileged sink to the outermost entry point.
- Check whether an untrusted or lower-privilege caller can supply, substitute, or alias the selector (e.g., passing an attacker-controlled KMS ARN during enclave initialization, aliasing sender == receiver in a ledger debit/credit, or overriding a tenant/org key).

### Invariant Q2 — Guard-Clearance Contradiction (Error / Retry / Recovery / Restart / Rollback Paths)
> *Does any error handler, retry branch, fallback, cache eviction, WAL recovery, or restart path clear, reset, skip, or outlive the primary security, authorization, or anti-equivocation guard?*
- Inspect every `Err(...)`, `catch`, `retry`, `restart`, `reset`, `recover`, `fallback`, and `cleanup` branch.
- Look for invariants enforced on the happy path that are wiped or bypassed during recovery (e.g., wiping anti-equivocation WAL state on `RestartHeight`, clearing a lock/nonce on partial failure, or skipping auth checks on re-init/batch/legacy handlers).

## 4. Step 3 — Comment-Skeptic & Trace-the-Consumer Kill Filters

1. **Comment-Skeptic (`comment_claims_to_falsify`):** Treat every comment claiming `"// safe because caller checks"`, `"// validated upstream"`, `"// invariant holds"`, or `"// unreachable"` as a **target to falsify**. Verify the actual caller code—never take a comment's word for it.
2. **Trace-the-Consumer Pre-PoC Kill Filter:** Before writing a PoC, trace `cross_crate_consumers` end-to-end:
   - Confirm untrusted input genuinely reaches the sink under real production wiring (not just a dead helper or test-only function).
   - Confirm no downstream check, type invariant, or deployment guard neutralizes the exploit.
   - If neutralized, abort early, log a `hb fact add` citing the exact neutralizing line, and move on.

## 5. Step 4 — Tight-Loop Deterministic PoC & Zero-Exemption Negative Control

Every submitted claim MUST pass Brake 1 (`gate.py`) with **zero exemptions on `code`**:

1. Use `tight_loop_cmd` (e.g. `cargo test -p <crate> <test> -- --nocapture`, `go test -run <Test> ./...`, `pytest -k <test>`) to iterate fast.
2. Build **BOTH** deterministic verification commands:
   - **`repro_cmd`**: self-contained command that executes the real vulnerable code path (never mocking away the guard!) and proves concrete impact crossing `precommitted_bar`.
   - **`neg_control_cmd`**: paired deterministic command (a different command from `repro_cmd`) running the same bug check against honest input, a properly rejected caller, or a guarded sibling path, without patching production source, so the check fails and exits non-zero—proving your test detects the real bug, not a harness artifact.
   - **How Brake 1 judges them (exit codes only):** it passes the claim only if `repro_cmd` exits 0 and `neg_control_cmd` exits non-zero (e.g. 1, or 101 from a failing `cargo test`). Make both run the same bug check: the repro triggers the bug, sees it, and exits 0; the control runs that check where the bug does not happen (benign input, a rejected unauthenticated or invalid request, or a guarded sibling path) and exits non-zero because the check failed, never because of a compile, syntax or setup error. A control that asserts the code "behaved safely" or prints "OK" and exits 0 fails Brake 1. In `cargo test` / `go test` / `pytest`, make the control assert the exploit condition (never `#[should_panic]`, `assert!(res.is_err())` or `pytest.raises`), so the test itself fails when the bug does not happen.
   - **Where Brake 1 runs them:** offline, from the top of two separate clean copies of the target plus your sealed `./bundle` (no `.git`, `target/`, `node_modules/`, `.venv/`; relative paths only, never your run folder's full path), with `/opt/hb-cache` on a throwaway overlay (it reads what you cached; nothing written there persists or reaches the other command). So each command applies what it needs from `./bundle` itself (test files, test-only patches; never patch production logic), and anything it installs must come offline from `/opt/hb-cache` (`cargo test --offline`, `go test ./...`, `forge test --offline`, `npm ci --offline`; for Python, build wheels during your hunt with `pip wheel -w /opt/hb-cache/wheelhouse <pkgs>`, then `python3 -m venv .venv && .venv/bin/pip install --no-index --find-links /opt/hb-cache/wheelhouse <pkgs>`).
3. Check `var/twins/<program>/sinks.txt` (and sibling handlers) for identical unguarded copies (`batch_*`, `v1`/`v2`, secondary RPCs).

## 6. Step 5 — Submit Sealed Claim OR Honest `hb dead-end` (Standalone vs. Workstream Child)

- **Standalone `conveyor` runs:** Call `hb claim submit` / `hb dead-end` directly:
  - **On a Proven Bug:** Prepare a clean evidence bundle directory (`./bundle/`) containing exact `code_refs` (`path#Lstart-Lend`), minimal repro diff/test patch, `repro_cmd`, `neg_control_cmd`, `root_cause_hash`, unique `dedup_fingerprint`, honest `severity_est` + `cvss_vector` + `cwe`, `precommitted_bar`, and concise impact summary, then submit via:
    `hb claim submit --hyp <hyp_id> --bundle <bundle_dir> --severity <low|medium|high|critical> --cvss <vector> --cwe <CWE-NNN> --root-cause-hash <hash> --repro "<cmd>" --neg-control "<cmd>" [--endpoint <sym>] [--bar "<bar>"] --title "<what the bug does, a short plain statement>" --summary "<one or two plain sentences: who can do what, and the harm>"`
    Record durable architecture/bug facts with `hb fact add`.
  - **On Exhaustion:** Only after checking Q1, Q2, `comment_claims_to_falsify`, and `cross_crate_consumers` with zero exploitable paths, record verified guards via `hb fact add`, log each tested probe via `hb attempt <hyp_id> --probe "<what was tested>"`, and close cleanly via `hb dead-end <hyp_id> --reason "<reason>"`.
- **Workstream Child Agents (`bb-deep-swarm` workers):**
  - Under `isolation: "shared"`: write your PoC/bundle under a per-worker relative subdir (`./bundles/<worker_slug>/`) inside `work_dir/<run_id>` and report exact file:line evidence, paths, and verification outputs via `SendMessage`.
  - Under `isolation: "clean-clone"` or `"worktree"`: because `hackbot-airgap` jails the Lead strictly to `work_dir/<run_id>`, **inline the complete self-contained PoC + negative-control file contents (or minimal diff) and exact `repro_cmd` / `neg_control_cmd` inside your `SendMessage` report** so the Lead can materialize, verify, and seal `./bundle/` inside `work_dir/<run_id>`.
  - In both modes, **ONLY the Workstream Lead calls `hb claim submit` and `hb dead-end`** after independently verifying `repro_cmd` and `neg_control_cmd`.
