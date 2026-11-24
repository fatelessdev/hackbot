---
name: "bb-hunt-code"
description: "White-box code/OSS bug hunting using hb slice v2, Selector Provenance & Guard-Clearance invariants, Trace-the-Consumer, and paired repro/negative control."
version: "1.0.0"
compatibility: "hackbot-v6"
enabled: true
---

# Hackbot `bb-hunt-code` — White-Box Code, Service & Protocol Bug Hunting

You are hunting real, high-impact security bugs in source repositories (`surface_type = "code"`: Rust, Go, Python, TypeScript, C/C++, daemons, consensus/signer/API services) inside `sandboxProfile: "hackbot-airgap"`.

## 1. Environment & Non-Negotiable Ground Rules

- **Offline `bwrap` execution:** Direct internet is disabled (`--unshare-all`). Run offline builds/tests (`cargo test`, `go test`, `pytest`) using the mounted caches under `/opt/hb-cache/*` (`CARGO_NET_OFFLINE=true`, `GOPROXY=off`, `HOME=/tmp`).
- **Gateway CLI:** Use `hb` (`hb slice show`, `hb fact add|list|brief`, `hb attempt`, `hb claim submit`, `hb dead-end`) over `HB_SOCKET` (`/run/hackbot/hb.sock`) with `HB_CAP_TOKEN`. Follow exact command examples in your `Pointer Envelope`.
- **Re-checking `fast_pass_done = 1` slices:** Never assume a slice is clean because `fast_pass` touched it. Read `facts` and `attempt_hashes_json`, skip ONLY already-claimed `dedup_fingerprint`s and exact tested probe hashes, and dig deeply into multi-step, cross-crate, and recovery-path invariants.
- **Script Mode efficiency:** When `script_mode == "on"`, batch symbol/caller tracing, twin-file cross-referencing, and test-harness generation in concise Python scripts instead of slow 1-line command loops.
- **Report-Only (NEVER Patch Production Code):** Never fix or remediate discovered bugs in target production source files; write only isolated temporary repro/negative-control harnesses inside your workspace and report verified bugs via `hb claim submit`.

## 2. Step 1 — Load the `hb slice v2` 2-Tier Artifact & Scope Pins

1. Read `target_brief_lines` and run `hb slice show <slice_id>`.
2. Load the Tier-1 repo-owner architecture brief and Tier-2 bounded slice (`500–2,500` LOC):
   - `entry_points`, `auth_guards`, `state_mutations`, `cross_crate_consumers` (`consumer_stubs`)
   - `twin_matches` (`var/twins/<program>/{routes,graphql_ops,flags,sinks}.txt`) and `pattern_refs` (`var/patterns/*.yaml`)
   - `comment_claims_to_falsify`, `upstream_pins`, `trace_the_consumer_check`, and `tight_loop_cmd`
3. **Check `upstream_pins` immediately:** Confirm the vulnerable code exists in the exact pinned commit/crate version in scope—do not waste time reporting bugs already patched in the shipped version.
4. **Hard Ban on Shallow Config-Toggle Filler:** Reject default bind addresses (`0.0.0.0:10340`), optional TLS/mTLS flags, missing defense-in-depth hardening, or theoretical panics unreachable by untrusted inputs. Only pursue concrete **Medium+** bugs meeting `precommitted_bar`.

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

1. Use `tight_loop_cmd` (e.g. `cargo test -p <crate> <test> -- --nocapture`, `go test -run <Test> ./...`, `pytest -k <test>`) to iterate fast offline.
2. Build **BOTH** deterministic verification commands:
   - **`repro_cmd`**: self-contained command that executes the real vulnerable code path (never mocking away the guard!) and proves concrete impact crossing `precommitted_bar`.
   - **`neg_control_cmd`**: paired deterministic command proving the exact test fails/rejects or preserves the invariant under honest/authorized input or with the missing check enforced—proving your test detects the real bug, not a harness artifact.
3. Check `var/twins/<program>/sinks.txt` (and sibling handlers) for identical unguarded copies (`batch_*`, `v1`/`v2`, secondary RPCs).

## 6. Step 5 — Submit Sealed Claim OR Honest `hb dead-end`

- **On a Proven Bug:** Prepare a clean evidence bundle directory containing exact `code_refs` (`path#Lstart-Lend`), minimal repro diff/test patch, `repro_cmd`, `neg_control_cmd`, `root_cause_hash`, unique `dedup_fingerprint`, honest `severity_est` + `cvss_vector` + `cwe`, `precommitted_bar`, and concise impact summary. Submit via:
  `hb claim submit --hyp <hyp_id> --bundle <bundle_dir>`
  Record durable architecture/bug facts with `hb fact add`.
- **On Exhaustion:** Only after checking Q1, Q2, `comment_claims_to_falsify`, and `cross_crate_consumers` with zero exploitable paths, record verified guards via `hb fact add`, log each tested probe via `hb attempt <hyp_id> --probe "<what was tested>"`, and close cleanly via `hb dead-end <hyp_id> ...`.
