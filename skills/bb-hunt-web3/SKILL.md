---
name: "bb-hunt-web3"
description: "White-box Web3, smart contract, and DeFi bug hunting via offline forge test, hb static slither/semgrep, WebSearch, Selector Provenance & Guard-Clearance invariants, and paired negative controls."
version: "1.1.0"
compatibility: "hackbot-v6.1"
enabled: true
---

# Hackbot `bb-hunt-web3` — Smart Contract, DeFi & Protocol Bug Hunting

You are auditing smart contracts and Web3 protocols (`surface_type = "web3"`: Solidity, Vyper, Foundry, Rust/Move/CosmWasm/bridge components) inside `sandboxProfile: "hackbot-airgap"`.

## 1. Offline Foundry Execution, `hb static`, `WebSearch` & Non-Negotiable Ground Rules

- **Strict offline execution inside `bwrap`:** Direct internet is blocked (`--unshare-all`). Run Foundry strictly offline using `/opt/hb-cache/foundry` (`FOUNDRY_DIR=/opt/hb-cache/foundry`, `FOUNDRY_OFFLINE=true`) and pre-fetched offline `solc` builds, and Rust/Go components with `/opt/hb-cache/{rustup,cargo,gomod,gobin}` (`CARGO_NET_OFFLINE=true`, `GOPROXY=off`).
- **No live RPC forks inside `bwrap`:** Construct deterministic local Foundry unit/stateful tests using `vm.prank`, `vm.deal`, `vm.warp`, `vm.roll`, `vm.expectRevert`, and local mock/protocol fixtures—never depend on external RPC URLs.
- **`WebSearch` (live, host-side) vs. `FetchUrl` (disabled):** Use `WebSearch` for EIP/ERC specifications, public DeFi exploit postmortems, and `solc`/Foundry compiler edge-case lookups only. **NEVER** include proprietary target source code, secrets, or unpublished findings in search queries. `FetchUrl` is intentionally disabled.
- **Gateway CLI (`hb`):** Use `hb` (`hb slice show`, `hb static slither <subpath>`, `hb static semgrep <subpath> --ruleset solidity`, `hb fact add|list|brief`, `hb attempt`, `hb claim submit`, `hb dead-end`) over `HB_SOCKET` (`/run/hackbot/hb.sock`).
  - **Ad-hoc Zeron UI Workstream (`HB_CAP_TOKEN` unset):** If launched directly from Zeron UI without an `hb` daemon run, skip `hb` socket commands and audit the contracts directly with offline Foundry/CLI tools + `WebSearch`, keeping `./bundle/`, `repro_cmd`, and `neg_control_cmd` intact in the workspace.
- **Host-mediated `hb static slither` / `semgrep`:** Runs offline inside a hardened host `bwrap` (`--compile-force-framework foundry`, `FOUNDRY_FFI=false`, `FOUNDRY_OFFLINE=true`, throwaway scratch copy, 3 GiB memory cap), serialized 1-at-a-time via `heavy_compute`.
  - `<subpath>` MUST be a **relative path inside the target repo/workspace** (e.g. `contracts/vault` or `.` — **never** an absolute `pwd` or `clean-clone` path).
  - Treat static analyzer warnings strictly as triage leads; **NEVER** submit slither/semgrep alerts without full offline Foundry `repro_cmd` + `neg_control_cmd`.
- **Re-checking `fast_pass_done = 1` slices:** Skip only already-claimed `dedup_fingerprint`s and exact tested `attempt_hashes_json`; deeply audit multi-transaction, multi-contract, and edge-case math/state invariants.
- **Report-Only (NEVER Patch Production Code):** Never fix or remediate discovered bugs in target production source files; write only isolated temporary repro/negative-control harnesses inside your workspace and report verified bugs cleanly.

## 2. Step 1 — Load `hb slice v2`, Deployment Wiring & `upstream_pins`

1. Read `target_brief_lines` and run `hb slice show <slice_id>` (when `HB_CAP_TOKEN` is set).
2. Inspect `entry_points`, `auth_guards` (modifiers, `onlyOwner`, `nonReentrant`, role checks), `state_mutations`, `cross_crate_consumers` (routers, factories, vaults, bridges, off-chain relayers), `var/twins/<program>/`, `var/patterns/*.yaml`, `comment_claims_to_falsify`, and `upstream_pins`.
3. Optionally run `hb static slither <foundry_subpath>` (or `hb static semgrep <subpath> --ruleset solidity`, relative subpath only) early on unfamiliar contract trees to map reentrancy, unchecked-transfer, and access-control leads alongside Q1/Q2 invariant analysis.
4. **Verify deployment reality (`trace_the_consumer_check`):** Check constructor/initializer scripts, proxy wiring, and factory deployments. Do not report bugs in abstract base contracts or libraries if the deployed subclass overrides/guards them, or in an older dependency version excluded by `upstream_pins`.

## 3. Step 2 — Mandatory Invariants Mapped to Web3 (`glm-5.3` `2/2` Playbook)

Explicitly test **BOTH** invariants before closing any contract/protocol slice:

### Invariant Q1 — Selector Provenance (Write / Wrap / Init / Delegate / Bridge / Oracle Paths)
> *Can an untrusted caller control or substitute a target contract address, function selector, token/pool/vault address, signer/KMS key, proxy implementation, or cross-chain sender before a privileged call, wrap, transfer, or initialization executes?*
- Check arbitrary `call`/`delegatecall` sinks, spoofed callback callers (`uniswapV3SwapCallback`, flash-loan callbacks, ERC-777/ERC-1155 hooks), uninitialized proxy implementations (`initialize()`), missing domain/chainId/verifyingContract binding in EIP-712 / bridge proofs, and user-supplied token/pool addresses trusted for pricing or accounting.

### Invariant Q2 — Guard-Clearance Contradiction (Error / Retry / Pause / Liquidate / Rollover / Recovery Paths)
> *Does any error handler, try/catch fallback, pause/unpause, emergency withdraw, partial fill, liquidation, epoch rollover, or state-reset branch clear, skip, or desynchronize accounting, reentrancy, nonce, or anti-equivocation guards?*
- Check `try/catch` blocks that swallow failures while updating balances/nonces, emergency withdrawals that skip debt/reward settlement, pause states that freeze liquidations creating bad debt, or recovery paths that reset anti-replay/anti-equivocation storage.

## 4. Step 3 — High-Impact Web3 Vulnerability Classes (Zero Gas/Info Noise)

Focus strictly on concrete **Medium+** impact meeting `precommitted_bar` (theft/loss of funds, unauthorized mint/burn, permanent fund freeze, governance/role takeover, insolvency/bad-debt extraction, consensus/bridge forgery):

- **Accounting & precision bugs:** Share inflation / first-depositor donation attacks, rounding direction favoring attacker on deposit/withdraw/mint/redeem, stale `balanceOf(address(this))` vs internal accounting, fee-on-transfer / rebasing / 6-decimal vs 18-decimal token mismatches.
- **Oracle & price manipulation:** Spot AMM reserve pricing manipulable via flash loan, stale/zero Chainlink price without heartbeat/sequencer check, LP token price manipulation via read-only reentrancy.
- **Reentrancy & cross-contract state:** Cross-function and read-only reentrancy across vaults/pools/gauges before state updates complete.
- **Signature & cross-chain flaws:** Missing nonce/deadline/chainId/contract binding, signature malleability (`ecrecover` zero-address return), cross-chain message replay or unvalidated source sender.
- **Upgradeability & access control:** Storage layout collisions, uninitialized implementation takeover, missing access control on sensitive setters/sweeps/upgrades.

**Hard Ban on Noise:** Reject gas optimizations, style nits, theoretical admin-rug complaints (unless explicitly in scope), missing zero-address checks without exploitability, and comments trusted without verification (`comment_claims_to_falsify`).

## 5. Step 4 — Zero-Exemption Foundry `repro_cmd` + `neg_control_cmd` (Standalone vs. Workstream Child)

Every Web3 claim MUST pass Brake 1 (`gate.py`) with **zero exemptions**:

1. **`repro_cmd`**: self-contained offline Foundry test (e.g. `forge test --offline --match-test test_exploit_<name> -vvv`) proving concrete exploitability with explicit assertions (`assertGt(attackerProfit, 0)`, stolen balance, unauthorized ownership, or broken conservation invariant).
2. **`neg_control_cmd`**: paired deterministic offline test (e.g. `forge test --offline --match-test test_neg_control_<name> -vvv`) proving the exact scenario reverts or preserves invariants under honest/authorized inputs or with the missing check enforced—proving your test harness does not pass vacuously.
3. **Standalone `conveyor` runs:** Seal the Foundry test file, exact `code_refs`, `repro_cmd`, `neg_control_cmd`, `root_cause_hash`, unique `dedup_fingerprint`, honest CVSS/CWE, and impact calculation into `./bundle/`, then submit via:
   `hb claim submit --hyp <hyp_id> --bundle <bundle_dir> --severity <low|medium|high|critical> --cvss <vector> --cwe <CWE-NNN> --root-cause-hash <hash> --repro "<cmd>" --neg-control "<cmd>" [--endpoint <sym>] [--bar "<bar>"] --title "<what the bug does, a short plain statement>" --summary "<one or two plain sentences: who can do what, and the harm>"`
   If every invariant and cross-contract path holds cleanly, log verified invariants via `hb fact add`, record tested probes via `hb attempt <hyp_id> --probe "<what was tested>"`, and call `hb dead-end <hyp_id> --reason "<reason>"`.
4. **Workstream Child Agents (`bb-deep-swarm` workers):**
   - Under `isolation: "shared"`: write your Foundry PoC/bundle under a per-worker relative subdir (`./bundles/<worker_slug>/`) inside `work_dir/<run_id>` and report exact file:line evidence, paths, and verification outputs via `SendMessage`.
   - Under `isolation: "clean-clone"` or `"worktree"`: because `hackbot-airgap` jails the Lead strictly to `work_dir/<run_id>`, **inline the complete self-contained Foundry PoC + negative-control file contents (or minimal diff) and exact `repro_cmd` / `neg_control_cmd` inside your `SendMessage` report** so the Lead can materialize, verify, and seal `./bundle/` inside `work_dir/<run_id>`.
   - In both modes, **ONLY the Workstream Lead calls `hb claim submit` and `hb dead-end`** after independent verification.
