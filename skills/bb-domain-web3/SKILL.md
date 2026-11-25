---
name: "bb-domain-web3"
description: "Domain add-on for smart contracts and on-chain protocols: what to look for (scout) and how to prove it with local Foundry tests (agents 2-4). Load it when the target has contracts or protocol code."
version: "1.0.0"
compatibility: "hackbot-v7"
enabled: true
---

# `bb-domain-web3` — Smart Contracts and Protocols

Load this on top of `bb-scout`, `bb-prove` or `bb-check` when the target has Solidity, Vyper, Move, CosmWasm, bridge or other on-chain code. Sections 1–2 are for finding, 3–4 for proving and checking.

## 1. What actually deploys

- Check constructors, initializers, proxies and their implementations, factories, deployment scripts, `foundry.toml`/`hardhat.config.*`, `remappings.txt` and `lib/` submodule commits so you audit what is actually deployed, not an abstract base the deployed contract overrides or guards.
- Check the pinned compiler version, optimizer/via-IR settings and dependency versions (OpenZeppelin, Solmate, forge-std) against what the code assumes.
- `hb static slither <relative path>` and `hb static semgrep <relative path> --ruleset solidity` (`<relative path>` relative to `target_path`, never absolute) give hints to read; they aren't findings. Scouts still never run `forge build` or `forge test`.

## 2. Where the bugs are

- **Who chooses the selector?** Can an untrusted caller choose or substitute a target address, function selector, token, pool or vault, signer, proxy implementation or cross-chain sender before a privileged call, transfer or initialization? Look at arbitrary `call`/`delegatecall`, callbacks whose caller isn't checked (swap and flash-loan callbacks, ERC-777/1155 hooks), uninitialized implementations, EIP-712 and bridge proofs without domain, chain ID or contract binding, and user-supplied tokens or pools trusted for pricing.
- **Does every path keep the guard?** `try/catch` that swallows a failure after updating balances or nonces, emergency withdrawals that skip debt or reward settlement, pauses that freeze liquidations into bad debt, epoch rollovers and resets that clear replay or equivocation protection.
- **Accounting and precision:** first-depositor share inflation, rounding in the attacker's favour, `balanceOf(address(this))` against internal accounting, fee-on-transfer, rebasing, decimal mismatches, unchecked non-standard ERC-20 `transfer`/`transferFrom` return values, and permit front-running DoS.
- **Oracles and prices:** spot reserves moved by a flash loan, stale or zero feeds without heartbeat or sequencer checks, LP prices skewed through read-only reentrancy.
- **Reentrancy:** cross-function and read-only, across vaults, pools and gauges, before state is updated.
- **Signatures and cross-chain:** missing nonce, deadline or chain binding, `ecrecover` returning zero, replayed messages, unchecked source sender.
- **Upgrades and access control:** storage collisions, implementation takeover, unguarded setters, sweeps and upgrades.
- **Custom precompiles and EVM host boundaries:** mismatches between EVM opcodes (`CALL`, `DELEGATECALL`, `CREATE2`, `SELFDESTRUCT`, EIP-7702) and custom precompile/host blocklist, gas, `staticcall`, or `msg.sender`/`tx.origin` rules.

Never report (scout or prover): gas optimizations, style, or missing zero-address checks with no exploit path. Usually dropped by agent 2 unless the program policy pays for it (report as scout only with a concrete attacker path, stating the privilege/trust assumption plainly): privileged admin/owner-only complaints and centralization risks.

## 3. Proving with Foundry (agents 2, 3, 4)

- Write the tests in a new file under the Foundry project's test folder (e.g. `<foundry-dir>/test/Exploit<Name>.t.sol`), never in contracts that deploy.
- Local and deterministic: `vm.prank`, `vm.deal`, `vm.warp`, `vm.roll`, local deployments of the real contracts. No live RPC forks. Never use cheatcodes (`vm.store`, pranking as `owner` when the attacker is unprivileged) to fabricate states no real caller sequence can reach.
- `forge` may download the `solc` the contracts pin; submodules (`forge-std`, OpenZeppelin) were filled when the target was added.
- Run through the build runner with an anchored test name and confirm the output shows `[PASS]` with at least 1 test executed (never 0 tests matched):
  - `hb build -- forge test --root <foundry-dir> --match-test '^test_exploit_<name>$' -vvv`
  - `hb build -- forge test --root <foundry-dir> --match-test '^test_control_<name>$' -vvv`
  (or `cd <foundry-dir> && hb build -- forge test ...`; never put unquoted `&&` after `hb build --`).

## 4. The two tests

- **Exploit test** (`test_exploit_<name>`): deploys or wires the real contracts as they deploy, performs the attack as an unprivileged attacker, and asserts the break with explicit numbers (`assertGt(attackerProfit, 0)`, the stolen balance, the unauthorized owner, the broken conservation sum). Compiles, runs (>= 1 test), and **passes**.
- **Negative control** (`test_control_<name>`): the same setup without the attack (an honest user, a properly rejected caller, or the guarded sibling function) and asserts the break does not happen. Compiles, runs (>= 1 test), and **passes**, exercising the same code path so it proves the exploit test measures the bug and not the setup. When using `vm.expectRevert(...)`, match the specific expected error/selector (never bare `vm.expectRevert()`, which passes on unrelated setup reverts).
