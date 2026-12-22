# Santoshi Chain

Santoshi Chain is an experimental, independent blockchain prototype written in Rust.

## Current status: v0.1 prototype

Implemented:
- Deterministic SHA-256 block hashing, genesis creation, and prototype proof-of-work mining.
- Sequential block linking and hash/chain validation.
- Ed25519 transaction signing and signature verification.
- Deterministic experimental wallet-address derivation and sender/public-key binding.
- Bounded in-memory transaction pool with signature checks, duplicate rejection, and capacity limits.
- Account-state prototype with balances, exact sequential nonces, insufficient-funds checks, overflow checks, and atomic batch application.
- Tests for replayed transactions, incorrect nonces, insufficient funds, and failed-batch rollback.

Important limitations:
- The account-state engine is currently a library component; it is not yet committed into block validation or persistent node state.
- There is no canonical genesis allocation, fee policy, peer consensus, or fork-choice rule.
- The transaction pool does not reserve balances, so pending transactions can conflict until state execution.
- Wallet key generation/storage/recovery, peer networking, persistence, and explorer UI are not implemented.
- The address format and protocol are experimental and may change.

This software is for education and test development only. Do not use it to store or transfer real funds.

## Requirements

- Rust stable toolchain (Cargo included).

## Run and test

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo run --release
```

## Next engineering milestones

1. Integrate state execution into block validation and define deterministic genesis state.
2. Make transaction-pool admission account-state aware.
3. Add persistence and crash-recovery tests.
4. Build peer-to-peer networking, synchronization, and fork-choice rules.
5. Build wallet and explorer interfaces.
6. Obtain an independent security review before any public-value deployment.
