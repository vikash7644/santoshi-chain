# Santoshi Chain

Santoshi Chain is an experimental, independent blockchain prototype written in Rust.

## Current status: v0.1 prototype

Implemented:
- Deterministic SHA-256 block hashing.
- Genesis block creation and proof-of-work mining (prototype difficulty 0..=6).
- Sequential block linking and hash/chain validation.
- Ed25519 transaction signing and signature verification.
- Deterministic prototype wallet-address derivation from an Ed25519 public key.
- Sender-address binding and positive-amount checks for signed transfers.
- Bounded in-memory transaction pool with signature validation, duplicate rejection, capacity limits, and removal of confirmed transactions.
- GitHub Actions workflow for formatting, Clippy, tests, and the CLI demo.

Not implemented yet:
- Account balances, state execution, transaction fees, and nonce/replay protection.
- Double-spend prevention and consensus rules for selecting competing chains.
- Secure wallet key generation, encrypted key storage, and recovery.
- Peer-to-peer networking, synchronization, and persistent storage.
- Block explorer and production-grade operational security.

The transaction pool is an in-memory prototype. It does not check account balances or prevent spending the same funds twice. The address format is experimental and is not a finalized network standard.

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

1. Deterministic account-state model and balance validation.
2. Nonce/replay protection and double-spend tests.
3. Persistent chain storage.
4. Peer-to-peer node communication and synchronization.
5. Wallet and explorer interfaces.
6. Independent security review before any public-value deployment.
