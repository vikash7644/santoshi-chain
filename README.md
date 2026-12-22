# Santoshi Chain

Santoshi Chain is an experimental, independent blockchain prototype written in Rust.

## Current status: v0.1 foundation

Implemented:
- Deterministic SHA-256 block hashing.\n- Ed25519 transaction signing and signature verification helpers.
- Genesis block creation.
- Proof-of-work mining with configurable prototype difficulty.
- Sequential block linking and chain validation.
- A small command-line demo.
- GitHub Actions checks for formatting, Clippy, tests, and the demo.

Not implemented yet:
- Address derivation/binding, secure key generation and encrypted key storage.
- Account balances, transaction validation, and a consensus/economic policy.
- Peer-to-peer node networking and chain synchronization.
- Persistent storage, wallet, and block explorer.

This is an educational test prototype. Do not use it for real funds or production.
The current demo transaction remains unsigned and does not prevent overspending. The library now has Ed25519 signing/verification helpers, but block admission does not yet enforce them or bind sender strings to public keys.

## Requirements

- Rust stable toolchain (Cargo included).

## Run locally

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo run --release
```

## Design notes

The initial prototype uses proof of work only to demonstrate block creation and
hash-linked validation. It is not a production consensus implementation. Future
work must add signed transactions, deterministic state transitions, persistence,
peer networking, adversarial tests, and an independent security review before
any public-value deployment.
