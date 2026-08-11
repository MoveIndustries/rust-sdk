# Movement Rust SDK

[![CI](https://github.com/movement-network/rust-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/movement-network/rust-sdk/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/movement-network/rust-sdk/graph/badge.svg)](https://codecov.io/gh/movement-network/rust-sdk)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.90%2B-orange.svg)](rust-toolchain.toml)
[![API Docs](https://img.shields.io/badge/docs-movement-network.github.io-blue)](https://movement-network.github.io/rust-sdk/movement_sdk/index.html)

A user-friendly, idiomatic Rust SDK for [Movement Network](https://docs.movementnetwork.xyz).

> **Note:** This is a modified, rebranded version of the [Aptos Rust SDK](https://github.com/aptos-labs/aptos-rust-sdk) (Apache-2.0), adapted for the Movement Network. See [`NOTICE`](NOTICE) for attribution.

## Features

- **Full Blockchain Interaction** &mdash; Connect, explore, and transact on the Movement blockchain
- **Multiple Signature Schemes** &mdash; Ed25519, Secp256k1, Secp256r1 (P-256), and BLS12-381
- **Transaction Building** &mdash; Fluent builder pattern for entry functions, scripts, and multi-agent transactions
- **Account Management** &mdash; Single-key, multi-key, multi-sig, and keyless (OIDC) accounts
- **Type-Safe Contract Bindings** &mdash; Proc macros for generating Rust bindings from Move ABIs
- **Modular Design** &mdash; Feature flags to include only what you need for minimal binary size
- **Async / Await** &mdash; Built on `tokio` and `reqwest` for non-blocking I/O

## Workspace Layout

| Crate | Description |
|---|---|
| [`movement-sdk`](crates/movement-sdk/) | Main SDK &mdash; async clients, account management, transaction building, and crypto |
| [`movement-sdk-macros`](crates/movement-sdk-macros/) | Procedural macros for type-safe contract bindings |
| [`confidential-assets`](crates/confidential-assets/) | Confidential-asset operations &mdash; Twisted ElGamal, σ-proofs, range proofs, and the on-chain `confidential_asset` module client. TS-SDK parity, see the crate's [README](crates/confidential-assets/README.md). |

## Prerequisites

- **Rust** 1.90+ (pinned in [`rust-toolchain.toml`](rust-toolchain.toml))
- A Movement fullnode REST endpoint (mainnet / testnet / localnet)

## Quick Start

Add the SDK to your `Cargo.toml`:

```toml
[dependencies]
movement-sdk = { git = "https://github.com/movement-network/rust-sdk", package = "movement-sdk" }
```

Then use it:

```rust
use movement_sdk::{Movement, MovementConfig};
use movement_sdk::account::{Account, Ed25519Account};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Connect to testnet
    let movement = Movement::new(MovementConfig::testnet())?;

    // Create a new account
    let account = Ed25519Account::generate();
    println!("Address: {}", account.address());

    // Check balance
    let balance = movement.get_balance(account.address()).await?;
    println!("Balance: {} octas", balance);

    Ok(())
}
```

## Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `ed25519` | Yes | Ed25519 signature scheme |
| `secp256k1` | Yes | Secp256k1 ECDSA signatures |
| `secp256r1` | Yes | Secp256r1 (P-256) ECDSA signatures |
| `mnemonic` | Yes | BIP-39 mnemonic phrase support for key derivation |
| `indexer` | Yes | GraphQL indexer client |
| `faucet` | Yes | Faucet integration for testnets |
| `bls` | &mdash; | BLS12-381 signatures |
| `keyless` | &mdash; | OIDC-based keyless authentication |
| `macros` | &mdash; | Procedural macros for type-safe contract bindings |
| `full` | &mdash; | Enable all features |

### Minimal Build

Include only the signature scheme you need:

```toml
[dependencies]
movement-sdk = { git = "https://github.com/movement-network/rust-sdk", package = "movement-sdk", default-features = false, features = ["ed25519"] }
```

### Full Build

Enable everything:

```toml
[dependencies]
movement-sdk = { git = "https://github.com/movement-network/rust-sdk", package = "movement-sdk", features = ["full"] }
```

## Examples

Complete, runnable examples live in [`crates/movement-sdk/examples/`](crates/movement-sdk/examples/).

### Basic Operations

| Example | Description |
|---|---|
| [`transfer.rs`](crates/movement-sdk/examples/transfer.rs) | Basic native-token (MOVE) transfer between accounts |
| [`view_function.rs`](crates/movement-sdk/examples/view_function.rs) | Read-only view function calls |
| [`balance_checker.rs`](crates/movement-sdk/examples/balance_checker.rs) | Check account balances |
| [`transaction_data.rs`](crates/movement-sdk/examples/transaction_data.rs) | Working with transaction data |
| [`simulation.rs`](crates/movement-sdk/examples/simulation.rs) | Simulate transactions before submission |

### Advanced Transactions

| Example | Description |
|---|---|
| [`entry_function.rs`](crates/movement-sdk/examples/entry_function.rs) | Entry function transaction building |
| [`script_transaction.rs`](crates/movement-sdk/examples/script_transaction.rs) | Script-based transactions |
| [`sponsored_transaction.rs`](crates/movement-sdk/examples/sponsored_transaction.rs) | Fee payer (sponsored) transactions |
| [`multi_agent.rs`](crates/movement-sdk/examples/multi_agent.rs) | Multi-signer transactions |
| [`transaction_waiting.rs`](crates/movement-sdk/examples/transaction_waiting.rs) | Transaction waiting strategies |
| [`advanced_transactions.rs`](crates/movement-sdk/examples/advanced_transactions.rs) | Complex transaction combinations |

### Account Types

| Example | Description |
|---|---|
| [`account_management.rs`](crates/movement-sdk/examples/account_management.rs) | Account creation and management |
| [`multi_key_account.rs`](crates/movement-sdk/examples/multi_key_account.rs) | Multi-key (mixed signature) accounts |
| [`multi_sig_account.rs`](crates/movement-sdk/examples/multi_sig_account.rs) | MultiEd25519 threshold accounts |
| [`multisig_v2.rs`](crates/movement-sdk/examples/multisig_v2.rs) | On-chain multisig (governance) accounts |

### Smart Contracts

| Example | Description |
|---|---|
| [`deploy_module.rs`](crates/movement-sdk/examples/deploy_module.rs) | Deploy a Move module |
| [`call_contract.rs`](crates/movement-sdk/examples/call_contract.rs) | Call contract entry functions |
| [`read_contract_state.rs`](crates/movement-sdk/examples/read_contract_state.rs) | Read contract state |
| [`nft_operations.rs`](crates/movement-sdk/examples/nft_operations.rs) | NFT / Digital Asset interactions |
| [`codegen.rs`](crates/movement-sdk/examples/codegen.rs) | Contract binding generation |
| [`contract_bindings.rs`](crates/movement-sdk/examples/contract_bindings.rs) | Using generated type-safe bindings |

### Indexer & Events

| Example | Description |
|---|---|
| [`indexer_queries.rs`](crates/movement-sdk/examples/indexer_queries.rs) | Query the Movement indexer via GraphQL |
| [`event_queries.rs`](crates/movement-sdk/examples/event_queries.rs) | Query on-chain events |

Run any example with:

```bash
cargo run -p movement-sdk --example transfer --features "ed25519,faucet"
```

## Development

### Building

```bash
cargo build -p movement-sdk                    # Default features
cargo build -p movement-sdk --all-features     # All features
cargo build -p movement-sdk --release          # Release build
```

### Testing

**`movement-sdk`:**

```bash
cargo test -p movement-sdk                    # Unit tests (default features)
cargo test -p movement-sdk --all-features     # Unit tests (all features)

# E2E tests — easiest path: spins up a localnet, runs all e2e tests, tears down
./scripts/run-e2e.sh

# Or manually, against an already-running localnet:
movement node run-localnet --force-restart --with-faucet --do-not-delegate
cargo test -p movement-sdk --features "e2e,full" -- --ignored
```

**`confidential-assets`:**

```bash
cargo test -p confidential-assets             # Unit + integration (47 tests, no network)

# E2E tests — needs a localnet started by start-localnet-confidential-assets.sh
# from the confidential-asset-prod branch of movement-network/aptos-core. See
# crates/confidential-assets/tests/README.md for full setup.
export CONFIDENTIAL_MODULE_ADDRESS=0x<64 hex>
./scripts/run-ca-e2e.sh
```

### Linting & Formatting

```bash
cargo clippy -p movement-sdk --all-features -- -D warnings
cargo fmt -- --check
```

## Resources

- [Movement Developer Documentation](https://docs.movementnetwork.xyz)
- [API Reference (GitHub Pages)](https://movement-network.github.io/rust-sdk/movement_sdk/index.html)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

This project is derived from the [Aptos Rust SDK](https://github.com/aptos-labs/aptos-rust-sdk) (Apache-2.0). See [`NOTICE`](NOTICE) for attribution.
