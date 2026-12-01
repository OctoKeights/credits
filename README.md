<p align="center"><img src="assets/brand/png/github-social-preview-1280.png" alt="The Credits shield logo on a dark background" width="100%" /></p>

# <img src="assets/brand/credits-mark.svg" width="28" height="28" align="top" alt="Credits logo" /> Credits (`XCR`)

**An open electronic currency built for sub-second payments, everyday privacy, participation from ordinary computers, and long-term security against quantum computers.**

---

## Overview

Credits (`XCR`, symbol `∀`) is an open-source currency protocol written in Rust. Its 15 core crates (protocol, node, command-line tools and gateway) build with no external dependencies. A native desktop app (`crates/xcr-desktop`) and a mobile app (`crates/xcr-mobile`) provide a wallet, a built-in exchange and, on desktop, background participation in the network.

| | |
| :--- | :--- |
| **Ticker and symbol** | `XCR`, written `∀` ("for all") |
| **Units** | 1 XCR = 100 Chips = 1,000,000 bits, using exact integer arithmetic |
| **Mainnet launch** | Friday 1 January 2027, 00:00 UTC (chain ID `xcr-mainnet-2027`) |
| **Initial allocation** | None. Every XCR is earned by taking part in the network. |
| **Settlement** | About 150–250 ms for ordinary payments; about 450 ms for shared-state operations |
| **Fees** | A fraction of a cent, after 3 free transfers a day. 70% goes to network workers, 15% to a long-term security pool and 15% is burned. |
| **Quantum security** | Accounts, validator votes, multisig, network encryption and stealth addresses all combine classical and post-quantum cryptography (ML-DSA-65, ML-KEM-768). |
| **Safety and licence** | `#![forbid(unsafe_code)]` in every protocol and app crate · Rust 2024 · AGPL-3.0-or-later |

---

## Design principles

1. **A fair launch, open to ordinary computers.** There is no premine, venture allocation or token sale. Laptops and desktops earn by running a memory-hard CPU workload and relaying traffic. GPUs and servers earn by producing proofs when there are transactions to prove, and stay idle otherwise. Rewards are shared out every 60 seconds by the protocol itself, so nobody needs a mining pool.

2. **Fast settlement and sustainable fees.** A payment from a single owner settles in one network round trip (about 150–250 ms), with no public mempool for others to front-run. Fees are split 70% to the workers in that epoch, 15% to an on-chain Security Endurance Pool that pays out gradually over a year, and 15% burned.

3. **Private by default, with disclosure on the user's terms.**
   - The base layer has no freeze or blacklist keys.
   - Payments go to one-time stealth addresses, so the recipient can't be linked to their other payments. Ordinary payments show their amount; each one carries a Pedersen commitment and a 672-byte Bulletproof range proof.
   - An optional quantum-safe shielded pool hides sender, recipient and amount using hash-based zero-knowledge proofs (STARKs), with viewing keys for auditors.
   - When a regulated merchant or institution needs assurance, the wallet can attach a zero-knowledge proof that the funds aren't from flagged sources, plus an encrypted ISO 20022 receipt. Neither reveals the user's balance or history.

4. **Stability in two phases.** Phase 1 issues new XCR on a fixed, declining schedule with no reliance on price feeds. Phase 2, once the network is large and well distributed, adds user-opened Reserve Vaults (at least 200% collateralised) that track a basket of nine everyday price categories.

5. **Self-custody and a built-in exchange.**
   - **Wallet:**
     - An everyday Spending Pocket with daily limits.
     - A Safety Vault whose withdrawals wait 24 hours and can be cancelled.
     - Encrypted keystores, Shamir backup shares, k-of-n multisig (`xcrmsig1_`) and offline QR signing.
   - **Exchange:**
     - Tokens, an on-chain order book and liquidity pools, with swaps routed to the best price.
     - Trade-only market-making keys.
     - Atomic swaps with Bitcoin (on-chain and Lightning) and Ethereum tokens.
     - Two-of-three peer-to-peer escrows for cash trades.

---

## Workspace

| Crate | Purpose |
| :--- | :--- |
| `crates/xcr-types` | Amounts, the 70/15/15 fee split, the Security Endurance Pool, Pocket and Vault state |
| `crates/xcr-os-rng` | Operating-system randomness for every key, nonce and salt |
| `crates/xcr-crypto` | SHA-256, SHA-3/SHAKE, ML-DSA (FIPS 204), ML-KEM (FIPS 203), hybrid accounts and multisig, hybrid stealth addresses, Curve25519, the hybrid network handshake, WOTS+ |
| `crates/xcr-ponc` | Proof of Network Compute: the CPU workload and the epoch reward ledger (Share-DAG) |
| `crates/xcr-zk` | Pedersen commitments, Bulletproofs, epoch proofs, Privacy Pools, ISO 20022 receipts |
| `crates/xcr-stark` | Zero-knowledge STARKs, the RPO hash and the quantum-safe shielded pool |
| `crates/xcr-consensus` | Committee election, the one-round-trip fast path, batched validator votes, the BFT DAG, upgrade signalling, Reserve Vaults |
| `crates/xcr-net` | Message framing, UDP transport, peer discovery, the encrypted peer-to-peer mesh and RPC |
| `crates/xcr-storage` | The crash-safe write-ahead log, recovery from torn writes, archiving of dormant accounts |
| `crates/xcr-sdk` | The wallet library: keystore, QR codes, payment requests, Shamir, multisig, swaps, escrows |
| `crates/xcr-gpu-sys` | An optional bridge to OpenCL on headless Linux servers, with automatic CPU fallback |
| `crates/xcr-node` | The node: `genesis-status`, `peer` (mesh), `daemon` (a one-node mesh for development) and `compact-wal` |
| `crates/xcr-cli` | The command-line wallet, exchange, swap, release-signing and audit tools |
| `crates/xcr-gateway` | A self-hosted web wallet, point-of-sale terminal, checkout widget and explorer |
| `crates/xcr-desktop` | Credits Desktop: wallet, exchange, Safety Vault and background node |
| `crates/xcr-mobile` | Credits Mobile for Android and iOS (see [docs/MOBILE.md](docs/MOBILE.md)) |
| `crates/xcr-mobile-platform` | Android and iOS entry points, and a phone-sized desktop preview |
| `crates/xcr-ui` | The shared look of both apps: palette, brand drawing, QR codes and wallet widgets |
| `crates/xcr-bench-fuzz` | Fuzzing and Byzantine-fault simulations |

`xcr-os-rng`, `xcr-gpu-sys` and `xcr-mobile-platform` contain the small amount of `unsafe` code needed to call the operating system, kept apart so every other crate can forbid it.

---

## Quick start

### Install a verified build

```bash
# Linux (x86_64) and macOS (Apple Silicon or Intel); the script checks SHA-256 before installing
curl -fsSL https://raw.githubusercontent.com/xcr-org/xcr-credits/main/scripts/install.sh | sh
```

```powershell
# Windows command-line tools; the script checks SHA-256 before installing
irm https://raw.githubusercontent.com/xcr-org/xcr-credits/main/scripts/install.ps1 | iex

# Credits Desktop for Windows
powershell -ExecutionPolicy Bypass -File .\scripts\install-desktop.ps1
```

### Build from source (Rust 1.88 or later)

```bash
# Run the full test suite, including fuzzing and multi-process network tests
cargo test --workspace

# Check the countdown to mainnet launch
cargo run -p xcr-node -- genesis-status

# Join the mainnet standby mesh ahead of launch
cargo run --release -p xcr-node -- peer --mainnet --bind 0.0.0.0:9500 --data-dir ./mainnet-peer --threads 4
```

### Try the public practice network (`xcr-testnet-beta-2027`)

Public validators in North America, Europe and Asia run the practice network, and Credits Desktop, Credits Mobile and `xcr-node --testnet` find them automatically. You can follow it on the [practice network explorer](https://xcr-org.github.io/xcr-credits/explorer/).

A wallet has different keys and addresses on each network, all from the same 24 recovery words, so a payment made on the practice network can never be replayed on mainnet. Give `xcr-cli` and `xcr-gateway` the network with `--testnet` (or `--devnet` for a local test network); without one they use mainnet's keys.

```bash
# Join the practice network and earn rewards into ./testnet-peer/miner.wallet
cargo run --release -p xcr-node -- peer --testnet --bind 0.0.0.0:9501 --data-dir ./testnet-peer

# Open the browser wallet and point-of-sale terminal
cargo run --release -p xcr-gateway -- --testnet --wallet ./testnet-peer/miner.wallet --http 127.0.0.1:8090

# Register a @name.xcr handle, then send a free transfer to it
cargo run --release -p xcr-cli -- handle-register --testnet --wallet ./testnet-peer/miner.wallet --handle @alice.xcr
cargo run --release -p xcr-cli -- pay-free --testnet --wallet ./testnet-peer/miner.wallet --to @alice.xcr --amount 1.00
```

To run or update a practice-network validator on a Linux server (x86-64 or ARM64), you don't need the source or Rust. This script downloads the prebuilt `xcr-node` from the latest release, checks its SHA-256, backs up the node's data and restarts it. It never replaces a node with an older build. Set `XCR_INSTALL=source` to build `main` instead.

```bash
curl -fsSL https://raw.githubusercontent.com/xcr-org/xcr-credits/main/scripts/redeploy-testnet-node.sh | sh
```

---

## Documentation

| Document | What it covers |
| :--- | :--- |
| [Getting started](docs/GETTING_STARTED.md) | Installing and using Credits Desktop: wallet, exchange, Safety Vault and earning |
| [Whitepaper](docs/WHITEPAPER.md) | The full technical design: money, consensus, cryptography and self-custody |
| [Blueprint](docs/BLUEPRINT.md) | The architecture, how Credits compares with other payment systems, and the code layout |
| [Consensus](docs/CONSENSUS_PONC.md) | Proof of Network Compute, the reward ledger, committees and settlement |
| [Privacy and compliance](docs/ZK_COMPLIANCE.md) | Stealth addresses, confidential amounts, the shielded pools, Proofs of Innocence and receipts |
| [Security](docs/SECURITY.md) | Memory safety, constant-time cryptography, the threat model and how to verify it |
| [Upgrades](docs/UPGRADES.md) | How the rules change after launch: compute signalling, emergency fixes, what can never change, and what operators need to do |
| [Quantum readiness](docs/QUANTUM_READINESS.md) | Which parts are quantum-safe, the decisions behind the migration, and the status of every item |
| [Code efficiency and quality](docs/CODE_EFFICIENCY_AND_QUALITY.md) | Measured performance, bottlenecks, bugs found and code-quality findings, with the status of each |
| [Financial regulation](docs/FINANCIAL_REGULATION.md) | The rules a network like Credits meets, and how it works with them without freeze keys or custody |
| [Hard lessons](docs/HARD_LESSONS.md) | A timeline of crypto's hacks, frauds, pump-and-dumps and failed coins since 1983, the laws each produced, and what Credits takes from them |
| [Coin comparison](docs/CRYPTO_COIN_COMPARISON.md) | The 50 largest cryptocurrencies compared with Credits |
| [Protocol comparison](docs/CRYPTO_PROTOCOL_COMPARISON.md) | The 50 largest DeFi and infrastructure protocols, and which have Credits equivalents |
| [Bitcoin, Ethereum and XRP](docs/BITCOIN_ETHEREUM_XRP.md) | A closer comparison, and how Credits can work with all three without becoming an exchange |
| [Mobile](docs/MOBILE.md) and [design](docs/DESIGN.md) | How Credits Mobile is built, and the design rules both apps follow |

---

## Contributing and licence

Thank you for your interest in Credits. Code reviews, security reports, bug reports and benchmark results are all welcome through GitHub issues and pull requests. Please report security issues privately (see [docs/SECURITY.md](docs/SECURITY.md)). Before contributing, read [CONTRIBUTING.md](CONTRIBUTING.md).

Credits is free software, licensed under the [GNU Affero General Public License, version 3 or any later version](LICENSE) (`AGPL-3.0-or-later`). Anyone can use, study, change and share it. If you distribute a changed version, or run one that people use over a network, you must offer them its source under the same licence. The official App Store builds of Credits Mobile are also licensed by the copyright holder under Apache-2.0. Exchanges, wallets and other software that work with XCR can use the wallet SDK (`xcr-sdk` and the crates it's built from) under Apache-2.0 through an integration exception. Contributions are accepted on terms that allow both; see [LICENSING.md](LICENSING.md).

Earlier versions of this code were released under MIT or Apache-2.0, and copies obtained under those licences keep them. Files copied from other projects keep their own licences, as noted beside them (for example the [RPO reference files](crates/xcr-stark/tests/vectors/rpo/README.md)).

Use of the **Credits** and **XCR** names and the `∀` mark is covered by the [trademark and brand policy](TRADEMARK.md).
