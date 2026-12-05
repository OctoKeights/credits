<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# <img src="assets/brand/credits-mark.svg" width="28" height="28" align="top" alt="Credits logo" /> Credits (`XCR`)

**An open electronic currency built for sub-second payments, everyday privacy, participation from ordinary computers, and long-term security against quantum computers.**

---

## Overview

Credits (`XCR`, symbol `∀`) is an open-source currency protocol written in Rust. The **27 crates in this core repository** (protocol rules, post-quantum cryptography, zero-knowledge proofs, storage, peer-to-peer mesh, node, wallet library and CLI) compile with **zero external Rust dependencies**.

| | |
| :--- | :--- |
| **Ticker and symbol** | `XCR`, written `∀` ("for all") |
| **Units** | 1 XCR = 100 Chips = 1,000,000 bits, using exact integer arithmetic |
| **Mainnet launch** | 1 January 2027 at 00:00 UTC, or earlier if the network is ready (chain ID `xcr-mainnet-2027`). Until then, the public practice network `xcr-testnet-beta-2027` runs. |
| **Initial allocation** | None. Every XCR is earned by taking part in the network. |
| **Settlement** | About 150–250 ms for ordinary payments, and for private payments through the shielded pool once the wallet has made its proof (private by default from pool activation, decided by Sam on 2026-12-04). Contract operations, new accounts and claims confirm when the 60-second epoch is sealed. |
| **Fees** | A fraction of a cent, after 3 free transfers a day. 70% goes to network workers, 15% to a long-term security pool and 15% is burned. |
| **Quantum security** | Accounts, validator votes, multisig, network encryption and stealth addresses all combine classical and post-quantum cryptography (ML-DSA-65, ML-KEM-768). |
| **Safety and licence** | `unsafe` code is forbidden in 24 of the 27 crates · Zero external dependencies · Rust 2024 edition · Apache-2.0 |

### Ecosystem repositories

| Repository | Contents |
| :--- | :--- |
| **[`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core)** *(this repository)* | Zero-dependency core protocol, `xcr-node`, `xcr-cli`, the wallet libraries (`xcr-sdk`, `xcr-wallet`) and the protocol specifications (`docs/`) |
| **[`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop)** | Credits Desktop (`xcr-desktop`) for Windows and Linux (macOS coming soon), plus signed desktop release manifests |
| **[`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios)** | Credits for iPhone & iPad, coming soon (`xcr-ios`: UIKit, Keychain/Face ID, AVFoundation camera) |
| **[`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android)** | Credits for Android, coming soon (`xcr-android`: NativeActivity, Android Keystore JNI, NDK Camera2) |
| **[`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui)** | Shared `#![forbid(unsafe_code)]` design system (`xcr-ui`) and mobile light-client engine (`xcr-mobile`) |
| **[`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway)** | Self-hosted merchant HTTP/JSON-RPC POS (`xcr-gateway`), live browser wallet, explorer feed, and EVM HTLC contracts |
| **[`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web)** | Official websites (`xcr-credits.com`, `.org`, `.dev`, `.net`), shared design tokens, and brand kit |

---

## Design principles

1. **A fair launch, open to ordinary computers.** There is no premine, venture allocation or token sale. Laptops and desktops earn by running a memory-hard CPU workload. GPUs and servers earn by producing proofs when there are transactions to prove, and stay idle otherwise. Rewards are shared out every 60 seconds by the protocol itself, so nobody needs a mining pool.

2. **Fast settlement and sustainable fees.** A payment from a single owner settles in one network round trip (about 150–250 ms), with no public mempool for others to front-run. Operations on shared state (orders, pool swaps, vault withdrawals, opening an account) run in one agreed order when the epoch is sealed, within a minute. Fees are split 70% to the workers in that epoch, 15% to an on-chain Security Endurance Pool that pays out gradually over a year, and 15% burned.

3. **Privacy built in, with disclosure on the user's terms.**
   - The base layer has no freeze or blacklist keys.
   - Payments go to one-time stealth addresses, so the recipient can't be linked to their other payments. Ordinary payments show their amount; each one carries a Pedersen commitment and a 672-byte Bulletproof range proof.
   - An optional quantum-safe shielded pool hides sender, recipient and amount using hash-based zero-knowledge proofs (STARKs), with viewing keys for auditors.
   - When a regulated merchant or institution needs assurance, the wallet can attach a zero-knowledge Proof of Innocence to a payment from the private balance, which shows that the funds come from a published set of clean deposits without showing which ones, plus an encrypted ISO 20022 receipt. Neither reveals the user's balance or history.

4. **One issuance schedule, from epoch 0.** New XCR follows a fixed, declining schedule with no price feed, no basket, and no loan between people. Each seal publishes how much verified compute one credit paid for. That rate is a measure. It does not move credits.

5. **Self-custody and a built-in exchange.**
   - **Wallet:**
     - An everyday Spending Pocket with daily limits.
     - A Safety Vault whose withdrawals wait 24 hours and can be cancelled.
     - Encrypted keystores, Shamir backup shares, k-of-n multisig (`xcrmsig1_`) and offline QR signing.
     - Optional safeguards: cancellable sends, a new-recipient shield with a co-pilot, and a duress PIN with guardians who can cancel a forced vault withdrawal.
   - **Exchange:**
     - Tokens, an on-chain order book and liquidity pools, with swaps routed to the best price.
     - Trade-only market-making keys, bound to price and volume limits that you set.
     - Atomic swaps with Bitcoin (on-chain and Lightning) and Ethereum tokens.
     - Two-of-three peer-to-peer escrows for cash trades.

---

## Core workspace (zero external dependencies)

The workspace is kept in three layers. A crate may depend on the layers above it and never on one below; `crates/xcr-contracts/tests/layers.rs` enforces this ([Upgrades](docs/UPGRADES.md), section 10).

| Crate | Purpose |
| :--- | :--- |
| **Rules: what every node must compute identically** | |
| `crates/xcr-types` | Amounts, the 70/15/15 fee split, the Security Endurance Pool, Pocket and Vault state |
| `crates/xcr-codec` | Text and byte codecs (hex, base64url, wire encoding) with no access to the operating system |
| `crates/xcr-os-rng` | Operating-system randomness for every key, nonce and salt |
| `crates/xcr-crypto` | SHA-256, SHA-3/SHAKE, ML-DSA (FIPS 204), ML-KEM (FIPS 203), hybrid accounts and multisig, hybrid stealth addresses, Curve25519, the hybrid network handshake, WOTS+ |
| `crates/xcr-ponc` | Proof of Network Compute: the CPU workload and the epoch reward ledger (Share-DAG) |
| `crates/xcr-zk` | Pedersen commitments, Bulletproofs, epoch headers, Privacy Pools, ISO 20022 receipts |
| `crates/xcr-stark` | Zero-knowledge STARKs, the RPO hash and the quantum-safe shielded pool |
| `crates/xcr-consensus` | Committee election, the one-round-trip fast path, batched validator votes, committee-sealed epochs, the BFT DAG, 85% compute upgrade signalling, the sealed work-per-credit rate |
| `crates/xcr-contracts` | Contract rules: the types, signing digests, signature checks and limits of every contract operation |
| `crates/xcr-wire` | Every message nodes and wallets exchange, byte for byte: `XCR1` framing, peer messages, RPC requests and replies |
| `crates/xcr-kernel` | How an epoch is sealed: its seed and difficulty, which shares count and where their rewards go, the seal id, and when a validator may vote for a seal |
| `crates/xcr-state` | The ledger state and the records that change it: every account and contract, how a record applies, the daily-limit and pool checks, and the state root |
| `crates/xcr-ops` | What each contract request does to the ledger, as a pure function that returns the records the node writes |
| **Node: how a node talks, stores and updates itself** | |
| `crates/xcr-net` | UDP transport, peer discovery, NAT traversal, the encrypted P2P mesh handshake, and the RPC client |
| `crates/xcr-durable-fs` | Crash-safe file replacement: temporary file, `fsync`, rename, then `fsync` of the folder |
| `crates/xcr-storage` | Crash-safe write-ahead log of the ledger's records, replay and recovery from torn writes, compaction and catch-up snapshots |
| `crates/xcr-release` | Release manifests for nodes and apps: who may sign a release, and how a download is checked |
| `crates/xcr-secrets` | Local secrets of a node or wallet: the master seed, its per-network seed and the node's admin token |
| `crates/xcr-gpu-sys` | Optional bridge to OpenCL on headless Linux servers, run in a separate `xcr-node gpu-worker` process, with automatic CPU fallback |
| `crates/xcr-node` | The node: `peer` (join a network), `daemon` (single-node development network), `genesis-status`, `compact-wal`, `repair-wal`, `self-check`, and the P2P swarm self-updater |
| **Client: wallets and tools** | |
| `crates/xcr-sdk` | Wallet SDK: keystore, QR codes, payment requests, Shamir backup, multisig, swaps, escrows |
| `crates/xcr-wallet` | Wallet library that holds a wallet file and talks to a node; shared by the apps, the gateway and `xcr-cli` |
| `crates/xcr-cli` | Command-line wallet, exchange, swap, release-signing, P2P swarm release seeding, and audit tools |
| `crates/xcr-bench-fuzz` | Fuzzing and Byzantine-fault simulations |
| `crates/xcr-claims` | The claims ledger check: every documented claim in `docs/CLAIMS.md` names its status and the tests that prove it (testing layer 1) |
| `crates/xcr-sim` | Deterministic long-horizon simulations of the economic and permanent rules over 1,000 years and more (testing layer 5) |
| `crates/xcr-testnet` | Network and attack tests: a private network of real `xcr-node` processes on one machine, behind a relay that adds latency and packet loss and splits the network (testing layers 3 and 4) |

`xcr-os-rng` and `xcr-gpu-sys` contain the minimal `unsafe` code needed to read operating-system entropy, wipe secrets from memory with volatile writes, and load OpenCL on Linux. `xcr-secrets` denies `unsafe` code and allows it in one small module, `owner_only::windows_acl`, the Windows calls that give secret files an owner-only access-control list. The workspace lint `unsafe_code = "forbid"` applies to the other 24 crates.

---

## Quick start

### Install a release build

**Release order.** At launch, Credits publishes the node (`xcr-node` for Linux x86-64 and ARM64) and a small command-line wallet for Linux and Windows. That wallet is the desktop app cut down to what gets a person onto the network: make or restore a wallet, see the balance, send, receive, and talk to a node. The windowed desktop follows, Linux first and then Windows. Android follows those. Mac, iPhone and iPad are last, and they are looked at together. Each step waits until the one before it has been out long enough to see how people use it. The next release is not scheduled on top of the last. The later apps stay in the open repositories and are not released until their step.

Take the install script from a release tag (`<tag>` as listed on the [releases page](https://github.com/xcr-org/xcr-core/releases), for example `v0.5.2-testnet`), read it, then run it. Never pipe a script from the `main` branch into a shell: `main` changes with every push, and a tag does not.

```bash
# Linux (x86_64)
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/xcr-org/xcr-core/<tag>/scripts/install.sh
gh attestation verify install.sh --repo xcr-org/xcr-core   # releases from this one on; needs the GitHub CLI
less install.sh                      # read it
XCR_VERSION=<tag> sh install.sh
```

```powershell
# Windows command-line tools
Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/xcr-org/xcr-core/<tag>/scripts/install.ps1 -OutFile install.ps1
notepad install.ps1                  # read it
$env:XCR_VERSION = "<tag>"; powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Credits Desktop has its own installers, one for each updated version, in [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop#install); see also [Getting started](docs/GETTING_STARTED.md).

What these commands trust: the script as it is at that tag. It installs the updated version `XCR_VERSION` names (without it, the newest updated version on a channel, `XCR_CHANNEL`, `testnet` until Mainnet launches, named by a signed archive manifest), and checks the manifest and the archive with `xcr-release-verify`, a small program whose SHA-256 the script pins, under the authentication key and the release key the script pins. A forged or changed archive is refused even if whoever changed it also changed the checksum next to it. **Until the release key is pinned** (it is not yet) there is no authorisation key to check: for a testnet updated version the script says so in a warning and checks the archive only against the SHA-256 file published with that [updated version](https://github.com/xcr-org/xcr-core/releases), which catches a damaged download but not a forged one. **A Mainnet updated version is never installed that way:** asked for the `mainnet` channel or a tag without `testnet` in it, a script that can't check the authentication key and the release key installs nothing and exits with status 1.

Building from source, described below, needs no download other than the source itself.

### Build from source (Rust 1.88 or later)

```bash
# Run the full test suite, including fuzzing and multi-process network tests
cargo test --workspace

# Show the mainnet genesis gate (1 January 2027 at 00:00 UTC)
cargo run -p xcr-node -- genesis-status

# Run the end-to-end demonstration (xcr-node with no command prints its usage)
cargo run --release -p xcr-node --example genesis_simulation

# Join the mainnet standby mesh ahead of launch
cargo run --release -p xcr-node -- peer --mainnet --bind 0.0.0.0:9500 --data-dir ./mainnet-peer --threads 4
```

### Try the public practice network (`xcr-testnet-beta-2027`)

Public validators in North America, Europe and Asia run the practice network, and Credits Desktop, Credits Mobile and `xcr-node peer --testnet` find them automatically. You can follow it live on [`xcr-credits.net`](https://xcr-credits.net/).

A wallet has different keys and addresses on each network, all from the same 24 recovery words, and every signature names the network and the run it was made for, so a payment or any other signed operation made on the practice network can never be replayed on mainnet, nor on a later run of the practice network. Give `xcr-cli` the network with `--testnet` (or `--devnet` for a local test network); without one it uses mainnet's keys and signs for mainnet. Use the same network as the node you talk to: a node refuses what a wallet signed for another network.

```bash
# Join the practice network and earn rewards into ./testnet-peer/miner.wallet
cargo run --release -p xcr-node -- peer --testnet --bind 0.0.0.0:9501 --data-dir ./testnet-peer

# Register a @name.xcr handle, then send a free transfer to it
cargo run --release -p xcr-cli -- handle-register --testnet --wallet ./testnet-peer/miner.wallet --handle @alice.xcr
cargo run --release -p xcr-cli -- pay-free --testnet --wallet ./testnet-peer/miner.wallet --to @alice.xcr --amount 1.00
```

To run or update a practice-network validator on a Linux server (x86-64 or ARM64):

```bash
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/xcr-org/xcr-core/<tag>/scripts/redeploy-testnet-node.sh
less redeploy-testnet-node.sh        # read it
XCR_RELEASE=<tag> sh redeploy-testnet-node.sh
```

Run it as the user that owns the node; run it as root only to have it install the systemd service, and only after reading it. The script starts a validator if none is running and, run as root on a machine with systemd, installs it as the service `xcr-node`. It checks a download the same way as the installers above, and refuses to install or update a Mainnet node without a verified signature; `XCR_RELEASE=<tag>` installs one named release, and `XCR_INSTALL=source` builds from source instead of downloading. Its backups of the data directory hold the node's identity and miner wallet, so only their owner can read them.

---

## Documentation

| Document | What it covers |
| :--- | :--- |
| [Getting started](docs/GETTING_STARTED.md) | Installing and using Credits wallets, exchange, Safety Vault and earning |
| [Whitepaper](docs/WHITEPAPER.md) | The full technical design: money, consensus, cryptography and self-custody |
| [Blueprint](docs/BLUEPRINT.md) | The architecture, how Credits compares with other payment systems, and the code layout |
| [Consensus](docs/CONSENSUS_PONC.md) | Proof of Network Compute, the reward ledger, committees and settlement |
| [Privacy and compliance](docs/ZK_COMPLIANCE.md) | Stealth addresses, confidential amounts, the shielded pool, Proofs of Innocence and receipts |
| [Security](docs/SECURITY.md) | Memory safety, constant-time cryptography, the threat model and how to verify it |
| [Upgrades](docs/UPGRADES.md) | How the rules change after launch: 85% compute signalling, P2P Merkle-swarm self-updates, emergency fixes, immutable rules, and the three workspace layers |
| [Key rotation plan](docs/KEY_ROTATION_PLAN.md) | Key rotation as built into every node, dormant until a signalled upgrade: the switch, the inventory of who-may-act checks, and the questions to settle before activation. Not available on any network until then. |
| [Release and operations](docs/RELEASE_AND_OPERATIONS.md) | Seven-repository release DAG, update tiers, CI invariants, `admin.cookie` IPC, and rapid-response security runbook |
| [Key ceremony](docs/KEY_CEREMONY.md) | Step-by-step script and checklist for making the 3-of-5 release keys offline, and pinning them afterwards |
| [Reproducible builds](docs/REPRODUCIBLE_BUILDS.md) | How anyone rebuilds a release byte for byte, how independent builders sign their hashes, and how to check a release yourself |
| [Governance and release process](docs/GOVERNANCE.md) | Improvement proposals, pull request review, release branches and candidates, reproducible builds, signing, and the private security-fix route |
| [Testing](docs/TESTING.md) | How the project proves the code does what the documents say: claims ledger, wiring, network, attack and long-horizon tests |
| [Supply management](docs/SUPPLY_MANAGEMENT.md) | The supply line: why fee burns never take supply below a year of fees, its proofs and 1,000-year simulations, and the designs compared before it was chosen |
| [Long-term sustainability](docs/LONG_TERM_SUSTAINABILITY.md) | The long-horizon risks a currency faces over 50 to 1,000 years, the safeguard for each, and whether it is active, library only or reserved |
| [Formal specification](docs/FORMAL_SPECIFICATION.md) | Language-independent mathematical Yellowpaper and pinned golden test vectors for future client re-implementations |
| [Offline payments](docs/OFFLINE.md) | In-person offline payments, pre-funded allowances, and mesh relay |
| [Quantum readiness](docs/QUANTUM_READINESS.md) | Which parts are quantum-safe, the decisions behind the migration, and the status of every item |
| [Code efficiency and quality](docs/CODE_EFFICIENCY_AND_QUALITY.md) | Measured performance, bottlenecks, bugs found and code-quality findings, with the status of each |
| [Financial regulation](docs/FINANCIAL_REGULATION.md) | The rules a network like Credits meets, and how it works with them without freeze keys or custody |
| [Hard lessons](docs/HARD_LESSONS.md) | A timeline of crypto's hacks, frauds, pump-and-dumps and failed coins since 1983, the laws each produced, and what Credits takes from them |
| [Coin comparison](docs/CRYPTO_COIN_COMPARISON.md) | The 50 largest cryptocurrencies compared with Credits |
| [Protocol comparison](docs/CRYPTO_PROTOCOL_COMPARISON.md) | The 50 largest DeFi and infrastructure protocols, and which have Credits equivalents |
| [Bitcoin, Ethereum and XRP](docs/BITCOIN_ETHEREUM_XRP.md) | A closer comparison, and how Credits works with all three without becoming an exchange |

---

## Contributing and licence

Thank you for your interest in Credits. Code reviews, security reports, bug reports and benchmark results are all welcome through GitHub issues and pull requests. Please report security issues privately (see [docs/SECURITY.md](docs/SECURITY.md)). Before contributing, read [CONTRIBUTING.md](CONTRIBUTING.md); [docs/GOVERNANCE.md](docs/GOVERNANCE.md) describes how changes are proposed, reviewed and released.

Credits is free and open-source software, licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`), including an explicit patent grant. Individuals, wallets, merchants, exchanges, hardware signers and app-store publishers can use, study, modify, integrate and distribute it without copyleft restrictions or a separate contributor licence agreement; see [LICENSING.md](LICENSING.md).

Files copied from other projects keep their own licences, as noted beside them (for example the [RPO reference files](crates/xcr-stark/tests/vectors/rpo/README.md)).

Apache-2.0 does not grant trademark rights (Section 6). Use of the **Credits** and **XCR** names and the `∀` mark is covered by the [trademark and brand policy](TRADEMARK.md).
