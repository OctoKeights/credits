<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`): architecture blueprint

**Version:** 0.5.5 (December 2026) · **Mainnet launch:** 1 January 2027, 00:00 UTC, or earlier if the network is ready

This document gives a high-level view of Credits: the commitments behind its design, how it compares with other ways to pay, how its two layers of consensus fit together, and how the code is organised. For the full technical design, see the [whitepaper](WHITEPAPER.md). For the 50- to 1,000-year resilience analysis, see [Long-term sustainability](LONG_TERM_SUSTAINABILITY.md).

---

## Design commitments

1. **A fair launch.** No premine, venture allocation or founder reserve. Mainnet epoch 0 (`xcr-mainnet-2027`) begins with the first Bitcoin block dated at or after the genesis time, once six more blocks are built on it. The genesis time is 00:00 UTC on 1 January 2027 (Unix time `1,798,761,600`), the official launch.
2. **Phased monetary policy.** Phase 1 issues new XCR on a fixed, declining schedule that needs no price feeds. Phase 2 adds over-collateralised Reserve Vaults that track a basket of everyday prices, once objective decentralisation thresholds are met.
3. **Participation from ordinary computers.** Laptops take part from day one through a memory-hard CPU workload. GPUs and servers add proving capacity as transaction volume grows.
4. **Quantum resistance from launch.** Accounts, votes, multisig, the network handshake and stealth addresses all use hybrid classical and post-quantum cryptography.
5. **Identity.** The shield mark (`assets/brand/credits-mark.svg`: a two-layer brand-gradient shield carrying the currency symbol in white), the Double-Bar V symbol itself (`assets/brand/credit-symbol.svg`, for `∀` "for all" and "V" for "verified value") and the ticker `XCR`.

---

## 1. How Credits compares with other ways to pay

| | Cash | Cards and banks | Bitcoin (with Lightning) | Proof-of-stake chains | Monero | Stablecoins | **Credits** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Initial distribution** | n/a | n/a | Earned from block 0 | Initial allocations | Earned from block 0 | Minted by the issuer | **Earned from epoch 0** |
| **Settlement** | Instant, in person | 1–3 business days | 10–60 min on-chain, instant in channels | About 0.4–2 s | About 20 min | Depends on the chain | **About 150–250 ms for payments, final** |
| **Typical fee** | None | 1.5–3.5% plus $0.30 | Variable | About $0.001–0.02 | About $0.02 | Depends on the chain | **3 free a day, then about 0.05–0.1¢** |
| **Who takes part** | n/a | Licensed institutions | Specialised mining hardware | Stake and servers | CPU mining, usually in pools | The issuer's custodian | **Laptops to proving servers, no pools** |
| **Custody** | The holder | An account provider | The holder | The holder | The holder | The issuer can freeze | **The holder; no freeze keys** |
| **Privacy** | Private in person | Tied to identity | Public ledger | Public ledger | Private by default | Public ledger | **Stealth addresses and an optional shielded pool, with optional proofs for regulated payees** |
| **Quantum resistance** | n/a | Depends on the bank | Not yet (draft proposal) | Mostly not yet | No | Depends on the chain | **Hybrid post-quantum from launch** |
| **Purchasing power** | Tracks local currency | Tracks local currency | Fixed supply | Variable issuance | Tail emission | Tracks one currency | **Declining issuance, then a nine-pillar basket** |

For a fuller comparison with the largest coins and protocols, see the [coin comparison](CRYPTO_COIN_COMPARISON.md) and the [protocol comparison](CRYPTO_PROTOCOL_COMPARISON.md).

---

## 2. Two layers of consensus

Proof of stake needs an existing token distribution at launch, and traditional proof of work ties payment confirmation to block times. Credits separates the two jobs: **fair, Sybil-resistant participation** (layer A) and **real-time payment finality** (layer B).

```mermaid
flowchart TD
    subgraph Compute["Layer A: fair participation (60-second epochs)"]
        Laptop["Laptops and desktops: memory-hard CPU work"]
        Server["GPUs and servers: proving"]
        ShareDAG["Epoch Share-DAG: proportional payouts without pools"]
        Laptop --> ShareDAG
        Server --> ShareDAG
    end

    subgraph Finality["Layer B: elected committee (real-time settlement)"]
        ShareDAG -->|"Weighted lottery over recent work"| Quorum["Epoch committee (up to 21 members)"]
        Quorum -->|"Single-owner payments, one round trip"| Fast["Fast path (about 150-250 ms)"]
        Quorum -->|"Contract operations, new accounts and claims"| Seal["Epoch seal (every 60 seconds)"]
    end

    Fast --> Snapshot["Epoch header (188 bytes, for light clients)"]
    Seal --> Snapshot
```

### How it works

1. **CPU work and on-demand proving.**
   - **Ordinary computers** run a cache-hard virtual machine (`CpuVm`) on background threads (Eco, Balanced or Max, or `--threads N`), earning rewards weighted by difficulty.
   - **GPUs and servers** earn by producing proofs (`RecursiveZkState`), but only while there are transactions to prove.
2. **The Share-DAG pays solo machines.** Shares go straight into an on-chain record, which keeps each worker's two best shares per epoch, so a single computer receives steady payouts every 60 seconds without a pool.
3. **One round trip to finality.** A single-owner payment locks `(sender, nonce)` and collects committee votes in one round trip. Votes are batched under one hybrid signature per validator.
4. **Shared state changes at the epoch seal.** A contract operation (an order, a pool swap, a vault withdrawal, a cancellable send), opening a Pocket and claiming a stealth output do not run when they arrive. The committee lists them in the epoch's seal, and every node runs them in that order at the seal's time. They confirm within a minute on the public networks ([Consensus](CONSENSUS_PONC.md), sections 4.2.1 and 4.2.2). A three-round BFT DAG (`BftDagEngine`, about 450 ms) is implemented and tested in `xcr-consensus`; the node does not route operations through it today.
5. **The 70 / 15 / 15 fee split.** 70% of each fee pays the epoch's workers, 15% goes to the Security Endurance Pool (which pays out gradually over a year), and 15% is burned.
6. **Archiving and governance.** Accounts inactive for two years or more are archived into a 32-byte Merkle root and can revive with a proof under 256 bytes; balances never expire. Upgrades need at least 85% of compute support for 30 days, then a 30-day review period. Only consensus-bug fixes may activate at a fixed epoch, under a published policy, and mainnet has no coin-weighted parameter voting (see [Upgrades](UPGRADES.md)).

---

## 3. Symbol, ticker and units

- **Double-Bar V.** Combines `∀` (U+2200, "for all") and "V" ("verified value") with parallel currency bars. It can be written by hand in three strokes.
- **Why `XCR`.** Under ISO 4217 conventions, an `X` prefix marks a currency not issued by a single state (`XAU`, `XAG`, `XDR`).
- **Units (exact `u64` integers).**
  - `1.000000 XCR` is one Credit (1,000,000 bits).
  - `0.010000 XCR` is one Chip (10,000 bits).
  - `0.000001 XCR` is one bit, the smallest unit.

---

## 4. Ecosystem and repository layout

Credits is organised into seven repositories under [`github.com/xcr-org`](https://github.com/xcr-org) (see [Release and operations](RELEASE_AND_OPERATIONS.md) for the release order and update tiers):

- **`xcr-core`** *(this repository)*: 20 Rust crates with **zero external dependencies**, protocol documentation, and node and CLI installers.
- **`xcr-gateway`**: Zero-dependency HTTP/JSON-RPC merchant POS, live browser wallet, explorer snapshotter, HTTP 402 / MCP agent payments, and `swaps/CreditAtomicSwap.sol`.
- **`xcr-ui`**: Shared `#![forbid(unsafe_code)]` `egui` design system (`xcr-ui`) and platform-independent mobile wallet engine (`xcr-mobile`).
- **`xcr-desktop`**: Credits Desktop for Windows and Linux; macOS coming soon (`wgpu` prover, embedded background node, Safety Vault, built-in exchange, and signed auto-updater).
- **`xcr-ios`**: Credits for iPhone & iPad, coming soon (UIKit, Keychain + Face ID/Touch ID, AVFoundation QR scanner).
- **`xcr-android`**: Credits for Android, coming soon (`NativeActivity`, Hardware Keystore JNI, NDK Camera2 QR scanner, 16 KB ELF page alignment).
- **`xcr-web`**: Static websites (`xcr-credits.com`, `.org`, `.dev`, `.net`), brand kit, and source-generated reference checkers (`scripts/dev-site.rs`).

### `xcr-core` workspace layout (zero external crates)

The crates are kept in three layers: rules, node and client. A crate may depend on the layers above it and never on one below ([Upgrades](UPGRADES.md), section 10).

```text
xcr-core/
├── assets/brand/                   Shield mark, Double-Bar V symbol and PNG exports
├── docs/                           Specifications, security guide, upgrade policy and operations runbook
├── scripts/
│   ├── install.sh, install.ps1     Installers for xcr-node and xcr-cli (signed archive manifest)
│   ├── mainnet-genesis-watcher.py  Optional Bitcoin genesis header-chain helper
│   ├── package-node.sh             Packages standalone validator archives
│   ├── publish-node-release.sh     Signs and publishes a release's archive manifest (key machine)
│   ├── redeploy-testnet-node.sh    Installs or updates a practice-network Linux validator
│   └── test-install-scripts.sh     CI check of install.sh against a release made locally
├── crates/
│   │                               Rules: what every node must compute identically
│   ├── xcr-types/                  Amounts, 70/15/15 fee split, Pocket, Vault and Legacy Split types
│   ├── xcr-codec/                  Hex, base64url and wire codecs with no operating-system access
│   ├── xcr-os-rng/                 Operating-system randomness (BCryptGenRandom / /dev/urandom)
│   ├── xcr-crypto/                 SHA-256, SHA-3/SHAKE, ML-DSA-65, ML-KEM-768, hybrid keys, stealth, ChaCha20-Poly1305, WOTS+
│   ├── xcr-ponc/                   Memory-hard CPU VM and the Epoch Share-DAG
│   ├── xcr-zk/                     672-byte Bulletproofs, epoch headers, Privacy Pools, ISO 20022 receipts
│   ├── xcr-stark/                  Goldilocks and RPO STARKs, quantum-safe shielded pool and clean-origin proofs
│   ├── xcr-consensus/              Committee lottery, one-round-trip fast path, epoch seals, BFT DAG, 85% upgrade signalling, Bitcoin header genesis proof
│   ├── xcr-contracts/              Contract rules: types, signing digests, signature checks and limits
│   ├── xcr-wire/                   Every message format: XCR1 framing, peer messages, RPC requests and replies
│   ├── xcr-kernel/                 Epoch sealing rules: seeds, difficulty, share admission, seal id and seal judgement
│   ├── xcr-state/                  Ledger state, its records, how a record applies, and the state root
│   ├── xcr-ops/                    Contract operations: what each request writes to the ledger
│   │                               Node: how a node talks, stores and updates itself
│   ├── xcr-net/                    XQ02 UDP transport, Kademlia DHT, NAT traversal, mesh handshake and RPC client
│   ├── xcr-durable-fs/             Crash-safe file replacement (temporary file, fsync, rename, folder fsync)
│   ├── xcr-storage/                Crash-safe write-ahead log of the ledger records, replay, compaction and snapshots
│   ├── xcr-release/                Release manifests for nodes and apps, and who may sign them
│   ├── xcr-secrets/                Master seed, per-network seed and the node's admin token
│   ├── xcr-gpu-sys/                Optional OpenCL bridge for headless Linux servers
│   ├── xcr-node/                   Mesh node (`peer`), single-node development daemon and P2P swarm self-updater
│   │                               Client: wallets and tools
│   ├── xcr-sdk/                    Self-custody wallet SDK: two-slot Argon2id XCRENC06 keystore (duress PIN), QR codes, swaps
│   ├── xcr-wallet/                 Wallet library shared by the apps, the gateway and xcr-cli
│   ├── xcr-cli/                    Command-line wallet, exchange, atomic swaps, release signing and seeding, and audit tools
│   ├── xcr-bench-fuzz/             Wire, cryptography and zero-knowledge fuzzers, and Byzantine-fault simulations
│   ├── xcr-claims/                 Claims ledger check: documented claims tied to their tests
│   └── xcr-sim/                    Deterministic 1,000-year simulations of the economic and permanent rules
├── BUILD_NUMBER
└── Cargo.toml
```
