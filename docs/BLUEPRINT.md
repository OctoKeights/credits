<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`): Architecture Blueprint

**Version:** 0.5.1 (December 2026) · **Mainnet launch:** 1 January 2027, 00:00 UTC

This document gives a high-level view of Credits: the commitments behind its design, how it compares with other ways to pay, how its two layers of consensus fit together, and how the code is organised. For the full technical design, see the [whitepaper](WHITEPAPER.md), and for 50- to 1,000-year autonomous resilience, see [LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md).

---

## Design commitments

1. **A fair launch.** No premine, venture allocation or founder reserve. Mainnet epoch 0 (`xcr-mainnet-2027`, Unix time `1,798,761,600`) begins with the first Bitcoin block dated at or after 00:00 UTC on Friday 1 January 2027, once six more blocks are built on it.
2. **Phased monetary policy.** Phase 1 issues new XCR on a fixed, declining schedule that needs no price feeds. Phase 2 adds over-collateralised Reserve Vaults that track a basket of everyday prices, once objective decentralisation thresholds are met.
3. **Participation from ordinary computers.** Laptops take part from day one through a memory-hard CPU workload and relaying. GPUs and servers add proving capacity as transaction volume grows.
4. **Quantum resistance from launch.** Accounts, votes, multisig, the network handshake and stealth addresses all use hybrid classical and post-quantum cryptography.
5. **Identity.** The shield mark (`assets/brand/credits-mark.svg`: a two-layer brand-gradient shield carrying the currency symbol in white), the Double-Bar V symbol itself (`assets/brand/credit-symbol.svg`, for `∀` "for all" and "V" for "verified value") and the ticker `XCR`.

---

## 1. How Credits compares with other ways to pay

| | Cash | Cards and banks | Bitcoin (with Lightning) | Proof-of-stake chains | Monero | Stablecoins | **Credits** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Initial distribution** | n/a | n/a | Earned from block 0 | Initial allocations | Earned from block 0 | Minted by the issuer | **Earned from epoch 0** |
| **Settlement** | Instant, in person | 1–3 business days | 10–60 min on-chain, instant in channels | About 0.4–2 s | About 20 min | Depends on the chain | **About 150–250 ms, final** |
| **Typical fee** | None | 1.5–3.5% plus $0.30 | Variable | About $0.001–0.02 | About $0.02 | Depends on the chain | **3 free a day, then about 0.05–0.1¢** |
| **Who takes part** | n/a | Licensed institutions | Specialised mining hardware | Stake and servers | CPU mining, usually in pools | The issuer's custodian | **Laptops to proving servers, no pools** |
| **Custody** | The holder | An account provider | The holder | The holder | The holder | The issuer can freeze | **The holder; no freeze keys** |
| **Privacy** | Private in person | Tied to identity | Public ledger | Public ledger | Private by default | Public ledger | **Private by default, with optional proofs for regulated payees** |
| **Quantum resistance** | n/a | Depends on the bank | Not yet (draft proposal) | Mostly not yet | No | Depends on the chain | **Hybrid post-quantum from launch** |
| **Purchasing power** | Tracks local currency | Tracks local currency | Fixed supply | Variable issuance | Tail emission | Tracks one currency | **Declining issuance, then a nine-pillar basket** |

For a fuller comparison with the largest coins and protocols, see [CRYPTO_COIN_COMPARISON.md](CRYPTO_COIN_COMPARISON.md) and [CRYPTO_PROTOCOL_COMPARISON.md](CRYPTO_PROTOCOL_COMPARISON.md).

---

## 2. Two layers of consensus

Proof of stake needs an existing token distribution at launch, and traditional proof of work ties payment confirmation to block times. Credits separates the two jobs: **fair, Sybil-resistant participation** (layer A) and **real-time payment finality** (layer B).

```mermaid
flowchart TD
    subgraph Compute["Layer A: fair participation (60-second epochs)"]
        Laptop["Laptops and desktops: memory-hard CPU work and relaying"]
        Server["GPUs and servers: proving and high-bandwidth relaying"]
        ShareDAG["Epoch Share-DAG: proportional payouts without pools"]
        Laptop --> ShareDAG
        Server --> ShareDAG
    end

    subgraph Finality["Layer B: elected committee (real-time settlement)"]
        ShareDAG -->|"Weighted lottery over recent work"| Quorum["Epoch committee (up to 21 members)"]
        Quorum -->|"Single-owner payments, one round trip"| Fast["Fast path (about 150-250 ms)"]
        Quorum -->|"Shared vault and reserve state"| DAG["Three-round BFT DAG (about 450 ms)"]
    end

    Fast --> Snapshot["Epoch header (188 bytes, for light clients)"]
    DAG --> Snapshot
```

### How it works
1. **CPU work and on-demand proving.**
   - **Ordinary computers** run a cache-hard virtual machine (`CpuVm`) on background threads (Eco, Balanced or Max, or `--threads N`), earning rewards weighted by difficulty.
   - **GPUs and servers** earn by producing proofs (`RecursiveZkState`), but only while there are transactions to prove.
2. **The Share-DAG pays solo machines.** Shares go straight into an on-chain record, which keeps each worker's two best shares per epoch, so a single computer receives steady payouts every 60 seconds without a pool.
3. **One round trip to finality.** A single-owner payment locks `(sender, nonce)` and collects committee votes in one round trip. Votes are batched under one hybrid signature per validator.
4. **The 70 / 15 / 15 fee split.** 70% of each fee pays the epoch's workers, 15% goes to the Security Endurance Pool (which pays out gradually over a year), and 15% is burned.
5. **Archiving and governance.** Accounts inactive for two years or more are archived into a 32-byte Merkle root and can revive with a proof under 256 bytes; balances never expire. Upgrades need at least 85% of compute support for 30 days, then a 30-day review period. Only consensus-bug fixes may activate at a fixed epoch, under a published policy, and mainnet has no coin-weighted parameter voting ([UPGRADES.md](UPGRADES.md)).

---

## 3. Symbol, ticker and units

- **Double-Bar V.** Combines `∀` (U+2200, "for all") and "V" ("verified value") with parallel currency bars. It can be written by hand in three strokes.
- **Why `XCR`.** Under ISO 4217 conventions, an `X` prefix marks a currency not issued by a single state (`XAU`, `XAG`, `XDR`).
- **Units (exact `u64` integers).**
  - `1.000000 XCR` is one Credit (1,000,000 bits).
  - `0.010000 XCR` is one Chip (10,000 bits).
  - `0.000001 XCR` is one bit, the smallest unit.

---

## 4. Ecosystem & repository layout

Credits is organised into seven repositories under [`github.com/xcr-org`](https://github.com/xcr-org) (see [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) for the release DAG and update tiers):

- **`xcr-core`** *(this repository)* — 14 Rust crates with **zero external dependencies**, protocol documentation, and node/CLI installers.
- **`xcr-gateway`** — Zero-dependency HTTP/JSON-RPC merchant POS, live browser wallet, explorer snapshotter, HTTP 402 / MCP agent payments, and `swaps/CreditAtomicSwap.sol`.
- **`xcr-ui`** — Shared `#![forbid(unsafe_code)]` `egui` design system (`xcr-ui`) and platform-independent mobile wallet engine (`xcr-mobile`).
- **`xcr-desktop`** — Credits Desktop for Windows, macOS, and Linux (`wgpu` prover, embedded background node, Safety Vault, built-in exchange, and signed auto-updater).
- **`xcr-ios`** — Credits for iPhone & iPad (UIKit, Keychain + Face ID/Touch ID, AVFoundation QR scanner).
- **`xcr-android`** — Credits for Android (`NativeActivity`, Hardware Keystore JNI, NDK Camera2 QR scanner, 16 KB ELF page alignment).
- **`xcr-web`** — Static websites (`xcr-credits.com`, `.org`, `.dev`, `.net`), brand kit, and source-generated reference checkers (`scripts/dev-site.rs`).

### `xcr-core` workspace layout (`0` external crates)

```text
xcr-core/
├── assets/brand/                   Shield mark, Double-Bar V symbol, and PNG exports
├── docs/                           Specifications, security guide, upgrade policy, and ops runbook
├── scripts/
│   ├── install.sh, install.ps1     SHA-256 verified installers for xcr-node and xcr-cli
│   ├── mainnet-genesis-watcher.py  Optional Bitcoin genesis header-chain helper
│   ├── package-node.sh             Packages standalone validator archives
│   └── redeploy-testnet-node.sh    Installs or updates a practice-network Linux validator
├── crates/
│   ├── xcr-types/                  Amounts, 70/15/15 fee split, Pocket, Vault & Legacy Split types
│   ├── xcr-os-rng/                 OS CSPRNG entropy (BCryptGenRandom / /dev/urandom)
│   ├── xcr-crypto/                 SHA-256, SHA-3/SHAKE, ML-DSA-65, ML-KEM-768, hybrid keys, stealth, ChaCha20-Poly1305, WOTS+
│   ├── xcr-ponc/                   Memory-hard CPU VM and the Epoch Share-DAG
│   ├── xcr-zk/                     672B Bulletproofs, epoch headers, Privacy Pools, ISO 20022 receipts
│   ├── xcr-stark/                  Goldilocks+RPO STARKs, quantum-safe shielded pool & clean-origin proofs
│   ├── xcr-consensus/              Committee lottery, 1-RTT fast path, BFT DAG, 85% upgrade signalling, Bitcoin header genesis proof
│   ├── xcr-net/                    XQ01/XCR1 framing, QUIC-UDP transport, Kademlia DHT, Merkle-swarm chunking & RPC
│   ├── xcr-storage/                MAC-authenticated crash-safe WAL, sparse Radix Merkle state tree & dormant archiving
│   ├── xcr-sdk/                    Self-custody wallet SDK, XCRENC03 duress keystore, admin.cookie IPC, swaps & release manifests
│   ├── xcr-gpu-sys/                Optional dlopen OpenCL bridge for headless Linux servers
│   ├── xcr-node/                   Unified mesh validator, single-node devnet daemon & P2P Canary swarm self-updater
│   ├── xcr-cli/                    Command-line wallet, DEX, atomic swaps, release signing/seeding & attack-audit suite
│   └── xcr-bench-fuzz/             Wire/crypto/ZK fuzzers and 2-of-7 Byzantine simulations
├── BUILD_NUMBER
└── Cargo.toml
```
