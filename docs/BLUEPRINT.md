<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) — Architecture Blueprint

> **Version:** 0.5.6 (December 2026) · **Mainnet Launch:** 1 January 2027 at 00:00 UTC (`1,798,761,600`), or earlier once readiness gates pass

This blueprint provides a high-level architectural overview of **Credits (`XCR`)**: its core design commitments, how it compares with existing payment rails, how its two-layer consensus separates Sybil-resistant participation from sub-second finality, and how the seven-repository codebase is organised.

Related specifications: [Whitepaper](WHITEPAPER.md) · [Consensus (`PoNC`)](CONSENSUS_PONC.md) · [Long-Term Sustainability](LONG_TERM_SUSTAINABILITY.md) · [Upgrades](UPGRADES.md)

---

## Core Design Commitments

1. **Verifiable Fair Launch:** Zero premine, venture allocation, or founder reserve. Mainnet epoch 0 (`xcr-mainnet-2027`) anchors deterministically to the first Bitcoin block timestamped at or after genesis (`2027-01-01T00:00:00Z`, Unix `1,798,761,600`—or an earlier readiness timestamp) once buried under six subsequent Bitcoin confirmations.
2. **Two-Phase Monetary Policy:** Phase 1 issues XCR on a fixed, declining schedule with zero reliance on external price oracles. Once objective network-decentralisation thresholds are met, Phase 2 introduces optional, over-collateralised (≥200%) Reserve Vaults tracking a nine-pillar basket of everyday goods and services.
3. **Participation from Everyday Hardware:** Consumer laptops and desktops participate from genesis via a memory-hard CPU workload, while GPUs and dedicated servers supply zero-knowledge proving capacity strictly when transaction demand requires it.
4. **Post-Quantum Security from Genesis:** Accounts, validator votes, multisig, P2P transport encryption, and stealth addresses combine battle-tested classical primitives with NIST-standardised post-quantum cryptography (`ML-DSA-65` and `ML-KEM-768`).

---

## 1. Payment Rail Comparison

| Dimension | Physical Cash | Cards & Banks | Bitcoin (+ Lightning) | PoS Smart Chains | Monero | Fiat Stablecoins | **Credits (`XCR`)** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Initial supply** | N/A | N/A | Earned from block 0 | Premined / presold | Earned from block 0 | Minted by issuer | **Earned from epoch 0** |
| **Finality** | Instant *(in person)* | 1–3 business days | ~60m L1 / instant LN | ~0.4–13 s *(or min)* | ~20 min | Chain-dependent | **~150–250 ms (final)** |
| **Typical fee** | Zero | 1.5–3.5% + $0.30 | Variable (cents–dollars) | ~$0.001–$0.02+ | ~$0.02 | Chain-dependent | **3 free/day, then ~0.05–0.1¢** |
| **Validators / miners** | N/A | Licensed banks | Industrial ASICs | Staked capital + servers | CPUs *(mostly pooled)* | Issuer custodian | **Laptops & provers; no pools** |
| **Custody & censorship** | Bearer | Custodial | Self-custody | Self-custody | Self-custody | Issuer freeze keys | **Self-custody; zero freeze keys** |
| **Privacy** | Private in person | Identity-linked | Public ledger | Public ledger | Opaque by default | Public ledger | **Stealth + STARK pool + selective compliance proofs** |
| **Quantum safety** | N/A | Institution-dependent | Draft (`BIP-360`) | Roadmapped | None | Chain-dependent | **Hybrid PQ from genesis** |
| **Purchasing power** | Local fiat | Local fiat | Fixed 21 M cap | Variable issuance | Tail emission | Pegged to 1 fiat | **Declining schedule → 9-pillar basket** |

For granular evaluations against top networks and DeFi infrastructure, see [Coin Comparison](CRYPTO_COIN_COMPARISON.md) and [Protocol Comparison](CRYPTO_PROTOCOL_COMPARISON.md).

---

## 2. Two-Layer Consensus Architecture

Proof of Stake requires pre-existing token distribution at genesis, whereas traditional Proof of Work couples payment latency to slow block intervals. Credits decouples these responsibilities into two distinct layers: **Layer A** handles fair, pool-free hardware participation on a 60-second cadence, while **Layer B** delivers sub-second payment finality via compute-elected committees.

```mermaid
flowchart TD
    subgraph LayerA["Layer A — Sybil-Resistant Participation (60-Second Epochs)"]
        CPU["Laptops & Desktops: Memory-hard CPU VM (CpuVm)"]
        GPU["GPUs & Servers: On-demand ZK Proving (RecursiveZkState)"]
        DAG["On-Chain Epoch Share-DAG: Direct solo payouts (top 2 shares/worker)"]
        CPU --> DAG
        GPU --> DAG
    end

    subgraph LayerB["Layer B — Compute-Elected Committee (Real-Time Settlement)"]
        DAG -->|"Difficulty-weighted lottery over recent compute"| Committee["Epoch Committee (up to 21 validators)"]
        Committee -->|"Single-owner transfers (1 network RTT)"| FastPath["Fast Path (~150–250 ms finality)"]
        Committee -->|"Shared-state contracts, new accounts & claims"| EpochSeal["Epoch Seal (deterministic batch every 60 s)"]
    end

    FastPath --> Header["Compact Epoch Header (188 bytes for light clients)"]
    EpochSeal --> Header
