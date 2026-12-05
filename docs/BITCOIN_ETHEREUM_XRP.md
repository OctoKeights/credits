<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Bitcoin, Ethereum, XRP, and Credits

> **Data Snapshot:** Late November 2026 (market and regulatory figures); Credits (`XCR`) specifications verified against `xcr-core` as of 4 December 2026.  
> **Disclaimer:** Technical architecture and regulatory analysis only; nothing in this document constitutes legal, tax, or investment advice.

This document compares **Credits (`XCR`)** against the three digital assets that define the major design archetypes in cryptocurrency: **Bitcoin** (scarce store of value), **Ethereum** (general-purpose smart-contract platform), and **XRP** (fast institutional payment rail). Sections 1–4 examine each network's architecture, where Credits improves upon it, and—just as importantly—where the incumbent holds clear advantages. Section 5 details **how Credits interoperates with all three trustlessly without becoming an exchange, broker, or custodian**.

Related documents: [Financial Regulation](FINANCIAL_REGULATION.md) · [Quantum Readiness](QUANTUM_READINESS.md) · [Coin Comparison](CRYPTO_COIN_COMPARISON.md) · [Protocol Comparison](CRYPTO_PROTOCOL_COMPARISON.md)

---

## 1. Side-by-Side Overview

| Dimension | Bitcoin (`BTC`) | Ethereum (`ETH`) | XRP (`XRP`) | Credits (`XCR`) |
| :--- | :--- | :--- | :--- | :--- |
| **Price *(late Nov 2026)*** | ~$59,000 | ~$1,650 | ~$0.94 | Pre-launch *(Mainnet: 1 Jan 2027 00:00 UTC, or earlier if readiness gates pass)* |
| **Market cap** | ~$1.18 T *(~57% dominance)* | ~$198 B *(~10%)* | ~$58 B *(~3%)* | None *(pre-launch)* |
| **Circulating supply** | 20.1 M | 122.2 M | 63.5 B | 0 at genesis; 52.56 M after Year 1 |
| **Maximum supply** | 21 M hard cap | Uncapped *(issuance offset by EIP-1559 fee burn)* | 100 B *(100% minted at genesis)* | Uncapped: 126 M after Year 10, then 2.628 M/yr tail emission minus fee burns |
| **Launch & distribution** | Fair PoW launch (2009); zero premine | 2014 public presale + foundation allocation | 100 B minted in 2012; majority allocated to Ripple Labs and founders | Fair launch; zero premine, venture allocation, or token sale |
| **Consensus** | Proof of Work (`SHA-256` ASICs) | Proof of Stake (~1 M validators; heavy liquid-staking concentration) | Federated consensus via recommended Unique Node Lists (UNLs) | Proof of Network Compute (`PoNC`) committee election + batched hybrid-signed BFT votes |
| **Time to finality** | ~60 min *(6 blocks, probabilistic)* | ~13 min *(2 epochs, economic finality)* | 3–5 s | **~150–250 ms** for payments; **≤60 s** (next epoch seal) for shared-state contracts |
| **Typical fee** | Variable: cents to several dollars | Variable on L1; cents on L2 rollups | 0.00001 XRP *(burned)* | Sub-tenth-cent target; **3 free transfers/day** |
| **Privacy** | Public ledger | Public ledger | Public ledger | Public Pockets + stealth addresses + optional STARK shielded pool *(unaudited)* |
| **Programmability** | Minimal stack script | Turing-complete VM (`EVM`) | Enshrined primitives (DEX, AMM, escrow, channels, tokens) + EVM sidechain | Enshrined contract primitives (HTLCs, channels, vaults, AMM, order book, escrows, metered cheques, milestone pledges, native tokens) |
| **Account signatures** | ECDSA & Schnorr (`secp256k1`) | ECDSA (`secp256k1`) | ECDSA or Ed25519 | Hybrid Schnorr + post-quantum `ML-DSA-65` |
| **Quantum readiness** | `BIP-360` draft (no activation date); ~7 M BTC have exposed public keys | Roadmap targets ~2029 migration | No published migration roadmap | Post-quantum hybrid accounts, consensus votes, P2P transport, and stealth addresses from genesis |
| **US regulatory posture** | Commodity; spot ETFs live since 2024 | Commodity-like; spot ETFs live since 2024 | SEC litigation concluded 2025; spot ETFs live since Nov 2025 | Fair-launch protocol rewards; zero investment contract or issuer sale *(per 2025 SEC mining guidance)* |
| **Live track record** | 17 years | 11 years | 14 years | Pre-launch *(unaudited)* |

---

## 2. Bitcoin (`BTC`)

### How It Works
Miners compete using specialised `SHA-256` ASIC hardware to produce a block roughly every 10 minutes, earning newly minted BTC plus transaction fees. Block subsidies halve every four years toward a hard cap of 21 million coins. Security rests on the immense capital and energy expenditure required to overpower honest hash rate. Everyday retail payments increasingly rely on the off-chain Lightning Network, touching the base chain only when opening or closing payment channels.

### Strengths
* **Battle-tested security & decentralisation:** The largest Proof-of-Work network in existence; rewriting deep history would cost billions of dollars in specialised hardware and electricity.
* **Unmatched monetary credibility:** An immutable 21 million cap and an institutional "digital gold" thesis understood globally.
* **Deep liquidity & market integration:** Universal exchange support, regulated spot ETFs, and widespread acceptance as prime brokerage and banking collateral.
* **Ossified governance:** Extreme resistance to protocol changes protects holders against monetary dilution or governance capture.
* **Lightning Network:** Instantaneous low-value transfers for users willing to manage or rent channel liquidity.

### Weaknesses
* **Slow, expensive base-layer settlement:** High-assurance finality takes roughly an hour, and on-chain fees spike sharply during congestion.
* **Transparent by default:** Every transaction graph and UTXO balance is permanently public and routinely deanonymised by chain-analytics firms.
* **Minimal native expressiveness:** No native token exchange, consumer safety vaults, or multi-party escrow without external layers.
* **Industrialised mining:** ASIC economics exclude ordinary consumer desktops and laptops from earning rewards directly.
* **Quantum vulnerability:** `secp256k1` keys are vulnerable to sufficiently large quantum computers. Roughly **7 million BTC**—spanning early P2PK coinbase outputs, reused addresses, and exposed Taproot keys—already have public keys visible on-chain. `BIP-360` remains an unscheduled draft and only protects active holders who manually migrate funds, leaving lost or dormant coins permanently exposed.
* **Long-term security budget:** As block subsidies asymptotically approach zero, hash-rate security must rely almost entirely on volatile fee revenue.

### Where Credits Improves (by Design)
* **Sub-second finality (~150–250 ms)** on the base layer rather
