<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# <img src="assets/brand/credits-mark.svg" width="28" height="28" align="top" alt="Credits logo" /> Credits (`XCR`)

**An open electronic currency built for sub-second payments, everyday privacy, participation from ordinary computers, and long-term security against quantum computers.**

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#design-principles">Design Principles</a> ·
  <a href="#core-workspace">Architecture (27 Crates)</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

## Overview

Credits (`XCR`, symbol `∀`) is an open-source currency protocol written in Rust. All **27 crates in this core repository**—spanning protocol rules, post-quantum cryptography, zero-knowledge proofs, storage, peer-to-peer networking, the node, wallet libraries, and the CLI—compile with **zero external Rust dependencies**.

| Property | Specification |
| :--- | :--- |
| **Ticker & symbol** | `XCR`, written `∀` ("for all") |
| **Units** | `1 XCR = 100 Chips = 1,000,000 bits` (exact integer arithmetic) |
| **Mainnet launch** | **1 January 2027 at 00:00 UTC**, or earlier once readiness gates pass (`xcr-mainnet-2027`). Public practice network `xcr-testnet-beta-2027` is live now. |
| **Initial allocation** | **None.** Zero premine, venture allocation, or token sale; every XCR is earned through network participation. |
| **Settlement** | **~150–250 ms** for standard payments and shielded-pool transfers (private by default upon pool activation, once client proof generation completes). Shared-state contract ops, new accounts, and claims settle at the **60-second** epoch seal. |
| **Fees** | Sub-cent fees after **3 free transfers per day**. Split **70%** to epoch workers, **15%** to the Security Endurance Pool, and **15%** burned. |
| **Quantum security** | Hybrid classical + post-quantum cryptography (`ML-DSA-65`, `ML-KEM-768`) across accounts, validator votes, multisig, P2P transport, and stealth addresses. |
| **Safety & licence** | `#![forbid(unsafe_code)]` in 24 of 27 crates · Zero third-party crates · Rust 2024 edition · `Apache-2.0` |

### Ecosystem Repositories

| Repository | Contents |
| :--- | :--- |
| **[`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core)** *(this repo)* | Zero-dependency core protocol, `xcr-node`, `xcr-cli`, wallet libraries (`xcr-sdk`, `xcr-wallet`), and protocol specifications (`docs/`) |
| **[`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop)** | Credits Desktop (`xcr-desktop`) for Windows and Linux *(macOS coming soon)*, plus signed release manifests |
| **[`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios)** | Credits for iPhone & iPad *(coming soon — UIKit, Keychain/Face ID, AVFoundation camera)* |
| **[`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android)** | Credits for Android *(coming soon — NativeActivity, Android Keystore JNI, NDK Camera2)* |
| **[`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui)** | Shared `#![forbid(unsafe_code)]` design system (`xcr-ui`) and mobile light-client engine (`xcr-mobile`) |
| **[`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway)** | Self-hosted merchant HTTP/JSON-RPC POS (`xcr-gateway`), browser wallet, explorer feed, and EVM HTLC contracts |
| **[`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web)** | Official websites (`xcr-credits.com`, `.org`, `.dev`, `.net`), shared design tokens, and brand kit |

---

## Design Principles

1. **Fair launch, open to ordinary computers.** There is no premine, venture allocation, or token sale. Laptops and desktops earn rewards by running a memory-hard CPU workload; GPUs and servers earn by generating proofs when transactions require proving, remaining idle otherwise. The protocol distributes rewards directly every 60 seconds—eliminating the need for mining pools.
2. **Sub-second settlement and sustainable fees.** Single-owner payments settle in one network round trip (~150–250 ms) with no public mempool to front-run. Shared-state operations (orders, pool swaps, vault withdrawals, account creation) execute in a deterministic order when the 60-second epoch seals. Transaction fees split 70% to active epoch workers, 15% to an on-chain Security Endurance Pool (disbursed smoothly over one year), and 15% permanently burned.
3. **Built-in privacy, with disclosure on the user's terms.**
   - **No backdoors:** The base layer has no freeze or blacklist keys.
   - **Confidential routing:** Payments route to one-time stealth addresses so recipients cannot be linked across transactions. Standard payments display amounts publicly while carrying a Pedersen commitment and a 672-byte Bulletproof range proof.
   - **Quantum-safe shielded pool:** Hides sender, recipient, and amount using hash-based zero-knowledge proofs (STARKs), with optional viewing keys for auditing.
   - **Selective compliance:** When a regulated merchant or institution requires assurance, wallets can attach a zero-knowledge **Proof of Innocence** (proving funds originate from a published set of clean deposits without revealing which ones) alongside an encrypted **ISO 20022** receipt—exposing neither total balance nor transaction history.
4. **Two-phase monetary stability.** Phase 1 issues XCR on a fixed, declining schedule with zero reliance on external price oracles. Once network distribution matures, Phase 2 introduces optional user-opened Reserve Vaults (minimum 200% collateralised) tracking a basket of nine everyday price categories.
5. **Self-custody and native exchange.**
   - **Self-Custody Wallet:** Separates an everyday **Spending Pocket** (with daily limits) from a **Safety Vault** (24-hour cancellable withdrawal delay). Supports encrypted keystores, Shamir backup shares, `k-of-n` multisig (`xcrmsig1_`), offline QR signing, cancellable sends, a new-recipient co-pilot shield, and a duress PIN backed by guardians who can halt forced vault withdrawals.
   - **Built-in Exchange:** Native tokens, on-chain order book, and automated liquidity pools with best-price routing; trade-only market-making keys restricted by user-set price and volume bounds; atomic swaps with Bitcoin (on-chain & Lightning) and Ethereum tokens; and 2-of-3 peer-to-peer escrows for cash trades.

---

## Quick Start

**Supported Launch Platforms:**
* **Available at launch:** Headless nodes (`xcr-node` on Linux `x86_64` and `ARM64`), Credits Desktop (Windows & Linux `x86_64`), and CLI tools (Windows & Linux).
* **Coming soon:** macOS, iOS/iPadOS, and Android (developed openly; binary releases ship once platform testing completes).

### 1. Install a Release Build

Fetch the installer from a specific [release tag](https://github.com/xcr-org/xcr-core/releases) (e.g., `v0.5.2-testnet`), inspect it, and run it. **Never pipe `main` directly into a shell**—`main` mutates on every push, whereas release tags are immutable.

**Linux (`x86_64`):**
```bash
curl --proto '=https' --tlsv1.2 -fsSLO [https://raw.githubusercontent.com/xcr-org/xcr-core/](https://raw.githubusercontent.com/xcr-org/xcr-core/)<tag>/scripts/install.sh
gh attestation verify install.sh --repo xcr-org/xcr-core   # Optional: verify GitHub provenance (requires GitHub CLI)
less install.sh                                            # Inspect the script before executing
XCR_VERSION=<tag> sh install.sh