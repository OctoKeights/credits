# Credits (`XCR`) Security Guide

**Version:** 0.4 (November 2026)

This guide describes how Credits protects users' funds and the network: memory safety and dependencies, the cryptography and its hardening, the main threats and their mitigations, how to verify the code yourself, and how to report a problem.

---

## 1. Memory safety and dependencies

- **No `unsafe` code** in any protocol, node, command-line, gateway or app crate (`#![forbid(unsafe_code)]`). The only exceptions are three small platform crates that must call the operating system:
  - **`xcr-os-rng`** reads operating-system randomness.
  - **`xcr-gpu-sys`** loads OpenCL on headless Linux servers through `dlopen`, and reports no GPU cleanly on CPU-only machines.
  - **`xcr-mobile-platform`** contains the Android and iOS entry points.
  Each exposes a safe interface to the rest of the code.
- **No external dependencies on validator servers.** The 15 core crates (`default-members`) build without any third-party crates, including all the cryptography, wire formats, the write-ahead log and the network transports. The desktop and mobile apps add a small set of graphics, windowing and QR-decoding libraries (`egui`, `wgpu`, `winit`, `rqrr` and their helpers).
- **Cryptography, all implemented in the workspace and checked against official vectors:**

  | Primitive | Standard | Checked against |
  | :--- | :--- | :--- |
  | SHA-256 | RFC 6234 | Published test vectors (for example `"abc"`) |
  | SHA-3 and SHAKE | FIPS 202 | Every NIST CAVP vector, including Monte Carlo tests |
  | ML-DSA (65 used) | FIPS 204 | NIST ACVP key generation, signing and verification vectors |
  | ML-KEM (768 used) | FIPS 203 | NIST ACVP key generation, encapsulation, decapsulation and key-check vectors |
  | Rescue-Prime Optimized | RPO, as used by Polygon Miden | Miden's published constants and test vectors |
  | X25519 | RFC 7748 | The RFC 7748 section 6.1 test vector |

  Edwards25519 arithmetic (for Schnorr) has its own unit tests. The protocol also uses hash-based WOTS+ one-time signatures, Pedersen commitments with Bulletproofs, MLSAG ring signatures and zero-knowledge STARKs.
- **Signatures and quantum resistance.**
  - **Hybrid signatures:** accounts, validators and multisig accounts use **Schnorr (edwards25519) + ML-DSA-65**, and a signature is valid only if both halves verify. These Schnorr signatures use SHA-256 challenges; they are not RFC 8032 EdDSA.
  - **Vault guardians:** they use WOTS+ one-time keys under a height-10 Merkle tree (1,024 signatures per key). These stay quantum-resistant only because each one-time key is durably reserved before use and never reused.
  - **Still classical:** the original RingCT pool and the desktop release-signing key are not quantum-safe yet. Moving release signing to hybrid multisig is planned.
  See [QUANTUM_READINESS.md](QUANTUM_READINESS.md) for the full inventory.
- **Wallet protection.**
  - Wallet files use the `XCRENC01` keystore. Its key comes from a 64 KiB data-dependent scratchpad plus 4,096 rounds of iterated SHA-256, with a random salt per wallet, and the decrypted seed is wiped from memory when no longer needed.
  - Recovery words can be split into Shamir shares.
  - Funds can be held in k-of-n multisig accounts.
  - Market makers can use trade-only restricted keys that can't withdraw.
  - Desktop updates are verified against a pinned Schnorr release key and a SHA-256 checksum (`XCR_UPDATE_V1`) before they are staged.

---

## 2. Cryptographic hardening

- **Constant-time Curve25519** (`crates/xcr-crypto/src/edwards.rs`). Scalar multiplication uses 4-bit windows, reads all 16 table entries through arithmetic masks (`sel25519`), and performs the same unified point addition for every nibble, so timing and branches don't depend on secrets.
- **Constant-time comparison** (`ct_eq_slice`). Authentication tags, handshake transcripts, update digests and point comparisons accumulate differences without exiting early.
- **Forward-secret, quantum-resistant peer sessions** (`crates/xcr-crypto/src/aead.rs`). Peers combine four X25519 exchanges (ephemeral–ephemeral, both ephemeral–static pairs and static–static) with an **ML-KEM-768** encapsulation. Validators authenticate the handshake with hybrid signatures. A 64-packet sliding window rejects replays. Session traffic is encrypted with **ChaCha20-Poly1305** (RFC 8439, `crates/xcr-crypto/src/chacha20poly1305.rs`), checked against the RFC test vectors; with 256-bit keys it keeps 128-bit security against a quantum attacker.
- **Domain separation.** Every hash, commitment, nullifier, Merkle node and Fiat–Shamir challenge is prefixed with a length-delimited context tag of the form `XCR.<MODULE>.<PURPOSE>.V1`.

---

## 3. Threats and mitigations

| Threat | Mitigation | Tested in |
| :--- | :--- | :--- |
| **Double spending** | Honest validators lock `(sender, nonce)` to one transaction before voting, and a quorum needs more than two thirds of the weight, so less than one third of Byzantine weight can't finalise a conflict | `xcr-consensus`, `xcr-bench-fuzz` |
| **Replaying a payment from another network** | Signed messages don't name the network, so the keys do: each wallet derives a separate seed for every network from its recovery words (`network_seed`, `XCR.WALLET.NETWORK_SEED.V1`). A payment signed on the practice network comes from an address that doesn't exist on mainnet, and can't be submitted there. Validator votes name the chain id themselves. A practice-network restart starts a new run, and nodes refuse data from an earlier one (`network.txt`). | `xcr-sdk` (`each_network_gets_its_own_keys_from_one_seed`), `xcr-cli` (`per_network_keys`), `xcr-node` |
| **Knocking out, watching or lying from a few servers** | No server is needed after first contact. Nodes save the peers they met and start from them; a peer counts only once its `Hello` names the same network and run. Wallets keep their own list of nodes, take only a couple from any one introducer or network range, send requests to introduced nodes rather than the built-in ones, and check balances against a node introduced by someone else, setting aside the odd one out. | `xcr-net` (`wallet_peers`, `varied_sample`), `xcr-cli` (`peer_discovery_mesh`) |
| **Forged validator votes** | Every vote is a hybrid signature checked against the committee's key bundles. Quorum certificates are verified before a transaction is treated as final. | `xcr-consensus`, mesh tests |
| **Signature forgery by a quantum computer** | Accounts, votes and multisig need the ML-DSA-65 half as well as the Schnorr half | `xcr-crypto` (NIST vectors, hybrid tests) |
| **Inflation through confidential amounts** | 64-bit Bulletproof range proofs and a homomorphic balance check | `xcr-zk` |
| **Creating money when registering an account** | A wallet's requested starting balance is never trusted. Mainnet accounts start empty, and test networks cap the faucet grant at 25 XCR, through one shared rule (`capped_starting_grant`). The standalone daemon is now a one-node mesh, so there is only one implementation to get right. | `xcr-node`, `xcr-cli attack-audit` (check 4) |
| **Issuing rewards early, or losing fees, after a restart** | The active epoch's seed and committee, the Security Endurance Pool and the fees awaiting payout are saved with a checksum after each log flush and restored on startup, so a restart neither seals an epoch early nor drops fees | `xcr-node`, daemon restart test |
| **Conflicting shared state** | The three-round BFT DAG requires at least 2f + 1 transitive support across rounds r+1 and r+2 | `xcr-consensus`, `xcr-bench-fuzz` |
| **Flooding or forging compute shares** | `EpochShareDag` re-checks every share's digest and weight, and no committee member's voting weight may exceed one third | `xcr-ponc`, `xcr-consensus` |
| **Double spending in the original shielded pool** | MLSAG ring signatures publish a unique key image per note, and Pedersen balance is enforced | `xcr-sdk`, `xcr-storage` |
| **Double spending or minting in the quantum-safe pool** | Each spend reveals a nullifier bound to the note and its position. A STARK proves ownership, membership, range and balance. The pool's public balance limits every withdrawal. | `xcr-stark` (including cheating-prover tests), `xcr-node`, mesh tests |
| **Unbounded state from finished contracts** | Expired and settled HTLCs, closed orders and finished group pledges are pruned each epoch | `xcr-storage`, `xcr-node` |
| **Phase 2 price-feed manipulation** | A quorum-weighted median price, limited to ±0.25% change per epoch | `xcr-consensus`, `xcr-bench-fuzz` |
| **Power loss or torn writes** | Every write-ahead-log record carries a 16-byte SHA-256 MAC, and an incomplete final record is discarded on startup | `xcr-storage`, `xcr-cli` |
| **Theft of large balances** | Safety Vault withdrawals wait 24 hours and can be cancelled | `xcr-types`, `xcr-desktop` |
| **Tampered updates** | HTTPS transport, a pinned release signature and a SHA-256 match before staging or launch | `xcr-sdk`, `xcr-desktop` |
| **A late-joining node missing or repeating state** | Catch-up pages carry a snapshot id, and the source keeps that snapshot pinned while the joiner pages through it. If the snapshot is gone, the joiner discards what it has and starts again from a new one. | `xcr-node`, mesh test (sync while payments finalise) |
| **A joiner forgetting spent notes** | Catch-up import writes every spent nullifier to the joiner's log, including private-pool nullifiers that have no payment record (`RecordSpentNullifiers`), then reloads the ledger from that log so memory and disk always agree | `xcr-storage` (import test with 2,100 nullifiers), pool mesh test |
| **State changes lost in transit** | Account registrations, contract operations, private-pool transactions and stealth announcements are acknowledged by each peer and sent again until they are (`GossipOutbox`) | `xcr-node`, pool mesh test |
| **A late-joining node fed false state** | **Known limitation.** A node catching up trusts the peer it syncs from. Operators should sync from a peer they trust, or compare the state root with several peers. | n/a |

---

## 4. Verifying the code

```bash
# Unit tests, fuzzing (2,500+ randomised iterations), 2-of-7 Byzantine simulations
# and multi-process network tests
cargo test --workspace

# No compiler or Clippy warnings anywhere
cargo clippy --workspace --all-targets -- -D warnings
```

**Not yet done:** the post-quantum cryptography, the STARK system, the shielded pools and the swap contract have **not been externally audited**. An independent audit is planned before mainnet value depends on them.

---

## 5. Reporting a security issue

We're grateful for independent security review. If you find a possible problem in the cryptography, consensus, networking or wallets, please send a minimal reproduction to the maintainers **privately** rather than in a public issue: use [Report a vulnerability](https://github.com/xcr-org/xcr-credits/security/advisories/new) on the repository's Security tab, which only the maintainers can see. That gives us time to prepare and release a fix for all users and node operators.
