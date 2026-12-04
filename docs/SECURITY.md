<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) Security Guide

**Version:** 0.5.1 (December 2026) · **Mainnet Launch:** 1 January 2027, 00:00 UTC

This guide describes how Credits protects users' funds and the network: memory safety and zero-dependency isolation across the seven repositories, post-quantum cryptography and its hardening, the threat model and tested mitigations, how to verify the code yourself, and how to report a vulnerability.

---

## 1. Memory safety and zero-dependency isolation

- **`#![forbid(unsafe_code)]` across protocol, node, gateway, UI and desktop crates.** Only four small OS-boundary modules invoke operating-system interfaces, each wrapped in a safe Rust API:
  - **`xcr-os-rng`** (`xcr-core`) reads operating-system CSPRNG entropy (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix) and aborts rather than falling back if the OS RNG fails.
  - **`xcr-gpu-sys`** (`xcr-core`) loads OpenCL on headless Linux servers via `dlopen` and falls back cleanly to CPU proving when absent.
  - **`xcr-ios`** (`xcr-org/xcr-ios`) isolates iOS UIKit, Security.framework Keychain (`BiometryCurrentSet`), and AVFoundation camera bindings (`#![deny(unsafe_code)]` everywhere else).
  - **`xcr-android`** (`xcr-org/xcr-android`) isolates Android `NativeActivity`, Hardware Keystore JNI, and NDK Camera2 bindings (`#![deny(unsafe_code)]` everywhere else).
- **Zero external dependencies on validator nodes and gateways.** All **14 crates in `xcr-core`** (`Cargo.lock` has zero `crates.io` entries) and **`xcr-gateway`** build with **zero third-party Rust crates** — including all post-quantum cryptography, zero-knowledge proofs, wire codecs, the crash-safe write-ahead log, QUIC-UDP transport, and HTTP/JSON-RPC parsing. Client apps (`xcr-ui`, `xcr-desktop`, `xcr-ios`, `xcr-android`) add only graphics, windowing, and QR-decoding crates (`egui`, `wgpu`, `winit`, `rqrr`), audited on every `cargo test` against bundled `assets/licences.txt`.
- **Cryptography, implemented in safe Rust in `xcr-core` and checked against official vectors:**

  | Primitive | Standard | Checked against |
  | :--- | :--- | :--- |
  | SHA-256 | RFC 6234 | Published test vectors |
  | SHA-3 and SHAKE | FIPS 202 | Full NIST CAVP suite, including Monte Carlo tests |
  | ML-DSA-65 | FIPS 204 | NIST ACVP key generation, signing and verification vectors |
  | ML-KEM-768 | FIPS 203 | NIST ACVP key generation, encapsulation, decapsulation and key-check vectors |
  | Rescue-Prime Optimized (RPO) | Goldilocks STARK hash | Polygon Miden published constants and test vectors |
  | X25519 & ChaCha20-Poly1305 | RFC 7748 & RFC 8439 | Official RFC test vectors |

  Edwards25519 arithmetic enforces prime-order subgroup checks (`is_prime_order()`, rejecting identity and 8-torsion points in `schnorr_verify` and `HybridKeyBundle::from_parts`). The protocol also uses stateful WOTS+ Merkle one-time guardian keys, 672-byte 64-bit Bulletproofs, and Goldilocks+RPO zero-knowledge STARKs.
- **Post-quantum signatures and release verification.**
  - **Hybrid accounts, votes & multisig:** `HybridSchnorr25519MlDsa65` requires **both** Curve25519 Schnorr and NIST ML-DSA-65 signatures to verify; Mainnet accepts only hybrid and `k`-of-`n` hybrid-multisig accounts.
  - **Safety Vault guardians:** WOTS+ one-time keys under a height-10 Merkle tree (1,024 signatures per key), persisted via `fsync`-before-sign `FileLeafStore` so leaves can never wrap or repeat.
  - **Release manifests (`XCR_UPDATE_V1` V3 & `XCR_NODE_RELEASE_V1`):** both Desktop updates and P2P Merkle-swarm node releases verify classical Curve25519 Schnorr plus post-quantum `HybridSchnorr25519MlDsa65` (`5,359` bytes) or `k`-of-`n` `HybridMultisig`, plus `32 KiB` chunk Merkle proofs and SHA-256 binary digests. See [QUANTUM_READINESS.md](QUANTUM_READINESS.md).
- **Self-custody key & memory protection.**
  - Wallet files use the two-slot `XCRENC03` / `XCRENC01` keystore (64 KiB data-dependent scratchpad + iterated SHA-256 + independent random salt, plus indistinguishable duress decoy slot).
  - Decrypted master seeds, per-network keys, guardian `pq_seed`s, desktop `DerivedIdentity` / trade-bot proxy seeds, mnemonic export stack buffers, and atomic-swap preimages (`StoredSwapSecret`) are wrapped in `ZeroizingSeed` / explicit `black_box` `Drop` zeroizers and redacted in `Debug` impls; swap secret journals and `admin.cookie` files enforce `0600` owner-only permissions on Unix.

---

## 2. Cryptographic & network hardening

- **Constant-time Curve25519 & tag checks** (`crates/xcr-crypto/src/edwards.rs`, `ct_eq_slice`). Scalar multiplication uses 4-bit windows scanned through arithmetic masks (`sel25519`) with unified point addition; MACs, handshake transcripts, CSRF tokens, and `admin.cookie` tokens compare in constant time without early exit.
- **Forward-secret, post-quantum P2P sessions** (`crates/xcr-crypto/src/aead.rs`). Peers combine quadruple-DH X25519 with **ML-KEM-768**, a 1,024-packet anti-replay sliding window, and **ChaCha20-Poly1305** AEAD.
- **Hybrid peer identity, proven both ways** (`crates/xcr-crypto/src/aead.rs`, `crates/xcr-net/src/handshake.rs`). A node's identity is its hybrid validator key. In the four-flight handshake (version 2) each side sends its key bundle and signs, with both Schnorr and ML-DSA-65, a transcript covering the version, the network, both sides' fresh keys and the ML-KEM key and ciphertext, so a signature is useless in any other handshake. There is one version and one signature format: no scheme byte, no negotiation, and the earlier handshake's packets are not parsed. A peer gets a session, and counts as authenticated, only after its proof verifies; until then it is one entry in a small, bounded table.
- **Domain separation.** Every hash, commitment, nullifier, Merkle node, and Fiat-Shamir challenge carries a length-delimited context tag (`XCR.<MODULE>.<PURPOSE>.V1`).
- **Loopback operator IPC authentication (`admin.cookie`).** Local lifecycle and seeding RPCs (`ShutdownDaemon`, `UnlockMainnetGenesis`, `UnlockGenesisWithHeaders`, `SeedNodeReleaseChunk`) require both a loopback source IP and a valid 256-bit `<data_dir>/admin.cookie` token (`NodeRpcRequest::WithAdminToken`, tag `193`), blocking unprivileged local processes or other OS users from stopping or mutating a daemon. The token is compared in constant time (`ct_eq_slice`). On Linux and macOS the cookie is written to a new file created owner-only (`0600`) in one step and renamed into place, so it is never readable by another user and never written into a file or through a link someone else prepared; a cookie found readable by others is replaced; and the per-user copy (`port-<port>.cookie`) is only written into a directory checked to be the user's own, private one. On Windows no access-control list is set: the cookie is as private as its folder, which a user's profile and `%LOCALAPPDATA%` are and a shared data folder is not.
- **Zero-dependency HTTP/1.1 & CORS isolation (`xcr-gateway`).** Binds to `127.0.0.1:8080` by default, restricts `Access-Control-Allow-Origin: *` strictly to customer checkout endpoints, requires loopback `Host` + `Sec-Fetch-Site` + `X-XCR-CSRF`/`X-XCR-Token` on wallet routes, rejects `Transfer-Encoding` (`501`) to prevent `CL.TE`/`TE.CL` request smuggling, rejects malformed/conflicting `Content-Length` (`400`) and oversized payloads (`413`) without body truncation, and escapes all `\u0000..\u001f` control characters in JSON responses.

---

## 3. Threats and mitigations

| Threat | Mitigation | Tested in |
| :--- | :--- | :--- |
| **Double spending** | Honest validators lock `(sender, nonce)` to one transaction before voting, and a quorum needs more than two thirds of weight | `xcr-consensus`, `xcr-bench-fuzz` |
| **Cross-network transaction replay** | Each wallet derives distinct keys per `chain_id` (`network_seed`, `XCR.WALLET.NETWORK_SEED.V1`), validator votes bind `chain_id`, and nodes refuse data directories from other networks or runs (`network.txt`) | `xcr-sdk`, `xcr-cli` (`per_network_keys`), `xcr-node` |
| **Eclipse or lying introducer servers** | Introducer IPs carry zero consensus privilege; nodes persist `peers.txt` and discover via Kademlia DHT, while light wallets sample across diverse `/16` subnets and cross-check balances across independent peers | `xcr-net` (`wallet_peers`, `varied_sample`), `xcr-cli` (`peer_discovery_mesh`) |
| **Spoofed Mainnet Genesis beacon** | A bare Bitcoin block hash unlocks nothing, by P2P, RPC, command-line flag or file. Epoch 0 starts only from a chain of Bitcoin headers that begins at the checkpoint pinned in the release and carries Bitcoin's real difficulty on every header (exact `nBits`, 2,016-block retarget included) | `xcr-consensus` (`btc_genesis`), `xcr-net` (`p2p`, `rpc_vault_and_legacy`), `xcr-cli` (`serverless_genesis_and_legacy_mesh`) |
| **Launch-day genesis split** (two valid proofs, two Epoch 0 seeds) | The seed comes from the lowest-height block after the checkpoint dated at or after `2027-01-01T00:00:00Z`, and only once six valid headers follow it. Unsorted Bitcoin block times and one-block races therefore give one answer; proofs with different tips or lengths select the same block; a node that has unlocked ignores later proofs. A different answer needs seven blocks mined against Bitcoin's full difficulty | `xcr-consensus` (`btc_genesis`), `xcr-node` (`genesis_unlock`) |
| **Unauthenticated catch-up sync state override** | Catch-up requires a non-empty `EpochProof` (`EdgeRelay` rejected, canonical share IDs + PoNC/ZK PoW + quorum distinct authors verified, `peer_work` bounded against inflation) and stages imports into `credit.sync_stage.wal` to verify `staged.state_merkle_root() == expected_root` before touching `credit.wal` | `xcr-node` (`mesh_node`), `xcr-storage`, `serverless_genesis_and_legacy_mesh` |
| **Forged or premature epoch seals** | After Epoch 0 a node applies a seal only with a certificate: precommits from committee members holding more than two thirds of the committee's weight, cast in a two-step vote on one seal ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2). There is no uncertified seal message and no fallback to a smaller quorum; a committee short of its quorum waits. Epoch 0 needs work from the configured number of distinct authors | `xcr-consensus` (`seal_bft`), `xcr-node` (`seal_agreement`) |
| **Contract operations run in a different order, or at a different time, on different nodes** | No node runs a contract operation when it arrives. The committee's seal for the epoch lists the operations it runs, in order, and carries one time; every node runs exactly that list at that time, and pays out what fell due by it ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.1). The list is part of the seal the committee certifies, and a member votes only for a seal whose operations it holds | `xcr-node` (`contract_ops`, `seal_agreement`) |
| **One balance spent twice: once by an instant payment and once by a contract operation** | A seal reserves each Pocket its operations take money from, with the number of payments the Pocket had made, and a node runs the operations only when its ledger stands exactly so; no operation may take money from any other Pocket. A validator that voted for a payment it has not seen applied accepts no seal that reserves the payer's Pocket, and one that accepted a seal votes for no payment from the Pockets it reserves until the epoch is sealed. Both promises are on disk before the vote goes out, so a restart cannot break them ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.2) | `xcr-node` (`payment_guards`, `contract_ops`), `xcr-storage` (`ledger`) |
| **A final payment lost by a node that could not apply it yet** | A certified payment is kept until it applies and is never dropped; nodes re-advertise the payments they hold, and a payment counts against the daily limit on the day its epoch opened by the seal's time, not the node's clock ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.3) | `xcr-node` (`mesh_node`) |
| **Cross-chain HTLC expiry race or fee-on-transfer shortchange** | `handle_claim_htlc` rejects claims once `effective_now >= expiry_unix` so expired HTLCs can only refund; `CreditAtomicSwap.sol` enforces `actualReceived >= amount` on ERC-20 locks | `xcr-node` (`contracts`), `xcr-gateway` (`CreditAtomicSwap.sol`) |
| **Synced order-book division-by-zero or supply overflow** | `decode_book_orders` rejects open orders with `price_bits_per_unit == 0` or `u64` quote overflow; `buy_from_asks` uses `checked_div`; `import_synced_state` uses `checked_add` on supply + burned | `xcr-storage`, `xcr-node` (`exchange_and_polls`) |
| **Signature forgery by a quantum computer** | Accounts, validator votes, multisig, and V3 release manifests require ML-DSA-65 alongside Curve25519 Schnorr; stealth addresses and P2P sessions use ML-KEM-768 | `xcr-crypto` (NIST vectors, hybrid tests) |
| **Impersonating a node on the network (man in the middle, replayed or downgraded handshake)** | Both peers prove a hybrid (Schnorr + ML-DSA-65) key over the full handshake transcript, bound to the handshake version and the network; no classical-only key or earlier handshake version is accepted, and a peer has no session until its proof verifies | `xcr-crypto` (`aead`), `xcr-net` (`handshake`), `xcr-cli` (`p2p_mesh_cluster`) |
| **Shielded pool inflation or compliance linkability** | Goldilocks+RPO STARKs prove ownership, Merkle membership, range, and conservation; optional `clean_origin` STARK proves non-flagged lineage without revealing sender, balance, or note graph | `xcr-stark` (`pool_tx`, `clean_origin`), `pq_pool_mesh` |
| **Wrench attack, theft, or owner incapacitation** | On-chain 24-hour Safety Vault with 1-tap hybrid/WOTS+ `VaultEmergencyCancel`, two-slot Duress PIN decoy wallet, and stealth-blinded Heartbeat Legacy Splits with 30-day live-owner veto window | `xcr-node` (`vault_and_legacy`), `xcr-desktop`, `serverless_genesis_and_legacy_mesh` |
| **Bad or tampered P2P node auto-update** | `XCR_NODE_RELEASE_V1` requires hybrid PQ signature + per-chunk Merkle proofs + subprocess `--self-check`, rolls out in `1% -> 10% -> 100%` Canary Waves, and auto-reverts to `xcr-node.prev` on double boot failure | `xcr-node` (`self_update`), `p2p_self_update_swarm` |
| **Power loss or torn WAL writes** | Every WAL frame carries a 16-byte SHA-256 MAC; torn trailing writes are truncated cleanly while unknown future-version tags fail loudly without truncation | `xcr-storage`, `multiprocess_daemon_cli` |

---

## 4. Verifying the code

```bash
# Confirm zero third-party crates in xcr-core Cargo.lock (must print nothing)
rg "source =" Cargo.lock

# Formatting, zero Clippy warnings across all targets, and full workspace + Byzantine + fuzz suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Live adversarial five-vector attack audit against a local node
cargo run --release -p xcr-cli -- attack-audit --devnet
```

**External audit status:** While every cryptographic primitive is verified against official NIST/RFC/Miden vectors and adversarial tests, an independent third-party human cryptography audit of `xcr-crypto` and `xcr-stark` has not yet been completed and is recommended as value on Mainnet grows.

---

## 5. Reporting a security issue

We welcome independent security review. If you find a potential vulnerability in the cryptography, consensus, P2P mesh, gateway, or wallets, please report it **privately** via [Report a vulnerability](https://github.com/xcr-org/xcr-core/security/advisories/new) on GitHub Security Advisories rather than in a public issue so a coordinated fix can roll out safely (see [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md)).
