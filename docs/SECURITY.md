<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) security guide

**Applies to:** `core-0.5.5` (December 2026) · **Mainnet launch:** 1 January 2027, 00:00 UTC, or earlier if the network is ready

This guide describes how Credits protects users' funds and the network: memory safety and dependency isolation across the seven repositories, post-quantum cryptography and its hardening, the threats considered and the mitigations tested, the known limitations, how to verify the code yourself, and how to report a vulnerability.

No independent third-party audit has been completed (§4). The protections below are those the code implements and its tests exercise; they are not guarantees.

---

## 1. Memory safety and zero-dependency isolation

- **`unsafe` code is forbidden across the protocol, node, gateway, UI and desktop crates** (`unsafe_code = "forbid"` in each workspace's lints). Four crates call operating-system interfaces directly, each behind a safe Rust API:
  - **`xcr-os-rng`** (`xcr-core`) reads randomness from the operating system (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix). If that fails it stops; it has no fallback source.
  - **`xcr-gpu-sys`** (`xcr-core`) loads OpenCL on headless Linux servers via `dlopen` and falls back to CPU proving when it is absent.
  - **`xcr-ios`** (`xcr-org/xcr-ios`) isolates iOS UIKit, Security.framework Keychain (`BiometryCurrentSet`), and AVFoundation camera bindings (`unsafe_code = "deny"`, with scoped exceptions at those bindings).
  - **`xcr-android`** (`xcr-org/xcr-android`) isolates Android `NativeActivity`, Hardware Keystore JNI, and NDK Camera2 bindings (`unsafe_code = "deny"`, with scoped exceptions at those bindings).
- **No external dependencies in the node or the gateway.** All 23 crates in `xcr-core` (its `Cargo.lock` has no external entry) and `xcr-gateway` build without third-party Rust crates. That includes the post-quantum cryptography, the zero-knowledge proofs, the wire codecs, the write-ahead log, the encrypted UDP transport, and HTTP and JSON-RPC parsing. The client apps (`xcr-ui`, `xcr-desktop`, `xcr-ios`, `xcr-android`) add graphics, windowing and QR-decoding crates (`egui`, `wgpu`, `winit`, `rqrr`). A test in the mobile crates checks the bundled licence notices (`assets/licences.txt`) against `Cargo.lock` on every `cargo test`.
- **Cryptography, implemented in safe Rust in `xcr-core` and checked against official vectors:**

  | Primitive | Standard | Checked against |
  | :--- | :--- | :--- |
  | SHA-256 | RFC 6234 | Published test vectors |
  | SHA-3 and SHAKE | FIPS 202 | Full NIST CAVP suite, including Monte Carlo tests |
  | ML-DSA-65 | FIPS 204 | NIST ACVP key generation, signing and verification vectors |
  | ML-KEM-768 | FIPS 203 | NIST ACVP key generation, encapsulation, decapsulation and key-check vectors |
  | Rescue-Prime Optimized (RPO) | Goldilocks STARK hash | Polygon Miden published constants and test vectors |
  | X25519 & ChaCha20-Poly1305 | RFC 7748 & RFC 8439 | Official RFC test vectors |

  Edwards25519 verification rejects the identity and points outside the prime-order subgroup (`is_prime_order()` in `HybridKeyBundle::from_parts`, and the checks in `schnorr_verify`). The protocol also uses stateful WOTS+ Merkle one-time guardian keys, 672-byte 64-bit Bulletproofs, and Goldilocks+RPO zero-knowledge STARKs.
- **Post-quantum signatures and release verification.**
  - **Hybrid accounts, votes and multisig:** `HybridSchnorr25519MlDsa65` requires **both** the Curve25519 Schnorr signature and the ML-DSA-65 signature to verify. Mainnet accepts only hybrid accounts and `k`-of-`n` multisig accounts of hybrid keys (`hybrid_accounts_only`).
  - **Safety Vault guardians:** WOTS+ one-time keys under a height-10 Merkle tree (1,024 signatures per key). `FileLeafStore` writes the next leaf number to disk, with `fsync`, before it hands a leaf out, so a leaf is not used twice after a crash.
  - **Release manifests (`XCR_UPDATE_V1` and `XCR_NODE_RELEASE_V1`):** a desktop update and a node release are accepted only with a classical Curve25519 Schnorr signature **and** a quantum-safe signature under the pinned release key (one `HybridSchnorr25519MlDsa65` key, or a `k`-of-`n` `HybridMultisig`). Node releases also carry a Merkle proof for each `32 KiB` chunk and a SHA-256 digest of the binary. The quantum-safe release key is not pinned yet (`OFFICIAL_RELEASE_AUTHORITY_KEY_HEX` is a placeholder), so no release verifies under the official authority today; see §3, known limitations, and [QUANTUM_READINESS.md](QUANTUM_READINESS.md).
- **Key and memory protection for self-custody.**
  - Wallet files use the two-slot `XCRENC06` keystore: each slot's key is Argon2id (RFC 9106, implemented in `xcr-crypto` and checked against the RFC vectors) of its passphrase under its own random salt, at the cost named in the header (64 MiB, 3 passes, 1 lane for new files), and the slot is sealed with ChaCha20-Poly1305 with the header as associated data. The second slot holds random bytes or a duress decoy wallet. Older `XCRENC01`-`XCRENC04` files (a home-made scratchpad KDF that is not memory-hard in practice) still open and are written again as `XCRENC06` when unlocked; one with a decoy moves when its duress PIN is set again. The format is in `crates/xcr-sdk/src/keystore.rs` and `duress.rs`.
  - Decrypted master seeds, per-network keys, guardian `pq_seed`s, desktop `DerivedIdentity` / trade-bot proxy seeds, mnemonic export stack buffers, and atomic-swap preimages (`StoredSwapSecret`) are wrapped in `ZeroizingSeed` / explicit `black_box` `Drop` zeroizers and redacted in `Debug` impls; swap secret journals and `admin.cookie` files are owner-only (`0600`) on Unix. Windows is covered in §2.

---

## 2. Cryptographic and network hardening

- **Constant-time Curve25519 and tag checks** (`crates/xcr-crypto/src/edwards.rs`, `x25519.rs`, `ct.rs`). Secret-scalar multiplication selects table entries with arithmetic masks (`select_niels_ct`, `sel25519`). MACs, handshake transcripts, CSRF tokens and `admin.cookie` tokens are compared without early exit (`ct_eq_slice`).
- **Forward-secret, post-quantum P2P sessions** (`crates/xcr-crypto/src/aead.rs`). Peers combine X25519 key agreement with **ML-KEM-768**, encrypt with **ChaCha20-Poly1305**, refuse replays with a 1,024-packet sliding window, and ratchet their keys every 2^20 packets.
- **Hybrid peer identity, proven both ways** (`crates/xcr-crypto/src/aead.rs`, `crates/xcr-net/src/handshake.rs`). A node's identity is its hybrid validator key. In the four-flight handshake (version 2) each side sends its key bundle and signs, with both Schnorr and ML-DSA-65, a transcript covering the version, the network, both sides' fresh keys and the ML-KEM key and ciphertext, so a signature is useless in any other handshake. There is one version and one signature format: no scheme byte, no negotiation, and the earlier handshake's packets are not parsed. A peer gets a session, and counts as authenticated, only after its proof verifies; until then it is one entry in a small, bounded table.
- **Domain separation.** Every hash, commitment, nullifier, Merkle node, and Fiat-Shamir challenge carries a length-delimited context tag (`XCR.<MODULE>.<PURPOSE>.V<n>`).
- **Loopback operator IPC authentication (`admin.cookie`).** Local lifecycle and seeding RPCs (`ShutdownDaemon`, `UnlockMainnetGenesis`, `UnlockGenesisWithHeaders`, `SeedNodeReleaseChunk`) require both a loopback source IP and a valid 256-bit `<data_dir>/admin.cookie` token (`NodeRpcRequest::WithAdminToken`, tag `193`), so that another local user or process without the token cannot stop or change a node. The token is compared in constant time (`ct_eq_slice`). On Linux and macOS the cookie is written to a new file created owner-only (`0600`) in one step and renamed into place, so it is never readable by another user and never written into a file or through a link someone else prepared; a cookie found readable by others is replaced; and the per-user copy (`port-<port>.cookie`) is only written into a directory checked to be the user's own, private one. On Windows no access-control list is set: the cookie is as private as its folder, which a user's profile and `%LOCALAPPDATA%` are and a shared data folder is not.
- **HTTP/1.1 and CORS isolation (`xcr-gateway`).** The gateway binds to `127.0.0.1:8080` by default, sends `Access-Control-Allow-Origin: *` only on its public endpoints, requires loopback `Host` + `Sec-Fetch-Site` + `X-XCR-CSRF`/`X-XCR-Token` on wallet routes, rejects `Transfer-Encoding` (`501`) to prevent `CL.TE`/`TE.CL` request smuggling, rejects malformed/conflicting `Content-Length` (`400`) and oversized payloads (`413`) without truncating a body, and escapes all `\u0000..\u001f` control characters in JSON responses.

---

## 3. Threats and mitigations

| Threat | Mitigation | Tested in |
| :--- | :--- | :--- |
| **Double spending** | Honest validators lock `(sender, nonce)` to one transaction before voting, and a quorum needs more than two thirds of weight | `xcr-consensus`, `xcr-bench-fuzz` |
| **Cross-network transaction replay** | Every signed digest and signed id (payments, committee votes, every contract operation, cheques, vouchers, key rotations, ownership proofs) is hashed with the network's `ChainDomain`, its `chain_id` and the genesis hash of its current run (`chain_domain_hash`, `FORMAL_SPECIFICATION.md` §2.1), so a signature made for another network, or for an earlier run of the same network, never verifies; there is no digest form without the network. Each wallet also derives distinct keys per `chain_id` (`network_seed`, `XCR.WALLET.NETWORK_SEED.V1`), and nodes refuse data directories from other networks or runs (`network.txt`) | `xcr-types` (`ChainDomain`), `xcr-consensus` (`signing_digest`), `xcr-contracts`, `xcr-sdk` (`signing_digest_vectors`), `xcr-cli` (`per_network_keys`), `xcr-node` |
| **Eclipse or lying introducer servers** | Introducer IPs carry zero consensus privilege; nodes persist `peers.txt` and discover via Kademlia DHT (at most 2 public peers per `/16` or `/32` in a bucket); each node also keeps up to 4 anchors (`anchors.txt`: long-standing peers it dialled itself, one per network range, with the identity each proved), dials them first after a restart and never evicts them for newcomers; light wallets sample across diverse `/16` subnets and cross-check balances across independent peers | `xcr-net` (`wallet_peers`, `varied_sample`, `set_peer_protected`), `xcr-node` (`mesh_node::anchors`), `xcr-cli` (`peer_discovery_mesh`) |
| **Spoofed Mainnet genesis beacon** | A bare Bitcoin block hash unlocks nothing, by P2P, RPC, command-line flag or file. Epoch 0 starts only from a chain of Bitcoin headers that begins at the checkpoint pinned in the release and carries Bitcoin's real difficulty on every header (exact `nBits`, 2,016-block retarget included). The checkpoint is not pinned yet, so today every proof is refused | `xcr-consensus` (`btc_genesis`), `xcr-net` (`p2p`, `rpc_vault_and_legacy`), `xcr-cli` (`serverless_genesis_and_legacy_mesh`) |
| **Launch-day genesis split** (two valid proofs, two Epoch 0 seeds) | The seed comes from the lowest-height block after the checkpoint dated at or after the genesis time (`MAINNET_GENESIS_UNIX`), and only once six valid headers follow it. Unsorted Bitcoin block times and one-block races therefore give one answer; proofs with different tips or lengths select the same block; a node that has unlocked ignores later proofs. A different answer needs seven blocks mined against Bitcoin's full difficulty | `xcr-consensus` (`btc_genesis`), `xcr-node` (`genesis_unlock`) |
| **Catch-up sync used to overwrite a node's state, epoch or committee** | A snapshot is adopted only through a chain of certified seals from a point the node trusts (its own latest certified seal, or Epoch 0): every seal must follow the one before it and carry a certificate from the committee the seal before it elected, so trust passes from committee to committee and never comes from the peer. The snapshot is first imported into `credit.sync_stage.wal`, and `credit.wal` is touched only if precommits of the next seal's certificate holding more than a third of the committee's weight name the staged state root. Claimed work counts for nothing: there is no "more work wins" and no uncertified share or committee member in a snapshot ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.3) | `xcr-kernel` (`seal_chain`), `xcr-node` (`mesh_node/sync_handlers`, `mesh_node/seal_chain_store`), `xcr-storage`, `xcr-cli` (`p2p_mesh_cluster`) |
| **Forged or premature epoch seals** | After Epoch 0 a node applies a seal only with a certificate: precommits from committee members holding more than two thirds of the committee's weight, cast in a two-step vote on one seal ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2). There is no uncertified seal message and no fallback to a smaller quorum; a committee short of its quorum waits. Epoch 0 needs work from the configured number of distinct authors | `xcr-consensus` (`seal_bft`), `xcr-node` (`mesh_node/seal_agreement`) |
| **Contract operations run in a different order, or at a different time, on different nodes** | No node runs a contract operation when it arrives. The committee's seal for the epoch lists the operations it runs, in order, and carries one time; every node runs exactly that list at that time, and pays out what fell due by it ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.1). The list is part of the seal the committee certifies, and a member votes only for a seal whose operations it holds | `xcr-node` (`mesh_node/contract_ops`, `mesh_node/seal_agreement`) |
| **One balance spent twice: once by an instant payment and once by a contract operation** | A seal reserves each Pocket its operations take money from, with the number of payments the Pocket had made, and a node runs the operations only when its ledger stands exactly so; no operation may take money from any other Pocket. A validator that voted for a payment it has not seen applied accepts no seal that reserves the payer's Pocket, and one that accepted a seal votes for no payment from the Pockets it reserves until the epoch is sealed. Both promises are on disk before the vote goes out, so a restart cannot break them ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.2) | `xcr-node` (`mesh_node/payment_guards`, `mesh_node/contract_ops`), `xcr-storage` (`ledger`) |
| **A final payment lost by a node that could not apply it yet** | A certified payment is kept until it applies and is never dropped; nodes re-advertise the payments they hold, and a payment counts against the daily limit on the day its epoch opened by the seal's time, not the node's clock ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.3) | `xcr-node` (`mesh_node`) |
| **Someone else opening a Pocket, or choosing its daily limit** | A Pocket is opened only by a registration signed by its own key over the address, the daily limit, the starting grant and the network, or by its owner's own signed claim of money into it, which opens it with the protocol's one default limit ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.4) | `xcr-contracts` (`pocket_registration`), `xcr-node` (`account_ops`) |
| **A stolen key draining a Pocket through contract operations** | The daily limit caps every spend, not only payments: the ledger charges each contract record that lowers a Pocket's balance to its daily spend on the seal's day and refuses one over the limit, whichever handler wrote it ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.4). Only a move into the owner's own Safety Vault is exempt | `xcr-storage` (`pocket_spending`), `xcr-node` (`mesh_node/seal_clock_tests`) |
| **Nodes disagreeing on a daily limit or an inheritance plan because their clocks differ** | Operations are charged to the seal's day and show their owner alive at the seal's epoch, from the `OpenSeal` record; a payment shows its sender alive at its certified epoch, carried in its record. No node's clock or progress enters the ledger | `xcr-storage` (`pocket_spending`, `legacy_splits`), `xcr-node` (`mesh_node/seal_clock_tests`) |
| **Fees created or lost between charging and settlement** | A fee's burn is taken in the record that charges it; its unburned part is counted through one function (`add_unsettled_fee`) and the seal pays out exactly that, burning nothing more (`settle_epoch_unburned`). In debug builds every contract operation checks that ledger money, burns and unsettled fees sum the same before and after it, and a refused operation's fee is taken back | `xcr-types` (`FeeSplit::settle_unburned`), `xcr-ponc` (`epoch_dag`), `xcr-node` (`conserving`, `mesh_node/fee_conservation_tests`) |
| **Fee-free transfers farmed from empty Pockets** | A free transfer must leave at least 1 XCR in the sending Pocket, measured after the transfer | `xcr-node` (`pools_and_onboarding`) |
| **Cross-chain HTLC expiry race or fee-on-transfer shortchange** | `handle_claim_htlc` refuses a claim once the seal's time has reached `expiry_unix`, so an expired HTLC can only be refunded; `CreditAtomicSwap.sol` enforces `actualReceived >= amount` on ERC-20 locks | `xcr-node` (`contracts/htlc`), `xcr-gateway` (`CreditAtomicSwap.sol`) |
| **Synced order book with a zero price, or a supply overflow** | The stored-order decoder refuses an open order with `price_bits_per_unit == 0` or a quote that overflows `u64` (`crates/xcr-storage/src/wal_structs.rs`); `buy_from_asks` uses `checked_div`; `import_synced_state` uses `checked_add` on supply plus burned | `xcr-storage`, `xcr-node` (`exchange_and_polls`) |
| **Signature forgery by a quantum computer** | Accounts, validator votes, multisig and release manifests require ML-DSA-65 alongside Curve25519 Schnorr; stealth addresses and P2P sessions use ML-KEM-768 | `xcr-crypto` (NIST vectors, hybrid tests) |
| **Impersonating a node on the network (man in the middle, replayed or downgraded handshake)** | Both peers prove a hybrid (Schnorr + ML-DSA-65) key over the full handshake transcript, bound to the handshake version and the network; no classical-only key or earlier handshake version is accepted, and a peer has no session until its proof verifies | `xcr-crypto` (`aead`), `xcr-net` (`handshake`), `xcr-cli` (`p2p_mesh_cluster`) |
| **Shielded pool inflation or compliance linkability** | Goldilocks+RPO STARKs prove ownership, Merkle membership, range, and conservation; optional `clean_origin` STARK proves non-flagged lineage without revealing sender, balance, or note graph | `xcr-stark` (`pool_tx`, `clean_origin`), `xcr-cli` (`pq_pool_mesh`) |
| **Wrench attack, theft, or owner incapacitation** | On-chain 24-hour Safety Vault with 1-tap hybrid/WOTS+ `VaultEmergencyCancel`, two-slot Duress PIN decoy wallet, and stealth-blinded Heartbeat Legacy Splits with 30-day live-owner veto window | `xcr-node` (`vault_and_legacy`), `xcr-desktop`, `xcr-cli` (`serverless_genesis_and_legacy_mesh`) |
| **Bad or tampered node update over P2P** | An `XCR_NODE_RELEASE_V1` release needs the classical and the quantum-safe signature under the pinned authority, a Merkle proof for each chunk, and a `--self-check` in a separate process that reports the build number the manifest names. It installs in waves (1%, 9%, 90%), and a build that fails to start twice is replaced by `xcr-node.prev`. A mistyped `--auto-update` value stops the node instead of leaving it on the default | `xcr-node` (`self_update`), `xcr-cli` (`p2p_self_update_swarm`) |
| **Power loss or torn WAL writes** | Every WAL frame carries a 16-byte check value (the first 16 bytes of a domain-separated SHA-256 of the frame). A torn write at the end of the log is cut off; an intact frame with a tag this build doesn't know stops the node with an error and is never cut off | `xcr-storage`, `xcr-cli` (`multiprocess_daemon_cli`) |

### Known limitations

These are open at `core-0.5.5`. None of them is solved by a mitigation above.

- **No external audit.** No independent third party has audited the cryptography, the consensus code or the wallets (§4).
- **The release key is not pinned.** `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX` is a placeholder, so no signed release verifies under the official authority and the readiness test `official_release_authority_is_pinned` fails. Until it is pinned, node and desktop updates cannot use the signed path ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §5).
- **The Mainnet Bitcoin checkpoint is not pinned.** `MAINNET_BTC_GENESIS_CHECKPOINT` is `None`, so no build can unlock Mainnet and the readiness test `mainnet_bitcoin_genesis_checkpoint_is_pinned` fails. It is pinned in the launch release, together with the genesis time.
- **Installer scripts check a checksum, not a signature.** `scripts/install.sh`, `scripts/install.ps1` and `scripts/redeploy-testnet-node.sh` compare a download with the SHA-256 file in the same GitHub release. Anyone who can change the release can change both files. Node archives carry no build attestation; desktop binaries do.
- **A brand-new node trusts the Epoch 0 seal it is shown.** Every later seal is checked against certificates, but Epoch 0's seal is valid by work alone, so a node with no data relies on its peers for which Epoch 0 is real until a genesis seal is pinned in the release. Each snapshot also carries the whole chain of seals from Epoch 0, which grows by about one header and certificate an epoch ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.3).
- **`admin.cookie` on Windows.** No access-control list is set, so the token is only as private as its folder (§2).
- **A payment sent in the last moments of an epoch.** The argument that a payment and a contract operation never take the same money assumes that consecutive committees share honest members holding more than a third of the weight ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.2).
- **Liveness depends on the committee.** A committee that loses more than a third of its weight seals nothing until members return; there is no fallback ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2).
- **Signalled upgrades are not ready for use.** The signalling tally is kept in memory and is not rebuilt after a restart ([UPGRADES.md](UPGRADES.md) §9).
- **Key rotation is not available.** An account cannot change its key today; the ledger only reserves room for it ([KEY_ROTATION_PLAN.md](KEY_ROTATION_PLAN.md)).

---

## 4. Verifying the code

```bash
# Confirm that xcr-core's Cargo.lock names no external crate (must print nothing)
rg "source =" Cargo.lock

# Formatting, Clippy with warnings as errors, and the full workspace test suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Attack audit against a local devnet node
cargo run --release -p xcr-cli -- attack-audit --devnet
```

`cargo test --workspace` is expected to pass in full. The two Mainnet readiness tests, `mainnet_bitcoin_genesis_checkpoint_is_pinned` and `official_release_authority_is_pinned`, are marked `#[ignore]` and fail until the values they check are pinned (§3, known limitations). CI runs them on every push as a warning, and `release.yml` runs them before any Mainnet release ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §5).

**External audit status.** The cryptographic primitives are checked against the published NIST, RFC and Miden test vectors listed in §1. No independent third-party audit of `xcr-crypto`, `xcr-stark` or the consensus code has been completed. One is recommended before Mainnet carries significant value.

---

## 5. Reporting a security issue

We welcome independent security review. If you find a potential vulnerability in the cryptography, consensus, P2P mesh, gateway or wallets, please report it **privately** through [Report a vulnerability](https://github.com/xcr-org/xcr-core/security/advisories/new) on GitHub Security Advisories, not in a public issue, so that a coordinated fix can roll out safely (see [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §4). [GOVERNANCE.md](GOVERNANCE.md) §9 describes how a report is handled, from a private fix to public disclosure.
