<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Long-Term Self-Sustainability (`50–1,000 Years`)

**Status:** All **27 of 27** long-horizon resilience primitives built, tested, and verified in pure safe Rust (`v0.5.2`, `0` external dependencies) · **Last updated:** 3 December 2026 · **Mainnet launch:** 1 January 2027

This document examines what happens to Credits (`XCR`) over a **50- to 1,000-year horizon (`2077–3027 AD`)** — long after every founding developer is gone, every hardcoded IPv4 address and national currency of 2027 has disappeared, computing hardware is orders of magnitude faster, and generations of holders have passed wealth to their heirs.

It records **all 27 structural challenges** identified across the protocol, which guarantees hold from genesis, and the exact pure-Rust modules implementing each safeguard. For the language-independent mathematical specification and pinned golden re-implementation test vectors, see [FORMAL_SPECIFICATION.md](FORMAL_SPECIFICATION.md).

---

## 1. Foundational Millennial Invariants

| Invariant | Implementation | Horizon |
| :--- | :--- | :--- |
| **Fixed-point monetary supply (`Amount(u64)`)** | `u64::MAX` holds `18,446,744,073,709.551615 XCR` (`~18.44 trillion XCR`). After 1,000 years of the `5 XCR/epoch` tail (`2.628M XCR/year`), cumulative issuance is `~2.73 billion XCR` (`0.015%` of `u64::MAX`). | **~7,000,000 years** |
| **Epoch, nonce, and Unix time widths (`u64`)** | `EpochId(u64)`, `PocketState::nonce`, and 64-bit timestamps never wrap within solar-system lifetimes. | **> 500 billion years** |
| **Cumulative PoNC work (`u128`)** | Cumulative verified compute weight uses 128-bit integer arithmetic (`u128::MAX ≈ 3.4 × 10^38`). | **Millennia** |
| **Zero stake ossification** | Consensus is **Proof of Network Compute (PoNC)** with perpetual tail emission and zero coin-weighted governance. Lost coins never stall validator quorums or concentrate voting power. | **Perpetual** |
| **Zero external Rust dependencies** | All 14 crates in `xcr-core` and `xcr-gateway` compile with `0` third-party crates in `Cargo.lock` and `#![forbid(unsafe_code)]` across protocol crates. | **Zero supply-chain rot** |
| **Quantum-safe spending from Epoch 0** | Mainnet launches with mandatory hybrid `Schnorr25519 + ML-DSA-65` accounts, `ML-KEM-768` transport/stealth encryption, and hash-based `RPO-256` STARK shielded notes ([QUANTUM_READINESS.md](QUANTUM_READINESS.md)). | **Post-CRQC safe** |

---

## 2. Complete Matrix: All 27 Long-Horizon Risks & Built Implementations

| # | Domain | Long-Horizon Failure Mode | Built Implementation in `xcr-core` |
| :--- | :--- | :--- | :--- |
| **1** | PoNC Scaling | Over-mining floods (`> 512` shares) or 99.9% blackout under-mining stalls | **Built:** Fractional `Q8.8` `DynamicDifficultyController`, stateless catch-up-safe `derive_epoch_difficulty_q8`, `-1.0 bit` Dead-Man silence decay, and bounded non-blocking `try_mine_cpu_share_budget` (`crates/xcr-ponc/src/lib.rs`, `crates/xcr-node/src/mesh_node.rs`) |
| **2** | State RAM | Unbounded `spent_nullifiers` & dormant accounts in validator RAM | **Built:** `PersistentLedger::archive_pockets` / `revive_archived_pocket` (`< 1 KB` 1-RTT revival; a 20-byte stub per archived address keeps its nonce floor in hot state, so a pocket re-created before revival never restarts at nonce `0`, and revival merges balances) + `EpochNullifierArchive` sorted Merkle compaction (`crates/xcr-storage/src/archival.rs`) |
| **3** | Self-Updates | Hardcoded founder release key once founding signers pass away | **Built:** `FOUNDER_RELEASE_KEY_SUNSET_EPOCHS` (`10 yr` auto-expiry) + `ComputeAttestedRelease` (`>= 85%` PoNC compute-signed reproducible source-to-binary attestation, `crates/xcr-release/src/node_update.rs`) |
| **4** | Post-Lattice | `Address == H(bundle)` coupling & potential algebraic break of Module-LWE (`ML-DSA-65`) | **Built:** Pure-hash stateless `ForsStatelessKeypair` (`FORS-SHA256-32x8`, zero curves/lattices) + decoupled in-place `KeyRotationCert` (`crates/xcr-crypto/src/hash_sig.rs`) |
| **5** | Fee Floor | Static `min_base_fee_bits = 10` across centuries of appreciation | **Built:** `DynamicFeeController::new_elastic_1bit_floor()` stepping smoothly down to `1 bit` when utilization `< 25%` (`crates/xcr-types/src/fees.rs`) |
| **6** | Oracles | National fiat currencies (`USD`, `EUR`) dying within 50–150 years | **Built:** `EndogenousThermodynamicIndex` anchoring purchasing power strictly to verified on-chain PoNC work per `XCR` (`crates/xcr-consensus/src/reserve_vault.rs`) |
| **7** | Networking | IPv4 retirement, BGP splits, radio meshes, and lunar/Mars light delay | **Built:** `TransportLocator` (`IPv6`, overlay pubkey routes, `SubGhzLoRa`, `BleLocalMesh`, `DelayTolerantBundle`) + conservation-checked `LocalityBridgeCommit` (`crates/xcr-net/src/multi_transport.rs`) |
| **8** | ZK Soundness | Shor's algorithm breaking Curve25519 Pedersen **binding** in Proof-of-Reserves | **Built:** Elliptic-curve-free `RPO-256` Merkle customer tree + Goldilocks STARK solvency circuit (`PqSolvencyAir`, `prove_pq_solvency`, `verify_pq_solvency` in `crates/xcr-stark/src/pq_reserves.rs`) |
| **9** | Namespaces | Permanent `@name.xcr` dead-key squatting & `32,768` spent stealth resurrection | **Built:** Startup/sync spent `stealth_announcements` pruning (`mesh_node.rs`) + 5-year zero-burn `@name.xcr` proof-of-life leases (`handle_renew_digest`, `is_lease_expired` in `crates/xcr-sdk/src/onchain_names.rs` & `xcr-storage`) |
| **10** | Timekeeping | Host `SystemTime::now()` / NTP / GNSS spoofing or leap-second drift | **Built:** Monotonic compute-weighted BFT Median-Time-Past `ConsensusClock` (`crates/xcr-consensus/src/consensus_clock.rs`) |
| **11** | Governance | `> 15%` unattended `--auto-update=off` "zombie compute" blocking `85%` upgrades | **Built:** `effective_governance_weight` decaying stale protocol-version lag in governance denominators while preserving 100% of PoNC mining payouts (`crates/xcr-consensus/src/governance.rs`) |
| **12** | Committee Liveness | Elected committee members dropping mid-epoch | **By design, safety first:** an epoch is sealed only by its committee's quorum, so a committee that loses more than a third of its weight waits for members to return rather than letting anyone else seal ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2). Each seal re-elects the committee from the miners it pays, so absent members drop out at the next seal while a quorum remains |
| **13** | Divisibility | `1 bit = 10^-6 XCR` becoming too coarse for AI/IoT micro-metering | **Built:** `SubBitPayChanVoucher` (`PICO_PER_BIT = 10^6`, giving **`10^-12 XCR`** off-chain precision settling whole `bits` on L1, `crates/xcr-sdk/src/paychan.rs`) |
| **14** | Digest Width | Unversioned 256-bit `Hash32` vs future 384/512-bit hash migration | **Built:** Versioned `StateCommitment` (`V1_256`, `V2_384`, `V3_512`) binary envelopes (`crates/xcr-types/src/commitment.rs`) |
| **15** | Archaeology & Seeds | Toolchain extinction + English spelling drift & corroded steel seed plates | **Built:** Language-neutral `GF(256)` `RS(44, 36)` self-healing `century_backup` (`xcr-sdk`, `xcr-cli`) + printable mathematical [FORMAL_SPECIFICATION.md](FORMAL_SPECIFICATION.md) & golden vector suite (`crates/xcr-cli/tests/canonical_century_vectors.rs`) |
| **16** | Supply Deflation | `15%` fee burn exceeding `5 XCR/epoch` tail above `33.33 XCR/min` in fees | **Built:** `FeeSplit::compute_with_supply_guard` recycling the `15%` burn slice into `SecurityEndurancePool` below `supply_floor` (`crates/xcr-types/src/fees.rs`) |
| **17** | Shielded Pool | `2^32` (`4.29B`) `NoteTree` leaf limit & `ML-KEM-768` scan cost | **Built:** `MultiEraNoteForest` (`2^64` notes via automatic era rollover) + 1-byte `note_view_tag` skipping `99.6%` of decryptions (`crates/xcr-stark/src/pool.rs`) |
| **18** | Seed Grinding | Last-millisecond `tip_ids(4)` withholding to bias `next_epoch_seed` | **Built:** Checkpointed sequential-delay `VdfSeedProof` bound to outgoing `QuorumCertificate` + sorted Share-DAG root (`crates/xcr-consensus/src/consensus_clock.rs`) |
| **19** | Inheritance | `5-year` max inactivity cap & pre-deceased heir black-hole payouts | **Built:** `25-year` (`13,140,000` epoch) `MAINNET_GENERATIONAL` horizon (`rules.rs`) + `CascadingEstateEscrow` redistributing unclaimed shares pro-rata to surviving heirs (`crates/xcr-storage/src/legacy_splits.rs`) |
| **20** | Guardian Keys | Stateful `1,024`-leaf `WOTS+` guardian exhaustion & disk-counter bricking | **Built:** Stateless post-quantum `StatelessGuardianKey` (`HybridSchnorr25519MlDsa65`) accepted by `verify_guardian_authorization` (`crates/xcr-sdk/src/guardian_keys.rs`) |
| **21** | Work Balance | Datacenter `RecursiveZkState` provers crowding `CpuVm` laptops out of committees | **Built:** `max_zk_work_share_bps = 3_000` (`<= 30%` ZK cap, guaranteeing `CpuVm >= 70%`) + baseline-relative `canonical_cpu_share_weight_at_q8` lifting `z.min(36)` (`crates/xcr-ponc/src/lib.rs`) |
| **22** | WAL Bit-Rot | Silent SSD/NVMe cosmic-ray bit flips corrupting `credit.wal` over decades | **Built:** Automatic `GF(256)` RAID-6 (`P + Q`) `4 KiB` sector scrub sidecar (`credit.wal.parity`) written on `compact_checkpoint()` and self-healed on `PersistentLedger::open()` (`crates/xcr-storage/src/wal_scrub.rs`) |
| **23** | Key Bundles | Immortal `2 KiB` `HybridKeyBundle` entries (`~20 TB` at 10B accounts) | **Built:** `archive_pockets(.., evict_key_bundles = true)` + `revive_archived_pocket(.., Some(bundle))` evicting and statelessly restoring `HybridKeyBundle`s alongside dormant pockets (`crates/xcr-storage/src/archival.rs`) |
| **24** | Basket Drift | Frozen 2027 household consumption shares in Phase-2 `BasketObservation` | **Built:** `BasketWeights::step_glidepath_towards` enforcing `<= 1 bps/day` sum-preserving pillar transitions (`crates/xcr-consensus/src/reserve_vault.rs`) |
| **25** | Daily-Limit Trap | Historical `PocketState::daily_limit` smaller than future `base_fee` bricking account | **Built:** `PocketState::rescue_to_own_vault` bypassing stale `daily_limit` for same-owner `Savings Vault` sweeps (`crates/xcr-types/src/accounts.rs`) |
| **26** | Splinternet | Multi-week continental partition wiping losing-side local commerce on sync | **Built:** `PartitionModeController` (`xcr-net`) + state-based CRDT `merge_partitioned_allowances` proving `merge(A, B) == merge(B, A)` with zero chain reorgs (`crates/xcr-storage/src/offline_allowances.rs`) |
| **27** | RNG / VM Replay | Cloud VM snapshot restore or fault glitch inducing nonce reuse | **Built:** Dual-hedged `schnorr_sign_hedged` + hedged `ML-DSA-65` randomness in `HybridSecret::sign` and `Keypair::sign` (`crates/xcr-crypto/src/{edwards,hybrid,lib}.rs`) |

---

## 3. Activation Discipline Across Networks

To keep live `TestnetBeta` (`xcr-testnet-beta-2027`) validators 100% wire- and state-compatible without requiring a practice-network reset while arming `Mainnet` (`xcr-mainnet-2027`) ahead of **1 January 2027**:

1. **Active from Epoch 0 on Mainnet (`MAINNET_TABLE` in `crates/xcr-consensus/src/rules.rs`):**
   * `dynamic_ponc_difficulty: true` (`Q8.8` share-density scaling + Dead-Man silence decay)
   * `max_zk_work_share_bps: 3_000` (`>= 70%` CPU weight guarantee)
   * `legacy_window: LegacyWindowRules::MAINNET_GENERATIONAL` (`25-year` cold-storage horizon)
   * Node-side protections (non-blocking mining, spent stealth pruning, hedged signing, RAID-6 WAL parity scrub, `CenturyBackup` CLI/SDK, `StatelessGuardianKey`, `SubBitPayChanVoucher`, and `PqSolvencyProof`) require zero incompatible wire changes and work immediately across all networks.
2. **Scheduled Post-Genesis Wire Extensions (`docs/UPGRADES.md` §3):**
   * Consensus-state activation of `@name.xcr` lease expiry, epoch-checkpointed dormant-pocket archive sweeps, `KeyRotationCert` WAL tags, `MultiEraNoteForest` rollovers, and `StateCommitment::V2_384`/`V3_512` activates cleanly through standard `85%` compute-signalled `RuleSchedule` entries when needed.
