<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Long-term self-sustainability (50 to 1,000 years)

**Applies to:** `core-0.5.5` · **Last updated:** 4 December 2026 · **Mainnet launch:** 1 January 2027, 00:00 UTC, or earlier if the network is ready

This document considers what happens to Credits (`XCR`) over 50 to 1,000 years after launch: after the founding developers are gone, today's networks and national currencies have changed or disappeared, computers are far faster, and holders have passed their wealth on to heirs.

It lists 27 long-horizon risks found across the protocol and, for each, the safeguard written for it, where that code lives, and whether a node uses it today. Many safeguards are written and tested as library code in `xcr-core` but are not yet called by the node; they are marked **Library only** and would need a release (and, where they change consensus, a signalled upgrade) before they protect anyone. For the language-independent specification and pinned test vectors, see [FORMAL_SPECIFICATION.md](FORMAL_SPECIFICATION.md).

**Status terms used below.** Each safeguard is also an entry in the claims ledger ([CLAIMS.md](CLAIMS.md)), which names the tests that prove the active ones; a safeguard is listed as active only when a test proves it ([TESTING.md](TESTING.md)).

- **Active:** the node, wallet or command-line tool uses it today.
- **Partly active:** one part is active and another is library only, planned or reserved, as stated.
- **Library only:** written and unit-tested in `xcr-core`; nothing in `xcr-node`, `xcr-wallet` or `xcr-cli` calls it.
- **Planned:** the design is agreed and specified; the code is not written yet.
- **Reserved:** room is kept in the data formats; the feature is not available.
- **By design:** a property of the consensus rules rather than a separate mechanism.

---

## 1. Foundational invariants

| Invariant | Implementation | Horizon |
| :--- | :--- | :--- |
| **Fixed-point monetary supply (`Amount(u64)`)** | `u64::MAX` bits is `18,446,744,073,709.551615 XCR` (about 18.44 trillion XCR). After 1,000 years of the 5 XCR-per-epoch tail (2.628 M XCR a year), cumulative issuance is about 2.73 billion XCR, 0.015% of that limit. | About 7,000,000 years |
| **Epoch, nonce and Unix time widths (`u64`)** | `EpochId(u64)`, `PocketState::nonce` and 64-bit timestamps do not wrap on any practical horizon. | More than 500 billion years |
| **Rule-schedule tallies (`u128`)** | Signalling weight in `RuleSchedule` is added up in 128-bit integers (`u128::MAX` is about 3.4 × 10^38). | Millennia |
| **No coin-weighted control** | Consensus is Proof of Network Compute (PoNC) with a perpetual tail emission. Mainnet has no coin-weighted voting on parameters ([UPGRADES.md](UPGRADES.md) §6), so lost coins neither stall committees nor concentrate control. | Perpetual |
| **No external Rust dependencies** | All 24 crates in `xcr-core`, and `xcr-gateway`, build with no third-party crates in `Cargo.lock`. The workspace sets `unsafe_code = "forbid"`; only `xcr-os-rng` and `xcr-gpu-sys` opt out, to call the operating system, and `xcr-secrets` denies it except in one Windows access-control module. | No supply-chain decay from third-party crates |
| **Quantum-safe accounts from Epoch 0** | Mainnet accepts only hybrid `Schnorr25519 + ML-DSA-65` accounts (`hybrid_accounts_only`), uses `ML-KEM-768` for transport and stealth encryption, and proves shielded notes with hash-based `RPO-256` STARKs ([QUANTUM_READINESS.md](QUANTUM_READINESS.md)). | Designed to stay safe after large quantum computers exist |

---

## 2. The 27 long-horizon risks and their safeguards

| # | Domain | Long-horizon failure mode | Safeguard in `xcr-core` | Status |
| :--- | :--- | :--- | :--- | :--- |
| **1** | PoNC scaling | Too many shares (more than the 512 a seal holds), or a near-total loss of miners stalling epochs | Each epoch's minimum difficulty is derived from the previous seal (`derive_epoch_difficulty_q8`, `crates/xcr-kernel/src/epoch.rs`), lowered by one bit per silent interval down to three bits (`crates/xcr-node/src/mesh_node/mine_and_vote.rs`), with a bounded non-blocking miner (`try_mine_cpu_share_budget`, `crates/xcr-ponc/src/share.rs`). The stateful `DynamicDifficultyController` (`crates/xcr-ponc/src/difficulty.rs`) is not used by the node | **Active** on Mainnet (`dynamic_ponc_difficulty`) ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §6) |
| **2** | State size | Unbounded spent nullifiers and dormant accounts in validator memory | `PersistentLedger::archive_pockets` and `revive_archived_pocket` (a 20-byte stub keeps each archived address's nonce floor, and revival merges balances) and `EpochNullifierArchive` (`crates/xcr-storage/src/archival.rs`). The ledger and its write-ahead log support archived Pockets, but no node process archives any | **Library only** |
| **3** | Self-updates | A single founder release key outliving its holders | `FOUNDER_RELEASE_KEY_SUNSET_EPOCHS` (10 years) and `ComputeAttestedRelease` (85% compute-signed reproducible build) in `verify_release_authority_at_epoch` (`crates/xcr-release/src/node_update.rs`). The node updater checks manifests against the configured release authority only | **Library only** |
| **4** | Post-lattice signatures | `Address == H(key bundle)` coupling, and a possible break of Module-LWE (`ML-DSA-65`) | Hash-only `ForsStatelessKeypair` (`FORS-SHA256-32x8`) and `KeyRotationCert` (`crates/xcr-crypto/src/hash_sig.rs`), with the rotation rule in `crates/xcr-contracts/src/key_rotation.rs`. Key rotation is not available on any network ([KEY_ROTATION_PLAN.md](KEY_ROTATION_PLAN.md)) | **Reserved** (`PocketState::aux_commitment`) |
| **5** | Fee floor | A fixed `min_base_fee_bits = 10` across centuries of appreciation | `DynamicFeeController::new_elastic_1bit_floor()` steps the base fee down to 1 bit when utilisation is below 25% (`crates/xcr-types/src/fees.rs`). The node uses the fixed minimum from the rule table | **Library only** |
| **6** | Price references | National currencies (`USD`, `EUR`) disappearing within 50 to 150 years | `EndogenousThermodynamicIndex` ties purchasing power to verified PoNC work per `XCR` (`crates/xcr-consensus/src/reserve_vault.rs`) | **Library only** |
| **7** | Networking | IPv4 retirement, BGP splits, radio meshes, and interplanetary light delay | `TransportLocator` (`UdpIpv6`, overlay public-key routes, `SubGhzLoRa`, `BleLocalMesh`, `DelayTolerantBundle`) and the conservation-checked `LocalityBridgeCommit` (`crates/xcr-net/src/multi_transport.rs`). The node runs over UDP | **Library only** |
| **8** | Proof of reserves | Shor's algorithm breaking the binding of Curve25519 Pedersen commitments | Curve-free `RPO-256` Merkle customer tree and Goldilocks STARK solvency circuit (`PqSolvencyAir`, `prove_pq_solvency`, `verify_pq_solvency`, `crates/xcr-stark/src/pq_reserves.rs`) | **Library only** |
| **9** | Namespaces | `@name.xcr` handles held for ever by lost keys, and spent stealth announcements refilling the 32,768-entry cap | Spent stealth announcements and memos are pruned at start-up (`crates/xcr-node/src/mesh_node/startup.rs`). Handles: the agreed rule is that a handle stays with its wallet until the owner releases it, and the network frees it only when that wallet holds no balance and has had no signed activity for five years (`DEFAULT_HANDLE_LEASE_EPOCHS`, 2,628,000 epochs) plus a grace period. A wallet with funds, including one kept in cold storage, keeps its handle indefinitely without renewing. Today only a plain five-year lease check exists (`StoredOnchainHandle::is_lease_expired` in `crates/xcr-storage/src/records.rs`); nothing calls it and there is no release request, so handles do not expire today | **Partly active:** stealth pruning active; handle expiry **planned** |
| **10** | Timekeeping | Host clock, NTP or GNSS spoofing, and leap-second drift | Monotonic compute-weighted median-time-past `ConsensusClock` (`crates/xcr-consensus/src/consensus_clock.rs`). The node checks seal times against its own clock within fixed bounds ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2) | **Library only** |
| **11** | Governance | More than 15% of compute left on `--auto-update=off` blocking the 85% upgrade threshold | Each mined share carries its release's highest known protocol version in the top byte of `signal_bits` (`RuleSchedule::share_signal_bits_at`), and the signalling tally the node adds up at every seal (`record_seal_signals`, `crates/xcr-kernel/src/seal.rs`) counts a share more than three versions behind with `effective_governance_weight` (`crates/xcr-consensus/src/governance.rs`): half its weight for each further version, without touching mining payouts ([UPGRADES.md](UPGRADES.md) §3) | **Active** on every network |
| **12** | Committee liveness | Committee members dropping out mid-epoch | Safety first: an epoch is sealed only by its committee's quorum, so a committee that loses more than a third of its weight waits for members to return rather than letting anyone else seal ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2). Each seal re-elects the committee from the miners it pays, so absent members drop out at the next seal while a quorum remains | **By design** |
| **13** | Divisibility | `1 bit = 10^-6 XCR` becoming too coarse for machine-to-machine metering | `SubBitPayChanVoucher` (`PICO_PER_BIT = 10^6`, giving `10^-12 XCR` off-chain precision and settling whole bits on chain, `crates/xcr-contracts/src/paychan.rs`), closed through `ClosePayChannelSubBit` (request tag 201, `crates/xcr-node/src/contracts/paychan.rs`) | **Active** |
| **14** | Digest width | A fixed 256-bit `Hash32` against a future move to 384- or 512-bit hashes | Versioned `StateCommitment` envelopes (`V1_256`, `V2_384`, `V3_512`, `crates/xcr-types/src/commitment.rs`) | **Library only** |
| **15** | Archival and seeds | Toolchains disappearing, spelling drift in word lists, and corroded steel seed plates | Language-neutral `GF(256)` `RS(44, 36)` century backup (`crates/xcr-sdk/src/century_backup.rs`; `xcr-cli century-backup` and `century-recover`), the printable [FORMAL_SPECIFICATION.md](FORMAL_SPECIFICATION.md), and its test vectors (`crates/xcr-cli/tests/canonical_century_vectors.rs`) | **Active** |
| **16** | Supply deflation | The 15% fee burn exceeding the 5 XCR-per-epoch tail once fees pass about 33.33 XCR a minute | `FeeSplit::compute_with_supply_guard` sends the burn share to the `SecurityEndurancePool` below a supply floor (`crates/xcr-types/src/fees.rs`). Epoch settlement uses `FeeSplit::compute`, and no network sets a floor ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §5) | **Library only** |
| **17** | Shielded pool | The `2^32` (4.29 billion) note-tree limit and `ML-KEM-768` scanning cost | `MultiEraNoteForest` (`2^64` notes through era rollover) and a one-byte `note_view_tag` that skips about 99.6% of decryptions (`crates/xcr-stark/src/pool.rs`) | **Library only** |
| **18** | Seed grinding | Withholding shares at the last moment to bias the next epoch seed | Checkpointed sequential-delay `VdfSeedProof` bound to the outgoing certificate and the sorted Share-DAG root (`crates/xcr-consensus/src/consensus_clock.rs`) | **Library only** |
| **19** | Inheritance | A five-year inactivity cap too short for cold storage, and payouts to heirs who died first | The 25-year (`13,140,000`-epoch) `LegacyWindowRules::MAINNET_GENERATIONAL` window in Mainnet's rule table (`crates/xcr-consensus/src/rules.rs`), enforced by the legacy-plan handler. `CascadingEstateEscrow` redistributes unclaimed shares to surviving heirs (`crates/xcr-storage/src/legacy_splits.rs`) but is not called by the node | **Partly active:** 25-year window active; cascading escrow library only |
| **20** | Guardian keys | Stateful 1,024-leaf `WOTS+` guardian keys running out, or a lost leaf counter bricking a key | Stateless hybrid `StatelessGuardianKey` (`crates/xcr-sdk/src/guardian_keys.rs`), accepted by `verify_guardian_authorization` (`crates/xcr-contracts/src/guardian_keys.rs`). The node's vault and legacy handlers accept the registered `WOTS+` guardian key only | **Library only** |
| **21** | Work balance | Datacentre `RecursiveZkState` provers crowding laptops out of committees | `max_zk_work_share_bps = 3_000` caps proving work at 30% of settlement and committee weight on Mainnet (`new_share_dag_with_history`, `crates/xcr-kernel/src/epoch.rs`), and `canonical_cpu_share_weight_at_q8` keeps CPU share weights relative to a moving baseline (`crates/xcr-ponc/src/weights.rs`). Mainnet does not accept `RecursiveZkState` shares at genesis, so the cap has no effect until that class is switched on | **Active** |
| **22** | Log bit rot | Silent storage bit flips corrupting `credit.wal` over decades | `GF(256)` RAID-6 (`P + Q`) parity over 4 KiB sectors in `credit.wal.parity`, written on `compact_checkpoint()` and used to repair the log in `PersistentLedger::open()` (`crates/xcr-storage/src/wal_scrub.rs`) | **Active** |
| **23** | Key bundles | Permanent 2 KiB `HybridKeyBundle` entries (about 20 TB at 10 billion accounts) | `archive_pockets(.., evict_key_bundles = true)` and `revive_archived_pocket(.., Some(bundle))` evict and restore key bundles with dormant Pockets (`crates/xcr-storage/src/archival.rs`). As for item 2, no node process archives Pockets | **Library only** |
| **24** | Basket drift | Launch-era household consumption shares (`BasketWeights::GENESIS_2027`) frozen in the Phase 2 basket | `BasketWeights::step_glidepath_towards` moves weights by at most 1 basis point a day, keeping their sum (`crates/xcr-consensus/src/reserve_vault.rs`) | **Library only** |
| **25** | Daily-limit trap | An old `PocketState::daily_limit` smaller than a future base fee, leaving an account unable to pay | `PocketState::rescue_to_own_vault` bypasses a stale daily limit for a sweep to the same owner's Savings Vault (`crates/xcr-types/src/accounts.rs`). No request calls it | **Library only** |
| **26** | Network partition | A weeks-long continental split discarding one side's local commerce when it heals | `PartitionModeController` (`crates/xcr-net/src/multi_transport.rs`) and the state-based CRDT `merge_partitioned_allowances`, which satisfies `merge(A, B) == merge(B, A)` (`crates/xcr-storage/src/offline_allowances.rs`) | **Library only** |
| **27** | Randomness and VM replay | A restored virtual machine snapshot or a fault causing nonce reuse | Hedged `schnorr_sign_hedged` and hedged `ML-DSA-65` randomness in `HybridSecret::sign` and `Keypair::sign` (`crates/xcr-crypto/src/edwards.rs`, `hybrid.rs`, `account_keys.rs`) | **Active** |

**Summary:** 8 active, 2 partly active, 16 library only and 1 reserved, 27 in total. Items 9 and 19 are counted once each, under "partly active".

---

## 3. Activation across networks

The practice network (`TestnetBeta`, chain ID `xcr-testnet-beta-2027`) and Mainnet (chain ID `xcr-mainnet-2027`) use separate rule tables in `crates/xcr-consensus/src/rules.rs`. Mainnet's differences are set before launch, so the practice network keeps running without a reset.

1. **In Mainnet's genesis rules (`MAINNET_TABLE`):**
   - `dynamic_ponc_difficulty: true` (item 1)
   - `max_zk_work_share_bps: 3_000` (item 21)
   - `legacy_window: LegacyWindowRules::MAINNET_GENERATIONAL` (item 19)

   The other active safeguards (items 13, 15, 22 and 27, and the stealth pruning in item 9) change no wire or ledger format and apply on every network.
   Stale-version weighting in the signalling tally (item 11) also applies on every network. No network has a signalled deployment yet, so it changes no tally today; every release that defines one counts with it.
2. **Library-only and reserved safeguards.** Putting any of them into use needs a release that calls it. Where it changes what nodes must agree on (for example handle-lease expiry, archive sweeps at epoch checkpoints, `KeyRotationCert` records, `MultiEraNoteForest` rollover, or `StateCommitment::V2_384` and `V3_512`), it also needs a signalled upgrade through a new `RuleSchedule` entry ([UPGRADES.md](UPGRADES.md) §3). No release schedules one today.
