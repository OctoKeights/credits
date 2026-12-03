//
// ==================================================================================================
// ==================================================================================================
// ===============================================++++===============================================
// ========================================++**************++========================================
// =================================++****************************++=================================
// ==============================+***********++++++++++++++***********+==============================
// ==============================+*****+++++*++++++++++++++*+++++*****+==============================
// ==============================+****++++*@@%*++++++++++*%@@*++++****+==============================
// ==============================+****+++++*@@%*++++++++*%@@*+++++****+==============================
// ==============================++++++***%@@@@@@@@@@@@@@@@@@@***++++++==============================
// ==============================++++++*******%@@#****#@@%*******++++++==============================
// ==============================++++++*****%@@@@@@@@@@@@@@%*****++++++==============================
// ===============================++++++********%@@##@@%*********+++++===============================
// ================================++++++********%@@@@%*********+++++================================
// =================================++++++********%@@%********++++++=================================
// ==================================++++++++******%%******++++++++==================================
// ====================================+++++++++********+++++++++====================================
// =======================================++++++++++++++++++++=======================================
// ==========================================++++++++++++++==========================================
// ===============================================++++===============================================
// ==================================================================================================
// ==================================================================================================
//
//                                SPDX-License-Identifier: Apache-2.0
//

#![forbid(unsafe_code)]
//! Rolling Compute-Elected Quorum, **1-RTT Single-Owner Fast Path (~150–250 ms)**,
//! **3-Round Uncertified Pipelined BFT DAG (~450 ms)**, and **Phase-2 Over-Collateralized
//! Reserve Vaults (`GlobalBasketOracle` + Integer `PidRateController`)**.

pub mod btc_genesis;
pub mod consensus_clock;
pub mod governance;
pub mod lifecycle;
pub mod reserve_vault;
pub mod rules;
pub mod seal_bft;
pub mod sharding;
pub mod vote_batch;

pub use vote_batch::{
    BatchVote, InclusionProof, MAX_VOTE_BATCH, QuorumCertificate, VerifiedVoteCache, VoteBatch,
    batch_vote_message,
};

pub use btc_genesis::{
    BITCOIN_HEADER_BYTES, BITCOIN_MAINNET_HEADER_RULES, BITCOIN_MAINNET_POW_LIMIT_BITS,
    BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS, BITCOIN_RETARGET_INTERVAL, BITCOIN_TARGET_TIMESPAN_SECS,
    BitcoinCheckpoint, BitcoinGenesisChainProof, BitcoinHeaderRules,
    GENESIS_CHECKPOINT_MIN_LEAD_SECS, GENESIS_CROSSING_CONFIRMATIONS, GenesisCrossing,
    MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_BTC_GENESIS_CROSSING, MAINNET_BTC_HEADER_MIN_ZERO_BITS,
    MAINNET_CHECKPOINT_MAX_LEAD_SECS, MAINNET_CHECKPOINT_MIN_LEAD_SECS, MAX_GENESIS_CHAIN_HEADERS,
    MIN_GENESIS_CHAIN_HEADERS, bitcoin_block_hash_from_hex, bitcoin_header_bits,
    bitcoin_header_time, bitcoin_next_work_required, bitcoin_sha256d, compact_from_bitcoin_target,
    expand_bitcoin_compact_target, mine_bitcoin_header_for_test, verify_bitcoin_header_pow,
    verify_mainnet_genesis_chain,
};
pub use seal_bft::{
    MAX_PROPOSAL_ROUNDS_AHEAD, MAX_SEAL_SIGNATURE_BYTES, SealAction, SealCertificate, SealEngine,
    SealEquivocation, SealPrecommit, SealProposal, SealSafetyState, SealStep, SealTimeouts,
    SealVote, SealVoteKind, seal_proposal_message, seal_vote_message,
};

pub use consensus_clock::{
    ConsensusClock, DEFAULT_SEED_VDF_ITERATIONS, MAX_CLOCK_STEP_PER_EPOCH_SECS,
    ValidatorTimeSample, VdfSeedProof, prove_ungrindable_epoch_seed, verify_ungrindable_epoch_seed,
};
pub use governance::{
    DEFAULT_ACTIVATION_GRACE_EPOCHS, DEFAULT_SIGNALING_WINDOW_EPOCHS, DEFAULT_ZOMBIE_VERSION_LAG,
    ProposalState, SUPERMAJORITY_COMPUTE_BPS, UpgradeGovernanceEngine, UpgradeProposal,
    effective_governance_weight,
};
pub use lifecycle::{
    BOOTSTRAP_INTRODUCER_HINTS_MAINNET, BOOTSTRAP_INTRODUCER_HINTS_TESTNET, EpochLifecycleEngine,
    EpochTransitionReport, GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX,
    MAINNET_SEED_NODES, NetworkProfile, PRACTICE_NETWORK_RUN, SEED_NODE_REGIONS,
    TESTNET_SEED_NODES, VerifiableGenesisBeacon,
};
pub use reserve_vault::{
    BasketObservation, BasketWeights, EndogenousThermodynamicIndex, GlobalBasketOracle,
    LIQUIDATION_THRESHOLD_BPS, MIN_MINT_COLLATERAL_BPS, PidRateController, ReserveError,
    ReserveVault, ReserveVaultEngine,
};
pub use rules::{
    Activation, COMMITTEE_DECODE_BOUND, CancelWindowRules, LegacyWindowRules, ProtocolRules,
    RuleEntry, RuleSchedule, SignalledDeploymentStatus,
};
pub use sharding::{
    ShardConfig, ShardSettlementRoot, ShardedFastPathCluster, WaveExecutionSummary,
    assign_validators_to_shards, compute_shard_merkle_root,
};

use std::collections::{BTreeMap, BTreeSet, HashMap};

use xcr_crypto::{
    HybridKeyBundle, Keypair, PublicKey, Signature, SignatureScheme, SpendSignatureError,
    domain_hash, verify_account_spend,
};
use xcr_ponc::{EpochSettlement, EpochShareDag};
use xcr_types::{
    AccountError, Address, Amount, DynamicFeeController, EpochId, FeeSplit, Hash32, PocketState,
    Transaction, TransactionKind,
};

/// Computes the canonical signing digest for a Layer-1 `TransactionKind`.
pub fn tx_signing_digest(kind: &TransactionKind) -> Hash32 {
    match kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        } => {
            let null_bytes = innocence_nullifier.unwrap_or(Hash32::ZERO);
            let has_poi = [innocence_nullifier.is_some() as u8];
            domain_hash(
                "XCR.TX.FAST_TRANSFER.V1",
                &[
                    from.as_bytes(),
                    to_stealth.as_bytes(),
                    &[*stealth_view_tag],
                    &amount.bits().to_le_bytes(),
                    &fee.bits().to_le_bytes(),
                    &nonce.to_le_bytes(),
                    commitment.as_bytes(),
                    &has_poi,
                    null_bytes.as_bytes(),
                ],
            )
        }
        TransactionKind::VaultQueueWithdrawal {
            vault_owner,
            destination,
            amount,
            fee,
            nonce,
        } => domain_hash(
            "XCR.TX.VAULT_QUEUE.V1",
            &[
                vault_owner.as_bytes(),
                destination.as_bytes(),
                &amount.bits().to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
        TransactionKind::VaultEmergencyCancel {
            vault_owner,
            withdrawal_id,
            fee,
            nonce,
        } => domain_hash(
            "XCR.TX.VAULT_CANCEL.V1",
            &[
                vault_owner.as_bytes(),
                &withdrawal_id.to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
    }
}

/// Computes a chain-separated signing digest for a Layer-1 `TransactionKind`, binding `chain_id`
/// so signatures from `LocalDevnet` or `TestnetBeta` cannot replay across networks.
pub fn tx_signing_digest_for_chain(chain_id: &str, kind: &TransactionKind) -> Hash32 {
    match kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        } => {
            let null_bytes = innocence_nullifier.unwrap_or(Hash32::ZERO);
            let has_poi = [innocence_nullifier.is_some() as u8];
            domain_hash(
                "XCR.TX.FAST_TRANSFER.V2",
                &[
                    chain_id.as_bytes(),
                    from.as_bytes(),
                    to_stealth.as_bytes(),
                    &[*stealth_view_tag],
                    &amount.bits().to_le_bytes(),
                    &fee.bits().to_le_bytes(),
                    &nonce.to_le_bytes(),
                    commitment.as_bytes(),
                    &has_poi,
                    null_bytes.as_bytes(),
                ],
            )
        }
        TransactionKind::VaultQueueWithdrawal {
            vault_owner,
            destination,
            amount,
            fee,
            nonce,
        } => domain_hash(
            "XCR.TX.VAULT_QUEUE.V2",
            &[
                chain_id.as_bytes(),
                vault_owner.as_bytes(),
                destination.as_bytes(),
                &amount.bits().to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
        TransactionKind::VaultEmergencyCancel {
            vault_owner,
            withdrawal_id,
            fee,
            nonce,
        } => domain_hash(
            "XCR.TX.VAULT_CANCEL.V2",
            &[
                chain_id.as_bytes(),
                vault_owner.as_bytes(),
                &withdrawal_id.to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
    }
}

/// Active validator elected from the sliding-window Epoch Share-DAG (no staking monopoly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumMember {
    pub address: Address,
    pub public_key: PublicKey,
    pub weight: u64,
    pub wan_rtt_ms: u16,
}

/// Largest committee that votes on finality in one epoch (`docs/QUANTUM_READINESS.md` item 7): with
/// quantum-safe hybrid votes (about 3.4 KB each) a quorum certificate of 21 members still fits
/// one transport packet.
pub const MAX_COMMITTEE_MEMBERS: usize = 21;

/// Draws up to `max_members` of `candidates` without replacement, each draw in proportion to
/// weight, deterministically from `seed`. Integer arithmetic only, so every node computes the
/// same committee.
fn draw_committee(
    mut candidates: Vec<QuorumMember>,
    epoch: EpochId,
    seed: &Hash32,
    max_members: usize,
) -> Vec<QuorumMember> {
    if candidates.len() <= max_members {
        return candidates;
    }
    candidates.sort_by_key(|m| m.address);
    let mut remaining: u128 = candidates.iter().map(|m| m.weight as u128).sum();
    let mut chosen = Vec::with_capacity(max_members);
    for round in 0..max_members as u32 {
        if remaining == 0 {
            break;
        }
        let h = domain_hash(
            "XCR.CONSENSUS.COMMITTEE_LOTTERY.V1",
            &[
                seed.as_bytes(),
                &epoch.0.to_le_bytes(),
                &round.to_le_bytes(),
            ],
        );
        let draw = u128::from_le_bytes(h.as_bytes()[..16].try_into().expect("16 bytes"));
        let mut target = draw % remaining;
        let mut pick = candidates.len() - 1;
        for (i, m) in candidates.iter().enumerate() {
            if target < m.weight as u128 {
                pick = i;
                break;
            }
            target -= m.weight as u128;
        }
        let member = candidates.remove(pick);
        remaining -= member.weight as u128;
        chosen.push(member);
    }
    chosen
}

/// Enforces the BFT single-entity voting weight cap (`<= total / 3`, and strictly `3 * cap < total`
/// when `>= 4` members serve so no single entity can unilaterally finalize or stall quorum) via
/// deterministic integer water-filling binary search.
fn cap_single_entity_weights(members: &mut [QuorumMember]) {
    let n = members.len();
    if n < 3 {
        return;
    }
    let max_raw = members.iter().map(|m| m.weight).max().unwrap_or(0);
    if max_raw <= 1 {
        return;
    }
    let satisfies = |cap: u64| -> bool {
        let sum: u128 = members.iter().map(|m| m.weight.min(cap) as u128).sum();
        let triple = (cap as u128) * 3;
        if n >= 4 { sum > triple } else { sum >= triple }
    };
    if satisfies(max_raw) {
        return;
    }
    let mut lo = 1u64;
    let mut hi = max_raw;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if satisfies(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    for m in members.iter_mut() {
        if m.weight > lo {
            m.weight = lo;
        }
    }
}

/// Meritocratic BFT signing committee for a given epoch.
#[derive(Clone, Debug)]
pub struct QuorumCommittee {
    pub epoch: EpochId,
    members: Vec<QuorumMember>,
    total_weight: u64,
    quorum_latency_ms: u16,
    /// Hybrid (Schnorr + ML-DSA-65) validators' key bundles, needed to verify their votes.
    /// Only bundles matching a member's committed key are kept.
    key_bundles: BTreeMap<Address, HybridKeyBundle>,
}

impl QuorumCommittee {
    pub fn new(epoch: EpochId, mut members: Vec<QuorumMember>) -> Self {
        members.retain(|m| m.weight > 0);
        members.sort_by_key(|a| a.address);
        let total_weight: u64 = members.iter().map(|m| m.weight).sum();
        let threshold = (total_weight.saturating_mul(2)) / 3 + 1;
        let quorum_latency_ms = if members.is_empty() {
            0
        } else {
            let mut by_rtt: Vec<(u16, u64)> =
                members.iter().map(|m| (m.wan_rtt_ms, m.weight)).collect();
            by_rtt.sort_unstable_by_key(|&(rtt, _)| rtt);
            let mut acc = 0u64;
            let mut lat = 0u16;
            for (rtt, weight) in by_rtt {
                acc = acc.saturating_add(weight);
                if acc >= threshold {
                    lat = rtt;
                    break;
                }
            }
            lat
        };
        Self {
            epoch,
            members,
            total_weight,
            quorum_latency_ms,
            key_bundles: BTreeMap::new(),
        }
    }

    /// Records a hybrid validator's key bundle if it belongs to a member of this committee
    /// (it must hash to that member's committed key). Returns `true` if newly recorded.
    pub fn attach_key_bundle(&mut self, bundle: &HybridKeyBundle) -> bool {
        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: bundle.commitment(),
        };
        let addr = pk.to_address();
        if self.key_bundles.contains_key(&addr)
            || !self.get_member(&addr).is_some_and(|m| m.public_key == pk)
        {
            return false;
        }
        self.key_bundles.insert(addr, bundle.clone());
        true
    }

    /// The key bundle recorded for member `addr`, if any.
    pub fn key_bundle(&self, addr: &Address) -> Option<&HybridKeyBundle> {
        self.key_bundles.get(addr)
    }

    /// Hybrid members whose key bundle hasn't been recorded yet (their votes can't be checked).
    pub fn members_missing_key_bundles(&self) -> Vec<Address> {
        self.members
            .iter()
            .filter(|m| {
                m.public_key.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    && !self.key_bundles.contains_key(&m.address)
            })
            .map(|m| m.address)
            .collect()
    }

    /// Elects the next epoch's committee from a finalized PoNC `EpochSettlement`, seeding the
    /// lottery from the settlement itself. Live nodes use [`Self::elect_by_weighted_lottery`]
    /// with the epoch seed; this form serves simulations and the single-node daemon.
    pub fn elect_from_settlement(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
    ) -> Self {
        let mut payout_bytes = Vec::with_capacity(settlement.payouts.len() * 40);
        for (addr, _, weight) in &settlement.payouts {
            payout_bytes.extend_from_slice(addr.as_bytes());
            payout_bytes.extend_from_slice(&weight.to_le_bytes());
        }
        let seed = domain_hash(
            "XCR.CONSENSUS.SETTLEMENT_SEED.V1",
            &[&settlement.epoch.0.to_le_bytes(), &payout_bytes],
        );
        Self::elect_by_weighted_lottery(next_epoch, settlement, directory, &seed)
    }

    /// Elects the next epoch's committee directly from an [`EpochShareDag`], excluding
    /// earn-only authors (`dag.is_earn_only_author`), drawing up to [`MAX_COMMITTEE_MEMBERS`]
    /// weighted by verified work, and enforcing the `<= 1/3` single-entity BFT weight cap.
    pub fn elect_from_shares(
        next_epoch: EpochId,
        dag: &EpochShareDag,
        directory: &[(Address, PublicKey, u16)],
    ) -> Self {
        let mut settlement = dag.settle_epoch(Amount::ZERO);
        settlement
            .payouts
            .retain(|(addr, _, w)| *w > 0 && !dag.is_earn_only_author(addr));
        let mut payout_bytes = Vec::with_capacity(settlement.payouts.len() * 40);
        for (addr, _, weight) in &settlement.payouts {
            payout_bytes.extend_from_slice(addr.as_bytes());
            payout_bytes.extend_from_slice(&weight.to_le_bytes());
        }
        let seed = domain_hash(
            "XCR.CONSENSUS.SHARES_SEED.V1",
            &[
                &dag.epoch.0.to_le_bytes(),
                dag.epoch_seed.as_bytes(),
                &payout_bytes,
            ],
        );
        Self::elect_by_weighted_lottery_capped(
            next_epoch,
            &settlement,
            directory,
            &seed,
            MAX_COMMITTEE_MEMBERS,
        )
    }

    /// Elects the next epoch's committee: every miner in the settlement that has a known
    /// validator key is a candidate. With at most [`MAX_COMMITTEE_MEMBERS`] candidates all of
    /// them serve; otherwise [`MAX_COMMITTEE_MEMBERS`] are drawn without replacement, each draw
    /// in proportion to verified work, from `seed` (the epoch seed, known to every node and fixed
    /// before the epoch's shares are mined). Anyone can be drawn; heavier miners more often.
    ///
    /// The cap keeps quorum certificates of quantum-safe (hybrid) votes within one transport
    /// packet (`docs/QUANTUM_READINESS.md` item 7). Mining rewards are unaffected: they still go to
    /// every miner in the settlement.
    ///
    /// When `>= 3` members serve, any single machine's *voting* weight is capped at `<= 1/3` of
    /// the committee (`others_sum / 2`), so no one rig can finalize alone or stall the quorum.
    pub fn elect_by_weighted_lottery(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
        seed: &Hash32,
    ) -> Self {
        Self::elect_by_weighted_lottery_capped(
            next_epoch,
            settlement,
            directory,
            seed,
            MAX_COMMITTEE_MEMBERS,
        )
    }

    /// [`Self::elect_by_weighted_lottery`] with the committee cap taken from the rules in force
    /// (`ProtocolRules::max_committee_members`) instead of the genesis value.
    pub fn elect_by_weighted_lottery_capped(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
        seed: &Hash32,
        max_members: usize,
    ) -> Self {
        let mut members = Vec::with_capacity(settlement.payouts.len());
        let is_strictly_sorted = directory.windows(2).all(|w| w[0].0 < w[1].0);
        if is_strictly_sorted {
            for (addr, _reward, weight) in &settlement.payouts {
                if let Ok(idx) = directory.binary_search_by(|(a, _, _)| a.cmp(addr)) {
                    let (_, pk, rtt_ms) = directory[idx];
                    members.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        } else {
            let mut dir_map: HashMap<Address, (PublicKey, u16)> =
                HashMap::with_capacity(directory.len());
            for &(addr, pk, rtt_ms) in directory {
                dir_map.entry(addr).or_insert((pk, rtt_ms));
            }
            for (addr, _reward, weight) in &settlement.payouts {
                if let Some(&(pk, rtt_ms)) = dir_map.get(addr) {
                    members.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        }
        members.retain(|m| m.weight > 0);
        let mut members = draw_committee(members, next_epoch, seed, max_members.max(1));
        cap_single_entity_weights(&mut members);
        Self::new(next_epoch, members)
    }

    #[inline]
    pub fn members(&self) -> &[QuorumMember] {
        &self.members
    }

    #[inline]
    pub fn get_member(&self, addr: &Address) -> Option<&QuorumMember> {
        let mut idx = self
            .members
            .binary_search_by(|m| m.address.cmp(addr))
            .ok()?;
        while idx > 0 && self.members[idx - 1].address == *addr {
            idx -= 1;
        }
        Some(&self.members[idx])
    }

    #[inline]
    pub const fn total_weight(&self) -> u64 {
        self.total_weight
    }

    /// Byzantine fault-tolerant quorum threshold: `floor(2 * W / 3) + 1`.
    #[inline]
    pub const fn quorum_threshold(&self) -> u64 {
        (self.total_weight.saturating_mul(2)) / 3 + 1
    }

    /// Returns the precomputed 1-RTT WAN latency (in ms) when cumulative vote weight reaches `2f + 1`.
    #[inline]
    pub const fn fast_path_quorum_latency_ms(&self) -> u16 {
        self.quorum_latency_ms
    }
}

/// Individual validator co-signature on a 1-RTT Fast-Path payment.
#[derive(Clone, Debug)]
pub struct ValidatorVote {
    pub validator: Address,
    pub tx_id: Hash32,
    pub signature: Signature,
}

/// Deterministic 1-RTT settlement certificate (irreversible finality, zero mempool MEV).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityCertificate {
    pub tx_id: Hash32,
    pub epoch: EpochId,
    pub signed_weight: u64,
    pub quorum_threshold: u64,
    /// The latency the committee expects from its configured round-trip times. It is an
    /// estimate, not a measurement: nodes measure real finality time themselves and report
    /// it in `FastPayReceipt::finality_latency_ms`.
    pub estimated_latency_ms: u16,
    pub fee_split: FeeSplit,
    /// The verified votes that make up the quorum (`docs/QUANTUM_READINESS.md` §3.3).
    pub quorum_certificate: QuorumCertificate,
}

/// Errors encountered during 1-RTT Fast-Path validation or quorum aggregation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusError {
    NotFastPathTransaction,
    UnknownAccount(Address),
    InvalidClientSignature,
    /// A hybrid account's first spend must publish its key bundle (`docs/QUANTUM_READINESS.md` D4).
    HybridKeyBundleRequired(Address),
    EquivocationDetected {
        account: Address,
        nonce: u64,
        locked_tx: Hash32,
        conflicting_tx: Hash32,
    },
    FeeBelowMinimum {
        minimum: Amount,
        offered: Amount,
    },
    AccountFailure(AccountError),
    InsufficientQuorumWeight {
        collected: u64,
        required: u64,
    },
}

/// Chain id bound into the in-process engine's validator votes.
pub const ENGINE_CHAIN_ID: &str = "xcr-local-engine";

/// Auditable evidence recorded when an account signs two distinct valid transactions at the same `nonce`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationProof {
    pub signer: Address,
    pub nonce: u64,
    pub first_tx_id: Hash32,
    pub conflicting_tx_id: Hash32,
}

/// Single-owner 1-RTT Fast-Path settlement engine.
pub struct FastPathEngine {
    pub committee: QuorumCommittee,
    pub fee_controller: DynamicFeeController,
    chain_id: Option<String>,
    accounts: BTreeMap<Address, (PublicKey, PocketState)>,
    /// Published hybrid key bundles (D4). Recorded only once a spend that publishes one settles.
    key_bundles: BTreeMap<Address, HybridKeyBundle>,
    non_equivocation_locks: BTreeMap<(Address, u64), Hash32>,
    equivocation_proofs: Vec<EquivocationProof>,
    pub collected_epoch_fees: Amount,
}

impl FastPathEngine {
    pub fn new(committee: QuorumCommittee) -> Self {
        Self {
            committee,
            fee_controller: DynamicFeeController::new_default(),
            chain_id: None,
            accounts: BTreeMap::new(),
            key_bundles: BTreeMap::new(),
            non_equivocation_locks: BTreeMap::new(),
            equivocation_proofs: Vec::new(),
            collected_epoch_fees: Amount::ZERO,
        }
    }

    /// Binds client transaction digests (`tx_signing_digest_for_chain`) and validator votes to `chain_id`.
    pub fn with_chain_id(mut self, chain_id: impl Into<String>) -> Self {
        self.chain_id = Some(chain_id.into());
        self
    }

    /// Returns all cryptographically verified double-spend equivocation proofs observed by this engine.
    pub fn equivocation_proofs(&self) -> &[EquivocationProof] {
        &self.equivocation_proofs
    }

    pub fn register_pocket(&mut self, pubkey: PublicKey, state: PocketState) -> Address {
        let addr = pubkey.to_address();
        self.accounts.insert(addr, (pubkey, state));
        addr
    }

    #[inline]
    pub fn sync_pocket(&mut self, addr: Address, pubkey: PublicKey, state: PocketState) {
        self.accounts.insert(addr, (pubkey, state));
    }

    pub fn pocket_state(&self, addr: &Address) -> Option<&PocketState> {
        self.accounts.get(addr).map(|(_, st)| st)
    }

    /// Restores a hybrid key bundle already on record (e.g. replayed from the WAL at startup).
    /// Ignored unless it matches the registered account's commitment.
    pub fn sync_key_bundle(&mut self, addr: Address, bundle: HybridKeyBundle) {
        if self.accounts.get(&addr).is_some_and(|(pk, _)| {
            pk.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                && bundle.commitment() == pk.merkle_root
        }) {
            self.key_bundles.entry(addr).or_insert(bundle);
        }
    }

    /// The hybrid key bundle on record for `addr`, if any.
    pub fn key_bundle(&self, addr: &Address) -> Option<&HybridKeyBundle> {
        self.key_bundles.get(addr)
    }

    /// Validates client digest, account existence, minimum fee, signature, account nonce/balance
    /// invariants, and non-equivocation **before** locking `(from, nonce)`, then collects 1-RTT
    /// quorum votes to produce an immediate `FinalityCertificate`.
    pub fn execute_1rtt_transfer(
        &mut self,
        tx: &Transaction,
        validator_signers: &mut [(Address, Keypair)],
        day_index: u64,
    ) -> Result<FinalityCertificate, ConsensusError> {
        let TransactionKind::FastTransfer {
            from,
            amount,
            fee,
            nonce,
            ..
        } = &tx.kind
        else {
            return Err(ConsensusError::NotFastPathTransaction);
        };

        let min_fee = self.fee_controller.base_fee();
        if *fee < min_fee {
            return Err(ConsensusError::FeeBelowMinimum {
                minimum: min_fee,
                offered: *fee,
            });
        }

        let expected_digest = match &self.chain_id {
            Some(cid) => tx_signing_digest_for_chain(cid, &tx.kind),
            None => tx_signing_digest(&tx.kind),
        };
        if tx.id != expected_digest {
            return Err(ConsensusError::InvalidClientSignature);
        }

        let (account_pk, cur_pocket) = self
            .accounts
            .get(from)
            .ok_or(ConsensusError::UnknownAccount(*from))?;

        let sig = Signature::from_bytes(&tx.signature_bytes)
            .ok_or(ConsensusError::InvalidClientSignature)?;
        let newly_published = verify_account_spend(
            account_pk,
            expected_digest.as_bytes(),
            &sig,
            self.key_bundles.get(from),
        )
        .map_err(|e| match e {
            SpendSignatureError::KeyBundleRequired => {
                ConsensusError::HybridKeyBundleRequired(*from)
            }
            SpendSignatureError::Invalid => ConsensusError::InvalidClientSignature,
        })?
        .cloned();

        // Only after verifying `tx` is validly signed by `from` do we check or record equivocation:
        if let Some(&existing_tx) = self.non_equivocation_locks.get(&(*from, *nonce))
            && existing_tx != tx.id
        {
            let proof = EquivocationProof {
                signer: *from,
                nonce: *nonce,
                first_tx_id: existing_tx,
                conflicting_tx_id: tx.id,
            };
            if !self.equivocation_proofs.contains(&proof) {
                self.equivocation_proofs.push(proof);
            }
            return Err(ConsensusError::EquivocationDetected {
                account: *from,
                nonce: *nonce,
                locked_tx: existing_tx,
                conflicting_tx: tx.id,
            });
        }

        // Verify `state.nonce == nonce`, `balance >= amount + fee`, and daily limit BEFORE locking `(from, nonce)`:
        let total_debit = amount
            .checked_add(*fee)
            .ok_or(ConsensusError::AccountFailure(AccountError::AmountOverflow))?;
        let mut next_pocket = cur_pocket.clone();
        next_pocket
            .spend_fast(total_debit, *nonce, day_index)
            .map_err(ConsensusError::AccountFailure)?;

        // Lock `(from, nonce)` and collect 1-RTT validator votes.
        self.non_equivocation_locks.insert((*from, *nonce), tx.id);

        let vote_chain_id = self.chain_id.as_deref().unwrap_or(ENGINE_CHAIN_ID);

        // Every counted vote is a real batch-of-one signature, verified against the committee
        // entry (`docs/QUANTUM_READINESS.md` §3.3). One-time (WOTS+) keys never sign per-transaction
        // votes: every vote would burn one of their limited one-time keys.
        let batch = VoteBatch::new(vec![tx.id]).expect("a batch of one transaction");
        let mut votes = Vec::new();
        let mut signed_weight = 0u64;
        for (val_addr, val_kp) in validator_signers.iter_mut() {
            if val_kp.is_stateful()
                || self.committee.get_member(val_addr).is_none()
                || votes.iter().any(|v: &BatchVote| v.validator == *val_addr)
            {
                continue;
            }
            let sig = batch.sign(val_kp, vote_chain_id, self.committee.epoch);
            let Some(vote) = batch.vote(0, *val_addr, &sig) else {
                continue;
            };
            if let Some(weight) = vote.verify(vote_chain_id, &self.committee, &tx.id, None) {
                signed_weight = signed_weight.saturating_add(weight);
                votes.push(vote);
            }
        }

        let required = self.committee.quorum_threshold();
        if signed_weight < required {
            return Err(ConsensusError::InsufficientQuorumWeight {
                collected: signed_weight,
                required,
            });
        }

        if let Some((_, pocket_slot)) = self.accounts.get_mut(from) {
            *pocket_slot = next_pocket;
        }
        self.collected_epoch_fees = self.collected_epoch_fees.saturating_add(*fee);
        let fee_split = FeeSplit::compute(*fee);
        if let Some(bundle) = newly_published {
            self.key_bundles.entry(*from).or_insert(bundle);
        }

        Ok(FinalityCertificate {
            tx_id: tx.id,
            epoch: self.committee.epoch,
            signed_weight,
            quorum_threshold: required,
            estimated_latency_ms: self.committee.fast_path_quorum_latency_ms(),
            fee_split,
            quorum_certificate: QuorumCertificate {
                epoch: self.committee.epoch,
                votes,
            },
        })
    }
}

/// Uncertified BFT DAG vertex for multi-party `Vault` & Phase-2 Reserve state (~450 ms, 3 rounds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagVertex {
    pub id: Hash32,
    pub round: u64,
    pub author: Address,
    pub parents: Vec<Hash32>,
    pub shared_tx_ids: Vec<Hash32>,
}

impl DagVertex {
    /// Computes the collision-resistant `Hash32` vertex ID with explicit `u32` byte-length prefixes
    /// separating variable-length `parents` and `shared_tx_ids` slices.
    pub fn compute_id(
        round: u64,
        author: &Address,
        parents: &[Hash32],
        shared_tx_ids: &[Hash32],
    ) -> Hash32 {
        let parents_bytes_len = u32::try_from(parents.len().saturating_mul(32)).unwrap_or(u32::MAX);
        let txs_bytes_len =
            u32::try_from(shared_tx_ids.len().saturating_mul(32)).unwrap_or(u32::MAX);
        let total_framed = 8 + (parents.len() + shared_tx_ids.len()) * 32;
        let round_le = round.to_le_bytes();
        if total_framed <= 520 {
            let mut stack_buf = [0u8; 520];
            stack_buf[..4].copy_from_slice(&parents_bytes_len.to_le_bytes());
            let mut off = 4usize;
            for p in parents {
                stack_buf[off..off + 32].copy_from_slice(p.as_bytes());
                off += 32;
            }
            stack_buf[off..off + 4].copy_from_slice(&txs_bytes_len.to_le_bytes());
            off += 4;
            for t in shared_tx_ids {
                stack_buf[off..off + 32].copy_from_slice(t.as_bytes());
                off += 32;
            }
            domain_hash(
                "XCR.BFTDAG.VERTEX.V2",
                &[&round_le, author.as_bytes(), &stack_buf[..off]],
            )
        } else {
            let mut buf = Vec::with_capacity(total_framed);
            buf.extend_from_slice(&parents_bytes_len.to_le_bytes());
            for p in parents {
                buf.extend_from_slice(p.as_bytes());
            }
            buf.extend_from_slice(&txs_bytes_len.to_le_bytes());
            for t in shared_tx_ids {
                buf.extend_from_slice(t.as_bytes());
            }
            domain_hash(
                "XCR.BFTDAG.VERTEX.V2",
                &[&round_le, author.as_bytes(), &buf],
            )
        }
    }

    pub fn new(
        round: u64,
        author: Address,
        parents: Vec<Hash32>,
        shared_tx_ids: Vec<Hash32>,
    ) -> Self {
        let id = Self::compute_id(round, &author, &parents, &shared_tx_ids);
        Self {
            id,
            round,
            author,
            parents,
            shared_tx_ids,
        }
    }
}

/// Three-round uncertified pipelined BFT DAG ordering shared Vault transactions.
pub struct BftDagEngine {
    committee: QuorumCommittee,
    vertices: BTreeMap<Hash32, DagVertex>,
    by_round: BTreeMap<u64, Vec<Hash32>>,
}

impl BftDagEngine {
    pub fn new(committee: QuorumCommittee) -> Self {
        Self {
            committee,
            vertices: BTreeMap::new(),
            by_round: BTreeMap::new(),
        }
    }

    pub fn insert_vertex(&mut self, vertex: DagVertex) -> bool {
        if vertex.id
            != DagVertex::compute_id(
                vertex.round,
                &vertex.author,
                &vertex.parents,
                &vertex.shared_tx_ids,
            )
        {
            return false;
        }
        if vertex.round > 0 {
            for p in &vertex.parents {
                let Some(pv) = self.vertices.get(p) else {
                    return false;
                };
                if pv.round >= vertex.round {
                    return false;
                }
            }
        }
        let id = vertex.id;
        let round = vertex.round;
        if self.vertices.insert(id, vertex).is_none() {
            self.by_round.entry(round).or_default().push(id);
        }
        true
    }

    /// Checks whether `anchor_id` at round `r` has achieved `2f + 1` quorum support across
    /// distinct Round-1 (`r + 1`) and Round-2 (`r + 2`) committee authors.
    pub fn has_2f_plus_1_round2_support(&self, anchor_id: &Hash32) -> bool {
        let Some(anchor) = self.vertices.get(anchor_id) else {
            return false;
        };
        let threshold = self.committee.quorum_threshold();

        // Round r+1 vertices directly referencing `anchor_id` (deduplicated by validator author).
        let Some(r1_ids) = self.by_round.get(&(anchor.round + 1)) else {
            return false;
        };
        let mut r1_supporter_ids = BTreeSet::new();
        let mut r1_authors = BTreeSet::new();
        let mut r1_weight = 0u64;
        for id in r1_ids {
            if let Some(v) = self.vertices.get(id)
                && v.parents.contains(anchor_id)
                && let Some(w) = self.member_weight(&v.author)
            {
                r1_supporter_ids.insert(v.id);
                if r1_authors.insert(v.author) {
                    r1_weight = r1_weight.saturating_add(w);
                }
            }
        }
        if r1_weight < threshold {
            return false;
        }

        // Round r+2 vertices referencing at least one round r+1 supporter (deduplicated by author).
        let Some(r2_ids) = self.by_round.get(&(anchor.round + 2)) else {
            return false;
        };
        let mut r2_authors = BTreeSet::new();
        let mut r2_weight = 0u64;
        for id in r2_ids {
            if let Some(v) = self.vertices.get(id)
                && v.parents.iter().any(|p| r1_supporter_ids.contains(p))
                && let Some(w) = self.member_weight(&v.author)
                && r2_authors.insert(v.author)
            {
                r2_weight = r2_weight.saturating_add(w);
            }
        }

        r2_weight >= threshold
    }

    /// Checks whether `anchor_id` at round `r` has achieved 3-round BFT commit finality
    /// (`round r` proposal -> `round r+1` quorum references -> `round r+2` quorum certificates).
    #[inline]
    pub fn is_committed_3round(&self, anchor_id: &Hash32) -> bool {
        self.has_2f_plus_1_round2_support(anchor_id)
    }

    #[inline]
    fn member_weight(&self, author: &Address) -> Option<u64> {
        self.committee.get_member(author).map(|m| m.weight)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::SignatureScheme;

    fn four_validator_engine() -> (FastPathEngine, Vec<(Address, Keypair)>) {
        let validators: Vec<Keypair> = (1u8..=4)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
            .collect();
        let members = validators
            .iter()
            .zip([135u16, 160, 185, 260])
            .map(|(kp, rtt)| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: rtt,
            })
            .collect();
        let engine = FastPathEngine::new(QuorumCommittee::new(EpochId(1), members));
        let signers = validators
            .into_iter()
            .map(|kp| (kp.address(), kp))
            .collect();
        (engine, signers)
    }

    fn hybrid_transfer(from: Address, nonce: u64) -> (TransactionKind, Hash32) {
        let kind = TransactionKind::FastTransfer {
            from,
            to_stealth: Address::from_bytes([0x88; 32]),
            stealth_view_tag: 0x1a,
            amount: Amount::from_credits(1).unwrap(),
            fee: Amount::from_bits(1_000),
            nonce,
            commitment: Hash32::from_bytes([0x55; 32]),
            innocence_nullifier: None,
        };
        let id = tx_signing_digest(&kind);
        (kind, id)
    }

    #[test]
    fn two_of_three_multisig_account_spends_with_two_member_signatures() {
        let (mut engine, mut signers) = four_validator_engine();
        let mut members: Vec<Keypair> = [0x61, 0x62, 0x63]
            .into_iter()
            .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
            .collect();
        let policy =
            xcr_crypto::MultisigPolicy::new(2, members.iter().map(Keypair::public_key).collect())
                .unwrap();
        let treasury = engine.register_pocket(
            policy.account_public_key(),
            PocketState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        );
        let (kind, id) = hybrid_transfer(treasury, 0);
        let shares: Vec<_> = members
            .iter_mut()
            .map(|m| policy.sign_share(m, id.as_bytes()).unwrap())
            .collect();
        let tx = |sig: Signature| Transaction {
            id,
            kind: kind.clone(),
            signature_bytes: sig.to_bytes(),
        };

        // One member alone can't spend, even by faking the share count.
        let lone = Signature::Multisig {
            policy: policy.clone(),
            shares: vec![shares[0].clone()],
        };
        assert_eq!(
            engine.execute_1rtt_transfer(&tx(lone), &mut signers, 1),
            Err(ConsensusError::InvalidClientSignature)
        );
        // Two members can, with no key bundles stored for the account.
        let sig = policy.combine(&shares[1..], id.as_bytes()).unwrap();
        engine
            .execute_1rtt_transfer(&tx(sig), &mut signers, 1)
            .unwrap();
    }

    #[test]
    fn hybrid_account_publishes_its_key_bundle_on_first_spend_then_omits_it() {
        let (mut engine, mut signers) = four_validator_engine();
        let mut alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
        let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
        let alice_addr = engine.register_pocket(
            alice.public_key(),
            PocketState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        );
        let tx = |kind: &TransactionKind, id: Hash32, sig: Signature| Transaction {
            id,
            kind: kind.clone(),
            signature_bytes: sig.to_bytes(),
        };

        // First spend without the bundle: refused with a clear, retryable error.
        let (k0, id0) = hybrid_transfer(alice_addr, 0);
        let bare = alice.sign(id0.as_bytes());
        assert_eq!(
            engine.execute_1rtt_transfer(&tx(&k0, id0, bare.clone()), &mut signers, 1),
            Err(ConsensusError::HybridKeyBundleRequired(alice_addr))
        );

        // Embedding someone else's bundle is rejected outright.
        let Signature::Hybrid {
            sig64, ml_dsa_sig, ..
        } = bare
        else {
            unreachable!()
        };
        let lying = Signature::Hybrid {
            sig64,
            ml_dsa_sig,
            key_bundle: Some(Box::new(bob.hybrid_key_bundle().unwrap().clone())),
        };
        assert_eq!(
            engine.execute_1rtt_transfer(&tx(&k0, id0, lying), &mut signers, 1),
            Err(ConsensusError::InvalidClientSignature)
        );
        assert!(engine.key_bundle(&alice_addr).is_none());

        // Publishing the bundle settles and records it.
        let published = alice.sign_publishing_key_bundle(id0.as_bytes()).unwrap();
        engine
            .execute_1rtt_transfer(&tx(&k0, id0, published), &mut signers, 1)
            .unwrap();
        assert_eq!(engine.key_bundle(&alice_addr), alice.hybrid_key_bundle());

        // Later spends carry only the two signatures.
        let (k1, id1) = hybrid_transfer(alice_addr, 1);
        let sig1 = alice.sign(id1.as_bytes());
        engine
            .execute_1rtt_transfer(&tx(&k1, id1, sig1), &mut signers, 1)
            .unwrap();

        // ...and both still have to verify.
        let (k2, id2) = hybrid_transfer(alice_addr, 2);
        let Signature::Hybrid {
            sig64, ml_dsa_sig, ..
        } = alice.sign(id2.as_bytes())
        else {
            unreachable!()
        };
        let mut bad_ml = ml_dsa_sig.to_vec();
        bad_ml[7] ^= 1;
        let broken = Signature::Hybrid {
            sig64,
            ml_dsa_sig: bad_ml.into_boxed_slice(),
            key_bundle: None,
        };
        assert_eq!(
            engine.execute_1rtt_transfer(&tx(&k2, id2, broken), &mut signers, 1),
            Err(ConsensusError::InvalidClientSignature)
        );
        assert_eq!(engine.pocket_state(&alice_addr).unwrap().nonce, 2);
    }

    #[test]
    fn quorum_weight_comes_only_from_verified_signatures() {
        let (mut engine, mut signers) = four_validator_engine();
        let mut alice = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x71; 32]);
        let alice_addr = engine.register_pocket(
            alice.public_key(),
            PocketState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_credits(10).unwrap(),
            ),
        );
        let tx_for = |alice: &mut Keypair, nonce| {
            let (kind, id) = hybrid_transfer(alice_addr, nonce);
            Transaction {
                id,
                kind,
                signature_bytes: alice.sign(id.as_bytes()).to_bytes(),
            }
        };

        // Honest quorum: the certificate verifies independently of the engine.
        let tx0 = tx_for(&mut alice, 0);
        let cert = engine
            .execute_1rtt_transfer(&tx0, &mut signers[..3], 1)
            .unwrap();
        assert_eq!(cert.signed_weight, 300);
        assert_eq!(cert.quorum_certificate.votes.len(), 3);
        assert!(
            cert.quorum_certificate
                .verify(ENGINE_CHAIN_ID, &engine.committee, &tx0.id, None)
        );

        // Two honest validators plus two that hold the wrong key for a member's address: the
        // impostors' signatures don't verify, so they add no weight and no quorum forms.
        let mut mixed: Vec<(Address, Keypair)> = signers.drain(..2).collect();
        for (i, (addr, _)) in signers.iter().enumerate() {
            mixed.push((
                *addr,
                Keypair::from_seed(SignatureScheme::Ed25519, [0xa0 + i as u8; 32]),
            ));
        }
        let tx1 = tx_for(&mut alice, 1);
        assert_eq!(
            engine.execute_1rtt_transfer(&tx1, &mut mixed, 1),
            Err(ConsensusError::InsufficientQuorumWeight {
                collected: 200,
                required: engine.committee.quorum_threshold(),
            })
        );
    }

    fn settlement_and_directory(n: u32) -> (EpochSettlement, Vec<(Address, PublicKey, u16)>) {
        let mut payouts = Vec::new();
        let mut directory = Vec::new();
        for i in 0..n {
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed);
            // Miner 0 does 50x the work of everyone else.
            let weight = if i == 0 { 5_000 } else { 100 };
            payouts.push((kp.address(), Amount::from_bits(1), weight));
            directory.push((kp.address(), kp.public_key(), 150));
        }
        directory.sort_by_key(|d| d.0);
        let settlement = EpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::ZERO,
            worker_fee_pool: Amount::ZERO,
            endurance_drip: Amount::ZERO,
            endurance_deposited: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts,
        };
        (settlement, directory)
    }

    #[test]
    fn committee_lottery_is_capped_deterministic_and_weighted() {
        let (settlement, directory) = settlement_and_directory(200);
        let heavy = settlement.payouts[0].0;
        let seed = |s: u8| Hash32::from_bytes([s; 32]);
        let elect = |s: u8| {
            QuorumCommittee::elect_by_weighted_lottery(
                EpochId(2),
                &settlement,
                &directory,
                &seed(s),
            )
        };

        let a = elect(1);
        assert_eq!(a.members().len(), MAX_COMMITTEE_MEMBERS);
        let addrs = |c: &QuorumCommittee| c.members().iter().map(|m| m.address).collect::<Vec<_>>();
        assert_eq!(addrs(&a), addrs(&elect(1)), "same seed, same committee");
        assert_ne!(
            addrs(&a),
            addrs(&elect(2)),
            "different seed, different committee"
        );

        // Across many epochs, small miners take turns and the heavy miner serves far more often.
        let mut heavy_count = 0;
        let mut ever_served = std::collections::BTreeSet::new();
        for s in 0..100u8 {
            let c = elect(s);
            heavy_count += usize::from(c.get_member(&heavy).is_some());
            ever_served.extend(addrs(&c));
        }
        assert!(heavy_count >= 90, "heavy miner served {heavy_count}/100");
        assert!(
            ever_served.len() > 150,
            "only {} distinct members",
            ever_served.len()
        );

        // Voting weight is still capped at a third, even for the heavy miner.
        let m = a.get_member(&heavy).expect("heavy miner drawn");
        assert!(m.weight * 3 <= a.total_weight());

        // With 21 or fewer candidates everyone serves.
        let (small, small_dir) = settlement_and_directory(10);
        let c =
            QuorumCommittee::elect_by_weighted_lottery(EpochId(2), &small, &small_dir, &seed(9));
        assert_eq!(c.members().len(), 10);
    }

    #[test]
    fn sync_key_bundle_ignores_bundles_that_do_not_match_the_account() {
        let (mut engine, _) = four_validator_engine();
        let alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
        let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x52; 32]);
        let pocket = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x53; 32]);
        let state = PocketState::new(Amount::ZERO, Amount::ZERO);
        let alice_addr = engine.register_pocket(alice.public_key(), state.clone());
        let pocket_addr = engine.register_pocket(pocket.public_key(), state);

        engine.sync_key_bundle(alice_addr, bob.hybrid_key_bundle().unwrap().clone());
        engine.sync_key_bundle(pocket_addr, alice.hybrid_key_bundle().unwrap().clone());
        assert!(engine.key_bundle(&alice_addr).is_none());
        assert!(engine.key_bundle(&pocket_addr).is_none());

        engine.sync_key_bundle(alice_addr, alice.hybrid_key_bundle().unwrap().clone());
        assert_eq!(engine.key_bundle(&alice_addr), alice.hybrid_key_bundle());
    }

    #[test]
    fn fast_path_1rtt_settles_and_blocks_double_spend_equivocation() {
        // 4-validator BFT committee (3f + 1 = 4, f = 1): quorum threshold is 267/400,
        // so the fastest 3 validators (135ms, 160ms, 185ms) finalize without waiting on 260ms!
        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [1u8; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [2u8; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [3u8; 32]);
        let v4 = Keypair::from_seed(SignatureScheme::Ed25519, [4u8; 32]);

        let committee = QuorumCommittee::new(
            EpochId(1),
            vec![
                QuorumMember {
                    address: v1.address(),
                    public_key: v1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 135,
                },
                QuorumMember {
                    address: v2.address(),
                    public_key: v2.public_key(),
                    weight: 100,
                    wan_rtt_ms: 160,
                },
                QuorumMember {
                    address: v3.address(),
                    public_key: v3.public_key(),
                    weight: 100,
                    wan_rtt_ms: 185,
                },
                QuorumMember {
                    address: v4.address(),
                    public_key: v4.public_key(),
                    weight: 100,
                    wan_rtt_ms: 260,
                },
            ],
        );

        let mut engine = FastPathEngine::new(committee);
        let mut alice_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x44; 32]);
        let alice_addr = engine.register_pocket(
            alice_kp.public_key(),
            PocketState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        );

        let kind_legit = TransactionKind::FastTransfer {
            from: alice_addr,
            to_stealth: Address::from_bytes([0x88; 32]),
            stealth_view_tag: 0x1a,
            amount: Amount::from_credits(10).unwrap(),
            fee: Amount::from_bits(1_000),
            nonce: 0,
            commitment: Hash32::from_bytes([0x55; 32]),
            innocence_nullifier: None,
        };
        let id_legit = tx_signing_digest(&kind_legit);
        let sig_legit = alice_kp.sign(id_legit.as_bytes()).to_bytes();
        let tx_legit = Transaction {
            id: id_legit,
            kind: kind_legit,
            signature_bytes: sig_legit,
        };

        let mut signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];
        let cert = engine
            .execute_1rtt_transfer(&tx_legit, &mut signers, 1)
            .unwrap();
        assert_eq!(cert.estimated_latency_ms, 185);
        assert_eq!(cert.fee_split.worker_reward.bits(), 700);
        assert_eq!(cert.fee_split.endurance_deposit.bits(), 150);
        assert_eq!(cert.fee_split.burned.bits(), 150);

        // Attempt equivocating double-spend at nonce 0 to a different recipient:
        let kind_double = TransactionKind::FastTransfer {
            from: alice_addr,
            to_stealth: Address::from_bytes([0x99; 32]),
            stealth_view_tag: 0x2b,
            amount: Amount::from_credits(10).unwrap(),
            fee: Amount::from_bits(1_000),
            nonce: 0,
            commitment: Hash32::from_bytes([0x66; 32]),
            innocence_nullifier: None,
        };
        let id_double = tx_signing_digest(&kind_double);
        let sig_double = alice_kp.sign(id_double.as_bytes()).to_bytes();
        let tx_double = Transaction {
            id: id_double,
            kind: kind_double,
            signature_bytes: sig_double,
        };
        assert!(matches!(
            engine.execute_1rtt_transfer(&tx_double, &mut signers, 1),
            Err(ConsensusError::EquivocationDetected { .. })
        ));
        assert_eq!(
            engine.equivocation_proofs(),
            &[EquivocationProof {
                signer: alice_addr,
                nonce: 0,
                first_tx_id: id_legit,
                conflicting_tx_id: id_double,
            }]
        );
    }

    #[test]
    fn fast_path_prechecks_prevent_lock_poisoning_and_forged_equivocation() {
        let (mut engine, mut signers) = four_validator_engine();
        let mut alice = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x45; 32]);
        let mut mallory = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x46; 32]);
        let alice_addr = engine.register_pocket(
            alice.public_key(),
            PocketState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_credits(10).unwrap(),
            ),
        );

        // 1. Over-balance validly signed tx fails BEFORE locking `(alice, 0)`:
        let over_kind = TransactionKind::FastTransfer {
            from: alice_addr,
            to_stealth: Address::from_bytes([0x11; 32]),
            stealth_view_tag: 1,
            amount: Amount::from_credits(50).unwrap(),
            fee: Amount::from_bits(1_000),
            nonce: 0,
            commitment: Hash32::from_bytes([0x21; 32]),
            innocence_nullifier: None,
        };
        let over_id = tx_signing_digest(&over_kind);
        let over_tx = Transaction {
            id: over_id,
            kind: over_kind,
            signature_bytes: alice.sign(over_id.as_bytes()).to_bytes(),
        };
        assert!(matches!(
            engine.execute_1rtt_transfer(&over_tx, &mut signers, 1),
            Err(ConsensusError::AccountFailure(_))
        ));

        // 2. Wrong-nonce validly signed tx fails BEFORE locking `(alice, 5)`:
        let future_kind = TransactionKind::FastTransfer {
            from: alice_addr,
            to_stealth: Address::from_bytes([0x12; 32]),
            stealth_view_tag: 2,
            amount: Amount::from_credits(1).unwrap(),
            fee: Amount::from_bits(1_000),
            nonce: 5,
            commitment: Hash32::from_bytes([0x22; 32]),
            innocence_nullifier: None,
        };
        let future_id = tx_signing_digest(&future_kind);
        let future_tx = Transaction {
            id: future_id,
            kind: future_kind,
            signature_bytes: alice.sign(future_id.as_bytes()).to_bytes(),
        };
        assert!(matches!(
            engine.execute_1rtt_transfer(&future_tx, &mut signers, 1),
            Err(ConsensusError::AccountFailure(_))
        ));

        // 3. Honest tx at `(alice, 0)` still succeeds cleanly because lock was not poisoned:
        let (ok_kind, ok_id) = hybrid_transfer(alice_addr, 0);
        let ok_tx = Transaction {
            id: ok_id,
            kind: ok_kind,
            signature_bytes: alice.sign(ok_id.as_bytes()).to_bytes(),
        };
        engine
            .execute_1rtt_transfer(&ok_tx, &mut signers, 1)
            .unwrap();
        assert!(engine.equivocation_proofs().is_empty());

        // 4. Forged signature at `(alice, 0)` is rejected as `InvalidClientSignature` without recording equivocation:
        let forge_kind = TransactionKind::FastTransfer {
            from: alice_addr,
            to_stealth: Address::from_bytes([0x99; 32]),
            stealth_view_tag: 9,
            amount: Amount::from_credits(1).unwrap(),
            fee: Amount::from_bits(1_000),
            nonce: 0,
            commitment: Hash32::from_bytes([0x77; 32]),
            innocence_nullifier: None,
        };
        let forge_id = tx_signing_digest(&forge_kind);
        let forge_tx = Transaction {
            id: forge_id,
            kind: forge_kind,
            signature_bytes: mallory.sign(forge_id.as_bytes()).to_bytes(),
        };
        assert_eq!(
            engine.execute_1rtt_transfer(&forge_tx, &mut signers, 1),
            Err(ConsensusError::InvalidClientSignature)
        );
        assert!(engine.equivocation_proofs().is_empty());

        // 5. Chain-bound signing digests isolate networks:
        let d_main = tx_signing_digest_for_chain("xcr-mainnet-2027", &ok_tx.kind);
        let d_test = tx_signing_digest_for_chain("xcr-testnet-beta-2027", &ok_tx.kind);
        assert_ne!(d_main, d_test);
        assert_ne!(d_main, ok_id);
    }

    #[test]
    fn bft_dag_deduplicates_round_authors_and_domain_frames_vertex_slices() {
        let a = Hash32::from_bytes([0x01; 32]);
        let b = Hash32::from_bytes([0x02; 32]);
        let c = Hash32::from_bytes([0x03; 32]);
        let author = Address::from_bytes([0xaa; 32]);

        // Shifting an element between `parents` and `shared_tx_ids` must change `DagVertex::compute_id`:
        let v_left = DagVertex::new(1, author, vec![a, b], vec![c]);
        let v_right = DagVertex::new(1, author, vec![a], vec![b, c]);
        assert_ne!(v_left.id, v_right.id);

        let kps: Vec<Keypair> = (1u8..=4)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
            .collect();
        let members = kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 150,
            })
            .collect();
        let mut dag = BftDagEngine::new(QuorumCommittee::new(EpochId(1), members));

        let anchor = DagVertex::new(0, kps[0].address(), vec![], vec![a]);
        assert!(dag.insert_vertex(anchor.clone()));

        // Byzantine validator `kps[0]` spams 3 distinct vertices in Round 1 and 3 in Round 2:
        let mut spam_r1 = Vec::new();
        for tag in 10u8..13 {
            let v = DagVertex::new(
                1,
                kps[0].address(),
                vec![anchor.id],
                vec![Hash32::from_bytes([tag; 32])],
            );
            assert!(dag.insert_vertex(v.clone()));
            spam_r1.push(v.id);
        }
        for tag in 20u8..23 {
            let v = DagVertex::new(
                2,
                kps[0].address(),
                spam_r1.clone(),
                vec![Hash32::from_bytes([tag; 32])],
            );
            assert!(dag.insert_vertex(v));
        }
        // Single validator weight is 100 < 267 threshold: must NOT commit!
        assert!(!dag.has_2f_plus_1_round2_support(&anchor.id));
        assert!(!dag.is_committed_3round(&anchor.id));

        // Add Round 1 and Round 2 support from `kps[1]` and `kps[2]` -> 300 >= 267 commits!
        let r1_v1 = DagVertex::new(1, kps[1].address(), vec![anchor.id], vec![b]);
        let r1_v2 = DagVertex::new(1, kps[2].address(), vec![anchor.id], vec![c]);
        assert!(dag.insert_vertex(r1_v1.clone()));
        assert!(dag.insert_vertex(r1_v2.clone()));

        let r2_v1 = DagVertex::new(2, kps[1].address(), vec![r1_v1.id, r1_v2.id], vec![]);
        let r2_v2 = DagVertex::new(2, kps[2].address(), vec![r1_v1.id, r1_v2.id], vec![]);
        assert!(dag.insert_vertex(r2_v1));
        assert!(dag.insert_vertex(r2_v2));
        assert!(dag.has_2f_plus_1_round2_support(&anchor.id));
        assert!(dag.is_committed_3round(&anchor.id));
    }

    #[test]
    fn elect_from_shares_excludes_earn_only_and_caps_multi_whale_weights_below_one_third() {
        let seed = domain_hash("TEST.ELECT.SHARES", &[b"epoch-4"]);
        let cfg = xcr_ponc::PoncVmConfig::devnet_profile();
        let mut dag = EpochShareDag::new(EpochId(4), seed, 2, cfg);

        let kps: Vec<Keypair> = (1u8..=5)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x80 + i; 32]))
            .collect();
        let directory: Vec<(Address, PublicKey, u16)> = kps
            .iter()
            .map(|kp| (kp.address(), kp.public_key(), 140))
            .collect();

        // Validators 0..4 submit CPU shares; participant 4 submits ONLY earn-only work:
        for (i, kp) in kps[..4].iter().enumerate() {
            let sh = xcr_ponc::ComputeShare::mine_cpu_share(
                EpochId(4),
                &seed,
                kp.address(),
                None,
                vec![],
                (i as u64) * 100,
                2,
                &cfg,
            );
            dag.upsert_best_cpu_share(sh).unwrap();
        }
        let mut pad = Vec::new();
        let earn = (0u64..10_000)
            .find_map(|n| {
                xcr_ponc::ComputeShare::try_earn_only_share_at_nonce(
                    EpochId(4),
                    &seed,
                    kps[4].address(),
                    n,
                    0,
                    2,
                    &cfg,
                    &mut pad,
                )
            })
            .unwrap();
        dag.upsert_best_cpu_share(earn).unwrap();

        let comm = QuorumCommittee::elect_from_shares(EpochId(5), &dag, &directory);
        assert_eq!(comm.members().len(), 4);
        assert!(comm.get_member(&kps[4].address()).is_none());
        for m in comm.members() {
            assert!(m.weight <= comm.total_weight() / 3);
            assert!(comm.total_weight() - m.weight >= comm.quorum_threshold());
        }

        // Two-whale settlement (`[5_000, 5_000, 100, 100]`) must still cap EVERY member at `<= total / 3`:
        let two_whales = EpochSettlement {
            epoch: EpochId(4),
            minted_emission: Amount::ZERO,
            worker_fee_pool: Amount::ZERO,
            endurance_drip: Amount::ZERO,
            endurance_deposited: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![
                (kps[0].address(), Amount::ZERO, 5_000),
                (kps[1].address(), Amount::ZERO, 5_000),
                (kps[2].address(), Amount::ZERO, 100),
                (kps[3].address(), Amount::ZERO, 100),
            ],
        };
        let capped_comm =
            QuorumCommittee::elect_from_settlement(EpochId(5), &two_whales, &directory[..4]);
        assert_eq!(capped_comm.members().len(), 4);
        for m in capped_comm.members() {
            assert!(
                m.weight <= capped_comm.total_weight() / 3,
                "member weight {} exceeded total/3 ({})",
                m.weight,
                capped_comm.total_weight() / 3
            );
            assert!(capped_comm.total_weight() - m.weight >= capped_comm.quorum_threshold());
        }
    }
}
