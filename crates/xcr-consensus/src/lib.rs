//! Rolling Compute-Elected Quorum, **1-RTT Single-Owner Fast Path (~150–250 ms)**,
//! **3-Round Uncertified Pipelined BFT DAG (~450 ms)**, and **Phase-2 Over-Collateralized
//! Reserve Vaults (`GlobalBasketOracle` + Integer `PidRateController`)**.

pub mod governance;
pub mod lifecycle;
pub mod reserve_vault;
pub mod sharding;
pub mod vote_batch;

pub use vote_batch::{
    BatchVote, InclusionProof, MAX_VOTE_BATCH, QuorumCertificate, VerifiedVoteCache, VoteBatch,
    batch_vote_message,
};

pub use governance::{
    DEFAULT_ACTIVATION_GRACE_EPOCHS, DEFAULT_SIGNALING_WINDOW_EPOCHS, ProposalState,
    SUPERMAJORITY_COMPUTE_BPS, UpgradeGovernanceEngine, UpgradeProposal,
};
pub use lifecycle::{
    EpochLifecycleEngine, EpochTransitionReport, GenesisStandbyStatus, MAINNET_GENESIS_ISO8601,
    MAINNET_GENESIS_UNIX, MAINNET_SEED_NODES, NetworkProfile, SEED_NODE_REGIONS,
    TESTNET_SEED_NODES, VerifiableGenesisBeacon,
};
pub use reserve_vault::{
    BasketObservation, GlobalBasketOracle, LIQUIDATION_THRESHOLD_BPS, MIN_MINT_COLLATERAL_BPS,
    PidRateController, ReserveError, ReserveVault, ReserveVaultEngine,
};
pub use sharding::{
    ShardConfig, ShardSettlementRoot, ShardedFastPathCluster, WaveExecutionSummary,
    assign_validators_to_shards, compute_shard_merkle_root,
};

use std::collections::{BTreeMap, HashMap};

use xcr_crypto::{
    HybridKeyBundle, Keypair, PublicKey, Signature, SignatureScheme, SpendSignatureError,
    domain_hash, verify_account_spend,
};
use xcr_ponc::EpochSettlement;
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

/// Active validator elected from the sliding-window Epoch Share-DAG (no staking monopoly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumMember {
    pub address: Address,
    pub public_key: PublicKey,
    pub weight: u64,
    pub wan_rtt_ms: u16,
}

/// Meritocratic BFT signing committee for a given epoch.
#[derive(Clone, Debug)]
pub struct QuorumCommittee {
    pub epoch: EpochId,
    members: Vec<QuorumMember>,
    total_weight: u64,
    quorum_latency_ms: u16,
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
        }
    }

    /// Elects the next epoch's BFT signing committee directly from a finalized PoNC `EpochSettlement`.
    ///
    /// While `EpochSettlement.payouts` distributes `100%` uncapped `XCR` rewards in proportion to
    /// raw compute work, when `>= 3` independent validators are active we cap any single machine's
    /// BFT *voting* weight at `<= 1/3` of total committee weight (`others_sum / 2`) so no single
    /// high-core rig can unilaterally finalize transactions or stall `2/3` quorum if it disconnects.
    pub fn elect_from_settlement(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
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
        if members.len() >= 3 {
            let raw_total: u64 = members
                .iter()
                .map(|m| m.weight)
                .fold(0u64, u64::saturating_add);
            for m in &mut members {
                let others = raw_total.saturating_sub(m.weight);
                let max_bft_vote = (others.saturating_sub(2) / 2).max(1);
                if m.weight > max_bft_vote {
                    m.weight = max_bft_vote;
                }
            }
        }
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
    pub finality_latency_ms: u16,
    pub fee_split: FeeSplit,
    /// The verified votes that make up the quorum (`QUANTUM_READINESS.md` §3.3).
    pub quorum_certificate: QuorumCertificate,
}

/// Errors encountered during 1-RTT Fast-Path validation or quorum aggregation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusError {
    NotFastPathTransaction,
    UnknownAccount(Address),
    InvalidClientSignature,
    /// A hybrid account's first spend must publish its key bundle (`QUANTUM_READINESS.md` D4).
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

/// Single-owner 1-RTT Fast-Path settlement engine.
pub struct FastPathEngine {
    pub committee: QuorumCommittee,
    pub fee_controller: DynamicFeeController,
    accounts: BTreeMap<Address, (PublicKey, PocketState)>,
    /// Published hybrid key bundles (D4). Recorded only once a spend that publishes one settles.
    key_bundles: BTreeMap<Address, HybridKeyBundle>,
    non_equivocation_locks: BTreeMap<(Address, u64), Hash32>,
    pub collected_epoch_fees: Amount,
}

impl FastPathEngine {
    pub fn new(committee: QuorumCommittee) -> Self {
        Self {
            committee,
            fee_controller: DynamicFeeController::new_default(),
            accounts: BTreeMap::new(),
            key_bundles: BTreeMap::new(),
            non_equivocation_locks: BTreeMap::new(),
            collected_epoch_fees: Amount::ZERO,
        }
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

    /// Validates non-equivocation, client account signature, Pocket limits, and collects
    /// 1-RTT quorum votes to produce an immediate `FinalityCertificate`.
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

        // Non-equivocation lock check BEFORE mutating state: prevents double-spend attempts across forks.
        if let Some(&existing_tx) = self.non_equivocation_locks.get(&(*from, *nonce))
            && existing_tx != tx.id
        {
            return Err(ConsensusError::EquivocationDetected {
                account: *from,
                nonce: *nonce,
                locked_tx: existing_tx,
                conflicting_tx: tx.id,
            });
        }

        let (account_pk, pocket) = self
            .accounts
            .get_mut(from)
            .ok_or(ConsensusError::UnknownAccount(*from))?;

        let sig = Signature::from_bytes(&tx.signature_bytes)
            .ok_or(ConsensusError::InvalidClientSignature)?;
        let digest = tx_signing_digest(&tx.kind);
        if tx.id != digest {
            return Err(ConsensusError::InvalidClientSignature);
        }
        let newly_published = verify_account_spend(
            account_pk,
            digest.as_bytes(),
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

        // Lock `(from, nonce)` and collect 1-RTT validator votes.
        self.non_equivocation_locks.insert((*from, *nonce), tx.id);

        // Every counted vote is a real batch-of-one signature, verified against the committee
        // entry (`QUANTUM_READINESS.md` §3.3). One-time (WOTS+) keys never sign per-transaction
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
            let sig = batch.sign(val_kp, ENGINE_CHAIN_ID, self.committee.epoch);
            let Some(vote) = batch.vote(0, *val_addr, &sig) else {
                continue;
            };
            if let Some(weight) = vote.verify(ENGINE_CHAIN_ID, &self.committee, &tx.id, None) {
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

        let total_debit = amount
            .checked_add(*fee)
            .ok_or(ConsensusError::AccountFailure(AccountError::AmountOverflow))?;
        pocket
            .spend_fast(total_debit, *nonce, day_index)
            .map_err(ConsensusError::AccountFailure)?;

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
            finality_latency_ms: self.committee.fast_path_quorum_latency_ms(),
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
    pub fn new(
        round: u64,
        author: Address,
        parents: Vec<Hash32>,
        shared_tx_ids: Vec<Hash32>,
    ) -> Self {
        let total_bytes = (parents.len() + shared_tx_ids.len()) * 32;
        let round_le = round.to_le_bytes();
        let id = if total_bytes <= 512 {
            let mut stack_buf = [0u8; 512];
            let mut off = 0usize;
            for p in &parents {
                stack_buf[off..off + 32].copy_from_slice(p.as_bytes());
                off += 32;
            }
            for t in &shared_tx_ids {
                stack_buf[off..off + 32].copy_from_slice(t.as_bytes());
                off += 32;
            }
            domain_hash(
                "XCR.BFTDAG.VERTEX.V1",
                &[&round_le, author.as_bytes(), &stack_buf[..off]],
            )
        } else {
            let mut buf = Vec::with_capacity(total_bytes);
            for p in &parents {
                buf.extend_from_slice(p.as_bytes());
            }
            for t in &shared_tx_ids {
                buf.extend_from_slice(t.as_bytes());
            }
            domain_hash(
                "XCR.BFTDAG.VERTEX.V1",
                &[&round_le, author.as_bytes(), &buf],
            )
        };
        Self {
            id,
            round,
            author,
            parents,
            shared_tx_ids,
        }
    }
}

/// 3-Round Mysticeti-style uncertified pipelined BFT DAG ordering shared Vault transactions.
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
        if vertex.round > 0 {
            for p in &vertex.parents {
                if !self.vertices.contains_key(p) {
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

    /// Checks whether `anchor_id` at round `r` has achieved 3-round BFT commit finality
    /// (`round r` proposal -> `round r+1` quorum references -> `round r+2` quorum certificates).
    pub fn is_committed_3round(&self, anchor_id: &Hash32) -> bool {
        let Some(anchor) = self.vertices.get(anchor_id) else {
            return false;
        };
        let threshold = self.committee.quorum_threshold();

        // Round r+1 vertices directly referencing `anchor_id`.
        let Some(r1_ids) = self.by_round.get(&(anchor.round + 1)) else {
            return false;
        };
        let mut r1_supporter_ids = Vec::with_capacity(r1_ids.len());
        let mut r1_weight = 0u64;
        for id in r1_ids {
            if let Some(v) = self.vertices.get(id)
                && v.parents.contains(anchor_id)
            {
                r1_supporter_ids.push(v.id);
                if let Some(w) = self.member_weight(&v.author) {
                    r1_weight = r1_weight.saturating_add(w);
                }
            }
        }
        if r1_weight < threshold {
            return false;
        }

        // Round r+2 vertices referencing at least one round r+1 supporter.
        let Some(r2_ids) = self.by_round.get(&(anchor.round + 2)) else {
            return false;
        };
        let mut r2_weight = 0u64;
        for id in r2_ids {
            if let Some(v) = self.vertices.get(id)
                && v.parents.iter().any(|p| r1_supporter_ids.contains(p))
                && let Some(w) = self.member_weight(&v.author)
            {
                r2_weight = r2_weight.saturating_add(w);
            }
        }

        r2_weight >= threshold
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
        assert_eq!(cert.finality_latency_ms, 185);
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
    }
}
