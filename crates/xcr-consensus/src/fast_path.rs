// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Fast payments: validator votes, the finality certificate they add up to, and the engine that
//! refuses a second spend of the same nonce.

use super::*;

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
    chain: ChainDomain,
    accounts: BTreeMap<Address, (PublicKey, PocketState)>,
    /// Published hybrid key bundles (D4). Recorded only once a spend that publishes one settles.
    key_bundles: BTreeMap<Address, HybridKeyBundle>,
    non_equivocation_locks: BTreeMap<(Address, u64), Hash32>,
    equivocation_proofs: Vec<EquivocationProof>,
    pub collected_epoch_fees: Amount,
}

impl FastPathEngine {
    /// An engine for the network `chain`: every client signature and validator vote it checks
    /// or makes is bound to it.
    pub fn new(committee: QuorumCommittee, chain: ChainDomain) -> Self {
        Self {
            committee,
            fee_controller: DynamicFeeController::new_default(),
            chain,
            accounts: BTreeMap::new(),
            key_bundles: BTreeMap::new(),
            non_equivocation_locks: BTreeMap::new(),
            equivocation_proofs: Vec::new(),
            collected_epoch_fees: Amount::ZERO,
        }
    }

    /// The network this engine checks signatures for.
    pub fn chain(&self) -> &ChainDomain {
        &self.chain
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

        let expected_digest = tx_signing_digest(&self.chain, &tx.kind);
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
            let sig = batch.sign(val_kp, &self.chain, self.committee.epoch);
            let Some(vote) = batch.vote(0, *val_addr, &sig) else {
                continue;
            };
            if let Some(weight) = vote.verify(&self.chain, &self.committee, &tx.id, None) {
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
