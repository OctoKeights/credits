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

//! The epoch's share DAG and its settlement into rewards.

use std::collections::{BTreeMap, BTreeSet};

use xcr_types::{Address, Amount, EpochId, FeeSplit, Hash32};

use crate::difficulty::digest_difficulty_q8;
use crate::share::{
    ComputeShare, DIFFICULTY_Q8_ONE_BIT, MAX_CPU_SHARES_PER_WORKER, MIN_ZK_ZERO_BITS, ShareError,
    WorkProof, compute_share_id, share_worker,
};
use crate::vm::{PoncVmConfig, execute_ponc_vm};
use crate::weights::{
    canonical_cpu_share_weight_at_q8, canonical_zk_share_weight, execute_zk_fold_vm,
};
use crate::{INITIAL_EPOCH_EMISSION_BITS, TAIL_EPOCH_EMISSION_BITS};

/// Deterministic epoch payout summary produced directly at Layer 1 without mining pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSettlement {
    pub epoch: EpochId,
    pub minted_emission: Amount,
    pub worker_fee_pool: Amount,
    pub endurance_drip: Amount,
    pub endurance_deposited: Amount,
    pub burned_fees: Amount,
    pub payouts: Vec<(Address, Amount, u64)>, // (worker, XCR earned, verified weight)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct WorkerShareIndex {
    total_weight: u64,
    cpu_and_relay_weight: u64,
    zk_weight: u64,
    relay_weight: u64,
    cpu_indices: Vec<usize>,
    zk_indices: Vec<usize>,
}

impl WorkerShareIndex {
    #[inline]
    fn recompute_total_weight(&mut self, shares: &[ComputeShare]) {
        let mut cpu_rel = self.relay_weight;
        for &idx in &self.cpu_indices {
            cpu_rel = cpu_rel.saturating_add(shares[idx].verified_weight);
        }
        let mut zk = 0u64;
        for &idx in &self.zk_indices {
            zk = zk.saturating_add(shares[idx].verified_weight);
        }
        self.cpu_and_relay_weight = cpu_rel;
        self.zk_weight = zk;
        self.total_weight = cpu_rel.saturating_add(zk);
    }
}

/// Protocol-native Share-DAG tracking all valid participant shares within a single epoch.
#[derive(Clone, Debug)]
pub struct EpochShareDag {
    pub epoch: EpochId,
    pub epoch_seed: Hash32,
    pub min_cpu_zero_bits: u32,
    /// Fractional `Q8.8` difficulty floor (`min_cpu_zero_bits * 256` unless scaled dynamically).
    pub min_difficulty_q8: u32,
    /// Maximum basis-point share (`0..=10_000`) that `RecursiveZkState` proofs may claim of epoch
    /// settlement & committee weight when CPU shares are present (`10_000` = uncapped).
    pub max_zk_share_bps: u16,
    pub vm_config: PoncVmConfig,
    pub allow_recursive_zk: bool,
    shares: Vec<ComputeShare>,
    /// Maps `share.id -> (share_vec_index, child_ref_count)` for `O(log S)` duplicate/parent checks.
    id_index: BTreeMap<Hash32, (usize, usize)>,
    /// Share IDs upgraded out of active slots, kept valid as historical DAG parents (`validate_parents`).
    retired_ids: BTreeSet<Hash32>,
    /// Deduplicates `(author, kind_tag, nonce)` so a single mined nonce cannot fill multiple slots.
    seen_nonces: BTreeSet<(Address, u8, u64)>,
    /// Maps `author -> WorkerShareIndex` in deterministic `Address` order for `O(log W)` upserts and `O(W)` settlement.
    worker_index: BTreeMap<Address, WorkerShareIndex>,
}

impl EpochShareDag {
    pub const fn new(
        epoch: EpochId,
        epoch_seed: Hash32,
        min_cpu_zero_bits: u32,
        vm_config: PoncVmConfig,
    ) -> Self {
        Self {
            epoch,
            epoch_seed,
            min_cpu_zero_bits,
            min_difficulty_q8: min_cpu_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT),
            max_zk_share_bps: 10_000,
            vm_config,
            allow_recursive_zk: true,
            shares: Vec::new(),
            id_index: BTreeMap::new(),
            retired_ids: BTreeSet::new(),
            seen_nonces: BTreeSet::new(),
            worker_index: BTreeMap::new(),
        }
    }

    /// Configures whether `RecursiveZkState` work proofs are accepted in this epoch.
    pub const fn with_recursive_zk(mut self, allow_recursive_zk: bool) -> Self {
        self.allow_recursive_zk = allow_recursive_zk;
        self
    }

    /// Configures the fractional `Q8.8` CPU share difficulty floor for this epoch.
    pub const fn with_min_difficulty_q8(mut self, min_difficulty_q8: u32) -> Self {
        self.min_difficulty_q8 = min_difficulty_q8;
        self.min_cpu_zero_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
        self
    }

    /// Updates the active `Q8.8` admission threshold in-place (used during Dead-Man silence decay).
    pub fn set_min_difficulty_q8(&mut self, min_difficulty_q8: u32) {
        self.min_difficulty_q8 = min_difficulty_q8;
        self.min_cpu_zero_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
    }

    /// Caps the maximum share (`0..=10_000` bps) of epoch settlement & committee weight that
    /// `RecursiveZkState` provers may claim whenever at least one CPU worker participates.
    pub const fn with_max_zk_share_bps(mut self, max_zk_share_bps: u16) -> Self {
        self.max_zk_share_bps = if max_zk_share_bps > 10_000 {
            10_000
        } else {
            max_zk_share_bps
        };
        self
    }

    #[inline]
    fn work_nonce_key(share: &ComputeShare) -> Option<(Address, u8, u64)> {
        match &share.work {
            WorkProof::CpuVm { nonce, .. } => Some((share.author, 0, *nonce)),
            WorkProof::RecursiveZkState { zk_nonce, .. } => Some((share.author, 2, *zk_nonce)),
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => None,
        }
    }

    pub fn shares(&self) -> &[ComputeShare] {
        &self.shares
    }

    pub fn tip_ids(&self, max_tips: usize) -> Vec<Hash32> {
        self.shares
            .iter()
            .rev()
            .take(max_tips)
            .map(|s| s.id)
            .collect()
    }

    fn validate_parents(&self, parents: &[Hash32]) -> Result<(), ShareError> {
        for parent in parents {
            if !self.id_index.contains_key(parent) && !self.retired_ids.contains(parent) {
                return Err(ShareError::UnknownParent(*parent));
            }
        }
        Ok(())
    }

    /// Fast ~150 ns header, parent, work-gate, `share.id`, difficulty, and weight pre-check that
    /// rejects low-difficulty or malformed spam before allocating or executing the `2 MiB` PoNC VM.
    pub fn precheck_share_header(&self, share: &ComputeShare) -> Result<(), ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        if self.id_index.contains_key(&share.id) || self.retired_ids.contains(&share.id) {
            return Err(ShareError::DuplicateShare(share.id));
        }
        if let Some(nonce_key) = Self::work_nonce_key(share)
            && self.seen_nonces.contains(&nonce_key)
        {
            return Err(ShareError::DuplicateShare(share.id));
        }
        self.validate_parents(&share.parents)?;
        match &share.work {
            // Mining is for nodes: earn-only work, once mined by phones, is never accepted.
            WorkProof::EarnOnlyCpu { .. } => return Err(ShareError::EarnOnlyRefused),
            WorkProof::CpuVm { digest, .. } => {
                Self::check_share_id(share, digest)?;
                let diff_q8 = digest_difficulty_q8(digest);
                if diff_q8 < self.min_difficulty_q8 {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: self.min_difficulty_q8.div_ceil(DIFFICULTY_Q8_ONE_BIT),
                        actual_zeros: digest.leading_zeros(),
                    });
                }
                let max_allowed = canonical_cpu_share_weight_at_q8(digest, self.min_difficulty_q8);
                if share.verified_weight == 0 || share.verified_weight > max_allowed {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed,
                    });
                }
            }
            WorkProof::RecursiveZkState {
                verified_tx_count,
                proof_digest,
                ..
            } => {
                if !self.allow_recursive_zk {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                if *verified_tx_count == 0 {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, proof_digest)?;
                let zeros = proof_digest.leading_zeros();
                if zeros < MIN_ZK_ZERO_BITS {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: MIN_ZK_ZERO_BITS,
                        actual_zeros: zeros,
                    });
                }
                let max_allowed =
                    canonical_zk_share_weight(proof_digest, *verified_tx_count, MIN_ZK_ZERO_BITS);
                if share.verified_weight == 0 || share.verified_weight > max_allowed {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed,
                    });
                }
            }
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                if *relayed_packets == 0 || *receipt_root == Hash32::ZERO {
                    return Err(ShareError::InvalidDigest);
                }
                if share.signal_bits != 0 {
                    return Err(ShareError::UnboundSignalBits);
                }
                if share.reward.is_some() {
                    return Err(ShareError::UnboundReward);
                }
                Self::check_share_id(share, receipt_root)?;
                return Err(ShareError::EdgeRelayDisabled);
            }
        }
        Ok(())
    }

    fn validate_work(&self, share: &ComputeShare) -> Result<(), ShareError> {
        match &share.work {
            WorkProof::EarnOnlyCpu { .. } => return Err(ShareError::EarnOnlyRefused),
            WorkProof::CpuVm { nonce, digest } => {
                let worker = share_worker(&share.author, share.reward.as_ref());
                // Reject low-difficulty and invalid-weight spam BEFORE executing the 2 MiB VM:
                let diff_q8 = digest_difficulty_q8(digest);
                if diff_q8 < self.min_difficulty_q8 {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: self.min_difficulty_q8.div_ceil(DIFFICULTY_Q8_ONE_BIT),
                        actual_zeros: digest.leading_zeros(),
                    });
                }
                let max_allowed = canonical_cpu_share_weight_at_q8(digest, self.min_difficulty_q8);
                if share.verified_weight == 0 || share.verified_weight > max_allowed {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed,
                    });
                }
                let expected = execute_ponc_vm(
                    &self.epoch_seed,
                    &worker,
                    *nonce,
                    share.signal_bits,
                    &self.vm_config,
                );
                if &expected != digest {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, digest)?;
            }
            WorkProof::RecursiveZkState {
                verified_tx_count,
                zk_nonce,
                state_root,
                proof_digest,
            } => {
                if !self.allow_recursive_zk {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                if *verified_tx_count == 0 {
                    return Err(ShareError::InvalidDigest);
                }
                let zeros = proof_digest.leading_zeros();
                if zeros < MIN_ZK_ZERO_BITS {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: MIN_ZK_ZERO_BITS,
                        actual_zeros: zeros,
                    });
                }
                let max_allowed =
                    canonical_zk_share_weight(proof_digest, *verified_tx_count, MIN_ZK_ZERO_BITS);
                if share.verified_weight == 0 || share.verified_weight > max_allowed {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed,
                    });
                }
                let expected = execute_zk_fold_vm(
                    self.epoch,
                    &self.epoch_seed,
                    &share_worker(&share.author, share.reward.as_ref()),
                    state_root,
                    *verified_tx_count,
                    *zk_nonce,
                    share.signal_bits,
                );
                if &expected != proof_digest {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, proof_digest)?;
            }
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                if *relayed_packets == 0 || *receipt_root == Hash32::ZERO {
                    return Err(ShareError::InvalidDigest);
                }
                // Relay work doesn't bind signal bits, so a relay share can't carry any.
                if share.signal_bits != 0 {
                    return Err(ShareError::UnboundSignalBits);
                }
                // Nor can it commit to a reward address.
                if share.reward.is_some() {
                    return Err(ShareError::UnboundReward);
                }
                Self::check_share_id(share, receipt_root)?;
                return Err(ShareError::EdgeRelayDisabled);
            }
        }
        Ok(())
    }

    /// The share id must be the one its fields and work digest give, so ids (used for parents,
    /// duplicates and seal commitments) can't be swapped between shares or carry other bits.
    fn check_share_id(share: &ComputeShare, work_digest: &Hash32) -> Result<(), ShareError> {
        let expected = compute_share_id(
            share.epoch,
            &share.author,
            &share.parents,
            work_digest,
            share.signal_bits,
        );
        if share.id == expected {
            Ok(())
        } else {
            Err(ShareError::IdMismatch)
        }
    }

    fn replace_share_at(&mut self, replace_idx: usize, new_share: ComputeShare) {
        let author = new_share.author;
        let new_id = new_share.id;
        let nonce_key = Self::work_nonce_key(&new_share);
        let old_share = core::mem::replace(&mut self.shares[replace_idx], new_share);

        self.id_index.remove(&old_share.id);
        self.retired_ids.insert(old_share.id);
        for p in &old_share.parents {
            if let Some(entry) = self.id_index.get_mut(p) {
                entry.1 = entry.1.saturating_sub(1);
            }
        }
        self.id_index.insert(new_id, (replace_idx, 0));
        if let Some(key) = nonce_key {
            self.seen_nonces.insert(key);
        }
        for p in &self.shares[replace_idx].parents {
            if let Some(entry) = self.id_index.get_mut(p) {
                entry.1 += 1;
            }
        }
        if let Some(worker_entry) = self.worker_index.get_mut(&author) {
            worker_entry.recompute_total_weight(&self.shares);
        }
    }

    /// Validates PoNC proof + DAG parent links and inserts `share` into the Epoch Share-DAG.
    pub fn submit_share(&mut self, share: ComputeShare) -> Result<(), ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        if self.id_index.contains_key(&share.id) || self.retired_ids.contains(&share.id) {
            return Err(ShareError::DuplicateShare(share.id));
        }
        let nonce_key = Self::work_nonce_key(&share);
        if let Some(key) = nonce_key
            && self.seen_nonces.contains(&key)
        {
            return Err(ShareError::DuplicateShare(share.id));
        }
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;

        let idx = self.shares.len();
        for p in &share.parents {
            if let Some(entry) = self.id_index.get_mut(p) {
                entry.1 += 1;
            }
        }
        self.id_index.insert(share.id, (idx, 0));
        if let Some(key) = nonce_key {
            self.seen_nonces.insert(key);
        }

        let author = share.author;
        let worker_entry = self.worker_index.entry(author).or_default();
        match &share.work {
            WorkProof::CpuVm { .. } => worker_entry.cpu_indices.push(idx),
            // Refused by `validate_work` above.
            WorkProof::EarnOnlyCpu { .. } => {}
            WorkProof::RecursiveZkState { .. } => worker_entry.zk_indices.push(idx),
            WorkProof::EdgeRelay { .. } => {
                worker_entry.relay_weight = worker_entry
                    .relay_weight
                    .saturating_add(share.verified_weight);
            }
        }
        self.shares.push(share);
        if let Some(entry) = self.worker_index.get_mut(&author) {
            entry.recompute_total_weight(&self.shares);
        }
        Ok(())
    }

    /// Validates `share` and retains up to `MAX_CPU_SHARES_PER_WORKER` highest-weight `CpuVm`
    /// shares per `author`, upgrading the weakest active
    /// slot even if child shares reference it (retaining the old ID in `retired_ids`).
    /// Returns `Ok(true)` if the Share-DAG was newly inserted or upgraded with higher compute weight.
    pub fn upsert_best_cpu_share(&mut self, share: ComputeShare) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let (kind_tag, nonce) = match &share.work {
            WorkProof::CpuVm { nonce, .. } => (0u8, *nonce),
            WorkProof::EarnOnlyCpu { .. } => return Err(ShareError::EarnOnlyRefused),
            WorkProof::RecursiveZkState { .. } => return self.upsert_best_zk_share(share),
            WorkProof::EdgeRelay { .. } => return Err(ShareError::EdgeRelayDisabled),
        };
        if self.id_index.contains_key(&share.id)
            || self.retired_ids.contains(&share.id)
            || self.seen_nonces.contains(&(share.author, kind_tag, nonce))
        {
            return Ok(false);
        }

        let replace_idx = if let Some(worker) = self.worker_index.get(&share.author) {
            let slots = &worker.cpu_indices;
            if slots.len() < MAX_CPU_SHARES_PER_WORKER {
                self.submit_share(share)?;
                return Ok(true);
            }
            let Some(rep_idx) = slots
                .iter()
                .copied()
                .min_by_key(|&idx| self.shares[idx].verified_weight)
            else {
                return Ok(false);
            };
            rep_idx
        } else {
            self.submit_share(share)?;
            return Ok(true);
        };

        if share.verified_weight <= self.shares[replace_idx].verified_weight {
            return Ok(false);
        }

        // Cryptographically validate the stronger candidate before replacing in-place:
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(replace_idx, share);
        Ok(true)
    }

    /// Retains at most 1 highest-weight `RecursiveZkState` share per `author` in the current epoch,
    /// upgrading in-place whenever GPU proving produces a deeper state-folding proof or covers more txs.
    pub fn upsert_best_zk_share(&mut self, share: ComputeShare) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let zk_nonce = match &share.work {
            WorkProof::RecursiveZkState { zk_nonce, .. } => {
                if !self.allow_recursive_zk {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                *zk_nonce
            }
            _ => return Err(ShareError::EdgeRelayDisabled),
        };
        if self.id_index.contains_key(&share.id)
            || self.retired_ids.contains(&share.id)
            || self.seen_nonces.contains(&(share.author, 2, zk_nonce))
        {
            return Ok(false);
        }
        let existing_idx = self
            .worker_index
            .get(&share.author)
            .and_then(|w| w.zk_indices.first().copied());
        let Some(idx) = existing_idx else {
            self.submit_share(share)?;
            return Ok(true);
        };
        if share.verified_weight <= self.shares[idx].verified_weight {
            return Ok(false);
        }
        // Validate candidate before replacing in-place (preserving old ID in `retired_ids`):
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(idx, share);
        Ok(true)
    }

    /// Returns the sum of `verified_weight` currently credited to `author` in this epoch.
    pub fn worker_weight(&self, author: &Address) -> u64 {
        self.worker_index
            .get(author)
            .map_or(0, |entry| entry.total_weight)
    }

    /// Smooth Phase-1 disinflationary curve approaching `TAIL_EPOCH_EMISSION_BITS`.
    /// Genesis premine before Epoch 0 settlement is strictly `0.000000 XCR`.
    pub fn phase1_epoch_emission(epoch: EpochId) -> Amount {
        // Halves the above-tail bootstrap bonus every 525,600 epochs (~1 year of 1-min epochs).
        let halvings = (epoch.0 / 525_600).min(63);
        let bonus = (INITIAL_EPOCH_EMISSION_BITS - TAIL_EPOCH_EMISSION_BITS) >> halvings;
        Amount::from_bits(TAIL_EPOCH_EMISSION_BITS + bonus)
    }

    /// Distributes epoch emission + `70%` of transaction fees proportionally across all Share-DAG
    /// contributors (convenience wrapper with `endurance_drip = 0`).
    pub fn settle_epoch(&self, collected_fees: Amount) -> EpochSettlement {
        self.settle_epoch_with_endurance(collected_fees, Amount::ZERO)
    }

    /// Distributes epoch emission + `70%` immediate worker fees + `endurance_drip` from the
    /// on-chain `SecurityEndurancePool` proportionally across all Share-DAG contributors, while
    /// routing `15%` to `endurance_deposited` and permanently burning `15%`.
    pub fn settle_epoch_with_endurance(
        &self,
        collected_fees: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(FeeSplit::compute(collected_fees), endurance_drip)
    }

    /// Settles an epoch whose fees were already part-burned as they were charged: the ledger
    /// burns each fee's `15%` the moment it charges it, so a seal settles only the unburned
    /// remainder, `unburned_fees`, and divides it `70 : 15` between the epoch's workers and the
    /// `SecurityEndurancePool` ([`FeeSplit::settle_unburned`]), burning nothing more. What the
    /// payouts and the pool receive is exactly `minted_emission + unburned_fees +
    /// endurance_drip`, to the bit; an epoch with no work pays its whole unburned fees into the
    /// pool and mints nothing.
    pub fn settle_epoch_unburned(
        &self,
        unburned_fees: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(FeeSplit::settle_unburned(unburned_fees), endurance_drip)
    }

    /// Settles an epoch on a network whose seals take the burn (`supply_floor_bps`): the fees
    /// were charged whole ([`FeeSplit::charged_for_seal`]), and the seal splits them
    /// `70 / 15 / 15` with [`FeeSplit::compute_with_supply_guard`], so while
    /// `circulating_supply` is below `supply_floor` the `15%` burn goes to the
    /// `SecurityEndurancePool` instead. Workers' `70%` is the same either way.
    pub fn settle_epoch_with_supply_guard(
        &self,
        fees: Amount,
        circulating_supply: Amount,
        supply_floor: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(
            FeeSplit::compute_with_supply_guard(fees, circulating_supply, supply_floor),
            endurance_drip,
        )
    }

    fn settle_split(&self, split: FeeSplit, endurance_drip: Amount) -> EpochSettlement {
        let minted_emission = Self::phase1_epoch_emission(self.epoch);
        let distributable_bits = minted_emission
            .saturating_add(split.worker_reward)
            .saturating_add(endurance_drip)
            .bits();

        // `worker_index` (`BTreeMap<Address, WorkerShareIndex>`) is already keyed in canonical `Address` order!
        // Apply `max_zk_share_bps` work-class quota when both CPU and ZK shares participate so
        // specialized datacenter provers can never crowd consumer `CpuVm` laptops out of committees:
        let raw_cpu_total: u128 = self
            .worker_index
            .values()
            .map(|e| e.cpu_and_relay_weight as u128)
            .sum();
        let raw_zk_total: u128 = self
            .worker_index
            .values()
            .map(|e| e.zk_weight as u128)
            .sum();
        let zk_cap_opt: Option<u128> =
            if self.max_zk_share_bps < 10_000 && raw_cpu_total > 0 && raw_zk_total > 0 {
                let cap = if self.max_zk_share_bps == 0 {
                    0
                } else {
                    (raw_cpu_total * (self.max_zk_share_bps as u128))
                        / ((10_000 - self.max_zk_share_bps) as u128)
                };
                (raw_zk_total > cap).then_some(cap)
            } else {
                None
            };

        let effective_weights: Vec<(Address, u64)> = self
            .worker_index
            .iter()
            .filter_map(|(&addr, entry)| {
                let eff_zk = match zk_cap_opt {
                    Some(cap) => {
                        let scaled = ((entry.zk_weight as u128) * cap) / raw_zk_total;
                        if entry.zk_weight > 0 && cap > 0 {
                            (scaled as u64).max(1)
                        } else {
                            scaled as u64
                        }
                    }
                    None => entry.zk_weight,
                };
                let w = entry.cpu_and_relay_weight.saturating_add(eff_zk);
                (w > 0).then_some((addr, w))
            })
            .collect();

        let total_weight: u128 = effective_weights.iter().map(|&(_, w)| w as u128).sum();
        if total_weight == 0 {
            return EpochSettlement {
                epoch: self.epoch,
                minted_emission: Amount::ZERO,
                worker_fee_pool: Amount::ZERO,
                endurance_drip: Amount::ZERO,
                // Nobody to pay: the workers' share of the fees waits in the pool too, so no
                // fee is lost, and so is the drip the caller already took out of the pool for
                // the workers, which goes back in. Otherwise those bits would leave the pool
                // and reach no one, and issued money would no longer equal circulating plus
                // burned plus pooled.
                endurance_deposited: split
                    .endurance_deposit
                    .saturating_add(split.worker_reward)
                    .saturating_add(endurance_drip),
                burned_fees: split.burned,
                payouts: Vec::new(),
            };
        }

        let mut allocated: u64 = 0;
        let mut payouts = Vec::with_capacity(effective_weights.len());
        for (addr, w) in effective_weights {
            let share_bits = ((distributable_bits as u128 * (w as u128)) / total_weight) as u64;
            allocated += share_bits;
            payouts.push((addr, Amount::from_bits(share_bits), w));
        }
        // Assign any integer division remainder bits deterministically to the highest-weight contributor.
        let remainder = distributable_bits.saturating_sub(allocated);
        if remainder > 0
            && let Some(top) = payouts.iter_mut().max_by_key(|(_, _, w)| *w)
        {
            top.1 = top.1.saturating_add(Amount::from_bits(remainder));
        }

        EpochSettlement {
            epoch: self.epoch,
            minted_emission,
            worker_fee_pool: split.worker_reward,
            endurance_drip,
            endurance_deposited: split.endurance_deposit,
            burned_fees: split.burned,
            payouts,
        }
    }
}
