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

//! Protocol-Native **Multi-Recipient Heartbeat Legacy Splits** Ledger Storage (`TAG_UPSERT_LEGACY_STATE = 45`).
//!
//! Stores per-account [`StoredLegacyState`] (`policy`, `last_active_epoch`, `claim_started_epoch`,
//! `finalized_epoch`) inside [`PersistentLedger::legacy_states`]:
//! - While an owner is active or inside the grace window (`finalized_epoch.is_none()`), recipient
//!   allocations use one-time stealth destinations + quantum-encrypted `540`-byte personal notes,
//!   and [`PersistentLedger::finalized_legacies`] strictly excludes every unfinalized policy so
//!   recipient wallets never scan or learn about living plans.
//! - Every `StoredLegacyState` is committed into the ledger's [`RadixMerkleSet`] (`legacy_leaf_hash`)
//!   and survives WAL replay and `compact_checkpoint()`.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Codec, Hash, Opt, Raw, SampleMode, Sampler, U8, U16, U64};
use xcr_crypto::domain_hash;
use xcr_types::{
    Address, Hash32, LEGACY_BPS_TOTAL, LEGACY_KEM_CT_BYTES, LegacyAllocation, LegacySplitPolicy,
    MAX_LEGACY_RECIPIENTS,
};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_fields::{ANY, Blob16, Counted8};
use crate::{LedgerState, WalRecord};

/// WAL record tag for [`WalRecord::UpsertLegacyState`].
pub const TAG_UPSERT_LEGACY_STATE: u8 = 45;

/// Materialized Heartbeat Legacy Split state for an account owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLegacyState {
    /// Active or finalized multi-recipient split configuration (`None` if cleared/unconfigured).
    pub policy: Option<LegacySplitPolicy>,
    /// Latest epoch in which `owner` proved liveness on-chain.
    pub last_active_epoch: u64,
    /// Epoch when the inactivity threshold elapsed and the grace window began (`None` while active).
    pub claim_started_epoch: Option<u64>,
    /// Epoch when the grace window completed and estate distribution finalized (`None` until finalized).
    pub finalized_epoch: Option<u64>,
}

impl StoredLegacyState {
    /// Creates an active [`StoredLegacyState`] anchored at `last_active_epoch`.
    #[inline]
    pub const fn new(policy: Option<LegacySplitPolicy>, last_active_epoch: u64) -> Self {
        Self {
            policy,
            last_active_epoch,
            claim_started_epoch: None,
            finalized_epoch: None,
        }
    }

    /// Returns `true` once estate distribution has finalized (`finalized_epoch.is_some()`).
    #[inline]
    pub const fn is_finalized(&self) -> bool {
        self.finalized_epoch.is_some()
    }

    /// Returns `true` if a claim has entered its grace period and has not yet finalized.
    #[inline]
    pub const fn is_claim_in_grace(&self) -> bool {
        self.claim_started_epoch.is_some() && self.finalized_epoch.is_none()
    }

    /// Returns `true` if `policy` is configured, no claim is active or finalized, and
    /// `current_epoch >= last_active_epoch + inactivity_epochs`.
    pub fn can_start_claim(&self, current_epoch: u64) -> bool {
        let Some(policy) = &self.policy else {
            return false;
        };
        self.claim_started_epoch.is_none()
            && self.finalized_epoch.is_none()
            && current_epoch
                >= self
                    .last_active_epoch
                    .saturating_add(policy.inactivity_epochs)
    }

    /// Returns `true` if a grace-period claim is in progress and
    /// `current_epoch >= claim_started_epoch + grace_epochs`.
    pub fn can_finalize(&self, current_epoch: u64) -> bool {
        let (Some(policy), Some(started), None) =
            (&self.policy, self.claim_started_epoch, self.finalized_epoch)
        else {
            return false;
        };
        current_epoch >= started.saturating_add(policy.grace_epochs)
    }

    /// Records that the owner spent at `epoch` (a payment certified then, or an operation of a
    /// seal of that epoch), advancing `last_active_epoch`. A claim in its grace window is
    /// cancelled only if it could not have started had this spend been known: nodes apply a
    /// payment at different moments, some before the seal that started the claim and some
    /// after, and both must end the same. Returns `true` if mutated.
    pub fn record_activity(&mut self, epoch: u64) -> bool {
        if self.finalized_epoch.is_some() {
            return false;
        }
        let mut changed = false;
        if epoch > self.last_active_epoch {
            self.last_active_epoch = epoch;
            changed = true;
        }
        if let (Some(started), Some(policy)) = (self.claim_started_epoch, &self.policy)
            && self
                .last_active_epoch
                .saturating_add(policy.inactivity_epochs)
                > started
        {
            self.claim_started_epoch = None;
            changed = true;
        }
        changed
    }

    /// Records owner liveness at `epoch`, advancing `last_active_epoch` and cancelling any
    /// in-progress grace-window claim if not yet finalized. Returns `true` if mutated.
    pub fn record_heartbeat(&mut self, epoch: u64) -> bool {
        if self.finalized_epoch.is_some() {
            return false;
        }
        let mut changed = false;
        if epoch > self.last_active_epoch {
            self.last_active_epoch = epoch;
            changed = true;
        }
        if self.claim_started_epoch.take().is_some() {
            changed = true;
        }
        changed
    }
}

/// An allocation's ML-KEM ciphertext: a `u16` length, then the bytes. It is either absent
/// (length 0) or exactly [`LEGACY_KEM_CT_BYTES`]; any other length is refused.
struct KemCiphertext;
impl Codec<Vec<u8>> for KemCiphertext {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Blob16(ANY).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Blob16(LEGACY_KEM_CT_BYTES)
            .take(bytes, pos)
            .filter(|v| v.is_empty() || v.len() == LEGACY_KEM_CT_BYTES)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        2 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let present = match s.mode {
            SampleMode::Smallest => false,
            SampleMode::Typical => s.next() & 1 == 1,
            SampleMode::Largest => true,
        };
        s.bytes(if present { LEGACY_KEM_CT_BYTES } else { 0 })
    }
}

struct_codec! {
    /// One recipient's share. A share of zero is refused.
    Allocation for LegacyAllocation {
        destination: Addr, share_bps: U16, ephemeral_pub: Raw, view_tag: U8,
        kem_ciphertext: KemCiphertext, sealed_note: Raw,
    } accept has_a_share
}

fn has_a_share(a: &LegacyAllocation) -> bool {
    a.share_bps != 0
}

struct_codec! {
    PolicyFields for LegacySplitPolicy {
        owner: Addr, inactivity_epochs: U64, grace_epochs: U64, deeds_recipient_index: U8,
        pool_owner_commitment: Hash, allocations: Counted8(MAX_LEGACY_RECIPIENTS, Allocation),
    }
}

/// A split policy. Its fields are those of [`PolicyFields`]; it is refused unless it has a
/// recipient, the deeds go to one of its recipients, and the shares add up to the whole.
/// Written by hand for those checks, and so that samples have shares that add up.
struct Policy;
impl Codec<LegacySplitPolicy> for Policy {
    fn put(&self, value: &LegacySplitPolicy, out: &mut Vec<u8>) {
        PolicyFields.put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<LegacySplitPolicy> {
        let policy = PolicyFields.take(bytes, pos)?;
        let shares: u32 = policy
            .allocations
            .iter()
            .map(|a| u32::from(a.share_bps))
            .sum();
        let valid = usize::from(policy.deeds_recipient_index) < policy.allocations.len()
            && shares == u32::from(LEGACY_BPS_TOTAL);
        valid.then_some(policy)
    }
    fn len(&self, value: &LegacySplitPolicy) -> usize {
        PolicyFields.len(value)
    }
    fn sample(&self, s: &mut Sampler) -> LegacySplitPolicy {
        let mut policy = PolicyFields.sample(s);
        if policy.allocations.is_empty() {
            policy.allocations.push(Allocation.sample(s));
        }
        let count = policy.allocations.len() as u16;
        for a in &mut policy.allocations {
            a.share_bps = LEGACY_BPS_TOTAL / count;
        }
        policy.allocations[0].share_bps += LEGACY_BPS_TOTAL % count;
        policy.deeds_recipient_index %= count as u8;
        policy
    }
}

struct_codec! {
    /// An owner's legacy state as a log record stores it, after the owner's address.
    pub LegacyState for StoredLegacyState {
        last_active_epoch: U64, claim_started_epoch: Opt(U64), finalized_epoch: Opt(U64),
        policy: Opt(Policy),
    }
}

/// Computes the canonical state-tree leaf digest for `(owner, state)`.
pub fn legacy_leaf_hash(owner: &Address, state: &StoredLegacyState) -> Hash32 {
    let mut encoded = Vec::with_capacity(32 + LegacyState.len(state));
    Addr.put(owner, &mut encoded);
    LegacyState.put(state, &mut encoded);
    domain_hash("XCR.STATE.LEGACY_SPLIT.V1", &[&encoded])
}

impl LedgerState {
    /// Applies a [`StoredLegacyState`] update in memory, maintaining the finalized index and
    /// [`RadixMerkleSet`] state commitment.
    pub fn apply_legacy_state_mem(
        &mut self,
        owner: Address,
        state: StoredLegacyState,
        update_tree: bool,
    ) {
        if state.finalized_epoch.is_some() {
            self.finalized_legacy_owners.insert(owner);
        } else {
            self.finalized_legacy_owners.remove(&owner);
        }
        let new_leaf = update_tree.then(|| legacy_leaf_hash(&owner, &state));
        let old = self.legacy_states.insert(owner, state);
        if update_tree {
            let old_leaf = old.as_ref().map(|o| legacy_leaf_hash(&owner, o));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Refreshes `owner`'s `last_active_epoch` when `owner` spends at `cur_epoch` (a payment's
    /// certified epoch, or the epoch of the seal an operation ran in), and cancels a claim in
    /// its grace window that this spend shows should not have started
    /// ([`StoredLegacyState::record_activity`]).
    pub fn touch_legacy_activity_mem(
        &mut self,
        owner: &Address,
        cur_epoch: u64,
        update_tree: bool,
    ) {
        let Some(existing) = self.legacy_states.get_mut(owner) else {
            return;
        };
        if existing.finalized_epoch.is_some()
            || (cur_epoch <= existing.last_active_epoch && existing.claim_started_epoch.is_none())
        {
            return;
        }
        let old_leaf = update_tree.then(|| legacy_leaf_hash(owner, existing));
        if existing.record_activity(cur_epoch) && update_tree {
            let new_leaf = legacy_leaf_hash(owner, existing);
            self.state_tree.replace(old_leaf.as_ref(), Some(new_leaf));
        }
    }

    /// The record of a standalone heartbeat for `owner` at `epoch`, if `owner` has an
    /// unfinalized legacy entry whose `last_active_epoch < epoch` or `claim_started_epoch.is_some()`.
    pub fn legacy_heartbeat_record(&self, owner: &Address, epoch: u64) -> Option<WalRecord> {
        let mut next_state = self.legacy_states.get(owner).cloned()?;
        if !next_state.record_heartbeat(epoch) {
            return None;
        }
        Some(WalRecord::UpsertLegacyState {
            owner: *owner,
            state: next_state,
        })
    }

    /// Looks up the [`StoredLegacyState`] for `owner`, if any.
    #[inline]
    pub fn legacy_state(&self, owner: &Address) -> Option<&StoredLegacyState> {
        self.legacy_states.get(owner)
    }

    /// Returns **only** finalized [`StoredLegacyState`] entries (`finalized_epoch.is_some()`)
    /// using the `O(|finalized|)` index, enforcing the privacy rule that wallets never scan
    /// living or grace-period policies.
    pub fn finalized_legacies(&self) -> Vec<&StoredLegacyState> {
        self.finalized_legacy_owners
            .iter()
            .filter_map(|owner| {
                self.legacy_states
                    .get(owner)
                    .filter(|s| s.finalized_epoch.is_some())
            })
            .collect()
    }

    /// Returns unfinalized legacy entries whose inactivity threshold has elapsed at `current_epoch`.
    pub fn legacies_ready_for_claim(
        &self,
        current_epoch: u64,
    ) -> Vec<(Address, &StoredLegacyState)> {
        self.legacy_states
            .iter()
            .filter(|(_, s)| s.can_start_claim(current_epoch))
            .map(|(&owner, s)| (owner, s))
            .collect()
    }

    /// Returns grace-period legacy entries ready to finalize distribution at `current_epoch`.
    pub fn legacies_ready_to_finalize(
        &self,
        current_epoch: u64,
    ) -> Vec<(Address, &StoredLegacyState)> {
        self.legacy_states
            .iter()
            .filter(|(_, s)| s.can_finalize(current_epoch))
            .map(|(&owner, s)| (owner, s))
            .collect()
    }

    pub fn add_legacy_leaves(&self, tree: &mut RadixMerkleSet) {
        for (owner, state) in &self.legacy_states {
            tree.insert(legacy_leaf_hash(owner, state));
        }
    }

    pub fn push_legacy_snapshot(&self, out: &mut Vec<WalRecord>) {
        for (&owner, state) in &self.legacy_states {
            out.push(WalRecord::UpsertLegacyState {
                owner,
                state: state.clone(),
            });
        }
    }
}

/// Default post-finalization window (`2 years` = `1,051,200` 1-minute epochs) for named heirs to
/// claim before unclaimed (pre-deceased / lost-key) shares cascade pro-rata to surviving heirs
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #19).
pub const DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS: u64 = 1_051_200;

/// Claimable cascading estate distribution tracker preventing pre-deceased or co-disaster heir
/// allocations from burning permanently into unspendable black-hole addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CascadingEstateEscrow {
    pub finalized_epoch: u64,
    pub claim_window_epochs: u64,
    pub shares_bps: Vec<u16>,
    pub claimed: Vec<bool>,
    pub cascaded: bool,
}

impl CascadingEstateEscrow {
    pub fn new(
        finalized_epoch: u64,
        claim_window_epochs: u64,
        shares_bps: Vec<u16>,
    ) -> Option<Self> {
        if shares_bps.is_empty()
            || claim_window_epochs == 0
            || shares_bps.iter().map(|&b| b as u32).sum::<u32>() != LEGACY_BPS_TOTAL as u32
        {
            return None;
        }
        let n = shares_bps.len();
        Some(Self {
            finalized_epoch,
            claim_window_epochs,
            shares_bps,
            claimed: vec![false; n],
            cascaded: false,
        })
    }

    pub fn claim_initial_share(
        &mut self,
        recipient_index: usize,
        total_estate: xcr_types::Amount,
    ) -> Option<xcr_types::Amount> {
        if self.cascaded || *self.claimed.get(recipient_index)? {
            return None;
        }
        self.claimed[recipient_index] = true;
        let bps = self.shares_bps[recipient_index] as u128;
        let bits = ((total_estate.bits() as u128) * bps / (LEGACY_BPS_TOTAL as u128)) as u64;
        Some(xcr_types::Amount::from_bits(bits))
    }

    /// After `finalized_epoch + claim_window_epochs`, distributes 100% of remaining unclaimed
    /// estate bits pro-rata across all surviving heirs who proved liveness (`claimed[i] == true`).
    pub fn cascade_unclaimed_to_survivors(
        &mut self,
        current_epoch: u64,
        total_estate: xcr_types::Amount,
    ) -> Option<Vec<(usize, xcr_types::Amount)>> {
        if self.cascaded
            || current_epoch
                < self
                    .finalized_epoch
                    .saturating_add(self.claim_window_epochs)
        {
            return None;
        }
        let mut already_paid_bits: u64 = 0;
        let mut survivor_weight_sum: u128 = 0;
        let mut survivors = Vec::new();
        for (idx, (&bps, &is_claimed)) in
            self.shares_bps.iter().zip(self.claimed.iter()).enumerate()
        {
            if is_claimed {
                let paid = ((total_estate.bits() as u128) * (bps as u128)
                    / (LEGACY_BPS_TOTAL as u128)) as u64;
                already_paid_bits = already_paid_bits.saturating_add(paid);
                survivor_weight_sum += bps as u128;
                survivors.push((idx, bps as u128));
            }
        }
        if survivors.is_empty() || survivor_weight_sum == 0 {
            return None;
        }
        self.cascaded = true;
        let remaining_bits = total_estate.bits().saturating_sub(already_paid_bits);
        if remaining_bits == 0 {
            return Some(Vec::new());
        }
        let mut allocated: u64 = 0;
        let mut payouts = Vec::with_capacity(survivors.len());
        for &(idx, w) in &survivors {
            let bonus = ((remaining_bits as u128) * w / survivor_weight_sum) as u64;
            allocated += bonus;
            payouts.push((idx, xcr_types::Amount::from_bits(bonus)));
        }
        let rem = remaining_bits.saturating_sub(allocated);
        if rem > 0
            && let Some(first) = payouts.first_mut()
        {
            first.1 = first.1.saturating_add(xcr_types::Amount::from_bits(rem));
        }
        Some(payouts)
    }
}
