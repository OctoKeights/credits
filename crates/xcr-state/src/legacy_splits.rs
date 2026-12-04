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
use xcr_contracts::wire::{Addr, Codec, Flag01, Hash, Opt, Raw, SampleMode, Sampler, U8, U16, U64};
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
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #19). The rule table carries it as
/// `ProtocolRules::heir_claim_window_epochs`.
pub const DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS: u64 = 1_051_200;

/// WAL record tag for [`WalRecord::UpsertEstateEscrow`].
pub const TAG_UPSERT_ESTATE_ESCROW: u8 = 56;

/// Claimable cascading estate distribution tracker preventing pre-deceased or co-disaster heir
/// allocations from burning permanently into unspendable black-hole addresses.
///
/// The node keeps one for every estate distributed while the rule table's
/// `heir_claim_window_epochs` is non-zero. Each heir's share is paid where only that heir can
/// take it (their one-time stealth output, or a held payment to their address), and taking it
/// proves the heir alive. When the window closes (`finalized_epoch + claim_window_epochs`), what
/// was paid to the heirs who never claimed goes to those who did, pro rata to their shares, and
/// everything the estate receives afterwards goes to them alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CascadingEstateEscrow {
    /// Epoch the estate was first distributed.
    pub finalized_epoch: u64,
    /// Epochs after `finalized_epoch` the heirs have to claim.
    pub claim_window_epochs: u64,
    /// Each heir's share, in the plan's order.
    pub shares_bps: Vec<u16>,
    /// Which heirs claimed: filled in when the window closes.
    pub claimed: Vec<bool>,
    /// Bits of the estate paid into each heir's one-time stealth output before the window
    /// closed. Anyone can pay into such an output, and those payments reach nodes at different
    /// moments, so at the close only these bits are taken back from an heir who never claimed.
    pub stealth_paid_bits: Vec<u64>,
    /// The window has closed and any cascade was paid.
    pub cascaded: bool,
}

impl CascadingEstateEscrow {
    pub fn new(
        finalized_epoch: u64,
        claim_window_epochs: u64,
        shares_bps: Vec<u16>,
    ) -> Option<Self> {
        if shares_bps.is_empty()
            || shares_bps.len() > MAX_LEGACY_RECIPIENTS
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
            stealth_paid_bits: vec![0; n],
            cascaded: false,
        })
    }

    /// The first epoch at which the window is closed.
    pub const fn window_closes_at(&self) -> u64 {
        self.finalized_epoch
            .saturating_add(self.claim_window_epochs)
    }

    /// Whether the window closes at `current_epoch` (it has not closed already).
    pub const fn is_due(&self, current_epoch: u64) -> bool {
        !self.cascaded && current_epoch >= self.window_closes_at()
    }

    /// Records `bits` of the estate paid into heir `recipient_index`'s stealth output while the
    /// window is open.
    pub fn record_stealth_payment(&mut self, recipient_index: usize, bits: u64) {
        if !self.cascaded
            && let Some(paid) = self.stealth_paid_bits.get_mut(recipient_index)
        {
            *paid = paid.saturating_add(bits);
        }
    }

    /// Closes the window at `current_epoch`, recording which heirs claimed. `false` (and
    /// nothing changes) if it is not due or `claimed` does not name every heir.
    pub fn close_window(&mut self, current_epoch: u64, claimed: &[bool]) -> bool {
        if !self.is_due(current_epoch) || claimed.len() != self.shares_bps.len() {
            return false;
        }
        self.claimed = claimed.to_vec();
        self.cascaded = true;
        true
    }

    /// Splits `amount` between the heirs who claimed, pro rata to their shares, with any
    /// rounding remainder to the first of them; every other heir gets zero. `None` if nobody
    /// claimed.
    pub fn survivor_split(&self, amount: xcr_types::Amount) -> Option<Vec<xcr_types::Amount>> {
        let weight: u128 = self
            .shares_bps
            .iter()
            .zip(&self.claimed)
            .filter(|&(_, &c)| c)
            .map(|(&b, _)| b as u128)
            .sum();
        if weight == 0 {
            return None;
        }
        let mut split: Vec<xcr_types::Amount> = self
            .shares_bps
            .iter()
            .zip(&self.claimed)
            .map(|(&b, &c)| {
                let bits = if c {
                    ((amount.bits() as u128) * (b as u128) / weight) as u64
                } else {
                    0
                };
                xcr_types::Amount::from_bits(bits)
            })
            .collect();
        let allocated: u64 = split.iter().map(|a| a.bits()).sum();
        let rem = amount.bits().saturating_sub(allocated);
        if let Some(first) = self.claimed.iter().position(|&c| c) {
            split[first] = split[first].saturating_add(xcr_types::Amount::from_bits(rem));
        }
        Some(split)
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
        if !self.is_due(current_epoch) {
            return None;
        }
        let already_paid_bits: u64 = self
            .shares_bps
            .iter()
            .zip(&self.claimed)
            .filter(|&(_, &c)| c)
            .map(|(&bps, _)| {
                ((total_estate.bits() as u128) * (bps as u128) / (LEGACY_BPS_TOTAL as u128)) as u64
            })
            .sum();
        let remaining =
            xcr_types::Amount::from_bits(total_estate.bits().saturating_sub(already_paid_bits));
        let split = self.survivor_split(remaining)?;
        self.cascaded = true;
        if remaining.is_zero() {
            return Some(Vec::new());
        }
        Some(
            split
                .into_iter()
                .enumerate()
                .filter(|(i, _)| self.claimed[*i])
                .collect(),
        )
    }
}

/// An estate escrow as a log record stores it, after the deceased owner's address. Refused
/// unless it names at least one heir, the shares add up to the whole and the window is not
/// zero.
pub struct EstateEscrow;
impl Codec<CascadingEstateEscrow> for EstateEscrow {
    fn put(&self, value: &CascadingEstateEscrow, out: &mut Vec<u8>) {
        U64.put(&value.finalized_epoch, out);
        U64.put(&value.claim_window_epochs, out);
        Flag01.put(&value.cascaded, out);
        // Each heir: share, whether they claimed, and the estate bits paid into their output.
        Counted8(MAX_LEGACY_RECIPIENTS, (U16, Flag01, U64)).put(&heirs(value), out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<CascadingEstateEscrow> {
        let finalized_epoch = U64.take(bytes, pos)?;
        let claim_window_epochs = U64.take(bytes, pos)?;
        let cascaded = Flag01.take(bytes, pos)?;
        let heirs: Vec<(u16, bool, u64)> =
            Counted8(MAX_LEGACY_RECIPIENTS, (U16, Flag01, U64)).take(bytes, pos)?;
        let mut escrow = CascadingEstateEscrow::new(
            finalized_epoch,
            claim_window_epochs,
            heirs.iter().map(|h| h.0).collect(),
        )?;
        escrow.claimed = heirs.iter().map(|h| h.1).collect();
        escrow.stealth_paid_bits = heirs.iter().map(|h| h.2).collect();
        escrow.cascaded = cascaded;
        Some(escrow)
    }
    fn len(&self, value: &CascadingEstateEscrow) -> usize {
        8 + 8 + 1 + 1 + value.shares_bps.len() * 11
    }
    fn sample(&self, s: &mut Sampler) -> CascadingEstateEscrow {
        let heirs: Vec<(u16, bool, u64)> =
            Counted8(MAX_LEGACY_RECIPIENTS, (U16, Flag01, U64)).sample(s);
        let count = heirs.len().max(1);
        let mut shares = vec![LEGACY_BPS_TOTAL / count as u16; count];
        shares[0] += LEGACY_BPS_TOTAL % count as u16;
        let mut escrow = CascadingEstateEscrow::new(U64.sample(s), U64.sample(s).max(1), shares)
            .expect("sampled shares add up");
        for (i, h) in heirs.iter().enumerate() {
            escrow.claimed[i] = h.1;
            escrow.stealth_paid_bits[i] = h.2;
        }
        escrow.cascaded = Flag01.sample(s);
        escrow
    }
}

fn heirs(e: &CascadingEstateEscrow) -> Vec<(u16, bool, u64)> {
    e.shares_bps
        .iter()
        .zip(&e.claimed)
        .zip(&e.stealth_paid_bits)
        .map(|((&b, &c), &p)| (b, c, p))
        .collect()
}

/// Computes the canonical state-tree leaf digest for `(owner, escrow)`.
pub fn estate_escrow_leaf_hash(owner: &Address, escrow: &CascadingEstateEscrow) -> Hash32 {
    let mut encoded = Vec::with_capacity(32 + EstateEscrow.len(escrow));
    Addr.put(owner, &mut encoded);
    EstateEscrow.put(escrow, &mut encoded);
    domain_hash("XCR.STATE.ESTATE_ESCROW.V1", &[&encoded])
}

impl LedgerState {
    /// Applies an estate escrow update in memory, keeping the state tree in step.
    pub fn apply_estate_escrow_mem(
        &mut self,
        owner: Address,
        escrow: CascadingEstateEscrow,
        update_tree: bool,
    ) {
        let new_leaf = update_tree.then(|| estate_escrow_leaf_hash(&owner, &escrow));
        let old = self.estate_escrows.insert(owner, escrow);
        if update_tree {
            let old_leaf = old.as_ref().map(|o| estate_escrow_leaf_hash(&owner, o));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    pub fn add_estate_escrow_leaves(&self, tree: &mut RadixMerkleSet) {
        for (owner, escrow) in &self.estate_escrows {
            tree.insert(estate_escrow_leaf_hash(owner, escrow));
        }
    }

    pub fn push_estate_escrow_snapshot(&self, out: &mut Vec<WalRecord>) {
        for (&owner, escrow) in &self.estate_escrows {
            out.push(WalRecord::UpsertEstateEscrow {
                owner,
                escrow: escrow.clone(),
            });
        }
    }
}
