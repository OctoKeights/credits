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

//! **The release handover** in the ledger's state (`docs/UPGRADES.md` §11, item 4; WAL tags 59
//! and 60).
//!
//! The release keys retire for good once the network shows, from its own seals, that it is
//! broadly held and used. Every node measures the same thing from the same seals, so the epoch
//! the keys retired at is consensus state: its leaf is in the state root, compaction and
//! catch-up sync carry it, and a node that joins from a snapshot learns it with the rest of the
//! ledger.
//!
//! The measurement runs day by day (a day is `1,440` epochs, a thirtieth of the `43,200`-epoch
//! window of §3). A day counts only if the ledger applied every one of its seals. The keys retire
//! at the last seal of a day when all of these hold (decided by Sam Keightley on 2026-12-04):
//!
//! 1. **Compute nodes.** On each of the last 30 days, it took at least 10,000 authors, counted
//!    from the largest down, to make up more than half of that day's compute
//!    ([`HandoverThresholds::min_counted_authors`]). The minimum share an author needs to be
//!    counted is not a set number: it is the share of the smallest author still needed to reach
//!    half, so it follows the measured distribution. Work split across many small addresses
//!    adds nothing: an address counts only if it holds as much compute as the real nodes it
//!    would stand beside.
//! 2. **Concentration.** On each of those days, no author held more than `15%` of the day's
//!    compute: `100% - 85%`, the share that could block every release alone once releases need
//!    `85%` of compute. It is the line the release rule itself implies, not a separate choice.
//! 3. **Use.** Every one of the last `43,200` sealed epochs settled fees, and the fees settled
//!    in the last 30 days are at least those of the 30 days before: the network's use, judged
//!    against its own history, is not fading.
//!
//! Once the keys retire nothing is measured again: the handover is one way.

use std::collections::BTreeMap;

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Opt, U64};
use xcr_crypto::domain_hash;
use xcr_types::{Address, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_fields::Many;
use crate::wal_record::MAX_WAL_COLLECTION_ITEMS;
use crate::{LedgerState, WalRecord};

/// The compute and fees of one applied seal (`RecordSealCompute`).
pub const TAG_RECORD_SEAL_COMPUTE: u8 = 59;
/// The handover state as compaction and catch-up sync carry it (`RestoreReleaseHandover`).
pub const TAG_RESTORE_RELEASE_HANDOVER: u8 = 60;

/// The handover thresholds. Every network that records the handover uses [`Self::PHASE2`];
/// other values are for tests of the measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandoverThresholds {
    /// Authors, counted from the largest down, needed to make up more than half of a day's
    /// compute (`WHITEPAPER.md` §5.3: 10,000).
    pub min_counted_authors: u64,
    /// Epochs in a day.
    pub day_epochs: u64,
    /// Days in the window: the 30-day window of §3.
    pub window_days: u64,
    /// The share of compute, in basis points, a release needs once the keys retire (`85%`, the
    /// supermajority of §3, `xcr_consensus::governance::SUPERMAJORITY_COMPUTE_BPS`).
    pub release_supermajority_bps: u64,
}

impl HandoverThresholds {
    /// The Phase 2 thresholds, on every network that records the handover.
    pub const PHASE2: Self = Self {
        min_counted_authors: 10_000,
        day_epochs: 1_440,
        window_days: 30,
        release_supermajority_bps: 8_500,
    };

    /// Epochs in the window: `43,200` for [`Self::PHASE2`].
    pub const fn window_epochs(&self) -> u64 {
        self.day_epochs.saturating_mul(self.window_days)
    }
}

/// The scalar part of the handover state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HandoverSummary {
    /// The epoch whose seal retired the release keys, for good.
    pub keys_retired_at_epoch: Option<u64>,
    /// The last sealed epoch measured.
    pub last_epoch: Option<u64>,
    /// The day being measured (`epoch / day_epochs`).
    pub day: u64,
    /// Seals of that day the ledger applied so far.
    pub day_seals: u64,
    /// Fees, in bits, those seals settled.
    pub day_fee_bits: u64,
    /// Whole days in a row, up to the last closed one, that met the compute tests.
    pub qualifying_days: u64,
    /// Sealed epochs in a row, up to the last one, that settled fees.
    pub fee_run_epochs: u64,
    /// The fees of the last whole days in a row, oldest first: at most two windows' worth.
    pub fee_days: Vec<u64>,
}

struct_codec! {
    /// The handover summary as a log record stores it.
    pub Summary for HandoverSummary {
        keys_retired_at_epoch: Opt(U64), last_epoch: Opt(U64), day: U64, day_seals: U64,
        day_fee_bits: U64, qualifying_days: U64, fee_run_epochs: U64, fee_days: Many(U64),
    }
}

/// Each author's compute on the day being measured.
pub const DAY_COMPUTE: Many<(Addr, U64)> = Many((Addr, U64));

/// The handover as the ledger keeps it: the summary, and each author's compute on the day being
/// measured.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseHandoverState {
    pub summary: HandoverSummary,
    pub day_compute: BTreeMap<Address, u64>,
}

/// What one whole day showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DayMeasurement {
    /// Authors, counted from the largest down, needed to make up more than half the compute.
    pub counted_authors: u64,
    /// The largest author's share of the day's compute, in basis points.
    pub largest_share_bps: u64,
}

impl DayMeasurement {
    /// Measures one day's compute, each author's weight in `weights`. `None` for a day with no
    /// compute.
    pub fn of(weights: impl IntoIterator<Item = u64>) -> Option<Self> {
        let mut sorted: Vec<u64> = weights.into_iter().filter(|w| *w > 0).collect();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        let total: u128 = sorted.iter().map(|w| u128::from(*w)).sum();
        let largest = u128::from(*sorted.first()?);
        let mut counted = 0u64;
        let mut held = 0u128;
        for w in &sorted {
            held += u128::from(*w);
            counted += 1;
            if held.saturating_mul(2) > total {
                break;
            }
        }
        Some(Self {
            counted_authors: counted,
            largest_share_bps: u64::try_from(largest * 10_000 / total).unwrap_or(u64::MAX),
        })
    }

    /// Whether the day meets the compute tests (1 and 2 of the module docs). The largest author
    /// may hold the blocking share exactly: with `85%` needed, `15%` alone cannot block.
    pub fn meets(&self, th: &HandoverThresholds) -> bool {
        self.counted_authors >= th.min_counted_authors
            && self.largest_share_bps <= 10_000u64.saturating_sub(th.release_supermajority_bps)
    }
}

fn summary_leaf_hash(s: &HandoverSummary) -> Option<Hash32> {
    if *s == HandoverSummary::default() {
        return None;
    }
    let mut bytes = Vec::new();
    xcr_contracts::wire::Codec::put(&Summary, s, &mut bytes);
    Some(domain_hash("XCR.STATE.RELEASE_HANDOVER.V1", &[&bytes]))
}

fn day_leaf_hash(author: &Address, weight: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.RELEASE_HANDOVER_DAY.V1",
        &[author.as_bytes(), &weight.to_le_bytes()],
    )
}

impl ReleaseHandoverState {
    /// Whether there is nothing to keep: the ledger keeps no leaf for it.
    pub fn is_empty(&self) -> bool {
        self.summary == HandoverSummary::default() && self.day_compute.is_empty()
    }

    /// The epoch the release keys retired at, if they have.
    pub const fn keys_retired_at_epoch(&self) -> Option<u64> {
        self.summary.keys_retired_at_epoch
    }

    fn set_day_weight(
        &mut self,
        author: Address,
        weight: u64,
        tree: &mut Option<&mut RadixMerkleSet>,
    ) {
        let old = if weight == 0 {
            self.day_compute.remove(&author)
        } else {
            self.day_compute.insert(author, weight)
        };
        if let Some(tree) = tree.as_deref_mut() {
            tree.replace(
                old.map(|w| day_leaf_hash(&author, w)).as_ref(),
                (weight > 0).then(|| day_leaf_hash(&author, weight)),
            );
        }
    }

    fn clear_day(&mut self, tree: &mut Option<&mut RadixMerkleSet>) {
        let day = std::mem::take(&mut self.day_compute);
        if let Some(tree) = tree.as_deref_mut() {
            for (author, w) in &day {
                tree.remove(&day_leaf_hash(author, *w));
            }
        }
        self.summary.day_seals = 0;
        self.summary.day_fee_bits = 0;
    }

    /// Measures the seal of `epoch`: the fees it settled and each author's verified weight.
    /// Returns `true` if this seal retired the keys. A seal at or before one already measured,
    /// or any seal once the keys retired, changes nothing.
    pub fn observe_seal(
        &mut self,
        epoch: u64,
        fee_bits: u64,
        authors: &[(Address, u64)],
        th: &HandoverThresholds,
        mut tree: Option<&mut RadixMerkleSet>,
    ) -> bool {
        let s = &self.summary;
        if s.keys_retired_at_epoch.is_some() || s.last_epoch.is_some_and(|last| epoch <= last) {
            return false;
        }
        let day_epochs = th.day_epochs.max(1);
        let old_leaf = summary_leaf_hash(&self.summary);
        let follows = self
            .summary
            .last_epoch
            .is_some_and(|last| last.checked_add(1) == Some(epoch));
        if !follows {
            // The first seal measured, or one after a gap: nothing before it counts.
            self.clear_day(&mut tree);
            let s = &mut self.summary;
            s.qualifying_days = 0;
            s.fee_run_epochs = 0;
            s.fee_days.clear();
            s.day = epoch / day_epochs;
        }
        let s = &mut self.summary;
        s.last_epoch = Some(epoch);
        s.day_seals += 1;
        s.day_fee_bits = s.day_fee_bits.saturating_add(fee_bits);
        s.fee_run_epochs = if fee_bits > 0 {
            s.fee_run_epochs + 1
        } else {
            0
        };
        for &(author, w) in authors {
            if w > 0 {
                let now = self.day_compute.get(&author).copied().unwrap_or(0);
                self.set_day_weight(author, now.saturating_add(w), &mut tree);
            }
        }
        let mut retired = false;
        if (epoch + 1).is_multiple_of(day_epochs) {
            retired = self.close_day(epoch, th, &mut tree);
        }
        if let Some(tree) = tree {
            tree.replace(old_leaf.as_ref(), summary_leaf_hash(&self.summary));
        }
        retired
    }

    /// Closes the day whose last seal is `epoch`, and retires the keys if every test holds.
    fn close_day(
        &mut self,
        epoch: u64,
        th: &HandoverThresholds,
        tree: &mut Option<&mut RadixMerkleSet>,
    ) -> bool {
        let whole = self.summary.day_seals == th.day_epochs.max(1);
        let compute_ok = whole
            && DayMeasurement::of(self.day_compute.values().copied()).is_some_and(|d| d.meets(th));
        let day_fees = self.summary.day_fee_bits;
        self.clear_day(tree);
        let s = &mut self.summary;
        s.day += 1;
        if !whole {
            s.qualifying_days = 0;
            s.fee_days.clear();
            return false;
        }
        s.qualifying_days = if compute_ok { s.qualifying_days + 1 } else { 0 };
        s.fee_days.push(day_fees);
        let keep = usize::try_from(th.window_days.saturating_mul(2)).unwrap_or(usize::MAX);
        if s.fee_days.len() > keep {
            let extra = s.fee_days.len() - keep;
            s.fee_days.drain(..extra);
        }
        if s.qualifying_days >= th.window_days
            && s.fee_run_epochs >= th.window_epochs()
            && fees_not_fading(&s.fee_days, th.window_days)
        {
            self.summary = HandoverSummary {
                keys_retired_at_epoch: Some(epoch),
                last_epoch: Some(epoch),
                ..HandoverSummary::default()
            };
            return true;
        }
        false
    }

    /// The records that rebuild this state on an empty ledger: the summary in each, and the
    /// day's compute split across them.
    pub fn snapshot_records(&self) -> Vec<WalRecord> {
        if self.is_empty() {
            return Vec::new();
        }
        let day: Vec<(Address, u64)> = self.day_compute.iter().map(|(a, w)| (*a, *w)).collect();
        if day.is_empty() {
            return vec![WalRecord::RestoreReleaseHandover {
                summary: self.summary.clone(),
                day_compute: Vec::new(),
            }];
        }
        day.chunks(MAX_WAL_COLLECTION_ITEMS)
            .map(|chunk| WalRecord::RestoreReleaseHandover {
                summary: self.summary.clone(),
                day_compute: chunk.to_vec(),
            })
            .collect()
    }

    /// Applies a `RestoreReleaseHandover` record: sets the summary and the listed authors'
    /// compute for the day.
    pub fn restore(
        &mut self,
        summary: HandoverSummary,
        day_compute: &[(Address, u64)],
        mut tree: Option<&mut RadixMerkleSet>,
    ) {
        let old_leaf = summary_leaf_hash(&self.summary);
        self.summary = summary;
        for &(author, w) in day_compute {
            self.set_day_weight(author, w, &mut tree);
        }
        if let Some(tree) = tree {
            tree.replace(old_leaf.as_ref(), summary_leaf_hash(&self.summary));
        }
    }

    /// Adds this state's leaves to a state tree being rebuilt.
    pub fn add_leaves(&self, tree: &mut RadixMerkleSet) {
        if let Some(leaf) = summary_leaf_hash(&self.summary) {
            tree.insert(leaf);
        }
        for (author, w) in &self.day_compute {
            tree.insert(day_leaf_hash(author, *w));
        }
    }
}

/// The fees of the last window are at least those of the window before. Needs two whole
/// windows of days in a row.
fn fees_not_fading(fee_days: &[u64], window_days: u64) -> bool {
    let Ok(w) = usize::try_from(window_days) else {
        return false;
    };
    if w == 0 || fee_days.len() < w.saturating_mul(2) {
        return false;
    }
    let (earlier, latest) = fee_days[fee_days.len() - 2 * w..].split_at(w);
    let sum = |d: &[u64]| d.iter().map(|f| u128::from(*f)).sum::<u128>();
    sum(latest) >= sum(earlier)
}

impl LedgerState {
    /// The epoch the release keys retired at, as the ledger recorded it.
    pub const fn release_keys_retired_at_epoch(&self) -> Option<u64> {
        self.release_handover.keys_retired_at_epoch()
    }

    /// Applies a `RecordSealCompute` record with the Phase 2 thresholds.
    pub fn apply_seal_compute_mem(
        &mut self,
        epoch: u64,
        fee_bits: u64,
        authors: &[(Address, u64)],
        update_acc: bool,
    ) {
        let tree = update_acc.then_some(&mut self.state_tree);
        self.release_handover.observe_seal(
            epoch,
            fee_bits,
            authors,
            &HandoverThresholds::PHASE2,
            tree,
        );
    }

    /// Applies a `RestoreReleaseHandover` record.
    pub fn apply_restore_release_handover_mem(
        &mut self,
        summary: HandoverSummary,
        day_compute: &[(Address, u64)],
        update_acc: bool,
    ) {
        let tree = update_acc.then_some(&mut self.state_tree);
        self.release_handover.restore(summary, day_compute, tree);
    }

    /// Snapshot records for compaction and catch-up sync.
    pub fn push_release_handover_snapshot(&self, out: &mut Vec<WalRecord>) {
        out.extend(self.release_handover.snapshot_records());
    }
}

#[cfg(test)]
#[path = "release_handover_attack_tests.rs"]
mod tests;
