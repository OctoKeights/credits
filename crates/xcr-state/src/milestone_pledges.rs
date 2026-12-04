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

//! **Milestone pledges** as the ledger keeps them (`xcr_contracts::milestone_pledges`, WAL
//! tag 53).
//!
//! A milestone pledge is a group pledge whose pot is released to the beneficiary in scheduled
//! tranches, and whose backers can veto the tranches not yet released. It is kept apart from
//! the plain pledge (`StoredGroupPledge`, tag 12), whose stored layout, record and leaf are
//! unchanged.
//!
//! Every change to a pledge is one `UpsertMilestonePledge` record carrying the whole pledge
//! after the change. While a pledge is live (open, funded with tranches to come, or ended with
//! refunds still owed) the money it holds is counted as locked in the supply check and its
//! leaf is in the state root; compaction and catch-up sync carry it. A pledge that has ended
//! and owes nothing holds no money and has no leaf, and is cleared away a month later.

use xcr_codec::struct_codec;
use xcr_contracts::milestone_pledges::{
    MAX_PLEDGE_BACKERS, MAX_TRANCHES, Tranche, released_amount, total_pledged,
};
use xcr_contracts::wire::{Addr, Amt, Codec, Hash, U8, U16, U64};
use xcr_crypto::domain_hash;
use xcr_types::{Address, Amount, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_fields::{AtMost, Counted8, Counted16, Text8};
use crate::{LedgerState, WalRecord};

/// WAL record tag for [`WalRecord::UpsertMilestonePledge`].
pub const TAG_UPSERT_MILESTONE_PLEDGE: u8 = 53;

/// Collecting pledges: the goal is not met and the deadline has not passed.
pub const MILESTONE_OPEN: u8 = 0;
/// The goal was met in time. Tranches are released as they fall due; backers may veto.
pub const MILESTONE_FUNDED: u8 = 1;
/// The deadline passed below the goal: every pledge goes back to its backer.
pub const MILESTONE_REFUNDED: u8 = 2;
/// The backers vetoed: the unreleased part goes back to them pro rata.
pub const MILESTONE_VETOED: u8 = 3;
/// Every tranche was released to the beneficiary.
pub const MILESTONE_COMPLETED: u8 = 4;

/// A milestone pledge as the ledger keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMilestonePledge {
    pub group_pledge_id: Hash32,
    pub creator: Address,
    pub beneficiary: Address,
    pub title: String,
    pub goal_amount: Amount,
    pub deadline_unix: u64,
    /// One of the `MILESTONE_*` states.
    pub status: u8,
    /// The schedule the creator signed.
    pub tranches: Vec<Tranche>,
    /// How many tranches, from the first, have been paid to the beneficiary.
    pub released_tranches: u8,
    /// What each backer pledged: one entry a backer, in increasing address order.
    pub pledges: Vec<(Address, Amount)>,
    /// The backers whose veto stands, in increasing address order.
    pub vetoes: Vec<Address>,
    /// Refunds decided and not yet paid, in increasing address order: after a veto or a missed
    /// goal, what each backer is due and has not received because their Pocket could not take
    /// it. The money stays held until it can be paid.
    pub owed: Vec<(Address, Amount)>,
    /// The time of the seal at which the pledge ended (refunded, vetoed or completed), and 0
    /// before that.
    pub closed_unix: u64,
}

impl StoredMilestonePledge {
    /// Everything pledged. This is the pot once the pledge is funded.
    pub fn total_pledged(&self) -> Amount {
        total_pledged(&self.pledges).unwrap_or(Amount::from_bits(u64::MAX))
    }

    /// What has been released to the beneficiary so far.
    pub fn released_amount(&self) -> Amount {
        released_amount(
            self.total_pledged(),
            &self.tranches,
            usize::from(self.released_tranches),
        )
    }

    /// The money the protocol holds for this pledge, in bits: the pledges while it is open,
    /// the unreleased part of the pot while it is funded, and the refunds still owed after it
    /// was refunded or vetoed.
    pub fn held_bits(&self) -> u128 {
        match self.status {
            MILESTONE_OPEN => u128::from(self.total_pledged().bits()),
            MILESTONE_FUNDED => u128::from(
                self.total_pledged()
                    .bits()
                    .saturating_sub(self.released_amount().bits()),
            ),
            MILESTONE_REFUNDED | MILESTONE_VETOED => {
                self.owed.iter().map(|(_, a)| u128::from(a.bits())).sum()
            }
            _ => 0,
        }
    }

    /// Whether the pledge is still part of consensus state: it can still change, or it still
    /// holds money. A pledge that is not live has no leaf and is not carried by compaction.
    pub fn is_live(&self) -> bool {
        match self.status {
            MILESTONE_OPEN | MILESTONE_FUNDED => true,
            MILESTONE_REFUNDED | MILESTONE_VETOED => !self.owed.is_empty(),
            _ => false,
        }
    }
}

struct_codec! {
    /// A tranche as a log record stores it.
    pub StoredTranche for Tranche { share_bps: U16, unlock_unix: U64 }
}

/// A stored pledge never says more tranches were released than it has.
fn released_within_schedule(p: &StoredMilestonePledge) -> bool {
    usize::from(p.released_tranches) <= p.tranches.len()
}

struct_codec! {
    /// A milestone pledge as a log record stores it.
    pub MilestonePledge for StoredMilestonePledge {
        group_pledge_id: Hash, creator: Addr, beneficiary: Addr, title: Text8(1..=48),
        goal_amount: Amt, deadline_unix: U64, status: AtMost(MILESTONE_COMPLETED),
        tranches: Counted8(MAX_TRANCHES, StoredTranche), released_tranches: U8,
        pledges: Counted16(MAX_PLEDGE_BACKERS, (Addr, Amt)),
        vetoes: Counted16(MAX_PLEDGE_BACKERS, Addr),
        owed: Counted16(MAX_PLEDGE_BACKERS, (Addr, Amt)), closed_unix: U64,
    } accept released_within_schedule
}

/// A live pledge's leaf in the state root: every stored field, in the stored layout, so two
/// nodes that disagree on any of them disagree on the root.
pub fn leaf_hash(p: &StoredMilestonePledge) -> Hash32 {
    let mut bytes = Vec::with_capacity(MilestonePledge.len(p));
    MilestonePledge.put(p, &mut bytes);
    domain_hash("XCR.STATE.MILESTONE_PLEDGE.V1", &[&bytes])
}

impl LedgerState {
    /// Stores a pledge's new state. Its money stays counted as locked, and its leaf stays in
    /// the state root, for as long as it is live.
    pub fn apply_milestone_pledge_mem(&mut self, pledge: StoredMilestonePledge, update_acc: bool) {
        let live = pledge.is_live();
        let new_locked = if live { pledge.held_bits() } else { 0 };
        let new_leaf = (update_acc && live).then(|| leaf_hash(&pledge));
        let old = self
            .milestone_pledges
            .insert(pledge.group_pledge_id, pledge);
        let old_live = old.as_ref().filter(|o| o.is_live());
        let old_locked = old_live.map_or(0, StoredMilestonePledge::held_bits);
        self.locked_contracts_total_bits =
            self.locked_contracts_total_bits - old_locked + new_locked;
        if update_acc {
            let old_leaf = old_live.map(leaf_hash);
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Adds every live pledge's leaf to a state tree being rebuilt and returns the money the
    /// pledges hold, in bits.
    pub fn milestone_pledges_into_tree(&self, tree: &mut RadixMerkleSet) -> u128 {
        let mut locked = 0u128;
        for p in self.milestone_pledges.values().filter(|p| p.is_live()) {
            locked += p.held_bits();
            tree.insert(leaf_hash(p));
        }
        locked
    }

    /// Snapshot records for compaction and catch-up sync, anchored to an already-spent id.
    pub fn push_milestone_pledge_snapshot(&self, anchor_tx: Hash32, out: &mut Vec<WalRecord>) {
        out.extend(
            self.milestone_pledges
                .values()
                .filter(|p| p.is_live())
                .map(|p| WalRecord::UpsertMilestonePledge {
                    tx_id: anchor_tx,
                    pledge: p.clone(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                }),
        );
    }

    /// Clears away pledges that ended at least `kept_secs` before `now_unix` and owe nothing.
    /// They have no leaf and hold no money, so the state root and the supply check do not
    /// move. Returns how many went.
    pub fn prune_milestone_pledges(&mut self, now_unix: u64, kept_secs: u64) -> usize {
        let before = self.milestone_pledges.len();
        self.milestone_pledges
            .retain(|_, p| p.is_live() || now_unix < p.closed_unix.saturating_add(kept_secs));
        before - self.milestone_pledges.len()
    }
}
