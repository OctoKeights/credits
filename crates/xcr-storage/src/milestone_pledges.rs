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
use crate::{PersistentLedger, WalRecord};

/// WAL record tag for [`WalRecord::UpsertMilestonePledge`].
pub(crate) const TAG_UPSERT_MILESTONE_PLEDGE: u8 = 53;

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
    pub(crate) StoredTranche for Tranche { share_bps: U16, unlock_unix: U64 }
}

/// A stored pledge never says more tranches were released than it has.
fn released_within_schedule(p: &StoredMilestonePledge) -> bool {
    usize::from(p.released_tranches) <= p.tranches.len()
}

struct_codec! {
    /// A milestone pledge as a log record stores it.
    pub(crate) MilestonePledge for StoredMilestonePledge {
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
pub(crate) fn leaf_hash(p: &StoredMilestonePledge) -> Hash32 {
    let mut bytes = Vec::with_capacity(MilestonePledge.len(p));
    MilestonePledge.put(p, &mut bytes);
    domain_hash("XCR.STATE.MILESTONE_PLEDGE.V1", &[&bytes])
}

impl PersistentLedger {
    /// Stores a pledge's new state. Its money stays counted as locked, and its leaf stays in
    /// the state root, for as long as it is live.
    pub(crate) fn apply_milestone_pledge_mem(
        &mut self,
        pledge: StoredMilestonePledge,
        update_acc: bool,
    ) {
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
    pub(crate) fn milestone_pledges_into_tree(&self, tree: &mut RadixMerkleSet) -> u128 {
        let mut locked = 0u128;
        for p in self.milestone_pledges.values().filter(|p| p.is_live()) {
            locked += p.held_bits();
            tree.insert(leaf_hash(p));
        }
        locked
    }

    /// Snapshot records for compaction and catch-up sync, anchored to an already-spent id.
    pub(crate) fn push_milestone_pledge_snapshot(
        &self,
        anchor_tx: Hash32,
        out: &mut Vec<WalRecord>,
    ) {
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
    pub(crate) fn prune_milestone_pledges(&mut self, now_unix: u64, kept_secs: u64) -> usize {
        let before = self.milestone_pledges.len();
        self.milestone_pledges
            .retain(|_, p| p.is_live() || now_unix < p.closed_unix.saturating_add(kept_secs));
        before - self.milestone_pledges.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_types::{EpochId, PocketState};

    const DEADLINE: u64 = 1_900_000_000;

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn addr(n: u8) -> Address {
        Address::from_bytes([n; 32])
    }

    fn temp_wal(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("xcr_mp_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.wal")
    }

    fn pledge(status: u8) -> StoredMilestonePledge {
        StoredMilestonePledge {
            group_pledge_id: Hash32::from_bytes([0x77; 32]),
            creator: addr(1),
            beneficiary: addr(2),
            title: "Bridge repair".to_owned(),
            goal_amount: xcr(30),
            deadline_unix: DEADLINE,
            status,
            tranches: vec![
                Tranche {
                    share_bps: 2_500,
                    unlock_unix: 0,
                },
                Tranche {
                    share_bps: 3_500,
                    unlock_unix: DEADLINE + 100,
                },
                Tranche {
                    share_bps: 4_000,
                    unlock_unix: DEADLINE + 200,
                },
            ],
            released_tranches: 0,
            pledges: vec![(addr(3), xcr(10)), (addr(4), xcr(30))],
            vetoes: Vec::new(),
            owed: Vec::new(),
            closed_unix: 0,
        }
    }

    fn record(n: u8, pledge: StoredMilestonePledge) -> WalRecord {
        WalRecord::UpsertMilestonePledge {
            tx_id: Hash32::from_bytes([n; 32]),
            pledge,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        }
    }

    #[test]
    fn record_round_trips_under_tag_53() {
        let mut p = pledge(MILESTONE_VETOED);
        p.released_tranches = 1;
        p.vetoes = vec![addr(4)];
        p.owed = vec![(addr(3), xcr(7))];
        p.closed_unix = DEADLINE + 50;
        let rec = WalRecord::UpsertMilestonePledge {
            tx_id: Hash32::from_bytes([1; 32]),
            pledge: p,
            pocket_updates: vec![(addr(4), xcr(22))],
            fee_burned: Amount::from_bits(3),
        };
        let mut out = Vec::new();
        let tag = rec.encode_payload_into(&mut out);
        assert_eq!(tag, 53);
        assert_eq!(out.len(), rec.payload_size_hint());
        assert_eq!(WalRecord::decode(tag, &out), Some(rec));
        assert!(crate::wal_codec::is_known_wal_tag(53));
    }

    #[test]
    fn a_record_that_released_more_tranches_than_it_has_is_refused() {
        let mut p = pledge(MILESTONE_FUNDED);
        p.released_tranches = 4;
        let mut bytes = Vec::new();
        MilestonePledge.put(&p, &mut bytes);
        assert_eq!(MilestonePledge.take(&bytes, &mut 0), None);
        p.released_tranches = 3;
        let mut bytes = Vec::new();
        MilestonePledge.put(&p, &mut bytes);
        assert_eq!(MilestonePledge.take(&bytes, &mut 0), Some(p));
    }

    #[test]
    fn held_money_follows_the_state() {
        let open = pledge(MILESTONE_OPEN);
        assert_eq!(open.held_bits(), u128::from(xcr(40).bits()));
        let mut funded = pledge(MILESTONE_FUNDED);
        assert_eq!(funded.held_bits(), u128::from(xcr(40).bits()));
        funded.released_tranches = 1;
        assert_eq!(funded.released_amount(), xcr(10));
        assert_eq!(funded.held_bits(), u128::from(xcr(30).bits()));
        funded.released_tranches = 3;
        assert_eq!(funded.held_bits(), 0);
        let mut vetoed = pledge(MILESTONE_VETOED);
        vetoed.released_tranches = 1;
        assert_eq!(vetoed.held_bits(), 0);
        assert!(!vetoed.is_live());
        vetoed.owed = vec![(addr(3), xcr(7))];
        assert_eq!(vetoed.held_bits(), u128::from(xcr(7).bits()));
        assert!(vetoed.is_live());
        assert_eq!(pledge(MILESTONE_COMPLETED).held_bits(), 0);
        assert!(!pledge(MILESTONE_COMPLETED).is_live());
        assert!(!pledge(MILESTONE_REFUNDED).is_live());
    }

    /// Every stored field is in the leaf.
    #[test]
    fn leaf_covers_every_field() {
        let base = pledge(MILESTONE_FUNDED);
        let mut variants = vec![base.clone(); 13];
        variants[1].group_pledge_id = Hash32::from_bytes([0x78; 32]);
        variants[2].creator = addr(9);
        variants[3].beneficiary = addr(9);
        variants[4].title.push('!');
        variants[5].goal_amount = xcr(31);
        variants[6].deadline_unix += 1;
        variants[7].status = MILESTONE_OPEN;
        variants[8].tranches[2].unlock_unix += 1;
        variants[9].released_tranches = 1;
        variants[10].pledges[0].1 = xcr(11);
        variants[11].vetoes = vec![addr(3)];
        variants[12].owed = vec![(addr(3), xcr(1))];
        let mut closed = base.clone();
        closed.closed_unix = 5;
        variants.push(closed);
        let distinct: std::collections::BTreeSet<_> = variants.iter().map(leaf_hash).collect();
        assert_eq!(distinct.len(), variants.len());
    }

    /// A pledge's money is in the supply check and its leaf in the state root; both are the
    /// same after a restart (WAL replay), after compaction, and on a ledger rebuilt from the
    /// snapshot records catch-up sync sends. A pledge that has ended and owes nothing holds
    /// nothing, has no leaf, and is cleared away a month later without moving the root.
    #[test]
    fn pledge_survives_restart_compaction_and_sync_and_ends_clean() {
        let path = temp_wal("restart");
        let mut ledger = PersistentLedger::open(&path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: xcr(100),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [1; 32]);
        let backer = kp.address();
        ledger
            .append(WalRecord::UpsertPocket {
                address: backer,
                public_key: kp.public_key(),
                state: PocketState::new(xcr(100), xcr(500)),
            })
            .unwrap();
        let empty_root = ledger.state_merkle_root();
        let accounted = ledger.total_live_accounted_bits();

        // The backer pledges 40: the money leaves the Pocket and is held by the pledge.
        let mut p = pledge(MILESTONE_FUNDED);
        p.pledges = vec![(backer, xcr(40))];
        let tx_id = Hash32::from_bytes([0x53; 32]);
        ledger
            .append(WalRecord::UpsertMilestonePledge {
                tx_id,
                pledge: p.clone(),
                pocket_updates: vec![(backer, xcr(60))],
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        assert_eq!(ledger.total_live_accounted_bits(), accounted);
        assert_eq!(ledger.supply_check_report().locked_contracts_total, xcr(40));
        assert!(ledger.spent_nullifiers.contains(&tx_id));
        let root = ledger.state_merkle_root();
        assert_ne!(root, empty_root);

        // What catch-up sync sends rebuilds the same pledge.
        let snapshot = ledger.contract_snapshot_records(Some(tx_id));
        assert!(snapshot.iter().any(
            |r| matches!(r, WalRecord::UpsertMilestonePledge { pledge, pocket_updates, .. }
                if *pledge == p && pocket_updates.is_empty())
        ));
        drop(ledger);

        let mut ledger = PersistentLedger::open(&path).unwrap();
        assert_eq!(ledger.state_merkle_root(), root);
        assert_eq!(ledger.milestone_pledges[&p.group_pledge_id], p);
        ledger.compact_checkpoint().unwrap();
        assert_eq!(ledger.state_merkle_root(), root);
        drop(ledger);
        let mut ledger = PersistentLedger::open(&path).unwrap();
        assert_eq!(ledger.state_merkle_root(), root);
        assert_eq!(ledger.milestone_pledges[&p.group_pledge_id], p);
        assert_eq!(ledger.total_live_accounted_bits(), accounted);

        // A veto refund the backer cannot take yet: all 40 stay held as owed.
        let mut vetoed = p.clone();
        vetoed.status = MILESTONE_VETOED;
        vetoed.vetoes = vec![backer];
        vetoed.owed = vec![(backer, xcr(40))];
        vetoed.closed_unix = DEADLINE + 10;
        ledger.append(record(2, vetoed.clone())).unwrap();
        assert_eq!(ledger.supply_check_report().locked_contracts_total, xcr(40));
        assert_eq!(ledger.total_live_accounted_bits(), accounted);
        // A live pledge is never cleared away, however old.
        assert_eq!(ledger.prune_closed_contracts(u64::MAX, 3_600), 0);
        let owed_root = ledger.state_merkle_root();
        drop(ledger);
        let mut ledger = PersistentLedger::open(&path).unwrap();
        assert_eq!(ledger.state_merkle_root(), owed_root);

        // Paid: the pledge holds nothing and its leaf is gone.
        let mut paid = vetoed.clone();
        paid.owed.clear();
        ledger
            .append(WalRecord::UpsertMilestonePledge {
                tx_id: Hash32::from_bytes([3; 32]),
                pledge: paid,
                pocket_updates: vec![(backer, xcr(100))],
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        assert_eq!(
            ledger.supply_check_report().locked_contracts_total,
            Amount::ZERO
        );
        assert_eq!(ledger.total_live_accounted_bits(), accounted);
        let ended_root = ledger.state_merkle_root();
        assert_ne!(ended_root, owed_root);

        // It stays a month for wallets to read, then goes, and the root does not move.
        let month = 30 * 86_400;
        assert_eq!(
            ledger.prune_closed_contracts(DEADLINE + 10 + month - 1, 3_600),
            0
        );
        assert_eq!(ledger.milestone_pledges.len(), 1);
        assert_eq!(
            ledger.prune_closed_contracts(DEADLINE + 10 + month, 3_600),
            1
        );
        assert!(ledger.milestone_pledges.is_empty());
        assert_eq!(ledger.state_merkle_root(), ended_root);
        ledger.compact_checkpoint().unwrap();
        drop(ledger);
        let ledger = PersistentLedger::open(&path).unwrap();
        assert_eq!(ledger.state_merkle_root(), ended_root);
        assert!(ledger.milestone_pledges.is_empty());
        // The pledge's id stays spent, so its creation cannot be replayed.
        assert!(ledger.spent_nullifiers.contains(&tx_id));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
