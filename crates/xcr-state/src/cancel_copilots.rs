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

//! **Registered co-pilots** for cancellable sends (`xcr_contracts::cancel_copilot`, WAL tag 51).
//!
//! An owner may register one other key as their co-pilot: a key that may cancel the owner's
//! cancellable sends while their window is open, and do nothing else. The ledger keeps one
//! record per owner: the co-pilot in force, and a change that has been accepted and is waiting
//! for its time. The record is consensus state: its leaf is in the state root, compaction and
//! catch-up sync carry it, and it is replayed from the log on restart.
//!
//! A change in waiting is never applied by a timer. Whoever reads the record asks
//! `effective_copilot` for the key in force at a seal's time, so every node gets the same
//! answer from the same record.

use xcr_codec::struct_codec;
use xcr_contracts::cancel_copilot::{CopilotChange, CopilotRecord};
use xcr_contracts::wire::{Addr, Opt, Pubkey, U64};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_types::{Address, Amount, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::{LedgerState, WalRecord};

pub const TAG_UPSERT_COPILOT: u8 = 51;

/// An owner's co-pilot record as the ledger keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredCopilot {
    pub owner: Address,
    /// The co-pilot in force until `pending` takes over.
    pub current: Option<PublicKey>,
    /// A change in waiting: the co-pilot there will be (`None` for no co-pilot), and the time
    /// from which it is in force.
    pub pending: Option<(Option<PublicKey>, u64)>,
}

impl StoredCopilot {
    /// The stored form of `record` for `owner`.
    pub fn from_record(owner: Address, record: &CopilotRecord) -> Self {
        Self {
            owner,
            current: record.current,
            pending: record
                .pending
                .map(|change| (change.target(), record.pending_effective_unix)),
        }
    }

    /// The record the pure rules work on.
    pub fn record(&self) -> CopilotRecord {
        CopilotRecord {
            current: self.current,
            pending: self.pending.map(|(target, _)| match target {
                Some(key) => CopilotChange::Set(key),
                None => CopilotChange::Remove,
            }),
            pending_effective_unix: self.pending.map_or(0, |(_, at)| at),
        }
    }

    /// Whether the record says nothing: no co-pilot and no change in waiting. The ledger keeps
    /// no entry and no leaf for it.
    pub const fn is_empty(&self) -> bool {
        self.current.is_none() && self.pending.is_none()
    }
}

struct_codec! {
    /// A co-pilot record as a log record stores it.
    pub Copilot for StoredCopilot {
        owner: Addr, current: Opt(Pubkey), pending: Opt((Opt(Pubkey), U64)),
    }
}

/// 34 bytes for a key that may be absent: 1, the scheme and the key root, or all zero.
fn key_bytes(key: Option<&PublicKey>) -> [u8; 34] {
    let mut out = [0u8; 34];
    if let Some(key) = key {
        out[0] = 1;
        out[1] = key.scheme as u8;
        out[2..].copy_from_slice(key.merkle_root.as_bytes());
    }
    out
}

/// A co-pilot record's leaf in the state root.
pub fn copilot_leaf_hash(c: &StoredCopilot) -> Hash32 {
    let (has_pending, pending_key, pending_at) = match &c.pending {
        Some((key, at)) => (1u8, key_bytes(key.as_ref()), *at),
        None => (0u8, [0u8; 34], 0),
    };
    domain_hash(
        "XCR.STATE.CANCEL_COPILOT.V1",
        &[
            c.owner.as_bytes(),
            &key_bytes(c.current.as_ref()),
            &[has_pending],
            &pending_key,
            &pending_at.to_le_bytes(),
        ],
    )
}

impl LedgerState {
    /// Stores an owner's new co-pilot record. An empty one removes the entry and its leaf.
    pub fn apply_copilot_mem(&mut self, copilot: StoredCopilot, update_acc: bool) {
        let new_leaf = (!copilot.is_empty()).then(|| copilot_leaf_hash(&copilot));
        let old = if copilot.is_empty() {
            self.cancel_copilots.remove(&copilot.owner)
        } else {
            self.cancel_copilots.insert(copilot.owner, copilot)
        };
        if update_acc {
            let old_leaf = old.as_ref().map(copilot_leaf_hash);
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Adds every co-pilot record to a state tree being rebuilt.
    pub fn add_copilot_leaves(&self, tree: &mut RadixMerkleSet) {
        for c in self.cancel_copilots.values() {
            tree.insert(copilot_leaf_hash(c));
        }
    }

    /// Snapshot records for compaction and catch-up sync, anchored to an already-spent id.
    pub fn push_copilot_snapshot(&self, anchor_tx: Hash32, out: &mut Vec<WalRecord>) {
        out.extend(
            self.cancel_copilots
                .values()
                .map(|&copilot| WalRecord::UpsertCopilot {
                    tx_id: anchor_tx,
                    copilot,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                }),
        );
    }

    /// The co-pilot record of `owner`, if they have one.
    pub fn copilot_record(&self, owner: &Address) -> Option<CopilotRecord> {
        self.cancel_copilots.get(owner).map(StoredCopilot::record)
    }
}
