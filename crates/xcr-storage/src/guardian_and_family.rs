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

//! Ledger state for guardian key registrations and Family Pockets (WAL tags 32-34).
//!
//! - [`StoredGuardianKey`] (tag 32): an account's registered vault guardian key. Part of the
//!   state root.
//! - [`StoredLimitedKeyLimits`] (tag 33): an owner's change to a limited key's cap and end date.
//!   Part of the state root, since spends are checked against it.
//! - [`StoredLimitedKeySpend`] (tag 34): a note of one limited-key payment, so the key's owner
//!   (a parent, for a Family Pocket) can see what it was spent on. An index each node keeps for
//!   queries: it is **not** part of the state root, and each node stamps the time it saw the
//!   payment. At most [`MAX_SPENDS_KEPT_PER_KEY`] per key are kept.

use std::collections::VecDeque;

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Hash, U32, U64};
use xcr_crypto::domain_hash;
use xcr_types::{Address, Amount, Hash32};

use super::radix_merkle::RadixMerkleSet;
use super::{PersistentLedger, WalRecord};

pub(crate) const TAG_UPSERT_GUARDIAN_KEY: u8 = 32;
pub(crate) const TAG_UPSERT_LIMITED_KEY_LIMITS: u8 = 33;
pub(crate) const TAG_LIMITED_KEY_SPEND_NOTE: u8 = 34;

/// Most payment notes kept per limited key; older ones are dropped.
pub const MAX_SPENDS_KEPT_PER_KEY: usize = 32;

/// An account's registered vault guardian key (`xcr_sdk::guardian_keys::GuardianRecord`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredGuardianKey {
    pub owner: Address,
    pub generation: u32,
    pub root: Hash32,
    pub active_from_unix: u64,
    pub previous_root: Hash32,
}

/// The owner's latest change to a limited key's cap and end date. Replaces the grant's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredLimitedKeyLimits {
    pub session_id: Hash32,
    pub max_spend: Amount,
    pub expiry_unix: u64,
    pub version: u32,
}

/// One payment made with a limited key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredLimitedKeySpend {
    pub session_id: Hash32,
    pub spend_id: Hash32,
    pub recipient: Address,
    pub amount: Amount,
    pub fee: Amount,
    pub unix: u64,
}

fn guardian_leaf_hash(g: &StoredGuardianKey) -> Hash32 {
    domain_hash(
        "XCR.STATE.GUARDIAN_KEY.V1",
        &[
            g.owner.as_bytes(),
            &g.generation.to_le_bytes(),
            g.root.as_bytes(),
            &g.active_from_unix.to_le_bytes(),
            g.previous_root.as_bytes(),
        ],
    )
}

fn limits_leaf_hash(l: &StoredLimitedKeyLimits) -> Hash32 {
    domain_hash(
        "XCR.STATE.LIMITED_KEY_LIMITS.V1",
        &[
            l.session_id.as_bytes(),
            &l.max_spend.bits().to_le_bytes(),
            &l.expiry_unix.to_le_bytes(),
            &l.version.to_le_bytes(),
        ],
    )
}

struct_codec! {
    pub(crate) GuardianKey for StoredGuardianKey {
        owner: Addr, generation: U32, root: Hash, active_from_unix: U64, previous_root: Hash,
    }
}

struct_codec! {
    pub(crate) KeyLimits for StoredLimitedKeyLimits {
        session_id: Hash, max_spend: Amt, expiry_unix: U64, version: U32,
    }
}

struct_codec! {
    pub(crate) KeySpend for StoredLimitedKeySpend {
        session_id: Hash, spend_id: Hash, recipient: Addr, amount: Amt, fee: Amt, unix: U64,
    }
}

impl PersistentLedger {
    pub(crate) fn apply_guardian_or_family(&mut self, record: WalRecord, update_acc: bool) {
        match record {
            WalRecord::UpsertGuardianKey { tx_id, key } => {
                let old = self.guardian_keys.insert(key.owner, key);
                if update_acc {
                    let old_leaf = old.as_ref().map(guardian_leaf_hash);
                    self.state_tree
                        .replace(old_leaf.as_ref(), Some(guardian_leaf_hash(&key)));
                }
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertLimitedKeyLimits { tx_id, limits } => {
                let old = self.limited_key_limits.insert(limits.session_id, limits);
                if update_acc {
                    let old_leaf = old.as_ref().map(limits_leaf_hash);
                    self.state_tree
                        .replace(old_leaf.as_ref(), Some(limits_leaf_hash(&limits)));
                }
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::LimitedKeySpendNote(s) => {
                let notes = self.limited_key_spends.entry(s.session_id).or_default();
                if notes.iter().any(|n| n.spend_id == s.spend_id) {
                    return;
                }
                notes.push_front(s);
                notes.truncate(MAX_SPENDS_KEPT_PER_KEY);
            }
            _ => unreachable!("not a guardian or family record"),
        }
    }

    /// Adds the guardian key and limit records to a full recomputation of the state root.
    pub(crate) fn add_guardian_and_family_leaves(&self, tree: &mut RadixMerkleSet) {
        for g in self.guardian_keys.values() {
            tree.insert(guardian_leaf_hash(g));
        }
        for l in self.limited_key_limits.values() {
            tree.insert(limits_leaf_hash(l));
        }
    }

    /// Snapshot records for compaction and catch-up sync. Registrations are anchored to the
    /// already-spent transaction `anchor`, like the other account settings.
    pub(crate) fn push_guardian_and_family_snapshot(
        &self,
        anchor: Option<Hash32>,
        out: &mut Vec<WalRecord>,
    ) {
        if let Some(anchor_tx) = anchor {
            for &key in self.guardian_keys.values() {
                out.push(WalRecord::UpsertGuardianKey {
                    tx_id: anchor_tx,
                    key,
                });
            }
            for &limits in self.limited_key_limits.values() {
                out.push(WalRecord::UpsertLimitedKeyLimits {
                    tx_id: anchor_tx,
                    limits,
                });
            }
        }
        for notes in self.limited_key_spends.values() {
            // Oldest first, so replaying them rebuilds the same newest-first list.
            out.extend(
                notes
                    .iter()
                    .rev()
                    .map(|&n| WalRecord::LimitedKeySpendNote(n)),
            );
        }
    }

    /// The registered guardian key of `owner`, if any.
    pub fn guardian_key(&self, owner: &Address) -> Option<&StoredGuardianKey> {
        self.guardian_keys.get(owner)
    }

    /// A limited key's latest payments, newest first.
    pub fn limited_key_recent_spends(
        &self,
        session_id: &Hash32,
    ) -> Option<&VecDeque<StoredLimitedKeySpend>> {
        self.limited_key_spends.get(session_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_wal(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-storage-guardian-family-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.wal")
    }

    fn records() -> Vec<WalRecord> {
        vec![
            WalRecord::UpsertGuardianKey {
                tx_id: Hash32([1; 32]),
                key: StoredGuardianKey {
                    owner: Address::from_bytes([2; 32]),
                    generation: 1,
                    root: Hash32([3; 32]),
                    active_from_unix: 1_900_000_000,
                    previous_root: Hash32::ZERO,
                },
            },
            WalRecord::UpsertLimitedKeyLimits {
                tx_id: Hash32([4; 32]),
                limits: StoredLimitedKeyLimits {
                    session_id: Hash32([5; 32]),
                    max_spend: Amount::from_bits(30_000_000),
                    expiry_unix: 1_900_100_000,
                    version: 1,
                },
            },
            WalRecord::LimitedKeySpendNote(StoredLimitedKeySpend {
                session_id: Hash32([5; 32]),
                spend_id: Hash32([6; 32]),
                recipient: Address::from_bytes([7; 32]),
                amount: Amount::from_bits(2_000_000),
                fee: Amount::from_bits(500),
                unix: 1_900_000_100,
            }),
        ]
    }

    #[test]
    fn records_round_trip_and_survive_a_restart() {
        for rec in records() {
            let bytes = rec.to_tagged_bytes();
            assert_eq!(WalRecord::from_tagged_bytes(&bytes), Some(rec.clone()));
            assert!(WalRecord::from_tagged_bytes(&bytes[..bytes.len() - 1]).is_none());
        }

        let path = temp_wal("restart");
        let root = {
            let mut ledger = PersistentLedger::open(&path).unwrap();
            let before = ledger.state_merkle_root();
            for rec in records() {
                ledger.append(rec).unwrap();
            }
            let after = ledger.state_merkle_root();
            assert_ne!(
                before, after,
                "guardian keys and limits are part of the state"
            );
            assert_eq!(
                ledger
                    .guardian_key(&Address::from_bytes([2; 32]))
                    .unwrap()
                    .root,
                Hash32([3; 32])
            );
            assert_eq!(
                ledger
                    .limited_key_recent_spends(&Hash32([5; 32]))
                    .unwrap()
                    .len(),
                1
            );
            after
        };
        let reopened = PersistentLedger::open(&path).unwrap();
        assert_eq!(reopened.state_merkle_root(), root);
        assert_eq!(reopened.limited_key_limits.len(), 1);
        assert_eq!(reopened.limited_key_spends.len(), 1);
    }

    #[test]
    fn spend_notes_stay_out_of_the_state_root_and_are_bounded() {
        let path = temp_wal("notes");
        let mut ledger = PersistentLedger::open(&path).unwrap();
        let root = ledger.state_merkle_root();
        for i in 0..(MAX_SPENDS_KEPT_PER_KEY as u8 + 5) {
            ledger
                .append(WalRecord::LimitedKeySpendNote(StoredLimitedKeySpend {
                    session_id: Hash32([9; 32]),
                    spend_id: Hash32([i; 32]),
                    recipient: Address::from_bytes([1; 32]),
                    amount: Amount::from_bits(1),
                    fee: Amount::ZERO,
                    unix: u64::from(i),
                }))
                .unwrap();
        }
        assert_eq!(ledger.state_merkle_root(), root);
        let notes = ledger.limited_key_recent_spends(&Hash32([9; 32])).unwrap();
        assert_eq!(notes.len(), MAX_SPENDS_KEPT_PER_KEY);
        assert_eq!(notes[0].unix, u64::from(MAX_SPENDS_KEPT_PER_KEY as u8 + 4));
    }
}
