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

//! Who may act for an account once its key can change (WAL tag 57,
//! `docs/KEY_ROTATION_PLAN.md`, `docs/FORMAL_SPECIFICATION.md` §8.5).
//!
//! An address is the hash of the key it was opened with. An account that has changed its key,
//! or registered an escape key, has a [`KeyRecord`] instead, and from then on only the record's
//! active key may act for it ([`xcr_contracts::key_rotation::authorised_spend_key`]).
//!
//! - **Committed through the Pocket.** The record is not a leaf of its own: its hash
//!   ([`key_record_commitment`]) fills the Pocket's reserved slot, `PocketState::aux_commitment`,
//!   so the Pocket's leaf, and with it the state root, commits to who may act for the account.
//!   An account with no record keeps the slot at zero, as every Pocket did before.
//! - **It outlives the Pocket.** Archiving a Pocket keeps the record, and the archived leaf
//!   carries the slot. Any Pocket that is written at an address with a record, including one
//!   created again by a reward, a claim or a revival, takes the record's key and commitment
//!   ([`LedgerState::upsert_pocket_mem`]), so a rotated account can never answer to its first
//!   key again.
//! - **It travels.** The log keeps it ([`WalRecord::SetKeyRecord`]), compaction and catch-up
//!   sync carry it as that record, and a joining node checks each synced Pocket against it.
//!
//! No record exists until a signalled upgrade switches key rotation on
//! (`xcr_consensus::KeyRotationRules`); until then this module changes nothing.

use xcr_codec::struct_codec;
use xcr_contracts::key_rotation::{AccountKeys, KeyRecord, key_record_commitment};
use xcr_contracts::wire::{Flag, Hash, Opt, Pubkey, U32};
use xcr_types::{Address, Hash32};

use crate::state_leaves::handle_leaf_hash;
use crate::{LedgerState, WalRecord};

/// WAL record tag for [`WalRecord::SetKeyRecord`].
pub const TAG_SET_KEY_RECORD: u8 = 57;

struct_codec! {
    /// An account's key record: its rotation count, the one key that may act for it, its
    /// escape key's root, and whether it accepts only escape-signed key changes.
    pub KeyRec for KeyRecord {
        generation: U32, active_pubkey: Pubkey, escape_root: Opt(Hash), escape_signed_only: Flag,
    }
}

impl AccountKeys for LedgerState {
    fn key_record(&self, account: &Address) -> Option<KeyRecord> {
        self.key_records.get(account).copied()
    }
}

impl LedgerState {
    /// What `account`'s Pocket must hold in its reserved slot: the hash of its key record, or
    /// zero without one.
    pub fn key_commitment(&self, account: &Address) -> Hash32 {
        key_record_commitment(account, self.key_records.get(account))
    }

    /// Applies a [`WalRecord::SetKeyRecord`]: stores the record and brings everything that
    /// names the account's key into line with it.
    ///
    /// - The Pocket, if there is one, takes the record's active key and commitment.
    /// - A key bundle that is not the active key's is dropped, so the new key can publish its
    ///   own (`docs/KEY_ROTATION_PLAN.md` §4, problem 5).
    /// - Every `@name.xcr` handle the account owns names the active key from now on.
    pub fn apply_key_record_mem(&mut self, address: Address, record: KeyRecord, update_acc: bool) {
        self.key_records.insert(address, record);
        if let Some(pocket) = self.pockets.get(&address).cloned() {
            self.upsert_pocket_mem(address, pocket, update_acc);
        }
        if self
            .key_bundles
            .get(&address)
            .is_some_and(|b| !crate::ledger_queries::key_bundle_matches(&record.active_pubkey, b))
        {
            self.key_bundles.remove(&address);
        }
        let owned: Vec<String> = self
            .handles
            .values()
            .filter(|h| h.owner == address && h.owner_pubkey != record.active_pubkey)
            .map(|h| h.name.clone())
            .collect();
        for name in owned {
            let Some(old) = self.handles.get(&name).cloned() else {
                continue;
            };
            let mut new = old.clone();
            new.owner_pubkey = record.active_pubkey;
            if update_acc {
                self.state_tree
                    .replace(Some(&handle_leaf_hash(&old)), Some(handle_leaf_hash(&new)));
            }
            self.handles.insert(name, new);
        }
    }

    /// Snapshot records for compaction and catch-up sync: one per account with a record.
    pub fn push_key_record_snapshot(&self, out: &mut Vec<WalRecord>) {
        out.extend(
            self.key_records
                .iter()
                .map(|(&address, &record)| WalRecord::SetKeyRecord {
                    tx_id: None,
                    address,
                    record,
                    fee_burned: xcr_types::Amount::ZERO,
                    pocket_updates: Vec::new(),
                }),
        );
    }
}
