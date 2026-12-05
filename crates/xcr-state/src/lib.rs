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

//! The Credits ledger state and the records that change it (`xcr-state`).
//!
//! This crate is part of the rules layer (`docs/UPGRADES.md` §10). Every node holds a
//! [`LedgerState`] and changes it only by applying [`WalRecord`]s, so two nodes that apply the
//! same records hold the same state and compute the same state root. A change to what a record
//! means, how it is encoded, or what goes into the state root is a network upgrade. The bytes of
//! every record are pinned by `tests/vectors/wal_records.txt`, and the state leaves built from
//! them by `tests/vectors/wal_leaf_hashes.txt`.
//!
//! It holds no file: the log, replay and compaction are `xcr-storage`, whose `PersistentLedger`
//! dereferences to a [`LedgerState`].

#![forbid(unsafe_code)]

pub mod archival;
pub mod cancel_copilots;
pub mod cancellable_sends;
pub mod guardian_and_family;
pub mod handle_expiry;
pub mod key_records;
pub mod ledger_apply;
pub mod ledger_queries;
pub mod ledger_state;
pub mod legacy_splits;
pub mod milestone_pledges;
pub mod offline_allowances;
pub mod pocket_spending;
pub mod pq_pool_check;
pub mod radix_merkle;
pub mod records;
pub mod release_handover;
pub mod state_leaves;
pub mod state_root;
pub mod trade_keys;
pub mod wal_codec;
mod wal_fields;
pub mod wal_record;
mod wal_structs;
mod wal_table;

/// Sample records of every kind, for tests here and in `xcr-storage` (feature `samples`).
#[cfg(any(test, feature = "samples"))]
pub mod wal_samples;

pub use archival::{
    ArchiveInclusionProof, ArchiveRecord, ArchivedBatch, ArchivedPocketLeaf, ArchivedPocketStub,
    DEFAULT_DORMANT_THRESHOLD_EPOCHS, DormantArchiveTree, EpochNullifierArchive, MAX_ARCHIVE_BATCH,
    RevivalError, TAG_ARCHIVE,
};
pub use cancel_copilots::StoredCopilot;
pub use cancellable_sends::{
    CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, CANCELLABLE_SETTLED, StoredCancellableSend,
};
pub use guardian_and_family::{
    MAX_SPENDS_KEPT_PER_KEY, StoredGuardianKey, StoredLimitedKeyLimits, StoredLimitedKeySpend,
};
pub use key_records::TAG_SET_KEY_RECORD;
pub use ledger_state::LedgerState;
pub use legacy_splits::{
    CascadingEstateEscrow, DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS, StoredLegacyState,
    TAG_UPSERT_ESTATE_ESCROW, TAG_UPSERT_LEGACY_STATE, estate_escrow_leaf_hash, legacy_leaf_hash,
};
pub use milestone_pledges::{
    MILESTONE_COMPLETED, MILESTONE_FUNDED, MILESTONE_OPEN, MILESTONE_REFUNDED, MILESTONE_VETOED,
    StoredMilestonePledge,
};
pub use offline_allowances::{
    StoredOfflineAllowance, StoredOfflineClaim, merge_partitioned_allowances,
};
pub use pocket_spending::{DailyLimitExceeded, FreeTransferOffSealDay, SealClock};
pub use radix_merkle::{
    RadixInclusionProof, RadixMerkleSet, RadixProofStep, smt_branch_hash, smt_leaf_hash,
};
pub use records::*;
pub use state_leaves::*;
pub use trade_keys::StoredTradeKey;
pub use wal_record::*;

mod release_probe;
#[cfg(test)]
mod wal_table_tests;
#[cfg(any(test, feature = "release-suite"))]
mod wal_vector_tests;

pub use release_probe::release_probe;

#[cfg(feature = "release-suite")]
pub use wal_vector_tests::check_release_suite;
