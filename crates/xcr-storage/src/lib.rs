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

//! Crash-Safe Append-Only **Write-Ahead Log (`XCRWAL01`)** & Materialized Ledger Store.
//!
//! - Every state transition (`Pocket` registration, `1-RTT` finality settlement, `Epoch` PoNC
//!   payout, `Vault` update, and spent Privacy Pool `nullifier`) is journaled with a 16-byte
//!   domain-separated SHA-256 authentication tag and `sync_data()` (`fsync`).
//! - On startup, `PersistentLedger::open` replays all valid records and automatically truncates
//!   any trailing torn write caused by sudden power loss or OS crash. A damaged record with an
//!   intact one after it is damage in the middle, not a torn write: opening stops with an error
//!   and cuts nothing (`wal_damage`).
//! - Computes a deterministic canonical `state_merkle_root()` across accounts, stealth outputs,
//!   nullifiers, contracts, and supply counters.

#![forbid(unsafe_code)]

pub mod ledger;
mod ledger_ops;
pub mod ledger_sync;
pub mod wal_codec;
pub mod wal_damage;
pub mod wal_follow;
pub mod wal_scrub;

pub use xcr_state::{
    LedgerState, archival, cancel_copilots, cancellable_sends, ledger_apply, ledger_queries,
    legacy_splits, milestone_pledges, offline_allowances, pocket_spending, pq_pool_check,
    radix_merkle, records, state_leaves, state_root, trade_keys, wal_record,
};

pub use wal_damage::{WalDamage, WalDamageCut, cut_wal_at_damage};
pub use wal_follow::{FollowPoll, WalFollower};
pub use wal_scrub::{
    SCRUB_SECTOR_BYTES, SCRUB_STRIPE_SECTORS, parity_sidecar_path, verify_and_heal_wal_file,
    write_wal_parity_sidecar,
};
pub use xcr_state::archival::{
    ArchiveInclusionProof, ArchiveRecord, ArchivedBatch, ArchivedPocketLeaf, ArchivedPocketStub,
    DEFAULT_DORMANT_THRESHOLD_EPOCHS, DormantArchiveTree, EpochNullifierArchive, MAX_ARCHIVE_BATCH,
    RevivalError, TAG_ARCHIVE,
};
pub use xcr_state::cancel_copilots::StoredCopilot;
pub use xcr_state::cancellable_sends::{
    CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, CANCELLABLE_SETTLED, StoredCancellableSend,
};
pub use xcr_state::guardian_and_family::{
    MAX_SPENDS_KEPT_PER_KEY, StoredGuardianKey, StoredLimitedKeyLimits, StoredLimitedKeySpend,
};
pub use xcr_state::legacy_splits::{
    CascadingEstateEscrow, DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS, StoredLegacyState,
    TAG_UPSERT_ESTATE_ESCROW, TAG_UPSERT_LEGACY_STATE, estate_escrow_leaf_hash, legacy_leaf_hash,
};
pub use xcr_state::milestone_pledges::{
    MILESTONE_COMPLETED, MILESTONE_FUNDED, MILESTONE_OPEN, MILESTONE_REFUNDED, MILESTONE_VETOED,
    StoredMilestonePledge,
};
pub use xcr_state::offline_allowances::{
    StoredOfflineAllowance, StoredOfflineClaim, merge_partitioned_allowances,
};
pub use xcr_state::pocket_spending::{DailyLimitExceeded, FreeTransferOffSealDay, SealClock};
pub use xcr_state::radix_merkle::{
    RadixInclusionProof, RadixMerkleSet, RadixProofStep, smt_branch_hash, smt_leaf_hash,
};
pub use xcr_state::records::*;
pub use xcr_state::state_leaves::*;
pub use xcr_state::trade_keys::StoredTradeKey;
pub use xcr_state::wal_record::*;

mod release_probe;

pub use ledger::*;
pub use release_probe::release_probe;
pub use wal_codec::*;

#[cfg(test)]
mod state_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wal_damage_tests;
#[cfg(test)]
mod wal_writer_tests;
