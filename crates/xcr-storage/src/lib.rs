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
//!   any trailing torn write caused by sudden power loss or OS crash.
//! - Computes a deterministic canonical `state_merkle_root()` across accounts, stealth outputs,
//!   nullifiers, contracts, and supply counters.

#![forbid(unsafe_code)]

pub mod archival;
pub mod cancel_copilots;
pub mod cancellable_sends;
mod guardian_and_family;
pub mod ledger;
pub mod ledger_apply;
pub mod ledger_queries;
pub mod ledger_sync;
pub mod legacy_splits;
pub mod milestone_pledges;
pub mod offline_allowances;
pub mod pocket_spending;
pub mod pq_pool_check;
pub mod radix_merkle;
pub mod records;
pub mod state_leaves;
pub mod state_root;
pub mod trade_keys;
pub mod wal_codec;
mod wal_fields;
pub mod wal_record;
pub mod wal_scrub;
mod wal_structs;
mod wal_table;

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
pub use legacy_splits::{
    CascadingEstateEscrow, DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS, StoredLegacyState,
    TAG_UPSERT_LEGACY_STATE, legacy_leaf_hash,
};
pub use milestone_pledges::{
    MILESTONE_COMPLETED, MILESTONE_FUNDED, MILESTONE_OPEN, MILESTONE_REFUNDED, MILESTONE_VETOED,
    StoredMilestonePledge,
};
pub use offline_allowances::{
    StoredOfflineAllowance, StoredOfflineClaim, merge_partitioned_allowances,
};
pub use pocket_spending::{SealClock, over_daily_limit};
pub use radix_merkle::{
    RadixInclusionProof, RadixMerkleSet, RadixProofStep, smt_branch_hash, smt_leaf_hash,
};
pub use trade_keys::StoredTradeKey;
pub use wal_scrub::{
    SCRUB_SECTOR_BYTES, SCRUB_STRIPE_SECTORS, parity_sidecar_path, verify_and_heal_wal_file,
    write_wal_parity_sidecar,
};

pub use ledger::*;
pub use records::*;
pub use state_leaves::*;
pub use wal_codec::*;
pub use wal_record::*;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod wal_samples;
#[cfg(test)]
mod wal_table_tests;
#[cfg(test)]
mod wal_vector_tests;
#[cfg(test)]
mod wal_writer_tests;
