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

#![cfg_attr(not(test), allow(dead_code))]

//! The bytes of every kind of write-ahead log record, pinned in
//! `tests/vectors/wal_records.txt`.
//!
//! The log is the node's ledger on disk, so a record must keep its bytes for as long as any
//! node holds a log written with them. The file was written by the original hand-written
//! encoder, before the record table replaced it.

#[cfg(test)]
use std::collections::BTreeSet;

use crate::archival::ArchiveRecord;
use crate::wal_record::WalRecord;
use crate::wal_samples::{self, Sample};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `tag ‖ payload`, without the decode check `to_tagged_bytes` makes: for records the decoder
/// refuses.
pub fn tagged_unchecked(record: &WalRecord) -> Vec<u8> {
    let mut out = vec![0u8];
    out[0] = record.encode_payload_into(&mut out);
    out
}

/// The name of a record's kind. Lists every kind, so a new one cannot be added without a
/// sample: the check below fails until [`wal_samples`] builds one.
fn kind(record: &WalRecord) -> &'static str {
    match record {
        WalRecord::PublishKeyBundle { .. } => "PublishKeyBundle",
        WalRecord::UpsertPocket { .. } => "UpsertPocket",
        WalRecord::RecordFastFinality { .. } => "RecordFastFinality",
        WalRecord::OpenSeal { .. } => "OpenSeal",
        WalRecord::RecordSealCompute { .. } => "RecordSealCompute",
        WalRecord::RestoreReleaseHandover { .. } => "RestoreReleaseHandover",
        WalRecord::SetPqPoolFastState { .. } => "SetPqPoolFastState",
        WalRecord::SetSignalTally { .. } => "SetSignalTally",
        WalRecord::RecordEpochSettlement { .. } => "RecordEpochSettlement",
        WalRecord::UpsertVault { .. } => "UpsertVault",
        WalRecord::ClaimStealthUtxo { .. } => "ClaimStealthUtxo",
        WalRecord::KeepStealthRemainder { .. } => "KeepStealthRemainder",
        WalRecord::UpsertHtlc { .. } => "UpsertHtlc",
        WalRecord::UpsertPayChan { .. } => "UpsertPayChan",
        WalRecord::SettleCheck { .. } => "SettleCheck",
        WalRecord::UpsertScriptVault { .. } => "UpsertScriptVault",
        WalRecord::UpsertSessionState { .. } => "UpsertSessionState",
        WalRecord::UpsertToken { .. } => "UpsertToken",
        WalRecord::UpsertGroupPledge { .. } => "UpsertGroupPledge",
        WalRecord::UpsertOrderBook { .. } => "UpsertOrderBook",
        WalRecord::UpsertHandle { .. } => "UpsertHandle",
        WalRecord::ReleaseHandle { .. } => "ReleaseHandle",
        WalRecord::UpsertLaneOrBundle { .. } => "UpsertLaneOrBundle",
        WalRecord::UpsertDeedOrEndorsement { .. } => "UpsertDeedOrEndorsement",
        WalRecord::UpsertGovOrShield { .. } => "UpsertGovOrShield",
        WalRecord::UpsertLiquidityPool { .. } => "UpsertLiquidityPool",
        WalRecord::UpsertPriceOrFreeTransfer { .. } => "UpsertPriceOrFreeTransfer",
        WalRecord::UpsertHeldGiftOrBurn { .. } => "UpsertHeldGiftOrBurn",
        WalRecord::UpsertRestrictedKey { .. } => "UpsertRestrictedKey",
        WalRecord::UpsertPqPool { .. } => "UpsertPqPool",
        WalRecord::RecordSpentNullifiers { .. } => "RecordSpentNullifiers",
        WalRecord::UpsertOfflineAllowance { .. } => "UpsertOfflineAllowance",
        WalRecord::UpsertGuardianKey { .. } => "UpsertGuardianKey",
        WalRecord::UpsertLimitedKeyLimits { .. } => "UpsertLimitedKeyLimits",
        WalRecord::LimitedKeySpendNote(_) => "LimitedKeySpendNote",
        WalRecord::UpsertCancellableSend { .. } => "UpsertCancellableSend",
        WalRecord::UpsertCopilot { .. } => "UpsertCopilot",
        WalRecord::UpsertMilestonePledge { .. } => "UpsertMilestonePledge",
        WalRecord::UpsertLegacyState { .. } => "UpsertLegacyState",
        WalRecord::UpsertEstateEscrow { .. } => "UpsertEstateEscrow",
        WalRecord::SetKeyRecord { .. } => "SetKeyRecord",
        WalRecord::UpsertVaultState { .. } => "UpsertVaultState",
        WalRecord::UpsertTradeKey { .. } => "UpsertTradeKey",
        WalRecord::Archive(ArchiveRecord::Archive { .. }) => "Archive.Archive",
        WalRecord::Archive(ArchiveRecord::Revive { .. }) => "Archive.Revive",
        WalRecord::Archive(ArchiveRecord::Snapshot { .. }) => "Archive.Snapshot",
    }
}

const KIND_COUNT: usize = 46;

/// One line per sample: its name, size, tag, length and the SHA-256 of `tag ‖ payload`, and
/// the bytes themselves when there are few.
pub(super) fn vector_lines() -> String {
    let mut out = String::new();
    let mut line = |sample: &Sample, bytes: Vec<u8>| {
        let digest = hex(&xcr_crypto::sha256(&bytes));
        out.push_str(&format!(
            "{} {} tag={} len={} sha256={digest}",
            sample.name,
            sample.mode,
            bytes[0],
            bytes.len()
        ));
        if bytes.len() <= 96 {
            out.push_str(&format!(" hex={}", hex(&bytes)));
        }
        out.push('\n');
    };
    for sample in wal_samples::all() {
        line(&sample, sample.record.to_tagged_bytes());
    }
    for sample in wal_samples::refused() {
        line(&sample, tagged_unchecked(&sample.record));
    }
    out
}

#[test]
fn the_samples_cover_every_kind_of_record_at_every_size() {
    let samples = wal_samples::all();
    for mode in ["smallest", "typical", "largest"] {
        let kinds: BTreeSet<&str> = samples
            .iter()
            .filter(|s| s.mode == mode)
            .map(|s| kind(&s.record))
            .collect();
        assert_eq!(kinds.len(), KIND_COUNT, "kinds sampled at {mode} size");
    }
    for sample in &samples {
        assert!(
            sample.name.starts_with(kind(&sample.record)),
            "{} is misnamed",
            sample.name
        );
    }
    let names: BTreeSet<(&str, &str)> = samples.iter().map(|s| (&*s.name, s.mode)).collect();
    assert_eq!(names.len(), samples.len(), "two samples share a name");
}

/// The bytes of every record are pinned in `tests/vectors/wal_records.txt`. A line may only
/// change together with a deliberate, announced change to the log format (which also needs a
/// migration for logs already on disk); to record one, run this test with
/// `XCR_BLESS_VECTORS=1` and commit the file. New kinds of record add lines.
#[test]
fn record_bytes_match_the_pinned_vectors() {
    let actual = vector_lines();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/wal_records.txt");
    if std::env::var_os("XCR_BLESS_VECTORS").is_some() {
        std::fs::write(path, &actual).expect("write vectors");
    }
    let pinned = std::fs::read_to_string(path)
        .expect("read vectors")
        .replace("\r\n", "\n");
    for (want, got) in pinned.lines().zip(actual.lines()) {
        assert_eq!(want, got, "the bytes of a log record changed");
    }
    assert_eq!(
        pinned.lines().count(),
        actual.lines().count(),
        "a vector was added or removed"
    );
}

#[test]
fn the_decoder_returns_every_sample_and_refuses_the_refused_ones() {
    for sample in wal_samples::all() {
        let bytes = sample.record.to_tagged_bytes();
        assert_eq!(
            WalRecord::from_tagged_bytes(&bytes).as_ref(),
            Some(&sample.record),
            "{} {}",
            sample.name,
            sample.mode
        );
    }
    for sample in wal_samples::refused() {
        let bytes = tagged_unchecked(&sample.record);
        assert_eq!(
            WalRecord::from_tagged_bytes(&bytes),
            None,
            "{} should be refused",
            sample.name
        );
    }
}

/// One line per record that has a state-root leaf: the leaf this build hashes from that record.
pub(super) fn leaf_lines() -> String {
    let mut actual = String::new();
    for sample in wal_samples::all() {
        let leaf = match &sample.record {
            WalRecord::UpsertLegacyState { owner, state } => {
                Some(crate::legacy_leaf_hash(owner, state))
            }
            WalRecord::UpsertEstateEscrow { owner, escrow } => {
                Some(crate::estate_escrow_leaf_hash(owner, escrow))
            }
            WalRecord::UpsertOfflineAllowance { allowance, .. } => allowance.leaf_hash(),
            // A key record is committed through its Pocket's slot, not as a leaf of its own.
            WalRecord::SetKeyRecord {
                address, record, ..
            } => Some(xcr_contracts::key_rotation::key_record_commitment(
                address,
                Some(record),
            )),
            WalRecord::UpsertPocket { address, state, .. } => {
                Some(crate::state_leaves::pocket_leaf_hash(address, state))
            }
            _ => continue,
        };
        let leaf = leaf.map_or("none".to_owned(), |h| hex(h.as_bytes()));
        actual.push_str(&format!("{} {} leaf={leaf}\n", sample.name, sample.mode));
    }
    actual
}

#[allow(dead_code)]
fn pinned_matches(name: &str, actual: &str, pinned: &str) -> Result<usize, String> {
    let pinned = pinned.replace("\r\n", "\n");
    let want: Vec<&str> = pinned.lines().collect();
    let got: Vec<&str> = actual.lines().collect();
    if want.len() != got.len() || want.iter().zip(got.iter()).any(|(a, b)| a != b) {
        let mismatch = want
            .iter()
            .zip(got.iter())
            .enumerate()
            .find(|(_, (a, b))| a != b)
            .map(|(i, (a, b))| format!("line {}: expected {a:?} got {b:?}", i + 1))
            .unwrap_or_else(|| {
                format!("{} pinned lines, {} from this build", want.len(), got.len())
            });
        return Err(format!("{name}: {mismatch}"));
    }
    Ok(want.len())
}

/// Log records, the ones the decoder must refuse, and the state leaves those records produce.
/// `(record lines, refused records, leaf lines)`.
#[cfg(feature = "release-suite")]
pub fn check_release_suite() -> Result<(usize, usize, usize), String> {
    let records = pinned_matches(
        "wal records",
        &vector_lines(),
        include_str!("../tests/vectors/wal_records.txt"),
    )?;
    let mut refused = 0usize;
    for sample in wal_samples::refused() {
        let bytes = tagged_unchecked(&sample.record);
        if WalRecord::from_tagged_bytes(&bytes).is_some() {
            return Err(format!("{} should be refused", sample.name));
        }
        refused += 1;
    }
    for sample in wal_samples::all() {
        let bytes = sample.record.to_tagged_bytes();
        if WalRecord::from_tagged_bytes(&bytes).as_ref() != Some(&sample.record) {
            return Err(format!("{} did not round-trip", sample.name));
        }
    }
    let leaves = pinned_matches(
        "state leaves",
        &leaf_lines(),
        include_str!("../tests/vectors/wal_leaf_hashes.txt"),
    )?;
    Ok((records, refused, leaves))
}

/// The state-root leaves of Pockets, legacy states and offline allowances are hashes of the same bytes
/// their log records hold, so they are pinned too, in `tests/vectors/wal_leaf_hashes.txt`
/// (also written before the record table replaced the hand-written encoder). A changed line
/// means nodes would disagree about the state root.
#[test]
fn state_leaves_built_from_record_bytes_match_the_pinned_vectors() {
    let actual = leaf_lines();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/wal_leaf_hashes.txt"
    );
    if std::env::var_os("XCR_BLESS_VECTORS").is_some() {
        std::fs::write(path, &actual).expect("write vectors");
    }
    let pinned = std::fs::read_to_string(path)
        .expect("read vectors")
        .replace("\r\n", "\n");
    assert_eq!(pinned, actual, "a state leaf changed");
}
