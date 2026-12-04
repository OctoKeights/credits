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

//! A damaged record in the middle of the log stops the node and leaves the file untouched; only
//! damage with nothing intact after it is a torn tail and is cut off. `cut_wal_at_damage` repairs
//! a damaged log only after keeping a copy of it.

use std::path::{Path, PathBuf};
use std::{env, fs, io};

use xcr_types::{Address, Amount, EpochId, Hash32};

use crate::ledger::PersistentLedger;
use crate::wal_damage::cut_wal_at_damage;
use crate::wal_record::WalRecord;

fn fresh_dir(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("xcr_wal_damage_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A settlement paying `payees` Pockets, so records differ in size.
fn settlement(epoch: u64, payees: u8) -> WalRecord {
    WalRecord::RecordEpochSettlement {
        epoch: EpochId(epoch),
        minted_emission: Amount::from_credits(u64::from(payees) + 1).unwrap(),
        worker_fees: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: (0..payees)
            .map(|i| {
                (
                    Address::from_bytes([i.wrapping_add(epoch as u8); 32]),
                    Amount::from_credits(1).unwrap(),
                )
            })
            .collect(),
    }
}

/// Writes `records` to a new log at `path` and returns its bytes, the end offset of every frame
/// (the first frame starts after the 8-byte header) and the state root after each record.
fn write_wal(path: &Path, records: &[WalRecord]) -> (Vec<u8>, Vec<u64>, Vec<Hash32>) {
    let mut ledger = PersistentLedger::open(path).unwrap();
    let mut ends = Vec::new();
    let mut roots = Vec::new();
    for r in records {
        ledger.append(r.clone()).unwrap();
        ends.push(fs::metadata(path).unwrap().len());
        roots.push(ledger.state_merkle_root());
    }
    drop(ledger);
    (fs::read(path).unwrap(), ends, roots)
}

fn records(count: u64) -> Vec<WalRecord> {
    (0..count).map(|e| settlement(e, (e % 4) as u8)).collect()
}

fn assert_refused_untouched(path: &Path, damaged: &[u8], what: &str) -> io::Error {
    fs::write(path, damaged).unwrap();
    let err = match PersistentLedger::open(path) {
        Ok(_) => panic!("{what}: a log damaged in the middle must not open"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{what}: {err}");
    assert!(
        err.to_string().contains("damaged in the middle"),
        "{what}: {err}"
    );
    assert_eq!(
        fs::read(path).unwrap(),
        damaged,
        "{what}: the file must be left exactly as it was"
    );
    err
}

/// Every byte of every record but the last, flipped in each of two bits or zeroed: the node
/// refuses to open the log and never cuts it, because intact records follow the damage.
///
/// Proves CLAIM-SAFE-28.
#[test]
fn every_damaged_byte_of_a_middle_record_stops_the_node_and_cuts_nothing() {
    let dir = fresh_dir("sweep");
    let recs = records(5);
    let (full, ends, _) = write_wal(&dir.join("full.wal"), &recs);
    let case = dir.join("case.wal");
    let mut cases = 0usize;
    let mut start = 8u64;
    for &end in &ends[..ends.len() - 1] {
        for off in start..end {
            let off = off as usize;
            for bit in [0u8, 7] {
                let mut damaged = full.clone();
                damaged[off] ^= 1 << bit;
                assert_refused_untouched(&case, &damaged, &format!("bit {bit} at {off}"));
                cases += 1;
            }
            if full[off] != 0 {
                let mut damaged = full.clone();
                damaged[off] = 0;
                assert_refused_untouched(&case, &damaged, &format!("zeroed byte {off}"));
                cases += 1;
            }
        }
        start = end;
    }
    assert!(cases > 500, "only {cases} cases ran");
    let _ = fs::remove_dir_all(&dir);
}

/// A whole zeroed 4 KiB disk sector that spans many records, with intact records after it.
#[test]
fn a_zeroed_sector_in_the_middle_stops_the_node() {
    let dir = fresh_dir("sector");
    let (full, ends, _) = write_wal(&dir.join("full.wal"), &records(400));
    assert!(
        full.len() > 3 * 4096,
        "the log must reach past the zeroed sector"
    );
    let mut damaged = full.clone();
    damaged[4096..8192].fill(0);
    let err = assert_refused_untouched(&dir.join("case.wal"), &damaged, "zeroed sector");
    // The damage starts at the frame that holds byte 4096, and the error names its offset.
    let first_bad = ends
        .iter()
        .copied()
        .filter(|&e| e <= 4096)
        .max()
        .unwrap_or(8);
    assert!(
        err.to_string()
            .contains(&format!("byte offset {first_bad} ")),
        "{err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Middle damage stays refused even when the log also ends in a torn write.
#[test]
fn middle_damage_with_a_torn_tail_is_still_refused() {
    let dir = fresh_dir("both");
    let (full, ends, _) = write_wal(&dir.join("full.wal"), &records(6));
    let mut damaged = full.clone();
    damaged[(ends[1] + 20) as usize] ^= 0x40;
    damaged.extend_from_slice(&[0xAB; 17]);
    assert_refused_untouched(&dir.join("case.wal"), &damaged, "damage plus torn tail");
    let _ = fs::remove_dir_all(&dir);
}

/// Damage confined to the last record, or garbage after it, is a torn tail: cut off as before.
#[test]
fn damage_with_nothing_intact_after_it_is_still_a_torn_tail() {
    let dir = fresh_dir("tail");
    let (full, ends, roots) = write_wal(&dir.join("full.wal"), &records(5));
    let case = dir.join("case.wal");
    let prefix_len = ends[ends.len() - 2];
    for off in [prefix_len, prefix_len + 9, full.len() as u64 - 1] {
        let mut damaged = full.clone();
        damaged[off as usize] ^= 0x01;
        fs::write(&case, &damaged).unwrap();
        let ledger = PersistentLedger::open(&case).unwrap();
        assert_eq!(ledger.state_merkle_root(), roots[roots.len() - 2]);
        drop(ledger);
        assert_eq!(fs::metadata(&case).unwrap().len(), prefix_len);
    }
    // Zeroes from inside the last record to the end of the file.
    let mut zeroed = full.clone();
    zeroed[(prefix_len + 3) as usize..].fill(0);
    zeroed.extend_from_slice(&[0; 4096]);
    fs::write(&case, &zeroed).unwrap();
    drop(PersistentLedger::open(&case).unwrap());
    assert_eq!(fs::metadata(&case).unwrap().len(), prefix_len);
    let _ = fs::remove_dir_all(&dir);
}

/// The repair keeps a byte-for-byte copy of the damaged file, then cuts the log at the damage;
/// the log then opens with exactly the state of the records before the damage.
///
/// Proves CLAIM-SAFE-28.
#[test]
fn cut_wal_at_damage_keeps_a_copy_and_cuts_at_the_damage() {
    let dir = fresh_dir("repair");
    let (full, ends, roots) = write_wal(&dir.join("full.wal"), &records(6));
    let wal = dir.join("credit.wal");
    let mut damaged = full.clone();
    damaged[(ends[2] + 5) as usize] ^= 0x10; // inside the fourth record
    fs::write(&wal, &damaged).unwrap();

    let cut = cut_wal_at_damage(&wal)
        .unwrap()
        .expect("the log is damaged");
    assert_eq!(cut.damage.offset, ends[2]);
    assert_eq!(cut.damage.expected_seq, 4);
    assert_eq!(cut.damage.intact_offset, ends[3]);
    assert_eq!(cut.damage.intact_seq, 5);
    assert_eq!(cut.bytes_cut, damaged.len() as u64 - ends[2]);
    assert_eq!(fs::read(&cut.damaged_copy).unwrap(), damaged);
    assert_eq!(fs::read(&wal).unwrap(), &full[..ends[2] as usize]);

    let ledger = PersistentLedger::open(&wal).unwrap();
    assert_eq!(ledger.state_merkle_root(), roots[2]);
    assert_eq!(ledger.record_count(), 4);
    drop(ledger);
    let _ = fs::remove_dir_all(&dir);
}

/// The repair changes nothing on a healthy log or one that only has a torn tail.
#[test]
fn cut_wal_at_damage_leaves_healthy_and_torn_logs_alone() {
    let dir = fresh_dir("noop");
    let (full, _, _) = write_wal(&dir.join("full.wal"), &records(4));
    let wal = dir.join("credit.wal");
    let mut torn = full.clone();
    torn.extend_from_slice(&[0x5A; 40]);
    for bytes in [full, torn] {
        fs::write(&wal, &bytes).unwrap();
        assert_eq!(cut_wal_at_damage(&wal).unwrap(), None);
        assert_eq!(fs::read(&wal).unwrap(), bytes);
    }
    let copies = fs::read_dir(&dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".damaged-")
        })
        .count();
    assert_eq!(copies, 0, "no copy is made when nothing is cut");
    let _ = fs::remove_dir_all(&dir);
}
