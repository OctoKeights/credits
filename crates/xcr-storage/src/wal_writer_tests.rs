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

//! The log never holds a record its own reader refuses: a record that could not be read back
//! is turned away when it is appended, before the file or the ledger has changed.

use std::{env, fs, io};

use crate::ledger::PersistentLedger;
use xcr_state::wal_samples;

use crate::wal_codec::WalFrame;

fn fresh_wal(name: &str) -> std::path::PathBuf {
    let dir = env::temp_dir().join(format!("xcr_wal_writer_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("credit.wal")
}

#[test]
fn every_readable_sample_gets_a_frame() {
    for sample in wal_samples::all() {
        let mut frame = Vec::new();
        sample
            .record
            .encode_frame_into(7, &mut frame)
            .unwrap_or_else(|e| panic!("{} {}: {e}", sample.name, sample.mode));
        assert_eq!(frame.len(), 29 + sample.record.payload_size_hint());
    }
}

#[test]
fn a_record_the_reader_refuses_gets_no_frame() {
    let refused = wal_samples::refused();
    assert!(!refused.is_empty());
    for sample in refused {
        let mut buf = vec![0xAA, 0xBB];
        let err = sample
            .record
            .encode_frame_into(7, &mut buf)
            .expect_err(&sample.name);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{}", sample.name);
        assert_eq!(
            buf,
            [0xAA, 0xBB],
            "{}: the buffer must be left as it was",
            sample.name
        );
    }
}

/// Every way of appending turns the record away, leaves the file byte for byte as it was, and
/// the log opens again afterwards.
#[test]
fn appending_a_record_the_reader_refuses_changes_nothing() {
    let wal_path = fresh_wal("append");
    let good = wal_samples::all();
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger.append(good[0].record.clone()).unwrap();
    let before = fs::read(&wal_path).unwrap();

    for sample in wal_samples::refused() {
        let name = &sample.name;
        let kind = |r: io::Result<()>| r.expect_err(name).kind();
        assert_eq!(
            kind(ledger.append(sample.record.clone()).map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(ledger.append_nosync(sample.record.clone()).map(drop)),
            io::ErrorKind::InvalidInput
        );
        // A batch is all or nothing: the readable record ahead of the refused one is not
        // written either.
        assert_eq!(
            kind(ledger.append_batch(vec![good[0].record.clone(), sample.record.clone()])),
            io::ErrorKind::InvalidInput
        );
        ledger.begin_group();
        assert_eq!(
            kind(ledger.append(sample.record.clone()).map(drop)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(ledger.append_batch(vec![good[0].record.clone(), sample.record])),
            io::ErrorKind::InvalidInput
        );
        ledger.commit_group().unwrap();
    }
    ledger.flush_wal().unwrap();
    drop(ledger);
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        before,
        "the WAL must be untouched"
    );
    PersistentLedger::open(&wal_path).expect("the log opens again");

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}
