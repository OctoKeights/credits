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

//! Checks on the record table: every record survives a round trip, its size is exact, and a
//! corrupted record is refused or decodes to something that itself round-trips. The bytes of
//! every record are pinned in `wal_vector_tests`.
//!
//! The table replaced a hand-written encoder and decoder. Before those were removed, this
//! file ran both side by side on the same samples and on 1,001,990 corrupted payloads and
//! required identical bytes, sizes and decisions.

use crate::wal_codec::is_known_wal_tag;
use crate::wal_record::WalRecord;
use crate::wal_samples::{self, MODES};
use crate::wal_table;

/// Corrupted copies of `bytes`: truncations, one extra byte, and single-byte changes. Short
/// payloads are probed at every position; long ones at their start, their end and evenly
/// spaced positions between.
fn mutations(bytes: &[u8]) -> Vec<Vec<u8>> {
    let len = bytes.len();
    let (head, spread, values): (usize, usize, &[u8]) = if len <= 1024 {
        (len, 1, &[0, 1, 2, 3, 0x7f, 0xff])
    } else if len <= 64 * 1024 {
        (300, 100, &[0, 0xff])
    } else {
        (100, 30, &[0xff])
    };
    let mut positions: Vec<usize> = (0..len.min(head)).collect();
    positions.extend((head..len).step_by((len / spread).max(1)));
    positions.extend(len.saturating_sub(24).max(head)..len);
    let mut out = Vec::new();
    for &i in &positions {
        out.push(bytes[..i].to_vec());
        for &value in values
            .iter()
            .chain(&[bytes[i] ^ 0x80, bytes[i].wrapping_add(1)])
        {
            if value != bytes[i] {
                let mut m = bytes.to_vec();
                m[i] = value;
                out.push(m);
            }
        }
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    out.push(longer);
    out
}

/// Whatever the decoder accepts must encode to something it reads back as the same record.
fn assert_stable(name: &str, tag: u8, accepted: WalRecord) {
    let mut again = Vec::new();
    assert_eq!(accepted.encode_payload_into(&mut again), tag, "{name}");
    assert!(
        WalRecord::decode(tag, &again) == Some(accepted),
        "unstable decode of a corrupted {name}"
    );
}

#[test]
fn every_record_round_trips_and_survives_corruption() {
    let mut samples: Vec<(String, WalRecord)> = wal_samples::all()
        .into_iter()
        .map(|s| (format!("{} {}", s.name, s.mode), s.record))
        .collect();
    for mode in MODES {
        for (record, (tag, name)) in wal_table::samples(mode).into_iter().zip(wal_table::TAGS) {
            samples.push((format!("table {name} tag {tag} {mode:?}"), record));
        }
    }
    let (mut probed, mut retagged) = (0, 0);
    for (name, record) in &samples {
        let mut bytes = Vec::new();
        let tag = record.encode_payload_into(&mut bytes);
        assert_eq!(record.payload_size_hint(), bytes.len(), "size of {name}");
        assert_eq!(
            WalRecord::decode(tag, &bytes).as_ref(),
            Some(record),
            "round trip of {name}"
        );
        for m in mutations(&bytes) {
            if let Some(accepted) = WalRecord::decode(tag, &m) {
                assert_stable(name, tag, accepted);
            }
            probed += 1;
        }
        // A payload read under another record's tag is refused or is a valid record of
        // that kind.
        if bytes.len() <= 4 * 1024 {
            for other in (0..=u8::MAX).filter(|t| *t != tag) {
                if let Some(accepted) = WalRecord::decode(other, &bytes) {
                    assert_stable(name, other, accepted);
                }
                retagged += 1;
            }
        }
    }
    println!(
        "{} samples, {probed} corrupted payloads probed, {retagged} read under another tag",
        samples.len()
    );
}

#[test]
fn the_table_has_every_known_tag_exactly_once() {
    assert_eq!(wal_table::TAGS.len(), 38);
    for tag in 0..=u8::MAX {
        let lines = wal_table::TAGS.iter().filter(|(t, _)| *t == tag).count();
        assert_eq!(lines, usize::from(is_known_wal_tag(tag)), "tag {tag}");
    }
    // Each line's samples carry that line's tag.
    for mode in MODES {
        for (record, (tag, name)) in wal_table::samples(mode).iter().zip(wal_table::TAGS) {
            assert_eq!(record.encode_payload_into(&mut Vec::new()), *tag, "{name}");
        }
    }
}
