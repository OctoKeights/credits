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

//! Tests for [`super::seal_snapshot_store`]: the snapshots a node serves joiners survive a
//! restart.

use super::seal_snapshot_store::{
    SealSnapshotWriter, decode_snapshot, encode_snapshot, load_seal_snapshots,
};
use super::wan_sync::SealSnapshot;
use super::*;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn snapshot(epoch: u64) -> SealSnapshot {
    SealSnapshot {
        epoch: EpochId(epoch),
        root: Hash32::from_bytes([epoch as u8; 32]),
        items: Arc::new(
            (0..50)
                .map(|i| SyncItem::FinalizedTx(Hash32::from_bytes([i as u8 ^ epoch as u8; 32])))
                .collect(),
        ),
    }
}

fn epochs(kept: &VecDeque<SealSnapshot>) -> Vec<u64> {
    kept.iter().map(|s| s.epoch.0).collect()
}

/// A file reads back as the snapshot written; a torn or changed one is ignored.
#[test]
fn a_snapshot_file_reads_back_whole_or_not_at_all() {
    let original = snapshot(9);
    let bytes = encode_snapshot(&original);
    let read = decode_snapshot(&bytes).expect("reads back");
    assert_eq!((read.epoch, read.root), (original.epoch, original.root));
    assert_eq!(*read.items, *original.items);
    for cut in [0, 7, 52, bytes.len() / 2, bytes.len() - 1] {
        assert!(decode_snapshot(&bytes[..cut]).is_none(), "torn at {cut}");
    }
    for at in [0, 9, 20, 60, bytes.len() - 5] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(decode_snapshot(&changed).is_none(), "changed at {at}");
    }
}

/// The node writes each snapshot it pins and keeps the files of the last two. After a
/// restart it loads those taken before the epoch it resumes in, and only those.
#[test]
fn a_restarted_node_finds_the_snapshots_it_pinned() {
    let dir = temp_dir("xcr_seal_snapshot_store");
    let mut writer = SealSnapshotWriter::spawn(&dir).unwrap();
    let mut kept: VecDeque<SealSnapshot> = VecDeque::new();
    for epoch in 3..=7 {
        kept.push_back(snapshot(epoch));
        while kept.len() > 2 {
            kept.pop_front();
        }
        writer.save(kept.back().unwrap(), &kept);
    }
    writer.finish();
    let mut files: Vec<String> = fs::read_dir(dir.join("seal_snapshots"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, vec!["6.bin", "7.bin"]);

    let loaded = load_seal_snapshots(&dir, EpochId(8));
    assert_eq!(epochs(&loaded), vec![6, 7]);
    assert_eq!(loaded[1].root, snapshot(7).root);
    assert_eq!(*loaded[1].items, *snapshot(7).items);
    // The seal of Epoch 7 never reached the ledger: its snapshot is not loaded.
    assert_eq!(epochs(&load_seal_snapshots(&dir, EpochId(7))), vec![6]);

    // A damaged file is skipped.
    let path = dir.join("seal_snapshots").join("7.bin");
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert_eq!(epochs(&load_seal_snapshots(&dir, EpochId(8))), vec![6]);

    // After adopting another state the node drops them all.
    let mut writer = SealSnapshotWriter::spawn(&dir).unwrap();
    writer.clear();
    writer.finish();
    assert!(load_seal_snapshots(&dir, EpochId(8)).is_empty());
    let _ = fs::remove_dir_all(&dir);
}
