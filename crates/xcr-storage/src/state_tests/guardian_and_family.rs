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

//! `guardian_and_family` through the ledger store.

use xcr_state::WalRecord;
use xcr_types::{Address, Amount, Hash32};

use crate::*;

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
